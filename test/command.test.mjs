import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { createPermissionCommand } from '../lib/command.js'
import { resolveOptions } from '../lib/config.js'
import { AclGrantManager } from '../lib/acl.js'
import { GrantCoordinator } from '../lib/grants.js'
import { PermissionStore } from '../lib/store.js'
import { EXAMPLE_PERMISSION_JSON } from '../lib/validate.js'

function createFakeLogger() {
  const warnings = []
  return {
    warnings,
    warn(...args) {
      warnings.push(args.map(String).join(' '))
    },
    debug() {},
    info() {},
  }
}

function writePermission(ws, data) {
  const dshDir = path.join(ws, '.dsh')
  fs.mkdirSync(dshDir, { recursive: true })
  const file = path.join(dshDir, 'permission.json')
  fs.writeFileSync(file, typeof data === 'string' ? data : JSON.stringify(data, null, 2), 'utf8')
  return file
}

function makeFixture(t, initialData) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-test-'))
  t.after(() => {
    fs.rmSync(tmp, { recursive: true, force: true })
  })

  const ws = path.join(tmp, 'ws')
  const extA = path.join(tmp, 'ext-a')
  const extB = path.join(tmp, 'ext-b')
  const extC = path.join(tmp, 'ext-c')
  for (const d of [ws, extA, extB, extC]) fs.mkdirSync(d, { recursive: true })

  const filePath = initialData !== undefined ? writePermission(ws, initialData) : path.join(ws, '.dsh', 'permission.json')
  const logger = createFakeLogger()
  const options = resolveOptions({
    createIfMissing: false,
    windowsAclGrants: false,
    watchIntervalMs: 5000,
    promptHint: false,
  })

  const regCalls = []
  const disposeCalls = []
  const sandboxPolicy = {
    resolve: () => ({ mode: 'workspace-write', workspaceRoot: ws }),
    registerWritableRoot: (_session, dir) => {
      regCalls.push(dir)
      return () => {
        disposeCalls.push(dir)
      }
    },
  }

  const store = new PermissionStore({
    bashMatchesPwsh: true,
    watchIntervalMs: options.watchIntervalMs,
    fileMaxBytes: options.fileMaxBytes,
    logger,
  })
  // Linux-platform ACL manager + windowsAclGrants:false guarantees real ACL code never runs.
  const aclManager = new AclGrantManager({
    logger,
    platform: 'linux',
    loadBackend: async () => {
      throw new Error('real ACL backend must never be loaded in tests')
    },
  })
  const getWorkingDirectory = () => ({ get: () => ws })
  const grants = new GrantCoordinator({
    options,
    logger,
    store,
    aclManager,
    sandboxPolicy,
    getWorkingDirectory,
    platform: process.platform,
  })

  const deps = {
    options,
    logger,
    store,
    grants,
    getSandboxPolicy: () => sandboxPolicy,
    getApproval: () => ({ overrideOf: () => 'ask' }),
    getWorkingDirectory,
    platform: process.platform,
  }
  const cmd = createPermissionCommand(deps)

  t.after(() => {
    grants.dispose()
    aclManager.dispose()
    store.dispose()
  })

  const session = { id: 'sess-cmd-1', header: { cwd: ws } }
  const agent = { id: 'agent-cmd-1', session }
  return { tmp, ws, extA, extB, extC, filePath, cmd, grants, store, agent, session, regCalls, disposeCalls, logger }
}

test('command metadata and validate return ✅ for valid file', async t => {
  const f = makeFixture(t, {
    permissions: { allow: ['Bash(npm run build:*)'], deny: [], ask: [], additionalDirectories: [] },
  })
  assert.equal(f.cmd.name, 'workspace-permission')
  assert.equal(typeof f.cmd.description, 'string')
  assert.equal(typeof f.cmd.input?.hint, 'string')

  const res = await f.cmd.handler({ agent: f.agent, rawInput: 'validate' })
  assert.equal(res.kind, 'success')
  assert.ok(res.text.includes('✅'))
  assert.ok(res.text.includes('allow=1'))
})

test('validate on invalid file returns ❌ report with field paths and leaves grants untouched', async t => {
  const f = makeFixture(t)
  writePermission(f.ws, {
    permissions: {
      allow: ['Bash(npm run build:*)'],
      additionalDirectories: [f.extA],
    },
  })
  await f.grants.syncForAgent(f.agent, { forceReload: true })
  const extAPhysical = fs.realpathSync.native(f.extA)
  assert.deepEqual(f.regCalls, [extAPhysical])

  // Write invalid file directly to disk (unsupported env + bad rule).
  writePermission(f.ws, {
    permissions: {
      allow: ['WebFetch(*)'],
      additionalDirectories: ['${TEMP}/x'],
    },
  })

  const res = await f.cmd.handler({ agent: f.agent, rawInput: 'validate' })
  assert.equal(res.kind, 'success')
  assert.ok(res.text.includes('❌'))
  assert.ok(res.text.includes('additionalDirectories[0]'))
  assert.ok(res.text.includes('allow[0]'))
  assert.ok(res.text.includes(EXAMPLE_PERMISSION_JSON))

  // Validate is read-only wrt grant state: no new registerWritableRoot or dispose calls.
  assert.deepEqual(f.regCalls, [extAPhysical])
  assert.deepEqual(f.disposeCalls, [])
})

test('validate supports /workspace-permission prefix and quoted paths with spaces and non-ASCII', async t => {
  const f = makeFixture(t)
  const spacedWs = path.join(f.tmp, 'dir with 空格 space')
  writePermission(spacedWs, { permissions: { allow: ['Bash(ls:*)'] } })

  const resDir = await f.cmd.handler({
    agent: f.agent,
    rawInput: `/workspace-permission validate "${spacedWs}"`,
  })
  assert.equal(resDir.kind, 'success')
  assert.ok(resDir.text.includes('✅'))
  assert.ok(resDir.text.includes(path.join(spacedWs, '.dsh', 'permission.json')))

  // Explicit file path with spaces and Chinese characters.
  const spacedFile = path.join(f.tmp, '自定义 配置.json')
  fs.writeFileSync(spacedFile, JSON.stringify({ allow: ['Read(src/**)'] }), 'utf8')
  const resFile = await f.cmd.handler({
    agent: f.agent,
    rawInput: `/workspace-permission validate "${spacedFile}"`,
  })
  assert.equal(resFile.kind, 'success')
  assert.ok(resFile.text.includes('✅'))
  assert.ok(resFile.text.includes(spacedFile))

  // Single quotes also accepted.
  const resSingle = await f.cmd.handler({
    agent: f.agent,
    rawInput: `validate '${spacedFile}'`,
  })
  assert.equal(resSingle.kind, 'success')
  assert.ok(resSingle.text.includes('✅'))
})

test('validate on nonexistent path reports ❌ 权限文件不存在 with example JSON', async t => {
  const f = makeFixture(t)
  const missing = path.join(f.tmp, 'no-such-dir', 'permission.json')
  const res = await f.cmd.handler({ agent: f.agent, rawInput: `validate "${missing}"` })
  assert.equal(res.kind, 'success')
  assert.ok(res.text.startsWith('❌ 权限文件不存在'))
  assert.ok(res.text.includes(missing))
  assert.ok(res.text.includes(EXAMPLE_PERMISSION_JSON))
})

test('reload reloads changed additionalDirectories and diffs registerWritableRoot/disposers', async t => {
  const f = makeFixture(t)
  writePermission(f.ws, {
    permissions: {
      allow: ['Bash(old:*)'],
      additionalDirectories: [f.extA, f.extB],
    },
  })
  await f.grants.syncForAgent(f.agent, { forceReload: true })

  const physA = fs.realpathSync.native(f.extA)
  const physB = fs.realpathSync.native(f.extB)
  const physC = fs.realpathSync.native(f.extC)

  assert.deepEqual([...f.regCalls].sort(), [physA, physB].sort())
  assert.deepEqual(f.disposeCalls, [])
  assert.equal(f.store.getRulesSync(f.filePath, f.ws).rawValid.allow[0], 'Bash(old:*)')

  // Update file on disk: remove extA, keep extB, add extC; change allow rule.
  writePermission(f.ws, {
    permissions: {
      allow: ['Bash(new:*)'],
      additionalDirectories: [f.extB, f.extC],
    },
  })

  const res = await f.cmd.handler({ agent: f.agent, rawInput: 'reload' })
  assert.equal(res.kind, 'success')
  assert.ok(res.text.includes('已执行立即重载'))

  assert.equal(f.disposeCalls.filter(d => d === physA).length, 1)
  assert.equal(f.disposeCalls.includes(physB), false)
  assert.equal(f.disposeCalls.length, 1)
  assert.equal(f.regCalls.filter(d => d === physC).length, 1)
  assert.equal(f.regCalls.filter(d => d === physB).length, 1)

  assert.deepEqual(f.store.getRulesSync(f.filePath, f.ws).rawValid.allow, ['Bash(new:*)'])
  assert.ok(res.text.includes('Bash(new:*)'))
  assert.ok(res.text.includes('additionalDirectories（2）'))
})

test('empty rawInput returns status overview with file path, sandbox mode and allow/deny/ask sections', async t => {
  const f = makeFixture(t)
  writePermission(f.ws, {
    permissions: {
      allow: ['Bash(ls:*)'],
      deny: ['Bash(rm -rf:*)'],
      ask: ['Bash(git push:*)'],
      additionalDirectories: [f.extA],
    },
  })
  await f.grants.syncForAgent(f.agent, { forceReload: true })

  const res = await f.cmd.handler({ agent: f.agent, rawInput: '' })
  assert.equal(res.kind, 'success')
  assert.ok(res.text.includes(f.filePath))
  assert.ok(res.text.includes('workspace-write'))
  assert.match(res.text, /allow[^\n]*（1）：/)
  assert.match(res.text, /deny[^\n]*（1）：/)
  assert.match(res.text, /ask[^\n]*（1）：/)
  assert.ok(res.text.includes('Bash(ls:*)'))
  assert.ok(res.text.includes('Bash(rm -rf:*)'))
  assert.ok(res.text.includes('Bash(git push:*)'))
  assert.ok(res.text.includes(`"${f.extA}"`))
  assert.ok(res.text.includes('生效审批策略'))

  // Unknown subcommand falls back to status overview with a note.
  const unknown = await f.cmd.handler({ agent: f.agent, rawInput: 'frobnicate' })
  assert.equal(unknown.kind, 'success')
  assert.ok(unknown.text.includes('未识别的子命令 "frobnicate"'))
})
