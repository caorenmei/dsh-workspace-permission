import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { validatePermissionText, formatValidationReport } from '../lib/validate.js'
import { resolveValidateTargetPath } from '../lib/paths.js'
import { PermissionStore } from '../lib/store.js'
import { GrantCoordinator } from '../lib/grants.js'
import { AclGrantManager } from '../lib/acl.js'
import { createPermissionCommand } from '../lib/command.js'
import { resolveOptions } from '../lib/config.js'

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

function makeTemp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-ux-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('CLI npm run validate is read-only on lib/ and never rebuilds it', t => {
  const tmp = makeTemp(t)
  const ws = path.join(tmp, 'ws')
  fs.mkdirSync(path.join(ws, '.dsh'), { recursive: true })
  const file = path.join(ws, '.dsh', 'permission.json')
  fs.writeFileSync(file, '{"permissions":{"allow":[],"deny":[],"ask":[],"additionalDirectories":[]}}')

  const libEntry = path.join(repoRoot, 'lib', 'index.js')
  const mtimeBefore = fs.statSync(libEntry).mtimeMs

  const r = spawnSync('npm', ['run', 'validate', '--silent', '--', file], {
    cwd: repoRoot,
    shell: true,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(r.stdout, /✅ 配置格式正确/)
  assert.match(r.stdout, /配置格式参考示例/) // empty template still gets example
  assert.equal(fs.statSync(libEntry).mtimeMs, mtimeBefore, 'lib/index.js mtime must not change')

  // Also test via script path directly (no cd to plugin dir needed).
  const r2 = spawnSync(process.execPath, [path.join(repoRoot, 'scripts', 'validate-permission.mjs'), ws], {
    encoding: 'utf8',
  })
  assert.equal(r2.status, 0, r2.stdout)
  assert.match(r2.stdout, /✅/)
})

test('"permission" typo via CLI exits 1 even when permissions key also exists', t => {
  const tmp = makeTemp(t)
  const file = path.join(tmp, 'permission.json')
  fs.writeFileSync(file, '{"permission":{"allow":["Bash(ls:*)"]},"permissions":{"allow":["Bash(pwd)"]}}')
  const r = spawnSync(process.execPath, [path.join(repoRoot, 'scripts', 'validate-permission.mjs'), file], {
    encoding: 'utf8',
  })
  assert.equal(r.status, 1)
  assert.match(r.stdout, /❌/)
  assert.match(r.stdout, /\[permission\]/)
})

test('resolveValidateTargetPath handles non-existent .dsh dir and trailing-slash workspace dir', () => {
  const base = path.join(os.tmpdir(), 'dsh-wp-nonexistent-ws-xyz')
  assert.equal(
    resolveValidateTargetPath(path.join(base, '.dsh'), base),
    path.join(base, '.dsh', 'permission.json'),
  )
  assert.equal(
    resolveValidateTargetPath(base + path.sep, base),
    path.join(base, '.dsh', 'permission.json'),
  )
})

test('formatValidationReport readError omits example JSON; reload header reports errors and status puts diagnostics before rules', async t => {
  const tmp = makeTemp(t)
  const ws = path.join(tmp, 'ws')
  const extraA = path.join(tmp, 'extA')
  fs.mkdirSync(path.join(ws, '.dsh'), { recursive: true })
  fs.mkdirSync(extraA, { recursive: true })

  const store = new PermissionStore({
    bashMatchesPwsh: true,
    watchIntervalMs: 5000,
    fileMaxBytes: 262144,
    logger: { warn() {} },
  })
  const acl = new AclGrantManager({ logger: { warn() {} }, platform: process.platform })
  const sp = {
    resolve: () => ({ mode: 'workspace-write', workspaceRoot: ws }),
    registerWritableRoot: () => () => {},
  }
  const grants = new GrantCoordinator({
    options: resolveOptions({ windowsAclGrants: false }),
    logger: { warn() {} },
    store,
    aclManager: acl,
    sandboxPolicy: sp,
    getWorkingDirectory: () => ({ get: () => ws }),
    platform: process.platform,
  })
  t.after(() => {
    grants.dispose()
    acl.dispose()
    store.dispose()
  })

  const file = path.join(ws, '.dsh', 'permission.json')
  fs.writeFileSync(
    file,
    JSON.stringify({ permissions: { allow: ['Bash(ok:*)', 'Bash()'], additionalDirectories: [extraA] } }),
  )
  const command = createPermissionCommand({
    options: resolveOptions({ windowsAclGrants: false }),
    logger: { warn() {} },
    store,
    grants,
    getSandboxPolicy: () => sp,
    getApproval: () => ({ overrideOf: () => undefined, config: { policy: 'ask' } }),
    getWorkingDirectory: () => ({ get: () => ws }),
  })
  const session = { id: 's-ux', header: { cwd: ws } }
  const agent = { session }

  const validateRes = await command.handler({ agent, rawInput: 'validate' })
  assert.equal(validateRes.kind, 'success')
  assert.match(validateRes.text, /❌ 配置格式不正确/)

  const reloadRes = await command.handler({ agent, rawInput: 'reload' })
  assert.equal(reloadRes.kind, 'success')
  assert.match(reloadRes.text, /已执行立即重载（reload），但发现 1 个配置错误/)
  assert.match(reloadRes.text, /生效审批策略：ask（服务默认配置）/)
  const diagIdx = reloadRes.text.indexOf('当前配置校验诊断')
  const allowIdx = reloadRes.text.indexOf('allow（命中提权自动批准')
  assert.ok(diagIdx > 0 && allowIdx > diagIdx, 'diagnostics should appear before allow list')

  // Non-ENOENT read error path formatting (directory passed where file expected -> EISDIR or read failure).
  const readErrText = formatValidationReport(
    validatePermissionText('', { filePath: file, workspaceRoot: ws, fileMaxBytes: 262144 }),
    file,
    { readError: true },
  )
  assert.match(readErrText, /❌ 无法读取权限文件/)
  assert.ok(!readErrText.includes('"additionalDirectories"'))
})
