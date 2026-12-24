import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { AclGrantManager } from '../lib/acl.js'
import { resolveOptions } from '../lib/config.js'
import { GrantCoordinator } from '../lib/grants.js'
import { PermissionStore } from '../lib/store.js'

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

async function waitFor(cond, timeoutMs = 2000, intervalMs = 20) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (cond()) return
    await new Promise(resolve => setTimeout(resolve, intervalMs))
  }
  if (!cond()) throw new Error(`waitFor timed out after ${timeoutMs}ms`)
}

function makeHarness(t, { windowsAclGrants = false, aclPlatform = process.platform } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-test-'))
  const ws = path.join(tmp, 'ws')
  fs.mkdirSync(ws, { recursive: true })
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }))

  const logger = createFakeLogger()
  const options = resolveOptions({ windowsAclGrants, watchIntervalMs: 5000 })
  const store = new PermissionStore({
    bashMatchesPwsh: true,
    watchIntervalMs: 5000,
    fileMaxBytes: options.fileMaxBytes,
    logger,
  })

  const fakeGrants = []
  let sidCalls = 0
  const fakeBackend = {
    workspaceWriteSid: wsPath => {
      sidCalls++
      return `FAKE-SID:${wsPath}`
    },
    createGrant: sid => {
      const entry = { sid, dirs: [], disposed: 0 }
      fakeGrants.push(entry)
      return {
        add: dir => entry.dirs.push(dir),
        dispose: () => {
          entry.disposed++
        },
      }
    },
  }

  const aclManager = new AclGrantManager({
    logger,
    platform: aclPlatform,
    loadBackend: async () => fakeBackend,
  })

  const regDirs = []
  const disposedDirs = []
  const sandboxPolicy = {
    resolve: () => ({ mode: 'workspace-write', workspaceRoot: ws }),
    registerWritableRoot: (_session, dir) => {
      regDirs.push(dir)
      return () => disposedDirs.push(dir)
    },
  }

  const grants = new GrantCoordinator({
    options,
    logger,
    store,
    aclManager,
    sandboxPolicy,
    getWorkingDirectory: () => ({ get: () => ws }),
    platform: process.platform,
  })

  t.after(() => {
    grants.dispose()
    aclManager.dispose()
    store.dispose()
  })

  const session = { id: 'grants-session-1', header: { cwd: ws } }
  const agent = { id: 'grants-agent-1', session }
  return {
    tmp,
    ws,
    session,
    agent,
    options,
    store,
    grants,
    aclManager,
    regDirs,
    disposedDirs,
    fakeGrants,
    getSidCalls: () => sidCalls,
  }
}

test('GrantCoordinator never creates missing permission file/dirs, then manages additionalDirectories and releaseSession cleanup', async t => {
  const h = makeHarness(t, { windowsAclGrants: false })

  // Initially no .dsh dir and no permission.json: sync must NOT create anything on disk.
  assert.equal(fs.existsSync(path.join(h.ws, '.dsh')), false)
  await h.grants.syncForAgent(h.agent, { forceReload: true })
  const permFile = h.grants.permissionFileForRoot(h.ws)
  assert.equal(fs.existsSync(permFile), false)
  assert.equal(fs.existsSync(path.join(h.ws, '.dsh')), false)
  h.grants.recheckMissing(h.agent)
  assert.equal(fs.existsSync(path.join(h.ws, '.dsh')), false)

  // Now fixture writes permission.json explicitly on disk.
  fs.mkdirSync(path.dirname(permFile), { recursive: true })
  fs.writeFileSync(permFile, '{"permissions":{}}', 'utf8')
  await h.grants.syncForAgent(h.agent, { forceReload: true })
  assert.equal(h.store.activeWatcherCount(), 1)

  // Modify template on disk with inside-workspace, missing and valid external dirs, and a placeholder error dir.
  const insideDir = path.join(h.ws, 'inside-sub')
  const externalDir = path.join(h.tmp, 'external-extra')
  const laterDir = path.join(h.tmp, 'later-created-dir')
  fs.mkdirSync(insideDir, { recursive: true })
  fs.mkdirSync(externalDir, { recursive: true })

  fs.writeFileSync(
    permFile,
    JSON.stringify({
      permissions: {
        allow: ['Bash(ls:*)'],
        additionalDirectories: [insideDir, laterDir, externalDir, '${1BAD}/bad'],
      },
    }),
    'utf8',
  )
  await h.grants.syncForAgent(h.agent, { forceReload: true })

  const state = h.grants.getSessionState(h.session)
  assert.equal(state.permissionFile, permFile)
  assert.equal(state.workspaceRoot, h.ws)
  assert.deepEqual(state.missingCandidates, [laterDir])

  const byRaw = new Map(state.report.map(item => [item.raw, item]))
  assert.equal(byRaw.get(insideDir).status, 'skipped-workspace')
  assert.equal(byRaw.get(laterDir).status, 'missing-dir')
  assert.equal(byRaw.get(externalDir).status, 'granted-fs-only')
  // '${1BAD}/bad' is an invalid-env static syntax error excluded from normalized rules at validation time.
  assert.equal(byRaw.has('${1BAD}/bad'), false)
  const validation = h.store.getSnapshotSync(permFile, h.ws).validation
  assert.equal(validation.errors.length, 1)
  assert.equal(validation.errors[0].path, 'permissions.additionalDirectories[3]')

  const extPhys = fs.realpathSync.native(externalDir)
  assert.deepEqual(h.regDirs, [extPhys])
  // Explicitly written rules were preserved by second sync.
  assert.deepEqual(h.store.getRulesSync(permFile, h.ws).rawValid.allow, ['Bash(ls:*)'])

  // recheckMissing picks up the directory once it appears on disk.
  fs.mkdirSync(laterDir, { recursive: true })
  const laterPhys = fs.realpathSync.native(laterDir)
  h.grants.recheckMissing(h.agent)
  await waitFor(() => h.regDirs.includes(laterPhys), 2000)
  assert.equal(h.grants.getSessionState(h.session).missingCandidates.length, 0)

  // releaseSession disposes fs roots, detaches store watcher and clears report.
  h.grants.releaseSession(h.session)
  assert.deepEqual(h.disposedDirs, [extPhys, laterPhys])
  assert.equal(h.store.activeWatcherCount(), 0)
  assert.deepEqual(h.grants.getSessionState(h.session).report, [])
})

test('GrantCoordinator windowsAclGrants:true with fake backend applies ACL for ACL-safe dirs and skips dsh-* temp namespace', async t => {
  // Only exercise win32 ACL coordination when host platform supports the real temp paths.
  if (process.platform !== 'win32') return t.skip('win32 path semantics require Windows host')

  const h = makeHarness(t, { windowsAclGrants: true, aclPlatform: 'win32' })
  await h.aclManager.ensureBackend()

  // Directories created under mkdtemp 'dsh-wp-test-*' fall inside the reserved dsh-* temp namespace,
  // so classifyDirSafety intentionally blocks ACL there while still registering fs roots.
  const safeDir = path.join(h.tmp, 'safe-ext')
  fs.mkdirSync(safeDir, { recursive: true })
  const permFile = path.join(h.ws, '.dsh', 'permission.json')
  fs.mkdirSync(path.dirname(permFile), { recursive: true })
  fs.writeFileSync(
    permFile,
    JSON.stringify({ permissions: { additionalDirectories: [safeDir] } }),
    'utf8',
  )

  await h.grants.syncForAgent(h.agent, { forceReload: true })
  const state = h.grants.getSessionState(h.session)
  assert.equal(state.report.length, 1)
  assert.equal(state.report[0].status, 'granted-fs-only')
  assert.ok(state.report[0].detail.includes('ACL'))
  // ACL skipped for dsh-* temp dir, so no fake grant was created and no SID requested.
  assert.equal(h.fakeGrants.length, 0)
  assert.equal(h.getSidCalls(), 0)
  // Filesystem writable root still registered.
  assert.equal(h.regDirs.length, 1)
  assert.equal(h.aclManager.activeCount(), 0)
})
