import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { PermissionStore, STARTER_TEMPLATE } from '../lib/store.js'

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

async function waitFor(cond, timeoutMs = 2000, intervalMs = 25) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (cond()) return
    await new Promise(resolve => setTimeout(resolve, intervalMs))
  }
  if (!cond()) {
    throw new Error(`waitFor condition not met within ${timeoutMs}ms`)
  }
}

function makeStore(t, extra = {}) {
  const logger = createFakeLogger()
  const store = new PermissionStore({
    bashMatchesPwsh: true,
    watchIntervalMs: 120,
    fileMaxBytes: 262_144,
    logger,
    ...extra,
  })
  t.after(() => store.dispose())
  return { store, logger }
}

function makeTempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-test-'))
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

function writeJson(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true })
  fs.writeFileSync(filePath, typeof data === 'string' ? data : JSON.stringify(data), 'utf8')
}

test('createTemplateIfMissing creates nested dirs once and never overwrites existing file', async t => {
  const tmp = makeTempDir(t)
  const { store } = makeStore(t)
  const filePath = path.join(tmp, 'deep', 'nested', '.dsh', 'permission.json')

  assert.equal(fs.existsSync(filePath), false)
  const created = await store.createTemplateIfMissing(filePath)
  assert.equal(created, true)
  assert.equal(fs.existsSync(filePath), true)
  assert.equal(fs.readFileSync(filePath, 'utf8'), STARTER_TEMPLATE)
  const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'))
  assert.deepEqual(parsed, {
    permissions: { allow: [], deny: [], ask: [], additionalDirectories: [] },
  })

  const customContent = JSON.stringify({ permissions: { allow: ['Bash(ls:*)'] } })
  fs.writeFileSync(filePath, customContent, 'utf8')
  const second = await store.createTemplateIfMissing(filePath)
  assert.equal(second, false)
  assert.equal(fs.readFileSync(filePath, 'utf8'), customContent)
})

test('cold load, shared watcher attach, hot reload, last-good retention, missing and detach refcount', async t => {
  const tmp = makeTempDir(t)
  const ws = path.join(tmp, 'ws')
  fs.mkdirSync(ws, { recursive: true })
  const filePath = path.join(ws, '.dsh', 'permission.json')
  writeJson(filePath, {
    permissions: { allow: ['Bash(ls:*)'], deny: [], ask: [], additionalDirectories: [] },
  })

  const { store } = makeStore(t)
  const s1 = { id: 's1', header: { cwd: ws } }
  const s2 = { id: 's2', header: { cwd: ws } }

  // Cold synchronous read without attach.
  const coldSet = store.getRulesSync(filePath, ws)
  assert.deepEqual(coldSet.rawValid.allow, ['Bash(ls:*)'])
  assert.equal(coldSet.allowRules.length, 1)
  assert.equal(coldSet.allowRules[0].testCommand('ls -la'), true)
  assert.equal(store.getSnapshotSync(filePath, ws).source, 'file')
  assert.equal(store.activeWatcherCount(), 0)

  let notify1 = 0
  let notify2 = 0
  const detach1 = store.attach(filePath, ws, s1, () => {
    notify1++
  })
  assert.equal(store.activeWatcherCount(), 1)
  const detach2 = store.attach(filePath, ws, s2, () => {
    notify2++
  })
  assert.equal(store.activeWatcherCount(), 1)

  // Hot edit to a new allow rule (larger content so size/mtime polling both see it).
  writeJson(filePath, {
    permissions: {
      allow: ['Bash(ls:*)', 'Bash(npm run test:*)'],
      deny: [],
      ask: [],
      additionalDirectories: [],
    },
  })
  await waitFor(() => store.getRulesSync(filePath, ws).rawValid.allow.includes('Bash(npm run test:*)'), 2000)
  await waitFor(() => notify1 > 0 && notify2 > 0, 2000)
  assert.ok(notify1 > 0)
  assert.ok(notify2 > 0)

  // Hot edit to malformed JSON -> retains last-good set by reference.
  const prevGoodSnapshot = store.getSnapshotSync(filePath, ws)
  writeJson(filePath, '{ "permissions": { "allow": [ "Bash(ls:*)" /* malformed trailing content here */ ')
  await waitFor(() => store.getSnapshotSync(filePath, ws).source === 'last-good', 2000)
  const lastGoodSnap = store.getSnapshotSync(filePath, ws)
  assert.equal(lastGoodSnap.set, prevGoodSnapshot.set)
  assert.deepEqual(lastGoodSnap.set.rawValid.allow, ['Bash(ls:*)', 'Bash(npm run test:*)'])
  assert.ok(lastGoodSnap.validation.errors.length > 0)
  assert.equal(lastGoodSnap.validation.ok, false)

  // Hot edit back to valid JSON with changed additionalDirectories -> updates to source 'file'.
  writeJson(filePath, {
    permissions: {
      allow: ['Bash(echo:*)'],
      deny: [],
      ask: [],
      additionalDirectories: ['extra-dir-from-hot-reload'],
    },
  })
  await waitFor(
    () =>
      store.getSnapshotSync(filePath, ws).source === 'file' &&
      store.getRulesSync(filePath, ws).rawValid.additionalDirectories.includes('extra-dir-from-hot-reload'),
    2000,
  )
  const restoredSnap = store.getSnapshotSync(filePath, ws)
  assert.notEqual(restoredSnap.set, prevGoodSnapshot.set)
  assert.deepEqual(restoredSnap.set.rawValid.allow, ['Bash(echo:*)'])
  assert.deepEqual(restoredSnap.set.rawValid.additionalDirectories, ['extra-dir-from-hot-reload'])
  assert.equal(restoredSnap.validation.errors.length, 0)

  // Deleting file (unlink) -> eventually source 'missing' with empty rules.
  fs.unlinkSync(filePath)
  await waitFor(() => store.getSnapshotSync(filePath, ws).source === 'missing', 2000)
  const missingSnap = store.getSnapshotSync(filePath, ws)
  assert.equal(missingSnap.source, 'missing')
  assert.equal(missingSnap.set.allowRules.length, 0)
  assert.deepEqual(missingSnap.set.rawValid.allow, [])
  assert.equal(missingSnap.lastText, null)

  // Detach first session -> watcher still active; detach second -> watcher inactive.
  detach1()
  assert.equal(store.activeWatcherCount(), 1)
  detach2()
  assert.equal(store.activeWatcherCount(), 0)
  // Calling detach again is idempotent and does not underflow refs.
  detach1()
  detach2()
  assert.equal(store.activeWatcherCount(), 0)
})

test('initially invalid file yields source invalid and empty rules, then recovers via forceReload', async t => {
  const tmp = makeTempDir(t)
  const ws = path.join(tmp, 'ws')
  fs.mkdirSync(ws, { recursive: true })
  const filePath = path.join(ws, '.dsh', 'permission.json')
  writeJson(filePath, '{ broken json')

  const { store } = makeStore(t)
  const snap = store.getSnapshotSync(filePath, ws)
  assert.equal(snap.source, 'invalid')
  assert.equal(snap.set.allowRules.length, 0)
  assert.equal(snap.validation.normalized, null)

  writeJson(filePath, { permissions: { deny: ['Bash(sudo:*)'] } })
  const reloaded = await store.forceReload(filePath, ws)
  assert.equal(reloaded.source, 'file')
  assert.deepEqual(reloaded.set.rawValid.deny, ['Bash(sudo:*)'])
  assert.equal(reloaded.set.denyRules.length, 1)

  // dispose() unhooks active watchers immediately.
  store.attach(filePath, ws, { id: 'sx', header: {} }, () => {})
  assert.equal(store.activeWatcherCount(), 1)
  store.dispose()
  assert.equal(store.activeWatcherCount(), 0)
})

test('validateDiskFile reports missing vs existing files with context warnings', async t => {
  const tmp = makeTempDir(t)
  const ws = path.join(tmp, 'ws')
  fs.mkdirSync(ws, { recursive: true })
  const { store } = makeStore(t)

  const missingPath = path.join(ws, '.dsh', 'permission.json')
  const missingRes = store.validateDiskFile(missingPath, ws)
  assert.equal(missingRes.exists, false)
  assert.equal(missingRes.outcome.ok, false)
  assert.equal(missingRes.outcome.normalized, null)

  writeJson(missingPath, { permissions: { allow: ['Bash(ls:*)'] } })
  const validRes = store.validateDiskFile(missingPath, ws, { sandboxMode: 'workspace-write', aclEnabled: false })
  assert.equal(validRes.exists, true)
  assert.equal(validRes.outcome.ok, true)
  assert.equal(validRes.outcome.normalized.allow[0], 'Bash(ls:*)')
})
