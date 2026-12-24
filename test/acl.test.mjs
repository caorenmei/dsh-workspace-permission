import test from 'node:test'
import assert from 'node:assert/strict'

import { AclGrantManager } from '../lib/acl.js'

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

function createFakeBackendFactory(hooks = {}) {
  const state = {
    createCount: 0,
    grants: [],
    loadCount: 0,
  }
  const backend = {
    workspaceWriteSid: ws => `SID:${ws}`,
    createGrant(sid) {
      state.createCount++
      const record = {
        sid,
        added: [],
        disposeCount: 0,
      }
      const handle = {
        add(dir) {
          record.added.push(dir)
          if (hooks.onAdd) hooks.onAdd(dir, record)
        },
        dispose() {
          record.disposeCount++
          if (hooks.onDispose) hooks.onDispose(record)
        },
      }
      record.handle = handle
      state.grants.push(record)
      return handle
    },
  }
  const loadBackend = async () => {
    state.loadCount++
    return backend
  }
  return { state, backend, loadBackend }
}

test('AclGrantManager shares grants by (sid, case-insensitive dir) with refcount and idempotent release', async () => {
  const logger = createFakeLogger()
  const { state, loadBackend } = createFakeBackendFactory()
  const mgr = new AclGrantManager({ logger, platform: 'win32', loadBackend })

  const backend = await mgr.ensureBackend()
  assert.ok(backend !== null)
  assert.equal(state.loadCount, 1)
  // Repeated ensureBackend reuses cached promise/result.
  assert.equal(await mgr.ensureBackend(), backend)
  assert.equal(state.loadCount, 1)
  assert.equal(mgr.hasBackend(), true)
  assert.equal(mgr.getWorkspaceWriteSid('D:\\ws'), 'SID:D:\\ws')

  const r1 = mgr.acquireSync('S', 'D:\\x')
  const r2 = mgr.acquireSync('S', 'D:\\x')
  assert.equal(state.createCount, 1)
  assert.equal(mgr.activeCount(), 1)
  assert.deepEqual(state.grants[0].added, ['D:\\x'])

  // Case-insensitive directory key on win32 shares the same entry.
  const r3 = mgr.acquireSync('S', 'D:\\X')
  assert.equal(state.createCount, 1)
  assert.equal(mgr.activeCount(), 1)

  // Different SID does NOT share.
  const rOtherSid = mgr.acquireSync('S2', 'D:\\x')
  assert.equal(state.createCount, 2)
  assert.equal(mgr.activeCount(), 2)

  r1()
  assert.equal(state.grants[0].disposeCount, 0)
  assert.equal(mgr.activeCount(), 2)

  r2()
  assert.equal(state.grants[0].disposeCount, 0)
  r3()
  assert.equal(state.grants[0].disposeCount, 1)
  assert.equal(mgr.activeCount(), 1)

  // Idempotent release: calling r3() again must not dispose twice.
  r3()
  r2()
  assert.equal(state.grants[0].disposeCount, 1)

  rOtherSid()
  assert.equal(mgr.activeCount(), 0)
  assert.equal(state.grants[1].disposeCount, 1)
  mgr.dispose()
})

test('AclGrantManager disposes partial grant once and throws when add() fails', async () => {
  const logger = createFakeLogger()
  const { state, loadBackend } = createFakeBackendFactory({
    onAdd(dir) {
      if (dir === 'D:\\bad') throw new Error('boom-add')
    },
  })
  const mgr = new AclGrantManager({ logger, platform: 'win32', loadBackend })
  await mgr.ensureBackend()

  assert.throws(() => mgr.acquireSync('S', 'D:\\bad'), /boom-add/)
  assert.equal(state.grants.length, 1)
  assert.equal(state.grants[0].disposeCount, 1)
  assert.equal(mgr.activeCount(), 0)

  // Failure is not cached: a subsequent acquire for the same directory creates a fresh grant.
  const release = mgr.acquireSync('S', 'D:\\good')
  assert.equal(state.grants.length, 2)
  assert.equal(mgr.activeCount(), 1)
  release()
  assert.equal(mgr.activeCount(), 0)
  mgr.dispose()
})

test('AclGrantManager catches dispose() errors on release, logs warning and evicts entry', async () => {
  const logger = createFakeLogger()
  const { state, loadBackend } = createFakeBackendFactory({
    onDispose(record) {
      // Throw only for the first created grant.
      if (record.sid === 'S' && state.grants[0] === record && record.disposeCount === 1) {
        throw new Error('boom-dispose')
      }
    },
  })
  const mgr = new AclGrantManager({ logger, platform: 'win32', loadBackend })
  await mgr.ensureBackend()

  const r1 = mgr.acquireSync('S', 'D:\\x')
  assert.doesNotThrow(() => r1())
  assert.equal(mgr.activeCount(), 0)
  assert.equal(logger.warnings.length, 1)
  assert.ok(logger.warnings[0].includes('D:\\x'))
  assert.ok(logger.warnings[0].includes('boom-dispose'))

  // Subsequent acquire for the same dir creates a fresh grant (dead instance not reused).
  const r2 = mgr.acquireSync('S', 'D:\\x')
  assert.equal(state.grants.length, 2)
  assert.equal(mgr.activeCount(), 1)
  assert.doesNotThrow(() => r2())
  assert.equal(mgr.activeCount(), 0)
  assert.equal(state.grants[1].disposeCount, 1)
  mgr.dispose()
})

test('AclGrantManager releaseAll and dispose release held grants once', async () => {
  const logger = createFakeLogger()
  const { state, loadBackend } = createFakeBackendFactory()
  const mgr = new AclGrantManager({ logger, platform: 'win32', loadBackend })
  await mgr.ensureBackend()

  const r1 = mgr.acquireSync('S', 'D:\\a')
  mgr.acquireSync('S', 'D:\\a')
  const r3 = mgr.acquireSync('S', 'D:\\b')
  assert.equal(mgr.activeCount(), 2)
  assert.equal(state.createCount, 2)

  mgr.releaseAll()
  assert.equal(mgr.activeCount(), 0)
  assert.equal(state.grants[0].disposeCount, 1)
  assert.equal(state.grants[1].disposeCount, 1)

  // Later invoking previously returned release closures must be safe and not double-dispose.
  r1()
  r3()
  assert.equal(state.grants[0].disposeCount, 1)
  assert.equal(state.grants[1].disposeCount, 1)

  // Acquire again, then dispose manager.
  const r4 = mgr.acquireSync('S', 'D:\\c')
  assert.equal(mgr.activeCount(), 1)
  mgr.dispose()
  assert.equal(mgr.activeCount(), 0)
  assert.equal(state.grants[2].disposeCount, 1)
  r4()
  assert.equal(state.grants[2].disposeCount, 1)

  // dispose is idempotent and blocks future acquireSync.
  mgr.dispose()
  assert.throws(() => mgr.acquireSync('S', 'D:\\c'), /disposed/i)
  assert.equal(await mgr.ensureBackend(), null)
})

test('AclGrantManager acquireSync before ensureBackend and missing backend throw safely', () => {
  const logger = createFakeLogger()
  const mgr = new AclGrantManager({
    logger,
    platform: 'win32',
    loadBackend: async () => null,
  })
  assert.equal(mgr.hasBackend(), false)
  assert.throws(() => mgr.acquireSync('S', 'D:\\x'), /backend not loaded/i)
  assert.equal(mgr.getWorkspaceWriteSid('D:\\ws'), null)
  mgr.dispose()
})

test('AclGrantManager on linux never calls loadBackend and resolves null', async () => {
  const logger = createFakeLogger()
  let loadCalls = 0
  const mgr = new AclGrantManager({
    logger,
    platform: 'linux',
    loadBackend: async () => {
      loadCalls++
      throw new Error('must not be called on linux')
    },
  })
  const res = await mgr.ensureBackend()
  assert.equal(res, null)
  assert.equal(loadCalls, 0)
  assert.equal(mgr.hasBackend(), false)
  assert.equal(mgr.getWorkspaceWriteSid('/ws'), null)
  mgr.dispose()
})

test('AclGrantManager handles loadBackend rejection by warning and resolving null', async () => {
  const logger = createFakeLogger()
  const mgr = new AclGrantManager({
    logger,
    platform: 'win32',
    loadBackend: async () => {
      throw new Error('cannot find module')
    },
  })
  const res = await mgr.ensureBackend()
  assert.equal(res, null)
  assert.equal(mgr.hasBackend(), false)
  assert.equal(logger.warnings.length, 1)
  assert.ok(logger.warnings[0].includes('cannot find module'))
  assert.throws(() => mgr.acquireSync('S', 'D:\\x'))
  mgr.dispose()
})
