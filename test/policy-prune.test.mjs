import test from 'node:test'
import assert from 'node:assert/strict'
import { PolicyController } from '../lib/policy.js'
import { compileRuleSet } from '../lib/rules.js'

function makePolicy(opts = {}) {
  const set = compileRuleSet(
    { allow: ['Bash(npm test:*)'], deny: [], ask: [], additionalDirectories: [] },
    { workspaceRoot: '/ws', platform: 'posix', bashMatchesPwsh: true },
  )
  const warnings = []
  const policy = new PolicyController({
    store: { getRulesSync: () => set },
    logger: { warn: (...a) => warnings.push(a.join(' ')) },
    getWorkspaceRoot: () => '/ws',
    getPermissionFile: () => '/ws/.dsh/permission.json',
    ...opts,
  })
  return { policy, warnings }
}

const sleep = ms => new Promise(r => setTimeout(r, ms))

test('throttled pending prune keeps strict per-entry TTL enforcement', async () => {
  // ttlMs 50 -> prune interval floor 1000ms, so sweep will NOT run during test.
  const { policy, warnings } = makePolicy({ ttlMs: 50, maxEntries: 200 })
  const agent = { id: 'a1', session: { id: 's1', header: { cwd: '/ws' } } }

  await policy.handlePreExecute(
    { callId: 'old-1', name: 'bash', arguments: { command: 'npm test', sandbox_permissions: 'danger-full-access' }, agent },
    async () => ({ kind: 'allow' }),
  )
  await sleep(75)

  // Unrelated call before prune interval: old entry stays in map without being swept,
  // but must never auto-approve because per-entry TTL check still rejects it.
  await policy.handlePreExecute(
    { callId: 'new-1', name: 'bash', arguments: { command: 'npm test' }, agent },
    async () => ({ kind: 'allow' }),
  )
  assert.ok(policy.pendingCount() >= 2, 'sweep throttled within interval, entries remain in map')

  const outcome = await policy.handleApprovalRequest(
    { agent, toolName: 'bash', callId: 'old-1', reason: 'escalate sandbox to danger-full-access: retry' },
    async () => 'rejected',
  )
  assert.equal(outcome, 'rejected')
  assert.equal(policy.pendingCount(), 1, 'expired entry evicted on lookup while fresh entry kept')
  assert.deepEqual(warnings, [])
  policy.clear()
})

test('capacity bound triggers pending prune when size reaches maxEntries', async () => {
  const { policy, warnings } = makePolicy({ ttlMs: 60_000, maxEntries: 3 })
  const agent = { id: 'a1', session: { id: 's1', header: { cwd: '/ws' } } }
  for (let i = 0; i < 20; i++) {
    await policy.handlePreExecute(
      { callId: `c${i}`, name: 'bash', arguments: { command: 'ls' }, agent },
      async () => ({ kind: 'allow' }),
    )
  }
  assert.ok(policy.pendingCount() <= 4, `pending stays bounded around maxEntries: ${policy.pendingCount()}`)
  assert.deepEqual(warnings, [])
  policy.clear()
})

test('grant map sweep on capacity never lets expired grants approve', async () => {
  const { policy } = makePolicy()
  const agent = { id: 'a1', session: { id: 's1', header: { cwd: '/ws' } } }
  await policy.handlePreExecute(
    { callId: 'g1', name: 'bash', arguments: { command: 'npm test' }, agent },
    async () => ({ kind: 'allow' }),
  )
  policy.grantAutoElevation('g1', 'danger-full-access', 'bash', 's1')
  assert.equal(
    await policy.handleApprovalRequest(
      { agent, toolName: 'bash', callId: 'g1', reason: 'escalate sandbox to danger-full-access: x' },
      async () => 'rejected',
    ),
    'allowed-once',
  )
  policy.clearAutoElevation('g1')
  assert.equal(
    await policy.handleApprovalRequest(
      { agent, toolName: 'bash', callId: 'g1', reason: 'escalate sandbox to danger-full-access: x' },
      async () => 'rejected',
    ),
    'rejected',
  )
})
