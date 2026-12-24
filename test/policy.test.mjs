import test from 'node:test'
import assert from 'node:assert/strict'

import { PolicyController } from '../lib/policy.js'
import { compileRuleSet } from '../lib/rules.js'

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

function makeCompiledSet(partial = {}, bashMatchesPwsh = true) {
  return compileRuleSet(
    {
      allow: partial.allow ?? [],
      deny: partial.deny ?? [],
      ask: partial.ask ?? [],
      additionalDirectories: [],
    },
    { workspaceRoot: '/ws', platform: 'posix', bashMatchesPwsh },
  )
}

function makePolicy(setOrGetter, extra = {}) {
  const logger = extra.logger ?? createFakeLogger()
  const store = {
    getRulesSync: () => (typeof setOrGetter === 'function' ? setOrGetter() : setOrGetter),
  }
  const policy = new PolicyController({
    store,
    logger,
    getWorkspaceRoot: () => '/ws',
    getPermissionFile: ws => `${ws}/.dsh/permission.json`,
    ...(extra.ttlMs !== undefined ? { ttlMs: extra.ttlMs } : {}),
    ...(extra.maxEntries !== undefined ? { maxEntries: extra.maxEntries } : {}),
  })
  return { policy, logger }
}

function makeAgent(sessionId = 'session-1') {
  return { id: `agent-${sessionId}`, session: { id: sessionId, header: { cwd: '/ws' } } }
}

test('createGuard blocks deny matches (shell and path) and ignores allow/ask/agentless calls', () => {
  const set = makeCompiledSet({
    allow: ['Bash(ls:*)'],
    deny: ['Bash(rm -rf:*)', 'Write(secrets/**)'],
    ask: ['Bash(git push:*)'],
  })
  const { policy } = makePolicy(set)
  const guard = policy.createGuard()
  const agent = makeAgent()

  const deniedShell = guard({
    callId: 'g1',
    name: 'bash',
    arguments: { command: 'rm -rf /tmp/build' },
    agent,
  })
  assert.ok(deniedShell)
  assert.ok(deniedShell.reason.includes('Bash(rm -rf:*)'))
  assert.ok(deniedShell.reason.includes('permission.json'))

  const deniedWrite = guard({
    callId: 'g2',
    name: 'write',
    arguments: { file_path: '/ws/secrets/token.txt' },
    agent,
  })
  assert.ok(deniedWrite)
  assert.ok(deniedWrite.reason.includes('Write(secrets/**)'))

  assert.equal(
    guard({ callId: 'g3', name: 'bash', arguments: { command: 'ls -la' }, agent }),
    undefined,
  )
  // ask rules are NOT hard denials in guard.
  assert.equal(
    guard({ callId: 'g4', name: 'bash', arguments: { command: 'git push origin main' }, agent }),
    undefined,
  )
  assert.equal(
    guard({ callId: 'g5', name: 'bash', arguments: { command: 'echo hi' }, agent }),
    undefined,
  )
  assert.equal(
    guard({ callId: 'g6', name: 'bash', arguments: { command: 'rm -rf /' } }),
    undefined,
  )
})

test('handlePreExecute + handleApprovalRequest auto-approves matching escalation once', async () => {
  const set = makeCompiledSet({ allow: ['Bash(npm run build:*)'] })
  const { policy } = makePolicy(set)
  const agent = makeAgent('s-auto')
  const exec = {
    callId: 'c1',
    name: 'pwsh',
    arguments: {
      command: 'npm run build',
      sandbox_permissions: 'danger-full-access',
      justification: 'build',
    },
    agent,
  }

  const pre = await policy.handlePreExecute(exec, async () => ({ kind: 'allow' }))
  assert.deepEqual(pre, { kind: 'allow' })
  assert.equal(policy.pendingCount(), 1)

  let nextCalls = 0
  const nextSpy = async () => {
    nextCalls++
    return 'unavailable'
  }
  const outcome = await policy.handleApprovalRequest(
    {
      agent: exec.agent,
      toolName: 'pwsh',
      callId: 'c1',
      reason: 'escalate sandbox to danger-full-access: build',
    },
    nextSpy,
  )
  assert.equal(outcome, 'allowed-once')
  assert.equal(nextCalls, 0)
  policy.clear()
  assert.equal(policy.pendingCount(), 0)
})

test('handleApprovalRequest falls back to next() for non-escalation or mismatched requests', async () => {
  const set = makeCompiledSet({ allow: ['Bash(npm run build:*)'] })
  const { policy } = makePolicy(set)
  const agent = makeAgent('s-mismatch')

  // 1. Non-escalation reasons (ask rule confirmation or arbitrary) call next().
  await policy.handlePreExecute(
    {
      callId: 'nc1',
      name: 'bash',
      arguments: { command: 'npm run build', sandbox_permissions: 'danger-full-access' },
      agent,
    },
    async () => ({ kind: 'allow' }),
  )
  for (const reason of [
    'Workspace permission rule requires confirmation: Bash(npm run build:*)',
    'please confirm',
    '',
    undefined,
  ]) {
    let called = 0
    const outcome = await policy.handleApprovalRequest(
      { agent, toolName: 'bash', callId: 'nc1', reason },
      async () => {
        called++
        return 'rejected'
      },
    )
    assert.equal(outcome, 'rejected')
    assert.equal(called, 1)
  }

  // 2. sandbox_permissions missing on cached tool args -> targetMode mismatch -> next().
  await policy.handlePreExecute(
    { callId: 'no-sb', name: 'bash', arguments: { command: 'npm run build' }, agent },
    async () => ({ kind: 'allow' }),
  )
  let missingSbNext = 0
  assert.equal(
    await policy.handleApprovalRequest(
      { agent, toolName: 'bash', callId: 'no-sb', reason: 'escalate sandbox to danger-full-access: build' },
      async () => {
        missingSbNext++
        return 'unavailable'
      },
    ),
    'unavailable',
  )
  assert.equal(missingSbNext, 1)

  // 3. Mismatched target mode: cached workspace-write vs reason danger-full-access.
  await policy.handlePreExecute(
    {
      callId: 'mm1',
      name: 'bash',
      arguments: { command: 'npm run build', sandbox_permissions: 'workspace-write' },
      agent,
    },
    async () => ({ kind: 'allow' }),
  )
  let mmNext = 0
  assert.equal(
    await policy.handleApprovalRequest(
      { agent, toolName: 'bash', callId: 'mm1', reason: 'escalate sandbox to danger-full-access: build' },
      async () => {
        mmNext++
        return 'unavailable'
      },
    ),
    'unavailable',
  )
  assert.equal(mmNext, 1)

  // Matching workspace-write target mode works, including ' on ' separator form.
  assert.equal(
    await policy.handleApprovalRequest(
      { agent, toolName: 'bash', callId: 'mm1', reason: 'escalate sandbox to workspace-write on /ws: build' },
      async () => 'unavailable',
    ),
    'allowed-once',
  )

  // 4. Unknown callId, different session id, different toolName, aborted signal -> next().
  await policy.handlePreExecute(
    {
      callId: 'valid-1',
      name: 'bash',
      arguments: { command: 'npm run build', sandbox_permissions: 'danger-full-access' },
      agent,
    },
    async () => ({ kind: 'allow' }),
  )
  const cases = [
    { agent, toolName: 'bash', callId: 'unknown-id' },
    { agent: makeAgent('other-session'), toolName: 'bash', callId: 'valid-1' },
    { agent, toolName: 'pwsh', callId: 'valid-1' },
    { toolName: 'bash', callId: 'valid-1' },
    { agent, toolName: 'bash' },
  ]
  for (const req of cases) {
    let called = 0
    const out = await policy.handleApprovalRequest(
      { ...req, reason: 'escalate sandbox to danger-full-access: build' },
      async () => {
        called++
        return 'unavailable'
      },
    )
    assert.equal(out, 'unavailable')
    assert.equal(called, 1)
  }

  const aborted = new AbortController()
  aborted.abort()
  let abortedCalled = 0
  assert.equal(
    await policy.handleApprovalRequest(
      {
        agent,
        toolName: 'bash',
        callId: 'valid-1',
        reason: 'escalate sandbox to danger-full-access: build',
        signal: aborted.signal,
      },
      async () => {
        abortedCalled++
        return 'cancelled'
      },
    ),
    'cancelled',
  )
  assert.equal(abortedCalled, 1)
})

test('onToolResult evicts cached call and onAgentDisposed evicts session calls', async () => {
  const set = makeCompiledSet({ allow: ['Bash(npm run build:*)'] })
  const { policy } = makePolicy(set)
  const agent = makeAgent('s-clean')

  await policy.handlePreExecute(
    {
      callId: 'c1',
      name: 'bash',
      arguments: { command: 'npm run build', sandbox_permissions: 'danger-full-access' },
      agent,
    },
    async () => ({ kind: 'allow' }),
  )
  assert.equal(policy.pendingCount(), 1)
  policy.onToolResult('c1')
  assert.equal(policy.pendingCount(), 0)
  let called = 0
  assert.equal(
    await policy.handleApprovalRequest(
      { agent, toolName: 'bash', callId: 'c1', reason: 'escalate sandbox to danger-full-access: build' },
      async () => {
        called++
        return 'unavailable'
      },
    ),
    'unavailable',
  )
  assert.equal(called, 1)

  // onAgentDisposed clears all pending entries for that session.
  for (const id of ['d1', 'd2']) {
    await policy.handlePreExecute(
      {
        callId: id,
        name: 'bash',
        arguments: { command: 'npm run build', sandbox_permissions: 'danger-full-access' },
        agent,
      },
      async () => ({ kind: 'allow' }),
    )
  }
  assert.equal(policy.pendingCount(), 2)
  policy.onAgentDisposed(agent.session)
  assert.equal(policy.pendingCount(), 0)
})

test('handleApprovalRequest expires pending entries after ttlMs', async t => {
  const set = makeCompiledSet({ allow: ['Bash(npm run build:*)'] })
  const { policy } = makePolicy(set, { ttlMs: 50 })
  const agent = makeAgent('s-ttl')

  let now = 1_000_000
  t.mock.method(Date, 'now', () => now)

  await policy.handlePreExecute(
    {
      callId: 'ttl-1',
      name: 'bash',
      arguments: { command: 'npm run build', sandbox_permissions: 'danger-full-access' },
      agent,
    },
    async () => ({ kind: 'allow' }),
  )

  // Still within TTL (40ms <= 50ms): auto-approved.
  now += 40
  assert.equal(
    await policy.handleApprovalRequest(
      { agent, toolName: 'bash', callId: 'ttl-1', reason: 'escalate sandbox to danger-full-access: build' },
      async () => 'unavailable',
    ),
    'allowed-once',
  )

  // Advance beyond TTL (>50ms): expired, next() called and entry removed.
  now += 20
  let called = 0
  assert.equal(
    await policy.handleApprovalRequest(
      { agent, toolName: 'bash', callId: 'ttl-1', reason: 'escalate sandbox to danger-full-access: build' },
      async () => {
        called++
        return 'unavailable'
      },
    ),
    'unavailable',
  )
  assert.equal(called, 1)
  assert.equal(policy.pendingCount(), 0)
})

test('ask and deny rules in handlePreExecute respect downstream decisions and never auto-approve ask', async () => {
  const set = makeCompiledSet({
    ask: ['Bash(git push:*)'],
    deny: ['Bash(rm:*)'],
  })
  const { policy } = makePolicy(set)
  const agent = makeAgent('s-ask')

  const askExec = {
    callId: 'ask-1',
    name: 'bash',
    arguments: { command: 'git push origin main', sandbox_permissions: 'danger-full-access' },
    agent,
  }
  const askRes = await policy.handlePreExecute(askExec, async () => ({ kind: 'allow' }))
  assert.equal(askRes.kind, 'ask')
  assert.ok(askRes.reason.includes('Bash(git push:*)'))
  assert.ok(askRes.displayReason.en.includes('Bash(git push:*)'))
  assert.ok(askRes.displayReason.zh.includes('Bash(git push:*)'))

  // Downstream deny/cancel must be preserved untouched.
  const downstreamDeny = { kind: 'deny', reason: 'other-plugin' }
  assert.equal(await policy.handlePreExecute(askExec, async () => downstreamDeny), downstreamDeny)
  const downstreamCancel = { kind: 'cancel' }
  assert.equal(await policy.handlePreExecute(askExec, async () => downstreamCancel), downstreamCancel)

  // Deny rule turns downstream allow into deny, and keeps downstream deny untouched.
  const denyRes = await policy.handlePreExecute(
    { callId: 'deny-1', name: 'bash', arguments: { command: 'rm -f /tmp/a' }, agent },
    async () => ({ kind: 'allow' }),
  )
  assert.equal(denyRes.kind, 'deny')
  assert.ok(denyRes.reason.includes('Bash(rm:*)'))
  assert.equal(await policy.handlePreExecute(
    { callId: 'deny-1', name: 'bash', arguments: { command: 'rm -f /tmp/a' }, agent },
    async () => downstreamDeny,
  ), downstreamDeny)

  // Subsequent approval/request carrying the ask reason is NOT auto-approved.
  let nextCalls = 0
  const outcome = await policy.handleApprovalRequest(
    {
      agent,
      toolName: 'bash',
      callId: 'ask-1',
      reason: askRes.reason,
    },
    async () => {
      nextCalls++
      return 'unavailable'
    },
  )
  assert.equal(outcome, 'unavailable')
  assert.equal(nextCalls, 1)

  // exec without agent passes through downstream.
  assert.deepEqual(
    await policy.handlePreExecute(
      { callId: 'no-agent', name: 'bash', arguments: { command: 'git push' } },
      async () => ({ kind: 'allow' }),
    ),
    { kind: 'allow' },
  )
})

test('handleApprovalRequest uses live rules (revoking allow rule stops auto-approval)', async () => {
  let currentSet = makeCompiledSet({ allow: ['Bash(npm run build:*)'] })
  const { policy } = makePolicy(() => currentSet)
  const agent = makeAgent('s-live')
  const exec = {
    callId: 'live-1',
    name: 'bash',
    arguments: { command: 'npm run build', sandbox_permissions: 'danger-full-access' },
    agent,
  }
  await policy.handlePreExecute(exec, async () => ({ kind: 'allow' }))

  currentSet = makeCompiledSet({ allow: [] })
  let nextCalls = 0
  const out = await policy.handleApprovalRequest(
    { agent, toolName: 'bash', callId: 'live-1', reason: 'escalate sandbox to danger-full-access: build' },
    async () => {
      nextCalls++
      return 'rejected'
    },
  )
  assert.equal(out, 'rejected')
  assert.equal(nextCalls, 1)
})
