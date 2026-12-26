import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { AllowedElevator, toCanonicalForeground } from '../lib/elevate.js'
import { PolicyController } from '../lib/policy.js'
import { PermissionStore } from '../lib/store.js'
import { resolveOptions } from '../lib/config.js'
import { createPermissionCommand } from '../lib/command.js'

function makeHarness(t, cfg = {}) {
  const {
    permissionJson = { permissions: { allow: ['Bash(node build:*)'] } },
    options: optOverrides = {},
    standingMode = 'workspace-write',
    approvalPolicy = 'ask',
    hasApprovalRequest = true,
    jobs: customJobs,
  } = cfg
  const shellSandboxMode = 'shellSandboxMode' in cfg ? cfg.shellSandboxMode : 'workspace-write'

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-elev-'))
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }))
  const ws = path.join(tmp, 'ws')
  fs.mkdirSync(ws, { recursive: true })
  if (permissionJson !== undefined) {
    fs.mkdirSync(path.join(ws, '.dsh'), { recursive: true })
    fs.writeFileSync(
      path.join(ws, '.dsh', 'permission.json'),
      typeof permissionJson === 'string' ? permissionJson : JSON.stringify(permissionJson),
    )
  }

  const logger = { warnings: [], warn(...a) { this.warnings.push(a.join(' ')) } }
  const store = new PermissionStore({
    bashMatchesPwsh: true, watchIntervalMs: 5000, fileMaxBytes: 262144, logger,
  })
  t.after(() => store.dispose())
  const options = resolveOptions({ windowsAclGrants: false, ...optOverrides })
  const policy = new PolicyController({
    store,
    logger,
    getWorkspaceRoot: () => ws,
    getPermissionFile: r => path.join(r, '.dsh', 'permission.json'),
  })
  t.after(() => policy.clear())

  const shellCalls = []
  const shell = {
    sandboxMode: shellSandboxMode,
    resolve(req) { return { ...req, workdir: req.workdir ?? ws, timeoutMs: req.timeoutMs ?? 60000 } },
    async execute(spec) {
      shellCalls.push(spec)
      return {
        status: 'completed', exitCode: 0, signal: null, done: Promise.resolve(),
        observed: { stdout: { readFrom: () => ({ text: '', nextOffset: 0, lossy: false }) }, stderr: { readFrom: () => ({ text: '', nextOffset: 0, lossy: false }) } },
        kill() { return false },
        async result() {
          return {
            exitCode: 0, signal: null, timedOut: false, aborted: false, timeoutMs: spec.timeoutMs ?? 60000,
            stdout: { text: 'shell-jobs-out', truncated: false }, stderr: { text: '', truncated: false },
            sandbox: { mode: spec.sandboxPolicy?.mode ?? 'workspace-write', denied: false },
          }
        },
      }
    },
  }

  // Controllable jobs mock for direct shell+jobs lifecycle cases
  const defaultJobs = makeFakeJobs()
  const jobs = customJobs === undefined ? defaultJobs : customJobs

  const approval = {
    overrideOf: () => approvalPolicy,
    config: { policy: approvalPolicy },
    ...(hasApprovalRequest ? { request: async () => 'rejected' } : {}),
  }
  const rootTools = { guard: () => () => {}, get: () => ({ name: 'pwsh' }) }

  const elevator = new AllowedElevator({
    options,
    logger,
    store,
    policy,
    getTools: () => rootTools,
    getShell: () => shell,
    getJobs: () => jobs,
    getApproval: () => approval,
    getSandboxPolicy: () => ({ resolve: () => ({ mode: standingMode, workspaceRoot: ws }), registerWritableRoot: () => () => {} }),
    getWorkingDirectory: () => ({ get: () => ws, ensure: async () => ws }),
    getShellEnv: () => ({ collect: () => ({ DSH_TEST: '1' }) }),
    getWorkspaceRoot: () => ws,
    getPermissionFile: r => path.join(r, '.dsh', 'permission.json'),
  })
  t.after(() => elevator.dispose())

  const hookMap = new Map()
  const ctx = {
    on(event, fn) {
      if (!hookMap.has(event)) hookMap.set(event, [])
      hookMap.get(event).push(fn)
      return () => hookMap.set(event, (hookMap.get(event) ?? []).filter(x => x !== fn))
    },
  }
  const agent = { id: 'session-test-1', session: { id: 'session-test-1', header: { cwd: ws } } }

  async function invoke(toolName, args, opts = {}) {
    const callId = opts.callId ?? `call-${Math.random().toString(36).slice(2)}`
    const exec = {
      callId,
      rootCallId: callId,
      name: toolName,
      arguments: args,
      agent: opts.noAgent ? undefined : (opts.agent ?? agent),
      signal: opts.signal ?? new AbortController().signal,
      ...(opts.host !== undefined ? { host: opts.host } : {}),
      definition: { execute: opts.nativeExecute ?? (async () => ({ kind: 'foreground', via: 'native-default' })) },
    }
    if (opts.skipPreExecute !== true) {
      await policy.handlePreExecute(exec, async () => ({ kind: 'allow' }))
    }
    const listener = hookMap.get('tools/execute')?.[0]
    assert.ok(listener, 'tools/execute listener must be attached')
    let nextCalled = false
    const next = async () => {
      nextCalled = true
      return { isError: false, content: [{ type: 'text', text: 'native-next' }] }
    }
    const out = await listener(exec, next)
    return { out, nextCalled, exec, callId }
  }

  elevator.attach(ctx)
  return {
    elevator, policy, store, shellCalls, ctx, hookMap, agent, ws, logger,
    jobs: defaultJobs, invoke,
  }
}

function makeFakeJobs(behavior = {}) {
  const started = []
  const removed = []
  const killed = []
  const states = new Map()
  let seq = 0
  return {
    started, removed, killed,
    behavior,
    start(spec) {
      const id = `pwsh-fake${++seq}`
      started.push({ id, spec })
      const h = spec.run()
      states.set(id, h)
      return id
    },
    async wait(id, _timeoutMs, _caller, signal) {
      if (behavior.waitReject && signal) throw new Error('wait aborted')
      const status = behavior.status ?? 'completed'
      return { status, detail: 'exit code: 0', output: {} }
    },
    read(_id) {
      return { chunks: [{ channel: 'stdout', text: 'partial-output\n' }], lossy: false, job: { status: 'running' } }
    },
    kill(id, _caller, reason) { killed.push({ id, reason }); return 'requested' },
    remove(id) { removed.push(id) },
  }
}

function canonicalOk() {
  return {
    kind: 'foreground', cwd: 'C:/ws', exitCode: 0, signal: null, timedOut: false, aborted: false, timeoutMs: 60000,
    stdout: { text: 'native-ok', truncated: false }, stderr: { text: '', truncated: false },
  }
}

test('ask policy: allow match calls native definition.execute with sandbox_permissions, grant auto-approves via real PolicyController, cleans grant', async t => {
  const h = makeHarness(t, { approvalPolicy: 'ask' })
  let seenArgs
  let approvalOutcome
  const nativeExecute = async (elevatedArgs, exec) => {
    seenArgs = elevatedArgs
    approvalOutcome = await h.policy.handleApprovalRequest(
      {
        agent: h.agent,
        toolName: exec.name,
        callId: exec.callId,
        reason: `escalate sandbox to ${elevatedArgs.sandbox_permissions}: test`,
      },
      async () => 'rejected',
    )
    assert.equal(approvalOutcome, 'allowed-once')
    return canonicalOk()
  }

  const args = { command: 'node build --prod', description: 'b' }
  const { out, nextCalled, callId } = await h.invoke('pwsh', args, { nativeExecute })
  assert.equal(nextCalled, false, 'listener intercepts rather than delegating')
  assert.equal(out.isError, false)
  assert.deepEqual(out.value, canonicalOk())
  assert.equal(seenArgs.command, 'node build --prod')
  assert.equal(seenArgs.sandbox_permissions, 'danger-full-access')
  assert.equal(typeof seenArgs.justification, 'string')
  assert.equal(h.shellCalls.length, 0, 'native tool body is reused instead of direct shell')

  // Grant must be removed after call settles: a fresh approval with same callId cannot ride on it
  // (pending entry still exists with sandboxPermissions undefined).
  const second = await h.policy.handleApprovalRequest(
    { agent: h.agent, toolName: 'pwsh', callId, reason: 'escalate sandbox to danger-full-access: again' },
    async () => 'rejected',
  )
  assert.equal(second, 'rejected')
})

test('never policy: allow match runs elevated shell+jobs lifecycle without touching approval', async t => {
  const h = makeHarness(t, { approvalPolicy: 'never' })
  let nativeCalled = 0
  const { out, nextCalled } = await h.invoke(
    'pwsh',
    { command: 'node build', description: 'b' },
    { nativeExecute: async () => { nativeCalled++; return canonicalOk() } },
  )
  assert.equal(nextCalled, false)
  assert.equal(nativeCalled, 0)
  assert.equal(out.value.kind, 'foreground')
  assert.equal(h.jobs.started.length, 1)
  assert.equal(h.shellCalls.length, 1)
  assert.equal(h.shellCalls[0].sandboxPolicy.mode, 'danger-full-access')
  assert.equal(h.jobs.removed.length, 1, 'settled foreground job removed from visible jobs')
})

test('never policy jobs promotion, cancel/abort, and no-jobs fallback preserve lifecycle shapes', async t => {
  // Promotion on timeout
  const hProm = makeHarness(t, { approvalPolicy: 'never' })
  hProm.jobs.behavior.status = 'running'
  const rProm = await hProm.invoke('pwsh', { command: 'node build', description: 'b' })
  assert.equal(rProm.out.value.kind, 'promoted')
  assert.equal(rProm.out.value.jobId, 'pwsh-fake1')
  assert.ok(String(rProm.out.value.output).includes('partial-output'))
  assert.equal(hProm.jobs.removed.length, 0, 'promoted background job stays registered')
  assert.equal(hProm.jobs.killed.length, 0, 'promoted job is not killed at timeout')

  // Caller abort during wait -> kill + remove + AbortError
  const hAbort = makeHarness(t, { approvalPolicy: 'never' })
  hAbort.jobs.behavior.waitReject = true
  await assert.rejects(
    hAbort.invoke('pwsh', { command: 'node build', description: 'b' }),
    err => err && err.name === 'AbortError',
  )
  assert.equal(hAbort.jobs.killed.length, 1)
  assert.equal(hAbort.jobs.removed.length, 1)

  // No jobs service -> bounded foreground shell.execute with caller signal
  const hNoJobs = makeHarness(t, { approvalPolicy: 'never', jobs: null })
  const rNoJobs = await hNoJobs.invoke('pwsh', { command: 'node build', description: 'b' })
  assert.equal(rNoJobs.out.value.kind, 'foreground')
  assert.equal(hNoJobs.shellCalls.length, 1)
  assert.ok(hNoJobs.shellCalls[0].signal instanceof AbortSignal)

  // Jobs admission refused at start -> bounded foreground fallback (never partially run twice)
  const refusingJobs = makeFakeJobs()
  refusingJobs.start = () => { throw new Error('admission limit reached') }
  const hRef = makeHarness(t, { approvalPolicy: 'never', jobs: refusingJobs })
  const rRef = await hRef.invoke('pwsh', { command: 'node build', description: 'b' })
  assert.equal(rRef.out.value.kind, 'foreground')
  assert.equal(hRef.shellCalls.length, 1)
  assert.equal(hRef.shellCalls[0].onExpiry, undefined)
})

test('native pre-spawn escalation rejection falls back to direct job lifecycle, while ordinary tool errors are NOT re-run', async t => {
  const hRej = makeHarness(t, { approvalPolicy: 'ask' })
  const rRej = await hRej.invoke('pwsh', { command: 'node build', description: 'b' }, {
    nativeExecute: async () => { throw Object.assign(new Error('rejected'), { code: 'SANDBOX_ESCALATION_REJECTED' }) },
  })
  assert.equal(rRej.out.isError, false)
  assert.equal(hRej.shellCalls.length, 1, 'fell back to direct job lifecycle once')
  assert.equal(hRej.shellCalls[0].sandboxPolicy.mode, 'danger-full-access')

  const hErr = makeHarness(t, { approvalPolicy: 'ask' })
  await assert.rejects(
    hErr.invoke('pwsh', { command: 'node build', description: 'b' }, {
      nativeExecute: async () => { throw new Error('ToolArgsError: bad args') },
    }),
    /ToolArgsError: bad args/,
  )
  assert.equal(hErr.shellCalls.length, 0, 'must NOT re-run after non-escalation failure')
})

test('all fallback conditions delegate via next() and record exact fallback reason in diagnostics', async t => {
  const h = makeHarness(t, {
    permissionJson: { permissions: { allow: ['Bash(node build:*)', 'Bash(echo:*)'], ask: ['Bash(echo ask*)'] } },
  })

  const fallbackCases = [
    ['pwsh', { command: 'npm test', description: 'x' }, {}, 'not matched by allow'],
    ['pwsh', { command: 'echo ask', description: 'x' }, {}, 'not matched by allow'],
    ['pwsh', { command: 'node build 2>&1', description: 'x' }, {}, 'not matched by allow'],
    ['pwsh', { command: 'node build', sandbox_permissions: 'danger-full-access', justification: 'j', description: 'x' }, {}, 'explicit sandbox_permissions'],
    ['pwsh', { command: 'node build', run_in_background: true, description: 'x' }, {}, 'background job'],
    ['pwsh', { command: 'node build', description: 'x' }, { host: { id: 'remote-1' } }, 'remote exec host'],
  ]
  for (const [toolName, args, opts, reasonFragment] of fallbackCases) {
    const r = await h.invoke(toolName, args, opts)
    assert.equal(r.nextCalled, true, `${reasonFragment} should delegate`)
    assert.equal(r.out.content[0].text, 'native-next')
    const diag = h.elevator.getDiagnostics()
    const entry = diag.agents.find(a => a.sessionId === h.agent.session.id)
    assert.ok(entry.lastReason.includes(reasonFragment), `lastReason "${entry.lastReason}" should contain "${reasonFragment}"`)
  }
  assert.equal(h.shellCalls.length, 0)
  assert.equal(h.jobs.started.length, 0)

  // Non-wider target mode delegates
  const hW = makeHarness(t, { standingMode: 'workspace-write', options: { allowTargetMode: 'workspace-write' } })
  assert.equal((await hW.invoke('pwsh', { command: 'node build' })).nextCalled, true)

  // Non-confining shell delegates
  const hNc = makeHarness(t, { shellSandboxMode: undefined })
  assert.equal((await hNc.invoke('pwsh', { command: 'node build' })).nextCalled, true)

  // Config disabled: attach listener still present but delegates, diagnostics enabled=false
  const hOff = makeHarness(t, { options: { elevateAllowedCommands: false } })
  assert.equal((await hOff.invoke('pwsh', { command: 'node build' })).nextCalled, true)
  assert.equal(hOff.elevator.getDiagnostics().enabled, false)

  // Non-shell tool delegates without touching diagnostics
  assert.equal((await h.invoke('read', { file_path: 'a' })).nextCalled, true)
})

test('attach failure is recorded in hookError and surfaced in /workspace-permission status text', async t => {
  const h = makeHarness(t, {})
  h.elevator.dispose()

  // Create a fresh elevator with failing ctx.on
  const failing = new AllowedElevator({
    options: h.elevator.getDiagnostics().enabled ? resolveOptions({ windowsAclGrants: false }) : resolveOptions({}),
    logger: h.logger,
    store: h.store,
    policy: h.policy,
    getTools: () => undefined,
    getShell: () => undefined,
    getJobs: () => undefined,
    getApproval: () => undefined,
    getSandboxPolicy: () => undefined,
    getWorkingDirectory: () => undefined,
    getShellEnv: () => undefined,
    getWorkspaceRoot: () => h.ws,
    getPermissionFile: r => path.join(r, '.dsh', 'permission.json'),
  })
  failing.attach({ on() { throw new Error('boom hook registration failed') } })
  assert.equal(failing.getDiagnostics().hookActive, false)
  assert.ok(failing.getDiagnostics().hookError.includes('boom hook registration failed'))

  const cmd = createPermissionCommand({
    options: resolveOptions({ windowsAclGrants: false }),
    logger: h.logger,
    store: h.store,
    grants: {
      resolveWorkspaceRoot: () => h.ws,
      permissionFileForRoot: (r) => path.join(r, '.dsh', 'permission.json'),
      getSessionState: () => ({ report: [] }),
      syncForAgent: async () => {},
    },
    getSandboxPolicy: () => ({ resolve: () => ({ mode: 'workspace-write', workspaceRoot: h.ws }), registerWritableRoot: () => () => {} }),
    getApproval: () => ({ overrideOf: () => 'ask' }),
    getWorkingDirectory: () => ({ get: () => h.ws }),
    getElevationDiagnostics: () => failing.getDiagnostics([{ id: 'a1', session: h.agent.session }]),
  })
  const res = await cmd.handler({ agent: { id: 'a1', session: h.agent.session }, rawInput: '/workspace-permission status' })
  assert.equal(res.kind, 'success')
  assert.ok(res.text.includes('拦截挂载：失败（未生效） — 原因：boom hook registration failed'), res.text)
  failing.dispose()
})

test('diagnostics track elevated count, last error and live bash/pwsh visibility', async t => {
  const h = makeHarness(t, { approvalPolicy: 'never' })
  await h.invoke('pwsh', { command: 'node build' })
  const diag = h.elevator.getDiagnostics([h.agent])
  assert.equal(diag.hookActive, true)
  assert.equal(diag.agents.length, 1)
  assert.equal(diag.agents[0].covered, true)
  assert.equal(diag.agents[0].pwshTool, '可见')
  assert.equal(diag.agents[0].elevatedCount, 1)
  assert.equal(diag.agents[0].lastDecision, 'elevated-shell-jobs')

  h.elevator.onAgentDisposed(h.agent.session)
  assert.equal(h.elevator.getDiagnostics([h.agent]).agents[0].elevatedCount, 0)
})

test('PolicyController grant validation rejects mismatched mode/session/tool and allows exact match', async t => {
  const h = makeHarness(t)
  const args = { command: 'node build' }
  await h.policy.handlePreExecute(
    { callId: 'c-grant', name: 'pwsh', arguments: args, agent: h.agent },
    async () => ({ kind: 'allow' }),
  )
  h.policy.grantAutoElevation('c-grant', 'danger-full-access', 'pwsh', h.agent.session.id)
  const ask = (over = {}) => h.policy.handleApprovalRequest({
    agent: h.agent, toolName: 'pwsh', callId: 'c-grant',
    reason: 'escalate sandbox to danger-full-access: x', ...over,
  }, async () => 'rejected')

  assert.equal(await ask({ toolName: 'bash' }), 'rejected')
  assert.equal(await ask({ reason: 'escalate sandbox to workspace-write: x' }), 'rejected')
  assert.equal(await ask({ agent: { session: { id: 'other-session', header: {} } } }), 'rejected')
  assert.equal(await ask(), 'allowed-once')
  // non-matching command not in allow must still be rejected even with grant
  h.policy.clear()
})

test('toCanonicalForeground mirrors canonical foreground schema keys', () => {
  const out = toCanonicalForeground({
    exitCode: 0, signal: null, timedOut: false, aborted: false, timeoutMs: 100,
    stdout: { text: 'a', truncated: true, spillPath: 'D:\\tmp\\s.log' },
    stderr: { text: 'b', truncated: false },
    sandbox: { mode: 'workspace-write', denied: false, enforcement: 'partial' },
  }, 'D:\\ws')
  assert.equal(out.kind, 'foreground')
  assert.deepEqual(out.stdout, { text: 'a', truncated: true, spillPath: 'D:\\tmp\\s.log' })
  assert.deepEqual(out.stderr, { text: 'b', truncated: false })
  assert.deepEqual(out.sandbox, { mode: 'workspace-write', denied: false, enforcement: 'partial' })
})
