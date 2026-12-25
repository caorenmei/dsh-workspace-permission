import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { AllowedElevator, toCanonicalForeground } from '../lib/elevate.js'
import { PermissionStore } from '../lib/store.js'
import { resolveOptions } from '../lib/config.js'

function makeHarness(t, cfg = {}) {
  const {
    permissionJson = { permissions: { allow: ['Bash(node build:*)'] } },
    options: optOverrides = {},
    standingMode = 'workspace-write',
    originalExists = true,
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

  const shellCalls = []
  let shellResult = {
    exitCode: 0, signal: null, timedOut: false, aborted: false, timeoutMs: 60000,
    stdout: { text: 'ok-out', truncated: false },
    stderr: { text: '', truncated: false },
  }
  const shell = {
    sandboxMode: shellSandboxMode,
    resolve(req) { return { ...req, workdir: req.workdir ?? ws } },
    async execute(spec) {
      shellCalls.push(spec)
      return { async result() { return shellResult } }
    },
  }
  const sp = { resolve: () => ({ mode: standingMode, workspaceRoot: ws }), registerWritableRoot: () => () => {} }
  const wd = { get: () => ws, ensure: async () => ws }
  const shellEnv = { collect: () => ({ DSH_TEST: '1' }) }

  const globalTools = new Map()
  const delegateCalls = []
  const makeOrigTool = (name) => ({
    name,
    description: `orig ${name}`,
    parameters: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] },
    output: { schema: {}, render: (_a, v) => [{ type: 'text', text: String(v.stdout?.text ?? '') }] },
    async execute(args, exec) {
      delegateCalls.push({ name, args, exec })
      return { delegated: true, name }
    },
  })
  if (originalExists) {
    globalTools.set('bash', makeOrigTool('bash'))
    globalTools.set('pwsh', makeOrigTool('pwsh'))
  }
  const rootTools = { guard: () => () => {}, get: name => globalTools.get(name) }

  function makeAgent(id) {
    const session = { id: `sess-${id}`, header: { cwd: ws } }
    const scopedMap = new Map()
    let disposedCount = 0
    const scopedTools = {
      guard: () => () => {},
      get: name => scopedMap.get(name) ?? globalTools.get(name),
      register(tool) {
        scopedMap.set(tool.name, tool)
        return () => {
          if (scopedMap.get(tool.name) === tool) scopedMap.delete(tool.name)
          disposedCount++
        }
      },
    }
    const agentCtx = {
      logger: { warn() {} },
      on() {},
      effect(fn) { return fn() },
      inject() {},
      get(service) { return service === 'tools' ? scopedTools : undefined },
    }
    const agent = { id, session, ctx: agentCtx }
    return { agent, session, scopedMap, disposedCount: () => disposedCount }
  }

  const elevator = new AllowedElevator({
    options,
    logger,
    store,
    getRootTools: () => rootTools,
    getShell: () => shell,
    getSandboxPolicy: () => sp,
    getWorkingDirectory: () => wd,
    getShellEnv: () => shellEnv,
    getWorkspaceRoot: () => ws,
    getPermissionFile: r => path.join(r, '.dsh', 'permission.json'),
  })
  t.after(() => elevator.dispose())

  return {
    elevator, store, options, shellCalls, delegateCalls, globalTools, rootTools,
    setShellResult(r) { shellResult = r },
    makeAgent, makeOrigTool, ws,
  }
}

function execFor(toolName, args, agent) {
  return { callId: 'call-' + Math.random(), name: toolName, arguments: args, agent, signal: new AbortController().signal }
}

test('allow-matching foreground command elevates child process on first call via shell with allowTargetMode', async t => {
  const h = makeHarness(t)
  const a = h.makeAgent('a1')
  h.elevator.syncAgent(a.agent)
  const wrapper = a.scopedMap.get('pwsh')
  assert.ok(wrapper)
  assert.equal(wrapper.parameters.required[0], 'command') // schema preserved

  const args = { command: 'node build --prod', description: 'build' }
  const res = await wrapper.execute(args, execFor('pwsh', args, a.agent))
  assert.equal(h.delegateCalls.length, 0, 'original tool must not run when elevated directly')
  assert.equal(h.shellCalls.length, 1)
  const spec = h.shellCalls[0]
  assert.equal(spec.command, 'node build --prod')
  assert.equal(spec.sandboxPolicy.mode, 'danger-full-access')
  assert.deepEqual(spec.dshEnv, { DSH_TEST: '1' })
  assert.equal(res.kind, 'foreground')
  assert.equal(res.cwd, h.ws)
  assert.equal(res.stdout.text, 'ok-out')
  assert.equal(res.stderr.truncated, false)
})

test('bash allow rule also elevates bash wrapper, and clean compound segments both matching allow work', async t => {
  const h = makeHarness(t, { permissionJson: { permissions: { allow: ['Bash(echo:*)', 'Bash(ls:*)'] } } })
  const a = h.makeAgent('a1')
  h.elevator.syncAgent(a.agent)
  const wrapper = a.scopedMap.get('bash')
  const args = { command: 'echo hi && ls -la', description: 'two' }
  const res = await wrapper.execute(args, execFor('bash', args, a.agent))
  assert.equal(h.shellCalls.length, 1)
  assert.equal(res.kind, 'foreground')
  assert.equal(h.delegateCalls.length, 0)
})

test('non-matching, deny/ask veto, explicit sandbox_permissions, background, remote host, non-confining shell all delegate unchanged', async t => {
  const h = makeHarness(t, {
    permissionJson: { permissions: { allow: ['Bash(node build:*)', 'Bash(echo:*)'], ask: ['Bash(echo ask*)'] } },
  })
  const a = h.makeAgent('a1')
  h.elevator.syncAgent(a.agent)
  const wrapper = a.scopedMap.get('pwsh')

  const cases = [
    { command: 'npm test', description: 'other' }, // no allow match
    { command: 'echo ask-me', description: 'ask' }, // ask veto
    { command: 'node build 2>&1', description: 'redir' }, // redirect disqualifies auto allow
    { command: 'node build', sandbox_permissions: 'danger-full-access', justification: 'explicit', description: 'explicit' },
    { command: 'node build', run_in_background: true, description: 'bg' },
  ]
  for (const args of cases) {
    const res = await wrapper.execute(args, execFor('pwsh', args, a.agent))
    assert.equal(res.delegated, true, JSON.stringify(args))
  }
  const remoteExec = execFor('pwsh', { command: 'node build', description: 'r' }, a.agent)
  const resRemote = await wrapper.execute({ command: 'node build', description: 'r' }, { ...remoteExec, host: { id: 'remote-1' } })
  assert.equal(resRemote.delegated, true)
  assert.equal(h.shellCalls.length, 0, 'none of the delegated cases should call shell directly')
  assert.equal(h.delegateCalls.length, cases.length + 1)

  // Configuration and environment-level opt-outs.
  const hOff = makeHarness(t, { options: { elevateAllowedCommands: false } })
  const aOff = hOff.makeAgent('a1')
  hOff.elevator.syncAgent(aOff.agent)
  assert.equal(aOff.scopedMap.has('pwsh'), false, 'no wrapper installed when feature disabled')

  const hNoConfine = makeHarness(t, { shellSandboxMode: undefined })
  const aNc = hNoConfine.makeAgent('a1')
  hNoConfine.elevator.syncAgent(aNc.agent)
  const wNc = aNc.scopedMap.get('pwsh')
  const rNc = await wNc.execute({ command: 'node build', description: 'x' }, execFor('pwsh', { command: 'node build' }, aNc.agent))
  assert.equal(rNc.delegated, true)
  assert.equal(hNoConfine.shellCalls.length, 0)

  const hFull = makeHarness(t, { standingMode: 'danger-full-access' })
  const aF = hFull.makeAgent('a1')
  hFull.elevator.syncAgent(aF.agent)
  const rF = await aF.scopedMap.get('pwsh').execute(
    { command: 'node build', description: 'x' },
    execFor('pwsh', { command: 'node build' }, aF.agent),
  )
  assert.equal(rF.delegated, true)
})

test('allowTargetMode workspace-write only applies to strictly wider standing mode (read-only yes, workspace-write delegates)', async t => {
  const hRo = makeHarness(t, { standingMode: 'read-only', options: { allowTargetMode: 'workspace-write' } })
  const a1 = hRo.makeAgent('a1')
  hRo.elevator.syncAgent(a1.agent)
  await a1.scopedMap.get('pwsh').execute(
    { command: 'node build', description: 'x' },
    execFor('pwsh', { command: 'node build' }, a1.agent),
  )
  assert.equal(hRo.shellCalls.length, 1)
  assert.equal(hRo.shellCalls[0].sandboxPolicy.mode, 'workspace-write')

  const hWw = makeHarness(t, { standingMode: 'workspace-write', options: { allowTargetMode: 'workspace-write' } })
  const a2 = hWw.makeAgent('a2')
  hWw.elevator.syncAgent(a2.agent)
  const r = await a2.scopedMap.get('pwsh').execute(
    { command: 'node build', description: 'x' },
    execFor('pwsh', { command: 'node build' }, a2.agent),
  )
  assert.equal(r.delegated, true)
  assert.equal(hWw.shellCalls.length, 0)
})

test('original tool looked up dynamically from root (no self-recursion, handles tool replacement, tools/change cleanup)', async t => {
  const h = makeHarness(t)
  const a1 = h.makeAgent('a1')
  h.elevator.syncAgent(a1.agent)
  const w1 = a1.scopedMap.get('pwsh')
  // Simulate scoped lookup returning wrapper for pwsh: wrapper still calls root original, not itself.
  assert.notEqual(w1, h.globalTools.get('pwsh'))

  // Replace global original (e.g. tool-pwsh swaps job-backed variant) -> handleToolsChange refreshes wrapper.
  const newOrig = h.makeOrigTool('pwsh')
  h.globalTools.set('pwsh', newOrig)
  h.elevator.handleToolsChange()
  const w2 = a1.scopedMap.get('pwsh')
  assert.notEqual(w1, w2, 'wrapper refreshed when original definition changes')
  assert.equal(w2.description, newOrig.description)

  // Remove global original -> wrapper removed from scoped agent so we never invent tools.
  h.globalTools.delete('pwsh')
  h.elevator.handleToolsChange()
  assert.equal(a1.scopedMap.has('pwsh'), false)
  assert.ok(a1.disposedCount() >= 1)

  // Agent without ctx doesn't throw.
  h.elevator.syncAgent({ id: 'noctx', session: { id: 's-nc', header: {} } })
})

test('detachAgent / dispose release scoped registrations; aborted shell result throws AbortError', async t => {
  const h = makeHarness(t)
  const a = h.makeAgent('a1')
  h.elevator.syncAgent(a.agent)
  assert.equal(a.scopedMap.size, 2)
  h.elevator.detachAgent(a.agent)
  assert.equal(a.scopedMap.size, 0)

  const h2 = makeHarness(t)
  const a2 = h2.makeAgent('a2')
  h2.elevator.syncAgent(a2.agent)
  h2.setShellResult({
    exitCode: null, signal: 'SIGTERM', timedOut: false, aborted: true, timeoutMs: 60000,
    stdout: { text: '', truncated: false }, stderr: { text: '', truncated: false },
  })
  await assert.rejects(
    a2.scopedMap.get('pwsh').execute(
      { command: 'node build', description: 'x' },
      execFor('pwsh', { command: 'node build' }, a2.agent),
    ),
    err => err && err.name === 'AbortError',
  )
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
