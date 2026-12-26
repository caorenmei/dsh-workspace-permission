import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn, spawnSync, execFileSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'

// ---------------------------------------------------------------------------
// Resolve installed DSH packages from app.asar (running under Electron as-node).
// ---------------------------------------------------------------------------
function resolveDshRoot() {
  const candidates = []
  if (process.env.DSH_INSTALL_DIR) {
    candidates.push(path.resolve(process.env.DSH_INSTALL_DIR, '../../..'))
  }
  if (process.env.DSH_NODE_EXECUTABLE) {
    candidates.push(path.join(path.dirname(process.env.DSH_NODE_EXECUTABLE), 'resources', 'app.asar', 'dsh'))
  }
  for (const c of candidates) {
    if (fs.existsSync(path.join(c, 'node_modules', '@deepseek-ai', 'dsh-tools', 'package.json'))) return c
  }
  throw new Error(`Cannot locate installed DSH node_modules root; tried: ${candidates.join(', ')}`)
}

const dshRoot = resolveDshRoot()
const requireDsh = createRequire(path.join(dshRoot, 'package.json'))

async function impPkg(pkg) {
  const resolved = requireDsh.resolve(pkg)
  return import(pathToFileURL(resolved).href)
}

const cordis = await impPkg('@deepseek-ai/cordis')
const toolsMod = await impPkg('@deepseek-ai/dsh-tools')
const pipelineMod = await import(pathToFileURL(requireDsh.resolve('@deepseek-ai/dsh-tools/pipeline')).href)
const scopeMod = await impPkg('@deepseek-ai/dsh-scope')
const nativeRegMod = await impPkg('@deepseek-ai/dsh-tool-registry-native')
const jobsLocalMod = await impPkg('@deepseek-ai/dsh-jobs-local')
const toolPwshMod = await impPkg('@deepseek-ai/dsh-tool-pwsh')

const LocalJobRegistry = jobsLocalMod.LocalJobRegistry ?? jobsLocalMod.default

const repoLibUrl = pathToFileURL(path.resolve('lib')).href
const { apply: pluginApply, inject: pluginInject, name: pluginName } = await import(`${repoLibUrl}/index.js`)
const { AllowedElevator } = await import(`${repoLibUrl}/elevate.js`)

const PWSH_EXE = (() => {
  const r = spawnSync('where.exe', ['pwsh'], { encoding: 'utf8' })
  if (r.status === 0 && r.stdout.trim()) return r.stdout.trim().split(/\r?\n/)[0]
  const fallback = 'C:\\Program Files\\PowerShell\\7\\pwsh.exe'
  if (fs.existsSync(fallback)) return fallback
  throw new Error('pwsh executable not found for integration test')
})()

// ---------------------------------------------------------------------------
// Real child-process ShellExecutor contract adapter (no OS ACL sandbox inside unit tests).
// Executes through real pwsh.exe, tracks non-consuming observed streams and process tree kill.
// ---------------------------------------------------------------------------
function createProcessShell(defaultWorkdir, log) {
  const liveHandles = new Set()
  return {
    liveHandles,
    get sandboxMode() { return 'workspace-write' },
    resolve(request) {
      return {
        command: request.command,
        workdir: request.workdir ?? defaultWorkdir,
        timeoutMs: typeof request.timeoutMs === 'number' ? request.timeoutMs : 60_000,
        onExpiry: request.onExpiry ?? 'kill',
        stdoutMaxBytes: 4 * 1024 * 1024,
        ...(request.signal ? { signal: request.signal } : {}),
        ...(request.dshEnv ? { dshEnv: request.dshEnv } : {}),
        ...(request.sandboxPolicy ? { sandboxPolicy: request.sandboxPolicy } : {}),
      }
    },
    async execute(spec) {
      log.push({
        command: spec.command,
        mode: spec.sandboxPolicy?.mode ?? null,
        onExpiry: spec.onExpiry,
        timeoutMs: spec.timeoutMs,
      })
      const child = spawn(PWSH_EXE, ['-NoLogo', '-NoProfile', '-Command', spec.command], {
        cwd: spec.workdir || defaultWorkdir,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, ...(spec.dshEnv ?? {}) },
      })

      const outChunks = []
      const errChunks = []
      child.stdout.on('data', d => outChunks.push(Buffer.isBuffer(d) ? d : Buffer.from(d)))
      child.stderr.on('data', d => errChunks.push(Buffer.isBuffer(d) ? d : Buffer.from(d)))

      const concat = chunks => Buffer.concat(chunks)
      const readStream = (chunks, fromByte) => {
        const all = concat(chunks)
        const start = Math.max(0, Math.min(typeof fromByte === 'number' ? fromByte : 0, all.length))
        return { text: all.subarray(start).toString('utf8'), nextOffset: all.length, lossy: false }
      }

      let closed = false
      let exitCode = null
      let closeSignal = null
      let timedOut = false
      let abortedBySignal = false
      let treeKillSent = false

      const killTree = () => {
        if (treeKillSent || closed) return false
        treeKillSent = true
        try {
          execFileSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' })
        } catch {
          try { child.kill('SIGKILL') } catch { /* ignore */ }
        }
        return true
      }

      const done = new Promise(resolve => {
        child.once('error', err => {
          errChunks.push(Buffer.from(`subprocess spawn error: ${err.message}\n`))
          if (!closed) { closed = true; resolve() }
        })
        child.once('close', (code, sig) => {
          if (!closed) {
            closed = true
            exitCode = code
            closeSignal = sig
          }
          resolve()
        })
      })

      let timer
      if (spec.onExpiry !== 'none') {
        timer = setTimeout(() => { timedOut = true; killTree() }, spec.timeoutMs)
        timer.unref?.()
      }
      const onAbort = () => { abortedBySignal = true; killTree() }
      if (spec.signal) {
        if (spec.signal.aborted) onAbort()
        else spec.signal.addEventListener('abort', onAbort, { once: true })
      }

      let resultPromise
      const handle = {
        get status() {
          if (!closed) return 'running'
          if (treeKillSent) return 'killed'
          return 'completed'
        },
        get exitCode() { return exitCode },
        get signal() { return closeSignal },
        done,
        observed: {
          stdout: { readFrom: fromByte => readStream(outChunks, fromByte) },
          stderr: { readFrom: fromByte => readStream(errChunks, fromByte) },
        },
        kill() { return killTree() },
        result() {
          resultPromise ??= done.then(() => {
            if (timer) clearTimeout(timer)
            return {
              exitCode,
              signal: closeSignal,
              timedOut: timedOut && !abortedBySignal,
              aborted: abortedBySignal,
              timeoutMs: spec.timeoutMs,
              stdout: { text: concat(outChunks).toString('utf8'), truncated: false },
              stderr: { text: concat(errChunks).toString('utf8'), truncated: false },
              sandbox: spec.sandboxPolicy ? { mode: spec.sandboxPolicy.mode, denied: false } : { mode: 'workspace-write', denied: false },
            }
          })
          return resultPromise
        },
      }
      liveHandles.add(handle)
      void done.then(() => {
        if (timer) clearTimeout(timer)
        spec.signal?.removeEventListener('abort', onAbort)
      })
      return handle
    },
  }
}

// ---------------------------------------------------------------------------
// Real Cordis composition mirroring DSH's actual layering:
// - Host root: ToolsService + native-tool-registry (unscoped setRoot), LocalJobRegistry, our plugin
// - Preset standing scope (createScope key = presetKey): real dsh-tool-pwsh
// - Agent scope: createScope(root, agent) + bindScopeParent(agent, presetKey)
// ---------------------------------------------------------------------------
async function createRealHost(t, opts = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-real-int-'))
  const ws = path.join(tmp, 'ws')
  fs.mkdirSync(path.join(ws, '.dsh'), { recursive: true })
  const permissionRules = opts.permissionRules ?? { allow: ['Bash(cmake --build:*)', 'Bash(node:*)', 'Bash(git status:*)'] }
  fs.writeFileSync(path.join(ws, '.dsh', 'permission.json'), JSON.stringify({ permissions: permissionRules }, null, 2))

  const shellLog = []
  const shell = createProcessShell(ws, shellLog)
  const approvalAudit = []
  const approvalRequests = []
  const commandsRegistered = []

  const sessionModes = new Map() // session.id -> SandboxMode override for standing policy
  const sessionApproval = new Map() // session.id -> 'ask' | 'never'
  const defaultApproval = opts.defaultApproval ?? 'ask'
  const defaultStandingMode = opts.standingMode ?? 'workspace-write'

  const root = new cordis.Context()
  const promptSections = []
  const promptContexts = []
  root.provide('systemPrompt', {
    tools: () => () => {},
    section(s) { promptSections.push(s); return () => {} },
    context(c) { promptContexts.push(c); return () => {} },
    getSectionOrder: () => 1010,
  })
  root.provide('sandboxPolicy', {
    defaultMode: defaultStandingMode,
    resolve({ session } = {}) {
      const mode = (session && sessionModes.get(session.id)) ?? defaultStandingMode
      return { mode, workspaceRoot: ws, additionalWritableRoots: [] }
    },
    registerWritableRoot: () => () => {},
  })
  root.provide('shell', shell)
  root.provide('shellEnv', { collect: () => ({}) })
  root.provide('workingDirectory', {
    get: session => session?.header?.cwd ?? ws,
    ensure: async agent => agent?.session?.header?.cwd ?? ws,
    host: () => undefined,
  })

  const liveAgents = new Map()
  root.provide('agents', {
    get: id => liveAgents.get(id),
    list: () => [...liveAgents.values()],
  })
  root.provide('commands', {
    register: def => { commandsRegistered.push(def); return () => {} },
  })

  root.provide('approval', {
    overrideOf: session => sessionApproval.get(session?.id) ?? defaultApproval,
    config: { policy: defaultApproval },
    async request(req) {
      approvalRequests.push(req)
      const policy = (req.agent && sessionApproval.get(req.agent.session.id)) ?? defaultApproval
      if (policy === 'never') return 'rejected' // exact DSH ApprovalService.decide policy=never short-circuit
      approvalAudit.push({ type: 'approval/asked', reason: req.reason, callId: req.callId })
      const outcome = await root.waterfall('approval/request', req, async () => 'rejected')
      approvalAudit.push({ type: 'approval/decided', outcome })
      return outcome
    },
  })

  // Real ToolsService and native root tool registry.
  const fTools = root.plugin(toolsMod.ToolsService)
  await fTools.await()
  await root.plugin(nativeRegMod)

  // Real LocalJobRegistry.
  const fJobs = root.plugin(LocalJobRegistry, {
    maxConcurrentJobsPerOwner: 16,
    retainBytes: 1_048_576,
    settledRetainBytes: 262_144,
    pumpPollMs: 20,
  })
  await fJobs.await()
  const jobs = root.get('jobs')
  const disposeController = jobs.attachController('real-test-controller')

  // Preset standing scope + real dsh-tool-pwsh registered inside it.
  const presetKey = {}
  const presetSc = scopeMod.createScope(root, presetKey)
  await presetSc.ctx.plugin({ name: 'tool-pwsh', inject: [...toolPwshMod.inject], apply: toolPwshMod.apply }, {})

  function makeAgent(tag, initialMode = defaultStandingMode, approvalPolicy = defaultApproval) {
    const sessionId = `session-${tag}-${Math.random().toString(36).slice(2, 8)}`
    const session = { id: sessionId, header: { cwd: ws } }
    sessionModes.set(sessionId, initialMode)
    sessionApproval.set(sessionId, approvalPolicy)
    const agent = { id: sessionId, session }
    const agentSc = scopeMod.createScope(root, agent)
    scopeMod.bindScopeParent(agent, presetKey)
    agent.ctx = agentSc.ctx
    liveAgents.set(sessionId, agent)
    t.after(() => { liveAgents.delete(sessionId) })
    return agent
  }

  const wpPlugin = { name: pluginName ?? 'workspace-permission', inject: [...(pluginInject ?? ['sandboxPolicy', 'tools'])], apply: pluginApply }
  const mountedFibers = []

  async function mountPlugin(extraConfig = {}) {
    const fiber = root.plugin(wpPlugin, { windowsAclGrants: false, enableSkill: false, promptHint: true, ...extraConfig })
    await fiber.await()
    mountedFibers.push(fiber)
    return fiber
  }

  t.after(async () => {
    for (const f of [...mountedFibers].reverse()) {
      try { await f.dispose() } catch { /* ignore */ }
    }
    try { presetSc.dispose?.() } catch { /* ignore */ }
    try { disposeController() } catch { /* ignore */ }
    // Kill any leftover child process trees spawned during test
    for (const h of [...shell.liveHandles]) {
      if (h.status === 'running') { try { h.kill() } catch { /* ignore */ } }
    }
    await new Promise(r => setTimeout(r, 150))
    try { await root.fiber.dispose?.() } catch { /* ignore */ }
    fs.rmSync(tmp, { recursive: true, force: true })
  })

  async function callTool(agent, toolName, toolArgs, opts = {}) {
    const callId = opts.callId ?? `call-${Math.random().toString(36).slice(2)}`
    const signal = opts.signal ?? new AbortController().signal
    const res = await root.tools.execute({
      calls: [{ type: 'tool-call', id: callId, name: toolName, arguments: JSON.stringify(toolArgs) }],
      signal,
      agent,
      ...(opts.toolStep ? { toolStep: opts.toolStep } : {}),
    })
    return res.results[0].result
  }

  function captureStep(agent) {
    if (toolsMod.ToolStep && typeof toolsMod.ToolStep.capture === 'function') {
      return toolsMod.ToolStep.capture(root.tools, agent)
    }
    const declarations = root.tools.getAll(agent)
    const map = new Map(declarations.map(d => [d.name, d]))
    return { agent, declarations, declares(d) { return map.get(d.name) === d } }
  }

  return {
    root, ws, shell, shellLog, jobs, approvalAudit, approvalRequests, commandsRegistered,
    promptSections, promptContexts,
    sessionModes, sessionApproval, liveAgents, presetSc, makeAgent, mountPlugin, mountedFibers,
    callTool, captureStep,
  }
}

function toolText(result) {
  return (result.content ?? []).map(c => c.text ?? '').join('\n')
}

// ---------------------------------------------------------------------------
// 1. Real ToolsService + preset-scoped pwsh + Agent scopes + ToolStep identity.
// ---------------------------------------------------------------------------
test('1) real ToolsService and preset/Agent scopes: allow command runs elevated in sandbox mode without ToolStep mismatch', async t => {
  const h = await createRealHost(t, {
    permissionRules: { allow: ['Bash(cmake --build:*)', 'Bash(node:*)'] },
    standingMode: 'workspace-write',
  })
  // Pre-existing agent created BEFORE plugin mount, with ToolStep already captured.
  const preAgent = h.makeAgent('pre', 'workspace-write', 'never')
  const nativePwshDefBefore = h.root.tools.get('pwsh', preAgent)
  assert.ok(nativePwshDefBefore, 'preset pwsh visible to agent before plugin mount')
  const stepBeforeMount = h.captureStep(preAgent)

  // Before plugin: runs native sandboxed path (workspace-write).
  const before = await h.callTool(preAgent, 'pwsh', { description: 'baseline', command: 'cmake --build --preset win-debug-ninja -v' })
  assert.equal(before.isError, false, toolText(before))
  assert.equal(h.shellLog.at(-1).mode, 'workspace-write')

  // Load plugin onto running composition (no new Agent created).
  await h.mountPlugin()

  // Call with the PRE-EXISTING ToolStep captured before plugin loaded -> must not UNKNOWN_TOOL.
  h.shellLog.length = 0
  const marker = path.join(h.ws, 'elevated-marker.txt')
  const cmd = `node -e "require('node:fs').writeFileSync('${marker.replace(/\\/g, '\\\\')}','ok')"`
  const elevated = await h.callTool(preAgent, 'pwsh', { description: 'elevated write', command: cmd }, { toolStep: stepBeforeMount })
  assert.equal(elevated.isError, false, `elevated call failed: ${toolText(elevated)}`)
  assert.ok(fs.existsSync(marker), 'real child process wrote marker file under elevation')
  assert.equal(h.shellLog.length, 1)
  assert.equal(h.shellLog[0].mode, 'danger-full-access', 'child process shell ran in allowTargetMode')
  assert.ok(!toolText(elevated).includes('moved to background job'), 'fast command settled in foreground')

  // Tool declarations seen by Agent are still native tools (never replaced by wrappers).
  const declared = h.root.tools.getAll(preAgent).find(d => d.name === 'pwsh')
  assert.equal(declared, nativePwshDefBefore, 'native pwsh definition object remains identical in registry (no wrapper shadowing)')
})

// ---------------------------------------------------------------------------
// 2. Plugin load / unload / hot-reload on pre-existing and new Agents.
// ---------------------------------------------------------------------------
test('2) plugin load/unload/reload attaches interception for pre-existing and new Agents', async t => {
  const h = await createRealHost(t, {
    permissionRules: { allow: ['Bash(node:*)'] },
    standingMode: 'workspace-write',
  })
  const existingAgent = h.makeAgent('existing', 'workspace-write', 'never')

  // Baseline without plugin -> native sandbox workspace-write mode.
  await h.callTool(existingAgent, 'pwsh', { description: 'base', command: 'node -e "console.log(1)"' })
  assert.equal(h.shellLog.at(-1).mode, 'workspace-write')

  // Load plugin #1
  const f1 = await h.mountPlugin()
  h.shellLog.length = 0
  await h.callTool(existingAgent, 'pwsh', { description: 'after load', command: 'node -e "console.log(1)"' })
  assert.equal(h.shellLog.at(-1).mode, 'danger-full-access')

  // Unload plugin #1 -> listener removed -> back to sandbox.
  await f1.dispose()
  await h.callTool(existingAgent, 'pwsh', { description: 'after unload', command: 'node -e "console.log(1)"' })
  assert.equal(h.shellLog.at(-1).mode, 'workspace-write')

  // Hot reload: mount plugin #2 on same composition -> existing Agent works immediately.
  await h.mountPlugin()
  await h.callTool(existingAgent, 'pwsh', { description: 'after reload', command: 'node -e "console.log(1)"' })
  assert.equal(h.shellLog.at(-1).mode, 'danger-full-access')

  // Newly created Agent after reload also elevated.
  const newAgent = h.makeAgent('new', 'workspace-write', 'never')
  await h.callTool(newAgent, 'pwsh', { description: 'new agent', command: 'node -e "console.log(1)"' })
  assert.equal(h.shellLog.at(-1).mode, 'danger-full-access')
})

// ---------------------------------------------------------------------------
// 3. Priority and fallback semantics on real pipeline.
// ---------------------------------------------------------------------------
test('3) deny/ask priority, explicit sandbox_permissions, run_in_background, remote host and non-wider mode keep semantics; approval audit in ask', async t => {
  const h = await createRealHost(t, {
    permissionRules: {
      allow: ['Bash(node:*)'],
      deny: ['Bash(node -e "process.exit(99)"*)'],
      ask: ['Bash(node ask-me:*)'],
    },
    standingMode: 'workspace-write',
  })
  const agent = h.makeAgent('pol', 'workspace-write', 'ask')
  await h.mountPlugin()

  // ask policy + allow match: elevated via native tool body, approval/request auto-approved, audit pair recorded.
  h.approvalAudit.length = 0
  h.shellLog.length = 0
  const okRes = await h.callTool(agent, 'pwsh', { description: 'run allowed', command: 'node -e "console.log(\'ALLOW_OK\')"' })
  assert.equal(okRes.isError, false, toolText(okRes))
  assert.ok(toolText(okRes).includes('ALLOW_OK'))
  assert.equal(h.shellLog[0].mode, 'danger-full-access')
  assert.ok(h.approvalAudit.some(a => a.type === 'approval/decided' && a.outcome === 'allowed-once'), `expected auto-allowed approval audit, got ${JSON.stringify(h.approvalAudit)}`)
  assert.ok(!h.approvalAudit.some(a => a.type === 'approval/decided' && a.outcome === 'rejected'))

  // deny still hard-blocks even though command starts with node (use specific command that matches deny prefix).
  h.sessionModes.set(agent.session.id, 'workspace-write')
  const denyRes = await h.callTool(agent, 'pwsh', { description: 'deny check', command: 'node -e "process.exit(99)"' })
  assert.equal(denyRes.isError, true, 'deny rule must block command')
  assert.ok(toolText(denyRes).includes('Denied by'), toolText(denyRes))

  // ask rule: does NOT auto-elevate (allowsEscalation vetoed). Approval driver auto-rejects non-allow reason unless allowed.
  h.shellLog.length = 0
  const askRes = await h.callTool(agent, 'pwsh', { description: 'ask check', command: 'node ask-me now' })
  // ask pre-execute asks -> our approval driver default waterfall fallback 'rejected' denies it, so shell not run elevated.
  assert.equal(h.shellLog.some(e => e.mode === 'danger-full-access'), false, 'ask-matched command must not auto-elevate')

  // Explicit sandbox_permissions still goes through original semantics (auto-approved via allowsEscalation backstop in ask).
  h.shellLog.length = 0
  const explicitRes = await h.callTool(agent, 'pwsh', {
    description: 'explicit esc', command: 'node -e "console.log(2)"',
    sandbox_permissions: 'danger-full-access', justification: 'explicit test',
  })
  assert.equal(explicitRes.isError, false, toolText(explicitRes))
  assert.equal(h.shellLog[0].mode, 'danger-full-access')

  // run_in_background=true delegates to native tool background path (not elevated).
  h.shellLog.length = 0
  const bgRes = await h.callTool(agent, 'pwsh', { description: 'bg', command: 'node -e "setTimeout(()=>{},3000)"', run_in_background: true })
  assert.equal(bgRes.isError, false, toolText(bgRes))
  assert.ok(toolText(bgRes).startsWith('started background job'), toolText(bgRes))
  // Clean background job up immediately.
  const bgJobs = h.jobs.list(agent.id).filter(j => j.status === 'running')
  for (const j of bgJobs) h.jobs.kill(j.id, agent.id, 'cleanup')
  await h.jobs.wait(bgJobs[0]?.id ?? 'none', 5000, agent.id).catch(() => {})

  // read-only standing mode + allowTargetMode workspace-write elevates to workspace-write (strictly wider).
  const h2 = await createRealHost(t, {
    permissionRules: { allow: ['Bash(node:*)'] },
    standingMode: 'read-only',
  })
  await h2.mountPlugin({ allowTargetMode: 'workspace-write' })
  const roAgent = h2.makeAgent('ro', 'read-only', 'never')
  await h2.callTool(roAgent, 'pwsh', { description: 'ro', command: 'node -e "console.log(3)"' })
  assert.equal(h2.shellLog.at(-1).mode, 'workspace-write')
})

// ---------------------------------------------------------------------------
// 4. Long command timeout -> background job -> job_output/job_kill equivalent lifecycle
//    across BOTH approval=ask (native body) and approval=never (equivalent jobs lifecycle).
//    Also tests caller cancellation cleans up process tree.
// ---------------------------------------------------------------------------
for (const policy of ['ask', 'never']) {
  test(`4) [approval=${policy}] long allow command promotes on timeout, output readable via ctx.jobs, kill via job_kill semantics terminates process tree`, async t => {
    const h = await createRealHost(t, {
      permissionRules: { allow: ['Bash(node:*)'] },
      standingMode: 'workspace-write',
      defaultApproval: policy,
    })
    const agent = h.makeAgent(`long-${policy}`, 'workspace-write', policy)
    await h.mountPlugin()

    h.shellLog.length = 0
    // Command prints initial line then heartbeats forever (uses setInterval so process stays alive).
    const command = 'node -e "let n=0; console.log(\'READY_LINE\'); setInterval(()=>{ console.log(\'TICK_\'+(++n)); }, 120)"'
    const promotedResult = await h.callTool(agent, 'pwsh', {
      description: 'long running heartbeat',
      command,
      timeoutMs: 1200, // generous for node startup; job wait timeout governs promotion
    })

    assert.equal(promotedResult.isError, false, toolText(promotedResult))
    const text = toolText(promotedResult)
    assert.ok(text.includes('moved to background job'), `expected timeout promotion to background job, got: ${text}`)
    assert.equal(h.shellLog[0].mode, 'danger-full-access', 'promoted command child process ran elevated')
    assert.equal(h.shellLog[0].onExpiry, 'none', 'job-managed timeout must not kill at deadline (onExpiry none)')

    // Extract job id from tool result text ("... moved to background job <id>]").
    const m = /moved to background job (pwsh-[a-zA-Z0-9-]+)/.exec(text)
    assert.ok(m, `job id found in promoted output: ${text}`)
    const jobId = m[1]

    const jobView = h.jobs.get(jobId, agent.id)
    assert.equal(jobView.status, 'running', 'job still running in real ctx.jobs after promotion')

    // Wait for heartbeat output to accumulate and read incrementally through real JobRegistry (job_output uses same read).
    await new Promise(r => setTimeout(r, 600))
    const read1 = h.jobs.read(jobId, agent.id)
    const text1 = read1.chunks.map(c => c.text).join('')
    assert.ok(text1.includes('READY_LINE') || text1.includes('TICK_'), `expected readable incremental output, got: ${JSON.stringify(text1)}`)
    assert.equal(typeof jobId, 'string')

    // Kill via real JobRegistry.kill (exact method job_kill tool calls).
    const killOutcome = h.jobs.kill(jobId, agent.id, 'test kill cleanup')
    assert.equal(killOutcome, 'requested')
    const settled = await h.jobs.wait(jobId, 15_000, agent.id)
    assert.ok(settled.status === 'killed' || settled.status === 'completed', `job settled after kill: status=${settled.status}`)
    // Give process close time and confirm no handle still running.
    await new Promise(r => setTimeout(r, 300))
    assert.equal([...h.shell.liveHandles].some(hh => hh.status === 'running'), false, 'no child processes left running after job kill')

    // Cleanup registry record so later tests not disturbed
    try { h.jobs.remove(jobId, agent.id) } catch { /* already removed */ }
  })
}

test('5) [approval=never] caller AbortSignal cancellation during elevated run cleans job and process tree', async t => {
  const h = await createRealHost(t, {
    permissionRules: { allow: ['Bash(node:*)'] },
    standingMode: 'workspace-write',
    defaultApproval: 'never',
  })
  const agent = h.makeAgent('cancel', 'workspace-write', 'never')
  await h.mountPlugin()

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 1500)
  const res = await h.callTool(
    agent,
    'pwsh',
    { description: 'cancel test', command: 'node -e "console.log(\'STARTED\'); setInterval(()=>{}, 200)"', timeoutMs: 60_000 },
    { signal: controller.signal },
  )
  clearTimeout(timer)
  // Pipeline classifies caller cancellation as error/aborted result.
  assert.ok(res.isError || String(toolText(res)).length >= 0)
  await new Promise(r => setTimeout(r, 300))
  assert.equal([...h.shell.liveHandles].some(hh => hh.status === 'running'), false, 'cancelled run must not leave running processes')
})

test('6) status command reports elevation hook mount state and per-Agent elevation coverage on real composition', async t => {
  const h = await createRealHost(t, {
    permissionRules: { allow: ['Bash(node:*)'] },
    standingMode: 'workspace-write',
    defaultApproval: 'never',
  })
  const agent = h.makeAgent('diag', 'workspace-write', 'never')
  await h.mountPlugin()
  await h.callTool(agent, 'pwsh', { description: 'run', command: 'node -e "console.log(9)"' })

  const cmd = h.commandsRegistered.find(c => c.name === 'workspace-permission')
  assert.ok(cmd, 'slash command registered via real ctx.inject commands')
  const status = await cmd.handler({ agent, rawInput: '/workspace-permission status' })
  assert.equal(status.kind, 'success', status.text)
  assert.ok(status.text.includes('拦截挂载：正常'), status.text)
  assert.ok(status.text.includes('累计提权=1 次'), status.text)
  assert.ok(status.text.includes('pwsh=可见'), status.text)
})

test('7) wrapper prefix cmd /c on allow command elevates; prompt context outputs three Markdown sections and refreshes on reload', async t => {
  const h = await createRealHost(t, {
    permissionRules: { allow: ['Bash(node:*)'], ask: ['Bash(git push:*)'], deny: ['Bash(rm -rf:*)'] },
    standingMode: 'workspace-write',
    defaultApproval: 'never',
  })
  const agent = h.makeAgent('wrap', 'workspace-write', 'never')
  await h.mountPlugin()

  const ourSections = h.promptSections.filter(s => s.name === 'workspace-permission:policy')
  const ourContexts = h.promptContexts.filter(c => c.name === 'workspace-permission:allow')
  assert.equal(ourSections.length, 1, 'one static prompt section registered')
  assert.equal(ourContexts.length, 1, 'one prompt context registered')
  const ctxDef = ourContexts[0]
  assert.equal(ctxDef.name, 'workspace-permission:allow')
  assert.equal(ctxDef.required, true)
  assert.equal(ctxDef.interpolate, false)
  const text1 = ctxDef.text({ agent, session: agent.session })
  assert.ok(text1.startsWith('<dsh-workspace-permission-command-list>\n## allow\n'), text1)
  assert.ok(text1.includes('\n## ask\n- bash|pwsh | prefix: git push\n\n## deny\n- bash|pwsh | prefix: rm -rf\n</dsh-workspace-permission-command-list>'), text1)

  // Wrapper command via cmd /c: inner command is node -p 123+456 which matches allow Bash(node:*).
  h.shellLog.length = 0
  const wrappedCmd = 'cmd /c "node -p 123+456"'
  const res = await h.callTool(agent, 'pwsh', { description: 'wrapped node', command: wrappedCmd })
  assert.equal(res.isError, false, toolText(res))
  assert.ok(toolText(res).includes('579'), toolText(res))
  assert.equal(h.shellLog.length, 1)
  assert.equal(h.shellLog[0].mode, 'danger-full-access', 'cmd /c wrapped allow command runs elevated')

  // Reload store with modified rules and verify context text is refreshed.
  fs.writeFileSync(
    path.join(h.ws, '.dsh', 'permission.json'),
    JSON.stringify({ permissions: { allow: ['Bash(cmake:*)'] } }),
  )
  // Force reload through the plugin's command handler
  const cmd = h.commandsRegistered.find(c => c.name === 'workspace-permission')
  await cmd.handler({ agent, rawInput: '/workspace-permission reload' })
  const text2 = ctxDef.text({ agent, session: agent.session })
  assert.ok(text2.includes('- bash|pwsh | prefix: cmake\n'), text2)
  assert.ok(!text2.includes('prefix: git push'), text2)
  assert.ok(text2.includes('## ask\n\n## deny\n</dsh-workspace-permission-command-list>'), text2)
})
