import path from 'node:path'
import type { Options } from './config.js'
import { isPlainObject } from './paths.js'
import { allowsEscalation, extractToolTargets } from './rules.js'
import type { PermissionStore } from './store.js'
import type {
  AgentLike,
  ApprovalPolicy,
  ApprovalServiceLike,
  ContextLike,
  LoggerLike,
  SandboxExecutionPolicyLike,
  SandboxMode,
  SandboxPolicyServiceLike,
  SessionLike,
  ToolExecutionLike,
  ToolsServiceLike,
} from './types.js'

interface ShellStreamLike {
  readonly text: string
  readonly truncated: boolean
  readonly spillPath?: string | undefined
}

export interface ShellSandboxInfoLike {
  readonly mode: string
  readonly denied: boolean
  readonly enforcement?: string | undefined
  readonly runnerFailed?: boolean | undefined
}

export interface ShellRunResultLike {
  readonly exitCode: number | null
  readonly signal: NodeJS.Signals | string | null
  readonly timedOut: boolean
  readonly aborted: boolean
  readonly timeoutMs: number
  readonly stdout: ShellStreamLike
  readonly stderr: ShellStreamLike
  readonly sandbox?: ShellSandboxInfoLike | undefined
}

interface ObservedStreamLike {
  readFrom(fromByte: number): { text: string; nextOffset: number; lossy: boolean }
}

/** Shape of ShellExecution (extends ShellProcess) returned by ctx.shell.execute. */
export interface ShellProcessHandleLike {
  status: 'running' | 'completed' | 'killed' | string
  exitCode: number | null
  signal: NodeJS.Signals | string | null
  readonly done: Promise<void>
  sandbox?: ShellSandboxInfoLike | undefined
  kill(): boolean
  readonly observed: { stdout: ObservedStreamLike; stderr: ObservedStreamLike }
  result(): Promise<ShellRunResultLike>
}

interface ShellSpecLike {
  workdir?: string
  timeoutMs?: number
  sandboxPolicy?: SandboxExecutionPolicyLike
  signal?: AbortSignal
  [key: string]: unknown
}

export interface ShellServiceLike {
  readonly sandboxMode?: SandboxMode | (() => SandboxMode | undefined) | undefined
  resolve(request: Record<string, unknown>): ShellSpecLike
  execute(spec: ShellSpecLike): Promise<ShellProcessHandleLike>
}

interface JobViewLike {
  readonly status: string
  readonly detail?: string | undefined
  readonly output?: { readonly spillPaths?: readonly string[] | undefined } | undefined
}

interface JobReadLike {
  readonly chunks: readonly { readonly channel?: string | undefined; readonly text: string }[]
  readonly lossy: boolean
  readonly job: JobViewLike
}

interface JobHooksLike {
  done: Promise<unknown>
  cancel(reason?: string): void
}

export interface JobsRegistryLike {
  start(spec: Record<string, unknown> & { run: () => JobHooksLike }): string
  wait(id: string, timeoutMs: number, caller?: string, signal?: AbortSignal): Promise<JobViewLike>
  read(id: string, caller?: string): JobReadLike
  kill(id: string, caller?: string, reason?: string): unknown
  remove(id: string, caller?: string): void
}

export interface WorkingDirectoryExecLike {
  get(session: SessionLike): string
  ensure?(agent: AgentLike, signal?: AbortSignal): Promise<string>
}

export interface ApprovalExecServiceLike extends ApprovalServiceLike {
  request?: (...args: unknown[]) => Promise<string>
  config?: { policy?: ApprovalPolicy | undefined }
}

export interface ElevationGrantPolicyLike {
  grantAutoElevation(
    callId: string,
    targetMode: 'workspace-write' | 'danger-full-access',
    toolName: string,
    sessionId: string,
  ): void
  clearAutoElevation(callId: string): void
}

export interface AllowedElevatorDeps {
  options: Options
  logger: LoggerLike
  store: PermissionStore
  policy: ElevationGrantPolicyLike
  getTools: () => ToolsServiceLike | undefined
  getShell: () => ShellServiceLike | undefined
  getJobs: () => JobsRegistryLike | undefined
  getApproval: () => ApprovalExecServiceLike | undefined
  getSandboxPolicy: () => SandboxPolicyServiceLike | undefined
  getWorkingDirectory: () => WorkingDirectoryExecLike | undefined
  getShellEnv: () => { collect(exec: ToolExecutionLike): unknown } | undefined
  getWorkspaceRoot: (session: SessionLike) => string
  getPermissionFile: (workspaceRoot: string) => string
}

interface DispatchExecLike extends ToolExecutionLike {
  readonly rootCallId?: string | undefined
  readonly definition?: { execute?: (args: Record<string, unknown>, exec: ToolExecutionLike) => unknown } | undefined
}

interface DispatchResultLike {
  isError: boolean
  content: Array<{ type: 'text'; text: string }>
  value?: unknown
  error?: { message: string }
}

type LastDecisionKind = 'elevated-native' | 'elevated-shell-jobs' | 'delegated'

interface SessionElevationStats {
  agentId: string
  sessionId: string
  elevatedCount: number
  lastDecision: LastDecisionKind
  lastReason: string
  lastTargetMode?: string | undefined
  lastTime: number
  lastError?: string | undefined
}

export interface ElevationAgentDiagnostic {
  agentId: string
  sessionId: string
  covered: boolean
  bashTool: string
  pwshTool: string
  elevatedCount: number
  lastDecision: string
  lastReason: string
  lastTargetMode?: string | undefined
  lastTime?: string | undefined
  lastError?: string | undefined
}

export interface ElevationDiagnostics {
  enabled: boolean
  targetMode: 'workspace-write' | 'danger-full-access'
  hookActive: boolean
  hookError?: string | undefined
  agents: ElevationAgentDiagnostic[]
}

function abortError(): Error {
  const error = new Error('tool call aborted')
  error.name = 'AbortError'
  return error
}

function readShellSandboxMode(shell: ShellServiceLike): SandboxMode | undefined {
  const value = shell.sandboxMode
  return typeof value === 'function' ? value.call(shell) : value
}

function isStrictlyWider(target: SandboxMode, current: SandboxMode): boolean {
  if (target === 'danger-full-access') return current === 'read-only' || current === 'workspace-write'
  if (target === 'workspace-write') return current === 'read-only'
  return false
}

function resolveWorkdir(workdir: unknown, baseCwd: string | undefined): string | undefined {
  if (typeof workdir !== 'string' || workdir === '') return baseCwd
  if (baseCwd !== undefined && !path.isAbsolute(workdir)) return path.resolve(baseCwd, workdir)
  return workdir
}

function isPreSpawnEscalationFailure(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false
  const code = (error as { code?: unknown }).code
  return code === 'SANDBOX_ESCALATION_REJECTED' || code === 'SANDBOX_ESCALATION_UNAVAILABLE'
}

/** Mirrors canonicalBashResult / canonicalPwshResult exactly (both share the foreground wire schema). */
export function toCanonicalForeground(result: ShellRunResultLike, cwd: string) {
  const stream = (s: ShellStreamLike) => ({
    text: s.text,
    truncated: s.truncated,
    ...(s.spillPath !== undefined ? { spillPath: s.spillPath } : {}),
  })
  return {
    kind: 'foreground' as const,
    cwd,
    exitCode: result.exitCode,
    signal: result.signal,
    timedOut: result.timedOut,
    aborted: result.aborted,
    timeoutMs: result.timeoutMs,
    stdout: stream(result.stdout),
    stderr: stream(result.stderr),
    ...(result.sandbox !== undefined
      ? {
          sandbox: {
            mode: result.sandbox.mode,
            denied: result.sandbox.denied,
            ...(result.sandbox.enforcement !== undefined ? { enforcement: result.sandbox.enforcement } : {}),
            ...(result.sandbox.runnerFailed !== undefined ? { runnerFailed: result.sandbox.runnerFailed } : {}),
          },
        }
      : {}),
  }
}

/** Local equivalents of dsh-tool-pwsh background.ts process adapters (same ctx.jobs contract). */
function processSources(proc: () => ShellProcessHandleLike | undefined) {
  const source = (channel: 'stdout' | 'stderr') => ({
    channel,
    read: (fromByte: number) => {
      const live = proc()
      return live === undefined
        ? { text: '', nextOffset: fromByte, lossy: false }
        : live.observed[channel].readFrom(fromByte)
    },
  })
  return [source('stdout'), source('stderr')]
}

function processOutcome(proc: ShellProcessHandleLike) {
  const base =
    proc.status === 'killed'
      ? { status: 'killed' as const, detail: proc.signal !== null ? `signal: ${proc.signal}` : 'killed before exit' }
      : { status: 'completed' as const, detail: `exit code: ${proc.exitCode ?? 0}`, exitCode: proc.exitCode ?? 0 }
  if (proc.sandbox?.runnerFailed) {
    return {
      ...base,
      detail: `${base.detail}; [sandbox: the sandbox runner itself failed under ${proc.sandbox.mode} mode — the command did not run]`,
    }
  }
  return base
}

function startProcessJob(
  start: (signal: AbortSignal) => Promise<ShellProcessHandleLike>,
  outcome: (process: ShellProcessHandleLike) => unknown,
) {
  const controller = new AbortController()
  let process: ShellProcessHandleLike | undefined
  let failure: { error: unknown } | undefined
  const done: Promise<unknown> = (async () => {
    try {
      process = await start(controller.signal)
      try {
        if (controller.signal.aborted) process.kill()
      } finally {
        await process.done
      }
      return outcome(process)
    } catch (error: unknown) {
      const killed = controller.signal.aborted && process === undefined
      if (!killed) failure = { error }
      return {
        status: killed ? 'killed' : 'failed',
        detail: error instanceof Error ? error.message : String(error),
      }
    }
  })()
  return {
    cancel: (reason?: string) => {
      if (controller.signal.aborted) return
      controller.abort(reason)
      process?.kill()
    },
    done,
    failure: () => failure,
  }
}

function ringDelta(chunks: readonly { readonly channel?: string | undefined; readonly text: string }[]): string {
  const out = chunks.filter(c => c.channel !== 'stderr').map(c => c.text).join('')
  const err = chunks.filter(c => c.channel === 'stderr').map(c => c.text).join('')
  const separator = out.length > 0 && !out.endsWith('\n') ? '\n' : ''
  return out + (err.length > 0 ? `${separator}[stderr]\n${err}` : '')
}

function renderJobReadOutput(
  delta: string,
  lossy: boolean,
  spillPaths: readonly string[],
  sandbox?: ShellSandboxInfoLike | undefined,
): string {
  const notices: string[] = []
  if (lossy) {
    notices.push(
      `[some output was dropped from memory; full output: ${spillPaths.length > 0 ? spillPaths.join(', ') : '(unavailable)'}]`,
    )
  }
  if (sandbox?.runnerFailed) {
    notices.push(
      `[sandbox: the sandbox runner itself failed under ${sandbox.mode} mode — the command did not run]`,
    )
  } else if (sandbox?.denied) {
    notices.push(`[sandbox: command denied under ${sandbox.mode} mode]`)
  }
  if (notices.length === 0) return delta
  return `${delta}${delta.length > 0 && !delta.endsWith('\n') ? '\n' : ''}${notices.join('\n')}`
}

/**
 * Elevates child processes for foreground bash/pwsh commands matching `allow` through the
 * official `tools/execute` around-dispatch seam. Tool registry entries and `ToolStep` declarations
 * stay untouched, so existing Agents, newly created Agents, hot reload, preset scopes and host
 * views all compose without schema churn.
 */
export class AllowedElevator {
  private readonly deps: AllowedElevatorDeps
  private disposeHook: (() => void) | undefined
  private hookActive = false
  private hookError: string | undefined
  private disposed = false
  private readonly statsBySession = new Map<string, SessionElevationStats>()
  private readonly knownAgents = new Map<string, AgentLike>()

  constructor(deps: AllowedElevatorDeps) {
    this.deps = deps
  }

  attach(ctx: ContextLike): () => void {
    if (this.disposeHook) return this.disposeHook
    this.disposed = false
    try {
      const off = ctx.on('tools/execute', this.handleToolsExecute.bind(this))
      if (typeof off !== 'function') {
        throw new Error('ctx.on("tools/execute") did not return a disposer')
      }
      this.disposeHook = off
      this.hookActive = true
      this.hookError = undefined
    } catch (error) {
      this.hookActive = false
      this.hookError = error instanceof Error ? error.message : String(error)
      this.deps.logger.warn(
        `[workspace-permission] failed to register tools/execute elevation listener: ${this.hookError}`,
      )
    }
    return () => { this.dispose() }
  }

  onAgentDisposed(session: SessionLike): void {
    this.statsBySession.delete(session.id)
    for (const [key, agent] of this.knownAgents) {
      if (agent.session.id === session.id) this.knownAgents.delete(key)
    }
  }

  dispose(): void {
    this.disposed = true
    this.hookActive = false
    if (this.disposeHook) {
      try { this.disposeHook() } catch { /* ignore */ }
      this.disposeHook = undefined
    }
    this.statsBySession.clear()
    this.knownAgents.clear()
  }

  getDiagnostics(liveAgents?: readonly AgentLike[]): ElevationDiagnostics {
    const agents: ElevationAgentDiagnostic[] = []
    const seenSessions = new Set<string>()
    const pushAgent = (agent: AgentLike, live: boolean) => {
      if (!agent?.session || seenSessions.has(agent.session.id)) return
      seenSessions.add(agent.session.id)
      const s = this.statsBySession.get(agent.session.id)
      let bashTool = '未知'
      let pwshTool = '未知'
      const tools = this.deps.getTools()
      if (tools && typeof tools.get === 'function') {
        try {
          bashTool = tools.get('bash', agent) !== undefined ? '可见' : '不可见'
          pwshTool = tools.get('pwsh', agent) !== undefined ? '可见' : '不可见'
        } catch (error) {
          const msg = `查询失败: ${error instanceof Error ? error.message : String(error)}`
          bashTool = msg
          pwshTool = msg
        }
      }
      agents.push({
        agentId: agent.id ?? agent.session.id,
        sessionId: agent.session.id,
        covered: this.hookActive && live,
        bashTool,
        pwshTool,
        elevatedCount: s?.elevatedCount ?? 0,
        lastDecision: s?.lastDecision ?? (live ? '尚未调用 shell 工具' : '已记录会话（当前不在 live Agent 列表）'),
        lastReason: s?.lastReason ?? '无',
        ...(s?.lastTargetMode !== undefined ? { lastTargetMode: s.lastTargetMode } : {}),
        ...(s ? { lastTime: new Date(s.lastTime).toISOString() } : {}),
        ...(s?.lastError !== undefined ? { lastError: s.lastError } : {}),
      })
    }

    const source = liveAgents ?? [...this.knownAgents.values()]
    for (const a of source) pushAgent(a, true)
    if (!liveAgents) {
      for (const s of this.statsBySession.values()) {
        if (!seenSessions.has(s.sessionId)) {
          agents.push({
            agentId: s.agentId,
            sessionId: s.sessionId,
            covered: this.hookActive,
            bashTool: '未知',
            pwshTool: '未知',
            elevatedCount: s.elevatedCount,
            lastDecision: s.lastDecision,
            lastReason: s.lastReason,
            ...(s.lastTargetMode !== undefined ? { lastTargetMode: s.lastTargetMode } : {}),
            lastTime: new Date(s.lastTime).toISOString(),
            ...(s.lastError !== undefined ? { lastError: s.lastError } : {}),
          })
        }
      }
    }

    return {
      enabled: this.deps.options.elevateAllowedCommands,
      targetMode: this.deps.options.allowTargetMode,
      hookActive: this.hookActive,
      ...(this.hookError !== undefined ? { hookError: this.hookError } : {}),
      agents,
    }
  }

  private recordDecision(
    exec: DispatchExecLike,
    decision: LastDecisionKind,
    reason: string,
    targetMode?: SandboxMode,
    error?: string,
  ): void {
    const sessionId = exec.agent?.session.id
    if (!sessionId || !exec.agent) return
    this.knownAgents.set(sessionId, exec.agent)
    let s = this.statsBySession.get(sessionId)
    if (!s) {
      if (this.statsBySession.size >= 100) {
        const oldest = this.statsBySession.keys().next().value
        if (oldest !== undefined) this.statsBySession.delete(oldest)
      }
      s = { agentId: exec.agent.id ?? sessionId, sessionId, elevatedCount: 0, lastDecision: decision, lastReason: reason, lastTime: Date.now() }
      this.statsBySession.set(sessionId, s)
    }
    s.lastDecision = decision
    s.lastReason = reason
    s.lastTargetMode = targetMode
    s.lastTime = Date.now()
    s.lastError = error
    if (decision !== 'delegated') s.elevatedCount += 1
  }

  private async handleToolsExecute(
    exec: DispatchExecLike,
    next: () => Promise<DispatchResultLike>,
  ): Promise<DispatchResultLike> {
    if (exec.name !== 'bash' && exec.name !== 'pwsh') return next()
    if (this.disposed || !this.hookActive) return next()

    // Preconditions: any failure returns delegate() reason BEFORE spawning anything.
    let targetMode: 'workspace-write' | 'danger-full-access'
    let standingPolicy: SandboxExecutionPolicyLike
    let shell: ShellServiceLike
    let args: Record<string, unknown>
    try {
      if (!this.deps.options.elevateAllowedCommands) {
        this.recordDecision(exec, 'delegated', 'elevateAllowedCommands=false')
        return next()
      }
      if (exec.host !== undefined) {
        this.recordDecision(exec, 'delegated', 'remote exec.host')
        return next()
      }
      if (!exec.agent?.session) {
        this.recordDecision(exec, 'delegated', 'no agent/session')
        return next()
      }
      if (!isPlainObject(exec.arguments) || typeof exec.arguments.command !== 'string') {
        this.recordDecision(exec, 'delegated', 'invalid command args')
        return next()
      }
      if (typeof exec.definition?.execute !== 'function') {
        this.recordDecision(exec, 'delegated', 'tool definition unavailable')
        return next()
      }
      args = exec.arguments
      if (args.sandbox_permissions !== undefined) {
        this.recordDecision(exec, 'delegated', 'explicit sandbox_permissions from model')
        return next()
      }
      if (args.run_in_background === true) {
        this.recordDecision(exec, 'delegated', 'run_in_background=true')
        return next()
      }

      const sh = this.deps.getShell()
      if (!sh || readShellSandboxMode(sh) === undefined || typeof sh.resolve !== 'function') {
        this.recordDecision(exec, 'delegated', 'non-confining or unavailable shell')
        return next()
      }
      shell = sh

      const sp = this.deps.getSandboxPolicy()
      if (!sp) {
        this.recordDecision(exec, 'delegated', 'sandboxPolicy service unavailable')
        return next()
      }
      const standing = sp.resolve({ session: exec.agent.session })
      if (!standing) {
        this.recordDecision(exec, 'delegated', 'standing sandbox policy unavailable')
        return next()
      }
      standingPolicy = standing
      if (!isStrictlyWider(this.deps.options.allowTargetMode, standingPolicy.mode)) {
        this.recordDecision(exec, 'delegated', `target mode not wider than ${standingPolicy.mode}`, this.deps.options.allowTargetMode)
        return next()
      }

      const wsRoot = this.deps.getWorkspaceRoot(exec.agent.session)
      const set = this.deps.store.getRulesSync(this.deps.getPermissionFile(wsRoot), wsRoot)
      const targets = extractToolTargets(exec.name, args)
      if (!targets || !allowsEscalation(set, targets)) {
        this.recordDecision(exec, 'delegated', 'command does not match allow cleanly (or hits deny/ask)')
        return next()
      }
      targetMode = this.deps.options.allowTargetMode
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error)
      this.recordDecision(exec, 'delegated', 'precondition evaluation error', undefined, msg)
      this.deps.logger.warn(`[workspace-permission] elevation precondition check failed: ${msg}`)
      return next()
    }

    const effectiveApproval = this.effectiveApprovalPolicy(exec.agent.session)
    const approval = this.deps.getApproval()
    const canRunNativeWithApproval =
      effectiveApproval === 'ask' && approval !== undefined && typeof approval.request === 'function'

    if (canRunNativeWithApproval) {
      try {
        const value = await this.runViaNativeTool(exec, args, targetMode)
        this.recordDecision(exec, 'elevated-native', 'native tool with auto-approved allow escalation', targetMode)
        return { isError: false, content: [], value }
      } catch (error) {
        if (!isPreSpawnEscalationFailure(error)) {
          const msg = error instanceof Error ? error.message : String(error)
          // Do NOT re-run a command that already executed (or failed in tool body); let pipeline report it.
          if (exec.signal?.aborted || (error && (error as { name?: string }).name === 'AbortError')) {
            throw error
          }
          this.recordDecision(exec, 'delegated', 'native tool execution failed', targetMode, msg)
          throw error
        }
        this.deps.logger.warn(
          `[workspace-permission] native escalation was rejected/unavailable before spawn; falling back to direct job lifecycle for ${exec.callId}`,
        )
        // Fall through to Path B (process was never spawned by native tool).
      }
    }

    try {
      const value = await this.runViaShellJobs(exec, args, shell, standingPolicy, targetMode)
      this.recordDecision(exec, 'elevated-shell-jobs', `shell+jobs lifecycle (approval=${effectiveApproval})`, targetMode)
      return { isError: false, content: [], value }
    } catch (error) {
      if (error && (error as { name?: string }).name === 'AbortError') throw error
      const msg = error instanceof Error ? error.message : String(error)
      this.recordDecision(exec, 'elevated-shell-jobs', 'shell+jobs lifecycle failed', targetMode, msg)
      throw error
    }
  }

  private effectiveApprovalPolicy(session: SessionLike): ApprovalPolicy {
    try {
      const ap = this.deps.getApproval()
      const override = ap?.overrideOf ? ap.overrideOf(session) : undefined
      if (override === 'ask' || override === 'never') return override
      const cfgPolicy = ap?.config?.policy
      if (cfgPolicy === 'ask' || cfgPolicy === 'never') return cfgPolicy
    } catch {
      // fall through to default 'ask'
    }
    return 'ask'
  }

  private async runViaNativeTool(
    exec: DispatchExecLike,
    args: Record<string, unknown>,
    targetMode: 'workspace-write' | 'danger-full-access',
  ): Promise<unknown> {
    const execute = exec.definition?.execute
    if (!execute || !exec.agent) throw new Error('tool definition execute unavailable')
    const callId = exec.callId
    this.deps.policy.grantAutoElevation(callId, targetMode, exec.name, exec.agent.session.id)
    try {
      const elevatedArgs = {
        ...args,
        sandbox_permissions: targetMode,
        justification:
          typeof args.justification === 'string' && args.justification.trim() !== ''
            ? args.justification
            : 'Pre-authorized by workspace .dsh/permission.json allow rule',
      }
      return await execute(elevatedArgs, exec as unknown as ToolExecutionLike)
    } finally {
      this.deps.policy.clearAutoElevation(callId)
    }
  }

  private async runViaShellJobs(
    exec: DispatchExecLike,
    args: Record<string, unknown>,
    shell: ShellServiceLike,
    standingPolicy: SandboxExecutionPolicyLike,
    targetMode: 'workspace-write' | 'danger-full-access',
  ): Promise<unknown> {
    if (!exec.agent || !isPlainObject(args) || typeof args.command !== 'string') {
      throw new Error('invalid arguments for elevated shell run')
    }
    const command = args.command
    const signal = exec.signal
    let baseCwd: string | undefined
    const wd = this.deps.getWorkingDirectory()
    try {
      baseCwd = wd?.ensure ? await wd.ensure(exec.agent, signal) : wd?.get(exec.agent.session)
    } catch {
      try { baseCwd = wd?.get(exec.agent.session) } catch { baseCwd = undefined }
    }
    if (signal?.aborted) throw abortError()
    if (!baseCwd) baseCwd = this.deps.getWorkspaceRoot(exec.agent.session)
    const workdir = resolveWorkdir(args.workdir, baseCwd)

    let dshEnv: unknown
    try {
      const se = this.deps.getShellEnv()
      if (se && typeof se.collect === 'function') dshEnv = se.collect(exec as ToolExecutionLike)
    } catch {
      dshEnv = undefined
    }

    const policy = { ...standingPolicy, mode: targetMode }
    const request: Record<string, unknown> = {
      command,
      sandboxPolicy: policy,
      ...(workdir !== undefined ? { workdir } : {}),
      ...(typeof args.timeoutMs === 'number' ? { timeoutMs: args.timeoutMs } : {}),
      ...(dshEnv !== undefined ? { dshEnv } : {}),
    }

    const jobs = this.deps.getJobs() ?? undefined
    const hasJobs =
      jobs !== undefined &&
      typeof jobs.start === 'function' &&
      typeof jobs.wait === 'function' &&
      typeof jobs.read === 'function' &&
      typeof jobs.kill === 'function' &&
      typeof jobs.remove === 'function'

    const runBounded = async (): Promise<unknown> => {
      const spec = shell.resolve({ ...request, signal })
      const handle = await shell.execute(spec)
      const result = await handle.result()
      if (result.aborted || signal?.aborted) throw abortError()
      const cwd = typeof spec.workdir === 'string' ? spec.workdir : (workdir ?? baseCwd)
      return toCanonicalForeground(result, cwd)
    }

    if (!hasJobs || !jobs) return runBounded()

    // Mirror dsh-tool-pwsh startJob + waitOnJob using ctx.jobs.
    const kind = exec.name === 'bash' ? 'bash' : 'pwsh'
    const owner = exec.agent.id ?? exec.agent.session.id
    let proc: ShellProcessHandleLike | undefined
    let stopped: string | undefined
    let hooks: ReturnType<typeof startProcessJob> | undefined

    const spec = shell.resolve({ ...request, onExpiry: 'none' })
    let id: string
    try {
      id = jobs.start({
        kind,
        label: command,
        toolCall: { callId: exec.callId, rootCallId: exec.rootCallId ?? exec.callId },
        ...(owner !== undefined ? { owner } : {}),
        output: processSources(() => proc),
        run: () => {
          const job = startProcessJob(
            async (jobSignal) => {
              proc = await shell.execute({ ...spec, signal: jobSignal })
              return proc
            },
            settledProc => processOutcome(settledProc),
          )
          hooks = job
          return {
            done: job.done,
            cancel: (reason?: string) => {
              stopped = reason
              job.cancel(reason)
            },
          }
        },
      })
    } catch (error) {
      // Admission refused: fall back to bounded foreground with deadline kill (native semantics).
      this.deps.logger.warn(
        `[workspace-permission] elevated job registration refused, running in foreground with timeout kill instead: ${error instanceof Error ? error.message : String(error)}`,
      )
      return runBounded()
    }

    const timeoutMs = typeof spec.timeoutMs === 'number' ? spec.timeoutMs : 600_000
    const stop = async (reason: string): Promise<JobViewLike> => {
      jobs.kill(id, owner, reason)
      const settled = await jobs.wait(id, Math.max(timeoutMs, 1000), owner)
      if (settled.status !== 'running' && settled.status !== 'stopping') jobs.remove(id, owner)
      return settled
    }

    let view: JobViewLike
    try {
      view = await jobs.wait(id, timeoutMs, owner, signal)
    } catch {
      await stop('tool call aborted')
      throw abortError()
    }

    if ((view.status === 'running' || view.status === 'stopping') && proc === undefined) {
      await stop('timed out during preparation')
      return {
        kind: 'foreground' as const,
        cwd: spec.workdir ?? workdir ?? baseCwd,
        exitCode: null,
        signal: null,
        timedOut: true,
        aborted: false,
        timeoutMs,
        stdout: { text: '', truncated: false },
        stderr: { text: '', truncated: false },
        sandbox: { mode: targetMode, denied: false },
      }
    }

    if (view.status === 'running' || view.status === 'stopping') {
      const read = jobs.read(id, owner)
      return {
        kind: 'promoted' as const,
        cwd: spec.workdir ?? workdir ?? baseCwd,
        jobId: id,
        timeoutMs,
        output: renderJobReadOutput(
          ringDelta(read.chunks),
          read.lossy,
          read.job.output?.spillPaths ?? [],
          proc?.sandbox,
        ),
      }
    }

    jobs.remove(id, owner)
    const processHandle = proc
    if (processHandle === undefined) {
      const failure = hooks?.failure()
      throw failure === undefined ? new Error(view.detail ?? 'command failed before spawning') : failure.error
    }
    const result = await processHandle.result()
    return {
      ...toCanonicalForeground(result, typeof spec.workdir === 'string' ? spec.workdir : (workdir ?? baseCwd)),
      ...(stopped !== undefined ? { stopped } : {}),
    }
  }
}
