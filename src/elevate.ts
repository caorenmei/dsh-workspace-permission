import path from 'node:path'
import type { Options } from './config.js'
import { isPlainObject } from './paths.js'
import { allowsEscalation, extractToolTargets } from './rules.js'
import type { PermissionStore } from './store.js'
import {
  asToolsService,
  type AgentLike,
  type LoggerLike,
  type SandboxExecutionPolicyLike,
  type SandboxMode,
  type SandboxPolicyServiceLike,
  type SessionLike,
  type ToolDefinitionLike,
  type ToolExecutionLike,
  type ToolsServiceLike,
} from './types.js'

interface ShellStreamLike {
  readonly text: string
  readonly truncated: boolean
  readonly spillPath?: string | undefined
}

export interface ShellRunResultLike {
  readonly exitCode: number | null
  readonly signal: NodeJS.Signals | string | null
  readonly timedOut: boolean
  readonly aborted: boolean
  readonly timeoutMs: number
  readonly stdout: ShellStreamLike
  readonly stderr: ShellStreamLike
  readonly sandbox?:
    | {
        readonly mode: string
        readonly denied: boolean
        readonly enforcement?: string | undefined
        readonly runnerFailed?: boolean | undefined
      }
    | undefined
}

export interface ShellServiceLike {
  readonly sandboxMode?: SandboxMode | (() => SandboxMode | undefined) | undefined
  resolve(request: Record<string, unknown>): { workdir?: string; [key: string]: unknown }
  execute(spec: unknown): Promise<{ result(): Promise<ShellRunResultLike> }>
}

export interface WorkingDirectoryExecLike {
  get(session: SessionLike): string
  ensure?(agent: AgentLike, signal?: AbortSignal): Promise<string>
}

export interface AllowedElevatorDeps {
  options: Options
  logger: LoggerLike
  store: PermissionStore
  /** Root (unscoped) tools lookup so global originals never resolve to our scoped wrappers. */
  getRootTools: () => ToolsServiceLike | undefined
  getShell: () => ShellServiceLike | undefined
  getSandboxPolicy: () => SandboxPolicyServiceLike | undefined
  getWorkingDirectory: () => WorkingDirectoryExecLike | undefined
  getShellEnv: () => { collect(exec: ToolExecutionLike): unknown } | undefined
  getWorkspaceRoot: (session: SessionLike) => string
  getPermissionFile: (workspaceRoot: string) => string
}

const SHELL_TOOLS = ['bash', 'pwsh'] as const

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

interface WrapperRecord {
  originalRef: ToolDefinitionLike
  dispose: () => void
}

export class AllowedElevator {
  private readonly deps: AllowedElevatorDeps
  private readonly perAgent = new Map<AgentLike, Map<string, WrapperRecord>>()
  private disposed = false

  constructor(deps: AllowedElevatorDeps) {
    this.deps = deps
  }

  private getOriginal(toolName: string): ToolDefinitionLike | undefined {
    const rootTools = this.deps.getRootTools()
    return rootTools?.get ? rootTools.get(toolName) : undefined
  }

  syncAgent(agent: AgentLike): void {
    if (this.disposed || !this.deps.options.elevateAllowedCommands) return
    const agentCtx = agent?.ctx
    if (!agentCtx || typeof agentCtx.get !== 'function') return
    const agentTools = asToolsService(agentCtx.get('tools'))
    if (!agentTools || typeof agentTools.register !== 'function') return

    let map = this.perAgent.get(agent)
    for (const toolName of SHELL_TOOLS) {
      const original = this.getOriginal(toolName)
      if (!map) {
        if (!original || typeof original.execute !== 'function') continue
        map = new Map()
        this.perAgent.set(agent, map)
      }
      const existing = map.get(toolName)
      if (!original || typeof original.execute !== 'function') {
        if (existing) {
          map.delete(toolName)
          try { existing.dispose() } catch { /* ignore */ }
        }
        continue
      }
      if (existing && existing.originalRef === original) continue
      if (existing) {
        map.delete(toolName)
        try { existing.dispose() } catch { /* ignore */ }
      }
      try {
        const dispose = agentTools.register(this.createWrapper(toolName, original)) as unknown as () => void
        map.set(toolName, {
          originalRef: original,
          dispose: typeof dispose === 'function' ? dispose : () => {},
        })
      } catch (error) {
        this.deps.logger.warn(
          `[workspace-permission] failed to register elevated ${toolName} wrapper: ${error instanceof Error ? error.message : String(error)}`,
        )
      }
    }
  }

  handleToolsChange(): void {
    if (this.disposed || !this.deps.options.elevateAllowedCommands) return
    for (const agent of [...this.perAgent.keys()]) this.syncAgent(agent)
  }

  detachAgent(agent: AgentLike): void {
    const map = this.perAgent.get(agent)
    if (!map) return
    this.perAgent.delete(agent)
    for (const record of map.values()) {
      try { record.dispose() } catch { /* ignore */ }
    }
  }

  dispose(): void {
    if (this.disposed) return
    for (const agent of [...this.perAgent.keys()]) this.detachAgent(agent)
    this.disposed = true
  }

  private createWrapper(toolName: string, initialOriginal: ToolDefinitionLike): ToolDefinitionLike {
    const self = this
    return {
      ...initialOriginal,
      name: toolName,
      async execute(args: unknown, exec: ToolExecutionLike): Promise<unknown> {
        return self.runOrDelegate(toolName, args, exec, initialOriginal)
      },
    }
  }

  private async runOrDelegate(
    toolName: string,
    args: unknown,
    exec: ToolExecutionLike,
    fallbackOriginal: ToolDefinitionLike,
  ): Promise<unknown> {
    const currentOriginal = this.getOriginal(toolName) ?? fallbackOriginal
    const delegate = (): unknown | Promise<unknown> => {
      if (typeof currentOriginal.execute !== 'function') {
        throw new Error(`${toolName} tool is no longer registered`)
      }
      return currentOriginal.execute(args as Record<string, unknown>, exec)
    }

    {
      if (
        this.disposed ||
        !this.deps.options.elevateAllowedCommands ||
        exec.host !== undefined ||
        !exec.agent?.session ||
        !isPlainObject(args) ||
        typeof args.command !== 'string' ||
        args.sandbox_permissions !== undefined ||
        args.run_in_background === true
      ) {
        return delegate()
      }

      const shell = this.deps.getShell()
      if (!shell || readShellSandboxMode(shell) === undefined || typeof shell.resolve !== 'function') {
        return delegate()
      }
      const sp = this.deps.getSandboxPolicy()
      if (!sp) return delegate()
      const standing: SandboxExecutionPolicyLike = sp.resolve({ session: exec.agent.session })
      if (!standing || !isStrictlyWider(this.deps.options.allowTargetMode, standing.mode)) {
        return delegate()
      }

      const wsRoot = this.deps.getWorkspaceRoot(exec.agent.session)
      const set = this.deps.store.getRulesSync(this.deps.getPermissionFile(wsRoot), wsRoot)
      const targets = extractToolTargets(toolName, args)
      if (!targets || !allowsEscalation(set, targets)) return delegate()

      // Child-process elevation for this allow-listed command via official ctx.shell seam.
      const targetMode = this.deps.options.allowTargetMode
      const signal = exec.signal
      let baseCwd: string | undefined
      const wd = this.deps.getWorkingDirectory()
      try {
        baseCwd = wd?.ensure ? await wd.ensure(exec.agent, signal) : wd?.get(exec.agent.session)
      } catch {
        try { baseCwd = wd?.get(exec.agent.session) } catch { baseCwd = undefined }
      }
      if (signal?.aborted) throw abortError()
      if (!baseCwd) baseCwd = wsRoot
      const workdir = resolveWorkdir(args.workdir, baseCwd)

      let dshEnv: unknown
      try {
        const se = this.deps.getShellEnv()
        if (se && typeof se.collect === 'function') dshEnv = se.collect(exec)
      } catch {
        dshEnv = undefined
      }

      const policy = { ...standing, mode: targetMode }
      const request: Record<string, unknown> = {
        command: args.command,
        sandboxPolicy: policy,
        ...(workdir !== undefined ? { workdir } : {}),
        ...(typeof args.timeoutMs === 'number' ? { timeoutMs: args.timeoutMs } : {}),
        ...(dshEnv !== undefined ? { dshEnv } : {}),
        ...(signal !== undefined ? { signal } : {}),
      }
      const spec = shell.resolve(request)
      const handle = await shell.execute(spec)
      const result = await handle.result()
      if (result.aborted || signal?.aborted) throw abortError()
      const cwd = typeof spec.workdir === 'string' ? spec.workdir : (workdir ?? baseCwd)
      return toCanonicalForeground(result, cwd)
    }
  }
}
