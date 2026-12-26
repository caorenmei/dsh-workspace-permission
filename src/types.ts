export type SandboxMode = 'read-only' | 'workspace-write' | 'danger-full-access'
export type ApprovalPolicy = 'ask' | 'never'

export interface LoggerLike {
  warn(...args: unknown[]): void
  debug?(...args: unknown[]): void
  info?(...args: unknown[]): void
}

export interface SessionLike {
  readonly id: string
  readonly header: {
    readonly cwd?: string | undefined
    readonly [key: string]: unknown
  }
}

export interface AgentLike {
  readonly id?: string
  readonly session: SessionLike
  readonly ctx?: ContextLike | undefined
  followup?(input: unknown): void
  send?(input: unknown, target: string, wakeup: boolean): void
}

export interface ToolDefinitionLike {
  readonly name: string
  execute?: (args: Record<string, unknown>, exec: ToolExecutionLike) => unknown | Promise<unknown>
  readonly [key: string]: unknown
}

export interface ToolExecutionLike {
  readonly callId: string
  readonly name: string
  readonly arguments: unknown
  readonly agent?: AgentLike | undefined
  readonly rootCallId?: string | undefined
  readonly host?: unknown | undefined
  readonly signal?: AbortSignal | undefined
}

export type PreToolDecisionLike =
  | { kind: 'allow' }
  | { kind: 'deny'; reason: string; info?: unknown }
  | { kind: 'cancel' }
  | {
      kind: 'ask'
      reason?: string
      displayReason?: { readonly en: string; readonly [locale: string]: string }
    }

export interface ToolGuardDenialLike {
  readonly reason: string
  readonly info?: unknown
}

export interface ApprovalRequestLike {
  readonly agent?: AgentLike | undefined
  readonly toolName?: string | undefined
  readonly callId?: string | undefined
  readonly reason?: string | undefined
  readonly signal?: AbortSignal | undefined
}

export type ApprovalOutcomeLike = 'allowed-once' | 'rejected' | 'cancelled' | 'unavailable'

export interface SandboxExecutionPolicyLike {
  readonly mode: SandboxMode
  readonly workspaceRoot: string
  readonly additionalWritableRoots?: readonly string[] | undefined
  readonly sessionId?: string | undefined
}

export interface CommandInvocationLike {
  readonly agent: AgentLike
  readonly rawInput: string
  readonly signal?: AbortSignal | undefined
}

export type CommandResultLike =
  | { readonly kind: 'success'; readonly text?: string }
  | { readonly kind: 'error'; readonly text: string }

export interface CommandDefinitionLike {
  readonly name: string
  readonly description: string
  readonly input?: { readonly hint: string; readonly attachments?: boolean } | undefined
  readonly handler: (
    invocation: CommandInvocationLike,
  ) => CommandResultLike | Promise<CommandResultLike>
}

export interface PromptSectionLike {
  readonly name: string
  readonly order: number
  readonly text: string
  readonly interpolate?: boolean
}

export interface ToolsServiceLike {
  guard(
    guard: (exec: ToolExecutionLike) => string | ToolGuardDenialLike | undefined,
  ): () => void
  get?(name: string, scope?: unknown): ToolDefinitionLike | undefined
  register?(tool: ToolDefinitionLike): () => void
}

export interface SandboxPolicyServiceLike {
  resolve(request?: {
    session?: SessionLike | undefined
    mode?: SandboxMode | undefined
  }): SandboxExecutionPolicyLike
  registerWritableRoot(session: SessionLike, directory: string): () => void
}

export interface WorkingDirectoryServiceLike {
  get(session: SessionLike): string
  host?(session: SessionLike): unknown
}

export interface ApprovalServiceLike {
  overrideOf?(session: SessionLike): ApprovalPolicy | undefined
}

export interface CommandsServiceLike {
  register(definition: CommandDefinitionLike): () => void
}

export interface SkillRegistrationLike {
  readonly name: string
  readonly description: string
  readonly source: string
  readonly provider?: string
  readonly path?: string
  readonly resourceBase?: { kind: 'directory'; path: string }
  readonly content: string
}

export interface SkillsServiceLike {
  register(skill: SkillRegistrationLike): () => void
}

export interface SystemPromptServiceLike {
  section(section: PromptSectionLike): () => void
  context?(context: {
    readonly name: string
    readonly order: number
    readonly required?: boolean
    readonly interpolate?: boolean
    readonly text:
      | string
      | ((context: { readonly session?: SessionLike | undefined; readonly agent?: AgentLike | undefined }) => string)
  }): () => void
  getSectionOrder?(name: string): number
}

export interface ContextLike {
  logger: LoggerLike
  // Cordis Event.on / ctx.effect / ctx.get / ctx.inject are intentionally loose here:
  // every listener body wraps its own typed parameters and error boundary.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  on(event: string, listener: (...args: any[]) => any, options?: { prepend?: boolean }): any
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  effect(fn: () => any, label?: string): any
  get(service: string): any
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  inject(services: readonly string[], callback: (ctx: ContextLike) => unknown): any
}

export function asToolsService(value: unknown): ToolsServiceLike | undefined {
  if (!value || typeof value !== 'object') return undefined
  const candidate = value as { guard?: unknown }
  return typeof candidate.guard === 'function'
    ? (value as ToolsServiceLike)
    : undefined
}

export function asSandboxPolicyService(value: unknown): SandboxPolicyServiceLike | undefined {
  if (!value || typeof value !== 'object') return undefined
  const candidate = value as { resolve?: unknown; registerWritableRoot?: unknown }
  return typeof candidate.resolve === 'function' &&
    typeof candidate.registerWritableRoot === 'function'
    ? (value as SandboxPolicyServiceLike)
    : undefined
}
