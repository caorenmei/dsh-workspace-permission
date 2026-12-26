import {
  allowsEscalation,
  extractToolTargets,
  findDenyOrAsk,
  targetsMatchPermissionFile,
  type ToolTargets,
} from './rules.js'
import type { PermissionStore } from './store.js'
import type {
  AgentLike,
  ApprovalOutcomeLike,
  ApprovalRequestLike,
  LoggerLike,
  PreToolDecisionLike,
  SandboxMode,
  SessionLike,
  ToolExecutionLike,
  ToolGuardDenialLike,
} from './types.js'

interface PendingCall {
  sessionId: string
  agent: AgentLike
  toolName: string
  targets: ToolTargets | null
  sandboxPermissions: string | undefined
  workspaceRoot: string
  permissionFile: string
  recordedAt: number
}

interface AutoElevationGrant {
  targetMode: SandboxMode
  toolName: string
  sessionId: string
  expiresAt: number
}

const ESCALATION_REASON_RE = /^escalate sandbox to (workspace-write|danger-full-access)(?:: | on )/
const AUTO_ELEVATION_TTL_MS = 2 * 60 * 1000
const MAX_AUTO_ELEVATION_GRANTS = 500

export interface PolicyControllerOptions {
  store: PermissionStore
  logger: LoggerLike
  getWorkspaceRoot: (session: SessionLike) => string
  getPermissionFile: (workspaceRoot: string) => string
  ttlMs?: number
  maxEntries?: number
  platform?: NodeJS.Platform
}

export class PolicyController {
  private readonly options: PolicyControllerOptions
  private readonly ttlMs: number
  private readonly maxEntries: number
  private readonly pruneIntervalMs: number
  private readonly pending = new Map<string, PendingCall>()
  private readonly autoElevationGrants = new Map<string, AutoElevationGrant>()
  private lastPruneAt = 0

  constructor(options: PolicyControllerOptions) {
    this.options = options
    this.ttlMs = options.ttlMs ?? 10 * 60 * 1000
    this.maxEntries = options.maxEntries ?? 2000
    this.pruneIntervalMs = Math.min(10_000, Math.max(1_000, Math.floor(this.ttlMs / 4)))
  }

  private rulesForRoot(workspaceRoot: string) {
    const file = this.options.getPermissionFile(workspaceRoot)
    return this.options.store.getRulesSync(file, workspaceRoot)
  }

  private prune(now: number): void {
    this.lastPruneAt = now
    for (const [key, entry] of this.pending) {
      if (now - entry.recordedAt > this.ttlMs) this.pending.delete(key)
    }
    while (this.pending.size > this.maxEntries) {
      const oldest = this.pending.keys().next().value
      if (oldest === undefined) break
      this.pending.delete(oldest)
    }
  }

  createGuard(): (exec: ToolExecutionLike) => ToolGuardDenialLike | undefined {
    return (exec: ToolExecutionLike): ToolGuardDenialLike | undefined => {
      try {
        if (!exec.agent) return undefined
        const targets = extractToolTargets(exec.name, exec.arguments)
        if (!targets) return undefined
        const wsRoot = this.options.getWorkspaceRoot(exec.agent.session)
        const set = this.rulesForRoot(wsRoot)
        const hit = findDenyOrAsk(set, targets)
        if (!hit || hit.kind !== 'deny') return undefined
        const reason = `Denied by ${wsRoot}/.dsh/permission.json rule "${hit.rule}"`
        return { reason }
      } catch (error) {
        this.options.logger.warn(
          `[workspace-permission] guard evaluation failed: ${error instanceof Error ? error.message : String(error)}`,
        )
        return undefined
      }
    }
  }

  async handlePreExecute(
    exec: ToolExecutionLike,
    next: () => Promise<PreToolDecisionLike>,
  ): Promise<PreToolDecisionLike> {
    const platform = this.options.platform ?? process.platform
    let workspaceRoot: string | undefined
    let permissionFile: string | undefined
    let targets: ToolTargets | null = null

    // Record synchronously before awaiting downstream policy: tool-internal approval reads this cache.
    try {
      if (exec.agent) {
        workspaceRoot = this.options.getWorkspaceRoot(exec.agent.session)
        permissionFile = this.options.getPermissionFile(workspaceRoot)
        targets = extractToolTargets(exec.name, exec.arguments)
        const args =
          exec.arguments !== null && typeof exec.arguments === 'object'
            ? (exec.arguments as Record<string, unknown>)
            : {}
        const now = Date.now()
        if (now - this.lastPruneAt >= this.pruneIntervalMs || this.pending.size >= this.maxEntries) {
          this.prune(now)
        }
        this.pending.set(exec.callId, {
          sessionId: exec.agent.session.id,
          agent: exec.agent,
          toolName: exec.name,
          targets,
          sandboxPermissions:
            typeof args.sandbox_permissions === 'string' ? args.sandbox_permissions : undefined,
          workspaceRoot,
          permissionFile,
          recordedAt: now,
        })
      }
    } catch (error) {
      this.options.logger.warn(
        `[workspace-permission] pre-execute cache record failed: ${error instanceof Error ? error.message : String(error)}`,
      )
    }

    const downstream = await next()

    try {
      if (!exec.agent || downstream.kind !== 'allow') return downstream
      const wsRoot = workspaceRoot ?? this.options.getWorkspaceRoot(exec.agent.session)
      const file = permissionFile ?? this.options.getPermissionFile(wsRoot)

      // Built-in protection on permission.json itself: always ask via file tools.
      if (targetsMatchPermissionFile(targets, wsRoot, file, platform)) {
        return {
          kind: 'ask',
          reason: 'Permission file modification requires user confirmation',
          displayReason: {
            en: `Confirm change to workspace permission file (${file})`,
            zh: `确认修改工作区权限文件 .dsh/permission.json（${file}）？`,
          },
        }
      }

      if (!targets) return downstream
      const set = this.options.store.getRulesSync(file, wsRoot)
      const hit = findDenyOrAsk(set, targets)
      if (!hit) return downstream
      if (hit.kind === 'deny') {
        return { kind: 'deny', reason: `Denied by ${wsRoot}/.dsh/permission.json rule "${hit.rule}"` }
      }
      return {
        kind: 'ask',
        reason: `Workspace permission rule requires confirmation: ${hit.rule}`,
        displayReason: {
          en: `Confirm per .dsh/permission.json rule "${hit.rule}"`,
          zh: `根据 .dsh/permission.json 规则「${hit.rule}」需确认后执行`,
        },
      }
    } catch (error) {
      this.options.logger.warn(
        `[workspace-permission] pre-execute evaluation failed: ${error instanceof Error ? error.message : String(error)}`,
      )
      return downstream
    }
  }

  async handleApprovalRequest(
    req: ApprovalRequestLike,
    next: () => Promise<ApprovalOutcomeLike>,
  ): Promise<ApprovalOutcomeLike> {
    let autoApprove = false
    try {
      autoApprove = this.canAutoApprove(req)
    } catch (error) {
      this.options.logger.warn(
        `[workspace-permission] approval evaluation failed: ${error instanceof Error ? error.message : String(error)}`,
      )
      autoApprove = false
    }
    return autoApprove ? 'allowed-once' : next()
  }

  private canAutoApprove(req: ApprovalRequestLike): boolean {
    if (!req.agent || !req.callId || req.signal?.aborted) return false
    const match = ESCALATION_REASON_RE.exec(req.reason ?? '')
    const targetMode = match?.[1]
    if (!targetMode) return false

    const entry = this.pending.get(req.callId)
    if (!entry) return false
    if (Date.now() - entry.recordedAt > this.ttlMs) {
      this.pending.delete(req.callId)
      return false
    }
    if (entry.toolName !== req.toolName || entry.sessionId !== req.agent.session.id || entry.targets === null) {
      return false
    }

    if (entry.sandboxPermissions !== targetMode) {
      const grant = this.autoElevationGrants.get(req.callId)
      const grantMatches =
        grant !== undefined &&
        grant.expiresAt > Date.now() &&
        grant.targetMode === targetMode &&
        grant.toolName === req.toolName &&
        grant.sessionId === req.agent.session.id
      if (!grantMatches) return false
    }

    const set = this.rulesForRoot(entry.workspaceRoot)
    return allowsEscalation(set, entry.targets)
  }

  grantAutoElevation(
    callId: string,
    targetMode: SandboxMode,
    toolName: string,
    sessionId: string,
  ): void {
    if (this.autoElevationGrants.size >= MAX_AUTO_ELEVATION_GRANTS) {
      const now = Date.now()
      for (const [key, g] of this.autoElevationGrants) {
        if (g.expiresAt <= now) this.autoElevationGrants.delete(key)
      }
      while (this.autoElevationGrants.size >= MAX_AUTO_ELEVATION_GRANTS) {
        const oldest = this.autoElevationGrants.keys().next().value
        if (oldest === undefined) break
        this.autoElevationGrants.delete(oldest)
      }
    }
    this.autoElevationGrants.set(callId, {
      targetMode,
      toolName,
      sessionId,
      expiresAt: Date.now() + AUTO_ELEVATION_TTL_MS,
    })
  }

  clearAutoElevation(callId: string): void {
    this.autoElevationGrants.delete(callId)
  }

  onToolResult(callId: string): void {
    this.pending.delete(callId)
    this.autoElevationGrants.delete(callId)
  }

  onAgentDisposed(session: SessionLike): void {
    for (const [key, entry] of this.pending) {
      if (entry.sessionId === session.id) this.pending.delete(key)
    }
    for (const [key, g] of this.autoElevationGrants) {
      if (g.sessionId === session.id) this.autoElevationGrants.delete(key)
    }
  }

  pendingCount(): number {
    return this.pending.size
  }

  clear(): void {
    this.pending.clear()
    this.autoElevationGrants.clear()
    this.lastPruneAt = 0
  }
}
