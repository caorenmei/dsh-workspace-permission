import {
  allowsEscalation,
  extractToolTargets,
  findDenyOrAsk,
  targetsPermissionFile,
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
  private readonly pending = new Map<string, PendingCall>()
  private readonly autoElevationGrants = new Map<string, AutoElevationGrant>()

  constructor(options: PolicyControllerOptions) {
    this.options = options
    this.ttlMs = options.ttlMs ?? 10 * 60 * 1000
    this.maxEntries = options.maxEntries ?? 2000
  }

  private rulesForRoot(workspaceRoot: string) {
    const file = this.options.getPermissionFile(workspaceRoot)
    return this.options.store.getRulesSync(file, workspaceRoot)
  }

  private prune(now: number): void {
    for (const [key, entry] of this.pending) {
      if (now - entry.recordedAt > this.ttlMs) this.pending.delete(key)
    }
    if (this.pending.size > this.maxEntries) {
      for (const key of this.pending.keys()) {
        this.pending.delete(key)
        if (this.pending.size <= this.maxEntries) break
      }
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
    // Record synchronously BEFORE awaiting next(), because tool-internal approval runs after pipeline prepare().
    try {
      if (exec.agent) {
        const wsRoot = this.options.getWorkspaceRoot(exec.agent.session)
        const args =
          exec.arguments && typeof exec.arguments === 'object'
            ? (exec.arguments as Record<string, unknown>)
            : {}
        this.prune(Date.now())
        this.pending.set(exec.callId, {
          sessionId: exec.agent.session.id,
          agent: exec.agent,
          toolName: exec.name,
          targets: extractToolTargets(exec.name, exec.arguments),
          sandboxPermissions:
            typeof args.sandbox_permissions === 'string' ? args.sandbox_permissions : undefined,
          workspaceRoot: wsRoot,
          permissionFile: this.options.getPermissionFile(wsRoot),
          recordedAt: Date.now(),
        })
      }
    } catch (error) {
      this.options.logger.warn(
        `[workspace-permission] pre-execute cache record failed: ${error instanceof Error ? error.message : String(error)}`,
      )
    }

    const downstream = await next()

    try {
      if (!exec.agent) return downstream
      if (downstream.kind !== 'allow') return downstream
      const wsRoot = this.options.getWorkspaceRoot(exec.agent.session)
      const permissionFile = this.options.getPermissionFile(wsRoot)

      // Built-in rule: modifying (or creating via file tools) this workspace's permission.json
      // always asks the human — independent of file existence, file validity, or allow rules.
      if (
        targetsPermissionFile(
          exec.name,
          exec.arguments,
          wsRoot,
          permissionFile,
          this.options.platform ?? process.platform,
        )
      ) {
        return {
          kind: 'ask',
          reason: 'Permission file modification requires user confirmation',
          displayReason: {
            en: `Confirm change to workspace permission file (${permissionFile})`,
            zh: `确认修改工作区权限文件 .dsh/permission.json（${permissionFile}）？`,
          },
        }
      }

      const set = this.rulesForRoot(wsRoot)
      const targets = extractToolTargets(exec.name, exec.arguments)
      if (!targets) return downstream
      const hit = findDenyOrAsk(set, targets)
      if (!hit) return downstream
      if (hit.kind === 'deny') {
        // Defense-in-depth alongside ctx.tools.guard.
        return { kind: 'deny', reason: `Denied by ${wsRoot}/.dsh/permission.json rule "${hit.rule}"` }
      }
      if (hit.kind === 'ask') {
        return {
          kind: 'ask',
          reason: `Workspace permission rule requires confirmation: ${hit.rule}`,
          displayReason: {
            en: `Confirm per .dsh/permission.json rule "${hit.rule}"`,
            zh: `根据 .dsh/permission.json 规则「${hit.rule}」需确认后执行`,
          },
        }
      }
      return downstream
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
      if (!req.agent || !req.callId || req.signal?.aborted) {
        autoApprove = false
      } else {
        const reason = req.reason ?? ''
        const match = ESCALATION_REASON_RE.exec(reason)
        const targetMode = match?.[1]
        const entry = this.pending.get(req.callId)
        const grant = req.callId ? this.autoElevationGrants.get(req.callId) : undefined
        const grantMatches =
          grant !== undefined &&
          grant.expiresAt > Date.now() &&
          grant.targetMode === targetMode &&
          grant.toolName === req.toolName &&
          grant.sessionId === req.agent.session.id
        if (!match || !targetMode || !entry) {
          autoApprove = false
        } else if (Date.now() - entry.recordedAt > this.ttlMs) {
          this.pending.delete(req.callId)
          autoApprove = false
        } else if (
          entry.toolName !== req.toolName ||
          entry.sessionId !== req.agent.session.id ||
          (entry.sandboxPermissions !== targetMode && !grantMatches) ||
          entry.targets === null
        ) {
          autoApprove = false
        } else {
          const set = this.rulesForRoot(entry.workspaceRoot)
          autoApprove = allowsEscalation(set, entry.targets)
        }
      }
    } catch (error) {
      this.options.logger.warn(
        `[workspace-permission] approval evaluation failed: ${error instanceof Error ? error.message : String(error)}`,
      )
      autoApprove = false
    }

    if (autoApprove) return 'allowed-once'
    return next()
  }

  grantAutoElevation(
    callId: string,
    targetMode: SandboxMode,
    toolName: string,
    sessionId: string,
  ): void {
    const now = Date.now()
    for (const [key, g] of this.autoElevationGrants) {
      if (g.expiresAt <= now) this.autoElevationGrants.delete(key)
    }
    while (this.autoElevationGrants.size >= MAX_AUTO_ELEVATION_GRANTS) {
      const oldest = this.autoElevationGrants.keys().next().value
      if (oldest === undefined) break
      this.autoElevationGrants.delete(oldest)
    }
    this.autoElevationGrants.set(callId, {
      targetMode,
      toolName,
      sessionId,
      expiresAt: now + AUTO_ELEVATION_TTL_MS,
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
  }
}
