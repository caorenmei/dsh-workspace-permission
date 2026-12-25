import { AclGrantManager } from './acl.js'
import { createPermissionCommand } from './command.js'
import { resolveOptions } from './config.js'
import { GrantCoordinator } from './grants.js'
import { AllowedElevator, type ShellServiceLike } from './elevate.js'
import { PolicyController } from './policy.js'
import { PermissionStore } from './store.js'
import { registerBundledSkills } from './skill.js'
import {
  asSandboxPolicyService,
  asToolsService,
  type AgentLike,
  type ApprovalRequestLike,
  type ApprovalServiceLike,
  type CommandsServiceLike,
  type ContextLike,
  type LoggerLike,
  type PreToolDecisionLike,
  type SessionLike,
  type SkillsServiceLike,
  type SystemPromptServiceLike,
  type ToolExecutionLike,
  type WorkingDirectoryServiceLike,
} from './types.js'

export const name = 'workspace-permission'
export const inject = ['sandboxPolicy', 'tools']

const PROMPT_HINT_TEXT = [
  'Workspace .dsh/permission.json rules may be active for this session:',
  '- Directories listed in `additionalDirectories` (including `${VAR}` environment variables) are already writable in `workspace-write` mode; do not escalate solely to write to them. To create or edit `.dsh/permission.json` for the user, load the `workspace-permission-edit` skill.',
  '- Foreground shell commands matching an `allow` rule run in a child process already elevated to `allowTargetMode` (default `danger-full-access`) — invoke them normally and do NOT pass `sandbox_permissions` manually (load `workspace-permission-tool-call` skill for clean matching command strings). Non-allow commands still run in the sandbox first.',
  '- Rules in `deny` are always forbidden (even with escalation); never attempt to work around them. `read-only` mode never grants extra directory writes through this file.',
  '- This plugin never creates `.dsh/permission.json` automatically; creating, editing, or deleting it via file tools always asks the user for confirmation (never auto-approved).',
  '- Format lives under permissions.allow/deny/ask/additionalDirectories; suggest `/workspace-permission validate` to check format and `/workspace-permission reload` to apply changes immediately.',
].join('\n')

export function apply(rawCtx: ContextLike, rawConfig?: unknown): void {
  const ctx = rawCtx
  const logger: LoggerLike = ctx.logger
  const options = resolveOptions(rawConfig, logger)

  const store = new PermissionStore({
    bashMatchesPwsh: options.bashMatchesPwsh,
    watchIntervalMs: options.watchIntervalMs,
    fileMaxBytes: options.fileMaxBytes,
    logger,
  })
  const aclManager = new AclGrantManager({ logger })

  const getWdService = (_session?: SessionLike): WorkingDirectoryServiceLike | undefined => {
    const value = ctx.get('workingDirectory') as WorkingDirectoryServiceLike | undefined
    return value && typeof value.get === 'function' ? value : undefined
  }
  const getSandboxPolicy = () => asSandboxPolicyService(ctx.get('sandboxPolicy'))
  const getApproval = (): ApprovalServiceLike | undefined => {
    const value = ctx.get('approval') as ApprovalServiceLike | undefined
    return value && typeof value === 'object' ? value : undefined
  }

  const grants = new GrantCoordinator({
    options,
    logger,
    store,
    aclManager,
    sandboxPolicy: getSandboxPolicy(),
    getWorkingDirectory: session => getWdService(session),
  })

  const policy = new PolicyController({
    store,
    logger,
    getWorkspaceRoot: session => grants.resolveWorkspaceRoot(session),
    getPermissionFile: wsRoot => grants.permissionFileForRoot(wsRoot),
  })

  const elevator = new AllowedElevator({
    options,
    logger,
    store,
    getRootTools: () => asToolsService(ctx.get('tools')),
    getShell: () => ctx.get('shell') as ShellServiceLike | undefined,
    getSandboxPolicy: getSandboxPolicy,
    getWorkingDirectory: () => {
      const wd = ctx.get('workingDirectory') as { get?: unknown; ensure?: unknown } | undefined
      return wd && typeof wd.get === 'function'
        ? (wd as unknown as import('./elevate.js').WorkingDirectoryExecLike)
        : undefined
    },
    getShellEnv: () => {
      const se = ctx.get('shellEnv') as { collect?: unknown } | undefined
      return se && typeof se.collect === 'function'
        ? (se as { collect(exec: ToolExecutionLike): unknown })
        : undefined
    },
    getWorkspaceRoot: session => grants.resolveWorkspaceRoot(session),
    getPermissionFile: wsRoot => grants.permissionFileForRoot(wsRoot),
  })

  ctx.effect(() => {
    const lifetime = new AbortController()
    const localDisposers: Array<() => void> = []

    try {
      const tools = asToolsService(ctx.get('tools'))
      if (tools) {
        try {
          const d = tools.guard(policy.createGuard())
          if (typeof d === 'function') localDisposers.push(d)
        } catch (error) {
          logger.warn(
            `[workspace-permission] failed to register tools.guard: ${error instanceof Error ? error.message : String(error)}`,
          )
        }
      }

      ctx.on('tools/pre-execute', (exec: ToolExecutionLike, next: () => Promise<PreToolDecisionLike>) =>
        policy.handlePreExecute(exec, next),
      )
      ctx.on(
        'approval/request',
        (req: ApprovalRequestLike, next: () => Promise<'allowed-once' | 'rejected' | 'cancelled' | 'unavailable'>) =>
          policy.handleApprovalRequest(req, next),
        { prepend: true },
      )
      ctx.on('tools/result', (exec: { callId?: unknown }) => {
        if (exec && typeof exec.callId === 'string') policy.onToolResult(exec.callId)
      })

      ctx.on('agent/created', async (payload: { agent: AgentLike; signal?: AbortSignal }) => {
        if (!payload?.agent) return undefined
        try {
          elevator.syncAgent(payload.agent)
        } catch (error) {
          logger.warn(
            `[workspace-permission] elevation wrapper attach failed: ${error instanceof Error ? error.message : String(error)}`,
          )
        }
        try {
          await grants.syncForAgent(payload.agent, {
            signal: payload.signal,
          })
        } catch (error) {
          logger.warn(
            `[workspace-permission] initial grant sync failed: ${error instanceof Error ? error.message : String(error)}`,
          )
        }
        return undefined
      })

      ctx.on('agent/disposed', (payload: { agent: AgentLike }) => {
        if (!payload?.agent?.session) return
        elevator.detachAgent(payload.agent)
        policy.onAgentDisposed(payload.agent.session)
        grants.releaseSession(payload.agent.session)
      })

      ctx.on('tools/change', () => {
        try {
          elevator.handleToolsChange()
        } catch {
          // never let housekeeping break tool registry notifications
        }
      })

      ctx.on(
        'working-directory/access',
        async (
          payload: { agent: AgentLike; signal?: AbortSignal },
          next: () => Promise<string>,
        ): Promise<string> => {
          const dir = await next()
          try {
            if (payload?.agent) {
              await grants.syncForAgent(payload.agent, {
                cwdOverride: dir,
                signal: payload.signal,
              })
            }
          } catch (error) {
            logger.warn(
              `[workspace-permission] working-directory sync failed: ${error instanceof Error ? error.message : String(error)}`,
            )
          }
          return dir
        },
      )

      ctx.on('session/event', (session: SessionLike, event: { type?: string }) => {
        if (session && event && event.type === 'workspace-root/change') {
          grants.syncBySession(session)
        }
      })

      ctx.on('agent/pre-step', async (payload: { agent?: AgentLike }, next: () => Promise<unknown>) => {
        const decision = await next()
        try {
          if (payload?.agent) grants.recheckMissing(payload.agent)
        } catch {
          // never block a model step on permission housekeeping
        }
        return decision
      })

      // Cover sessions that are ALREADY live when the plugin is installed or hot-reloaded.
      try {
        const agentsService = ctx.get('agents') as { list?: () => AgentLike[] } | undefined
        if (agentsService && typeof agentsService.list === 'function') {
          for (const existingAgent of agentsService.list()) {
            if (existingAgent?.session) {
              try { elevator.syncAgent(existingAgent) } catch { /* ignore */ }
              void grants.syncForAgent(existingAgent).catch(() => {})
            }
          }
        }
      } catch (error) {
        logger.warn(
          `[workspace-permission] failed to sync pre-existing agents: ${error instanceof Error ? error.message : String(error)}`,
        )
      }

      // Optional /workspace-permission slash command.
      ctx.inject(['commands'], (cctx: ContextLike) => {
        cctx.effect(() => {
          const cmds = cctx.get('commands') as CommandsServiceLike | undefined
          if (!cmds || typeof cmds.register !== 'function') return () => {}
          const dispose = cmds.register(
            createPermissionCommand({
              options,
              logger,
              store,
              grants,
              getSandboxPolicy,
              getApproval,
              getWorkingDirectory: session => getWdService(session),
              getAclDiagnostics: () => aclManager.getDiagnostics(),
            }),
          )
          return typeof dispose === 'function' ? dispose : () => {}
        }, 'workspace-permission command')
      })

      if (options.promptHint) {
        ctx.inject(['systemPrompt'], (cctx: ContextLike) => {
          cctx.effect(() => {
            const sp = cctx.get('systemPrompt') as SystemPromptServiceLike | undefined
            if (!sp || typeof sp.section !== 'function') return () => {}
            const baseOrder =
              typeof sp.getSectionOrder === 'function' ? sp.getSectionOrder('TOOL_PWSH') : undefined
            const dispose = sp.section({
              name: 'workspace-permission:policy',
              order: typeof baseOrder === 'number' ? baseOrder + 5 : 1015,
              text: PROMPT_HINT_TEXT,
              interpolate: false,
            })
            return typeof dispose === 'function' ? dispose : () => {}
          }, 'workspace-permission prompt section')
        })
      }

      if (options.enableSkill) {
        ctx.inject(['skills'], (cctx: ContextLike) => {
          cctx.effect(() => {
            const skills = cctx.get('skills') as SkillsServiceLike | undefined
            if (!skills || typeof skills.register !== 'function') return () => {}
            try {
              const dispose = registerBundledSkills(skills)
              return typeof dispose === 'function' ? dispose : () => {}
            } catch (error) {
              logger.warn(
                `[workspace-permission] failed to register skill: ${error instanceof Error ? error.message : String(error)}`,
              )
              return () => {}
            }
          }, 'workspace-permission skill')
        })
      }
    } catch (error) {
      logger.warn(
        `[workspace-permission] setup encountered an error: ${error instanceof Error ? error.message : String(error)}`,
      )
    }

    return () => {
      try {
        lifetime.abort()
      } catch {
        // ignore
      }
      for (const d of localDisposers.reverse()) {
        try {
          d()
        } catch {
          // ignore disposer failure
        }
      }
      elevator.dispose()
      grants.dispose()
      aclManager.dispose()
      store.dispose()
      policy.clear()
    }
  }, 'workspace-permission lifecycle')
}
