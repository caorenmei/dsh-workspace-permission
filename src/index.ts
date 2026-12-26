import { AclGrantManager } from './acl.js'
import { createPermissionCommand } from './command.js'
import { resolveOptions } from './config.js'
import { GrantCoordinator } from './grants.js'
import {
  AllowedElevator,
  type ApprovalExecServiceLike,
  type JobsRegistryLike,
  type ShellServiceLike,
  type WorkingDirectoryExecLike,
} from './elevate.js'
import { PolicyController } from './policy.js'
import { PermissionStore } from './store.js'
import { registerPromptContexts } from './prompt.js'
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
  type SystemPromptServiceLike,
  type ToolExecutionLike,
  type WorkingDirectoryServiceLike,
} from './types.js'

export const name = 'workspace-permission'
export const inject = ['sandboxPolicy', 'tools']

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
    policy,
    getTools: () => asToolsService(ctx.get('tools')),
    getShell: () => ctx.get('shell') as ShellServiceLike | undefined,
    getJobs: () => {
      const j = ctx.get('jobs') as JobsRegistryLike | undefined
      return j && typeof j.start === 'function' ? j : undefined
    },
    getApproval: () => {
      const ap = getApproval()
      return ap as ApprovalExecServiceLike | undefined
    },
    getSandboxPolicy: getSandboxPolicy,
    getWorkingDirectory: () => {
      const wd = ctx.get('workingDirectory') as { get?: unknown; ensure?: unknown } | undefined
      return wd && typeof wd.get === 'function'
        ? (wd as unknown as WorkingDirectoryExecLike)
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
      try {
        const disposeElevator = elevator.attach(ctx)
        localDisposers.push(disposeElevator)
      } catch (error) {
        logger.warn(
          `[workspace-permission] failed to attach elevation listener: ${error instanceof Error ? error.message : String(error)}`,
        )
      }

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
        elevator.onAgentDisposed(payload.agent.session)
        policy.onAgentDisposed(payload.agent.session)
        grants.releaseSession(payload.agent.session)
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
              getElevationDiagnostics: () => {
                let liveAgents: AgentLike[] | undefined
                try {
                  const agentsService = ctx.get('agents') as { list?: () => AgentLike[] } | undefined
                  if (agentsService && typeof agentsService.list === 'function') {
                    liveAgents = agentsService.list()
                  }
                } catch {
                  liveAgents = undefined
                }
                return elevator.getDiagnostics(liveAgents)
              },
            }),
          )
          return typeof dispose === 'function' ? dispose : () => {}
        }, 'workspace-permission command')
      })

      ctx.inject(['systemPrompt'], (cctx: ContextLike) => {
        cctx.effect(() => {
          const sp = cctx.get('systemPrompt') as SystemPromptServiceLike | undefined
          if (!sp || typeof sp.section !== 'function') return () => {}
          return registerPromptContexts(
            sp,
            {
              store,
              getWorkspaceRoot: session => grants.resolveWorkspaceRoot(session),
              getPermissionFile: wsRoot => grants.permissionFileForRoot(wsRoot),
            },
            { staticSection: options.promptHint },
          )
        }, 'workspace-permission prompt and context')
      })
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
