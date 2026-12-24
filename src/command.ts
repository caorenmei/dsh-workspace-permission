import type { Options } from './config.js'
import type { GrantCoordinator, DirGrantStatus } from './grants.js'
import {
  inferWorkspaceRootForFile,
  resolveValidateTargetPath,
} from './paths.js'
import type { PermissionStore } from './store.js'
import type {
  ApprovalServiceLike,
  CommandDefinitionLike,
  CommandResultLike,
  LoggerLike,
  SandboxPolicyServiceLike,
  SessionLike,
  WorkingDirectoryServiceLike,
} from './types.js'
import { formatValidationReport, type ValidationResult } from './validate.js'

export interface CommandDeps {
  options: Options
  logger: LoggerLike
  store: PermissionStore
  grants: GrantCoordinator
  getSandboxPolicy: () => SandboxPolicyServiceLike | undefined
  getApproval: () => ApprovalServiceLike | undefined
  getWorkingDirectory: (session: SessionLike) => WorkingDirectoryServiceLike | undefined
  getAclDiagnostics?: () => { loaded: boolean; failed: boolean; error?: string }
  platform?: NodeJS.Platform
}

const STATUS_LABEL: Record<DirGrantStatus, string> = {
  granted: '已授权（workspace-write 下生效）',
  'granted-fs-only': '仅内置文件工具可写（沙箱命令子进程未获 ACL 授权）',
  'skipped-workspace': '跳过（位于工作区内，本就已可写）',
  'invalid-env': '错误（环境变量占位符语法无效，已跳过）',
  'missing-env': '跳过（环境变量未在 Host 环境中设置或为空）',
  'missing-dir': '跳过（目录当前不存在或不可用）',
  'acl-failed': '部分失败（ACL 或注册未完成，见详情）',
}

function sourceLabel(source: string): string {
  switch (source) {
    case 'file':
      return '已加载 permission.json（文件监听热更新已启用）'
    case 'missing':
      return '文件不存在，当前无规则生效（插件不会自动创建文件；文件工具修改或新建 permission.json 会请求用户确认，格式示例可运行 /workspace-permission validate 查看）'
    case 'invalid':
      return '文件级格式错误（JSON 语法/根节点/大小），当前按空规则运行'
    case 'last-good':
      return '磁盘最新内容存在文件级格式错误，运行中暂保留上一次有效规则快照'
    default:
      return source
  }
}

function formatList(title: string, items: readonly string[]): string {
  if (items.length === 0) return `${title}（0）：无`
  return [`${title}（${items.length}）：`, ...items.map(i => `  - ${i}`)].join('\n')
}

function buildStatusText(session: SessionLike, deps: CommandDeps, headerNote?: string): string {
  const platform = deps.platform ?? process.platform
  const wsRoot = deps.grants.resolveWorkspaceRoot(session)
  const filePath = deps.grants.permissionFileForRoot(wsRoot)
  const snapshot = deps.store.getSnapshotSync(filePath, wsRoot)
  const stateInfo = deps.grants.getSessionState(session)

  let mode = 'unknown'
  try {
    mode = deps.getSandboxPolicy()?.resolve({ session }).mode ?? 'unknown'
  } catch {
    mode = 'unknown'
  }
  let approvalPolicy: string = '未知'
  try {
    const ap = deps.getApproval()
    const override = ap?.overrideOf ? ap.overrideOf(session) : undefined
    if (override) {
      approvalPolicy = `${override}（会话覆盖）`
    } else {
      const cfgPolicy = (ap as unknown as { config?: { policy?: unknown } } | undefined)?.config?.policy
      approvalPolicy =
        cfgPolicy === 'ask' || cfgPolicy === 'never'
          ? `${cfgPolicy}（服务默认配置）`
          : 'ask（默认回退，会话未覆盖）'
    }
  } catch {
    approvalPolicy = '未知'
  }

  const lines: string[] = []
  lines.push('工作区权限状态（.dsh/permission.json）')
  if (headerNote) lines.push(headerNote)
  lines.push(`权限文件：${filePath}`)
  lines.push(`工作区根目录：${wsRoot}`)
  lines.push(`加载状态：${sourceLabel(snapshot.source)}`)
  lines.push(`当前沙箱模式：${mode}（additionalDirectories 仅在 workspace-write 下授予写权限）`)
  lines.push(`生效审批策略：${approvalPolicy}（never 下提权自动批准不生效）`)
  if (platform === 'win32' && deps.getAclDiagnostics) {
    const diag = deps.getAclDiagnostics()
    if (!deps.options.windowsAclGrants) {
      lines.push('Windows ACL 后端：已通过配置 windowsAclGrants=false 停用')
    } else if (diag.loaded) {
      lines.push('Windows ACL 后端：已加载（使用 DSH 自带 AclWriteGrant）')
    } else if (diag.failed) {
      lines.push(`Windows ACL 后端：加载失败（额外目录仅对内置文件工具生效）\n  原因：${diag.error ?? '未知原因'}`)
    }
  }
  try {
    const wd = deps.getWorkingDirectory(session)
    if (wd?.host && wd.host(session)) {
      lines.push('执行主机：远端 host（跳过本地 ACL 与本地目录写授权，命令规则仍在 Host 执行）')
    }
  } catch {
    // ignore optional host info
  }

  const errs = snapshot.validation.errors
  const warns = snapshot.validation.warnings
  if (errs.length > 0 || warns.length > 0) {
    const diagTitle =
      snapshot.source === 'last-good'
        ? `磁盘最新内容的校验诊断（注意：运行中仍沿用上次有效规则）：${errs.length} 个错误，${warns.length} 个警告`
        : `当前配置校验诊断（错误项不会生效）：${errs.length} 个错误，${warns.length} 个警告`
    lines.push('', diagTitle)
    for (const e of errs.slice(0, 10)) lines.push(`  [错误 ${e.path}] ${e.message}`)
    for (const w of warns.slice(0, 5)) lines.push(`  [警告 ${w.path}] ${w.message}`)
    const hiddenCount =
      Math.max(0, errs.length - 10) + Math.max(0, warns.length - 5)
    if (hiddenCount > 0 || errs.length > 10 || warns.length > 5) {
      lines.push(`  …列表已折叠，请运行 /workspace-permission validate 查看完整校验报告`)
    }
  }

  lines.push(
    '',
    formatList('allow（命中时自动批准其沙箱提权申请）', snapshot.set.rawValid.allow),
    '',
    formatList('deny（硬拒绝，优先级最高）', snapshot.set.rawValid.deny),
    '',
    formatList('ask（执行前询问）', snapshot.set.rawValid.ask),
    '',
  )

  const report = stateInfo.report
  if (report.length === 0) {
    lines.push('additionalDirectories（0）：无')
  } else {
    lines.push(`additionalDirectories（${report.length}）：`)
    for (const item of report) {
      const parts = [
        `  - "${item.raw}"`,
        `→ ${STATUS_LABEL[item.status]}`,
      ]
      if (item.expanded && item.expanded !== item.raw) parts.push(`(展开后: ${item.expanded})`)
      if (item.resolved) parts.push(`(路径: ${item.resolved})`)
      if (item.detail && item.status !== 'granted') parts.push(`[${item.detail}]`)
      lines.push(parts.join(' '))
    }
  }

  lines.push('', '常用子命令：')
  lines.push('  /workspace-permission validate [路径]  — 直接读取磁盘文件做完整格式校验（只读，不影响生效规则）')
  lines.push('  /workspace-permission reload           — 立即重读文件并刷新目录授权与 ACL')

  return lines.join('\n')
}

export function createPermissionCommand(deps: CommandDeps): CommandDefinitionLike {
  const platform = deps.platform ?? process.platform
  return {
    name: 'workspace-permission',
    description:
      '查看、重载或校验工作区 .dsh/permission.json 权限配置（validate 校验格式，reload 立即重载）',
    input: { hint: '[validate [路径] | reload]' },
    async handler(invocation): Promise<CommandResultLike> {
      try {
        const rawInput = typeof invocation.rawInput === 'string' ? invocation.rawInput : ''
        const stripped = rawInput
          .trim()
          .replace(/^\/workspace-permission(?=\s|$)/i, '')
          .trim()
        const wsIdx = stripped.search(/\s/)
        const sub = (wsIdx === -1 ? stripped : stripped.slice(0, wsIdx)).toLowerCase()
        const rest = wsIdx === -1 ? '' : stripped.slice(wsIdx + 1).trim()

        if (sub === 'validate') {
          if (rest === '--help' || rest === '-h') {
            return {
              kind: 'success',
              text: [
                '用法：/workspace-permission validate [路径]',
                '  不传路径：校验当前会话工作区的 .dsh/permission.json。',
                '  路径参数：可以是 permission.json 文件路径（带空格用引号包裹）、工作区目录（自动检查其 .dsh/permission.json）或 .dsh 目录。',
                '  只读操作：直接读取磁盘文件校验，不修改当前生效的规则或授权。',
              ].join('\n'),
            }
          }
          const wsRoot = deps.grants.resolveWorkspaceRoot(invocation.agent.session)
          const target = resolveValidateTargetPath(rest || undefined, wsRoot, platform)
          const inferWsRoot = inferWorkspaceRootForFile(target, wsRoot, platform)
          let mode: 'read-only' | 'workspace-write' | 'danger-full-access' | undefined
          try {
            mode = deps.getSandboxPolicy()?.resolve({ session: invocation.agent.session }).mode
          } catch {
            mode = undefined
          }
          const { exists, readError, outcome } = deps.store.validateDiskFile(target, inferWsRoot, {
            ...(mode !== undefined ? { sandboxMode: mode } : {}),
            aclEnabled: deps.options.windowsAclGrants,
          })
          return {
            kind: 'success',
            text: formatValidationReport(outcome as ValidationResult, target, {
              notFound: !exists,
              readError: Boolean(readError),
              ...(exists && !readError
                ? { headerNote: `工作区基准目录：${inferWsRoot}` }
                : !exists
                  ? {
                      headerNote: `工作区基准目录：${inferWsRoot}\n提示：可在工作区的 .dsh 目录下创建 permission.json（格式参考 Claude Code settings.json 的 permissions 字段）。`,
                    }
                  : {}),
            }),
          }
        }

        if (sub === 'reload') {
          await deps.grants.syncForAgent(invocation.agent, { forceReload: true })
          const wsRoot = deps.grants.resolveWorkspaceRoot(invocation.agent.session)
          const snap = deps.store.getSnapshotSync(deps.grants.permissionFileForRoot(wsRoot), wsRoot)
          const errCount = snap.validation.errors.length
          const header =
            errCount > 0 || snap.source === 'last-good' || snap.source === 'invalid'
              ? `已执行立即重载（reload），但发现 ${errCount} 个配置错误${snap.source === 'last-good' ? '，运行中仍沿用上一次有效规则' : '，部分规则未生效'}，详见下方诊断。`
              : '已执行立即重载（reload）。'
          return {
            kind: 'success',
            text: buildStatusText(invocation.agent.session, deps, header),
          }
        }

        await deps.grants.syncForAgent(invocation.agent, { forceReload: false })
        const note =
          sub !== ''
            ? `未识别的子命令 "${sub}"，已显示当前状态。可用子命令：validate [路径]、reload。`
            : undefined
        return {
          kind: 'success',
          text: buildStatusText(invocation.agent.session, deps, note),
        }
      } catch (error) {
        return {
          kind: 'error',
          text: `/workspace-permission 执行失败：${error instanceof Error ? error.message : String(error)}`,
        }
      }
    },
  }
}
