import type { Options } from './config.js'
import type { ElevationDiagnostics } from './elevate.js'
import type { GrantCoordinator, DirGrantStatus } from './grants.js'
import fs from 'node:fs'
import { randomUUID } from 'node:crypto'
import { fileURLToPath } from 'node:url'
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
  getElevationDiagnostics?: () => ElevationDiagnostics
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
  lines.push(
    `生效审批策略：${approvalPolicy}（never 下模型显式 sandbox_permissions 提权审批兜底被拒绝；命中 allow 的前台命令子进程自动提权在 ask/never 下均生效）`,
  )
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
    formatList('allow（命中时自动批准提权申请并直接提权子进程）', snapshot.set.rawValid.allow),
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

  if (deps.getElevationDiagnostics) {
    const ed = deps.getElevationDiagnostics()
    lines.push('', '子进程自动提权（allow 命令）：')
    lines.push(`  开关 / 目标模式：elevateAllowedCommands=${ed.enabled}，allowTargetMode=${ed.targetMode}`)
    if (!ed.enabled) {
      lines.push('  状态：已停用（命中 allow 的命令不会自动提权）')
    } else if (ed.hookActive) {
      lines.push(
        '  拦截挂载：正常（tools/execute 监听器已挂载，统一覆盖所有现有及新建 Agent，无需逐 Agent 包装器）',
      )
    } else {
      lines.push(`  拦截挂载：失败（未生效）${ed.hookError ? ` — 原因：${ed.hookError}` : ''}`)
    }
    if (ed.agents.length === 0) {
      lines.push('  Agent 覆盖情况：当前未查询到存活或已记录的 Agent')
    } else {
      lines.push(`  Agent 提权覆盖与最近记录（${ed.agents.length}）：`)
      for (const a of ed.agents) {
        const shortId = a.sessionId.length > 24 ? `${a.sessionId.slice(0, 20)}…` : a.sessionId
        lines.push(
          `    - Agent ${shortId}：覆盖=${a.covered ? '已覆盖' : '未覆盖'}，bash=${a.bashTool}，pwsh=${a.pwshTool}，累计提权=${a.elevatedCount} 次`,
        )
        lines.push(
          `      最近结果：${a.lastDecision}；说明/回退原因：${a.lastReason}${a.lastTargetMode ? `（目标模式 ${a.lastTargetMode}）` : ''}`,
        )
        if (a.lastTime) lines.push(`      最近时间：${a.lastTime}`)
        if (a.lastError) lines.push(`      最近失败原因：${a.lastError}`)
      }
    }
  }

  lines.push('', '常用子命令：')
  lines.push('  /workspace-permission status           — 查看当前规则、目录授权与 allow 子进程提权覆盖诊断')
  lines.push('  /workspace-permission validate [路径]  — 直接读取磁盘文件做完整格式校验（只读，不影响生效规则）')
  lines.push('  /workspace-permission edit [修改要求]  — 查看当前配置用法或交给模型编辑（写入仍弹用户确认）')
  lines.push('  /workspace-permission reload           — 立即重读文件并刷新目录授权与 ACL')

  return lines.join('\n')
}

export function createPermissionCommand(deps: CommandDeps): CommandDefinitionLike {
  const platform = deps.platform ?? process.platform
  return {
    name: 'workspace-permission',
    description:
      '验证、编辑或重载工作区 .dsh/permission.json 权限配置（validate 验证、edit 编辑、reload 重载）',
    input: { hint: '[validate [路径] | edit [修改要求] | reload]' },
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

        if (sub === 'edit') {
          const wsRoot = deps.grants.resolveWorkspaceRoot(invocation.agent.session)
          const filePath = deps.grants.permissionFileForRoot(wsRoot)
          const validatorScript = fileURLToPath(new URL('../scripts/validate-permission.mjs', import.meta.url))
          let exists = false
          let content = ''
          let truncated = false
          let readErr: string | undefined
          try {
            exists = fs.existsSync(filePath) && fs.statSync(filePath).isFile()
            if (exists) {
              const raw = fs.readFileSync(filePath, 'utf8')
              const maxChars = 8192
              if (raw.length > maxChars) {
                content = raw.slice(0, maxChars)
                truncated = true
              } else {
                content = raw
              }
            }
          } catch (error) {
            readErr = error instanceof Error ? error.message : String(error)
          }
          const currentBlock = readErr
            ? `（读取失败：${readErr}）`
            : exists
              ? `${content}${truncated ? '\n…（内容较长已截断，仅展示前 8192 字符）' : ''}`
              : '（文件当前不存在，尚未创建）'

          if (rest === '') {
            return {
              kind: 'success',
              text: [
                '权限文件路径：' + filePath,
                '',
                '当前内容：',
                currentBlock,
                '',
                '编辑用法：',
                '  /workspace-permission edit 把 cmake --build 和 ninja 加进 allow',
                '  /workspace-permission edit 把 git push 从 allow 移到 ask，禁止 rm -rf',
                '  /workspace-permission edit 给 additionalDirectories 增加 ${SCCACHE_CACHE_DIR}',
                '（不带参数只查看当前内容；带修改要求时交给模型用文件工具编辑，写入仍会请求你的确认。）',
              ].join('\n'),
            }
          }

          const agent = invocation.agent as unknown as {
            followup?: (input: unknown) => void
            send?: (input: unknown, target: string, wakeup: boolean) => void
          }
          if (typeof agent.followup !== 'function' && typeof agent.send !== 'function') {
            return { kind: 'error', text: '当前环境不支持向模型投递编辑请求。' }
          }

          const messageText = [
            '用户通过斜杠命令 /workspace-permission edit 发起权限文件编辑请求，请按要求修改权限文件。',
            '',
            `目标文件（仅此文件）：${filePath}`,
            '当前磁盘内容：',
            currentBlock,
            '',
            `用户的修改要求：${rest}`,
            '',
            '编辑约束与格式要求：',
            '- 只修改上述权限文件，保留与本次修改无关的现有规则；文件不存在时可用 write 创建（父目录会自动创建）。',
            '- 结构支持 permissions 包裹或顶层裸字段：allow（允许规则）、deny（硬拒绝规则）、ask（需确认规则）、additionalDirectories（额外可写目录数组）。规则优先级固定为 deny > ask > allow。',
            '- 规则写法为 Tool(pattern)：支持 Bash（默认同时匹配 bash 与 pwsh）、Pwsh/PowerShell（仅 pwsh）、Read、Write、Edit；Write 只管新建、Edit 只管修改/删除/移动，二者互不交叉。命令模式 :* 为字面前缀匹配，否则 * 与 ? 为通配符；文件路径支持 **、*、? 和 ~（路径规则内不展开环境变量，相对路径相对工作区根目录解析）。',
            '- additionalDirectories 支持 ${VAR} 环境变量（如 ${USERPROFILE} 回退用户目录，其它未设置或空值变量会暂时跳过并告警，不会展开成空路径）；目录只在 workspace-write 下获得写权限。',
            '- 写入权限文件会通过文件工具弹用户确认：必须等待用户确认，若用户拒绝（或 approval=never 拒绝）必须停止并说明原因，绝不要用 bash/pwsh 等 shell 命令绕过确认写权限文件。',
            `- 修改完成后必须执行只读校验命令并确认退出码为 0：node "${validatorScript}" "${filePath}"。若校验失败（退出码非 0）先修正再复验，通过后再向用户汇报修改内容与校验结果（插件文件监听会自动重载，也可提醒用户运行 /workspace-permission reload）。`,
          ].join('\n')
          const message = {
            id: randomUUID(),
            role: 'user' as const,
            content: [{ type: 'text' as const, text: messageText }],
            source: { kind: 'workspace-permission' },
          }
          if (typeof agent.followup === 'function') agent.followup(message)
          else agent.send!(message, 'next-turn', true)
          return {
            kind: 'success',
            text: '已将编辑请求与当前配置交给模型处理；模型写入权限文件时仍会请求你的确认。',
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
          sub !== '' && sub !== 'status'
            ? `未识别的子命令 "${sub}"，已显示当前状态。可用子命令：status、validate [路径]、reload。`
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
