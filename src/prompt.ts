import { parseRuleString, type CompiledRule, type CompiledRuleSet } from './rules.js'
import type { PermissionStore } from './store.js'
import type { SessionLike, SystemPromptServiceLike } from './types.js'

/** Static systemPrompt.section text (fixed constant per lifetime). */
export const POLICY_SECTION_TEXT = [
  '# 工作区命令权限',
  '',
  '运行时上下文中的 `<dsh-workspace-permission-command-list>` 是工作区**命令权限规则的完整快照**，新列表完整取代旧列表（含摘要中的旧列表）。',
  '',
  '## 格式',
  '',
  '- 整体为 Markdown 文本，按 `## allow`、`## ask`、`## deny` 三节顺序排列。',
  '- 条目格式为 `- tool | mode: command`。',
  '- `tool` 取值：`bash`、`pwsh` 或 `bash|pwsh`（bash 与 pwsh 均可）。',
  '- `mode` 与 `command` 字段含义：',
  '  - `prefix`：`command` 为前缀文本。',
  '  - `exact`：`command` 为完整命令模式。',
  '  - `pattern`：`command` 为 glob 模式，含 `*` 或 `?`；其中 `*` 匹配任意字符序列，`?` 匹配单个字符。',
  '- 某节列表为空时，该节标题下不包含任何条目行。',
  '',
  '## 示例',
  '',
  '```',
  '<dsh-workspace-permission-command-list>',
  '## allow',
  '- bash|pwsh | prefix: ls -l',
  '- bash | exact: pwd',
  '- pwsh | pattern: ls *.txt',
  '',
  '## ask',
  '- bash|pwsh | prefix: git push',
  '',
  '## deny',
  '- bash | prefix: rm -rf',
  '</dsh-workspace-permission-command-list>',
  '```',
  '',
  '## 匹配规则',
  '',
  '- 外壳 `cmd /c`、`bash -c`、`sh -c`、`pwsh -Command` 会先剥壳再按内层命令匹配。',
  '- 不解析复杂的命令规则，只进行简单的字符串匹配。',
  '- 作为管道的右侧命令，或包装在脚本、重定向中导致匹配失败的写法，不会命中。',
  '',
  '## 执行规则',
  '',
  '- 优先级：`deny` > `ask` > `allow`。',
  '- 命中 `deny`：硬禁止执行。',
  '- 命中 `ask`：执行前请求用户确认。',
  '- 命中 `allow`：自动提权运行。',
  '- 均未命中：使用内置规则。',
].join('\n')

const LIST_OPEN_TAG = '<dsh-workspace-permission-command-list>'
const LIST_CLOSE_TAG = '</dsh-workspace-permission-command-list>'

function shellEntryLines(rules: readonly CompiledRule[]): string[] {
  const shellRules = rules.filter(r => r.family === 'Bash' || r.family === 'Pwsh')
  shellRules.sort((a, b) => (a.family !== b.family ? (a.family < b.family ? -1 : 1) : a.raw < b.raw ? -1 : a.raw > b.raw ? 1 : 0))
  const lines: string[] = []
  for (const r of shellRules) {
    const parsed = parseRuleString(r.raw)
    if (!parsed.ok) continue
    const p = parsed.pattern
    const tool = r.matchesBash && r.matchesPwsh ? 'bash|pwsh' : r.matchesBash ? 'bash' : 'pwsh'
    let mode: 'prefix' | 'exact' | 'pattern'
    let text: string
    if (p.endsWith(':*')) {
      mode = 'prefix'
      text = p.slice(0, -2).trimEnd()
    } else if (!p.includes('*') && !p.includes('?')) {
      mode = 'exact'
      text = p
    } else {
      mode = 'pattern'
      text = p
    }
    if (text === '') continue
    lines.push(`- ${tool} | ${mode}: ${text}`)
  }
  return lines
}

/** Complete snapshot body for systemPrompt.context, matching POLICY_SECTION_TEXT format. */
export function buildPermissionListContextText(set: CompiledRuleSet): string {
  return [
    LIST_OPEN_TAG,
    '## allow',
    ...shellEntryLines(set.allowRules),
    '',
    '## ask',
    ...shellEntryLines(set.askRules),
    '',
    '## deny',
    ...shellEntryLines(set.denyRules),
    LIST_CLOSE_TAG,
  ].join('\n')
}

export interface PromptContextDeps {
  store: PermissionStore
  getWorkspaceRoot: (session: SessionLike) => string
  getPermissionFile: (workspaceRoot: string) => string
}

export function registerPromptContexts(
  sp: SystemPromptServiceLike,
  deps: PromptContextDeps,
  options: { staticSection: boolean },
): () => void {
  const disposers: Array<() => void> = []
  if (options.staticSection) {
    const d = sp.section({
      name: 'workspace-permission:policy',
      order: 1015,
      text: POLICY_SECTION_TEXT,
      interpolate: false,
    })
    if (typeof d === 'function') disposers.push(d)
  }
  if (typeof sp.context === 'function') {
    const d = sp.context({
      name: 'workspace-permission:allow',
      order: 116,
      required: true,
      interpolate: false,
      text: (context) => {
        const session = context.session ?? context.agent?.session
        if (!session) return ''
        const wsRoot = deps.getWorkspaceRoot(session)
        const file = deps.getPermissionFile(wsRoot)
        const snap = deps.store.getSnapshotSync(file, wsRoot)
        return buildPermissionListContextText(snap.set)
      },
    })
    if (typeof d === 'function') disposers.push(d)
  }
  return () => {
    for (let i = disposers.length - 1; i >= 0; i--) {
      try { disposers[i]!() } catch { /* ignore */ }
    }
  }
}
