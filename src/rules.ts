import os from 'node:os'
import { expandTilde, isPlainObject, normalizeTargetPathForMatch, pathModule } from './paths.js'

export const SUPPORTED_RULE_PREFIXES = [
  'Bash',
  'Pwsh',
  'PowerShell',
  'Read',
  'Write',
  'Edit',
] as const

export type RulePrefix = (typeof SUPPORTED_RULE_PREFIXES)[number]
export type RuleKind = 'allow' | 'deny' | 'ask'
export type TargetGroup = 'read' | 'write' | 'edit'

export interface NormalizedPermissionInput {
  allow: string[]
  deny: string[]
  ask: string[]
  additionalDirectories: string[]
}

export type ParsedRule =
  | { ok: true; prefix: RulePrefix; pattern: string }
  | { ok: false; reason: string }

function preview(text: string, max = 120): string {
  const clean = text.replace(/\s+/g, ' ').trim()
  return clean.length > max ? clean.slice(0, max) + '…' : clean
}

export function parseRuleString(raw: string): ParsedRule {
  if (typeof raw !== 'string') return { ok: false, reason: '规则必须是字符串' }
  const trimmed = raw.trim()
  if (trimmed === '') return { ok: false, reason: '规则字符串不能为空' }
  if (trimmed.includes('\0')) return { ok: false, reason: '规则包含非法 NUL 字符' }

  const match = /^([A-Za-z_][A-Za-z0-9_]*)\(([\s\S]*)\)$/.exec(trimmed)
  if (!match) {
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(trimmed)) {
      return {
        ok: false,
        reason: `缺少括号与匹配模式，请写成 ${trimmed}(pattern)，例如 "${trimmed}(...)"`,
      }
    }
    return {
      ok: false,
      reason: `格式应为 Tool(pattern)，例如 "Bash(npm run *)"；当前："${preview(trimmed)}"`,
    }
  }

  const prefixRaw = match[1] ?? ''
  if (!(SUPPORTED_RULE_PREFIXES as readonly string[]).includes(prefixRaw)) {
    return {
      ok: false,
      reason: `不支持的规则工具前缀 "${prefixRaw}"；支持：Bash、Pwsh（或 PowerShell）、Read、Write、Edit`,
    }
  }
  const prefix = prefixRaw as RulePrefix
  const pattern = (match[2] ?? '').trim()
  if (pattern === '') {
    return { ok: false, reason: `"${prefix}(...)" 括号内匹配模式不能为空` }
  }
  if ((prefix === 'Bash' || prefix === 'Pwsh' || prefix === 'PowerShell') && pattern.endsWith(':*')) {
    const head = pattern.slice(0, -2).trimEnd()
    if (head === '') {
      return { ok: false, reason: `":*" 前缀匹配符前必须包含非空命令前缀` }
    }
  }
  return { ok: true, prefix, pattern }
}

export interface CommandSplit {
  segments: string[]
  hasSubstitution: boolean
  unbalancedQuotes: boolean
  hasEmptySegment: boolean
  /** Contains background '&' or redirection '<' / '>' outside quotes (not auto-approved for allow). */
  hasBackgroundOrRedirect: boolean
}

/**
 * Lightweight quote-aware splitter used for rule checks (never executed).
 * Splits on &&, ||, ;, |, newline and single '&' outside quotes.
 */
export function splitCommand(command: string): CommandSplit {
  // Conservative substitution check: any backtick or $( anywhere disables auto-approval.
  const hasSubstitution = command.includes('`') || command.includes('$(')

  const rawSegments: string[] = []
  let start = 0
  let quote: "'" | '"' | null = null
  let hasBackgroundOrRedirect = false

  const pushUntil = (endExclusive: number) => {
    rawSegments.push(command.slice(start, endExclusive))
  }

  for (let i = 0; i < command.length; i++) {
    const ch = command[i] ?? ''
    if (quote === "'") {
      if (ch === "'") quote = null
      continue
    }
    if (quote === '"') {
      if (ch === '\\') {
        i++ // skip escaped char conservatively inside double quotes
      } else if (ch === '"') {
        quote = null
      }
      continue
    }
    // normal state
    if (ch === '\\') {
      i++
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      continue
    }
    if (ch === '&') {
      if (command[i + 1] === '&') {
        pushUntil(i)
        i++
        start = i + 1
      } else {
        hasBackgroundOrRedirect = true
        pushUntil(i)
        start = i + 1
      }
      continue
    }
    if (ch === '|') {
      pushUntil(i)
      if (command[i + 1] === '|') i++
      start = i + 1
      continue
    }
    if (ch === ';' || ch === '\n') {
      pushUntil(i)
      start = i + 1
      continue
    }
    if (ch === '<' || ch === '>') {
      hasBackgroundOrRedirect = true
    }
  }
  pushUntil(command.length)

  const trimmed = rawSegments.map(s => s.trim())
  return {
    segments: trimmed,
    hasSubstitution,
    unbalancedQuotes: quote !== null,
    hasEmptySegment: trimmed.some(s => s === ''),
    hasBackgroundOrRedirect,
  }
}

const REGEX_SPECIAL = /[.*+?^${}()|[\]\\]/

function escapeRegExpChar(ch: string): string {
  return REGEX_SPECIAL.test(ch) ? '\\' + ch : ch
}

export function compileCommandPattern(pattern: string): (command: string) => boolean {
  if (pattern.endsWith(':*')) {
    const head = pattern.slice(0, -2).trimEnd()
    return (command: string) => {
      const t = command.trim()
      return t === head || t.startsWith(head + ' ') || t.startsWith(head + '\t')
    }
  }
  let body = ''
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i] ?? ''
    if (ch === '*') body += '[\\s\\S]*'
    else if (ch === '?') body += '[\\s\\S]'
    else body += escapeRegExpChar(ch)
  }
  const re = new RegExp('^' + body + '$')
  return (command: string) => re.test(command.trim())
}

/**
 * Compiles a path glob relative to workspaceRoot into a RegExp tested against
 * normalized forward-slash absolute target paths (see normalizeTargetPathForMatch).
 */
export function compilePathPattern(
  pattern: string,
  workspaceRoot: string,
  platform: NodeJS.Platform = process.platform,
  homedirFn: () => string = os.homedir,
): RegExp {
  const pathApi = pathModule(platform)
  const expanded = expandTilde(pattern, homedirFn)
  // pathApi.resolve preserves glob '*' and '?' while resolving '.'/'..' and relatives.
  let resolved = pathApi.resolve(workspaceRoot, expanded)
  if (platform === 'win32') resolved = resolved.replace(/\\/g, '/')
  if (resolved.length > 1 && resolved.endsWith('/') && !/^[A-Za-z]:\/$/.test(resolved)) {
    resolved = resolved.slice(0, -1)
  }

  let body = ''
  for (let i = 0; i < resolved.length; i++) {
    // Handle '/**' at very end: matches directory itself or anything under it.
    if (resolved.startsWith('/**', i) && i + 3 === resolved.length) {
      body += '(?:/.*)?'
      i = resolved.length
      break
    }
    if (resolved.startsWith('**/', i)) {
      body += '(?:[^/]+/)*'
      i += 2
      continue
    }
    if (resolved.startsWith('**', i)) {
      body += '.*'
      i++
      continue
    }
    const ch = resolved[i] ?? ''
    if (ch === '*') body += '[^/]*'
    else if (ch === '?') body += '[^/]'
    else body += escapeRegExpChar(ch)
  }
  return new RegExp('^' + body + '$', platform === 'win32' ? 'i' : '')
}

export interface CompiledRule {
  raw: string
  kind: RuleKind
  family: 'Bash' | 'Pwsh' | 'Read' | 'Write' | 'Edit'
  pathGroup?: TargetGroup
  matchesBash: boolean
  matchesPwsh: boolean
  testCommand?: (command: string) => boolean
  testNormalizedPath?: (normalizedPath: string) => boolean
}

export interface CompiledRuleSet {
  workspaceRoot: string
  platform: NodeJS.Platform
  bashMatchesPwsh: boolean
  allowRules: CompiledRule[]
  denyRules: CompiledRule[]
  askRules: CompiledRule[]
  rawValid: NormalizedPermissionInput
}

export interface CompileRuleSetOptions {
  workspaceRoot: string
  bashMatchesPwsh: boolean
  platform?: NodeJS.Platform
  homedir?: () => string
}

function compileRule(
  raw: string,
  kind: RuleKind,
  options: Required<Pick<CompileRuleSetOptions, 'bashMatchesPwsh' | 'platform' | 'homedir'>> & {
    workspaceRoot: string
  },
): CompiledRule | null {
  const parsed = parseRuleString(raw)
  if (!parsed.ok) return null
  const { prefix, pattern } = parsed
  if (prefix === 'Bash' || prefix === 'Pwsh' || prefix === 'PowerShell') {
    const family = prefix === 'Bash' ? 'Bash' : 'Pwsh'
    const matchesBash = prefix === 'Bash'
    const matchesPwsh =
      prefix === 'Bash' ? options.bashMatchesPwsh : true
    return {
      raw,
      kind,
      family,
      matchesBash,
      matchesPwsh,
      testCommand: compileCommandPattern(pattern),
    }
  }
  const pathGroup: TargetGroup =
    prefix === 'Read' ? 'read' : prefix === 'Write' ? 'write' : 'edit'
  const re = compilePathPattern(
    pattern,
    options.workspaceRoot,
    options.platform,
    options.homedir,
  )
  return {
    raw,
    kind,
    family: prefix,
    pathGroup,
    matchesBash: false,
    matchesPwsh: false,
    testNormalizedPath: (p: string) => re.test(p),
  }
}

export function compileRuleSet(
  input: NormalizedPermissionInput,
  options: CompileRuleSetOptions,
): CompiledRuleSet {
  const platform = options.platform ?? process.platform
  const homedir = options.homedir ?? os.homedir
  const ctx = {
    workspaceRoot: options.workspaceRoot,
    bashMatchesPwsh: options.bashMatchesPwsh,
    platform,
    homedir,
  }
  const compileList = (list: string[], kind: RuleKind): CompiledRule[] => {
    const out: CompiledRule[] = []
    for (const raw of list) {
      const rule = compileRule(raw, kind, ctx)
      if (rule) out.push(rule)
    }
    return out
  }
  return {
    workspaceRoot: options.workspaceRoot,
    platform,
    bashMatchesPwsh: options.bashMatchesPwsh,
    allowRules: compileList(input.allow, 'allow'),
    denyRules: compileList(input.deny, 'deny'),
    askRules: compileList(input.ask, 'ask'),
    rawValid: {
      allow: [...input.allow],
      deny: [...input.deny],
      ask: [...input.ask],
      additionalDirectories: [...input.additionalDirectories],
    },
  }
}

export type PathEntry = { path: string; group: TargetGroup }

export type ToolTargets =
  | { type: 'shell'; toolName: 'bash' | 'pwsh'; command: string }
  | { type: 'paths'; entries: PathEntry[] }

function asNonEmptyString(value: unknown): string | null {
  return typeof value === 'string' && value.trim() !== '' ? value : null
}

const PATCH_FILE_RE = /^\*{3}\s+(Add|Update|Delete)\s+File:\s*(.+?)\s*$/
const PATCH_MOVE_RE = /^\*{3}\s+Move to:\s*(.+?)\s*$/

export function parsePatchPaths(input: string): PathEntry[] {
  const entries: PathEntry[] = []
  const lines = input.split(/\r?\n/, 50_000)
  for (const line of lines) {
    const fileMatch = PATCH_FILE_RE.exec(line)
    if (fileMatch) {
      const op = fileMatch[1]
      const filePath = (fileMatch[2] ?? '').trim()
      if (filePath !== '') {
        entries.push({ path: filePath, group: op === 'Add' ? 'write' : 'edit' })
      }
      continue
    }
    const moveMatch = PATCH_MOVE_RE.exec(line)
    if (moveMatch) {
      const dest = (moveMatch[1] ?? '').trim()
      if (dest !== '') entries.push({ path: dest, group: 'edit' })
    }
  }
  return entries
}

export function extractToolTargets(toolName: string, args: unknown): ToolTargets | null {
  if (!isPlainObject(args)) return null
  if (toolName === 'bash' || toolName === 'pwsh') {
    const command = asNonEmptyString(args.command)
    return command === null ? null : { type: 'shell', toolName, command }
  }
  if (toolName === 'read') {
    const p = asNonEmptyString(args.file_path)
    return p === null ? null : { type: 'paths', entries: [{ path: p, group: 'read' }] }
  }
  if (toolName === 'write') {
    const p = asNonEmptyString(args.file_path)
    return p === null ? null : { type: 'paths', entries: [{ path: p, group: 'write' }] }
  }
  if (toolName === 'edit') {
    const p = asNonEmptyString(args.file_path)
    return p === null ? null : { type: 'paths', entries: [{ path: p, group: 'edit' }] }
  }
  if (toolName === 'str_replace_editor') {
    const p = asNonEmptyString(args.path)
    const command = typeof args.command === 'string' ? args.command : ''
    if (p === null) return null
    if (command === 'view') return { type: 'paths', entries: [{ path: p, group: 'read' }] }
    if (command === 'create') return { type: 'paths', entries: [{ path: p, group: 'write' }] }
    if (command === 'str_replace' || command === 'insert') {
      return { type: 'paths', entries: [{ path: p, group: 'edit' }] }
    }
    return null
  }
  if (toolName === 'apply_patch') {
    if (typeof args.input !== 'string') return null
    return { type: 'paths', entries: parsePatchPaths(args.input) }
  }
  return null
}

function shellRuleApplies(rule: CompiledRule, toolName: 'bash' | 'pwsh'): boolean {
  return toolName === 'bash' ? rule.matchesBash : rule.matchesPwsh
}

const SHELL_WRAPPER_RES: RegExp[] = [
  /^cmd\s+\/c\s+([\s\S]+)$/i,
  /^bash\s+-c\s+([\s\S]+)$/i,
  /^sh\s+-c\s+([\s\S]+)$/i,
  /^pwsh\s+-command\s+([\s\S]+)$/i,
]

/**
 * Unwrap up to 2 layers of the four supported shell wrapper prefixes only
 * (`cmd /c`, `bash -c`, `sh -c`, `pwsh -Command`). Unbalanced or empty results
 * are never unwrapped (fail closed).
 */
export function unwrapShellCommand(command: string): string {
  let current = command.trim()
  for (let depth = 0; depth < 2; depth++) {
    let next: string | null = null
    for (const re of SHELL_WRAPPER_RES) {
      const m = re.exec(current)
      if (!m) continue
      const rest = (m[1] ?? '').trim()
      if (!rest) continue
      let innerCandidate: string | null = null
      const first = rest[0]
      const last = rest[rest.length - 1]
      if ((first === '"' || first === "'") && last === first && rest.length >= 2) {
        const inner = rest.slice(1, -1).trim()
        if (inner && !splitCommand(inner).unbalancedQuotes) innerCandidate = inner
      }
      if (innerCandidate !== null) next = innerCandidate
      else if (!splitCommand(rest).unbalancedQuotes) next = rest
      if (next !== null) break
    }
    if (next === null || next === current) break
    current = next
  }
  return current
}

interface ShellMatchContext {
  segments: readonly string[]
  clean: boolean
  candidates: readonly string[]
}

function buildShellMatchContext(command: string): ShellMatchContext {
  const rawSplit = splitCommand(command)
  const unwrapped = unwrapShellCommand(command)
  const unwrappedSplit = unwrapped !== command.trim() ? splitCommand(unwrapped) : rawSplit

  // Candidate strings for whole-command deny/ask matching (order-insensitive pure OR).
  const seen = new Set<string>()
  const candidates: string[] = []
  const add = (s: string) => {
    if (!seen.has(s)) {
      seen.add(s)
      candidates.push(s)
    }
  }
  add(command)
  for (const seg of rawSplit.segments) if (seg !== '') add(seg)
  if (unwrapped !== command.trim()) {
    add(unwrapped)
    for (const seg of unwrappedSplit.segments) if (seg !== '') add(seg)
  }

  const clean =
    !unwrappedSplit.hasSubstitution &&
    !unwrappedSplit.unbalancedQuotes &&
    !unwrappedSplit.hasEmptySegment &&
    !unwrappedSplit.hasBackgroundOrRedirect &&
    unwrappedSplit.segments.length > 0

  return { segments: unwrappedSplit.segments, clean, candidates }
}

function hitsAnyRule(
  rules: readonly CompiledRule[],
  toolName: 'bash' | 'pwsh',
  values: readonly string[],
): CompiledRule | null {
  for (const rule of rules) {
    if (!shellRuleApplies(rule, toolName) || !rule.testCommand) continue
    for (const value of values) {
      if (rule.testCommand(value)) return rule
    }
  }
  return null
}

function segmentHitsRules(
  rules: readonly CompiledRule[],
  toolName: 'bash' | 'pwsh',
  seg: string,
): boolean {
  for (const rule of rules) {
    if (shellRuleApplies(rule, toolName) && rule.testCommand && rule.testCommand(seg)) return true
  }
  return false
}

export interface RuleHit {
  kind: RuleKind
  rule: string
}

function findRuleHit(
  set: CompiledRuleSet,
  targets: ToolTargets,
  shellContext?: ShellMatchContext,
): RuleHit | null {
  if (targets.type === 'shell') {
    const ctx = shellContext ?? buildShellMatchContext(targets.command)
    const deny = hitsAnyRule(set.denyRules, targets.toolName, ctx.candidates)
    if (deny) return { kind: 'deny', rule: deny.raw }
    const ask = hitsAnyRule(set.askRules, targets.toolName, ctx.candidates)
    return ask ? { kind: 'ask', rule: ask.raw } : null
  }
  const normalizedPaths = targets.entries.map(entry =>
    normalizeTargetPathForMatch(entry.path, set.workspaceRoot, set.platform),
  )
  for (const kind of ['deny', 'ask'] as const) {
    const list = kind === 'deny' ? set.denyRules : set.askRules
    for (let i = 0; i < targets.entries.length; i++) {
      const entry = targets.entries[i]!
      const norm = normalizedPaths[i]!
      for (const rule of list) {
        if (rule.pathGroup === entry.group && rule.testNormalizedPath && rule.testNormalizedPath(norm)) {
          return { kind, rule: rule.raw }
        }
      }
    }
  }
  return null
}

export function findDenyOrAsk(
  set: CompiledRuleSet,
  targets: ToolTargets,
): RuleHit | null {
  return findRuleHit(set, targets)
}

/**
 * True iff this tool call modifies (creates/edits/deletes) the session's
 * `<workspace>/.dsh/permission.json` via a file-mutation tool. Read-only calls
 * (`read`, `str_replace_editor view`) and sibling files never match.
 */
export function targetsPermissionFile(
  toolName: string,
  args: unknown,
  workspaceRoot: string,
  permissionFile: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  return targetsMatchPermissionFile(
    extractToolTargets(toolName, args),
    workspaceRoot,
    permissionFile,
    platform,
  )
}

export function targetsMatchPermissionFile(
  targets: ToolTargets | null,
  workspaceRoot: string,
  permissionFile: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (!targets || targets.type !== 'paths') return false
  const pathApi = pathModule(platform)
  const norm = (p: string): string => {
    const resolved = pathApi.resolve(workspaceRoot, p)
    return platform === 'win32' ? resolved.toLowerCase() : resolved
  }
  const wanted = norm(permissionFile)
  for (const entry of targets.entries) {
    if (entry.group === 'read') continue
    if (norm(entry.path) === wanted) return true
  }
  return false
}

/**
 * True iff this tool call's escalation is explicitly and safely covered by `allow`.
 */
export function allowsEscalation(set: CompiledRuleSet, targets: ToolTargets): boolean {
  if (targets.type === 'shell') {
    const ctx = buildShellMatchContext(targets.command)
    if (findRuleHit(set, targets, ctx) !== null || !ctx.clean) return false
    for (const seg of ctx.segments) {
      if (!segmentHitsRules(set.allowRules, targets.toolName, seg)) return false
      if (
        segmentHitsRules(set.denyRules, targets.toolName, seg) ||
        segmentHitsRules(set.askRules, targets.toolName, seg)
      ) {
        return false
      }
    }
    return true
  }

  if (findRuleHit(set, targets) !== null) return false
  if (targets.entries.length === 0) return false
  for (const entry of targets.entries) {
    const norm = normalizeTargetPathForMatch(entry.path, set.workspaceRoot, set.platform)
    const allowed = set.allowRules.some(
      rule => rule.pathGroup === entry.group && rule.testNormalizedPath?.(norm),
    )
    if (!allowed) return false
  }
  return true
}
