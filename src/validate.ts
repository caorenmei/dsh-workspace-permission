import {
  classifyDirSafety,
  isPlainObject,
  resolveAdditionalDirectory,
} from './paths.js'
import {
  parseRuleString,
  type NormalizedPermissionInput,
} from './rules.js'
import type { SandboxMode } from './types.js'

export interface ValidationIssue {
  path: string
  message: string
}

export interface ValidationResult {
  ok: boolean
  errors: ValidationIssue[]
  warnings: ValidationIssue[]
  stats: {
    allow: number
    deny: number
    ask: number
    additionalDirectories: number
  }
}

export interface ValidateOutcome extends ValidationResult {
  /** Only non-null when there is no file-level fatal error. Contains valid items only. */
  normalized: NormalizedPermissionInput | null
}

export interface ValidateOptions {
  filePath: string
  workspaceRoot: string
  fileMaxBytes: number
  env?: NodeJS.ProcessEnv
  platform?: NodeJS.Platform
  homedir?: () => string
  checkFileSystem?: boolean
  aclEnabled?: boolean
  sandboxMode?: SandboxMode
}

const KNOWN_TOP_KEYS = new Set([
  'permissions',
  'allow',
  'deny',
  'ask',
  'additionalDirectories',
])
const KNOWN_PERM_KEYS = new Set(['allow', 'deny', 'ask', 'additionalDirectories'])

export const EXAMPLE_PERMISSION_JSON = `{
  "permissions": {
    "allow": ["Bash(npm run build:*)"],
    "deny": ["Bash(rm -rf *)"],
    "ask": ["Bash(git push *)"],
    "additionalDirectories": ["\${USERPROFILE}/.cache/my-tool"]
  }
}`

class JsonPosError {
  constructor(
    readonly index: number,
  ) {}
}

/**
 * Minimal JSON grammar scanner used ONLY when JSON.parse fails and V8's message
 * omits line/column/position (Node 25 'Unexpected token' messages omit them).
 */
function findJsonErrorOffset(text: string): number {
  let i = 0
  const len = text.length
  const ws = (ch: string | undefined) => ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r'
  const skipWs = () => {
    while (i < len && ws(text[i])) i++
  }
  function fail(at: number = i): never {
    throw new JsonPosError(Math.min(Math.max(0, at), len))
  }

  const parseString = () => {
    if (text[i] !== '"') fail()
    i++
    while (i < len) {
      const c = text[i] ?? ''
      if (c === '"') {
        i++
        return
      }
      if (c === '\\') {
        i++
        const esc = text[i]
        if (esc === undefined) fail()
        if (esc === 'u') {
          for (let k = 0; k < 4; k++) {
            i++
            const hex = text[i]
            if (hex === undefined || !/[0-9a-fA-F]/.test(hex)) fail()
          }
        } else if (!'"\\/bfnrt'.includes(esc)) {
          fail()
        }
        i++
        continue
      }
      if (c.charCodeAt(0) < 0x20) fail()
      i++
    }
    fail(len)
  }

  const parseNumber = () => {
    const start = i
    if (text[i] === '-') i++
    if (text[i] === '0') {
      i++
    } else if (text[i] !== undefined && /[1-9]/.test(text[i]!)) {
      while (i < len && /[0-9]/.test(text[i]!)) i++
    } else {
      fail()
    }
    if (text[i] === '.') {
      i++
      if (!(text[i] !== undefined && /[0-9]/.test(text[i]!))) fail()
      while (i < len && /[0-9]/.test(text[i]!)) i++
    }
    if (text[i] === 'e' || text[i] === 'E') {
      i++
      if (text[i] === '+' || text[i] === '-') i++
      if (!(text[i] !== undefined && /[0-9]/.test(text[i]!))) fail()
      while (i < len && /[0-9]/.test(text[i]!)) i++
    }
    if (i === start) fail()
  }

  const parseValue = () => {
    skipWs()
    const ch = text[i]
    if (ch === undefined) fail(len)
    if (ch === '{') {
      i++
      skipWs()
      if (text[i] === '}') {
        i++
        return
      }
      while (true) {
        skipWs()
        if (text[i] !== '"') fail()
        parseString()
        skipWs()
        if (text[i] !== ':') fail()
        i++
        parseValue()
        skipWs()
        if (text[i] === ',') {
          i++
          continue
        }
        if (text[i] === '}') {
          i++
          return
        }
        fail()
      }
    }
    if (ch === '[') {
      i++
      skipWs()
      if (text[i] === ']') {
        i++
        return
      }
      while (true) {
        parseValue()
        skipWs()
        if (text[i] === ',') {
          i++
          continue
        }
        if (text[i] === ']') {
          i++
          return
        }
        fail()
      }
    }
    if (ch === '"') {
      parseString()
      return
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      parseNumber()
      return
    }
    if (text.startsWith('true', i)) {
      i += 4
      return
    }
    if (text.startsWith('false', i)) {
      i += 5
      return
    }
    if (text.startsWith('null', i)) {
      i += 4
      return
    }
    fail()
  }

  try {
    parseValue()
    skipWs()
    if (i < len) fail(i)
  } catch (error) {
    if (error instanceof JsonPosError) return error.index
  }
  return 0
}

function locateJsonError(message: string, text: string): string {
  const lineCol = /line (\d+) column (\d+)/i.exec(message)
  if (lineCol) return `第 ${lineCol[1]} 行第 ${lineCol[2]} 列`
  const posMatch = /position (\d+)/i.exec(message)
  const pos = posMatch ? Math.min(Number(posMatch[1]), text.length) : findJsonErrorOffset(text)
  const before = text.slice(0, pos)
  const line = before.split('\n').length
  const lastNl = before.lastIndexOf('\n')
  const col = pos - lastNl
  return `第 ${line} 行第 ${col} 列`
}

function shortValue(value: string): string {
  const clean = value.replace(/\s+/g, ' ').trim()
  return clean.length > 80 ? clean.slice(0, 80) + '…' : clean
}

export function validatePermissionText(
  text: string,
  options: ValidateOptions,
): ValidateOutcome {
  const errors: ValidationIssue[] = []
  const warnings: ValidationIssue[] = []
  const platform = options.platform ?? process.platform
  const checkFs = options.checkFileSystem !== false

  const emptyStats = () => ({
    allow: 0,
    deny: 0,
    ask: 0,
    additionalDirectories: 0,
  })

  if (Buffer.byteLength(text, 'utf8') > options.fileMaxBytes) {
    errors.push({
      path: '<file>',
      message: `文件大小超过上限 ${options.fileMaxBytes} 字节`,
    })
    return { ok: false, errors, warnings, stats: emptyStats(), normalized: null }
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch (error) {
    const rawMsg = error instanceof Error ? error.message : String(error)
    const where = locateJsonError(rawMsg, text)
    errors.push({
      path: '<file>',
      message: `JSON 语法错误${where ? `（${where}）` : ''}：${rawMsg}`,
    })
    return { ok: false, errors, warnings, stats: emptyStats(), normalized: null }
  }

  if (!isPlainObject(parsed)) {
    errors.push({
      path: '<file>',
      message: '根节点必须是 JSON 对象，例如 { "permissions": { "allow": [], ... } }',
    })
    return { ok: false, errors, warnings, stats: emptyStats(), normalized: null }
  }

  if ('permission' in parsed) {
    errors.push({
      path: 'permission',
      message: '字段名拼写错误：应为 "permissions" 而不是 "permission"（少写了 s），该字段下的规则不会生效',
    })
  }
  for (const key of Object.keys(parsed)) {
    if (!KNOWN_TOP_KEYS.has(key) && key !== 'permission') {
      warnings.push({
        path: key,
        message: `未识别的顶层字段 "${key}"，将被忽略`,
      })
    }
  }

  let permObj: Record<string, unknown> | undefined
  if ('permissions' in parsed) {
    if (isPlainObject(parsed.permissions)) {
      permObj = parsed.permissions
      for (const key of Object.keys(permObj)) {
        if (!KNOWN_PERM_KEYS.has(key)) {
          warnings.push({
            path: `permissions.${key}`,
            message: `permissions 内未识别的字段 "${key}"，将被忽略`,
          })
        }
      }
    } else {
      errors.push({
        path: 'permissions',
        message: '"permissions" 字段必须是 JSON 对象（本次运行时忽略该字段并检查顶层同名字段）',
      })
    }
  }

  for (const key of ['allow', 'deny', 'ask', 'additionalDirectories']) {
    if (permObj && key in permObj && key in parsed) {
      warnings.push({
        path: `permissions.${key}`,
        message: `顶层 "${key}" 字段同时存在且被 "permissions.${key}" 覆盖而忽略；建议只保留一处配置`,
      })
    }
  }

  const pick = (name: string): { value: unknown; label: string } | undefined => {
    if (permObj && name in permObj) return { value: permObj[name], label: `permissions.${name}` }
    if (name in parsed) return { value: parsed[name], label: name }
    return undefined
  }

  const valid: NormalizedPermissionInput = {
    allow: [],
    deny: [],
    ask: [],
    additionalDirectories: [],
  }

  for (const key of ['allow', 'deny', 'ask'] as const) {
    const picked = pick(key)
    if (!picked) continue
    if (!Array.isArray(picked.value)) {
      errors.push({ path: picked.label, message: '必须是字符串数组（运行时该字段按空数组处理）' })
      continue
    }
    for (let i = 0; i < picked.value.length; i++) {
      const item = picked.value[i]
      const itemPath = `${picked.label}[${i}]`
      if (typeof item !== 'string') {
        errors.push({ path: itemPath, message: '规则项必须是字符串（该项运行时不生效）' })
        continue
      }
      const parsedRule = parseRuleString(item)
      if (!parsedRule.ok) {
        errors.push({
          path: itemPath,
          message: `${parsedRule.reason}（当前值："${shortValue(item)}"，该项运行时不生效）`,
        })
        continue
      }
      valid[key].push(item)
    }
  }

  const dirPicked = pick('additionalDirectories')
  if (dirPicked) {
    if (!Array.isArray(dirPicked.value)) {
      errors.push({
        path: dirPicked.label,
        message: '必须是字符串数组（运行时该字段按空数组处理）',
      })
    } else {
      for (let i = 0; i < dirPicked.value.length; i++) {
        const item = dirPicked.value[i]
        const itemPath = `${dirPicked.label}[${i}]`
        if (typeof item !== 'string') {
          errors.push({ path: itemPath, message: '目录项必须是字符串（该项运行时不生效）' })
          continue
        }
        const resolved = resolveAdditionalDirectory(item, options.workspaceRoot, {
          env: options.env,
          platform,
          homedir: options.homedir,
        })
        if (!resolved.ok) {
          if (
            resolved.kind === 'empty' ||
            resolved.kind === 'nul' ||
            resolved.kind === 'invalid-env'
          ) {
            errors.push({
              path: itemPath,
              message: `${resolved.detail}（该项运行时不生效）`,
            })
            continue
          }
          // Static syntax passed, environment or filesystem not ready yet: keep item in
          // normalized so store/grants can apply it once available (missing-env also warns
          // unconditionally so status diagnostics surface it).
          valid.additionalDirectories.push(item)
          if (resolved.kind === 'missing-env') {
            warnings.push({ path: itemPath, message: resolved.detail })
          } else if (checkFs) {
            warnings.push({ path: itemPath, message: `${resolved.detail}（${resolved.expanded ?? item}）` })
          }
          continue
        }
        valid.additionalDirectories.push(item)
        if (checkFs) {
          const safety = classifyDirSafety(resolved.physical, options.workspaceRoot, { platform })
          if (!safety.aclAllowed && safety.reason) {
            warnings.push({
              path: itemPath,
              message:
                safety.reason === 'inside-workspace'
                  ? `${safety.detail}（路径：${resolved.physical}）`
                  : `${safety.detail}（该项不会授予 Windows 子进程 ACL，路径：${resolved.physical}）`,
            })
          }
        }
      }
    }
  }

  if (options.sandboxMode === 'read-only' && valid.additionalDirectories.length > 0) {
    warnings.push({
      path: '<context>',
      message: '当前会话处于 read-only 沙箱模式，additionalDirectories 不会授予写权限（需切换至 workspace-write）',
    })
  }
  if (platform === 'win32' && options.aclEnabled === false && valid.additionalDirectories.length > 0) {
    warnings.push({
      path: '<context>',
      message: '插件配置 windowsAclGrants=false：额外目录仅对内置文件工具直接可写，沙箱命令子进程写入仍需提权',
    })
  }

  const stats = {
    allow: valid.allow.length,
    deny: valid.deny.length,
    ask: valid.ask.length,
    additionalDirectories: valid.additionalDirectories.length,
  }

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    stats,
    normalized: valid,
  }
}

export function formatValidationReport(
  result: ValidationResult,
  filePath: string,
  options: { headerNote?: string; notFound?: boolean; readError?: boolean } = {},
): string {
  const lines: string[] = []
  if (options.notFound) {
    lines.push('❌ 权限文件不存在')
    lines.push(`文件路径：${filePath}`)
    if (options.headerNote) lines.push(options.headerNote)
    lines.push('', '最小合法配置示例：', EXAMPLE_PERMISSION_JSON)
    return lines.join('\n')
  }
  if (options.readError) {
    lines.push('❌ 无法读取权限文件')
    lines.push(`文件路径：${filePath}`)
    if (options.headerNote) lines.push(options.headerNote)
    for (const err of result.errors) lines.push(`  - [${err.path}] ${err.message}`)
    return lines.join('\n')
  }

  lines.push(
    result.ok
      ? `✅ 配置格式正确（0 个错误，${result.warnings.length} 个警告）`
      : `❌ 配置格式不正确（${result.errors.length} 个错误，${result.warnings.length} 个警告）`,
  )
  lines.push(`文件路径：${filePath}`)
  if (options.headerNote) lines.push(options.headerNote)
  lines.push(
    `有效条目数：allow=${result.stats.allow}，deny=${result.stats.deny}，ask=${result.stats.ask}，additionalDirectories=${result.stats.additionalDirectories}`,
  )

  if (result.errors.length > 0) {
    lines.push('', '错误（对应字段或条目在运行时不会生效）：')
    for (const err of result.errors) lines.push(`  - [${err.path}] ${err.message}`)
  }
  if (result.warnings.length > 0) {
    lines.push('', '警告（格式合法但需注意）：')
    for (const warn of result.warnings) lines.push(`  - [${warn.path}] ${warn.message}`)
  }
  if (!result.ok) {
    lines.push('', '最小合法配置示例：', EXAMPLE_PERMISSION_JSON)
  } else if (
    result.stats.allow === 0 &&
    result.stats.deny === 0 &&
    result.stats.ask === 0 &&
    result.stats.additionalDirectories === 0
  ) {
    lines.push('', '当前规则全部为空（不授予任何额外权限）。配置格式参考示例：', EXAMPLE_PERMISSION_JSON)
  }
  return lines.join('\n')
}
