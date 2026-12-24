import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export const USERPROFILE_TOKEN = '${USERPROFILE}'

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export function pathModule(platform: NodeJS.Platform): typeof path.win32 {
  return platform === 'win32' ? path.win32 : (path.posix as unknown as typeof path.win32)
}

/**
 * Expands ONLY the exact literal ${USERPROFILE} token.
 * No other variable syntax ($VAR, %VAR%, ${TEMP}) is expanded.
 */
export function expandUserProfile(
  raw: string,
  env: NodeJS.ProcessEnv = process.env,
  homedirFn: () => string = os.homedir,
): string {
  const home = env.USERPROFILE && env.USERPROFILE.trim() !== '' ? env.USERPROFILE : homedirFn()
  return raw.split(USERPROFILE_TOKEN).join(home)
}

/**
 * Returns the first unsupported `${...}` placeholder (including unclosed `${`),
 * or null when none exists besides exact `${USERPROFILE}`.
 */
export function findUnsupportedPlaceholder(raw: string): string | null {
  const withoutSupported = raw.split(USERPROFILE_TOKEN).join('')
  const start = withoutSupported.indexOf('${')
  if (start === -1) return null
  const end = withoutSupported.indexOf('}', start)
  return end === -1 ? withoutSupported.slice(start) : withoutSupported.slice(start, end + 1)
}

export function expandTilde(input: string, homedirFn: () => string = os.homedir): string {
  if (input === '~') return homedirFn()
  if (input.startsWith('~/') || input.startsWith('~\\')) return homedirFn() + input.slice(1)
  return input
}

export function realpathOrNull(target: string): string | null {
  try {
    return fs.realpathSync.native(target)
  } catch {
    return null
  }
}

export function canonicalPathBestEffort(
  target: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const pathApi = pathModule(platform)
  return realpathOrNull(target) ?? pathApi.resolve(target)
}

export function normalizeFsPath(
  target: string,
  platform: NodeJS.Platform = process.platform,
): string {
  return pathModule(platform).normalize(target)
}

/**
 * True iff `child` is equal to `parent` or located inside `parent`.
 */
export function isWithin(
  child: string,
  parent: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  const pathApi = pathModule(platform)
  const rel = pathApi.relative(pathApi.resolve(parent), pathApi.resolve(child))
  return rel === '' || (rel !== '..' && !rel.startsWith('..' + pathApi.sep) && !pathApi.isAbsolute(rel))
}

export type DirResolution =
  | {
      ok: true
      expanded: string
      candidate: string
      physical: string
    }
  | {
      ok: false
      kind: 'empty' | 'nul' | 'unsupported-env' | 'missing-dir' | 'not-directory' | 'realpath-failed'
      detail: string
      expanded?: string
      candidate?: string
    }

export function resolveAdditionalDirectory(
  raw: string,
  workspaceRoot: string,
  options: {
    env?: NodeJS.ProcessEnv
    platform?: NodeJS.Platform
    homedir?: () => string
  } = {},
): DirResolution {
  const platform = options.platform ?? process.platform
  const pathApi = pathModule(platform)
  const homedirFn = options.homedir ?? os.homedir
  if (typeof raw !== 'string' || raw.trim() === '') {
    return { ok: false, kind: 'empty', detail: '目录字符串为空' }
  }
  if (raw.includes('\0')) {
    return { ok: false, kind: 'nul', detail: '目录字符串包含非法 NUL 字符' }
  }
  const unsupported = findUnsupportedPlaceholder(raw)
  if (unsupported !== null) {
    return {
      ok: false,
      kind: 'unsupported-env',
      detail: `仅支持 \${USERPROFILE} 环境变量占位符，不支持 "${unsupported}"`,
    }
  }
  const expandedRaw = expandUserProfile(raw, options.env ?? process.env, homedirFn)
  const expanded = expandTilde(expandedRaw, homedirFn).trim()
  if (expanded === '') {
    return { ok: false, kind: 'empty', detail: '目录展开后为空' }
  }
  const candidate = pathApi.resolve(workspaceRoot, expanded)
  let stat: fs.Stats
  try {
    stat = fs.statSync(candidate)
  } catch (error) {
    const code = isPlainObject(error) && typeof error.code === 'string' ? error.code : 'IO_ERROR'
    return {
      ok: false,
      kind: 'missing-dir',
      detail: `目录当前不存在或无法访问（${code}），运行时会暂时跳过`,
      expanded,
      candidate,
    }
  }
  if (!stat.isDirectory()) {
    return {
      ok: false,
      kind: 'not-directory',
      detail: '目标路径存在但不是目录，运行时会跳过',
      expanded,
      candidate,
    }
  }
  const physical = realpathOrNull(candidate)
  if (physical === null) {
    return {
      ok: false,
      kind: 'realpath-failed',
      detail: '无法解析目录真实物理路径（realpath 失败），运行时会跳过',
      expanded,
      candidate,
    }
  }
  return { ok: true, expanded, candidate, physical }
}

export interface DirSafety {
  aclAllowed: boolean
  inWorkspace: boolean
  reason?: 'filesystem-root' | 'inside-workspace' | 'contains-temp-root' | 'dsh-temp-dir'
  detail?: string
}

export function classifyDirSafety(
  dir: string,
  workspaceRoot: string,
  options: { platform?: NodeJS.Platform; tmpDir?: string } = {},
): DirSafety {
  const platform = options.platform ?? process.platform
  const pathApi = pathModule(platform)
  const tmpInput = options.tmpDir ?? os.tmpdir()
  const wsCanonical = normalizeFsPath(canonicalPathBestEffort(workspaceRoot, platform), platform)
  const tmpCanonical = normalizeFsPath(canonicalPathBestEffort(tmpInput, platform), platform)
  const normalizedDir = normalizeFsPath(dir, platform)
  const fsRoot = pathApi.parse(normalizedDir).root

  if (pathApi.resolve(normalizedDir) === pathApi.resolve(fsRoot)) {
    return {
      aclAllowed: false,
      inWorkspace: false,
      reason: 'filesystem-root',
      detail: '不允许对文件系统根目录授予额外 ACL 写权限',
    }
  }
  if (isWithin(normalizedDir, wsCanonical, platform)) {
    return {
      aclAllowed: false,
      inWorkspace: true,
      reason: 'inside-workspace',
      detail: '目录位于工作区内部，workspace-write 下本就已可写，无需额外授权',
    }
  }
  if (isWithin(tmpCanonical, normalizedDir, platform)) {
    return {
      aclAllowed: false,
      inWorkspace: false,
      reason: 'contains-temp-root',
      detail: '该目录包含系统临时目录根（TMP/TEMP），为避免授权扩散到 DSH 私有临时目录而跳过 ACL；请指定具体子目录',
    }
  }
  if (isWithin(normalizedDir, tmpCanonical, platform)) {
    const rel = pathApi.relative(tmpCanonical, normalizedDir)
    const firstSegment = rel.split(pathApi.sep)[0] ?? ''
    if (firstSegment.toLowerCase().startsWith('dsh-')) {
      return {
        aclAllowed: false,
        inWorkspace: false,
        reason: 'dsh-temp-dir',
        detail: '目标位于 DSH 保留的 dsh-* 临时目录命名空间内，已跳过 ACL 授权',
      }
    }
  }
  return { aclAllowed: true, inWorkspace: false }
}

export function resolveValidateTargetPath(
  inputPath: string | undefined,
  workspaceRoot: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const pathApi = pathModule(platform)
  if (!inputPath || inputPath.trim() === '') {
    return pathApi.join(workspaceRoot, '.dsh', 'permission.json')
  }
  let cleaned = inputPath.trim()
  if (
    cleaned.length >= 2 &&
    ((cleaned.startsWith('"') && cleaned.endsWith('"')) ||
      (cleaned.startsWith("'") && cleaned.endsWith("'")))
  ) {
    cleaned = cleaned.slice(1, -1).trim()
  }
  const resolved = pathApi.resolve(workspaceRoot, cleaned)
  const hadTrailingSep = /[\\/]$/.test(cleaned)
  const base = pathApi.basename(resolved)
  if (base === '.dsh') return pathApi.join(resolved, 'permission.json')
  if (hadTrailingSep) return pathApi.join(resolved, '.dsh', 'permission.json')
  try {
    if (fs.statSync(resolved).isDirectory()) {
      return pathApi.join(resolved, '.dsh', 'permission.json')
    }
  } catch {
    // Non-existent path: treated as explicit file path unless base is .dsh or trailing slash.
  }
  return resolved
}

export function inferWorkspaceRootForFile(
  filePath: string,
  fallbackWorkspaceRoot: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const pathApi = pathModule(platform)
  const parent = pathApi.dirname(pathApi.resolve(filePath))
  if (pathApi.basename(parent) === '.dsh') return pathApi.dirname(parent)
  return fallbackWorkspaceRoot
}

/**
 * Normalizes a tool path argument for path-glob matching:
 * tilde expansion -> lexical resolve against workspaceRoot -> forward slashes.
 */
export function normalizeTargetPathForMatch(
  target: string,
  workspaceRoot: string,
  platform: NodeJS.Platform = process.platform,
  homedirFn: () => string = os.homedir,
): string {
  const pathApi = pathModule(platform)
  const expanded = expandTilde(target.trim(), homedirFn)
  const resolved = pathApi.resolve(workspaceRoot, expanded).replace(/\\/g, '/')
  if (resolved.length > 1 && resolved.endsWith('/')) {
    // Keep root forms like '/' and 'C:/'
    if (!/^[A-Za-z]:\/$/.test(resolved)) return resolved.slice(0, -1)
  }
  return resolved
}
