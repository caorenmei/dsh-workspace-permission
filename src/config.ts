import type { LoggerLike } from './types.js'

export interface Options {
  windowsAclGrants: boolean
  bashMatchesPwsh: boolean
  watchIntervalMs: number
  fileMaxBytes: number
  promptHint: boolean
  enableSkill: boolean
  elevateAllowedCommands: boolean
  allowTargetMode: 'workspace-write' | 'danger-full-access'
}

export const DEFAULT_OPTIONS: Options = {
  windowsAclGrants: true,
  bashMatchesPwsh: true,
  watchIntervalMs: 800,
  fileMaxBytes: 262_144,
  promptHint: true,
  enableSkill: true,
  elevateAllowedCommands: true,
  allowTargetMode: 'danger-full-access',
}

function readBoolean(
  source: Record<string, unknown>,
  key: keyof Options,
  fallback: boolean,
  logger?: LoggerLike,
): boolean {
  if (!(key in source)) return fallback
  const value = source[key]
  if (typeof value === 'boolean') return value
  logger?.warn(`[workspace-permission] invalid config.${key}: expected boolean, using default ${fallback}`)
  return fallback
}

function readBoundedNumber(
  source: Record<string, unknown>,
  key: keyof Options,
  fallback: number,
  min: number,
  max: number,
  logger?: LoggerLike,
): number {
  if (!(key in source)) return fallback
  const value = source[key]
  if (typeof value === 'number' && Number.isFinite(value) && value >= min && value <= max) {
    return Math.round(value)
  }
  logger?.warn(
    `[workspace-permission] invalid config.${key}: expected number in [${min}, ${max}], using default ${fallback}`,
  )
  return fallback
}

export function resolveOptions(raw: unknown, logger?: LoggerLike): Options {
  const source =
    raw !== null && typeof raw === 'object' && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : {}
  if (raw !== undefined && raw !== null && source !== raw) {
    logger?.warn('[workspace-permission] plugin config must be an object; falling back to defaults')
  }
  let allowTargetMode: Options['allowTargetMode'] = DEFAULT_OPTIONS.allowTargetMode
  if ('allowTargetMode' in source) {
    const rawMode = source.allowTargetMode
    if (rawMode === 'workspace-write' || rawMode === 'danger-full-access') {
      allowTargetMode = rawMode
    } else {
      logger?.warn(
        `[workspace-permission] invalid config.allowTargetMode: expected "workspace-write" or "danger-full-access", using default ${DEFAULT_OPTIONS.allowTargetMode}`,
      )
    }
  }

  return {
    windowsAclGrants: readBoolean(source, 'windowsAclGrants', DEFAULT_OPTIONS.windowsAclGrants, logger),
    bashMatchesPwsh: readBoolean(source, 'bashMatchesPwsh', DEFAULT_OPTIONS.bashMatchesPwsh, logger),
    watchIntervalMs: readBoundedNumber(
      source,
      'watchIntervalMs',
      DEFAULT_OPTIONS.watchIntervalMs,
      200,
      60_000,
      logger,
    ),
    fileMaxBytes: readBoundedNumber(
      source,
      'fileMaxBytes',
      DEFAULT_OPTIONS.fileMaxBytes,
      1_024,
      10_485_760,
      logger,
    ),
    promptHint: readBoolean(source, 'promptHint', DEFAULT_OPTIONS.promptHint, logger),
    enableSkill: readBoolean(source, 'enableSkill', DEFAULT_OPTIONS.enableSkill, logger),
    elevateAllowedCommands: readBoolean(
      source,
      'elevateAllowedCommands',
      DEFAULT_OPTIONS.elevateAllowedCommands,
      logger,
    ),
    allowTargetMode,
  }
}
