import fs from 'node:fs'
import path from 'node:path'
import { normalizeFsPath, pathModule } from './paths.js'
import { compileRuleSet, type CompiledRuleSet, type NormalizedPermissionInput } from './rules.js'
import type { LoggerLike, SandboxMode, SessionLike } from './types.js'
import {
  validatePermissionText,
  type ValidateOutcome,
} from './validate.js'

export interface PermissionStoreOptions {
  bashMatchesPwsh: boolean
  watchIntervalMs: number
  fileMaxBytes: number
  logger: LoggerLike
  platform?: NodeJS.Platform
  env?: NodeJS.ProcessEnv
}

export type SnapshotSource = 'file' | 'missing' | 'invalid' | 'last-good'

export interface RuleSnapshot {
  set: CompiledRuleSet
  validation: ValidateOutcome
  source: SnapshotSource
  loadedAt: number
  lastText: string | null
}

interface StoreEntry {
  key: string
  filePath: string
  workspaceRoot: string
  refs: number
  watcherActive: boolean
  snapshot: RuleSnapshot
  listeners: Set<(snapshot: RuleSnapshot) => void>
  timer: NodeJS.Timeout | null
  chain: Promise<void>
  lastErrorSig: string | null
  listener: (curr: fs.Stats, prev: fs.Stats) => void
}

function emptyInput(): NormalizedPermissionInput {
  return { allow: [], deny: [], ask: [], additionalDirectories: [] }
}

function makeOutcome(
  ok: boolean,
  errors: ValidateOutcome['errors'],
  normalized: NormalizedPermissionInput | null,
): ValidateOutcome {
  return {
    ok,
    errors,
    warnings: [],
    stats: { allow: 0, deny: 0, ask: 0, additionalDirectories: 0 },
    normalized,
  }
}

const STARTER_TEMPLATE =
  JSON.stringify(
    {
      permissions: {
        allow: [],
        deny: [],
        ask: [],
        additionalDirectories: [],
      },
    },
    null,
    2,
  ) + '\n'

export { STARTER_TEMPLATE }

export class PermissionStore {
  private readonly options: PermissionStoreOptions
  private readonly platform: NodeJS.Platform
  private readonly entries = new Map<string, StoreEntry>()
  private disposed = false

  constructor(options: PermissionStoreOptions) {
    this.options = options
    this.platform = options.platform ?? process.platform
  }

  private keyFor(filePath: string): string {
    const resolved = path.resolve(filePath)
    return this.platform === 'win32' ? resolved.toLowerCase() : resolved
  }

  private buildSnapshotFromText(
    text: string | null,
    filePath: string,
    workspaceRoot: string,
    previous: RuleSnapshot | null,
  ): RuleSnapshot {
    const wsRoot = normalizeFsPath(path.resolve(workspaceRoot), this.platform)
    if (text === null) {
      const set = compileRuleSet(emptyInput(), {
        workspaceRoot: wsRoot,
        bashMatchesPwsh: this.options.bashMatchesPwsh,
        platform: this.platform,
      })
      return {
        set,
        validation: makeOutcome(true, [], emptyInput()),
        source: 'missing',
        loadedAt: Date.now(),
        lastText: null,
      }
    }
    const validation = validatePermissionText(text, {
      filePath,
      workspaceRoot: wsRoot,
      fileMaxBytes: this.options.fileMaxBytes,
      platform: this.platform,
      env: this.options.env,
      checkFileSystem: false,
    })
    if (validation.normalized === null) {
      // File-level fatal error: initial load -> empty rules; reload -> keep last-good rules.
      if (previous && previous.source !== 'missing' && previous.source !== 'invalid') {
        return {
          ...previous,
          validation,
          source: 'last-good',
          loadedAt: Date.now(),
          lastText: text,
        }
      }
      const set = compileRuleSet(emptyInput(), {
        workspaceRoot: wsRoot,
        bashMatchesPwsh: this.options.bashMatchesPwsh,
        platform: this.platform,
      })
      return { set, validation, source: 'invalid', loadedAt: Date.now(), lastText: text }
    }
    const set = compileRuleSet(validation.normalized, {
      workspaceRoot: wsRoot,
      bashMatchesPwsh: this.options.bashMatchesPwsh,
      platform: this.platform,
    })
    return { set, validation, source: 'file', loadedAt: Date.now(), lastText: text }
  }

  private readSyncSafe(filePath: string): { text: string | null; readError?: string } {
    try {
      return { text: fs.readFileSync(filePath, 'utf8') }
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | null)?.code
      if (code === 'ENOENT') return { text: null }
      const msg = error instanceof Error ? error.message : String(error)
      return { text: null, readError: msg }
    }
  }

  private snapshotFor(entry: StoreEntry, raw: { text: string | null; readError?: string }): RuleSnapshot {
    if (raw.readError !== undefined) {
      const validation = makeOutcome(
        false,
        [{ path: '<file>', message: `读取权限文件失败：${raw.readError}` }],
        null,
      )
      if (entry.snapshot.source !== 'missing' && entry.snapshot.source !== 'invalid') {
        return {
          ...entry.snapshot,
          validation,
          source: 'last-good',
          loadedAt: Date.now(),
          lastText: entry.snapshot.lastText,
        }
      }
      return {
        ...entry.snapshot,
        validation,
        source: 'invalid',
        loadedAt: Date.now(),
      }
    }
    return this.buildSnapshotFromText(
      raw.text,
      entry.filePath,
      entry.workspaceRoot,
      entry.snapshot.source === 'missing' || entry.snapshot.source === 'invalid'
        ? null
        : entry.snapshot,
    )
  }

  private getOrCreateEntry(filePathInput: string, workspaceRootInput: string): StoreEntry {
    const filePath = normalizeFsPath(path.resolve(filePathInput), this.platform)
    const workspaceRoot = normalizeFsPath(path.resolve(workspaceRootInput), this.platform)
    const key = this.keyFor(filePath)
    let entry = this.entries.get(key)
    if (entry) return entry
    const raw = this.readSyncSafe(filePath)
    entry = {
      key,
      filePath,
      workspaceRoot,
      refs: 0,
      watcherActive: false,
      snapshot: {
        set: compileRuleSet(emptyInput(), {
          workspaceRoot,
          bashMatchesPwsh: this.options.bashMatchesPwsh,
          platform: this.platform,
        }),
        validation: makeOutcome(true, [], emptyInput()),
        source: 'missing',
        loadedAt: Date.now(),
        lastText: null,
      },
      listeners: new Set(),
      timer: null,
      chain: Promise.resolve(),
      lastErrorSig: null,
      listener: () => {
        this.scheduleReload(entry!)
      },
    }
    entry.snapshot = this.snapshotFor(entry, raw)
    this.entries.set(key, entry)
    return entry
  }

  private notify(entry: StoreEntry): void {
    for (const listener of [...entry.listeners]) {
      try {
        listener(entry.snapshot)
      } catch (error) {
        this.options.logger.warn(
          `[workspace-permission] watcher listener failed: ${error instanceof Error ? error.message : String(error)}`,
        )
      }
    }
  }

  private scheduleReload(entry: StoreEntry): void {
    if (this.disposed) return
    if (entry.timer !== null) clearTimeout(entry.timer)
    entry.timer = setTimeout(() => {
      entry.timer = null
      entry.chain = entry.chain
        .then(() => this.reloadEntry(entry))
        .catch(error => {
          this.options.logger.warn(
            `[workspace-permission] reload failed: ${error instanceof Error ? error.message : String(error)}`,
          )
        })
    }, 150)
  }

  private async reloadEntry(entry: StoreEntry): Promise<void> {
    if (this.disposed) return
    let raw: { text: string | null; readError?: string }
    try {
      const text = await fs.promises.readFile(entry.filePath, 'utf8')
      raw = { text }
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | null)?.code
      if (code === 'ENOENT') raw = { text: null }
      else raw = { text: null, readError: error instanceof Error ? error.message : String(error) }
    }
    const prevSnapshot = entry.snapshot
    const next = this.snapshotFor(entry, raw)
    const errs = next.validation.errors
    const sig = errs.map(e => `${e.path}:${e.message}`).join('|')
    const sigKey = sig === '' ? null : sig
    if (sigKey !== entry.lastErrorSig) {
      entry.lastErrorSig = sigKey
      if (errs.length > 0) {
        this.options.logger.warn(
          `[workspace-permission] ${entry.filePath}: ${errs.length} config error(s) (${next.source}); invalid items are skipped or previous rules kept. First: [${errs[0]!.path}] ${errs[0]!.message}`,
        )
      }
    }
    // Preserve reference when nothing material changed so listeners never churn on no-op reloads.
    if (prevSnapshot.lastText === next.lastText && prevSnapshot.source === next.source) {
      entry.snapshot = { ...prevSnapshot, validation: next.validation }
      return
    }
    entry.snapshot = next
    this.notify(entry)
  }

  getSnapshotSync(filePath: string, workspaceRoot: string): RuleSnapshot {
    return this.getOrCreateEntry(filePath, workspaceRoot).snapshot
  }

  getRulesSync(filePath: string, workspaceRoot: string): CompiledRuleSet {
    return this.getSnapshotSync(filePath, workspaceRoot).set
  }

  attach(
    filePath: string,
    workspaceRoot: string,
    session: SessionLike,
    onChange: (snapshot: RuleSnapshot) => void,
  ): () => void {
    const entry = this.getOrCreateEntry(filePath, workspaceRoot)
    if (this.disposed) return () => {}
    entry.refs++
    entry.listeners.add(onChange)
    if (!entry.watcherActive) {
      entry.watcherActive = true
      fs.watchFile(entry.filePath, { interval: this.options.watchIntervalMs, persistent: false }, entry.listener)
    }
    // Track session identity implicitly via disposer; keep reference to avoid unused param lint.
    void session
    let detached = false
    return () => {
      if (detached) return
      detached = true
      entry.listeners.delete(onChange)
      entry.refs = Math.max(0, entry.refs - 1)
      if (entry.refs === 0 && entry.watcherActive) {
        if (entry.timer !== null) {
          clearTimeout(entry.timer)
          entry.timer = null
        }
        fs.unwatchFile(entry.filePath, entry.listener)
        entry.watcherActive = false
      }
    }
  }

  /** Force reload from disk now (bypasses content-hash debounce). */
  forceReload(filePath: string, workspaceRoot: string): Promise<RuleSnapshot> {
    const entry = this.getOrCreateEntry(filePath, workspaceRoot)
    if (entry.timer !== null) {
      clearTimeout(entry.timer)
      entry.timer = null
    }
    const run = entry.chain.then(async () => {
      if (this.disposed) return
      await this.reloadEntry(entry)
    })
    entry.chain = run.catch(() => {})
    return run.then(() => entry.snapshot)
  }

  validateDiskFile(
    filePath: string,
    workspaceRoot: string,
    extra: { sandboxMode?: SandboxMode; aclEnabled?: boolean } = {},
  ): { exists: boolean; readError?: boolean; outcome: ValidateOutcome } {
    const normalizedPath = normalizeFsPath(path.resolve(filePath), this.platform)
    let text: string
    try {
      text = fs.readFileSync(normalizedPath, 'utf8')
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | null)?.code
      if (code === 'ENOENT') {
        return {
          exists: false,
          outcome: makeOutcome(false, [{ path: '<file>', message: '权限文件不存在' }], null),
        }
      }
      const msg = error instanceof Error ? error.message : String(error)
      return {
        exists: true,
        readError: true,
        outcome: makeOutcome(
          false,
          [{ path: '<file>', message: `读取权限文件失败：${msg}` }],
          null,
        ),
      }
    }
    const wsRoot = normalizeFsPath(path.resolve(workspaceRoot), this.platform)
    const outcome = validatePermissionText(text, {
      filePath: normalizedPath,
      workspaceRoot: wsRoot,
      fileMaxBytes: this.options.fileMaxBytes,
      platform: this.platform,
      env: this.options.env,
      checkFileSystem: true,
      sandboxMode: extra.sandboxMode,
      aclEnabled: extra.aclEnabled,
    })
    return { exists: true, outcome }
  }

  async createTemplateIfMissing(filePath: string): Promise<boolean> {
    try {
      await fs.promises.mkdir(pathModule(this.platform).dirname(filePath), { recursive: true })
      await fs.promises.writeFile(filePath, STARTER_TEMPLATE, { encoding: 'utf8', flag: 'wx' })
      return true
    } catch (error) {
      if ((error as NodeJS.ErrnoException | null)?.code === 'EEXIST') return false
      throw error
    }
  }

  /** Used by tests and diagnostics to inspect watcher refcount. */
  activeWatcherCount(): number {
    let count = 0
    for (const entry of this.entries.values()) if (entry.watcherActive) count++
    return count
  }

  dispose(): void {
    if (this.disposed) return
    this.disposed = true
    for (const entry of this.entries.values()) {
      if (entry.timer !== null) {
        clearTimeout(entry.timer)
        entry.timer = null
      }
      if (entry.watcherActive) {
        try {
          fs.unwatchFile(entry.filePath, entry.listener)
        } catch {
          // ignore watcher cleanup failures during teardown
        }
        entry.watcherActive = false
      }
      entry.listeners.clear()
      entry.refs = 0
    }
    this.entries.clear()
  }
}
