import fs from 'node:fs'
import { createRequire } from 'node:module'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import type { LoggerLike } from './types.js'

export interface AclGrantHandle {
  add(dir: string): void
  dispose(): void
}

export interface AclBackend {
  workspaceWriteSid(workspaceRoot: string): string
  createGrant(writeSid: string): AclGrantHandle
}

function buildBackendFromModule(mod: Record<string, unknown>): AclBackend {
  const candidate =
    mod.AclWriteGrant === undefined && mod.default && typeof mod.default === 'object'
      ? (mod.default as Record<string, unknown>).AclWriteGrant
      : mod.AclWriteGrant
  const sidFn = mod.workspaceWriteSid

  const cls = candidate as
    | { create?: (writeSid: string) => { add(path: string, standing?: boolean): void; dispose(): void } }
    | undefined
  if (!cls || typeof cls.create !== 'function' || typeof sidFn !== 'function') {
    throw new Error('dsh-sandbox-windows-acl exports AclWriteGrant / workspaceWriteSid not found')
  }

  return {
    workspaceWriteSid: (workspaceRoot: string) =>
      (sidFn as (ws: string) => string)(workspaceRoot),
    createGrant: (writeSid: string): AclGrantHandle => {
      const g = cls.create!(writeSid)
      return {
        add: (dir: string) => g.add(dir, false),
        dispose: () => g.dispose(),
      }
    },
  }
}

/**
 * Candidate package.json anchors that locate DSH's own installation so Node's
 * CJS require(esm) loads the exact in-app package (same koffi native bindings)
 * without passing through custom ESM loader hooks or Electron file: protocol.
 */
export function installationAnchorCandidates(): Array<{ label: string; anchor: string }> {
  const out: Array<{ label: string; anchor: string }> = []
  if (process.env.DSH_INSTALL_DIR) {
    out.push({
      label: 'DSH_INSTALL_DIR',
      anchor: path.join(process.env.DSH_INSTALL_DIR, 'package.json'),
    })
  }
  const resourcesPath = (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath
  if (resourcesPath) {
    out.push({
      label: 'process.resourcesPath',
      anchor: path.join(resourcesPath, 'app.asar', 'dsh', 'package.json'),
    })
  }
  if (process.execPath) {
    out.push({
      label: 'process.execPath resources',
      anchor: path.join(path.dirname(process.execPath), 'resources', 'app.asar', 'dsh', 'package.json'),
    })
  }
  if (process.env.DSH_NODE_EXECUTABLE) {
    out.push({
      label: 'DSH_NODE_EXECUTABLE resources',
      anchor: path.join(
        path.dirname(process.env.DSH_NODE_EXECUTABLE),
        'resources',
        'app.asar',
        'dsh',
        'package.json',
      ),
    })
  }
  return out
}

export function loadDefaultAclBackendSync(attempts: string[] = []): AclBackend | null {
  for (const { label, anchor } of installationAnchorCandidates()) {
    try {
      if (!fs.existsSync(anchor)) {
        attempts.push(`${label}: anchor missing (${anchor})`)
        continue
      }
      const req = createRequire(anchor)
      const resolved = req.resolve('@deepseek-ai/dsh-sandbox-windows-acl')
      const mod = req(resolved) as Record<string, unknown>
      const backend = buildBackendFromModule(mod)
      attempts.push(`${label}: loaded via require (${resolved})`)
      return backend
    } catch (error) {
      attempts.push(`${label}: ${error instanceof Error ? error.message : String(error)}`)
    }
  }

  // Fallback: local require from plugin node_modules (if declared/installed locally).
  try {
    const localRequire = createRequire(import.meta.url)
    const mod = localRequire('@deepseek-ai/dsh-sandbox-windows-acl') as Record<string, unknown>
    const backend = buildBackendFromModule(mod)
    attempts.push('local createRequire: loaded')
    return backend
  } catch (error) {
    attempts.push(`local createRequire: ${error instanceof Error ? error.message : String(error)}`)
  }
  return null
}

export async function loadDefaultAclBackend(): Promise<AclBackend | null> {
  const attempts: string[] = []
  const syncBackend = loadDefaultAclBackendSync(attempts)
  if (syncBackend) return syncBackend

  // Last-resort fallback: dynamic import via resolved file URL, then bare specifier.
  for (const { label, anchor } of installationAnchorCandidates()) {
    try {
      if (!fs.existsSync(anchor)) continue
      const req = createRequire(anchor)
      const resolved = req.resolve('@deepseek-ai/dsh-sandbox-windows-acl')
      const mod = (await import(pathToFileURL(resolved).href)) as Record<string, unknown>
      const backend = buildBackendFromModule(mod)
      attempts.push(`${label}: loaded via dynamic import`)
      return backend
    } catch (error) {
      attempts.push(`${label} dynamic import: ${error instanceof Error ? error.message : String(error)}`)
    }
  }
  try {
    const spec = '@deepseek-ai/dsh-sandbox-windows-acl'
    const mod = (await import(spec)) as Record<string, unknown>
    return buildBackendFromModule(mod)
  } catch (error) {
    attempts.push(`bare import: ${error instanceof Error ? error.message : String(error)}`)
  }

  throw new Error(`All ACL backend load strategies failed:\n  - ${attempts.join('\n  - ')}`)
}

interface RefEntry {
  refs: number
  grant: AclGrantHandle
  sid: string
  dir: string
}

export interface AclGrantManagerOptions {
  logger: LoggerLike
  platform?: NodeJS.Platform
  loadBackend?: () => Promise<AclBackend | null> | AclBackend | null
  loadTimeoutMs?: number
}

export class AclGrantManager {
  private readonly options: AclGrantManagerOptions
  private readonly platform: NodeJS.Platform
  private backendPromise: Promise<AclBackend | null> | null = null
  private backend: AclBackend | null = null
  private loadFailed = false
  private lastError: string | null = null
  private readonly entries = new Map<string, RefEntry>()
  private disposed = false

  constructor(options: AclGrantManagerOptions) {
    this.options = options
    this.platform = options.platform ?? process.platform
  }

  /** Pre-load backend so subsequent acquireSync calls are fully synchronous. */
  ensureBackend(): Promise<AclBackend | null> {
    if (this.platform !== 'win32' || this.disposed) return Promise.resolve(null)
    if (this.backendPromise) return this.backendPromise
    const loader = this.options.loadBackend ?? (() => loadDefaultAclBackend())
    const timeoutMs = this.options.loadTimeoutMs ?? 10_000
    let timer: NodeJS.Timeout | undefined
    const timeoutPromise = new Promise<null>(resolve => {
      timer = setTimeout(() => {
        if (!this.backend) {
          this.loadFailed = true
          this.lastError = `ACL backend load timed out after ${timeoutMs}ms`
        }
        resolve(null)
      }, timeoutMs)
    })
    this.backendPromise = Promise.resolve()
      .then(() => loader())
      .then(backend => {
        if (timer !== undefined) clearTimeout(timer)
        if (this.disposed) return null
        this.backend = backend
        if (!backend) this.loadFailed = true
        return backend
      })
      .catch(error => {
        if (timer !== undefined) clearTimeout(timer)
        this.loadFailed = true
        this.lastError = error instanceof Error ? error.message : String(error)
        this.options.logger.warn(
          `[workspace-permission] failed to load @deepseek-ai/dsh-sandbox-windows-acl; extra directories will only apply to harness file tools. Cause: ${error instanceof Error ? error.message : String(error)}`,
        )
        this.backend = null
        return null
      })
      .then(result =>
        Promise.race([Promise.resolve(result), timeoutPromise]).then(raced => {
          if (timer !== undefined) clearTimeout(timer)
          return raced ?? null
        }),
      )
    return this.backendPromise
  }

  hasBackend(): boolean {
    return this.backend !== null
  }

  failedToLoad(): boolean {
    return this.loadFailed
  }

  getDiagnostics(): { loaded: boolean; failed: boolean; error?: string } {
    return {
      loaded: this.backend !== null,
      failed: this.loadFailed,
      ...(this.lastError ? { error: this.lastError } : {}),
    }
  }

  getWorkspaceWriteSid(workspaceRoot: string): string | null {
    return this.backend ? this.backend.workspaceWriteSid(workspaceRoot) : null
  }

  private keyOf(sid: string, dir: string): string {
    return this.platform === 'win32' ? `${sid}::${dir.toLowerCase()}` : `${sid}::${dir}`
  }

  /**
   * Synchronously acquire (refcount +1) or share an ACL write grant for (sid, dir).
   * Returns an idempotent release function. Requires ensureBackend() to have resolved non-null.
   */
  acquireSync(sid: string, dir: string): () => void {
    if (!this.backend) throw new Error('ACL backend not loaded or unavailable')
    if (this.disposed) throw new Error('ACL manager disposed')
    const key = this.keyOf(sid, dir)
    let entry = this.entries.get(key)
    if (!entry) {
      const grant = this.backend.createGrant(sid)
      try {
        grant.add(dir)
      } catch (error) {
        // Official contract: path is recorded before apply, so dispose cleans partial state.
        try {
          grant.dispose()
        } catch {
          // best-effort cleanup of partial grant
        }
        throw error
      }
      entry = { refs: 0, grant, sid, dir }
      this.entries.set(key, entry)
    }
    entry.refs++
    let released = false
    return () => {
      if (released) return
      released = true
      this.releaseKey(key)
    }
  }

  private releaseKey(key: string): void {
    const entry = this.entries.get(key)
    if (!entry) return
    entry.refs--
    if (entry.refs > 0) return
    // Remove from map FIRST so dispose() can never be invoked twice on the same grant.
    this.entries.delete(key)
    try {
      entry.grant.dispose()
    } catch (error) {
      this.options.logger.warn(
        `[workspace-permission] failed to revoke ACL grant on ${entry.dir}: ${error instanceof Error ? error.message : String(error)}`,
      )
    }
  }

  /** Used on plugin shutdown: force-release every held ACL entry. */
  releaseAll(): void {
    const all = [...this.entries.values()]
    this.entries.clear()
    for (const entry of all) {
      try {
        entry.grant.dispose()
      } catch (error) {
        this.options.logger.warn(
          `[workspace-permission] cleanup failed for ${entry.dir}: ${error instanceof Error ? error.message : String(error)}`,
        )
      }
    }
  }

  activeCount(): number {
    return this.entries.size
  }

  dispose(): void {
    if (this.disposed) return
    this.releaseAll()
    this.disposed = true
  }
}
