import os from 'node:os'
import { canonicalPathBestEffort, classifyDirSafety, normalizeFsPath, pathModule, resolveAdditionalDirectory } from './paths.js'

import type { Options } from './config.js'
import type { AclGrantManager } from './acl.js'
import type { PermissionStore, RuleSnapshot } from './store.js'
import type {
  AgentLike,
  LoggerLike,
  SandboxPolicyServiceLike,
  SessionLike,
  WorkingDirectoryServiceLike,
} from './types.js'

export type DirGrantStatus =
  | 'granted'
  | 'granted-fs-only'
  | 'skipped-workspace'
  | 'unsupported-env'
  | 'missing-dir'
  | 'acl-failed'

export interface DirGrantReport {
  raw: string
  expanded?: string
  resolved?: string
  status: DirGrantStatus
  detail?: string
}

interface SessionGrantState {
  session: SessionLike
  agent: AgentLike
  rootKey: string
  permissionFile: string
  detachStore: (() => void) | null
  fsDisposers: Map<string, () => void>
  aclReleases: Map<string, () => void>
  lastDirReport: DirGrantReport[]
  templateAttempted: boolean
  missingCandidates: string[]
  syncChain: Promise<void>
  disposed: boolean
}

export interface GrantCoordinatorOptions {
  options: Options
  logger: LoggerLike
  store: PermissionStore
  aclManager: AclGrantManager
  sandboxPolicy?: SandboxPolicyServiceLike | undefined
  getWorkingDirectory: (session: SessionLike) => WorkingDirectoryServiceLike | undefined
  platform?: NodeJS.Platform
}

export class GrantCoordinator {
  private readonly deps: GrantCoordinatorOptions
  private readonly platform: NodeJS.Platform
  private readonly sessions = new Map<SessionLike, SessionGrantState>()
  private disposed = false
  private lastMissingWarnKey = new Map<string, string>()

  constructor(deps: GrantCoordinatorOptions) {
    this.deps = deps
    this.platform = deps.platform ?? process.platform
  }

  resolveWorkspaceRoot(session: SessionLike, cwdOverride?: string): string {
    const pathApi = pathModule(this.platform)
    if (cwdOverride && cwdOverride.trim() !== '') return normalizeFsPath(pathApi.resolve(cwdOverride), this.platform)
    let candidate: string | undefined
    try {
      candidate = this.deps.getWorkingDirectory(session)?.get(session)
    } catch {
      candidate = undefined
    }
    if (!candidate) candidate = session.header.cwd
    if (!candidate && this.deps.sandboxPolicy) {
      try {
        candidate = this.deps.sandboxPolicy.resolve({ session }).workspaceRoot
      } catch {
        candidate = undefined
      }
    }
    if (!candidate) candidate = os.homedir()
    return normalizeFsPath(pathApi.resolve(candidate), this.platform)
  }

  permissionFileForRoot(workspaceRoot: string): string {
    return pathModule(this.platform).join(workspaceRoot, '.dsh', 'permission.json')
  }

  getSessionState(session: SessionLike): {
    workspaceRoot: string
    permissionFile: string
    report: DirGrantReport[]
    missingCandidates: string[]
  } {
    const state = this.sessions.get(session)
    if (state) {
      return {
        workspaceRoot: state.rootKey,
        permissionFile: state.permissionFile,
        report: state.lastDirReport,
        missingCandidates: state.missingCandidates,
      }
    }
    const wsRoot = this.resolveWorkspaceRoot(session)
    return {
      workspaceRoot: wsRoot,
      permissionFile: this.permissionFileForRoot(wsRoot),
      report: [],
      missingCandidates: [],
    }
  }

  private isRemoteSession(session: SessionLike): boolean {
    try {
      const wd = this.deps.getWorkingDirectory(session)
      return Boolean(wd?.host && wd.host(session))
    } catch {
      return false
    }
  }

  private enqueue(state: SessionGrantState, task: () => Promise<void>): Promise<void> {
    const next = state.syncChain.then(task)
    state.syncChain = next.catch(error => {
      this.deps.logger.warn(
        `[workspace-permission] session grant sync failed: ${error instanceof Error ? error.message : String(error)}`,
      )
    })
    return state.syncChain
  }

  syncForAgent(
    agent: AgentLike,
    opts: {
      allowCreateTemplate?: boolean
      cwdOverride?: string
      forceReload?: boolean
      signal?: AbortSignal
    } = {},
  ): Promise<void> {
    if (this.disposed) return Promise.resolve()
    let state = this.sessions.get(agent.session)
    if (!state) {
      const wsRoot = this.resolveWorkspaceRoot(agent.session, opts.cwdOverride)
      state = {
        session: agent.session,
        agent,
        rootKey: wsRoot,
        permissionFile: this.permissionFileForRoot(wsRoot),
        detachStore: null,
        fsDisposers: new Map(),
        aclReleases: new Map(),
        lastDirReport: [],
        templateAttempted: false,
        missingCandidates: [],
        syncChain: Promise.resolve(),
        disposed: false,
      }
      this.sessions.set(agent.session, state)
    }
    const targetState = state
    return this.enqueue(targetState, async () => {
      if (targetState.disposed || this.disposed) return
      const wsRoot = this.resolveWorkspaceRoot(agent.session, opts.cwdOverride)
      const filePath = this.permissionFileForRoot(wsRoot)
      const remote = this.isRemoteSession(agent.session)

      if (
        opts.allowCreateTemplate &&
        this.deps.options.createIfMissing &&
        !targetState.templateAttempted
      ) {
        targetState.templateAttempted = true
        if (!remote) {
          try {
            await this.deps.store.createTemplateIfMissing(filePath)
          } catch (error) {
            this.deps.logger.warn(
              `[workspace-permission] could not create starter permission.json at ${filePath}: ${error instanceof Error ? error.message : String(error)}`,
            )
          }
        }
      }

      // Re-read from disk on explicit sync so newly attached agents see current rules immediately.
      const snapshot = opts.forceReload !== false
        ? await this.deps.store.forceReload(filePath, wsRoot)
        : this.deps.store.getSnapshotSync(filePath, wsRoot)

      if (targetState.disposed || this.disposed || opts.signal?.aborted) return
      if (this.resolveWorkspaceRoot(agent.session) !== wsRoot && opts.cwdOverride === undefined) {
        // Session moved again while we awaited: skip stale commit; its move event queues fresh sync.
        return
      }

      // Bind (or rebind) store watcher for this session's permission file.
      if (targetState.permissionFile !== filePath || targetState.detachStore === null) {
        targetState.detachStore?.()
        targetState.permissionFile = filePath
        targetState.rootKey = wsRoot
        targetState.detachStore = this.deps.store.attach(
          filePath,
          wsRoot,
          agent.session,
          (changed: RuleSnapshot) => {
            if (targetState.disposed || this.disposed) return
            void this.enqueue(targetState, async () => {
              if (targetState.disposed || this.disposed) return
              await this.applySnapshot(targetState, changed, wsRoot)
            })
          },
        )
      } else {
        targetState.rootKey = wsRoot
      }

      await this.applySnapshot(targetState, snapshot, wsRoot)
    })
  }

  /** Re-sync missing-directory candidates (e.g. before a new model step). */
  recheckMissing(agent: AgentLike): void {
    const state = this.sessions.get(agent.session)
    if (!state) {
      // Session predates plugin activation (or reload): sync initial grants without creating templates.
      void this.syncForAgent(agent, { allowCreateTemplate: false, forceReload: false }).catch(() => {})
      return
    }
    if (state.disposed || state.missingCandidates.length === 0) return
    // Trigger async sync; performSync re-validates actual filesystem state.
    void this.enqueue(state, async () => {
      if (state.disposed || this.disposed) return
      const snapshot = this.deps.store.getSnapshotSync(state.permissionFile, state.rootKey)
      await this.applySnapshot(state, snapshot, state.rootKey)
    })
  }

  private async applySnapshot(
    state: SessionGrantState,
    snapshot: RuleSnapshot,
    wsRoot: string,
  ): Promise<void> {
    const options = this.deps.options
    const wantAcl = this.platform === 'win32' && options.windowsAclGrants

    const report: DirGrantReport[] = []
    const missingCandidates: string[] = []
    const desiredFs = new Set<string>()
    const desiredAcl = new Set<string>()
    const aclSkipDetail = new Map<string, string>()

    if (this.isRemoteSession(state.session)) {
      this.diffFs(state, desiredFs)
      this.diffAcl(state, desiredAcl)
      state.lastDirReport = []
      state.missingCandidates = []
      return
    }

    for (const raw of snapshot.set.rawValid.additionalDirectories) {
      const resolved = resolveAdditionalDirectory(raw, wsRoot, { platform: this.platform })
      if (!resolved.ok) {
        if (resolved.kind === 'unsupported-env') {
          report.push({ raw, status: 'unsupported-env', detail: resolved.detail })
        } else {
          missingCandidates.push(raw)
          report.push({ raw, status: 'missing-dir', detail: resolved.detail })
        }
        continue
      }
      const physical = resolved.physical
      const safety = classifyDirSafety(physical, wsRoot, { platform: this.platform })
      if (safety.inWorkspace) {
        report.push({
          raw,
          expanded: resolved.expanded,
          resolved: physical,
          status: 'skipped-workspace',
          detail: safety.detail,
        })
        continue
      }

      desiredFs.add(physical)
      if (wantAcl && safety.aclAllowed) {
        desiredAcl.add(physical)
      } else if (wantAcl) {
        aclSkipDetail.set(physical, safety.detail ?? 'ACL safety rule skipped this directory')
      }

      report.push({
        raw,
        expanded: resolved.expanded,
        resolved: physical,
        status: 'granted',
      })
    }

    // Apply harness writable roots synchronously first — never gated on ACL backend loading.
    this.diffFs(state, desiredFs)
    const aclBackend = wantAcl ? await this.deps.aclManager.ensureBackend() : null
    if (state.disposed || this.disposed) return
    if (!aclBackend) desiredAcl.clear()
    this.diffAcl(state, desiredAcl)

    // Annotate statuses with post-diff outcomes and safety notes.
    for (const item of report) {
      if (item.status !== 'granted' && item.status !== 'granted-fs-only') continue
      const phys = item.resolved!
      const fsOk = state.fsDisposers.has(phys)
      const aclApplied = state.aclReleases.has(phys)
      if (this.platform === 'win32') {
        if (!options.windowsAclGrants) {
          item.status = 'granted-fs-only'
          item.detail = '已注册文件工具可写根；插件配置 windowsAclGrants=false，沙箱子进程未授予 ACL'
        } else if (aclApplied && fsOk) {
          item.status = 'granted'
          item.detail = '已授予文件工具可写根及 Windows 沙箱进程 ACL（workspace-write 生效）'
        } else if (aclApplied && !fsOk) {
          item.status = 'acl-failed'
          item.detail = 'Windows 子进程 ACL 已授予，但 registerWritableRoot 注册失败'
        } else if (aclSkipDetail.has(phys)) {
          item.status = 'granted-fs-only'
          item.detail = `文件工具可写根${fsOk ? '已注册' : '注册失败'}；子进程 ACL 跳过：${aclSkipDetail.get(phys)}`
        } else {
          item.status = aclBackend ? 'acl-failed' : 'granted-fs-only'
          item.detail = aclBackend
            ? `文件工具可写根${fsOk ? '已注册' : '注册失败'}；ACL 授权失败（详情见 Host 日志）`
            : `文件工具可写根${fsOk ? '已注册' : '注册失败'}；ACL 后端不可用，沙箱命令子进程写入仍需提权`
        }
      } else {
        item.status = fsOk ? 'granted' : 'granted-fs-only'
        item.detail = fsOk
          ? '已注册 additionalWritableRoots（POSIX 沙箱进程与内置文件工具在 workspace-write 下均生效）'
          : 'registerWritableRoot 注册失败（详情见 Host 日志）'
      }
    }

    // Warn once per (session, missing description signature) so logs aren't spammed by pre-step checks.
    if (missingCandidates.length > 0) {
      const sig = JSON.stringify(report.filter(r => r.status === 'missing-dir').map(r => r.detail))
      const prevSig = this.lastMissingWarnKey.get(state.rootKey + '::' + String(state.session.id))
      if (prevSig !== sig) {
        this.lastMissingWarnKey.set(state.rootKey + '::' + String(state.session.id), sig)
        for (const item of report) {
          if (item.status === 'missing-dir') {
            this.deps.logger.warn(
              `[workspace-permission] skipping additionalDirectories entry "${item.raw}": ${item.detail}`,
            )
          }
        }
      }
    }

    state.lastDirReport = report
    state.missingCandidates = missingCandidates
  }

  private diffFs(state: SessionGrantState, desired: Set<string>): void {
    const sp = this.deps.sandboxPolicy
    if (!sp) return
    for (const [dir, dispose] of [...state.fsDisposers.entries()]) {
      if (!desired.has(dir)) {
        state.fsDisposers.delete(dir)
        try {
          dispose()
        } catch {
          // ignore disposer failure during sync
        }
      }
    }
    for (const dir of desired) {
      if (state.fsDisposers.has(dir)) continue
      try {
        const dispose = sp.registerWritableRoot(state.session, dir)
        state.fsDisposers.set(dir, dispose)
      } catch (error) {
        this.deps.logger.warn(
          `[workspace-permission] registerWritableRoot failed for ${dir}: ${error instanceof Error ? error.message : String(error)}`,
        )
      }
    }
  }

  private diffAcl(state: SessionGrantState, desired: Set<string>): void {
    for (const [dir, release] of [...state.aclReleases.entries()]) {
      if (!desired.has(dir)) {
        state.aclReleases.delete(dir)
        try {
          release()
        } catch {
          // release closure is non-throwing internally
        }
      }
    }
    if (desired.size === 0) return
    const canonicalWs = canonicalPathBestEffort(state.rootKey, this.platform)
    const sid = this.deps.aclManager.getWorkspaceWriteSid(canonicalWs)
    if (!sid) {
      // Backend unavailable: ensure nothing half-acquired remains.
      this.diffAclReleasesOnly(state, new Set())
      return
    }
    for (const dir of desired) {
      if (state.aclReleases.has(dir)) continue
      try {
        const release = this.deps.aclManager.acquireSync(sid, dir)
        state.aclReleases.set(dir, release)
      } catch (error) {
        this.deps.logger.warn(
          `[workspace-permission] Windows ACL grant failed for ${dir}: ${error instanceof Error ? error.message : String(error)}`,
        )
      }
    }
  }

  private diffAclReleasesOnly(state: SessionGrantState, desired: Set<string>): void {
    for (const [dir, release] of [...state.aclReleases.entries()]) {
      if (!desired.has(dir)) {
        state.aclReleases.delete(dir)
        try {
          release()
        } catch {
          // ignore
        }
      }
    }
  }

  syncBySession(session: SessionLike): void {
    const state = this.sessions.get(session)
    if (!state || state.disposed || this.disposed) return
    void this.syncForAgent(state.agent).catch(() => {})
  }

  releaseSession(session: SessionLike): void {
    const state = this.sessions.get(session)
    if (!state) return
    state.disposed = true
    this.sessions.delete(session)
    state.detachStore?.()
    state.detachStore = null
    for (const dispose of state.fsDisposers.values()) {
      try {
        dispose()
      } catch {
        // ignore
      }
    }
    state.fsDisposers.clear()
    for (const release of state.aclReleases.values()) {
      try {
        release()
      } catch {
        // ignore
      }
    }
    state.aclReleases.clear()
    state.lastDirReport = []
  }

  dispose(): void {
    if (this.disposed) return
    for (const session of [...this.sessions.keys()]) this.releaseSession(session)
    this.disposed = true
    this.lastMissingWarnKey.clear()
  }
}
