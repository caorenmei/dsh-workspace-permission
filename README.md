# 工作区权限 / Workspace permissions (`@caorenmei/dsh-workspace-permission`)

本 README 前一部分为中文快速上手与说明（插件详情页默认回退显示本文件），后一部分为 English guide。仓库内另有完整中文参考文档 `README.zh-CN.md`。

---

## 中文指南（快速上手与使用说明）

读取工作区 `<工作区>/.dsh/permission.json`（格式参考 Claude Code `settings.json` 的 `permissions`），在 DSH 沙盒模式下：

- **`additionalDirectories`**：让 `workspace-write` 模式下直接写入工作区外指定目录，无需提权（Windows 默认通过 DSH 自带 `AclWriteGrant` 同时让沙箱内 `pwsh`/`bash` 子进程可写）。
- **`allow` 中的命令规则（给子进程提权）**（如 `Bash(npm run build:*)`）：前台调用命中 `allow` 时，插件通过一个全局 `tools/execute` 监听器（不改工具注册项，对现有/新建 Agent 与热重载都立即生效）让子进程以 `allowTargetMode`（默认 `danger-full-access`）运行——不弹人工审批（`approval` 为 `ask` 或 `never` 均生效），且保留原生 job 注册、超时转后台、`job_output` 增量输出、`job_kill` 与取消清理语义（`ask` 下直接调用原生工具体并用一次性授权自动批准其内部提权审批、写 DSH 审批审计日志；`never` 下用 `ctx.jobs`+`ctx.shell` 实现等价 job 生命周期）。模型正常干净调用即可、无需手动传 `sandbox_permissions`。对模型显式传 `sandbox_permissions` 或后台任务等路径，仍保留原有语义与 `approval=ask` 提权自动批准兜底。命中口径与 `allowsEscalation` 简单字符串匹配一致：所有复合子段各自命中 `allow`、不碰 `deny`/`ask`、不含引号外 `>`/`<`（含 `2>&1`）或后台 `&`、无 `` ` ``/`$(`、引号闭合；`deny`/`ask` 始终优先。挂载状态与各 Agent 最近一次提权/回退原因可在 `/workspace-permission` 查看。
- **`deny` / `ask`**：硬拒绝（`ctx.tools.guard`）与执行前询问（`tools/pre-execute`），优先级 **`deny` > `ask` > `allow`**。

### 配置文件示例（`<workspace>/.dsh/permission.json`）

`<workspace>` 指会话当前工作目录（与沙箱 `workspaceRoot` 同源，不是 Git 根目录）。**文件或 `.dsh` 目录不存在时，插件绝不会自动创建任何文件或目录**，仅按无规则生效运行（本插件对 `permission.json` 始终只读）。

```json
{
  "permissions": {
    "allow": ["Bash(npm run build:*)", "Bash(git status)"],
    "deny": ["Bash(rm -rf *)", "Read(.env*)"],
    "ask": ["Bash(git push *)"],
    "additionalDirectories": [
      "${USERPROFILE}/.cache/my-tool",
      "../shared-config",
      "D:/build-cache"
    ]
  }
}
```

也兼容不带 `permissions` 外层的顶层写法，推荐使用上面的标准 `permissions` 外层。

### 命令规则匹配与提示词快照

命令匹配为简单字符串匹配，并支持 `cmd /c`、`bash -c`、`sh -c`、`pwsh -Command` 四种外壳剥壳后按内层命令匹配。系统提示词通过 `systemPrompt.section` 注入快照的格式与匹配规则说明（行配置 `promptHint: false` 可关闭这段静态说明），并通过 `systemPrompt.context` 按当前工作区生效规则输出 `<dsh-workspace-permission-command-list>` 的 Markdown 完整快照（`## allow`、`## ask`、`## deny` 三节，条目 `- tool | mode: command`）。DSH 自动按内容去重：规则不变不追加消息，变化时追加新快照，压缩折叠旧快照后自动补发最新列表。

### 权限文件本身的保护（内置规则，始终开启）

- 通过 DSH 文件工具（`write`/`edit`/`apply_patch`/`str_replace_editor` 的写操作）**新建、修改、删除或移动覆盖** `<workspace>/.dsh/permission.json` 时，一律在 `tools/pre-execute` 返回 **`ask`** 请求用户确认。
- 不依赖文件是否存在或格式是否正确（文件不存在时 Agent 想自己创建它也会先弹确认）；**不能被 `allow` 规则豁免，也不会被提权自动批准器放行**（`reason` 非提权前缀，直接交给人工应答器）。
- `approval=ask` 时弹人工确认；`approval=never` 时由 DSH 直接拒绝修改（fail-closed）。只读操作（`read`/`view`）和 `.dsh` 下其它文件不触发这条内置规则。
- 边界：仅按精确路径拦截文件工具；`pwsh`/`bash` 里脚本间接写文件不在此精确识别范围内（可自行配 `Bash` 的 `deny`/`ask` 规则）。

### 核心规则要点

- **`additionalDirectories` 环境变量（支持自定义 `${VAR}`）**：支持任意合法 `${变量名}`（如 `${SCCACHE_CACHE_DIR}`、`${USERPROFILE}`、`${TEMP}`），变量名须匹配 `[A-Za-z_][A-Za-z0-9_]*`，取 **DSH Host 进程 `process.env`**（`${USERPROFILE}` 为空时回退用户主目录）。只展开 `${...}` 花括号写法（`$HOME`/`%TEMP%` 不展开），单次非递归替换；Windows 下变量名大小写不敏感，POSIX 区分大小写。若某变量**未设置或为空串**，为避免拼出 `/cache` 这类根目录路径，该条目运行时会**暂时跳过并给警告（warning，格式仍算通过）**，环境补齐并重载后生效；若是 `${}`、`${1A}`、未闭合 `${FOO` 等**畸形占位符**，则判为**格式错误（error）**。路径开头还支持 `~`，相对路径相对会话 `<workspace>` 解析。注意：新设或修改系统环境变量后需重启 DSH Host 才会进入 Host `process.env`；终端 CLI 校验读的是运行 CLI 的那个终端环境。
- **生效范围**：`additionalDirectories` 只在 **`workspace-write`** 下授予写权限；**`read-only` 下不授予写权限**。Windows 下授权同时作用于内置文件工具和（默认）该工作区所有会话的 `workspace-write` 沙箱子进程（共享 `workspaceWriteSid`，插件按引用计数管理撤销）。
- **命令匹配**：`Bash(...)` 默认同时匹配 `bash` 和 `pwsh`（`bashMatchesPwsh: false` 可关闭）；`Pwsh(...)`/`PowerShell(...)` 只匹配 `pwsh`。末尾 `:*` 为前缀语义（`Bash(npm run test:*)` 匹配 `npm run test` 和 `npm run test --watch`，不匹配 `npm run testing`）；否则 `*` 匹配任意字符（含空格），`?` 匹配单字符，区分大小写。
- **路径匹配**：`Read(...)` 对应读取工具，`Write(...)` 对应新建/写入，`Edit(...)` 对应修改（`apply_patch` 按 `Add File` / `Update`/`Delete`/`Move to` 分别归入 `write`/`edit` 组，**`Write` 和 `Edit` 规则严格分组互不交叉匹配**）。支持 `**`（跨目录）、`*`（单段内）、`?`、`~` 和相对路径；Windows 下忽略大小写。
- **复合命令安全护栏**：命令在引号外拆分后，`deny` 任一段命中即拒（含提权调用，不弹审批直接拒绝）；`allow` 提权自动批准要求**所有**子段都命中 `allow` 且无 `deny`/`ask`，且**不含**反引号或 `$()` 命令替换、不含引号外重定向 `<`/`>` 或后台 `&`、引号闭合——任一不满足即交回正常人工审批，不自动批准。

### 命令：验证、编辑、重载与状态查看

在聊天输入框中运行（斜杠命令没有退出码，看首行 `✅` / `❌`）：

- `/workspace-permission validate [路径]` — **只读校验**磁盘当前文件（不改生效规则）：
  - 无参校验当前会话工作区的 `.dsh/permission.json`；也可传 `permission.json` 文件路径（带空格用英文引号包裹）、工作区目录（自动找 `.dsh/permission.json`）或 `.dsh` 目录。
  - 首行输出 `✅ 配置格式正确（0 个错误，N 个警告）` 或 `❌ 配置格式不正确（M 个错误，N 个警告）`，按 `[permissions.allow[0]]` 等字段路径逐条列出全部错误和警告；有错时或全空模板时附示例 JSON。
- `/workspace-permission edit [修改要求]` — 不带参数查看当前权限文件内容与用法；带自然语言修改要求时交给模型编辑（文件写入仍弹用户确认，改后跑只读校验脚本）。
- `/workspace-permission` — 查看当前会话生效状态、沙箱模式、生效审批策略、规则列表、`additionalDirectories` 每条展开与授权结果（含跳过原因、ACL 后端状态）与配置诊断（放在列表上方）。
- `/workspace-permission reload` — 立即重读磁盘文件并刷新授权/ACL（若有错误，首行会明确提示错误数或正在沿用 `last-good` 旧规则）。

在终端中校验（**纯只读，绝不删除或重建 `lib/`**）：

```powershell
# 方式一：直接调脚本（推荐，不依赖当前目录；lib/ 已构建好，无需再 build）
node "D:\Users\caoren\source\repos\dsh-workspace-permission\scripts\validate-permission.mjs" "D:\path\to\workspace"

# 方式二：在插件目录下用 npm run（-- 后传目标工作区或 permission.json 路径）
npm run validate -- "D:\path\to\workspace"
```

- 终端命令**无参**时默认检查**终端当前工作目录**下的 `.dsh/permission.json`（不同于斜杠无参校验会话工作区），建议显式传路径。
- **终端命令退出码**：`0` = 格式通过（可含警告）；`1` = 文件不存在、不可读或格式错误；`2` = 参数用法错误或尚未构建 `lib/`。CLI 使用默认 256 KiB 大小上限（自定义了行 `fileMaxBytes` 时以斜杠命令为准）。

### 错误（errors）与警告（warnings）怎么区分

- **`errors`（`ok: false` / 终端退出码 1，对应项运行时不生效）**：JSON 语法错误（附行列号）、根节点非对象、超文件大小上限、`permissions` 非对象、四个列表字段不是字符串数组、规则不是字符串/无括号/未知工具前缀（如 `WebFetch(*)`）/空括号/`:*` 空前缀/含 NUL；目录项为空串/含 NUL/含畸形 `${...}` 占位符（如 `${}`、`${1BAD}`、`${A-B}`、未闭合 `${FOO`）；以及**把 `"permissions"` 拼错成 `"permission"`**（少 `s` 判为错误，确保不会让你以为规则生效了）。
- **`warnings`（不影响 `ok` 和退出码，但逐条列出）**：未识别的字段名、顶层字段被 `permissions` 内同名字段覆盖、`additionalDirectories` 目录当前不存在（建好后会在后续回合自动补授权）或位于工作区内冗余或命中 ACL 安全禁区（仅跳过子进程 ACL，文件工具仍可写）、当前会话为 `read-only` 或插件关了 `windowsAclGrants` 的提示。
- **热更新 `last-good` 与磁盘校验的区别**：热更新时若 JSON 语法写坏，且本次运行此前加载过有效规则，运行中会话保留上一次有效规则防 ACL 抖动（若初次加载就是坏文件或此前不存在，则按空规则运行）；文件被删除回到无规则。两个 `validate` 校验入口始终读磁盘实时内容，因此永远反映文件当前的真实错误。

### Windows NTFS ACL 风险与停用行为（重要）

- Windows 上用官方 `AclWriteGrant` 给当前工作区受限令牌 SID 授权：与 DSH 自己给工作区授权同一实现，但会**在目录树上写入 Low 完整性标签**，首次大目录树会全树继承传播；撤销（引用归零、移除配置或停用插件）时官方 `revokeWrite` **不完全还原原 DACL**（如原 NULL DACL 会留下空 DACL）。
- 安全禁区（只给文件工具授权、跳过子进程 ACL 并说明原因）：文件系统根目录、包含 `TEMP` 根或其本身、以及 `TEMP` 下 `dsh-*` 目录。不需要子进程 ACL 可设插件行配置 `windowsAclGrants: false`。
- 停用/卸载插件会注销全部 `registerWritableRoot`、按引用计数撤销本插件 ACL 并关闭文件监听（不动 DSH 自己的工作区 ACE）。不要把宽松 `.dsh/permission.json` 放在不可信仓库里运行。

---

## English guide

Reads `<workspace>/.dsh/permission.json` (Claude Code-style `permissions`) to relax sandbox restrictions per workspace.

- **`additionalDirectories`**: direct writes outside the workspace in `workspace-write` mode without escalation (`registerWritableRoot` for harness file tools and POSIX sandboxes; on Windows also `AclWriteGrant` for sandboxed `pwsh`/`bash` subprocesses by default via `windowsAclGrants: true`).
- **`allow` command rules (child-process elevation)** (`Bash(...)`, `Pwsh(...)`): on foreground shell calls whose clean `command` matches `allow` (`allowsEscalation` rules: every compound segment matches an `allow` rule for that tool, no `deny`/`ask` match, no unquoted `>`/`<` including `2>&1` or background `&`, no backtick/`$(`, balanced quotes), a single global `tools/execute` around-dispatch listener elevates the child process to `allowTargetMode` (default `'danger-full-access'`, applied only when strictly wider than the standing mode) while keeping native job registration, timeout promotion to background jobs, `job_output` incremental output, `job_kill`, cancellation and process-tree cleanup. It never replaces tool registrations, so existing Agents, new Agents and in-flight `ToolStep`s across hot reload all keep working. Under `approval: ask` it invokes the native tool body with a one-shot `PolicyController` escalation grant auto-approved by our `approval/request` listener (no prompt, native audit log written, native job lifecycle 100% reused). Under `approval: never` (or a pre-spawn `SANDBOX_ESCALATION_REJECTED`/`UNAVAILABLE` fallback) it runs `ctx.shell` with `sandboxPolicy.mode = allowTargetMode` wrapped in an equivalent `ctx.jobs` foreground/promotion lifecycle. Model should call normally WITHOUT `sandbox_permissions`. Fallbacks that run the original path unchanged: explicit `sandbox_permissions` from the model (with `approval: ask` auto-approval still as backstop), `run_in_background: true`, remote `exec.host`, non-confining shell, or non-wider target mode. `deny` and `ask` always take precedence. Hook mount status and per-Agent last decision/fallback reason are shown by `/workspace-permission` (`status`).
- **Precedence**: `deny` (`ctx.tools.guard` + pre-execute backstop) > `ask` (`tools/pre-execute`, respects downstream decisions) > `allow`.

### Format & environment variables

File: `<workspace>/.dsh/permission.json` where `<workspace>` is `ctx.workingDirectory.get(session)` (sandbox workspace root). **The plugin never auto-creates this file or the `.dsh` directory when missing** — it runs with no rules (`missing`) and treats the permission file as strictly read-only.

**Built-in protection on the permission file itself**: creating, editing, deleting, or `Move to`-overwriting `<workspace>/.dsh/permission.json` via file tools (`write`/`edit`/`apply_patch`/`str_replace_editor` writes) always returns `{ kind: 'ask' }` from `tools/pre-execute` so the user confirms. It applies even if the file is missing or malformed, is never exempted by `allow` rules, and is never auto-approved by our escalation auto-approver (its `reason` is not an escalation reason, so it goes to human answerers). With `approval: never` DSH rejects the modification (fail-closed). Reads (`read`/`view`) and other `.dsh` files do not trigger this built-in rule. Limitation: precise path interception covers file tools only; arbitrary shell script writes cannot be pre-identified by exact path.

```json
{
  "permissions": {
    "allow": ["Bash(npm run build:*)"],
    "deny": ["Bash(rm -rf *)"],
    "ask": ["Bash(git push *)"],
    "additionalDirectories": ["${USERPROFILE}/.cache/my-tool"]
  }
}
```

- **`${VAR}` environment variables** in `additionalDirectories`: any `${NAME}` matching `[A-Za-z_][A-Za-z0-9_]*` is expanded from the **DSH Host process `process.env`** (e.g. `${SCCACHE_CACHE_DIR}`); `${USERPROFILE}` falls back to `os.homedir()` when unset/empty. Expansion is single-pass non-recursive (`$VAR` and `%VAR%` are literal). Windows variable lookup is case-insensitive (POSIX case-sensitive). Leading `~` also expands. **Unset or empty-string variables never expand to `''`** — to avoid turning `${UNSET}/cache` into `/cache`, the entry is skipped at runtime with a **warning** (format `ok` stays true), and applies once the env is present and reloaded. Malformed placeholders (`${}`, `${1A}`, `${A-B}`, unclosed `${FOO`) are format **errors**. New/changed OS environment variables require restarting the DSH Host process to appear in Host `process.env`; CLI validation reads the terminal process environment running the CLI.
- `additionalDirectories` grant writes only in `workspace-write`, never `read-only`. Directories are registered only as canonical `realpathSync.native` existing directories (preventing `SANDBOX_INVALID_ROOT` on other file calls); missing ones are retried later. Inside-workspace entries are skipped as redundant.
- Rules use `Tool(pattern)` only (`Bash`, `Pwsh`/`PowerShell`, `Read`, `Write`, `Edit`). `Bash` matches `bash` + `pwsh` (`bashMatchesPwsh` default `true`). Command trailing `:*` is prefix match; `*` matches anything including spaces. Path rules support `**`, `*`, `?`, `~`, relative to `<workspace>`; **`Write` and `Edit` are distinct non-overlapping groups** (`write`→`Write`, `edit`→`Edit`, `str_replace_editor` mapped by command, `apply_patch` `Add File`→`Write` vs `Update/Delete/Move`→`Edit`; a patch with both needs both rules to auto-approve).
- Compound command guardrails for `allow` escalation auto-approval: every quote-split segment must match `allow` and not `deny`/`ask`, and no backtick/`$(`, unbalanced quotes, empty segments, or unquoted `<`/`>`/`&` are allowed; otherwise `next()` defers to human prompt.

### Command matching and prompt snapshot

Command matching is simple string matching with unwrapping for the four wrapper prefixes `cmd /c`, `bash -c`, `sh -c`, `pwsh -Command` (up to two layers). A fixed guide to the snapshot format and matching rules is injected via `systemPrompt.section` (`promptHint: false` disables this static guide), while `systemPrompt.context` emits the complete Markdown snapshot `<dsh-workspace-permission-command-list>` (`## allow`, `## ask`, `## deny`, entries `- tool | mode: command`) from the session's currently effective rules. DSH deduplicates unchanged snapshots, appends a new complete snapshot on change, and re-emits after compaction shadows the previous snapshot.

### Commands

- `/workspace-permission validate [path]` — read-only fresh disk validation; prints `✅` / `❌` summary plus all itemized errors and warnings (`Write` vs `Edit` groups noted), and an example JSON on errors or when all lists are empty. Optional `[path]` can be a `permission.json` file (quotes supported), a workspace directory (checks `<dir>/.dsh/permission.json`), or a `.dsh` directory (checks `<dir>/permission.json`, even if `.dsh` does not exist yet).
- `/workspace-permission edit [instructions]` — with no argument, prints current file content and usage; with natural-language instructions, hands the edit request and current content to the model to edit via file tools (file writes still prompt for confirmation, followed by read-only validation).
- `/workspace-permission` — status summary (diagnostics shown near the top, effective approval policy shown with source, per-directory grant/skip reasons, Windows ACL backend status).
- `/workspace-permission reload` — immediate reload and grant refresh, with explicit header when errors were found or `last-good` is retained.

Terminal validation (**strictly read-only, never deletes or rebuilds `lib/`**):

```powershell
node "D:\path\to\dsh-workspace-permission\scripts\validate-permission.mjs" "D:\path\to\workspace"
npm run validate -- "D:\path\to\workspace"   # from the plugin directory
```

- CLI with no argument checks `./.dsh/permission.json` under the **terminal's current working directory** (unlike the slash command, which checks the session workspace). Pass an explicit path.
- Terminal exit codes: `0` format valid (warnings allowed), `1` missing/unreadable/format errors, `2` bad CLI usage or missing `lib/` build output (run `npm install && npm run build` once in a fresh checkout). CLI uses default 256 KiB `fileMaxBytes` cap; use the slash command if you customized that row config.

### Errors vs warnings & hot reload

- **Errors** (`ok: false`, exit `1`, item skipped at runtime): size limit exceeded, JSON syntax error (with line/column), non-object root, non-object `permissions`, non-array `allow`/`deny`/`ask`/`additionalDirectories` (that field treated as empty), non-string or malformed rule strings (bare `Bash`, unknown prefix like `WebFetch`, empty `Bash()`), NUL chars, empty/NUL dir strings, malformed `${...}` placeholders (`${}`, `${1A}`, `${A-B}`, unclosed `${FOO`), and the misspelled key `"permission"` (missing `s`).
- **Warnings** (do not affect `ok` or exit code): referenced `${VAR}` environment variables in `additionalDirectories` being unset or empty (entry temporarily skipped), unknown keys, top-level keys shadowed by `permissions.<key>`, currently missing directories, redundant inside-workspace directories, ACL safety exclusions on a directory (file-tool root still registered), `read-only` mode context, `windowsAclGrants: false` context.
- **Hot reload `last-good` vs disk validation**: on hot reload, file-level JSON/root/size errors keep the previous valid rule snapshot only if a valid snapshot was previously loaded in this runtime (initial invalid/missing files run empty rules; deleting the file resets to no rules). Both `validate` entry points always read live disk content. Diagnostics appear above rule lists in status output, and `reload` headers state when errors exist.

### Windows ACL caveats & uninstall

Windows `AclWriteGrant` writes a Low integrity label on target trees (first grant on large trees propagates inheritance); official `revokeWrite` does not fully restore a NULL DACL. ACL safety skips (file tools still get writable roots): filesystem root, `os.tmpdir()` itself or its ancestors, and `dsh-*` directories directly under `os.tmpdir()`. Refcounts are keyed by `(writeSid, canonicalDir)` so grants are only revoked when the last holder releases. Disabling/uninstalling the plugin releases all `registerWritableRoot` registrations, revokes its refcounted ACL grants, and closes watchers (leaving DSH's own workspace ACEs untouched). Only use broad rules in workspaces you trust.

## Row configuration (`cordis.patch.yml`)

```yaml
- id: workspace-permission
  name: '@caorenmei/dsh-workspace-permission'
  config:
    windowsAclGrants: true     # Windows subprocess NTFS ACL grants (default true)
    bashMatchesPwsh: true      # Bash(...) rules also match pwsh (default true)
    watchIntervalMs: 800       # file stat polling interval, 200..60000 ms (default 800)
    fileMaxBytes: 262144       # max permission.json bytes (default 256 KiB)
    promptHint: true           # static system prompt rule-format section (default true)
    elevateAllowedCommands: true # child-process auto elevation for foreground allow-matching commands (default true)
    allowTargetMode: danger-full-access # sandbox mode elevated allow child processes run in (default danger-full-access; or workspace-write)
```
