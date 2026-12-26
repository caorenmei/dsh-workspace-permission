# 工作区权限（`@caorenmei/dsh-workspace-permission`）

[English](README.md)

在 DSH 沙盒模式下按工作区读取 `<工作区>/.dsh/permission.json`（格式参考 Claude Code `settings.json` 的 `permissions` 字段），实现：

- **额外允许写入其它目录**（`additionalDirectories`）：在 `workspace-write` 模式下，无需提权即可写入工作区外的指定目录。
- **额外允许执行其它命令（给子进程提权）**（`allow` 中的 `Bash(...)` / `Pwsh(...)`）：前台调用命中 `allow` 规则时，插件直接让这次调用的**子进程以提权后的沙箱模式运行**（默认提升到 `danger-full-access`，由 `allowTargetMode` 控制），不经过审批弹窗（`approval` 为 `ask` 或 `never` 均生效），模型正常调用、无需手动传 `sandbox_permissions`。对模型主动传 `sandbox_permissions` 或后台任务等未走直接提权的路径，保留 `approval=ask` 下的提权自动批准作为兜底。
- **额外禁止或要求确认命令/路径**（`deny` / `ask`）：优先级为 **`deny` > `ask` > `allow`**。
- **热更新 + 格式校验命令**：改完 `permission.json` 自动生效；支持会话内斜杠命令与终端命令校验格式。

> **DSH 原生行为说明**：在 DSH 沙盒模式下，普通 `bash`/`pwsh` 命令本来就直接在沙箱内运行、不弹审批；只有当命令需要写沙箱外目录失败时，工具结果会提示模型用 `sandbox_permissions` 重试一次（这一次重试才会触发提权审批）。本插件正是针对这个提权审批与额外目录授权两个官方机制做扩展，**不改写工具参数、不静默改变日志中记录的命令**，所有自动批准都会写入 DSH 原生的 `approval/asked` + `approval/decided` 审计事件。

---

## 1. 权限文件位置与格式

- **路径**：`<workspace>/.dsh/permission.json`
  - `<workspace>` 指会话当前工作目录（`ctx.workingDirectory.get(session)`，与沙箱 `workspaceRoot` 同源），不是向上查找的 Git 根目录。
  - 会话移动工作目录时会自动切换并加载新目录下的 `.dsh/permission.json`。
  - **文件（或 `.dsh` 目录）不存在时，插件不会自动创建任何文件或目录**，仅按无规则生效（`missing`）运行。插件对 `permission.json` 本身始终只读，绝不替你写入或修改它。
- **格式**：

```json
{
  "permissions": {
    "allow": [
      "Bash(npm run build:*)",
      "Bash(git status)",
      "Pwsh(Get-ChildItem *)",
      "Write(../shared-types/**)"
    ],
    "deny": [
      "Bash(rm -rf *)",
      "Read(.env*)"
    ],
    "ask": [
      "Bash(git push *)"
    ],
    "additionalDirectories": [
      "${USERPROFILE}/.cache/my-tool",
      "../shared-config",
      "D:/build-cache"
    ]
  }
}
```

也兼容不带 `permissions` 外层的顶层写法（`{ "allow": [...], "additionalDirectories": [...] }`）。推荐使用带 `permissions` 的标准外层。

### 权限文件本身的保护规则（内置，始终生效）

- **不自动创建**：`<workspace>/.dsh` 目录或 `permission.json` 不存在时，插件绝不创建目录或文件。
- **修改弹 `ask`**：通过 DSH 文件工具（`write`、`edit`、`apply_patch`、`str_replace_editor` 的非只读命令）对当前会话 `<workspace>/.dsh/permission.json` 进行**新建、修改、删除或 `Move to` 覆盖**时，一律先返回 `ask` 请求用户确认：
  - 该保护不依赖 `permission.json` 是否存在或格式是否正确（文件不存在时 Agent 想自行创建它也会先弹确认）。
  - **不能被 `allow` 规则豁免**，也不会被本插件的提权自动批准器放行（`allow: ["Write(...)"]` 也不能跳过这个 `ask`）。
  - 会话 `approval` 策略为 `ask` 时弹人工确认（用户批准后才写入，热更新随之生效）；为 `never` 时由 DSH 直接拒绝该修改（不弹窗也不执行，fail-closed）。
  - 只读操作（`read`、`str_replace_editor` 的 `view`）和 `.dsh` 下的其它文件不触发这条内置规则；它也不会覆盖其它插件更严格的 `deny`/`ask` 决定。
- **边界说明**：该内置保护按精确文件路径拦截 DSH 文件工具；通过 `pwsh`/`bash` 脚本间接写文件无法用精确路径预先识别，不在此内置保护范围内（如有需要可自行在权限文件里加 `Bash` 的 `deny`/`ask` 规则）。

---

## 2. `additionalDirectories`：额外可写目录与环境变量

### 环境变量（支持自定义 `${VAR}`）

- 支持 `${变量名}` 花括号写法（变量名须匹配 `[A-Za-z_][A-Za-z0-9_]*`：字母或下划线开头，后跟字母、数字或下划线），例如 **`${SCCACHE_CACHE_DIR}`**、`${USERPROFILE}`、`${TEMP}` 等。
- 变量值取自 **DSH Host 进程的 `process.env`**（不是某次 shell 命令临时设的环境）。特殊地，`${USERPROFILE}` 在 Host `USERPROFILE` 未设置或为空时回退到用户主目录（`os.homedir()`）。
- 同一变量可在一条里出现多次（如 `"${USERPROFILE}/a/${USERPROFILE}"`），多条环境变量可混用（如 `"${SCCACHE_CACHE_DIR}/${USERPROFILE}"`）。替换是**单次非递归**的（变量值里若写了 `${X}` 不会二次展开）。
- **未定义或值为空字符串的变量不会展开成空串**：为避免 `"${UNSET}/cache"` 变成 `/cache` 根目录导致误放权，只要该条里引用了未设置/为空的变量，该条目在运行时就**整体暂时跳过并给出警告（warning，而非格式错误）**；在环境中补好变量并重载（或等下回合补检）后即可自动生效。
- **畸形占位符属于格式错误（error）**：如 `${}`、`${1BAD}`、`${MY-VAR}`（含连字符）、未闭合的 `${FOO`，会在校验中报 error 并在运行时跳过该条。
- **其它写法不展开**：`$HOME`（无花括号）、`%TEMP%` 只当作普通目录名字符，不做变量替换。
- **大小写规则**：Windows 下查找环境变量名不区分大小写（`${sccache_cache_dir}` 也能找到 `SCCACHE_CACHE_DIR`），Linux/macOS 区分大小写。
- 路径开头还支持 `~` 展开为用户主目录；相对路径相对会话 `<workspace>` 解析。
- **重要使用前提**：如果你在终端里临时 `$env:SCCACHE_CACHE_DIR = ...` 后想让沙箱用到它，需**从该终端启动/重启 DSH**，这样 Host `process.env` 才带有该变量；修改系统环境变量后也需要重启 DSH Host 进程。`/workspace-permission reload` 会重新读取当前 Host 的 `process.env`（并触发重新展开目录）。终端 CLI 校验脚本读取的是运行该 CLI 的那个终端进程的环境变量。

### 生效规则与边界

| 沙箱模式 | 内置 `write` / `edit` / `apply_patch` | 沙箱内 `pwsh` / `bash` 子进程 | 说明 |
|---|---|---|---|
| `workspace-write` | ✅ 额外目录直接可写（无需提权） | ✅ Windows 默认通过官方 `AclWriteGrant` 授权可直接写；Linux/macOS 通过 `additionalWritableRoots` 直接可写 | 主要生效场景 |
| `read-only` | ❌ 不可写 | ❌ 不可写 | DSH 原生 `read-only` 语义，插件不绕过（`allow` 提权自动批准仍可用） |
| `danger-full-access` | 本来就不受沙箱限制 | 本来就不受沙箱限制 | 无需授权 |

- **路径存在性与规范化**：插件只把 `realpathSync.native` 解析成功、且确认是目录的真实物理路径注册给 `registerWritableRoot`——这避免了 DSH 因符号链接别名拼写或不存在路径对**所有**文件写入抛出 `SANDBOX_INVALID_ROOT`。
  - 目录暂时不存在时会跳过，并在后续每个新模型回合（`agent/pre-step`）、权限文件变化或手动 `reload` 时自动重试。
- **去重与工作区内目录**：多个条目展开后指向同一真实目录只授权一次；位于 `<workspace>` 内部的目录本就在沙箱默认可写范围内，会跳过重复授权。

### Windows NTFS ACL 细节与风险（重要）

Windows 官方进程沙箱默认**忽略** `additionalWritableRoots`。为了让沙箱内的 `pwsh`/`bash` 也能直接写额外目录，本插件在 `workspace-write` 下使用 DSH 自带的 `@deepseek-ai/dsh-sandbox-windows-acl` 导出的 `AclWriteGrant` 给当前工作区的 `workspaceWriteSid` 授权：

- 与 DSH 自己给工作区授权调用的是同一段代码（精确 `GRANT_MASK`、不含 `WRITE_DAC`/`WRITE_OWNER`、附带 `Everyone` 的删除子项拒绝项、设置 Low 完整性标签、带 `LockFileEx` 锁）。
- **共享粒度**：`workspaceWriteSid` 按工作区真实路径哈希派生，因此同一工作区下**所有并行会话**的 `workspace-write` 沙箱进程都能写该目录（不能只对某一个会话的进程授权）。本插件按 `(writeSid, 目录)` 做**全局引用计数**：只要还有一个会话需要该目录，就不会提前撤销 ACL。
- **ACL 安全禁区**（命中时只给内置文件工具授权、跳过子进程 ACL 并给出警告说明）：
  - 文件系统根目录（如 `C:\`）；
  - 等于或包含系统临时目录根（`TMP`/`TEMP`）的目录——防止权限继承扩散到 DSH 私有 `dsh-*` 临时目录；
  - `TEMP` 下以 `dsh-` 开头的目录（`TEMP` 下其它普通子目录允许）。
- **官方撤销的已知限制**：停用插件、移除目录配置或会话释放导致引用计数归零时，插件会调用 `AclWriteGrant.dispose()` 撤销授权，但 DSH 官方 `revokeWrite` 存在已知限制（例如原本 NULL DACL 的目录会留下空 DACL 而不是恢复 NULL；在部分条件下 Low 标签会被清除；ACL 操作失败会记录警告但不影响其它目录清理）。首次对大目录树授权时官方 `grantWrite` 会做一次全树权限继承传播，大目录可能耗时数秒（与 DSH 给工作区授权一致）。
- 不需要 Windows 子进程 ACL 时，可在插件行 `config` 中设 `windowsAclGrants: false`。

---

## 3. `allow` / `deny` / `ask` 规则语法与工具映射

规则必须写成 `Tool(pattern)` 形式（不支持裸 `"Bash"` 这种无模式写法；不支持的规则会被跳过并在校验命令中报错）。

| 规则前缀 | 匹配工具 | 取值来源 |
|---|---|---|
| `Bash(...)` | `bash` 和 `pwsh`（默认 `bashMatchesPwsh: true`；设为 `false` 时仅 `bash`） | `args.command` |
| `Pwsh(...)` / `PowerShell(...)` | 仅 `pwsh` | `args.command` |
| `Read(...)` | `read`；`str_replace_editor`（`command: "view"`） | `file_path` 或 `path` |
| `Write(...)` | `write`；`str_replace_editor`（`create`）；`apply_patch` 的 `Add File` 路径 | `file_path` / `path` / patch 头 |
| `Edit(...)` | `edit`；`str_replace_editor`（`str_replace`/`insert`）；`apply_patch` 的 `Update File`、`Delete File`、`Move to` 路径 | 同上 |

注：DSH 文件沙箱本身不限制读取，`Read(...)` 的 `deny`/`ask` 由本插件在工具分发前拦截实现。

### 命令通配语法（区分大小写）

- **末尾 `:*`（Claude Code 前缀写法）**：如 `Bash(npm run test:*)` 匹配 `npm run test` 以及以 `npm run test `（空格或制表符）开头的命令；**不会**误匹配 `npm run testing`。
- **普通通配符**：`*` 匹配任意长度字符（含空格、换行），`?` 匹配单个字符，其它正则符号按字面匹配；对整个命令（`trim` 后）匹配。例如 `Bash(git *)` 匹配 `git commit -m "hello world"`。

### 文件路径通配语法

- 支持 `**`（跨任意层目录，含 0 层）、`*`（单个路径段内，不含 `/`）、`?`（单个非 `/` 字符）。
- 相对路径相对会话 `<workspace>` 解析；支持 `~`；Windows 下忽略大小写、自动统一 `\` 和 `/`；路径规则内**不**展开 `${VAR}` 环境变量（如需用户目录请用 `~` 或完整绝对路径）。
- 例子：`Write(../dist/**)` 匹配工作区同级 `dist` 目录下所有文件。

### 命令规则的提示词快照与外壳匹配

- 命令权限以完整快照 `<dsh-workspace-permission-command-list>` 注入对话上下文（Markdown 三节 `## allow`、`## ask`、`## deny`，条目为 `- tool | mode: command`）：由 `systemPrompt.context` 在每次模型请求前读取当前生效规则集生成，DSH 自动去重（规则不变不追加新消息，变化时只在对话尾部追加新快照，压缩折叠旧快照后自动补发最新列表）。
- 系统提示词 `systemPrompt.section` 同步提供该快照的格式与匹配规则说明（行配置 `promptHint: false` 可关闭这段静态说明）。
- 命令匹配为简单字符串匹配；对 `cmd /c`、`bash -c`、`sh -c`、`pwsh -Command` 四种外壳前缀会先剥壳（最多两层）再按内层命令参与匹配。
- **分组严格不互通**：`Write(...)` 只管写入/新建（`write` 工具、`str_replace_editor create`、patch 的 `Add File`），`Edit(...)` 只管修改/删除/移动（`edit` 工具、`str_replace_editor str_replace/insert`、patch 的 `Update/Delete/Move to`），`Read(...)` 只管读取（`read` 工具、`str_replace_editor view`）。一个同时含新增与修改文件的 `apply_patch` 若要 `allow` 自动批准提权，需要 `Write` 和 `Edit` 规则分别覆盖各自路径。

### 优先级与复合命令安全护栏

优先级固定为 **`deny` > `ask` > `allow`**：

1. **`deny`（硬拒绝）**：通过 `ctx.tools.guard` 执行（同步、单调、只否不放），在每次 `allow`（包括其它插件批准、人工审批通过）之后都会检查，无法被短路绕过；本插件 `tools/pre-execute` 也做了二次兜底。命令在引号外按 `&&`、`||`、`;`、`|`、`&`、换行拆段后，**完整命令或任一子段命中 `deny` 即拒绝整条命令**（防止 `echo ok && rm -rf ...` 绕过）。`apply_patch` 任一涉及路径命中即拒绝整个 patch。带 `sandbox_permissions` 提权的 `deny` 命令同样被拒绝，不会弹审批。
2. **`ask`（执行前询问）**：未命中 `deny` 时，命中 `ask` 规则会通过 `tools/pre-execute` 返回 `{ kind: 'ask' }`（先 `await next()` 并尊重后续插件如 Auto review 的拒绝结果）。`approval` 为 `ask` 时弹人工确认；为 `never` 时按 DSH 原生语义拒绝。
3. **`allow`（子进程提权 + 提权自动批准兜底）**：优先级仍为 `deny` > `ask` > `allow`（两者任一命中就不会自动提权）：
   - **主路径：子进程提权 + 原生 job 生命周期（`elevateAllowedCommands: true` 默认开启）**：插件通过一个全局 `tools/execute` 环绕监听器统一拦截 `bash`/`pwsh`（不替换工具注册项，因此热重载时已存在的 Agent、新建 Agent、进行中的 step、preset 组合和宿主工具视图都天然生效，不会出现 `ToolStep` 不匹配）。命中 `allow`（与下方 `allowsEscalation` 相同口径：所有复合子段各自命中 `allow`、不含引号外 `>`/`<`/`2>&1` 重定向或后台 `&`、无 `` ` `` 或 `$(`、引号闭合）且目标模式比当前模式严格更宽时，前台子进程直接以 `allowTargetMode`（默认 `'danger-full-access'`）执行：
     - `approval=ask`：直接调用本次调用的原生工具体（给它传 `sandbox_permissions: allowTargetMode`），其中触发的提权审批通过一次性授权被本插件 `approval/request` 自动批准（不弹窗，写 DSH 原生 `approval/asked`/`approval/decided` 审计日志）——因此 job 注册、超时转后台、`job_output` 增量输出、`job_kill`、取消与进程树清理全部保持 DSH 原生行为。
     - `approval=never`（或路径 A 在 spawn 前被审批服务拒绝/不可用时）：不调用审批服务，直接以 `sandboxPolicy.mode = allowTargetMode` 调 `ctx.shell`，并通过 `ctx.jobs` 完整复刻原生前台 job 等待、超时转后台（返回原生 `promoted` 输出格式）、增量 ring 输出、`job_kill` 与取消收尾语义。
   - **例外回退原工具流程的情况**：模型显式传了 `sandbox_permissions`、`run_in_background: true` 后台调用、远端执行主机（`exec.host` 非空）、执行器本身不施加沙箱、或 `allowTargetMode` 不比当前模式宽。显式传 `sandbox_permissions` 的前台调用会走下面的原有提权自动批准兜底（`approval=ask` 时写 DSH 审计日志；`never` 下按 DSH 规则拒绝）。安装/挂载失败和每个 Agent 最近一次提权/回退原因、错误详情可通过 `/workspace-permission`（或 `/workspace-permission status`）查看。
   - **兜底：提权自动批准（`approval=ask` 时）**：`tools/pre-execute` 在分发前缓存 `callId → 参数`；`approval/request`（`prepend` 注册，先于 UI 弹窗桥接器）仅在以下条件**全部满足**时返回 `'allowed-once'`：
   - 审批请求确实是沙箱提权（`reason` 以 `escalate sandbox to <mode>:` 或 `escalate sandbox to <mode> on ... in ...: ` 开头）；
   - `callId` 缓存命中且未过期（10 分钟 TTL，上限 2000 条），`toolName`、会话 ID 一致，且缓存的 `args.sandbox_permissions` **等于**本次提权目标模式；
   - 命令**所有**子段各自命中至少一条 `allow` 命令规则，且不命中任何 `deny`/`ask`；
   - 命令**不含**命令替换（任何反引号 `` ` `` 或 `$(`，一律交回人工）、不含未闭合引号、不含空命令段、引号外**不含**后台 `&` 或重定向 `<` / `>`；
   - 文件 `allow`（`Write(...)` / `Edit(...)`）要求工具涉及的所有路径全部命中**对应组**（写入组或修改组）的 `allow` 规则且不命中 `deny`/`ask`。
   - 任一条件不满足 → 调用 `next()` 交回正常人工审批或默认拒绝流程（不会自动批准，也不会报错中断）。

### 模式与审批策略对照表

表中「`allow` 命令」列描述主路径（前台干净命中 `allow` 的子进程直接提权，`allowTargetMode` 默认 `danger-full-access`；若当前模式已不比目标窄则按原模式运行）。显式 `sandbox_permissions` 兜底自动批准在 `never` 下不生效。

| 当前沙箱模式 | 会话 approval 策略 | `allow` 命中命令（前台直接提权） | `additionalDirectories` 写目录（无需提权） | `deny` / `ask` |
|---|---|---|---|---|
| `workspace-write` | `ask` | ✅ 子进程直接以 `allowTargetMode` 运行 | ✅ 生效 | ✅ 生效（`ask` 弹人工确认） |
| `workspace-write` | `never` | ✅ 子进程直接以 `allowTargetMode` 运行（无需审批） | ✅ 生效（无需提权） | ✅ `deny` 拒绝；`ask` 变为拒绝 |
| `read-only` | `ask` | ✅ 子进程直接以 `allowTargetMode` 运行 | ❌ 目录不授予写权限 | ✅ 生效 |
| `read-only` | `never` | ✅ 子进程直接以 `allowTargetMode` 运行（无需审批） | ❌ 目录不授予写权限 | ✅ 生效（`ask` 变为拒绝） |
| `danger-full-access` | `never` / `ask` | 本就全放行（直接走原流程） | 本就全放行 | ✅ 仍生效（与 Claude Code 的 deny 一致） |

---

## 4. 命令：验证、编辑、重载与状态查看

### 4.1 斜杠命令 `/workspace-permission`（会话聊天框内运行）

- `/workspace-permission`
  显示当前会话权限文件路径、加载状态（含是否处于 last-good 保护）、当前沙箱模式、approval 策略、所有有效 `allow`/`deny`/`ask` 规则、`additionalDirectories` 逐项展开与授权结果（含跳过/失败原因）、当前缓存诊断摘要。
- `/workspace-permission validate [路径]`
  **直接读取磁盘当前文件**做完整格式校验（只读、绕过缓存、不修改任何正在生效的规则或授权），一次性列出**全部错误和警告**：
  - 不传路径：校验当前会话 `<workspace>/.dsh/permission.json`。
  - 路径参数：支持文件路径（带空格可用英文引号包裹）、工作区目录（自动检查其 `.dsh/permission.json`）或 `.dsh` 目录（自动检查其下 `permission.json`）。
  - 输出首行明确给出 `✅ 配置格式正确（0 个错误，N 个警告）` 或 `❌ 配置格式不正确（M 个错误，N 个警告）`；有错误时附最小合法示例 JSON。
- `/workspace-permission edit [修改要求]`
  不带参数时查看当前权限文件原文与用法；带自然语言修改要求时交给模型用文件工具编辑（写入仍弹用户确认，改后跑只读校验脚本确认格式）。
- `/workspace-permission reload`
  立即重新读取磁盘文件（含按当前 Host `process.env` 重新展开 `${VAR}` 目录）并刷新所有目录授权与 ACL，然后输出最新状态摘要。

### 4.2 终端命令 `npm run validate` / `node scripts/validate-permission.mjs`（终端中使用）

校验命令是**纯只读**的，**不会删除或重建 `lib/`**（所以不会因为校验触发运行中插件重载）。

- 推荐直接给脚本传路径（不依赖你在哪个目录执行；插件已构建好 `lib/` 后无需再 build）：
  ```powershell
  node "D:\Users\caoren\source\repos\dsh-workspace-permission\scripts\validate-permission.mjs" "D:\path\to\workspace"
  ```
  （传 `permission.json` 文件路径、工作区目录或 `.dsh` 目录均可：传 `.dsh` 目录时自动取其中 `permission.json`，传工作区目录时自动取其下 `.dsh\permission.json`。）
- 或在插件目录内运行（`--` 后接要校验的目标路径）：
  ```powershell
  npm run validate -- "D:\path\to\workspace\.dsh\permission.json"
  ```
- **无参时的默认值**：终端命令无参时检查**终端当前工作目录**下的 `.dsh/permission.json`（因为终端没有“会话工作区”概念）；这与聊天斜杠命令 `/workspace-permission validate` 无参时检查**会话工作区**不同，建议终端使用时显式传入工作区路径。

**终端命令退出码**（注意：斜杠命令没有退出码，斜杠命令看首行 `✅`/`❌`）：

- `0`：格式正确（`errors` 为空；即使有 `warnings` 也返回 `0`）。
- `1`：文件不存在、文件不可读（如权限拒绝），或存在格式错误（`errors` 非空）。
- `2`：命令行参数用法错误（如传了超过 1 个路径参数），或插件尚未构建出 `lib/` 编译产物（此时会先提示执行一次 `npm install && npm run build`）。

补充说明：
- 若 `lib/` 尚未构建（例如刚 `git clone` 的干净目录），需先在插件目录执行一次 `npm install && npm run build`；本仓库交付时已构建好 `lib/`。
- CLI 使用默认文件大小上限 `262144` 字节（256 KiB）；若你在 `cordis.patch.yml` 自定义了插件行 `fileMaxBytes` 配置，请以会话内 `/workspace-permission validate`（自动读取行配置）为准。

### 错误（`errors`）与警告（`warnings`）判定标准

**`errors`（格式不正确，对应项在运行时不会生效，使退出码为 1 / `ok: false`）**：

- 文件超过 `fileMaxBytes`、JSON 语法错误（附行列号）、根节点不是 JSON 对象；
- `permissions` 字段不是对象；`allow`/`deny`/`ask`/`additionalDirectories` 不是字符串数组；
- 规则项不是字符串、缺少括号（裸 `"Bash"`）、工具前缀不在支持列表（如 `WebFetch(...)`）、括号内为空、`:*` 前没有命令前缀、含 NUL 字符；
- `additionalDirectories` 项为空串/纯空白、含 NUL、或含畸形 `${...}` 占位符（如 `${}`、`${1BAD}`、`${MY-VAR}`、未闭合 `${FOO`）；
- 出现拼写错误的 `"permission"` 字段（少了 `s`）：判为**格式错误**（因为里面的规则一条都不会生效）。

**`warnings`（语法格式合法，但运行时需注意；不影响 `ok` 和退出码 0）**：

- `additionalDirectories` 引用的某个 `${VAR}` 环境变量在环境中**未设置或为空字符串**（运行时暂时跳过该项，设置生效后重载即可）；
- 存在未识别的顶层/`permissions` 内字段；
- `additionalDirectories` 目录当前不存在、不是目录或 `realpath` 失败（目录建好后会自动补授权或 `reload`）；
- 目录位于工作区内部（冗余）、或不会授予 Windows 子进程 ACL（如 ACL 安全禁区）；
- 上下文提醒：当前会话为 `read-only`（额外目录不会授予写权限）或插件设了 `windowsAclGrants: false`。

> **热更新与校验的区别**：编辑文件时若 JSON 语法写坏了一半，只要本次运行中此前已经成功加载过有效规则，正在运行的会话就会**保留上一次有效规则**（`last-good`）避免授权抖动（若会话刚加载就是坏 JSON 或此前文件不存在，则按空规则 `invalid`/`missing` 运行；文件被删除则切回无规则状态）。而 `/workspace-permission validate` 和 `npm run validate` 永远读磁盘当前内容，因此能准确告诉你此刻文件里的错误。状态页会把诊断放在规则列表上方，并在截断处提示运行 `validate` 查看完整报告。

---

## 5. 热更新与生命周期

- 使用 `fs.watchFile`（默认每 `800ms` 一次 `stat` 轮询，`persistent: false`，防抖 150ms）监听每个被引用工作区的 `permission.json`：
  - 文件尚不存在、`.dsh` 目录后建、编辑器「写临时文件再改名」原子保存均能可靠触发；
  - 内容未变不重复处理；文件被删除立即回到无规则状态；
  - `additionalDirectories` 按 canonical 路径做 diff，**未变化的目录不会重复撤销/重授 ACL**。
- 按 Session 隔离：每个会话只受它自己当前工作区的权限文件影响（子代理会话若在相同工作区也会读取同一文件，其授权单独注册与释放）。
- 授权生命周期绑定在 `agent/created`、`working-directory/access`、`session/event`（`workspace-root/change`）、`agent/disposed` 与插件 `ctx.effect` 上；会话 resume / fork / compact 后会重新注册（`registerWritableRoot` 本身不持久化到会话日志）。
- **停用或卸载插件**：注销全部 `registerWritableRoot`、按引用计数释放并撤销本插件持有的 ACL 授权（不影响 DSH 自己给工作区授予的 ACL）、关闭全部文件监听、注销工具拦截与 `/workspace-permission` 命令。

---

## 6. 插件行配置（`cordis.patch.yml`）

默认挂载（bundle 自带 `cordis.patch.yml`）无需任何配置。需要调整默认值时，在用户 profile 的 `cordis.patch.yml` 中覆盖 `config`（插件内部对未给出的键自动补默认值）：

```yaml
- id: workspace-permission
  name: '@caorenmei/dsh-workspace-permission'
  config:
    windowsAclGrants: true      # Windows 下给 additionalDirectories 授子进程 NTFS ACL（默认 true）
    bashMatchesPwsh: true       # Bash(...) 规则同时匹配 pwsh（默认 true）
    watchIntervalMs: 800        # 文件 stat 轮询间隔毫秒，范围 200–60000（默认 800）
    fileMaxBytes: 262144        # 权限文件最大字节数（默认 262144 = 256 KiB）
    promptHint: true            # 是否注入权限列表格式与匹配规则的静态说明（默认 true）
    elevateAllowedCommands: true # 命中 allow 的前台命令子进程自动提权（默认 true）
    allowTargetMode: danger-full-access # allow 子进程提权到的沙箱模式（默认 danger-full-access，可选 workspace-write）
```

---

## 7. 安全须知与已知限制

1. **信任工作区**：`.dsh/permission.json` 是工作区内文件。若仓库作者放入宽松的 `allow` 或 `additionalDirectories`，在你信任该工作区并运行插件时会被自动采用。请像对待 Claude Code 的 `.claude/settings.json` 一样，只在可信仓库中放置宽松规则。内置护栏：复合命令逐段校验、禁止命令替换/重定向/后台符自动批准、`deny` 永不可被覆盖、`approval: never` 不可被覆盖、未设置或为空的环境变量拒绝展开成空路径。修改 `permission.json` 本身会弹内置 `ask` 确认。
2. **多插件监听顺序**：本插件以 `{ prepend: true }` 注册 `approval/request` 监听器以在 UI 弹窗前自动批准命中 `allow` 的提权。若其它第三方插件也用 `prepend` 抢占并直接返回结果而不调用 `next()`，先后注册顺序可能影响谁先生效。
3. **远端执行主机（remote exec host）**：当会话选择了非本地执行主机时，跳过本机 NTFS ACL 与本地目录写授权（远端沙箱策略本身也会剥离 `additionalWritableRoots`）；`allow`/`deny`/`ask` 命令与路径规则仍在 Host 侧执行。
4. **路径匹配是词法匹配**：文件 `allow`/`deny`/`ask` 路径基于参数路径解析（不解析目标文件的符号链接，因为新文件可能尚未创建）。符号链接绕过风险与常规权限规则一致，请避免用宽泛通配保护高价值目录。
