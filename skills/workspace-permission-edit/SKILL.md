---
name: workspace-permission-edit
description: 'Use when creating or editing <workspace>/.dsh/permission.json (allow, deny, ask, additionalDirectories, or ${ENV_VAR} entries) for the workspace-permission DSH plugin.'
---

# 配置工作区权限文件（.dsh/permission.json）

当用户要求配置当前工作区在沙盒模式下的权限规则时，创建或修改 **当前会话工作区根目录**下的 `.dsh/permission.json`（不是插件仓库目录，也不是全局 `~/.dsh`）。

## 先遵守这几条约束

- **只在用户明确要求时操作**：平时不要主动创建或修改 `permission.json`。插件本身绝不会自动创建它。
- **写入必弹确认（内置 `ask`）**：用文件工具新建或修改 `<工作区根>/.dsh/permission.json` 一定会向用户弹确认框。若被拒绝（用户拒绝或会话 `approval=never` 拒绝），**停止并说明原因，绝不要改用 `pwsh`/`bash` 命令绕过确认去写它**。
- **先读后改、一次写对**：
  - 文件已存在：先用 `read` 工具读取，再用 `edit` 做最小修改（或合并后 `write`），保留用户原有规则。
  - 文件不存在：直接用 `write` 写入（`write` 会自动创建 `.dsh` 父目录，无需先用 shell 建目录）。
  - 尽量一次写全正确内容，避免让用户连续点多次确认。

## 精简格式

```json
{
  "permissions": {
    "allow": ["Bash(npm run build:*)"],
    "deny": ["Bash(rm -rf *)", "Read(.env*)"],
    "ask": ["Bash(git push *)"],
    "additionalDirectories": ["${USERPROFILE}/.cache/my-tool", "${SCCACHE_CACHE_DIR}"]
  }
}
```

- **优先级**：`deny` > `ask` > `allow`。
  - `deny`：硬拒绝（含提权调用也不执行）。
  - `ask`：执行前向用户确认。
  - `allow`：在会话 `approval=ask` 时，自动批准模型带 `sandbox_permissions` 的沙箱**提权重试**。普通命令仍先在沙箱里跑、不会首次就脱离沙箱；`approval=never` 时提权仍被拒绝。复合命令需每一段都命中 `allow` 才会自动批准。
- **规则写法**：必须是 `Tool(pattern)` 且括号非空。前缀：`Bash`（默认同时匹配 `bash` 和 `pwsh`）、`Pwsh`/`PowerShell`（仅 `pwsh`）、`Read`、`Write`（新建/`write`/patch 新增）、`Edit`（修改/`edit`/patch 改删移；`Write` 与 `Edit` 互不交叉匹配）。不支持 `WebFetch` 等其它工具名。
- **通配语法**：命令末尾 `:*` 是前缀匹配（如 `Bash(npm run test:*)` 匹配 `npm run test` 开头但不匹配 `npm run testing`），否则 `*` 匹配任意字符、`?` 单字符，区分大小写。路径支持 `**`（跨目录）、`*`（单段内）、`~` 和相对工作区路径，Windows 忽略大小写（路径规则内不展开环境变量）。

## `additionalDirectories` 与环境变量

- 只在 **`workspace-write`** 沙箱模式下让目录可直接写入；**`read-only` 下不授予写权限**。
- 条目支持相对工作区路径、`~` 和 `${变量名}` 环境变量（例如 `${USERPROFILE}`、`${SCCACHE_CACHE_DIR}`、`${SCCACHE_CACHE_DIR}/cache`）：
  - 只展开 `${VAR}` 花括号形式（变量名 `[A-Za-z_][A-Za-z0-9_]*`）；`$VAR`、`%VAR%` 不展开。
  - 变量值取自 **DSH Host 进程的 `process.env`**（`${USERPROFILE}` 为空时回退用户主目录）。某个变量未设置或为空字符串时，该条会被暂时跳过并给 warning，不会拼出半个路径。
  - 若在终端临时设置变量后想让 Host 用到，需从该终端重启 DSH；新设系统环境变量后同样需要重启 DSH Host 进程。

## 写后校验与生效

写入成功（用户已批准）后，用终端工具运行插件自带的**只读校验脚本**（不改文件、不动插件 `lib/`）：

```sh
node "{{VALIDATOR_SCRIPT}}" "<刚写入的 permission.json 绝对路径>"
```

- **退出码 `0`**：格式通过。顺便看一下输出里的「警告」（如某环境变量未设置、或当前会话是 `read-only`），有重要限制就转述给用户。
- **退出码 `1`**：存在格式错误。按输出里的 `[permissions.allow[0]]` 等位置一次性合并修复后再校验（再次写文件会再确认一次，尽量合并成一次修改），直到退出码 `0`。
- **退出码 `2`**：参数或脚本构建产物问题，把输出报告给用户。

生效方式：写入成功后热更新会在约 1–2 秒内自动应用，规则修改无需重启。另外可以告诉用户：如需人工复核或立即重载，可以在**聊天输入框**输入 `/workspace-permission validate`、`/workspace-permission reload`、`/workspace-permission`（这些是用户在聊天框输入的斜杠命令，不要拿 shell 当命令执行）。
