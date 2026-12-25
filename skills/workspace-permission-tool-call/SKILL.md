---
name: workspace-permission-tool-call
description: 'Use when invoking shell commands (bash/pwsh) covered by workspace .dsh/permission.json allow rules so the command string matches an allow rule (workspace-permission DSH plugin).'
---

# 按 allow 规则调用命令

- 需要时先 `read` `<workspace>/.dsh/permission.json` 查看当前 `allow` 规则（只读不弹确认）；按所选规则的形式写 `command`（区分精确匹配与 `:*`、`*` 通配，注意规则对应的 shell 工具 `bash`/`pwsh`）。
- 保持 `command` 干净直接以匹配 `allow`：换目录用工具的 `workdir` 参数而不是 `cd ... &&` 拼接，不要额外套壳或拼接管道、重定向（如 `2>&1`）等包装，避免命令字符串因此匹配不上规则。命中 `allow` 后子进程会直接提权运行，按这种干净写法正常调用即可，无需手动加提权参数。
