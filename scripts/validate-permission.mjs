#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'

let formatValidationReport
let validatePermissionText
let inferWorkspaceRootForFile
let resolveValidateTargetPath
try {
  const v = await import('../lib/validate.js')
  const p = await import('../lib/paths.js')
  formatValidationReport = v.formatValidationReport
  validatePermissionText = v.validatePermissionText
  inferWorkspaceRootForFile = p.inferWorkspaceRootForFile
  resolveValidateTargetPath = p.resolveValidateTargetPath
} catch {
  console.error(
    '未找到插件编译产物 lib/（插件尚未构建或 lib 不完整）。\n请先在插件目录执行一次 npm install && npm run build，然后再运行校验命令（校验本身不会修改 lib/）。',
  )
  process.exit(2)
}

const args = process.argv.slice(2)

function printUsage() {
  console.log(`用法：
  node scripts/validate-permission.mjs [permission.json 文件路径 | 工作区目录路径 | .dsh 目录路径]
  （也可在插件目录运行：npm run validate -- [路径]）

说明：
  不传参数时检查“当前终端工作目录”下的 .dsh/permission.json（注意：聊天斜杠命令无参时检查的是会话工作区）。
  传入工作区目录时检查其下 .dsh/permission.json；传入 .dsh 目录（即使尚未存在）时检查其下 permission.json。
  本脚本只读校验，不会删除或重建 lib/。默认文件大小上限为 262144 字节（256 KiB）；若你修改了插件行 fileMaxBytes 配置，请以会话内 /workspace-permission validate 为准。
  退出码：0 表示格式正确（可以有警告）；1 表示文件不存在、不可读或存在格式错误；2 表示命令参数用法错误或产物未构建。`)
}

if (args.includes('--help') || args.includes('-h')) {
  printUsage()
  process.exit(0)
}
if (args.length > 1 || args.some(a => a.startsWith('-'))) {
  console.error('参数错误：最多只接受一个路径参数。\n')
  printUsage()
  process.exit(2)
}

const cwd = process.cwd()
const target = resolveValidateTargetPath(args[0], cwd)
const workspaceRoot = inferWorkspaceRootForFile(target, cwd)

let text
try {
  text = fs.readFileSync(target, 'utf8')
} catch (error) {
  const code = error && typeof error === 'object' && 'code' in error ? error.code : undefined
  if (code === 'ENOENT') {
    console.log(
      formatValidationReport(
        {
          ok: false,
          errors: [{ path: '<file>', message: '权限文件不存在' }],
          warnings: [],
          stats: { allow: 0, deny: 0, ask: 0, additionalDirectories: 0 },
        },
        target,
        {
          notFound: true,
          headerNote: `工作区基准目录：${workspaceRoot}`,
        },
      ),
    )
    process.exit(1)
  }
  const msg = error instanceof Error ? error.message : String(error)
  console.log(
    formatValidationReport(
      {
        ok: false,
        errors: [{ path: '<file>', message: `读取权限文件失败：${msg}` }],
        warnings: [],
        stats: { allow: 0, deny: 0, ask: 0, additionalDirectories: 0 },
      },
      target,
      { readError: true },
    ),
  )
  process.exit(1)
}

const result = validatePermissionText(text, {
  filePath: path.resolve(target),
  workspaceRoot,
  fileMaxBytes: 262_144,
  checkFileSystem: true,
})

console.log(
  formatValidationReport(result, target, {
    headerNote: `工作区基准目录：${workspaceRoot}`,
  }),
)
process.exit(result.ok ? 0 : 1)
