import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  POLICY_SECTION_TEXT,
  buildPermissionListContextText,
  registerPromptContexts,
} from '../lib/prompt.js'
import { compileRuleSet } from '../lib/rules.js'
import { PermissionStore } from '../lib/store.js'
import { apply } from '../lib/index.js'

const EXPECTED_SECTION = [
  '# 工作区命令权限',
  '',
  '运行时上下文中的 `<dsh-workspace-permission-command-list>` 是工作区**命令权限规则的完整快照**，新列表完整取代旧列表（含摘要中的旧列表）。',
  '',
  '## 格式',
  '',
  '- 整体为 Markdown 文本，按 `## allow`、`## ask`、`## deny` 三节顺序排列。',
  '- 条目格式为 `- tool | mode: command`。',
  '- `tool` 取值：`bash`、`pwsh` 或 `bash|pwsh`（bash 与 pwsh 均可）。',
  '- `mode` 与 `command` 字段含义：',
  '  - `prefix`：`command` 为前缀文本。',
  '  - `exact`：`command` 为完整命令模式。',
  '  - `pattern`：`command` 为 glob 模式，含 `*` 或 `?`；其中 `*` 匹配任意字符序列，`?` 匹配单个字符。',
  '- 某节列表为空时，该节标题下不包含任何条目行。',
  '',
  '## 示例',
  '',
  '```',
  '<dsh-workspace-permission-command-list>',
  '## allow',
  '- bash|pwsh | prefix: ls -l',
  '- bash | exact: pwd',
  '- pwsh | pattern: ls *.txt',
  '',
  '## ask',
  '- bash|pwsh | prefix: git push',
  '',
  '## deny',
  '- bash | prefix: rm -rf',
  '</dsh-workspace-permission-command-list>',
  '```',
  '',
  '## 匹配规则',
  '',
  '- 外壳 `cmd /c`、`bash -c`、`sh -c`、`pwsh -Command` 会先剥壳再按内层命令匹配。',
  '- 不解析复杂的命令规则，只进行简单的字符串匹配。',
  '- 作为管道的右侧命令，或包装在脚本、重定向中导致匹配失败的写法，不会命中。',
  '',
  '## 执行规则',
  '',
  '- 优先级：`deny` > `ask` > `allow`。',
  '- 命中 `deny`：硬禁止执行。',
  '- 命中 `ask`：执行前请求用户确认。',
  '- 命中 `allow`：自动提权运行。',
  '- 均未命中：使用内置规则。',
].join('\n')

function makeSet(partial = {}, opts = {}) {
  return compileRuleSet(
    {
      allow: partial.allow ?? [],
      ask: partial.ask ?? [],
      deny: partial.deny ?? [],
      additionalDirectories: partial.additionalDirectories ?? [],
    },
    { workspaceRoot: '/ws', bashMatchesPwsh: true, platform: 'posix', ...opts },
  )
}

test('POLICY_SECTION_TEXT matches the specified prompt verbatim and contains no unrelated topics', () => {
  assert.equal(POLICY_SECTION_TEXT, EXPECTED_SECTION)
  assert.ok(!POLICY_SECTION_TEXT.includes('additionalDirectories'))
  assert.ok(!POLICY_SECTION_TEXT.includes('permission.json'))
  assert.ok(!POLICY_SECTION_TEXT.includes('/workspace-permission '))
  assert.ok(!POLICY_SECTION_TEXT.includes('powershell'))
})

test('context body maps prefix/exact/pattern and tool, excludes file rules, empty groups emit no item lines', () => {
  const set = makeSet({
    allow: ['Bash(ls -l:*)', 'Bash(pwd)', 'Pwsh(ls *.txt)', 'Write(src/**)'],
    ask: ['Bash(git push:*)'],
    deny: ['Bash(rm -rf:*)'],
  })
  const expected = [
    '<dsh-workspace-permission-command-list>',
    '## allow',
    '- bash|pwsh | prefix: ls -l',
    '- bash|pwsh | exact: pwd',
    '- pwsh | pattern: ls *.txt',
    '',
    '## ask',
    '- bash|pwsh | prefix: git push',
    '',
    '## deny',
    '- bash|pwsh | prefix: rm -rf',
    '</dsh-workspace-permission-command-list>',
  ].join('\n')
  assert.equal(buildPermissionListContextText(set), expected)

  const empty = buildPermissionListContextText(makeSet())
  assert.equal(
    empty,
    [
      '<dsh-workspace-permission-command-list>',
      '## allow',
      '',
      '## ask',
      '',
      '## deny',
      '</dsh-workspace-permission-command-list>',
    ].join('\n'),
  )
  assert.equal(empty.split('\n').filter(l => l.startsWith('- ')).length, 0)

  // Exact example equality when rules map to the exact example lines (using Bash rules with bashMatchesPwsh true,
  // plus one Pwsh rule where needed — construct rules matching each exact example line's tool field).
  const exampleLike = buildPermissionListContextText(
    makeSet({
      allow: ['Bash(ls -l:*)'],
      ask: ['Bash(git push:*)'],
      deny: ['Bash(rm -rf:*)'],
    }),
  )
  assert.ok(exampleLike.includes('\n\n## ask\n- bash|pwsh | prefix: git push\n\n## deny\n'))

  // bashMatchesPwsh=false distinguishes tool field.
  const bashOnly = buildPermissionListContextText(
    makeSet({ allow: ['Bash(pwd)'] }, { bashMatchesPwsh: false }),
  )
  assert.ok(bashOnly.includes('- bash | exact: pwd'))
})

test('context output is deterministic under rule ordering and sorted within sections', () => {
  const a = makeSet({ allow: ['Bash(bbb:*)', 'Bash(aaa:*)', 'Bash(ccc:*)'] })
  const b = makeSet({ allow: ['Bash(ccc:*)', 'Bash(bbb:*)', 'Bash(aaa:*)'] })
  assert.equal(buildPermissionListContextText(a), buildPermissionListContextText(b))
})

test('registerPromptContexts registers section+context, returns empty without session, refreshes after store reload and disposes', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-prompt-'))
  const ws = path.join(tmp, 'ws')
  fs.mkdirSync(path.join(ws, '.dsh'), { recursive: true })
  const file = path.join(ws, '.dsh', 'permission.json')
  fs.writeFileSync(file, JSON.stringify({ permissions: { allow: ['Bash(ls -l:*)'] } }))

  const store = new PermissionStore({ bashMatchesPwsh: true, watchIntervalMs: 5000, fileMaxBytes: 262144, logger: { warn() {} } })
  const sections = []
  const contexts = []
  const disposed = []
  const sp = {
    section(s) { sections.push(s); return () => { disposed.push('s') } },
    context(c) { contexts.push(c); return () => { disposed.push('c') } },
  }
  const disposeAll = registerPromptContexts(
    sp,
    {
      store,
      getWorkspaceRoot: () => ws,
      getPermissionFile: () => file,
    },
    { staticSection: true },
  )
  try {
    assert.equal(sections.length, 1)
    assert.equal(contexts.length, 1)
    const ctxDef = contexts[0]
    assert.equal(ctxDef.required, true)
    assert.equal(ctxDef.interpolate, false)
    const session = { id: 's1', header: { cwd: ws } }
    assert.equal(ctxDef.text({}), '')
    assert.ok(ctxDef.text({ session }).includes('- bash|pwsh | prefix: ls -l'))
    assert.ok(ctxDef.text({ agent: { session } }).includes('- bash|pwsh | prefix: ls -l'))

    fs.writeFileSync(file, JSON.stringify({ permissions: { allow: ['Bash(cmake:*)'], deny: ['Bash(rm:*)'] } }))
    await store.forceReload(file, ws)
    const t2 = ctxDef.text({ session })
    assert.ok(t2.includes('- bash|pwsh | prefix: cmake'), t2)
    assert.ok(!t2.includes('prefix: ls -l'), t2)
    assert.ok(t2.includes('- bash|pwsh | prefix: rm'), t2)
  } finally {
    disposeAll()
    store.dispose()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
  assert.deepEqual(disposed.sort(), ['c', 's'])
})

test('apply registers prompt contexts and guard, never touches skills service, and cleans up on dispose', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-apply-'))
  const sections = []
  const contexts = []
  let guardCalls = 0
  let skillsTouched = 0
  let promptDisposed = 0
  const handlers = new Map()
  const cleanups = []
  const sp = {
    section(s) { sections.push(s); return () => { promptDisposed++ } },
    context(c) { contexts.push(c); return () => { promptDisposed++ } },
  }
  const services = {
    tools: { guard() { guardCalls++; return () => {} } },
    sandboxPolicy: { resolve: () => ({ mode: 'workspace-write', workspaceRoot: tmp }), registerWritableRoot: () => () => {} },
    systemPrompt: sp,
    commands: { register: () => () => {} },
  }
  const ctx = {
    logger: { warn() { throw new Error('unexpected warn during apply') } },
    on(event, fn) { handlers.set(event, fn); return () => {} },
    effect(fn) { const d = fn(); if (typeof d === 'function') cleanups.push(d); return d },
    get(name) {
      if (name === 'skills') { skillsTouched++; return undefined }
      return services[name]
    },
    inject(_names, cb) { return cb(ctx) },
  }
  try {
    apply(ctx, { windowsAclGrants: false, enableSkill: true })
    assert.equal(skillsTouched, 0, 'skills service never accessed')
    assert.equal(guardCalls, 1, 'deny guard restored')
    assert.equal(sections.length, 1)
    assert.equal(contexts.length, 1)
    assert.equal(typeof handlers.get('tools/pre-execute'), 'function')
    for (const c of cleanups.splice(0).reverse()) c()
    assert.equal(promptDisposed, 2, 'section and context both disposed')
  } finally {
    for (const c of cleanups.splice(0).reverse()) c()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
