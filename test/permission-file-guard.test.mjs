import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { targetsPermissionFile } from '../lib/rules.js'
import { PolicyController } from '../lib/policy.js'

function makePolicy(t, { permissionContent, platform = 'win32' } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-pfg-'))
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }))
  const ws = platform === 'win32' ? tmp : tmp.replace(/\\/g, '/')
  const permFile = platform === 'win32' ? path.join(tmp, '.dsh', 'permission.json') : path.join(ws, '.dsh', 'permission.json')
  if (permissionContent !== undefined) {
    fs.mkdirSync(path.dirname(permFile), { recursive: true })
    fs.writeFileSync(permFile, permissionContent, 'utf8')
  }

  // In-memory store stub reading compiled rules from fixed snapshot.
  const { compileRuleSet } = policyRulesModule
  let currentInput = { allow: [], deny: [], ask: [], additionalDirectories: [] }
  if (permissionContent !== undefined) {
    try {
      const parsed = JSON.parse(permissionContent)
      const p = parsed.permissions ?? parsed
      currentInput = {
        allow: Array.isArray(p.allow) ? p.allow : [],
        deny: Array.isArray(p.deny) ? p.deny : [],
        ask: Array.isArray(p.ask) ? p.ask : [],
        additionalDirectories: [],
      }
    } catch {
      // Malformed file: empty rules, built-in ask must still work.
    }
  }
  let activeSet = compileRuleSet(currentInput, { workspaceRoot: ws, bashMatchesPwsh: true, platform })
  const storeStub = {
    getRulesSync: () => activeSet,
  }
  const policy = new PolicyController({
    store: storeStub,
    logger: { warn() {} },
    getWorkspaceRoot: () => ws,
    getPermissionFile: () => permFile,
    platform,
  })
  return { policy, ws, permFile, get permFileValue() { return permFile } }
}

import * as policyRulesModule from '../lib/rules.js'

function agentFor(ws) {
  return { id: 'a1', session: { id: 's1', header: { cwd: ws } } }
}

test('targetsPermissionFile matches file mutations only, exact file only, normalized paths', () => {
  const ws = 'C:\\work\\proj'
  const perm = 'C:\\work\\proj\\.dsh\\permission.json'
  assert.equal(targetsPermissionFile('write', { file_path: '.dsh/permission.json' }, ws, perm, 'win32'), true)
  assert.equal(targetsPermissionFile('write', { file_path: './.dsh\\Permission.JSON' }, ws, perm, 'win32'), true)
  assert.equal(targetsPermissionFile('edit', { file_path: perm }, ws, perm, 'win32'), true)
  assert.equal(targetsPermissionFile('write', { file_path: './sub/../.dsh/permission.json' }, ws, perm, 'win32'), true)
  assert.equal(targetsPermissionFile('apply_patch', { input: '*** Begin Patch\n*** Update File: .dsh/permission.json\n@@\n-a\n+b\n*** End Patch' }, ws, perm, 'win32'), true)
  assert.equal(targetsPermissionFile('apply_patch', { input: '*** Begin Patch\n*** Delete File: .dsh/permission.json\n*** End Patch' }, ws, perm, 'win32'), true)
  assert.equal(targetsPermissionFile('apply_patch', { input: '*** Begin Patch\n*** Update File: README.md\n*** Move to: .dsh/permission.json\n*** End Patch' }, ws, perm, 'win32'), true)
  assert.equal(targetsPermissionFile('str_replace_editor', { command: 'str_replace', path: perm, old_str: 'a', new_str: 'b' }, ws, perm, 'win32'), true)

  // Non-matches: read, view, sibling files, shell commands.
  assert.equal(targetsPermissionFile('read', { file_path: perm }, ws, perm, 'win32'), false)
  assert.equal(targetsPermissionFile('str_replace_editor', { command: 'view', path: perm }, ws, perm, 'win32'), false)
  assert.equal(targetsPermissionFile('write', { file_path: '.dsh/permission.json.bak' }, ws, perm, 'win32'), false)
  assert.equal(targetsPermissionFile('write', { file_path: '.dsh/permissions.json' }, ws, perm, 'win32'), false)
  assert.equal(targetsPermissionFile('pwsh', { command: 'Set-Content .dsh/permission.json x' }, ws, perm, 'win32'), false)

  // POSIX case-sensitive check.
  const pws = '/home/dev/proj'
  const pperm = '/home/dev/proj/.dsh/permission.json'
  assert.equal(targetsPermissionFile('write', { file_path: '.dsh/permission.json' }, pws, pperm, 'posix'), true)
  assert.equal(targetsPermissionFile('write', { file_path: '.dsh/PERMISSION.json' }, pws, pperm, 'posix'), false)
})

test('handlePreExecute returns ask for permission.json changes even when file missing, permissive allow rules exist, or file malformed', async t => {
  for (const permissionContent of [
    undefined, // file does not exist
    JSON.stringify({ permissions: { allow: ['Write(**)', 'Edit(**)'] } }), // permissive allow rules in file
    '{"permissions": { broken json', // malformed JSON on disk
  ]) {
    const { policy, ws, permFile } = makePolicy(t, { permissionContent })
    const agent = agentFor(ws)
    let callN = 0
    for (const args of [
      { name: 'write', arguments: { file_path: '.dsh/permission.json', content: '{}' } },
      { name: 'edit', arguments: { file_path: permFile, old_string: 'a', new_string: 'b' } },
      { name: 'apply_patch', arguments: { input: '*** Begin Patch\n*** Add File: .dsh/permission.json\n+{}\n*** End Patch' } },
    ]) {
      const d = await policy.handlePreExecute(
        { callId: `c-${++callN}`, name: args.name, arguments: args.arguments, agent },
        async () => ({ kind: 'allow' }),
      )
      assert.equal(d.kind, 'ask', `expected ask for ${args.name} (content=${String(permissionContent).slice(0, 20)})`)
      assert.match(d.reason, /permission file modification/i)
      assert.ok(d.displayReason && d.displayReason.zh && d.displayReason.en)
    }

    // Reads never ask.
    const readD = await policy.handlePreExecute(
      { callId: 'read-1', name: 'read', arguments: { file_path: permFile }, agent },
      async () => ({ kind: 'allow' }),
    )
    assert.equal(readD.kind, 'allow')

    // Sibling files never ask via built-in rule (no allow rules for them here).
    const sib = await policy.handlePreExecute(
      { callId: 'sib-1', name: 'write', arguments: { file_path: '.dsh/permission.json.bak' }, agent },
      async () => ({ kind: 'allow' }),
    )
    assert.equal(sib.kind, 'allow')
    policy.clear()
  }
})

test('permission.json built-in ask preserves downstream non-allow decisions and is NEVER auto-approved via approval/request', async t => {
  // Include allow Write rule in file and pass sandbox_permissions to ensure neither allow nor escalation matcher approves it.
  const { policy, ws, permFile } = makePolicy(t, {
    permissionContent: JSON.stringify({ permissions: { allow: ['Write(**)'] } }),
  })
  const agent = agentFor(ws)

  // Downstream deny/ask/cancel preserved untouched.
  for (const down of [
    { kind: 'deny', reason: 'other-plugin deny' },
    { kind: 'cancel' },
  ]) {
    const d = await policy.handlePreExecute(
      { callId: `preserve-${down.kind}`, name: 'write', arguments: { file_path: '.dsh/permission.json' }, agent },
      async () => down,
    )
    assert.equal(d, down)
  }

  // Our own ask emits a decision whose subsequent approval/request is delegated to next().
  const exec = {
    callId: 'ask-call-1',
    name: 'write',
    arguments: {
      file_path: permFile,
      content: '{"permissions":{}}',
      sandbox_permissions: 'danger-full-access',
      justification: 'try bypass',
    },
    agent,
  }
  const decision = await policy.handlePreExecute(exec, async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'ask')

  let nextCalled = 0
  const outcome = await policy.handleApprovalRequest(
    {
      agent,
      toolName: 'write',
      callId: exec.callId,
      reason: decision.reason, // what serviceAsk passes to ctx.approval.request
    },
    async () => {
      nextCalled++
      return 'allowed-once'
    },
  )
  assert.equal(nextCalled, 1, 'must delegate to human answerers via next(), never auto-approve')
  assert.equal(outcome, 'allowed-once')
  policy.clear()
})
