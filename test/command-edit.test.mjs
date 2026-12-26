import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createPermissionCommand } from '../lib/command.js'
import { PermissionStore } from '../lib/store.js'
import { resolveOptions } from '../lib/config.js'

function makeDeps(tmp, store) {
  const ws = path.join(tmp, 'ws')
  return {
    options: resolveOptions({ windowsAclGrants: false }),
    logger: { warn() {} },
    store,
    grants: {
      resolveWorkspaceRoot: () => ws,
      permissionFileForRoot: r => path.join(r, '.dsh', 'permission.json'),
      getSessionState: () => ({ report: [] }),
      syncForAgent: async () => {},
    },
    getSandboxPolicy: () => ({ resolve: () => ({ mode: 'workspace-write', workspaceRoot: ws }), registerWritableRoot: () => () => {} }),
    getApproval: () => ({ overrideOf: () => 'ask' }),
    getWorkingDirectory: () => ({ get: () => ws }),
  }
}

test('/workspace-permission edit without args shows content and usage without calling model or writing file', async t => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-edit-'))
  const ws = path.join(tmp, 'ws')
  fs.mkdirSync(path.join(ws, '.dsh'), { recursive: true })
  const file = path.join(ws, '.dsh', 'permission.json')
  const raw = JSON.stringify({ permissions: { allow: ['Bash(npm test:*)'] } }, null, 2)
  fs.writeFileSync(file, raw)

  const store = new PermissionStore({ bashMatchesPwsh: true, watchIntervalMs: 5000, fileMaxBytes: 262144, logger: { warn() {} } })
  t.after(() => { store.dispose(); fs.rmSync(tmp, { recursive: true, force: true }) })

  const cmd = createPermissionCommand(makeDeps(tmp, store))
  let followups = 0
  const agent = { id: 'a1', session: { id: 's1', header: { cwd: ws } }, followup() { followups++ } }
  const res = await cmd.handler({ agent, rawInput: '/workspace-permission edit' })
  assert.equal(res.kind, 'success')
  assert.ok(res.text.includes(file))
  assert.ok(res.text.includes('Bash(npm test:*)'))
  assert.ok(res.text.includes('/workspace-permission edit '))
  assert.equal(followups, 0)
  assert.equal(fs.readFileSync(file, 'utf8'), raw, 'command must not modify permission file directly')
})

test('/workspace-permission edit <request> hands off to agent.followup with context and validation instructions without direct write', async t => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-edit-'))
  const ws = path.join(tmp, 'ws')
  fs.mkdirSync(path.join(ws, '.dsh'), { recursive: true })
  const file = path.join(ws, '.dsh', 'permission.json')
  const raw = JSON.stringify({ permissions: { ask: ['Bash(git push:*)'] } })
  fs.writeFileSync(file, raw)

  const store = new PermissionStore({ bashMatchesPwsh: true, watchIntervalMs: 5000, fileMaxBytes: 262144, logger: { warn() {} } })
  t.after(() => { store.dispose(); fs.rmSync(tmp, { recursive: true, force: true }) })

  const cmd = createPermissionCommand(makeDeps(tmp, store))
  const sent = []
  const agent = {
    id: 'a1',
    session: { id: 's1', header: { cwd: ws } },
    followup(msg) { sent.push(msg) },
  }
  const res = await cmd.handler({ agent, rawInput: '/workspace-permission edit 把 git push 放到 allow 并允许 cmake --build' })
  assert.equal(res.kind, 'success')
  assert.equal(sent.length, 1)
  const msg = sent[0]
  assert.equal(msg.role, 'user')
  assert.equal(typeof msg.id, 'string')
  assert.ok(msg.id.length > 0)
  assert.equal(msg.source.kind, 'workspace-permission')
  const text = msg.content[0].text
  assert.ok(text.includes('把 git push 放到 allow 并允许 cmake --build'))
  assert.ok(text.includes(file))
  assert.ok(text.includes(raw))
  assert.ok(text.includes('deny > ask > allow'))
  assert.ok(text.includes('绝不要用 bash/pwsh'))
  const m = /node "([^"]*validate-permission\.mjs)"/.exec(text)
  assert.ok(m && fs.existsSync(m[1]), 'validator script absolute path exists on disk')
  assert.equal(fs.readFileSync(file, 'utf8'), raw, 'command itself never writes permission file')
})

test('/workspace-permission edit <request> falls back to agent.send when followup missing and errors cleanly when neither available', async t => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-edit-'))
  const ws = path.join(tmp, 'ws')
  fs.mkdirSync(ws, { recursive: true })
  const store = new PermissionStore({ bashMatchesPwsh: true, watchIntervalMs: 5000, fileMaxBytes: 262144, logger: { warn() {} } })
  t.after(() => { store.dispose(); fs.rmSync(tmp, { recursive: true, force: true }) })
  const cmd = createPermissionCommand(makeDeps(tmp, store))

  const sentArgs = []
  const r1 = await cmd.handler({
    agent: { session: { id: 's2', header: { cwd: ws } }, send(...args) { sentArgs.push(args) } },
    rawInput: 'edit 加一条 allow',
  })
  assert.equal(r1.kind, 'success')
  assert.equal(sentArgs.length, 1)
  assert.equal(sentArgs[0][1], 'next-turn')
  assert.equal(sentArgs[0][2], true)

  const r2 = await cmd.handler({
    agent: { session: { id: 's3', header: { cwd: ws } } },
    rawInput: 'edit 加一条 allow',
  })
  assert.equal(r2.kind, 'error')
})
