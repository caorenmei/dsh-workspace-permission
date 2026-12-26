import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { apply, inject, name } from '../lib/index.js'
import { asSandboxPolicyService, asToolsService } from '../lib/types.js'

function createFakeLogger() {
  const warnings = []
  return {
    warnings,
    warn(...args) {
      warnings.push(args.map(String).join(' '))
    },
    debug() {},
    info() {},
  }
}

test('plugin exports metadata and service type guards', () => {
  assert.equal(name, 'workspace-permission')
  assert.deepEqual(inject, ['sandboxPolicy', 'tools'])

  assert.equal(asToolsService(null), undefined)
  assert.equal(asToolsService({}), undefined)
  const tools = { guard() {} }
  assert.equal(asToolsService(tools), tools)

  assert.equal(asSandboxPolicyService({ resolve() {} }), undefined)
  const sp = { resolve() {}, registerWritableRoot() {} }
  assert.equal(asSandboxPolicyService(sp), sp)
})

test('apply wires guard, events, command and prompt section, and cleans up on dispose', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-test-'))
  const logger = createFakeLogger()
  const handlers = new Map()
  const cleanups = []
  const sections = []
  let guardFn = null
  let guardDisposed = false
  let registeredCommand = null
  let commandDisposed = false
  let promptDisposed = false

  const toolsService = {
    guard(fn) {
      guardFn = fn
      return () => {
        guardDisposed = true
      }
    },
  }
  const sandboxPolicyService = {
    resolve: () => ({ mode: 'workspace-write', workspaceRoot: tmp }),
    registerWritableRoot: () => () => {},
  }
  const commandsService = {
    register(def) {
      registeredCommand = def
      return () => {
        commandDisposed = true
      }
    },
  }
  const systemPromptService = {
    getSectionOrder: () => 1000,
    section(s) {
      sections.push(s)
      return () => {
        promptDisposed = true
      }
    },
  }
  const approvalService = {
    overrideOf: () => 'ask',
  }

  const services = {
    tools: toolsService,
    sandboxPolicy: sandboxPolicyService,
    commands: commandsService,
    systemPrompt: systemPromptService,
    approval: approvalService,
  }

  const ctx = {
    logger,
    on(event, listener) {
      handlers.set(event, listener)
      return () => {}
    },
    effect(fn) {
      const dispose = fn()
      cleanups.push(dispose)
      return dispose
    },
    get(service) {
      return services[service]
    },
    inject(_services, cb) {
      return cb(ctx)
    },
  }

  try {
    apply(ctx, { windowsAclGrants: false, promptHint: true })

    assert.equal(typeof guardFn, 'function')
    assert.equal(registeredCommand?.name, 'workspace-permission')
    assert.equal(sections.length, 1)
    assert.equal(sections[0].order, 1015)
    assert.equal(sections[0].interpolate, false)
    assert.ok(sections[0].text.includes('dsh-workspace-permission-command-list'))

    for (const evt of [
      'tools/pre-execute',
      'approval/request',
      'tools/result',
      'agent/created',
      'agent/disposed',
      'working-directory/access',
      'session/event',
      'agent/pre-step',
    ]) {
      assert.equal(typeof handlers.get(evt), 'function', `missing listener for ${evt}`)
    }

    // agent/created with missing permission.json must NOT create file or .dsh directory.
    const emptyWs = path.join(tmp, 'empty-ws')
    fs.mkdirSync(emptyWs, { recursive: true })
    const emptyAgent = { id: 'a-empty', session: { id: 's-empty', header: { cwd: emptyWs } } }
    await handlers.get('agent/created')({ agent: emptyAgent })
    handlers.get('agent/pre-step')({ agent: emptyAgent }, async () => ({ kind: 'allow' })).catch(() => {})
    await new Promise(r => setTimeout(r, 80))
    assert.equal(fs.existsSync(path.join(emptyWs, '.dsh')), false)
    handlers.get('agent/disposed')({ agent: emptyAgent })

    // Guard registered via tools.guard denies matching deny rule from permission.json.
    fs.mkdirSync(path.join(tmp, '.dsh'), { recursive: true })
    fs.writeFileSync(
      path.join(tmp, '.dsh', 'permission.json'),
      JSON.stringify({ permissions: { deny: ['Bash(rm -rf:*)'] } }),
      'utf8',
    )
    const session = { id: 'idx-s1', header: { cwd: tmp } }
    const denial = guardFn({
      callId: 'ic1',
      name: 'bash',
      arguments: { command: 'rm -rf /tmp/x' },
      agent: { session },
    })
    assert.ok(denial && denial.reason.includes('Bash(rm -rf:*)'))

    for (const c of cleanups.splice(0).reverse()) c()
    assert.equal(guardDisposed, true)
    assert.equal(commandDisposed, true)
    assert.equal(promptDisposed, true)
    assert.deepEqual(logger.warnings, [])
  } finally {
    for (const c of cleanups.splice(0).reverse()) c()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
