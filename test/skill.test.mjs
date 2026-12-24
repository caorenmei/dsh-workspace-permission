import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { apply } from '../lib/index.js'
import { SKILL_DESCRIPTION, SKILL_NAME, buildSkillRegistration, registerWorkspaceSkill } from '../lib/skill.js'

const skillFileUrl = new URL('../skills/workspace-permission/SKILL.md', import.meta.url)
const skillFile = fileURLToPath(skillFileUrl)

test('SKILL.md exists, is lightweight, and has matching frontmatter description', () => {
  assert.equal(fs.existsSync(skillFile), true)
  const raw = fs.readFileSync(skillFile, 'utf8')
  const lines = raw.split(/\r?\n/).length
  assert.ok(lines <= 120, `skill too long: ${lines} lines`)
  assert.ok(Buffer.byteLength(raw, 'utf8') < 8 * 1024, 'skill exceeds 8 KiB')

  const fm = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/.exec(raw)
  assert.ok(fm, 'frontmatter block present')
  assert.match(fm[1], new RegExp(`^name:\\s*${SKILL_NAME}\\s*$`, 'm'))
  const descMatch = /^\s*description:\s*['"]?(.*?)['"]?\s*$/m.exec(fm[1])
  assert.ok(descMatch)
  assert.equal(descMatch[1], SKILL_DESCRIPTION)

  // Body contains critical safety guardrails.
  const body = raw.slice(fm[0].length)
  assert.ok(body.includes('ask'))
  assert.ok(body.includes('{{VALIDATOR_SCRIPT}}'))
  assert.ok(body.includes('additionalDirectories'))
  assert.ok(body.includes('${SCCACHE_CACHE_DIR}'))
})

test('buildSkillRegistration strips frontmatter and injects existing validator script path', () => {
  const reg = buildSkillRegistration()
  assert.equal(reg.name, 'workspace-permission')
  assert.equal(reg.description, SKILL_DESCRIPTION)
  assert.equal(reg.source, 'bundled')
  assert.ok(!reg.content.startsWith('---'))
  assert.ok(!reg.content.includes('{{VALIDATOR_SCRIPT}}'), 'placeholder must be replaced')
  assert.ok(reg.content.includes('validate-permission.mjs'))
  assert.ok(fs.existsSync(reg.path), 'SKILL.md path exists')
  assert.ok(fs.existsSync(reg.resourceBase.path), 'resourceBase directory exists')

  // Extract the validator path from the command line in skill body and check it exists on disk.
  const m = /node "([^"]*validate-permission\.mjs)"/.exec(reg.content)
  assert.ok(m, 'validator command present in content')
  assert.equal(fs.existsSync(m[1]), true, `injected validator script exists: ${m[1]}`)
})

test('registerWorkspaceSkill delegates to skills.register and returns disposer', () => {
  let registered = null
  let disposed = false
  const skills = {
    register(s) {
      registered = s
      return () => {
        disposed = true
      }
    },
  }
  const disposer = registerWorkspaceSkill(skills)
  assert.ok(registered)
  assert.equal(registered.name, 'workspace-permission')
  assert.equal(disposed, false)
  disposer()
  assert.equal(disposed, true)
})

function runApplyWithSkills(config, provideSkills) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-skill-'))
  const cleanups = []
  let registerCalls = 0
  let disposerCalls = 0
  const skillsService = {
    register(_s) {
      registerCalls++
      return () => {
        disposerCalls++
      }
    },
  }
  const services = {
    tools: { guard: () => () => {} },
    sandboxPolicy: { resolve: () => ({ mode: 'workspace-write', workspaceRoot: tmp }), registerWritableRoot: () => () => {} },
    ...(provideSkills ? { skills: skillsService } : {}),
  }
  const ctx = {
    logger: { warn() {}, debug() {} },
    on: () => () => {},
    effect(fn) {
      const d = fn()
      if (typeof d === 'function') cleanups.push(d)
      return d
    },
    get: name => services[name],
    inject(_names, cb) {
      // Only fire child callback when skills is provided and names includes skills? For systemPrompt/commands we pass services empty -> safe no-ops.
      const childCtx = {
        ...ctx,
        get: name => (name === 'skills' ? services.skills : services[name]),
        effect(fn) {
          const d = fn()
          if (typeof d === 'function') cleanups.push(d)
          return d
        },
      }
      return cb(childCtx)
    },
  }

  apply(ctx, config)
  return {
    registerCalls: () => registerCalls,
    disposerCalls: () => disposerCalls,
    cleanup() {
      for (const d of cleanups.splice(0).reverse()) {
        try { d() } catch {}
      }
      fs.rmSync(tmp, { recursive: true, force: true })
    },
  }
}

test('apply registers bundled skill by default, cleans up on unload, and honors enableSkill:false / missing service', () => {
  const h1 = runApplyWithSkills({}, true)
  assert.equal(h1.registerCalls(), 1)
  assert.equal(h1.disposerCalls(), 0)
  h1.cleanup()
  assert.equal(h1.disposerCalls(), 1)

  const h2 = runApplyWithSkills({ enableSkill: false }, true)
  assert.equal(h2.registerCalls(), 0)
  h2.cleanup()

  const h3 = runApplyWithSkills({}, false)
  assert.equal(h3.registerCalls(), 0)
  h3.cleanup()
})
