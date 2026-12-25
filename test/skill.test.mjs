import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { apply } from '../lib/index.js'
import {
  SKILL_DESCRIPTION,
  SKILL_NAME,
  TOOL_SKILL_DESCRIPTION,
  TOOL_SKILL_NAME,
  buildSkillRegistration,
  buildToolCallSkillRegistration,
  registerBundledSkills,
  registerWorkspaceSkill,
} from '../lib/skill.js'

const editSkillFile = fileURLToPath(new URL('../skills/workspace-permission-edit/SKILL.md', import.meta.url))
const toolSkillFile = fileURLToPath(new URL('../skills/workspace-permission-tool-call/SKILL.md', import.meta.url))

function checkFrontmatter(raw, expectedName, expectedDesc) {
  const fm = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/.exec(raw)
  assert.ok(fm, 'frontmatter block present')
  assert.match(fm[1], new RegExp(`^name:\\s*${expectedName}\\s*$`, 'm'))
  const descMatch = /^\s*description:\s*['"]?(.*?)['"]?\s*$/m.exec(fm[1])
  assert.ok(descMatch)
  assert.equal(descMatch[1], expectedDesc)
  return fm[0].length
}

test('both skills exist, renamed cleanly (no old folder), and frontmatter matches constants', () => {
  assert.equal(SKILL_NAME, 'workspace-permission-edit')
  assert.equal(TOOL_SKILL_NAME, 'workspace-permission-tool-call')
  assert.equal(fs.existsSync(editSkillFile), true)
  assert.equal(fs.existsSync(toolSkillFile), true)
  assert.equal(fs.existsSync(fileURLToPath(new URL('../skills/workspace-permission', import.meta.url))), false, 'old skill folder must be renamed away')

  const editRaw = fs.readFileSync(editSkillFile, 'utf8')
  checkFrontmatter(editRaw, SKILL_NAME, SKILL_DESCRIPTION)
  assert.ok(editRaw.split(/\r?\n/).length <= 120)
  assert.ok(Buffer.byteLength(editRaw, 'utf8') < 8 * 1024)
})

test('workspace-permission-tool-call keeps ONLY the two concise principle points in body', () => {
  const raw = fs.readFileSync(toolSkillFile, 'utf8')
  assert.ok(raw.split(/\r?\n/).length <= 20, `tool skill too long: ${raw.split(/\r?\n/).length} lines`)
  assert.ok(Buffer.byteLength(raw, 'utf8') < 2 * 1024)
  const bodyLenStart = checkFrontmatter(raw, TOOL_SKILL_NAME, TOOL_SKILL_DESCRIPTION)
  const body = raw.slice(bodyLenStart)

  // First point keywords and second point keywords present.
  for (const kw of ['read', 'allow', 'command', 'workdir', '2>&1']) {
    assert.ok(body.includes(kw), `body should include ${kw}`)
  }
  // Points 3 & 4 (retry flow / justification) intentionally omitted — model infers them.
  assert.ok(!body.includes('justification'), 'third point (retry justification) must NOT be in body')
  assert.ok(!body.includes('sandbox_permissions'), 'third point (sandbox_permissions) must NOT be in body')
})

test('skill builders strip frontmatter and point to real paths; validator path injected for edit skill', () => {
  const editReg = buildSkillRegistration()
  assert.equal(editReg.name, 'workspace-permission-edit')
  assert.equal(editReg.source, 'bundled')
  assert.ok(!editReg.content.startsWith('---'))
  assert.ok(!editReg.content.includes('{{VALIDATOR_SCRIPT}}'))
  assert.ok(fs.existsSync(editReg.path))
  const m = /node "([^"]*validate-permission\.mjs)"/.exec(editReg.content)
  assert.ok(m && fs.existsSync(m[1]))

  const toolReg = buildToolCallSkillRegistration()
  assert.equal(toolReg.name, 'workspace-permission-tool-call')
  assert.equal(toolReg.source, 'bundled')
  assert.ok(!toolReg.content.startsWith('---'))
  assert.ok(fs.existsSync(toolReg.path))
})

test('registerWorkspaceSkill registers edit skill; registerBundledSkills registers both and disposes both', () => {
  const names = []
  let disposed = 0
  const skills = {
    register(s) {
      names.push(s.name)
      return () => {
        disposed++
      }
    },
  }
  const dSingle = registerWorkspaceSkill(skills)
  assert.deepEqual(names, ['workspace-permission-edit'])
  dSingle()
  assert.equal(disposed, 1)

  names.length = 0
  const dBoth = registerBundledSkills(skills)
  assert.deepEqual(names, ['workspace-permission-edit', 'workspace-permission-tool-call'])
  assert.equal(new Set(names).size, 2)
  dBoth()
  assert.equal(disposed, 3)
})

function runApplyWithSkills(config, provideSkills) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-skill-'))
  const cleanups = []
  const registered = []
  let disposerCalls = 0
  const skillsService = {
    register(s) {
      registered.push(s.name)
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
  const makeEffectCtx = base => ({
    ...base,
    effect(fn) {
      const d = fn()
      if (typeof d === 'function') cleanups.push(d)
      return d
    },
  })
  const ctx = makeEffectCtx({
    logger: { warn() {}, debug() {} },
    on: () => () => {},
    get: name => services[name],
    inject(_names, cb) {
      return cb(makeEffectCtx({
        logger: ctx.logger,
        on: ctx.on,
        get: name => services[name],
        inject: ctx.inject,
      }))
    },
  })

  apply(ctx, config)
  return {
    registered: () => [...registered],
    disposerCalls: () => disposerCalls,
    cleanup() {
      for (const d of cleanups.splice(0).reverse()) {
        try { d() } catch {}
      }
      fs.rmSync(tmp, { recursive: true, force: true })
    },
  }
}

test('apply registers both bundled skills by default, cleans both up, and honors enableSkill:false / missing service', () => {
  const h1 = runApplyWithSkills({}, true)
  assert.deepEqual(h1.registered().sort(), ['workspace-permission-edit', 'workspace-permission-tool-call'])
  assert.equal(h1.disposerCalls(), 0)
  h1.cleanup()
  assert.equal(h1.disposerCalls(), 2)

  const h2 = runApplyWithSkills({ enableSkill: false }, true)
  assert.deepEqual(h2.registered(), [])
  h2.cleanup()

  const h3 = runApplyWithSkills({}, false)
  assert.deepEqual(h3.registered(), [])
  h3.cleanup()
})
