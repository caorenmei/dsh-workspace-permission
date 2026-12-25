import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import {
  EXAMPLE_PERMISSION_JSON,
  formatValidationReport,
  validatePermissionText,
} from '../lib/validate.js'
import { DEFAULT_OPTIONS, resolveOptions } from '../lib/config.js'

function makeTempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-test-'))
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

function opts(extra = {}) {
  return {
    filePath: '/ws/.dsh/permission.json',
    workspaceRoot: '/ws',
    fileMaxBytes: 262_144,
    checkFileSystem: false,
    platform: 'posix',
    env: {},
    homedir: () => '/home/fallback',
    ...extra,
  }
}

test('validatePermissionText accepts minimal template, wrapper and bare top-level fields', () => {
  const minimal = validatePermissionText('{"permissions":{}}', opts())
  assert.equal(minimal.ok, true)
  assert.deepEqual(minimal.errors, [])
  assert.deepEqual(minimal.warnings, [])
  assert.deepEqual(minimal.normalized, {
    allow: [],
    deny: [],
    ask: [],
    additionalDirectories: [],
  })

  const wrapped = validatePermissionText(
    JSON.stringify({
      permissions: {
        allow: ['Bash(npm run build:*)'],
        deny: ['Bash(rm -rf *)'],
        ask: ['Bash(git push *)'],
      },
    }),
    opts(),
  )
  assert.equal(wrapped.ok, true)
  assert.deepEqual(wrapped.normalized.allow, ['Bash(npm run build:*)'])
  assert.deepEqual(wrapped.normalized.deny, ['Bash(rm -rf *)'])
  assert.deepEqual(wrapped.normalized.ask, ['Bash(git push *)'])
  assert.deepEqual(wrapped.stats, { allow: 1, deny: 1, ask: 1, additionalDirectories: 0 })

  const bare = validatePermissionText(
    JSON.stringify({ allow: ['Read(src/**)'], deny: ['Write(.env*)'] }),
    opts(),
  )
  assert.equal(bare.ok, true)
  assert.deepEqual(bare.normalized.allow, ['Read(src/**)'])
  assert.deepEqual(bare.normalized.deny, ['Write(.env*)'])
})

test('validatePermissionText rejects fatal file-level errors with normalized null', () => {
  const badJson = validatePermissionText('{\n  "a": 1,\n}', opts())
  assert.equal(badJson.ok, false)
  assert.equal(badJson.normalized, null)
  assert.equal(badJson.errors.length, 1)
  assert.equal(badJson.errors[0].path, '<file>')
  assert.match(badJson.errors[0].message, /第 \d+ 行/)

  for (const text of ['{"a": }', '[1, ]', '[]', 'null', '"just a string"', '123', 'true']) {
    const res = validatePermissionText(text, opts())
    assert.equal(res.ok, false, text)
    assert.equal(res.normalized, null, text)
    assert.equal(res.errors.length, 1, text)
    assert.equal(res.errors[0].path, '<file>', text)
  }
})

test('SPEC BUG REPRO: validatePermissionText bad JSON error message always includes 第 ... 行', () => {
  // Specification requires bad-JSON error messages to include "第 ... 行".
  // locateJsonError in src/validate.ts only matches V8 messages containing "line N column M" or "position N".
  // On Node 22+/25 V8 formats "Unexpected token" syntax errors WITHOUT position/line info, so line info is lost.
  const badJsonSamples = [
    '{"a": }',
    '[1, ]',
    '{\n  "allow": [\n}',
    '{\n  "permissions": {\n    "allow": [,\n  }\n}',
  ]
  const failures = []
  for (const text of badJsonSamples) {
    const res = validatePermissionText(text, opts())
    assert.equal(res.ok, false, text)
    assert.equal(res.normalized, null, text)
    assert.equal(res.errors.length, 1, text)
    if (!/第 \d+ 行/.test(res.errors[0].message)) {
      failures.push({ input: text, actualMessage: res.errors[0].message })
    }
  }
  assert.deepEqual(failures, [], 'bad JSON error messages must include 第 ... 行')
})

test('validatePermissionText handles item-level and field-level errors with partial normalized output', () => {
  // permissions non-object is a field-level error, normalized still non-null.
  const badPerm = validatePermissionText(JSON.stringify({ permissions: 123, allow: ['Bash(ls:*)'] }), opts())
  assert.equal(badPerm.ok, false)
  assert.ok(badPerm.normalized !== null)
  assert.equal(badPerm.errors.some(e => e.path === 'permissions'), true)

  // allow non-array -> normalized.allow falls back to [].
  const nonArr = validatePermissionText(JSON.stringify({ allow: 'Bash(ls:*)' }), opts())
  assert.equal(nonArr.ok, false)
  assert.ok(nonArr.normalized !== null)
  assert.deepEqual(nonArr.normalized.allow, [])
  assert.equal(nonArr.errors[0].path, 'allow')

  // Mixed valid and invalid items: invalid items excluded with indexed paths.
  const mixed = validatePermissionText(
    JSON.stringify({
      permissions: {
        allow: ['Bash', 123, 'WebFetch(*)', 'Bash()', 'Bash(ls:*)'],
        deny: ['Bash(:*)', 'Bash(npm test:*)'],
      },
    }),
    opts(),
  )
  assert.equal(mixed.ok, false)
  assert.ok(mixed.normalized !== null)
  assert.deepEqual(mixed.normalized.allow, ['Bash(ls:*)'])
  assert.deepEqual(mixed.normalized.deny, ['Bash(npm test:*)'])
  assert.deepEqual(
    mixed.errors.map(e => e.path),
    [
      'permissions.allow[0]',
      'permissions.allow[1]',
      'permissions.allow[2]',
      'permissions.allow[3]',
      'permissions.deny[0]',
    ],
  )
})

test('validatePermissionText additionalDirectories errors vs ${USERPROFILE} acceptance', t => {
  for (const bad of ['', 'bad\0dir', '${1BAD}/cache', '${}/x', '${UNCLOSED']) {
    const res = validatePermissionText(
      JSON.stringify({ additionalDirectories: [bad, '${USERPROFILE}/ok'] }),
      opts({ checkFileSystem: false }),
    )
    assert.equal(res.ok, false, JSON.stringify(bad))
    assert.equal(res.errors.length, 1, JSON.stringify(bad))
    assert.equal(res.errors[0].path, 'additionalDirectories[0]')
    assert.deepEqual(res.normalized.additionalDirectories, ['${USERPROFILE}/ok'])
  }

  const userprofileNoFs = validatePermissionText(
    JSON.stringify({ additionalDirectories: ['${USERPROFILE}/.cache/my-tool'] }),
    opts({ env: { USERPROFILE: '/fake/home' }, checkFileSystem: false }),
  )
  assert.equal(userprofileNoFs.ok, true)
  assert.deepEqual(userprofileNoFs.errors, [])
  assert.deepEqual(userprofileNoFs.normalized.additionalDirectories, ['${USERPROFILE}/.cache/my-tool'])

  // Custom ${SCCACHE_CACHE_DIR}: syntax valid even when env unset (warning only), clean when env set.
  const missingCustom = validatePermissionText(
    JSON.stringify({ additionalDirectories: ['${SCCACHE_CACHE_DIR}/sub'] }),
    opts({ env: {}, platform: 'posix', checkFileSystem: false }),
  )
  assert.equal(missingCustom.ok, true)
  assert.deepEqual(missingCustom.errors, [])
  assert.equal(missingCustom.warnings.length, 1)
  assert.ok(missingCustom.warnings[0].message.includes('SCCACHE_CACHE_DIR'))
  assert.deepEqual(missingCustom.normalized.additionalDirectories, ['${SCCACHE_CACHE_DIR}/sub'])

  const setCustom = validatePermissionText(
    JSON.stringify({ additionalDirectories: ['${SCCACHE_CACHE_DIR}/sub'] }),
    opts({ env: { SCCACHE_CACHE_DIR: '/any/cache-root' }, platform: 'posix', checkFileSystem: false }),
  )
  assert.equal(setCustom.ok, true)
  assert.deepEqual(setCustom.warnings, [])
  assert.deepEqual(setCustom.normalized.additionalDirectories, ['${SCCACHE_CACHE_DIR}/sub'])

  // Real filesystem check with real temp directory for USERPROFILE.
  const tmp = makeTempDir(t)
  const fakeHome = path.join(tmp, 'home')
  const targetDir = path.join(fakeHome, '.cache', 'my-tool')
  fs.mkdirSync(targetDir, { recursive: true })
  const withFs = validatePermissionText(
    JSON.stringify({ additionalDirectories: ['${USERPROFILE}/.cache/my-tool'] }),
    opts({
      platform: process.platform,
      env: { USERPROFILE: fakeHome },
      homedir: () => fakeHome,
      checkFileSystem: true,
    }),
  )
  assert.equal(withFs.ok, true)
  assert.deepEqual(withFs.errors, [])
  assert.deepEqual(withFs.normalized.additionalDirectories, ['${USERPROFILE}/.cache/my-tool'])
})

test('validatePermissionText warnings never flip ok to false; "permission" typo is an error', t => {
  // Misspelled singular "permission" key is a hard error (rules under it never apply).
  const typo = validatePermissionText(JSON.stringify({ permission: { allow: ['Bash(ls:*)'] } }), opts())
  assert.equal(typo.ok, false)
  assert.ok(typo.errors.some(e => e.path === 'permission' && e.message.includes('"permissions"')))

  // Top-level keys shadowed by permissions.<key> produce a warning without failing format.
  const shadowed = validatePermissionText(
    JSON.stringify({ allow: ['Bash(a:*)'], permissions: { allow: ['Bash(b:*)'] } }),
    opts(),
  )
  assert.equal(shadowed.ok, true)
  assert.ok(shadowed.warnings.some(w => w.path === 'permissions.allow' && w.message.includes('覆盖')))

  const unknownPermInner = validatePermissionText(
    JSON.stringify({ permissions: { extraField: true } }),
    opts(),
  )
  assert.equal(unknownPermInner.ok, true)
  assert.equal(unknownPermInner.warnings[0].path, 'permissions.extraField')

  // Real temp dirs for fs-backed warnings.
  const tmp = makeTempDir(t)
  const ws = path.join(tmp, 'ws')
  const insideWs = path.join(ws, 'sub')
  const outsideExtra = path.join(tmp, 'outside-extra')
  const missingDir = path.join(tmp, 'missing-dir-xyz')
  fs.mkdirSync(insideWs, { recursive: true })
  fs.mkdirSync(outsideExtra, { recursive: true })

  const missingWarn = validatePermissionText(
    JSON.stringify({ additionalDirectories: [missingDir] }),
    opts({ platform: process.platform, workspaceRoot: ws, checkFileSystem: true }),
  )
  assert.equal(missingWarn.ok, true)
  assert.deepEqual(missingWarn.errors, [])
  assert.ok(missingWarn.warnings.some(w => w.path === 'additionalDirectories[0]'))
  assert.deepEqual(missingWarn.normalized.additionalDirectories, [missingDir])

  const insideWarn = validatePermissionText(
    JSON.stringify({ additionalDirectories: [insideWs] }),
    opts({ platform: process.platform, workspaceRoot: ws, checkFileSystem: true }),
  )
  assert.equal(insideWarn.ok, true)
  assert.ok(insideWarn.warnings.some(w => w.path === 'additionalDirectories[0]' && w.message.includes('工作区')))

  const readOnlyWarn = validatePermissionText(
    JSON.stringify({ additionalDirectories: [outsideExtra] }),
    opts({
      platform: process.platform,
      workspaceRoot: ws,
      checkFileSystem: true,
      sandboxMode: 'read-only',
    }),
  )
  assert.equal(readOnlyWarn.ok, true)
  assert.ok(readOnlyWarn.warnings.some(w => w.path === '<context>' && w.message.includes('read-only')))

  const aclDisabledWarn = validatePermissionText(
    JSON.stringify({ additionalDirectories: ['C:\\some-external-cache-dir'] }),
    opts({
      platform: 'win32',
      workspaceRoot: 'C:\\ws',
      checkFileSystem: false,
      aclEnabled: false,
    }),
  )
  assert.equal(aclDisabledWarn.ok, true)
  assert.deepEqual(aclDisabledWarn.errors, [])
  assert.equal(aclDisabledWarn.warnings.length, 1)
  assert.equal(aclDisabledWarn.warnings[0].path, '<context>')
  assert.ok(aclDisabledWarn.warnings[0].message.includes('windowsAclGrants=false'))
})

test('validatePermissionText enforces fileMaxBytes before parsing', () => {
  const text = JSON.stringify({ permissions: { allow: ['Bash(echo hello world)'] } })
  const res = validatePermissionText(text, opts({ fileMaxBytes: 10 }))
  assert.equal(res.ok, false)
  assert.equal(res.normalized, null)
  assert.equal(res.errors.length, 1)
  assert.equal(res.errors[0].path, '<file>')
  assert.ok(res.errors[0].message.includes('10'))
})

test('formatValidationReport formats success, errors and notFound cleanly', () => {
  const okOutcome = validatePermissionText('{"permissions":{"allow":["Bash(ls:*)"]}}', opts())
  const okReport = formatValidationReport(okOutcome, '/ws/.dsh/permission.json')
  assert.ok(okReport.includes('✅'))
  assert.ok(!okReport.includes('❌'))
  assert.ok(okReport.includes('有效条目数：allow=1'))
  assert.ok(!okReport.includes('最小合法配置示例'))

  const badOutcome = validatePermissionText(
    '{"permissions":{"allow":["Bash(ls:*)","WebFetch(*)"]}}',
    opts(),
  )
  const badReport = formatValidationReport(badOutcome, '/ws/.dsh/permission.json', {
    headerNote: '自定义说明',
  })
  assert.ok(badReport.includes('❌'))
  assert.ok(badReport.includes('permissions.allow[1]'))
  assert.ok(badReport.includes('自定义说明'))
  assert.ok(badReport.includes(EXAMPLE_PERMISSION_JSON))

  const notFoundReport = formatValidationReport(
    {
      ok: false,
      errors: [{ path: '<file>', message: '权限文件不存在' }],
      warnings: [],
      stats: { allow: 0, deny: 0, ask: 0, additionalDirectories: 0 },
    },
    '/missing/permission.json',
    { notFound: true, headerNote: '提示信息' },
  )
  assert.ok(notFoundReport.includes('❌ 权限文件不存在'))
  assert.ok(notFoundReport.includes('/missing/permission.json'))
  assert.ok(notFoundReport.includes('提示信息'))
  assert.ok(notFoundReport.includes(EXAMPLE_PERMISSION_JSON))
  assert.ok(!notFoundReport.includes('有效条目数'))
  assert.ok(!notFoundReport.includes('错误（对应字段'))
  assert.ok(!notFoundReport.includes('警告（格式合法'))
})

test('resolveOptions defaults, overrides and invalid-value fallback with warnings', () => {
  assert.deepEqual(DEFAULT_OPTIONS, {
    windowsAclGrants: true,
    bashMatchesPwsh: true,
    watchIntervalMs: 800,
    fileMaxBytes: 262_144,
    promptHint: true,
    enableSkill: true,
    elevateAllowedCommands: true,
    allowTargetMode: 'danger-full-access',
  })
  assert.deepEqual(resolveOptions(undefined), DEFAULT_OPTIONS)
  assert.deepEqual(resolveOptions(null), DEFAULT_OPTIONS)

  const warnings = []
  const logger = { warn: (...args) => warnings.push(args.join(' ')) }

  const invalidTypes = resolveOptions(
    {
      windowsAclGrants: 0,
      bashMatchesPwsh: null,
      watchIntervalMs: 'fast',
      fileMaxBytes: Number.NaN,
      promptHint: 1,
      enableSkill: 'no',
      elevateAllowedCommands: 'yes',
      allowTargetMode: 'root',
    },
    logger,
  )
  assert.deepEqual(invalidTypes, DEFAULT_OPTIONS)
  assert.equal(warnings.length, 8)

  warnings.length = 0
  assert.deepEqual(resolveOptions('not an object', logger), DEFAULT_OPTIONS)
  assert.equal(warnings.length, 1)

  warnings.length = 0
  const belowMin = resolveOptions({ watchIntervalMs: 50 }, logger)
  assert.equal(belowMin.watchIntervalMs, 800)
  assert.equal(warnings.length, 1)

  warnings.length = 0
  const overrides = resolveOptions(
    {
      windowsAclGrants: false,
      bashMatchesPwsh: false,
      watchIntervalMs: 1200,
      fileMaxBytes: 4096,
      promptHint: false,
      enableSkill: false,
      elevateAllowedCommands: false,
      allowTargetMode: 'workspace-write',
    },
    logger,
  )
  assert.deepEqual(overrides, {
    windowsAclGrants: false,
    bashMatchesPwsh: false,
    watchIntervalMs: 1200,
    fileMaxBytes: 4096,
    promptHint: false,
    enableSkill: false,
    elevateAllowedCommands: false,
    allowTargetMode: 'workspace-write',
  })
  assert.equal(warnings.length, 0)
})
