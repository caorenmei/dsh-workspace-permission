import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import {
  USERPROFILE_TOKEN,
  classifyDirSafety,
  expandEnvVars,
  findInvalidPlaceholder,
  inferWorkspaceRootForFile,
  isWithin,
  normalizeTargetPathForMatch,
  resolveAdditionalDirectory,
  resolveValidateTargetPath,
} from '../lib/paths.js'

function makeTempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-test-'))
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

test('expandEnvVars supports custom ${VAR} plus ${USERPROFILE} home fallback, non-recursive single pass', () => {
  const home = 'C:\\Users\\alice'
  const homedirFn = () => 'C:\\FallbackHome'
  const env = {
    USERPROFILE: home,
    SCCACHE_CACHE_DIR: 'D:\\Build Cache\\sccache',
    OTHER: 'X',
    RECUR: '${OTHER}',
    EMPTY_ONE: '',
  }

  assert.equal(USERPROFILE_TOKEN, '${USERPROFILE}')
  assert.deepEqual(expandEnvVars('${SCCACHE_CACHE_DIR}/sub', env, homedirFn, 'win32'), {
    expanded: 'D:\\Build Cache\\sccache/sub',
    missing: [],
  })
  assert.deepEqual(expandEnvVars('${USERPROFILE}/a/${USERPROFILE}/b', env, homedirFn, 'win32').expanded, `${home}/a/${home}/b`)
  // Adjacent text after variable name requires braces; multiple vars mix fine.
  assert.equal(expandEnvVars('${SCCACHE_CACHE_DIR}suffix-${OTHER}', env, homedirFn, 'posix').expanded, 'D:\\Build Cache\\sccachesuffix-X')
  // Non-recursive: ${RECUR} expands to literal '${OTHER}', not X.
  assert.equal(expandEnvVars('${RECUR}', env, homedirFn, 'posix').expanded, '${OTHER}')
  // $VAR without braces and %VAR% are NOT expanded.
  assert.equal(expandEnvVars('$SCCACHE_CACHE_DIR/${SCCACHE_CACHE_DIR}/%OTHER%', env, homedirFn, 'posix').expanded, '$SCCACHE_CACHE_DIR/D:\\Build Cache\\sccache/%OTHER%')

  // USERPROFILE missing/empty/whitespace falls back to homedirFn.
  assert.equal(expandEnvVars('${USERPROFILE}/a', {}, homedirFn, 'posix').expanded, 'C:\\FallbackHome/a')
  assert.equal(expandEnvVars('${USERPROFILE}/a', { USERPROFILE: '   ' }, homedirFn, 'posix').expanded, 'C:\\FallbackHome/a')

  // Undefined or empty-string custom vars block expansion (expanded=null) and report missing names.
  const m1 = expandEnvVars('${SCCACHE_CACHE_DIR}/cache', {}, homedirFn, 'posix')
  assert.equal(m1.expanded, null)
  assert.deepEqual(m1.missing, ['SCCACHE_CACHE_DIR'])
  const m2 = expandEnvVars('${EMPTY_ONE}/${NOPE1}/${NOPE2}', env, homedirFn, 'posix')
  assert.equal(m2.expanded, null)
  assert.deepEqual(m2.missing, ['EMPTY_ONE', 'NOPE1', 'NOPE2'])

  // Windows case-insensitive variable lookup vs POSIX case-sensitive.
  assert.equal(expandEnvVars('${sccache_cache_dir}/x', env, homedirFn, 'win32').expanded, 'D:\\Build Cache\\sccache/x')
  assert.equal(expandEnvVars('${sccache_cache_dir}/x', env, homedirFn, 'posix').expanded, null)
})

test('findInvalidPlaceholder detects malformed or unclosed ${...} only', () => {
  assert.equal(findInvalidPlaceholder('/plain/path'), null)
  assert.equal(findInvalidPlaceholder('C:\\plain\\path\\file.txt'), null)
  assert.equal(findInvalidPlaceholder('${USERPROFILE}/x/${SCCACHE_CACHE_DIR}/y'), null)
  assert.equal(findInvalidPlaceholder('${TEMP}/x'), null)
  assert.equal(findInvalidPlaceholder('${userprofile}/x/${a_1}'), null)
  assert.equal(findInvalidPlaceholder('%TEMP%\\x and $HOME/y'), null)

  assert.equal(findInvalidPlaceholder('${}/x'), '${}')
  assert.equal(findInvalidPlaceholder('${1BAD}/x'), '${1BAD}')
  assert.equal(findInvalidPlaceholder('${MY-VAR}/x'), '${MY-VAR}')
  assert.equal(findInvalidPlaceholder('${SCCACHE_CACHE_DIR}/a/${}'), '${}')
  assert.equal(findInvalidPlaceholder('${UNCLOSED'), '${UNCLOSED')
  assert.equal(findInvalidPlaceholder('prefix/${UNCLOSED suffix'), '${UNCLOSED suffix')
})

test('isWithin handles equality, nesting, sibling prefixes and win32 case-insensitivity', () => {
  assert.equal(isWithin('/a/foo', '/a/foo', 'posix'), true)
  assert.equal(isWithin('/a/foo/b/c', '/a/foo', 'posix'), true)
  assert.equal(isWithin('/a/foobar', '/a/foo', 'posix'), false)
  assert.equal(isWithin('/a/foo', '/a/foobar', 'posix'), false)
  assert.equal(isWithin('/a', '/a/foo', 'posix'), false)
  assert.equal(isWithin('/a/foo', '/a/foo/b/c', 'posix'), false)
  assert.equal(isWithin('/a/foo/../bar', '/a/foo', 'posix'), false)

  assert.equal(isWithin('C:\\Foo\\Bar', 'c:\\foo', 'win32'), true)
  assert.equal(isWithin('c:\\FOO', 'C:\\foo', 'win32'), true)
  assert.equal(isWithin('C:\\foobar', 'C:\\foo', 'win32'), false)
})

test('resolveAdditionalDirectory resolves existing directories and rejects invalid ones', t => {
  const tmp = makeTempDir(t)
  const ws = path.join(tmp, 'ws')
  const good = path.join(tmp, 'extra-dir')
  const filePath = path.join(tmp, 'plain-file.txt')
  fs.mkdirSync(ws, { recursive: true })
  fs.mkdirSync(good, { recursive: true })
  fs.writeFileSync(filePath, 'not a directory', 'utf8')

  const opts = { platform: process.platform, env: {}, homedir: () => tmp }

  const okRes = resolveAdditionalDirectory(good, ws, opts)
  assert.equal(okRes.ok, true)
  assert.equal(okRes.candidate, path.resolve(good))
  assert.equal(okRes.physical, fs.realpathSync.native(good))

  const missing = resolveAdditionalDirectory(path.join(tmp, 'does-not-exist-subdir'), ws, opts)
  assert.equal(missing.ok, false)
  assert.equal(missing.kind, 'missing-dir')

  const notDir = resolveAdditionalDirectory(filePath, ws, opts)
  assert.equal(notDir.ok, false)
  assert.equal(notDir.kind, 'not-directory')

  const envVar = resolveAdditionalDirectory('${SCCACHE_CACHE_DIR}/sub', ws, opts)
  assert.equal(envVar.ok, false)
  assert.equal(envVar.kind, 'missing-env')
  assert.deepEqual(envVar.missingVars, ['SCCACHE_CACHE_DIR'])
  assert.equal(envVar.candidate, undefined)

  const badVar = resolveAdditionalDirectory('${1BAD}/sub', ws, opts)
  assert.equal(badVar.ok, false)
  assert.equal(badVar.kind, 'invalid-env')

  // Custom env var pointing to a real directory resolves to ok:true.
  const customCache = path.join(tmp, 'sccache-root')
  fs.mkdirSync(customCache, { recursive: true })
  const customOk = resolveAdditionalDirectory('${SCCACHE_CACHE_DIR}', ws, {
    ...opts,
    env: { SCCACHE_CACHE_DIR: customCache },
  })
  assert.equal(customOk.ok, true)
  assert.equal(customOk.physical, fs.realpathSync.native(customCache))

  assert.equal(resolveAdditionalDirectory('', ws, opts).kind, 'empty')
  assert.equal(resolveAdditionalDirectory('    ', ws, opts).kind, 'empty')
  assert.equal(resolveAdditionalDirectory('bad\0dir', ws, opts).kind, 'nul')
})

test('resolveAdditionalDirectory expands ${USERPROFILE} from env or homedir', t => {
  const tmp = makeTempDir(t)
  const profileHome = path.join(tmp, 'profile-home')
  const sub = path.join(profileHome, 'cache', 'tool')
  fs.mkdirSync(sub, { recursive: true })
  const ws = path.join(tmp, 'ws')
  fs.mkdirSync(ws, { recursive: true })

  const fromEnv = resolveAdditionalDirectory('${USERPROFILE}/cache/tool', ws, {
    platform: process.platform,
    env: { USERPROFILE: profileHome },
    homedir: () => path.join(tmp, 'wrong-home'),
  })
  assert.equal(fromEnv.ok, true)
  assert.equal(fromEnv.candidate, path.resolve(sub))

  const fromHomedir = resolveAdditionalDirectory('${USERPROFILE}/cache/tool', ws, {
    platform: process.platform,
    env: { USERPROFILE: '' },
    homedir: () => profileHome,
  })
  assert.equal(fromHomedir.ok, true)
  assert.equal(fromHomedir.candidate, path.resolve(sub))

  // Relative paths resolve against workspaceRoot.
  const relDir = path.join(ws, 'rel-extra')
  fs.mkdirSync(relDir, { recursive: true })
  const rel = resolveAdditionalDirectory('rel-extra', ws, { platform: process.platform })
  assert.equal(rel.ok, true)
  assert.equal(rel.candidate, relDir)
})

test('classifyDirSafety categorizes workspace, root, temp root, dsh-temp and ordinary dirs', () => {
  // POSIX fixture paths (non-existent on disk so lexical resolution is deterministic).
  const posixWs = '/nonexistent-fixture/ws'
  const posixTmp = '/nonexistent-fixture/var/tmp'
  const pOpts = { platform: 'posix', tmpDir: posixTmp }

  const inWs = classifyDirSafety('/nonexistent-fixture/ws/sub', posixWs, pOpts)
  assert.equal(inWs.inWorkspace, true)
  assert.equal(inWs.aclAllowed, false)
  assert.equal(inWs.reason, 'inside-workspace')

  const root = classifyDirSafety('/', posixWs, pOpts)
  assert.equal(root.reason, 'filesystem-root')
  assert.equal(root.aclAllowed, false)

  const tmpItself = classifyDirSafety(posixTmp, posixWs, pOpts)
  assert.equal(tmpItself.reason, 'contains-temp-root')
  assert.equal(tmpItself.aclAllowed, false)

  const tmpAncestor = classifyDirSafety('/nonexistent-fixture/var', posixWs, pOpts)
  assert.equal(tmpAncestor.reason, 'contains-temp-root')
  assert.equal(tmpAncestor.aclAllowed, false)

  const dshTmp = classifyDirSafety(posixTmp + '/dsh-abc', posixWs, pOpts)
  assert.equal(dshTmp.reason, 'dsh-temp-dir')
  assert.equal(dshTmp.aclAllowed, false)
  assert.equal(dshTmp.inWorkspace, false)

  const dshTmpNested = classifyDirSafety(posixTmp + '/dsh-abc/sub/dir', posixWs, pOpts)
  assert.equal(dshTmpNested.reason, 'dsh-temp-dir')

  const normalCache = classifyDirSafety(posixTmp + '/normal-cache', posixWs, pOpts)
  assert.deepEqual(normalCache, { aclAllowed: true, inWorkspace: false })

  const ordinary = classifyDirSafety('/nonexistent-fixture/opt/tools', posixWs, pOpts)
  assert.deepEqual(ordinary, { aclAllowed: true, inWorkspace: false })

  // Windows fixture paths.
  const winWs = 'C:\\__dsh_wp_nonexistent__\\ws'
  const winTmp = 'C:\\__dsh_wp_nonexistent__\\Temp'
  const wOpts = { platform: 'win32', tmpDir: winTmp }

  assert.equal(classifyDirSafety('C:\\', winWs, wOpts).reason, 'filesystem-root')
  const winInWs = classifyDirSafety('c:\\__dsh_wp_nonexistent__\\ws\\src', winWs, wOpts)
  assert.equal(winInWs.inWorkspace, true)
  assert.equal(winInWs.aclAllowed, false)
  assert.equal(winInWs.reason, 'inside-workspace')
  assert.equal(classifyDirSafety(winTmp, winWs, wOpts).reason, 'contains-temp-root')
  assert.equal(classifyDirSafety('C:\\__dsh_wp_nonexistent__', winWs, wOpts).reason, 'contains-temp-root')
  assert.equal(classifyDirSafety(winTmp + '\\dsh-xyz', winWs, wOpts).reason, 'dsh-temp-dir')
  assert.deepEqual(classifyDirSafety(winTmp + '\\normal-cache', winWs, wOpts), { aclAllowed: true, inWorkspace: false })
})

test('resolveValidateTargetPath resolves default, workspace dir, .dsh dir, file and quotes', t => {
  const tmp = makeTempDir(t)
  const ws = path.join(tmp, 'workspace')
  const dshDir = path.join(ws, '.dsh')
  fs.mkdirSync(dshDir, { recursive: true })

  assert.equal(
    resolveValidateTargetPath(undefined, ws, process.platform),
    path.join(ws, '.dsh', 'permission.json'),
  )
  assert.equal(
    resolveValidateTargetPath('   ', ws, process.platform),
    path.join(ws, '.dsh', 'permission.json'),
  )
  assert.equal(
    resolveValidateTargetPath(ws, ws, process.platform),
    path.join(ws, '.dsh', 'permission.json'),
  )
  assert.equal(
    resolveValidateTargetPath(dshDir, ws, process.platform),
    path.join(dshDir, 'permission.json'),
  )

  const customFile = path.join(tmp, 'custom.json')
  fs.writeFileSync(customFile, '{}', 'utf8')
  assert.equal(
    resolveValidateTargetPath(`  "${customFile}"  `, ws, process.platform),
    customFile,
  )
  assert.equal(
    resolveValidateTargetPath(`'${customFile}'`, ws, process.platform),
    customFile,
  )
  assert.equal(
    resolveValidateTargetPath(`"${ws}"`, tmp, process.platform),
    path.join(ws, '.dsh', 'permission.json'),
  )

  // Pure string behavior on posix platform for non-existent explicit file path.
  assert.equal(
    resolveValidateTargetPath('/abs/custom.json', '/ws', 'posix'),
    '/abs/custom.json',
  )
})

test('inferWorkspaceRootForFile returns parent of .dsh or fallback', t => {
  const tmp = makeTempDir(t)
  const ws = path.join(tmp, 'my-ws')
  const fileInDsh = path.join(ws, '.dsh', 'permission.json')
  const fallback = path.join(tmp, 'fallback-ws')
  assert.equal(inferWorkspaceRootForFile(fileInDsh, fallback, process.platform), ws)
  assert.equal(
    inferWorkspaceRootForFile(path.join(ws, 'other', 'permission.json'), fallback, process.platform),
    fallback,
  )
  assert.equal(inferWorkspaceRootForFile('/a/.dsh/permission.json', '/fallback', 'posix'), '/a')
})
