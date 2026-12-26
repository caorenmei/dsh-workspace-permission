import test from 'node:test'
import assert from 'node:assert/strict'

import {
  SUPPORTED_RULE_PREFIXES,
  allowsEscalation,
  compileCommandPattern,
  compilePathPattern,
  compileRuleSet,
  extractToolTargets,
  findDenyOrAsk,
  parsePatchPaths,
  parseRuleString,
  splitCommand,
} from '../lib/rules.js'
import { normalizeTargetPathForMatch } from '../lib/paths.js'

function compileSet(partial, options = {}) {
  return compileRuleSet(
    {
      allow: partial.allow ?? [],
      deny: partial.deny ?? [],
      ask: partial.ask ?? [],
      additionalDirectories: partial.additionalDirectories ?? [],
    },
    {
      workspaceRoot: '/ws',
      platform: 'posix',
      bashMatchesPwsh: true,
      homedir: () => '/home/tester',
      ...options,
    },
  )
}

function shellTargets(toolName, command) {
  const t = extractToolTargets(toolName, { command })
  assert.ok(t && t.type === 'shell')
  return t
}

test('parseRuleString accepts supported prefixes and extracts trimmed patterns', () => {
  assert.deepEqual(SUPPORTED_RULE_PREFIXES, ['Bash', 'Pwsh', 'PowerShell', 'Read', 'Write', 'Edit'])
  assert.deepEqual(parseRuleString('Bash(npm run:*)'), { ok: true, prefix: 'Bash', pattern: 'npm run:*' })
  assert.deepEqual(parseRuleString('Pwsh(Get-ChildItem *)'), { ok: true, prefix: 'Pwsh', pattern: 'Get-ChildItem *' })
  assert.deepEqual(parseRuleString('PowerShell(Get-Process)'), { ok: true, prefix: 'PowerShell', pattern: 'Get-Process' })
  assert.deepEqual(parseRuleString('Read(src/**)'), { ok: true, prefix: 'Read', pattern: 'src/**' })
  assert.deepEqual(parseRuleString('Write( dist/** )'), { ok: true, prefix: 'Write', pattern: 'dist/**' })
  assert.deepEqual(parseRuleString('Edit(src/*.ts)'), { ok: true, prefix: 'Edit', pattern: 'src/*.ts' })
  assert.deepEqual(parseRuleString('  Bash(echo (hi))  '), { ok: true, prefix: 'Bash', pattern: 'echo (hi)' })
})

test('parseRuleString rejects malformed or unsupported rules', () => {
  for (const bad of ['Bash', 'Bash npm test', 'WebFetch(*)', 'Bash()', 'Bash(   )', 'Bash(:*)', 'Bash( :* )', 'Bash(a\0b)', '', '   ', 42, null]) {
    const res = parseRuleString(bad)
    assert.equal(res.ok, false, `expected rejection for ${JSON.stringify(bad)}`)
    assert.equal(typeof res.reason, 'string')
    assert.ok(res.reason.length > 0)
  }
})

test('splitCommand is quote-aware and tracks redirection, substitution, balance and empty segments', () => {
  const single = splitCommand("'a && b ; c | d'")
  assert.deepEqual(single.segments, ["'a && b ; c | d'"])
  assert.equal(single.hasEmptySegment, false)
  assert.equal(single.hasBackgroundOrRedirect, false)

  const double = splitCommand('"x || y ; z > out"')
  assert.deepEqual(double.segments, ['"x || y ; z > out"'])
  assert.equal(double.hasBackgroundOrRedirect, false)

  const mixed = splitCommand('a && b ; c | d || e')
  assert.deepEqual(mixed.segments, ['a', 'b', 'c', 'd', 'e'])
  assert.equal(mixed.hasBackgroundOrRedirect, false)
  assert.equal(mixed.hasEmptySegment, false)
  assert.equal(mixed.unbalancedQuotes, false)
  assert.equal(mixed.hasSubstitution, false)

  const bg = splitCommand('sleep 1 & echo done')
  assert.equal(bg.hasBackgroundOrRedirect, true)
  assert.deepEqual(bg.segments, ['sleep 1', 'echo done'])

  assert.equal(splitCommand('a > out.txt').hasBackgroundOrRedirect, true)
  assert.equal(splitCommand('cat < in.txt').hasBackgroundOrRedirect, true)
  assert.equal(splitCommand('echo "a > b"').hasBackgroundOrRedirect, false)
  assert.equal(splitCommand("echo 'a < b'").hasBackgroundOrRedirect, false)

  assert.equal(splitCommand('echo `id`').hasSubstitution, true)
  assert.equal(splitCommand('echo $(id)').hasSubstitution, true)
  assert.equal(splitCommand('echo "`id`"').hasSubstitution, true)
  assert.equal(splitCommand("echo '$(id)'").hasSubstitution, true)
  assert.equal(splitCommand('echo "a `b` && $(c)"').hasSubstitution, true)

  assert.equal(splitCommand("echo 'unterminated").unbalancedQuotes, true)
  assert.equal(splitCommand('echo "unterminated').unbalancedQuotes, true)

  const trailing = splitCommand('a && ')
  assert.equal(trailing.hasEmptySegment, true)
  assert.deepEqual(trailing.segments, ['a', ''])

  // Escaped operators outside quotes do not split.
  assert.deepEqual(splitCommand('echo a\\;b').segments, ['echo a\\;b'])
})

test('compileCommandPattern handles :* prefix, glob * and ?, and escapes regex metacharacters', () => {
  const prefixMatch = compileCommandPattern('npm run test:*')
  assert.equal(prefixMatch('npm run test'), true)
  assert.equal(prefixMatch('npm run test --watch'), true)
  assert.equal(prefixMatch('npm run test\t--watch'), true)
  assert.equal(prefixMatch('   npm run test   '), true)
  assert.equal(prefixMatch('npm run testing'), false)
  assert.equal(prefixMatch('x npm run test'), false)

  const star = compileCommandPattern('git *')
  assert.equal(star("git commit -m 'a b'"), true)
  assert.equal(star('git'), false)

  const question = compileCommandPattern('ls ?')
  assert.equal(question('ls a'), true)
  assert.equal(question('ls ab'), false)
  assert.equal(question('ls '), false)

  const literal = compileCommandPattern('node a.js (x)+[y]')
  assert.equal(literal('node a.js (x)+[y]'), true)
  assert.equal(literal('node axjs x+y'), false)
  assert.equal(literal('node aXjs (x)+[y]'), false)
})

test('compilePathPattern on posix handles **, *, ?, absolute paths and ~', () => {
  const home = () => '/home/tester'

  const srcAll = compilePathPattern('src/**', '/ws', 'posix', home)
  assert.equal(srcAll.test('/ws/src'), true)
  assert.equal(srcAll.test('/ws/src/a/b.ts'), true)
  assert.equal(srcAll.test('/ws/src2/a.ts'), false)

  const tsGlob = compilePathPattern('**/*.ts', '/ws', 'posix', home)
  assert.equal(tsGlob.test('/ws/a.ts'), true)
  assert.equal(tsGlob.test('/ws/x/y/a.ts'), true)
  assert.equal(tsGlob.test('/ws/a.js'), false)

  const oneLevel = compilePathPattern('src/*.ts', '/ws', 'posix', home)
  assert.equal(oneLevel.test('/ws/src/a.ts'), true)
  assert.equal(oneLevel.test('/ws/src/sub/a.ts'), false)

  const singleChar = compilePathPattern('src/?.ts', '/ws', 'posix', home)
  assert.equal(singleChar.test('/ws/src/a.ts'), true)
  assert.equal(singleChar.test('/ws/src/ab.ts'), false)
  assert.equal(singleChar.test('/ws/src/.ts'), false)

  const abs = compilePathPattern('/other/**', '/ws', 'posix', home)
  assert.equal(abs.test('/other'), true)
  assert.equal(abs.test('/other/a/b'), true)
  assert.equal(abs.test('/ws/other/a'), false)

  const tilde = compilePathPattern('~/cache/**', '/ws', 'posix', home)
  assert.equal(tilde.test('/home/tester/cache/a'), true)
  assert.equal(tilde.test('/ws/~/cache/a'), false)

  // End-to-end normalization used by rule matching.
  const relRe = compilePathPattern('../out/**', '/ws', 'posix', home)
  assert.equal(relRe.test(normalizeTargetPathForMatch('../out/a.txt', '/ws', 'posix', home)), true)
  assert.equal(relRe.test(normalizeTargetPathForMatch('/out/a.txt', '/ws', 'posix', home)), true)
})

test('compilePathPattern on win32 is case-insensitive and converts backslashes', () => {
  const home = () => 'C:\\Users\\tester'
  const re = compilePathPattern('src/*.ts', 'C:\\ws', 'win32', home)
  assert.equal(re.test(normalizeTargetPathForMatch('C:/WS/SRC/A.TS', 'C:\\ws', 'win32', home)), true)
  assert.equal(re.test(normalizeTargetPathForMatch('C:\\ws\\src\\sub\\a.ts', 'C:\\ws', 'win32', home)), false)

  const bsPattern = compilePathPattern('src\\**', 'C:\\ws', 'win32', home)
  assert.equal(bsPattern.test(normalizeTargetPathForMatch('C:\\WS\\SRC\\a\\b.ts', 'C:\\ws', 'win32', home)), true)

  const absWin = compilePathPattern('D:/other/**', 'C:\\ws', 'win32', home)
  assert.equal(absWin.test(normalizeTargetPathForMatch('d:/OTHER/x.txt', 'C:\\ws', 'win32', home)), true)
  assert.equal(absWin.test(normalizeTargetPathForMatch('C:/other/x.txt', 'C:\\ws', 'win32', home)), false)

  const tildeWin = compilePathPattern('~/docs/**', 'C:\\ws', 'win32', home)
  assert.equal(tildeWin.test('C:/Users/tester/docs/a.md'), true)
})

test('extractToolTargets handles shell, file tools, str_replace_editor and apply_patch', () => {
  assert.deepEqual(extractToolTargets('bash', { command: 'ls -la' }), {
    type: 'shell',
    toolName: 'bash',
    command: 'ls -la',
  })
  assert.deepEqual(extractToolTargets('pwsh', { command: 'Get-ChildItem' }), {
    type: 'shell',
    toolName: 'pwsh',
    command: 'Get-ChildItem',
  })
  assert.deepEqual(extractToolTargets('read', { file_path: '/ws/a.ts' }), {
    type: 'paths',
    entries: [{ path: '/ws/a.ts', group: 'read' }],
  })
  assert.deepEqual(extractToolTargets('write', { file_path: '/ws/a.ts' }), {
    type: 'paths',
    entries: [{ path: '/ws/a.ts', group: 'write' }],
  })
  assert.deepEqual(extractToolTargets('edit', { file_path: '/ws/a.ts' }), {
    type: 'paths',
    entries: [{ path: '/ws/a.ts', group: 'edit' }],
  })

  assert.deepEqual(extractToolTargets('str_replace_editor', { command: 'view', path: '/ws/a' }), {
    type: 'paths',
    entries: [{ path: '/ws/a', group: 'read' }],
  })
  assert.deepEqual(extractToolTargets('str_replace_editor', { command: 'create', path: '/ws/a' }), {
    type: 'paths',
    entries: [{ path: '/ws/a', group: 'write' }],
  })
  assert.deepEqual(extractToolTargets('str_replace_editor', { command: 'str_replace', path: '/ws/a' }), {
    type: 'paths',
    entries: [{ path: '/ws/a', group: 'edit' }],
  })
  assert.deepEqual(extractToolTargets('str_replace_editor', { command: 'insert', path: '/ws/a' }), {
    type: 'paths',
    entries: [{ path: '/ws/a', group: 'edit' }],
  })
  assert.equal(extractToolTargets('str_replace_editor', { command: 'undo_edit', path: '/ws/a' }), null)

  assert.equal(extractToolTargets('bash', { command: '   ' }), null)
  assert.equal(extractToolTargets('read', {}), null)
  assert.equal(extractToolTargets('unknown_tool', { file_path: '/ws/a' }), null)
  assert.equal(extractToolTargets('bash', null), null)

  const patch = [
    '*** Begin Patch',
    '*** Add File: src/new.ts',
    '+const x = 1',
    '*** Update File: src/old.ts',
    '*** Move to: src/moved.ts',
    '@@',
    '*** Delete File: src/gone.ts',
    '*** End Patch',
  ].join('\n')
  const expectedEntries = [
    { path: 'src/new.ts', group: 'write' },
    { path: 'src/old.ts', group: 'edit' },
    { path: 'src/moved.ts', group: 'edit' },
    { path: 'src/gone.ts', group: 'edit' },
  ]
  assert.deepEqual(parsePatchPaths(patch), expectedEntries)
  assert.deepEqual(extractToolTargets('apply_patch', { input: patch }), {
    type: 'paths',
    entries: expectedEntries,
  })
  assert.equal(extractToolTargets('apply_patch', { input: 123 }), null)
})

test('allowsEscalation allows only safe simple/compound commands matching allow rules', () => {
  const set = compileSet({ allow: ['Bash(npm test:*)', 'Bash(npm run build:*)'] })
  assert.equal(allowsEscalation(set, shellTargets('bash', 'npm test --run')), true)
  assert.equal(allowsEscalation(set, shellTargets('bash', 'npm test && npm run build')), true)

  const onlyTest = compileSet({ allow: ['Bash(npm test:*)'] })
  assert.equal(allowsEscalation(onlyTest, shellTargets('bash', 'npm test && npm run build')), false)
  assert.equal(allowsEscalation(set, shellTargets('bash', 'npm test && rm -rf /')), false)
  assert.equal(allowsEscalation(set, shellTargets('bash', 'npm test > /tmp/x')), false)
  assert.equal(allowsEscalation(set, shellTargets('bash', 'npm test < /tmp/in')), false)
  assert.equal(allowsEscalation(set, shellTargets('bash', 'npm test &')), false)
  assert.equal(allowsEscalation(set, shellTargets('bash', 'npm test $(id)')), false)
  assert.equal(allowsEscalation(set, shellTargets('bash', 'npm test `id`')), false)
  assert.equal(allowsEscalation(set, shellTargets('bash', 'npm test "unclosed')), false)
  assert.equal(allowsEscalation(set, shellTargets('bash', 'npm test && ')), false)
})

test('deny and ask rules veto allow-based escalation (segment or full command)', () => {
  const segDeny = compileSet({
    allow: ['Bash(npm test:*)'],
    deny: ['Bash(rm:*)'],
  })
  assert.equal(allowsEscalation(segDeny, shellTargets('bash', 'npm test && rm -rf /tmp/x')), false)

  const fullDeny = compileSet({
    allow: ['Bash(npm test:*)'],
    deny: ['Bash(*--forbidden*)'],
  })
  assert.equal(allowsEscalation(fullDeny, shellTargets('bash', 'npm test --forbidden')), false)

  const askVeto = compileSet({
    allow: ['Bash(npm test:*)', 'Bash(npm run build:*)'],
    ask: ['Bash(npm run build:*)'],
  })
  assert.equal(allowsEscalation(askVeto, shellTargets('bash', 'npm test')), true)
  assert.equal(allowsEscalation(askVeto, shellTargets('bash', 'npm test && npm run build')), false)
  assert.deepEqual(findDenyOrAsk(askVeto, shellTargets('bash', 'npm test && npm run build')), {
    kind: 'ask',
    rule: 'Bash(npm run build:*)',
  })
})

test('findDenyOrAsk precedence: deny beats allow and ask; ask beats allow', () => {
  const both = compileSet({
    allow: ['Bash(npm test:*)'],
    ask: ['Bash(npm test:*)'],
    deny: ['Bash(npm test:*)'],
  })
  assert.deepEqual(findDenyOrAsk(both, shellTargets('bash', 'npm test --watch')), {
    kind: 'deny',
    rule: 'Bash(npm test:*)',
  })
  assert.equal(allowsEscalation(both, shellTargets('bash', 'npm test --watch')), false)

  const askOverAllow = compileSet({
    allow: ['Bash(npm test:*)'],
    ask: ['Bash(npm test:*)'],
  })
  assert.equal(findDenyOrAsk(askOverAllow, shellTargets('bash', 'npm test'))?.kind, 'ask')
  assert.equal(allowsEscalation(askOverAllow, shellTargets('bash', 'npm test')), false)

  const compound = compileSet({
    allow: ['Bash(echo ok:*)'],
    deny: ['Bash(rm:*)'],
  })
  assert.deepEqual(findDenyOrAsk(compound, shellTargets('bash', 'echo ok && rm -rf /tmp/x')), {
    kind: 'deny',
    rule: 'Bash(rm:*)',
  })
  assert.equal(findDenyOrAsk(compound, shellTargets('bash', 'echo ok')) , null)
})

test('shell tool-family matching honors bashMatchesPwsh and PowerShell aliases', () => {
  const allowBash = { allow: ['Bash(npm test:*)'] }
  const mapped = compileSet(allowBash, { bashMatchesPwsh: true })
  const unmapped = compileSet(allowBash, { bashMatchesPwsh: false })
  assert.equal(allowsEscalation(mapped, shellTargets('pwsh', 'npm test --watch')), true)
  assert.equal(allowsEscalation(unmapped, shellTargets('pwsh', 'npm test --watch')), false)
  assert.equal(allowsEscalation(unmapped, shellTargets('bash', 'npm test --watch')), true)

  const pwshOnly = compileSet({ allow: ['Pwsh(npm test:*)'] }, { bashMatchesPwsh: true })
  assert.equal(allowsEscalation(pwshOnly, shellTargets('pwsh', 'npm test --watch')), true)
  assert.equal(allowsEscalation(pwshOnly, shellTargets('bash', 'npm test --watch')), false)

  const psAlias = compileSet({ allow: ['PowerShell(npm test:*)'], deny: ['PowerShell(npm test:*)'] }, { bashMatchesPwsh: true })
  assert.equal(findDenyOrAsk(psAlias, shellTargets('pwsh', 'npm test'))?.kind, 'deny')
  assert.equal(findDenyOrAsk(psAlias, shellTargets('bash', 'npm test')), null)
})

test('path rules resolve relative to workspaceRoot and respect target groups', () => {
  const writeOut = compileSet({ allow: ['Write(../out/**)'] })
  assert.equal(allowsEscalation(writeOut, extractToolTargets('write', { file_path: '/out/a.txt' })), true)
  assert.equal(allowsEscalation(writeOut, extractToolTargets('write', { file_path: '../out/a.txt' })), true)
  assert.equal(allowsEscalation(writeOut, extractToolTargets('write', { file_path: '/other/a.txt' })), false)

  const patchMixed = extractToolTargets('apply_patch', {
    input: ['*** Begin Patch', '*** Add File: ../out/ok.txt', '*** Add File: /other/no.txt', '*** End Patch'].join('\n'),
  })
  assert.equal(allowsEscalation(writeOut, patchMixed), false)

  const patchBothAllowed = extractToolTargets('apply_patch', {
    input: ['*** Begin Patch', '*** Add File: ../out/one.txt', '*** Add File: ../out/sub/two.txt', '*** End Patch'].join('\n'),
  })
  assert.equal(allowsEscalation(writeOut, patchBothAllowed), true)
  assert.equal(allowsEscalation(writeOut, { type: 'paths', entries: [] }), false)

  const readEnvDeny = compileSet({ deny: ['Read(.env*)'], allow: ['Read(**)'] })
  assert.deepEqual(findDenyOrAsk(readEnvDeny, extractToolTargets('read', { file_path: '.env.local' })), {
    kind: 'deny',
    rule: 'Read(.env*)',
  })
  assert.equal(allowsEscalation(readEnvDeny, extractToolTargets('read', { file_path: '/ws/.env.local' })), false)
  // Read(...) group never matches write tool targets.
  assert.equal(findDenyOrAsk(readEnvDeny, extractToolTargets('write', { file_path: '/ws/.env.local' })), null)

  const groups = compileSet({ allow: ['Edit(src/**)'] })
  assert.equal(allowsEscalation(groups, extractToolTargets('edit', { file_path: 'src/a.ts' })), true)
  assert.equal(allowsEscalation(groups, extractToolTargets('write', { file_path: 'src/a.ts' })), false)

  const writeOnly = compileSet({ allow: ['Write(src/**)'] })
  assert.equal(allowsEscalation(writeOnly, extractToolTargets('write', { file_path: 'src/a.ts' })), true)
  assert.equal(allowsEscalation(writeOnly, extractToolTargets('edit', { file_path: 'src/a.ts' })), false)

  // parsePatchPaths Delete and Update map to edit group.
  const patchEdit = extractToolTargets('apply_patch', { input: '*** Update File: src/a.ts' })
  assert.equal(allowsEscalation(groups, patchEdit), true)
  assert.equal(allowsEscalation(writeOnly, patchEdit), false)
})

test('shell wrapper unwrapping supports ONLY the four specified prefixes (allow, deny, ask)', async () => {
  const { unwrapShellCommand } = await import('../lib/rules.js')
  const set = compileSet({
    allow: ['Bash(cmake --build:*)', 'Bash(ls:*)'],
    ask: ['Bash(git push:*)'],
    deny: ['Bash(rm:*)'],
  })

  // Supported four prefixes unwrap to inner command and hit allow / ask / deny.
  for (const wrapped of [
    'cmd /c "cmake --build --preset win-debug"',
    'bash -c "cmake --build --preset win-debug"',
    "sh -c 'cmake --build --preset win-debug'",
    'pwsh -Command "cmake --build --preset win-debug"',
  ]) {
    assert.equal(unwrapShellCommand(wrapped), 'cmake --build --preset win-debug', wrapped)
    assert.equal(allowsEscalation(set, shellTargets('bash', wrapped)), true, `allow wrapped: ${wrapped}`)
  }

  // Nested wrapper up to 2 layers works.
  const nested = 'bash -c "cmd /c cmake --build -j 4"'
  assert.equal(allowsEscalation(set, shellTargets('bash', nested)), true)

  // Unsupported wrapper forms are NOT unwrapped.
  assert.equal(unwrapShellCommand('powershell -Command "cmake --build"'), 'powershell -Command "cmake --build"')
  assert.equal(unwrapShellCommand('pwsh -c "cmake --build"'), 'pwsh -c "cmake --build"')
  assert.equal(unwrapShellCommand('cmd.exe /c "cmake --build"'), 'cmd.exe /c "cmake --build"')
  for (const unsupported of [
    'powershell -Command "cmake --build"',
    'pwsh -c "cmake --build"',
    'cmd.exe /c "cmake --build"',
  ]) {
    assert.equal(allowsEscalation(set, shellTargets('bash', unsupported)), false, `must not unwrap: ${unsupported}`)
  }

  // Unbalanced inner quotes never unwrap.
  const q = String.fromCharCode(34)
  const bad = 'bash -c ' + q + 'a ' + q + ' b ' + q
  assert.equal(unwrapShellCommand(bad), bad)

  // Non-wrapper commands containing wrapper text are not unwrapped.
  assert.equal(allowsEscalation(set, shellTargets('bash', 'echo "bash -c x"')), false)

  // Inner redirection / substitution still fails allow's simple guardrails.
  assert.equal(allowsEscalation(set, shellTargets('bash', 'bash -c "cmake --build 2>&1"')), false)
  assert.equal(allowsEscalation(set, shellTargets('bash', 'bash -c "cmake --build $(whoami)"')), false)

  // ask inside supported wrapper triggers ask and vetoes allow auto elevation.
  const askSet = compileSet({ allow: ['Bash(ls:*)'], ask: ['Bash(git push:*)'], deny: ['Bash(rm:*)'] })
  const askWrapped = extractToolTargets('bash', { command: 'cmd /c "git push origin main"' })
  assert.equal(findDenyOrAsk(askSet, askWrapped)?.kind, 'ask')
  assert.equal(allowsEscalation(askSet, askWrapped), false)

  // deny inside supported wrapper triggers hard deny.
  const denyWrapped = extractToolTargets('bash', { command: 'bash -c "rm -rf /tmp/x"' })
  assert.equal(findDenyOrAsk(askSet, denyWrapped)?.kind, 'deny')
  assert.equal(allowsEscalation(askSet, denyWrapped), false)
})
