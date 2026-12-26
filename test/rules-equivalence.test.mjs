import test from 'node:test'
import assert from 'node:assert/strict'
import { allowsEscalation, compileRuleSet, extractToolTargets, findDenyOrAsk, splitCommand } from '../lib/rules.js'
import { normalizeTargetPathForMatch } from '../lib/paths.js'

// Independent reference implementation matching the pre-refactor rule semantics.
function refUnwrap(command) {
  const patterns = [
    /^cmd\s+\/c\s+([\s\S]+)$/i,
    /^bash\s+-c\s+([\s\S]+)$/i,
    /^sh\s+-c\s+([\s\S]+)$/i,
    /^pwsh\s+-command\s+([\s\S]+)$/i,
  ]
  let current = command.trim()
  for (let depth = 0; depth < 2; depth++) {
    let next = null
    for (const re of patterns) {
      const m = re.exec(current)
      if (!m) continue
      const rest = (m[1] ?? '').trim()
      if (!rest) continue
      const first = rest[0]
      const last = rest[rest.length - 1]
      if ((first === '"' || first === "'") && last === first && rest.length >= 2) {
        const inner = rest.slice(1, -1).trim()
        if (inner && !splitCommand(inner).unbalancedQuotes) {
          next = inner
          break
        }
      }
      if (!splitCommand(rest).unbalancedQuotes) {
        next = rest
        break
      }
    }
    if (next === null || next === current) break
    current = next
  }
  return current
}

function refCommandRuleHits(rule, command, segments) {
  if (!rule.testCommand) return false
  if (rule.testCommand(command)) return true
  for (const seg of segments) {
    if (seg !== '' && rule.testCommand(seg)) return true
  }
  const u = refUnwrap(command)
  if (u !== command.trim()) {
    if (rule.testCommand(u)) return true
    for (const seg of splitCommand(u).segments) {
      if (seg !== '' && rule.testCommand(seg)) return true
    }
  }
  return false
}

const refApplies = (rule, toolName) => (toolName === 'bash' ? rule.matchesBash : rule.matchesPwsh)

function refFindDenyOrAsk(set, targets) {
  if (targets.type === 'shell') {
    const split = splitCommand(targets.command)
    for (const kind of ['deny', 'ask']) {
      const list = kind === 'deny' ? set.denyRules : set.askRules
      for (const rule of list) {
        if (refApplies(rule, targets.toolName) && refCommandRuleHits(rule, targets.command, split.segments)) {
          return { kind, rule: rule.raw }
        }
      }
    }
    return null
  }
  const normalized = targets.entries.map(e => normalizeTargetPathForMatch(e.path, set.workspaceRoot, set.platform))
  for (const kind of ['deny', 'ask']) {
    const list = kind === 'deny' ? set.denyRules : set.askRules
    for (let i = 0; i < targets.entries.length; i++) {
      const entry = targets.entries[i]
      for (const rule of list) {
        if (rule.pathGroup === entry.group && rule.testNormalizedPath && rule.testNormalizedPath(normalized[i])) {
          return { kind, rule: rule.raw }
        }
      }
    }
  }
  return null
}

function refAllowsEscalation(set, targets) {
  if (refFindDenyOrAsk(set, targets) !== null) return false
  if (targets.type === 'shell') {
    const split = splitCommand(refUnwrap(targets.command))
    if (
      split.hasSubstitution ||
      split.unbalancedQuotes ||
      split.hasEmptySegment ||
      split.hasBackgroundOrRedirect ||
      split.segments.length === 0
    ) return false
    for (const seg of split.segments) {
      const applicableAllow = set.allowRules.filter(
        rule => refApplies(rule, targets.toolName) && rule.testCommand?.(seg),
      )
      if (applicableAllow.length === 0) return false
      const blocked = [...set.denyRules, ...set.askRules].some(
        rule => refApplies(rule, targets.toolName) && rule.testCommand?.(seg),
      )
      if (blocked) return false
    }
    return true
  }
  if (targets.entries.length === 0) return false
  for (const entry of targets.entries) {
    const norm = normalizeTargetPathForMatch(entry.path, set.workspaceRoot, set.platform)
    const allowed = set.allowRules.some(
      rule => rule.pathGroup === entry.group && rule.testNormalizedPath?.(norm),
    )
    if (!allowed) return false
  }
  return true
}

function mulberry32(seed) {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6D2B79F5) >>> 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const RULE_SETS = [
  {
    input: {
      allow: ['Bash(ls:*)', 'Bash(git status)', 'Bash(npm test:*)', 'Bash(echo *)'],
      deny: ['Bash(rm:*)'],
      ask: ['Bash(git push:*)'],
    },
    bashMatchesPwsh: true,
  },
  {
    input: {
      allow: ['Bash(echo:*)', 'Bash(pwd)', 'Bash(ls ?.txt)', 'Pwsh(Get-ChildItem:*)'],
      deny: ['Bash(echo secret*)', 'Bash(rm -rf:*)'],
      ask: ['Bash(ls /root*)', 'Bash(npm publish:*)'],
    },
    bashMatchesPwsh: false,
  },
  {
    input: {
      allow: ['Write(src/**)', 'Edit(src/**)', 'Bash(cat:*)'],
      deny: ['Read(.env*)', 'Bash(rm *)'],
      ask: ['Edit(package.json)', 'Write(dist/**)'],
    },
    bashMatchesPwsh: true,
  },
]

const PREFIXES = [
  '', ' ', '  ', 'cmd /c ', 'bash -c ', 'sh -c ', 'pwsh -Command ', 'powershell -Command ',
  'cmd.exe /c ', 'pwsh -c ', 'cmd /c bash -c ',
]
const CORES = [
  'ls', 'ls -la', 'ls a.txt', 'git status', 'git push origin main', 'git pushx',
  'rm -rf /tmp/x', 'rm file.txt', 'npm test', 'npm testing', 'echo ok', 'echo "a b"',
  "echo 'a b'", 'Get-ChildItem .', 'cat file.txt',
]
const SUFFIXES = [
  '', ' > out.txt', ' 2>&1', ' < in.txt', ' &', ' && ls', ' && rm -rf /tmp/x',
  ' ; git status', ' | grep a', ' $(id)', ' `id`', ' "unclosed', ' && ', '; ;', '\nls',
]

test('refactored rule matching is 100% equivalent to reference implementation (fuzz + path rules)', () => {
  const rand = mulberry32(20261226)
  const pick = arr => arr[Math.floor(rand() * arr.length)]
  const sets = RULE_SETS.map(cfg => compileRuleSet({ additionalDirectories: [], ...cfg.input }, {
    workspaceRoot: '/ws', platform: 'posix', bashMatchesPwsh: cfg.bashMatchesPwsh, homedir: () => '/home/u',
  }))

  let cases = 0
  for (let i = 0; i < 6000; i++) {
    let cmd = pick(PREFIXES) + pick(CORES) + pick(SUFFIXES)
    if (rand() < 0.35) {
      const quote = rand() < 0.5 ? '"' : "'"
      cmd = pick(PREFIXES) + quote + pick(CORES) + pick(['', ' --flag', ' a b']) + quote + pick(['', ' > log'])
    }
    const set = sets[i % sets.length]
    const tool = rand() < 0.5 ? 'bash' : 'pwsh'
    const targets = extractToolTargets(tool, { command: cmd })
    if (!targets) continue
    cases++
    assert.deepEqual(findDenyOrAsk(set, targets), refFindDenyOrAsk(set, targets), `findDenyOrAsk mismatch for ${JSON.stringify(cmd)}`)
    assert.equal(allowsEscalation(set, targets), refAllowsEscalation(set, targets), `allowsEscalation mismatch for ${JSON.stringify(cmd)}`)
  }

  const pathSamples = [
    { file_path: '/ws/.env.local' }, { file_path: '/ws/src/a.ts' }, { file_path: 'src/b.ts' },
    { file_path: '../dist/x.js' }, { file_path: 'package.json' },
  ]
  for (const tool of ['read', 'write', 'edit']) {
    for (const p of pathSamples) {
      for (const set of sets) {
        const targets = extractToolTargets(tool, p)
        assert.deepEqual(findDenyOrAsk(set, targets), refFindDenyOrAsk(set, targets))
        assert.equal(allowsEscalation(set, targets), refAllowsEscalation(set, targets))
      }
    }
  }
  const patchCases = [
    '*** Begin Patch\n*** Add File: src/new.ts\n+ok\n*** End Patch',
    '*** Begin Patch\n*** Add File: src/new.ts\n*** Update File: src/old.ts\n*** End Patch',
    '*** Begin Patch\n*** Update File: dist/out.js\n*** Move to: src/moved.ts\n*** End Patch',
    '*** Begin Patch\n*** Update File: package.json\n*** End Patch',
  ]
  for (const input of patchCases) {
    for (const set of sets) {
      const targets = extractToolTargets('apply_patch', { input })
      assert.deepEqual(findDenyOrAsk(set, targets), refFindDenyOrAsk(set, targets))
      assert.equal(allowsEscalation(set, targets), refAllowsEscalation(set, targets))
    }
  }
  assert.ok(cases >= 5900, `generated enough shell cases: ${cases}`)
})
