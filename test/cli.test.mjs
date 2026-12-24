import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const pkgRoot = path.resolve(fileURLToPath(import.meta.url), '..', '..')
const scriptPath = path.join(pkgRoot, 'scripts', 'validate-permission.mjs')

function runCli(args, cwd = pkgRoot) {
  const res = spawnSync(process.execPath, [scriptPath, ...args], {
    cwd,
    encoding: 'utf8',
    timeout: 15_000,
  })
  if (res.error) throw res.error
  return res
}

function makeTempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-wp-test-'))
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

function writeFile(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true })
  fs.writeFileSync(filePath, typeof data === 'string' ? data : JSON.stringify(data, null, 2), 'utf8')
}

test('cli validates a valid file with exit code 0 and ✅', t => {
  const tmp = makeTempDir(t)
  const file = path.join(tmp, 'permission.json')
  writeFile(file, { permissions: { allow: ['Bash(npm run build:*)'] } })

  const res = runCli([file])
  assert.equal(res.status, 0, res.stdout + res.stderr)
  assert.ok(res.stdout.includes('✅'))
})

test('cli rejects invalid rules and unsupported env placeholders with exit code 1 and item paths', t => {
  const tmp = makeTempDir(t)
  const file = path.join(tmp, 'permission.json')
  writeFile(file, {
    permissions: {
      allow: ['WebFetch(*)'],
      additionalDirectories: ['${TEMP}/x'],
    },
  })

  const res = runCli([file])
  assert.equal(res.status, 1, res.stdout + res.stderr)
  assert.ok(res.stdout.includes('❌'))
  assert.ok(res.stdout.includes('additionalDirectories[0]'))
  assert.ok(res.stdout.includes('allow[0]'))
})

test('cli reports missing file with exit code 1 and ❌ 权限文件不存在', t => {
  const tmp = makeTempDir(t)
  const missing = path.join(tmp, 'does-not-exist', 'permission.json')
  const res = runCli([missing])
  assert.equal(res.status, 1)
  assert.ok(res.stdout.includes('❌ 权限文件不存在'))
})

test('cli resolves workspace directory and .dsh directory arguments, and default cwd', t => {
  const tmp = makeTempDir(t)
  const ws = path.join(tmp, 'my-workspace')
  const dshDir = path.join(ws, '.dsh')
  writeFile(path.join(dshDir, 'permission.json'), { allow: ['Bash(ls:*)'] })

  const byWs = runCli([ws])
  assert.equal(byWs.status, 0, byWs.stdout + byWs.stderr)
  assert.ok(byWs.stdout.includes('✅'))
  assert.ok(byWs.stdout.includes(path.join(ws, '.dsh', 'permission.json')))

  const byDsh = runCli([dshDir])
  assert.equal(byDsh.status, 0, byDsh.stdout + byDsh.stderr)
  assert.ok(byDsh.stdout.includes(path.join(dshDir, 'permission.json')))

  // No arguments -> checks cwd/.dsh/permission.json.
  const byCwd = runCli([], ws)
  assert.equal(byCwd.status, 0, byCwd.stdout + byCwd.stderr)
  assert.ok(byCwd.stdout.includes(path.join(ws, '.dsh', 'permission.json')))
})

test('cli exits with status 2 on usage errors and 0 on --help', t => {
  const tooMany = runCli(['a.json', 'b.json'])
  assert.equal(tooMany.status, 2)

  const badFlag = runCli(['--unknown-flag'])
  assert.equal(badFlag.status, 2)

  const help = runCli(['--help'])
  assert.equal(help.status, 0)
  assert.ok(help.stdout.includes('退出码'))
})
