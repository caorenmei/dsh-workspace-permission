import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(here, '..')
const innerSuite = path.join(here, 'integration', 'real-dsh-elevate.mjs')

function resolveElectronNodeExe() {
  if (process.env.DSH_NODE_EXECUTABLE && fs.existsSync(process.env.DSH_NODE_EXECUTABLE)) {
    return process.env.DSH_NODE_EXECUTABLE
  }
  if (process.env.DSH_INSTALL_DIR) {
    let cur = path.resolve(process.env.DSH_INSTALL_DIR)
    for (let i = 0; i < 8; i++) {
      if (fs.existsSync(path.join(cur, 'resources', 'app.asar', 'dsh', 'package.json'))) {
        const exe = path.join(cur, process.platform === 'win32' ? 'DeepSeek Harness.exe' : 'DeepSeek Harness')
        if (fs.existsSync(exe)) return exe
      }
      const parent = path.dirname(cur)
      if (parent === cur) break
      cur = parent
    }
  }
  if (process.platform === 'win32') {
    const fallback = path.join(
      os.homedir(),
      'AppData', 'Local', 'Programs', 'DeepSeek Harness', 'DeepSeek Harness.exe',
    )
    if (fs.existsSync(fallback)) return fallback
  }
  throw new Error(
    'Cannot locate DSH Electron executable for real-DSH integration tests. ' +
    'Set DSH_NODE_EXECUTABLE (path to DeepSeek Harness.exe).',
  )
}

// Run the inner --test process at module evaluation time (outside any running test context)
// and strip NODE_TEST* env so Node's test runner never treats this as recursive --test.
const childEnv = { ...process.env, ELECTRON_RUN_AS_NODE: '1' }
for (const key of Object.keys(childEnv)) {
  if (key.startsWith('NODE_TEST')) delete childEnv[key]
}
const electronExe = resolveElectronNodeExe()
const innerRun = spawnSync(electronExe, ['--test', innerSuite], {
  cwd: repoRoot,
  env: childEnv,
  encoding: 'utf8',
  timeout: 240_000,
  maxBuffer: 32 * 1024 * 1024,
})

test('real DSH integration suite (ToolsService + dsh-tool-pwsh + LocalJobRegistry) passes under Electron as-node', () => {
  const out = `${innerRun.stdout ?? ''}\n${innerRun.stderr ?? ''}`
  process.stdout.write(innerRun.stdout ?? '')
  if (innerRun.stderr) process.stderr.write(innerRun.stderr)
  if (innerRun.error) throw innerRun.error
  assert.equal(innerRun.status, 0, `real DSH integration suite exited with ${innerRun.status}\n${out.slice(-6000)}`)
  const m = /ℹ pass (\d+)/.exec(out) || /# pass (\d+)/.exec(out)
  assert.ok(m && Number(m[1]) >= 7, `expected at least 7 passing integration tests, TAP summary:\n${out.slice(-1500)}`)
})
