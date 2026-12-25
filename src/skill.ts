import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { SkillRegistrationLike, SkillsServiceLike } from './types.js'

export const SKILL_NAME = 'workspace-permission-edit'
export const SKILL_DESCRIPTION =
  'Use when creating or editing <workspace>/.dsh/permission.json (allow, deny, ask, additionalDirectories, or ${ENV_VAR} entries) for the workspace-permission DSH plugin.'

export const TOOL_SKILL_NAME = 'workspace-permission-tool-call'
export const TOOL_SKILL_DESCRIPTION =
  'Use when invoking shell commands (bash/pwsh) covered by workspace .dsh/permission.json allow rules so the command string matches an allow rule (workspace-permission DSH plugin).'

function readBodyWithoutFrontmatter(filePath: string): string {
  const raw = fs.readFileSync(filePath, 'utf8')
  return raw.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, '').trim()
}

/**
 * Config-edit skill registration (`workspace-permission-edit`): injects the
 * absolute path to the read-only validator script. Zero external dependencies.
 */
export function buildSkillRegistration(): SkillRegistrationLike {
  const skillFile = fileURLToPath(new URL('../skills/workspace-permission-edit/SKILL.md', import.meta.url))
  const skillDir = path.dirname(skillFile)
  const validatorScript = fileURLToPath(new URL('../scripts/validate-permission.mjs', import.meta.url))
  const content = readBodyWithoutFrontmatter(skillFile).replaceAll('{{VALIDATOR_SCRIPT}}', validatorScript).trim()
  return {
    name: SKILL_NAME,
    description: SKILL_DESCRIPTION,
    source: 'bundled',
    provider: '@caorenmei/dsh-workspace-permission',
    path: skillFile,
    resourceBase: { kind: 'directory', path: skillDir },
    content,
  }
}

/** Command-invocation skill registration (`workspace-permission-tool-call`). */
export function buildToolCallSkillRegistration(): SkillRegistrationLike {
  const skillFile = fileURLToPath(
    new URL('../skills/workspace-permission-tool-call/SKILL.md', import.meta.url),
  )
  const skillDir = path.dirname(skillFile)
  return {
    name: TOOL_SKILL_NAME,
    description: TOOL_SKILL_DESCRIPTION,
    source: 'bundled',
    provider: '@caorenmei/dsh-workspace-permission',
    path: skillFile,
    resourceBase: { kind: 'directory', path: skillDir },
    content: readBodyWithoutFrontmatter(skillFile),
  }
}

export function registerWorkspaceSkill(skills: SkillsServiceLike): () => void {
  return skills.register(buildSkillRegistration())
}

/** Registers both bundled skills and returns a combined disposer releasing both. */
export function registerBundledSkills(skills: SkillsServiceLike): () => void {
  const disposers = [
    skills.register(buildSkillRegistration()),
    skills.register(buildToolCallSkillRegistration()),
  ]
  return () => {
    for (const dispose of disposers) {
      try {
        dispose()
      } catch {
        // best-effort cleanup so both skills still get disposal attempts
      }
    }
  }
}
