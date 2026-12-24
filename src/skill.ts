import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { SkillRegistrationLike, SkillsServiceLike } from './types.js'

export const SKILL_NAME = 'workspace-permission'
export const SKILL_DESCRIPTION =
  'Use when creating or editing <workspace>/.dsh/permission.json (allow, deny, ask, additionalDirectories, or ${ENV_VAR} entries) for the workspace-permission DSH plugin.'

/**
 * Reads the bundled SKILL.md, strips frontmatter, and injects the absolute path
 * to the read-only permission validator script. Zero external runtime dependencies.
 */
export function buildSkillRegistration(): SkillRegistrationLike {
  const skillFile = fileURLToPath(new URL('../skills/workspace-permission/SKILL.md', import.meta.url))
  const skillDir = path.dirname(skillFile)
  const validatorScript = fileURLToPath(new URL('../scripts/validate-permission.mjs', import.meta.url))
  const raw = fs.readFileSync(skillFile, 'utf8')
  const body = raw.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, '').trim()
  const content = body.replaceAll('{{VALIDATOR_SCRIPT}}', validatorScript).trim()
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

export function registerWorkspaceSkill(skills: SkillsServiceLike): () => void {
  return skills.register(buildSkillRegistration())
}
