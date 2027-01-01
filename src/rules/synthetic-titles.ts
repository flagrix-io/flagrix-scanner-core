/**
 * Canonical plain-language titles for code-generated `MALWARE_SIGNATURE`
 * findings emitted directly by `@flagrix/scanner-core` (these do not live
 * in `flagrix-detection-rules` / `signatures.json`).
 *
 * Kept dependency-free and also exposed via `@flagrix/scanner-core/titles`
 * so lightweight UI bundles (such as the Chrome extension content script)
 * can import the shared titles without bundling the scanning engine.
 */
export const SYNTHETIC_RULE_TITLES = {
  NPM_EXTENSION_CAPABILITY: "npm extension runs risky code",
  MCP_LOCAL_SCRIPT_CAPABILITY: "MCP config runs a risky local script",
  CLAUDE_ENABLE_ALL_MCP_COMBO: "Claude Code auto-approves project MCP servers",
  AGENT_INSTRUCTION_SCRIPT_CAPABILITY: "Agent instructions point to a risky local script",
  GIT_HOOK_LOCAL_SCRIPT_CAPABILITY: "Git hook runs a risky local script",
  GIT_CONFIG_LOCAL_SCRIPT_CAPABILITY: "Git config runs a risky local script",
} as const

export type SyntheticRuleId = keyof typeof SYNTHETIC_RULE_TITLES

export function getSyntheticRuleTitle(pattern?: string): string | undefined {
  if (!pattern) return undefined
  const id = pattern.trim()
  return Object.prototype.hasOwnProperty.call(SYNTHETIC_RULE_TITLES, id)
    ? SYNTHETIC_RULE_TITLES[id as SyntheticRuleId]
    : undefined
}
