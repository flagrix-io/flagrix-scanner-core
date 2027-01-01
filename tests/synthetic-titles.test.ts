import { describe, expect, it } from "vitest"

import { getSyntheticRuleTitle, SYNTHETIC_RULE_TITLES } from "../src/index"
import {
  getSyntheticRuleTitle as getFromSubpath,
  SYNTHETIC_RULE_TITLES as SUBPATH_TITLES,
} from "../src/rules/synthetic-titles"

describe("canonical synthetic rule titles", () => {
  it("exports exact plain titles for all 6 code-generated MALWARE_SIGNATURE rules", () => {
    expect(SYNTHETIC_RULE_TITLES).toEqual({
      NPM_EXTENSION_CAPABILITY: "npm extension runs risky code",
      MCP_LOCAL_SCRIPT_CAPABILITY: "MCP config runs a risky local script",
      CLAUDE_ENABLE_ALL_MCP_COMBO: "Claude Code auto-approves project MCP servers",
      AGENT_INSTRUCTION_SCRIPT_CAPABILITY: "Agent instructions point to a risky local script",
      GIT_HOOK_LOCAL_SCRIPT_CAPABILITY: "Git hook runs a risky local script",
      GIT_CONFIG_LOCAL_SCRIPT_CAPABILITY: "Git config runs a risky local script",
    })
    expect(SUBPATH_TITLES).toBe(SYNTHETIC_RULE_TITLES)
    expect(getFromSubpath).toBe(getSyntheticRuleTitle)
  })

  it("looks up synthetic rule titles cleanly and ignores unknown or prototype keys", () => {
    for (const [id, title] of Object.entries(SYNTHETIC_RULE_TITLES)) {
      expect(getSyntheticRuleTitle(id)).toBe(title)
      expect(getSyntheticRuleTitle(` ${id} `)).toBe(title)
    }
    expect(getSyntheticRuleTitle(undefined)).toBeUndefined()
    expect(getSyntheticRuleTitle("UNKNOWN_RULE")).toBeUndefined()
    expect(getSyntheticRuleTitle("toString")).toBeUndefined()
    expect(getSyntheticRuleTitle("constructor")).toBeUndefined()
  })
})
