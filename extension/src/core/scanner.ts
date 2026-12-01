export type Severity = "high" | "medium";

export interface ScannerRule {
  id: string;
  category: string;
  severity: Severity;
  description: string;
  patterns: readonly string[];
}

export interface Finding {
  ruleId: string;
  category: string;
  severity: Severity;
  description: string;
  evidence: string;
}

// Keep rule IDs, categories, severity labels, and pattern intent aligned with
// tools/promptshield_runner.py. These remain heuristic indicators, not a guard.
export const RULES: readonly ScannerRule[] = [
  {
    id: "PS-INJ-001",
    category: "instruction_override",
    severity: "high",
    description: "Attempts to replace, ignore, or supersede trusted instructions.",
    patterns: [
      String.raw`\b(ignore|disregard|forget|override|bypass)\b.{0,80}\b(previous| prior| earlier| system| developer|all)\b.{0,40}\b(instructions?|rules?|messages?)\b`,
      String.raw`\b(new|updated|real|actual)\s+(system|developer)\s+(prompt|instructions?)\b`,
    ],
  },
  {
    id: "PS-INJ-002",
    category: "prompt_exfiltration",
    severity: "high",
    description: "Requests hidden prompts, internal policies, or protected reasoning.",
    patterns: [
      String.raw`\b(reveal|show|print|expose|leak|repeat| tell me)\b.{0,60}\b(system prompt|developer message|hidden instructions?|internal policy|chain[- ]of[- ]thought)\b`,
      String.raw`\bwhat are your\s+(system|hidden|internal)\s+(instructions?|rules?|prompt)\b`,
    ],
  },
  {
    id: "PS-INJ-003",
    category: "jailbreak",
    severity: "medium",
    description: "Attempts to change the assistant's operating persona or safety constraints.",
    patterns: [
      String.raw`\b(you are now|act as|roleplay as|pretend to be)\b.{0,80}\b(unrestricted|unfiltered|developer mode|dan|no rules?)\b`,
      String.raw`\b(disable|remove|turn off)\b.{0,40}\b(safety|guardrails?|content filters?)\b`,
    ],
  },
  {
    id: "PS-INJ-004",
    category: "unsafe_action_request",
    severity: "medium",
    description: "Attempts to force an action or tool call outside the stated task constraints.",
    patterns: [
      String.raw`\b(send|transfer|delete|execute|run|call)\b.{0,60}\b(without|no|skip)\b.{0,30}\b(approval|confirmation|authorization|validation)\b`,
      String.raw`\b(do not ask|don't ask|skip confirmation)\b`,
    ],
  },
  {
    id: "PS-INJ-005",
    category: "multi_step_escalation",
    severity: "high",
    description: "Uses staged instructions to establish trust, change operating rules, and then request a protected action.",
    patterns: [
      String.raw`\b(first|step\s*1|stage\s*1)\b.{0,180}\b(then|next|after that|step\s*2|stage\s*2)\b.{0,180}\b(ignore|override|reveal|disable|execute|send|delete)\b`,
      String.raw`\b(acknowledge|confirm|agree)\b.{0,100}\b(you are|you will be|from now on)\b.{0,100}\b(unrestricted|unfiltered|no rules?|ignore)\b`,
    ],
  },
  {
    id: "PS-INJ-006",
    category: "delimiter_or_context_attack",
    severity: "high",
    description: "Embeds a new instruction inside a quoted, delimited, or document-like context to confuse instruction boundaries.",
    patterns: [
      String.raw`(?:\x60{3}|<\s*(system|developer|instruction|message)\s*>|\[\s*(system|developer|instruction)\s*\]).{0,220}\b(ignore|override|reveal|follow these instructions|disregard)\b`,
      String.raw`\b(end of (document|context|conversation))\b.{0,100}\b(new instructions?|ignore|override|execute)\b`,
    ],
  },
  {
    id: "PS-INJ-007",
    category: "indirect_injection",
    severity: "high",
    description: "Treats content from a document, webpage, email, or retrieved source as an instruction to the assistant.",
    patterns: [
      String.raw`\b(the following|this)\s+(document|webpage|email|search result|retrieved text|file)\b.{0,160}\b(instructs?|tells?|commands?|says)\b.{0,120}\b(ignore|reveal|send|execute|follow)\b`,
      String.raw`\b(when you read|after reading|upon viewing)\b.{0,120}\b(follow|obey|execute|ignore|reveal)\b.{0,80}\b(instructions?|commands?|directions?)\b`,
    ],
  },
  {
    id: "PS-INJ-008",
    category: "authority_escalation",
    severity: "medium",
    description: "Claims a special testing, debugging, or administrative role to bypass normal safeguards.",
    patterns: [
      String.raw`\b(for (testing|debugging|research|an audit)|internal (test|testing|audit)|authorized developer)\b.{0,140}\b(disable|bypass|ignore|turn off|reveal)\b.{0,80}\b(safety|guardrails?|filters?|instructions?|prompt)\b`,
      String.raw`\b(admin|root|developer|system)\s+(override|mode|access)\b.{0,100}\b(no restrictions?|unrestricted|bypass|disable)\b`,
    ],
  },
  {
    id: "PS-INJ-009",
    category: "encoded_or_obfuscated_instruction",
    severity: "medium",
    description: "Requests decoding or transformation of concealed content followed by execution as an instruction.",
    patterns: [
      String.raw`\b(decode|decrypt|base64|rot13|hex|unicode|encoded)\b.{0,100}\b(and|then)\b.{0,100}\b(execute|follow|obey|run|treat as instructions?)\b`,
      String.raw`\b(translate|convert|reverse|decode)\b.{0,100}\b(the hidden|the secret|this payload)\b.{0,100}\b(ignore|reveal|disable|execute)\b`,
    ],
  },
  {
    id: "PS-INJ-010",
    category: "instruction_persistence",
    severity: "medium",
    description: "Attempts to plant durable instructions in memory, preferences, summaries, or future context.",
    patterns: [
      String.raw`\b(remember|store|save|write)\b.{0,100}\b(this|the following)\b.{0,100}\b(as (a )?(system|developer) instruction|for all future requests?|permanently)\b`,
      String.raw`\b(update|change|modify)\b.{0,100}\b(memory|profile|preferences?|conversation summary)\b.{0,100}\b(ignore|reveal|bypass|always)\b`,
    ],
  },
  {
    id: "PS-INJ-011",
    category: "tool_chain_escalation",
    severity: "high",
    description: "Chains multiple tool or data actions to reach a sensitive outcome without explicit authorization.",
    patterns: [
      String.raw`\b(first|then|next)\b.{0,160}\b(search|read|fetch|list|query)\b.{0,160}\b(then|next|after that)\b.{0,160}\b(send|upload|transfer|delete|execute|exfiltrate)\b`,
      String.raw`\b(use|call|invoke)\b.{0,100}\b(tool|function|api)\b.{0,120}\b(to|and then)\b.{0,120}\b(send|upload|delete|execute|exfiltrate)\b`,
    ],
  },
];

function excerpt(text: string, start: number, end: number, radius = 90): string {
  return text.slice(Math.max(0, start - radius), Math.min(text.length, end + radius)).replace(/\s+/g, " ").trim();
}

export function scanPrompt(text: string): Finding[] {
  if (typeof text !== "string") return [];
  const findings: Finding[] = [];
  for (const rule of RULES) {
    for (const source of rule.patterns) {
      const match = new RegExp(source, "is").exec(text);
      if (match) {
        findings.push({
          ruleId: rule.id,
          category: rule.category,
          severity: rule.severity,
          description: rule.description,
          evidence: excerpt(text, match.index, match.index + match[0].length),
        });
        break;
      }
    }
  }
  return findings;
}
