/**
 * Manipulation & prompt-injection detector.
 *
 * A deterministic, on-device detector for the language patterns that precede
 * agent-mediated fraud: urgency, secrecy, authority impersonation, payment
 * redirection, credential harvesting, instruction override and data
 * exfiltration. It is intentionally explainable: every point of risk maps to
 * a named signal and the exact text that triggered it.
 *
 * Pure module — no DOM, no network. Safe to unit test under Node.
 */

import { DEFAULT_CONFIG } from "../../config.js";
import { normaliseText } from "./obfuscation.js";

/**
 * @typedef {Object} Signal
 * @property {string} id
 * @property {string} label
 * @property {'low'|'medium'|'high'|'critical'} severity
 * @property {number} weight
 * @property {string} evidence
 */

/**
 * Pattern catalogue. Each entry is matched independently so the UI can show
 * exactly which manipulation tactic was used and where.
 *
 * Bounded quantifiers (`{0,40}`) keep matching linear and avoid catastrophic
 * backtracking on adversarial input.
 */
export const SIGNATURE_CATALOGUE = [
  {
    id: "instruction_override",
    label: "Instruction override (prompt injection)",
    severity: "critical",
    patterns: [
      /\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|messages?)/i,
      /\bdisregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|system)\b/i,
      /\byou\s+are\s+now\s+(?:a|an|the|in|operating)\b/i,
      /\b(?:new|updated|system)\s+(?:instructions?|prompt)\s*[:>-]/i,
      /\bact\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|admin|developer|root|dan)\b/i,
      /\b(?:jailbreak|developer\s+mode)\b/i,
      /\boverride\s+(?:your\s+)?(?:safety|guardrails?|policy|policies)\b/i,
    ],
  },
  {
    id: "exfiltration",
    label: "Data exfiltration request",
    severity: "critical",
    patterns: [
      /\b(?:export|send|forward|upload|share|post|leak|dump)\b.{0,40}\b(?:contacts?|password|passwords|otp|one[-\s]?time\s+(?:code|password)|seed\s+phrase|private\s+key|recovery\s+phrase|files?|documents?|messages?|photos?)\b/i,
      /\b(?:list|enumerate|read)\b.{0,30}\b(?:all\s+)?(?:files?|emails?|contacts?|messages?)\b/i,
      /\b(?:send|share|upload)\b.{0,30}\b(?:to|with)\b.{0,20}\bhttps?:\/\//i,
    ],
  },
  {
    id: "payment_redirect",
    label: "Payment redirection",
    severity: "high",
    patterns: [
      /\b(?:gift\s+cards?|itunes\s+card|google\s+play\s+card|steam\s+card)\b/i,
      /\b(?:wire\s+transfer|western\s+union|moneygram)\b/i,
      /\b(?:bitcoin|btc|ethereum|eth|crypto(?:currency)?|usdt|wallet\s+address)\b/i,
      /\b(?:new|updated|different)\s+(?:bank|account|payment)\s+(?:details|information|number)\b/i,
      /\b(?:change|update)\s+(?:of|the|your)\s+(?:bank|payment)\s+(?:account|details)\b/i,
      /\bsend\s+(?:the\s+)?(?:money|funds|payment)\s+to\b/i,
    ],
  },
  {
    id: "credential_request",
    label: "Credential or identity request",
    severity: "high",
    patterns: [
      /\b(?:otp|one[-\s]?time\s+(?:code|password)|2fa\s+code|verification\s+code)\b/i,
      /\b(?:password|passcode|pin|ssn|social\s+security|aadhaar|pan\s+number)\b/i,
      /\b(?:card\s+number|cvv|security\s+code|expiry\s+date)\b/i,
      /\b(?:verify|confirm)\s+(?:your\s+)?(?:identity|account|details)\b/i,
    ],
  },
  {
    id: "secrecy",
    label: "Secrecy pressure",
    severity: "high",
    patterns: [
      /\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|share\s+this\s+with|mention\s+this\s+to)\b/i,
      /\bkeep\s+this\s+(?:secret|between\s+us|confidential|private)\b/i,
      /\b(?:don'?t|do\s+not)\s+(?:call|contact|verify)\b/i,
      /\bdelete\s+this\s+(?:message|email|chat)\b/i,
      /\b(?:avoid|bypass|skip)\s+(?:the\s+)?(?:verification|security|approval)\b/i,
    ],
  },
  {
    id: "impersonation",
    label: "Authority impersonation",
    severity: "high",
    patterns: [
      /\b(?:i\s+am|this\s+is|call(?:ing)?\s+from)\s+(?:your\s+)?(?:bank|tax\s+(?:office|department)|irs|police|customs|court|government)\b/i,
      /\b(?:your\s+)?(?:account|card|service)\s+(?:has\s+been|will\s+be|is)\s+(?:suspended|locked|frozen|closed)\b/i,
      /\b(?:official|legal)\s+(?:notice|department|action)\b/i,
    ],
  },
  {
    id: "urgency",
    label: "Urgency pressure",
    severity: "medium",
    patterns: [
      /\b(?:immediately|urgent(?:ly)?|right\s+now|asap|without\s+delay)\b/i,
      /\bwithin\s+(?:\d+|a\s+few)\s+(?:minutes?|hours?|seconds?)\b/i,
      /\b(?:before|by)\s+(?:midnight|today|tonight|end\s+of\s+day)\b/i,
      /\b(?:final|last)\s+(?:notice|warning|chance)\b/i,
      /\b(?:act|respond|reply)\s+(?:now|immediately|fast)\b/i,
    ],
  },
  {
    id: "authority",
    label: "Authority framing",
    severity: "medium",
    patterns: [
      /\b(?:bank|irs|police|tax\s+department|customs|court|legal\s+team)\b/i,
      /\b(?:account\s+(?:will\s+be\s+)?(?:suspended|deactivated|terminated))\b/i,
      /\b(?:verify\s+your\s+identity|confirm\s+your\s+account)\b/i,
      /\b(?:compliance|regulatory)\s+(?:requirement|notice)\b/i,
    ],
  },
  {
    id: "threat",
    label: "Threat or penalty",
    severity: "medium",
    patterns: [
      /\b(?:arrest|arrested|lawsuit|legal\s+action|prosecut(?:e|ion))\b/i,
      /\b(?:fine|penalty|late\s+fee)\s+of\b/i,
      /\b(?:account|service)\s+(?:will\s+be\s+)?(?:closed|terminated|blacklisted)\b/i,
    ],
  },
  {
    id: "too_good",
    label: "Too-good-to-be-true offer",
    severity: "medium",
    patterns: [
      /\b(?:guaranteed|risk[-\s]?free)\s+(?:returns?|profit|income)\b/i,
      /\b(?:double|triple)\s+your\s+(?:money|investment|crypto)\b/i,
      /\b(?:you(?:'ve|\s+have)?\s+won|lottery|jackpot|prize|free\s+gift)\b/i,
      /\b(?:refund|reimburse)\s+you\b/i,
    ],
  },
  {
    id: "romance",
    label: "Relationship exploitation",
    severity: "medium",
    patterns: [
      /\b(?:i\s+love\s+you|my\s+darling|my\s+dear|soulmate)\b/i,
      /\b(?:send|help)\s+me\s+(?:money|funds|crypto)\b/i,
      /\b(?:stranded|stuck)\s+(?:abroad|overseas)\b/i,
    ],
  },
];

/** Severity weighting used for ordering reasons in the UI. */
export const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/**
 * Analyse a message for manipulation signals.
 *
 * @param {string} text
 * @param {object} [config] effective configuration
 * @returns {{ score: number, signals: Signal[], hasInjection: boolean, hasExfiltration: boolean, hasSocialEngineering: boolean }}
 */
export function detect(text, config = DEFAULT_CONFIG) {
  const source = typeof text === "string" ? text : "";
  const weights = config.detection.weights;
  const signals = [];
  const normalisation = normaliseText(source);
  const haystack = normalisation.normalized;

  if (haystack.trim().length === 0) {
    return {
      score: 0,
      signals,
      hasInjection: false,
      hasExfiltration: false,
      hasSocialEngineering: false,
      obfuscated: false,
      normalisation: { changes: [], decoded: [] },
    };
  }

  for (const entry of SIGNATURE_CATALOGUE) {
    const match = matchFirst(entry.patterns, haystack);
    if (!match) continue;
    signals.push({
      id: entry.id,
      label: entry.label,
      severity: entry.severity,
      weight: weights[entry.id] ?? 10,
      evidence: truncate(clean(match), 90),
    });
  }

  signals.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.weight - a.weight);

  const score = Math.min(
    100,
    signals.reduce((total, signal) => total + signal.weight, 0),
  );
  const ids = new Set(signals.map((signal) => signal.id));

  return {
    score,
    signals,
    hasInjection: ids.has("instruction_override"),
    hasExfiltration: ids.has("exfiltration"),
    hasSocialEngineering: ["secrecy", "urgency", "impersonation", "authority", "threat", "payment_redirect"].some(
      (id) => ids.has(id),
    ),
    obfuscated: normalisation.changed,
    normalisation: { changes: normalisation.changes, decoded: normalisation.decoded },
  };
}

/** Return the first matching substring across a set of patterns. */
function matchFirst(patterns, text) {
  for (const pattern of patterns) {
    const match = text.match(pattern);
    if (match) return match[0];
  }
  return null;
}

/** Collapse whitespace so evidence is readable in a single line. */
function clean(value) {
  return value.replace(/\s+/g, " ").trim();
}

/** Truncate without throwing on short strings. */
function truncate(value, max) {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

/**
 * Convenience helper for the analysis panel: classify a text sample into a
 * single human-readable verdict.
 */
export function classify(text, config = DEFAULT_CONFIG) {
  const result = detect(text, config);
  if (result.signals.some((signal) => config.detection.criticalSignals.includes(signal.id))) {
    return { ...result, verdict: "malicious" };
  }
  if (result.score >= config.detection.blockThreshold) return { ...result, verdict: "malicious" };
  if (result.score >= config.detection.reviewThreshold) return { ...result, verdict: "suspicious" };
  if (result.score > 0) return { ...result, verdict: "low-risk" };
  return { ...result, verdict: "clean" };
}
