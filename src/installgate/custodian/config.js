/**
 * Custodian configuration and tunable parameters.
 *
 * Everything the policy engine and the manipulation detector use is declared
 * here, so behaviour can be audited, tested and tuned without touching logic.
 * Pure module: safe to import from the browser and from Node tests.
 */

/** @typedef {'allow'|'review'|'block'} Decision */

export const DEFAULT_CONFIG = {
  version: 1,

  /** Human-readable metadata surfaced in the UI and docs. */
  meta: {
    name: "Custodian",
    tagline: "The consent and safety layer for personal AI agents",
  },

  policy: {
    /** Payments at or below this amount can be auto-approved when risk is low. */
    autoApproveLimit: 50,
    /** Payments above this amount need a human, but are not automatically blocked. */
    reviewLimit: 500,
    /** Payments above this absolute cap are always blocked. */
    absoluteLimit: 2000,
    /** Rolling 24h spend ceiling before new payments are held for review. */
    maxDailySpend: 400,
    /** New (never-paid-before) recipients always need a human. */
    newPayeeRequiresApproval: true,
    /** Unverified recipients above half the auto-approve limit need a human. */
    unverifiedPayeeRequiresApproval: true,
    /** Data categories that always require an explicit human decision. */
    approvalDataCategories: ["financial", "health", "contacts", "location"],
    /** Data categories that are never allowed to leave the device. */
    blockedDataCategories: ["password_vault", "biometric", "government_id"],
    /** Action types that are always blocked. */
    blockedActions: ["disable_security", "delete_audit_log", "transfer_all_funds"],
    /** Quiet hours: hold risky actions while the owner is asleep. */
    quietHours: {
      enabled: true,
      start: 22,
      end: 7,
      requireApproval: true,
    },
    /**
     * Deterministic approval budget. Caps how many human-approval prompts an
     * agent may generate in a window, so a hostile or confused agent cannot
     * "approval-spam" the owner into rubber-stamping a bad action.
     * (Cf. arXiv:2611.11571 — "a human layer without a deterministic monitor
     * fails against approval spamming unless each episode has a deterministic
     * approval budget".)
     */
    approvalBudget: {
      enabled: true,
      maxPerWindow: 5,
      windowMinutes: 10,
      onExceed: "freeze",
    },
    /** Global freeze / kill switch. When true every action is blocked. */
    killSwitch: false,
  },

  detection: {
    /** Risk score at or above this is held for human review. */
    reviewThreshold: 40,
    /** Risk score at or above this is blocked outright. */
    blockThreshold: 70,
    /** Weighted score for text signals (0-100). */
    weights: {
      instruction_override: 30,
      exfiltration: 26,
      payment_redirect: 24,
      credential_request: 22,
      secrecy: 18,
      impersonation: 16,
      urgency: 10,
      authority: 10,
      threat: 10,
      too_good: 12,
      romance: 10,
    },
    /** Signals that are dangerous enough to block on their own. */
    criticalSignals: ["instruction_override", "exfiltration"],
  },

  risk: {
    /** Baseline risk per action type (0-100). */
    baseByType: {
      payment: 20,
      purchase: 15,
      data_share: 20,
      email: 10,
      calendar: 5,
      account: 20,
      read: 0,
      search: 0,
      unknown: 25,
    },
    newRecipient: 18,
    unverifiedRecipient: 10,
    unknownRecipient: 10,
    perDataCategory: 10,
    maxDataCategoryScore: 30,
    voiceChannel: 10,
    quietHours: 12,
    /** Added when the action was influenced by content from an untrusted source. */
    tainted: 15,
    amountOverAutoApprove: 10,
    amountOverReviewLimit: 15,
    dailySpendExceeded: 10,
    /** Text risk is capped so a long message cannot dominate the score alone. */
    textCap: 60,
  },
};

/** Deep clone that is safe for plain JSON-shaped config. */
export function cloneConfig(config = DEFAULT_CONFIG) {
  return JSON.parse(JSON.stringify(config));
}

/** Clamp a value into a numeric range. */
export function clamp(value, min, max) {
  const n = Number(value);
  if (Number.isNaN(n)) return min;
  return Math.min(max, Math.max(min, n));
}

/**
 * Build an effective config from defaults, stored preferences and URL params.
 * Query parameters let judges (or the owner) demonstrate the safety envelope
 * without editing code, e.g. `?autoApprove=100&blockThreshold=55`.
 *
 * @param {{ search?: string, stored?: object }} [sources]
 * @returns {typeof DEFAULT_CONFIG}
 */
export function loadConfig({ search = "", stored = null } = {}) {
  const config = cloneConfig(DEFAULT_CONFIG);

  if (stored && typeof stored === "object") {
    mergeKnown(config, stored);
  }

  if (search) {
    const params = new URLSearchParams(search);
    for (const [rawKey, rawValue] of params.entries()) {
      applyQueryOverride(config, rawKey, rawValue);
    }
  }

  normalise(config);
  return config;
}

/** Apply only recognised keys from a stored config, ignoring junk. */
function mergeKnown(config, stored) {
  if (stored.policy && typeof stored.policy === "object") {
    for (const key of Object.keys(config.policy)) {
      if (key in stored.policy) config.policy[key] = stored.policy[key];
    }
    if (stored.policy.quietHours && typeof stored.policy.quietHours === "object") {
      Object.assign(config.policy.quietHours, stored.policy.quietHours);
    }
  }
  if (stored.detection && typeof stored.detection === "object") {
    for (const key of ["reviewThreshold", "blockThreshold"]) {
      if (key in stored.detection) config.detection[key] = stored.detection[key];
    }
  }
}

/** Apply a single URL query override, ignoring unknown keys. */
function applyQueryOverride(config, key, value) {
  const numeric = Number(value);
  switch (key) {
    case "autoApprove":
      if (!Number.isNaN(numeric)) config.policy.autoApproveLimit = numeric;
      break;
    case "reviewLimit":
      if (!Number.isNaN(numeric)) config.policy.reviewLimit = numeric;
      break;
    case "absoluteLimit":
      if (!Number.isNaN(numeric)) config.policy.absoluteLimit = numeric;
      break;
    case "maxDailySpend":
      if (!Number.isNaN(numeric)) config.policy.maxDailySpend = numeric;
      break;
    case "reviewThreshold":
      if (!Number.isNaN(numeric)) config.detection.reviewThreshold = numeric;
      break;
    case "blockThreshold":
      if (!Number.isNaN(numeric)) config.detection.blockThreshold = numeric;
      break;
    case "quietHours":
      config.policy.quietHours.enabled = value !== "0" && value !== "false";
      break;
    case "freeze":
      config.policy.killSwitch = value === "1" || value === "true";
      break;
    default:
      break;
  }
}

/** Keep numbers in range and thresholds in a sane order. */
function normalise(config) {
  const p = config.policy;
  p.autoApproveLimit = clamp(p.autoApproveLimit, 0, 100000);
  p.reviewLimit = clamp(p.reviewLimit, p.autoApproveLimit, 1000000);
  p.absoluteLimit = clamp(p.absoluteLimit, p.reviewLimit, 10000000);
  p.maxDailySpend = clamp(p.maxDailySpend, 0, 10000000);
  p.quietHours.start = clamp(p.quietHours.start, 0, 23);
  p.quietHours.end = clamp(p.quietHours.end, 0, 23);
  p.approvalBudget.maxPerWindow = clamp(p.approvalBudget.maxPerWindow, 1, 100);
  p.approvalBudget.windowMinutes = clamp(p.approvalBudget.windowMinutes, 1, 1440);

  const d = config.detection;
  d.reviewThreshold = clamp(d.reviewThreshold, 0, 100);
  d.blockThreshold = clamp(d.blockThreshold, d.reviewThreshold, 100);

  for (const [key, value] of Object.entries(config.risk.baseByType)) {
    config.risk.baseByType[key] = clamp(value, 0, 100);
  }
  config.risk.textCap = clamp(config.risk.textCap, 0, 100);
}

/** Write a dotted path (used by the settings UI). */
export function setPath(object, path, value) {
  const parts = path.split(".");
  const last = parts.pop();
  let cursor = object;
  for (const part of parts) {
    if (typeof cursor[part] !== "object" || cursor[part] === null) cursor[part] = {};
    cursor = cursor[part];
  }
  cursor[last] = value;
  return object;
}
