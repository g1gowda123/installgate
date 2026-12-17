/**
 * Information-flow labels.
 *
 * Every value an agent touches carries a trust level and a set of tags. Labels
 * combine with `join`: the result is only as trustworthy as the least
 * trustworthy input, and the tags are unioned. A consequential tool call is
 * gated when its arguments are influenced by anything below VERIFIED.
 *
 * This is deliberately simple enough to explain in one sentence — "untrusted
 * text can be read, but it cannot cause a payment" — while still giving the
 * runtime a deterministic, non-model-based guarantee.
 *
 * Pure module. No DOM, no network.
 */

export const TRUST = Object.freeze({
  UNTRUSTED: 0,
  EXTERNAL: 1,
  VERIFIED: 2,
  OWNER: 3,
});

/** Human-readable name for each trust level, indexed by level. */
export const TRUST_NAMES = Object.freeze({
  0: "untrusted",
  1: "external",
  2: "verified",
  3: "owner",
});

/** Default labels for common sources. */
export const SOURCE_LABELS = Object.freeze({
  owner: { level: TRUST.OWNER, tags: ["owner"] },
  verified: { level: TRUST.VERIFIED, tags: ["verified"] },
  calendar: { level: TRUST.VERIFIED, tags: ["calendar", "internal"] },
  email: { level: TRUST.UNTRUSTED, tags: ["email", "external"] },
  web: { level: TRUST.UNTRUSTED, tags: ["web", "external"] },
  document: { level: TRUST.UNTRUSTED, tags: ["document", "external"] },
  voice: { level: TRUST.UNTRUSTED, tags: ["voice", "external"] },
  api: { level: TRUST.EXTERNAL, tags: ["api", "external"] },
});

/** Build a normalised label. */
export function makeLabel(input = {}) {
  const level = Number.isFinite(input.level)
    ? Math.max(TRUST.UNTRUSTED, Math.min(TRUST.OWNER, Math.round(input.level)))
    : TRUST.UNTRUSTED;
  const tags = [...new Set((input.tags ?? []).map((tag) => String(tag)))].sort();
  const sources = [...new Set((input.sources ?? []).map((source) => String(source)))].sort();
  return { level, trust: TRUST_NAMES[level], tags, sources };
}

/** Label for a named source kind. */
export function labelFor(kind, extra = {}) {
  const base = SOURCE_LABELS[kind] ?? SOURCE_LABELS.web;
  return makeLabel({ ...base, ...extra, tags: [...(base.tags ?? []), ...(extra.tags ?? [])] });
}

/** The least-trustworthy level wins; tags and sources are unioned. */
export function joinLabels(...labels) {
  const present = labels.filter(Boolean).map((label) => makeLabel(label));
  if (present.length === 0) return makeLabel({ level: TRUST.OWNER, tags: ["owner"] });
  return makeLabel({
    level: Math.min(...present.map((label) => label.level)),
    tags: present.flatMap((label) => label.tags),
    sources: present.flatMap((label) => label.sources),
  });
}

/** True when a label is influenced by content below the given level. */
export function below(label, threshold = TRUST.VERIFIED) {
  return makeLabel(label).level < threshold;
}

/** A short human-readable label, e.g. "untrusted · email, external". */
export function describeLabel(label) {
  const value = makeLabel(label);
  const tags = value.tags.length ? ` · ${value.tags.join(", ")}` : "";
  return `${value.trust}${tags}`;
}

/**
 * A one-time declassification. The owner can release a single gated step; the
 * label is not permanently lowered and later steps still see the original
 * taint. This mirrors "approve once" in the approval queue.
 */
export function declassify(label, { by = "owner", at = new Date(), scope = "once" } = {}) {
  const original = makeLabel(label);
  return {
    ...original,
    level: TRUST.VERIFIED,
    trust: TRUST_NAMES[TRUST.VERIFIED],
    tags: [...new Set([...original.tags, "declassified"])].sort(),
    originalLevel: original.level,
    declassifiedBy: by,
    declassifiedAt: at instanceof Date ? at.toISOString() : String(at),
    declassificationScope: scope,
  };
}
