/**
 * Capability passports for personal AI agents.
 *
 * The owner issues a signed, expiring, scoped grant to each agent. A grant says
 * exactly what the agent may do — which verb, up to what amount, to which
 * recipients, over which data categories. Anything outside the grant is not
 * "risky"; it is unauthorised.
 *
 * Two properties matter:
 *
 *  1. **Attenuation is monotonic.** A derived grant can only narrow the parent:
 *     lower amount, subset of recipients/categories, earlier expiry, no new
 *     delegation. An agent can hand a sub-agent a weaker passport, never a
 *     stronger one.
 *  2. **The passport is verifiable offline.** The payload is canonicalised and
 *     signed with ECDSA P-256. A tool server can verify it without calling the
 *     owner or a vendor.
 *
 * Pure logic is separated from cryptography so the attenuation rules can be
 * tested without keys. No DOM, no network.
 */

const ALG = "ECDSA-P256-SHA256";
const CURVE = { name: "ECDSA", namedCurve: "P-256" };
const SIGN = { name: "ECDSA", hash: "SHA-256" };

/** Every verb the runtime understands. */
export const VERBS = Object.freeze({
  PAY: "pay",
  PURCHASE: "purchase",
  SHARE_DATA: "share_data",
  SEND_EMAIL: "send_email",
  CALENDAR: "calendar",
  ACCOUNT: "account",
  READ_EMAIL: "read_email",
  SEARCH_WEB: "search_web",
  ANY: "any",
});

/** Map an action type to the capability verb it exercises. */
export function verbForAction(action) {
  switch (action?.type) {
    case "payment":
      return VERBS.PAY;
    case "purchase":
      return VERBS.PURCHASE;
    case "data_share":
      return VERBS.SHARE_DATA;
    case "email":
      return VERBS.SEND_EMAIL;
    case "calendar":
      return VERBS.CALENDAR;
    case "account":
      return VERBS.ACCOUNT;
    case "read":
    case "search":
      return action?.readVerb ?? VERBS.READ_EMAIL;
    default:
      return "unknown";
  }
}

/* ------------------------------------------------------------------ canonical */

/**
 * Deterministic JSON: object keys sorted recursively, no whitespace. Signatures
 * are only meaningful if both sides serialise exactly the same bytes.
 */
export function canonicalize(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(",")}}`;
}

/* --------------------------------------------------------------------- grants */

let counter = 0;

/** A short, unique-enough id. Uses crypto.randomUUID when available. */
export function grantId(prefix = "grant") {
  if (globalThis.crypto?.randomUUID) return `${prefix}_${globalThis.crypto.randomUUID().slice(0, 8)}`;
  counter += 1;
  return `${prefix}_${Date.now().toString(36)}_${counter}`;
}

/** Normalise one capability object, dropping unknown keys. */
export function normaliseCapability(input = {}) {
  const capability = { verb: String(input.verb ?? "unknown") };
  if (Number.isFinite(input.maxAmount) && input.maxAmount >= 0) capability.maxAmount = Number(input.maxAmount);
  if (Array.isArray(input.recipients) && input.recipients.length) {
    capability.recipients = [...new Set(input.recipients.map((value) => String(value).toLowerCase()))].sort();
  }
  if (Array.isArray(input.categories) && input.categories.length) {
    capability.categories = [...new Set(input.categories.map((value) => String(value).toLowerCase()))].sort();
  }
  if (Array.isArray(input.channels) && input.channels.length) {
    capability.channels = [...new Set(input.channels.map((value) => String(value).toLowerCase()))].sort();
  }
  if (input.requireVerified === true) capability.requireVerified = true;
  if (Number.isFinite(input.maxPerDay) && input.maxPerDay > 0) capability.maxPerDay = Number(input.maxPerDay);
  return capability;
}

/**
 * Issue an unsigned grant payload. Sign it with `signGrant` before use.
 * @param {{ subject: string, capabilities: object[], ttlMinutes?: number, now?: Date, issuer?: string, parentId?: string|null, delegable?: boolean }} spec
 */
export function issueGrant(spec) {
  const now = spec.now instanceof Date ? spec.now : new Date();
  const ttl = Number.isFinite(spec.ttlMinutes) ? spec.ttlMinutes : 60 * 24;
  return {
    version: 1,
    id: spec.id ?? grantId("grant"),
    issuer: spec.issuer ?? "owner",
    subject: String(spec.subject ?? "unknown"),
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + ttl * 60_000).toISOString(),
    delegable: spec.delegable === true,
    parentId: spec.parentId ?? null,
    capabilities: (spec.capabilities ?? []).map(normaliseCapability),
  };
}

/** True when every item in `child` is also in `parent`. */
function subset(child, parent) {
  if (!child) return true;
  if (!parent || parent.length === 0) return true; // parent unrestricted
  return child.every((value) => parent.includes(value));
}

/**
 * Attenuate a parent grant into a strictly weaker child grant.
 *
 * Returns `{ ok, grant, violations }`. A violation is a human-readable reason
 * why the requested child would exceed the parent's authority.
 *
 * @param {object} parent signed or unsigned grant payload
 * @param {{ subject?: string, capabilities: object[], ttlMinutes?: number, now?: Date, delegable?: boolean }} requested
 */
export function attenuate(parent, requested, now = new Date()) {
  const violations = [];
  const parentExpiry = new Date(parent.expiresAt).getTime();
  const requestedTtl = Number.isFinite(requested.ttlMinutes) ? requested.ttlMinutes : 60;
  const requestedExpiry = now.getTime() + requestedTtl * 60_000;

  if (requested.subject && requested.subject !== parent.subject) {
    violations.push("A sub-grant cannot change the subject agent.");
  }
  if (!Number.isFinite(parentExpiry)) {
    violations.push("The parent grant has no valid expiry.");
  } else if (requestedExpiry > parentExpiry) {
    violations.push("The sub-grant would outlive its parent.");
  }
  if (requested.delegable === true && parent.delegable !== true) {
    violations.push("The parent grant is not delegable.");
  }

  const children = [];
  for (const rawChild of requested.capabilities ?? []) {
    const child = normaliseCapability(rawChild);
    const covering = (parent.capabilities ?? []).filter(
      (candidate) => candidate.verb === child.verb || candidate.verb === VERBS.ANY,
    );
    if (covering.length === 0) {
      violations.push(`The parent has no “${child.verb}” capability to attenuate.`);
      continue;
    }

    const fits = covering.some((candidate) => {
      const issues = [];
      if (
        candidate.maxAmount !== undefined &&
        (child.maxAmount === undefined || child.maxAmount > candidate.maxAmount)
      ) {
        issues.push("amount");
      }
      if (!subset(child.recipients, candidate.recipients)) issues.push("recipients");
      if (!subset(child.categories, candidate.categories)) issues.push("categories");
      if (!subset(child.channels, candidate.channels)) issues.push("channels");
      if (child.requireVerified === true && candidate.requireVerified !== true) {
        // Narrowing to only-verified is allowed; it is stricter, not wider.
      }
      if (
        candidate.maxPerDay !== undefined &&
        (child.maxPerDay === undefined || child.maxPerDay > candidate.maxPerDay)
      ) {
        issues.push("daily count");
      }
      return issues.length === 0;
    });

    if (!fits) {
      violations.push(`The requested “${child.verb}” scope is wider than the parent's.`);
    } else {
      children.push(child);
    }
  }

  if (violations.length > 0) return { ok: false, grant: null, violations };

  const grant = issueGrant({
    subject: parent.subject,
    capabilities: children,
    ttlMinutes: Math.max(1, Math.min(requestedTtl, Math.floor((parentExpiry - now.getTime()) / 60_000))),
    now,
    issuer: parent.issuer,
    parentId: parent.id,
    delegable: requested.delegable === true && parent.delegable === true,
  });
  return { ok: true, grant, violations: [] };
}

/**
 * Check whether a grant authorises an action.
 * @returns {{ allowed: boolean, capability: object|null, reason: string, missing: boolean, expired: boolean }}
 */
export function checkCapability(grant, action, now = new Date()) {
  if (!grant) {
    return {
      allowed: false,
      capability: null,
      reason: "No capability passport was presented.",
      missing: true,
      expired: false,
    };
  }
  if (grant.revokedAt) {
    return {
      allowed: false,
      capability: null,
      reason: "This passport has been revoked.",
      missing: false,
      expired: false,
    };
  }
  const expiry = new Date(grant.expiresAt).getTime();
  if (!Number.isFinite(expiry) || expiry < now.getTime()) {
    return { allowed: false, capability: null, reason: "This passport has expired.", missing: false, expired: true };
  }

  const verb = verbForAction(action);
  const candidates = (grant.capabilities ?? []).filter(
    (capability) => capability.verb === verb || capability.verb === VERBS.ANY,
  );
  if (candidates.length === 0) {
    return {
      allowed: false,
      capability: null,
      reason: `“${grant.subject}” has no “${verb}” capability.`,
      missing: true,
      expired: false,
    };
  }

  const failures = [];
  for (const capability of candidates) {
    const problem = capabilityFailure(capability, action);
    if (!problem)
      return {
        allowed: true,
        capability,
        reason: "Inside the signed capability scope.",
        missing: false,
        expired: false,
      };
    failures.push(problem);
  }
  return {
    allowed: false,
    capability: candidates[0],
    reason: failures[0] ?? "Outside the signed capability scope.",
    missing: false,
    expired: false,
  };
}

/** Return a reason string when the action exceeds one capability, else null. */
function capabilityFailure(capability, action) {
  if (capability.maxAmount !== undefined) {
    const amount = Number.isFinite(action.amount) ? Number(action.amount) : 0;
    if (amount > capability.maxAmount) {
      return `Amount $${amount.toFixed(2)} exceeds the $${capability.maxAmount} capability cap.`;
    }
  }
  const recipient = action.recipient?.name;
  if (capability.recipients && capability.recipients.length) {
    if (!recipient || !capability.recipients.includes(String(recipient).toLowerCase())) {
      return `“${recipient ?? "unknown recipient"}” is not on the signed recipient list.`;
    }
  }
  if (capability.categories && capability.categories.length) {
    const categories = (action.dataCategories ?? []).map((value) => String(value).toLowerCase());
    const outside = categories.filter((value) => !capability.categories.includes(value));
    if (outside.length) return `Data category “${outside[0]}” is outside the signed data scope.`;
  }
  if (capability.channels && capability.channels.length) {
    const channel = String(action.channel ?? "").toLowerCase();
    if (channel && !capability.channels.includes(channel)) {
      return `Channel “${channel}” is outside the signed channel scope.`;
    }
  }
  if (capability.requireVerified === true && action.recipient?.verified !== true) {
    return "The recipient must be verified for this capability.";
  }
  return null;
}

/** Human-readable one-liner for a capability. */
export function describeCapability(capability) {
  const parts = [capability.verb.replace(/_/g, " ")];
  if (capability.maxAmount !== undefined) parts.push(`≤ $${capability.maxAmount}`);
  if (capability.recipients?.length) parts.push(`only ${capability.recipients.join(", ")}`);
  if (capability.categories?.length) parts.push(`data: ${capability.categories.join(", ")}`);
  if (capability.channels?.length) parts.push(`via ${capability.channels.join("/")}`);
  if (capability.requireVerified) parts.push("verified recipients only");
  return parts.join(" · ");
}

/* ------------------------------------------------------------------- signing */

function bytesToBase64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return globalThis.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64urlToBytes(value) {
  const padded = String(value).replace(/-/g, "+").replace(/_/g, "/") + "===".slice((String(value).length + 3) % 4);
  const binary = globalThis.atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

/** SHA-256 hex of a string. */
async function sha256Hex(input) {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(input)));
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

/** Generate the owner's signing key. Private key is an exportable JWK (demo). */
export async function generateOwnerKey() {
  const pair = await globalThis.crypto.subtle.generateKey(CURVE, true, ["sign", "verify"]);
  const publicKeyJwk = await globalThis.crypto.subtle.exportKey("jwk", pair.publicKey);
  const privateKeyJwk = await globalThis.crypto.subtle.exportKey("jwk", pair.privateKey);
  const keyId = (
    await sha256Hex(
      canonicalize({ crv: publicKeyJwk.crv, kty: publicKeyJwk.kty, x: publicKeyJwk.x, y: publicKeyJwk.y }),
    )
  ).slice(0, 16);
  return { publicKeyJwk, privateKeyJwk, keyId };
}

/**
 * Sign a grant payload.
 * @returns {Promise<{ payload: object, signature: string, alg: string, publicKey: object, keyId: string }>}
 */
export async function signGrant(payload, privateKeyJwk, publicKeyJwk, keyId) {
  const key = await globalThis.crypto.subtle.importKey("jwk", privateKeyJwk, CURVE, false, ["sign"]);
  const signature = await globalThis.crypto.subtle.sign(SIGN, key, new TextEncoder().encode(canonicalize(payload)));
  return {
    payload,
    signature: bytesToBase64url(new Uint8Array(signature)),
    alg: ALG,
    publicKey: publicKeyJwk,
    keyId,
  };
}

/**
 * Verify a signed passport. Checks the signature, key id, expiry, revocation.
 * @param {object} passport
 * @param {{ now?: Date, expectedKeyId?: string }} [options]
 */
export async function verifyPassport(passport, options = {}) {
  const now = options.now instanceof Date ? options.now : new Date();
  if (!passport || typeof passport !== "object" || !passport.payload || !passport.signature) {
    return { valid: false, reason: "Malformed passport.", grant: null };
  }
  if (passport.alg !== ALG) return { valid: false, reason: "Unsupported signature algorithm.", grant: null };

  const computedKeyId = (
    await sha256Hex(
      canonicalize({
        crv: passport.publicKey?.crv,
        kty: passport.publicKey?.kty,
        x: passport.publicKey?.x,
        y: passport.publicKey?.y,
      }),
    )
  ).slice(0, 16);

  if (computedKeyId !== passport.keyId) {
    return { valid: false, reason: "Passport key id does not match its public key.", grant: null };
  }
  if (options.expectedKeyId && options.expectedKeyId !== passport.keyId) {
    return { valid: false, reason: "Passport was not issued by the pinned owner key.", grant: null };
  }

  let signatureOk = false;
  try {
    const key = await globalThis.crypto.subtle.importKey("jwk", passport.publicKey, CURVE, false, ["verify"]);
    signatureOk = await globalThis.crypto.subtle.verify(
      SIGN,
      key,
      base64urlToBytes(passport.signature),
      new TextEncoder().encode(canonicalize(passport.payload)),
    );
  } catch {
    signatureOk = false;
  }
  if (!signatureOk) return { valid: false, reason: "Signature does not match the payload.", grant: null };

  const grant = passport.payload;
  if (grant.revokedAt) return { valid: false, reason: "This passport has been revoked.", grant };
  if (new Date(grant.expiresAt).getTime() < now.getTime()) {
    return { valid: false, reason: "This passport has expired.", grant };
  }
  return { valid: true, reason: "Signature valid. Scope is inside the owner's authority.", grant };
}
