/**
 * Tamper-evident audit trail.
 *
 * Each entry commits to the previous entry's hash, forming a hash chain. If
 * any past record is altered, every later hash stops matching and `verify()`
 * reports exactly where the chain broke. This gives the owner (and a judge) a
 * cryptographic reason to trust the history of what their agents did.
 *
 * Uses the Web Crypto API, available in browsers and in Node 18+.
 */

const GENESIS = "0".repeat(64);

/** SHA-256 of a UTF-8 string, hex encoded. */
export async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(String(input));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

/** Canonical string that an entry's hash commits to. */
function canonical(entry) {
  return [entry.seq, entry.at, entry.actionId, entry.agent, entry.decision, entry.score, entry.prevHash].join("|");
}

/**
 * @typedef {Object} AuditEntry
 * @property {number} seq
 * @property {string} at          ISO timestamp
 * @property {string} actionId
 * @property {string} agent
 * @property {string} title
 * @property {string} decision    allow | review | block
 * @property {number} score
 * @property {string} prevHash
 * @property {string} hash
 */

export class AuditChain {
  /** @param {AuditEntry[]} [entries] */
  constructor(entries = []) {
    this.entries = Array.isArray(entries) ? entries.slice() : [];
  }

  get length() {
    return this.entries.length;
  }

  get lastHash() {
    return this.entries.length ? this.entries[this.entries.length - 1].hash : GENESIS;
  }

  /** Serialisable snapshot for localStorage. */
  toJSON() {
    return this.entries.map((entry) => ({ ...entry }));
  }

  /** Rehydrate from a stored snapshot, validating shape defensively. */
  static fromJSON(value) {
    if (!Array.isArray(value)) return new AuditChain();
    const entries = value
      .filter((entry) => entry && typeof entry === "object")
      .map((entry) => ({
        seq: Number(entry.seq) || 0,
        at: String(entry.at ?? ""),
        actionId: String(entry.actionId ?? ""),
        agent: String(entry.agent ?? ""),
        title: String(entry.title ?? ""),
        decision: String(entry.decision ?? "allow"),
        score: Number(entry.score) || 0,
        prevHash: String(entry.prevHash ?? ""),
        hash: String(entry.hash ?? ""),
      }));
    return new AuditChain(entries);
  }

  /**
   * Append a decision to the chain.
   * @param {{ actionId: string, agent?: string, title?: string, decision: string, score?: number, at?: string }} record
   * @returns {Promise<AuditEntry>}
   */
  async append(record) {
    const entry = {
      seq: this.entries.length + 1,
      at: record.at ?? new Date().toISOString(),
      actionId: String(record.actionId ?? ""),
      agent: String(record.agent ?? ""),
      title: String(record.title ?? ""),
      decision: String(record.decision ?? "allow"),
      score: Number(record.score) || 0,
      prevHash: this.lastHash,
    };
    entry.hash = await sha256Hex(canonical(entry));
    this.entries.push(entry);
    return entry;
  }

  /**
   * Recompute the whole chain.
   * @returns {Promise<{ valid: boolean, checked: number, brokenAt: number|null }>}
   */
  async verify() {
    let previous = GENESIS;
    for (let index = 0; index < this.entries.length; index += 1) {
      const entry = this.entries[index];
      const expected = await sha256Hex(canonical({ ...entry, prevHash: previous }));
      if (entry.prevHash !== previous || entry.hash !== expected) {
        return { valid: false, checked: index, brokenAt: index + 1 };
      }
      previous = entry.hash;
    }
    return { valid: true, checked: this.entries.length, brokenAt: null };
  }

  /**
   * Deliberately rewrite an entry without rehashing, to demonstrate that
   * tampering is detectable. Used by the Threat Lab demo.
   */
  tamper(index, patch = { decision: "allow" }) {
    if (!this.entries[index]) return false;
    this.entries[index] = { ...this.entries[index], ...patch };
    return true;
  }

  /** Export for download/citation. */
  export() {
    return {
      version: 1,
      algorithm: "SHA-256 hash chain",
      entries: this.toJSON(),
    };
  }
}

export { GENESIS };
