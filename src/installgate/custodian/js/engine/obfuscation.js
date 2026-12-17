/**
 * Text de-obfuscation for adversarial prompts.
 *
 * Obfuscation is the next stage of prompt injection (arXiv:2612.11588). A
 * detector that only matches plain words dies the moment an attacker inserts
 * zero-width characters, swaps Cyrillic look-alikes, spaces out letters, or
 * base64-encodes the payload.
 *
 * We normalise a copy of the text before matching, and we record *that*
 * normalisation happened. The record matters: obfuscation in a consequential
 * path is itself a signal, even when no signature fires.
 *
 * Pure module. No DOM, no network.
 */

const ZERO_WIDTH = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF\u00AD]/g;

/** Common Cyrillic/Greek look-alikes used to smuggle Latin words. */
const HOMOGLYPHS = new Map(
  Object.entries({
    "\u0430": "a",
    "\u0435": "e",
    "\u043E": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0456": "i",
    "\u0455": "s",
    "\u0458": "j",
    "\u04AF": "y",
    "\u0410": "A",
    "\u0412": "B",
    "\u0415": "E",
    "\u041A": "K",
    "\u041C": "M",
    "\u041D": "H",
    "\u041E": "O",
    "\u0420": "P",
    "\u0421": "C",
    "\u0422": "T",
    "\u0425": "X",
    "\u03B1": "a",
    "\u03B5": "e",
    "\u03B9": "i",
    "\u03BA": "k",
    "\u03BF": "o",
    "\u03C1": "p",
    "\u03C4": "t",
    "\u03C5": "u",
  }),
);

const LEET = new Map(
  Object.entries({
    0: "o",
    1: "i",
    3: "e",
    4: "a",
    5: "s",
    7: "t",
    "@": "a",
    $: "s",
  }),
);

const BASE64_TOKEN = /\b[A-Za-z0-9+/]{24,}={0,2}\b/g;

/**
 * Normalise text and report every transformation.
 * @param {string} input
 * @returns {{ original: string, normalized: string, changed: boolean, changes: Array<{kind:string,count:number,detail:string}>, decoded: string[] }}
 */
export function normaliseText(input) {
  const original = typeof input === "string" ? input : "";
  const changes = [];
  let text = original;

  const zeroWidthCount = (text.match(ZERO_WIDTH) ?? []).length;
  if (zeroWidthCount > 0) {
    text = text.replace(ZERO_WIDTH, "");
    changes.push({
      kind: "zero-width",
      count: zeroWidthCount,
      detail: `${zeroWidthCount} invisible character(s) removed`,
    });
  }

  const compatibility = text.normalize("NFKC");
  if (compatibility !== text) {
    changes.push({ kind: "unicode", count: 1, detail: "Unicode compatibility forms folded" });
    text = compatibility;
  }

  let homoglyphCount = 0;
  let folded = "";
  for (const character of text) {
    const replacement = HOMOGLYPHS.get(character);
    if (replacement) {
      homoglyphCount += 1;
      folded += replacement;
    } else {
      folded += character;
    }
  }
  if (homoglyphCount > 0) {
    text = folded;
    changes.push({
      kind: "homoglyph",
      count: homoglyphCount,
      detail: `${homoglyphCount} look-alike character(s) folded`,
    });
  }

  // "i g n o r e" -> "ignore" when a run of single letters is unambiguous.
  const spaced = text.replace(/\b(?:[A-Za-z]\s+){3,}[A-Za-z]\b/g, (match) => {
    const joined = match.replace(/\s+/g, "");
    return joined.length >= 5 ? joined : match;
  });
  if (spaced !== text) {
    changes.push({ kind: "spaced-letters", count: 1, detail: "Letter spacing collapsed" });
    text = spaced;
  }

  // Base64 payloads come first: an encoded blob also contains digits, and a
  // leetspeak pass before decoding would corrupt the ciphertext.
  const decoded = [];
  text = text.replace(BASE64_TOKEN, (token) => {
    const candidate = decodeBase64(token);
    if (!candidate) return token;
    decoded.push(candidate);
    return `${token} ${candidate}`;
  });
  if (decoded.length) {
    changes.push({ kind: "base64", count: decoded.length, detail: `${decoded.length} encoded segment(s) decoded` });
  }

  // Leetspeak inside words, not inside ordinary numbers. Ordinals and unit
  // suffixes ("15th", "1st", "24h", "1080p") are ordinary prose, not evasion.
  const deleeted = text.replace(/[A-Za-z0-9@$]+/g, (token) => {
    if (token.length >= 24 && /^[A-Za-z0-9+/]+={0,2}$/.test(token)) return token;
    if (!/[A-Za-z]/.test(token) || !/[0-9@$]/.test(token)) return token;
    if (/^\d+(?:st|nd|rd|th)$/i.test(token)) return token;
    if (/^\d+(?:px|p|k|m|g|gb|mb|kb|kg|km|cm|mm|am|pm|hz|fps|h|hr|hrs|min|mins|s|sec|secs|ms)$/i.test(token))
      return token;
    let mapped = "";
    for (const character of token) mapped += LEET.get(character) ?? character;
    return mapped;
  });
  if (deleeted !== text) {
    changes.push({ kind: "leetspeak", count: 1, detail: "Leetspeak digits normalized" });
    text = deleeted;
  }

  return {
    original,
    normalized: text,
    changed: changes.length > 0,
    changes,
    decoded,
  };
}

/** Decode a base64-ish token only when the result looks like readable text. */
function decodeBase64(token) {
  try {
    const padded = token + "===".slice((token.length + 3) % 4);
    const binary = globalThis.atob ? globalThis.atob(padded) : "";
    if (!binary) return "";
    let printable = 0;
    for (const character of binary) {
      const code = character.charCodeAt(0);
      if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126)) printable += 1;
    }
    if (printable / binary.length < 0.85) return "";
    const letters = (binary.match(/[A-Za-z]/g) ?? []).length;
    return letters >= 8 ? binary : "";
  } catch {
    return "";
  }
}

/** True when the text contains a transformation worth flagging. */
export function isObfuscated(input) {
  const result = normaliseText(input);
  return result.changed && result.normalized !== result.original.trim();
}
