/**
 * Internationalised domain name helpers. Pure and browser-safe, so the
 * extension can use them offline (Node's `url.domainToUnicode` isn't available there).
 */

const BASE = 36;
const T_MIN = 1;
const T_MAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;
const MAX_CODE_POINT = 0x10ffff;

function digitOf(ch: string): number {
  const c = ch.charCodeAt(0);
  if (c >= 0x30 && c <= 0x39) return c - 22; // 0-9 → 26-35
  if (c >= 0x41 && c <= 0x5a) return c - 0x41; // A-Z → 0-25
  if (c >= 0x61 && c <= 0x7a) return c - 0x61; // a-z → 0-25
  return BASE;
}

function threshold(k: number, bias: number): number {
  if (k <= bias) return T_MIN;
  return k >= bias + T_MAX ? T_MAX : k - bias;
}

function adapt(delta: number, numPoints: number, firstTime: boolean): number {
  let d = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > ((BASE - T_MIN) * T_MAX) >> 1) {
    d = Math.floor(d / (BASE - T_MIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - T_MIN + 1) * d) / (d + SKEW));
}

/** Reads one generalised variable-length integer. Returns the new position and delta, or null if malformed. */
function readDelta(input: string, start: number, bias: number): { pos: number; delta: number } | null {
  let delta = 0;
  let w = 1;
  for (let pos = start, k = BASE; pos < input.length; k += BASE) {
    const digit = digitOf(input[pos++]);
    if (digit >= BASE) return null;
    delta += digit * w;
    const t = threshold(k, bias);
    if (digit < t) return { pos, delta };
    w *= BASE - t;
    if (delta > Number.MAX_SAFE_INTEGER) return null;
  }
  return null;
}

/**
 * Decodes a Punycode label body (RFC 3492, without the `xn--` prefix).
 * Returns null for malformed input rather than throwing.
 */
export function decodePunycode(input: string): string | null {
  // A DNS label is at most 63 characters, "xn--" included.
  if (input.length > 59) return null;
  const basicEnd = input.lastIndexOf("-");
  const output = [...(basicEnd > 0 ? input.slice(0, basicEnd) : "")].map(ch => ch.codePointAt(0)!);
  if (output.some(cp => cp >= 0x80)) return null;
  let n = INITIAL_N;
  let bias = INITIAL_BIAS;
  let i = 0;
  let pos = basicEnd > 0 ? basicEnd + 1 : 0;
  while (pos < input.length) {
    const read = readDelta(input, pos, bias);
    if (!read) return null;
    const oldI = i;
    i += read.delta;
    pos = read.pos;
    const length = output.length + 1;
    bias = adapt(i - oldI, length, oldI === 0);
    n += Math.floor(i / length);
    i %= length;
    if (n > MAX_CODE_POINT) return null;
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}

/** `xn--pple-43d.com` → `аpple.com`. Labels that fail to decode are kept as they are. */
export function hostnameToUnicode(hostname: string): string {
  return hostname
    .split(".")
    .map(label => (label.toLowerCase().startsWith("xn--") ? decodePunycode(label.slice(4)) ?? label : label))
    .join(".");
}

/**
 * Non-Latin letters that render (almost) identically to Latin ones in common
 * fonts. Deliberately limited to near-perfect matches to avoid false positives.
 */
const CONFUSABLES: Record<string, string> = {
  // Cyrillic
  "а": "a", "с": "c", "ԁ": "d", "е": "e", "һ": "h", "і": "i", "ј": "j", "ӏ": "l", "о": "o",
  "р": "p", "ԛ": "q", "ѕ": "s", "у": "y", "х": "x", "ԝ": "w", "ү": "y",
  "ԍ": "g", "к": "k",
  // Greek
  "α": "a", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "υ": "u", "χ": "x",
  // Armenian
  "օ": "o", "ս": "u", "հ": "h", "ց": "g",
  // Latin letters outside ASCII
  "ı": "i", "ɡ": "g", "ɑ": "a"
};

/**
 * The plain-Latin "skeleton" a reader sees: accents are stripped and
 * look-alike Cyrillic, Greek, Armenian and non-ASCII Latin letters are
 * mapped to their Latin twins.
 */
export function confusableSkeleton(text: string): string {
  return [...text.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase()].map(ch => CONFUSABLES[ch] ?? ch).join("");
}
