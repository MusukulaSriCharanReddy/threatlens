import { VERDICT_LABEL, type Verdict } from "@threatlens/core";

/**
 * Renders a URL so it can't be clicked or auto-linked:
 * `https://evil.example/x` -> `hxxps://evil[.]example/x`.
 */
export function defang(raw: string, max = 160): string {
  let out: string;
  try {
    const url = new URL(raw);
    const scheme = url.protocol.replace(/:$/, "").replace(/^http/i, "hxxp");
    const host = url.host.replace(/\./g, "[.]");
    out = `${scheme}://${host}${url.pathname === "/" && !url.search ? "" : url.pathname}${url.search}`;
  } catch {
    out = raw.replace(/^http/i, "hxxp").replace(/\./g, "[.]");
  }
  return out.length > max ? `${out.slice(0, max - 1)}…` : out;
}

export function verdictLabel(verdict: Verdict): string {
  return VERDICT_LABEL[verdict];
}

export function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}
