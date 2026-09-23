import type { Reputation, Signal } from "@threatlens/core";

type FetchLike = typeof fetch;

const API = "https://www.virustotal.com/api/v3";

interface VtStats {
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
}

interface VtAttributes {
  last_analysis_stats?: VtStats;
  last_analysis_results?: Record<string, { category?: string; result?: string | null; engine_name?: string }>;
  last_analysis_date?: number;
  categories?: Record<string, string>;
  reputation?: number;
}

function empty(status: Reputation["status"], error: string | null = null): Reputation {
  return {
    provider: "virustotal", status, scope: null, stats: null, detections: [], categories: [],
    reputation: null, lastAnalysisDate: null, permalink: null, error
  };
}

/** VirusTotal URL identifier: unpadded base64url of the URL. */
export function vtUrlId(url: string): string {
  return Buffer.from(url).toString("base64url").replace(/=+$/, "");
}

export interface VirusTotalLookup {
  url: string;
  hostname: string;
  apiKey: string | null;
  fetchImpl?: FetchLike;
  timeoutMs?: number;
}

const STATUS_ERRORS: Record<number, [Reputation["status"], string]> = {
  429: ["rate_limited", "VirusTotal quota exceeded. Try again later."],
  401: ["error", "VirusTotal rejected the API key."],
  403: ["error", "VirusTotal rejected the API key."]
};

function detectionsOf(results: VtAttributes["last_analysis_results"]): Reputation["detections"] {
  const rank = (category: string) => (category === "malicious" ? 0 : 1);
  return Object.entries(results ?? {})
    .filter(([, r]) => r.category === "malicious" || r.category === "suspicious")
    .map(([engine, r]) => ({ engine: r.engine_name ?? engine, category: r.category!, result: r.result ?? r.category! }))
    .sort((a, b) => rank(a.category) - rank(b.category) || a.engine.localeCompare(b.engine));
}

function permalinkFor(scope: "url" | "domain", url: string, hostname: string): string {
  return scope === "url"
    ? `https://www.virustotal.com/gui/url/${vtUrlId(url)}`
    : `https://www.virustotal.com/gui/domain/${encodeURIComponent(hostname)}`;
}

function toReputation(attr: VtAttributes, scope: "url" | "domain", q: VirusTotalLookup): Reputation {
  const s = attr.last_analysis_stats ?? {};
  return {
    provider: "virustotal",
    status: "ok",
    scope,
    stats: { malicious: s.malicious ?? 0, suspicious: s.suspicious ?? 0, harmless: s.harmless ?? 0, undetected: s.undetected ?? 0 },
    detections: detectionsOf(attr.last_analysis_results),
    categories: [...new Set(Object.values(attr.categories ?? {}))].slice(0, 8),
    reputation: typeof attr.reputation === "number" ? attr.reputation : null,
    lastAnalysisDate: attr.last_analysis_date ? new Date(attr.last_analysis_date * 1000).toISOString() : null,
    permalink: permalinkFor(scope, q.url, q.hostname),
    error: null
  };
}

/** Fetches the URL report, falling back to the domain report when VirusTotal hasn't seen the URL. */
async function fetchReport(q: VirusTotalLookup & { apiKey: string }): Promise<{ res: Response; scope: "url" | "domain" }> {
  const get = (path: string) =>
    (q.fetchImpl ?? fetch)(`${API}${path}`, {
      headers: { "x-apikey": q.apiKey, accept: "application/json" },
      signal: AbortSignal.timeout(q.timeoutMs ?? 10_000)
    });
  const res = await get(`/urls/${vtUrlId(q.url)}`);
  if (res.status !== 404) return { res, scope: "url" };
  return { res: await get(`/domains/${encodeURIComponent(q.hostname)}`), scope: "domain" };
}

/**
 * Looks up existing VirusTotal reports for a URL, falling back to its domain.
 * Lookup only: the URL is never submitted for scanning, so private links
 * (password resets, invoices) are not published to VirusTotal's corpus.
 */
export async function lookupVirusTotal(q: VirusTotalLookup): Promise<Reputation> {
  if (!q.apiKey) return empty("not_configured");
  try {
    const { res, scope } = await fetchReport({ ...q, apiKey: q.apiKey });
    if (res.status === 404) return empty("not_found");
    const known = STATUS_ERRORS[res.status];
    if (known) return empty(...known);
    if (!res.ok) return empty("error", `VirusTotal returned HTTP ${res.status}.`);
    const attr = ((await res.json()) as { data?: { attributes?: VtAttributes } }).data?.attributes;
    return attr ? toReputation(attr, scope, q) : empty("error", "Unexpected VirusTotal response.");
  } catch (err) {
    return empty("error", err instanceof Error && err.name === "TimeoutError" ? "VirusTotal timed out." : "Could not reach VirusTotal.");
  }
}

function maliciousSeverity(malicious: number): Signal["severity"] {
  if (malicious >= 5) return "critical";
  return malicious >= 2 ? "high" : "medium";
}

export function reputationSignals(rep: Reputation): Signal[] {
  if (rep.status !== "ok" || !rep.stats) return [];
  const { malicious, suspicious } = rep.stats;
  const where = rep.scope === "domain" ? "this domain" : "this URL";
  const evidence = rep.detections.slice(0, 6).map(d => `${d.engine}: ${d.result}`);

  if (malicious >= 1) {
    const severity = maliciousSeverity(malicious);
    return [{
      id: "reputation.virustotal_malicious", category: "reputation", severity,
      title: `${malicious} security vendor${malicious === 1 ? "" : "s"} flag ${where} as malicious`,
      detail: `VirusTotal's most recent analysis of ${where}: ${malicious} malicious, ${suspicious} suspicious.${rep.scope === "domain" ? " This is a domain-level result; the exact URL hasn't been scanned." : ""}`,
      evidence
    }];
  }
  if (suspicious >= 2) {
    return [{
      id: "reputation.virustotal_suspicious", category: "reputation", severity: "low",
      title: `${suspicious} security vendors consider ${where} suspicious`,
      detail: "No vendor marked it malicious, but several flagged it as suspicious.",
      evidence
    }];
  }
  return [];
}
