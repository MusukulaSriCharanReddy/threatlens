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

/**
 * Looks up existing VirusTotal reports for a URL, falling back to its domain.
 * Lookup only: the URL is never submitted for scanning, so private links
 * (password resets, invoices) are not published to VirusTotal's corpus.
 */
export async function lookupVirusTotal(
  url: string,
  hostname: string,
  apiKey: string | null,
  fetchImpl: FetchLike = fetch,
  timeoutMs = 10_000
): Promise<Reputation> {
  if (!apiKey) return empty("not_configured");

  const get = async (path: string) =>
    fetchImpl(`${API}${path}`, {
      headers: { "x-apikey": apiKey, accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs)
    });

  try {
    let scope: "url" | "domain" = "url";
    let res = await get(`/urls/${vtUrlId(url)}`);
    if (res.status === 404) {
      scope = "domain";
      res = await get(`/domains/${encodeURIComponent(hostname)}`);
    }
    if (res.status === 404) return empty("not_found");
    if (res.status === 429) return empty("rate_limited", "VirusTotal quota exceeded. Try again later.");
    if (res.status === 401 || res.status === 403) return empty("error", "VirusTotal rejected the API key.");
    if (!res.ok) return empty("error", `VirusTotal returned HTTP ${res.status}.`);

    const json = (await res.json()) as { data?: { attributes?: VtAttributes } };
    const attr = json.data?.attributes;
    if (!attr) return empty("error", "Unexpected VirusTotal response.");

    const s = attr.last_analysis_stats ?? {};
    const detections = Object.entries(attr.last_analysis_results ?? {})
      .filter(([, r]) => r.category === "malicious" || r.category === "suspicious")
      .map(([engine, r]) => ({ engine: r.engine_name ?? engine, category: r.category!, result: r.result ?? r.category! }))
      .sort((a, b) => (a.category === b.category ? a.engine.localeCompare(b.engine) : a.category === "malicious" ? -1 : 1));

    return {
      provider: "virustotal",
      status: "ok",
      scope,
      stats: {
        malicious: s.malicious ?? 0,
        suspicious: s.suspicious ?? 0,
        harmless: s.harmless ?? 0,
        undetected: s.undetected ?? 0
      },
      detections,
      categories: [...new Set(Object.values(attr.categories ?? {}))].slice(0, 8),
      reputation: typeof attr.reputation === "number" ? attr.reputation : null,
      lastAnalysisDate: attr.last_analysis_date ? new Date(attr.last_analysis_date * 1000).toISOString() : null,
      permalink: scope === "url"
        ? `https://www.virustotal.com/gui/url/${vtUrlId(url)}`
        : `https://www.virustotal.com/gui/domain/${encodeURIComponent(hostname)}`,
      error: null
    };
  } catch (err) {
    const msg = err instanceof Error && err.name === "TimeoutError" ? "VirusTotal timed out." : "Could not reach VirusTotal.";
    return empty("error", msg);
  }
}

export function reputationSignals(rep: Reputation): Signal[] {
  if (rep.status !== "ok" || !rep.stats) return [];
  const { malicious, suspicious } = rep.stats;
  const where = rep.scope === "domain" ? "this domain" : "this URL";
  const evidence = rep.detections.slice(0, 6).map(d => `${d.engine}: ${d.result}`);

  if (malicious >= 1) {
    const severity: Signal["severity"] = malicious >= 5 ? "critical" : malicious >= 2 ? "high" : "medium";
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
