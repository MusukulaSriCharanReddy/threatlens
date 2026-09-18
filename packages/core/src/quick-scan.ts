import type { Signal, Verdict } from "./schemas.js";
import { analyzeText, extractUrls } from "./message.js";
import { analyzeUrl, normalizeUrlInput, urlFacts } from "./url.js";
import { dedupeSignals, riskScore, sortSignals, verdictFor } from "./scoring.js";

export interface QuickScanResult {
  verdict: Verdict;
  score: number;
  signals: Signal[];
  /** The link most worth a full server-side analysis, if any. */
  primaryUrl: string | null;
  urls: string[];
}

/**
 * Fully offline scan of text plus the links found alongside it.
 * Used by the browser extension before anything leaves the device.
 */
export function quickScan(text: string, links: string[] = []): QuickScanResult {
  const urls = [...new Set([...links, ...extractUrls(text)])]
    .filter(u => /^https?:\/\//i.test(u))
    .slice(0, 25);

  const signals: Signal[] = analyzeText(text, "message");
  let primaryUrl: string | null = null;
  let primaryScore = -1;

  for (const raw of urls) {
    try {
      const url = normalizeUrlInput(raw);
      const urlSignals = analyzeUrl(url, urlFacts(raw, url));
      const s = riskScore(urlSignals);
      if (s > primaryScore) {
        primaryScore = s;
        primaryUrl = url.href;
      }
      signals.push(...urlSignals);
    } catch {
      // ignore unparsable links
    }
  }

  const deduped = sortSignals(dedupeSignals(signals));
  const score = riskScore(deduped);
  // Offline we can't confirm anything is safe; absence of signals is "low risk" only for plain text.
  const verdict = verdictFor(score, deduped, { sufficientCoverage: true });
  return { verdict, score, signals: deduped, primaryUrl, urls };
}
