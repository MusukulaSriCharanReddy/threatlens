import { ApiError, getAnalysis, submitAnalysis, type AnalysisRequestBody, type ServerConfig } from "./api.js";
import type { Investigation } from "./types.js";

export const POLL_INTERVAL_MS = 1500;
export const POLL_TIMEOUT_MS = 90_000;
const MAX_KEPT = 20;
/**
 * Investigations live in session storage (kept while the browser runs, never
 * synced or written to disk), one entry per key so concurrent runs don't race.
 */
export const INVESTIGATION_PREFIX = "inv:";

export async function listInvestigations(): Promise<Investigation[]> {
  const all = await chrome.storage.session.get(null);
  return Object.entries(all)
    .filter(([k]) => k.startsWith(INVESTIGATION_PREFIX))
    .map(([, v]) => v as Investigation)
    .sort((a, b) => b.updatedAt - a.updatedAt);
}

async function save(inv: Investigation): Promise<void> {
  await chrome.storage.session.set({ [INVESTIGATION_PREFIX + inv.key]: { ...inv, updatedAt: Date.now() } });
}

async function prune(): Promise<void> {
  const stale = (await listInvestigations()).slice(MAX_KEPT).map(i => INVESTIGATION_PREFIX + i.key);
  if (stale.length) await chrome.storage.session.remove(stale);
}

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

function fail(inv: Investigation, error: unknown): Investigation {
  const apiError =
    error instanceof ApiError ? error : new ApiError("server", error instanceof Error ? error.message : "Something went wrong.");
  return { ...inv, status: "error", error: { kind: apiError.kind, message: apiError.message } };
}

/**
 * Submits an analysis and polls until it finishes, recording progress in
 * session storage so the side panel can render it (and survive reopening).
 */
export async function runInvestigation(
  config: ServerConfig,
  key: string,
  origin: Investigation["origin"],
  body: AnalysisRequestBody
): Promise<Investigation> {
  let inv: Investigation = {
    key,
    origin,
    target: body.url ?? null,
    status: "submitting",
    analysisId: null,
    serverUrl: config.serverUrl,
    verdict: null,
    score: null,
    summary: null,
    signals: [],
    error: null,
    startedAt: Date.now(),
    updatedAt: Date.now()
  };
  await save(inv);
  await prune();

  try {
    const created = await submitAnalysis(config, body);
    if (!created?.id) throw new ApiError("server", "The server didn't return an analysis id.");
    inv = { ...inv, analysisId: created.id, status: created.status === "running" ? "running" : "queued" };
    await save(inv);
  } catch (error) {
    inv = fail(inv, error);
    await save(inv);
    return inv;
  }

  const deadline = Date.now() + POLL_TIMEOUT_MS;
  let transientFailures = 0;
  while (Date.now() < deadline) {
    await sleep(POLL_INTERVAL_MS);
    try {
      const report = await getAnalysis(config, inv.analysisId!);
      transientFailures = 0;
      if (report.status === "completed" || report.status === "failed") {
        inv = {
          ...inv,
          status: report.status,
          verdict: report.verdict,
          score: report.score,
          summary: report.summary ?? (report.status === "failed" ? report.error : null),
          signals: (report.signals ?? [])
            .filter(s => s.severity !== "info")
            .slice(0, 3)
            .map(s => ({ id: s.id, severity: s.severity, title: s.title }))
        };
        await save(inv);
        return inv;
      }
      if (report.status !== inv.status) {
        inv = { ...inv, status: report.status };
        await save(inv);
      }
    } catch (error) {
      if (error instanceof ApiError && error.kind === "rate_limit") {
        await sleep(error.retryAfterMs ?? 5000);
        continue;
      }
      // Ride out brief blips (server restart, network hiccup); give up on anything else.
      if (error instanceof ApiError && (error.kind === "unreachable" || error.kind === "timeout") && ++transientFailures < 3) continue;
      inv = fail(inv, error);
      await save(inv);
      return inv;
    }
  }

  inv = {
    ...inv,
    status: "error",
    error: { kind: "timeout", message: "The analysis is taking longer than expected. Open the full report to follow it on the server." }
  };
  await save(inv);
  return inv;
}

export async function clearInvestigations(): Promise<void> {
  await chrome.storage.session.clear();
}
