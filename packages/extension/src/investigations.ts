import { ApiError, getAnalysis, submitAnalysis, type AnalysisRequestBody, type ServerConfig } from "./api.js";
import type { Report } from "@threatlens/core";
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

function newInvestigation(config: ServerConfig, key: string, origin: Investigation["origin"], body: AnalysisRequestBody): Investigation {
  return {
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
}

async function submit(config: ServerConfig, inv: Investigation, body: AnalysisRequestBody): Promise<Investigation> {
  try {
    const created = await submitAnalysis(config, body);
    if (!created?.id) throw new ApiError("server", "The server didn't return an analysis id.");
    return { ...inv, analysisId: created.id, status: created.status === "running" ? "running" : "queued" };
  } catch (error) {
    return fail(inv, error);
  }
}

function withReport(inv: Investigation, report: Report): Investigation {
  const fallbackSummary = report.status === "failed" ? report.error : null;
  return {
    ...inv,
    status: report.status as "completed" | "failed",
    verdict: report.verdict,
    score: report.score,
    summary: report.summary ?? fallbackSummary,
    signals: (report.signals ?? [])
      .filter(s => s.severity !== "info")
      .slice(0, 3)
      .map(s => ({ id: s.id, severity: s.severity, title: s.title }))
  };
}

interface PollState {
  inv: Investigation;
  done: boolean;
  transientFailures: number;
}

const MAX_TRANSIENT_FAILURES = 3;

async function onPollError(state: PollState, error: unknown): Promise<PollState> {
  if (error instanceof ApiError && error.kind === "rate_limit") {
    await sleep(error.retryAfterMs ?? 5000);
    return state;
  }
  // Ride out brief blips (server restart, network hiccup); give up on anything else.
  const transient = error instanceof ApiError && (error.kind === "unreachable" || error.kind === "timeout");
  const failures = state.transientFailures + 1;
  if (transient && failures < MAX_TRANSIENT_FAILURES) return { ...state, transientFailures: failures };
  return { ...state, inv: fail(state.inv, error), done: true };
}

async function pollOnce(config: ServerConfig, state: PollState): Promise<PollState> {
  try {
    const report = await getAnalysis(config, state.inv.analysisId!);
    if (report.status === "completed" || report.status === "failed") return { inv: withReport(state.inv, report), done: true, transientFailures: 0 };
    if (report.status === state.inv.status) return { ...state, transientFailures: 0 };
    const inv = { ...state.inv, status: report.status };
    await save(inv);
    return { inv, done: false, transientFailures: 0 };
  } catch (error) {
    return onPollError(state, error);
  }
}

async function pollUntilDone(config: ServerConfig, inv: Investigation): Promise<Investigation> {
  const deadline = Date.now() + POLL_TIMEOUT_MS;
  let state: PollState = { inv, done: false, transientFailures: 0 };
  while (Date.now() < deadline) {
    await sleep(POLL_INTERVAL_MS);
    state = await pollOnce(config, state);
    if (state.done) return state.inv;
  }
  return {
    ...state.inv,
    status: "error",
    error: { kind: "timeout", message: "The analysis is taking longer than expected. Open the full report to follow it on the server." }
  };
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
  let inv = newInvestigation(config, key, origin, body);
  await save(inv);
  await prune();

  inv = await submit(config, inv, body);
  await save(inv);
  if (inv.status === "error") return inv;

  inv = await pollUntilDone(config, inv);
  await save(inv);
  return inv;
}

export async function clearInvestigations(): Promise<void> {
  await chrome.storage.session.clear();
}
