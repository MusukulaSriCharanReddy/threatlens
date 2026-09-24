import type {
  AnalysisStatus,
  ProgressEvent,
  Report,
  ReportSummary,
  ServerInfo,
  UpdateReportRequest,
  Verdict
} from "@threatlens/core";

/* ------------------------------------------------------------------ */
/* Errors & connectivity                                              */
/* ------------------------------------------------------------------ */

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export type Connectivity = "online" | "offline";
type ConnectivityListener = (state: Connectivity) => void;
const connectivityListeners = new Set<ConnectivityListener>();

export function onConnectivity(fn: ConnectivityListener): void {
  connectivityListeners.add(fn);
}

function reportConnectivity(state: Connectivity): void {
  for (const fn of connectivityListeners) fn(state);
}

/* ------------------------------------------------------------------ */
/* Token handling                                                     */
/* ------------------------------------------------------------------ */

const TOKEN_KEY = "threatlens.apiToken";

/** Asks the user for a token. Resolves to null when they cancel. */
export type TokenPrompt = (reason: "required" | "rejected") => Promise<string | null>;

let authRequired = false;
let tokenPrompt: TokenPrompt | null = null;
let pendingPrompt: Promise<string | null> | null = null;

function readToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function getToken(): string | null {
  return readToken();
}

const tokenListeners = new Set<() => void>();

/** Notified whenever the stored token is saved or cleared (e.g. after a 401). */
export function onTokenChange(fn: () => void): void {
  tokenListeners.add(fn);
}

export function setToken(token: string | null): void {
  queueMicrotask(() => tokenListeners.forEach(fn => fn()));
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage unavailable (private mode); the token lives only for this request */
  }
}

export function configureAuth(required: boolean, prompt: TokenPrompt): void {
  authRequired = required;
  tokenPrompt = prompt;
}

export function isAuthRequired(): boolean {
  return authRequired;
}

/** De-duplicates concurrent prompts so parallel 401s show one dialog. */
async function askForToken(reason: "required" | "rejected"): Promise<string | null> {
  if (!tokenPrompt) return null;
  pendingPrompt ??= tokenPrompt(reason).finally(() => {
    pendingPrompt = null;
  });
  const token = await pendingPrompt;
  if (token) setToken(token);
  return token;
}

/* ------------------------------------------------------------------ */
/* Request core                                                       */
/* ------------------------------------------------------------------ */

interface RequestOptions {
  method?: string;
  body?: unknown;
  /** Return the raw Response instead of parsing JSON (for downloads). */
  raw?: boolean;
  auth?: boolean;
}

async function request<T>(path: string, opts: RequestOptions = {}, attempt = 0): Promise<T> {
  const auth = opts.auth ?? true;
  if (auth) await ensureToken();
  const res = await send(path, opts, auth);
  if (res.status === 401 && auth && attempt < 3) {
    setToken(null);
    const fresh = await askForToken("rejected");
    if (fresh) return request<T>(path, opts, attempt + 1);
    throw new ApiError(401, "unauthorized", "The server rejected the access token.");
  }
  return readResponse<T>(res, opts.raw ?? false);
}

/** Prompts for a token up front when the server requires one and none is stored. */
async function ensureToken(): Promise<void> {
  if (!authRequired || readToken()) return;
  const token = await askForToken("required");
  if (!token) throw new ApiError(401, "unauthorized", "An access token is required to use this server.");
}

function buildHeaders(hasBody: boolean, auth: boolean): Record<string, string> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (hasBody) headers["Content-Type"] = "application/json";
  const token = readToken();
  if (auth && token) headers.Authorization = `Bearer ${token}`;
  return headers;
}

/** Performs the fetch and reports connectivity; network failures become ApiError(0). */
async function send(path: string, opts: RequestOptions, auth: boolean): Promise<Response> {
  const hasBody = opts.body !== undefined;
  try {
    const res = await fetch(path, {
      method: opts.method ?? "GET",
      headers: buildHeaders(hasBody, auth),
      body: hasBody ? JSON.stringify(opts.body) : undefined,
      credentials: "same-origin",
      cache: "no-store"
    });
    reportConnectivity("online");
    return res;
  } catch {
    reportConnectivity("offline");
    throw new ApiError(0, "network", "Could not reach the ThreatLens server. Check that it is running.");
  }
}

async function readResponse<T>(res: Response, raw: boolean): Promise<T> {
  if (!res.ok) throw await toApiError(res);
  if (raw) return res as T;
  if (res.status === 204) return undefined as T;
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "bad_response", "The server sent a response that could not be read.");
  }
}

async function toApiError(res: Response): Promise<ApiError> {
  let code = `http_${res.status}`;
  let message = defaultMessage(res.status);
  try {
    const data = (await res.json()) as { error?: { code?: unknown; message?: unknown } };
    if (typeof data.error?.code === "string") code = data.error.code;
    if (typeof data.error?.message === "string" && data.error.message) message = data.error.message;
  } catch {
    /* non-JSON error body */
  }
  return new ApiError(res.status, code, message);
}

function defaultMessage(status: number): string {
  switch (status) {
    case 400:
      return "The server could not accept this request.";
    case 401:
      return "An access token is required.";
    case 404:
      return "Not found.";
    case 413:
      return "The input is too large.";
    case 429:
      return "Too many requests. Wait a moment and try again.";
    default:
      return status >= 500 ? "The server hit an internal error." : `Request failed (HTTP ${status}).`;
  }
}

/* ------------------------------------------------------------------ */
/* Endpoints                                                          */
/* ------------------------------------------------------------------ */

export function getInfo(): Promise<ServerInfo> {
  return request<ServerInfo>("/api/info", { auth: false });
}

export function createAnalysis(input: { url?: string; message?: string }): Promise<{ id: string; status: AnalysisStatus }> {
  return request("/api/analyses", { method: "POST", body: { ...input, source: "web" } });
}

export interface ListQuery {
  limit: number;
  offset: number;
  q?: string;
  verdict?: Verdict;
}

export function listAnalyses(query: ListQuery): Promise<{ items: ReportSummary[]; total: number }> {
  const params = new URLSearchParams({ limit: String(query.limit), offset: String(query.offset) });
  if (query.q) params.set("q", query.q);
  if (query.verdict) params.set("verdict", query.verdict);
  return request(`/api/analyses?${params.toString()}`);
}

export function getAnalysis(id: string): Promise<Report> {
  return request<Report>(`/api/analyses/${encodeURIComponent(id)}`);
}

export function updateAnalysis(id: string, patch: UpdateReportRequest): Promise<Report> {
  return request<Report>(`/api/analyses/${encodeURIComponent(id)}`, { method: "PATCH", body: patch });
}

export function deleteAnalysis(id: string): Promise<void> {
  return request<void>(`/api/analyses/${encodeURIComponent(id)}`, { method: "DELETE" });
}

/** Downloads an export through fetch (so the auth header is sent) and saves it via a Blob URL. */
export async function downloadExport(id: string, format: "json" | "stix"): Promise<void> {
  const res = await request<Response>(`/api/analyses/${encodeURIComponent(id)}/export?format=${format}`, { raw: true });
  const blob = await res.blob();
  const fallback = `threatlens-${id}${format === "stix" ? ".stix" : ""}.json`;
  const filename = filenameFrom(res.headers.get("Content-Disposition")) ?? fallback;
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = href;
  a.download = filename;
  a.hidden = true;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(href), 10_000);
}

function filenameFrom(header: string | null): string | null {
  if (!header) return null;
  const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(header);
  if (!m?.[1]) return null;
  let name: string;
  try {
    name = decodeURIComponent(m[1]);
  } catch {
    name = m[1];
  }
  return safeFilename(name);
}

/** Keeps a server-suggested name a plain file name: no path separators, reserved or control characters. */
function safeFilename(name: string): string | null {
  const cleaned = [...name].map(ch => (ch.charCodeAt(0) < 0x20 || '\\/:*?"<>|'.includes(ch) ? "_" : ch)).join("").slice(0, 120);
  return cleaned || null;
}

/* ------------------------------------------------------------------ */
/* Live progress                                                      */
/* ------------------------------------------------------------------ */

export interface WatchHandlers {
  onEvent(event: ProgressEvent): void;
  /** Called once when the analysis has finished (either way). */
  onDone(status: AnalysisStatus): void;
  /** Called with each polled report when SSE is unavailable. */
  onPoll(report: Report): void;
  onError(error: ApiError): void;
}

const POLL_INTERVAL_MS = 1500;

/**
 * Follows an analysis via Server-Sent Events, falling back to polling
 * when the stream can't be opened or drops before completion.
 * Returns a function that stops watching.
 */
export function watchAnalysis(id: string, handlers: WatchHandlers): () => void {
  let stopped = false;
  let finished = false;
  let source: EventSource | null = null;
  let pollTimer: ReturnType<typeof setTimeout> | undefined;

  const finish = (status: AnalysisStatus) => {
    if (finished || stopped) return;
    finished = true;
    source?.close();
    handlers.onDone(status);
  };

  /** One poll; returns true when polling should continue. */
  const pollOnce = async (): Promise<boolean> => {
    try {
      const report = await getAnalysis(id);
      if (stopped || finished) return false;
      handlers.onPoll(report);
      if (report.status !== "completed" && report.status !== "failed") return true;
      finish(report.status);
      return false;
    } catch (err) {
      return !stopped && keepPollingAfter(err);
    }
  };

  /** Not-found and auth failures end polling; network blips keep trying. */
  const keepPollingAfter = (err: unknown): boolean => {
    const apiErr = err instanceof ApiError ? err : new ApiError(0, "unknown", String(err));
    if (apiErr.status !== 404 && apiErr.status !== 401) return true;
    handlers.onError(apiErr);
    return false;
  };

  const poll = async () => {
    if (stopped || finished) return;
    if (await pollOnce()) pollTimer = setTimeout(poll, POLL_INTERVAL_MS);
  };

  const fallBackToPolling = () => {
    source?.close();
    source = null;
    if (!stopped && !finished && pollTimer === undefined) void poll();
  };

  if (typeof EventSource === "undefined") {
    fallBackToPolling();
  } else {
    const params = new URLSearchParams();
    const token = readToken();
    if (authRequired && token) params.set("token", token);
    const qs = params.toString();
    source = new EventSource(`/api/analyses/${encodeURIComponent(id)}/events${qs ? `?${qs}` : ""}`);
    source.addEventListener("progress", e => {
      try {
        handlers.onEvent(JSON.parse((e as MessageEvent<string>).data) as ProgressEvent);
      } catch {
        /* ignore malformed event */
      }
    });
    source.addEventListener("done", e => {
      let status: AnalysisStatus = "completed";
      try {
        const data = JSON.parse((e as MessageEvent<string>).data) as { status?: AnalysisStatus };
        if (data.status) status = data.status;
      } catch {
        /* default to completed; the report fetch will tell the truth */
      }
      finish(status);
    });
    source.addEventListener("error", () => {
      if (!finished) fallBackToPolling();
    });
  }

  return () => {
    stopped = true;
    source?.close();
    if (pollTimer !== undefined) clearTimeout(pollTimer);
  };
}
