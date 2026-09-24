import type { AnalysisStatus, Report, ServerInfo } from "@threatlens/core";
import type { InvestigationErrorKind } from "./types.js";

const REQUEST_TIMEOUT_MS = 15_000;

export class ApiError extends Error {
  constructor(
    readonly kind: InvestigationErrorKind,
    message: string,
    readonly retryAfterMs: number | null = null
  ) {
    super(message);
  }
}

export interface ServerConfig {
  serverUrl: string;
  apiToken: string;
}

export interface AnalysisRequestBody {
  url?: string;
  message?: string;
  source: "extension";
}

export function reportUrl(serverUrl: string, id: string): string {
  return `${serverUrl}/#/analysis/${encodeURIComponent(id)}`;
}

function requestHeaders(config: ServerConfig, hasBody: boolean): Record<string, string> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (hasBody) headers["Content-Type"] = "application/json";
  const token = config.apiToken.trim();
  if (token) headers.Authorization = `Bearer ${token}`;
  return headers;
}

/** fetch with a timeout; network failures become `timeout` or `unreachable` ApiErrors. */
async function send(config: ServerConfig, path: string, init: RequestInit): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    return await fetch(`${config.serverUrl}${path}`, {
      ...init,
      headers: requestHeaders(config, Boolean(init.body)),
      signal: controller.signal,
      credentials: "omit",
      cache: "no-store"
    });
  } catch {
    if (controller.signal.aborted) throw new ApiError("timeout", `The ThreatLens server at ${config.serverUrl} didn't respond in time.`);
    throw new ApiError(
      "unreachable",
      `Can't reach the ThreatLens server at ${config.serverUrl}. Check that it's running and that the Server URL in Settings is correct.`
    );
  } finally {
    clearTimeout(timer);
  }
}

/** The `{ error: { message } }` text from an error body, if present. */
function serverMessageOf(body: unknown): string | null {
  if (!body || typeof body !== "object" || !("error" in body)) return null;
  const message = (body as { error?: { message?: unknown } }).error?.message;
  return typeof message === "string" ? message : null;
}

function retryAfterMsOf(response: Response): number | null {
  const retryAfter = Number(response.headers.get("Retry-After"));
  return Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : null;
}

const INVALID_STATUSES = new Set([400, 413, 422]);

function errorFor(response: Response, serverMessage: string | null, config: ServerConfig): ApiError {
  const { status } = response;
  if (status === 401 || status === 403) {
    return new ApiError(
      "auth",
      config.apiToken.trim()
        ? "The server rejected the API token. Update it in Settings."
        : "This server requires an API token. Add it in Settings."
    );
  }
  if (status === 429) {
    const retryAfterMs = retryAfterMsOf(response);
    const when = retryAfterMs ? ` in ${Math.ceil(retryAfterMs / 1000)}s` : " shortly";
    return new ApiError("rate_limit", serverMessage ?? `The server is rate-limiting requests. Try again${when}.`, retryAfterMs);
  }
  if (INVALID_STATUSES.has(status)) {
    return new ApiError("invalid", serverMessage ?? `The server rejected the request (HTTP ${status}).`);
  }
  return new ApiError("server", serverMessage ?? `The server returned an error (HTTP ${status}).`);
}

async function request<T>(config: ServerConfig, path: string, init: RequestInit = {}): Promise<T> {
  const response = await send(config, path, init);
  const body = (await response.json().catch(() => null)) as unknown;
  if (response.ok) return body as T;
  throw errorFor(response, serverMessageOf(body), config);
}

export function getServerInfo(config: ServerConfig): Promise<ServerInfo> {
  return request<ServerInfo>(config, "/api/info");
}

export function submitAnalysis(config: ServerConfig, body: AnalysisRequestBody): Promise<{ id: string; status: AnalysisStatus }> {
  return request(config, "/api/analyses", { method: "POST", body: JSON.stringify(body) });
}

export function getAnalysis(config: ServerConfig, id: string): Promise<Report> {
  return request<Report>(config, `/api/analyses/${encodeURIComponent(id)}`);
}
