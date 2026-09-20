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

async function request<T>(config: ServerConfig, path: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (init.body) headers["Content-Type"] = "application/json";
  if (config.apiToken.trim()) headers.Authorization = `Bearer ${config.apiToken.trim()}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetch(`${config.serverUrl}${path}`, {
      ...init,
      headers,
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

  const body = (await response.json().catch(() => null)) as unknown;
  if (response.ok) return body as T;

  const serverMessage =
    body && typeof body === "object" && "error" in body && typeof (body as { error?: { message?: unknown } }).error?.message === "string"
      ? (body as { error: { message: string } }).error.message
      : null;

  if (response.status === 401 || response.status === 403) {
    throw new ApiError(
      "auth",
      config.apiToken.trim()
        ? "The server rejected the API token. Update it in Settings."
        : "This server requires an API token. Add it in Settings."
    );
  }
  if (response.status === 429) {
    const retryAfter = Number(response.headers.get("Retry-After"));
    const retryAfterMs = Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : null;
    throw new ApiError(
      "rate_limit",
      serverMessage ?? `The server is rate-limiting requests. Try again${retryAfterMs ? ` in ${Math.ceil(retryAfterMs / 1000)}s` : " shortly"}.`,
      retryAfterMs
    );
  }
  if (response.status === 400 || response.status === 413 || response.status === 422) {
    throw new ApiError("invalid", serverMessage ?? `The server rejected the request (HTTP ${response.status}).`);
  }
  throw new ApiError("server", serverMessage ?? `The server returned an error (HTTP ${response.status}).`);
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
