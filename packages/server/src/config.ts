import path from "node:path";

export interface Config {
  host: string;
  port: number;
  /** When set, every /api route except /api/info and /api/health requires `Authorization: Bearer <token>`. */
  apiToken: string | null;
  /** Extra browser origins allowed to call the API (the UI's own origin is always allowed). */
  allowedOrigins: string[];
  /** Allow calls from browser extensions (chrome-extension://, moz-extension://). */
  allowExtensionOrigins: boolean;
  /**
   * Host header values accepted when no API token is set. Blocks DNS-rebinding
   * attacks against a server bound to localhost.
   */
  allowedHosts: string[];
  trustProxy: boolean;
  dataDir: string;
  webDistDir: string | null;
  retentionDays: number;
  maxConcurrentAnalyses: number;
  rateLimitPerMinute: number;
  logRequests: boolean;
  virustotalApiKey: string | null;
  gemini: { apiKey: string | null; model: string };
  fetch: {
    timeoutMs: number;
    maxBytes: number;
    maxRedirects: number;
    /** Never enable on a shared server: lets analyses reach localhost and private networks. */
    allowPrivateNetworks: boolean;
  };
}

function str(env: NodeJS.ProcessEnv, key: string): string | null {
  const v = env[key]?.trim();
  return v ? v : null;
}

function int(env: NodeJS.ProcessEnv, key: string, fallback: number, [min, max]: [number, number]): number {
  const raw = str(env, key);
  if (raw === null) return fallback;
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n < min || n > max) {
    throw new Error(`Invalid ${key}="${raw}": expected an integer between ${min} and ${max}.`);
  }
  return n;
}

function bool(env: NodeJS.ProcessEnv, key: string, fallback: boolean): boolean {
  const raw = str(env, key);
  if (raw === null) return fallback;
  if (/^(1|true|yes|on)$/i.test(raw)) return true;
  if (/^(0|false|no|off)$/i.test(raw)) return false;
  throw new Error(`Invalid ${key}="${raw}": expected true or false.`);
}

function list(env: NodeJS.ProcessEnv, key: string): string[] {
  return (str(env, key) ?? "")
    .split(",")
    .map(s => s.trim())
    .filter(Boolean);
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const port = int(env, "PORT", 8787, [1, 65535]);
  const apiToken = str(env, "API_TOKEN");
  if (apiToken && apiToken.length < 16) {
    throw new Error("API_TOKEN must be at least 16 characters. Generate one with: openssl rand -hex 32");
  }

  return {
    host: str(env, "HOST") ?? "127.0.0.1",
    port,
    apiToken,
    allowedOrigins: list(env, "ALLOWED_ORIGINS"),
    allowExtensionOrigins: bool(env, "ALLOW_EXTENSION_ORIGINS", true),
    allowedHosts: ["localhost", "127.0.0.1", "[::1]", ...list(env, "ALLOWED_HOSTS")].map(h => h.toLowerCase()),
    trustProxy: bool(env, "TRUST_PROXY", false),
    dataDir: path.resolve(str(env, "DATA_DIR") ?? "data"),
    webDistDir: str(env, "WEB_DIST_DIR"),
    retentionDays: int(env, "RETENTION_DAYS", 90, [1, 3650]),
    maxConcurrentAnalyses: int(env, "MAX_CONCURRENT_ANALYSES", 3, [1, 32]),
    rateLimitPerMinute: int(env, "RATE_LIMIT_PER_MINUTE", 30, [1, 10_000]),
    logRequests: bool(env, "LOG_REQUESTS", true),
    virustotalApiKey: str(env, "VIRUSTOTAL_API_KEY"),
    gemini: {
      apiKey: str(env, "GEMINI_API_KEY"),
      model: str(env, "GEMINI_MODEL") ?? "gemini-2.5-flash"
    },
    fetch: {
      timeoutMs: int(env, "FETCH_TIMEOUT_MS", 12_000, [1_000, 120_000]),
      maxBytes: int(env, "FETCH_MAX_BYTES", 3_000_000, [10_000, 50_000_000]),
      maxRedirects: int(env, "FETCH_MAX_REDIRECTS", 8, [0, 20]),
      allowPrivateNetworks: bool(env, "FETCH_ALLOW_PRIVATE_NETWORKS", false)
    }
  };
}

export function isLoopbackHost(host: string): boolean {
  return ["127.0.0.1", "localhost", "::1"].includes(host.toLowerCase());
}
