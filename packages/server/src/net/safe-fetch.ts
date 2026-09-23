import { createHash } from "node:crypto";
import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import zlib from "node:zlib";
import type { LookupFunction } from "node:net";
import type { RedirectHop } from "@threatlens/core";

/* ------------------------------------------------------------------ */
/* Address policy                                                      */
/* ------------------------------------------------------------------ */

// Separate lists on purpose: a single BlockList matches IPv4 addresses against
// IPv4-mapped IPv6 rules, so mixing them blocks far more than intended.
const blockedV4 = new net.BlockList();
// "this network", private, CGNAT, loopback, link-local, IETF/test nets, 6to4 relay, benchmarking, multicast, reserved, broadcast.
for (const [addr, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]
] as const) {
  blockedV4.addSubnet(addr, prefix, "ipv4");
}

const blockedV6 = new net.BlockList();
// unspecified, loopback, local-use NAT64, discard, documentation, ULA, link-local, site-local, multicast.
for (const [addr, prefix] of [
  ["::", 128], ["::1", 128], ["64:ff9b:1::", 48], ["100::", 64], ["2001:db8::", 32],
  ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8]
] as const) {
  blockedV6.addSubnet(addr, prefix, "ipv6");
}

/** Expands an IPv6 address (incl. `::` and trailing dotted quad) to 16 bytes. */
function ipv6Bytes(address: string): number[] | null {
  let addr = address.split("%")[0].toLowerCase();
  const dotted = addr.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const p = dotted[1].split(".").map(Number);
    addr = addr.slice(0, -dotted[1].length) + `${((p[0] << 8) | p[1]).toString(16)}:${((p[2] << 8) | p[3]).toString(16)}`;
  }
  const [head, tail] = addr.split("::");
  const h = head ? head.split(":") : [];
  const t = tail !== undefined && tail ? tail.split(":") : [];
  const groups = tail !== undefined ? [...h, ...Array(8 - h.length - t.length).fill("0"), ...t] : h;
  if (groups.length !== 8) return null;
  return groups.flatMap(g => {
    const n = parseInt(g || "0", 16);
    return [(n >> 8) & 0xff, n & 0xff];
  });
}

const isZero = (b: number[], from: number, to: number) => b.slice(from, to).every(x => x === 0);
const hasPrefix = (b: number[], prefix: number[]) => prefix.every((x, i) => b[i] === x);

/** IPv6 ranges that carry an IPv4 address, and the byte offset where it starts. */
const EMBEDDED_V4_RANGES: Array<{ matches: (b: number[]) => boolean; offset: number }> = [
  // IPv4-mapped ::ffff:0:0/96
  { matches: b => isZero(b, 0, 10) && b[10] === 0xff && b[11] === 0xff, offset: 12 },
  // IPv4-compatible ::/96, excluding :: and ::1 which are handled as IPv6
  { matches: b => isZero(b, 0, 12) && !(isZero(b, 12, 15) && b[15] <= 1), offset: 12 },
  // NAT64 64:ff9b::/96
  { matches: b => hasPrefix(b, [0x00, 0x64, 0xff, 0x9b]) && isZero(b, 4, 12), offset: 12 },
  // 6to4 2002::/16
  { matches: b => hasPrefix(b, [0x20, 0x02]), offset: 2 }
];

/**
 * IPv4 address embedded in an IPv6 address that the network will translate:
 * IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::/96), NAT64 (64:ff9b::/96) and 6to4 (2002::/16).
 */
function embeddedIPv4(address: string): string | null {
  const b = ipv6Bytes(address);
  const range = b && EMBEDDED_V4_RANGES.find(r => r.matches(b));
  return b && range ? b.slice(range.offset, range.offset + 4).join(".") : null;
}

/** True when the address is publicly routable (not loopback, private, link-local, ...). */
export function isPublicAddress(address: string): boolean {
  if (net.isIPv4(address)) return !blockedV4.check(address, "ipv4");
  if (!net.isIPv6(address)) return false;
  const v4 = embeddedIPv4(address);
  if (v4) return !blockedV4.check(v4, "ipv4");
  return !blockedV6.check(address, "ipv6");
}

/* ------------------------------------------------------------------ */
/* Errors                                                              */
/* ------------------------------------------------------------------ */

export type FetchErrorCode =
  | "blocked_address"
  | "dns_failed"
  | "timeout"
  | "too_many_redirects"
  | "bad_redirect"
  | "connection_failed"
  | "tls_failed";

export class FetchError extends Error {
  constructor(public readonly code: FetchErrorCode, message: string) {
    super(message);
  }
}

const TLS_ERROR_CODES = new Set([
  "CERT_HAS_EXPIRED", "CERT_NOT_YET_VALID", "DEPTH_ZERO_SELF_SIGNED_CERT", "SELF_SIGNED_CERT_IN_CHAIN",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE", "UNABLE_TO_GET_ISSUER_CERT_LOCALLY", "ERR_TLS_CERT_ALTNAME_INVALID",
  "CERT_REVOKED", "CERT_UNTRUSTED", "CERT_SIGNATURE_FAILURE"
]);

/* ------------------------------------------------------------------ */
/* Fetch                                                               */
/* ------------------------------------------------------------------ */

export interface SafeFetchOptions {
  userAgent: string;
  timeoutMs: number;
  maxBytes: number;
  maxRedirects: number;
  allowPrivateNetworks: boolean;
  extraHeaders?: Record<string, string>;
}

export interface SafeFetchResult {
  status: number;
  finalUrl: string;
  redirects: RedirectHop[];
  headers: http.IncomingHttpHeaders;
  contentType: string | null;
  body: Buffer;
  bytes: number;
  truncated: boolean;
  remoteAddress: string | null;
  tlsError: string | null;
  durationMs: number;
}

function guardedLookup(allowPrivate: boolean): LookupFunction {
  return (hostname, options, callback) => {
    dns.lookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
      if (err || !addresses?.length) {
        callback(new FetchError("dns_failed", `Could not resolve ${hostname}.`), "", 4);
        return;
      }
      if (!allowPrivate) {
        const bad = addresses.find(a => !isPublicAddress(a.address));
        if (bad) {
          callback(new FetchError("blocked_address", `${hostname} resolves to a private or reserved address (${bad.address}); refusing to connect.`), "", 4);
          return;
        }
      }
      if ((options as { all?: boolean }).all) {
        (callback as unknown as (e: null, a: dns.LookupAddress[]) => void)(null, addresses);
      } else {
        callback(null, addresses[0].address, addresses[0].family);
      }
    });
  };
}

function decompress(res: http.IncomingMessage): NodeJS.ReadableStream {
  const encoding = String(res.headers["content-encoding"] ?? "").toLowerCase().trim();
  if (encoding === "gzip" || encoding === "x-gzip") return res.pipe(zlib.createGunzip());
  if (encoding === "deflate") return res.pipe(zlib.createInflate());
  if (encoding === "br") return res.pipe(zlib.createBrotliDecompress());
  return res;
}

interface SingleResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
  truncated: boolean;
  remoteAddress: string | null;
}

function assertTargetAllowed(url: URL, opts: SafeFetchOptions): void {
  // IP-literal hosts skip DNS, so the lookup guard never sees them.
  const literal = url.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(literal) && !opts.allowPrivateNetworks && !isPublicAddress(literal)) {
    throw new FetchError("blocked_address", `${url.hostname} is a private or reserved address; refusing to connect.`);
  }
}

function requestOptions(url: URL, opts: SafeFetchOptions, timeout: number, insecureTls: boolean): https.RequestOptions {
  const tls = url.protocol === "https:"
    ? { rejectUnauthorized: !insecureTls, servername: net.isIP(url.hostname) ? undefined : url.hostname }
    : {};
  return {
    method: "GET",
    headers: {
      "User-Agent": opts.userAgent,
      Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language": "en-US,en;q=0.9",
      "Accept-Encoding": "gzip, deflate, br",
      ...opts.extraHeaders
    },
    lookup: guardedLookup(opts.allowPrivateNetworks),
    agent: false,
    timeout,
    ...tls
  };
}

function toFetchError(err: NodeJS.ErrnoException): FetchError {
  if (err instanceof FetchError) return err;
  if (err.code && TLS_ERROR_CODES.has(err.code)) return new FetchError("tls_failed", err.code);
  return new FetchError("connection_failed", err.code ? `${err.code}: ${err.message}` : err.message);
}

function isRedirect(res: http.IncomingMessage): boolean {
  const status = res.statusCode ?? 0;
  return status >= 300 && status < 400 && Boolean(res.headers.location);
}

interface BodyLimits {
  maxBytes: number;
  deadline: number;
}

/** Reads (and decompresses) a response body up to the size and time limits. */
function collectBody(req: http.ClientRequest, res: http.IncomingMessage, limits: BodyLimits): Promise<SingleResponse> {
  return new Promise(resolve => {
    const chunks: Buffer[] = [];
    let size = 0;
    let truncated = false;
    let settled = false;

    const finish = (cut = false) => {
      if (settled) return;
      settled = true;
      truncated ||= cut;
      clearTimeout(timer);
      resolve({
        status: res.statusCode ?? 0,
        headers: res.headers,
        body: Buffer.concat(chunks),
        truncated,
        remoteAddress: res.socket?.remoteAddress ?? null
      });
    };
    const cutOff = () => {
      req.destroy();
      finish(true);
    };
    const timer = setTimeout(cutOff, Math.max(0, limits.deadline - Date.now()));

    // Redirect bodies are irrelevant; don't read them.
    if (isRedirect(res)) {
      res.resume();
      finish();
      return;
    }

    const stream = decompress(res);
    stream.on("data", (chunk: Buffer) => {
      if (settled) return;
      const room = limits.maxBytes - size;
      chunks.push(chunk.length >= room ? chunk.subarray(0, room) : chunk);
      size += Math.min(chunk.length, room);
      if (chunk.length >= room) cutOff();
    });
    stream.on("end", () => finish());
    // A decompression error or abort after partial data still leaves something to analyse.
    stream.on("error", () => finish(true));
    res.on("aborted", () => finish(true));
  });
}

function requestOnce(url: URL, opts: SafeFetchOptions, deadline: number, insecureTls: boolean): Promise<SingleResponse> {
  return new Promise((resolve, reject) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      reject(new FetchError("timeout", "Timed out."));
      return;
    }
    try {
      assertTargetAllowed(url, opts);
    } catch (err) {
      reject(err);
      return;
    }

    const req = (url.protocol === "https:" ? https : http).request(url, requestOptions(url, opts, remaining, insecureTls));
    const connectTimer = setTimeout(() => req.destroy(new FetchError("timeout", "Timed out connecting to the server.")), remaining);
    req.on("response", res => {
      clearTimeout(connectTimer);
      void collectBody(req, res, { maxBytes: opts.maxBytes, deadline }).then(resolve);
    });
    req.on("close", () => clearTimeout(connectTimer));
    req.on("timeout", () => req.destroy(new FetchError("timeout", "Timed out waiting for the server.")));
    req.on("error", (err: NodeJS.ErrnoException) => reject(toFetchError(err)));
    req.end();
  });
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/** Requests once; on an invalid certificate, retries without verification and reports why. */
async function requestWithTlsFallback(url: URL, opts: SafeFetchOptions, deadline: number): Promise<{ res: SingleResponse; tlsError: string | null }> {
  try {
    return { res: await requestOnce(url, opts, deadline, false), tlsError: null };
  } catch (err) {
    if (!(err instanceof FetchError) || err.code !== "tls_failed") throw err;
    return { res: await requestOnce(url, opts, deadline, true), tlsError: err.message };
  }
}

/** Validates the next hop: http(s) only, credentials stripped, fragment dropped. */
function nextHop(location: string, base: URL): URL {
  let next: URL;
  try {
    next = new URL(location, base);
  } catch {
    throw new FetchError("bad_redirect", "Redirected to an invalid URL.");
  }
  if (next.protocol !== "http:" && next.protocol !== "https:") {
    throw new FetchError("bad_redirect", `Redirected to unsupported scheme ${next.protocol}`);
  }
  next.username = "";
  next.password = "";
  next.hash = "";
  return next;
}

/**
 * GETs a URL as a browser-like client with SSRF protection:
 * - only http(s), and every redirect hop is re-validated;
 * - DNS answers are checked at connect time (no rebinding window) and any
 *   private, loopback, link-local or reserved address is refused;
 * - total time and decompressed body size are capped;
 * - no cookies, no credentials, and no scripts are ever executed.
 *
 * If the certificate is invalid the request is retried without verification so
 * the page can still be inspected; `tlsError` records why.
 */
export async function safeFetch(input: URL, opts: SafeFetchOptions): Promise<SafeFetchResult> {
  const started = Date.now();
  const deadline = started + opts.timeoutMs;
  const redirects: RedirectHop[] = [];
  let current = nextHop(input.href, input);
  let tlsError: string | null = null;

  for (;;) {
    const attempt = await requestWithTlsFallback(current, opts, deadline);
    const res = attempt.res;
    tlsError ??= attempt.tlsError;
    const location = res.headers.location;
    if (!REDIRECT_STATUSES.has(res.status) || !location) {
      return {
        status: res.status,
        finalUrl: current.href,
        redirects,
        headers: res.headers,
        contentType: res.headers["content-type"] ? String(res.headers["content-type"]) : null,
        body: res.body,
        bytes: res.body.length,
        truncated: res.truncated,
        remoteAddress: res.remoteAddress,
        tlsError,
        durationMs: Date.now() - started
      };
    }
    redirects.push({ url: current.href, status: res.status });
    if (redirects.length > opts.maxRedirects) {
      throw new FetchError("too_many_redirects", `More than ${opts.maxRedirects} redirects.`);
    }
    current = nextHop(location, current);
  }
}

/** Decodes a response body using the charset from Content-Type or a <meta charset>, defaulting to UTF-8. */
export function decodeBody(body: Buffer, contentType: string | null): string {
  const headerCharset = contentType?.match(/charset=["']?([\w-]+)/i)?.[1];
  const metaCharset = body.subarray(0, 2048).toString("latin1").match(/<meta[^>]+charset=["']?([\w-]+)/i)?.[1];
  for (const label of [headerCharset, metaCharset, "utf-8"]) {
    if (!label) continue;
    try {
      return new TextDecoder(label).decode(body);
    } catch {
      // unknown label, try next
    }
  }
  return body.toString("utf8");
}

export function sha256(body: Buffer): string {
  return createHash("sha256").update(body).digest("hex");
}
