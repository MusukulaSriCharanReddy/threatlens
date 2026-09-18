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

/**
 * IPv4 address embedded in an IPv6 address that the network will translate:
 * IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::/96), NAT64 (64:ff9b::/96) and 6to4 (2002::/16).
 */
function embeddedIPv4(address: string): string | null {
  const b = ipv6Bytes(address);
  if (!b) return null;
  const zeros = (from: number, to: number) => b.slice(from, to).every(x => x === 0);
  if (zeros(0, 10) && b[10] === 0xff && b[11] === 0xff) return b.slice(12).join(".");
  if (zeros(0, 12) && !(b[12] === 0 && b[13] === 0 && b[14] === 0 && b[15] <= 1)) return b.slice(12).join(".");
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && zeros(4, 12)) return b.slice(12).join(".");
  if (b[0] === 0x20 && b[1] === 0x02) return b.slice(2, 6).join(".");
  return null;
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

function requestOnce(url: URL, opts: SafeFetchOptions, deadline: number, insecureTls: boolean): Promise<SingleResponse> {
  return new Promise((resolve, reject) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      reject(new FetchError("timeout", "Timed out."));
      return;
    }

    if (net.isIP(url.hostname.replace(/^\[|\]$/g, "")) && !opts.allowPrivateNetworks && !isPublicAddress(url.hostname.replace(/^\[|\]$/g, ""))) {
      reject(new FetchError("blocked_address", `${url.hostname} is a private or reserved address; refusing to connect.`));
      return;
    }

    const isHttps = url.protocol === "https:";
    const requestOptions: https.RequestOptions = {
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
      timeout: remaining,
      ...(isHttps ? { rejectUnauthorized: !insecureTls, servername: net.isIP(url.hostname) ? undefined : url.hostname } : {})
    };

    let connectTimer: NodeJS.Timeout | undefined;
    const req = (isHttps ? https : http).request(url, requestOptions, res => {
      clearTimeout(connectTimer);
      const stream = decompress(res);
      const chunks: Buffer[] = [];
      let size = 0;
      let truncated = false;
      let settled = false;

      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: Buffer.concat(chunks),
          truncated,
          remoteAddress: res.socket?.remoteAddress ?? null
        });
      };

      const timer = setTimeout(() => {
        truncated = true;
        req.destroy();
        finish();
      }, Math.max(0, deadline - Date.now()));

      // Redirect bodies are irrelevant; don't read them.
      if ((res.statusCode ?? 0) >= 300 && (res.statusCode ?? 0) < 400 && res.headers.location) {
        res.resume();
        finish();
        return;
      }

      stream.on("data", (chunk: Buffer) => {
        if (settled) return;
        const room = opts.maxBytes - size;
        if (chunk.length >= room) {
          chunks.push(chunk.subarray(0, room));
          size += room;
          truncated = true;
          req.destroy();
          finish();
          return;
        }
        chunks.push(chunk);
        size += chunk.length;
      });
      stream.on("end", finish);
      stream.on("error", () => {
        // A decompression error after partial data still leaves us something to analyse.
        truncated = true;
        finish();
      });
      res.on("aborted", () => {
        truncated = true;
        finish();
      });
    });

    connectTimer = setTimeout(() => req.destroy(new FetchError("timeout", "Timed out connecting to the server.")), remaining);
    req.on("close", () => clearTimeout(connectTimer));
    req.on("timeout", () => req.destroy(new FetchError("timeout", "Timed out waiting for the server.")));
    req.on("error", (err: NodeJS.ErrnoException) => {
      if (err instanceof FetchError) reject(err);
      else if (err.code && TLS_ERROR_CODES.has(err.code)) reject(new FetchError("tls_failed", err.code));
      else reject(new FetchError("connection_failed", err.code ? `${err.code}: ${err.message}` : err.message));
    });
    req.end();
  });
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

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
  let current = new URL(input.href);
  let tlsError: string | null = null;

  for (let hop = 0; ; hop++) {
    if (current.protocol !== "http:" && current.protocol !== "https:") {
      throw new FetchError("bad_redirect", `Redirected to unsupported scheme ${current.protocol}`);
    }
    if (current.username || current.password) {
      current.username = "";
      current.password = "";
    }

    let res: SingleResponse;
    try {
      res = await requestOnce(current, opts, deadline, false);
    } catch (err) {
      if (err instanceof FetchError && err.code === "tls_failed") {
        tlsError = err.message;
        res = await requestOnce(current, opts, deadline, true);
      } else {
        throw err;
      }
    }

    const location = res.headers.location;
    if (REDIRECT_STATUSES.has(res.status) && location) {
      redirects.push({ url: current.href, status: res.status });
      if (hop >= opts.maxRedirects) {
        throw new FetchError("too_many_redirects", `More than ${opts.maxRedirects} redirects.`);
      }
      try {
        current = new URL(location, current);
      } catch {
        throw new FetchError("bad_redirect", "Redirected to an invalid URL.");
      }
      current.hash = "";
      continue;
    }

    const contentType = res.headers["content-type"] ? String(res.headers["content-type"]) : null;
    return {
      status: res.status,
      finalUrl: current.href,
      redirects,
      headers: res.headers,
      contentType,
      body: res.body,
      bytes: res.body.length,
      truncated: res.truncated,
      remoteAddress: res.remoteAddress,
      tlsError,
      durationMs: Date.now() - started
    };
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
