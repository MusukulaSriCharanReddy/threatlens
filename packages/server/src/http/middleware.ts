import { timingSafeEqual } from "node:crypto";
import type { NextFunction, Request, RequestHandler, Response } from "express";
import type { Config } from "../config.js";
import { HttpError } from "./errors.js";

export function requestLogger(): RequestHandler {
  return (req, res, next) => {
    const started = Date.now();
    res.on("finish", () => {
      if (req.path.startsWith("/api/")) {
        console.log(`[threatlens] ${req.method} ${req.path} ${res.statusCode} ${Date.now() - started}ms`);
      }
    });
    next();
  };
}

const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; " +
  "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";

export function securityHeaders(_req: Request, res: Response, next: NextFunction): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), clipboard-read=()");
  res.setHeader("Content-Security-Policy", CSP);
  next();
}

/**
 * DNS-rebinding guard. Without a token, anything that can reach the port is
 * trusted, so only accept requests addressed to a known host name.
 */
export function hostGuard(config: Config): RequestHandler {
  return (req, _res, next) => {
    const host = (req.headers.host ?? "").toLowerCase().replace(/:\d+$/, "");
    if (config.allowedHosts.includes(host)) return next();
    next(new HttpError(421, "host_not_allowed", `Host "${host}" is not allowed. Add it to ALLOWED_HOSTS or set API_TOKEN.`));
  };
}

const EXTENSION_ORIGIN = /^(chrome|moz|safari-web)-extension:\/\//;

function originAllowed(origin: string, req: Request, config: Config): boolean {
  return (
    origin === `${req.protocol}://${req.headers.host}` ||
    config.allowedOrigins.includes(origin) ||
    (config.allowExtensionOrigins && EXTENSION_ORIGIN.test(origin))
  );
}

/** CORS for the API: same origin, configured origins and (optionally) browser extensions. */
export function cors(config: Config): RequestHandler {
  return (req, res, next) => {
    const origin = req.headers.origin;
    if (origin) {
      if (!originAllowed(origin, req, config)) return next(new HttpError(403, "origin_not_allowed", "This origin is not allowed to use the API."));
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");
      res.setHeader("Access-Control-Max-Age", "600");
      res.setHeader("Access-Control-Expose-Headers", "Content-Disposition, Retry-After");
    }
    if (req.method === "OPTIONS") return res.status(204).end();
    next();
  };
}

function tokenMatches(expected: string, provided: string | undefined): boolean {
  if (!provided) return false;
  const a = Buffer.from(expected);
  const b = Buffer.from(provided);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Bearer-token auth. EventSource can't send headers, so the SSE endpoint also accepts `?token=`. */
export function requireToken(token: string): RequestHandler {
  return (req, _res, next) => {
    const header = req.headers.authorization;
    const bearer = header?.startsWith("Bearer ") ? header.slice(7).trim() : undefined;
    const queryToken = req.path.endsWith("/events") && typeof req.query.token === "string" ? req.query.token : undefined;
    if (tokenMatches(token, bearer) || tokenMatches(token, queryToken)) return next();
    next(new HttpError(401, "unauthorized", "Missing or invalid API token."));
  };
}

/** Fixed-window per-IP limiter. Good enough for a single-instance self-hosted server. */
export function rateLimiter(perMinute: number): RequestHandler {
  const hits = new Map<string, { count: number; resetAt: number }>();
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.resetAt <= now) hits.delete(k);
  }, 60_000).unref();

  return (req, res, next) => {
    const key = req.ip ?? "unknown";
    const now = Date.now();
    const entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      hits.set(key, { count: 1, resetAt: now + 60_000 });
      return next();
    }
    entry.count++;
    if (entry.count <= perMinute) return next();
    res.setHeader("Retry-After", Math.ceil((entry.resetAt - now) / 1000));
    next(new HttpError(429, "rate_limited", "Too many analyses. Wait a minute and try again."));
  };
}
