import fs from "node:fs";
import path from "node:path";
import { timingSafeEqual } from "node:crypto";
import { fileURLToPath } from "node:url";
import express, { type NextFunction, type Request, type Response } from "express";
import {
  AnalyzeRequestSchema,
  MAX_MESSAGE_LENGTH,
  MAX_URL_LENGTH,
  UpdateReportRequestSchema,
  VerdictSchema,
  normalizeUrlInput,
  InvalidUrlError,
  type ProgressEvent,
  type ServerInfo
} from "@threatlens/core";
import type { Config } from "../config.js";
import type { ReportStore } from "../store.js";
import type { AnalysisManager } from "../analysis/manager.js";
import { toStixBundle } from "./stix.js";
import { VERSION } from "../version.js";

export interface AppDeps {
  config: Config;
  store: ReportStore;
  manager: AnalysisManager;
}

class HttpError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

const ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function defaultWebDist(): string {
  // Works from both src/http (tsx) and dist (bundled): walk up to packages/, then into web/dist.
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [path.resolve(here, "../../../web/dist"), path.resolve(here, "../../web/dist")];
  return candidates.find(p => fs.existsSync(path.join(p, "index.html"))) ?? candidates[0];
}

function tokenMatches(expected: string, provided: string | undefined): boolean {
  if (!provided) return false;
  const a = Buffer.from(expected);
  const b = Buffer.from(provided);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Fixed-window per-IP limiter. Good enough for a single-instance self-hosted server. */
function rateLimiter(perMinute: number) {
  const hits = new Map<string, { count: number; resetAt: number }>();
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.resetAt <= now) hits.delete(k);
  }, 60_000).unref();

  return (req: Request, res: Response, next: NextFunction) => {
    const key = req.ip ?? "unknown";
    const now = Date.now();
    const entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      hits.set(key, { count: 1, resetAt: now + 60_000 });
      return next();
    }
    entry.count++;
    if (entry.count > perMinute) {
      res.setHeader("Retry-After", Math.ceil((entry.resetAt - now) / 1000));
      return next(new HttpError(429, "rate_limited", "Too many analyses. Wait a minute and try again."));
    }
    next();
  };
}

export function createApp({ config, store, manager }: AppDeps): express.Express {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", config.trustProxy);

  // --- Logging ----------------------------------------------------------------
  if (config.logRequests) {
    app.use((req, res, next) => {
      const started = Date.now();
      res.on("finish", () => {
        if (req.path.startsWith("/api/")) {
          console.log(`[threatlens] ${req.method} ${req.path} ${res.statusCode} ${Date.now() - started}ms`);
        }
      });
      next();
    });
  }

  // --- Security headers -------------------------------------------------------
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), clipboard-read=()");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
    );
    next();
  });

  // --- DNS-rebinding guard ----------------------------------------------------
  // Without a token, anything that can reach the port is trusted, so only accept
  // requests addressed to a known host name.
  if (!config.apiToken) {
    app.use((req, _res, next) => {
      const host = (req.headers.host ?? "").toLowerCase().replace(/:\d+$/, "");
      if (config.allowedHosts.includes(host)) return next();
      next(new HttpError(421, "host_not_allowed", `Host "${host}" is not allowed. Add it to ALLOWED_HOSTS or set API_TOKEN.`));
    });
  }

  // --- CORS (API only) --------------------------------------------------------
  app.use("/api", (req, res, next) => {
    const origin = req.headers.origin;
    if (origin) {
      const self = `${req.protocol}://${req.headers.host}`;
      const allowed =
        origin === self ||
        config.allowedOrigins.includes(origin) ||
        (config.allowExtensionOrigins && /^(chrome|moz|safari-web)-extension:\/\//.test(origin));
      if (!allowed) return next(new HttpError(403, "origin_not_allowed", "This origin is not allowed to use the API."));
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");
      res.setHeader("Access-Control-Max-Age", "600");
      res.setHeader("Access-Control-Expose-Headers", "Content-Disposition, Retry-After");
    }
    if (req.method === "OPTIONS") return res.status(204).end();
    next();
  });

  app.use("/api", express.json({ limit: "64kb" }));

  // --- Public endpoints -------------------------------------------------------
  app.get("/api/health", (_req, res) => {
    res.json({ status: "ok", pending: manager.pending });
  });

  app.get("/api/info", (_req, res) => {
    const info: ServerInfo = {
      name: "threatlens",
      version: VERSION,
      authRequired: Boolean(config.apiToken),
      integrations: {
        virustotal: Boolean(config.virustotalApiKey),
        ai: Boolean(config.gemini.apiKey),
        aiModel: config.gemini.apiKey ? config.gemini.model : null
      },
      limits: { maxUrlLength: MAX_URL_LENGTH, maxMessageLength: MAX_MESSAGE_LENGTH }
    };
    res.json(info);
  });

  // --- Auth -------------------------------------------------------------------
  if (config.apiToken) {
    const token = config.apiToken;
    app.use("/api", (req, _res, next) => {
      const header = req.headers.authorization;
      const bearer = header?.startsWith("Bearer ") ? header.slice(7).trim() : undefined;
      // EventSource can't send headers, so the SSE endpoint also accepts ?token=.
      const queryToken = req.path.endsWith("/events") && typeof req.query.token === "string" ? req.query.token : undefined;
      if (tokenMatches(token, bearer) || tokenMatches(token, queryToken)) return next();
      next(new HttpError(401, "unauthorized", "Missing or invalid API token."));
    });
  }

  const requireId = (req: Request): string => {
    const id = String(req.params.id);
    if (!ID_PATTERN.test(id)) throw new HttpError(404, "not_found", "Analysis not found.");
    return id;
  };

  // --- Analyses ---------------------------------------------------------------
  app.post("/api/analyses", rateLimiter(config.rateLimitPerMinute), (req, res) => {
    if (!req.is("application/json")) throw new HttpError(415, "unsupported_media_type", "Send JSON with Content-Type: application/json.");
    const parsed = AnalyzeRequestSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      throw new HttpError(400, "invalid_input", parsed.error.issues.map(i => i.message).join(" "));
    }
    if (parsed.data.url) {
      try {
        normalizeUrlInput(parsed.data.url);
      } catch (err) {
        throw new HttpError(400, "invalid_url", err instanceof InvalidUrlError ? err.message : "Invalid URL.");
      }
    }
    const report = manager.submit(parsed.data);
    res.status(202).location(`/api/analyses/${report.id}`).json({ id: report.id, status: report.status });
  });

  app.get("/api/analyses", (req, res) => {
    const limit = Math.min(100, Math.max(1, Number.parseInt(String(req.query.limit ?? "25"), 10) || 25));
    const offset = Math.max(0, Number.parseInt(String(req.query.offset ?? "0"), 10) || 0);
    const q = typeof req.query.q === "string" && req.query.q.trim() ? req.query.q.trim().slice(0, 200) : undefined;
    const verdict = VerdictSchema.safeParse(req.query.verdict);
    res.json(store.list({ limit, offset, q, verdict: verdict.success ? verdict.data : undefined }));
  });

  app.get("/api/analyses/:id", (req, res) => {
    const report = manager.get(requireId(req));
    if (!report) throw new HttpError(404, "not_found", "Analysis not found.");
    res.json(report);
  });

  app.get("/api/analyses/:id/events", (req, res) => {
    const id = requireId(req);
    const report = manager.get(id);
    if (!report) throw new HttpError(404, "not_found", "Analysis not found.");

    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no"
    });
    const send = (event: string, data: unknown) => res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    const isTerminal = (e: ProgressEvent) => e.stage === "analysis" && (e.state === "completed" || e.state === "failed");

    const tracked = manager.events(id);
    for (const e of tracked?.events ?? []) send("progress", e);

    // Finished (or from a previous server run): replay what we have and close.
    if (!tracked || tracked.done) {
      send("done", { status: manager.get(id)?.status ?? report.status });
      return res.end();
    }

    const heartbeat = setInterval(() => res.write(": keep-alive\n\n"), 15_000);
    const unsubscribe = manager.subscribe(id, e => {
      send("progress", e);
      if (isTerminal(e)) {
        send("done", { status: e.state });
        cleanup();
        res.end();
      }
    });
    const cleanup = () => {
      clearInterval(heartbeat);
      unsubscribe();
    };
    req.on("close", cleanup);
  });

  app.patch("/api/analyses/:id", (req, res) => {
    const id = requireId(req);
    const parsed = UpdateReportRequestSchema.safeParse(req.body ?? {});
    if (!parsed.success) throw new HttpError(400, "invalid_input", parsed.error.issues.map(i => i.message).join(" "));
    const report = store.get(id);
    if (!report) throw new HttpError(404, "not_found", "Analysis not found.");
    if (report.status === "queued" || report.status === "running") {
      throw new HttpError(409, "analysis_running", "Wait for the analysis to finish before editing it.");
    }
    if (parsed.data.label !== undefined) report.label = parsed.data.label;
    if (parsed.data.note !== undefined) report.note = parsed.data.note?.trim() || null;
    store.save(report);
    res.json(report);
  });

  app.delete("/api/analyses/:id", (req, res) => {
    const id = requireId(req);
    if (manager.isTracked(id) && manager.events(id)?.done === false) {
      throw new HttpError(409, "analysis_running", "Wait for the analysis to finish before deleting it.");
    }
    if (!store.delete(id)) throw new HttpError(404, "not_found", "Analysis not found.");
    res.status(204).end();
  });

  app.get("/api/analyses/:id/export", (req, res) => {
    const id = requireId(req);
    const report = store.get(id);
    if (!report) throw new HttpError(404, "not_found", "Analysis not found.");
    const format = req.query.format === "stix" ? "stix" : "json";
    const body = format === "stix" ? toStixBundle(report) : report;
    res.setHeader("Content-Disposition", `attachment; filename="threatlens-${id}${format === "stix" ? ".stix" : ""}.json"`);
    res.type("application/json").send(JSON.stringify(body, null, 2));
  });

  app.use("/api", (_req, _res, next) => next(new HttpError(404, "not_found", "No such API endpoint.")));

  // --- Web UI -----------------------------------------------------------------
  const webDist = config.webDistDir ? path.resolve(config.webDistDir) : defaultWebDist();
  const indexHtml = path.join(webDist, "index.html");
  // Asset names are not content-hashed, so always revalidate (ETag) to avoid stale UIs after upgrades.
  app.use(express.static(webDist, { index: false, maxAge: 0 }));
  app.get(/^\/(?!api\/).*/, (_req, res) => {
    if (!fs.existsSync(indexHtml)) {
      res.status(503).type("text/plain").send("The ThreatLens web UI hasn't been built. Run `npm run build`, then restart the server.");
      return;
    }
    res.setHeader("Cache-Control", "no-cache");
    res.sendFile(indexHtml);
  });

  // --- Errors -----------------------------------------------------------------
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof HttpError) {
      res.status(err.status).json({ error: { code: err.code, message: err.message } });
      return;
    }
    const e = err as { type?: string; status?: number };
    if (e?.type === "entity.too.large") {
      res.status(413).json({ error: { code: "payload_too_large", message: "Request body is too large." } });
      return;
    }
    if (e?.type === "entity.parse.failed") {
      res.status(400).json({ error: { code: "invalid_json", message: "Request body is not valid JSON." } });
      return;
    }
    console.error("[threatlens] unhandled error:", err);
    res.status(500).json({ error: { code: "internal_error", message: "Something went wrong on the server." } });
  });

  return app;
}
