import type { Express, Request, RequestHandler, Response } from "express";
import {
  AnalyzeRequestSchema,
  InvalidUrlError,
  MAX_MESSAGE_LENGTH,
  MAX_URL_LENGTH,
  UpdateReportRequestSchema,
  VerdictSchema,
  normalizeUrlInput,
  type ProgressEvent,
  type Report,
  type ServerInfo
} from "@threatlens/core";
import type { Config } from "../config.js";
import type { ReportStore } from "../store.js";
import type { AnalysisManager } from "../analysis/manager.js";
import { VERSION } from "../version.js";
import { HttpError, notFound } from "./errors.js";
import { rateLimiter } from "./middleware.js";
import { toStixBundle } from "./stix.js";

export interface RouteDeps {
  config: Config;
  store: ReportStore;
  manager: AnalysisManager;
}

const ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function requireId(req: Request): string {
  const id = String(req.params.id);
  if (!ID_PATTERN.test(id)) throw notFound();
  return id;
}

function stored(store: ReportStore, id: string): Report {
  const report = store.get(id);
  if (!report) throw notFound();
  return report;
}

const issuesOf = (error: { issues: Array<{ message: string }> }) => error.issues.map(i => i.message).join(" ");

/* --- Public ------------------------------------------------------------------ */

export function registerPublicRoutes(app: Express, { config, manager }: RouteDeps): void {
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
}

/* --- Analyses ---------------------------------------------------------------- */

function createAnalysis({ manager }: RouteDeps): RequestHandler {
  return (req, res) => {
    if (!req.is("application/json")) throw new HttpError(415, "unsupported_media_type", "Send JSON with Content-Type: application/json.");
    const parsed = AnalyzeRequestSchema.safeParse(req.body ?? {});
    if (!parsed.success) throw new HttpError(400, "invalid_input", issuesOf(parsed.error));
    if (parsed.data.url) {
      try {
        normalizeUrlInput(parsed.data.url);
      } catch (err) {
        throw new HttpError(400, "invalid_url", err instanceof InvalidUrlError ? err.message : "Invalid URL.");
      }
    }
    const report = manager.submit(parsed.data);
    res.status(202).location(`/api/analyses/${report.id}`).json({ id: report.id, status: report.status });
  };
}

function intParam(value: unknown, fallback: number): number {
  return Number.parseInt(String(value ?? fallback), 10) || fallback;
}

function listAnalyses({ store }: RouteDeps): RequestHandler {
  return (req, res) => {
    const limit = Math.min(100, Math.max(1, intParam(req.query.limit, 25)));
    const offset = Math.max(0, intParam(req.query.offset, 0));
    const q = typeof req.query.q === "string" && req.query.q.trim() ? req.query.q.trim().slice(0, 200) : undefined;
    const verdict = VerdictSchema.safeParse(req.query.verdict);
    res.json(store.list({ limit, offset, q, verdict: verdict.success ? verdict.data : undefined }));
  };
}

function getAnalysis({ manager }: RouteDeps): RequestHandler {
  return (req, res) => {
    const report = manager.get(requireId(req));
    if (!report) throw notFound();
    res.json(report);
  };
}

const isTerminal = (e: ProgressEvent) => e.stage === "analysis" && (e.state === "completed" || e.state === "failed");

/** Server-Sent Events: replays recorded progress, then streams live events until the analysis ends. */
function streamEvents({ manager }: RouteDeps): RequestHandler {
  return (req: Request, res: Response) => {
    const id = requireId(req);
    const report = manager.get(id);
    if (!report) throw notFound();

    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no"
    });
    const send = (event: string, data: unknown) => res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);

    const tracked = manager.events(id);
    for (const e of tracked?.events ?? []) send("progress", e);

    // Finished (or from a previous server run): replay what we have and close.
    if (!tracked || tracked.done) {
      send("done", { status: manager.get(id)?.status ?? report.status });
      res.end();
      return;
    }

    const heartbeat = setInterval(() => res.write(": keep-alive\n\n"), 15_000);
    const cleanup = () => {
      clearInterval(heartbeat);
      unsubscribe();
    };
    const unsubscribe = manager.subscribe(id, e => {
      send("progress", e);
      if (!isTerminal(e)) return;
      send("done", { status: e.state });
      cleanup();
      res.end();
    });
    req.on("close", cleanup);
  };
}

function updateAnalysis({ store }: RouteDeps): RequestHandler {
  return (req, res) => {
    const id = requireId(req);
    const parsed = UpdateReportRequestSchema.safeParse(req.body ?? {});
    if (!parsed.success) throw new HttpError(400, "invalid_input", issuesOf(parsed.error));
    const report = stored(store, id);
    if (report.status === "queued" || report.status === "running") {
      throw new HttpError(409, "analysis_running", "Wait for the analysis to finish before editing it.");
    }
    if (parsed.data.label !== undefined) report.label = parsed.data.label;
    if (parsed.data.note !== undefined) report.note = parsed.data.note?.trim() || null;
    store.save(report);
    res.json(report);
  };
}

function deleteAnalysis({ store, manager }: RouteDeps): RequestHandler {
  return (req, res) => {
    const id = requireId(req);
    if (manager.isTracked(id) && manager.events(id)?.done === false) {
      throw new HttpError(409, "analysis_running", "Wait for the analysis to finish before deleting it.");
    }
    if (!store.delete(id)) throw notFound();
    res.status(204).end();
  };
}

function exportAnalysis({ store }: RouteDeps): RequestHandler {
  return (req, res) => {
    const id = requireId(req);
    const report = stored(store, id);
    const stix = req.query.format === "stix";
    res.setHeader("Content-Disposition", `attachment; filename="threatlens-${id}${stix ? ".stix" : ""}.json"`);
    res.type("application/json").send(JSON.stringify(stix ? toStixBundle(report) : report, null, 2));
  };
}

export function registerAnalysisRoutes(app: Express, deps: RouteDeps): void {
  app.post("/api/analyses", rateLimiter(deps.config.rateLimitPerMinute), createAnalysis(deps));
  app.get("/api/analyses", listAnalyses(deps));
  app.get("/api/analyses/:id", getAnalysis(deps));
  app.get("/api/analyses/:id/events", streamEvents(deps));
  app.patch("/api/analyses/:id", updateAnalysis(deps));
  app.delete("/api/analyses/:id", deleteAnalysis(deps));
  app.get("/api/analyses/:id/export", exportAnalysis(deps));
  app.use("/api", (_req, _res, next) => next(notFound("No such API endpoint.")));
}
