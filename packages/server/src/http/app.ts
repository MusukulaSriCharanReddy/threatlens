import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import type { Config } from "../config.js";
import type { ReportStore } from "../store.js";
import type { AnalysisManager } from "../analysis/manager.js";
import { errorHandler } from "./errors.js";
import { cors, hostGuard, requestLogger, requireToken, securityHeaders } from "./middleware.js";
import { registerAnalysisRoutes, registerPublicRoutes } from "./routes.js";

export interface AppDeps {
  config: Config;
  store: ReportStore;
  manager: AnalysisManager;
}

function defaultWebDist(): string {
  // Works from both src/http (tsx) and dist (bundled): walk up to packages/, then into web/dist.
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [path.resolve(here, "../../../web/dist"), path.resolve(here, "../../web/dist")];
  return candidates.find(p => fs.existsSync(path.join(p, "index.html"))) ?? candidates[0];
}

/** Serves the built web console; every non-API path falls back to index.html (hash routing). */
function serveWebUi(app: express.Express, config: Config): void {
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
}

export function createApp(deps: AppDeps): express.Express {
  const { config } = deps;
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", config.trustProxy);

  if (config.logRequests) app.use(requestLogger());
  app.use(securityHeaders);
  if (!config.apiToken) app.use(hostGuard(config));
  app.use("/api", cors(config));
  app.use("/api", express.json({ limit: "64kb" }));

  registerPublicRoutes(app, deps);
  if (config.apiToken) app.use("/api", requireToken(config.apiToken));
  registerAnalysisRoutes(app, deps);

  serveWebUi(app, config);
  app.use(errorHandler);
  return app;
}
