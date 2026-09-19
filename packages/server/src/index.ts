import path from "node:path";
import { isLoopbackHost, loadConfig } from "./config.js";
import { ReportStore } from "./store.js";
import { AnalysisManager } from "./analysis/manager.js";
import { createApp } from "./http/app.js";
import { VERSION } from "./version.js";

function main(): void {
  let config;
  try {
    config = loadConfig();
  } catch (err) {
    console.error(`[threatlens] configuration error: ${(err as Error).message}`);
    process.exit(1);
  }

  const store = new ReportStore(path.join(config.dataDir, "threatlens.db"));
  const interrupted = store.failInterrupted();
  if (interrupted) console.warn(`[threatlens] marked ${interrupted} unfinished analysis(es) from a previous run as failed`);

  const purge = () => {
    const removed = store.purgeOlderThan(config.retentionDays);
    if (removed) console.log(`[threatlens] retention: deleted ${removed} analysis(es) older than ${config.retentionDays} days`);
  };
  purge();
  setInterval(purge, 6 * 60 * 60_000).unref();

  const manager = new AnalysisManager(store, { config }, config.maxConcurrentAnalyses);
  const app = createApp({ config, store, manager });

  if (!isLoopbackHost(config.host) && !config.apiToken) {
    console.warn("[threatlens] WARNING: listening on a non-loopback address without API_TOKEN. Anyone who can reach this port can use the server.");
  }
  if (config.fetch.allowPrivateNetworks) {
    console.warn("[threatlens] WARNING: FETCH_ALLOW_PRIVATE_NETWORKS is on. Analyses can reach localhost and private networks.");
  }

  const server = app.listen(config.port, config.host, () => {
    const shownHost = config.host === "0.0.0.0" || config.host === "::" ? "localhost" : config.host;
    console.log(`[threatlens] v${VERSION} listening on http://${shownHost}:${config.port}`);
    console.log(
      `[threatlens] VirusTotal: ${config.virustotalApiKey ? "on" : "off"} | AI summary: ${config.gemini.apiKey ? `on (${config.gemini.model})` : "off"} | auth: ${config.apiToken ? "token" : "none"}`
    );
  });
  server.on("error", (err: NodeJS.ErrnoException) => {
    console.error(err.code === "EADDRINUSE" ? `[threatlens] port ${config.port} is already in use. Set PORT to use another.` : err);
    process.exit(1);
  });

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[threatlens] ${signal} received, shutting down…`);
    server.close();
    server.closeAllConnections?.();
    const force = setTimeout(() => process.exit(0), 10_000).unref();
    void manager.whenIdle().then(() => {
      clearTimeout(force);
      store.close();
      process.exit(0);
    });
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

main();
