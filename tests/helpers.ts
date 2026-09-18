import http from "node:http";
import type { AddressInfo } from "node:net";
import { loadConfig, type Config } from "../packages/server/src/config.js";

/** Config for tests: private networks allowed so pipelines can hit local fixture servers. */
export function testConfig(overrides: Partial<Config> = {}, fetchOverrides: Partial<Config["fetch"]> = {}): Config {
  const base = loadConfig({});
  return {
    ...base,
    logRequests: false,
    ...overrides,
    fetch: { ...base.fetch, timeoutMs: 5_000, allowPrivateNetworks: true, ...overrides.fetch, ...fetchOverrides }
  };
}

export interface LocalServer {
  url: string;
  close: () => Promise<void>;
}

/** Starts an HTTP server on an ephemeral localhost port. */
export async function startServer(handler: http.RequestListener): Promise<LocalServer> {
  const server = http.createServer(handler);
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>(resolve => {
        server.closeAllConnections();
        server.close(() => resolve());
      })
  };
}

export function html(res: http.ServerResponse, body: string, status = 200): void {
  res.writeHead(status, { "content-type": "text/html; charset=utf-8" });
  res.end(body);
}

export function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}
