import { describe, expect, it } from "vitest";
import type { Report } from "@threatlens/core";
import { isLoopbackHost, loadConfig } from "../packages/server/src/config.js";
import { ReportStore } from "../packages/server/src/store.js";

describe("loadConfig", () => {
  it("uses safe defaults", () => {
    const c = loadConfig({});
    expect(c).toMatchObject({
      host: "127.0.0.1",
      port: 8787,
      apiToken: null,
      allowExtensionOrigins: true,
      fetch: { allowPrivateNetworks: false, maxRedirects: 8 },
      gemini: { apiKey: null, model: "gemini-2.5-flash" }
    });
    expect(c.allowedHosts).toEqual(["localhost", "127.0.0.1", "[::1]"]);
  });

  it("parses lists, booleans and numbers", () => {
    const c = loadConfig({ ALLOWED_HOSTS: "tl.internal, Box.LAN", FETCH_ALLOW_PRIVATE_NETWORKS: "yes", PORT: "9000" });
    expect(c.allowedHosts).toContain("box.lan");
    expect(c.fetch.allowPrivateNetworks).toBe(true);
    expect(c.port).toBe(9000);
  });

  it("rejects invalid values with a clear message", () => {
    expect(() => loadConfig({ PORT: "70000" })).toThrow(/PORT/);
    expect(() => loadConfig({ TRUST_PROXY: "maybe" })).toThrow(/TRUST_PROXY/);
    expect(() => loadConfig({ API_TOKEN: "short" })).toThrow(/at least 16/);
  });

  it("recognises loopback hosts", () => {
    expect(isLoopbackHost("LOCALHOST")).toBe(true);
    expect(isLoopbackHost("0.0.0.0")).toBe(false);
  });
});

function report(id: string, overrides: Partial<Report> = {}): Report {
  return {
    id, status: "completed", source: "api", input: { url: null, message: null }, verdict: "low_risk", score: 0,
    summary: null, recommendations: [], signals: [], url: null, message: null, profiles: [], reputation: null, ai: null,
    coverage: {} as Report["coverage"], error: null, label: null, note: null,
    createdAt: new Date().toISOString(), completedAt: null, durationMs: null,
    ...overrides
  };
}

describe("ReportStore", () => {
  it("saves, updates and lists reports newest first", () => {
    const store = new ReportStore(":memory:");
    store.save(report("a", { input: { url: "https://a.example", message: null }, createdAt: "2026-01-01T00:00:00.000Z" }));
    store.save(report("b", { input: { url: null, message: "hello   world" }, createdAt: "2026-01-02T00:00:00.000Z", verdict: "dangerous" }));
    store.save(report("a", { input: { url: "https://a.example", message: null }, createdAt: "2026-01-01T00:00:00.000Z", label: "benign" }));

    const all = store.list({ limit: 10, offset: 0 });
    expect(all.total).toBe(2);
    expect(all.items.map(i => i.id)).toEqual(["b", "a"]);
    expect(all.items[0].target).toBe("hello world");
    expect(store.get("a")?.label).toBe("benign");
  });

  it("filters by verdict and searches safely", () => {
    const store = new ReportStore(":memory:");
    store.save(report("a", { input: { url: "https://100%_off.example", message: null } }));
    store.save(report("b", { input: { url: "https://other.example", message: null }, verdict: "dangerous" }));
    expect(store.list({ limit: 10, offset: 0, verdict: "dangerous" }).items.map(i => i.id)).toEqual(["b"]);
    // % and _ are matched literally, not as LIKE wildcards.
    expect(store.list({ limit: 10, offset: 0, q: "100%_" }).items.map(i => i.id)).toEqual(["a"]);
    expect(store.list({ limit: 10, offset: 0, q: "%" }).items.map(i => i.id)).toEqual(["a"]);
  });

  it("paginates", () => {
    const store = new ReportStore(":memory:");
    for (let i = 0; i < 5; i++) store.save(report(`r${i}`, { createdAt: `2026-01-0${i + 1}T00:00:00.000Z` }));
    expect(store.list({ limit: 2, offset: 2 }).items.map(i => i.id)).toEqual(["r2", "r1"]);
  });

  it("deletes and purges old reports", () => {
    const store = new ReportStore(":memory:");
    store.save(report("old", { createdAt: "2020-01-01T00:00:00.000Z" }));
    store.save(report("new"));
    expect(store.purgeOlderThan(30)).toBe(1);
    expect(store.delete("new")).toBe(true);
    expect(store.delete("new")).toBe(false);
    expect(store.list({ limit: 10, offset: 0 }).total).toBe(0);
  });
});
