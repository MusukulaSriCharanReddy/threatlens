import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { ProgressEvent, Report } from "@threatlens/core";
import { newReport, runPipeline } from "../packages/server/src/analysis/pipeline.js";
import { html, jsonResponse, startServer, testConfig, type LocalServer } from "./helpers.js";

async function analyze(request: { url?: string; message?: string }, opts: { gemini?: boolean; fetchImpl?: typeof fetch } = {}) {
  const config = testConfig(opts.gemini ? { gemini: { apiKey: "test-key", model: "gemini-test" } } : {});
  const report: Report = newReport("00000000-0000-4000-8000-000000000001", { url: request.url, message: request.message, source: "api" });
  const events: Array<Pick<ProgressEvent, "stage" | "state">> = [];
  await runPipeline(report, { config, fetchImpl: opts.fetchImpl }, (stage, state) => events.push({ stage, state }));
  return { report, events };
}

describe("analysis pipeline", () => {
  let site: LocalServer;
  let base: string;

  beforeAll(async () => {
    site = await startServer((req, res) => {
      switch (req.url) {
        case "/challenge":
          return html(res, "<html><head><title>Just a moment...</title></head><body>Checking your browser</body></html>", 403);
        case "/setup.exe":
          res.writeHead(200, { "content-type": "application/x-msdownload", "content-disposition": 'attachment; filename="setup.exe"' });
          return res.end(Buffer.alloc(64));
        case "/hop1":
          res.writeHead(302, { location: "/plain" });
          return res.end();
        case "/away":
          // Lands on another host whose own URL carries an address; the browser has already arrived.
          res.writeHead(302, { location: `${site.url}/plain?next=${encodeURIComponent("https://paypa1.com/login")}` });
          return res.end();
        default:
          return html(res, "<title>Plain page</title><p>Nothing to see.</p>");
      }
    });
    // localhost (not 127.0.0.1) so the raw-IP URL signal doesn't colour the verdicts.
    base = site.url.replace("127.0.0.1", "localhost");
  });
  afterAll(() => site.close());

  it("ends every stage in a final state", async () => {
    const { report, events } = await analyze({ url: `${base}/plain` });
    expect(report.status).toBe("completed");
    for (const stage of ["url", "fetch", "page", "cloaking", "reputation", "ai"]) {
      const states = events.filter(e => e.stage === stage).map(e => e.state);
      expect(states.length, stage).toBeGreaterThan(0);
      expect(states.at(-1), stage).not.toBe("running");
    }
    expect(Object.values(report.coverage).every(c => c.state !== "pending" && c.state !== "running")).toBe(true);
  });

  it("stays inconclusive when only a bot-protection challenge was visible", async () => {
    const { report } = await analyze({ url: `${base}/challenge` });
    expect(report.coverage.page).toMatchObject({ state: "partial", note: expect.stringMatching(/bot-protection/) });
    expect(report.verdict).toBe("inconclusive");
  });

  it("flags links that download executables", async () => {
    const { report } = await analyze({ url: `${base}/setup.exe` });
    expect(report.signals.map(s => s.id)).toContain("page.serves_executable");
    expect(report.coverage.page.note).toMatch(/wasn't an HTML page/);
  });

  it("is inconclusive with a clear reason when nothing can be fetched", async () => {
    const { report } = await analyze({ url: "http://does-not-exist.invalid/" });
    expect(report.verdict).toBe("inconclusive");
    expect(report.summary).toMatch(/couldn't gather enough evidence/);
    expect(report.coverage.fetch.state).toBe("failed");
  });

  it("rates a harmless message without links as low risk, with no web stages", async () => {
    const { report } = await analyze({ message: "Lunch at 1pm tomorrow?" });
    expect(report.verdict).toBe("low_risk");
    expect(report.coverage.fetch.state).toBe("not_applicable");
    expect(report.url).toBeNull();
  });

  it("adds an advisory AI summary without changing the score", async () => {
    const withoutAi = await analyze({ url: `${base}/plain` });
    const fetchImpl: typeof fetch = async input =>
      String(input).includes("generativelanguage")
        ? jsonResponse(200, { candidates: [{ content: { parts: [{ text: "Looks like an ordinary page." }] } }] })
        : jsonResponse(404, {});
    const withAi = await analyze({ url: `${base}/plain` }, { gemini: true, fetchImpl });
    expect(withAi.report.ai).toMatchObject({ status: "ok", text: "Looks like an ordinary page.", model: "gemini-test" });
    expect(withAi.report.coverage.ai.state).toBe("complete");
    expect(withAi.report.score).toBe(withoutAi.report.score);
  });

  it("records the AI provider failing as a failed stage, not a failed analysis", async () => {
    const fetchImpl: typeof fetch = async () => jsonResponse(500, {});
    const { report } = await analyze({ message: "hello" }, { gemini: true, fetchImpl });
    expect(report.status).toBe("completed");
    expect(report.coverage.ai).toMatchObject({ state: "failed", note: "AI provider returned HTTP 500." });
  });

  it("does not search a landing page's own URL for addresses inside it", async () => {
    const { report } = await analyze({ url: `${base}/away` });
    expect(report.profiles.some(p => p.finalUrl?.includes("next="))).toBe(true);
    expect(report.signals.map(s => s.id)).not.toContain("brand.lookalike_domain");
  });

  it("picks the riskiest link in a message by how each link was written", async () => {
    const { report } = await analyze({ message: "Your parcel is waiting: https://paypa1.com/track or http://0x7f.1/track" });
    expect(report.url?.input).toBe("http://0x7f.1/track");
  });

  it("follows redirects and reports where the link lands", async () => {
    const { report } = await analyze({ url: `${base}/hop1` });
    expect(report.profiles.every(p => p.redirects.length === 1 && p.finalUrl?.endsWith("/plain"))).toBe(true);
  });
});
