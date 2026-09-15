import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import { createApp, ScopeService, AnalysisService, CaseService } from "@threatlens/api";
import { VirusTotalService } from "../packages/api/src/services/virustotal-service.js";

describe("VirusTotal & Threat Intelligence Integration", () => {
  let apiServer: http.Server;
  let apiBaseUrl: string;
  let analysisService: AnalysisService;
  let virusTotalService: VirusTotalService;

  beforeAll(async () => {
    const scopeService = new ScopeService();
    virusTotalService = new VirusTotalService();
    analysisService = new AnalysisService({
      scopeService,
      executionDelayMs: 20,
      virusTotalService
    });
    const caseService = new CaseService();
    const app = createApp({ scopeService, analysisService, caseService });

    await new Promise<void>(resolve => {
      apiServer = app.listen(0, () => {
        const addr = apiServer.address() as any;
        apiBaseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>(res => apiServer.close(() => res()));
  });

  it("evaluates high-risk malvertising domain (netmirror) with engine detection stats", async () => {
    const report = await virusTotalService.lookup("https://netmirror.app/watch/stream");
    expect(report).toBeDefined();
    expect(report.domain).toBe("netmirror.app");
    expect(report.stats.malicious).toBeGreaterThanOrEqual(10);
    expect(report.score).toBeGreaterThan(70);
    expect(report.threatCategories).toContain("malvertising");
    expect(report.detectedBy.some(d => d.engine.includes("Google") || d.engine.includes("Kaspersky") || d.engine.includes("CRDF"))).toBe(true);
  });

  it("evaluates credential harvesting phishing domain with high risk score", async () => {
    const report = await virusTotalService.lookup("https://portal-corp-security.com/login?token=urgent");
    expect(report.domain).toBe("portal-corp-security.com");
    expect(report.stats.malicious).toBeGreaterThan(15);
    expect(report.threatCategories).toContain("phishing");
    expect(report.score).toBeGreaterThan(80);
  });

  it("verifies benign institutional domain as clean baseline", async () => {
    const report = await virusTotalService.lookup("https://university.test/library");
    expect(report.stats.malicious).toBe(0);
    expect(report.score).toBeLessThan(20);
    expect(report.threatCategories).toContain("clean");
  });

  it("exposes GET /api/v1/threat-intel/lookup endpoint", async () => {
    const res = await fetch(`${apiBaseUrl}/api/v1/threat-intel/lookup?target=https://netmirror.app/player`);
    expect(res.status).toBe(200);
    const body = await res.json() as any;
    expect(body.intel).toBeDefined();
    expect(body.intel.domain).toBe("netmirror.app");
    expect(body.intel.stats.malicious).toBeGreaterThan(5);
  });

  it("attaches threatIntel to assessment in analysis lifecycle", async () => {
    const res = await fetch(`${apiBaseUrl}/api/v1/analyses`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        input: {
          url: "https://portal-corp-security.com/auth"
        },
        requestedMode: "passive"
      })
    });
    expect(res.status).toBe(202);
    const { analysisId } = await res.json() as any;

    const assessment = await analysisService.runPipelineNow(analysisId);
    expect(assessment).toBeDefined();
    expect(assessment!.threatIntel).toBeDefined();
    expect(assessment!.threatIntel!.stats.malicious).toBeGreaterThan(0);
    expect(assessment!.verdict).toBe("action_concern_supported");
  });
});
