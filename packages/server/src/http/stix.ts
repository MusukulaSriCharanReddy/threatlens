import { createHash } from "node:crypto";
import { VERDICT_LABEL, type Report } from "@threatlens/core";

/** Deterministic UUIDv5-style id so re-exports of the same report produce the same STIX ids. */
function stixId(type: string, seed: string): string {
  const h = createHash("sha1").update(`${type}:${seed}`).digest("hex");
  return `${type}--${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-${((parseInt(h[16], 16) & 0x3) | 0x8).toString(16)}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/** Escapes a value for use inside a single-quoted STIX pattern string. */
function patternValue(v: string): string {
  return v.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}

type StixObject = Record<string, unknown>;

interface StixContext {
  report: Report;
  created: string;
  modified: string;
  identityId: string;
}

const IDENTITY: StixObject = {
  type: "identity", spec_version: "2.1", id: stixId("identity", "threatlens"),
  created: "2026-01-01T00:00:00.000Z", modified: "2026-01-01T00:00:00.000Z",
  name: "ThreatLens", identity_class: "system"
};

function isFlagged(report: Report): boolean {
  return report.verdict === "dangerous" || report.verdict === "suspicious";
}

function indicator(ctx: StixContext, kind: "url" | "domain", name: string, pattern: string): StixObject {
  return {
    type: "indicator", spec_version: "2.1", id: stixId("indicator", `${ctx.report.id}:${kind}`),
    created: ctx.created, modified: ctx.modified, created_by_ref: ctx.identityId,
    name,
    indicator_types: [ctx.report.verdict === "dangerous" ? "malicious-activity" : "anomalous-activity"],
    pattern, pattern_type: "stix", valid_from: ctx.created, confidence: ctx.report.score ?? 0
  };
}

/** URL and domain indicators, only for suspicious or dangerous verdicts. */
function indicators(ctx: StixContext): StixObject[] {
  const url = ctx.report.url;
  if (!isFlagged(ctx.report) || !url) return [];
  const out = [indicator(ctx, "url", `URL: ${url.normalized}`, `[url:value = '${patternValue(url.normalized)}']`)];
  if (url.registrableDomain && !url.isIp) {
    out.push(indicator(ctx, "domain", `Domain: ${url.hostname}`, `[domain-name:value = '${patternValue(url.hostname)}']`));
  }
  return out;
}

function note(ctx: StixContext, reportId: string): StixObject {
  const r = ctx.report;
  const findings = r.signals.map(s =>
    `[${s.severity}] ${s.title}: ${s.detail}${s.evidence.length ? ` (evidence: ${s.evidence.join(" | ")})` : ""}`
  );
  return {
    type: "note", spec_version: "2.1", id: stixId("note", r.id),
    created: ctx.created, modified: ctx.modified, created_by_ref: ctx.identityId,
    abstract: `${r.verdict ? VERDICT_LABEL[r.verdict] : "Pending"} (score ${r.score ?? "n/a"})`,
    content: [r.summary ?? "", "", ...findings, ...(r.note ? ["", `Analyst note: ${r.note}`] : [])].join("\n"),
    object_refs: [reportId]
  };
}

function reportObject(ctx: StixContext, reportId: string, refs: string[]): StixObject {
  const r = ctx.report;
  return {
    type: "report", spec_version: "2.1", id: reportId,
    created: ctx.created, modified: ctx.modified, created_by_ref: ctx.identityId,
    name: `ThreatLens analysis ${r.id}`,
    description: r.summary ?? "",
    report_types: [isFlagged(r) ? "threat-report" : "observed-data"],
    published: ctx.modified,
    object_refs: [...refs, ctx.identityId],
    labels: [r.verdict ?? "pending", ...(r.label ? [r.label] : [])]
  };
}

/**
 * STIX 2.1 bundle for a report: a Report SDO, plus Indicators for the URL and
 * domain when the verdict is suspicious or dangerous, and a Note carrying the findings.
 */
export function toStixBundle(report: Report): object {
  const ctx: StixContext = {
    report,
    created: report.createdAt,
    modified: report.completedAt ?? report.createdAt,
    identityId: IDENTITY.id as string
  };
  const reportId = stixId("report", report.id);
  const inds = indicators(ctx);
  const objects = [IDENTITY, ...inds, note(ctx, reportId), reportObject(ctx, reportId, inds.map(o => o.id as string))];
  return { type: "bundle", id: stixId("bundle", report.id), objects };
}
