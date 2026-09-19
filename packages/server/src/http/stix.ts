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

/**
 * STIX 2.1 bundle for a report: a Report SDO, plus Indicators for the URL and
 * domain when the verdict is suspicious or dangerous, and a Note carrying the findings.
 */
export function toStixBundle(report: Report): object {
  const created = report.createdAt;
  const modified = report.completedAt ?? report.createdAt;
  const identity = {
    type: "identity", spec_version: "2.1", id: stixId("identity", "threatlens"),
    created: "2026-01-01T00:00:00.000Z", modified: "2026-01-01T00:00:00.000Z",
    name: "ThreatLens", identity_class: "system"
  };

  const objects: Array<Record<string, unknown>> = [identity];
  const flagged = report.verdict === "dangerous" || report.verdict === "suspicious";
  const indicatorType = report.verdict === "dangerous" ? "malicious-activity" : "anomalous-activity";
  const confidence = report.score ?? 0;

  if (flagged && report.url) {
    objects.push({
      type: "indicator", spec_version: "2.1", id: stixId("indicator", `${report.id}:url`),
      created, modified, created_by_ref: identity.id,
      name: `URL: ${report.url.normalized}`,
      indicator_types: [indicatorType],
      pattern: `[url:value = '${patternValue(report.url.normalized)}']`,
      pattern_type: "stix", valid_from: created, confidence
    });
    if (report.url.registrableDomain && !report.url.isIp) {
      objects.push({
        type: "indicator", spec_version: "2.1", id: stixId("indicator", `${report.id}:domain`),
        created, modified, created_by_ref: identity.id,
        name: `Domain: ${report.url.hostname}`,
        indicator_types: [indicatorType],
        pattern: `[domain-name:value = '${patternValue(report.url.hostname)}']`,
        pattern_type: "stix", valid_from: created, confidence
      });
    }
  }

  const noteId = stixId("note", report.id);
  const reportId = stixId("report", report.id);
  objects.push({
    type: "note", spec_version: "2.1", id: noteId, created, modified, created_by_ref: identity.id,
    abstract: `${report.verdict ? VERDICT_LABEL[report.verdict] : "Pending"} (score ${report.score ?? "n/a"})`,
    content: [
      report.summary ?? "",
      "",
      ...report.signals.map(s => `[${s.severity}] ${s.title}: ${s.detail}${s.evidence.length ? ` (evidence: ${s.evidence.join(" | ")})` : ""}`),
      ...(report.note ? ["", `Analyst note: ${report.note}`] : [])
    ].join("\n"),
    object_refs: [reportId]
  });

  objects.push({
    type: "report", spec_version: "2.1", id: reportId, created, modified, created_by_ref: identity.id,
    name: `ThreatLens analysis ${report.id}`,
    description: report.summary ?? "",
    report_types: [flagged ? "threat-report" : "observed-data"],
    published: modified,
    object_refs: objects.filter(o => o.type === "indicator").map(o => o.id as string).concat(identity.id),
    labels: [report.verdict ?? "pending", ...(report.label ? [report.label] : [])]
  });

  return { type: "bundle", id: stixId("bundle", report.id), objects };
}
