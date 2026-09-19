import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { Report, ReportSummary, Verdict } from "@threatlens/core";

export interface ListOptions {
  limit: number;
  offset: number;
  q?: string;
  verdict?: Verdict;
}

function targetOf(report: Report): string {
  if (report.input.url) return report.input.url;
  const msg = (report.input.message ?? "").replace(/\s+/g, " ").trim();
  return msg.length > 140 ? `${msg.slice(0, 140)}…` : msg;
}

/** Persists reports in SQLite. Pass ":memory:" for an ephemeral store. */
export class ReportStore {
  private db: DatabaseSync;

  constructor(file: string) {
    if (file !== ":memory:") fs.mkdirSync(path.dirname(file), { recursive: true });
    this.db = new DatabaseSync(file);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS analyses (
        id           TEXT PRIMARY KEY,
        created_at   TEXT NOT NULL,
        status       TEXT NOT NULL,
        verdict      TEXT,
        score        INTEGER,
        label        TEXT,
        source       TEXT NOT NULL,
        target       TEXT NOT NULL,
        signal_count INTEGER NOT NULL DEFAULT 0,
        report       TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS analyses_created_at ON analyses (created_at DESC);
    `);
  }

  save(report: Report): void {
    this.db
      .prepare(`
        INSERT INTO analyses (id, created_at, status, verdict, score, label, source, target, signal_count, report)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          status = excluded.status, verdict = excluded.verdict, score = excluded.score, label = excluded.label,
          signal_count = excluded.signal_count, report = excluded.report
      `)
      .run(
        report.id, report.createdAt, report.status, report.verdict, report.score, report.label,
        report.source, targetOf(report), report.signals.length, JSON.stringify(report)
      );
  }

  get(id: string): Report | undefined {
    const row = this.db.prepare("SELECT report FROM analyses WHERE id = ?").get(id) as { report: string } | undefined;
    return row ? (JSON.parse(row.report) as Report) : undefined;
  }

  list({ limit, offset, q, verdict }: ListOptions): { items: ReportSummary[]; total: number } {
    const where: string[] = [];
    const params: Array<string | number> = [];
    if (q) {
      where.push("target LIKE ? ESCAPE '\\'");
      params.push(`%${q.replace(/[\\%_]/g, m => `\\${m}`)}%`);
    }
    if (verdict) {
      where.push("verdict = ?");
      params.push(verdict);
    }
    const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const total = (this.db.prepare(`SELECT COUNT(*) AS n FROM analyses ${clause}`).get(...params) as { n: number }).n;
    const rows = this.db
      .prepare(`
        SELECT id, created_at, status, verdict, score, label, source, target, signal_count
        FROM analyses ${clause} ORDER BY created_at DESC LIMIT ? OFFSET ?
      `)
      .all(...params, limit, offset) as Array<Record<string, string | number | null>>;
    return {
      total,
      items: rows.map(r => ({
        id: String(r.id),
        createdAt: String(r.created_at),
        status: r.status as ReportSummary["status"],
        verdict: (r.verdict as ReportSummary["verdict"]) ?? null,
        score: r.score === null ? null : Number(r.score),
        label: (r.label as ReportSummary["label"]) ?? null,
        source: r.source as ReportSummary["source"],
        target: String(r.target),
        signalCount: Number(r.signal_count)
      }))
    };
  }

  delete(id: string): boolean {
    return Number(this.db.prepare("DELETE FROM analyses WHERE id = ?").run(id).changes) > 0;
  }

  /** Deletes reports older than `days`. Returns the number removed. */
  purgeOlderThan(days: number, now = new Date()): number {
    const cutoff = new Date(now.getTime() - days * 86_400_000).toISOString();
    return Number(this.db.prepare("DELETE FROM analyses WHERE created_at < ?").run(cutoff).changes);
  }

  /** Marks analyses left unfinished by a previous process as failed. */
  failInterrupted(): number {
    const rows = this.db.prepare("SELECT report FROM analyses WHERE status IN ('queued', 'running')").all() as Array<{ report: string }>;
    for (const row of rows) {
      const report = JSON.parse(row.report) as Report;
      report.status = "failed";
      report.error = "The server restarted before this analysis finished. Re-run it.";
      this.save(report);
    }
    return rows.length;
  }

  close(): void {
    this.db.close();
  }
}
