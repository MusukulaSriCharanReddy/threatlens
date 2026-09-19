import { randomUUID } from "node:crypto";
import type { AnalyzeRequest, ProgressEvent, Report } from "@threatlens/core";
import type { ReportStore } from "../store.js";
import { newReport, runPipeline, type PipelineDeps } from "./pipeline.js";

type Listener = (event: ProgressEvent) => void;

interface Tracked {
  events: ProgressEvent[];
  listeners: Set<Listener>;
  done: boolean;
}

/** How long progress events stay replayable after an analysis finishes. */
const EVENT_RETENTION_MS = 10 * 60_000;

/**
 * Queues analyses, runs them with bounded concurrency, persists each report
 * and fans progress events out to SSE subscribers.
 */
export class AnalysisManager {
  private queue: string[] = [];
  private active = 0;
  private tracked = new Map<string, Tracked>();
  private reports = new Map<string, Report>();
  private idle: Array<() => void> = [];

  constructor(
    private store: ReportStore,
    private deps: PipelineDeps,
    private concurrency: number
  ) {}

  submit(request: AnalyzeRequest): Report {
    const report = newReport(randomUUID(), request);
    this.store.save(report);
    this.reports.set(report.id, report);
    this.tracked.set(report.id, { events: [], listeners: new Set(), done: false });
    this.emit(report.id, "analysis", "queued", "Queued");
    this.queue.push(report.id);
    this.pump();
    return report;
  }

  /** Live in-memory report while running, otherwise the stored one. */
  get(id: string): Report | undefined {
    return this.reports.get(id) ?? this.store.get(id);
  }

  isTracked(id: string): boolean {
    return this.tracked.has(id);
  }

  events(id: string): { events: ProgressEvent[]; done: boolean } | undefined {
    const t = this.tracked.get(id);
    return t ? { events: [...t.events], done: t.done } : undefined;
  }

  subscribe(id: string, listener: Listener): () => void {
    const t = this.tracked.get(id);
    if (!t) return () => undefined;
    t.listeners.add(listener);
    return () => t.listeners.delete(listener);
  }

  /** Resolves when the queue is empty and nothing is running (tests, shutdown). */
  whenIdle(): Promise<void> {
    if (this.active === 0 && this.queue.length === 0) return Promise.resolve();
    return new Promise(resolve => this.idle.push(resolve));
  }

  get pending(): number {
    return this.queue.length + this.active;
  }

  private emit(id: string, stage: ProgressEvent["stage"], state: ProgressEvent["state"], message: string): void {
    const t = this.tracked.get(id);
    if (!t) return;
    const event: ProgressEvent = { seq: t.events.length + 1, analysisId: id, stage, state, message, at: new Date().toISOString() };
    t.events.push(event);
    for (const l of t.listeners) {
      try {
        l(event);
      } catch {
        // a broken subscriber must not break the analysis
      }
    }
  }

  private pump(): void {
    while (this.active < this.concurrency && this.queue.length) {
      const id = this.queue.shift()!;
      this.active++;
      void this.run(id).finally(() => {
        this.active--;
        this.pump();
        if (this.active === 0 && this.queue.length === 0) {
          for (const resolve of this.idle.splice(0)) resolve();
        }
      });
    }
  }

  private async run(id: string): Promise<void> {
    const report = this.reports.get(id);
    if (!report) return;
    report.status = "running";
    this.store.save(report);
    this.emit(id, "analysis", "running", "Analysis started");

    try {
      await runPipeline(report, this.deps, (stage, state, message) => this.emit(id, stage, state, message));
      this.store.save(report);
      this.emit(id, "analysis", "completed", "Analysis complete");
    } catch (err) {
      report.status = "failed";
      report.error = "Analysis failed unexpectedly. Check the server logs.";
      report.completedAt = new Date().toISOString();
      console.error(`[threatlens] analysis ${id} failed:`, err);
      this.store.save(report);
      this.emit(id, "analysis", "failed", report.error);
    } finally {
      this.reports.delete(id);
      const t = this.tracked.get(id);
      if (t) {
        t.done = true;
        t.listeners.clear();
        setTimeout(() => this.tracked.delete(id), EVENT_RETENTION_MS).unref();
      }
    }
  }
}
