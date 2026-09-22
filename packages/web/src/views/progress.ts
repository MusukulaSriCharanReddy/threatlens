import type { ProgressEvent, Report, StageName, StageState } from "@threatlens/core";
import { h } from "../dom.js";
import { STAGE_LABEL, STAGE_ORDER, STATE_LABEL } from "../format.js";
import { icon, type IconName } from "../icons.js";

interface StageRow {
  row: HTMLLIElement;
  mark: HTMLSpanElement;
  state: HTMLSpanElement;
  message: HTMLSpanElement;
}

const STAGE_STATES = new Set<string>(Object.keys(STATE_LABEL));

const STATE_ICON: Record<StageState, IconName> = {
  pending: "circle",
  running: "loader",
  complete: "check-circle",
  partial: "alert-triangle",
  skipped: "minus-circle",
  failed: "x-circle",
  not_applicable: "minus-circle"
};

/** Live checklist for a queued or running analysis. */
export class ProgressTracker {
  readonly el: HTMLElement;
  private readonly rows = new Map<StageName, StageRow>();
  private readonly status: HTMLParagraphElement;
  private lastSeq = -1;

  constructor(report: Report) {
    this.status = h("p", { class: "progress-status", role: "status", "aria-live": "polite", "aria-atomic": "true" });
    const list = h("ol", { class: "checklist" });
    for (const stage of STAGE_ORDER) {
      const mark = h("span", { class: "check-icon", "aria-hidden": "true" });
      const state = h("span", { class: "sr-only" });
      const message = h("span", { class: "check-message" });
      const row = h("li", { class: "check" }, mark, h("span", { class: "check-text" }, h("span", { class: "check-name" }, STAGE_LABEL[stage], state), message));
      this.rows.set(stage, { row, mark, state, message });
      list.append(row);
    }
    this.el = h("section", { class: "block progress", "aria-label": "Progress" }, this.status, list);
    this.applyReport(report);
  }

  applyReport(report: Report): void {
    for (const stage of STAGE_ORDER) {
      const cov = report.coverage[stage];
      this.setStage(stage, cov?.state ?? "pending", cov?.note ?? null);
    }
    this.setStatus(report.status === "queued" ? "Waiting for a free worker…" : "Running checks…");
  }

  applyEvent(event: ProgressEvent): void {
    if (event.seq <= this.lastSeq) return;
    this.lastSeq = event.seq;
    if (event.stage === "analysis") {
      this.setStatus(event.message || (event.state === "queued" ? "Waiting for a free worker…" : "Running checks…"));
      return;
    }
    if (STAGE_STATES.has(event.state)) this.setStage(event.stage, event.state as StageState, event.message);
    this.setStatus(`${STAGE_LABEL[event.stage]}: ${event.message || STATE_LABEL[event.state as StageState] || event.state}`);
  }

  private setStage(stage: StageName, state: StageState, message: string | null): void {
    const r = this.rows.get(stage);
    if (!r || r.row.dataset.state === state && message === null) return;
    if (r.row.dataset.state !== state) {
      r.row.dataset.state = state;
      r.mark.replaceChildren(icon(STATE_ICON[state], 18, state === "running" ? "spin" : ""));
      r.state.textContent = ` (${STATE_LABEL[state].toLowerCase()})`;
    }
    if (message !== null) r.message.textContent = message;
  }

  private setStatus(text: string): void {
    if (this.status.textContent !== text) this.status.textContent = text;
  }
}
