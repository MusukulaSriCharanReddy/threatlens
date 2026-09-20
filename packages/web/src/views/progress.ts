import type { ProgressEvent, Report, StageName, StageState } from "@threatlens/core";
import { h } from "../dom.js";
import { STAGE_LABEL, STAGE_ORDER, STATE_LABEL, STATE_TONE } from "../format.js";

interface StageRow {
  row: HTMLLIElement;
  badge: HTMLSpanElement;
  message: HTMLSpanElement;
}

const STAGE_STATES = new Set<string>(Object.keys(STATE_LABEL));

/** Live stage list for a queued or running analysis. */
export class ProgressTracker {
  readonly el: HTMLElement;
  private readonly rows = new Map<StageName, StageRow>();
  private readonly status: HTMLParagraphElement;
  private lastSeq = -1;

  constructor(report: Report) {
    this.status = h("p", { class: "progress-status", role: "status", "aria-live": "polite", "aria-atomic": "true" });
    const list = h("ol", { class: "stages" });
    for (const stage of STAGE_ORDER) {
      const badge = h("span", { class: "badge" });
      const message = h("span", { class: "stage-message" });
      const row = h(
        "li",
        { class: "stage" },
        h("span", { class: "stage-dot", "aria-hidden": "true" }),
        h("span", { class: "stage-name" }, STAGE_LABEL[stage]),
        badge,
        message
      );
      this.rows.set(stage, { row, badge, message });
      list.append(row);
    }
    this.el = h(
      "section",
      { class: "panel panel-progress", "aria-labelledby": "progress-title" },
      h(
        "header",
        { class: "panel-head" },
        h("h2", { id: "progress-title", class: "panel-title" }, "Analysis in progress"),
        h("span", { class: "spinner", "aria-hidden": "true" })
      ),
      h("div", { class: "panel-body" }, this.status, list)
    );
    this.applyReport(report);
  }

  applyReport(report: Report): void {
    for (const stage of STAGE_ORDER) {
      const cov = report.coverage[stage];
      this.setStage(stage, cov?.state ?? "pending", cov?.note ?? null);
    }
    this.setStatus(report.status === "queued" ? "Queued. Waiting for a free worker." : "Running.");
  }

  applyEvent(event: ProgressEvent): void {
    if (event.seq <= this.lastSeq) return;
    this.lastSeq = event.seq;
    if (event.stage === "analysis") {
      this.setStatus(event.message || (event.state === "queued" ? "Queued." : "Running."));
      return;
    }
    if (STAGE_STATES.has(event.state)) this.setStage(event.stage, event.state as StageState, event.message);
    this.setStatus(`${STAGE_LABEL[event.stage]}: ${event.message || STATE_LABEL[event.state as StageState] || event.state}`);
  }

  private setStage(stage: StageName, state: StageState, message: string | null): void {
    const r = this.rows.get(stage);
    if (!r) return;
    r.row.dataset.state = state;
    r.badge.className = `badge tone-${STATE_TONE[state]}`;
    r.badge.textContent = STATE_LABEL[state];
    if (message !== null) r.message.textContent = message;
  }

  private setStatus(text: string): void {
    if (this.status.textContent !== text) this.status.textContent = text;
  }
}
