import type { Report } from "@threatlens/core";
import { ApiError, getAnalysis, watchAnalysis } from "../api.js";
import { announce, errorState, loadingState } from "../components.js";
import { clear, h } from "../dom.js";
import type { Cleanup } from "../state.js";
import { ProgressTracker } from "./progress.js";
import { actionsRow, notesSection } from "./report-actions.js";
import { aiSection, metaLine, recommendationsSection, reportTarget, signalsSection, technicalSection, verdictBlock } from "./report-sections.js";

export function renderReport(root: HTMLElement, id: string): Cleanup {
  const page = h("div", { class: "page page-report" });
  root.append(page);
  let disposed = false;
  let stopWatching: (() => void) | null = null;

  const show = (...nodes: (Node | null)[]) => {
    if (disposed) return;
    clear(page);
    for (const n of nodes) if (n) page.append(n);
  };

  const fail = (err: unknown) => {
    if (err instanceof ApiError && err.status === 404) {
      show(
        h("h1", { class: "page-title" }, "Report not found"),
        h("p", { class: "muted" }, "It may have been deleted. ", h("a", { href: "#/history" }, "Go to history"), " or ", h("a", { href: "#/" }, "check a new link"), ".")
      );
      return;
    }
    show(errorState(err instanceof ApiError ? err.message : "Couldn't load this report. Check the server is running, then try again.", () => void load()));
  };

  const load = async () => {
    show(loadingState("Loading report…"));
    try {
      const report = await getAnalysis(id);
      if (report.status === "completed" || report.status === "failed") showFinished(report);
      else showLive(report);
    } catch (err) {
      fail(err);
    }
  };

  const showLive = (report: Report) => {
    const tracker = new ProgressTracker(report);
    show(h("div", { class: "live-head" }, h("h1", { class: "page-title" }, "Checking…"), reportTarget(report)), tracker.el);
    stopWatching?.();
    stopWatching = watchAnalysis(id, {
      onEvent: e => tracker.applyEvent(e),
      onPoll: r => tracker.applyReport(r),
      onDone: async () => {
        stopWatching = null;
        try {
          const final = await getAnalysis(id);
          if (final.status === "completed" || final.status === "failed") {
            showFinished(final);
            announce(final.status === "completed" ? "Check complete. The verdict is ready." : "The check failed.");
          } else {
            showLive(final);
          }
        } catch (err) {
          fail(err);
        }
      },
      onError: err => fail(err)
    });
  };

  const showFinished = (report: Report) => {
    const done = report.status === "completed";
    show(
      verdictBlock(report),
      actionsRow(report),
      metaLine(report),
      done ? recommendationsSection(report) : null,
      done ? signalsSection(report) : null,
      aiSection(report),
      technicalSection(report),
      notesSection(report)
    );
  };

  void load();

  return () => {
    disposed = true;
    stopWatching?.();
  };
}
