import type { Report, UserLabel } from "@threatlens/core";
import { ApiError, createAnalysis, deleteAnalysis, downloadExport, getAnalysis, updateAnalysis, watchAnalysis } from "../api.js";
import { announce, confirmDialog, errorState, inlineError, loadingState, section, showInlineError } from "../components.js";
import { clear, h } from "../dom.js";
import { formatDateTime, USER_LABELS, USER_LABEL_TEXT } from "../format.js";
import { navigate, reportHash } from "../router.js";
import type { Cleanup } from "../state.js";
import { ProgressTracker } from "./progress.js";
import {
  aiSection,
  coverageSection,
  indicatorsSection,
  profilesSection,
  recommendationsSection,
  reportMeta,
  reportTarget,
  reputationSection,
  signalsSection,
  verdictBanner
} from "./report-sections.js";

export function renderReport(root: HTMLElement, id: string): Cleanup {
  const page = h("div", { class: "page page-report" });
  root.append(page);
  let disposed = false;
  let stopWatching: (() => void) | null = null;

  const show = (...nodes: Node[]) => {
    if (disposed) return;
    clear(page);
    page.append(...nodes);
  };

  const fail = (err: unknown) => {
    if (err instanceof ApiError && err.status === 404) {
      show(
        errorState(
          "Report not found. It may have been deleted.",
          undefined,
          h("p", null, h("a", { href: "#/history" }, "Go to history"), " or ", h("a", { href: "#/" }, "start a new analysis"), ".")
        )
      );
      return;
    }
    show(errorState(err instanceof ApiError ? err.message : "Could not load this report.", () => void load()));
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
    show(
      h(
        "div",
        { class: "report-head" },
        h("h1", { class: "page-title" }, "Investigating"),
        reportTarget(report),
        reportMeta(report)
      ),
      tracker.el
    );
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
            announce(final.status === "completed" ? "Analysis complete. Report ready." : "Analysis failed.");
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
    const main = h(
      "div",
      { class: "report-main" },
      report.status === "completed" ? recommendationsSection(report) : null,
      report.status === "completed" ? signalsSection(report) : null,
      profilesSection(report),
      reputationSection(report),
      aiSection(report),
      indicatorsSection(report)
    );
    const side = h("aside", { class: "report-side", "aria-label": "Triage and actions" }, triagePanel(report), actionsPanel(report), coverageSection(report));
    show(verdictBanner(report), reportMeta(report), h("div", { class: "report-grid" }, main, side));
  };

  /* ---------------- Triage: label + note ---------------- */

  const triagePanel = (report: Report): HTMLElement => {
    const status = h("p", { class: "save-status", role: "status", "aria-live": "polite" });
    const error = inlineError();
    const select = h(
      "select",
      { id: "triage-label", class: "input select" },
      h("option", { value: "" }, "No label"),
      USER_LABELS.map(l => h("option", { value: l }, USER_LABEL_TEXT[l]))
    );
    select.value = report.label ?? "";
    const note = h("textarea", { id: "triage-note", class: "input textarea", rows: 4, maxlength: 4000 });
    note.value = report.note ?? "";
    const saveNote = h("button", { type: "submit", class: "btn btn-secondary" }, "Save note");

    const save = async (patch: { label?: UserLabel | null; note?: string | null }, what: string) => {
      showInlineError(error, null);
      status.textContent = "Saving…";
      try {
        const updated = await updateAnalysis(report.id, patch);
        report.label = updated.label;
        report.note = updated.note;
        status.textContent = `${what} saved.`;
      } catch (err) {
        status.textContent = "";
        showInlineError(error, err instanceof ApiError ? err.message : `Could not save the ${what.toLowerCase()}.`);
        select.value = report.label ?? "";
      }
    };

    select.addEventListener("change", () => void save({ label: (select.value || null) as UserLabel | null }, "Label"));
    const form = h(
      "form",
      { class: "triage" },
      h("div", { class: "field" }, h("label", { class: "field-label", for: "triage-label" }, "Label"), select),
      h(
        "div",
        { class: "field" },
        h("label", { class: "field-label", for: "triage-note" }, "Analyst note"),
        note,
        h("p", { class: "hint" }, "Visible to anyone with access to this server.")
      ),
      error,
      h("div", { class: "form-actions" }, saveNote, status)
    );
    form.addEventListener("submit", async e => {
      e.preventDefault();
      saveNote.disabled = true;
      await save({ note: note.value.trim() || null }, "Note");
      saveNote.disabled = false;
    });
    return section("Triage", { id: "triage" }, form);
  };

  /* ---------------- Export / re-run / delete ---------------- */

  const actionsPanel = (report: Report): HTMLElement => {
    const error = inlineError();
    const button = (text: string, cls: string, run: (btn: HTMLButtonElement) => Promise<void>) => {
      const btn = h("button", { type: "button", class: `btn ${cls}` }, text);
      btn.addEventListener("click", async () => {
        showInlineError(error, null);
        btn.disabled = true;
        btn.setAttribute("aria-busy", "true");
        try {
          await run(btn);
        } catch (err) {
          showInlineError(error, err instanceof ApiError ? err.message : "That action failed.");
        } finally {
          btn.disabled = false;
          btn.removeAttribute("aria-busy");
        }
      });
      return btn;
    };

    const canRerun = Boolean(report.input.url || report.input.message);
    return section(
      "Actions",
      { id: "actions" },
      h(
        "div",
        { class: "action-grid" },
        button("Export JSON", "btn-secondary", () => downloadExport(report.id, "json")),
        button("Export STIX 2.1", "btn-secondary", () => downloadExport(report.id, "stix")),
        canRerun
          ? button("Re-run analysis", "btn-secondary", async () => {
              const { id: newId } = await createAnalysis({
                url: report.input.url ?? undefined,
                message: report.input.message ?? undefined
              });
              navigate(reportHash(newId));
            })
          : null,
        button("Delete report", "btn-danger-ghost", async () => {
          const ok = await confirmDialog({
            title: "Delete this report?",
            body: `The report from ${formatDateTime(report.createdAt)} and its notes will be permanently removed from this server.`,
            confirm: "Delete",
            danger: true
          });
          if (!ok) return;
          await deleteAnalysis(report.id);
          announce("Report deleted.");
          navigate("#/history");
        })
      ),
      error
    );
  };

  void load();

  return () => {
    disposed = true;
    stopWatching?.();
  };
}
