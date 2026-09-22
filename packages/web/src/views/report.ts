import type { Report, UserLabel } from "@threatlens/core";
import { ApiError, createAnalysis, deleteAnalysis, downloadExport, getAnalysis, updateAnalysis, watchAnalysis } from "../api.js";
import { announce, confirmDialog, errorState, inlineError, loadingState, section, setBusy, showInlineError } from "../components.js";
import { clear, h } from "../dom.js";
import { formatDateTime, USER_LABELS, USER_LABEL_TEXT } from "../format.js";
import { navigate, reportHash } from "../router.js";
import type { Cleanup } from "../state.js";
import { ProgressTracker } from "./progress.js";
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

  /* ---------------- Actions: re-run, export, delete ---------------- */

  const actionsRow = (report: Report): HTMLElement => {
    const error = inlineError();
    const action = (text: string, busyText: string, cls: string, run: () => Promise<void>) => {
      const btn = h("button", { type: "button", class: cls }, text);
      btn.addEventListener("click", async () => {
        showInlineError(error, null);
        const restore = setBusy(btn, busyText);
        try {
          await run();
        } catch (err) {
          showInlineError(error, err instanceof ApiError ? err.message : "That didn't work. Check the server is running, then try again.");
        } finally {
          restore();
        }
      });
      return btn;
    };

    const canRerun = Boolean(report.input.url || report.input.message);
    return h(
      "div",
      { class: "actions" },
      h(
        "div",
        { class: "actions-row" },
        canRerun
          ? action("Re-run", "Starting", "btn", async () => {
              const { id: newId } = await createAnalysis({ url: report.input.url ?? undefined, message: report.input.message ?? undefined });
              navigate(reportHash(newId));
            })
          : null,
        action("Export JSON", "Exporting", "btn", () => downloadExport(report.id, "json")),
        action("Export STIX", "Exporting", "btn", () => downloadExport(report.id, "stix")),
        action("Delete", "Deleting", "btn-text btn-text-danger", async () => {
          const ok = await confirmDialog({
            title: "Delete this report?",
            body: `The check from ${formatDateTime(report.createdAt)} and your notes on it will be removed from this server for good.`,
            confirm: "Delete report",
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

  /* ---------------- Your notes: label + note ---------------- */

  const notesSection = (report: Report): HTMLElement => {
    const status = h("span", { class: "save-status", role: "status", "aria-live": "polite" });
    const error = inlineError();
    const select = h(
      "select",
      { id: "notes-label", class: "input select" },
      h("option", { value: "" }, "No label"),
      USER_LABELS.map(l => h("option", { value: l }, USER_LABEL_TEXT[l]))
    );
    select.value = report.label ?? "";
    const note = h("textarea", { id: "notes-text", class: "input textarea", rows: 3, maxlength: 4000 });
    note.value = report.note ?? "";
    const saveNote = h("button", { type: "submit", class: "btn" }, "Save note");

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
        showInlineError(error, err instanceof ApiError ? err.message : `Couldn't save the ${what.toLowerCase()}. Try again.`);
        select.value = report.label ?? "";
      }
    };

    select.addEventListener("change", () => void save({ label: (select.value || null) as UserLabel | null }, "Label"));
    const form = h(
      "form",
      { class: "notes" },
      h("div", { class: "field field-label-select" }, h("label", { class: "label", for: "notes-label" }, "Label"), select),
      h("div", { class: "field" }, h("label", { class: "label", for: "notes-text" }, "Note"), note, h("p", { class: "hint" }, "Anyone with access to this server can read it.")),
      error,
      h("div", { class: "form-actions" }, saveNote, status)
    );
    form.addEventListener("submit", async e => {
      e.preventDefault();
      const restore = setBusy(saveNote, "Saving");
      await save({ note: note.value.trim() || null }, "Note");
      restore();
    });
    return section("Your notes", { id: "notes" }, form);
  };

  void load();

  return () => {
    disposed = true;
    stopWatching?.();
  };
}
