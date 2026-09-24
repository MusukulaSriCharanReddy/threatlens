import type { Report, UserLabel } from "@threatlens/core";
import { ApiError, createAnalysis, deleteAnalysis, downloadExport, updateAnalysis } from "../api.js";
import { announce, confirmDialog, inlineError, section, setBusy, showInlineError } from "../components.js";
import { h } from "../dom.js";
import { formatDateTime, USER_LABELS, USER_LABEL_TEXT } from "../format.js";
import { navigate, reportHash } from "../router.js";

/* ---------------- Actions: re-run, export, delete ---------------- */

export function actionsRow(report: Report): HTMLElement {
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
}

/* ---------------- Your notes: label + note ---------------- */

export function notesSection(report: Report): HTMLElement {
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
}
