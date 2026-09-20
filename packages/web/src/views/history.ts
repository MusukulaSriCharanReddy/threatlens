import type { ReportSummary, Verdict } from "@threatlens/core";
import { VERDICT_LABEL } from "@threatlens/core";
import { ApiError, deleteAnalysis, listAnalyses } from "../api.js";
import { announce, confirmDialog, emptyState, errorState, inlineError, loadingState, showInlineError } from "../components.js";
import { clear, h } from "../dom.js";
import { defangText, formatNumber } from "../format.js";
import { historyHash, navigate } from "../router.js";
import type { Cleanup } from "../state.js";
import { summaryRow } from "./summary-list.js";

const PAGE_SIZE = 25;
const VERDICTS: Verdict[] = ["dangerous", "suspicious", "low_risk", "inconclusive"];

export function renderHistory(root: HTMLElement, route: { q: string; verdict: Verdict | null; page: number }): Cleanup {
  let disposed = false;

  const search = h("input", {
    id: "history-q",
    type: "search",
    class: "input",
    placeholder: "Domain, URL or message text",
    autocomplete: "off",
    spellcheck: "false"
  });
  search.value = route.q;
  const verdictSelect = h(
    "select",
    { id: "history-verdict", class: "input select" },
    h("option", { value: "" }, "All verdicts"),
    VERDICTS.map(v => h("option", { value: v }, VERDICT_LABEL[v]))
  );
  verdictSelect.value = route.verdict ?? "";

  const go = (page: number) =>
    navigate(historyHash(search.value.trim(), (verdictSelect.value || null) as Verdict | null, page));

  const filters = h(
    "form",
    { class: "filters", role: "search" },
    h("div", { class: "field field-grow" }, h("label", { class: "field-label", for: "history-q" }, "Search"), search),
    h("div", { class: "field" }, h("label", { class: "field-label", for: "history-verdict" }, "Verdict"), verdictSelect),
    h("div", { class: "field field-submit" }, h("button", { type: "submit", class: "btn btn-secondary" }, "Apply"))
  );
  filters.addEventListener("submit", e => {
    e.preventDefault();
    go(1);
  });
  verdictSelect.addEventListener("change", () => go(1));

  const deleteError = inlineError();
  const body = h("div", { class: "history-body", "aria-live": "polite", "aria-busy": "true" });
  const summary = h("p", { class: "muted small", id: "history-summary" });

  const onDelete = async (item: ReportSummary) => {
    const ok = await confirmDialog({
      title: "Delete this report?",
      body: `The analysis of ${defangText(item.target).slice(0, 120)} will be permanently removed from this server.`,
      confirm: "Delete",
      danger: true
    });
    if (!ok) return;
    showInlineError(deleteError, null);
    try {
      await deleteAnalysis(item.id);
      announce("Report deleted.");
      void load();
    } catch (err) {
      showInlineError(deleteError, err instanceof ApiError ? err.message : "Could not delete the report.");
    }
  };

  const load = async () => {
    body.setAttribute("aria-busy", "true");
    clear(body);
    body.append(loadingState("Loading history…"));
    summary.textContent = "";
    const offset = (route.page - 1) * PAGE_SIZE;
    try {
      const { items, total } = await listAnalyses({ limit: PAGE_SIZE, offset, q: route.q || undefined, verdict: route.verdict ?? undefined });
      if (disposed) return;
      clear(body);
      body.setAttribute("aria-busy", "false");
      const filtered = Boolean(route.q || route.verdict);
      if (items.length === 0 && total > 0 && route.page > 1) {
        // Page fell off the end (e.g. after deletions): go to the last page.
        go(Math.max(1, Math.ceil(total / PAGE_SIZE)));
        return;
      }
      if (items.length === 0) {
        body.append(
          filtered
            ? emptyState("No reports match these filters.", undefined, h("a", { href: "#/history" }, "Clear filters"))
            : emptyState("No analyses yet.", "Run your first analysis to start building a history.", h("a", { href: "#/", class: "btn btn-primary" }, "Analyze a link"))
        );
        return;
      }
      const first = offset + 1;
      const last = offset + items.length;
      summary.textContent = `Showing ${formatNumber(first)}–${formatNumber(last)} of ${formatNumber(total)}`;
      body.append(h("ul", { class: "rows" }, items.map(item => summaryRow(item, onDelete))));
      const nav = pager(total);
      if (nav) body.append(nav);
    } catch (err) {
      if (disposed) return;
      clear(body);
      body.setAttribute("aria-busy", "false");
      body.append(errorState(err instanceof ApiError ? err.message : "Could not load history.", () => void load()));
    }
  };

  const pager = (total: number): HTMLElement | null => {
    const pages = Math.ceil(total / PAGE_SIZE);
    if (pages <= 1) return null;
    const prev = h("button", { type: "button", class: "btn btn-secondary", disabled: route.page <= 1, onclick: () => go(route.page - 1) }, "Previous");
    const next = h("button", { type: "button", class: "btn btn-secondary", disabled: route.page >= pages, onclick: () => go(route.page + 1) }, "Next");
    return h("nav", { class: "pager", "aria-label": "Pagination" }, prev, h("span", { class: "muted small" }, `Page ${route.page} of ${pages}`), next);
  };

  root.append(
    h(
      "div",
      { class: "page page-history" },
      h("h1", { class: "page-title" }, "History"),
      h(
        "section",
        { class: "panel", "aria-label": "Analyses" },
        h("div", { class: "panel-body" }, filters, summary, deleteError, body)
      )
    )
  );
  void load();

  return () => {
    disposed = true;
  };
}
