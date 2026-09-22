import type { ReportSummary, Verdict } from "@threatlens/core";
import { VERDICT_LABEL } from "@threatlens/core";
import { ApiError, deleteAnalysis, listAnalyses } from "../api.js";
import { announce, confirmDialog, emptyState, errorState, inlineError, loadingState, setBusy, showInlineError } from "../components.js";
import { clear, h } from "../dom.js";
import { defangText, formatNumber } from "../format.js";
import { historyHash } from "../router.js";
import type { Cleanup } from "../state.js";
import { summaryRow } from "./summary-list.js";

const PAGE_SIZE = 25;
const SEARCH_DEBOUNCE_MS = 300;
const VERDICTS: Verdict[] = ["dangerous", "suspicious", "low_risk", "inconclusive"];

export function renderHistory(root: HTMLElement, route: { q: string; verdict: Verdict | null; page: number }): Cleanup {
  let disposed = false;
  let requestId = 0;
  const state = { q: route.q, verdict: route.verdict, page: route.page };

  const search = h("input", {
    id: "history-q",
    type: "search",
    class: "input",
    placeholder: "Search by domain, link or message text",
    autocomplete: "off",
    spellcheck: "false"
  });
  search.value = state.q;
  const verdictSelect = h(
    "select",
    { id: "history-verdict", class: "input select" },
    h("option", { value: "" }, "All verdicts"),
    VERDICTS.map(v => h("option", { value: v }, VERDICT_LABEL[v]))
  );
  verdictSelect.value = state.verdict ?? "";

  /** Filters live in the hash (replaceState, so no re-render and focus stays put). */
  const apply = (page: number) => {
    state.q = search.value.trim();
    state.verdict = (verdictSelect.value || null) as Verdict | null;
    state.page = page;
    history.replaceState(null, "", historyHash(state.q, state.verdict, state.page));
    void load();
  };

  let debounce: ReturnType<typeof setTimeout> | undefined;
  search.addEventListener("input", () => {
    clearTimeout(debounce);
    debounce = setTimeout(() => apply(1), SEARCH_DEBOUNCE_MS);
  });
  verdictSelect.addEventListener("change", () => apply(1));

  const filters = h(
    "form",
    { class: "filters", role: "search" },
    h("label", { class: "sr-only", for: "history-q" }, "Search"),
    search,
    h("label", { class: "sr-only", for: "history-verdict" }, "Verdict"),
    verdictSelect
  );
  filters.addEventListener("submit", e => {
    e.preventDefault();
    clearTimeout(debounce);
    apply(1);
  });

  const deleteError = inlineError();
  const body = h("div", { class: "history-body" });
  const count = h("p", { class: "muted num", role: "status" });

  const onDelete = async (item: ReportSummary, btn: HTMLButtonElement) => {
    const ok = await confirmDialog({
      title: "Delete this report?",
      body: `The check of ${defangText(item.target).slice(0, 120)} will be removed from this server for good.`,
      confirm: "Delete report",
      danger: true
    });
    if (!ok) return;
    showInlineError(deleteError, null);
    const restore = setBusy(btn, "Deleting");
    try {
      await deleteAnalysis(item.id);
      announce("Report deleted.");
      void load();
    } catch (err) {
      restore();
      showInlineError(deleteError, err instanceof ApiError ? err.message : "Couldn't delete the report. Try again.");
    }
  };

  const load = async () => {
    const mine = ++requestId;
    body.setAttribute("aria-busy", "true");
    clear(body);
    body.append(loadingState("Loading history…"));
    const offset = (state.page - 1) * PAGE_SIZE;
    try {
      const { items, total } = await listAnalyses({ limit: PAGE_SIZE, offset, q: state.q || undefined, verdict: state.verdict ?? undefined });
      if (disposed || mine !== requestId) return;
      clear(body);
      body.setAttribute("aria-busy", "false");
      if (items.length === 0 && total > 0 && state.page > 1) {
        // Page fell off the end (e.g. after deletions): go to the last page.
        apply(Math.max(1, Math.ceil(total / PAGE_SIZE)));
        return;
      }
      const filtered = Boolean(state.q || state.verdict);
      count.textContent = total ? `${formatNumber(total)} ${total === 1 ? "check" : "checks"}${filtered ? " match" : ""}` : "";
      if (items.length === 0) {
        body.append(
          filtered
            ? emptyState("No checks match.", "Try a shorter search or a different verdict.")
            : emptyState("No checks yet.", "Your checks will be listed here.", h("a", { href: "#/", class: "btn btn-primary" }, "Check a link"))
        );
        return;
      }
      body.append(h("ul", { class: "rows" }, items.map(item => summaryRow(item, onDelete))));
      const nav = pager(total);
      if (nav) body.append(nav);
    } catch (err) {
      if (disposed || mine !== requestId) return;
      clear(body);
      body.setAttribute("aria-busy", "false");
      body.append(errorState(err instanceof ApiError ? err.message : "Couldn't load history. Check the server is running.", () => void load()));
    }
  };

  const pager = (total: number): HTMLElement | null => {
    const pages = Math.ceil(total / PAGE_SIZE);
    if (pages <= 1) return null;
    const prev = h("button", { type: "button", class: "btn", disabled: state.page <= 1, onclick: () => apply(state.page - 1) }, "Previous");
    const next = h("button", { type: "button", class: "btn", disabled: state.page >= pages, onclick: () => apply(state.page + 1) }, "Next");
    return h("nav", { class: "pager", "aria-label": "Pages" }, prev, h("span", { class: "muted num" }, `Page ${state.page} of ${pages}`), next);
  };

  root.append(
    h(
      "div",
      { class: "page page-history" },
      h("div", { class: "block-head" }, h("h1", { class: "page-title" }, "History"), count),
      filters,
      deleteError,
      body
    )
  );
  void load();

  return () => {
    disposed = true;
    clearTimeout(debounce);
  };
}
