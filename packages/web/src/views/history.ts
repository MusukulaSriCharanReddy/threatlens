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

interface HistoryState {
  q: string;
  verdict: Verdict | null;
  page: number;
}

export function renderHistory(root: HTMLElement, route: HistoryState): Cleanup {
  let disposed = false;
  let requestId = 0;
  const state: HistoryState = { q: route.q, verdict: route.verdict, page: route.page };
  const deleteError = inlineError();
  const body = h("div", { class: "history-body" });
  const count = h("p", { class: "muted num", role: "status" });

  /** Filters live in the hash (replaceState, so no re-render and focus stays put). */
  const apply = (page: number) => {
    Object.assign(state, controls.read(), { page });
    history.replaceState(null, "", historyHash(state.q, state.verdict, state.page));
    void load();
  };
  const controls = filterControls(state, apply);

  const onDelete = (item: ReportSummary, btn: HTMLButtonElement) => void deleteRow({ item, btn, error: deleteError, reload: () => void load() });

  const load = async () => {
    const mine = ++requestId;
    const current = () => !disposed && mine === requestId;
    setBody(body, loadingState("Loading history…"), true);
    try {
      const { items, total } = await listAnalyses(listQuery(state));
      if (!current()) return;
      if (pastLastPage(items.length, total, state.page)) {
        // Page fell off the end (e.g. after deletions): go to the last page.
        apply(Math.max(1, Math.ceil(total / PAGE_SIZE)));
        return;
      }
      const filtered = Boolean(state.q || state.verdict);
      count.textContent = countText(total, filtered);
      setBody(body, results({ items, total, filtered, page: state.page, onDelete, go: apply }), false);
    } catch (err) {
      if (!current()) return;
      setBody(body, errorState(err instanceof ApiError ? err.message : "Couldn't load history. Check the server is running.", () => void load()), false);
    }
  };

  root.append(
    h("div", { class: "page page-history" }, h("div", { class: "block-head" }, h("h1", { class: "page-title" }, "History"), count), controls.form, deleteError, body)
  );
  void load();

  return () => {
    disposed = true;
    controls.dispose();
  };
}

function listQuery(state: HistoryState) {
  return { limit: PAGE_SIZE, offset: (state.page - 1) * PAGE_SIZE, q: state.q || undefined, verdict: state.verdict ?? undefined };
}

function pastLastPage(count: number, total: number, page: number): boolean {
  return count === 0 && total > 0 && page > 1;
}

function setBody(body: HTMLElement, content: Node, busy: boolean): void {
  clear(body);
  body.setAttribute("aria-busy", String(busy));
  body.append(content);
}

function countText(total: number, filtered: boolean): string {
  if (!total) return "";
  return `${formatNumber(total)} ${total === 1 ? "check" : "checks"}${filtered ? " match" : ""}`;
}

/* ------------------------------------------------------------------ */
/* Filters                                                            */
/* ------------------------------------------------------------------ */

interface FilterControls {
  form: HTMLFormElement;
  read: () => { q: string; verdict: Verdict | null };
  dispose: () => void;
}

function filterControls(initial: HistoryState, apply: (page: number) => void): FilterControls {
  const search = h("input", {
    id: "history-q",
    type: "search",
    class: "input",
    placeholder: "Search by domain, link or message text",
    autocomplete: "off",
    spellcheck: "false"
  });
  search.value = initial.q;
  const verdictSelect = h(
    "select",
    { id: "history-verdict", class: "input select" },
    h("option", { value: "" }, "All verdicts"),
    VERDICTS.map(v => h("option", { value: v }, VERDICT_LABEL[v]))
  );
  verdictSelect.value = initial.verdict ?? "";

  let debounce: ReturnType<typeof setTimeout> | undefined;
  search.addEventListener("input", () => {
    clearTimeout(debounce);
    debounce = setTimeout(() => apply(1), SEARCH_DEBOUNCE_MS);
  });
  verdictSelect.addEventListener("change", () => apply(1));

  const form = h(
    "form",
    { class: "filters", role: "search" },
    h("label", { class: "sr-only", for: "history-q" }, "Search"),
    search,
    h("label", { class: "sr-only", for: "history-verdict" }, "Verdict"),
    verdictSelect
  );
  form.addEventListener("submit", e => {
    e.preventDefault();
    clearTimeout(debounce);
    apply(1);
  });
  return {
    form,
    read: () => ({ q: search.value.trim(), verdict: (verdictSelect.value || null) as Verdict | null }),
    dispose: () => clearTimeout(debounce)
  };
}

/* ------------------------------------------------------------------ */
/* Results                                                            */
/* ------------------------------------------------------------------ */

interface ResultsOptions {
  items: ReportSummary[];
  total: number;
  filtered: boolean;
  page: number;
  onDelete: (item: ReportSummary, btn: HTMLButtonElement) => void;
  go: (page: number) => void;
}

function results(opts: ResultsOptions): Node {
  if (opts.items.length === 0) return emptyHistory(opts.filtered);
  const frag = document.createDocumentFragment();
  frag.append(h("ul", { class: "rows" }, opts.items.map(item => summaryRow(item, opts.onDelete))));
  const nav = pager(opts.total, opts.page, opts.go);
  if (nav) frag.append(nav);
  return frag;
}

function emptyHistory(filtered: boolean): HTMLElement {
  if (filtered) return emptyState("No checks match.", "Try a shorter search or a different verdict.");
  return emptyState("No checks yet.", "Your checks will be listed here.", h("a", { href: "#/", class: "btn btn-primary" }, "Check a link"));
}

function pager(total: number, page: number, go: (page: number) => void): HTMLElement | null {
  const pages = Math.ceil(total / PAGE_SIZE);
  if (pages <= 1) return null;
  const prev = h("button", { type: "button", class: "btn", disabled: page <= 1, onclick: () => go(page - 1) }, "Previous");
  const next = h("button", { type: "button", class: "btn", disabled: page >= pages, onclick: () => go(page + 1) }, "Next");
  return h("nav", { class: "pager", "aria-label": "Pages" }, prev, h("span", { class: "muted num" }, `Page ${page} of ${pages}`), next);
}

async function deleteRow(opts: { item: ReportSummary; btn: HTMLButtonElement; error: HTMLElement; reload: () => void }): Promise<void> {
  const ok = await confirmDialog({
    title: "Delete this report?",
    body: `The check of ${defangText(opts.item.target).slice(0, 120)} will be removed from this server for good.`,
    confirm: "Delete report",
    danger: true
  });
  if (!ok) return;
  showInlineError(opts.error, null);
  const restore = setBusy(opts.btn, "Deleting");
  try {
    await deleteAnalysis(opts.item.id);
    announce("Report deleted.");
    opts.reload();
  } catch (err) {
    restore();
    showInlineError(opts.error, err instanceof ApiError ? err.message : "Couldn't delete the report. Try again.");
  }
}
