import type { ReportSummary } from "@threatlens/core";
import { VERDICT_LABEL } from "@threatlens/core";
import { marker } from "../components.js";
import { h } from "../dom.js";
import { defangText, formatDateTime, formatRelative, looksLikeUrl, USER_LABEL_TEXT, VERDICT_TONE } from "../format.js";
import { reportHash } from "../router.js";

export function statusMarker(item: Pick<ReportSummary, "status" | "verdict">): HTMLElement {
  if (item.status === "queued") return marker("neutral", "Queued");
  if (item.status === "running") return marker("brand", "Checking");
  if (item.status === "failed") return marker("danger", "Failed");
  if (!item.verdict) return marker("neutral", "No verdict");
  return marker(VERDICT_TONE[item.verdict], VERDICT_LABEL[item.verdict]);
}

/** One list row. The target is shown defanged inside an in-app link to the report. */
export function summaryRow(item: ReportSummary, onDelete?: (item: ReportSummary, button: HTMLButtonElement) => void): HTMLLIElement {
  const isUrl = looksLikeUrl(item.target);
  const target = defangText(item.target) || "(empty input)";
  const del = onDelete
    ? h("button", { type: "button", class: "btn-text btn-text-danger", "aria-label": `Delete check of ${target.slice(0, 80)}` }, "Delete")
    : null;
  if (del && onDelete) del.addEventListener("click", () => onDelete(item, del));
  return h(
    "li",
    { class: "row" },
    h("span", { class: "row-verdict" }, statusMarker(item)),
    h(
      "a",
      { class: "row-main", href: reportHash(item.id) },
      h("span", { class: `row-target${isUrl ? " is-url" : ""}`, translate: "no" }, target),
      item.label ? h("span", { class: "row-label" }, USER_LABEL_TEXT[item.label]) : null
    ),
    h("span", { class: "row-score num", title: "Risk score out of 100" }, item.score !== null && item.status === "completed" ? `${item.score}/100` : ""),
    h("time", { class: "row-time num", datetime: item.createdAt, title: formatDateTime(item.createdAt) }, formatRelative(item.createdAt)),
    del ? h("span", { class: "row-action" }, del) : null
  );
}
