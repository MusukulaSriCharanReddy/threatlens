import type { ReportSummary } from "@threatlens/core";
import { VERDICT_LABEL } from "@threatlens/core";
import { badge } from "../components.js";
import { h } from "../dom.js";
import { defangText, formatDateTime, formatRelative, USER_LABEL_TEXT, VERDICT_TONE } from "../format.js";
import { reportHash } from "../router.js";

export function statusBadge(item: Pick<ReportSummary, "status" | "verdict">): HTMLElement {
  if (item.status === "queued") return badge("neutral", "Queued");
  if (item.status === "running") return badge("intel", "Running");
  if (item.status === "failed") return badge("danger", "Failed");
  if (!item.verdict) return badge("neutral", "No verdict");
  return badge(VERDICT_TONE[item.verdict], VERDICT_LABEL[item.verdict]);
}

/** One history row. The target is shown defanged inside an in-app link to the report. */
export function summaryRow(item: ReportSummary, onDelete?: (item: ReportSummary) => void): HTMLLIElement {
  const signals = item.signalCount === 1 ? "1 signal" : `${item.signalCount} signals`;
  return h(
    "li",
    { class: "row" },
    h(
      "a",
      { class: "row-main", href: reportHash(item.id) },
      h("span", { class: "row-target", translate: "no" }, defangText(item.target) || "(empty input)"),
      h(
        "span",
        { class: "row-meta" },
        h("time", { datetime: item.createdAt, title: formatDateTime(item.createdAt) }, formatRelative(item.createdAt)),
        h("span", { "aria-hidden": "true" }, "·"),
        h("span", null, signals),
        h("span", { "aria-hidden": "true" }, "·"),
        h("span", null, `via ${item.source}`)
      )
    ),
    h(
      "div",
      { class: "row-side" },
      statusBadge(item),
      item.score !== null && item.status === "completed" ? h("span", { class: "row-score", title: "Risk score out of 100" }, `${item.score}/100`) : null,
      item.label ? badge("neutral", USER_LABEL_TEXT[item.label], "badge-label") : null,
      onDelete
        ? h(
            "button",
            {
              type: "button",
              class: "btn-icon btn-icon-danger",
              "aria-label": `Delete analysis of ${defangText(item.target).slice(0, 80)}`,
              onclick: () => onDelete(item)
            },
            "Delete"
          )
        : null
    )
  );
}
