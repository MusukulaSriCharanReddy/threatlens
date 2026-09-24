import type { Verdict } from "@threatlens/core";
import { defang, plural, verdictLabel } from "../format.js";
import type { Investigation, ItemSignal, PageScan, ScannedItem } from "../types.js";
import { h, icon, type Child, type IconName } from "./dom.js";

export interface RenderContext {
  highlightedId: string | null;
  investigations: Investigation[];
  onHighlight(item: ScannedItem): void;
  onInvestigate(key: string, item: ScannedItem, button: HTMLButtonElement): void;
  onOpenReport(inv: Investigation): void;
  onOpenSettings(): void;
  onDismiss(inv: Investigation): void;
}

const VERDICT_TONE: Record<Verdict, "danger" | "warn" | "neutral" | "safe"> = {
  dangerous: "danger",
  suspicious: "warn",
  inconclusive: "neutral",
  low_risk: "safe"
};

export function isActive(inv: Investigation): boolean {
  return inv.status === "submitting" || inv.status === "queued" || inv.status === "running";
}

export function itemKey(scan: PageScan, item: ScannedItem): string {
  return `item:${scan.pageUrl}#${item.id}`;
}

function hostOf(pageUrl: string): string {
  try {
    return new URL(pageUrl).hostname;
  } catch {
    return "this page";
  }
}

export function verdictMarker(verdict: Verdict, label = verdictLabel(verdict)): HTMLElement {
  return h("span", { class: `verdict tone-${VERDICT_TONE[verdict]}` }, h("span", { class: "verdict-dot", aria: { hidden: "true" } }), label);
}

function signalList(signals: ItemSignal[], className = "signals"): HTMLElement | null {
  if (!signals.length) return null;
  return h("ul", { class: className }, ...signals.map(s => h("li", { text: s.title })));
}

function linkLine(url: string, extra = 0): HTMLElement {
  const text = defang(url, 400);
  return h(
    "p",
    { class: "link", title: `${text} (defanged so it can't be clicked)` },
    h("span", { class: "link-text", text }),
    extra > 0 ? h("span", { class: "link-more", text: `+${extra}` }) : null
  );
}

export function emptyState(iconName: IconName, title: string, body: string): HTMLElement {
  return h("div", { class: "empty" }, h("span", { class: "empty-icon" }, icon(iconName, 20)), h("p", { class: "empty-title", text: title }), h("p", { class: "empty-body", text: body }));
}

/** One-line page summary: "3 items checked on mail.google.com · 1 needs attention". */
export function scanSummary(scan: PageScan): string {
  const flagged = scan.items.filter(i => i.verdict !== "low_risk").length;
  const attention = flagged ? `${flagged} ${flagged === 1 ? "needs" : "need"} attention` : "nothing needs attention";
  return `${plural(scan.blocksScanned, "item")} checked on ${hostOf(scan.pageUrl)} · ${attention}`;
}

/* ------------------------------------------------------------------ */
/* Investigation result                                                */
/* ------------------------------------------------------------------ */

const STATUS_TEXT: Record<Investigation["status"], string> = {
  submitting: "Sending to your server…",
  queued: "Queued on your server…",
  running: "Analyzing on your server…",
  completed: "Full analysis",
  failed: "Analysis failed",
  error: "Couldn't complete the analysis"
};

function investigationHead(inv: Investigation): HTMLElement {
  if (isActive(inv)) return h("p", { class: "inv-status" }, icon("refresh-cw", 14, "icon spin"), STATUS_TEXT[inv.status]);
  if (!inv.verdict) return h("p", { class: "inv-status", text: STATUS_TEXT[inv.status] });
  const score = inv.score !== null ? h("span", { class: "inv-score", text: `${inv.score} / 100` }) : null;
  return h("div", { class: "inv-head" }, verdictMarker(inv.verdict), score);
}

function investigationActions(inv: Investigation, ctx: RenderContext): HTMLElement | null {
  const actions = h("div", { class: "actions" });
  if (inv.analysisId) {
    actions.append(h("button", { class: "btn btn-secondary btn-sm", type: "button", onClick: () => ctx.onOpenReport(inv) }, "Open full report", icon("external-link", 14)));
  }
  const kind = inv.error?.kind;
  if (kind === "auth" || kind === "unreachable") {
    actions.append(h("button", { class: "btn btn-secondary btn-sm", type: "button", text: "Open settings", onClick: () => ctx.onOpenSettings() }));
  }
  return actions.childElementCount ? actions : null;
}

export function investigationBody(inv: Investigation, ctx: RenderContext): HTMLElement {
  return h(
    "div",
    { class: "inv" },
    investigationHead(inv),
    inv.summary ? h("p", { class: "inv-summary", text: inv.summary }) : null,
    signalList(inv.signals),
    inv.error ? h("p", { class: "notice tone-danger", text: inv.error.message }) : null,
    investigationActions(inv, ctx)
  );
}

export function linkCheckCard(inv: Investigation, ctx: RenderContext): HTMLElement {
  return h(
    "section",
    { class: "inv-card", aria: { label: "Link check" } },
    h(
      "div",
      { class: "inv-card-head" },
      h("h2", { class: "inv-card-title", text: "Link check" }),
      h("button", { class: "btn-text", type: "button", text: "Dismiss", onClick: () => ctx.onDismiss(inv) })
    ),
    inv.target ? linkLine(inv.target) : null,
    investigationBody(inv, ctx)
  );
}

/* ------------------------------------------------------------------ */
/* Scan results                                                        */
/* ------------------------------------------------------------------ */

function investigateButton(key: string, item: ScannedItem, ctx: RenderContext, running: boolean): HTMLButtonElement {
  const button = h("button", {
    class: `btn ${item.verdict === "low_risk" ? "btn-secondary" : "btn-primary"} btn-sm`,
    type: "button",
    text: running ? "Investigating…" : "Investigate",
    title: "Send this link and a short excerpt to your ThreatLens server",
    onClick: e => ctx.onInvestigate(key, item, e.currentTarget as HTMLButtonElement)
  });
  button.disabled = running;
  return button;
}

function highlightButton(item: ScannedItem, ctx: RenderContext): HTMLButtonElement {
  const highlighted = ctx.highlightedId === item.id;
  return h("button", {
    class: "btn btn-ghost btn-sm",
    type: "button",
    text: highlighted ? "Hide on page" : "Show on page",
    aria: { pressed: String(highlighted) },
    onClick: () => ctx.onHighlight(item)
  });
}

/** Title, subject and preview lines. Without a sender or subject the preview becomes the title. */
function itemText(item: ScannedItem): Child[] {
  const title = item.sender ?? item.subject;
  const previewClass = title ? "item-preview" : "item-title item-excerpt";
  return [
    title ? h("p", { class: "item-title", text: title, title }) : null,
    item.sender && item.subject ? h("p", { class: "item-sub", text: item.subject }) : null,
    item.preview ? h("p", { class: previewClass, text: item.preview }) : null
  ];
}

function itemRow(scan: PageScan, item: ScannedItem, ctx: RenderContext, slots: Map<string, HTMLElement>): HTMLElement {
  const key = itemKey(scan, item);
  const inv = ctx.investigations.find(i => i.key === key);
  const slot = h("div", { class: "inv-slot" });
  refreshSlot(slot, inv, ctx);
  slots.set(key, slot);

  return h(
    "li",
    { class: "item" },
    h("div", { class: "item-meta" }, verdictMarker(item.verdict), h("span", { class: "item-score", text: `${item.score} / 100` })),
    ...itemText(item),
    item.primaryUrl ? linkLine(item.primaryUrl, item.linkCount - 1) : null,
    signalList(item.signals.slice(0, 2)),
    h("div", { class: "actions" }, investigateButton(key, item, ctx, inv ? isActive(inv) : false), highlightButton(item, ctx)),
    slot
  );
}

/**
 * Renders the results list. Returns the investigation slots so progress
 * updates can be patched in without rebuilding the list.
 */
export function scanResults(scan: PageScan, ctx: RenderContext, openFine = false): { nodes: Node[]; slots: Map<string, HTMLElement> } {
  const slots = new Map<string, HTMLElement>();
  if (!scan.items.length) {
    return {
      nodes: [emptyState("check-circle", "No links or warning signs found", "ThreatLens checked the visible text on this page. Rescan after new messages load.")],
      slots
    };
  }

  const attention = scan.items.filter(i => i.verdict !== "low_risk");
  const fine = scan.items.filter(i => i.verdict === "low_risk");
  const nodes: Node[] = [];

  if (attention.length) {
    nodes.push(h("ul", { class: "items", aria: { label: "Items that need attention" } }, ...attention.map(i => itemRow(scan, i, ctx, slots))));
  } else {
    nodes.push(emptyState("check-circle", "Nothing needs attention", "The links on this page didn't show any warning signs."));
  }

  if (fine.length) {
    const details = h(
      "details",
      { class: "fine" },
      h("summary", {}, icon("chevron-down", 16, "icon chevron"), `${plural(fine.length, "item")} ${fine.length === 1 ? "looks" : "look"} fine`),
      h("ul", { class: "items" }, ...fine.map(i => itemRow(scan, i, ctx, slots)))
    );
    details.open = openFine;
    nodes.push(details);
  }

  if (scan.notListed) {
    nodes.push(h("p", { class: "footnote", text: `${plural(scan.notListed, "other block")} had no links or warning signs and ${scan.notListed === 1 ? "isn't" : "aren't"} listed.` }));
  }
  return { nodes, slots };
}

export function refreshSlot(slot: HTMLElement, inv: Investigation | undefined, ctx: RenderContext): void {
  slot.replaceChildren(...(inv ? [h("div", { class: "inv-card" }, investigationBody(inv, ctx))] : []));
}
