import type { PageScan } from "../types.js";
import { HIGHLIGHT_ATTR, ID_ATTR, scanBlocks, type SiteAdapter } from "./common.js";
import { GENERIC_WEB_ADAPTER } from "./generic-web.js";
import { GMAIL_WEB_ADAPTER } from "./gmail-web.js";
import { WHATSAPP_WEB_ADAPTER } from "./whatsapp-web.js";

export const SITE_ADAPTERS: SiteAdapter[] = [GMAIL_WEB_ADAPTER, WHATSAPP_WEB_ADAPTER];

export function getAdapterForUrl(href: string): SiteAdapter | undefined {
  let url: URL;
  try {
    url = new URL(href);
  } catch {
    return undefined;
  }
  return SITE_ADAPTERS.find(a => a.matches(url)) ?? (GENERIC_WEB_ADAPTER.matches(url) ? GENERIC_WEB_ADAPTER : undefined);
}

/** Extracts and scans the visible message-like blocks of a document. Entirely on-device. */
export function scanDocument(doc: Document, href: string = doc.location?.href ?? ""): PageScan | null {
  const adapter = getAdapterForUrl(href);
  if (!adapter) return null;
  return scanBlocks(adapter, doc, adapter.extract(doc));
}

/* ------------------------------------------------------------------ */
/* Highlighting                                                        */
/* ------------------------------------------------------------------ */

const HIGHLIGHT_STYLE: Record<string, string> = {
  outline: "3px solid #ef4444",
  "outline-offset": "2px",
  "box-shadow": "0 0 0 6px rgba(239, 68, 68, 0.25)"
};

/**
 * Inline styles (set through CSSOM, so page CSP doesn't block them) with the
 * previous values saved on the element so they can be restored exactly.
 */
export function highlightItem(doc: Document, id: string): boolean {
  clearHighlights(doc);
  const el = [...doc.querySelectorAll<HTMLElement>(`[${ID_ATTR}]`)].find(node => node.getAttribute(ID_ATTR) === id);
  if (!el) return false;
  const previous: Record<string, [string, string]> = {};
  for (const [prop, value] of Object.entries(HIGHLIGHT_STYLE)) {
    previous[prop] = [el.style.getPropertyValue(prop), el.style.getPropertyPriority(prop)];
    el.style.setProperty(prop, value, "important");
  }
  el.setAttribute(HIGHLIGHT_ATTR, JSON.stringify(previous));
  if (typeof el.scrollIntoView === "function") el.scrollIntoView({ behavior: "smooth", block: "center" });
  return true;
}

export function clearHighlights(doc: Document): number {
  const nodes = [...doc.querySelectorAll<HTMLElement>(`[${HIGHLIGHT_ATTR}]`)];
  for (const el of nodes) {
    let previous: Record<string, [string, string]> = {};
    try {
      previous = JSON.parse(el.getAttribute(HIGHLIGHT_ATTR) ?? "{}");
    } catch {
      // fall through and just remove our properties
    }
    for (const prop of Object.keys(HIGHLIGHT_STYLE)) {
      const [value, priority] = previous[prop] ?? ["", ""];
      if (value) el.style.setProperty(prop, value, priority);
      else el.style.removeProperty(prop);
    }
    if (!el.getAttribute("style")?.trim()) el.removeAttribute("style");
    el.removeAttribute(HIGHLIGHT_ATTR);
  }
  return nodes.length;
}

/** Removes every attribute ThreatLens added to the page. */
export function cleanupPage(doc: Document): void {
  clearHighlights(doc);
  for (const el of doc.querySelectorAll(`[${ID_ATTR}]`)) el.removeAttribute(ID_ATTR);
}

export { GENERIC_WEB_ADAPTER, GMAIL_WEB_ADAPTER, WHATSAPP_WEB_ADAPTER };
export { LIMITS, ID_ATTR, HIGHLIGHT_ATTR } from "./common.js";
export type { SiteAdapter, RawBlock } from "./common.js";
