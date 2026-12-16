import { quickScan, type Signal } from "@threatlens/core";
import type { PageScan, ScannedItem } from "../types.js";

/** A message-like block an adapter found, before scanning. */
export interface RawBlock {
  element: Element;
  sender?: string | null;
  subject?: string | null;
  text: string;
  links: string[];
}

export interface SiteAdapter {
  id: string;
  name: string;
  matches(url: URL): boolean;
  /** Whether the content script should watch this site for new messages. */
  observe: boolean;
  extract(doc: Document): RawBlock[];
}

export const LIMITS = {
  /** Blocks an adapter may hand to the scanner. */
  maxBlocks: 150,
  /** Items returned to the side panel. */
  maxItems: 25,
  /** Characters of a block that are scanned. */
  maxScanText: 4000,
  maxExcerpt: 1200,
  maxPreview: 280,
  maxLinksPerBlock: 15,
  maxSignalsPerItem: 5
} as const;

export const ID_ATTR = "data-threatlens-id";
export const HIGHLIGHT_ATTR = "data-threatlens-highlight";

export function normalizeText(value: string | null | undefined): string {
  return (value ?? "").replace(/\s+/g, " ").trim();
}

/** Visible text of an element; falls back to textContent where innerText is unavailable (jsdom). */
export function visibleText(el: Element | null | undefined): string {
  if (!el) return "";
  const html = el as HTMLElement;
  const raw = typeof html.innerText === "string" ? html.innerText : el.textContent;
  return normalizeText(raw).slice(0, LIMITS.maxScanText);
}

export function isVisible(el: Element): boolean {
  if (el.closest("[hidden], [aria-hidden='true']")) return false;
  const html = el as HTMLElement & { checkVisibility?: (opts?: object) => boolean };
  if (typeof html.checkVisibility === "function") {
    return html.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true });
  }
  const view = el.ownerDocument.defaultView;
  if (!view) return true;
  for (let node: Element | null = el; node; node = node.parentElement) {
    const style = view.getComputedStyle(node);
    if (style.display === "none" || style.visibility === "hidden") return false;
  }
  return true;
}

/** Unwraps redirector links that mail clients put in front of the real destination. */
export function unwrapLink(href: string): string {
  try {
    const url = new URL(href);
    const host = url.hostname.toLowerCase();
    if ((host === "www.google.com" || host === "google.com") && url.pathname === "/url") {
      const target = url.searchParams.get("q") ?? url.searchParams.get("url");
      if (target && /^https?:\/\//i.test(target)) return target;
    }
    return href;
  } catch {
    return href;
  }
}

export function collectLinks(root: Element, exclude?: (a: HTMLAnchorElement) => boolean): string[] {
  const links = new Set<string>();
  for (const a of root.querySelectorAll<HTMLAnchorElement>("a[href]")) {
    if (exclude?.(a)) continue;
    // The address as written, when it is absolute: a.href would already have turned a
    // disguised IP address (http://3627734734/) into a plain one.
    const written = a.getAttribute("href")?.trim() ?? "";
    const href = /^https?:\/\//i.test(written) ? written : a.href;
    if (!/^https?:\/\//i.test(href)) continue;
    links.add(unwrapLink(href));
    if (links.size >= LIMITS.maxLinksPerBlock) break;
  }
  return [...links];
}

export function truncate(value: string, max: number): string {
  return value.length <= max ? value : `${value.slice(0, max - 1).trimEnd()}…`;
}

/**
 * The smallest useful excerpt to send for a full analysis: the whole text when
 * short, otherwise the opening plus the snippets that triggered signals.
 */
export function buildExcerpt(text: string, signals: Signal[], max: number = LIMITS.maxExcerpt): string {
  if (text.length <= max) return text;
  const evidence = [...new Set(signals.flatMap(s => s.evidence))].filter(Boolean);
  if (!evidence.length) return truncate(text, max);
  const head = truncate(text, Math.floor(max / 2));
  let out = head;
  for (const snippet of evidence) {
    const next = `${out} … ${snippet}`;
    if (next.length > max) break;
    out = next;
  }
  return out;
}

const VERDICT_RANK = { dangerous: 3, suspicious: 2, inconclusive: 1, low_risk: 0 } as const;

let idCounter = 0;
function elementId(el: Element): string {
  let id = el.getAttribute(ID_ATTR);
  if (!id) {
    id = `tl-${Date.now().toString(36)}-${(idCounter++).toString(36)}`;
    el.setAttribute(ID_ATTR, id);
  }
  return id;
}

/** Runs the on-device scan over an adapter's blocks and builds the side-panel payload. */
export function scanBlocks(adapter: SiteAdapter, doc: Document, blocks: RawBlock[]): PageScan {
  const scanned: ScannedItem[] = [];
  let lowRiskWithoutLinks = 0;
  const capped = blocks.slice(0, LIMITS.maxBlocks);

  for (const block of capped) {
    const text = block.text.slice(0, LIMITS.maxScanText);
    const header = [block.subject, text].filter(Boolean).join("\n");
    const result = quickScan(header, block.links);
    // Plain text with nothing notable isn't worth listing.
    if (result.verdict === "low_risk" && result.urls.length === 0) {
      lowRiskWithoutLinks++;
      continue;
    }
    scanned.push({
      id: elementId(block.element),
      adapter: adapter.id,
      sender: block.sender ? truncate(block.sender, 120) : null,
      subject: block.subject ? truncate(block.subject, 160) : null,
      preview: truncate(text, LIMITS.maxPreview),
      excerpt: buildExcerpt(header, result.signals),
      linkCount: result.urls.length,
      verdict: result.verdict,
      score: result.score,
      signals: result.signals
        .filter(s => s.severity !== "info")
        .slice(0, LIMITS.maxSignalsPerItem)
        .map(s => ({ id: s.id, severity: s.severity, title: s.title })),
      primaryUrl: result.primaryUrl
    });
  }

  scanned.sort((a, b) => VERDICT_RANK[b.verdict] - VERDICT_RANK[a.verdict] || b.score - a.score);
  const items = scanned.slice(0, LIMITS.maxItems);
  const notListed = lowRiskWithoutLinks + scanned.slice(LIMITS.maxItems).length;

  const location = doc.location;
  return {
    adapterId: adapter.id,
    adapterName: adapter.name,
    pageUrl: location ? `${location.origin}${location.pathname}` : "",
    title: truncate(normalizeText(doc.title), 120),
    scannedAt: new Date().toISOString(),
    blocksScanned: capped.length,
    items,
    notListed
  };
}
