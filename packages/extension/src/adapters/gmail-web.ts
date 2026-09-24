import { collectLinks, isVisible, normalizeText, visibleText, type RawBlock, type SiteAdapter } from "./common.js";

/** "Name <email>", or whichever of the two is present. */
function senderOf(root: Element): string | null {
  const senderEl = root.querySelector<HTMLElement>(".gD[email], span[email]");
  if (!senderEl) return null;
  const name = normalizeText(senderEl.getAttribute("name") ?? senderEl.textContent);
  const email = senderEl.getAttribute("email") ?? "";
  if (email && name && name !== email) return `${name} <${email}>`;
  return email || name || null;
}

/** Opened messages in the reading pane, outermost container first. */
function openedMessages(doc: Document): Element[] {
  const roots = new Set<Element>();
  for (const container of doc.querySelectorAll("div[data-message-id], div.adn.ads")) {
    // `div.adn` sits inside `[data-message-id]`; keep the outermost.
    roots.add(container.closest("div[data-message-id]") ?? container);
  }
  return [...roots].filter(isVisible);
}

function readingPaneBlocks(doc: Document): RawBlock[] {
  const subject = normalizeText(doc.querySelector("h2.hP")?.textContent) || null;
  const blocks: RawBlock[] = [];
  for (const root of openedMessages(doc)) {
    const body = root.querySelector(".a3s, .ii.gt");
    const text = visibleText(body);
    if (!body || !text) continue;
    // The thread subject is scanned with the first message only, so a
    // suspicious subject doesn't flag every reply in the thread.
    blocks.push({ element: root, sender: senderOf(root), subject: blocks.length ? null : subject, text, links: collectLinks(body) });
  }
  return blocks;
}

function inboxRowBlock(row: HTMLElement): RawBlock | null {
  const senderEl = row.querySelector<HTMLElement>("[email]");
  const subject = normalizeText(row.querySelector(".bog")?.textContent) || null;
  const snippet = normalizeText(row.querySelector(".y2")?.textContent).replace(/^[-–]\s*/, "");
  if (!subject && !snippet) return null;
  const sender = senderEl?.getAttribute("email") ?? (normalizeText(senderEl?.textContent) || null);
  return { element: row, sender, subject, text: snippet, links: [] };
}

/** Inbox list view (no message open): sender, subject and snippet per row. */
function inboxBlocks(doc: Document): RawBlock[] {
  return [...doc.querySelectorAll<HTMLElement>("tr.zA")]
    .filter(isVisible)
    .map(inboxRowBlock)
    .filter((b): b is RawBlock => b !== null);
}

/**
 * Gmail web (mail.google.com). Reads opened messages in the reading pane and,
 * when no message is open, the visible inbox rows (sender, subject, snippet).
 * Gmail's markup is obfuscated and changes; selectors are best-effort.
 */
export const GMAIL_WEB_ADAPTER: SiteAdapter = {
  id: "gmail-web",
  name: "Gmail",
  observe: true,

  matches(url) {
    return url.protocol === "https:" && url.hostname === "mail.google.com";
  },

  extract(doc) {
    const opened = readingPaneBlocks(doc);
    return opened.length ? opened : inboxBlocks(doc);
  }
};
