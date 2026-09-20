import { collectLinks, isVisible, normalizeText, visibleText, type RawBlock, type SiteAdapter } from "./common.js";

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
    const blocks: RawBlock[] = [];
    const subject = normalizeText(doc.querySelector("h2.hP")?.textContent) || null;

    const messages = doc.querySelectorAll<HTMLElement>("div[data-message-id], div.adn.ads");
    const seen = new Set<Element>();
    for (const container of messages) {
      // `div.adn` sits inside `[data-message-id]`; keep the outermost.
      const root = container.closest("div[data-message-id]") ?? container;
      if (seen.has(root) || !isVisible(root)) continue;
      seen.add(root);

      const senderEl = root.querySelector<HTMLElement>(".gD[email], span[email]");
      const senderName = normalizeText(senderEl?.getAttribute("name") ?? senderEl?.textContent);
      const senderEmail = senderEl?.getAttribute("email") ?? "";
      const sender = senderEmail && senderName && senderName !== senderEmail ? `${senderName} <${senderEmail}>` : senderEmail || senderName || null;

      const body = root.querySelector(".a3s, .ii.gt");
      if (!body) continue;
      const text = visibleText(body);
      if (!text) continue;
      // The thread subject is scanned with the first message only, so a
      // suspicious subject doesn't flag every reply in the thread.
      blocks.push({ element: root, sender, subject: blocks.length ? null : subject, text, links: collectLinks(body) });
    }

    if (blocks.length) return blocks;

    // Inbox list view: no message open.
    for (const row of doc.querySelectorAll<HTMLElement>("tr.zA")) {
      if (!isVisible(row)) continue;
      const senderEl = row.querySelector<HTMLElement>("[email]");
      const rowSubject = normalizeText(row.querySelector(".bog")?.textContent) || null;
      const snippet = normalizeText(row.querySelector(".y2")?.textContent).replace(/^[-–]\s*/, "");
      if (!rowSubject && !snippet) continue;
      blocks.push({
        element: row,
        sender: senderEl?.getAttribute("email") ?? (normalizeText(senderEl?.textContent) || null),
        subject: rowSubject,
        text: snippet,
        links: []
      });
    }
    return blocks;
  }
};
