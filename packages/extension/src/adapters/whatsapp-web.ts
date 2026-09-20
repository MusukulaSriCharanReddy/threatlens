import { collectLinks, isVisible, normalizeText, visibleText, type RawBlock, type SiteAdapter } from "./common.js";

/** Only the most recent bubbles are scanned; older history isn't read. */
const MAX_BUBBLES = 40;

/**
 * WhatsApp Web (web.whatsapp.com). Reads the chat bubbles currently rendered
 * in the open conversation. Selectors are best-effort; WhatsApp changes them.
 */
export const WHATSAPP_WEB_ADAPTER: SiteAdapter = {
  id: "whatsapp-web",
  name: "WhatsApp Web",
  observe: true,

  matches(url) {
    return url.protocol === "https:" && url.hostname === "web.whatsapp.com";
  },

  extract(doc) {
    const bubbles = [...doc.querySelectorAll<HTMLElement>("#main div[data-id], div.message-in, div.message-out, div[data-testid='msg-container']")];
    const roots = new Set<HTMLElement>();
    for (const bubble of bubbles) {
      const root = bubble.closest<HTMLElement>("div[data-id]") ?? bubble;
      roots.add(root);
    }

    const blocks: RawBlock[] = [];
    for (const root of [...roots].slice(-MAX_BUBBLES)) {
      if (!isVisible(root)) continue;
      const copyable = root.querySelector<HTMLElement>(".copyable-text[data-pre-plain-text]");
      const textEl = root.querySelector(".selectable-text") ?? copyable ?? root;
      const text = visibleText(textEl);
      if (!text) continue;
      // `data-pre-plain-text` looks like "[10:42, 12/12/2026] Alice: ".
      const meta = copyable?.getAttribute("data-pre-plain-text") ?? "";
      const sender = normalizeText(meta.replace(/^\[[^\]]*\]\s*/, "").replace(/:\s*$/, "")) || null;
      blocks.push({ element: root, sender, subject: null, text, links: collectLinks(root) });
    }
    return blocks;
  }
};
