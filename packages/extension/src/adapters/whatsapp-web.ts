import { collectLinks, isVisible, normalizeText, visibleText, type RawBlock, type SiteAdapter } from "./common.js";

/** Only the most recent bubbles are scanned; older history isn't read. */
const MAX_BUBBLES = 40;

/** `data-pre-plain-text` looks like "[10:42, 12/12/2026] Alice: ". */
function senderFromMeta(meta: string): string | null {
  return normalizeText(meta.replace(/^\[[^\]]*\]\s*/, "").replace(/:\s*$/, "")) || null;
}

function bubbleBlock(root: HTMLElement): RawBlock | null {
  const copyable = root.querySelector<HTMLElement>(".copyable-text[data-pre-plain-text]");
  const text = visibleText(root.querySelector(".selectable-text") ?? copyable ?? root);
  if (!text) return null;
  const sender = senderFromMeta(copyable?.getAttribute("data-pre-plain-text") ?? "");
  return { element: root, sender, subject: null, text, links: collectLinks(root) };
}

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
    const bubbles = doc.querySelectorAll<HTMLElement>("#main div[data-id], div.message-in, div.message-out, div[data-testid='msg-container']");
    const roots = new Set<HTMLElement>();
    for (const bubble of bubbles) roots.add(bubble.closest<HTMLElement>("div[data-id]") ?? bubble);
    return [...roots]
      .slice(-MAX_BUBBLES)
      .filter(isVisible)
      .map(bubbleBlock)
      .filter((b): b is RawBlock => b !== null);
  }
};
