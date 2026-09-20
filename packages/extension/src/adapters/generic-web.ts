import { LIMITS, collectLinks, isVisible, normalizeText, visibleText, type RawBlock, type SiteAdapter } from "./common.js";

const BLOCK_SELECTOR = [
  "p",
  "li",
  "blockquote",
  "dd",
  "td",
  "pre",
  "[role='alert']",
  "[role='alertdialog']",
  "[role='dialog']",
  "[role='status']",
  "[role='article']"
].join(", ");

/** Page chrome that rarely carries the content a user is reading. */
const CHROME_SELECTOR = "nav, header, footer, aside, script, style, noscript, template, svg, [role='navigation'], [role='banner'], [role='contentinfo']";

const MIN_TEXT = 20;

function mainRoot(doc: Document): Element | null {
  return doc.querySelector("main, [role='main']") ?? doc.querySelector("article") ?? doc.body;
}

/**
 * Any http(s) page: scans the main content's text blocks plus the links that
 * sit outside those blocks. Page chrome (nav, header, footer) is skipped.
 */
export const GENERIC_WEB_ADAPTER: SiteAdapter = {
  id: "generic-web",
  name: "This page",
  observe: false,

  matches(url) {
    return url.protocol === "http:" || url.protocol === "https:";
  },

  extract(doc) {
    const root = mainRoot(doc);
    if (!root) return [];
    const blocks: RawBlock[] = [];
    const covered: Element[] = [];

    for (const el of root.querySelectorAll(BLOCK_SELECTOR)) {
      if (blocks.length >= LIMITS.maxBlocks) break;
      // Keep the outermost block so nested <li><p> isn't scanned twice.
      const outer = el.parentElement?.closest(BLOCK_SELECTOR);
      if (outer && root.contains(outer)) continue;
      if (el.closest(CHROME_SELECTOR) || !isVisible(el)) continue;
      const text = visibleText(el);
      const links = collectLinks(el);
      if (text.length < MIN_TEXT && links.length === 0) continue;
      covered.push(el);
      const heading = el.closest("section, article")?.querySelector("h1, h2, h3");
      blocks.push({ element: el, sender: null, subject: normalizeText(heading?.textContent) || null, text, links });
    }

    // Links laid out without block markup (div soup, buttons, cards).
    const isLoose = (a: HTMLAnchorElement) => !covered.some(block => block.contains(a)) && !a.closest(CHROME_SELECTOR);
    const looseLinks = collectLinks(root, a => !isLoose(a) || !isVisible(a));

    if (!covered.length) {
      // Pages built entirely from divs: scan the main text as one block.
      const text = visibleText(root);
      if (text.length >= MIN_TEXT || looseLinks.length) blocks.push({ element: root, sender: null, subject: null, text, links: looseLinks });
    } else if (looseLinks.length) {
      const labels = [...root.querySelectorAll<HTMLAnchorElement>("a[href]")]
        .filter(isLoose)
        .map(a => normalizeText(a.textContent))
        .filter(Boolean)
        .slice(0, 40);
      blocks.push({ element: root, sender: null, subject: "Other links on this page", text: labels.join(" · "), links: looseLinks });
    }
    return blocks;
  }
};
