import fs from "node:fs";
import path from "node:path";
import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";
import {
  GENERIC_WEB_ADAPTER,
  GMAIL_WEB_ADAPTER,
  HIGHLIGHT_ATTR,
  ID_ATTR,
  LIMITS,
  WHATSAPP_WEB_ADAPTER,
  cleanupPage,
  clearHighlights,
  getAdapterForUrl,
  highlightItem,
  scanDocument
} from "../packages/extension/src/adapters/index.js";
import { defang } from "../packages/extension/src/format.js";
import { normalizeServerUrl } from "../packages/extension/src/storage/settings.js";

const EXT = path.resolve("packages/extension");

function dom(html: string, url: string): Document {
  return new JSDOM(html, { url }).window.document;
}

const PHISH_TEXT =
  "URGENT: Your account has been suspended due to unusual sign-in activity. Verify your account within 24 hours to avoid permanent closure.";
const BENIGN_TEXT = "Hi team, the quarterly planning notes are attached. Lunch is at noon on Thursday in the usual room.";

const GMAIL_HTML = `<!doctype html><html><head><title>Inbox - me@example.com - Gmail</title></head><body>
<div role="main">
  <h2 class="hP">Action required: account suspended</h2>
  <div data-message-id="msg-phish">
    <span class="gD" email="security@paypa1-alerts.top" name="PayPal Security">PayPal Security</span>
    <div class="a3s aiL">
      <p>${PHISH_TEXT}</p>
      <a href="https://www.google.com/url?q=http://paypal-account-verify.top/login&sa=D">Verify now</a>
    </div>
  </div>
  <div data-message-id="msg-benign">
    <span class="gD" email="alice@example.com" name="Alice">Alice</span>
    <div class="a3s aiL"><p>${BENIGN_TEXT}</p></div>
  </div>
  <div data-message-id="msg-hidden" style="display:none">
    <span class="gD" email="x@example.com">X</span>
    <div class="a3s aiL"><p>${PHISH_TEXT}</p></div>
  </div>
</div></body></html>`;

const GENERIC_HTML = `<!doctype html><html><head><title>Community forum</title></head><body>
<nav><a href="http://login-update.xyz/nav">Sign in</a></nav>
<main>
  <article>
    <h2>Thread: weekend plans</h2>
    <p id="phish">${PHISH_TEXT} Sign in here: <a href="http://192.168.4.20/secure/verify">secure portal</a></p>
    <p id="benign-text">${BENIGN_TEXT}</p>
    <p id="benign-link">Read the <a href="https://developer.mozilla.org/en-US/docs/Web/HTML">MDN HTML reference</a> before the workshop next week.</p>
    <div class="card"><a href="https://bit.ly/3xYzAbC">Claim</a></div>
  </article>
</main>
<footer><a href="https://example.com/terms">Terms</a></footer>
</body></html>`;

describe("manifest", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT, "manifest.json"), "utf8"));

  it("is MV3 with the minimum permissions and no always-on content script", () => {
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.version).toBe("1.0.0");
    expect([...manifest.permissions].sort()).toEqual(["activeTab", "contextMenus", "scripting", "sidePanel", "storage"]);
    expect(manifest.content_scripts).toBeUndefined();
    expect(manifest.host_permissions).toBeUndefined();
    expect(manifest.optional_host_permissions).toEqual(["https://mail.google.com/*", "https://web.whatsapp.com/*"]);
    expect(JSON.stringify(manifest)).not.toContain("<all_urls>");
    expect(fs.existsSync(path.join(EXT, manifest.side_panel.default_path))).toBe(true);
  });

  it("side panel loads no remote resources and no inline scripts", () => {
    const html = fs.readFileSync(path.join(EXT, "sidepanel.html"), "utf8");
    const css = fs.readFileSync(path.join(EXT, "sidepanel.css"), "utf8");
    expect(html).not.toMatch(/(src|href)=["']https?:/i);
    expect(css).not.toMatch(/@import|url\(\s*["']?https?:/i);
    const doc = dom(html, "chrome-extension://abc/sidepanel.html");
    for (const script of doc.querySelectorAll("script")) {
      expect(script.getAttribute("src")).toBeTruthy();
      expect(script.textContent?.trim()).toBe("");
    }
  });
});

describe("adapter routing", () => {
  it("picks site adapters, falls back to the generic page adapter for http(s) only", () => {
    expect(getAdapterForUrl("https://mail.google.com/mail/u/0/#inbox")).toBe(GMAIL_WEB_ADAPTER);
    expect(getAdapterForUrl("https://web.whatsapp.com/")).toBe(WHATSAPP_WEB_ADAPTER);
    expect(getAdapterForUrl("https://news.example.org/a")).toBe(GENERIC_WEB_ADAPTER);
    // No keyword-based "piracy" heuristics: these are ordinary pages.
    expect(getAdapterForUrl("https://livestream-tools.example.com/")).toBe(GENERIC_WEB_ADAPTER);
    expect(getAdapterForUrl("chrome://settings")).toBeUndefined();
    expect(getAdapterForUrl("not a url")).toBeUndefined();
  });

  it("does not flag a domain just because its name contains stream/crack/torrent", () => {
    const doc = dom(`<main><p>${BENIGN_TEXT}</p></main>`, "https://stream-crack-torrent.example.com/");
    const scan = scanDocument(doc)!;
    expect(scan.items).toHaveLength(0);
  });
});

describe("Gmail adapter", () => {
  const doc = dom(GMAIL_HTML, "https://mail.google.com/mail/u/0/#inbox/abc");
  const scan = scanDocument(doc)!;

  it("extracts visible opened messages with sender, subject and unwrapped links", () => {
    expect(scan.adapterId).toBe("gmail-web");
    expect(scan.pageUrl).toBe("https://mail.google.com/mail/u/0/");
    expect(scan.blocksScanned).toBe(2); // the display:none message is skipped
    const phish = scan.items.find(i => i.sender?.includes("paypa1-alerts.top"))!;
    expect(phish).toBeDefined();
    expect(phish.sender).toBe("PayPal Security <security@paypa1-alerts.top>");
    expect(phish.subject).toBe("Action required: account suspended");
    expect(phish.primaryUrl).toBe("http://paypal-account-verify.top/login");
    expect(doc.querySelector(`[${ID_ATTR}="${phish.id}"]`)?.getAttribute("data-message-id")).toBe("msg-phish");
  });

  it("gives the phishing message a non-low-risk verdict with titled signals", () => {
    const phish = scan.items[0];
    expect(["dangerous", "suspicious"]).toContain(phish.verdict);
    expect(phish.score).toBeGreaterThanOrEqual(30);
    expect(phish.signals.length).toBeGreaterThan(0);
    expect(phish.signals.every(s => s.title.length > 0)).toBe(true);
    expect(phish.excerpt.length).toBeLessThanOrEqual(LIMITS.maxExcerpt);
    expect(phish.excerpt).toContain("Verify your account");
  });

  it("does not list a benign, link-free message", () => {
    expect(scan.items.some(i => i.sender?.includes("alice@example.com"))).toBe(false);
    expect(scan.notListed).toBe(1);
  });
});

describe("WhatsApp adapter", () => {
  it("reads chat bubbles and the sender from data-pre-plain-text", () => {
    const doc = dom(
      `<div id="main">
        <div data-id="wa-1"><div class="copyable-text" data-pre-plain-text="[10:42, 12/12/2026] +1 555 0100: ">
          <span class="selectable-text">Your parcel is on hold. Pay the redelivery fee now: http://dhl-redelivery.top/pay</span></div></div>
        <div data-id="wa-2"><div class="copyable-text" data-pre-plain-text="[10:43, 12/12/2026] Mum: ">
          <span class="selectable-text">See you at dinner tonight, love you</span></div></div>
      </div>`,
      "https://web.whatsapp.com/"
    );
    const scan = scanDocument(doc)!;
    expect(scan.blocksScanned).toBe(2);
    expect(scan.items).toHaveLength(1);
    expect(scan.items[0].sender).toBe("+1 555 0100");
    expect(scan.items[0].verdict).not.toBe("low_risk");
    expect(scan.items[0].primaryUrl).toBe("http://dhl-redelivery.top/pay");
  });
});

describe("generic page adapter", () => {
  const doc = dom(GENERIC_HTML, "https://forum.example.org/t/123?session=secret#top");
  const scan = scanDocument(doc)!;

  it("scans main content blocks and loose links, skipping nav and footer", () => {
    expect(scan.adapterId).toBe("generic-web");
    expect(scan.pageUrl).toBe("https://forum.example.org/t/123"); // no query or fragment
    expect(scan.title).toBe("Community forum");
    const allLinks = scan.items.map(i => i.primaryUrl);
    expect(allLinks).not.toContain("http://login-update.xyz/nav");
    expect(allLinks).not.toContain("https://example.com/terms");
    const loose = scan.items.find(i => i.subject === "Other links on this page");
    expect(loose?.primaryUrl).toBe("https://bit.ly/3xYzAbC");
  });

  it("flags the phishing block and keeps the benign link block low risk", () => {
    const phish = scan.items.find(i => doc.getElementById("phish")?.getAttribute(ID_ATTR) === i.id)!;
    expect(phish).toBeDefined();
    expect(["dangerous", "suspicious"]).toContain(phish.verdict);
    expect(scan.items[0].id).toBe(phish.id); // most concerning first

    const benignLink = scan.items.find(i => doc.getElementById("benign-link")?.getAttribute(ID_ATTR) === i.id)!;
    expect(benignLink).toBeDefined();
    expect(benignLink.verdict).toBe("low_risk");

    // Plain benign text with no links isn't listed.
    expect(doc.getElementById("benign-text")?.hasAttribute(ID_ATTR)).toBe(false);
  });

  it("checks links as they were written, so a disguised IP address is still seen", () => {
    const page = dom('<main><p>Your invoice is ready to view. <a href="http://3627734734/invoice">Open invoice</a></p></main>', "https://example.org/");
    const [item] = scanDocument(page)!.items;
    expect(item.signals.map(s => s.id)).toContain("url.obfuscated_ip");
  });

  it("caps preview and excerpt sizes", () => {
    const long = `${PHISH_TEXT} ${"lorem ipsum dolor sit amet ".repeat(300)}`;
    const big = dom(`<main><p>${long} <a href="http://verify-login.top/x">x</a></p></main>`, "https://example.org/");
    const [item] = scanDocument(big)!.items;
    expect(item.preview.length).toBeLessThanOrEqual(LIMITS.maxPreview);
    expect(item.excerpt.length).toBeLessThanOrEqual(LIMITS.maxExcerpt);
  });

  it("caps the number of listed items", () => {
    const many = Array.from({ length: 60 }, (_, n) => `<li>Item ${n}: details at <a href="https://site${n}.example.com/">site ${n}</a></li>`).join("");
    const scanMany = scanDocument(dom(`<main><ul>${many}</ul></main>`, "https://example.org/"))!;
    expect(scanMany.items.length).toBe(LIMITS.maxItems);
    expect(scanMany.notListed).toBe(60 - LIMITS.maxItems);
  });
});

describe("highlighting", () => {
  it("highlights an item and removes the highlight, restoring the original inline style", () => {
    const doc = dom(GENERIC_HTML, "https://forum.example.org/");
    const el = doc.getElementById("phish")!;
    el.style.setProperty("outline", "1px dotted blue");
    const scan = scanDocument(doc)!;
    const id = el.getAttribute(ID_ATTR)!;
    expect(scan.items.some(i => i.id === id)).toBe(true);

    expect(highlightItem(doc, id)).toBe(true);
    expect(el.hasAttribute(HIGHLIGHT_ATTR)).toBe(true);
    expect(el.style.getPropertyValue("outline")).toContain("solid");
    expect(el.style.getPropertyPriority("outline")).toBe("important");

    expect(clearHighlights(doc)).toBe(1);
    expect(el.hasAttribute(HIGHLIGHT_ATTR)).toBe(false);
    expect(el.style.getPropertyValue("outline")).toBe("1px dotted blue");
    expect(el.style.getPropertyValue("box-shadow")).toBe("");
  });

  it("highlighting one item clears the previous one, and cleanup removes every marker", () => {
    const doc = dom(GENERIC_HTML, "https://forum.example.org/");
    const scan = scanDocument(doc)!;
    const [a, b] = scan.items;
    highlightItem(doc, a.id);
    highlightItem(doc, b.id);
    expect(doc.querySelectorAll(`[${HIGHLIGHT_ATTR}]`)).toHaveLength(1);
    expect(highlightItem(doc, "does-not-exist")).toBe(false);
    cleanupPage(doc);
    expect(doc.querySelectorAll(`[${HIGHLIGHT_ATTR}], [${ID_ATTR}]`)).toHaveLength(0);
    expect(doc.querySelectorAll("[style]")).toHaveLength(0);
  });
});

describe("helpers", () => {
  it("defangs URLs so they can't be clicked", () => {
    expect(defang("https://evil.example.com/login?x=1")).toBe("hxxps://evil[.]example[.]com/login?x=1");
    expect(defang("http://1.2.3.4:8080/")).toBe("hxxp://1[.]2[.]3[.]4:8080");
  });

  it("only accepts http(s) server URLs without credentials", () => {
    expect(normalizeServerUrl(" http://localhost:8787/ ")).toBe("http://localhost:8787");
    expect(normalizeServerUrl("https://tl.example.com/base/")).toBe("https://tl.example.com/base");
    expect(() => normalizeServerUrl("javascript:alert(1)")).toThrow();
    expect(() => normalizeServerUrl("ftp://example.com")).toThrow();
    expect(() => normalizeServerUrl("https://user:pw@example.com")).toThrow();
    expect(() => normalizeServerUrl("localhost:8787")).toThrow();
  });
});
