import { cleanupPage, clearHighlights, getAdapterForUrl, highlightItem, scanDocument } from "./adapters/index.js";
import type { PageScan, RuntimeMessage } from "./types.js";

/**
 * Injected on demand (chrome.scripting.executeScript) or, for sites the user
 * opted into, as a registered content script. Exposes a small API on the
 * isolated-world `window` that the side panel calls via executeScript({ func }).
 * Nothing here talks to the network.
 */
interface ThreatLensPageApi {
  scan(): PageScan | null;
  highlight(id: string): boolean;
  clearHighlights(): number;
  cleanup(): void;
  dispose(): void;
}

declare global {
  interface Window {
    __threatlens?: ThreatLensPageApi;
  }
}

const OBSERVE_DEBOUNCE_MS = 1000;

function install(): void {
  // Re-injection (rescan, extension reload) replaces the previous instance.
  try {
    window.__threatlens?.dispose();
  } catch {
    // previous instance belonged to an invalidated extension context
  }
  clearHighlights(document);

  let observer: MutationObserver | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let lastFingerprint = "";

  const api: ThreatLensPageApi = {
    scan: () => scanDocument(document, location.href),
    highlight: id => highlightItem(document, id),
    clearHighlights: () => clearHighlights(document),
    cleanup: () => cleanupPage(document),
    dispose: () => {
      observer?.disconnect();
      if (timer) clearTimeout(timer);
    }
  };
  window.__threatlens = api;

  const adapter = getAdapterForUrl(location.href);
  if (!adapter?.observe || !document.body) return;

  // Mail and chat apps render messages as you navigate; rescan when they change.
  const push = () => {
    if (!chrome.runtime?.id) return api.dispose(); // extension was reloaded or removed
    const scan = api.scan();
    if (!scan) return;
    const fingerprint = scan.items.map(i => `${i.id}:${i.verdict}`).join("|") + `#${scan.blocksScanned}`;
    if (fingerprint === lastFingerprint) return;
    lastFingerprint = fingerprint;
    chrome.runtime.sendMessage({ type: "threatlens:auto-scan", scan } satisfies RuntimeMessage).catch(() => undefined);
  };
  observer = new MutationObserver(() => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(push, OBSERVE_DEBOUNCE_MS);
  });
  observer.observe(document.body, { childList: true, subtree: true });
  timer = setTimeout(push, OBSERVE_DEBOUNCE_MS);
}

install();
