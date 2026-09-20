import { reportUrl } from "./api.js";
import { setScanBadge } from "./badge.js";
import { runInvestigation } from "./investigations.js";
import { reconcileAutoScan } from "./sites.js";
import { getSettings, normalizeServerUrl } from "./storage/settings.js";
import type { RuntimeMessage } from "./types.js";

const MENU_CHECK_LINK = "threatlens-check-link";

// Settings (server URL, API token) are only readable by extension pages, never content scripts.
try {
  chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => undefined);
} catch {
  // older Chrome: content scripts never read storage anyway
}

// We open the panel ourselves so the toolbar click also tells the panel to rescan.
chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: false }).catch(() => undefined);

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_CHECK_LINK,
      title: "Check this link with ThreatLens",
      contexts: ["link"],
      targetUrlPatterns: ["http://*/*", "https://*/*"]
    });
  });
  void reconcileAutoScan().catch(() => undefined);
});

chrome.runtime.onStartup.addListener(() => {
  void reconcileAutoScan().catch(() => undefined);
});

/** Toolbar click (or its keyboard shortcut) grants activeTab for that tab. */
chrome.action.onClicked.addListener(tab => {
  // sidePanel.open must run synchronously inside the user gesture.
  chrome.sidePanel.open({ windowId: tab.windowId }).catch(() => undefined);
  if (tab.id !== undefined) {
    chrome.runtime.sendMessage({ type: "threatlens:rescan-tab", tabId: tab.id } satisfies RuntimeMessage).catch(() => undefined);
  }
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId !== MENU_CHECK_LINK || !info.linkUrl || !/^https?:\/\//i.test(info.linkUrl)) return;
  // A context-menu click is a user gesture; open the panel before awaiting anything.
  const panel =
    tab?.windowId !== undefined
      ? chrome.sidePanel.open({ windowId: tab.windowId }).then(() => true, () => false)
      : Promise.resolve(false);
  const linkUrl = info.linkUrl;

  void (async () => {
    const settings = await getSettings();
    let serverUrl: string;
    try {
      serverUrl = normalizeServerUrl(settings.serverUrl);
    } catch {
      return;
    }
    const run = runInvestigation({ serverUrl, apiToken: settings.apiToken }, `link:${Date.now()}`, "context-menu", {
      url: linkUrl,
      source: "extension"
    });
    if (await panel) return;
    // No side panel to show progress in: hand over to the server's report page.
    const result = await run;
    if (result.analysisId) await chrome.tabs.create({ url: reportUrl(serverUrl, result.analysisId) });
  })();
});

chrome.runtime.onMessage.addListener((raw: unknown, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return;
  const message = raw as RuntimeMessage;

  if (message.type === "threatlens:auto-scan") {
    const tabId = sender.tab?.id;
    if (tabId === undefined) return;
    void getSettings().then(s => setScanBadge(tabId, s.consentGranted ? message.scan : null));
    return;
  }

  if (message.type === "threatlens:investigate") {
    // Only extension pages (the side panel) may start investigations, never content scripts.
    if (sender.tab || !sender.url?.startsWith(chrome.runtime.getURL(""))) return;
    void (async () => {
      const settings = await getSettings();
      let serverUrl: string;
      try {
        serverUrl = normalizeServerUrl(settings.serverUrl);
      } catch (error) {
        sendResponse({ ok: false, error: error instanceof Error ? error.message : "Invalid server URL." });
        return;
      }
      sendResponse({ ok: true });
      const body = {
        ...(message.url ? { url: message.url } : {}),
        ...(message.message ? { message: message.message.slice(0, 1200) } : {}),
        source: "extension" as const
      };
      await runInvestigation({ serverUrl, apiToken: settings.apiToken }, message.key, "item", body);
    })();
    return true;
  }
});
