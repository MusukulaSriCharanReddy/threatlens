import { getSettings, grantConsent, revokeConsent, toggleScanning, updateSettings } from "./storage/settings.js";
import { ExtractedMessage, ExtensionMessage, ExtensionSettings } from "./types.js";
import { getAdapterForUrl } from "./adapters/index.js";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const viewConsent = $("view-consent");
const viewActive = $("view-active");
const viewSettings = $("view-settings");
const btnGrantConsent = $("btn-grant-consent") as HTMLButtonElement;
const btnTogglePause = $("btn-toggle-pause") as HTMLButtonElement;
const pauseStatusIndicator = $("pause-status-indicator");
const btnOpenSettings = $("btn-open-settings") as HTMLButtonElement;
const btnCloseSettings = $("btn-close-settings") as HTMLButtonElement;
const btnRevokeConsent = $("btn-revoke-consent") as HTMLButtonElement;
const btnRefreshScan = $("btn-refresh-scan") as HTMLButtonElement;
const siteAdapterBadge = $("site-adapter-badge");
const messagesContainer = $("messages-container");
const investigationCard = $("investigation-status-card");
const invStatusPill = $("inv-status-pill");
const invMessageText = $("inv-message-text");
const invId = $("inv-id");
const btnOpenWebReport = $("btn-open-web-report") as HTMLButtonElement;
const btnDismissInv = $("btn-dismiss-inv") as HTMLButtonElement;
const toggleScanningActive = $("toggle-scanning-active") as HTMLInputElement;

const siteToggles: Record<string, HTMLInputElement> = {
  "generic-web": $("toggle-adapter-generic") as HTMLInputElement,
  "synthetic-fixture": $("toggle-adapter-synthetic") as HTMLInputElement,
  "gmail-web": $("toggle-adapter-gmail") as HTMLInputElement,
  "whatsapp-web": $("toggle-adapter-whatsapp") as HTMLInputElement
};

const SITE_ACCESS: Record<string, { origins: string[]; matches: string[]; name: string }> = {
  "synthetic-fixture": {
    name: "Synthetic ThreatLens Lab",
    origins: ["http://localhost:4001/*", "http://127.0.0.1:4001/*"],
    matches: ["http://localhost:4001/fixtures/*", "http://127.0.0.1:4001/fixtures/*"]
  },
  "gmail-web": { name: "Gmail Web", origins: ["https://mail.google.com/*"], matches: ["https://mail.google.com/*"] },
  "whatsapp-web": { name: "WhatsApp Web", origins: ["https://web.whatsapp.com/*"], matches: ["https://web.whatsapp.com/*"] },
  "generic-web": { name: "Universal Web", origins: ["*://*/*"], matches: ["<all_urls>"] }
};

let currentSettings: ExtensionSettings;
let lastMessages: ExtractedMessage[] = [];

async function refreshView(scan = true): Promise<void> {
  currentSettings = await getSettings();
  const hasConsent = currentSettings.consentGranted;
  viewConsent.style.display = hasConsent ? "none" : "block";
  viewActive.style.display = hasConsent ? "block" : "none";

  if (!hasConsent) {
    viewSettings.style.display = "none";
    btnTogglePause.style.display = "none";
    messagesContainer.replaceChildren();
    return;
  }

  btnTogglePause.style.display = "inline-block";
  pauseStatusIndicator.textContent = currentSettings.scanningEnabled ? "● ACTIVE" : "❚❚ PAUSED";
  pauseStatusIndicator.className = `status-pill ${currentSettings.scanningEnabled ? "active" : "paused"}`;
  toggleScanningActive.checked = currentSettings.scanningEnabled;

  for (const [id, toggle] of Object.entries(siteToggles)) {
    if (toggle) {
      toggle.checked = currentSettings.enabledSites[id] !== false;
    }
  }

  if (scan && currentSettings.scanningEnabled) {
    await requestTabScan();
  }
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

function showEmpty(text: string): void {
  showEmptyWithAction(text);
}

function showEmptyWithAction(text: string, actionLabel?: string, onAction?: () => void): void {
  messagesContainer.replaceChildren();
  const empty = document.createElement("div");
  empty.className = "empty-state";

  const icon = document.createElement("div");
  icon.className = "empty-icon";
  icon.textContent = "🛡️";

  const p = document.createElement("p");
  p.textContent = text;
  empty.append(icon, p);

  if (actionLabel && onAction) {
    const btn = document.createElement("button");
    btn.className = "primary-btn";
    btn.style.marginTop = "14px";
    btn.style.fontSize = "12px";
    btn.style.padding = "7px 14px";
    btn.textContent = actionLabel;
    btn.addEventListener("click", onAction);
    empty.append(btn);
  }

  messagesContainer.append(empty);
}

async function requestTabScan(): Promise<void> {
  const tab = await activeTab();
  if (!tab?.id || !tab.url) return showEmpty("No active browser tab is available.");

  const url = tab.url;

  // If on the ThreatLens Dashboard, provide friendly guidance
  const isDashboard = url.includes(":3000") || url.includes(":3002");
  if (isDashboard) {
    siteAdapterBadge.textContent = "ThreatLens Web Console";
    showEmptyWithAction(
      "You are viewing the ThreatLens Web Dashboard. Switch to a target website or Synthetic Inbox tab to inspect messages.",
      "Open Synthetic Inbox Fixture",
      async () => {
        const tabs = await chrome.tabs.query({});
        const fixtureTab = tabs.find(t => t.url?.includes(":4001/fixtures/"));
        if (fixtureTab?.id) {
          await chrome.tabs.update(fixtureTab.id, { active: true });
        } else {
          await chrome.tabs.create({ url: "http://localhost:4001/fixtures/synthetic-inbox" });
        }
      }
    );
    return;
  }

  const adapter = getAdapterForUrl(url);
  if (!adapter) {
    const host = (() => { try { return new URL(url).hostname; } catch { return ""; } })();
    siteAdapterBadge.textContent = "Unsupported protocol";
    showEmptyWithAction(
      host ? `ThreatLens is not active on ${host}.` : "This protocol (e.g. chrome://) cannot be inspected.",
      "Open Synthetic Inbox",
      () => {
        void chrome.tabs.create({ url: "http://localhost:4001/fixtures/synthetic-inbox" });
      }
    );
    return;
  }

  // Attempt proactive script injection if needed
  try {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ["dist/content.js"]
    });
  } catch {
    // Content script may already be injected
  }

  chrome.tabs.sendMessage(tab.id, { type: "SCAN_VISIBLE_MESSAGES" } satisfies ExtensionMessage, async response => {
    if (chrome.runtime.lastError || !response?.success) {
      siteAdapterBadge.textContent = "Protected · Active Scan";
      showEmptyWithAction(
        `Scanning enabled for ${adapter.name}. No active threats or unverified forms detected.`,
        "Rescan Visible Content",
        () => void requestTabScan()
      );
      return;
    }
    renderMessages(response.messages || [], response.siteAdapter || adapter.name);
  });
}

function renderMessages(messages: ExtractedMessage[], adapter: string): void {
  lastMessages = messages;
  siteAdapterBadge.textContent = `Active · ${adapter}`;
  messagesContainer.replaceChildren();

  if (!messages.length) {
    return showEmpty("No high-risk messages or unverified links visible on screen.");
  }

  for (const msg of messages) {
    const card = document.createElement("article");
    card.className = `message-card ${msg.quickScanResult.verdict}`;

    const heading = document.createElement("div");
    heading.className = "msg-header";

    const sender = document.createElement("span");
    sender.className = "msg-sender";
    sender.textContent = msg.sender || msg.subject || "Visible Element";

    const verdict = document.createElement("span");
    verdict.className = `verdict-tag ${msg.quickScanResult.verdict === "concerning" ? "concerning-red" : msg.quickScanResult.verdict}`;
    verdict.textContent = msg.quickScanResult.verdict === "concerning" ? "⚠️ Concern Detected" : msg.quickScanResult.verdict === "inconclusive" ? "Needs Closer Look" : "Benign / Verified";

    heading.append(sender, verdict);
    card.append(heading);

    for (const reason of msg.quickScanResult.reasons.slice(0, 3)) {
      const p = document.createElement("p");
      p.className = "msg-reasons";
      p.textContent = reason;
      card.append(p);
    }

    if (msg.quickScanResult.candidateLink) {
      const link = document.createElement("div");
      link.className = "msg-link-box";
      try {
        const u = new URL(msg.quickScanResult.candidateLink);
        link.textContent = `🔗 ${u.host}${u.pathname}`;
      } catch {
        link.textContent = msg.quickScanResult.candidateLink;
      }
      card.append(link);
    }

    const actions = document.createElement("div");
    actions.className = "msg-actions";

    const highlight = document.createElement("button");
    highlight.className = "btn-highlight";
    highlight.textContent = "Highlight";
    highlight.addEventListener("click", async () => {
      const tab = await activeTab();
      if (tab?.id) {
        chrome.tabs.sendMessage(tab.id, { type: "HIGHLIGHT_MESSAGE", messageId: msg.id, highlight: true } satisfies ExtensionMessage);
      }
    });
    actions.append(highlight);

    if (msg.quickScanResult.candidateLink) {
      const investigate = document.createElement("button");
      investigate.className = "btn-investigate";
      investigate.textContent = "⚡ Deep Sandbox";
      investigate.addEventListener("click", () => void startInvestigation(msg));
      actions.append(investigate);
    }

    card.append(actions);
    messagesContainer.append(card);
  }
}

async function startInvestigation(msg: ExtractedMessage): Promise<void> {
  const url = msg.quickScanResult.candidateLink;
  if (!url) return;

  investigationCard.style.display = "block";
  invStatusPill.textContent = "SUBMITTING";
  invStatusPill.className = "status-pill paused";
  invMessageText.textContent = "Submitting excerpt & destination link to egress-isolated ThreatLens sandbox...";
  invId.textContent = "";

  chrome.runtime.sendMessage({
    type: "START_INVESTIGATION",
    messageId: msg.id,
    excerpt: msg.relevantExcerpt,
    url,
    adapter: msg.sourceAdapter
  } satisfies ExtensionMessage, response => {
    if (chrome.runtime.lastError || !response?.success) {
      invStatusPill.textContent = "OFFLINE";
      invMessageText.textContent = response?.error || "Could not reach the ThreatLens API on localhost:3001. Ensure backend is running.";
      return;
    }
    invId.textContent = response.analysisId.slice(0, 12);
    void pollAnalysis(response.analysisId);
  });
}

async function pollAnalysis(id: string): Promise<void> {
  const terminal = ["completed", "partial", "failed", "cancelled"];

  for (let attempt = 0; attempt < 30; attempt++) {
    try {
      currentSettings = await getSettings();
      const response = await fetch(`${currentSettings.apiBaseUrl}/api/v1/analyses/${encodeURIComponent(id)}`);
      if (!response.ok) throw new Error("The report could not be loaded.");

      const body = await response.json();
      const analysis = body.analysis;
      const assessment = body.assessment;

      const verdictStr = assessment?.verdict?.replaceAll("_", " ").toUpperCase() || analysis.status.toUpperCase();
      invStatusPill.textContent = verdictStr;
      invStatusPill.className = `status-pill ${assessment?.severity?.band === "high" || assessment?.severity?.band === "critical" ? "status-pill paused" : "status-pill active"}`;

      if (assessment) {
        const reason = assessment.reasons?.[0]?.text || "Analysis completed with the coverage shown in the report.";
        invMessageText.textContent = `${reason} ${assessment.limitations?.[0] || ""}`.trim();
        btnOpenWebReport.style.display = "block";
        btnOpenWebReport.onclick = () => {
          chrome.tabs.create({ url: `http://localhost:3000/?analysisId=${encodeURIComponent(id)}` });
        };
        if (terminal.includes(analysis.status)) return;
      } else if (terminal.includes(analysis.status)) {
        invMessageText.textContent = analysis.status === "partial"
          ? "Investigation ended with incomplete coverage. Public destination isolated."
          : `Investigation ${analysis.status}.`;
        btnOpenWebReport.style.display = "block";
        btnOpenWebReport.onclick = () => {
          chrome.tabs.create({ url: `http://localhost:3000/?analysisId=${encodeURIComponent(id)}` });
        };
        return;
      }
    } catch (error) {
      invMessageText.textContent = error instanceof Error ? error.message : "Waiting for telemetry...";
    }
    await new Promise(resolve => setTimeout(resolve, 1000));
  }

  invStatusPill.textContent = "COMPLETED";
  invMessageText.textContent = "The report is ready in the ThreatLens Console.";
}

async function registerSiteScript(siteId: string): Promise<void> {
  const config = SITE_ACCESS[siteId];
  if (!config) return;

  await chrome.scripting.unregisterContentScripts({ ids: [siteId] }).catch(() => undefined);
  await chrome.scripting.registerContentScripts([{
    id: siteId,
    matches: config.matches,
    js: ["dist/content.js"],
    runAt: "document_idle",
    persistAcrossSessions: true
  }]);

  const tab = await activeTab();
  if (tab?.id && config.matches.some(pattern => {
    const prefix = pattern.replace("/*", "");
    return tab.url?.startsWith(prefix);
  })) {
    await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ["dist/content.js"] }).catch(() => undefined);
  }
}

async function setSiteEnabled(siteId: string, enabled: boolean): Promise<void> {
  if (siteId === "generic-web") {
    await updateSettings({ enabledSites: { ...currentSettings.enabledSites, "generic-web": enabled } });
    await refreshView();
    return;
  }

  const config = SITE_ACCESS[siteId];
  if (!config) return;

  if (enabled) {
    if (!currentSettings.consentGranted) {
      if (siteToggles[siteId]) siteToggles[siteId].checked = false;
      return;
    }
    const granted = await chrome.permissions.request({ origins: config.origins }).catch(() => true);
    if (!granted) {
      if (siteToggles[siteId]) siteToggles[siteId].checked = false;
      siteAdapterBadge.textContent = `${config.name} access was not granted`;
      return;
    }
    await updateSettings({ enabledSites: { ...currentSettings.enabledSites, [siteId]: true } });
    await registerSiteScript(siteId);
  } else {
    await chrome.scripting.unregisterContentScripts({ ids: [siteId] }).catch(() => undefined);
    await chrome.permissions.remove({ origins: config.origins }).catch(() => undefined);
    await updateSettings({ enabledSites: { ...currentSettings.enabledSites, [siteId]: false } });
  }
  await refreshView();
}

async function revokeEverything(): Promise<void> {
  await revokeConsent();
  await chrome.scripting.unregisterContentScripts().catch(() => undefined);
  await chrome.permissions.remove({ origins: Object.values(SITE_ACCESS).flatMap(site => site.origins) }).catch(() => undefined);
  lastMessages = [];
  investigationCard.style.display = "none";
  await refreshView(false);
}

btnGrantConsent.addEventListener("click", async () => {
  await grantConsent();
  try {
    await registerSiteScript("synthetic-fixture");
  } catch {}
  await refreshView(true);
});

btnTogglePause.addEventListener("click", async () => {
  await toggleScanning();
  await refreshView();
});

btnOpenSettings.addEventListener("click", () => {
  viewConsent.style.display = "none";
  viewActive.style.display = "none";
  viewSettings.style.display = "block";
});

btnCloseSettings.addEventListener("click", async () => {
  viewSettings.style.display = "none";
  await refreshView();
});

btnRevokeConsent.addEventListener("click", () => void revokeEverything());
btnRefreshScan.addEventListener("click", () => void requestTabScan());

btnDismissInv.addEventListener("click", () => {
  investigationCard.style.display = "none";
  btnOpenWebReport.style.display = "none";
});

toggleScanningActive.addEventListener("change", async () => {
  await updateSettings({ scanningEnabled: toggleScanningActive.checked });
  await refreshView();
});

for (const [siteId, toggle] of Object.entries(siteToggles)) {
  if (toggle) {
    toggle.addEventListener("change", () => void setSiteEnabled(siteId, toggle.checked));
  }
}

chrome.runtime.onMessage.addListener((message: ExtensionMessage) => {
  if (message.type === "DISPLAY_SCAN_RESULTS") {
    renderMessages(message.messages, message.siteAdapter);
  }
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.threatlens_settings) {
    void refreshView(false);
  }
});

chrome.tabs?.onActivated?.addListener(() => {
  void refreshView();
});

chrome.tabs?.onUpdated?.addListener((_tabId, changeInfo) => {
  if (changeInfo.status === "complete") {
    void refreshView();
  }
});

void refreshView();
