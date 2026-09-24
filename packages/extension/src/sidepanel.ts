import type { ServerInfo } from "@threatlens/core";
import { getServerInfo, reportUrl } from "./api.js";
import { setScanBadge } from "./badge.js";
import { INVESTIGATION_PREFIX, clearInvestigations, listInvestigations } from "./investigations.js";
import { AUTO_SCAN_SITES, disableAutoScan, enableAutoScan, reconcileAutoScan, revokeAllSiteAccess } from "./sites.js";
import { getSettings, grantConsent, normalizeServerUrl, updateSettings } from "./storage/settings.js";
import type { ExtensionSettings, Investigation, PageScan, RuntimeMessage, ScannedItem, SiteId } from "./types.js";
import { h, hydrateIcons } from "./ui/dom.js";
import { emptyState, linkCheckCard, refreshSlot, scanResults, scanSummary, type RenderContext } from "./ui/render.js";

const byId = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

const ui = {
  viewConsent: byId("view-consent"),
  viewActive: byId("view-active"),
  viewSettings: byId("view-settings"),
  btnSettings: byId<HTMLButtonElement>("btn-open-settings"),
  btnCloseSettings: byId<HTMLButtonElement>("btn-close-settings"),
  btnGrant: byId<HTMLButtonElement>("btn-grant-consent"),
  btnRescan: byId<HTMLButtonElement>("btn-rescan"),
  summary: byId("page-summary"),
  results: byId("scan-results"),
  linkChecks: byId("link-checks"),
  serverForm: byId<HTMLFormElement>("server-form"),
  inputServer: byId<HTMLInputElement>("input-server-url"),
  inputToken: byId<HTMLInputElement>("input-api-token"),
  btnTest: byId<HTMLButtonElement>("btn-test-server"),
  serverStatus: byId("server-status"),
  sitesStatus: byId("sites-status"),
  btnRevoke: byId<HTMLButtonElement>("btn-revoke-consent"),
  siteToggles: {
    "gmail-web": byId<HTMLInputElement>("toggle-gmail-web"),
    "whatsapp-web": byId<HTMLInputElement>("toggle-whatsapp-web")
  } satisfies Record<SiteId, HTMLInputElement>
};

hydrateIcons();

/* ------------------------------------------------------------------ */
/* State                                                               */
/* ------------------------------------------------------------------ */

let settings: ExtensionSettings;
let windowId: number | undefined;
let currentTabId: number | undefined;
let lastScan: PageScan | null = null;
let highlightedId: string | null = null;
let fineOpen = false;
let investigations: Investigation[] = [];
let scanSeq = 0;
/** Investigation slots inside result items, keyed by investigation key. */
let invSlots = new Map<string, HTMLElement>();

type View = "consent" | "active" | "settings";

function showView(view: View): void {
  ui.viewConsent.hidden = view !== "consent";
  ui.viewActive.hidden = view !== "active";
  ui.viewSettings.hidden = view !== "settings";
  ui.btnSettings.hidden = view === "consent";
  ui.btnSettings.setAttribute("aria-pressed", String(view === "settings"));
  ui.btnRescan.hidden = view !== "active";
  if (view === "settings") fillSettingsForm();
}

const NOTICE_CLASS = { info: "notice", ok: "notice tone-safe", error: "notice tone-danger" } as const;

function setNotice(el: HTMLElement, kind: "info" | "ok" | "error" | null, message = ""): void {
  el.hidden = !kind;
  el.className = NOTICE_CLASS[kind ?? "info"];
  el.textContent = message;
}

const ctx: RenderContext = {
  get highlightedId() {
    return highlightedId;
  },
  get investigations() {
    return investigations;
  },
  onHighlight: item => void toggleHighlight(item),
  onInvestigate: (key, item, button) => void investigate(key, item, button),
  onOpenReport: inv => {
    if (inv.analysisId) void chrome.tabs.create({ url: reportUrl(inv.serverUrl, inv.analysisId) });
  },
  onOpenSettings: () => showView("settings"),
  onDismiss: inv => void chrome.storage.session.remove(INVESTIGATION_PREFIX + inv.key)
};

/* ------------------------------------------------------------------ */
/* Scanning the current tab                                            */
/* ------------------------------------------------------------------ */

async function activeTabId(): Promise<number | undefined> {
  const [tab] = await chrome.tabs.query({ active: true, ...(windowId !== undefined ? { windowId } : { currentWindow: true }) });
  return tab?.id;
}

function describeInjectionError(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  if (/chrome:\/\/|chrome-extension:\/\/|extensions gallery|webstore|edge:\/\/|about:|devtools/i.test(message)) {
    return "Browser pages and the Chrome Web Store can't be scanned.";
  }
  if (/permission|cannot access/i.test(message)) {
    return "ThreatLens hasn't been given access to this tab. Click the ThreatLens toolbar button (Alt+Shift+T) while on it to scan.";
  }
  if (/no tab|tab was closed|frame/i.test(message)) return "This tab isn't available to scan.";
  return "This page couldn't be scanned.";
}

/** Injects the content script and asks it for an on-device scan of the page. */
async function scanTab(tabId: number): Promise<PageScan | null> {
  await chrome.scripting.executeScript({ target: { tabId }, files: ["dist/content.js"] });
  const [injection] = await chrome.scripting.executeScript({
    target: { tabId },
    func: () => window.__threatlens?.scan() ?? null
  });
  return (injection?.result ?? null) as PageScan | null;
}

async function showTabScan(tabId: number, seq: number): Promise<void> {
  try {
    const scan = await scanTab(tabId);
    if (seq !== scanSeq) return;
    if (!scan) {
      renderScanError("This page type isn't supported.");
      return;
    }
    renderScan(scan);
    await setScanBadge(tabId, scan);
  } catch (error) {
    if (seq === scanSeq) renderScanError(describeInjectionError(error));
  }
}

async function scanCurrentTab(): Promise<void> {
  if (!settings?.consentGranted) return;
  const seq = ++scanSeq;
  const tabId = await activeTabId();
  if (seq !== scanSeq) return;
  currentTabId = tabId;
  highlightedId = null;
  if (tabId === undefined) {
    renderScanError("No active tab.");
    return;
  }
  ui.summary.textContent = "Checking this page…";
  ui.btnRescan.classList.add("is-busy");
  await showTabScan(tabId, seq);
  if (seq === scanSeq) ui.btnRescan.classList.remove("is-busy");
}

async function callPage<T>(func: (...args: string[]) => T, ...args: string[]): Promise<T | null> {
  if (currentTabId === undefined) return null;
  try {
    const [res] = await chrome.scripting.executeScript({ target: { tabId: currentTabId }, func, args });
    return (res?.result ?? null) as T | null;
  } catch {
    return null;
  }
}

async function toggleHighlight(item: ScannedItem): Promise<void> {
  if (highlightedId === item.id) {
    await callPage(() => window.__threatlens?.clearHighlights() ?? 0);
    highlightedId = null;
  } else {
    const ok = await callPage((id: string) => window.__threatlens?.highlight(id) ?? false, item.id);
    highlightedId = ok ? item.id : null;
    if (!ok) ui.summary.textContent = "That item is no longer on the page. Rescan to refresh.";
  }
  if (lastScan) renderScan(lastScan, false);
}

/* ------------------------------------------------------------------ */
/* Rendering                                                           */
/* ------------------------------------------------------------------ */

function renderScanError(message: string): void {
  lastScan = null;
  invSlots = new Map();
  ui.summary.textContent = "This tab wasn't scanned";
  ui.results.replaceChildren(emptyState("help-circle", "Nothing to show for this tab", message));
}

function renderScan(scan: PageScan, updateSummary = true): void {
  lastScan = scan;
  if (updateSummary) ui.summary.textContent = scanSummary(scan);
  const { nodes, slots } = scanResults(scan, ctx, fineOpen);
  invSlots = slots;
  ui.results.replaceChildren(...nodes);
  ui.results.querySelector("details.fine")?.addEventListener("toggle", e => {
    fineOpen = (e.currentTarget as HTMLDetailsElement).open;
  });
}

function renderLinkChecks(): void {
  ui.linkChecks.replaceChildren(...investigations.filter(i => i.origin === "context-menu").slice(0, 3).map(inv => linkCheckCard(inv, ctx)));
}

async function refreshInvestigations(): Promise<void> {
  investigations = await listInvestigations();
  renderLinkChecks();
  // Re-rendering the list also refreshes each item's Investigate button state.
  if (lastScan && !ui.viewActive.hidden) renderScan(lastScan, false);
  else for (const [key, slot] of invSlots) refreshSlot(slot, investigations.find(i => i.key === key), ctx);
}

async function investigate(key: string, item: ScannedItem, button: HTMLButtonElement): Promise<void> {
  button.disabled = true;
  button.textContent = "Investigating…";
  const message: RuntimeMessage = { type: "threatlens:investigate", key, url: item.primaryUrl, message: item.excerpt || null };
  const response = (await chrome.runtime.sendMessage(message).catch(() => null)) as { ok: boolean; error?: string } | null;
  if (!response?.ok) {
    button.disabled = false;
    button.textContent = "Investigate";
    invSlots.get(key)?.replaceChildren(h("p", { class: "notice tone-danger", text: response?.error ?? "Couldn't start the investigation." }));
  }
}

/* ------------------------------------------------------------------ */
/* Settings                                                            */
/* ------------------------------------------------------------------ */

function fillSettingsForm(): void {
  ui.inputServer.value = settings.serverUrl;
  ui.inputToken.value = settings.apiToken;
  for (const site of Object.keys(ui.siteToggles) as SiteId[]) ui.siteToggles[site].checked = settings.autoScan[site];
  setNotice(ui.serverStatus, null);
  setNotice(ui.sitesStatus, null);
}

function readServerForm(): { serverUrl: string; apiToken: string } {
  return { serverUrl: normalizeServerUrl(ui.inputServer.value), apiToken: ui.inputToken.value.trim() };
}

ui.serverForm.addEventListener("submit", async e => {
  e.preventDefault();
  try {
    const values = readServerForm();
    settings = await updateSettings(values);
    ui.inputServer.value = settings.serverUrl;
    setNotice(ui.serverStatus, "ok", "Saved.");
  } catch (error) {
    setNotice(ui.serverStatus, "error", error instanceof Error ? error.message : "Couldn't save.");
  }
});

function errorMessage(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback;
}

function describeServer(info: ServerInfo): string[] {
  const { virustotal, ai, aiModel } = info.integrations;
  const model = aiModel ? ` (${aiModel})` : "";
  return [`Connected to ThreatLens ${info.version}.`, `VirusTotal ${virustotal ? "on" : "off"}.`, `AI summary ${ai ? `on${model}` : "off"}.`];
}

/** Notice text and tone for a successful /api/info answer. */
function connectionResult(info: ServerInfo, values: { serverUrl: string; apiToken: string }): ["ok" | "error", string] {
  if (info?.name !== "threatlens") return ["error", "Something answered at that address, but it isn't a ThreatLens server."];
  const parts = describeServer(info);
  if (info.authRequired && !values.apiToken) return ["error", `${parts.join(" ")} This server requires an API token; add one to investigate.`];
  if (info.authRequired) parts.push("Token required.");
  const saved = settings.serverUrl === values.serverUrl && settings.apiToken === values.apiToken;
  return ["ok", `${parts.join(" ")}${saved ? "" : " Remember to save."}`];
}

async function testConnection(): Promise<void> {
  let values: { serverUrl: string; apiToken: string };
  try {
    values = readServerForm();
  } catch (error) {
    setNotice(ui.serverStatus, "error", errorMessage(error, "Invalid server URL."));
    return;
  }
  ui.btnTest.disabled = true;
  setNotice(ui.serverStatus, "info", "Connecting…");
  try {
    const [tone, message] = connectionResult(await getServerInfo(values), values);
    setNotice(ui.serverStatus, tone, message);
  } catch (error) {
    setNotice(ui.serverStatus, "error", errorMessage(error, "Connection failed."));
  } finally {
    ui.btnTest.disabled = false;
  }
}

ui.btnTest.addEventListener("click", () => void testConnection());

for (const site of Object.keys(ui.siteToggles) as SiteId[]) {
  const toggle = ui.siteToggles[site];
  toggle.addEventListener("change", () => {
    // enableAutoScan must be the first call in the gesture (permissions.request).
    const task = toggle.checked ? enableAutoScan(site) : disableAutoScan(site).then(() => true);
    void task
      .then(async ok => {
        settings = await getSettings();
        toggle.checked = settings.autoScan[site];
        if (!ok) setNotice(ui.sitesStatus, "error", `Chrome didn't grant access to ${AUTO_SCAN_SITES[site].name}, so automatic scanning stays off.`);
        else setNotice(ui.sitesStatus, "ok", `Automatic scanning ${toggle.checked ? "on" : "off"} for ${AUTO_SCAN_SITES[site].name}.${toggle.checked ? " Reload open tabs of that site to start." : ""}`);
      })
      .catch(error => {
        toggle.checked = !toggle.checked;
        setNotice(ui.sitesStatus, "error", error instanceof Error ? error.message : "Couldn't change that setting.");
      });
  });
}

let revokeArmed: ReturnType<typeof setTimeout> | undefined;
ui.btnRevoke.addEventListener("click", async () => {
  if (!revokeArmed) {
    ui.btnRevoke.textContent = "Click again to confirm";
    revokeArmed = setTimeout(() => {
      revokeArmed = undefined;
      ui.btnRevoke.textContent = "Revoke consent and clear data";
    }, 4000);
    return;
  }
  clearTimeout(revokeArmed);
  revokeArmed = undefined;
  ui.btnRevoke.disabled = true;
  await callPage(() => window.__threatlens?.cleanup());
  if (currentTabId !== undefined) await setScanBadge(currentTabId, null);
  await revokeAllSiteAccess().catch(() => undefined);
  await chrome.storage.local.clear();
  await clearInvestigations();
  settings = await getSettings();
  lastScan = null;
  investigations = [];
  ui.results.replaceChildren();
  ui.linkChecks.replaceChildren();
  ui.btnRevoke.disabled = false;
  ui.btnRevoke.textContent = "Revoke consent and clear data";
  showView("consent");
});

/* ------------------------------------------------------------------ */
/* Wiring                                                              */
/* ------------------------------------------------------------------ */

ui.btnGrant.addEventListener("click", async () => {
  settings = await grantConsent();
  await reconcileAutoScan().catch(() => undefined);
  showView("active");
  await scanCurrentTab();
});

ui.btnRescan.addEventListener("click", () => void scanCurrentTab());
const homeView = (): View => (settings.consentGranted ? "active" : "consent");
ui.btnSettings.addEventListener("click", () => showView(ui.viewSettings.hidden ? "settings" : homeView()));
ui.btnCloseSettings.addEventListener("click", () => showView(homeView()));

chrome.runtime.onMessage.addListener((raw: unknown, sender) => {
  if (sender.id !== chrome.runtime.id || !settings?.consentGranted) return;
  const message = raw as RuntimeMessage;
  if (message.type === "threatlens:rescan-tab") {
    void scanCurrentTab();
  } else if (message.type === "threatlens:auto-scan" && sender.tab?.id !== undefined && sender.tab.id === currentTabId && !highlightedId) {
    renderScan(message.scan);
  }
});

chrome.tabs.onActivated.addListener(info => {
  if (windowId === undefined || info.windowId === windowId) void scanCurrentTab();
});

chrome.tabs.onUpdated.addListener((tabId, change) => {
  if (tabId === currentTabId && change.status === "complete") void scanCurrentTab();
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "session" && Object.keys(changes).some(k => k.startsWith(INVESTIGATION_PREFIX))) void refreshInvestigations();
});

async function init(): Promise<void> {
  windowId = (await chrome.windows.getCurrent().catch(() => undefined))?.id;
  settings = await getSettings();
  investigations = await listInvestigations();
  renderLinkChecks();
  if (!settings.consentGranted) {
    showView("consent");
    return;
  }
  showView("active");
  await scanCurrentTab();
}

void init();
