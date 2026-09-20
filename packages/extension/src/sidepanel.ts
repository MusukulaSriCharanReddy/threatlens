import type { Verdict } from "@threatlens/core";
import { ApiError, getServerInfo, reportUrl } from "./api.js";
import { setScanBadge } from "./badge.js";
import { defang, plural, verdictLabel } from "./format.js";
import { INVESTIGATION_PREFIX, clearInvestigations, listInvestigations } from "./investigations.js";
import { AUTO_SCAN_SITES, disableAutoScan, enableAutoScan, reconcileAutoScan, revokeAllSiteAccess } from "./sites.js";
import { getSettings, grantConsent, normalizeServerUrl, updateSettings } from "./storage/settings.js";
import type { ExtensionSettings, Investigation, ItemSignal, PageScan, RuntimeMessage, ScannedItem, SiteId } from "./types.js";

/* ------------------------------------------------------------------ */
/* DOM helpers: everything from pages or the API goes in as textContent */
/* ------------------------------------------------------------------ */

type Child = Node | string | null | undefined | false;

function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: { class?: string; text?: string; title?: string; type?: string; onClick?: (e: MouseEvent) => void } = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (props.class) el.className = props.class;
  if (props.text !== undefined) el.textContent = props.text;
  if (props.title) el.title = props.title;
  if (props.type && el instanceof HTMLButtonElement) el.type = props.type as "button";
  if (props.onClick) (el as HTMLElement).addEventListener("click", props.onClick);
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    el.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return el;
}

const byId = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

const ui = {
  viewConsent: byId("view-consent"),
  viewActive: byId("view-active"),
  viewSettings: byId("view-settings"),
  btnSettings: byId<HTMLButtonElement>("btn-open-settings"),
  btnCloseSettings: byId<HTMLButtonElement>("btn-close-settings"),
  btnGrant: byId<HTMLButtonElement>("btn-grant-consent"),
  btnRescan: byId<HTMLButtonElement>("btn-rescan"),
  siteDot: byId("site-status-dot"),
  siteTitle: byId("site-title"),
  siteMeta: byId("site-meta"),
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

/* ------------------------------------------------------------------ */
/* State                                                               */
/* ------------------------------------------------------------------ */

let settings: ExtensionSettings;
let windowId: number | undefined;
let currentTabId: number | undefined;
let lastScan: PageScan | null = null;
let highlightedId: string | null = null;
let investigations: Investigation[] = [];
let scanSeq = 0;
/** Investigation slots inside item cards, keyed by investigation key. */
const invSlots = new Map<string, HTMLElement>();

type View = "consent" | "active" | "settings";

function showView(view: View): void {
  ui.viewConsent.hidden = view !== "consent";
  ui.viewActive.hidden = view !== "active";
  ui.viewSettings.hidden = view !== "settings";
  ui.btnSettings.hidden = view === "consent";
  if (view === "settings") fillSettingsForm();
}

function setNotice(el: HTMLElement, kind: "info" | "ok" | "error" | null, message = ""): void {
  el.hidden = !kind;
  el.className = kind ? `notice notice-${kind}` : "notice";
  el.textContent = message;
}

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
  setSiteBar("scanning", "Scanning…", "");
  try {
    await chrome.scripting.executeScript({ target: { tabId }, files: ["dist/content.js"] });
    const [injection] = await chrome.scripting.executeScript({
      target: { tabId },
      func: () => window.__threatlens?.scan() ?? null
    });
    if (seq !== scanSeq) return;
    const scan = (injection?.result ?? null) as PageScan | null;
    if (!scan) {
      renderScanError("This page type isn't supported.");
      return;
    }
    renderScan(scan);
    await setScanBadge(tabId, scan);
  } catch (error) {
    if (seq !== scanSeq) return;
    renderScanError(describeInjectionError(error));
  }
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
    if (!ok) ui.siteMeta.textContent = "That item is no longer on the page. Rescan to refresh.";
  }
  if (lastScan) renderScan(lastScan);
}

/* ------------------------------------------------------------------ */
/* Rendering                                                           */
/* ------------------------------------------------------------------ */

const VERDICT_CLASS: Record<Verdict, string> = {
  dangerous: "v-dangerous",
  suspicious: "v-suspicious",
  inconclusive: "v-inconclusive",
  low_risk: "v-low"
};

function verdictTag(verdict: Verdict, score: number | null): HTMLElement {
  return h("span", { class: `verdict-tag ${VERDICT_CLASS[verdict]}` }, verdictLabel(verdict), score !== null ? h("span", { class: "score", text: ` ${score}` }) : null);
}

function signalList(signals: ItemSignal[]): HTMLElement | null {
  if (!signals.length) return null;
  return h("ul", { class: "signal-list" }, ...signals.map(s => h("li", { class: `sev-${s.severity}`, title: s.severity }, h("span", { class: "sev-dot" }), s.title)));
}

function setSiteBar(state: "scanning" | "ok" | "warn" | "danger" | "error", title: string, meta: string): void {
  ui.siteDot.className = `status-dot dot-${state}`;
  ui.siteTitle.textContent = title;
  ui.siteMeta.textContent = meta;
}

function renderScanError(message: string): void {
  lastScan = null;
  invSlots.clear();
  setSiteBar("error", "Not scanned", "");
  ui.results.replaceChildren(h("div", { class: "empty-state" }, h("p", { text: "Nothing to show for this tab" }), h("span", { class: "hint", text: message })));
}

function itemKey(scan: PageScan, item: ScannedItem): string {
  return `item:${scan.pageUrl}#${item.id}`;
}

function renderScan(scan: PageScan): void {
  lastScan = scan;
  invSlots.clear();
  const flagged = scan.items.filter(i => i.verdict === "dangerous" || i.verdict === "suspicious");
  const state = scan.items.some(i => i.verdict === "dangerous") ? "danger" : flagged.length ? "warn" : "ok";
  const where = scan.adapterId === "generic-web" ? scan.title || scan.pageUrl : `${scan.adapterName}${scan.title ? ` · ${scan.title}` : ""}`;
  setSiteBar(
    state,
    where || "Current tab",
    `${plural(scan.blocksScanned, "block")} checked · ${flagged.length ? `${flagged.length} flagged` : "nothing flagged"} · ${new Date(scan.scannedAt).toLocaleTimeString()}`
  );

  if (!scan.items.length) {
    ui.results.replaceChildren(
      h(
        "div",
        { class: "empty-state" },
        h("p", { text: "No links or warning signs found" }),
        h("span", { class: "hint", text: "ThreatLens checked the visible text on this page. Use Rescan after new messages load." })
      )
    );
    return;
  }

  const cards = scan.items.map(item => renderItem(scan, item));
  const footer = scan.notListed
    ? h("p", { class: "list-footnote", text: `${plural(scan.notListed, "other block")} had no links or warning signs and aren't listed.` })
    : null;
  ui.results.replaceChildren(...cards, ...(footer ? [footer] : []));
  renderInvestigations();
}

function renderItem(scan: PageScan, item: ScannedItem): HTMLElement {
  const key = itemKey(scan, item);
  const heading = item.sender ?? item.subject ?? (item.adapter === "generic-web" ? "Page content" : "Message");
  const slot = h("div", { class: "inv-slot" });
  invSlots.set(key, slot);
  const running = investigations.some(i => i.key === key && isActive(i));

  return h(
    "article",
    { class: `message-card ${VERDICT_CLASS[item.verdict]}` },
    h("div", { class: "msg-header" }, h("span", { class: "msg-sender", text: heading, title: heading }), verdictTag(item.verdict, item.score)),
    item.sender && item.subject ? h("div", { class: "msg-subject", text: item.subject }) : null,
    item.preview ? h("p", { class: "msg-preview", text: item.preview }) : null,
    signalList(item.signals.slice(0, 3)),
    item.primaryUrl
      ? h(
          "div",
          { class: "msg-link-box", title: "Shown defanged so it can't be clicked" },
          defang(item.primaryUrl),
          item.linkCount > 1 ? h("span", { class: "more-links", text: ` +${item.linkCount - 1} more` }) : null
        )
      : null,
    h(
      "div",
      { class: "msg-actions" },
      h("button", { class: "btn-highlight", type: "button", text: highlightedId === item.id ? "Hide on page" : "Show on page", onClick: () => void toggleHighlight(item) }),
      h("button", {
        class: "btn-investigate",
        type: "button",
        text: running ? "Investigating…" : "Investigate",
        title: "Send this link and a short excerpt to your ThreatLens server",
        onClick: e => void investigate(key, item, e.currentTarget as HTMLButtonElement)
      })
    ),
    slot
  );
}

function isActive(inv: Investigation): boolean {
  return inv.status === "submitting" || inv.status === "queued" || inv.status === "running";
}

const STATUS_TEXT: Record<Investigation["status"], string> = {
  submitting: "Sending to your server…",
  queued: "Queued on your server…",
  running: "Analyzing…",
  completed: "Analysis complete",
  failed: "Analysis failed",
  error: "Couldn't complete"
};

function renderInvestigation(inv: Investigation, onDismiss?: () => void): HTMLElement {
  const card = h("div", { class: `inv-result inv-${inv.status}` });
  const header = h(
    "div",
    { class: "inv-header" },
    h("div", { class: "inv-title-row" }, isActive(inv) ? h("span", { class: "radar-dot" }) : null, h("span", { class: "card-title", text: STATUS_TEXT[inv.status] })),
    inv.verdict ? verdictTag(inv.verdict, inv.score) : null
  );
  card.append(header);
  if (inv.target && inv.origin === "context-menu") card.append(h("div", { class: "msg-link-box", text: defang(inv.target) }));
  if (inv.summary) card.append(h("p", { class: "inv-summary", text: inv.summary }));
  const signals = signalList(inv.signals);
  if (signals) card.append(signals);

  if (inv.error) {
    card.append(h("p", { class: "notice notice-error", text: inv.error.message }));
    if (inv.error.kind === "auth" || inv.error.kind === "unreachable") {
      card.append(h("button", { class: "secondary-btn", type: "button", text: "Open settings", onClick: () => showView("settings") }));
    }
  }

  const actions = h("div", { class: "msg-actions" });
  if (inv.analysisId) {
    const id = inv.analysisId;
    actions.append(
      h("button", {
        class: "btn-investigate",
        type: "button",
        text: "Open full report",
        onClick: () => void chrome.tabs.create({ url: reportUrl(inv.serverUrl, id) })
      })
    );
  }
  if (onDismiss) actions.append(h("button", { class: "btn-highlight", type: "button", text: "Dismiss", onClick: onDismiss }));
  if (actions.childElementCount) card.append(actions);
  return card;
}

function renderInvestigations(): void {
  for (const [key, slot] of invSlots) {
    const inv = investigations.find(i => i.key === key);
    slot.replaceChildren(...(inv ? [renderInvestigation(inv)] : []));
  }

  const linkChecks = investigations.filter(i => i.origin === "context-menu").slice(0, 3);
  ui.linkChecks.replaceChildren(
    ...linkChecks.map(inv =>
      h(
        "div",
        { class: "card investigation-card" },
        h("div", { class: "card-kicker", text: "Link check" }),
        renderInvestigation(inv, () => void chrome.storage.session.remove(INVESTIGATION_PREFIX + inv.key))
      )
    )
  );
}

async function refreshInvestigations(): Promise<void> {
  investigations = await listInvestigations();
  // Re-rendering the scan also refreshes each item's Investigate button state.
  if (lastScan && !ui.viewActive.hidden) renderScan(lastScan);
  else renderInvestigations();
}

async function investigate(key: string, item: ScannedItem, button: HTMLButtonElement): Promise<void> {
  button.disabled = true;
  button.textContent = "Investigating…";
  const message: RuntimeMessage = { type: "threatlens:investigate", key, url: item.primaryUrl, message: item.excerpt || null };
  const response = (await chrome.runtime.sendMessage(message).catch(() => null)) as { ok: boolean; error?: string } | null;
  if (!response?.ok) {
    button.disabled = false;
    button.textContent = "Investigate";
    const slot = invSlots.get(key);
    slot?.replaceChildren(h("p", { class: "notice notice-error", text: response?.error ?? "Couldn't start the investigation." }));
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

ui.btnTest.addEventListener("click", async () => {
  let values: { serverUrl: string; apiToken: string };
  try {
    values = readServerForm();
  } catch (error) {
    setNotice(ui.serverStatus, "error", error instanceof Error ? error.message : "Invalid server URL.");
    return;
  }
  ui.btnTest.disabled = true;
  setNotice(ui.serverStatus, "info", "Connecting…");
  try {
    const info = await getServerInfo(values);
    if (info?.name !== "threatlens") {
      setNotice(ui.serverStatus, "error", "Something answered at that address, but it isn't a ThreatLens server.");
      return;
    }
    const parts = [
      `Connected to ThreatLens ${info.version}.`,
      `VirusTotal ${info.integrations.virustotal ? "on" : "off"}.`,
      `AI summary ${info.integrations.ai ? `on${info.integrations.aiModel ? ` (${info.integrations.aiModel})` : ""}` : "off"}.`
    ];
    if (info.authRequired && !values.apiToken) {
      setNotice(ui.serverStatus, "error", `${parts.join(" ")} This server requires an API token; add one to investigate.`);
      return;
    }
    if (info.authRequired) parts.push("Token required.");
    const saved = settings.serverUrl === values.serverUrl && settings.apiToken === values.apiToken;
    setNotice(ui.serverStatus, "ok", `${parts.join(" ")}${saved ? "" : " Remember to save."}`);
  } catch (error) {
    setNotice(ui.serverStatus, "error", error instanceof ApiError || error instanceof Error ? error.message : "Connection failed.");
  } finally {
    ui.btnTest.disabled = false;
  }
});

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
      ui.btnRevoke.textContent = "Revoke consent & clear data";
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
  ui.btnRevoke.textContent = "Revoke consent & clear data";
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
ui.btnSettings.addEventListener("click", () => showView(ui.viewSettings.hidden ? "settings" : settings.consentGranted ? "active" : "consent"));
ui.btnCloseSettings.addEventListener("click", () => showView(settings.consentGranted ? "active" : "consent"));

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
  renderInvestigations();
  if (!settings.consentGranted) {
    showView("consent");
    return;
  }
  showView("active");
  await scanCurrentTab();
}

void init();
