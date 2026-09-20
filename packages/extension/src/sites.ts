import { getSettings, updateSettings } from "./storage/settings.js";
import type { SiteId } from "./types.js";

/** Sites the user can opt into automatic scanning for. */
export const AUTO_SCAN_SITES: Record<SiteId, { name: string; origins: string[] }> = {
  "gmail-web": { name: "Gmail", origins: ["https://mail.google.com/*"] },
  "whatsapp-web": { name: "WhatsApp Web", origins: ["https://web.whatsapp.com/*"] }
};

const scriptId = (site: SiteId) => `threatlens-auto-${site}`;

async function registered(): Promise<Set<string>> {
  const scripts = await chrome.scripting.getRegisteredContentScripts();
  return new Set(scripts.map(s => s.id));
}

async function register(site: SiteId): Promise<void> {
  if ((await registered()).has(scriptId(site))) return;
  await chrome.scripting.registerContentScripts([
    {
      id: scriptId(site),
      matches: AUTO_SCAN_SITES[site].origins,
      js: ["dist/content.js"],
      runAt: "document_idle",
      persistAcrossSessions: true
    }
  ]);
}

async function unregister(site: SiteId): Promise<void> {
  if (!(await registered()).has(scriptId(site))) return;
  await chrome.scripting.unregisterContentScripts({ ids: [scriptId(site)] });
}

/**
 * Must be called straight from a click handler: `permissions.request`
 * needs the user gesture, so nothing may be awaited before it.
 */
export async function enableAutoScan(site: SiteId): Promise<boolean> {
  const granted = await chrome.permissions.request({ origins: AUTO_SCAN_SITES[site].origins });
  if (!granted) return false;
  await register(site);
  await updateSettings({ autoScan: { [site]: true } as Record<SiteId, boolean> });
  return true;
}

export async function disableAutoScan(site: SiteId): Promise<void> {
  await unregister(site);
  await chrome.permissions.remove({ origins: AUTO_SCAN_SITES[site].origins }).catch(() => false);
  await updateSettings({ autoScan: { [site]: false } as Record<SiteId, boolean> });
}

/** Brings registrations in line with settings, consent and granted permissions. */
export async function reconcileAutoScan(): Promise<void> {
  const settings = await getSettings();
  for (const site of Object.keys(AUTO_SCAN_SITES) as SiteId[]) {
    const hasPermission = await chrome.permissions.contains({ origins: AUTO_SCAN_SITES[site].origins });
    const want = settings.consentGranted && settings.autoScan[site] && hasPermission;
    if (want) await register(site);
    else {
      await unregister(site);
      if (settings.autoScan[site] && !hasPermission) await updateSettings({ autoScan: { [site]: false } as Record<SiteId, boolean> });
    }
  }
}

/** Revokes everything: registrations and every optional host permission. */
export async function revokeAllSiteAccess(): Promise<void> {
  const scripts = await chrome.scripting.getRegisteredContentScripts();
  if (scripts.length) await chrome.scripting.unregisterContentScripts({ ids: scripts.map(s => s.id) });
  const { origins = [] } = await chrome.permissions.getAll();
  if (origins.length) await chrome.permissions.remove({ origins }).catch(() => false);
}
