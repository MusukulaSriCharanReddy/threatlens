import type { ExtensionSettings } from "../types.js";

export const CONSENT_VERSION = 1;
export const DEFAULT_SERVER_URL = "http://localhost:8787";

export const DEFAULT_SETTINGS: ExtensionSettings = {
  consentGranted: false,
  consentVersion: CONSENT_VERSION,
  serverUrl: DEFAULT_SERVER_URL,
  apiToken: "",
  autoScan: { "gmail-web": false, "whatsapp-web": false }
};

const STORAGE_KEY = "settings";

export async function getSettings(): Promise<ExtensionSettings> {
  const stored = (await chrome.storage.local.get(STORAGE_KEY))[STORAGE_KEY] as Partial<ExtensionSettings> | undefined;
  const merged: ExtensionSettings = {
    ...DEFAULT_SETTINGS,
    ...stored,
    autoScan: { ...DEFAULT_SETTINGS.autoScan, ...(stored?.autoScan ?? {}) }
  };
  // Consent given for an older disclosure doesn't carry over.
  if (merged.consentVersion !== CONSENT_VERSION) merged.consentGranted = false;
  return merged;
}

export async function updateSettings(partial: Partial<ExtensionSettings>): Promise<ExtensionSettings> {
  const current = await getSettings();
  const next: ExtensionSettings = {
    ...current,
    ...partial,
    autoScan: { ...current.autoScan, ...(partial.autoScan ?? {}) }
  };
  await chrome.storage.local.set({ [STORAGE_KEY]: next });
  return next;
}

export function grantConsent(): Promise<ExtensionSettings> {
  return updateSettings({ consentGranted: true, consentVersion: CONSENT_VERSION });
}

/**
 * Validates and normalises a server base URL: http(s) only, no credentials,
 * no query or fragment, no trailing slash. Throws with a user-facing message.
 */
export function normalizeServerUrl(input: string): string {
  const value = input.trim();
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Enter a full URL, for example http://localhost:8787.");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("The server URL must start with http:// or https://.");
  if (url.username || url.password) throw new Error("Don't put credentials in the server URL. Use the API token field.");
  return `${url.origin}${url.pathname}`.replace(/\/+$/, "");
}
