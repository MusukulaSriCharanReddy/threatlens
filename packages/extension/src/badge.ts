import type { PageScan } from "./types.js";

/** Shows how many concerning items the last scan of a tab found. */
export async function setScanBadge(tabId: number, scan: PageScan | null): Promise<void> {
  const flagged = scan?.items.filter(i => i.verdict === "dangerous" || i.verdict === "suspicious") ?? [];
  const dangerous = flagged.some(i => i.verdict === "dangerous");
  try {
    await chrome.action.setBadgeText({ tabId, text: flagged.length ? String(Math.min(flagged.length, 99)) : "" });
    if (flagged.length) await chrome.action.setBadgeBackgroundColor({ tabId, color: dangerous ? "#DC2626" : "#D97706" });
  } catch {
    // tab closed meanwhile
  }
}
