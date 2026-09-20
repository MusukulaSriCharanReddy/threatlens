import type { Severity, Verdict } from "@threatlens/core";

/** A signal trimmed down to what the side panel shows. */
export interface ItemSignal {
  id: string;
  severity: Severity;
  title: string;
}

/** One message-like block found on the page, already scanned on-device. */
export interface ScannedItem {
  /** Value of the `data-threatlens-id` attribute placed on the page element. */
  id: string;
  adapter: string;
  sender: string | null;
  subject: string | null;
  /** Short preview of the block text for display (<= 280 chars). */
  preview: string;
  /** Minimal excerpt sent to the server only if the user clicks Investigate (<= 1200 chars). */
  excerpt: string;
  linkCount: number;
  verdict: Verdict;
  score: number;
  signals: ItemSignal[];
  primaryUrl: string | null;
}

export interface PageScan {
  adapterId: string;
  adapterName: string;
  /** Origin + path only; the query string and fragment are dropped. */
  pageUrl: string;
  title: string;
  scannedAt: string;
  blocksScanned: number;
  /** Items worth showing, most concerning first. */
  items: ScannedItem[];
  /** Scanned blocks not listed: plain text with no findings, or beyond the item cap. */
  notListed: number;
}

export type SiteId = "gmail-web" | "whatsapp-web";

export interface ExtensionSettings {
  consentGranted: boolean;
  consentVersion: number;
  serverUrl: string;
  apiToken: string;
  autoScan: Record<SiteId, boolean>;
}

export type InvestigationErrorKind = "auth" | "rate_limit" | "unreachable" | "server" | "timeout" | "invalid";

export interface Investigation {
  key: string;
  origin: "item" | "context-menu";
  target: string | null;
  status: "submitting" | "queued" | "running" | "completed" | "failed" | "error";
  analysisId: string | null;
  serverUrl: string;
  verdict: Verdict | null;
  score: number | null;
  summary: string | null;
  signals: ItemSignal[];
  error: { kind: InvestigationErrorKind; message: string } | null;
  startedAt: number;
  updatedAt: number;
}

/** Runtime messages exchanged between extension contexts. */
export type RuntimeMessage =
  | { type: "threatlens:investigate"; key: string; url: string | null; message: string | null }
  | { type: "threatlens:auto-scan"; scan: PageScan }
  | { type: "threatlens:rescan-tab"; tabId: number };
