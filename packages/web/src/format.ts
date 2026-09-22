import type { ProfileName, Severity, SignalCategory, StageName, StageState, UserLabel, Verdict } from "@threatlens/core";

/**
 * Makes an indicator non-clickable and non-resolvable when displayed or copied:
 * `https://evil.com/a` becomes `hxxps://evil[.]com/a`, `a@evil.com` becomes `a@evil[.]com`.
 * Already-defanged parts are left alone.
 */
export function defang(value: string): string {
  const match = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)(.*)$/is.exec(value);
  if (match) {
    const [, scheme = "", authority = "", rest = ""] = match;
    const safeScheme = scheme.replace(/^http/i, m => (m === "HTTP" ? "HXXP" : "hxxp"));
    return `${safeScheme}://${defangHost(authority)}${rest}`;
  }
  const cut = value.search(/[/?#]/);
  if (cut === -1) return defangHost(value);
  return defangHost(value.slice(0, cut)) + value.slice(cut);
}

function defangHost(host: string): string {
  return host.replace(/(?<!\[)\.(?!\])/g, "[.]");
}

const NUMBER = new Intl.NumberFormat();

export function formatNumber(n: number): string {
  return NUMBER.format(n);
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

const DATE_TIME = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const RELATIVE = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : DATE_TIME.format(d);
}

export function formatRelative(iso: string, now = Date.now()): string {
  const d = new Date(iso).getTime();
  if (Number.isNaN(d)) return iso;
  const seconds = Math.round((d - now) / 1000);
  const abs = Math.abs(seconds);
  if (abs < 45) return "just now";
  if (abs < 3600) return RELATIVE.format(Math.round(seconds / 60), "minute");
  if (abs < 86400) return RELATIVE.format(Math.round(seconds / 3600), "hour");
  if (abs < 86400 * 7) return RELATIVE.format(Math.round(seconds / 86400), "day");
  return DATE_TIME.format(new Date(d));
}

export const STAGE_ORDER: StageName[] = ["url", "message", "fetch", "page", "cloaking", "reputation", "ai"];

export const STAGE_LABEL: Record<StageName, string> = {
  url: "URL structure",
  message: "Message text",
  fetch: "Fetch as three profiles",
  page: "Page content",
  cloaking: "Cloaking comparison",
  reputation: "VirusTotal reputation",
  ai: "AI summary"
};

export const STATE_LABEL: Record<StageState, string> = {
  pending: "Pending",
  running: "Running",
  complete: "Complete",
  partial: "Partial",
  skipped: "Skipped",
  failed: "Failed",
  not_applicable: "Not applicable"
};

export type Tone = "danger" | "warn" | "safe" | "neutral" | "brand";

/** Maps a stage state to a tone used for CSS classes. */
export const STATE_TONE: Record<StageState, Tone> = {
  pending: "neutral",
  running: "brand",
  complete: "safe",
  partial: "warn",
  skipped: "neutral",
  failed: "danger",
  not_applicable: "neutral"
};

export const VERDICT_TONE: Record<Verdict, Tone> = {
  dangerous: "danger",
  suspicious: "warn",
  low_risk: "safe",
  inconclusive: "neutral"
};

export const SEVERITY_TONE: Record<Severity, Tone> = {
  critical: "danger",
  high: "danger",
  medium: "warn",
  low: "neutral",
  info: "neutral"
};

/** True when a history target reads as a URL or domain (shown in mono) rather than message prose. */
export function looksLikeUrl(value: string): boolean {
  const v = value.trim();
  if (!v || /\s/.test(v)) return false;
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(v) || /^[^/@]+(\[\.\]|\.)[a-z]{2,63}([/:?#]|$)/i.test(v);
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info"
};

export const CATEGORY_LABEL: Record<SignalCategory, string> = {
  url: "URL",
  message: "Message",
  page: "Page content",
  redirect: "Redirects",
  cloaking: "Cloaking",
  brand: "Brand impersonation",
  reputation: "Reputation"
};

export const USER_LABELS: UserLabel[] = ["confirmed_malicious", "false_positive", "benign", "needs_review"];

export const USER_LABEL_TEXT: Record<UserLabel, string> = {
  confirmed_malicious: "Confirmed malicious",
  false_positive: "False positive",
  benign: "Benign",
  needs_review: "Needs review"
};

export const PROFILE_LABEL: Record<ProfileName, string> = {
  crawler: "Crawler",
  desktop: "Desktop",
  mobile: "Mobile"
};

const URLISH = /\b(?:[a-z][a-z0-9+.-]*:\/\/[^\s<>"']+|(?:[a-z0-9-]+\.)+[a-z]{2,63}\b(?:\/[^\s<>"']*)?)/gi;

/** Defangs every URL- or domain-like token inside free text, leaving the prose alone. */
export function defangText(text: string): string {
  return text.replace(URLISH, m => defang(m));
}
