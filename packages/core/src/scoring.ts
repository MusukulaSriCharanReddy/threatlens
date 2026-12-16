import type { Severity, Signal, Verdict } from "./schemas.js";

/** Probability-style weight per severity; combined as 1 - Π(1 - w). */
export const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 0,
  low: 0.1,
  medium: 0.25,
  high: 0.5,
  critical: 0.85
};

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export function sortSignals(signals: Signal[]): Signal[] {
  return [...signals].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
}

/** Drops duplicate rule ids, keeping the most severe instance. */
export function dedupeSignals(signals: Signal[]): Signal[] {
  const byId = new Map<string, Signal>();
  for (const s of sortSignals(signals)) {
    if (!byId.has(s.id)) byId.set(s.id, s);
  }
  return [...byId.values()];
}

export function riskScore(signals: Signal[]): number {
  const remaining = signals.reduce((acc, s) => acc * (1 - SEVERITY_WEIGHT[s.severity]), 1);
  return Math.round((1 - remaining) * 100);
}

export interface VerdictOptions {
  /**
   * Whether we gathered enough evidence to call something low risk.
   * False when the page couldn't be fetched and no reputation data exists.
   */
  sufficientCoverage: boolean;
}

export const DANGEROUS_THRESHOLD = 70;
export const SUSPICIOUS_THRESHOLD = 30;

export function verdictFor(score: number, signals: Signal[], opts: VerdictOptions): Verdict {
  const hasCritical = signals.some(s => s.severity === "critical");
  if (hasCritical || score >= DANGEROUS_THRESHOLD) return "dangerous";
  if (score >= SUSPICIOUS_THRESHOLD) return "suspicious";
  if (!opts.sufficientCoverage) return "inconclusive";
  return "low_risk";
}

export const VERDICT_LABEL: Record<Verdict, string> = {
  dangerous: "Dangerous",
  suspicious: "Suspicious",
  low_risk: "No threats found",
  inconclusive: "Inconclusive"
};

/** Advice shown when any signal id contains one of the needles. Order is display order. */
const TARGETED_ADVICE: Array<{ needles: string[]; text: string }> = [
  { needles: ["credential", "brand.", "form"], text: "Don't enter passwords, one-time codes or card details on this page." },
  { needles: ["clickfix"], text: "Never paste commands from a website into the Run dialog, PowerShell or a terminal." },
  { needles: ["otp_sharing"], text: "Never share one-time codes. Anyone asking for one is trying to take over your account." },
  { needles: ["remote_access"], text: "Don't install remote-access software at the request of someone who contacted you." },
  { needles: ["callback_phishing"], text: "Don't call phone numbers given in the message. Find the company's number on its official site or your own statement." },
  { needles: ["qr_lure"], text: "Don't scan QR codes from unexpected messages. Open the service's site or app yourself instead." },
  { needles: ["payment_request", "crypto"], text: "Don't send money, gift cards or crypto. Verify the request through a channel you already trust." },
  { needles: ["download", "binary"], text: "Don't open or run files downloaded from this site." },
  { needles: ["brand."], text: "Go to the brand's site by typing its address yourself, not by following this link." }
];

const CLOSING_ADVICE: Record<Verdict, string> = {
  dangerous: "If you already entered information, change that password now and enable two-factor authentication.",
  suspicious: "If you're unsure, contact the sender through a known phone number or website rather than replying.",
  inconclusive: "ThreatLens couldn't gather enough evidence. Treat the link with caution and verify the sender independently.",
  low_risk: "Nothing concerning was found. Stay alert for unexpected requests for credentials or payment."
};

export function recommendationsFor(verdict: Verdict, signals: Signal[]): string[] {
  if (verdict === "inconclusive" || verdict === "low_risk") return [CLOSING_ADVICE[verdict]];
  const ids = signals.map(s => s.id);
  const targeted = TARGETED_ADVICE
    .filter(a => ids.some(id => a.needles.some(n => id.includes(n))))
    .map(a => a.text);
  return [...new Set([...targeted, CLOSING_ADVICE[verdict]])];
}
