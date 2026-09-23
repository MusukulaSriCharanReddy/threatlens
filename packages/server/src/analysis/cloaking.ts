import { registrableDomainOf, type ProfileName, type ProfileObservation, type Signal } from "@threatlens/core";

export const PROFILES: Record<ProfileName, { label: string; userAgent: string }> = {
  crawler: {
    label: "Security crawler",
    userAgent: "Mozilla/5.0 (compatible; ThreatLens/1.0; +https://github.com/commitlesslife/ThreatLens)"
  },
  desktop: {
    label: "Desktop browser",
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
  },
  mobile: {
    label: "Mobile browser",
    userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
  }
};

function normTitle(t: string | null): string {
  return (t ?? "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

const hasPassword = (p: ProfileObservation) => p.forms.some(f => f.hasPassword);
const domainOf = (p: ProfileObservation) => (p.finalUrl ? registrableDomainOf(new URL(p.finalUrl).hostname) : null);
const describe = (p: ProfileObservation) => `HTTP ${p.status} "${p.title ?? "(no title)"}"`;

interface Profiles {
  ok: ProfileObservation[];
  crawler: ProfileObservation | undefined;
  browsers: ProfileObservation[];
  browserWithForm: ProfileObservation | undefined;
}

/** 1. Credential form only shown to real-browser profiles. */
function formHiddenFromScanners({ crawler, browserWithForm }: Profiles): Signal | null {
  if (!crawler || !browserWithForm || hasPassword(crawler)) return null;
  return {
    id: "cloaking.form_hidden_from_scanners", category: "cloaking", severity: "high",
    title: "Login form hidden from security scanners",
    detail: `The ${browserWithForm.profile} profile was shown a password form, but the security crawler was not. Hiding the payload from scanners is a hallmark of phishing kits.`,
    evidence: [`crawler: ${describe(crawler)}`, `${browserWithForm.profile}: ${describe(browserWithForm)}`]
  };
}

/** 2. Different final destinations by profile. */
function destinationDivergence({ ok, browserWithForm }: Profiles): Signal | null {
  const domains = new Map(ok.map(p => [p.profile, domainOf(p)]));
  if (new Set([...domains.values()].filter(Boolean)).size < 2) return null;
  return {
    id: "cloaking.destination_divergence", category: "cloaking", severity: browserWithForm ? "high" : "medium",
    title: "Different visitors are sent to different sites",
    detail: "The same link redirected to different domains depending on the browser. Traffic-distribution systems use this to send targets to scams and scanners to safe pages.",
    evidence: [...domains.entries()].map(([profile, d]) => `${profile}: ${d ?? "?"}`)
  };
}

/** 3. Crawler blocked while browsers get content. */
function scannerBlocked({ crawler, browsers, browserWithForm }: Profiles): Signal | null {
  if (!crawler || crawler.status! < 400 || !browsers.some(b => b.status! < 400)) return null;
  return {
    id: "cloaking.scanner_blocked", category: "cloaking", severity: browserWithForm ? "medium" : "low",
    title: "Security scanners are turned away",
    detail: `The crawler received HTTP ${crawler.status} while browsers received a normal page. Some legitimate sites block bots, but phishing pages do this to avoid detection.`,
    evidence: browsers.map(b => `${b.profile}: HTTP ${b.status}`)
  };
}

const DEVICE_COPY = {
  form: {
    severity: "high",
    title: "Login form shown only on one device type",
    detail: "Only one of the desktop/mobile profiles saw a password form. Phishing campaigns aimed at phones often hide the form from desktop visitors."
  },
  content: {
    severity: "info",
    title: "Desktop and mobile get different pages",
    detail: "The desktop and mobile versions differ. This is often normal (responsive or mobile sites) and is shown for context."
  }
} as const;

function differentDocuments(a: ProfileObservation, b: ProfileObservation): boolean {
  return a.bodySha256 !== b.bodySha256 && normTitle(a.title) !== normTitle(b.title);
}

/** 4. Desktop vs mobile served entirely different documents. */
function deviceDivergence({ ok }: Profiles, alreadyReportedForm: boolean): Signal | null {
  const desktop = ok.find(p => p.profile === "desktop");
  const mobile = ok.find(p => p.profile === "mobile");
  if (!desktop || !mobile || !differentDocuments(desktop, mobile)) return null;
  const formDiff = hasPassword(desktop) !== hasPassword(mobile);
  // Don't double-count a form difference already reported against the crawler.
  if (formDiff && alreadyReportedForm) return null;
  const copy = formDiff ? DEVICE_COPY.form : DEVICE_COPY.content;
  return {
    id: "cloaking.device_divergence", category: "cloaking", ...copy,
    evidence: [`desktop: "${desktop.title ?? "(no title)"}"`, `mobile: "${mobile.title ?? "(no title)"}"`]
  };
}

/**
 * Compares what the crawler and the browser profiles were served. Phishing
 * kits commonly show scanners a 404 or a harmless page and real visitors the
 * credential form ("cloaking"). Many legitimate sites vary by user agent too,
 * so only differences involving credential forms or a different destination
 * domain are treated as strong evidence.
 */
export function compareProfiles(profiles: ProfileObservation[]): Signal[] {
  const ok = profiles.filter(p => p.ok && p.status !== null);
  if (ok.length < 2) return [];
  const browsers = ok.filter(p => p.profile !== "crawler");
  const ctx: Profiles = { ok, crawler: ok.find(p => p.profile === "crawler"), browsers, browserWithForm: browsers.find(hasPassword) };
  const hidden = formHiddenFromScanners(ctx);
  return [hidden, destinationDivergence(ctx), scannerBlocked(ctx), deviceDivergence(ctx, Boolean(hidden))]
    .filter((s): s is Signal => s !== null);
}
