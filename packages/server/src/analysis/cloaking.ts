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
  const signals: Signal[] = [];
  const crawler = ok.find(p => p.profile === "crawler");
  const browsers = ok.filter(p => p.profile !== "crawler");

  const hasPassword = (p: ProfileObservation) => p.forms.some(f => f.hasPassword);
  const domainOf = (p: ProfileObservation) => (p.finalUrl ? registrableDomainOf(new URL(p.finalUrl).hostname) : null);

  // 1. Credential form only shown to real-browser profiles.
  const browserWithForm = browsers.find(hasPassword);
  if (crawler && browserWithForm && !hasPassword(crawler)) {
    signals.push({
      id: "cloaking.form_hidden_from_scanners", category: "cloaking", severity: "high",
      title: "Login form hidden from security scanners",
      detail: `The ${browserWithForm.profile} profile was shown a password form, but the security crawler was not. Hiding the payload from scanners is a hallmark of phishing kits.`,
      evidence: [
        `crawler: HTTP ${crawler.status} "${crawler.title ?? "(no title)"}"`,
        `${browserWithForm.profile}: HTTP ${browserWithForm.status} "${browserWithForm.title ?? "(no title)"}"`
      ]
    });
  }

  // 2. Different final destinations by profile.
  const domains = new Map(ok.map(p => [p.profile, domainOf(p)]));
  const distinct = new Set([...domains.values()].filter(Boolean));
  if (distinct.size > 1) {
    signals.push({
      id: "cloaking.destination_divergence", category: "cloaking", severity: browserWithForm ? "high" : "medium",
      title: "Different visitors are sent to different sites",
      detail: "The same link redirected to different domains depending on the browser. Traffic-distribution systems use this to send targets to scams and scanners to safe pages.",
      evidence: [...domains.entries()].map(([profile, d]) => `${profile}: ${d ?? "?"}`)
    });
  }

  // 3. Crawler blocked while browsers get content.
  if (crawler && crawler.status! >= 400 && browsers.some(b => b.status! < 400)) {
    signals.push({
      id: "cloaking.scanner_blocked", category: "cloaking", severity: browserWithForm ? "medium" : "low",
      title: "Security scanners are turned away",
      detail: `The crawler received HTTP ${crawler.status} while browsers received a normal page. Some legitimate sites block bots, but phishing pages do this to avoid detection.`,
      evidence: browsers.map(b => `${b.profile}: HTTP ${b.status}`)
    });
  }

  // 4. Desktop vs mobile served entirely different documents (informational).
  const desktop = ok.find(p => p.profile === "desktop");
  const mobile = ok.find(p => p.profile === "mobile");
  if (desktop && mobile && desktop.bodySha256 !== mobile.bodySha256 && normTitle(desktop.title) !== normTitle(mobile.title)) {
    const formDiff = hasPassword(desktop) !== hasPassword(mobile);
    // Don't double-count a form difference already reported against the crawler.
    if (formDiff && signals.some(s => s.id === "cloaking.form_hidden_from_scanners")) return signals;
    signals.push({
      id: "cloaking.device_divergence", category: "cloaking", severity: formDiff ? "high" : "info",
      title: formDiff ? "Login form shown only on one device type" : "Desktop and mobile get different pages",
      detail: formDiff
        ? "Only one of the desktop/mobile profiles saw a password form. Phishing campaigns aimed at phones often hide the form from desktop visitors."
        : "The desktop and mobile versions differ. This is often normal (responsive or mobile sites) and is shown for context.",
      evidence: [`desktop: "${desktop.title ?? "(no title)"}"`, `mobile: "${mobile.title ?? "(no title)"}"`]
    });
  }

  return signals;
}
