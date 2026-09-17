import { parse as parseDomain } from "tldts";
import type { Signal, UrlFacts } from "./schemas.js";
import { brandsInHostname, isBrandDomain, isKnownBrandDomain, lookalikeBrand } from "./brands.js";

export class InvalidUrlError extends Error {}

/**
 * Undo common "defanging" used when sharing indicators
 * (`hxxps://evil[.]com`, `evil(.)com`, `https[:]//`).
 */
export function refang(value: string): string {
  return value
    .trim()
    .replace(/^hxxp/i, "http")
    .replace(/^fxp/i, "ftp")
    .replace(/\[\s*:\s*\]/g, ":")
    .replace(/\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)/gi, ".")
    .replace(/\[\s*\/\s*\]/g, "/");
}

/**
 * Turns user input into an absolute http(s) URL. Accepts bare domains
 * (`example.com/path`) and defanged indicators. Throws InvalidUrlError.
 */
export function normalizeUrlInput(raw: string): URL {
  let value = refang(raw);
  if (!value) throw new InvalidUrlError("URL is empty.");
  if (!/^[a-z][a-z0-9+.-]*:/i.test(value)) value = `http://${value}`;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new InvalidUrlError("That doesn't look like a valid URL.");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new InvalidUrlError(`Only http and https URLs can be analysed (got ${url.protocol.replace(":", "")}).`);
  }
  if (!url.hostname) throw new InvalidUrlError("URL has no host.");
  url.hash = "";
  return url;
}

export function urlFacts(input: string, url: URL): UrlFacts {
  const info = parseDomain(url.hostname, { allowPrivateDomains: true });
  return {
    input,
    normalized: url.href,
    hostname: url.hostname,
    registrableDomain: info.domain ?? null,
    publicSuffix: info.publicSuffix ?? null,
    isIp: Boolean(info.isIp),
    scheme: url.protocol.replace(":", "")
  };
}

export function registrableDomainOf(hostname: string): string | null {
  return parseDomain(hostname, { allowPrivateDomains: true }).domain ?? null;
}

/** TLDs consistently over-represented in phishing/abuse reports. Mild signal on its own. */
const ABUSED_TLDS = new Set([
  "zip", "mov", "top", "xyz", "click", "icu", "cfd", "sbs", "buzz", "rest", "bond", "cyou",
  "gq", "tk", "ml", "ga", "cf", "work", "monster", "quest", "support", "country", "kim", "cam", "lol", "beauty", "hair"
]);

const URL_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
  "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "lnkd.in", "bl.ink", "short.io", "v.gd", "qrco.de"
]);

/**
 * Free hosting / developer platforms. Legitimate, but frequently used to host
 * throwaway phishing pages because they come with a trusted domain and TLS.
 * Matched against the public suffix (tldts treats most of these as private suffixes).
 */
const FREE_HOSTING_SUFFIXES = [
  "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "netlify.app", "vercel.app", "github.io",
  "glitch.me", "weebly.com", "wixsite.com", "blogspot.com", "000webhostapp.com", "ngrok-free.app", "ngrok.io",
  "trycloudflare.com", "r2.dev", "repl.co", "replit.app", "onrender.com", "herokuapp.com", "azurewebsites.net",
  "square.site", "mystrikingly.com", "webflow.io", "framer.app", "godaddysites.com", "ipfs.io", "dweb.link"
];

const LURE_HOST_WORDS = /(?:^|[.-])(login|signin|sign-in|verify|verification|secure|account|update|wallet|recover|unlock|support|billing|auth|confirm|webscr)(?:[.-]|$)/i;

function signal(s: Omit<Signal, "evidence"> & { evidence?: string[] }): Signal {
  return { evidence: [], ...s };
}

export function isFreeHostingHost(hostname: string): string | undefined {
  const host = hostname.toLowerCase();
  if (host === "sites.google.com") return "sites.google.com";
  return FREE_HOSTING_SUFFIXES.find(sfx => host === sfx || host.endsWith(`.${sfx}`));
}

/**
 * Static checks on the URL string. No network access.
 */
export function analyzeUrl(url: URL, facts: UrlFacts = urlFacts(url.href, url)): Signal[] {
  const signals: Signal[] = [];
  const host = facts.hostname.toLowerCase();
  const rd = facts.registrableDomain;

  if (facts.isIp) {
    signals.push(signal({
      id: "url.ip_host", category: "url", severity: "high",
      title: "Raw IP address instead of a domain",
      detail: "Legitimate services almost never send people to a bare IP address. This is common for throwaway phishing and malware hosts.",
      evidence: [host]
    }));
  }

  if (url.username || url.password || /@/.test(url.href.split("/")[2] ?? "")) {
    signals.push(signal({
      id: "url.userinfo", category: "url", severity: "high",
      title: "URL hides its real host behind an @",
      detail: "Everything before the @ is ignored by the browser. Attackers use this to make a link look like it goes to a trusted site.",
      evidence: [url.href.split("/")[2] ?? ""]
    }));
  }

  if (host.split(".").some(label => label.startsWith("xn--"))) {
    signals.push(signal({
      id: "url.punycode", category: "url", severity: "medium",
      title: "Internationalised (punycode) domain",
      detail: "The domain uses non-ASCII characters, which can be used to imitate familiar names with look-alike letters.",
      evidence: [host]
    }));
  }

  if (facts.scheme === "http" && !facts.isIp) {
    signals.push(signal({
      id: "url.no_tls", category: "url", severity: "info",
      title: "Link is not HTTPS",
      detail: "Traffic to this address is unencrypted unless the site upgrades the connection."
    }));
  }

  const tld = facts.publicSuffix?.split(".").pop() ?? "";
  if (tld && ABUSED_TLDS.has(tld)) {
    signals.push(signal({
      id: "url.abused_tld", category: "url", severity: "low",
      title: `.${tld} domain`,
      detail: `The .${tld} TLD is disproportionately used for abuse. Not malicious on its own.`,
      evidence: [host]
    }));
  }

  if (rd && URL_SHORTENERS.has(rd)) {
    signals.push(signal({
      id: "url.shortener", category: "url", severity: "low",
      title: "URL shortener",
      detail: "The real destination is hidden behind a shortening service. ThreatLens follows the redirect to see where it goes.",
      evidence: [host]
    }));
  }

  const freeHost = isFreeHostingHost(host);
  if (freeHost) {
    signals.push(signal({
      id: "url.free_hosting", category: "url", severity: "low",
      title: "Hosted on a free hosting platform",
      detail: `Pages on ${freeHost} can be published by anyone in minutes. Common for short-lived phishing pages.`,
      evidence: [host]
    }));
  }

  const labels = host.split(".");
  if (!facts.isIp && labels.length >= 5) {
    signals.push(signal({
      id: "url.deep_subdomain", category: "url", severity: "low",
      title: "Unusually deep subdomain",
      detail: "Long chains of subdomains are used to push the real domain out of view on mobile screens.",
      evidence: [host]
    }));
  }

  if (url.port && !["80", "443"].includes(url.port)) {
    signals.push(signal({
      id: "url.nonstandard_port", category: "url", severity: "low",
      title: `Non-standard port ${url.port}`,
      detail: "Public websites rarely use custom ports. Often seen on ad-hoc or compromised servers."
    }));
  }

  // Brand name in a host the brand doesn't own (paypal.com.secure-login.xyz, apple-id-verify.com)
  if (!facts.isIp && !isKnownBrandDomain(rd)) {
    const brands = brandsInHostname(host).filter(b => !isBrandDomain(b, rd));
    for (const brand of brands.slice(0, 2)) {
      signals.push(signal({
        id: "brand.name_in_foreign_host", category: "brand", severity: "high",
        title: `"${brand.name}" in a domain it doesn't own`,
        detail: `The hostname mentions ${brand.name}, but the registered domain is ${rd ?? host}, not one of ${brand.name}'s (${brand.domains.slice(0, 3).join(", ")}).`,
        evidence: [host]
      }));
    }

    const look = lookalikeBrand(host, rd, facts.publicSuffix);
    if (look && !brands.includes(look.brand)) {
      signals.push(signal({
        id: "brand.lookalike_domain", category: "brand", severity: "high",
        title: `Look-alike of ${look.brand.name}`,
        detail: `"${look.token}" is one or two characters away from ${look.brand.name}'s name. This is called typosquatting.`,
        evidence: [host]
      }));
    }
  }

  if (!facts.isIp && LURE_HOST_WORDS.test(host) && !isKnownBrandDomain(rd)) {
    signals.push(signal({
      id: "url.lure_words", category: "url", severity: "low",
      title: "Account/security words in the hostname",
      detail: "Words like login, verify, secure or account in a domain name are a common phishing tactic.",
      evidence: [host]
    }));
  }

  if (url.href.length > 300) {
    signals.push(signal({
      id: "url.very_long", category: "url", severity: "info",
      title: "Very long URL",
      detail: "Long URLs can hide tracking tokens or obscure the real destination."
    }));
  }

  return signals;
}
