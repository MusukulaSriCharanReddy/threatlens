import { parse as parseDomain } from "tldts";
import type { Signal, UrlFacts } from "./schemas.js";
import { brandsInHostname, isBrandDomain, isKnownBrandDomain, lookalikeBrand, type Brand } from "./brands.js";
import { confusableSkeleton, hostnameToUnicode } from "./idn.js";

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

interface UrlContext {
  url: URL;
  facts: UrlFacts;
  host: string;
  rd: string | null;
}

type UrlCheck = (ctx: UrlContext) => Signal | Signal[] | null;

const checkIpHost: UrlCheck = ({ facts, host }) =>
  facts.isIp
    ? signal({
        id: "url.ip_host", category: "url", severity: "high",
        title: "Raw IP address instead of a domain",
        detail: "Legitimate services almost never send people to a bare IP address. This is common for throwaway phishing and malware hosts.",
        evidence: [host]
      })
    : null;

/** The host exactly as it was written in the input, before URL parsing normalised it. */
function writtenHost(input: string): string {
  const afterScheme = refang(input).replace(/^[a-z][a-z0-9+.-]*:/i, "").replace(/^\/+/, "");
  const authority = afterScheme.split(/[/?#\\]/)[0] ?? "";
  return authority.slice(authority.lastIndexOf("@") + 1).replace(/:\d*$/, "").replace(/\.$/, "").toLowerCase();
}

/** IPv4 written as one big number, in hex or octal, or with parts left out: 3627734734, 0xd8.0x3a.0xd6.0xce, 127.1. */
const checkObfuscatedIp: UrlCheck = ({ facts, host }) => {
  if (!facts.isIp || host.startsWith("[")) return null;
  const written = writtenHost(facts.input);
  if (!written || written === host) return null;
  return signal({
    id: "url.obfuscated_ip", category: "url", severity: "medium",
    title: "IP address written in a disguised form",
    detail: "The address is a number written in an unusual way (one long number, hex or octal) that browsers quietly turn into an IP address. Nobody writes addresses like this except to hide where a link goes.",
    evidence: [`${written} → ${host}`]
  });
};

const checkUserinfo: UrlCheck = ({ url }) => {
  const authority = url.href.split("/")[2] ?? "";
  if (!url.username && !url.password && !authority.includes("@")) return null;
  return signal({
    id: "url.userinfo", category: "url", severity: "high",
    title: "URL hides its real host behind an @",
    detail: "Everything before the @ is ignored by the browser. Attackers use this to make a link look like it goes to a trusted site.",
    evidence: [authority]
  });
};

const hasPunycode = (host: string) => host.split(".").some(label => label.startsWith("xn--"));

/** The Unicode form of a hostname, defanged so it can't be clicked or pasted as a working address. */
const readable = (host: string) => hostnameToUnicode(host).replace(/\./g, "[.]");

const checkPunycode: UrlCheck = ({ host }) =>
  hasPunycode(host)
    ? signal({
        id: "url.punycode", category: "url", severity: "medium",
        title: "Internationalised (punycode) domain",
        detail: "The domain uses non-ASCII characters, which can be used to imitate familiar names with look-alike letters.",
        evidence: [host, `reads as ${readable(host)}`]
      })
    : null;

interface LatinReading {
  text: string;
  /** Characters that were accented or look-alike letters. */
  changed: boolean[];
  /** Characters that were look-alike letters from another script (Cyrillic а, Greek ο), not just accented. */
  foreign: boolean[];
}

/** The plain-Latin reading of a hostname, and which of its characters were swapped. */
function readAsLatin(unicodeHost: string): LatinReading {
  const reading: LatinReading = { text: "", changed: [], foreign: [] };
  for (const ch of unicodeHost.toLowerCase()) {
    const latin = confusableSkeleton(ch);
    const unaccented = ch.normalize("NFD").replace(/\p{M}/gu, "");
    const length = [...latin].length;
    reading.changed.push(...Array<boolean>(length).fill(latin !== ch));
    reading.foreign.push(...Array<boolean>(length).fill(latin !== unaccented));
    reading.text += latin;
  }
  return reading;
}

function swappedInside(text: string, swapped: boolean[], word: string): boolean {
  for (let at = text.indexOf(word); at !== -1; at = text.indexOf(word, at + 1)) {
    if (swapped.slice(at, at + word.length).includes(true)) return true;
  }
  return false;
}

/**
 * The brand a non-ASCII hostname imitates once look-alike letters are read as
 * Latin (аpple.com → apple.com). A swapped letter must sit inside the brand's
 * name. An exact name may come from accented letters (gmaïl); a near miss
 * (аpp1e) needs a letter from another script, so ordinary accented names
 * (münchen.de, clöud-dienste.de) are left alone.
 */
function homographBrand({ host, rd, facts }: UrlContext): Brand | undefined {
  if (!hasPunycode(host) || isKnownBrandDomain(rd)) return undefined;
  const reading = readAsLatin(hostnameToUnicode(host));
  if (!reading.changed.includes(true)) return undefined;
  // A brand already spelled out in plain letters is reported by checkBrandMisuse.
  const plainBrands = brandsInHostname(host);
  const exact = brandsInHostname(reading.text).find(brand =>
    !plainBrands.includes(brand) && brand.keywords.some(kw => swappedInside(reading.text, reading.changed, kw))
  );
  if (exact) return exact;
  const suffix = facts.publicSuffix ? readAsLatin(hostnameToUnicode(facts.publicSuffix)).text : null;
  const near = lookalikeBrand(reading.text, null, suffix);
  return near && !plainBrands.includes(near.brand) && swappedInside(reading.text, reading.foreign, near.token) ? near.brand : undefined;
}

const checkHomograph: UrlCheck = ctx => {
  const brand = homographBrand(ctx);
  if (!brand) return null;
  return signal({
    id: "brand.homograph_domain", category: "brand", severity: "high",
    title: `Look-alike letters imitate ${brand.name}`,
    detail: `The domain swaps some letters for look-alike or accented ones, so it reads as ${brand.name} but belongs to someone else. This is called a homograph attack.`,
    evidence: [`${ctx.host} reads as ${readable(ctx.host)}`]
  });
};

const checkNoTls: UrlCheck = ({ facts }) =>
  facts.scheme === "http" && !facts.isIp
    ? signal({
        id: "url.no_tls", category: "url", severity: "info",
        title: "Link is not HTTPS",
        detail: "Traffic to this address is unencrypted unless the site upgrades the connection."
      })
    : null;

const checkAbusedTld: UrlCheck = ({ facts, host }) => {
  const tld = facts.publicSuffix?.split(".").pop() ?? "";
  if (!tld || !ABUSED_TLDS.has(tld)) return null;
  return signal({
    id: "url.abused_tld", category: "url", severity: "low",
    title: `.${tld} domain`,
    detail: `The .${tld} TLD is disproportionately used for abuse. Not malicious on its own.`,
    evidence: [host]
  });
};

const checkShortener: UrlCheck = ({ rd, host }) =>
  rd && URL_SHORTENERS.has(rd)
    ? signal({
        id: "url.shortener", category: "url", severity: "low",
        title: "URL shortener",
        detail: "The real destination is hidden behind a shortening service. ThreatLens follows the redirect to see where it goes.",
        evidence: [host]
      })
    : null;

const checkFreeHosting: UrlCheck = ({ host }) => {
  const freeHost = isFreeHostingHost(host);
  if (!freeHost) return null;
  return signal({
    id: "url.free_hosting", category: "url", severity: "low",
    title: "Hosted on a free hosting platform",
    detail: `Pages on ${freeHost} can be published by anyone in minutes. Common for short-lived phishing pages.`,
    evidence: [host]
  });
};

const checkDeepSubdomain: UrlCheck = ({ facts, host }) =>
  !facts.isIp && host.split(".").length >= 5
    ? signal({
        id: "url.deep_subdomain", category: "url", severity: "low",
        title: "Unusually deep subdomain",
        detail: "Long chains of subdomains are used to push the real domain out of view on mobile screens.",
        evidence: [host]
      })
    : null;

const checkPort: UrlCheck = ({ url }) =>
  url.port && !["80", "443"].includes(url.port)
    ? signal({
        id: "url.nonstandard_port", category: "url", severity: "low",
        title: `Non-standard port ${url.port}`,
        detail: "Public websites rarely use custom ports. Often seen on ad-hoc or compromised servers."
      })
    : null;

/** Brand name in a host the brand doesn't own (paypal.com.secure-login.xyz) or a typosquat of it (paypa1.com). */
const checkBrandMisuse: UrlCheck = ctx => {
  const { facts, host, rd } = ctx;
  if (facts.isIp || isKnownBrandDomain(rd)) return null;
  const brands = brandsInHostname(host).filter(b => !isBrandDomain(b, rd));
  const out = brands.slice(0, 2).map(brand => signal({
    id: "brand.name_in_foreign_host", category: "brand", severity: "high",
    title: `"${brand.name}" in a domain it doesn't own`,
    detail: `The hostname mentions ${brand.name}, but the registered domain is ${rd ?? host}, not one of ${brand.name}'s (${brand.domains.slice(0, 3).join(", ")}).`,
    evidence: [host]
  }));
  const look = lookalikeBrand(host, rd, facts.publicSuffix);
  // Homographs are reported by checkHomograph, which can name what the reader actually sees.
  if (look && !brands.includes(look.brand) && look.brand !== homographBrand(ctx)) {
    out.push(signal({
      id: "brand.lookalike_domain", category: "brand", severity: "high",
      title: `Look-alike of ${look.brand.name}`,
      detail: `"${look.token}" is one or two characters away from ${look.brand.name}'s name. This is called typosquatting.`,
      evidence: [host]
    }));
  }
  return out;
};

const checkLureWords: UrlCheck = ({ facts, host, rd }) =>
  !facts.isIp && LURE_HOST_WORDS.test(host) && !isKnownBrandDomain(rd)
    ? signal({
        id: "url.lure_words", category: "url", severity: "low",
        title: "Account/security words in the hostname",
        detail: "Words like login, verify, secure or account in a domain name are a common phishing tactic.",
        evidence: [host]
      })
    : null;

const checkLength: UrlCheck = ({ url }) =>
  url.href.length > 300
    ? signal({
        id: "url.very_long", category: "url", severity: "info",
        title: "Very long URL",
        detail: "Long URLs can hide tracking tokens or obscure the real destination."
      })
    : null;

const URL_CHECKS: UrlCheck[] = [
  checkIpHost, checkObfuscatedIp, checkUserinfo, checkPunycode, checkHomograph, checkNoTls, checkAbusedTld, checkShortener,
  checkFreeHosting, checkDeepSubdomain, checkPort, checkBrandMisuse, checkLureWords, checkLength
];

/**
 * Static checks on the URL string. No network access.
 */
export function analyzeUrl(url: URL, facts: UrlFacts = urlFacts(url.href, url)): Signal[] {
  const ctx: UrlContext = { url, facts, host: facts.hostname.toLowerCase(), rd: facts.registrableDomain };
  return URL_CHECKS.flatMap(check => check(ctx) ?? []);
}
