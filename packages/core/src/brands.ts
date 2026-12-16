/**
 * A small registry of frequently impersonated brands and the registrable
 * domains they legitimately operate. Used to flag brand names that appear on
 * hosts the brand does not own, and lookalike domains (e.g. `paypa1.com`).
 *
 * Keep entries conservative: a missing legitimate domain produces a false
 * positive, so list every registrable domain the brand uses for sign-in.
 */
export interface Brand {
  id: string;
  name: string;
  /** Lowercase tokens that identify the brand in hostnames and page text. */
  keywords: string[];
  /** Registrable domains (eTLD+1) owned by the brand. */
  domains: string[];
  /**
   * Keywords that are also ordinary words (chase, apple, steam...). These only
   * match a whole hostname token, never a substring like `chasewhite` or `pineapple`.
   */
  wordKeywords?: string[];
}

export const BRANDS: Brand[] = [
  { id: "google", name: "Google", keywords: ["google", "gmail"], domains: ["google.com", "gmail.com", "youtube.com", "googleusercontent.com", "gstatic.com", "withgoogle.com", "google.co.in", "google.co.uk"] },
  { id: "microsoft", name: "Microsoft", keywords: ["microsoft", "office365", "outlook", "onedrive", "sharepoint", "hotmail"], wordKeywords: ["outlook"], domains: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com", "outlook.com", "sharepoint.com", "onedrive.com", "hotmail.com", "msn.com", "azure.com", "windows.net", "bing.com", "skype.com", "msftauth.net", "msauth.net"] },
  { id: "apple", name: "Apple", keywords: ["apple", "icloud", "itunes", "appleid"], wordKeywords: ["apple"], domains: ["apple.com", "icloud.com", "me.com", "mzstatic.com"] },
  { id: "amazon", name: "Amazon", keywords: ["amazon", "aws"], wordKeywords: ["amazon"], domains: ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "amazon.ca", "amazon.co.jp", "amazonaws.com", "aws.amazon.com", "a2z.com"] },
  { id: "paypal", name: "PayPal", keywords: ["paypal"], domains: ["paypal.com", "paypal.me", "paypalobjects.com"] },
  { id: "meta", name: "Meta / Facebook", keywords: ["facebook", "instagram", "whatsapp", "messenger"], wordKeywords: ["messenger"], domains: ["facebook.com", "fb.com", "instagram.com", "whatsapp.com", "whatsapp.net", "messenger.com", "meta.com", "fbcdn.net"] },
  { id: "netflix", name: "Netflix", keywords: ["netflix"], domains: ["netflix.com", "nflxext.com"] },
  { id: "linkedin", name: "LinkedIn", keywords: ["linkedin"], domains: ["linkedin.com", "licdn.com"] },
  { id: "dropbox", name: "Dropbox", keywords: ["dropbox"], domains: ["dropbox.com", "dropboxusercontent.com"] },
  { id: "docusign", name: "DocuSign", keywords: ["docusign"], domains: ["docusign.com", "docusign.net"] },
  { id: "adobe", name: "Adobe", keywords: ["adobe"], wordKeywords: ["adobe"], domains: ["adobe.com", "adobelogin.com", "acrobat.com"] },
  { id: "dhl", name: "DHL", keywords: ["dhl"], domains: ["dhl.com", "dhl.de"] },
  { id: "fedex", name: "FedEx", keywords: ["fedex"], domains: ["fedex.com"] },
  { id: "ups", name: "UPS", keywords: ["ups"], domains: ["ups.com"] },
  { id: "usps", name: "USPS", keywords: ["usps"], domains: ["usps.com"] },
  { id: "chase", name: "Chase", keywords: ["chase", "jpmorgan"], wordKeywords: ["chase"], domains: ["chase.com", "jpmorganchase.com", "jpmorgan.com"] },
  { id: "wellsfargo", name: "Wells Fargo", keywords: ["wellsfargo"], domains: ["wellsfargo.com", "wf.com"] },
  { id: "bankofamerica", name: "Bank of America", keywords: ["bankofamerica", "bofa"], domains: ["bankofamerica.com", "bofa.com"] },
  { id: "citi", name: "Citibank", keywords: ["citibank"], domains: ["citi.com", "citibank.com"] },
  { id: "hsbc", name: "HSBC", keywords: ["hsbc"], domains: ["hsbc.com", "hsbc.co.uk", "hsbc.co.in"] },
  { id: "coinbase", name: "Coinbase", keywords: ["coinbase"], domains: ["coinbase.com"] },
  { id: "binance", name: "Binance", keywords: ["binance"], domains: ["binance.com"] },
  { id: "metamask", name: "MetaMask", keywords: ["metamask"], domains: ["metamask.io"] },
  { id: "steam", name: "Steam", keywords: ["steam", "steampowered", "steamcommunity"], wordKeywords: ["steam"], domains: ["steampowered.com", "steamcommunity.com", "steamstatic.com"] },
  { id: "github", name: "GitHub", keywords: ["github"], domains: ["github.com", "github.io", "githubusercontent.com"] },
  { id: "x", name: "X / Twitter", keywords: ["twitter"], domains: ["twitter.com", "x.com", "t.co"] },
  { id: "irs", name: "IRS", keywords: ["irs"], domains: ["irs.gov"] },
  { id: "sbi", name: "State Bank of India", keywords: ["onlinesbi", "sbi"], domains: ["onlinesbi.sbi", "sbi.co.in", "onlinesbi.com"] },
  { id: "hdfc", name: "HDFC Bank", keywords: ["hdfcbank", "hdfc"], domains: ["hdfcbank.com", "hdfc.com"] },
  { id: "icici", name: "ICICI Bank", keywords: ["icicibank", "icici"], domains: ["icicibank.com", "icici.com"] },
  { id: "paytm", name: "Paytm", keywords: ["paytm"], domains: ["paytm.com", "paytm.in"] }
];

/** Characters attackers commonly swap in to imitate a brand label. */
const HOMOGLYPHS: Array<[RegExp, string]> = [
  [/rn/g, "m"],
  [/vv/g, "w"],
  [/0/g, "o"],
  [/1/g, "l"],
  [/3/g, "e"],
  [/5/g, "s"],
  [/\$/g, "s"],
  [/@/g, "a"],
  [/i/g, "l"]
];

function normalizeLookalike(label: string): string {
  let out = label.toLowerCase();
  for (const [from, to] of HOMOGLYPHS) out = out.replace(from, to);
  return out;
}

function isTransposition(a: string, b: string, i: number, j: number): boolean {
  return i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1];
}

/** Damerau-Levenshtein (optimal string alignment) distance, capped for speed. */
export function editDistance(a: string, b: string, max = 3): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const d: number[][] = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (isTransposition(a, b, i, j)) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[a.length][b.length];
}

export function isBrandDomain(brand: Brand, registrableDomain: string | null): boolean {
  if (!registrableDomain) return false;
  const rd = registrableDomain.toLowerCase();
  return brand.domains.some(d => rd === d || rd.endsWith(`.${d}`));
}

/** True when the registrable domain belongs to any registered brand. */
export function isKnownBrandDomain(registrableDomain: string | null): Brand | undefined {
  return BRANDS.find(b => isBrandDomain(b, registrableDomain));
}

function tokenize(host: string): string[] {
  return host.toLowerCase().split(/[.\-_]+/).filter(Boolean);
}

/**
 * Brands whose keyword appears in a hostname. Short keywords (< 5 chars, e.g.
 * `ups`, `dhl`) must match a whole token to avoid hits like `groups.io`.
 */
export function brandsInHostname(hostname: string): Brand[] {
  const tokens = tokenize(hostname);
  return BRANDS.filter(brand =>
    brand.keywords.some(kw =>
      kw.length < 5 || brand.wordKeywords?.includes(kw) ? tokens.includes(kw) : tokens.some(t => t.includes(kw))
    )
  );
}

/** Keywords distinctive enough for fuzzy (typosquat) matching. */
function fuzzyKeywords(brand: Brand): string[] {
  return brand.keywords.filter(kw => kw.length >= 5 && !brand.wordKeywords?.includes(kw));
}

/** True when `token` is one or two edits away from `kw` (after homoglyph normalisation) without containing it. */
function imitates(token: string, kw: string): boolean {
  if (token.includes(kw)) return false; // exact names are handled by brandsInHostname
  const normalized = normalizeLookalike(token);
  const kwNorm = normalizeLookalike(kw);
  const threshold = kw.length >= 8 ? 2 : 1;
  return normalized === kwNorm || editDistance(normalized, kwNorm, threshold) <= threshold;
}

function hostTokens(hostname: string, publicSuffix: string | null): string[] {
  const host = hostname.toLowerCase();
  const suffix = publicSuffix ? `.${publicSuffix}` : "";
  const withoutSuffix = suffix && host.endsWith(suffix) ? host.slice(0, -suffix.length) : host;
  return withoutSuffix.split(/[.\-_]+/).filter(t => t.length >= 4);
}

/**
 * Brand imitated by a hostname token (edit distance 1–2 after homoglyph
 * normalisation), e.g. `paypa1.com`, `micros0ft-support.web.app`.
 * Returns undefined when the host belongs to a registered brand.
 */
export function lookalikeBrand(
  hostname: string,
  registrableDomain: string | null,
  publicSuffix: string | null
): { brand: Brand; token: string } | undefined {
  if (isKnownBrandDomain(registrableDomain)) return undefined;
  for (const token of hostTokens(hostname, publicSuffix)) {
    const brand = BRANDS.find(b => fuzzyKeywords(b).some(kw => imitates(token, kw)));
    if (brand) return { brand, token };
  }
  return undefined;
}

/**
 * Brands named in free text (page title/body or message). Requires word
 * boundaries, and for short keywords an exact case-insensitive word.
 */
export function brandsInText(text: string): Brand[] {
  const lower = text.toLowerCase();
  return BRANDS.filter(brand =>
    [brand.name.toLowerCase(), ...brand.keywords].some(kw => {
      if (kw.length < 4) return false; // too ambiguous in prose (ups, irs, sbi)
      return new RegExp(`(^|[^a-z0-9])${kw.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}([^a-z0-9]|$)`, "i").test(lower);
    })
  );
}
