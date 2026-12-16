import { describe, expect, it } from "vitest";
import {
  AnalyzeRequestSchema,
  InvalidUrlError,
  analyzeMessage,
  analyzeUrl,
  extractUrls,
  normalizeUrlInput,
  quickScan,
  refang,
  riskScore,
  urlFacts,
  verdictFor,
  type Signal
} from "@threatlens/core";

const ids = (url: string) => {
  const u = normalizeUrlInput(url);
  return analyzeUrl(u, urlFacts(url, u)).map(s => s.id);
};

describe("URL input", () => {
  it("refangs common defanged notations", () => {
    expect(refang("hxxps://evil[.]com/a")).toBe("https://evil.com/a");
    expect(refang("evil(.)co(.)uk")).toBe("evil.co.uk");
    expect(refang("https[:]//x[dot]org")).toBe("https://x.org");
  });

  it("normalises bare domains and strips fragments", () => {
    expect(normalizeUrlInput("example.com/path#frag").href).toBe("http://example.com/path");
  });

  it("rejects non-http schemes", () => {
    expect(() => normalizeUrlInput("javascript:alert(1)")).toThrow(InvalidUrlError);
    expect(() => normalizeUrlInput("file:///etc/passwd")).toThrow(InvalidUrlError);
    expect(() => normalizeUrlInput("ftp://x.com")).toThrow(InvalidUrlError);
  });

  it("validates analyze requests", () => {
    expect(AnalyzeRequestSchema.safeParse({}).success).toBe(false);
    expect(AnalyzeRequestSchema.safeParse({ url: "  " }).success).toBe(false);
    const ok = AnalyzeRequestSchema.parse({ url: " example.com " });
    expect(ok).toEqual({ url: "example.com", message: undefined, source: "api" });
  });
});

describe("URL heuristics", () => {
  it("flags brand names on domains the brand doesn't own", () => {
    expect(ids("https://paypal.com.secure-login.xyz/webscr")).toEqual(
      expect.arrayContaining(["brand.name_in_foreign_host", "url.abused_tld", "url.lure_words"])
    );
  });

  it("flags typosquats including homoglyphs inside tokens", () => {
    expect(ids("https://paypa1.com")).toContain("brand.lookalike_domain");
    expect(ids("https://rnicrosoft.com")).toContain("brand.lookalike_domain");
    expect(ids("https://micros0ft-support.web.app")).toEqual(expect.arrayContaining(["brand.lookalike_domain", "url.free_hosting"]));
  });

  it("flags internationalised domains whose letters imitate a brand", () => {
    for (const u of ["https://xn--pple-43d.com", "https://xn--80ak6aa92e.com/id", "https://login.xn--pypal-4ve.com", "https://xn--ggle-55da.com"]) {
      expect(ids(u), u).toEqual(expect.arrayContaining(["url.punycode", "brand.homograph_domain"]));
    }
  });

  it("shows how a punycode domain reads, defanged so it can't be clicked", () => {
    const u = normalizeUrlInput("https://xn--pple-43d.com");
    const found = analyzeUrl(u);
    expect(found.find(s => s.id === "url.punycode")?.evidence).toContain("reads as аpple[.]com");
    expect(found.find(s => s.id === "brand.homograph_domain")?.evidence).toEqual(["xn--pple-43d.com reads as аpple[.]com"]);
  });

  it("catches look-alike letters in a misspelt brand name", () => {
    expect(ids("https://micrоs0ft-login.com")).toContain("brand.homograph_domain");
    expect(ids("https://pаypa1-help.com")).toContain("brand.homograph_domain");
  });

  it("does not treat ordinary internationalised domains as homographs", () => {
    for (const u of ["https://xn--mnchen-3ya.de", "https://xn--bcher-kva.example", "https://xn--wgv71a119e.jp", "https://xn--e1afmkfd.xn--p1ai"]) {
      expect(ids(u).filter(i => i.startsWith("brand.")), u).toEqual([]);
    }
  });

  it("needs a swapped letter inside the brand's name to call it a homograph", () => {
    for (const u of ["https://clöud-dienste.de", "https://fïnance.com", "https://mail-für-alle.de", "https://bücher-email.de", "https://société-finance.fr"]) {
      expect(ids(u), u).not.toContain("brand.homograph_domain");
    }
  });

  it("reads Armenian and other look-alike letters", () => {
    for (const u of ["https://օutlook.com", "https://ԍoogle.com", "https://outlooк.com", "https://linκedin.com", "https://ցmail.com", "https://gitհub.com", "https://օutlօօk-սpdate.com"]) {
      expect(ids(u), u).toContain("brand.homograph_domain");
    }
  });

  it("leaves brand names already spelled in plain letters to the existing checks", () => {
    const got = ids("https://xn--paypal-sicher-8ob.com");
    expect(got).toContain("brand.name_in_foreign_host");
    expect(got).not.toContain("brand.homograph_domain");
  });

  it("does not flag the brands' real domains", () => {
    for (const u of ["https://accounts.google.com", "https://login.microsoftonline.com", "https://www.paypal.com/signin", "https://appleid.apple.com", "https://github.com/login"]) {
      expect(ids(u), u).toEqual([]);
    }
  });

  it("avoids substring false positives for short brand names and common words", () => {
    for (const u of ["https://groups.io", "https://streamlit.io", "https://upstream.dev", "https://chasewhite.art"]) {
      expect(ids(u).filter(i => i.startsWith("brand.")), u).toEqual([]);
    }
  });

  it("flags IP addresses written as a number, in hex or in octal", () => {
    for (const u of ["http://3627734734/login", "http://0xd8.0x3a.0xd6.0xce", "http://0330.072.0326.0316/", "hxxp://0xD83AD6CE", "3627734734/path", "http://user@3627734734:8080/", "http:3627734734", "//3627734734/login"]) {
      expect(ids(u), u).toEqual(expect.arrayContaining(["url.ip_host", "url.obfuscated_ip"]));
    }
    const u = normalizeUrlInput("http://3627734734/login");
    expect(analyzeUrl(u, urlFacts("http://3627734734/login", u)).find(s => s.id === "url.obfuscated_ip")?.evidence).toEqual(["3627734734 → 216.58.214.206"]);
  });

  it("does not call plainly written IP addresses disguised", () => {
    for (const u of ["http://45.13.12.1/login", "http://45.13.12.1:8080", "hxxp://45[.]13[.]12[.]1", "http://[2001:db8::1]/", "45.13.12.1"]) {
      expect(ids(u), u).not.toContain("url.obfuscated_ip");
    }
  });

  it("checks addresses carried inside a link, as used by open redirects", () => {
    expect(ids("https://www.google.com/url?q=https://paypa1.com/login&sa=D")).toEqual(
      expect.arrayContaining(["url.embedded_url", "brand.lookalike_domain"])
    );
    expect(ids("https://click.example.net/r?id=7&u=https%253A%252F%252Fpaypal.com.secure-login.xyz%252Fwebscr")).toEqual(
      expect.arrayContaining(["url.embedded_url", "brand.name_in_foreign_host", "url.abused_tld"])
    );
    const u = normalizeUrlInput("https://www.google.com/url?q=http://3627734734/");
    const embedded = analyzeUrl(u).find(s => s.id === "url.embedded_url");
    expect(embedded?.severity).toBe("info");
    expect(embedded?.evidence).toEqual(["http://216.58.214.206/"]);
    expect(analyzeUrl(u).map(s => s.id)).toContain("url.obfuscated_ip");
    expect(analyzeUrl(u).find(s => s.id === "url.ip_host")?.evidence[0]).toBe("inside the link: 216.58.214.206");
  });

  it("checks every address inside a link, including one at the end of the path", () => {
    expect(ids("https://www.google.com/url?a=https://a.example&b=https://b.example&c=https://c.example&q=https://paypa1.com/login")).toContain("brand.lookalike_domain");
    expect(ids("https://out.example.net/redirect/https://paypa1.com/login")).toEqual(expect.arrayContaining(["url.embedded_url", "brand.lookalike_domain"]));
  });

  it("reads addresses written into the path in encoded or shortened form", () => {
    for (const u of ["https://out.example.net/redirect/https%3A%2F%2Fpaypa1.com%2Flogin", "https://out.example.net/go/https:/paypa1.com/login"]) {
      expect(ids(u), u).toEqual(expect.arrayContaining(["url.embedded_url", "brand.lookalike_domain"]));
    }
    expect(analyzeUrl(normalizeUrlInput("https://out.example.net/go/https:/paypa1.com/login")).find(s => s.id === "url.embedded_url")?.evidence).toEqual(["https://paypa1.com/login"]);
  });

  it("reads addresses that redirectors encode or abbreviate", () => {
    for (const u of [
      "https://out.example.net/r?u=https:%252F%252Fpaypa1.com%252Flogin",
      "https://out.example.net/r?u=https:\\\\paypa1.com\\login",
      "https://out.example.net/r?next=//paypa1.com/login",
      "https://www.google.com/amp/s/paypa1.com/login",
      `https://out.example.net/r?u=${btoa("https://paypa1.com/login")}`,
      `https://out.example.net/r?u=${btoa("https://paypa1.com/login?x=1").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}`
    ]) {
      expect(ids(u), u).toEqual(expect.arrayContaining(["url.embedded_url", "brand.lookalike_domain"]));
    }
    // A path-like value in an ordinary parameter is not an address.
    expect(ids("https://shop.example.com/search?path=//paypa1.com/login")).toEqual([]);
  });

  it("opens up a redirect that wraps another redirect on the same site", () => {
    const wrapped = `https://www.google.com/url?q=${encodeURIComponent("https://www.google.com/url?q=https://paypa1.com/login")}`;
    expect(ids(wrapped)).toEqual(expect.arrayContaining(["url.embedded_url", "brand.lookalike_domain"]));
  });

  it("reads redirect parameters first, so decoys can't push them out", () => {
    const decoys = Array.from({ length: 80 }, (_, i) => `p${i}=https://site${i}.example`).join("&");
    expect(ids(`https://www.google.com/url?${decoys}&q=https://paypa1.com/login`)).toContain("brand.lookalike_domain");
  });

  it("stays fast on very long links full of addresses", () => {
    const params = Array.from({ length: 5000 }, (_, i) => `p${i}=https://host${i}.example/${"a".repeat(20)}`).join("&");
    const u = normalizeUrlInput(`https://click.example.net/r?${params}`);
    const started = performance.now();
    analyzeUrl(u);
    expect(performance.now() - started).toBeLessThan(500);
  });

  it("does not raise ordinary internationalised domains inside share links", () => {
    for (const u of ["https://www.facebook.com/sharer/sharer.php?u=https://münchen.de/", "https://twitter.com/intent/tweet?url=https://bücher.de/angebote"]) {
      expect(ids(u), u).toEqual([]);
    }
  });

  it("skips embedded addresses when the browser has already landed on the link", () => {
    const u = normalizeUrlInput("https://www.google.com/url?q=https://paypa1.com/login");
    expect(analyzeUrl(u, undefined, { followEmbedded: false }).map(s => s.id)).toEqual([]);
  });

  it("ignores harmless or same-site addresses inside a link", () => {
    for (const u of [
      "https://accounts.google.com/o/oauth2/auth?client_id=1&redirect_uri=https://www.example.com/callback",
      "https://shop.example.com/login?next=https://shop.example.com/cart",
      "https://www.example.com/search?q=https+is+secure",
      "https://www.example.com/?u=https%253A%25E0%25A4%25A",
      "https://www.example.com/?u=https://",
      "https://accounts.google.com/o/oauth2/v2/auth?client_id=1&response_type=code&redirect_uri=http://127.0.0.1:53682/",
      "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=1&redirect_uri=https://contoso-app.azurewebsites.net/auth",
      "https://www.facebook.com/sharer/sharer.php?u=https://my-recipes.xyz/pasta",
      "https://twitter.com/intent/tweet?url=https://someone.github.io/post",
      "https://app.example.com/login?return_to=http://localhost:3000/dashboard"
    ]) {
      expect(ids(u), u).toEqual([]);
    }
  });

  it("follows a chain of redirects across sites, up to three addresses deep", () => {
    const chain = `https://l.facebook.com/l.php?u=${encodeURIComponent(`https://www.google.com/url?q=${encodeURIComponent("https://paypa1.com/login")}`)}`;
    expect(ids(chain)).toEqual(expect.arrayContaining(["url.embedded_url", "brand.lookalike_domain"]));
    const tooDeep = ["https://a.example/r?u=", "https://b.example/r?u=", "https://c.example/r?u=", "https://d.example/r?u=", "https://paypa1.com/"]
      .reduceRight((inner, outer) => `${outer}${encodeURIComponent(inner)}`);
    expect(ids(tooDeep)).not.toContain("brand.lookalike_domain");
  });

  it("reports what it finds at every address inside a link", () => {
    const u = normalizeUrlInput("https://out.example.net/r?a=https://paypa1.com/login&b=http://45.13.12.1/x");
    const signals = analyzeUrl(u);
    expect(signals.map(s => s.id)).toEqual(expect.arrayContaining(["brand.lookalike_domain", "url.ip_host"]));
    expect(signals.find(s => s.id === "url.embedded_url")?.evidence).toEqual(["https://paypa1.com/login", "http://45.13.12.1/x"]);
  });

  it("lowers a brand name in someone else's domain when a big brand's own redirect carries it", () => {
    const severity = (u: string) => analyzeUrl(normalizeUrlInput(u)).find(s => s.id === "brand.name_in_foreign_host")?.severity;
    expect(severity("https://www.google.com/url?q=https://paypal-community.example.org/")).toBe("medium");
    expect(severity("https://click.example.net/r?u=https://paypal-community.example.org/")).toBe("high");
  });

  it("lines up look-alike letters with characters outside the basic plane", () => {
    expect(ids("https://😀😀-аpple.com/")).toContain("brand.homograph_domain");
  });

  it("only counts accented letters that spell a brand's whole name", () => {
    for (const u of ["https://içiciler.com.tr/", "https://äpple.se/", "https://köp-äpple.se/", "https://www.äpple-odling.se/", "https://steám.com/", "https://chasé.fr/", "https://úps.cz/"]) {
      expect(ids(u), u).not.toContain("brand.homograph_domain");
    }
    expect(ids("https://аpple.com/")).toContain("brand.homograph_domain");
    expect(ids("https://gmaïl.com/")).toContain("brand.homograph_domain");
    expect(ids("https://ɡooɡle.com/")).toContain("brand.homograph_domain");
  });

  it("flags IP hosts, userinfo tricks, punycode and odd ports", () => {
    expect(ids("http://45.13.12.1/login")).toContain("url.ip_host");
    expect(ids("https://google.com@evil.example")).toContain("url.userinfo");
    expect(ids("https://xn--pypal-4ve.com")).toContain("url.punycode");
    expect(ids("https://example.org:8443")).toContain("url.nonstandard_port");
  });
});

describe("message heuristics", () => {
  it("extracts plain and defanged links, dropping trailing punctuation", () => {
    expect(extractUrls("Go to hxxps://paypa1-secure[.]com/login now. Or (see [https://x.com/a]) and www[.]evil[.]top/p, http://ok.com.")).toEqual([
      "https://paypa1-secure.com/login",
      "https://x.com/a",
      "http://www.evil.top/p",
      "http://ok.com"
    ]);
  });

  it("escalates urgency + credential requests", () => {
    const { signals } = analyzeMessage("URGENT: your account has been suspended. Verify your account within 24 hours.");
    const got = signals.map(s => s.id);
    expect(got).toEqual(expect.arrayContaining(["message.urgency", "message.account_threat", "message.credential_request", "message.coercive_request"]));
  });

  it("treats 'account limited/frozen' wording as an account threat", () => {
    for (const text of ["Your account has been limited.", "Your account is frozen", "your account will be on hold"]) {
      expect(analyzeMessage(text).signals.map(s => s.id), text).toContain("message.account_threat");
    }
  });

  it("flags ClickFix instructions as critical", () => {
    const { signals } = analyzeMessage("To verify you are human press Windows + R, then Ctrl+V and press Enter.");
    expect(signals.find(s => s.id === "message.clickfix")?.severity).toBe("critical");
  });

  it("flags OTP sharing, remote access and gift card payment", () => {
    const got = analyzeMessage("Please share the OTP you received. Install AnyDesk so I can help. Buy 5 Google Play gift cards and send the codes.").signals.map(s => s.id);
    expect(got).toEqual(expect.arrayContaining(["message.otp_sharing", "message.remote_access", "message.payment_request"]));
  });

  it("extracts phones, emails and crypto addresses", () => {
    const { facts } = analyzeMessage("Call +1 800 555 0199 or mail help@evil.example. Send BTC to bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
    expect(facts.phoneNumbers.length).toBe(1);
    expect(facts.emails).toEqual(["help@evil.example"]);
    expect(facts.cryptoAddresses).toEqual(["bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"]);
  });

  it("leaves ordinary messages alone", () => {
    expect(analyzeMessage("Hey, are we still on for lunch at 1pm tomorrow? I booked the usual place.").signals).toEqual([]);
  });
});

describe("scoring and quick scan", () => {
  it("combines severities and maps to verdicts", () => {
    expect(riskScore([])).toBe(0);
    const high: Signal = { id: "a", category: "url", severity: "high", title: "", detail: "", evidence: [] };
    expect(riskScore([high, { ...high, id: "b" }])).toBe(75);
    expect(verdictFor(75, [high], { sufficientCoverage: true })).toBe("dangerous");
    expect(verdictFor(50, [high], { sufficientCoverage: true })).toBe("suspicious");
    expect(verdictFor(0, [], { sufficientCoverage: false })).toBe("inconclusive");
    expect(verdictFor(0, [], { sufficientCoverage: true })).toBe("low_risk");
  });

  it("quickScan picks the riskiest link and judges the text offline", () => {
    const r = quickScan("Your parcel is on hold, pay the customs fee now", ["https://example.org/track", "https://paypa1.com/pay"]);
    expect(r.primaryUrl).toBe("https://paypa1.com/pay");
    expect(r.verdict).not.toBe("low_risk");
    expect(quickScan("Team lunch is moved to Friday.").verdict).toBe("low_risk");
  });
});
