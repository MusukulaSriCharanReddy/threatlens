import { describe, expect, it } from "vitest";
import {
  AnalyzeRequestSchema,
  InvalidUrlError,
  analyzeMessage,
  analyzeText,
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

  it("flags QR-code lures and escalates them under pressure", () => {
    const got = analyzeMessage("Your MFA expires today. Scan the attached QR code with your phone to re-authenticate.").signals.map(s => s.id);
    expect(got).toEqual(expect.arrayContaining(["message.qr_lure", "message.urgency", "message.coercive_request"]));
    expect(analyzeMessage("Use this QR code to log in to the staff portal.").signals.map(s => s.id)).toContain("message.qr_lure");
    for (const text of [
      "Scan the QR code below to access your account.",
      "Scan the QR code to update your authenticator.",
      "Please scan the attached QR to re-authenticate.",
      "Scan the QR code in the attached PDF to review your document."
    ]) {
      expect(analyzeMessage(text).signals.map(s => s.id), text).toContain("message.qr_lure");
    }
  });

  it("does not escalate a QR sign-in shown on a page", () => {
    const ids = analyzeText("Scan this QR code to log in with your banking app. The QR code expires in 60 seconds.", "page").map(s => s.id);
    expect(ids).not.toContain("page.coercive_request");
  });

  it("does not flag everyday mentions of QR codes", () => {
    for (const text of [
      "Your boarding pass QR code is attached. Have a good flight!",
      "The menu QR code is on every table.",
      "Pay at the counter or with the QR code on the bill.",
      "Scan the QR code to view the menu."
    ]) {
      expect(analyzeMessage(text).signals, text).toEqual([]);
    }
    const ticket = analyzeMessage("Your QR code ticket expires in 24 hours. Show it at the front desk to sign in.").signals.map(s => s.id);
    expect(ticket).not.toContain("message.qr_lure");
    expect(ticket).not.toContain("message.coercive_request");
  });

  it("extracts phones, emails and crypto addresses", () => {
    const { facts } = analyzeMessage("Call +1 800 555 0199 or mail help@evil.example. Send BTC to bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
    expect(facts.phoneNumbers.length).toBe(1);
    expect(analyzeMessage("Call +91 98765 43210 or (808) 555-0143.").facts.phoneNumbers).toEqual(["+91 98765 43210", "(808) 555-0143"]);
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
