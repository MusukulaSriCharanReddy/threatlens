// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { externalLink, h } from "../packages/web/src/dom.js";
import { defang, defangText } from "../packages/web/src/format.js";
import { parseRoute } from "../packages/web/src/router.js";

describe("defang", () => {
  it("defangs scheme and host dots but leaves the path alone", () => {
    expect(defang("https://evil.example.com/a.b?x=1.2")).toBe("hxxps://evil[.]example[.]com/a.b?x=1.2");
    expect(defang("http://1.2.3.4:8080/")).toBe("hxxp://1[.]2[.]3[.]4:8080/");
  });

  it("handles bare domains, emails and already-defanged input", () => {
    expect(defang("evil.com/login")).toBe("evil[.]com/login");
    expect(defang("user@evil.com")).toBe("user@evil[.]com");
    expect(defang("hxxps://evil[.]com")).toBe("hxxps://evil[.]com");
  });

  it("defangs only URL-like tokens inside prose", () => {
    expect(defangText("Your parcel is held. Pay at https://pay.evil.top/x now.")).toBe(
      "Your parcel is held. Pay at hxxps://pay[.]evil[.]top/x now."
    );
    expect(defangText("Contact support@bank-secure.co")).toBe("Contact support@bank-secure[.]co");
  });
});

describe("h()", () => {
  it("never interprets strings as HTML", () => {
    const payload = '<img src=x onerror="alert(1)"><script>alert(2)</script>';
    const el = h("div", { title: payload }, payload);
    expect(el.children).toHaveLength(0);
    expect(el.textContent).toBe(payload);
    expect(el.getAttribute("title")).toBe(payload);
  });

  it("refuses external hrefs and inline handlers given as strings", () => {
    expect(() => h("a", { href: "javascript:alert(1)" })).toThrow();
    expect(() => h("a", { href: "https://evil.com" })).toThrow();
    expect(() => h("div", { onclick: "alert(1)" })).toThrow();
    expect(h("a", { href: "#/history" }).getAttribute("href")).toBe("#/history");
  });

  it("flattens children and skips empty values", () => {
    const el = h("ul", null, [h("li", null, "a"), null, false, [h("li", null, 2)]]);
    expect(el.children).toHaveLength(2);
    expect(el.textContent).toBe("a2");
  });
});

describe("externalLink()", () => {
  it("only links to VirusTotal, with safe rel/target", () => {
    const a = externalLink("https://www.virustotal.com/gui/url/abc", "Open");
    expect(a?.href).toBe("https://www.virustotal.com/gui/url/abc");
    expect(a?.rel).toBe("noopener noreferrer");
    expect(a?.target).toBe("_blank");
    expect(externalLink("https://www.virustotal.com.evil.com/x", "x")).toBeNull();
    expect(externalLink("https://evil.com/?https://www.virustotal.com/", "x")).toBeNull();
    expect(externalLink("javascript:alert(1)", "x")).toBeNull();
    expect(externalLink(null, "x")).toBeNull();
  });
});

describe("parseRoute()", () => {
  it("parses the console routes", () => {
    expect(parseRoute("")).toEqual({ name: "analyze", prefillUrl: null });
    expect(parseRoute("#/?url=hxxp%3A%2F%2Fx%5B.%5Dcom")).toEqual({ name: "analyze", prefillUrl: "hxxp://x[.]com" });
    expect(parseRoute("#/analysis/abc-123")).toEqual({ name: "report", id: "abc-123" });
    expect(parseRoute("#/history?q=paypal&verdict=dangerous&page=2")).toEqual({ name: "history", q: "paypal", verdict: "dangerous", page: 2 });
    expect(parseRoute("#/history?verdict=bogus")).toMatchObject({ verdict: null, page: 1 });
    expect(parseRoute("#/analysis/../../x")).toEqual({ name: "not_found" });
  });
});
