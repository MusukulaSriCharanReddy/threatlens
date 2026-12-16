import { describe, expect, it } from "vitest";
import { confusableSkeleton, decodePunycode, hostnameToUnicode } from "@threatlens/core";

describe("Punycode decoding", () => {
  it("decodes labels the same way browsers display them", () => {
    expect(decodePunycode("pple-43d")).toBe("аpple");
    expect(decodePunycode("80ak6aa92e")).toBe("аррӏе");
    expect(decodePunycode("mnchen-3ya")).toBe("münchen");
    expect(decodePunycode("wgv71a119e")).toBe("日本語");
  });

  it("returns null for malformed input instead of throwing", () => {
    expect(decodePunycode("abc-!!")).toBeNull();
    expect(decodePunycode("ü-abc")).toBeNull();
    expect(decodePunycode("a-9")).toBeNull();
  });

  it("converts only the xn-- labels of a hostname", () => {
    expect(hostnameToUnicode("login.xn--pple-43d.com")).toBe("login.аpple.com");
    expect(hostnameToUnicode("example.com")).toBe("example.com");
    expect(hostnameToUnicode("xn--!!.com")).toBe("xn--!!.com");
  });
});

describe("confusable skeletons", () => {
  it("maps Cyrillic and Greek look-alikes and strips accents", () => {
    expect(confusableSkeleton("аррӏе")).toBe("apple");
    expect(confusableSkeleton("pаypal")).toBe("paypal");
    expect(confusableSkeleton("paypál")).toBe("paypal");
    expect(confusableSkeleton("gοοgle")).toBe("google");
  });

  it("leaves ordinary text and non-look-alike scripts alone", () => {
    expect(confusableSkeleton("example")).toBe("example");
    expect(confusableSkeleton("日本語")).toBe("日本語");
    expect(confusableSkeleton("жизнь")).toBe("жизнь");
  });

  it("leaves labels longer than DNS allows undecoded", () => {
    const long = `xn--${"a".repeat(5000)}-${"b".repeat(5000)}`;
    expect(decodePunycode(long.slice(4))).toBeNull();
    expect(hostnameToUnicode(`${long}.com`)).toBe(`${long}.com`);
  });
});
