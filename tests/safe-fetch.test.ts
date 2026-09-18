import zlib from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { FetchError, decodeBody, isPublicAddress, safeFetch, type SafeFetchOptions } from "../packages/server/src/net/safe-fetch.js";
import { html, startServer, type LocalServer } from "./helpers.js";

const opts = (o: Partial<SafeFetchOptions> = {}): SafeFetchOptions => ({
  userAgent: "test",
  timeoutMs: 3_000,
  maxBytes: 1_000_000,
  maxRedirects: 5,
  allowPrivateNetworks: true,
  ...o
});

describe("isPublicAddress", () => {
  it.each([
    ["8.8.8.8", true],
    ["104.20.23.154", true],
    ["2606:4700::6810:84e5", true],
    ["64:ff9b::808:808", true], // NAT64 of 8.8.8.8
    ["::ffff:8.8.8.8", true],
    ["127.0.0.1", false],
    ["10.0.0.5", false],
    ["172.20.1.1", false],
    ["192.168.0.10", false],
    ["169.254.169.254", false], // cloud metadata
    ["100.64.1.1", false],
    ["0.0.0.0", false],
    ["::1", false],
    ["::", false],
    ["fd12:3456::1", false],
    ["fe80::1", false],
    ["::ffff:127.0.0.1", false],
    ["::ffff:7f00:1", false],
    ["64:ff9b::7f00:1", false], // NAT64 of 127.0.0.1
    ["64:ff9b::a9fe:a9fe", false], // NAT64 of 169.254.169.254
    ["2002:7f00:1::", false], // 6to4 of 127.0.0.1
    ["not-an-ip", false]
  ])("%s → %s", (ip, expected) => {
    expect(isPublicAddress(ip)).toBe(expected);
  });
});

describe("safeFetch", () => {
  let server: LocalServer;
  let big: Buffer;

  beforeAll(async () => {
    big = Buffer.alloc(200_000, "a");
    server = await startServer((req, res) => {
      const path = req.url ?? "/";
      if (path === "/ua") return html(res, `<title>${req.headers["user-agent"]}</title>`);
      if (path.startsWith("/hop/")) {
        const n = Number(path.split("/")[2]);
        res.writeHead(302, { location: n > 0 ? `/hop/${n - 1}` : "/final" });
        return res.end();
      }
      if (path === "/final") return html(res, "<title>final</title>");
      if (path === "/to-file") {
        res.writeHead(302, { location: "file:///etc/passwd" });
        return res.end();
      }
      if (path === "/gzip") {
        res.writeHead(200, { "content-type": "text/html", "content-encoding": "gzip" });
        return res.end(zlib.gzipSync("<title>compressed</title>"));
      }
      if (path === "/big") {
        res.writeHead(200, { "content-type": "text/plain" });
        return res.end(big);
      }
      if (path === "/slow") return setTimeout(() => html(res, "late"), 2_000);
      html(res, "not found", 404);
    });
  });
  afterAll(() => server.close());

  it("refuses loopback targets unless private networks are allowed", async () => {
    await expect(safeFetch(new URL(`${server.url}/final`), opts({ allowPrivateNetworks: false }))).rejects.toMatchObject({ code: "blocked_address" });
    const port = new URL(server.url).port;
    // Hostname path goes through the guarded DNS lookup.
    await expect(safeFetch(new URL(`http://localhost:${port}/final`), opts({ allowPrivateNetworks: false }))).rejects.toMatchObject({ code: "blocked_address" });
    await expect(safeFetch(new URL(`http://[::1]:${port}/final`), opts({ allowPrivateNetworks: false }))).rejects.toBeInstanceOf(FetchError);
  });

  it("sends the profile user agent", async () => {
    const r = await safeFetch(new URL(`${server.url}/ua`), opts({ userAgent: "ThreatLensTest/1" }));
    expect(r.body.toString()).toContain("ThreatLensTest/1");
  });

  it("follows and records redirects, and caps them", async () => {
    const r = await safeFetch(new URL(`${server.url}/hop/2`), opts());
    expect(r.finalUrl).toBe(`${server.url}/final`);
    expect(r.redirects.map(h => h.status)).toEqual([302, 302, 302]);
    await expect(safeFetch(new URL(`${server.url}/hop/9`), opts({ maxRedirects: 3 }))).rejects.toMatchObject({ code: "too_many_redirects" });
  });

  it("refuses redirects to non-http schemes", async () => {
    await expect(safeFetch(new URL(`${server.url}/to-file`), opts())).rejects.toMatchObject({ code: "bad_redirect" });
  });

  it("decompresses gzip bodies", async () => {
    const r = await safeFetch(new URL(`${server.url}/gzip`), opts());
    expect(decodeBody(r.body, r.contentType)).toContain("compressed");
  });

  it("truncates bodies at maxBytes", async () => {
    const r = await safeFetch(new URL(`${server.url}/big`), opts({ maxBytes: 50_000 }));
    expect(r.bytes).toBe(50_000);
    expect(r.truncated).toBe(true);
  });

  it("times out slow servers", async () => {
    await expect(safeFetch(new URL(`${server.url}/slow`), opts({ timeoutMs: 300 }))).rejects.toMatchObject({ code: "timeout" });
  });
});

describe("decodeBody", () => {
  it("honours the declared charset", () => {
    const latin1 = Buffer.from([0x63, 0x61, 0x66, 0xe9]); // "café" in ISO-8859-1
    expect(decodeBody(latin1, "text/html; charset=iso-8859-1")).toBe("café");
  });
});
