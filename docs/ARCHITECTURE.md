# Architecture

ThreatLens is a single Node.js process that serves a JSON API and the web console, plus a Chrome extension that talks to it. All analysis logic lives in two packages: a pure, browser-safe **core** and a **server** that adds the network-facing parts.

```
packages/
  core/        schemas · URL / message / brand heuristics · scoring · quick scan
  server/      safe fetcher · page forensics · cloaking · VirusTotal · Gemini · SQLite · HTTP API
  web/         web console (served by the server)
  extension/   Chrome MV3 side panel (bundles core for on-device scanning)
```

## Request lifecycle

```mermaid
sequenceDiagram
  participant UI as Console / extension
  participant API as HTTP API
  participant M as AnalysisManager
  participant P as Pipeline
  participant DB as SQLite
  UI->>API: POST /api/analyses {url?, message?}
  API->>M: submit (validated)
  M->>DB: save report (queued)
  API-->>UI: 202 {id}
  UI->>API: GET /api/analyses/:id/events (SSE)
  M->>P: run (bounded concurrency)
  P-->>M: progress per stage
  M-->>UI: event: progress …
  P->>DB: save completed report
  M-->>UI: event: done
  UI->>API: GET /api/analyses/:id
```

The **AnalysisManager** (`server/src/analysis/manager.ts`) queues work with a concurrency limit, persists the report at each step, and keeps a replayable event log, so a client that connects late still sees every stage. Analyses left running when the process stops are marked failed on the next start.

## The pipeline

`server/src/analysis/pipeline.ts` runs these stages. Each records its coverage state (`complete`, `partial`, `skipped`, `failed` or `not_applicable`) with a human-readable note.

| Stage | Module | Notes |
| --- | --- | --- |
| Message | `core/message.ts` | Rule table of social-engineering cues; weak cues combine into a stronger "pressure + request" signal, QR-code lures escalate only in messages and only when pushed for the account, and a charge notice with a "wasn't you?" prompt and a number to call in that same sentence (or the next, after a question) becomes callback phishing. If no URL was given, the riskiest extracted link becomes the target. |
| URL | `core/url.ts`, `core/brands.ts`, `core/idn.ts` | A list of small `UrlCheck` functions: IP hosts (including disguised number forms), userinfo, punycode, homographs (decoded and read as Latin), TLDs, shorteners, free hosting, brand-in-foreign-host, homoglyph look-alikes. Addresses carried in the query string or at the end of the path (also percent-encoded, base64, scheme-less or AMP forms) are checked like the link itself, up to five hosts, following redirects inside redirects up to three deep and skipping the user's own machine and local network. Inside a big brand's own redirect, a brand name in someone else's domain is reported at medium. A landing URL after redirects is not searched again for addresses inside it. |
| Fetch | `server/net/safe-fetch.ts` | Three profiles (crawler, desktop, mobile) in parallel, alongside the VirusTotal lookup. |
| Page | `server/analysis/page.ts` | Extracts a `PageDoc` once, then runs a list of `PageCheck` functions. Scripts are read as text, never executed. Checks include brand icons hotlinked from the brand, forms posting to bots, webhooks or email (each form judged by its own fields, including fields tied to it with `form=` and a button's own `formaction`), and HTML smuggling (a file decoded and downloaded by the page's own script, recognised by its name or by a program hidden anywhere in the page's source, or carried in a data: link and recognised as a program by its name, type or first bytes; zip and Office files count only with a program's name). |
| Cloaking | `server/analysis/cloaking.ts` | Compares profiles: form hidden from the crawler, destination divergence, crawler blocked, device divergence. |
| Reputation | `server/integrations/virustotal.ts` | URL report, falling back to the domain report. Lookup only. |
| Verdict | `core/scoring.ts` | Deduplicates and scores signals; picks recommendations from a table. |
| AI | `server/integrations/gemini.ts` | Optional, after scoring, so it can't change the verdict. Evidence is sent as JSON marked untrusted. |

### Scoring

Each severity has a weight (`low 0.1`, `medium 0.25`, `high 0.5`, `critical 0.85`, `info 0`). The score is `100 × (1 − Π(1 − wᵢ))`: independent weak cues accumulate without any single one dominating, and a signal id is only counted once.

- **Dangerous** if any signal is critical or the score is ≥ 70.
- **Suspicious** if the score is ≥ 30.
- **Inconclusive** when nothing was seen: no page content (unreachable or only a bot challenge) and no reputation data. This avoids a false "all clear".
- Otherwise **No threats found**.

## Safe fetching

Fetching attacker-chosen URLs from a server invites SSRF, so `safe-fetch.ts`:

1. Accepts only `http`/`https` and strips credentials from every hop.
2. Resolves DNS inside the socket's `lookup` hook and refuses the connection if **any** answer is non-public. Because the check runs at connect time, a rebinding DNS server can't swap in a private address afterwards.
3. Classifies addresses with separate IPv4 and IPv6 block lists. IPv6 forms that carry an IPv4 address (IPv4-mapped, IPv4-compatible, NAT64, 6to4) are judged by the embedded IPv4, so NAT64 networks work and `64:ff9b::7f00:1` is still blocked.
4. Checks IP-literal hosts directly, since those skip DNS.
5. Follows redirects manually (default max 8), re-validating each hop, and caps total time and decompressed body size.
6. Retries once without certificate verification if TLS fails, and records the failure as a signal, because phishing pages with bad certificates are still worth inspecting.

## HTTP layer

`server/src/http/` is split into `middleware.ts` (security headers and CSP, Host-header guard, CORS, bearer auth, rate limiting), `routes.ts` (one small handler per endpoint), `errors.ts` (`HttpError` and the JSON error handler) and `stix.ts` (STIX 2.1 export). `app.ts` composes them in order.

Without `API_TOKEN`, requests must carry a known `Host` header. This blocks DNS-rebinding attacks from web pages against a server listening on localhost.

## Web console

A framework-free TypeScript app with hash routing (`#/`, `#/analysis/<id>`, `#/history`). All DOM is built with a small `h()` helper that only sets text and safe attributes, and refuses `href` values other than in-app hashes. The only external link it can render is a VirusTotal permalink. Analysed URLs are shown defanged.

## Extension

Manifest V3 with `activeTab` + `scripting`, and no broad host permissions. The content script is injected on demand, extracts message-like blocks (Gmail, WhatsApp Web, or generic pages) and runs core's `quickScan` locally. Only when the user clicks **Investigate** (or uses the link context menu) is a short excerpt and link sent to the configured server.

## Testing

| Layer | Where | What |
| --- | --- | --- |
| Unit | `tests/core-heuristics`, `tests/page-forensics`, `tests/integrations`, `tests/config-and-store` | Heuristics with true positives and legitimate look-alikes; VirusTotal/Gemini against fake responses |
| Network | `tests/safe-fetch` | Address classification, redirects, limits, timeouts against local servers |
| Integration | `tests/pipeline`, `tests/api` | Full pipeline and HTTP API against a local cloaking phishing site |
| UI units | `tests/web-dom`, `tests/extension-adapters` | DOM helper safety, adapters in jsdom |
| End-to-end | `e2e/` | Playwright on desktop and mobile viewports against the built server |
