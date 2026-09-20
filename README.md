# ThreatLens

**A self-hosted investigator for suspicious links and messages.**

Paste a link, an email or an SMS. ThreatLens fetches the page from *its own server* as three different browsers, compares what each one was shown, inspects the page for credential harvesting and scam techniques, checks VirusTotal, and gives you a verdict with the evidence behind it. A companion Chrome extension flags suspicious messages on the page you're reading, entirely on-device, and sends a link for a full investigation only when you ask.

<p align="center">
  <img src="assets/web-report.png" alt="ThreatLens report for a phishing message: Dangerous verdict, signals with evidence, coverage and triage" width="820">
</p>

## What it checks

| Stage | What happens |
| --- | --- |
| **Message** | Social-engineering cues: urgency, account threats, credential and payment requests, one-time-code sharing, remote-access tools, fake virus warnings and *ClickFix* ("press Win+R and paste"). Extracts links (including defanged `hxxp://evil[.]com`), phone numbers, emails and crypto wallets. If you paste a message without a link, its riskiest link is analysed. |
| **URL** | Raw IP hosts, `user@host` tricks, punycode, abused TLDs, URL shorteners, free-hosting platforms, brand names on domains the brand doesn't own (`paypal.com.secure-login.xyz`) and look-alike domains (`paypa1.com`, `micros0ft-support.web.app`). |
| **Fetch** | The page is fetched three times, as a security crawler, a desktop browser and a mobile browser. Redirects are followed and recorded. Scripts are **never executed**. |
| **Page** | Password and card forms, forms that post to another domain or over plain HTTP, fake brand sign-in pages, clipboard-command (ClickFix) payloads, exfiltration to Telegram/Discord/form relays, obfuscated JavaScript, anti-inspection tricks, hidden iframes, notification-permission lures, executable downloads, meta/JS redirects and invalid certificates. |
| **Cloaking** | Flags pages that show scanners something different from real visitors: login forms only shown to browsers, different destinations per device, scanners blocked while browsers get content. |
| **Reputation** | VirusTotal URL report, falling back to the domain report. **Lookup only**: ThreatLens never submits your links to VirusTotal, so private links don't become public. |
| **AI summary** | Optional plain-language explanation from Google Gemini. Advisory only: it never changes the score or the verdict, and page content is passed to it as untrusted data. |

Each finding is a **signal** with a severity, an explanation and evidence. Signals combine into a 0–100 risk score and a verdict: **Dangerous**, **Suspicious**, **No threats found** or **Inconclusive**. The last one is used when ThreatLens couldn't see enough to judge, for example when the page couldn't be fetched and there's no reputation data. Each report also shows which stages ran and why any were skipped.

Reports are stored in SQLite. You can label them (confirmed malicious, false positive, ...), add notes, re-run them, and export them as JSON or as a **STIX 2.1** bundle for a SIEM or threat-intel platform.

## Quick start

Requires **Node.js 22.13+** (uses the built-in `node:sqlite`).

```bash
git clone https://github.com/commitlesslife/ThreatLens.git
cd ThreatLens
npm install
npm run build
npm start          # → http://localhost:8787
```

Optional: `cp .env.example .env` and add a `VIRUSTOTAL_API_KEY` (free) and/or `GEMINI_API_KEY`.

### Docker

```bash
docker compose up -d   # → http://localhost:8787, data in the threatlens-data volume
```

The compose file publishes the port on `127.0.0.1` only and runs the container read-only, unprivileged and with all capabilities dropped.

### Browser extension

```bash
npm run package:extension   # → packages/extension/threatlens-extension.zip
```

Or load `packages/extension/` unpacked from `chrome://extensions` (Developer mode → *Load unpacked*) after `npm run build`. Open the side panel from the toolbar (or press **Alt+Shift+T**). Set your server URL in its settings if it isn't `http://localhost:8787`.

- Scans the current page's visible messages **on-device**, using the same rules as the server. Nothing leaves the browser until you click **Investigate**.
- Right-click any link → **Check this link with ThreatLens**.
- Optional auto-scan for Gmail and WhatsApp Web. You grant those sites individually, and you can revoke everything in one click.
- No broad host permissions and no always-on content script. It uses `activeTab` and injects only when you open it.

## Configuration

All settings are environment variables (or `.env`). See [`.env.example`](.env.example) for the full list.

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST` / `PORT` | `127.0.0.1` / `8787` | Listen address. |
| `API_TOKEN` | – | Require `Authorization: Bearer <token>` on the API. **Set this before exposing the server beyond localhost.** The web UI asks for it once. |
| `VIRUSTOTAL_API_KEY` | – | Enables reputation lookups. |
| `GEMINI_API_KEY` / `GEMINI_MODEL` | – / `gemini-2.5-flash` | Enables the AI summary. |
| `DATA_DIR` / `RETENTION_DAYS` | `./data` / `90` | Where the SQLite database lives, and when old reports are deleted. |
| `ALLOWED_HOSTS` | – | Extra hostnames accepted when no token is set (DNS-rebinding guard). |
| `TRUST_PROXY` | `false` | Set when behind a reverse proxy. |

## Security model

ThreatLens fetches attacker-controlled URLs on purpose, so the fetcher is built to be safe to point at anything:

- **No SSRF.** Every DNS answer is checked *at connect time*, so there is no rebinding window. Loopback, private, link-local, CGNAT, multicast and reserved ranges are refused, including the IPv4 addresses hidden inside IPv4-mapped, NAT64 and 6to4 IPv6 addresses. Each redirect hop is re-validated, and only `http`/`https` is allowed.
- **Bounded.** Total time, response size (after decompression) and redirect count are capped. No cookies or credentials are ever sent.
- **Nothing runs.** HTML and JavaScript are parsed as text and never executed. The web UI renders all page-derived content as text under a strict Content-Security-Policy, and shows analysed URLs defanged and non-clickable.
- **The API is locked down.** It binds to localhost by default, rejects unknown `Host` headers when no token is set, allows CORS only for its own origin and browser extensions, compares tokens in constant time, rate-limits submissions and caps request bodies.

The server's IP address is visible to the sites you analyse. If that matters, run it behind a VPN or egress proxy. See [SECURITY.md](SECURITY.md) to report a vulnerability.

### Limitations

- Pages are analysed statically. Content that only appears after JavaScript runs, such as single-page-app login forms, may be missed. Script-driven redirects are reported, not followed.
- Sites behind bot protection (Cloudflare challenges and similar) often can't be seen. The report says so and stays *Inconclusive* rather than guessing.
- The brand registry covers about 30 commonly impersonated brands. Extend it in [`packages/core/src/brands.ts`](packages/core/src/brands.ts).

## API

| Method & path | Description |
| --- | --- |
| `GET /api/info` | Version, whether auth is required, enabled integrations. |
| `POST /api/analyses` | Body `{ "url"?: string, "message"?: string }` → `202 { id, status }`. |
| `GET /api/analyses/:id` | Full report. |
| `GET /api/analyses/:id/events` | Server-Sent Events progress stream (`progress`, then `done`). |
| `GET /api/analyses?q=&verdict=&limit=&offset=` | History. |
| `PATCH /api/analyses/:id` | `{ label?, note? }`. |
| `DELETE /api/analyses/:id` | Delete a report. |
| `GET /api/analyses/:id/export?format=json\|stix` | Download JSON or a STIX 2.1 bundle. |

```bash
curl -s -X POST http://localhost:8787/api/analyses \
  -H 'content-type: application/json' \
  -d '{"url":"hxxps://paypa1-secure[.]com/login"}'
```

## Development

```bash
npm run dev         # server with reload + web UI rebuild on change
npm run check       # typecheck + tests
npm run build       # web UI, extension and server bundle
```

```
packages/
  core/       Shared schemas and pure heuristics (URL, message, brands, scoring). Runs in Node and in the browser.
  server/     Express API: safe fetcher, page and cloaking analysis, VirusTotal, Gemini, SQLite, serves the web UI.
  web/        Web console (TypeScript, no framework), built with esbuild.
  extension/  Chrome MV3 extension (side panel, on-device scanning).
tests/        Vitest suites, including end-to-end runs against local phishing fixtures.
```

## License

[MIT](LICENSE)
