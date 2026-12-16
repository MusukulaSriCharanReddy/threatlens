# ThreatLens

A self-hosted investigator for suspicious links and messages. Paste what you received and get a clear verdict, what to do, and the evidence behind it.

**Check before you click.** ThreatLens opens the link on its own server, as three different browsers, so you never have to.

![Node.js 22+](https://img.shields.io/badge/Node.js-22%2B-5fa04e?logo=nodedotjs&logoColor=white)
![TypeScript strict](https://img.shields.io/badge/TypeScript-strict-3178c6?logo=typescript&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-node%3Asqlite-003b57?logo=sqlite&logoColor=white)
![Chrome MV3](https://img.shields.io/badge/Chrome-MV3%20extension-4285f4?logo=googlechrome&logoColor=white)
[![CI](https://github.com/sunildehru/ThreatLens/actions/workflows/ci.yml/badge.svg)](https://github.com/sunildehru/ThreatLens/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-0f5e52)

<p align="center">
  <img src="docs/screenshots/report.png" alt="ThreatLens report: Dangerous, 100/100. Fake PayPal sign-in page, sends data to a Telegram bot, with evidence for each finding" width="820">
</p>

## What it does

1. **Paste a link, a message, or both.** Defanged indicators like `hxxps://evil[.]com` work too. If you paste only a message, ThreatLens picks out its riskiest link.
2. **ThreatLens investigates from the server.** It fetches the page as a security crawler, a desktop browser and a phone, follows redirects, and compares what each one was shown. Page scripts are never run.
3. **You get an answer first.** A verdict (*Dangerous*, *Suspicious*, *No threats found* or *Inconclusive*), a 0–100 risk score, what to do, and every finding with its evidence. Raw technical data is one click away.

## Screenshots

| Check a link | Report on a phone | History |
|:---:|:---:|:---:|
| <img src="docs/screenshots/check.png" width="300" alt="Check page with a link field and an optional message box"> | <img src="docs/screenshots/report-mobile.png" width="150" alt="Dangerous verdict on a phone"> | <img src="docs/screenshots/history.png" width="300" alt="History of past checks with verdicts and scores"> |

| Browser extension | Dark mode |
|:---:|:---:|
| <img src="docs/screenshots/extension.png" width="230" alt="Extension side panel flagging a phishing email in Gmail"> | <img src="docs/screenshots/report-dark.png" width="420" alt="The report in dark mode"> |

<sub>Captured from the app running locally against a test phishing page. The extension view uses sample messages.</sub>

## How it's different

- **It actually looks.** Many link checkers only ask a reputation database. ThreatLens fetches the page, so it catches brand-new phishing pages no blocklist has seen yet.
- **It catches cloaking.** Phishing kits show scanners a harmless 404 and real visitors a login form. ThreatLens compares a crawler, a desktop and a phone, and flags the difference.
- **It explains itself.** Every finding says what was seen, why it matters and the evidence (the page title, the form's destination, the exact text). There are no black-box scores.
- **It's honest about uncertainty.** If the page can't be fetched, or a bot-protection wall hides it, the verdict is *Inconclusive*, never a guess. Without a VirusTotal key, reputation shows as *not configured*. It never invents results.
- **It's yours.** Self-hosted, history in a local SQLite file, no accounts, no telemetry.

## What it checks

| Area | Examples |
| --- | --- |
| **Message** | Urgency and account threats, requests for passwords, codes or payment, gift-card and crypto demands, remote-access tools, fake virus warnings, *ClickFix* ("press Win+R and paste"), QR-code lures, callback phishing (a fake charge with a number to call) |
| **Link** | Raw and disguised IP hosts (`http://3627734734`), `user@host` tricks, punycode, abused TLDs, shorteners, free-hosting platforms, brand names on domains the brand doesn't own (`paypal.com.secure-login.xyz`), look-alikes (`paypa1.com`, `micros0ft-support.web.app`), homographs written with look-alike Cyrillic, Greek or Armenian letters (`аpple.com`), risky addresses inside redirect links (`google.com/url?q=…`) |
| **Page** | Fake brand sign-in pages, brand icons hotlinked from the real site, password forms posting to another site, over plain HTTP or by email, clipboard-command payloads, exfiltration to Telegram/Discord/form relays from scripts or form actions, HTML smuggling, obfuscated scripts, anti-inspection tricks, hidden iframes, notification lures, executable downloads, invalid certificates |
| **Cloaking** | Login form hidden from scanners, different destinations per device, scanners blocked while browsers get content |
| **Reputation** | VirusTotal URL report, falling back to the domain report. Lookup only: links are never submitted, so private links stay private |
| **AI summary** | Optional plain-language explanation from Google Gemini. Advisory only: it never changes the score |

## How it works

```mermaid
flowchart LR
  A[Link and/or message] --> B[Message cues]
  A --> C[URL checks]
  C --> D{Safe fetch}
  D -- crawler --> E[Page forensics]
  D -- desktop --> E
  D -- phone --> E
  E --> F[Cloaking comparison]
  C --> G[VirusTotal lookup]
  B & E & F & G --> H[Signals]
  H --> I[Score, verdict, what to do]
  I -.optional.-> J[AI summary]
```

Every check is a small pure function that turns evidence into a **signal** with a severity. Signals combine into the risk score as `1 − Π(1 − weight)`, so several weak cues add up while no single cue is double-counted. The fetcher refuses private, loopback and cloud-metadata addresses at connect time and re-checks every redirect. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design.

## Tech stack

| Layer | Tools |
| --- | --- |
| Server | Node.js 22+, Express, built-in `node:sqlite`, node-html-parser, tldts |
| Web console | TypeScript (no framework), esbuild, self-hosted fonts, strict CSP |
| Extension | Chrome Manifest V3 side panel, on-device scanning with the shared core |
| Shared core | Zod schemas, URL/message/brand heuristics, scoring (runs in Node and the browser) |
| Quality | Vitest (131 tests, coverage thresholds), Playwright end-to-end on desktop and mobile, ESLint with complexity limits, GitHub Actions |
| Deploy | Single-process server or Docker (read-only, unprivileged container) |

## Getting started

```bash
npm install
npm run build
npm start          # http://localhost:8787
```

Requires **Node.js 22.13+**. To turn on reputation lookups and the AI summary, `cp .env.example .env` and add a free `VIRUSTOTAL_API_KEY` and/or a `GEMINI_API_KEY`.

```bash
npm run dev        # server with reload + console rebuild on change
npm run check      # lint, typecheck, tests with coverage, build
npm run test:e2e   # Playwright end-to-end (desktop + mobile)
```

### Docker

```bash
docker compose up -d   # http://localhost:8787, history in the threatlens-data volume
```

### Browser extension

```bash
npm run package:extension   # → packages/extension/threatlens-extension.zip
```

Or load `packages/extension/` unpacked from `chrome://extensions` (Developer mode → *Load unpacked*). Open it from the toolbar or with **Alt+Shift+T**. It scans the page on your device, and nothing leaves the browser until you click **Investigate** or right-click a link and choose **Check this link with ThreatLens**. Gmail and WhatsApp Web auto-scan is opt-in per site.

<details>
<summary><b>Configuration</b></summary>

All settings are environment variables (or `.env`). See [`.env.example`](.env.example) for the full list.

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST` / `PORT` | `127.0.0.1` / `8787` | Listen address |
| `API_TOKEN` | – | Require `Authorization: Bearer <token>`. **Set this before exposing the server beyond localhost.** |
| `VIRUSTOTAL_API_KEY` | – | Reputation lookups |
| `GEMINI_API_KEY` / `GEMINI_MODEL` | – / `gemini-2.5-flash` | AI summary |
| `DATA_DIR` / `RETENTION_DAYS` | `./data` / `90` | SQLite location and automatic cleanup |
| `ALLOWED_HOSTS` | – | Extra hostnames accepted when no token is set (DNS-rebinding guard) |
| `TRUST_PROXY` | `false` | Set when running behind a reverse proxy |

</details>

<details>
<summary><b>API</b></summary>

| Method & path | Description |
| --- | --- |
| `GET /api/info` | Version, whether auth is required, enabled integrations |
| `POST /api/analyses` | `{ "url"?: string, "message"?: string }` → `202 { id, status }` |
| `GET /api/analyses/:id` | Full report |
| `GET /api/analyses/:id/events` | Live progress as Server-Sent Events |
| `GET /api/analyses?q=&verdict=&limit=&offset=` | History |
| `PATCH /api/analyses/:id` | `{ label?, note? }` |
| `DELETE /api/analyses/:id` | Delete a report |
| `GET /api/analyses/:id/export?format=json\|stix` | JSON or STIX 2.1 bundle |

```bash
curl -s -X POST http://localhost:8787/api/analyses \
  -H 'content-type: application/json' \
  -d '{"url":"hxxps://paypa1-secure[.]com/login"}'
```

</details>

<details>
<summary><b>Security model and limitations</b></summary>

ThreatLens fetches attacker-controlled URLs on purpose, so:

- **No SSRF.** DNS answers are checked when the connection is made, so there's no rebinding window. Loopback, private, link-local, CGNAT and reserved ranges are refused, including IPv4 addresses hidden inside IPv4-mapped, NAT64 and 6to4 IPv6 addresses. Every redirect hop is re-validated, and only `http`/`https` is allowed.
- **Bounded.** Total time, decompressed size and redirect count are capped. No cookies or credentials are sent.
- **Nothing runs.** HTML and JavaScript are parsed as text. The console renders all page-derived content as text under a strict Content-Security-Policy, and shows analysed links defanged and non-clickable.
- **Locked-down API.** It binds to localhost by default and rejects unknown `Host` headers without a token. CORS is limited to its own origin and browser extensions. Tokens are compared in constant time, and submissions are rate-limited.

Limitations: pages are analysed statically, so content that only appears after JavaScript runs can be missed. Sites behind bot protection often can't be seen; the report says so and stays *Inconclusive*. The brand registry covers about 30 commonly impersonated brands. The server's IP is visible to the sites you check, so use a VPN or egress proxy if that matters.

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

</details>

## Project structure

```
packages/
  core/        Shared schemas and pure heuristics (URL, message, brands, scoring)
  server/      API, safe fetcher, page and cloaking analysis, VirusTotal, Gemini, SQLite; serves the console
  web/         Web console
  extension/   Chrome extension (side panel, on-device scanning)
tests/         Vitest unit and integration tests, including runs against local phishing fixtures
e2e/           Playwright end-to-end tests
```

## Contributing

Bug reports, missed detections and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
