# Contributing to ThreatLens

Thanks for helping. Bug reports, missed detections and pull requests are all welcome.

## Setup

```bash
npm install
npm run build
npm run dev        # server with reload + web console rebuild on change → http://localhost:8787
```

Requires Node.js 22.13 or newer.

## Before you open a pull request

```bash
npm run check      # lint, typecheck, unit/integration tests with coverage, build
npm run test:e2e   # Playwright end-to-end tests (run `npx playwright install chromium` once,
                   # or set PLAYWRIGHT_CHANNEL=chrome to use an installed Chrome)
```

The lint config keeps functions small: cyclomatic complexity ≤ 10, nesting depth ≤ 3, at most 4 parameters and 80 lines per function. If a rule fights you, split the function rather than disabling the rule.

## Adding a detection

Most detections are small, pure functions:

| Kind | Where |
| --- | --- |
| URL checks | `packages/core/src/url.ts` (`URL_CHECKS`) |
| Message cues | `packages/core/src/message.ts` (`MESSAGE_RULES`) |
| Impersonated brands | `packages/core/src/brands.ts` (`BRANDS`) |
| Page forensics | `packages/server/src/analysis/page.ts` (`PAGE_CHECKS`) |
| Cloaking | `packages/server/src/analysis/cloaking.ts` |

Every new rule needs a test for something it **should** flag and for a legitimate look-alike it **must not** flag. False positives erode trust faster than misses.

### Malicious samples in tests

Windows Defender and other antivirus tools quarantine source files containing literal attack strings (for example a PowerShell download cradle). Build such samples at runtime by joining parts, as `tests/page-forensics.test.ts` does.

## Security

Never weaken the fetcher's network checks (`packages/server/src/net/safe-fetch.ts`) or render analysed content as HTML. Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).
