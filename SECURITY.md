# Security policy

ThreatLens fetches attacker-controlled content by design, so security reports are very welcome.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting instead (*Security* tab → *Report a vulnerability*). Include:

- what you found and its impact (e.g. SSRF bypass, XSS in the web console, auth bypass),
- steps or a proof of concept,
- the version or commit you tested.

You can expect an acknowledgement within a few days. Fixes are released as soon as practical, with credit if you'd like it.

## Scope

In scope:
- bypasses of the fetcher's network restrictions (reaching loopback, private or metadata addresses),
- script execution or HTML injection in the web console or extension from analysed content,
- authentication, CORS or Host-header bypasses,
- anything that lets one analysed page influence another analysis or the server.

Out of scope:
- detection gaps (a phishing page that isn't flagged). Please open a normal issue with a sample URL or HTML instead,
- deployments that set `FETCH_ALLOW_PRIVATE_NETWORKS=true` or expose the server without `API_TOKEN`, which are documented as unsafe.
