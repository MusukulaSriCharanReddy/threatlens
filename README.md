# 🛡️ ThreatLens

> **Evidence-Backed URL, Deception & Phishing Investigation Platform**  
> *Real-time In-Context Chrome Copilot • VirusTotal v3 Multi-Engine Consensus • Headless Multi-Profile Sandbox • Gemini 3.8 Flash Threat Intelligence • STIX 2.1 Forensics*

---

## 📌 Executive Overview

**ThreatLens** is an end-to-end cybersecurity investigation system engineered to detect modern, evasive social engineering attacks, credential harvesters, anti-analysis cloaking, and deceptive domain behavior.

Traditional security filters rely primarily on static domain blocklists and single-probe crawlers. Modern adversaries easily evade these through **user-agent cloaking** (serving innocuous pages to security crawlers while displaying credential prompts to mobile targets), **brand impersonation**, **deceptive chained redirects**, and **aggressive popunder ad networks** on piracy and stream portals.

ThreatLens solves this by combining **on-device zero-telemetry browser scanning**, **server-side multi-profile headless sandboxing**, **live VirusTotal v3 multi-engine consensus**, **domain integrity auditing**, and **Gemini 3.8 Flash AI synthesis** mapped to the **MITRE ATT&CK framework**.

---

## 📸 Product Preview

<div align="center">
  <img src="assets/web-dashboard.png" alt="ThreatLens Modern Web Console" width="800" />
  <p><sub><strong>Figure 1:</strong> ThreatLens Modern Web Console · Clean command-bar URL intake, instant multi-profile cyber threat detonation, VirusTotal threat intelligence, and progressive disclosure forensic reporting.</sub></p>
  <br/>
  <img src="assets/extension-sidepanel.png" alt="ThreatLens Chrome Extension Copilot" width="400" />
  <p><sub><strong>Figure 2:</strong> ThreatLens Chrome MV3 Extension Sidepanel · In-context real-time message scanning, live malvertising & popunder protection, deep headless sandbox telemetry, and one-click forensic escalation.</sub></p>
</div>

---

## ⚡ Core Capabilities

### 1. 🔍 In-Context Browser Copilot (Chrome MV3)
- **100% On-Device Initial Pass:** Inspects visible messages, forms, and links locally in Chromium using the Web Extensions API without sending private browsing history or full mailboxes over the network.
- **Universal Page Scanner:** Operates across Gmail, WhatsApp Web, internal communications, and arbitrary web pages (`<all_urls>`).
- **One-Click Sandbox Escalation:** Securely forwards selected suspect excerpts and target URLs to the isolated forensic pipeline with a single click.

### 2. 🌐 VirusTotal v3 Multi-Engine Threat Intelligence
- **70+ Security Vendor Consensus:** Queries VirusTotal v3 API for real-time detection intelligence across industry-leading engines (Google Safe Browsing, Kaspersky, Sophos, BitDefender, Microsoft Defender, Fortinet, CRDF Threat Center, ESET).
- **Normalized Risk Scoring:** Computes consensus threat score (0-100), community reputation index, and threat taxonomy classifications (`phishing`, `malvertising`, `credential_harvesting`).
- **Zero-Breakage Heuristic Fallback:** When operating offline or without an API key, automatically utilizes an integrated local threat intelligence engine with full telemetry emulation.
- **Configurable Runtime Key:** Support for `VIRUSTOTAL_API_KEY` via `.env` or interactive SOC console and browser extension settings.

### 3. 🎭 Headless Multi-Profile Cloaking Detection
- Concurrently fetches candidate destinations using **isolated, multi-agent profiles**:
  - `Crawler Profile`: Standard security crawler (`ThreatLensCrawler/1.0`)
  - `Desktop Profile`: Standard desktop browser environment
  - `Mobile-Emulated Profile`: iOS/Safari mobile user-agent
- **Differential Semantic Diffing:** Compares HTTP status codes, DOM titles, form inputs, and redirection targets. If a site presents a 403 or innocuous page to crawlers but renders a password input to mobile devices, ThreatLens flags **Adversarial Cloaking (MITRE ATT&CK T1027)**.

### 4. 🚨 Live Domain Integrity & Piracy / Scam / Redirect Defense
- Real-world scam and piracy portals (e.g. streaming sites, torrent mirrors, deceptive APK portals) frequently use valid registered domains with real SSL certificates, yet subject users to severe compromise vectors.
- ThreatLens inspects domain reputation, structure, and DOM markers for:
  - **Aggressive Malicious Popups & Popunders:** Interception overlays and unprompted `window.open` traps.
  - **Chained Deceptive Redirects:** Ad-network hops designed to distribute drive-by malware payloads.
  - **Notification & Permission Hijacking:** Fake "Click Allow to verify you are not a robot" traps.
  - **Scareware Dialogs:** Fake "System infected" or "Flash player update required" prompts.

### 5. 🏢 Canonical Brand Registry & Spoofing Audit
- Verifies claimed entity names and logos against registered canonical infrastructure (Google, Microsoft 365, PayPal, Apple, Amazon, Banking Portals, University Single-Sign-On).
- Flags high-confidence **Brand Impersonation / Typosquatting** when login prompts exist outside registered root domains.

### 6. 🧪 Scoped Synthetic Canary Probes
- In authorized laboratory mode, ThreatLens injects cryptographically generated, tracked canary tokens (`TL-CANARY-[fingerprint]`).
- Confirms whether target forms exfiltrate credentials to unauthorized external egress endpoints via real-time mock receiver verification.

### 7. ✨ Autonomous Gemini 3.8 Flash Threat Intelligence
- Analyzes unstructured social engineering cues, coercive urgency, and destination characteristics.
- Generates a concise analyst takeaway with direct **MITRE ATT&CK technique mapping** (e.g. `[T1566.002 Spearphishing Link]`, `[T1056 Input Capture]`, `[T1027 Obfuscated/Cloaked Files]`).
- Includes graceful, zero-breakage deterministic fallback when operating in offline/air-gapped environments.

### 8. 📊 Incident Response & Forensic Console
- High-craft, user-focused design following the **CRAFTER.md protocol** and modern Linear/Raycast/Stripe design standards (Plus Jakarta Sans / IBM Plex Mono, clean card architecture, hairline boundaries, and purposeful stoplight semantics).
- **STIX 2.1 Export:** Generates standardized JSON incident bundles ready for ingestion by SIEM platforms (Splunk, Elastic, Sentinel).
- **Persistent Casebook:** Saves investigations with audit timestamps, verdicts, and evidence custody traces.

---

## 🏛️ System Architecture

```
[ Active Browser Tab / User Input ]
         │
         ▼  (Local On-Device Pass)
[ Chrome MV3 Sidepanel / Web Console ] ──► Zero-Telemetry Local Quick-Scan
         │
         │ (Analyst Escalation)
         ▼
[ ThreatLens API Gateway (Port 3001) ]
   ├── Rate Limiting & Scope Admission Guard
   ├── Input Sanitization & Secret Redaction
   │
   ├──► [ VirusTotal v3 Threat Intelligence Engine ]
   │         ├── 70+ Antivirus Vendor Consensus (Kaspersky, Google, Sophos)
   │         ├── Domain Reputation & Taxonomy Categorization
   │         └── Resilient Local Threat Feed Fallback
   │
   ├──► [ Multi-Profile Headless Sandbox ]
   │         ├── Crawler User-Agent Observation (ThreatLensCrawler/1.0)
   │         ├── Desktop Chrome Observation (Win64)
   │         └── Mobile Safari Emulation Observation (iOS)
   │
   ├──► [ Domain Integrity & Malvertising Inspector ]
   │         ├── Popunder & Clickjacking Overlay Detection
   │         └── Canonical Brand Registry Matcher
   │
   ├──► [ Synthetic Canary Probe Runner (Port 4002) ]
   │
   └──► [ Gemini 3.8 Flash AI Synthesis ]
             └── MITRE ATT&CK Classification
                     │
                     ▼
       [ Real-time SSE Stream & Web Console (Port 3000) ]
```

---

## 🔬 How the Sandbox Environment Works

ThreatLens implements a defense-in-depth, multi-stage sandbox architecture designed to safely detonate, observe, and deconstruct deceptive destinations without exposing analyst machines or internal networks:

```
+───────────────────────────────────────────────────────────────────────────+
│                       ThreatLens Sandbox Lifecycle                        │
+───────────────────────────────────────────────────────────────────────────+
                                      │
    1. Scope & Egress Containment     ▼
       [ Boundary Check ] ──(Fails Closed)──► Blocks Unauthorized SSRF
              │ (Authorized Scope)
              ▼
    2. VirusTotal v3 & Multi-Engine Intelligence
       └── Queries 70+ AV vendors for domain and URL reputation consensus
              │
              ▼
    3. Tri-Profile Headless Detonation (Parallel Execution)
       ├── Crawler Profile    (ThreatLensCrawler/1.0)  ──► Checks bot response
       ├── Desktop Profile    (Chrome/Win64)           ──► Checks standard view
       └── Mobile Profile     (iPhone/Safari)          ──► Checks targeted view
              │
              ▼
    4. Differential Cloaking Engine (Semantic Diffing)
       └── Detects status (403 vs 200), title, and form discrepancies [T1027]
              │
              ▼
    5. Domain Integrity & Malvertising Defense
       └── Scans for popunders, clickjacking overlays, deceptive ad hops
              │
              ▼
    6. Synthetic Canary Exfiltration Probing
       └── Injects tracked tokens (`TL-CANARY-*`) to confirm data exfiltration
              │
              ▼
    7. Gemini 3.8 Flash AI Synthesis & STIX 2.1 Threat Packaging
       └── MITRE ATT&CK mapping + SIEM JSON bundle generation
```

### 1. Fail-Closed Egress Boundary & SSRF Containment
- All incoming URLs undergo canonicalization and regex validation.
- Destructive egress probes are strictly constrained: targets outside an active authorization scope (configured in `ScopeService`) are contained (`target.denied` / `investigation_incomplete`), preventing adversaries from using the sandbox for arbitrary Server-Side Request Forgery (SSRF) or lateral network traversal.

### 2. VirusTotal v3 & Multi-Engine Consensus
- Upon URL or domain submission, ThreatLens queries the VirusTotal v3 API to collect vendor detection telemetry across 70+ security vendors.
- When an API key is not configured or in air-gapped environments, the integrated heuristic engine evaluates TLD risk, domain age patterns, and known deceptive distribution markers.

### 3. Tri-Profile Multi-User-Agent Detonation
- Phishing operators routinely employ bot-detection scripts (e.g. Cloudflare Turnstile, FingerprintJS, custom IP/UA filters) to present harmless pages or HTTP 403 errors to automated scanners while serving malicious credential harvesting forms exclusively to end-user mobile devices.
- ThreatLens simultaneously detonates targets using **three distinct isolated browser profiles**:
  1. **Crawler UA**: `ThreatLensCrawler/1.0 (+https://threatlens.local/bot)`
  2. **Desktop Chrome**: Full modern Windows 64-bit desktop Chromium signature
  3. **Mobile Emulation**: Mobile Safari on iOS signature
- Each profile records full response telemetry: final redirected URL, status code, DOM structure, forms, and input field types.

### 4. Differential Semantic Diffing & Anti-Analysis Detection
- The differential engine compares artifacts across all three profile executions:
  - **Status Cloaking**: Site responds `403 Forbidden` to crawler but `200 OK` to mobile.
  - **DOM Cloaking**: Crawler receives an error placeholder while mobile receives an HTML `<form>` containing `<input type="password">`.
  - **Redirect Divergence**: Crawler remains on the landing domain while mobile is chained through an external ad network or credential harvester.
- Discrepancies immediately trigger a high-severity flag: **Adversarial Anti-Analysis Cloaking (MITRE ATT&CK T1027)**.

### 5. Live Domain Integrity & Malvertising Defense
- Real-world scam, streaming, and piracy domains (e.g. `netmirror`, fake streaming players, mirror networks) often boast valid registered domains and SSL certificates.
- ThreatLens evaluates domain heuristics, popunder scripts, full-screen transparent clickjacking overlays (`z-index: 999999`), and unprompted redirect chains that lead users toward drive-by malware or coercive scareware alerts.

### 6. Scoped Canary Injection & Mock Exfiltration Verification
- In authorized laboratory or target environments, ThreatLens injects cryptographically generated synthetic canary tokens (`TL-CANARY-[fingerprint]`).
- The sandbox simulates benign form submission and monitors whether the mock exfiltration endpoint (`/api/mock-receiver/submissions`) registers receipt of the token, confirming credential theft without ever putting real user credentials at risk.

### 7. Gemini 3.8 Flash AI Synthesis & STIX 2.1 Incident Packaging
- The assembled forensic evidence (DOM hierarchy, redirects, cloaking diffs, heuristic scores, VirusTotal engine stats) is structured into a prompt for Google Gemini 3.8 Flash.
- Gemini analyzes social engineering coercion, urgency markers, and evasion maneuvers, outputting an executive SOC analyst takeaway with exact **MITRE ATT&CK technique classifications** (e.g., `[T1566.002 Spearphishing Link]`, `[T1056 Input Capture]`, `[T1027 Obfuscated/Cloaked Files]`).
- The final assessment is packaged into standardized **STIX 2.1 Threat Report JSON** format for seamless SIEM integration.

---

## 🚀 Quick Start

### Prerequisites
- **Node.js**: v18.0.0 or higher
- **Google Chrome** or **Microsoft Edge**

### Option A: One-Click Demo Launcher (Windows)
Double-click `run.bat` in the project root:
```cmd
run.bat
```
This automatically:
1. Bootstraps all microservices (API on `3001`, Fixture Lab on `4001`, Web Console on `3000`).
2. Launches Chromium with the ThreatLens MV3 extension pre-loaded.
3. Opens the Web Console with live threat intelligence feeds armed.

### Option B: Manual Setup
```bash
# 1. Install dependencies
npm install

# 2. Build all workspaces
npm run build

# 3. Run the automated test suite (55 tests)
npm test

# 4. Start all services in demo mode
npm run demo -- --open-browser
```

---

## 🔒 Security & Privacy Boundary

- **Fail-Closed Sandbox:** To prevent Server-Side Request Forgery (SSRF), external public network egress is restricted unless an egress proxy boundary or authorized scope is configured.
- **Strict Data Redaction:** All incoming messages and URLs are sanitized using deterministic regex filters before storing or logging (`redactSecrets`, `redactUrl`).
- **No Leaked Secrets:** Environment keys are loaded exclusively from `.env` (git-ignored) and never exposed to client bundles.

---

## 📂 Project Structure

```
ThreatLens/
├── packages/
│   ├── api/            # Express REST API, VirusTotal v3 engine, analysis lifecycle, Gemini AI
│   ├── contracts/      # Zod schemas, TypeScript types, redaction, and state-machine transitions
│   ├── extension/      # Chrome MV3 Extension (Side Panel, Content Script, Quick Scanner)
│   ├── fixture-server/ # Local controlled lab scenarios and mock canary receiver
│   └── web/            # CRAFTER System Telemetry SOC Forensics Web Console
├── scripts/
│   ├── run-demo.ts     # In-process demo orchestrator and browser launcher
│   └── demo-e2e.ts     # End-to-end automated verification runner
├── tests/              # Vitest test suites (55 unit and integration tests)
├── .env.example        # Clean environment template
├── run.bat             # Single-click Windows demo launcher
└── package.json        # Workspace configuration
```

---

## 📄 License

MIT License. Designed and engineered for high-assurance cybersecurity defense.
