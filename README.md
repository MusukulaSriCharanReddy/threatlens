# 🛡️ ThreatLens

> **Evidence-Backed URL, Deception & Phishing Investigation Platform**  
> *Real-time In-Context Chrome Copilot • Headless Multi-Profile Sandbox • Gemini 3.8 Flash Threat Intelligence • STIX 2.1 Forensics*

---

## 📌 Executive Overview

**ThreatLens** is an end-to-end cybersecurity investigation system engineered to detect modern, evasive social engineering attacks, credential harvesters, anti-analysis cloaking, and deceptive domain behavior.

Traditional security filters rely primarily on static domain blocklists and single-probe crawlers. Modern adversaries easily evade these through **user-agent cloaking** (serving innocuous pages to security crawlers while displaying credential prompts to mobile targets), **brand impersonation**, **deceptive chained redirects**, and **aggressive popunder ad networks** on piracy and stream portals.

ThreatLens solves this by combining **on-device zero-telemetry browser scanning**, **server-side multi-profile headless sandboxing**, **live domain integrity auditing**, and **Gemini 3.8 Flash AI synthesis** mapped to the **MITRE ATT&CK framework**.

---

## ⚡ Core Capabilities

### 1. 🔍 In-Context Browser Copilot (Chrome MV3)
- **100% On-Device Initial Pass:** Inspects visible messages, forms, and links locally in Chromium using the Web Extensions API without sending private browsing history or full mailboxes over the network.
- **Universal Page Scanner:** Operates across Gmail, WhatsApp Web, internal communications, and arbitrary web pages (`<all_urls>`).
- **One-Click Sandbox Escalation:** Securely forwards selected suspect excerpts and target URLs to the isolated forensic pipeline with a single click.

### 2. 🎭 Headless Multi-Profile Cloaking Detection
- Concurrently fetches candidate destinations using **isolated, multi-agent profiles**:
  - `Crawler Profile`: Standard security crawler (`ThreatLensCrawler/1.0`)
  - `Desktop Profile`: Standard desktop browser environment
  - `Mobile-Emulated Profile`: iOS/Safari mobile user-agent
- **Differential Semantic Diffing:** Compares HTTP status codes, DOM titles, form inputs, and redirection targets. If a site presents a 403 or innocuous page to crawlers but renders a password input to mobile devices, ThreatLens flags **Adversarial Cloaking (MITRE ATT&CK T1027)**.

### 3. 🚨 Live Domain Integrity & Piracy / Scam / Redirect Defense
- Real-world scam and piracy portals (e.g. streaming sites, torrent mirrors, deceptive APK portals) frequently use valid registered domains with real SSL certificates, yet subject users to severe compromise vectors.
- ThreatLens inspects domain reputation, structure, and DOM markers for:
  - **Aggressive Malicious Popups & Popunders:** Interception overlays and unprompted `window.open` traps.
  - **Chained Deceptive Redirects:** Ad-network hops designed to distribute drive-by malware payloads.
  - **Notification & Permission Hijacking:** Fake "Click Allow to verify you are not a robot" traps.
  - **Scareware Dialogs:** Fake "System infected" or "Flash player update required" prompts.

### 4. 🏢 Canonical Brand Registry & Spoofing Audit
- Verifies claimed entity names and logos against registered canonical infrastructure (Google, Microsoft 365, PayPal, Apple, Amazon, Banking Portals, University Single-Sign-On).
- Flags high-confidence **Brand Impersonation / Typosquatting** when login prompts exist outside registered root domains.

### 5. 🧪 Scoped Synthetic Canary Probes
- In authorized laboratory mode, ThreatLens injects cryptographically generated, tracked canary tokens (`TL-CANARY-[fingerprint]`).
- Confirms whether target forms exfiltrate credentials to unauthorized external egress endpoints via real-time mock receiver verification.

### 6. ✨ Autonomous Gemini 3.8 Flash Threat Intelligence
- Analyzes unstructured social engineering cues, coercive urgency, and destination characteristics.
- Generates a concise analyst takeaway with direct **MITRE ATT&CK technique mapping** (e.g. `[T1566.002 Spearphishing Link]`, `[T1056 Input Capture]`).
- Includes graceful, zero-breakage deterministic fallback when operating in offline/air-gapped environments.

### 7. 📊 SOC Forensics & Incident Response Console
- Modern dark-themed cyber HUD with interactive Threat Severity Gauge (0–100 risk score).
- **STIX 2.1 Export:** Generates standardized JSON incident bundles ready for ingestion by SIEM platforms (Splunk, Elastic, Sentinel).
- **Persistent Casebook:** Saves investigations with audit timestamps, verdicts, and evidence custody traces.

---

## 🏛️ System Architecture

```
[ Active Browser Tab ]
         │
         ▼  (Local On-Device DOM Pass)
[ Chrome MV3 Sidepanel ] ──► Zero-Telemetry Local Quick-Scan
         │
         │ (User-Initiated Escalation)
         ▼
[ ThreatLens API Gateway (Port 3001) ]
   ├── Rate Limiting & Scope Admission Guard
   ├── Input Sanitization & Secret Redaction
   │
   ├──► [ Multi-Profile Headless Sandbox ]
   │         ├── Crawler User-Agent Observation
   │         ├── Desktop Chrome Observation
   │         └── Mobile Safari Emulation Observation
   │
   ├──► [ Domain Integrity & Malvertising Inspector ]
   │         ├── Popup & Redirect Risk Classifier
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
3. Opens the interactive scenario fixtures and Web Console side-by-side.

### Option B: Manual Setup
```bash
# 1. Install dependencies
npm install

# 2. Build all workspaces
npm run build

# 3. Run the automated test suite
npm test

# 4. Start all services in demo mode
npm run demo -- --open-browser
```

---

## 🧪 Built-in Test Scenarios & Gallery

Navigate to `http://localhost:4001/fixtures/samples` when running the demo to test live scenarios:

| Category | Scenario | Simulated Threat Vector | Expected Verdict |
| :--- | :--- | :--- | :--- |
| **Credential Harvesting** | `/fixtures/scholarship` | Coercive \$2,500 lure demanding password within 2h | `ACTION CONCERN SUPPORTED` (Score: 82) |
| **Adversarial Evasion** | `/fixtures/cloaked` | 403 to crawlers, password trap to mobile | `ACTION CONCERN SUPPORTED` (Cloaking diff detected) |
| **Brand Impersonation** | `/fixtures/brand-clone` | Bank login rendered on non-canonical test host | `ACTION CONCERN SUPPORTED` (Brand discrepancy) |
| **Malvertising / Piracy** | `/fixtures/payment-fraud` | Aggressive popup lure & unauthorized wire invoice | `ACTION CONCERN SUPPORTED` (Redirect risk) |
| **Egress Containment** | `https://external.test` | Untrusted public destination | `INVESTIGATION INCOMPLETE` (Fails closed safely) |
| **Verified Baseline** | `/fixtures/benign-portal` | Standard institutional library book hold notice | `EXPECTED FLOW SUPPORTED` (Score: 12) |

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
│   ├── api/            # Express REST API, analysis lifecycle, multi-profile engine, Gemini AI
│   ├── contracts/      # Zod schemas, TypeScript types, redaction, and state-machine transitions
│   ├── extension/      # Chrome MV3 Extension (Side Panel, Content Script, Quick Scanner)
│   ├── fixture-server/ # Local controlled lab scenarios and mock canary receiver
│   └── web/            # Dark-theme Cyber Forensics & SOC Operations Web Console
├── scripts/
│   ├── run-demo.ts     # In-process demo orchestrator and browser launcher
│   └── demo-e2e.ts     # End-to-end automated verification runner
├── tests/              # Vitest test suites (50 unit and integration tests)
├── .env.example        # Clean environment template
├── run.bat             # Single-click Windows demo launcher
└── package.json        # Workspace configuration
```

---

## 📄 License

MIT License. Designed and engineered for high-assurance cybersecurity defense.
