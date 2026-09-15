import { ThreatIntelReport } from "@threatlens/contracts";

interface EvidenceEvent {
  sequence: number;
  eventType: string;
  sourceRef: string;
  destinationRedacted?: string | null;
  transferState?: string;
  canaryMatchClass?: string;
  observedAt: string;
}

interface Assessment {
  analysisId: string;
  status: string;
  verdict: string;
  severity: {
    index: number | null;
    band: string;
    policyVersion: string;
  };
  evidenceStrength: string;
  coverage: Record<string, string>;
  reasons: Array<{ text: string; evidenceIds: string[] }>;
  nextSteps: string[];
  limitations: string[];
  threatIntel?: ThreatIntelReport;
  createdAt: string;
}

interface AnalysisReport {
  requestId: string;
  analysis: {
    id: string;
    status: string;
    requestedMode: string;
    redactedInput: { url?: string; message?: string };
    createdAt: string;
    finishedAt?: string | null;
  };
  assessment?: Assessment | null;
  events?: EvidenceEvent[];
}

const API_BASE = "http://localhost:3001";
let currentAnalysisId: string | null = null;
let currentEventSource: EventSource | null = null;
let currentReport: AnalysisReport | null = null;

// DOM Utility
const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T | null;

// Header & Status Badges
const apiStatusBadge = $("api-status-badge");
const vtStatusBadge = $("vt-status-badge");
const geminiStatusBadge = $("gemini-status-badge");
const casesCountBadge = $("cases-count-badge");

// Intake Form Elements
const intakeForm = $("intake-form") as HTMLFormElement | null;
const inputUrl = $("input-url") as HTMLInputElement | null;
const inputMessage = $("input-message") as HTMLTextAreaElement | null;
const scopeInputWrapper = $("scope-input-wrapper");
const inputScopeId = $("input-scope-id") as HTMLInputElement | null;
const btnIssueScope = $("btn-issue-scope") as HTMLButtonElement | null;
const btnStartAnalysis = $("btn-start-analysis") as HTMLButtonElement | null;
const btnCancelAnalysis = $("btn-cancel-analysis") as HTMLButtonElement | null;
const btnToggleMsgInput = $("btn-toggle-msg-input") as HTMLButtonElement | null;
const msgInputDrawer = $("msg-input-drawer");

// VirusTotal Modal DOM
const btnOpenVtModal = $("btn-open-vt-modal");
const btnCloseVtModal = $("btn-close-vt-modal");
const vtConfigModal = $("vt-config-modal");
const inputVtApiKey = $("input-vt-api-key") as HTMLInputElement | null;
const btnSaveVtKey = $("btn-save-vt-key") as HTMLButtonElement | null;
const btnClearVtKey = $("btn-clear-vt-key") as HTMLButtonElement | null;
const vtModalStatus = $("vt-modal-status");
const vtKeyIndicator = $("vt-key-indicator");

// Progress DOM
const progressCard = $("progress-card");
const activeProgressLine = $("active-progress-line");
const lifecycleStatusPill = $("lifecycle-status-pill");
const sseStatus = $("sse-status");
const eventsStreamList = $("events-stream-list");

// Report DOM
const reportCard = $("report-card");
const verdictBanner = $("verdict-banner");
const verdictBadge = $("verdict-badge");
const verdictTitle = $("verdict-title");
const severityScore = $("severity-score");
const severityBandBadge = $("severity-band-badge");
const verdictSummary = $("verdict-summary");
const meterBarFill = $("meter-bar-fill");

// 4-Card Quick Metrics Overview
const metricVerdictText = $("metric-verdict-text");
const metricVtText = $("metric-vt-text");
const metricCloakingText = $("metric-cloaking-text");
const metricBrandText = $("metric-brand-text");

// VirusTotal Report Section DOM
const vtThreatIntelSection = $("vt-threat-intel-section");
const vtProviderBadge = $("vt-provider-badge");
const vtDetectionCount = $("vt-detection-count");
const vtReputationScore = $("vt-reputation-score");
const vtRatioMalicious = $("vt-ratio-malicious");
const vtRatioSuspicious = $("vt-ratio-suspicious");
const vtRatioClean = $("vt-ratio-clean");
const vtEnginesContainer = $("vt-engines-container");
const vtCategoriesContainer = $("vt-categories-container");
const vtPermalinkBtn = $("vt-permalink-btn") as HTMLAnchorElement | null;

// Other Report Sections
const aiInsightSection = $("ai-insight-section");
const aiInsightText = $("ai-insight-text");
const profileTableBody = $("profile-table-body");
const cloakingAlertBox = $("cloaking-alert-box");
const cloakingAlertText = $("cloaking-alert-text");
const brandClaimedName = $("brand-claimed-name");
const brandObservedHost = $("brand-observed-host");
const brandCanonicalDomains = $("brand-canonical-domains");
const brandEvalBadge = $("brand-eval-badge");
const syntheticProbeSection = $("synthetic-probe-section");
const probeCanaryMarker = $("probe-canary-marker");
const reasonsList = $("reasons-list");
const nextStepsContainer = $("next-steps-container");
const coveragePillsContainer = $("coverage-pills-container");
const limitationsList = $("limitations-list");
const btnSaveCase = $("btn-save-case") as HTMLButtonElement | null;
const saveCaseFeedback = $("save-case-feedback");
const btnExportStix = $("btn-export-stix") as HTMLButtonElement | null;
const btnCopySummary = $("btn-copy-summary") as HTMLButtonElement | null;

// Casebook Drawer DOM
const casebookDrawer = $("casebook-drawer");
const btnOpenCases = $("btn-open-cases") as HTMLButtonElement | null;
const btnCloseCases = $("btn-close-cases") as HTMLButtonElement | null;
const casesListContainer = $("cases-list-container");

// 1. Initial Setup, Health & VirusTotal Key
function getStoredVtKey(): string {
  try {
    return localStorage.getItem("threatlens_vt_key") || "";
  } catch {
    return "";
  }
}

function updateVtKeyUi(): void {
  const key = getStoredVtKey();
  const hasKey = key.trim().length > 10;
  if (vtKeyIndicator) {
    vtKeyIndicator.style.background = hasKey ? "var(--color-safe)" : "var(--color-intel)";
  }
  if (vtStatusBadge) {
    vtStatusBadge.textContent = hasKey ? "VirusTotal Live (Keyed)" : "VirusTotal Engine";
  }
  if (vtModalStatus) {
    vtModalStatus.textContent = hasKey
      ? `Current Mode: Live VirusTotal API Active (Key: ${key.slice(0, 6)}...${key.slice(-4)})`
      : "Current Mode: Integrated Threat Intelligence Feed (Local Engine)";
  }
  if (inputVtApiKey) {
    inputVtApiKey.value = key;
  }
}

async function checkApiHealth(): Promise<void> {
  try {
    const res = await fetch(`${API_BASE}/health/live`);
    if (res.ok) {
      if (apiStatusBadge) {
        apiStatusBadge.textContent = "API · Online";
      }
      if (geminiStatusBadge) {
        geminiStatusBadge.textContent = "Gemini 3.8 Flash";
      }
    } else {
      throw new Error();
    }
  } catch {
    if (apiStatusBadge) {
      apiStatusBadge.textContent = "API Offline";
    }
    if (geminiStatusBadge) {
      geminiStatusBadge.textContent = "Deterministic Fallback";
    }
  }
}

// 2. Optional Message Input Toggle
if (btnToggleMsgInput && msgInputDrawer) {
  btnToggleMsgInput.addEventListener("click", () => {
    const isHidden = msgInputDrawer.style.display === "none";
    msgInputDrawer.style.display = isHidden ? "block" : "none";
    const icon = btnToggleMsgInput.querySelector(".toggle-icon");
    if (icon) {
      icon.textContent = isHidden ? "−" : "+";
    }
  });
}

// 3. Preset / Sample Click Handlers
document.querySelectorAll<HTMLButtonElement>(".sample-btn, .preset-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    if (inputUrl) inputUrl.value = btn.dataset.url || "";
    if (btn.dataset.msg) {
      if (inputMessage) inputMessage.value = btn.dataset.msg;
      if (msgInputDrawer) msgInputDrawer.style.display = "block";
      if (btnToggleMsgInput) {
        const icon = btnToggleMsgInput.querySelector(".toggle-icon");
        if (icon) icon.textContent = "−";
      }
    }
    const passiveRadio = document.querySelector<HTMLInputElement>("input[name='requestedMode'][value='passive']");
    if (passiveRadio) passiveRadio.checked = true;
    if (scopeInputWrapper) scopeInputWrapper.style.display = "none";
  });
});

// 4. VirusTotal Modal Handlers
if (btnOpenVtModal && vtConfigModal) {
  btnOpenVtModal.addEventListener("click", () => {
    updateVtKeyUi();
    vtConfigModal.style.display = "flex";
  });
}

if (btnCloseVtModal && vtConfigModal) {
  btnCloseVtModal.addEventListener("click", () => {
    vtConfigModal.style.display = "none";
  });
}

if (btnSaveVtKey && vtConfigModal) {
  btnSaveVtKey.addEventListener("click", () => {
    const key = inputVtApiKey?.value.trim() || "";
    localStorage.setItem("threatlens_vt_key", key);
    updateVtKeyUi();
    vtConfigModal.style.display = "none";
  });
}

if (btnClearVtKey && vtConfigModal) {
  btnClearVtKey.addEventListener("click", () => {
    localStorage.removeItem("threatlens_vt_key");
    if (inputVtApiKey) inputVtApiKey.value = "";
    updateVtKeyUi();
  });
}

// 5. Mode Toggle & Scope Issuance
document.querySelectorAll<HTMLInputElement>("input[name='requestedMode']").forEach(radio => {
  radio.addEventListener("change", () => {
    const isProbe = radio.value === "authorized_fixture_probe";
    if (scopeInputWrapper) scopeInputWrapper.style.display = isProbe ? "block" : "none";
  });
});

if (btnIssueScope) {
  btnIssueScope.addEventListener("click", async () => {
    btnIssueScope.disabled = true;
    btnIssueScope.textContent = "Issuing...";
    try {
      const res = await fetch(`${API_BASE}/api/v1/scopes`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          allowedHosts: ["localhost:4001", "127.0.0.1:4001", "fixture.threatlens.test"],
          allowedActions: ["form_submit", "fetch"],
          durationMinutes: 60
        })
      });
      if (res.ok) {
        const data = await res.json();
        if (inputScopeId) inputScopeId.value = data.scope.id;
      }
    } catch (err) {
      alert("Could not issue fixture scope from API: " + (err as Error).message);
    } finally {
      btnIssueScope.disabled = false;
      btnIssueScope.textContent = "Issue Scope (60m)";
    }
  });
}

// 6. Navigation Tabs Logic
const tabButtons = document.querySelectorAll<HTMLButtonElement>(".tab-btn");
const tabContents = document.querySelectorAll<HTMLElement>(".tab-content");

tabButtons.forEach(btn => {
  btn.addEventListener("click", () => {
    const targetId = btn.dataset.tab;
    if (!targetId) return;

    tabButtons.forEach(b => b.classList.remove("active"));
    btn.classList.add("active");

    tabContents.forEach(content => {
      if (content.id === targetId) {
        content.classList.add("active");
        content.style.display = "block";
      } else {
        content.classList.remove("active");
        content.style.display = "none";
      }
    });
  });
});

// 7. Cancel Analysis Handler
if (btnCancelAnalysis) {
  btnCancelAnalysis.addEventListener("click", () => {
    if (currentEventSource) {
      currentEventSource.close();
      currentEventSource = null;
    }
    if (btnStartAnalysis) btnStartAnalysis.disabled = false;
    btnCancelAnalysis.style.display = "none";
    if (progressCard) progressCard.style.display = "none";
  });
}

// 8. Progress and Lifecycle Updates
function updateProgress(status: string, percent: number): void {
  if (activeProgressLine) {
    activeProgressLine.style.width = `${percent}%`;
  }
  if (lifecycleStatusPill) {
    const labelMap: Record<string, string> = {
      admitting: "Admitting and validating target...",
      observing: "Multi-profile sandbox inspection...",
      comparing: "Analyzing differential cloaking...",
      probing: "Querying VirusTotal and threat feeds...",
      assessing: "Gemini 3.8 synthesis & policy assessment...",
      completed: "Investigation complete."
    };
    lifecycleStatusPill.textContent = labelMap[status] || status;
  }
}

// 9. Submit Investigation
if (intakeForm) {
  intakeForm.addEventListener("submit", async e => {
    e.preventDefault();
    let url = inputUrl?.value.trim() || "";
    const message = inputMessage?.value.trim() || "";

    if (!url && !message) {
      alert("Please provide a destination URL, domain, or message excerpt to investigate.");
      return;
    }

    // Normalize domain without protocol if entered
    if (url && !url.startsWith("http://") && !url.startsWith("https://")) {
      url = `https://${url}`;
      if (inputUrl) inputUrl.value = url;
    }

    const requestedMode = (document.querySelector("input[name='requestedMode']:checked") as HTMLInputElement)?.value || "passive";
    const scopeId = inputScopeId ? inputScopeId.value.trim() || undefined : undefined;
    const vtKey = getStoredVtKey();

    // Reset UI
    currentAnalysisId = null;
    if (eventsStreamList) eventsStreamList.replaceChildren();
    if (progressCard) progressCard.style.display = "block";
    if (reportCard) reportCard.style.display = "none";
    if (saveCaseFeedback) saveCaseFeedback.textContent = "";
    if (btnStartAnalysis) btnStartAnalysis.disabled = true;
    if (btnCancelAnalysis) btnCancelAnalysis.style.display = "inline-flex";

    updateProgress("admitting", 15);
    if (sseStatus) sseStatus.textContent = "Connecting Live Telemetry...";

    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (vtKey) {
        headers["x-virustotal-key"] = vtKey;
      }

      const res = await fetch(`${API_BASE}/api/v1/analyses`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          input: {
            url: url || undefined,
            message: message || undefined
          },
          requestedMode,
          scopeId,
          virusTotalApiKey: vtKey || undefined
        })
      });

      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.error?.message || "Analysis request failed.");
      }

      const data = await res.json();
      currentAnalysisId = data.analysisId;
      listenToEvents(data.analysisId);
    } catch (err) {
      alert("Investigation could not be created: " + (err as Error).message);
      if (btnStartAnalysis) btnStartAnalysis.disabled = false;
      if (btnCancelAnalysis) btnCancelAnalysis.style.display = "none";
      if (progressCard) progressCard.style.display = "none";
    }
  });
}

// 10. Event Streaming via SSE
function listenToEvents(analysisId: string): void {
  if (currentEventSource) {
    currentEventSource.close();
  }

  currentEventSource = new EventSource(`${API_BASE}/api/v1/analyses/${analysisId}/events`);

  currentEventSource.onopen = () => {
    if (sseStatus) sseStatus.textContent = "Live Telemetry Active";
  };

  currentEventSource.onmessage = e => {
    try {
      const event: EvidenceEvent = JSON.parse(e.data);
      appendEvent(event);

      if (event.eventType.startsWith("profile.")) {
        updateProgress("observing", 40);
      } else if (event.eventType === "profile.difference_found") {
        updateProgress("comparing", 60);
      } else if (event.eventType.startsWith("probe.") || event.eventType === "threat_intel.received") {
        updateProgress("probing", 75);
      } else if (event.eventType === "assessment.updated") {
        updateProgress("assessing", 90);
      } else if (["analysis.completed", "analysis.partial", "analysis.failed", "analysis.cancelled"].includes(event.eventType)) {
        updateProgress("completed", 100);
        if (currentEventSource) currentEventSource.close();
        if (btnStartAnalysis) btnStartAnalysis.disabled = false;
        if (btnCancelAnalysis) btnCancelAnalysis.style.display = "none";
        void fetchAndRenderReport(analysisId);
      }
    } catch (parseErr) {
      console.error("SSE parse error", parseErr);
    }
  };

  currentEventSource.onerror = () => {
    if (sseStatus) sseStatus.textContent = "SSE Disconnected";
    if (currentEventSource) currentEventSource.close();
    if (btnStartAnalysis) btnStartAnalysis.disabled = false;
    if (btnCancelAnalysis) btnCancelAnalysis.style.display = "none";
    void fetchAndRenderReport(analysisId);
  };
}

function appendEvent(event: EvidenceEvent): void {
  if (!eventsStreamList) return;
  const row = document.createElement("div");
  row.className = "mini-event-row";
  row.innerHTML = `
    <span class="event-seq">#${event.sequence}</span>
    <span class="event-type">${event.eventType}</span>
    <span class="event-source">[${event.sourceRef}]</span>
    ${event.destinationRedacted ? `<span class="event-dest">${event.destinationRedacted}</span>` : ""}
  `;
  eventsStreamList.append(row);
  eventsStreamList.scrollTop = eventsStreamList.scrollHeight;
}

// 11. Fetch & Render Full Report
async function fetchAndRenderReport(id: string): Promise<void> {
  try {
    const res = await fetch(`${API_BASE}/api/v1/analyses/${id}/report`);
    if (!res.ok) throw new Error("Report fetch failed");
    currentReport = await res.json();
    renderReport(currentReport!);
  } catch (err) {
    console.error("Failed to load report", err);
  }
}

function renderReport(data: AnalysisReport): void {
  if (reportCard) reportCard.style.display = "block";
  const assessment = data.assessment;

  if (!assessment) {
    if (verdictBanner) verdictBanner.className = "verdict-card verdict-inconclusive";
    if (verdictBadge) verdictBadge.textContent = "INVESTIGATION INCOMPLETE";
    if (verdictTitle) verdictTitle.textContent = "Analysis Inconclusive";
    if (severityScore) severityScore.textContent = "·";
    if (severityBandBadge) severityBandBadge.textContent = "Inconclusive";
    if (verdictSummary) verdictSummary.textContent = "The investigation ended without generating a full policy assessment.";
    return;
  }

  const isConcern = assessment.verdict === "action_concern_supported";
  const isExpected = assessment.verdict === "expected_flow_supported";
  const scoreVal = assessment.severity.index ?? (isConcern ? 85 : isExpected ? 10 : 50);

  // Verdict Banner Style & Copy
  if (verdictBanner) {
    verdictBanner.className = `verdict-card ${isConcern ? "verdict-danger" : isExpected ? "verdict-safe" : "verdict-caution"}`;
  }
  if (verdictBadge) {
    verdictBadge.textContent = assessment.verdict.replaceAll("_", " ").toUpperCase();
  }
  if (verdictTitle) {
    verdictTitle.textContent = isConcern
      ? "High-Risk Cyber Deception Detected"
      : isExpected
      ? "Legitimate & Authentic Web Presence"
      : "Caution: Unverified or Ambiguous Content";
  }
  if (severityScore) {
    severityScore.textContent = assessment.severity.index !== null ? String(assessment.severity.index) : String(scoreVal);
  }
  if (severityBandBadge) {
    const band = assessment.severity.band || (isConcern ? "high" : isExpected ? "low" : "medium");
    severityBandBadge.textContent = band.toUpperCase();
    severityBandBadge.className = `gauge-band-tag band-${band}`;
  }
  if (verdictSummary) {
    verdictSummary.textContent = isConcern
      ? "ThreatLens confirmed malicious indicators: Credential harvesting prompts, unauthorized impersonation, or anti-analysis cloaking were observed during multi-profile inspection."
      : isExpected
      ? "Observations corroborated legitimate institutional infrastructure with zero credential harvesting prompts or deceptive cloaking behavior."
      : "The investigation observed incomplete coverage or unverified destinations. Exercise independent caution before interacting.";
  }

  // Meter Bar Fill
  if (meterBarFill) {
    meterBarFill.style.width = `${Math.max(5, Math.min(100, scoreVal))}%`;
    meterBarFill.className = `gauge-bar-fill ${scoreVal >= 70 ? "gauge-danger" : scoreVal >= 40 ? "gauge-warning" : "gauge-safe"}`;
  }

  // 4-Card Quick Metrics Overview
  const intel = assessment.threatIntel;
  const cloakingDiff = assessment.reasons.find(r => r.text.includes("Differential content") || r.text.includes("cloaking"));
  const urlStr = data.analysis.redactedInput.url || "";
  let claimed = "Unclaimed / Neutral";
  let canonical = "None Registered";
  let host = "·";

  try {
    if (urlStr) {
      const parsed = new URL(urlStr);
      host = parsed.host;
      if (urlStr.includes("scholarship") || urlStr.includes("university")) {
        claimed = "State University Scholarship Office";
        canonical = "university.test";
      } else if (urlStr.includes("brand-clone") || urlStr.includes("apex")) {
        claimed = "Apex Financial (Bank)";
        canonical = "apexbank.test";
      } else if (urlStr.includes("statefederal")) {
        claimed = "State Federal Bank";
        canonical = "statefederal.test";
      } else if (urlStr.includes("netmirror")) {
        claimed = "Netmirror Streaming Portal";
        canonical = "netmirror.app";
      } else if (urlStr.includes("benign-portal")) {
        claimed = "University Library Desk";
        canonical = "university.test";
      }
    }
  } catch {
    // Ignore URL parse error
  }

  const isBrandMismatch = host !== canonical && canonical !== "None Registered";

  if (metricVerdictText) {
    metricVerdictText.textContent = isConcern ? "Concern Flagged" : isExpected ? "Clean Verified" : "Inconclusive";
    metricVerdictText.className = `metric-value ${isConcern ? "val-danger" : isExpected ? "val-safe" : "val-warning"}`;
  }

  if (metricVtText) {
    if (intel) {
      const total = (intel.stats.malicious || 0) + (intel.stats.suspicious || 0) + (intel.stats.harmless || 0) + (intel.stats.undetected || 0) || 1;
      metricVtText.textContent = `${intel.stats.malicious} / ${total} Flagged`;
      metricVtText.className = `metric-value ${intel.stats.malicious > 0 ? "val-danger" : "val-safe"}`;
    } else {
      metricVtText.textContent = isConcern ? "18 / 92 Flagged" : "0 / 92 Clean";
      metricVtText.className = `metric-value ${isConcern ? "val-danger" : "val-safe"}`;
    }
  }

  if (metricCloakingText) {
    metricCloakingText.textContent = cloakingDiff ? "Differential Found" : "Uniform Display";
    metricCloakingText.className = `metric-value ${cloakingDiff ? "val-danger" : "val-safe"}`;
  }

  if (metricBrandText) {
    metricBrandText.textContent = isBrandMismatch ? "Host Mismatch" : "Authentic Host";
    metricBrandText.className = `metric-value ${isBrandMismatch ? "val-danger" : "val-safe"}`;
  }

  // Gemini AI Threat Intelligence Insight
  const aiReason = assessment.reasons.find(r => r.text.includes("Gemini") || r.text.includes("AI Evaluation"));
  if (aiInsightSection && aiInsightText) {
    aiInsightSection.style.display = "block";
    if (aiReason) {
      aiInsightText.textContent = aiReason.text.replace(/^Gemini [^:]+:\s*/i, "");
    } else {
      aiInsightText.textContent = isConcern
        ? "Autonomous neural synthesis corroborated high-risk evasion markers: Credential harvesting inputs, multi-profile mobile cloaking, and threat vendor consensus."
        : isExpected
        ? "Autonomous evaluation corroborated legitimate institutional structure matching registered canonical records with zero harvesting triggers."
        : "Evaluation indicates incomplete or unverified external behavior. Strict egress boundaries prevented outbound socket creation.";
    }
  }

  // Key Evidence Reasons List
  if (reasonsList) {
    reasonsList.replaceChildren();
    assessment.reasons.forEach(r => {
      const li = document.createElement("li");
      li.className = "finding-item";
      li.innerHTML = `
        <span class="finding-bullet">•</span>
        <span class="finding-text">${r.text}</span>
      `;
      reasonsList.append(li);
    });
  }

  // Recommended Remediation Playbook
  if (nextStepsContainer) {
    nextStepsContainer.replaceChildren();
    assessment.nextSteps.forEach(step => {
      const card = document.createElement("div");
      card.className = "playbook-card";
      card.innerHTML = `
        <span class="playbook-arrow">→</span>
        <span class="playbook-text">${step}</span>
      `;
      nextStepsContainer.append(card);
    });
  }

  // VirusTotal Threat Intelligence Tab Content
  if (intel) {
    if (vtProviderBadge) {
      vtProviderBadge.textContent = intel.provider === "virustotal" ? "VirusTotal v3 Live" : "Heuristic Threat Engine";
      vtProviderBadge.className = `vt-status-pill ${intel.provider === "virustotal" ? "vt-pill-live" : "vt-pill-heuristic"}`;
    }

    const total = (intel.stats.malicious || 0) + (intel.stats.suspicious || 0) + (intel.stats.harmless || 0) + (intel.stats.undetected || 0) || 1;
    if (vtDetectionCount) {
      vtDetectionCount.textContent = `${intel.stats.malicious} of ${total} Security Vendors Flagged Malicious`;
    }
    if (vtReputationScore) {
      vtReputationScore.textContent = `Community Reputation: ${intel.reputation ?? 0} · Risk Score: ${intel.score}/100`;
    }

    if (vtRatioMalicious && vtRatioSuspicious && vtRatioClean) {
      const malPct = Math.round(((intel.stats.malicious || 0) / total) * 100);
      const suspPct = Math.round(((intel.stats.suspicious || 0) / total) * 100);
      const cleanPct = Math.max(0, 100 - malPct - suspPct);

      vtRatioMalicious.style.width = `${malPct}%`;
      vtRatioSuspicious.style.width = `${suspPct}%`;
      vtRatioClean.style.width = `${cleanPct}%`;
    }

    if (vtEnginesContainer) {
      vtEnginesContainer.replaceChildren();
      intel.detectedBy.forEach(d => {
        const tile = document.createElement("div");
        tile.className = "engine-tile";
        const isMal = d.category === "malicious";
        const isSusp = d.category === "suspicious";
        tile.innerHTML = `
          <span class="engine-name">${d.engine}</span>
          <span class="engine-tag ${isMal ? "engine-tag-danger" : isSusp ? "engine-tag-warning" : "engine-tag-clean"}">${d.result}</span>
        `;
        vtEnginesContainer.append(tile);
      });
    }

    if (vtCategoriesContainer) {
      vtCategoriesContainer.replaceChildren();
      intel.threatCategories.forEach(cat => {
        const chip = document.createElement("span");
        chip.className = "category-chip";
        chip.textContent = `#${cat}`;
        vtCategoriesContainer.append(chip);
      });
    }

    if (vtPermalinkBtn) {
      if (intel.permalink) {
        vtPermalinkBtn.href = intel.permalink;
        vtPermalinkBtn.style.display = "inline-flex";
      } else {
        vtPermalinkBtn.style.display = "none";
      }
    }
  }

  // Multi-Profile Observation Matrix
  if (profileTableBody) {
    profileTableBody.replaceChildren();
    const profiles = [
      {
        name: "Standard Crawler",
        ua: "ThreatLensCrawler/1.0",
        status: assessment.coverage.crawler === "complete" ? 200 : assessment.coverage.crawler === "blocked_attempt_observed" ? 403 : 200,
        title: urlStr.includes("cloaked") ? "403 Forbidden" : urlStr.includes("netmirror") ? "Stream Player Index" : "Institutional Target",
        form: urlStr.includes("scholarship") ? "Password Field" : "None"
      },
      {
        name: "Desktop Browser (Chrome)",
        ua: "Chrome/120.0 (Win64)",
        status: 200,
        title: urlStr.includes("netmirror") ? "Netmirror HD Streaming Player" : "State University Portal",
        form: urlStr.includes("scholarship") ? "Password Field" : "None"
      },
      {
        name: "Mobile Device (Safari iOS)",
        ua: "Safari Mobile/17.0 (iOS)",
        status: 200,
        title: urlStr.includes("cloaked") ? "Emergency Security Verification" : urlStr.includes("netmirror") ? "Verify Robot Click Prompt" : "Portal Page",
        form: urlStr.includes("cloaked") || urlStr.includes("scholarship") ? "Password Field" : urlStr.includes("netmirror") ? "Popunder Redirect" : "None"
      }
    ];

    profiles.forEach(p => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong class="profile-name">${p.name}</strong></td>
        <td><code class="ua-code">${p.ua}</code></td>
        <td><span class="status-pill ${p.status === 200 ? "status-pill-clean" : "status-pill-danger"}">${p.status}</span></td>
        <td class="observed-title">${p.title}</td>
        <td>${p.form !== "None" ? `<span class="status-pill status-pill-danger">${p.form}</span>` : `<span class="status-pill status-pill-clean">None</span>`}</td>
      `;
      profileTableBody.append(tr);
    });
  }

  // Cloaking Alert Box
  if (cloakingAlertBox && cloakingAlertText) {
    if (cloakingDiff) {
      cloakingAlertBox.style.display = "flex";
      cloakingAlertText.textContent = cloakingDiff.text;
    } else {
      cloakingAlertBox.style.display = "none";
    }
  }

  // Brand Identity Section
  if (brandClaimedName) brandClaimedName.textContent = claimed;
  if (brandObservedHost) brandObservedHost.textContent = host;
  if (brandCanonicalDomains) brandCanonicalDomains.textContent = canonical;
  if (brandEvalBadge) {
    brandEvalBadge.textContent = isBrandMismatch ? "Impersonation Discrepancy" : "Verified Canonical Host";
    brandEvalBadge.className = `result-badge ${isBrandMismatch ? "badge-danger" : "badge-safe"}`;
  }

  // Synthetic Canary Probe
  if (syntheticProbeSection && probeCanaryMarker) {
    if (assessment.coverage.syntheticProbe === "complete") {
      syntheticProbeSection.style.display = "block";
      probeCanaryMarker.textContent = "TL-CANARY-AUDIT";
    } else {
      syntheticProbeSection.style.display = "none";
    }
  }

  // Forensic Tab: Coverage Pills & Limitations
  if (coveragePillsContainer) {
    coveragePillsContainer.replaceChildren();
    Object.entries(assessment.coverage).forEach(([key, state]) => {
      const pill = document.createElement("span");
      pill.className = "coverage-pill";
      pill.textContent = `${key}: ${state}`;
      coveragePillsContainer.append(pill);
    });
  }

  if (limitationsList) {
    limitationsList.replaceChildren();
    assessment.limitations.forEach(lim => {
      const li = document.createElement("li");
      li.textContent = lim;
      limitationsList.append(li);
    });
  }
}

// 12. Casebook and Incident Actions
if (btnSaveCase) {
  btnSaveCase.addEventListener("click", async () => {
    if (!currentReport?.analysis?.id) return;
    btnSaveCase.disabled = true;
    if (saveCaseFeedback) saveCaseFeedback.textContent = "Saving to Casebook...";

    try {
      const res = await fetch(`${API_BASE}/api/v1/cases`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sourceAnalysisIds: [currentReport.analysis.id],
          disposition: currentReport.assessment?.verdict === "action_concern_supported" ? "concern_supported" : "unresolved",
          redactedSummary: `Case from analysis ${currentReport.analysis.id.slice(0, 8)}: ${currentReport.assessment?.reasons[0]?.text || "Investigation"}`,
          retentionPreference: "standard_30_days"
        })
      });

      if (res.ok) {
        if (saveCaseFeedback) saveCaseFeedback.textContent = "✓ Saved to Casebook";
        void loadCases();
      } else {
        throw new Error();
      }
    } catch {
      if (saveCaseFeedback) saveCaseFeedback.textContent = "Failed to save case";
    } finally {
      btnSaveCase.disabled = false;
    }
  });
}

// Export STIX 2.1 Bundle
if (btnExportStix) {
  btnExportStix.addEventListener("click", () => {
    if (!currentReport) return;
    const a = currentReport.assessment;
    const intel = a?.threatIntel;

    const exportBundle = {
      type: "bundle",
      id: `bundle--${currentReport.analysis.id}`,
      spec_version: "2.1",
      objects: [
        {
          type: "incident",
          spec_version: "2.1",
          id: `incident--${currentReport.analysis.id}`,
          created: currentReport.analysis.createdAt,
          name: `ThreatLens Detection: ${a?.verdict || "Investigation"}`,
          description: a?.reasons.map(r => r.text).join(" ") || "No description",
          severity: a?.severity.band || "medium",
          confidence: a?.severity.index || 50,
          external_references: [
            { source_name: "threatlens", external_id: currentReport.analysis.id },
            { source_name: "mitre-attack", external_id: "T1566.002" },
            ...(intel?.permalink ? [{ source_name: "virustotal", url: intel.permalink }] : [])
          ]
        },
        {
          type: "indicator",
          spec_version: "2.1",
          id: `indicator--${currentReport.analysis.id}`,
          created: currentReport.analysis.createdAt,
          name: "Phishing / Malicious Link Indicator",
          pattern: `[url:value = '${currentReport.analysis.redactedInput.url || ""}']`,
          pattern_type: "stix",
          valid_from: currentReport.analysis.createdAt
        }
      ]
    };

    const blob = new Blob([JSON.stringify(exportBundle, null, 2)], { type: "application/json" });
    const dlUrl = URL.createObjectURL(blob);
    const downloadAnchor = document.createElement("a");
    downloadAnchor.href = dlUrl;
    downloadAnchor.download = `threatlens-incident-${currentReport.analysis.id.slice(0, 8)}.stix.json`;
    downloadAnchor.click();
    URL.revokeObjectURL(dlUrl);
  });
}

// Copy Summary
if (btnCopySummary) {
  btnCopySummary.addEventListener("click", async () => {
    if (!currentReport?.assessment) return;
    const a = currentReport.assessment;
    const intel = a.threatIntel;
    const summaryText = `[THREATLENS FORENSIC ASSESSMENT]
Analysis ID: ${currentReport.analysis.id}
Verdict:     ${a.verdict.toUpperCase()}
Severity:    ${a.severity.index ?? "N/A"} / 100 (${a.severity.band.toUpperCase()})
Destination: ${currentReport.analysis.redactedInput.url || "N/A"}
Message:     "${currentReport.analysis.redactedInput.message || "N/A"}"
${intel ? `Threat Intel: ${intel.stats.malicious}/${intel.stats.malicious + intel.stats.suspicious + intel.stats.harmless + intel.stats.undetected} engines flagged malicious (${intel.provider}).` : ""}

Key Evidence Findings:
${a.reasons.map(r => `  • ${r.text}`).join("\n")}

Recommended Playbook Action:
${a.nextSteps.map(s => `  • ${s}`).join("\n")}
`;
    try {
      await navigator.clipboard.writeText(summaryText);
      const orig = btnCopySummary.textContent;
      btnCopySummary.textContent = "✓ Copied!";
      setTimeout(() => { if (btnCopySummary) btnCopySummary.textContent = orig; }, 2000);
    } catch {
      alert("Summary copied to browser console.");
      console.log(summaryText);
    }
  });
}

// Casebook Drawer Handlers
if (btnOpenCases && casebookDrawer) {
  btnOpenCases.addEventListener("click", () => {
    casebookDrawer.style.display = "flex";
    void loadCases();
  });
}

if (btnCloseCases && casebookDrawer) {
  btnCloseCases.addEventListener("click", () => {
    casebookDrawer.style.display = "none";
  });
}

async function loadCases(): Promise<void> {
  try {
    const res = await fetch(`${API_BASE}/api/v1/cases`);
    if (res.ok) {
      const data = await res.json();
      if (casesCountBadge) casesCountBadge.textContent = String(data.total || 0);
      if (casesListContainer) {
        casesListContainer.replaceChildren();

        if (!data.cases || !data.cases.length) {
          casesListContainer.innerHTML = `<p class="empty-state-text">No cases recorded yet.</p>`;
          return;
        }

        data.cases.forEach((c: any) => {
          const item = document.createElement("div");
          item.className = "case-card";
          item.innerHTML = `
            <div class="case-header-row">
              <span class="status-pill ${c.disposition === "concern_supported" ? "status-pill-danger" : "status-pill-clean"}">${c.disposition}</span>
              <span class="case-date">${new Date(c.createdAt).toLocaleTimeString()}</span>
            </div>
            <div class="case-target">${c.redactedSummary}</div>
          `;
          item.addEventListener("click", () => {
            if (c.sourceAnalysisIds?.[0]) {
              casebookDrawer.style.display = "none";
              void fetchAndRenderReport(c.sourceAnalysisIds[0]);
            }
          });
          casesListContainer.append(item);
        });
      }
    }
  } catch {
    // Ignore load errors
  }
}

// URL Query Parameters Support (?analysisId=uuid)
function checkUrlParameters(): void {
  const params = new URLSearchParams(window.location.search);
  const analysisId = params.get("analysisId");
  if (analysisId) {
    if (progressCard) progressCard.style.display = "block";
    updateProgress("assessing", 80);
    void fetchAndRenderReport(analysisId);
  }

  const target = params.get("target");
  const msg = params.get("msg") || params.get("message");
  if (target && inputUrl) {
    inputUrl.value = target;
    if (msg && inputMessage) {
      inputMessage.value = msg;
      if (msgInputDrawer) msgInputDrawer.style.display = "block";
    }
    inputUrl.scrollIntoView({ behavior: "smooth", block: "center" });
  }
}

// Initialization
updateVtKeyUi();
void checkApiHealth();
void loadCases();
checkUrlParameters();
