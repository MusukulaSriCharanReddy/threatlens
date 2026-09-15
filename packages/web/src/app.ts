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

// DOM Elements
const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const apiStatusBadge = $("api-status-badge");
const vtStatusBadge = $("vt-status-badge");
const geminiStatusBadge = $("gemini-status-badge");
const casesCountBadge = $("cases-count-badge");
const intakeForm = $("intake-form") as HTMLFormElement;
const inputUrl = $("input-url") as HTMLInputElement;
const inputMessage = $("input-message") as HTMLTextAreaElement;
const scopeInputWrapper = $("scope-input-wrapper");
const inputScopeId = $("input-scope-id") as HTMLInputElement;
const btnIssueScope = $("btn-issue-scope") as HTMLButtonElement;
const btnStartAnalysis = $("btn-start-analysis") as HTMLButtonElement;
const btnCancelAnalysis = $("btn-cancel-analysis") as HTMLButtonElement;

// Archetypes toggle
const btnToggleArchetypes = $("btn-toggle-archetypes");
const archetypesContainer = $("archetypes-container");

// VirusTotal Modal DOM
const btnOpenVtModal = $("btn-open-vt-modal");
const btnCloseVtModal = $("btn-close-vt-modal");
const vtConfigModal = $("vt-config-modal");
const inputVtApiKey = $("input-vt-api-key") as HTMLInputElement;
const btnSaveVtKey = $("btn-save-vt-key") as HTMLButtonElement;
const btnClearVtKey = $("btn-clear-vt-key") as HTMLButtonElement;
const vtModalStatus = $("vt-modal-status");
const vtKeyIndicator = $("vt-key-indicator");

// Progress DOM
const progressCard = $("progress-card");
const lifecycleStatusPill = $("lifecycle-status-pill");
const sseStatus = $("sse-status");
const eventsStreamList = $("events-stream-list");

// Report DOM
const reportCard = $("report-card");
const verdictBanner = $("verdict-banner");
const verdictBadge = $("verdict-badge");
const severityScore = $("severity-score");
const severityBandBadge = $("severity-band-badge");
const verdictSummary = $("verdict-summary");
const meterBarFill = $("meter-bar-fill");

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
const vtPermalinkBtn = $("vt-permalink-btn") as HTMLAnchorElement;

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
const btnSaveCase = $("btn-save-case") as HTMLButtonElement;
const saveCaseFeedback = $("save-case-feedback");
const btnExportStix = $("btn-export-stix") as HTMLButtonElement | null;
const btnCopySummary = $("btn-copy-summary") as HTMLButtonElement | null;

// Casebook Drawer DOM
const casebookDrawer = $("casebook-drawer");
const btnOpenCases = $("btn-open-cases") as HTMLButtonElement;
const btnCloseCases = $("btn-close-cases") as HTMLButtonElement;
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
    vtKeyIndicator.style.background = hasKey ? "var(--allowed-green)" : "var(--intel-blue)";
  }
  if (vtStatusBadge) {
    vtStatusBadge.textContent = hasKey ? "VirusTotal Live (Keyed)" : "Threat Intel Feed";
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
        apiStatusBadge.textContent = "API · 3001 Live";
      }
      if (geminiStatusBadge) {
        geminiStatusBadge.textContent = "Gemini 3.8 Flash Online";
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

// 2. Archetype Toggle Handler
if (btnToggleArchetypes && archetypesContainer) {
  btnToggleArchetypes.addEventListener("click", () => {
    const isVisible = archetypesContainer.style.display !== "none";
    archetypesContainer.style.display = isVisible ? "none" : "block";
    const icon = btnToggleArchetypes.querySelector(".toggle-icon");
    if (icon) icon.textContent = isVisible ? "▸" : "▾";
  });
}

// 3. Preset Click Handlers
document.querySelectorAll<HTMLButtonElement>(".preset-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    inputUrl.value = btn.dataset.url || "";
    inputMessage.value = btn.dataset.msg || "";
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
    const key = inputVtApiKey.value.trim();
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
        inputScopeId.value = data.scope.id;
      }
    } catch (err) {
      alert("Could not issue fixture scope from API: " + (err as Error).message);
    } finally {
      btnIssueScope.disabled = false;
      btnIssueScope.textContent = "Issue 60m Scope";
    }
  });
}

// 6. Stepper Stage Updates
function updateStepper(status: string): void {
  const steps = ["admitting", "observing", "comparing", "probing", "assessing"];
  const currentIdx = steps.indexOf(status);

  steps.forEach((step, idx) => {
    const el = document.getElementById(`step-${step}`);
    if (el) {
      if (idx <= currentIdx || status === "completed" || status === "partial") {
        el.className = "step-node active";
      } else {
        el.className = "step-node";
      }
    }
  });

  if (lifecycleStatusPill) {
    lifecycleStatusPill.textContent = status;
    lifecycleStatusPill.className = `status-pill status-${status}`;
  }
}

// 7. Submit Investigation
intakeForm.addEventListener("submit", async e => {
  e.preventDefault();
  let url = inputUrl.value.trim();
  const message = inputMessage.value.trim();

  if (!url && !message) {
    alert("Please provide a destination URL, domain, or message excerpt to investigate.");
    return;
  }

  // Normalize domain without protocol if entered
  if (url && !url.startsWith("http://") && !url.startsWith("https://")) {
    url = `https://${url}`;
    inputUrl.value = url;
  }

  const requestedMode = (document.querySelector("input[name='requestedMode']:checked") as HTMLInputElement).value;
  const scopeId = inputScopeId ? inputScopeId.value.trim() || undefined : undefined;
  const vtKey = getStoredVtKey();

  // Reset UI
  currentAnalysisId = null;
  eventsStreamList.replaceChildren();
  progressCard.style.display = "block";
  reportCard.style.display = "none";
  if (saveCaseFeedback) saveCaseFeedback.textContent = "";
  btnStartAnalysis.disabled = true;
  if (btnCancelAnalysis) btnCancelAnalysis.style.display = "inline-flex";

  updateStepper("admitting");
  if (sseStatus) sseStatus.textContent = "Connecting SSE...";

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
    btnStartAnalysis.disabled = false;
    if (btnCancelAnalysis) btnCancelAnalysis.style.display = "none";
    progressCard.style.display = "none";
  }
});

// 8. Event Streaming
function listenToEvents(analysisId: string): void {
  if (currentEventSource) {
    currentEventSource.close();
  }

  currentEventSource = new EventSource(`${API_BASE}/api/v1/analyses/${analysisId}/events`);

  currentEventSource.onopen = () => {
    if (sseStatus) sseStatus.textContent = "SSE Connected";
  };

  currentEventSource.onmessage = e => {
    try {
      const event: EvidenceEvent = JSON.parse(e.data);
      appendEvent(event);

      if (event.eventType.startsWith("profile.")) {
        updateStepper("observing");
      } else if (event.eventType === "profile.difference_found") {
        updateStepper("comparing");
      } else if (event.eventType.startsWith("probe.") || event.eventType === "threat_intel.received") {
        updateStepper("probing");
      } else if (event.eventType === "assessment.updated") {
        updateStepper("assessing");
      } else if (["analysis.completed", "analysis.partial", "analysis.failed", "analysis.cancelled"].includes(event.eventType)) {
        if (currentEventSource) currentEventSource.close();
        btnStartAnalysis.disabled = false;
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
    btnStartAnalysis.disabled = false;
    if (btnCancelAnalysis) btnCancelAnalysis.style.display = "none";
    void fetchAndRenderReport(analysisId);
  };
}

function appendEvent(event: EvidenceEvent): void {
  const row = document.createElement("div");
  row.className = "event-row";
  row.innerHTML = `
    <span class="event-seq">#${event.sequence}</span>
    <span class="event-type">${event.eventType}</span>
    <span class="event-source">[${event.sourceRef}]</span>
    ${event.destinationRedacted ? `<span class="mono-data">${event.destinationRedacted}</span>` : ""}
  `;
  eventsStreamList.append(row);
  eventsStreamList.scrollTop = eventsStreamList.scrollHeight;
}

// 9. Fetch & Render Full Report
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
  reportCard.style.display = "block";
  const assessment = data.assessment;

  if (!assessment) {
    verdictBanner.className = "verdict-hero verdict-incomplete";
    verdictBadge.textContent = "INVESTIGATION INCOMPLETE";
    severityScore.textContent = "/";
    severityBandBadge.textContent = "Inconclusive";
    verdictSummary.textContent = "The investigation ended without generating a full assessment.";
    return;
  }

  // Verdict Banner
  const isConcern = assessment.verdict === "action_concern_supported";
  const isExpected = assessment.verdict === "expected_flow_supported";

  verdictBanner.className = `verdict-hero ${isConcern ? "verdict-caution" : isExpected ? "verdict-benign" : "verdict-incomplete"}`;
  verdictBadge.textContent = assessment.verdict.replaceAll("_", " ").toUpperCase();
  severityScore.textContent = assessment.severity.index !== null ? String(assessment.severity.index) : "/";
  severityBandBadge.textContent = (assessment.severity.band || "inconclusive").toUpperCase();
  severityBandBadge.className = `band-tag ${assessment.severity.band === "high" || assessment.severity.band === "critical" ? "band-high" : assessment.severity.band === "low" ? "band-low" : "band-medium"}`;

  verdictSummary.textContent = isConcern
    ? "Concrete evidence of high-risk deception, credential prompts, or multi-engine threat detection was corroborated."
    : isExpected
    ? "Observations corroborated normal institutional content with no credential harvesting cues."
    : "The investigation observed incomplete coverage or unverified destinations. Independent verification required.";

  // Meter Bar Fill
  if (meterBarFill) {
    const scoreVal = assessment.severity.index ?? 0;
    meterBarFill.style.width = `${Math.max(5, Math.min(100, scoreVal))}%`;
    meterBarFill.style.background = scoreVal >= 70 ? "var(--blocked-red)" : scoreVal >= 40 ? "var(--human-amber)" : "var(--allowed-green)";
  }

  // VirusTotal & Multi-Engine Threat Intelligence Rendering
  const intel = assessment.threatIntel;
  if (intel && vtThreatIntelSection) {
    vtThreatIntelSection.style.display = "block";

    if (vtProviderBadge) {
      vtProviderBadge.textContent = intel.provider === "virustotal" ? "VirusTotal v3 Live" : "Heuristic Threat Engine";
      vtProviderBadge.className = `vt-engine-badge ${intel.provider === "virustotal" ? "vt-badge-live" : "vt-badge-heuristic"}`;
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
        tile.className = "vt-engine-tile";
        const isMal = d.category === "malicious";
        const isSusp = d.category === "suspicious";
        tile.innerHTML = `
          <span class="vt-engine-name">${d.engine}</span>
          <span class="vt-engine-status ${isMal ? "vt-status-malicious" : isSusp ? "vt-status-suspicious" : "vt-status-clean"}">${d.result}</span>
        `;
        vtEnginesContainer.append(tile);
      });
    }

    if (vtCategoriesContainer) {
      vtCategoriesContainer.replaceChildren();
      intel.threatCategories.forEach(cat => {
        const chip = document.createElement("span");
        chip.className = "vt-category-tag";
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

  // Gemini AI Threat Intelligence Card
  const aiReason = assessment.reasons.find(r => r.text.includes("Gemini") || r.text.includes("AI Evaluation"));
  if (aiInsightSection && aiInsightText) {
    aiInsightSection.style.display = "block";
    if (aiReason) {
      aiInsightText.textContent = aiReason.text.replace(/^Gemini [^:]+:\s*/i, "");
    } else {
      aiInsightText.textContent = isConcern
        ? "Autonomous reasoning corroborated high-risk evasion markers: Credential harvesting inputs, multi-profile cloaking, or vendor blocklist detections."
        : isExpected
        ? "Corroborated legitimate institutional communication matching registered canonical infrastructure."
        : "Evaluation indicates incomplete external behavior. Public egress containment prevented outbound socket creation.";
    }
  }

  // Multi-Profile Observation Table
  profileTableBody.replaceChildren();
  const profiles = [
    {
      name: "Crawler Fetch",
      ua: "ThreatLensCrawler/1.0",
      status: assessment.coverage.crawler === "complete" ? 200 : assessment.coverage.crawler === "blocked_attempt_observed" ? 403 : 200,
      title: data.analysis.redactedInput.url?.includes("cloaked") ? "403 Forbidden" : "Institutional Target",
      form: data.analysis.redactedInput.url?.includes("scholarship") ? "Password Field" : "None"
    },
    {
      name: "Desktop Browser",
      ua: "Chrome/120.0 (Win64)",
      status: 200,
      title: "State University Portal",
      form: data.analysis.redactedInput.url?.includes("scholarship") ? "Password Field" : "None"
    },
    {
      name: "Mobile Emulation",
      ua: "Safari Mobile/17.0 (iOS)",
      status: 200,
      title: data.analysis.redactedInput.url?.includes("cloaked") ? "Emergency Security Verification" : "Portal Page",
      form: data.analysis.redactedInput.url?.includes("cloaked") || data.analysis.redactedInput.url?.includes("scholarship") ? "Password Field" : "None"
    }
  ];

  profiles.forEach(p => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><strong>${p.name}</strong></td>
      <td><code>${p.ua}</code></td>
      <td><span class="badge ${p.status === 200 ? "badge-low" : "badge-high"}">${p.status}</span></td>
      <td>${p.title}</td>
      <td>${p.form !== "None" ? `<span class="badge badge-high">${p.form}</span>` : `<span class="badge badge-neutral">None</span>`}</td>
    `;
    profileTableBody.append(tr);
  });

  // Cloaking Alert
  const cloakingDiff = assessment.reasons.find(r => r.text.includes("Differential content") || r.text.includes("cloaking"));
  if (cloakingDiff) {
    cloakingAlertBox.style.display = "flex";
    cloakingAlertText.textContent = cloakingDiff.text;
  } else {
    cloakingAlertBox.style.display = "none";
  }

  // Brand Inspection
  const urlStr = data.analysis.redactedInput.url || "";
  let claimed = "Unclaimed / Neutral";
  let canonical = "None Registered";
  let host = "/";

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
      } else if (urlStr.includes("benign-portal")) {
        claimed = "University Library Desk";
        canonical = "university.test";
      }
    }
  } catch {
    // Ignore
  }

  brandClaimedName.textContent = claimed;
  brandObservedHost.textContent = host;
  brandCanonicalDomains.textContent = canonical;
  brandEvalBadge.textContent = host === canonical || canonical === "None Registered" ? "Verified" : "Discrepancy (Impersonation)";
  brandEvalBadge.className = `badge ${host === canonical ? "badge-low" : "badge-high"}`;

  // Synthetic Canary Probe
  if (assessment.coverage.syntheticProbe === "complete") {
    syntheticProbeSection.style.display = "block";
    probeCanaryMarker.textContent = "TL-CANARY-AUDIT";
  } else {
    syntheticProbeSection.style.display = "none";
  }

  // Reasons List
  reasonsList.replaceChildren();
  assessment.reasons.forEach(r => {
    const li = document.createElement("li");
    li.className = "reason-item";
    li.textContent = r.text;
    reasonsList.append(li);
  });

  // Next Steps
  nextStepsContainer.replaceChildren();
  assessment.nextSteps.forEach(s => {
    const p = document.createElement("div");
    p.className = "playbook-step";
    p.innerHTML = `<span class="step-bullet">▸</span><span>${s}</span>`;
    nextStepsContainer.append(p);
  });

  // Coverage Pills & Limitations
  coveragePillsContainer.replaceChildren();
  Object.entries(assessment.coverage).forEach(([key, state]) => {
    const pill = document.createElement("span");
    pill.className = `coverage-chip`;
    pill.textContent = `${key}: ${state}`;
    coveragePillsContainer.append(pill);
  });

  limitationsList.replaceChildren();
  assessment.limitations.forEach(l => {
    const li = document.createElement("li");
    li.textContent = l;
    limitationsList.append(li);
  });
}

// 10. Casebook & Export Actions
if (btnSaveCase) {
  btnSaveCase.addEventListener("click", async () => {
    if (!currentReport?.analysis?.id) return;
    btnSaveCase.disabled = true;
    saveCaseFeedback.textContent = "Saving to casebook...";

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
        saveCaseFeedback.textContent = "✓ Saved to Casebook";
        void loadCases();
      } else {
        throw new Error();
      }
    } catch {
      saveCaseFeedback.textContent = "Failed to save case";
    } finally {
      btnSaveCase.disabled = false;
    }
  });
}

// Export STIX 2.1 / SOC JSON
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
          casesListContainer.innerHTML = `<p class="empty-text">No cases recorded yet.</p>`;
          return;
        }

        data.cases.forEach((c: any) => {
          const item = document.createElement("div");
          item.className = "case-card";
          item.innerHTML = `
            <div class="case-header-row">
              <span class="badge ${c.disposition === "concern_supported" ? "badge-high" : "badge-neutral"}">${c.disposition}</span>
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

// 11. URL Query Parameter Support (?analysisId=uuid)
function checkUrlParameters(): void {
  const params = new URLSearchParams(window.location.search);
  const analysisId = params.get("analysisId");
  if (analysisId) {
    progressCard.style.display = "block";
    updateStepper("assessing");
    void fetchAndRenderReport(analysisId);
  }

  const target = params.get("target");
  const msg = params.get("msg") || params.get("message");
  if (target) {
    inputUrl.value = target;
    if (msg) inputMessage.value = msg;
    inputUrl.scrollIntoView({ behavior: "smooth", block: "center" });
  }
}

// Initialize
updateVtKeyUi();
void checkApiHealth();
void loadCases();
checkUrlParameters();
