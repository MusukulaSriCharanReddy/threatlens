import { configureAuth, getInfo, getToken, onConnectivity, setToken, type Connectivity } from "./api.js";
import { tokenDialog } from "./components.js";
import { clear, h } from "./dom.js";
import { parseRoute, type Route } from "./router.js";
import { getServerInfo, setServerInfo, type Cleanup } from "./state.js";
import { renderAnalyze } from "./views/analyze.js";
import { renderHistory } from "./views/history.js";
import { renderReport } from "./views/report.js";

const INFO_RETRY_MS = 10_000;

const view = document.getElementById("view") as HTMLElement;
const connChip = document.getElementById("conn-status") as HTMLElement;
const vtChip = document.getElementById("vt-status") as HTMLElement;
const aiChip = document.getElementById("ai-status") as HTMLElement;
const tokenButton = document.getElementById("token-button") as HTMLButtonElement;
const offlineBanner = document.getElementById("offline-banner") as HTMLElement;
const versionEl = document.getElementById("server-version") as HTMLElement;

/* ------------------------------------------------------------------ */
/* Header status                                                      */
/* ------------------------------------------------------------------ */

function setChip(chip: HTMLElement, state: "on" | "off" | "unknown" | "error", text: string, title: string): void {
  chip.dataset.state = state;
  const label = chip.querySelector(".chip-text");
  if (label) label.textContent = text;
  chip.title = title;
}

function renderConnectivity(state: Connectivity | "checking"): void {
  if (state === "checking") setChip(connChip, "unknown", "Connecting", "Contacting the ThreatLens server");
  else if (state === "online") setChip(connChip, "on", "Connected", "The ThreatLens server is reachable");
  else setChip(connChip, "error", "Offline", "The ThreatLens server is not reachable");
  offlineBanner.hidden = state !== "offline";
}

function renderIntegrations(): void {
  const info = getServerInfo();
  if (!info) {
    setChip(vtChip, "unknown", "VirusTotal", "Integration status unknown");
    setChip(aiChip, "unknown", "AI", "Integration status unknown");
    return;
  }
  setChip(
    vtChip,
    info.integrations.virustotal ? "on" : "off",
    info.integrations.virustotal ? "VirusTotal on" : "VirusTotal off",
    info.integrations.virustotal ? "VirusTotal reputation lookups are enabled" : "VirusTotal is not configured (set VIRUSTOTAL_API_KEY on the server)"
  );
  setChip(
    aiChip,
    info.integrations.ai ? "on" : "off",
    info.integrations.ai ? "AI on" : "AI off",
    info.integrations.ai ? `AI summaries enabled${info.integrations.aiModel ? ` (${info.integrations.aiModel})` : ""}` : "AI summaries are not configured (set GEMINI_API_KEY on the server)"
  );
  tokenButton.hidden = !info.authRequired;
  versionEl.textContent = `ThreatLens server ${info.version}`;
}

let infoRetry: ReturnType<typeof setTimeout> | undefined;

async function loadInfo(): Promise<void> {
  if (infoRetry !== undefined) clearTimeout(infoRetry);
  infoRetry = undefined;
  try {
    const info = await getInfo();
    configureAuth(info.authRequired, tokenDialog);
    setServerInfo(info);
  } catch {
    infoRetry = setTimeout(() => void loadInfo(), INFO_RETRY_MS);
  }
  renderIntegrations();
}

/* ------------------------------------------------------------------ */
/* Routing                                                            */
/* ------------------------------------------------------------------ */

let cleanup: Cleanup | null = null;

function routeKey(route: Route): "analyze" | "history" | null {
  if (route.name === "analyze") return "analyze";
  if (route.name === "history") return "history";
  return null;
}

function render(): void {
  cleanup?.();
  cleanup = null;
  clear(view);
  const route = parseRoute(location.hash);

  const active = routeKey(route);
  for (const link of document.querySelectorAll<HTMLAnchorElement>("[data-nav]")) {
    if (link.dataset.nav === active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }

  switch (route.name) {
    case "analyze":
      document.title = "Analyze · ThreatLens";
      cleanup = renderAnalyze(view, route.prefillUrl);
      break;
    case "report":
      document.title = "Report · ThreatLens";
      cleanup = renderReport(view, route.id);
      break;
    case "history":
      document.title = "History · ThreatLens";
      cleanup = renderHistory(view, route);
      break;
    case "not_found":
      document.title = "Not found · ThreatLens";
      view.append(
        h(
          "div",
          { class: "page" },
          h("h1", { class: "page-title" }, "Page not found"),
          h("p", { class: "muted" }, "That address doesn't match anything in the console. ", h("a", { href: "#/" }, "Start a new analysis"), ".")
        )
      );
      break;
  }
  window.scrollTo(0, 0);
}

/* ------------------------------------------------------------------ */
/* Boot                                                               */
/* ------------------------------------------------------------------ */

async function boot(): Promise<void> {
  renderConnectivity("checking");
  renderIntegrations();
  onConnectivity(renderConnectivity);

  // Auth must be known before the first view issues API calls, otherwise a
  // locked server would answer with 401s before we know to prompt.
  configureAuth(false, tokenDialog);
  await loadInfo();

  tokenButton.addEventListener("click", async () => {
    const token = await tokenDialog(getToken() ? "change" : "required");
    if (token) {
      setToken(token);
      render();
    }
  });
  document.getElementById("retry-connection")?.addEventListener("click", () => {
    void loadInfo().then(() => {
      if (getServerInfo()) render();
    });
  });

  // The skip link must not change the hash, which drives routing.
  document.querySelector(".skip-link")?.addEventListener("click", e => {
    e.preventDefault();
    view.focus();
  });

  window.addEventListener("hashchange", render);
  render();
}

void boot();
