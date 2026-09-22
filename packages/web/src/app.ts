import { configureAuth, getInfo, getToken, onConnectivity, onTokenChange, setToken, type Connectivity } from "./api.js";
import { tokenDialog } from "./components.js";
import { clear, h } from "./dom.js";
import { icon } from "./icons.js";
import { parseRoute, type Route } from "./router.js";
import { getServerInfo, setServerInfo, type Cleanup } from "./state.js";
import { renderAnalyze } from "./views/analyze.js";
import { renderHistory } from "./views/history.js";
import { renderReport } from "./views/report.js";

const INFO_RETRY_MS = 10_000;

const view = document.getElementById("view") as HTMLElement;
const notice = document.getElementById("notice") as HTMLElement;
const noticeText = document.getElementById("notice-text") as HTMLElement;
const noticeAction = document.getElementById("notice-action") as HTMLButtonElement;
const tokenButton = document.getElementById("token-button") as HTMLButtonElement;
const versionEl = document.getElementById("server-version") as HTMLElement;

document.getElementById("brand-icon")?.append(icon("shield", 18));

/* ------------------------------------------------------------------ */
/* Problem banner (only shown when something needs attention)         */
/* ------------------------------------------------------------------ */

let connectivity: Connectivity | "checking" = "checking";
let noticeHandler: (() => void) | null = null;

function renderNotice(): void {
  const info = getServerInfo();
  if (connectivity === "offline") {
    noticeText.textContent = "Can't reach the ThreatLens server. Check that it's running, then retry.";
    noticeAction.textContent = "Retry";
    noticeHandler = retryConnection;
    notice.hidden = false;
  } else if (info?.authRequired && !getToken()) {
    noticeText.textContent = "This server needs an access token before you can run checks.";
    noticeAction.textContent = "Enter token";
    noticeHandler = () => void askToken();
    notice.hidden = false;
  } else {
    notice.hidden = true;
    noticeHandler = null;
  }
  tokenButton.hidden = !(info?.authRequired && getToken());
  versionEl.textContent = info ? `ThreatLens ${info.version}` : "";
}

noticeAction.addEventListener("click", () => noticeHandler?.());

async function askToken(): Promise<void> {
  const token = await tokenDialog(getToken() ? "change" : "required");
  if (token) {
    setToken(token);
    render();
  }
}

function retryConnection(): void {
  void loadInfo().then(() => {
    if (getServerInfo()) render();
  });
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
  renderNotice();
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
      document.title = "Check a link · ThreatLens";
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
          h("p", { class: "muted" }, "That address doesn't match anything here. ", h("a", { href: "#/" }, "Check a link"), " instead.")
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
  onConnectivity(state => {
    if (state === connectivity) return;
    connectivity = state;
    renderNotice();
  });
  onTokenChange(renderNotice);

  // Auth must be known before the first view issues API calls, otherwise a
  // locked server would answer with 401s before we know to prompt.
  configureAuth(false, tokenDialog);
  await loadInfo();

  tokenButton.addEventListener("click", () => void askToken());

  // The skip link must not change the hash, which drives routing.
  document.querySelector(".skip-link")?.addEventListener("click", e => {
    e.preventDefault();
    view.focus();
  });

  window.addEventListener("hashchange", render);
  render();
}

void boot();
