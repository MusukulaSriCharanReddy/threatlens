import { ApiError, createAnalysis, listAnalyses } from "../api.js";
import { emptyState, errorState, inlineError, loadingState, showInlineError } from "../components.js";
import { clear, h } from "../dom.js";
import { formatNumber } from "../format.js";
import { navigate, reportHash } from "../router.js";
import { DEFAULT_LIMITS, getServerInfo, onServerInfo, type Cleanup } from "../state.js";
import { summaryRow } from "./summary-list.js";

const RECENT_COUNT = 5;

export function renderAnalyze(root: HTMLElement, prefillUrl: string | null): Cleanup {
  const limits = () => getServerInfo()?.limits ?? DEFAULT_LIMITS;

  const urlInput = h("input", {
    id: "analyze-url",
    name: "url",
    type: "text",
    class: "input input-mono",
    inputmode: "url",
    autocomplete: "off",
    autocapitalize: "off",
    spellcheck: "false",
    placeholder: "example.com/login or hxxps://example[.]com",
    "aria-describedby": "analyze-url-hint"
  });
  if (prefillUrl) urlInput.value = prefillUrl;

  const messageInput = h("textarea", {
    id: "analyze-message",
    name: "message",
    class: "input textarea",
    rows: 6,
    spellcheck: "false",
    "aria-describedby": "analyze-message-hint analyze-message-count"
  });
  const counter = h("span", { id: "analyze-message-count", class: "hint counter", "aria-live": "off" });
  const error = inlineError();
  const submit = h("button", { type: "submit", class: "btn btn-primary btn-lg" }, "Analyze");

  // Limits are enforced on submit rather than with maxlength, which would silently truncate pasted text.
  const applyLimits = () => updateCounter();
  const updateCounter = () => {
    const max = limits().maxMessageLength;
    const len = messageInput.value.length;
    counter.textContent = `${formatNumber(len)} / ${formatNumber(max)} characters`;
    counter.classList.toggle("is-over", len > max);
  };
  messageInput.addEventListener("input", updateCounter);

  const form = h(
    "form",
    { class: "analyze-form", novalidate: true },
    h(
      "div",
      { class: "field" },
      h("label", { class: "field-label", for: "analyze-url" }, "Suspicious link"),
      urlInput,
      h(
        "p",
        { class: "hint", id: "analyze-url-hint" },
        "Bare domains and defanged indicators such as hxxps://example[.]com are accepted. Only http and https links can be fetched."
      )
    ),
    h(
      "div",
      { class: "field" },
      h(
        "label",
        { class: "field-label", for: "analyze-message" },
        "Message, email or SMS text ",
        h("span", { class: "optional" }, "(optional)")
      ),
      messageInput,
      h(
        "div",
        { class: "field-foot" },
        h(
          "p",
          { class: "hint", id: "analyze-message-hint" },
          "Checked for scam patterns such as urgency, payment requests and one-time-code requests. Links, phone numbers, email and crypto addresses are extracted. The text is stored with the report on this server."
        ),
        counter
      )
    ),
    error,
    h("div", { class: "form-actions" }, submit)
  );

  form.addEventListener("submit", async e => {
    e.preventDefault();
    const url = urlInput.value.trim();
    const message = messageInput.value.trim();
    const l = limits();
    if (!url && !message) {
      showInlineError(error, "Enter a link, paste a message, or both.");
      urlInput.focus();
      return;
    }
    if (url.length > l.maxUrlLength) {
      showInlineError(error, `The link is longer than ${formatNumber(l.maxUrlLength)} characters.`);
      urlInput.focus();
      return;
    }
    if (/\s/.test(url)) {
      showInlineError(error, "The link contains spaces. Paste a single URL or domain, or put longer text in the message field.");
      urlInput.focus();
      return;
    }
    if (message.length > l.maxMessageLength) {
      showInlineError(error, `The message is longer than ${formatNumber(l.maxMessageLength)} characters.`);
      messageInput.focus();
      return;
    }

    showInlineError(error, null);
    submit.disabled = true;
    submit.setAttribute("aria-busy", "true");
    submit.textContent = "Submitting…";
    try {
      const { id } = await createAnalysis({ url: url || undefined, message: message || undefined });
      navigate(reportHash(id));
    } catch (err) {
      showInlineError(error, err instanceof ApiError ? err.message : "Something went wrong while submitting.");
      submit.disabled = false;
      submit.removeAttribute("aria-busy");
      submit.textContent = "Analyze";
    }
  });

  const integrations = h("ul", { class: "capabilities", "aria-label": "What this server will check" });
  const renderIntegrations = () => {
    const info = getServerInfo();
    clear(integrations);
    const item = (on: boolean | null, label: string, detail: string) =>
      h("li", { class: `capability ${on === null ? "is-unknown" : on ? "is-on" : "is-off"}` }, h("span", { class: "capability-dot", "aria-hidden": "true" }), h("span", null, h("strong", null, label), ` ${detail}`));
    integrations.append(
      item(true, "Page fetch:", "crawler, desktop and mobile profiles; scripts are never run."),
      item(
        info ? info.integrations.virustotal : null,
        "VirusTotal:",
        !info ? "status unknown." : info.integrations.virustotal ? "reputation lookup enabled." : "not configured on this server."
      ),
      item(
        info ? info.integrations.ai : null,
        "AI summary:",
        !info ? "status unknown." : info.integrations.ai ? `enabled${info.integrations.aiModel ? ` (${info.integrations.aiModel})` : ""}.` : "not configured on this server."
      )
    );
    applyLimits();
  };
  renderIntegrations();
  const unsubscribe = onServerInfo(renderIntegrations);

  const recent = h("div", { class: "recent-body" }, loadingState("Loading recent analyses…"));
  let disposed = false;
  const loadRecent = async () => {
    clear(recent);
    recent.append(loadingState("Loading recent analyses…"));
    try {
      const { items } = await listAnalyses({ limit: RECENT_COUNT, offset: 0 });
      if (disposed) return;
      clear(recent);
      if (items.length === 0) {
        recent.append(emptyState("No analyses yet.", "Reports you run from this console or the browser extension appear here."));
      } else {
        recent.append(h("ul", { class: "rows" }, items.map(item => summaryRow(item))));
      }
    } catch (err) {
      if (disposed) return;
      clear(recent);
      recent.append(errorState(err instanceof ApiError ? err.message : "Could not load recent analyses.", () => void loadRecent()));
    }
  };
  void loadRecent();

  root.append(
    h(
      "div",
      { class: "page page-analyze" },
      h(
        "section",
        { class: "intro", "aria-labelledby": "analyze-title" },
        h("h1", { id: "analyze-title", class: "page-title" }, "Investigate a link or message"),
        h(
          "p",
          { class: "lede" },
          "ThreatLens fetches the page from this server, not your browser, as three browser profiles (search crawler, desktop and mobile) and compares what each receives to detect cloaking. Page scripts are never run, and the link is never opened on your device."
        )
      ),
      h("div", { class: "panel panel-form" }, h("div", { class: "panel-body" }, form, integrations)),
      h(
        "section",
        { class: "panel", "aria-labelledby": "recent-title" },
        h(
          "header",
          { class: "panel-head" },
          h("h2", { id: "recent-title", class: "panel-title" }, "Recent analyses"),
          h("a", { href: "#/history", class: "panel-link" }, "View all history")
        ),
        h("div", { class: "panel-body" }, recent)
      )
    )
  );
  if (!prefillUrl) urlInput.focus();
  else submit.focus();

  return () => {
    disposed = true;
    unsubscribe();
  };
}
