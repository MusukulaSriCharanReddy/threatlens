import { ApiError, createAnalysis, listAnalyses } from "../api.js";
import { emptyState, errorState, inlineError, loadingState, setBusy, showInlineError } from "../components.js";
import { clear, h } from "../dom.js";
import { formatNumber } from "../format.js";
import { navigate, reportHash } from "../router.js";
import { DEFAULT_LIMITS, getServerInfo, onServerInfo, type Cleanup } from "../state.js";
import { summaryRow } from "./summary-list.js";

const RECENT_COUNT = 5;

export function renderAnalyze(root: HTMLElement, prefillUrl: string | null): Cleanup {
  const limits = () => getServerInfo()?.limits ?? DEFAULT_LIMITS;

  const urlInput = h("input", {
    id: "check-url",
    name: "url",
    type: "text",
    class: "input input-lg input-mono",
    inputmode: "url",
    autocomplete: "off",
    autocapitalize: "off",
    spellcheck: "false",
    placeholder: "example.com/login",
    "aria-describedby": "check-url-hint"
  });
  if (prefillUrl) urlInput.value = prefillUrl;

  const messageInput = h("textarea", {
    id: "check-message",
    name: "message",
    class: "input textarea",
    rows: 3,
    "aria-describedby": "check-message-count"
  });
  const counter = h("span", { id: "check-message-count", class: "hint num" });
  const error = inlineError();
  const submit = h("button", { type: "submit", class: "btn btn-primary btn-lg" }, "Check");

  // Limits are enforced on submit rather than with maxlength, which would silently truncate pasted text.
  const updateCounter = () => {
    const max = limits().maxMessageLength;
    const len = messageInput.value.length;
    counter.textContent = `${formatNumber(len)} / ${formatNumber(max)} characters`;
    counter.classList.toggle("is-over", len > max);
  };
  messageInput.addEventListener("input", updateCounter);
  updateCounter();

  const form = h(
    "form",
    { class: "check-form", novalidate: true },
    h("label", { class: "label", for: "check-url" }, "Link"),
    h("div", { class: "url-row" }, urlInput, submit),
    h("p", { class: "hint", id: "check-url-hint" }, "Bare domains and defanged links such as hxxps://example[.]com work too."),
    h(
      "div",
      { class: "field" },
      h("div", { class: "label-row" }, h("label", { class: "label", for: "check-message" }, "Or paste the message (optional)"), counter),
      messageInput
    ),
    error,
    h(
      "p",
      { class: "quiet" },
      "The server opens the link as three browsers (a search crawler, a desktop and a phone) and compares what each one gets. Page scripts never run, and nothing opens on your device."
    )
  );

  form.addEventListener("submit", async e => {
    e.preventDefault();
    const url = urlInput.value.trim();
    const message = messageInput.value.trim();
    const l = limits();
    const fail = (msg: string, field: HTMLElement) => {
      showInlineError(error, msg);
      field.focus();
    };
    if (!url && !message) return fail("Enter a link or paste a message to check.", urlInput);
    if (url.length > l.maxUrlLength) return fail(`That link is longer than ${formatNumber(l.maxUrlLength)} characters. Paste just the address.`, urlInput);
    if (/\s/.test(url)) return fail("The link field has spaces in it. Paste a single address there and put any other text in the message box.", urlInput);
    if (message.length > l.maxMessageLength) return fail(`The message is over ${formatNumber(l.maxMessageLength)} characters. Trim it to the part that matters.`, messageInput);

    showInlineError(error, null);
    const restore = setBusy(submit, "Checking");
    try {
      const { id } = await createAnalysis({ url: url || undefined, message: message || undefined });
      navigate(reportHash(id));
    } catch (err) {
      showInlineError(error, err instanceof ApiError ? err.message : "Something went wrong while sending the check. Try again.");
      restore();
    }
  });

  const integrations = h("p", { class: "quiet integrations" });
  const renderIntegrations = () => {
    const info = getServerInfo();
    clear(integrations);
    if (!info) return;
    const vt = info.integrations.virustotal;
    const ai = info.integrations.ai;
    integrations.append(`VirusTotal: ${vt ? "on" : "not configured"} · AI summary: ${ai ? "on" : "off"}`);
    if (!vt || !ai) {
      const keys = [!vt ? "VIRUSTOTAL_API_KEY" : null, !ai ? "GEMINI_API_KEY" : null].filter(Boolean).join(" or ");
      integrations.append(h("br"), `To turn ${!vt && !ai ? "these" : "it"} on, set ${keys} in the server's .env file and restart it.`);
    }
    updateCounter();
  };
  renderIntegrations();
  const unsubscribe = onServerInfo(renderIntegrations);

  const recent = h("div", null);
  let disposed = false;
  const loadRecent = async () => {
    clear(recent);
    recent.append(loadingState("Loading recent checks…"));
    try {
      const { items } = await listAnalyses({ limit: RECENT_COUNT, offset: 0 });
      if (disposed) return;
      clear(recent);
      recent.append(
        items.length === 0
          ? emptyState("No checks yet.", "Checks you run here or from the browser extension show up in this list.")
          : h("ul", { class: "rows rows-compact" }, items.map(item => summaryRow(item)))
      );
    } catch (err) {
      if (disposed) return;
      clear(recent);
      recent.append(errorState(err instanceof ApiError ? err.message : "Couldn't load recent checks.", () => void loadRecent()));
    }
  };
  void loadRecent();

  root.append(
    h(
      "div",
      { class: "page page-check" },
      h(
        "div",
        { class: "intro" },
        h("h1", { class: "page-title" }, "Check a suspicious link or message"),
        h("p", { class: "lede" }, "Paste what you received. You'll get a verdict first, then the evidence behind it.")
      ),
      form,
      h(
        "section",
        { class: "block", "aria-labelledby": "recent-title" },
        h("div", { class: "block-head" }, h("h2", { id: "recent-title", class: "block-title" }, "Recent checks"), h("a", { href: "#/history" }, "See all")),
        recent
      ),
      integrations
    )
  );
  if (!prefillUrl) urlInput.focus();
  else submit.focus();

  return () => {
    disposed = true;
    unsubscribe();
  };
}
