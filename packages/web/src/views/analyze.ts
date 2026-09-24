import type { ServerInfo } from "@threatlens/core";
import { ApiError, createAnalysis, listAnalyses } from "../api.js";
import { emptyState, errorState, inlineError, loadingState, setBusy, showInlineError } from "../components.js";
import { clear, h } from "../dom.js";
import { formatNumber } from "../format.js";
import { navigate, reportHash } from "../router.js";
import { DEFAULT_LIMITS, getServerInfo, onServerInfo, type Cleanup } from "../state.js";
import { summaryRow } from "./summary-list.js";

const RECENT_COUNT = 5;

type Limits = ServerInfo["limits"];
const currentLimits = (): Limits => getServerInfo()?.limits ?? DEFAULT_LIMITS;

export function renderAnalyze(root: HTMLElement, prefillUrl: string | null): Cleanup {
  const check = checkForm(prefillUrl);
  const integrations = h("p", { class: "quiet integrations" });
  const renderIntegrations = () => {
    fillIntegrations(integrations, getServerInfo());
    check.updateCounter();
  };
  renderIntegrations();
  const unsubscribe = onServerInfo(renderIntegrations);
  const recent = recentChecks();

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
      check.form,
      recent.el,
      integrations
    )
  );
  if (!prefillUrl) check.urlInput.focus();
  else check.submit.focus();

  return () => {
    recent.dispose();
    unsubscribe();
  };
}

/* ------------------------------------------------------------------ */
/* Form                                                               */
/* ------------------------------------------------------------------ */

interface CheckForm {
  form: HTMLFormElement;
  urlInput: HTMLInputElement;
  submit: HTMLButtonElement;
  updateCounter: () => void;
}

function checkForm(prefillUrl: string | null): CheckForm {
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
  const messageInput = h("textarea", { id: "check-message", name: "message", class: "input textarea", rows: 3, "aria-describedby": "check-message-count" });
  const counter = h("span", { id: "check-message-count", class: "hint num" });
  const error = inlineError();
  const submit = h("button", { type: "submit", class: "btn btn-primary btn-lg" }, "Check");

  // Limits are enforced on submit rather than with maxlength, which would silently truncate pasted text.
  const updateCounter = () => {
    const max = currentLimits().maxMessageLength;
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
  form.addEventListener("submit", e => {
    e.preventDefault();
    void submitCheck({ urlInput, messageInput, error, submit });
  });
  return { form, urlInput, submit, updateCounter };
}

interface SubmitParts {
  urlInput: HTMLInputElement;
  messageInput: HTMLTextAreaElement;
  error: HTMLElement;
  submit: HTMLButtonElement;
}

/** Returns a user-facing problem with the input and the field to focus, or null when it can be sent. */
function validateInput(url: string, message: string, parts: SubmitParts): { message: string; field: HTMLElement } | null {
  const l = currentLimits();
  if (!url && !message) return { message: "Enter a link or paste a message to check.", field: parts.urlInput };
  if (url.length > l.maxUrlLength) {
    return { message: `That link is longer than ${formatNumber(l.maxUrlLength)} characters. Paste just the address.`, field: parts.urlInput };
  }
  if (/\s/.test(url)) {
    return { message: "The link field has spaces in it. Paste a single address there and put any other text in the message box.", field: parts.urlInput };
  }
  if (message.length > l.maxMessageLength) {
    return { message: `The message is over ${formatNumber(l.maxMessageLength)} characters. Trim it to the part that matters.`, field: parts.messageInput };
  }
  return null;
}

async function submitCheck(parts: SubmitParts): Promise<void> {
  const url = parts.urlInput.value.trim();
  const message = parts.messageInput.value.trim();
  const problem = validateInput(url, message, parts);
  if (problem) {
    showInlineError(parts.error, problem.message);
    problem.field.focus();
    return;
  }
  showInlineError(parts.error, null);
  const restore = setBusy(parts.submit, "Checking");
  try {
    const { id } = await createAnalysis({ url: url || undefined, message: message || undefined });
    navigate(reportHash(id));
  } catch (err) {
    showInlineError(parts.error, err instanceof ApiError ? err.message : "Something went wrong while sending the check. Try again.");
    restore();
  }
}

/* ------------------------------------------------------------------ */
/* Integrations line & recent checks                                  */
/* ------------------------------------------------------------------ */

function fillIntegrations(el: HTMLElement, info: ServerInfo | null): void {
  clear(el);
  if (!info) return;
  const vt = info.integrations.virustotal;
  const ai = info.integrations.ai;
  el.append(`VirusTotal: ${vt ? "on" : "not configured"} · AI summary: ${ai ? "on" : "off"}`);
  if (vt && ai) return;
  const keys = [vt ? null : "VIRUSTOTAL_API_KEY", ai ? null : "GEMINI_API_KEY"].filter(Boolean).join(" or ");
  el.append(h("br"), `To turn ${!vt && !ai ? "these" : "it"} on, set ${keys} in the server's .env file and restart it.`);
}

function recentChecks(): { el: HTMLElement; dispose: () => void } {
  const body = h("div", null);
  let disposed = false;
  const load = async () => {
    clear(body);
    body.append(loadingState("Loading recent checks…"));
    try {
      const { items } = await listAnalyses({ limit: RECENT_COUNT, offset: 0 });
      if (disposed) return;
      clear(body);
      body.append(
        items.length === 0
          ? emptyState("No checks yet.", "Checks you run here or from the browser extension show up in this list.")
          : h("ul", { class: "rows rows-compact" }, items.map(item => summaryRow(item)))
      );
    } catch (err) {
      if (disposed) return;
      clear(body);
      body.append(errorState(err instanceof ApiError ? err.message : "Couldn't load recent checks.", () => void load()));
    }
  };
  void load();
  const el = h(
    "section",
    { class: "block", "aria-labelledby": "recent-title" },
    h("div", { class: "block-head" }, h("h2", { id: "recent-title", class: "block-title" }, "Recent checks"), h("a", { href: "#/history" }, "See all")),
    body
  );
  return {
    el,
    dispose: () => {
      disposed = true;
    }
  };
}
