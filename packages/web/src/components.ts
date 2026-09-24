import { h, type Child } from "./dom.js";
import { defang, type Tone } from "./format.js";
import { icon } from "./icons.js";

/* ------------------------------------------------------------------ */
/* Screen-reader announcements                                        */
/* ------------------------------------------------------------------ */

let announcer: HTMLElement | null = null;

export function announce(text: string): void {
  if (!announcer) {
    announcer = h("div", { class: "sr-only", "aria-live": "polite", role: "status" });
    document.body.appendChild(announcer);
  }
  announcer.textContent = "";
  // A separate tick makes repeated identical messages re-announce.
  const el = announcer;
  setTimeout(() => {
    el.textContent = text;
  }, 30);
}

/* ------------------------------------------------------------------ */
/* Small building blocks                                              */
/* ------------------------------------------------------------------ */

/** A coloured dot plus a sentence-case word, e.g. for severity or verdict. */
export function marker(tone: Tone, text: string): HTMLSpanElement {
  return h("span", { class: `marker tone-${tone}` }, h("span", { class: "marker-dot", "aria-hidden": "true" }), text);
}

/** A top-level report section: plain heading and content, no box. */
export function section(title: string, opts: { id?: string } = {}, ...body: Child[]): HTMLElement {
  const headingId = opts.id ? `${opts.id}-title` : undefined;
  return h("section", { class: "block", id: opts.id, "aria-labelledby": headingId }, h("h2", { class: "block-title", id: headingId }, title), ...body);
}

export function muted(text: string): HTMLParagraphElement {
  return h("p", { class: "muted" }, text);
}

export function spinner(size = 16): SVGSVGElement {
  return icon("loader", size, "spin");
}

export function loadingState(text: string): HTMLElement {
  return h("div", { class: "state state-loading", role: "status" }, spinner(), h("span", null, text));
}

export function emptyState(title: string, detail?: string, action?: Child): HTMLElement {
  return h("div", { class: "state" }, h("p", { class: "state-title" }, title), detail ? h("p", { class: "muted" }, detail) : null, action ?? null);
}

export function errorState(message: string, retry?: () => void, extra?: Child): HTMLElement {
  return h(
    "div",
    { class: "state state-error", role: "alert" },
    h("p", { class: "state-title" }, icon("x-circle", 18), h("span", null, message)),
    extra ?? null,
    retry ? h("button", { type: "button", class: "btn", onclick: retry }, "Try again") : null
  );
}

export function inlineError(): HTMLParagraphElement {
  return h("p", { class: "form-error", role: "alert", hidden: true });
}

export function showInlineError(el: HTMLElement, message: string | null): void {
  el.textContent = message ?? "";
  el.hidden = !message;
}

/** Puts a button into its loading state (spinner + text) and returns a restore function. */
export function setBusy(btn: HTMLButtonElement, busyText: string): () => void {
  const previous = [...btn.childNodes];
  btn.disabled = true;
  btn.setAttribute("aria-busy", "true");
  btn.replaceChildren(spinner(14), busyText);
  return () => {
    btn.disabled = false;
    btn.removeAttribute("aria-busy");
    btn.replaceChildren(...previous);
  };
}

/* ------------------------------------------------------------------ */
/* Indicators (URLs, domains, emails)                                 */
/* ------------------------------------------------------------------ */

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to the legacy path */
  }
  const ta = h("textarea", { class: "copy-buffer", readonly: true, "aria-hidden": "true", tabindex: -1 });
  ta.value = text;
  document.body.appendChild(ta);
  ta.select();
  const ok = execCopy();
  ta.remove();
  return ok;
}

function execCopy(): boolean {
  try {
    return document.execCommand("copy");
  } catch {
    return false;
  }
}

export function copyButton(value: string, label: string): HTMLButtonElement {
  const text = h("span", null, "Copy");
  const btn = h("button", { type: "button", class: "btn-copy", "aria-label": label, title: label }, icon("copy", 14), text);
  btn.addEventListener("click", async () => {
    const ok = await copyText(value);
    text.textContent = ok ? "Copied" : "Copy failed";
    announce(ok ? "Copied to clipboard" : "Could not copy to the clipboard");
    setTimeout(() => {
      text.textContent = "Copy";
    }, 1600);
  });
  return btn;
}

/**
 * Renders an attacker-controlled indicator: defanged, monospace, never a link,
 * with a button that copies the displayed form.
 */
export function indicator(value: string, opts: { copy?: boolean; className?: string; defang?: boolean } = {}): HTMLElement {
  const shouldDefang = opts.defang !== false;
  const safe = shouldDefang ? defang(value) : value;
  return h(
    "span",
    { class: `indicator${opts.className ? ` ${opts.className}` : ""}` },
    h("code", { class: "indicator-text", translate: "no" }, safe),
    opts.copy === false ? null : copyButton(safe, shouldDefang ? "Copy defanged value" : "Copy value")
  );
}

/** Untrusted machine data (hashes, user agents, evidence) shown verbatim but inert. */
export function mono(text: string, className = ""): HTMLElement {
  return h("code", { class: `mono${className ? ` ${className}` : ""}`, translate: "no" }, text);
}

/* ------------------------------------------------------------------ */
/* Dialogs                                                            */
/* ------------------------------------------------------------------ */

function openDialog(dialog: HTMLDialogElement): void {
  document.body.appendChild(dialog);
  dialog.addEventListener("close", () => dialog.remove(), { once: true });
  dialog.showModal();
}

export function confirmDialog(opts: { title: string; body: string; confirm: string; danger?: boolean }): Promise<boolean> {
  return new Promise(resolve => {
    const dialog = h(
      "dialog",
      { class: "dialog", "aria-labelledby": "confirm-title" },
      h(
        "form",
        { method: "dialog" },
        h("h2", { id: "confirm-title", class: "dialog-title" }, opts.title),
        h("p", { class: "muted" }, opts.body),
        h(
          "div",
          { class: "dialog-actions" },
          h("button", { type: "submit", value: "cancel", class: "btn" }, "Cancel"),
          h("button", { type: "submit", value: "confirm", class: `btn ${opts.danger ? "btn-danger" : "btn-primary"}` }, opts.confirm)
        )
      )
    );
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "confirm"), { once: true });
    openDialog(dialog);
  });
}

type TokenReason = "required" | "rejected" | "change";

const TOKEN_PROMPT_TEXT: Record<TokenReason, string> = {
  rejected: "The server didn't accept the saved token. Enter the current API_TOKEN value from the server's .env file.",
  change: "Enter a new API_TOKEN value. It replaces the token saved in this browser.",
  required: "This server asks for an access token. Enter the API_TOKEN value from the server's .env file."
};

export function tokenDialog(reason: TokenReason): Promise<string | null> {
  return new Promise(resolve => {
    const input = h("input", {
      id: "token-input",
      name: "token",
      type: "password",
      class: "input",
      autocomplete: "current-password",
      required: true,
      spellcheck: "false"
    });
    const dialog = h(
      "dialog",
      { class: "dialog", "aria-labelledby": "token-title" },
      h(
        "form",
        { method: "dialog" },
        h("h2", { id: "token-title", class: "dialog-title" }, reason === "change" ? "Change access token" : "Access token required"),
        h(
          "p",
          { class: "muted" },
          TOKEN_PROMPT_TEXT[reason]
        ),
        h("label", { class: "label", for: "token-input" }, "Token"),
        input,
        h("p", { class: "hint" }, "Saved in this browser only."),
        h(
          "div",
          { class: "dialog-actions" },
          h("button", { type: "submit", value: "cancel", class: "btn", formnovalidate: true }, "Cancel"),
          h("button", { type: "submit", value: "save", class: "btn btn-primary" }, "Save token")
        )
      )
    );
    dialog.addEventListener(
      "close",
      () => {
        const token = input.value.trim();
        resolve(dialog.returnValue === "save" && token ? token : null);
      },
      { once: true }
    );
    openDialog(dialog);
    input.focus();
  });
}
