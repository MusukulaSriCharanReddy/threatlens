import { h, type Child } from "./dom.js";
import { defang, type Tone } from "./format.js";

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

export function badge(tone: Tone, text: string, extraClass = ""): HTMLSpanElement {
  return h("span", { class: `badge tone-${tone}${extraClass ? ` ${extraClass}` : ""}` }, text);
}

export function section(title: string, opts: { id?: string; aside?: Child; tone?: Tone } = {}, ...body: Child[]): HTMLElement {
  const headingId = opts.id ? `${opts.id}-title` : undefined;
  return h(
    "section",
    { class: `panel${opts.tone ? ` panel-${opts.tone}` : ""}`, id: opts.id, "aria-labelledby": headingId },
    h("header", { class: "panel-head" }, h("h2", { class: "panel-title", id: headingId }, title), opts.aside ?? null),
    h("div", { class: "panel-body" }, ...body)
  );
}

export function muted(text: string): HTMLParagraphElement {
  return h("p", { class: "muted" }, text);
}

export function loadingState(text: string): HTMLElement {
  return h("div", { class: "state state-loading", role: "status" }, h("span", { class: "spinner", "aria-hidden": "true" }), h("span", null, text));
}

export function emptyState(title: string, detail?: string, action?: Child): HTMLElement {
  return h("div", { class: "state state-empty" }, h("p", { class: "state-title" }, title), detail ? h("p", { class: "muted" }, detail) : null, action ?? null);
}

export function errorState(message: string, retry?: () => void, extra?: Child): HTMLElement {
  return h(
    "div",
    { class: "state state-error", role: "alert" },
    h("p", { class: "state-title" }, message),
    extra ?? null,
    retry ? h("button", { type: "button", class: "btn btn-secondary", onclick: retry }, "Try again") : null
  );
}

export function inlineError(): HTMLParagraphElement {
  return h("p", { class: "form-error", role: "alert", hidden: true });
}

export function showInlineError(el: HTMLElement, message: string | null): void {
  el.textContent = message ?? "";
  el.hidden = !message;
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
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  ta.remove();
  return ok;
}

export function copyButton(value: string, label: string): HTMLButtonElement {
  const btn = h("button", { type: "button", class: "btn-icon", "aria-label": label, title: label }, "Copy");
  btn.addEventListener("click", async () => {
    const ok = await copyText(value);
    btn.textContent = ok ? "Copied" : "Copy failed";
    announce(ok ? "Copied to clipboard" : "Could not copy to the clipboard");
    setTimeout(() => {
      btn.textContent = "Copy";
    }, 1600);
  });
  return btn;
}

/**
 * Renders an attacker-controlled indicator: defanged, monospace, never a link,
 * with a button that copies the defanged form.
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

/** Untrusted free text (titles, evidence) shown verbatim but inert. */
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
    const confirmBtn = h("button", { type: "submit", value: "confirm", class: `btn ${opts.danger ? "btn-danger" : "btn-primary"}` }, opts.confirm);
    const dialog = h(
      "dialog",
      { class: "dialog", "aria-labelledby": "confirm-title" },
      h(
        "form",
        { method: "dialog" },
        h("h2", { id: "confirm-title", class: "dialog-title" }, opts.title),
        h("p", { class: "muted" }, opts.body),
        h("div", { class: "dialog-actions" }, h("button", { type: "submit", value: "cancel", class: "btn btn-secondary" }, "Cancel"), confirmBtn)
      )
    );
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "confirm"), { once: true });
    openDialog(dialog);
  });
}

export function tokenDialog(reason: "required" | "rejected" | "change"): Promise<string | null> {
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
          reason === "rejected"
            ? "The server rejected the saved token. Enter the current API_TOKEN from the server's .env."
            : reason === "change"
              ? "Enter a new API_TOKEN value. It replaces the token saved in this browser."
              : "This server requires an access token. Enter the API_TOKEN value from the server's .env."
        ),
        h("label", { class: "field-label", for: "token-input" }, "Token"),
        input,
        h("p", { class: "hint" }, "Stored in this browser's local storage for this site only."),
        h(
          "div",
          { class: "dialog-actions" },
          h("button", { type: "submit", value: "cancel", class: "btn btn-secondary", formnovalidate: true }, "Cancel"),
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
