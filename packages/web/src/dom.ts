/**
 * Minimal DOM builder. Everything that reaches the page goes through
 * `textContent` or `setAttribute`; nothing is ever parsed as HTML.
 */

export type Child = Node | string | number | null | undefined | false | Child[];

type Listener = (event: never) => void;
export type Attrs = Record<string, string | number | boolean | null | undefined | Listener>;

/** Only in-app hash routes may be set through `h()`. External links go through `externalLink()`. */
const SAFE_HREF = /^#/;

const FORBIDDEN_ATTRS = new Set(["style", "srcdoc", "src"]);

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Attrs | null,
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs ?? {})) setAttr(el, key, value);
  append(el, children);
  return el;
}

/** Applies one attribute or `on*` listener, refusing anything that could execute or load content. */
function setAttr(el: HTMLElement, key: string, value: Attrs[string]): void {
  if (value === null || value === undefined || value === false) return;
  if (key.startsWith("on")) {
    if (typeof value !== "function") throw new Error(`Attribute ${key} must be a function.`);
    el.addEventListener(key.slice(2).toLowerCase(), value as EventListener);
    return;
  }
  if (typeof value === "function") throw new Error(`Attribute ${key} cannot be a function.`);
  assertSafeAttr(key, String(value));
  el.setAttribute(key, value === true ? "" : String(value));
}

function assertSafeAttr(key: string, value: string): void {
  if (key === "href" && !SAFE_HREF.test(value)) {
    throw new Error("h() only accepts in-app hash links; use externalLink() for external URLs.");
  }
  if (FORBIDDEN_ATTRS.has(key)) throw new Error(`Attribute ${key} is not allowed through h().`);
}

export function append(parent: Node, children: Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) append(parent, child);
    else if (child instanceof Node) parent.appendChild(child);
    else parent.appendChild(document.createTextNode(String(child)));
  }
}

export function clear(el: Element): void {
  el.replaceChildren();
}

const VIRUSTOTAL_PREFIX = "https://www.virustotal.com/";

/**
 * The only external link the console renders. Returns null unless the URL
 * is a VirusTotal page, so attacker-influenced URLs can never become links.
 */
export function externalLink(url: string | null | undefined, text: string): HTMLAnchorElement | null {
  if (!url || !url.startsWith(VIRUSTOTAL_PREFIX)) return null;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.origin !== "https://www.virustotal.com") return null;
  const a = document.createElement("a");
  a.href = parsed.href;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  a.className = "ext-link";
  a.textContent = text;
  return a;
}
