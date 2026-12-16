import { parse, type HTMLElement } from "node-html-parser";
import {
  analyzeText,
  brandsInText,
  isBrandDomain,
  isFreeHostingHost,
  isKnownBrandDomain,
  registrableDomainOf,
  type Brand,
  type FormSummary,
  type Signal
} from "@threatlens/core";

export interface PageAnalysis {
  title: string | null;
  forms: FormSummary[];
  hasPasswordInput: boolean;
  isBotChallenge: boolean;
  signals: Signal[];
  /** Visible text, collapsed and capped. Used for AI context. */
  text: string;
}

const MAX_TEXT = 20_000;
const MAX_SCRIPT = 400_000;

/** Files that run code or mount as a disk once opened. */
const RUNNABLE_EXTENSIONS = ["exe", "msi", "scr", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "hta", "wsf", "lnk", "iso", "img", "vhd", "apk", "dmg", "pkg", "jar", "appx", "msix"];
/** What smuggled payloads usually are: programs, disk images and archives. */
const PAYLOAD_EXTENSIONS = [...RUNNABLE_EXTENSIONS, "vhdx", "zip", "rar", "7z", "one"];
/** Payload names worth raising when a page builds the file itself. `.js` is left out: scripts name their own files all the time. */
const SMUGGLED_EXTENSIONS = PAYLOAD_EXTENSIONS.filter(e => e !== "js");
/** The same without archives, which web apps also build for ordinary exports. */
const SMUGGLED_PROGRAM_EXTENSIONS = SMUGGLED_EXTENSIONS.filter(e => !["zip", "rar", "7z"].includes(e));

const EXECUTABLE_EXT = new RegExp(`\\.(${RUNNABLE_EXTENSIONS.join("|")})(\\?|#|$)`, "i");

/** Known places phishing kits post stolen data to. */
const EXFIL_ENDPOINTS: Array<{ pattern: RegExp; name: string; severity: Signal["severity"] }> = [
  { pattern: /api\.telegram\.org\/bot/i, name: "a Telegram bot", severity: "critical" },
  { pattern: /discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\//i, name: "a Discord webhook", severity: "critical" },
  { pattern: /hooks\.slack\.com\/services\//i, name: "a Slack webhook", severity: "high" },
  { pattern: /(?:formsubmit\.co|submit-form\.com|getform\.io|formspree\.io|formcarry\.com|usebasin\.com|form\.taxi|ntfy\.sh)\//i, name: "a third-party form relay", severity: "medium" },
  { pattern: /script\.google\.com\/macros\/s\//i, name: "a Google Apps Script endpoint", severity: "medium" }
];

const BOT_CHALLENGE = /<title>\s*(just a moment\.\.\.|attention required! \| cloudflare|access denied|ddos-guard|verifying you are human)/i;
const BOT_CHALLENGE_MARKERS = /(cf-chl-|challenge-platform|__cf_chl_|ddos-guard\.net|captcha-delivery\.com|_Incapsula_Resource)/i;

function sig(s: Omit<Signal, "evidence"> & { evidence?: string[] }): Signal {
  return { evidence: [], ...s };
}

function clip(s: string, n = 160): string {
  const t = s.replace(/\s+/g, " ").trim();
  return t.length > n ? `${t.slice(0, n)}…` : t;
}

function resolve(href: string | undefined, base: URL): URL | null {
  if (href === undefined) return null;
  try {
    return new URL(href, base);
  } catch {
    return null;
  }
}

function isHidden(el: HTMLElement): boolean {
  const style = (el.getAttribute("style") ?? "").replace(/\s+/g, "").toLowerCase();
  const w = el.getAttribute("width");
  const h = el.getAttribute("height");
  return (
    style.includes("display:none") ||
    style.includes("visibility:hidden") ||
    w === "0" || h === "0" || w === "1" || h === "1" ||
    el.hasAttribute("hidden")
  );
}

function inputType(el: HTMLElement): string {
  return el.tagName === "INPUT" ? (el.getAttribute("type") ?? "text").toLowerCase() : el.tagName.toLowerCase();
}

function formAction(form: HTMLElement, pageUrl: URL): URL | null {
  const raw = form.getAttribute("action")?.trim();
  return raw ? resolve(raw, pageUrl) : pageUrl;
}

function describeAction(action: URL | null): string | null {
  if (!action) return null;
  return action.protocol === "javascript:" ? "javascript:" : action.href;
}

function summarizeForm(form: HTMLElement, pageUrl: URL, pageDomain: string): FormSummary {
  const action = formAction(form, pageUrl);
  const inputTypes = [...new Set(form.querySelectorAll("input, select, textarea").map(inputType))];
  const isWebAction = Boolean(action && /^https?:$/.test(action.protocol));
  return {
    action: describeAction(action),
    method: (form.getAttribute("method") ?? "get").toLowerCase(),
    hasPassword: inputTypes.includes("password"),
    inputTypes,
    crossOrigin: isWebAction && (registrableDomainOf(action!.hostname) ?? action!.hostname) !== pageDomain,
    insecure: action?.protocol === "http:"
  };
}

function summarizeForms(root: HTMLElement, pageUrl: URL): FormSummary[] {
  const pageDomain = registrableDomainOf(pageUrl.hostname) ?? pageUrl.hostname;
  return root.querySelectorAll("form").slice(0, 25).map(form => summarizeForm(form, pageUrl, pageDomain));
}

const CARD_INPUT = /(card.?num|cc.?num|cardnumber|ccnumber|\bcvv\b|\bcvc\b|cc-number|cc-csc|expiry|exp.?date)/i;

/* ------------------------------------------------------------------ */
/* Script checks                                                       */
/* ------------------------------------------------------------------ */

const SHELL_PAYLOAD = /(powershell|pwsh|mshta|cmd(\.exe)?\s+\/c|iex\s*\(|invoke-(expression|webrequest)|bitsadmin|certutil\s+-urlcache|curl\s+[^|]{0,200}\|\s*(ba|z)?sh|osascript)/i;

/** ClickFix: page silently puts a command on the clipboard and asks the visitor to paste it. */
function clickfixSignal(scripts: string, pageText: string): Signal | null {
  const writesClipboard = /navigator\.clipboard\.writeText|execCommand\(\s*["']copy["']/.test(scripts);
  const m = scripts.match(SHELL_PAYLOAD);
  const tellsToPaste = /win(dows)?\s*\+\s*r|run dialog|terminal/i.test(pageText);
  if (!writesClipboard || (!m && !tellsToPaste)) return null;
  const at = m?.index ?? 0;
  return sig({
    id: "page.clipboard_command", category: "page", severity: "critical",
    title: "Page copies a system command to your clipboard",
    detail: "The page writes a shell command to the clipboard and tells you to paste it into Run or a terminal (ClickFix). Running it installs malware.",
    evidence: m ? [clip(scripts.slice(Math.max(0, at - 60), at + 120))] : []
  });
}

function exfiltrationSignal(scripts: string): Signal | null {
  for (const ep of EXFIL_ENDPOINTS) {
    const m = scripts.match(ep.pattern);
    if (!m) continue;
    return sig({
      id: "page.exfiltration_endpoint", category: "page", severity: ep.severity,
      title: `Sends data to ${ep.name}`,
      detail: `Page scripts send data to ${ep.name}. Phishing kits commonly use these to deliver stolen credentials to the attacker.`,
      evidence: [clip(m[0], 80)]
    });
  }
  return null;
}

/** Where a form can send what is typed into it: its action, and any submit button's own formaction. */
interface FormTarget {
  actions: string[];
  password: boolean;
  card: boolean;
}

type DropPoint = (typeof EXFIL_ENDPOINTS)[number];

/**
 * The drop point an address submits to, rather than the site's own server.
 * Form relays also power ordinary contact forms, so those only count when the form takes a password or card.
 */
function dropPointOf(action: string, sensitive: boolean): DropPoint | undefined {
  const target = actionHostAndPath(action);
  if (!target) return undefined;
  const ep = EXFIL_ENDPOINTS.find(e => {
    const m = e.pattern.exec(target);
    // The endpoint must be the host itself (or a subdomain), not a look-alike or a query parameter.
    return m !== null && (m.index === 0 || target[m.index - 1] === ".");
  });
  return ep && (ep.severity !== "medium" || sensitive) ? ep : undefined;
}

function actionHostAndPath(action: string | null): string | null {
  if (!action) return null;
  try {
    const url = new URL(action);
    return /^https?:$/.test(url.protocol) ? `${url.hostname.replace(/\.$/, "")}${url.pathname}` : null;
  } catch {
    return null;
  }
}

/** Bot and webhook drop points are worst when the form takes a password or card; a feedback form is one step lower. */
const ONE_STEP_LOWER: Partial<Record<Signal["severity"], Signal["severity"]>> = { critical: "high", high: "medium" };
const SEVERITY_RANK: Record<Signal["severity"], number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** The most serious form drop point on the page. */
function formExfiltrationSignal(forms: FormTarget[]): Signal | null {
  let worst: { ep: DropPoint; action: string; severity: Signal["severity"] } | undefined;
  for (const form of forms) {
    const sensitive = form.password || form.card;
    for (const action of form.actions) {
      const ep = dropPointOf(action, sensitive);
      if (!ep) continue;
      const severity = sensitive ? ep.severity : ONE_STEP_LOWER[ep.severity] ?? ep.severity;
      if (!worst || SEVERITY_RANK[severity] > SEVERITY_RANK[worst.severity]) worst = { ep, action, severity };
    }
  }
  if (!worst) return null;
  return sig({
    id: "page.exfiltration_endpoint", category: "page", severity: worst.severity,
    title: `Form sends what you type to ${worst.ep.name}`,
    detail: `The form submits straight to ${worst.ep.name} instead of the site's own server. Phishing kits use this to deliver stolen credentials to the attacker.`,
    evidence: [clip(worst.action, 80)]
  });
}

const count = (text: string, re: RegExp) => (text.match(re) ?? []).length;

function obfuscationSignal(scripts: string): Signal | null {
  const evalCount = count(scripts, /\beval\s*\(|new\s+Function\s*\(/g);
  const decodeCount = count(scripts, /\batob\s*\(|\bunescape\s*\(|String\.fromCharCode|decodeURIComponent\s*\(\s*escape/g);
  const hexEscapes = count(scripts, /\\x[0-9a-f]{2}/gi);
  const longBlob = /["'`][A-Za-z0-9+/=]{3000,}["'`]/.test(scripts);
  const obfuscatorIo = /_0x[a-f0-9]{4,6}\s*\(/.test(scripts) && count(scripts, /_0x[a-f0-9]{4,6}/g) > 50;
  const markers = [evalCount > 0, decodeCount > 2, hexEscapes > 200, longBlob, obfuscatorIo].filter(Boolean).length;
  const executesHidden = evalCount > 0 && (longBlob || obfuscatorIo);
  if (markers < 2 && !executesHidden) return null;
  return sig({
    id: "page.obfuscated_script", category: "page", severity: "medium",
    title: "Heavily obfuscated JavaScript",
    detail: "Inline scripts decode and execute hidden code (eval/atob/escaped strings). Legitimate sites rarely ship code like this; phishing kits do it to evade scanners.",
    evidence: [
      `eval/Function: ${evalCount}`,
      `decode calls: ${decodeCount}`,
      `hex escapes: ${hexEscapes}`,
      ...(longBlob ? ["large encoded blob"] : []),
      ...(obfuscatorIo ? ["obfuscator.io-style identifiers"] : [])
    ]
  });
}

const ANTI_ANALYSIS: Array<[RegExp, string]> = [
  [/keyCode\s*={2,3}\s*123|key\s*={2,3}\s*["']F12["']/, "blocks F12"],
  [/(ctrlKey|metaKey)[^;]{0,80}(keyCode\s*={2,3}\s*85|["']u["'])/i, "blocks view-source"],
  [/contextmenu[^;]{0,80}preventDefault|oncontextmenu\s*=\s*["']?return false/i, "disables right-click"],
  [/setInterval\([^)]{0,80}debugger/, "debugger trap"],
  [/devtools-detect|isDevToolsOpen|window\.outerWidth\s*-\s*window\.innerWidth\s*>/, "devtools detection"]
];
const STRONG_ANTI_ANALYSIS = new Set(["debugger trap", "devtools detection"]);

/** Anti-analysis: block devtools / right click / view-source shortcuts. */
function antiAnalysisSignal(scripts: string): Signal | null {
  const found = ANTI_ANALYSIS.filter(([re]) => re.test(scripts)).map(([, label]) => label);
  if (found.length < 2 && !found.some(f => STRONG_ANTI_ANALYSIS.has(f))) return null;
  return sig({
    id: "page.anti_analysis", category: "page", severity: "medium",
    title: "Tries to stop people inspecting it",
    detail: "The page blocks developer tools or right-click. Phishing pages do this to slow down investigators.",
    evidence: found
  });
}

const quotedName = (extensions: string[]) =>
  new RegExp(`["'\`]([^"'\`\\s/\\\\]{1,100}\\.(?:${extensions.join("|")}))["'\`]`, "i");
/** A quoted payload file name. */
const RISKY_FILE_NAME = quotedName(SMUGGLED_EXTENSIONS);
/** A quoted program or disk-image file name. */
const PROGRAM_FILE_NAME = quotedName(SMUGGLED_PROGRAM_EXTENSIONS);
const DOWNLOAD_TRIGGER = /\.download\s*=|setAttribute\s*\(\s*["']download["']|msSaveOrOpenBlob|msSaveBlob/g;
/** A file carried inside the script: a long base64 string or a long array of byte values. */
const EMBEDDED_PAYLOAD = /["'`][A-Za-z0-9+/=]{2000,}["'`]|\[\s*(?:\d{1,3}\s*,\s*){500}/;
/** The same, kept in a data block (`<script type="text/plain">`) for the code to read. Starts only where a run starts, so it stays linear. */
const DATA_BLOCK_PAYLOAD = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{2000,}/;
const BUILDS_FILE = /new\s+(?:Blob|File)\s*\(|\.blob\s*\(\s*\)/;
const HANDS_OVER = /URL\.createObjectURL|msSaveOrOpenBlob|msSaveBlob/;
/** Turning text or numbers back into bytes. */
const DECODES_BYTES = /\batob\s*\(|\.charCodeAt\s*\(|fromCharCode\s*\(|Uint8Array(?:\.from)?\s*\(|fetch\s*\(\s*["'`]data:/;

/** The risky file name given to a download, looked for next to the code that triggers it. */
function nameNearDownload(code: string, name: RegExp): string | undefined {
  for (const trigger of [...code.matchAll(DOWNLOAD_TRIGGER)].slice(0, 50)) {
    const found = code.slice(Math.max(0, trigger.index - 600), trigger.index + 600).match(name)?.[1];
    if (found) return found;
  }
  return undefined;
}

/**
 * HTML smuggling: the page carries a file inside itself, decodes it and hands it
 * to the browser as a download, so no file ever crosses the network for gateways to scan.
 * Either the hidden file starts like a program or archive, or it can't be read
 * (encrypted, or a disk image) and the download is given a program or disk-image name.
 */
function smugglingSignal(scripts: PageScripts, hiddenFile: string | undefined): Signal | null {
  const { code } = scripts;
  if (!BUILDS_FILE.test(code) || !HANDS_OVER.test(code) || !DECODES_BYTES.test(code)) return null;
  const evidence = hiddenFile ? recognisedFileEvidence(code, hiddenFile) : unreadableFileEvidence(scripts);
  if (!evidence) return null;
  return sig({
    id: "page.html_smuggling", category: "page", severity: "high",
    title: "Page builds a file and downloads it to you",
    detail: "Scripts decode a file hidden inside the page and save it to your device, so email and web filters never see a download. This is called HTML smuggling and is a common way to deliver malware.",
    evidence
  });
}

function recognisedFileEvidence(code: string, hiddenFile: string): string[] {
  const name = nameNearDownload(code, RISKY_FILE_NAME) ?? code.match(RISKY_FILE_NAME)?.[1];
  return [...(name ? [`file name: ${clip(name, 100)}`] : []), `the hidden file starts like ${hiddenFile}`];
}

function unreadableFileEvidence({ code, data }: PageScripts): string[] | null {
  if (!EMBEDDED_PAYLOAD.test(code) && !DATA_BLOCK_PAYLOAD.test(data)) return null;
  const name = nameNearDownload(code, PROGRAM_FILE_NAME);
  return name ? [`file name: ${clip(name, 100)}`] : null;
}

/** Base64 openings of files that run as soon as they are opened. */
const PROGRAM_SIGNATURES: Array<[RegExp, string]> = [
  [/^TV[o-r]/, "a Windows program"],
  [/^TVNDRg/, "a Windows cabinet archive"],
  [/^TAAAAAEUAg/, "a Windows shortcut"]
];

/**
 * Base64 openings of containers. Office documents (docx, xlsx), e-books and plain
 * archives share them, so on their own they say nothing about the file.
 */
const CONTAINER_SIGNATURES: Array<[RegExp, string]> = [
  [/^0M8R4KGxGuE/, "an installer or old Office file"],
  [/^UEsDB/, "a zip archive"],
  [/^UmFyIR/, "a RAR archive"],
  [/^N3q8ryc/, "a 7z archive"]
];

const sniffBase64 = (head: string) => [...PROGRAM_SIGNATURES, ...CONTAINER_SIGNATURES].find(([re]) => re.test(head))?.[1];
const PROGRAM_KINDS = new Set(PROGRAM_SIGNATURES.map(([, kind]) => kind));

/** Base64 runs and byte arrays long enough to hold a file. Each starts only where a run starts, so the scan stays linear. */
const BASE64_RUN = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{256,}/g;
const BYTE_ARRAY = /\[((?:\s*\d{1,3}\s*,){256})/g;

/** What a file hidden anywhere in the page starts like, when it starts like a program. */
function hiddenProgramIn(html: string): string | undefined {
  const heads = [
    ...[...html.matchAll(BASE64_RUN)].slice(0, 200).map(run => run[0].slice(0, 16)),
    ...[...html.matchAll(BYTE_ARRAY)].slice(0, 50).map(array => Buffer.from(array[1].split(",").slice(0, 12).map(Number)).toString("base64"))
  ];
  return heads.map(sniffBase64).find(kind => kind !== undefined && PROGRAM_KINDS.has(kind));
}

function notificationLureSignal(scripts: string, pageText: string): Signal | null {
  if (!/Notification\.requestPermission/.test(scripts) || !/(click|press|tap)\s+["“]?allow/i.test(pageText)) return null;
  return sig({
    id: "page.notification_lure", category: "page", severity: "high",
    title: "Tricks you into allowing notifications",
    detail: "The page asks for notification permission with a fake 'click Allow to continue' prompt. Once allowed, the site can push scam pop-ups to your desktop."
  });
}

/** Inline page code: runnable scripts and event handlers, then the contents of non-script blocks. */
interface PageScripts {
  code: string;
  /** Text or template blocks (`<script type="text/plain">`), where a payload can wait for the code to read it. */
  data: string;
  /** JSON blocks. Sites keep images and state here, so they're never taken for a payload. */
  json: string;
}

/** Code and data blocks together, as the other script checks have always read them. */
const allScripts = (scripts: PageScripts) => `${scripts.code}\n${scripts.data}\n${scripts.json}`;

function scriptSignals(scripts: PageScripts, pageText: string, hiddenFile: string | undefined): Signal[] {
  const all = allScripts(scripts);
  if (!all.trim()) return [];
  return [
    clickfixSignal(all, pageText),
    exfiltrationSignal(all),
    obfuscationSignal(all),
    antiAnalysisSignal(all),
    notificationLureSignal(all, pageText),
    smugglingSignal(scripts, hiddenFile)
  ].filter((x): x is Signal => x !== null);
}

/* ------------------------------------------------------------------ */
/* Document extraction                                                 */
/* ------------------------------------------------------------------ */

interface PageDoc {
  title: string | null;
  scripts: PageScripts;
  metaRefresh: string | undefined;
  hiddenFrameSrcs: string[];
  links: string[];
  /** `<a download>` links whose file is embedded in the page itself (data: URIs). */
  embeddedDownloads: EmbeddedDownload[];
  /** What a file hidden in the page's source starts like, when that is a program or archive. */
  hiddenProgram: string | undefined;
  /** href of every `<link rel="icon">`-style tag (browser tab and home-screen icons). */
  iconHrefs: string[];
  forms: FormSummary[];
  formTargets: FormTarget[];
  hasPasswordInput: boolean;
  cardInput: boolean;
  text: string;
}

interface EmbeddedDownload {
  name: string;
  type: string;
  /** What the first bytes show the file to be, when they show a program or archive. */
  sniffed: string | undefined;
}

/** Script types browsers run (the HTML spec's JavaScript MIME types, plus modules). */
const RUNS_AS_SCRIPT = /^(?:|module|(?:text|application)\/(?:x-)?(?:javascript|ecmascript)|text\/javascript1\.[0-5]|text\/(?:jscript|livescript))$/i;

/** Code in inline event handlers (onclick, onerror, onload…). */
function eventHandlers(root: HTMLElement): string {
  return root.querySelectorAll("*")
    .filter(el => /(?:^|\s)on[a-z]+\s*=/i.test(el.rawAttrs))
    .flatMap(el => Object.entries(el.attributes).filter(([k]) => /^on[a-z]+$/i.test(k)).map(([, v]) => v))
    .join(";\n")
    .slice(0, MAX_SCRIPT);
}

function blockKind(type: string): keyof PageScripts {
  if (RUNS_AS_SCRIPT.test(type)) return "code";
  return /json/i.test(type) ? "json" : "data";
}

function inlineScripts(root: HTMLElement): PageScripts {
  const blocks = { code: "", data: "", json: "" };
  let size = 0;
  for (const s of root.querySelectorAll("script")) {
    if (size >= MAX_SCRIPT) break;
    if (s.getAttribute("src")) continue;
    const text = s.rawText.slice(0, MAX_SCRIPT - size);
    blocks[blockKind((s.getAttribute("type") ?? "").trim())] += `\n${text}`;
    size += text.length;
  }
  return { ...blocks, code: `${blocks.code}\n${eventHandlers(root)}` };
}

function metaRefreshOf(root: HTMLElement): string | undefined {
  return root.querySelectorAll("meta")
    .find(m => (m.getAttribute("http-equiv") ?? "").toLowerCase() === "refresh")
    ?.getAttribute("content");
}

const isCardField = (el: HTMLElement) =>
  el.tagName === "INPUT" && CARD_INPUT.test(["name", "id", "autocomplete", "placeholder"].map(a => el.getAttribute(a) ?? "").join(" "));

function hasCardInput(root: HTMLElement): boolean {
  return root.querySelectorAll("input").some(isCardField);
}

/** Fields and buttons placed outside a form but tied to it with `form="<id>"`. */
function fieldsByFormId(root: HTMLElement): Map<string, HTMLElement[]> {
  const byId = new Map<string, HTMLElement[]>();
  for (const el of root.querySelectorAll("input[form], button[form], select[form], textarea[form]").slice(0, 500)) {
    const id = el.getAttribute("form") ?? "";
    byId.set(id, [...(byId.get(id) ?? []), el]);
  }
  return byId;
}

function formTarget(form: HTMLElement, outside: HTMLElement[], pageUrl: URL): FormTarget {
  const fields = [...form.querySelectorAll("input, button, select, textarea"), ...outside];
  const action = formAction(form, pageUrl);
  const overrides = fields
    .filter(el => el.hasAttribute("formaction"))
    .map(el => resolve((el.getAttribute("formaction") ?? "").trim(), pageUrl))
    .filter((u): u is URL => u !== null);
  return {
    actions: [...(action ? [action] : []), ...overrides].map(u => u.href).slice(0, 10),
    password: fields.some(el => el.tagName === "INPUT" && inputType(el) === "password"),
    card: fields.some(isCardField)
  };
}

function formTargetsOf(root: HTMLElement, pageUrl: URL): FormTarget[] {
  const byId = fieldsByFormId(root);
  return root.querySelectorAll("form").slice(0, 25).map(form => formTarget(form, byId.get(form.getAttribute("id") ?? "") ?? [], pageUrl));
}

function sniffDataUri(href: string): string | undefined {
  const comma = href.indexOf(",");
  if (comma === -1 || !/;base64$/i.test(href.slice(0, comma))) return undefined;
  return sniffBase64(href.slice(comma + 1, comma + 17).trim());
}

function embeddedDownloadsOf(root: HTMLElement): EmbeddedDownload[] {
  return root.querySelectorAll("a[download]")
    .map(a => ({ name: (a.getAttribute("download") ?? "").trim(), href: (a.getAttribute("href") ?? "").trim() }))
    .filter(a => /^data:/i.test(a.href))
    .slice(0, 10)
    .map(a => ({ name: a.name, type: a.href.slice(5).split(/[;,]/)[0].toLowerCase(), sniffed: sniffDataUri(a.href) }));
}

function iconHrefsOf(root: HTMLElement): string[] {
  return root.querySelectorAll("link[rel][href]")
    .filter(l => (l.getAttribute("rel") ?? "").toLowerCase().split(/\s+/).some(r => r === "icon" || /-icon(-precomposed)?$/.test(r)))
    .map(l => l.getAttribute("href") ?? "")
    .slice(0, 10);
}

function visibleText(root: HTMLElement): string {
  for (const el of root.querySelectorAll("script, style, noscript, template, svg")) el.remove();
  return (root.querySelector("body") ?? root).structuredText
    .replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim().slice(0, MAX_TEXT);
}

function extractDocument(html: string, pageUrl: URL): PageDoc {
  const root = parse(html, { comment: false, blockTextElements: { script: true, noscript: true, style: true, pre: true } });
  const forms = summarizeForms(root, pageUrl);
  const doc = {
    title: clip(root.querySelector("title")?.text ?? "", 200) || null,
    scripts: inlineScripts(root),
    metaRefresh: metaRefreshOf(root),
    hiddenFrameSrcs: root.querySelectorAll("iframe").filter(isHidden).map(f => f.getAttribute("src") ?? ""),
    links: root.querySelectorAll("a[href]").map(a => a.getAttribute("href") ?? "").slice(0, 2000),
    embeddedDownloads: embeddedDownloadsOf(root),
    hiddenProgram: hiddenProgramIn(html),
    iconHrefs: iconHrefsOf(root),
    forms,
    formTargets: formTargetsOf(root, pageUrl),
    hasPasswordInput: root.querySelectorAll('input[type="password" i]').length > 0 || forms.some(f => f.hasPassword),
    cardInput: hasCardInput(root)
  };
  return { ...doc, text: visibleText(root) };
}

/* ------------------------------------------------------------------ */
/* Page checks                                                         */
/* ------------------------------------------------------------------ */

interface PageContext {
  doc: PageDoc;
  pageUrl: URL;
  pageDomain: string | null;
  host: string;
  untrustedHost: boolean;
  claimedBrands: Brand[];
  titleBrands: Brand[];
}

type PageCheck = (ctx: PageContext) => Signal | Signal[] | null;

const SIGN_IN_TITLE = /(sign[\s-]?in|log[\s-]?in|logon|verify|account|password|secure|wallet)/i;

const brandCheck: PageCheck = ({ doc, pageDomain, host, claimedBrands, titleBrands }) => {
  const where = pageDomain ?? host;
  if (doc.hasPasswordInput && claimedBrands.length) {
    const brand = titleBrands[0] ?? claimedBrands[0];
    return sig({
      id: "brand.impersonation", category: "brand", severity: "critical",
      title: `Fake ${brand.name} sign-in page`,
      detail: `The page asks for a password while presenting itself as ${brand.name}, but it's hosted on ${where}, which ${brand.name} doesn't own.`,
      evidence: [doc.title ? `title: ${doc.title}` : "", `host: ${host}`].filter(Boolean)
    });
  }
  if (!titleBrands.length || !SIGN_IN_TITLE.test(doc.title ?? "")) return null;
  return sig({
    id: "brand.title_mismatch", category: "brand", severity: "high",
    title: `Uses ${titleBrands[0].name}'s name for a sign-in page on another domain`,
    detail: `The page title presents a ${titleBrands[0].name} sign-in or account page, but the site is ${where}.`,
    evidence: [`title: ${doc.title}`]
  });
};

const PASSWORD_FIELD_COPY = {
  untrusted: {
    severity: "high",
    title: "Password form on a throwaway host",
    detail: "A password form on a free-hosting site or raw IP is a strong phishing indicator. Real services host their logins on their own domains."
  },
  normal: {
    severity: "info",
    title: "Page has a password field",
    detail: "The page collects a password. That's normal for real login pages, so check the domain carefully."
  }
} as const;

const passwordChecks: PageCheck = ({ doc, pageUrl, untrustedHost }) => {
  if (!doc.hasPasswordInput) return null;
  const out = [sig({ id: "page.password_field", category: "page", ...PASSWORD_FIELD_COPY[untrustedHost ? "untrusted" : "normal"] })];
  const elsewhere = doc.forms.find(f => f.hasPassword && f.crossOrigin);
  if (elsewhere) {
    out.push(sig({
      id: "page.password_posts_elsewhere", category: "page", severity: "high",
      title: "Password form sends data to a different site",
      detail: "The login form submits to a different domain than the page you're on, so whatever you type goes to that other site.",
      evidence: [elsewhere.action ?? ""]
    }));
  }
  if (pageUrl.protocol === "http:" || doc.forms.some(f => f.hasPassword && f.insecure)) {
    out.push(sig({
      id: "page.password_insecure", category: "page", severity: "high",
      title: "Password sent without encryption",
      detail: "The password would travel over plain HTTP, readable by anyone on the network. No legitimate login does this today."
    }));
  }
  return out;
};

const formDropCheck: PageCheck = ({ doc }) => formExfiltrationSignal(doc.formTargets);

const isMailto = (action: string) => action.toLowerCase().startsWith("mailto:");

const mailtoPasswordCheck: PageCheck = ({ doc }) => {
  const action = doc.formTargets.find(f => f.password && f.actions.some(isMailto))?.actions.find(isMailto);
  if (!action) return null;
  return sig({
    id: "page.password_form_mailto", category: "page", severity: "high",
    title: "Password form emails what you type",
    detail: "The login form has no server behind it: submitting it opens an email to a fixed address with your password inside. Real sign-in pages never work this way.",
    evidence: [clip(action, 80)]
  });
};

const cardCheck: PageCheck = ({ doc, pageDomain, untrustedHost, claimedBrands }) => {
  if (!doc.cardInput || isKnownBrandDomain(pageDomain)) return null;
  return sig({
    id: "page.card_fields", category: "page", severity: untrustedHost || claimedBrands.length ? "high" : "low",
    title: "Asks for payment card details",
    detail: "The page has card number or CVV fields. Only enter these on a merchant you reached yourself."
  });
};

/** Resolves a target and returns it only if it lands on a different registrable domain. */
function offsiteTarget(raw: string | undefined, ctx: PageContext): URL | null {
  const target = resolve(raw, ctx.pageUrl);
  return target && registrableDomainOf(target.hostname) !== ctx.pageDomain ? target : null;
}

const metaRefreshCheck: PageCheck = ctx => {
  const raw = ctx.doc.metaRefresh?.split(/url\s*=\s*/i)[1]?.replace(/^['"]|['"]$/g, "");
  const target = offsiteTarget(raw, ctx);
  if (!target) return null;
  return sig({
    id: "redirect.meta_refresh", category: "redirect", severity: "medium",
    title: "Automatically forwards you to another site",
    detail: "A meta refresh sends visitors to a different domain. This is a common hop in phishing and malvertising chains.",
    evidence: [target.href]
  });
};

const JS_REDIRECT = /(?:window\.|document\.|top\.)?location(?:\.href)?\s*(?:=|\.replace\(|\.assign\()\s*["'`](https?:\/\/[^"'`\s]{4,300})/i;

const scriptRedirectCheck: PageCheck = ctx => {
  const target = offsiteTarget(allScripts(ctx.doc.scripts).match(JS_REDIRECT)?.[1], ctx);
  if (!target) return null;
  return sig({
    id: "redirect.script_redirect", category: "redirect", severity: "low",
    title: "Script redirects to another site",
    detail: "Page JavaScript navigates visitors to a different domain. ThreatLens does not run scripts, so the next hop was not visited.",
    evidence: [target.href]
  });
};

const hiddenFrameCheck: PageCheck = ctx => {
  const frames = ctx.doc.hiddenFrameSrcs.filter(src => {
    const u = offsiteTarget(src, ctx);
    return u && /^https?:$/.test(u.protocol);
  });
  if (!frames.length) return null;
  return sig({
    id: "page.hidden_iframe", category: "page", severity: "medium",
    title: "Hidden frame loading another site",
    detail: "An invisible iframe loads content from a third-party domain, a technique used for drive-by downloads and ad fraud.",
    evidence: frames.slice(0, 3)
  });
};

const executableLinkCheck: PageCheck = ({ doc }) => {
  const exeLinks = doc.links.filter(l => EXECUTABLE_EXT.test(l)).slice(0, 3);
  if (!exeLinks.length) return null;
  return sig({
    id: "page.executable_download", category: "page", severity: "medium",
    title: "Links to executable or installer files",
    detail: "The page offers files that run code on your device (.exe, .msi, .apk, scripts...). Fake updates and 'required players' spread malware this way.",
    evidence: exeLinks.map(l => clip(l, 120))
  });
};

const RISKY_EMBEDDED_NAME = new RegExp(`\\.(?:${SMUGGLED_PROGRAM_EXTENSIONS.join("|")})$`, "i");
const RISKY_EMBEDDED_TYPE = /^application\/(?:x-msdownload|x-msdos-program|x-iso9660-image|vnd\.microsoft\.portable-executable)$/i;

/**
 * A data: URI download that is a program or disk image, going by its name, its type or its first bytes.
 * Archives and Office files (an "Export to Excel" button) only count with a program's name.
 */
function riskyEmbedded(d: EmbeddedDownload): boolean {
  return (d.sniffed !== undefined && PROGRAM_KINDS.has(d.sniffed)) || RISKY_EMBEDDED_NAME.test(d.name) || RISKY_EMBEDDED_TYPE.test(d.type);
}

const embeddedDownloadCheck: PageCheck = ({ doc }) => {
  const risky = doc.embeddedDownloads
    .filter(riskyEmbedded)
    .map(d => [d.name, d.type, d.sniffed && `starts like ${d.sniffed}`].filter(Boolean).join(", "));
  if (!risky.length) return null;
  return sig({
    id: "page.html_smuggling", category: "page", severity: "high",
    title: "Page carries a file inside its own code",
    detail: "A download link holds an entire program or archive inside the page (a data: link), so email and web filters never see a file being downloaded. This is a form of HTML smuggling used to deliver malware.",
    evidence: risky.slice(0, 3).map(name => `file: ${clip(name, 100)}`)
  });
};

/**
 * Brand domains that also serve other people's files (S3, Azure storage, Google's
 * favicon service…). An icon from these says nothing about the brand.
 */
const CUSTOMER_CONTENT_DOMAINS = [
  "amazonaws.com", "windows.net", "googleusercontent.com", "githubusercontent.com", "github.io", "dropboxusercontent.com",
  "mzstatic.com", "licdn.com", "sharepoint.com"
];

/** Paths on brand hosts that serve people's own files or avatars (drive.google.com/uc, dropbox.com/s/, github.com/<user>.png). */
const CUSTOMER_CONTENT_PATHS: Array<{ host: RegExp; path: RegExp }> = [
  { host: /^(drive|docs)\.google\.com$/, path: /./ },
  { host: /^(www\.)?dropbox\.com$/, path: /^\/(s|scl)\// },
  { host: /^(www\.)?github\.com$/, path: /^\/[^/]+\.png$/i },
  { host: /^onedrive\.live\.com$/, path: /./ },
  { host: /^scontent[\w.-]*\.fbcdn\.net$/, path: /./ }
];

/** Matches the domain itself and anything under it (private suffixes make `bucket.s3.amazonaws.com` its own domain). */
const isCustomerContent = (domain: string) => CUSTOMER_CONTENT_DOMAINS.some(d => domain === d || domain.endsWith(`.${d}`));
const FAVICON_SERVICE = /^\/s2\/favicons|^\/faviconV2/i;

/** A page on a brand's shared hosting (storage buckets, SharePoint) is not the brand's own page. */
const pageBelongsTo = (brand: Brand, pageDomain: string | null) =>
  isBrandDomain(brand, pageDomain) && !isCustomerContent(pageDomain ?? "");

/** The brand whose own server an icon is hotlinked from, when the page isn't on that brand's domain. */
function iconBrand(href: string, ctx: PageContext): { brand: Brand; icon: URL } | null {
  const icon = resolve(href, ctx.pageUrl);
  if (!icon || !/^https?:$/.test(icon.protocol) || FAVICON_SERVICE.test(icon.pathname)) return null;
  const iconDomain = registrableDomainOf(icon.hostname);
  if (!iconDomain || isCustomerContent(iconDomain)) return null;
  if (CUSTOMER_CONTENT_PATHS.some(c => c.host.test(icon.hostname) && c.path.test(icon.pathname))) return null;
  const brand = isKnownBrandDomain(iconDomain);
  return brand && !pageBelongsTo(brand, ctx.pageDomain) ? { brand, icon } : null;
}

const borrowedIconCheck: PageCheck = ctx => {
  const found = ctx.doc.iconHrefs.map(href => iconBrand(href, ctx)).find(x => x !== null);
  if (!found) return null;
  // Plenty of real sites reuse a big brand's icon; it matters when the page also asks for secrets or claims to be that brand.
  const posing = ctx.doc.hasPasswordInput || ctx.doc.cardInput || ctx.claimedBrands.includes(found.brand);
  return sig({
    id: "brand.borrowed_icon", category: "brand", severity: posing ? "medium" : "low",
    title: `Uses ${found.brand.name}'s icon, loaded from ${found.brand.name}`,
    detail: `The page's browser-tab icon is loaded straight from ${found.brand.name}'s servers, but the site is ${ctx.pageDomain ?? ctx.host}. Phishing kits hotlink a brand's real icon so the tab looks genuine.`,
    evidence: [clip(found.icon.href, 120)]
  });
};

/** Message rules applied to page text: only the cues that are meaningful on a web page. */
const PAGE_TEXT_RULES = new Set(["page.text_clickfix", "page.text_scareware", "page.text_otp_sharing", "page.coercive_request"]);

const textCheck: PageCheck = ({ doc }) => analyzeText(doc.text.slice(0, 8000), "page").filter(s => PAGE_TEXT_RULES.has(s.id));

const scriptCheck: PageCheck = ({ doc }) => scriptSignals(doc.scripts, doc.text, doc.hiddenProgram);

const PAGE_CHECKS: PageCheck[] = [
  brandCheck, borrowedIconCheck, passwordChecks, formDropCheck, mailtoPasswordCheck, cardCheck,
  metaRefreshCheck, scriptRedirectCheck, hiddenFrameCheck, executableLinkCheck, embeddedDownloadCheck,
  scriptCheck, textCheck
];

function isBotChallengePage(html: string): boolean {
  return BOT_CHALLENGE.test(html.slice(0, 5000)) || (html.length < 60_000 && BOT_CHALLENGE_MARKERS.test(html));
}

/**
 * Static analysis of an HTML document. Scripts are read as text and never executed.
 */
export function analyzePage(html: string, pageUrl: URL): PageAnalysis {
  const doc = extractDocument(html, pageUrl);
  const pageDomain = registrableDomainOf(pageUrl.hostname);
  const host = pageUrl.hostname.toLowerCase();
  const notOwned = (brands: Brand[]) => brands.filter(b => !isBrandDomain(b, pageDomain));
  const ctx: PageContext = {
    doc,
    pageUrl,
    pageDomain,
    host,
    untrustedHost: Boolean(isFreeHostingHost(host)) || /^\d+\.\d+\.\d+\.\d+$|^\[/.test(host),
    claimedBrands: notOwned(brandsInText(`${doc.title ?? ""}\n${doc.text.slice(0, 3000)}`)),
    titleBrands: notOwned(brandsInText(doc.title ?? ""))
  };
  return {
    title: doc.title,
    forms: doc.forms,
    hasPasswordInput: doc.hasPasswordInput,
    isBotChallenge: isBotChallengePage(html),
    signals: PAGE_CHECKS.flatMap(check => check(ctx) ?? []),
    text: doc.text
  };
}
