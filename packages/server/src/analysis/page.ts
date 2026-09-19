import { parse, type HTMLElement } from "node-html-parser";
import {
  analyzeText,
  brandsInText,
  isBrandDomain,
  isFreeHostingHost,
  isKnownBrandDomain,
  registrableDomainOf,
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

const EXECUTABLE_EXT = /\.(exe|msi|scr|bat|cmd|ps1|vbs|vbe|js|jse|hta|wsf|lnk|iso|img|vhd|apk|dmg|pkg|jar|appx|msix)(\?|#|$)/i;

/** Known places phishing kits post stolen data to. */
const EXFIL_ENDPOINTS: Array<{ pattern: RegExp; name: string; severity: Signal["severity"] }> = [
  { pattern: /api\.telegram\.org\/bot/i, name: "a Telegram bot", severity: "critical" },
  { pattern: /discord(?:app)?\.com\/api\/webhooks\//i, name: "a Discord webhook", severity: "critical" },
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

function summarizeForms(root: HTMLElement, pageUrl: URL): FormSummary[] {
  const pageDomain = registrableDomainOf(pageUrl.hostname) ?? pageUrl.hostname;
  return root.querySelectorAll("form").slice(0, 25).map(form => {
    const rawAction = form.getAttribute("action");
    const action = rawAction && rawAction.trim() ? resolve(rawAction.trim(), pageUrl) : pageUrl;
    const inputs = form.querySelectorAll("input, select, textarea");
    const inputTypes = [...new Set(inputs.map(i => (i.tagName === "INPUT" ? (i.getAttribute("type") ?? "text").toLowerCase() : i.tagName.toLowerCase())))];
    const actionDomain = action ? registrableDomainOf(action.hostname) ?? action.hostname : null;
    const isHttpAction = action?.protocol === "http:";
    return {
      action: action ? (action.protocol === "javascript:" ? "javascript:" : action.href) : null,
      method: (form.getAttribute("method") ?? "get").toLowerCase(),
      hasPassword: inputTypes.includes("password"),
      inputTypes,
      crossOrigin: Boolean(action && /^https?:$/.test(action.protocol) && actionDomain !== pageDomain),
      insecure: Boolean(isHttpAction)
    };
  });
}

const CARD_INPUT = /(card.?num|cc.?num|cardnumber|ccnumber|\bcvv\b|\bcvc\b|cc-number|cc-csc|expiry|exp.?date)/i;

function scriptSignals(scripts: string, pageText: string): Signal[] {
  const out: Signal[] = [];
  if (!scripts) return out;

  // ClickFix: page silently puts a command on the clipboard and asks the visitor to paste it.
  const writesClipboard = /navigator\.clipboard\.writeText|execCommand\(\s*["']copy["']/.test(scripts);
  const shellPayload = /(powershell|pwsh|mshta|cmd(\.exe)?\s+\/c|iex\s*\(|invoke-(expression|webrequest)|bitsadmin|certutil\s+-urlcache|curl\s+[^|]{0,200}\|\s*(ba|z)?sh|osascript)/i;
  if (writesClipboard && (shellPayload.test(scripts) || /win(dows)?\s*\+\s*r|run dialog|terminal/i.test(pageText))) {
    const m = scripts.match(shellPayload);
    out.push(sig({
      id: "page.clipboard_command", category: "page", severity: "critical",
      title: "Page copies a system command to your clipboard",
      detail: "The page writes a shell command to the clipboard and tells you to paste it into Run or a terminal (ClickFix). Running it installs malware.",
      evidence: m ? [clip(scripts.slice(Math.max(0, (m.index ?? 0) - 60), (m.index ?? 0) + 120))] : []
    }));
  }

  for (const ep of EXFIL_ENDPOINTS) {
    const m = scripts.match(ep.pattern);
    if (m) {
      out.push(sig({
        id: "page.exfiltration_endpoint", category: "page", severity: ep.severity,
        title: `Sends data to ${ep.name}`,
        detail: `Page scripts send data to ${ep.name}. Phishing kits commonly use these to deliver stolen credentials to the attacker.`,
        evidence: [clip(m[0], 80)]
      }));
      break;
    }
  }

  // Obfuscation heuristics.
  const evalCount = (scripts.match(/\beval\s*\(|new\s+Function\s*\(/g) ?? []).length;
  const decodeCount = (scripts.match(/\batob\s*\(|\bunescape\s*\(|String\.fromCharCode|decodeURIComponent\s*\(\s*escape/g) ?? []).length;
  const hexEscapes = (scripts.match(/\\x[0-9a-f]{2}/gi) ?? []).length;
  const longBlob = /["'`][A-Za-z0-9+/=]{3000,}["'`]/.test(scripts);
  const obfuscatorIo = /_0x[a-f0-9]{4,6}\s*\(/.test(scripts) && (scripts.match(/_0x[a-f0-9]{4,6}/g) ?? []).length > 50;
  const obfuscationScore = (evalCount > 0 ? 1 : 0) + (decodeCount > 2 ? 1 : 0) + (hexEscapes > 200 ? 1 : 0) + (longBlob ? 1 : 0) + (obfuscatorIo ? 1 : 0);
  if (obfuscationScore >= 2 || (evalCount > 0 && (longBlob || obfuscatorIo))) {
    out.push(sig({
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
    }));
  }

  // Anti-analysis: block devtools / right click / view-source shortcuts.
  const antiAnalysis = [
    /keyCode\s*={2,3}\s*123|key\s*={2,3}\s*["']F12["']/.test(scripts) && "blocks F12",
    /(ctrlKey|metaKey)[^;]{0,80}(keyCode\s*={2,3}\s*85|["']u["'])/i.test(scripts) && "blocks view-source",
    /contextmenu[^;]{0,80}preventDefault|oncontextmenu\s*=\s*["']?return false/i.test(scripts) && "disables right-click",
    /setInterval\([^)]{0,80}debugger/.test(scripts) && "debugger trap",
    /devtools-detect|isDevToolsOpen|window\.outerWidth\s*-\s*window\.innerWidth\s*>/.test(scripts) && "devtools detection"
  ].filter(Boolean) as string[];
  if (antiAnalysis.length >= 2 || antiAnalysis.includes("debugger trap") || antiAnalysis.includes("devtools detection")) {
    out.push(sig({
      id: "page.anti_analysis", category: "page", severity: "medium",
      title: "Tries to stop people inspecting it",
      detail: "The page blocks developer tools or right-click. Phishing pages do this to slow down investigators.",
      evidence: antiAnalysis
    }));
  }

  if (/Notification\.requestPermission/.test(scripts) && /(click|press|tap)\s+["“]?allow/i.test(pageText)) {
    out.push(sig({
      id: "page.notification_lure", category: "page", severity: "high",
      title: "Tricks you into allowing notifications",
      detail: "The page asks for notification permission with a fake 'click Allow to continue' prompt. Once allowed, the site can push scam pop-ups to your desktop.",
      evidence: []
    }));
  }

  return out;
}

/**
 * Static analysis of an HTML document. Scripts are read as text and never executed.
 */
export function analyzePage(html: string, pageUrl: URL): PageAnalysis {
  const isBotChallenge = BOT_CHALLENGE.test(html.slice(0, 5000)) || (html.length < 60_000 && BOT_CHALLENGE_MARKERS.test(html));
  const root = parse(html, {
    comment: false,
    blockTextElements: { script: true, noscript: true, style: true, pre: true }
  });

  const title = clip(root.querySelector("title")?.text ?? "", 200) || null;

  const scriptEls = root.querySelectorAll("script");
  let scripts = "";
  for (const s of scriptEls) {
    if (scripts.length > MAX_SCRIPT) break;
    if (!s.getAttribute("src")) scripts += `\n${s.rawText}`;
  }
  const inlineHandlers = root.querySelectorAll("[onclick],[onload],[oncontextmenu],[onkeydown],[onsubmit]")
    .map(el => Object.entries(el.attributes).filter(([k]) => k.startsWith("on")).map(([, v]) => v).join(";"))
    .join("\n");
  scripts += `\n${inlineHandlers}`;

  const metaRefresh = root.querySelector('meta[http-equiv="refresh" i]')?.getAttribute("content")
    ?? root.querySelectorAll("meta").find(m => (m.getAttribute("http-equiv") ?? "").toLowerCase() === "refresh")?.getAttribute("content");
  const iframes = root.querySelectorAll("iframe");
  const links = root.querySelectorAll("a[href]").map(a => a.getAttribute("href") ?? "").slice(0, 2000);
  const forms = summarizeForms(root, pageUrl);
  const passwordInputs = root.querySelectorAll('input[type="password" i]');
  const hasPasswordInput = passwordInputs.length > 0 || forms.some(f => f.hasPassword);
  const cardInput = root.querySelectorAll("input").some(i =>
    CARD_INPUT.test(`${i.getAttribute("name") ?? ""} ${i.getAttribute("id") ?? ""} ${i.getAttribute("autocomplete") ?? ""} ${i.getAttribute("placeholder") ?? ""}`)
  );

  for (const el of root.querySelectorAll("script, style, noscript, template, svg")) el.remove();
  const text = (root.querySelector("body") ?? root).structuredText.replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim().slice(0, MAX_TEXT);

  const signals: Signal[] = [];
  const pageDomain = registrableDomainOf(pageUrl.hostname);
  const host = pageUrl.hostname.toLowerCase();
  const untrustedHost = Boolean(isFreeHostingHost(host)) || /^\d+\.\d+\.\d+\.\d+$|^\[/.test(host);

  // --- Brand impersonation -------------------------------------------------
  const brandContext = `${title ?? ""}\n${text.slice(0, 3000)}`;
  const claimedBrands = brandsInText(brandContext).filter(b => !isBrandDomain(b, pageDomain));
  const titleBrands = brandsInText(title ?? "").filter(b => !isBrandDomain(b, pageDomain));
  const signInTitle = /(sign[\s-]?in|log[\s-]?in|logon|verify|account|password|secure|wallet)/i.test(title ?? "");

  if (hasPasswordInput && claimedBrands.length) {
    const brand = titleBrands[0] ?? claimedBrands[0];
    signals.push(sig({
      id: "brand.impersonation", category: "brand", severity: "critical",
      title: `Fake ${brand.name} sign-in page`,
      detail: `The page asks for a password while presenting itself as ${brand.name}, but it's hosted on ${pageDomain ?? host}, which ${brand.name} doesn't own.`,
      evidence: [title ? `title: ${title}` : "", `host: ${host}`].filter(Boolean)
    }));
  } else if (titleBrands.length && signInTitle) {
    signals.push(sig({
      id: "brand.title_mismatch", category: "brand", severity: "high",
      title: `Uses ${titleBrands[0].name}'s name for a sign-in page on another domain`,
      detail: `The page title presents a ${titleBrands[0].name} sign-in or account page, but the site is ${pageDomain ?? host}.`,
      evidence: [`title: ${title}`]
    }));
  }

  // --- Credential & payment collection -------------------------------------
  if (hasPasswordInput) {
    signals.push(sig({
      id: "page.password_field", category: "page", severity: untrustedHost ? "high" : "info",
      title: untrustedHost ? "Password form on a throwaway host" : "Page has a password field",
      detail: untrustedHost
        ? "A password form on a free-hosting site or raw IP is a strong phishing indicator. Real services host their logins on their own domains."
        : "The page collects a password. That's normal for real login pages, so check the domain carefully."
    }));
    const passwordForm = forms.find(f => f.hasPassword && f.crossOrigin);
    if (passwordForm) {
      signals.push(sig({
        id: "page.password_posts_elsewhere", category: "page", severity: "high",
        title: "Password form sends data to a different site",
        detail: "The login form submits to a different domain than the page you're on, so whatever you type goes to that other site.",
        evidence: [passwordForm.action ?? ""]
      }));
    }
    if (pageUrl.protocol === "http:" || forms.some(f => f.hasPassword && f.insecure)) {
      signals.push(sig({
        id: "page.password_insecure", category: "page", severity: "high",
        title: "Password sent without encryption",
        detail: "The password would travel over plain HTTP, readable by anyone on the network. No legitimate login does this today."
      }));
    }
  }

  if (cardInput && !isKnownBrandDomain(pageDomain)) {
    signals.push(sig({
      id: "page.card_fields", category: "page", severity: untrustedHost || claimedBrands.length ? "high" : "low",
      title: "Asks for payment card details",
      detail: "The page has card number or CVV fields. Only enter these on a merchant you reached yourself."
    }));
  }

  // --- Redirects & embedded content ----------------------------------------
  if (metaRefresh) {
    const target = resolve(metaRefresh.split(/url\s*=\s*/i)[1]?.replace(/^['"]|['"]$/g, ""), pageUrl);
    if (target && registrableDomainOf(target.hostname) !== pageDomain) {
      signals.push(sig({
        id: "redirect.meta_refresh", category: "redirect", severity: "medium",
        title: "Automatically forwards you to another site",
        detail: "A meta refresh sends visitors to a different domain. This is a common hop in phishing and malvertising chains.",
        evidence: [target.href]
      }));
    }
  }

  const jsRedirect = scripts.match(/(?:window\.|document\.|top\.)?location(?:\.href)?\s*(?:=|\.replace\(|\.assign\()\s*["'`](https?:\/\/[^"'`\s]{4,300})/i);
  if (jsRedirect) {
    const target = resolve(jsRedirect[1], pageUrl);
    if (target && registrableDomainOf(target.hostname) !== pageDomain) {
      signals.push(sig({
        id: "redirect.script_redirect", category: "redirect", severity: "low",
        title: "Script redirects to another site",
        detail: "Page JavaScript navigates visitors to a different domain. ThreatLens does not run scripts, so the next hop was not visited.",
        evidence: [target.href]
      }));
    }
  }

  const hiddenFrames = iframes.filter(isHidden).map(f => f.getAttribute("src") ?? "").filter(src => {
    const u = resolve(src, pageUrl);
    return u && /^https?:$/.test(u.protocol) && registrableDomainOf(u.hostname) !== pageDomain;
  });
  if (hiddenFrames.length) {
    signals.push(sig({
      id: "page.hidden_iframe", category: "page", severity: "medium",
      title: "Hidden frame loading another site",
      detail: "An invisible iframe loads content from a third-party domain, a technique used for drive-by downloads and ad fraud.",
      evidence: hiddenFrames.slice(0, 3)
    }));
  }

  const exeLinks = links.filter(l => EXECUTABLE_EXT.test(l)).slice(0, 3);
  if (exeLinks.length) {
    signals.push(sig({
      id: "page.executable_download", category: "page", severity: "medium",
      title: "Links to executable or installer files",
      detail: "The page offers files that run code on your device (.exe, .msi, .apk, scripts...). Fake updates and 'required players' spread malware this way.",
      evidence: exeLinks.map(l => clip(l, 120))
    }));
  }

  // --- Scripts & text --------------------------------------------------------
  signals.push(...scriptSignals(scripts, text));

  // Message rules on page text: only the cues that are meaningful on a web page.
  const keep = new Set(["page.text_clickfix", "page.text_scareware", "page.text_otp_sharing", "page.coercive_request"]);
  signals.push(...analyzeText(text.slice(0, 8000), "page").filter(s => keep.has(s.id)));

  return { title, forms, hasPasswordInput, isBotChallenge, signals, text };
}
