/**
 * Pure renderers for the report page. Every value here is attacker-influenced
 * (page titles, URLs, evidence, AI text) and is rendered as text only.
 */
import type { FormSummary, ProfileObservation, Report, Reputation, Signal } from "@threatlens/core";
import { sortSignals, VERDICT_LABEL } from "@threatlens/core";
import { indicator, marker, mono, muted, section } from "../components.js";
import { externalLink, h, type Child } from "../dom.js";
import {
  CATEGORY_LABEL,
  defangText,
  formatBytes,
  formatDateTime,
  formatDuration,
  formatNumber,
  PROFILE_LABEL,
  SEVERITY_LABEL,
  SEVERITY_TONE,
  STAGE_LABEL,
  STAGE_ORDER,
  STATE_LABEL,
  STATE_TONE,
  VERDICT_TONE,
  type Tone
} from "../format.js";
import { icon, type IconName } from "../icons.js";

/* ------------------------------------------------------------------ */
/* Verdict                                                            */
/* ------------------------------------------------------------------ */

const VERDICT_ICON: Record<NonNullable<Report["verdict"]>, IconName> = {
  dangerous: "alert-triangle",
  suspicious: "alert-triangle",
  low_risk: "check-circle",
  inconclusive: "help-circle"
};

/** What was analysed: the submitted link, a link taken from the message, or the message alone. */
export function reportTarget(report: Report): HTMLElement {
  const { url } = report.input;
  if (url) return h("div", { class: "target" }, indicator(url));
  if (report.url) {
    return h("div", { class: "target" }, h("p", { class: "target-note" }, "Link taken from the message:"), indicator(report.url.normalized));
  }
  return h("div", { class: "target" }, h("p", { class: "target-note" }, "Message only. There was no link to open."));
}

export function verdictBlock(report: Report): HTMLElement {
  if (report.status === "failed") {
    return h(
      "section",
      { class: "verdict tone-danger", "aria-labelledby": "verdict-title" },
      h("div", { class: "verdict-head" }, icon("x-circle", 26, "verdict-icon"), h("h1", { id: "verdict-title", class: "verdict-title" }, "Check failed")),
      h("p", { class: "verdict-summary" }, report.error ?? "The check stopped before it could reach a verdict. Re-run it, and if it keeps failing, look at the server log."),
      reportTarget(report)
    );
  }
  const verdict = report.verdict ?? "inconclusive";
  return h(
    "section",
    { class: `verdict tone-${VERDICT_TONE[verdict]}`, "aria-labelledby": "verdict-title" },
    h(
      "div",
      { class: "verdict-head" },
      icon(VERDICT_ICON[verdict], 26, "verdict-icon"),
      h("h1", { id: "verdict-title", class: "verdict-title" }, VERDICT_LABEL[verdict]),
      report.score !== null ? h("p", { class: "verdict-score num" }, h("strong", null, String(report.score)), " / 100 risk") : null
    ),
    report.summary ? h("p", { class: "verdict-summary" }, report.summary) : null,
    reportTarget(report)
  );
}

export function metaLine(report: Report): HTMLElement {
  const parts: Child[] = [h("time", { class: "num", datetime: report.createdAt }, `Checked ${formatDateTime(report.createdAt)}`)];
  if (report.durationMs !== null) parts.push(" · ", h("span", { class: "num" }, `took ${formatDuration(report.durationMs)}`));
  parts.push(` · from ${report.source === "web" ? "this console" : report.source} · ID `, mono(report.id, "meta-id"));
  return h("p", { class: "meta-line" }, ...parts);
}

export function recommendationsSection(report: Report): HTMLElement | null {
  if (report.recommendations.length === 0) return null;
  return section("What to do", { id: "todo" }, h("ul", { class: "todo" }, report.recommendations.map(r => h("li", null, r))));
}

/* ------------------------------------------------------------------ */
/* Why: signals                                                       */
/* ------------------------------------------------------------------ */

export function signalsSection(report: Report): HTMLElement {
  if (report.signals.length === 0) {
    return section(
      "Why",
      { id: "why" },
      muted("Nothing suspicious turned up in the checks that ran. Technical details below show which checks could not run.")
    );
  }
  return section("Why", { id: "why" }, h("ul", { class: "signals" }, sortSignals(report.signals).map(signalItem)));
}

function signalItem(s: Signal): HTMLLIElement {
  return h(
    "li",
    { class: "signal" },
    h(
      "div",
      { class: "signal-head" },
      marker(SEVERITY_TONE[s.severity], SEVERITY_LABEL[s.severity]),
      h("h3", { class: "signal-title", title: `Rule ${s.id} (${CATEGORY_LABEL[s.category] ?? s.category})` }, s.title)
    ),
    s.detail ? h("p", { class: "signal-detail" }, s.detail) : null,
    s.evidence.length ? h("div", { class: "evidence", "aria-label": "Evidence" }, s.evidence.map(e => mono(defangText(e), "evidence-item"))) : null
  );
}

/* ------------------------------------------------------------------ */
/* AI summary                                                         */
/* ------------------------------------------------------------------ */

export function aiSection(report: Report): HTMLElement | null {
  const ai = report.ai;
  if (!ai || ai.status !== "ok" || !ai.text) return null;
  return section(
    "AI summary, advisory",
    { id: "ai" },
    h("div", { class: "ai-text" }, ai.text.split(/\n{2,}/).map(p => h("p", null, defangText(p.trim())))),
    h("p", { class: "hint" }, `Written by ${ai.model} from the evidence above. It can be wrong; the findings under "Why" are what the verdict is based on.`)
  );
}

/* ------------------------------------------------------------------ */
/* Technical details                                                  */
/* ------------------------------------------------------------------ */

function details(title: string, status: string, open: boolean, ...body: Child[]): HTMLDetailsElement {
  return h(
    "details",
    { class: "tech", open },
    h("summary", null, h("span", { class: "tech-title" }, title), h("span", { class: "tech-status" }, status), icon("chevron-down", 16, "tech-chevron")),
    h("div", { class: "tech-body" }, ...body)
  );
}

export function technicalSection(report: Report): HTMLElement {
  const cloaking = report.signals.some(s => s.category === "cloaking");
  return section(
    "Technical details",
    { id: "technical" },
    h(
      "div",
      { class: "tech-list" },
      details("Page observations", profilesStatus(report), cloaking, ...profilesBody(report)),
      details("VirusTotal", reputationStatus(report.reputation, report), false, ...reputationBody(report)),
      details("Extracted indicators", indicatorsStatus(report), false, ...indicatorsBody(report)),
      details("Coverage", coverageStatus(report), false, coverageBody(report))
    )
  );
}

/* Page observations */

function profilesStatus(report: Report): string {
  const n = report.profiles.length;
  if (n === 0) return "Not fetched";
  const failed = report.profiles.filter(p => !p.ok).length;
  if (failed === n) return "Couldn't fetch";
  return failed ? `${n - failed} of ${n} fetched` : `${n} browsers`;
}

function profilesBody(report: Report): Child[] {
  if (report.profiles.length === 0) {
    return [muted(report.coverage.fetch?.note ?? (report.input.url || report.url ? "The page was not fetched." : "No link to fetch."))];
  }
  const profiles = report.profiles;
  const failed = profiles.filter(p => !p.ok);
  const allFailed = failed.length === profiles.length;
  const errors = [...new Set(failed.map(p => p.error ?? "No error detail was recorded."))];
  if (allFailed && errors.length === 1) {
    return [
      h("p", { class: "callout tone-danger" }, `The page couldn't be fetched: ${errors[0]}`),
      muted(`Tried as ${profiles.map(p => (PROFILE_LABEL[p.profile] ?? p.profile).toLowerCase()).join(", ")}.`)
    ];
  }
  const row = (label: string, cell: (p: ProfileObservation) => Child) =>
    h("tr", null, h("th", { scope: "row" }, label), profiles.map(p => h("td", null, cell(p))));
  const table = h(
    "table",
    { class: "obs-table" },
    h("caption", { class: "sr-only" }, "What each browser received"),
    h("thead", null, h("tr", null, h("td", null), profiles.map(p => h("th", { scope: "col" }, PROFILE_LABEL[p.profile] ?? p.profile)))),
    h(
      "tbody",
      null,
      row("Result", p => (p.ok ? marker("safe", "Fetched") : [marker("danger", "Failed"), h("span", { class: "obs-error" }, p.error ?? "No error detail was recorded.")])),
      row("HTTP status", p => (p.status === null ? "—" : h("span", { class: "num" }, String(p.status)))),
      row("Final URL", p => (p.finalUrl ? indicator(p.finalUrl) : "—")),
      row("Redirects", redirectChain),
      row("Title", p => (p.title ? h("span", { class: "obs-title" }, p.title) : h("span", { class: "muted" }, "No title"))),
      row("Forms", p => forms(p.forms)),
      row("Content type", p => (p.contentType ? mono(p.contentType) : "—")),
      row("Size", p => h("span", { class: "num" }, `${formatBytes(p.bytes)}${p.truncated ? " (truncated)" : ""}`)),
      row("Time", p => h("span", { class: "num" }, formatDuration(p.durationMs))),
      row("Server address", p => (p.remoteAddress ? mono(p.remoteAddress) : "—")),
      row("Body SHA-256", p => (p.bodySha256 ? h("code", { class: "mono", title: p.bodySha256 }, `${p.bodySha256.slice(0, 16)}…`) : "—")),
      row("User agent", p => mono(p.userAgent, "obs-ua"))
    )
  );
  return [
    allFailed ? h("p", { class: "callout tone-danger" }, "None of the browsers could fetch the page. Each one's error is in the Result row.") : null,
    muted("The same link opened by the server as three different browsers. If the columns differ a lot, the site may be showing different content to different visitors (cloaking)."),
    h("div", { class: "table-wrap", tabindex: 0, role: "region", "aria-label": "Page observations table" }, table)
  ];
}

function redirectChain(p: ProfileObservation): Child {
  if (p.redirects.length === 0) return h("span", { class: "muted" }, "None");
  return h(
    "ol",
    { class: "chain" },
    p.redirects.map(hop => h("li", null, h("span", { class: "chain-status num" }, String(hop.status)), indicator(hop.url, { copy: false })))
  );
}

function forms(list: FormSummary[]): Child {
  if (list.length === 0) return h("span", { class: "muted" }, "None");
  return h(
    "ul",
    { class: "forms" },
    list.map(f =>
      h(
        "li",
        null,
        h("div", { class: "form-line" }, h("span", { class: "form-method" }, f.method.toUpperCase()), f.action ? indicator(f.action, { copy: false }) : h("span", { class: "muted" }, "same page")),
        f.hasPassword || f.crossOrigin || f.insecure
          ? h(
              "p",
              { class: "form-flags" },
              [f.hasPassword ? "Asks for a password" : null, f.crossOrigin ? "sends to another site" : null, f.insecure ? "over plain http" : null].filter(Boolean).join(", ")
            )
          : null,
        f.inputTypes.length ? h("p", { class: "hint" }, `Fields: ${f.inputTypes.join(", ")}`) : null
      )
    )
  );
}

/* VirusTotal */

const hasLink = (report: Report): boolean => Boolean(report.input.url || report.url);

/** Summary-line text for lookups that didn't return data. */
const REPUTATION_STATUS_TEXT: Record<Exclude<Reputation["status"], "ok">, string> = {
  not_found: "Unknown to VirusTotal",
  not_configured: "Not configured",
  rate_limited: "Rate limited",
  error: "Lookup failed"
};

function reputationStatus(rep: Reputation | null, report: Report): string {
  if (!rep) return hasLink(report) ? "Not checked" : "No link";
  if (rep.status !== "ok") return REPUTATION_STATUS_TEXT[rep.status];
  if (!rep.stats) return "No data";
  if (rep.stats.malicious > 0) return `${rep.stats.malicious} engines flag it`;
  if (rep.stats.suspicious > 0) return `${rep.stats.suspicious} engines call it suspicious`;
  return "No engines flag it";
}

/** Body for lookups that didn't return data. */
const REPUTATION_STATUS_BODY: Record<Exclude<Reputation["status"], "ok">, (rep: Reputation) => Child[]> = {
  not_configured: () => [muted("VirusTotal lookups are off. To turn them on, add VIRUSTOTAL_API_KEY to the server's .env file and restart it.")],
  not_found: () => [muted("VirusTotal has no record of this link or its domain. New phishing pages are often unknown, so this doesn't mean it's safe.")],
  rate_limited: rep => [muted("The VirusTotal quota ran out. Re-run the check later to get reputation data."), rep.error ? mono(rep.error) : null],
  error: rep => [muted("The VirusTotal lookup failed."), rep.error ? mono(rep.error) : null]
};

function reputationBody(report: Report): Child[] {
  const rep = report.reputation;
  if (!rep) {
    return [muted(report.coverage.reputation?.note ?? (hasLink(report) ? "Reputation wasn't checked for this report." : "There was no link to look up."))];
  }
  if (rep.status !== "ok") return REPUTATION_STATUS_BODY[rep.status](rep);
  return [
    muted(rep.scope === "domain" ? "VirusTotal doesn't know this exact link, so these results are for its domain." : "Results for this exact link."),
    reputationStats(rep),
    reputationFacts(rep),
    detectionsTable(rep),
    permalink(rep)
  ];
}

function reputationStats(rep: Reputation): HTMLElement | null {
  if (!rep.stats) return null;
  const stat = (label: string, value: number, tone: string) =>
    h("div", { class: `stat${value > 0 ? ` tone-${tone}` : ""}` }, h("dt", null, label), h("dd", { class: "num" }, formatNumber(value)));
  return h(
    "dl",
    { class: "stats" },
    stat("Malicious", rep.stats.malicious, "danger"),
    stat("Suspicious", rep.stats.suspicious, "warn"),
    stat("Harmless", rep.stats.harmless, "neutral"),
    stat("Undetected", rep.stats.undetected, "neutral")
  );
}

function reputationFacts(rep: Reputation): HTMLElement | null {
  const facts: string[] = [];
  if (rep.reputation !== null) facts.push(`Community score ${rep.reputation}`);
  if (rep.lastAnalysisDate) facts.push(`last analysed ${formatDateTime(rep.lastAnalysisDate)}`);
  if (rep.categories.length) facts.push(`categories: ${rep.categories.join(", ")}`);
  return facts.length ? h("p", { class: "muted num" }, facts.join(" · ")) : null;
}

const DETECTION_TONE: Record<string, Tone> = { malicious: "danger", suspicious: "warn" };

function detectionsTable(rep: Reputation): HTMLElement | null {
  if (!rep.detections.length) return null;
  return h(
    "div",
    { class: "table-wrap", tabindex: 0, role: "region", "aria-label": "Engine detections" },
    h(
      "table",
      { class: "data-table" },
      h("caption", { class: "sr-only" }, "Engines that flagged this link"),
      h("thead", null, h("tr", null, h("th", { scope: "col" }, "Engine"), h("th", { scope: "col" }, "Category"), h("th", { scope: "col" }, "Result"))),
      h(
        "tbody",
        null,
        rep.detections.map(d =>
          h(
            "tr",
            null,
            h("td", null, d.engine),
            h("td", null, marker(DETECTION_TONE[d.category] ?? "neutral", d.category.charAt(0).toUpperCase() + d.category.slice(1))),
            h("td", null, mono(d.result))
          )
        )
      )
    )
  );
}

function permalink(rep: Reputation): HTMLElement | null {
  const link = externalLink(rep.permalink, "Open on VirusTotal");
  if (!link) return null;
  link.append(icon("external-link", 14));
  return h("p", null, link);
}

/* Indicators */

function indicatorsStatus(report: Report): string {
  const m = report.message;
  const count = (report.url ? 1 : 0) + (m ? m.urls.length + m.emails.length + m.phoneNumbers.length + m.cryptoAddresses.length : 0);
  return count === 1 ? "1 item" : `${count} items`;
}

function indicatorsBody(report: Report): Child[] {
  const blocks: Child[] = [];
  const u = report.url;
  if (u) {
    const fact = (label: string, value: Child) => [h("dt", null, label), h("dd", null, value)];
    blocks.push(
      h("h3", { class: "sub-title" }, "Link"),
      h(
        "dl",
        { class: "facts" },
        fact(report.input.url ? "As submitted" : "From the message", indicator(u.input)),
        fact("Normalised", indicator(u.normalized)),
        fact("Host", indicator(u.hostname)),
        fact("Registrable domain", u.registrableDomain ? indicator(u.registrableDomain) : "—"),
        fact("Public suffix", u.publicSuffix ? mono(u.publicSuffix) : "—"),
        fact("Scheme", u.scheme),
        fact("Host is an IP address", u.isIp ? "Yes" : "No")
      )
    );
  }
  const m = report.message;
  if (m) {
    const list = (label: string, items: string[], defang: boolean) =>
      h(
        "div",
        { class: "ioc-list" },
        h("h4", { class: "ioc-title" }, `${label} `, h("span", { class: "muted num" }, `(${items.length})`)),
        items.length ? h("ul", null, items.map(i => h("li", null, indicator(i, { defang })))) : h("p", { class: "muted" }, "None found")
      );
    blocks.push(
      h("h3", { class: "sub-title" }, "Message ", h("span", { class: "muted num" }, `(${formatNumber(m.length)} characters)`)),
      h(
        "div",
        { class: "ioc-grid" },
        list("Links", m.urls, true),
        list("Email addresses", m.emails, true),
        list("Phone numbers", m.phoneNumbers, false),
        list("Crypto addresses", m.cryptoAddresses, false)
      )
    );
  }
  if (report.input.message) {
    blocks.push(h("h3", { class: "sub-title" }, "Submitted message"), h("p", { class: "message-text" }, defangText(report.input.message)));
  }
  if (blocks.length === 0) blocks.push(muted("Nothing was extracted."));
  return blocks;
}

/* Coverage */

function coverageStatus(report: Report): string {
  const states = STAGE_ORDER.map(s => report.coverage[s]?.state);
  const problems = states.filter(s => s === "failed" || s === "partial").length;
  return problems ? `${problems} incomplete` : "All checks ran";
}

function coverageBody(report: Report): HTMLElement {
  return h(
    "ul",
    { class: "coverage" },
    STAGE_ORDER.map(stage => {
      const cov = report.coverage[stage];
      const state = cov?.state ?? "pending";
      return h(
        "li",
        null,
        h("span", { class: "coverage-name" }, STAGE_LABEL[stage]),
        marker(STATE_TONE[state], STATE_LABEL[state]),
        cov?.note ? h("p", { class: "coverage-note" }, cov.note) : null
      );
    })
  );
}
