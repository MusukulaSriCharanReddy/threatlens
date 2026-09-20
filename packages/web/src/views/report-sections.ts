/**
 * Pure renderers for the report page. Every value here is attacker-influenced
 * (page titles, URLs, evidence, AI text) and is rendered as text only.
 */
import type { AiSummary, FormSummary, ProfileObservation, Report, Reputation, Signal, SignalCategory } from "@threatlens/core";
import { SEVERITY_ORDER, sortSignals, VERDICT_LABEL } from "@threatlens/core";
import { badge, emptyState, indicator, mono, muted, section } from "../components.js";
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
  VERDICT_TONE
} from "../format.js";

/* ------------------------------------------------------------------ */
/* Header                                                             */
/* ------------------------------------------------------------------ */

export function reportTarget(report: Report): HTMLElement {
  const { url, message } = report.input;
  return h(
    "div",
    { class: "report-target" },
    url ? indicator(url, { className: "indicator-lg" }) : null,
    url && message ? h("span", { class: "muted small" }, "with a submitted message") : null,
    // No link submitted, but the server may have taken one from the message to investigate.
    !url && report.url ? [h("span", { class: "muted small" }, "Message, investigating the link it contains:"), indicator(report.url.normalized, { className: "indicator-lg" })] : null,
    !url && !report.url ? h("span", { class: "report-target-text" }, "Message only (no link submitted)") : null
  );
}

export function reportMeta(report: Report): HTMLElement {
  const item = (label: string, value: Child) => h("div", { class: "meta-item" }, h("dt", null, label), h("dd", null, value));
  return h(
    "dl",
    { class: "meta" },
    item("Submitted", h("time", { datetime: report.createdAt }, formatDateTime(report.createdAt))),
    report.completedAt ? item("Finished", h("time", { datetime: report.completedAt }, formatDateTime(report.completedAt))) : null,
    report.durationMs !== null ? item("Duration", formatDuration(report.durationMs)) : null,
    item("Source", report.source),
    item("Report ID", mono(report.id))
  );
}

export function verdictBanner(report: Report): HTMLElement {
  if (report.status === "failed") {
    return h(
      "section",
      { class: "verdict tone-danger", "aria-labelledby": "verdict-title" },
      h("div", { class: "verdict-main" }, h("p", { class: "verdict-kicker" }, "Analysis"), h("h1", { id: "verdict-title", class: "verdict-title" }, "Failed")),
      h("p", { class: "verdict-summary" }, report.error ?? "The analysis stopped before it could produce a verdict."),
      reportTarget(report)
    );
  }
  const verdict = report.verdict ?? "inconclusive";
  const score = report.score ?? 0;
  const fill = h("span", { class: "score-fill" });
  fill.style.width = `${Math.max(0, Math.min(100, score))}%`;
  return h(
    "section",
    { class: `verdict tone-${VERDICT_TONE[verdict]}`, "aria-labelledby": "verdict-title" },
    h(
      "div",
      { class: "verdict-main" },
      h("div", null, h("p", { class: "verdict-kicker" }, "Verdict"), h("h1", { id: "verdict-title", class: "verdict-title" }, VERDICT_LABEL[verdict])),
      h(
        "div",
        { class: "score" },
        h("p", { class: "score-value" }, h("span", { class: "score-number" }, String(score)), h("span", { class: "score-max" }, "/100")),
        h("p", { class: "score-label" }, "Risk score"),
        h("span", { class: "score-bar", "aria-hidden": "true" }, fill)
      )
    ),
    report.summary ? h("p", { class: "verdict-summary" }, report.summary) : null,
    reportTarget(report)
  );
}

export function recommendationsSection(report: Report): HTMLElement | null {
  if (report.recommendations.length === 0) return null;
  return section("What to do", { id: "recommendations" }, h("ul", { class: "recs" }, report.recommendations.map(r => h("li", null, r))));
}

/* ------------------------------------------------------------------ */
/* Signals                                                            */
/* ------------------------------------------------------------------ */

function severityRank(s: Signal): number {
  return SEVERITY_ORDER.indexOf(s.severity);
}

export function signalsSection(report: Report): HTMLElement {
  if (report.signals.length === 0) {
    return section("Signals", { id: "signals" }, emptyState("No risk signals were raised.", "Check the coverage section for stages that could not run."));
  }
  const groups = new Map<SignalCategory, Signal[]>();
  for (const s of sortSignals(report.signals)) {
    const list = groups.get(s.category) ?? [];
    list.push(s);
    groups.set(s.category, list);
  }
  // Groups ordered by their most severe signal (signals are already sorted, so the first is the worst).
  const ordered = [...groups.entries()].sort((a, b) => severityRank(a[1][0]!) - severityRank(b[1][0]!));

  const count = report.signals.length;
  return section(
    "Signals",
    { id: "signals", aside: h("span", { class: "muted small" }, count === 1 ? "1 signal" : `${count} signals`) },
    ordered.map(([category, signals]) =>
      h(
        "div",
        { class: "signal-group" },
        h("h3", { class: "group-title" }, CATEGORY_LABEL[category] ?? category, h("span", { class: "group-count" }, String(signals.length))),
        h("ul", { class: "signals" }, signals.map(signalItem))
      )
    )
  );
}

function signalItem(s: Signal): HTMLLIElement {
  return h(
    "li",
    { class: `signal sev-${s.severity}` },
    h(
      "div",
      { class: "signal-head" },
      badge(SEVERITY_TONE[s.severity], SEVERITY_LABEL[s.severity], "badge-sev"),
      h("h4", { class: "signal-title" }, s.title),
      h("code", { class: "signal-id" }, s.id)
    ),
    s.detail ? h("p", { class: "signal-detail" }, s.detail) : null,
    s.evidence.length
      ? h(
          "ul",
          { class: "evidence", "aria-label": "Evidence" },
          s.evidence.map(e => h("li", null, mono(defangText(e), "evidence-item")))
        )
      : null
  );
}

/* ------------------------------------------------------------------ */
/* Page observations                                                  */
/* ------------------------------------------------------------------ */

export function profilesSection(report: Report): HTMLElement {
  const fetchCov = report.coverage.fetch;
  if (report.profiles.length === 0) {
    const why = fetchCov?.note ?? (report.input.url ? "The page was not fetched." : "No link was submitted, so no page was fetched.");
    return section("Page observations", { id: "profiles" }, muted(why));
  }
  const profiles = report.profiles;
  const failed = profiles.filter(p => !p.ok);
  const allFailed = failed.length === profiles.length;
  const errors = [...new Set(failed.map(p => p.error ?? "No error detail was recorded."))];
  if (allFailed && errors.length === 1) {
    // Every column would be dashes; say why once instead.
    return section(
      "Page observations",
      { id: "profiles" },
      h("p", { class: "fetch-failure", role: "note" }, `The page couldn't be fetched by any profile: ${errors[0]}`),
      muted(`Tried as ${profiles.map(p => PROFILE_LABEL[p.profile] ?? p.profile).join(", ").toLowerCase()}.`)
    );
  }
  const row = (label: string, cell: (p: ProfileObservation) => Child) =>
    h("tr", null, h("th", { scope: "row" }, label), profiles.map(p => h("td", null, cell(p))));

  const table = h(
    "table",
    { class: "obs-table" },
    h("caption", { class: "sr-only" }, "What each browser profile received"),
    h("thead", null, h("tr", null, h("th", { scope: "col" }, h("span", { class: "sr-only" }, "Field")), profiles.map(p => h("th", { scope: "col" }, PROFILE_LABEL[p.profile] ?? p.profile)))),
    h(
      "tbody",
      null,
      row("Result", p =>
        p.ok ? badge("safe", "Fetched") : [badge("danger", "Failed"), h("span", { class: "obs-error" }, p.error ?? "No error detail was recorded.")]
      ),
      row("HTTP status", p => (p.status === null ? "—" : String(p.status))),
      row("Final URL", p => (p.finalUrl ? indicator(p.finalUrl) : "—")),
      row("Redirects", p => redirectChain(p)),
      row("Title", p => (p.title ? mono(p.title, "obs-title") : h("span", { class: "muted" }, "No title"))),
      row("Forms", p => forms(p.forms)),
      row("Content type", p => (p.contentType ? mono(p.contentType) : "—")),
      row("Size", p => `${formatBytes(p.bytes)}${p.truncated ? " (truncated)" : ""}`),
      row("Duration", p => formatDuration(p.durationMs)),
      row("Server address", p => (p.remoteAddress ? mono(p.remoteAddress) : "—")),
      row("Body SHA-256", p => (p.bodySha256 ? h("code", { class: "mono", title: p.bodySha256 }, `${p.bodySha256.slice(0, 16)}…`) : "—")),
      row("User agent", p => mono(p.userAgent, "obs-ua"))
    )
  );
  return section(
    "Page observations",
    { id: "profiles" },
    allFailed ? h("p", { class: "fetch-failure", role: "note" }, "The page couldn't be fetched by any profile. Each profile's error is shown in the Result row.") : null,
    muted("The same link fetched from the server as three different browsers. Differences between columns can indicate cloaking."),
    h("div", { class: "table-wrap", tabindex: 0, role: "region", "aria-label": "Page observations table" }, table)
  );
}

function redirectChain(p: ProfileObservation): Child {
  if (p.redirects.length === 0) return h("span", { class: "muted" }, "None");
  return h(
    "ol",
    { class: "chain" },
    p.redirects.map(hop => h("li", null, h("span", { class: "chain-status" }, String(hop.status)), indicator(hop.url, { copy: false })))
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
        h(
          "div",
          { class: "form-line" },
          h("span", { class: "form-method" }, f.method.toUpperCase()),
          f.action ? indicator(f.action, { copy: false }) : h("span", { class: "muted" }, "same page")
        ),
        h(
          "div",
          { class: "form-flags" },
          f.hasPassword ? badge("danger", "Password field") : null,
          f.crossOrigin ? badge("warning", "Cross-origin") : null,
          f.insecure ? badge("danger", "Insecure (http)") : null
        ),
        f.inputTypes.length ? h("p", { class: "form-inputs" }, `Inputs: ${f.inputTypes.join(", ")}`) : null
      )
    )
  );
}

/* ------------------------------------------------------------------ */
/* Reputation                                                         */
/* ------------------------------------------------------------------ */

export function reputationSection(report: Report): HTMLElement {
  const rep = report.reputation;
  const title = "Reputation (VirusTotal)";
  if (!rep) {
    const note = report.coverage.reputation?.note;
    return section(title, { id: "reputation" }, muted(note ?? (report.input.url ? "Reputation was not checked for this analysis." : "No link was submitted, so there was nothing to look up.")));
  }
  return section(title, { id: "reputation", aside: reputationBadge(rep) }, ...reputationBody(rep));
}

function reputationBadge(rep: Reputation): HTMLElement {
  switch (rep.status) {
    case "ok":
      if (rep.stats && rep.stats.malicious > 0) return badge("danger", "Flagged");
      if (rep.stats && rep.stats.suspicious > 0) return badge("warning", "Suspicious");
      return badge("safe", "No detections");
    case "not_found":
      return badge("neutral", "Unknown to VirusTotal");
    case "not_configured":
      return badge("neutral", "Not configured");
    case "rate_limited":
      return badge("warning", "Rate limited");
    case "error":
      return badge("danger", "Error");
  }
}

function reputationBody(rep: Reputation): Child[] {
  switch (rep.status) {
    case "not_configured":
      return [muted("VirusTotal lookups are disabled. Add VIRUSTOTAL_API_KEY to the server's .env and restart it to enable reputation checks.")];
    case "not_found":
      return [muted("VirusTotal has no record of this URL or its domain. New phishing pages are often unknown, so this is not evidence of safety.")];
    case "rate_limited":
      return [muted("The VirusTotal API quota was exhausted. Re-run the analysis later for reputation data."), rep.error ? mono(rep.error) : null];
    case "error":
      return [muted("The VirusTotal lookup failed."), rep.error ? mono(rep.error) : null];
    case "ok":
      break;
  }
  const out: Child[] = [];
  out.push(
    muted(rep.scope === "domain" ? "The exact URL is unknown to VirusTotal; these results are for its domain." : "Results for the exact URL.")
  );
  if (rep.stats) {
    const stat = (label: string, value: number, tone: string) =>
      h("div", { class: `stat${value > 0 ? ` stat-${tone}` : ""}` }, h("span", { class: "stat-value" }, formatNumber(value)), h("span", { class: "stat-label" }, label));
    out.push(
      h(
        "div",
        { class: "stats" },
        stat("Malicious", rep.stats.malicious, "danger"),
        stat("Suspicious", rep.stats.suspicious, "warning"),
        stat("Harmless", rep.stats.harmless, "safe"),
        stat("Undetected", rep.stats.undetected, "neutral")
      )
    );
  }
  const facts: Child[] = [];
  if (rep.reputation !== null) facts.push(h("div", { class: "meta-item" }, h("dt", null, "Community score"), h("dd", null, String(rep.reputation))));
  if (rep.lastAnalysisDate) facts.push(h("div", { class: "meta-item" }, h("dt", null, "Last analysed"), h("dd", null, formatDateTime(rep.lastAnalysisDate))));
  if (rep.categories.length) facts.push(h("div", { class: "meta-item" }, h("dt", null, "Categories"), h("dd", null, rep.categories.join(", "))));
  if (facts.length) out.push(h("dl", { class: "meta" }, facts));

  if (rep.detections.length) {
    out.push(
      h(
        "div",
        { class: "table-wrap", tabindex: 0, role: "region", "aria-label": "Engine detections" },
        h(
          "table",
          { class: "data-table" },
          h("caption", { class: "sr-only" }, "Engines that flagged this target"),
          h("thead", null, h("tr", null, h("th", { scope: "col" }, "Engine"), h("th", { scope: "col" }, "Category"), h("th", { scope: "col" }, "Result"))),
          h(
            "tbody",
            null,
            rep.detections.map(d =>
              h("tr", null, h("td", null, d.engine), h("td", null, badge(d.category === "malicious" ? "danger" : d.category === "suspicious" ? "warning" : "neutral", d.category)), h("td", null, mono(d.result)))
            )
          )
        )
      )
    );
  }
  const link = externalLink(rep.permalink, "Open on VirusTotal");
  if (link) out.push(h("p", { class: "ext-link-row" }, link, h("span", { class: "muted small" }, " (opens virustotal.com in a new tab)")));
  return out;
}

/* ------------------------------------------------------------------ */
/* AI summary                                                         */
/* ------------------------------------------------------------------ */

export function aiSection(report: Report): HTMLElement {
  const ai: AiSummary | null = report.ai;
  const title = "AI summary";
  const label = badge("ai", "AI-generated, advisory");
  if (!ai || ai.status === "not_configured") {
    return section(
      title,
      { id: "ai" },
      muted(ai ? "AI summaries are disabled. Add GEMINI_API_KEY to the server's .env and restart it to enable them." : report.coverage.ai?.note ?? "No AI summary was produced for this analysis.")
    );
  }
  if (ai.status === "error") {
    return section(title, { id: "ai", aside: label }, muted("The AI summary could not be generated."), ai.error ? mono(ai.error) : null);
  }
  return section(
    title,
    { id: "ai", aside: label, tone: "ai" },
    h("div", { class: "ai-text" }, (ai.text ?? "").split(/\n{2,}/).map(p => h("p", null, defangText(p.trim())))),
    h("p", { class: "hint" }, `Written by ${ai.model} from the evidence above. It can be wrong; the signals and observations are authoritative.`)
  );
}

/* ------------------------------------------------------------------ */
/* Coverage                                                           */
/* ------------------------------------------------------------------ */

export function coverageSection(report: Report): HTMLElement {
  return section(
    "Coverage",
    { id: "coverage" },
    h(
      "ul",
      { class: "coverage" },
      STAGE_ORDER.map(stage => {
        const cov = report.coverage[stage];
        const state = cov?.state ?? "pending";
        return h(
          "li",
          { class: "coverage-item" },
          h("div", { class: "coverage-head" }, h("span", null, STAGE_LABEL[stage]), badge(STATE_TONE[state], STATE_LABEL[state])),
          cov?.note ? h("p", { class: "coverage-note" }, cov.note) : null
        );
      })
    )
  );
}

/* ------------------------------------------------------------------ */
/* Indicators                                                         */
/* ------------------------------------------------------------------ */

export function indicatorsSection(report: Report): HTMLElement {
  const blocks: Child[] = [];
  const u = report.url;
  if (u) {
    const fact = (label: string, value: Child) => h("div", { class: "meta-item" }, h("dt", null, label), h("dd", null, value));
    blocks.push(
      h(
        "div",
        { class: "indicator-block" },
        h("h3", { class: "group-title" }, "Link"),
        h(
          "dl",
          { class: "facts" },
          fact(report.input.url ? "Submitted" : "Taken from message", indicator(u.input)),
          fact("Normalised", indicator(u.normalized)),
          fact("Host", indicator(u.hostname)),
          fact("Registrable domain", u.registrableDomain ? indicator(u.registrableDomain) : "—"),
          fact("Public suffix", u.publicSuffix ? mono(u.publicSuffix) : "—"),
          fact("Scheme", u.scheme),
          fact("IP address host", u.isIp ? "Yes" : "No")
        )
      )
    );
  }
  const m = report.message;
  if (m) {
    const list = (label: string, items: string[], defang: boolean) =>
      h(
        "div",
        { class: "indicator-list" },
        h("h4", { class: "list-title" }, label, h("span", { class: "group-count" }, String(items.length))),
        items.length ? h("ul", null, items.map(i => h("li", null, indicator(i, { defang })))) : h("p", { class: "muted small" }, "None found")
      );
    blocks.push(
      h(
        "div",
        { class: "indicator-block" },
        h("h3", { class: "group-title" }, "Message", h("span", { class: "muted small" }, ` ${formatNumber(m.length)} characters`)),
        h(
          "div",
          { class: "indicator-grid" },
          list("Links", m.urls, true),
          list("Email addresses", m.emails, true),
          list("Phone numbers", m.phoneNumbers, false),
          list("Crypto addresses", m.cryptoAddresses, false)
        )
      )
    );
  }
  if (report.input.message) {
    blocks.push(
      h(
        "details",
        { class: "submitted-message" },
        h("summary", null, "Show submitted message"),
        h("pre", { class: "message-text", translate: "no" }, defangText(report.input.message))
      )
    );
  }
  if (blocks.length === 0) blocks.push(muted("No indicators were extracted."));
  return section("Extracted indicators", { id: "indicators" }, ...blocks);
}
