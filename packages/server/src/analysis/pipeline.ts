import {
  analyzeMessage,
  analyzeUrl,
  dedupeSignals,
  normalizeUrlInput,
  recommendationsFor,
  registrableDomainOf,
  riskScore,
  sortSignals,
  urlFacts,
  verdictFor,
  type AnalyzeRequest,
  type Coverage,
  type ProfileName,
  type ProfileObservation,
  type Report,
  type Reputation,
  type Signal,
  type StageName,
  type StageState
} from "@threatlens/core";
import type { Config } from "../config.js";
import { FetchError, decodeBody, safeFetch, sha256, type SafeFetchResult } from "../net/safe-fetch.js";
import { analyzePage } from "./page.js";
import { PROFILES, compareProfiles } from "./cloaking.js";
import { lookupVirusTotal, reputationSignals } from "../integrations/virustotal.js";
import { summarizeWithGemini } from "../integrations/gemini.js";

export type Emit = (stage: StageName, state: StageState, message: string) => void;

export interface PipelineDeps {
  config: Config;
  /** Injected for tests. */
  fetchPage?: typeof safeFetch;
  /** Used for VirusTotal and Gemini calls; injected for tests. */
  fetchImpl?: typeof fetch;
}

const STAGES: StageName[] = ["url", "message", "fetch", "page", "cloaking", "reputation", "ai"];

export function newReport(id: string, request: AnalyzeRequest, now = new Date()): Report {
  const coverage = Object.fromEntries(STAGES.map(s => [s, { state: "pending", note: null }])) as Coverage;
  return {
    id,
    status: "queued",
    source: request.source,
    input: { url: request.url ?? null, message: request.message ?? null },
    verdict: null,
    score: null,
    summary: null,
    recommendations: [],
    signals: [],
    url: null,
    message: null,
    profiles: [],
    reputation: null,
    ai: null,
    coverage,
    error: null,
    label: null,
    note: null,
    createdAt: now.toISOString(),
    completedAt: null,
    durationMs: null
  };
}

const EXECUTABLE_TYPES = /(application\/(x-msdownload|x-msdos-program|vnd\.microsoft\.portable-executable|x-dosexec|x-msi|vnd\.android\.package-archive|java-archive|x-apple-diskimage|x-sh|x-bat|hta))/i;

function friendlyFetchError(err: unknown): string {
  if (err instanceof FetchError) {
    switch (err.code) {
      case "blocked_address": return err.message;
      case "dns_failed": return "The domain doesn't resolve. It may be offline, taken down, or never existed.";
      case "timeout": return "The site didn't respond in time.";
      case "too_many_redirects": return err.message;
      case "bad_redirect": return err.message;
      case "tls_failed": return `TLS error: ${err.message}`;
      default: return err.message;
    }
  }
  return err instanceof Error ? err.message : "Fetch failed.";
}

interface FetchedProfile {
  observation: ProfileObservation;
  html: string | null;
  headers: SafeFetchResult["headers"] | null;
}

async function fetchProfile(target: URL, profile: ProfileName, deps: PipelineDeps): Promise<FetchedProfile> {
  const { userAgent } = PROFILES[profile];
  const started = Date.now();
  const base: ProfileObservation = {
    profile, userAgent, ok: false, error: null, status: null, finalUrl: null, redirects: [], contentType: null,
    bytes: 0, truncated: false, durationMs: 0, remoteAddress: null, tlsError: null, title: null, forms: [], bodySha256: null
  };
  try {
    const res = await (deps.fetchPage ?? safeFetch)(target, {
      userAgent,
      timeoutMs: deps.config.fetch.timeoutMs,
      maxBytes: deps.config.fetch.maxBytes,
      maxRedirects: deps.config.fetch.maxRedirects,
      allowPrivateNetworks: deps.config.fetch.allowPrivateNetworks
    });
    const isHtml = !res.contentType || /html|xml|text\/plain/i.test(res.contentType);
    return {
      observation: {
        ...base,
        ok: true,
        status: res.status,
        finalUrl: res.finalUrl,
        redirects: res.redirects,
        contentType: res.contentType,
        bytes: res.bytes,
        truncated: res.truncated,
        durationMs: res.durationMs,
        remoteAddress: res.remoteAddress,
        tlsError: res.tlsError,
        bodySha256: res.bytes ? sha256(res.body) : null
      },
      html: isHtml ? decodeBody(res.body, res.contentType) : null,
      headers: res.headers
    };
  } catch (err) {
    return { observation: { ...base, error: friendlyFetchError(err), durationMs: Date.now() - started }, html: null, headers: null };
  }
}

function buildSummary(report: Report, signals: Signal[], fetchNote: string | null): string {
  const subject = report.input.url || report.url ? "link" : "message";
  const top = signals.filter(s => s.severity !== "info").slice(0, 3).map(s => s.title.replace(/\.$/, ""));
  switch (report.verdict) {
    case "dangerous":
      return `Strong indicators that this ${subject} is malicious: ${top.join("; ")}.`;
    case "suspicious":
      return `This ${subject} shows warning signs: ${top.join("; ")}.`;
    case "inconclusive":
      return `ThreatLens couldn't gather enough evidence to judge this ${subject}${fetchNote ? `: ${fetchNote}` : "."}`;
    default:
      return top.length
        ? `Only minor observations (${top.join("; ")}); nothing indicates this ${subject} is malicious.`
        : `No warning signs were found in the checks that ran on this ${subject}.`;
  }
}

/** Mutable state shared by the stages of one analysis run. */
interface Run {
  report: Report;
  deps: PipelineDeps;
  signals: Signal[];
  stage: (name: StageName, state: StageState, note: string | null, message?: string) => void;
  pageAnalysed: boolean;
  fetchNote: string | null;
  pageExcerpt: string | null;
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

/* --- Message ---------------------------------------------------------------- */

/** The riskiest-looking link in a message, by static URL score. */
function riskiestLink(urls: string[]): string | null {
  const ranked = urls
    .map(u => {
      try {
        const url = normalizeUrlInput(u);
        return { u, score: riskScore(analyzeUrl(url, urlFacts(u, url))) };
      } catch {
        return { u, score: -1 };
      }
    })
    .sort((a, b) => b.score - a.score);
  return ranked[0] && ranked[0].score >= 0 ? ranked[0].u : null;
}

interface Target {
  raw: string | null;
  note: string | null;
}

function messageStage(run: Run): Target {
  const { report } = run;
  const submitted: Target = { raw: report.input.url, note: null };
  if (!report.input.message) {
    run.stage("message", "not_applicable", null);
    return submitted;
  }
  run.stage("message", "running", null);
  const { signals, facts } = analyzeMessage(report.input.message);
  report.message = facts;
  run.signals.push(...signals);
  const linkNote = facts.urls.length ? `, ${plural(facts.urls.length, "link")} extracted` : "";
  run.stage("message", "complete", `${plural(signals.length, "cue")} found${linkNote}.`);

  const extracted = submitted.raw ? null : riskiestLink(facts.urls);
  if (!extracted) return submitted;
  return {
    raw: extracted,
    note: facts.urls.length > 1
      ? `Analysed the riskiest of ${facts.urls.length} links found in the message.`
      : "Analysed the link found in the message."
  };
}

/* --- URL -------------------------------------------------------------------- */

function urlStage(run: Run, target: Target): URL | null {
  if (!target.raw) {
    run.stage("url", "not_applicable", null);
    return null;
  }
  run.stage("url", "running", null);
  try {
    const url = normalizeUrlInput(target.raw);
    run.report.url = urlFacts(target.raw, url);
    run.signals.push(...analyzeUrl(url, run.report.url));
    run.stage("url", "complete", target.note);
    return url;
  } catch (err) {
    run.stage("url", "failed", err instanceof Error ? err.message : "Invalid URL.");
    return null;
  }
}

/* --- Fetch & reputation ----------------------------------------------------- */

function recordFetch(run: Run, fetched: FetchedProfile[]): void {
  run.report.profiles = fetched.map(f => f.observation);
  const okCount = run.report.profiles.filter(p => p.ok).length;
  if (okCount === 0) {
    run.fetchNote = run.report.profiles[0]?.error ?? "The page could not be fetched.";
    run.stage("fetch", "failed", run.fetchNote);
  } else if (okCount === 3) {
    run.stage("fetch", "complete", null);
  } else {
    run.stage("fetch", "partial", `${3 - okCount} of 3 profiles failed.`);
  }
}

function recordReputation(run: Run, reputation: Reputation): void {
  run.report.reputation = reputation;
  run.signals.push(...reputationSignals(reputation));
  const coverage: Record<Reputation["status"], [StageState, string | null]> = {
    ok: ["complete", reputation.scope === "domain" ? "No report for the exact URL; used the domain report." : null],
    not_found: ["complete", "VirusTotal has no report for this URL or domain."],
    not_configured: ["skipped", "VirusTotal is not configured. Set VIRUSTOTAL_API_KEY to enable reputation lookups."],
    rate_limited: ["failed", reputation.error],
    error: ["failed", reputation.error]
  };
  run.stage("reputation", ...coverage[reputation.status]);
}

/* --- Page ------------------------------------------------------------------- */

const ATTACHMENT_EXT = /attachment;.*\.(exe|msi|scr|apk|dmg|jar|hta|bat|ps1|vbs|iso|zip|rar|7z)\b/i;

function downloadSignal(f: FetchedProfile): Signal | null {
  const { contentType } = f.observation;
  const disposition = String(f.headers?.["content-disposition"] ?? "");
  const executable = Boolean(contentType && EXECUTABLE_TYPES.test(contentType)) || ATTACHMENT_EXT.test(disposition);
  if (!executable) return null;
  return {
    id: "page.serves_executable", category: "page", severity: "high",
    title: "Link downloads a file instead of showing a page",
    detail: "Opening this link starts a download of an executable or archive. Unexpected downloads are a primary malware delivery method.",
    evidence: [contentType ?? "", disposition].filter(Boolean)
  };
}

function certificateSignal(obs: ProfileObservation): Signal | null {
  if (!obs.tlsError) return null;
  return {
    id: "page.invalid_certificate", category: "page", severity: "medium",
    title: "Invalid HTTPS certificate",
    detail: `The site's certificate failed validation (${obs.tlsError}). Browsers would show a full-page warning.`,
    evidence: [obs.tlsError]
  };
}

/** Analyses one fetched profile. Returns whether it was a bot-protection challenge. */
function analyzeProfile(run: Run, f: FetchedProfile): boolean {
  const obs = f.observation;
  run.signals.push(...[downloadSignal(f), certificateSignal(obs)].filter((s): s is Signal => s !== null));
  if (!f.html) return false;
  const page = analyzePage(f.html, new URL(obs.finalUrl!));
  obs.title = page.title;
  obs.forms = page.forms;
  run.signals.push(...page.signals);
  if (!run.pageExcerpt || obs.profile === "desktop") run.pageExcerpt = page.text.slice(0, 2000);
  if (!page.isBotChallenge) run.pageAnalysed = true;
  return page.isBotChallenge;
}

/** Where the link actually lands, analysed on the desktop (or first successful) profile. */
function redirectSignals(run: Run, primary: ProfileObservation): Signal[] {
  const finalUrl = new URL(primary.finalUrl!);
  const facts = run.report.url!;
  const finalDomain = registrableDomainOf(finalUrl.hostname);
  if (finalDomain === facts.registrableDomain) return [];
  const hops = new Set(primary.redirects.map(r => registrableDomainOf(new URL(r.url).hostname))).size;
  const landing = finalDomain ?? finalUrl.hostname;
  const longChain = hops >= 3;
  const offsite: Signal = {
    id: "redirect.offsite", category: "redirect", severity: longChain ? "medium" : "info",
    title: longChain ? `Bounces through ${hops} domains before landing` : `Link leads to ${landing}`,
    detail: longChain
      ? "Long redirect chains across unrelated domains are typical of malvertising and traffic-distribution systems."
      : `The link redirected away from ${facts.registrableDomain ?? facts.hostname} to ${landing}.`,
    evidence: [...primary.redirects.map(r => `${r.status} ${r.url}`), `→ ${finalUrl.href}`].slice(-6)
  };
  // The browser already landed here, so addresses in its parameters weren't followed.
  return [offsite, ...analyzeUrl(finalUrl, undefined, { followEmbedded: false }).filter(s => s.severity !== "info")];
}

function pageStage(run: Run, usable: FetchedProfile[]): void {
  if (!usable.length) {
    run.stage("page", "skipped", "No page content to analyse.");
    return;
  }
  run.stage("page", "running", null);
  const challenges = usable.filter(f => analyzeProfile(run, f)).length;
  const primary = usable.find(f => f.observation.profile === "desktop") ?? usable[0];
  run.signals.push(...redirectSignals(run, primary.observation));

  if (run.pageAnalysed) {
    run.stage("page", "complete", null, `Analysed ${plural(usable.length, "page response")}.`);
  } else if (challenges) {
    run.stage("page", "partial", "The site served a bot-protection challenge, so the real content wasn't visible.");
  } else {
    run.stage("page", "partial", "The response wasn't an HTML page.");
  }
}

function cloakingStage(run: Run, usable: FetchedProfile[]): void {
  if (usable.length < 2) {
    run.stage("cloaking", "skipped", "Needs at least two successful profile fetches.");
    return;
  }
  run.signals.push(...compareProfiles(run.report.profiles));
  run.stage("cloaking", "complete", null);
}

const PROFILE_NAMES: ProfileName[] = ["crawler", "desktop", "mobile"];

async function webStages(run: Run, target: URL): Promise<void> {
  run.stage("fetch", "running", null, "Fetching the page as crawler, desktop and mobile browsers…");
  run.stage("reputation", "running", null, "Looking up VirusTotal…");
  const [fetched, reputation] = await Promise.all([
    Promise.all(PROFILE_NAMES.map(p => fetchProfile(target, p, run.deps))),
    lookupVirusTotal({ url: target.href, hostname: target.hostname, apiKey: run.deps.config.virustotalApiKey, fetchImpl: run.deps.fetchImpl })
  ]);
  recordFetch(run, fetched);
  recordReputation(run, reputation);
  const usable = fetched.filter(f => f.observation.ok);
  pageStage(run, usable);
  cloakingStage(run, usable);
}

/* --- Verdict & AI ----------------------------------------------------------- */

function verdictStage(run: Run, target: URL | null): void {
  const { report } = run;
  const final = sortSignals(dedupeSignals(run.signals));
  const messageOnly = !target && Boolean(report.input.message);
  const sufficientCoverage = messageOnly || run.pageAnalysed || report.reputation?.status === "ok";
  report.signals = final;
  report.score = riskScore(final);
  report.verdict = verdictFor(report.score, final, { sufficientCoverage });
  report.recommendations = recommendationsFor(report.verdict, final);
  report.summary = buildSummary(report, final, run.fetchNote);
}

/** Advisory AI summary; never changes the score. */
async function aiStage(run: Run): Promise<void> {
  const { apiKey, model } = run.deps.config.gemini;
  if (!apiKey) {
    run.stage("ai", "skipped", "AI summary is off. Set GEMINI_API_KEY to enable it.");
    return;
  }
  run.stage("ai", "running", null, "Writing an AI summary…");
  run.report.ai = await summarizeWithGemini({ report: run.report, pageExcerpt: run.pageExcerpt, apiKey, model, fetchImpl: run.deps.fetchImpl });
  run.stage("ai", run.report.ai.status === "ok" ? "complete" : "failed", run.report.ai.error);
}

/**
 * Runs every applicable stage and fills in `report` in place.
 * Never throws for analysis problems; those are reflected in `coverage`.
 */
export async function runPipeline(report: Report, deps: PipelineDeps, emit: Emit): Promise<void> {
  const started = Date.now();
  const run: Run = {
    report,
    deps,
    signals: [],
    pageAnalysed: false,
    fetchNote: null,
    pageExcerpt: null,
    stage: (name, state, note, message) => {
      report.coverage[name] = { state, note: state === "running" ? null : note };
      emit(name, state, message ?? note ?? defaultStageMessage(name, state));
    }
  };

  report.status = "running";
  const target = urlStage(run, messageStage(run));
  if (target) await webStages(run, target);
  else for (const s of ["fetch", "page", "cloaking", "reputation"] as const) run.stage(s, "not_applicable", null);
  verdictStage(run, target);
  await aiStage(run);

  report.status = "completed";
  report.completedAt = new Date().toISOString();
  report.durationMs = Date.now() - started;
}

function defaultStageMessage(stage: StageName, state: StageState): string {
  const names: Record<StageName, string> = {
    url: "URL checks",
    message: "Message analysis",
    fetch: "Page fetch",
    page: "Page analysis",
    cloaking: "Cloaking comparison",
    reputation: "Reputation lookup",
    ai: "AI summary"
  };
  const verb: Record<StageState, string> = {
    pending: "waiting",
    running: "running…",
    complete: "done",
    partial: "partly done",
    skipped: "skipped",
    failed: "failed",
    not_applicable: "not applicable"
  };
  return `${names[stage]} ${verb[state]}`;
}
