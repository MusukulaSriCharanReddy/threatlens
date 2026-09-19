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

/**
 * Runs every applicable stage and fills in `report` in place.
 * Never throws for analysis problems; those are reflected in `coverage`.
 */
export async function runPipeline(report: Report, deps: PipelineDeps, emit: Emit): Promise<void> {
  const started = Date.now();
  const signals: Signal[] = [];
  const stage = (name: StageName, state: StageState, note: string | null, message?: string) => {
    if (state !== "running") report.coverage[name] = { state, note };
    else report.coverage[name] = { state, note: null };
    emit(name, state, message ?? note ?? defaultStageMessage(name, state));
  };

  report.status = "running";

  // --- Message -------------------------------------------------------------
  let targetRaw = report.input.url;
  let targetNote: string | null = null;
  if (report.input.message) {
    stage("message", "running", null);
    const { signals: ms, facts } = analyzeMessage(report.input.message);
    report.message = facts;
    signals.push(...ms);
    if (!targetRaw && facts.urls.length) {
      // Analyse the riskiest-looking link in the message.
      const ranked = facts.urls
        .map(u => {
          try {
            const url = normalizeUrlInput(u);
            return { u, score: riskScore(analyzeUrl(url)) };
          } catch {
            return { u, score: -1 };
          }
        })
        .sort((a, b) => b.score - a.score);
      if (ranked[0] && ranked[0].score >= 0) {
        targetRaw = ranked[0].u;
        targetNote = facts.urls.length > 1
          ? `Analysed the riskiest of ${facts.urls.length} links found in the message.`
          : "Analysed the link found in the message.";
      }
    }
    stage("message", "complete", `${ms.length} cue${ms.length === 1 ? "" : "s"} found${facts.urls.length ? `, ${facts.urls.length} link${facts.urls.length === 1 ? "" : "s"} extracted` : ""}.`);
  } else {
    stage("message", "not_applicable", null);
  }

  // --- URL ------------------------------------------------------------------
  let target: URL | null = null;
  if (targetRaw) {
    stage("url", "running", null);
    try {
      target = normalizeUrlInput(targetRaw);
      report.url = urlFacts(targetRaw, target);
      signals.push(...analyzeUrl(target, report.url));
      stage("url", "complete", targetNote);
    } catch (err) {
      stage("url", "failed", err instanceof Error ? err.message : "Invalid URL.");
    }
  } else {
    stage("url", "not_applicable", null);
  }

  let pageAnalysed = false;
  let fetchNote: string | null = null;
  let pageExcerpt: string | null = null;

  if (!target) {
    for (const s of ["fetch", "page", "cloaking", "reputation"] as const) stage(s, "not_applicable", null);
  } else {
    stage("fetch", "running", null, "Fetching the page as crawler, desktop and mobile browsers…");
    stage("reputation", "running", null, "Looking up VirusTotal…");

    const profileNames: ProfileName[] = ["crawler", "desktop", "mobile"];
    const [fetched, reputation] = await Promise.all([
      Promise.all(profileNames.map(p => fetchProfile(target!, p, deps))),
      lookupVirusTotal(target.href, target.hostname, deps.config.virustotalApiKey, deps.fetchImpl)
    ]);

    // Fetch coverage
    report.profiles = fetched.map(f => f.observation);
    const okCount = report.profiles.filter(p => p.ok).length;
    if (okCount === 0) {
      fetchNote = report.profiles[0]?.error ?? "The page could not be fetched.";
      stage("fetch", "failed", fetchNote);
    } else {
      stage("fetch", okCount === 3 ? "complete" : "partial", okCount === 3 ? null : `${3 - okCount} of 3 profiles failed.`);
    }

    // Reputation
    report.reputation = reputation;
    signals.push(...reputationSignals(reputation));
    const repNote: Record<typeof reputation.status, [StageState, string | null]> = {
      ok: ["complete", reputation.scope === "domain" ? "No report for the exact URL; used the domain report." : null],
      not_found: ["complete", "VirusTotal has no report for this URL or domain."],
      not_configured: ["skipped", "VirusTotal is not configured. Set VIRUSTOTAL_API_KEY to enable reputation lookups."],
      rate_limited: ["failed", reputation.error],
      error: ["failed", reputation.error]
    };
    stage("reputation", ...repNote[reputation.status]);

    // Page
    const usable = fetched.filter(f => f.observation.ok);
    if (!usable.length) {
      stage("page", "skipped", "No page content to analyse.");
    } else {
      stage("page", "running", null);
      let botChallenges = 0;
      for (const f of usable) {
        const obs = f.observation;
        const finalUrl = new URL(obs.finalUrl!);
        const disposition = String(f.headers?.["content-disposition"] ?? "");
        if ((obs.contentType && EXECUTABLE_TYPES.test(obs.contentType)) || /attachment;.*\.(exe|msi|scr|apk|dmg|jar|hta|bat|ps1|vbs|iso|zip|rar|7z)\b/i.test(disposition)) {
          signals.push({
            id: "page.serves_executable", category: "page", severity: "high",
            title: "Link downloads a file instead of showing a page",
            detail: "Opening this link starts a download of an executable or archive. Unexpected downloads are a primary malware delivery method.",
            evidence: [obs.contentType ?? "", disposition].filter(Boolean)
          });
        }
        if (f.html) {
          const page = analyzePage(f.html, finalUrl);
          obs.title = page.title;
          obs.forms = page.forms;
          signals.push(...page.signals);
          if (page.isBotChallenge) botChallenges++;
          else pageAnalysed = true;
          if (!pageExcerpt || obs.profile === "desktop") pageExcerpt = page.text.slice(0, 2000);
        }
        if (obs.tlsError) {
          signals.push({
            id: "page.invalid_certificate", category: "page", severity: "medium",
            title: "Invalid HTTPS certificate",
            detail: `The site's certificate failed validation (${obs.tlsError}). Browsers would show a full-page warning.`,
            evidence: [obs.tlsError]
          });
        }
      }

      // Redirect analysis on the desktop (or first successful) profile.
      const primary = usable.find(f => f.observation.profile === "desktop") ?? usable[0];
      const finalUrl = new URL(primary.observation.finalUrl!);
      const inputDomain = report.url!.registrableDomain;
      const finalDomain = registrableDomainOf(finalUrl.hostname);
      const hopDomains = new Set(primary.observation.redirects.map(r => registrableDomainOf(new URL(r.url).hostname)));
      if (finalDomain !== inputDomain) {
        signals.push({
          id: "redirect.offsite", category: "redirect", severity: hopDomains.size >= 3 ? "medium" : "info",
          title: hopDomains.size >= 3 ? `Bounces through ${hopDomains.size} domains before landing` : `Link leads to ${finalDomain ?? finalUrl.hostname}`,
          detail: hopDomains.size >= 3
            ? "Long redirect chains across unrelated domains are typical of malvertising and traffic-distribution systems."
            : `The link redirected away from ${inputDomain ?? report.url!.hostname} to ${finalDomain ?? finalUrl.hostname}.`,
          evidence: [...primary.observation.redirects.map(r => `${r.status} ${r.url}`), `→ ${finalUrl.href}`].slice(-6)
        });
        // Static checks on where the link actually lands.
        signals.push(...analyzeUrl(finalUrl).filter(s => s.severity !== "info"));
      }

      if (pageAnalysed) {
        stage("page", "complete", null, `Analysed ${usable.length} page response${usable.length === 1 ? "" : "s"}.`);
      } else if (botChallenges) {
        stage("page", "partial", "The site served a bot-protection challenge, so the real content wasn't visible.");
      } else {
        stage("page", "partial", "The response wasn't an HTML page.");
      }
    }

    // Cloaking
    if (usable.length >= 2) {
      signals.push(...compareProfiles(report.profiles));
      stage("cloaking", "complete", null);
    } else {
      stage("cloaking", "skipped", "Needs at least two successful profile fetches.");
    }
  }

  // --- Verdict --------------------------------------------------------------
  const final = sortSignals(dedupeSignals(signals));
  const messageOnly = !target && Boolean(report.input.message);
  const sufficientCoverage = messageOnly || pageAnalysed || report.reputation?.status === "ok";
  report.signals = final;
  report.score = riskScore(final);
  report.verdict = verdictFor(report.score, final, { sufficientCoverage });
  report.recommendations = recommendationsFor(report.verdict, final);
  report.summary = buildSummary(report, final, fetchNote);

  // --- AI summary (advisory; never changes the score) -----------------------
  if (deps.config.gemini.apiKey) {
    stage("ai", "running", null, "Writing an AI summary…");
    report.ai = await summarizeWithGemini(report, pageExcerpt, deps.config.gemini.apiKey, deps.config.gemini.model, deps.fetchImpl);
    stage("ai", report.ai.status === "ok" ? "complete" : "failed", report.ai.error);
  } else {
    stage("ai", "skipped", "AI summary is off. Set GEMINI_API_KEY to enable it.");
  }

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
