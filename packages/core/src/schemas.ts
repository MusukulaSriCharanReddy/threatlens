import { z } from "zod";

/* ------------------------------------------------------------------ */
/* Input                                                               */
/* ------------------------------------------------------------------ */

export const MAX_URL_LENGTH = 2048;
export const MAX_MESSAGE_LENGTH = 20_000;

export const AnalysisSourceSchema = z.enum(["web", "extension", "api"]);
export type AnalysisSource = z.infer<typeof AnalysisSourceSchema>;

export const AnalyzeRequestSchema = z
  .object({
    url: z.string().trim().max(MAX_URL_LENGTH, "URL is too long.").optional(),
    message: z.string().max(MAX_MESSAGE_LENGTH, "Message is too long.").optional(),
    source: AnalysisSourceSchema.default("api")
  })
  .transform(v => ({
    url: v.url?.trim() || undefined,
    message: v.message?.trim() || undefined,
    source: v.source
  }))
  .refine(v => Boolean(v.url || v.message), { message: "Provide a URL, a message, or both." });
export type AnalyzeRequest = z.infer<typeof AnalyzeRequestSchema>;

/* ------------------------------------------------------------------ */
/* Signals & verdicts                                                  */
/* ------------------------------------------------------------------ */

export const SeveritySchema = z.enum(["info", "low", "medium", "high", "critical"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const SignalCategorySchema = z.enum([
  "url",
  "message",
  "page",
  "redirect",
  "cloaking",
  "brand",
  "reputation"
]);
export type SignalCategory = z.infer<typeof SignalCategorySchema>;

export const SignalSchema = z.object({
  /** Stable rule identifier, e.g. `url.ip_host`. */
  id: z.string(),
  category: SignalCategorySchema,
  severity: SeveritySchema,
  title: z.string(),
  detail: z.string(),
  /** Short, already-truncated snippets that support the signal. */
  evidence: z.array(z.string()).default([])
});
export type Signal = z.infer<typeof SignalSchema>;

export const VerdictSchema = z.enum(["dangerous", "suspicious", "low_risk", "inconclusive"]);
export type Verdict = z.infer<typeof VerdictSchema>;

/* ------------------------------------------------------------------ */
/* Observations                                                        */
/* ------------------------------------------------------------------ */

export const ProfileNameSchema = z.enum(["crawler", "desktop", "mobile"]);
export type ProfileName = z.infer<typeof ProfileNameSchema>;

export const RedirectHopSchema = z.object({
  url: z.string(),
  status: z.number()
});
export type RedirectHop = z.infer<typeof RedirectHopSchema>;

export const FormSummarySchema = z.object({
  action: z.string().nullable(),
  method: z.string(),
  hasPassword: z.boolean(),
  inputTypes: z.array(z.string()),
  crossOrigin: z.boolean(),
  insecure: z.boolean()
});
export type FormSummary = z.infer<typeof FormSummarySchema>;

export const ProfileObservationSchema = z.object({
  profile: ProfileNameSchema,
  userAgent: z.string(),
  ok: z.boolean(),
  error: z.string().nullable(),
  status: z.number().nullable(),
  finalUrl: z.string().nullable(),
  redirects: z.array(RedirectHopSchema),
  contentType: z.string().nullable(),
  bytes: z.number(),
  truncated: z.boolean(),
  durationMs: z.number(),
  remoteAddress: z.string().nullable(),
  /** Set when the certificate was invalid; the page was then fetched without verification. */
  tlsError: z.string().nullable(),
  title: z.string().nullable(),
  forms: z.array(FormSummarySchema),
  /** SHA-256 of the response body, for comparison across profiles. */
  bodySha256: z.string().nullable()
});
export type ProfileObservation = z.infer<typeof ProfileObservationSchema>;

export const ReputationSchema = z.object({
  provider: z.literal("virustotal"),
  status: z.enum(["ok", "not_found", "not_configured", "rate_limited", "error"]),
  /** `url` when the exact URL was known to VirusTotal, `domain` when we fell back to the domain report. */
  scope: z.enum(["url", "domain"]).nullable(),
  stats: z
    .object({
      malicious: z.number(),
      suspicious: z.number(),
      harmless: z.number(),
      undetected: z.number()
    })
    .nullable(),
  detections: z.array(z.object({ engine: z.string(), category: z.string(), result: z.string() })),
  categories: z.array(z.string()),
  reputation: z.number().nullable(),
  lastAnalysisDate: z.string().nullable(),
  permalink: z.string().nullable(),
  error: z.string().nullable()
});
export type Reputation = z.infer<typeof ReputationSchema>;

export const AiSummarySchema = z.object({
  provider: z.literal("gemini"),
  model: z.string(),
  status: z.enum(["ok", "not_configured", "error"]),
  text: z.string().nullable(),
  error: z.string().nullable()
});
export type AiSummary = z.infer<typeof AiSummarySchema>;

export const StageNameSchema = z.enum(["url", "message", "fetch", "page", "cloaking", "reputation", "ai"]);
export type StageName = z.infer<typeof StageNameSchema>;

export const StageStateSchema = z.enum(["pending", "running", "complete", "partial", "skipped", "failed", "not_applicable"]);
export type StageState = z.infer<typeof StageStateSchema>;

export const CoverageSchema = z.record(
  StageNameSchema,
  z.object({ state: StageStateSchema, note: z.string().nullable() })
);
export type Coverage = z.infer<typeof CoverageSchema>;

export const UrlFactsSchema = z.object({
  input: z.string(),
  normalized: z.string(),
  hostname: z.string(),
  registrableDomain: z.string().nullable(),
  publicSuffix: z.string().nullable(),
  isIp: z.boolean(),
  scheme: z.string()
});
export type UrlFacts = z.infer<typeof UrlFactsSchema>;

export const MessageFactsSchema = z.object({
  length: z.number(),
  urls: z.array(z.string()),
  phoneNumbers: z.array(z.string()),
  emails: z.array(z.string()),
  cryptoAddresses: z.array(z.string())
});
export type MessageFacts = z.infer<typeof MessageFactsSchema>;

/* ------------------------------------------------------------------ */
/* Report                                                              */
/* ------------------------------------------------------------------ */

export const AnalysisStatusSchema = z.enum(["queued", "running", "completed", "failed"]);
export type AnalysisStatus = z.infer<typeof AnalysisStatusSchema>;

export const UserLabelSchema = z.enum(["confirmed_malicious", "false_positive", "benign", "needs_review"]);
export type UserLabel = z.infer<typeof UserLabelSchema>;

export const ReportSchema = z.object({
  id: z.string(),
  status: AnalysisStatusSchema,
  source: AnalysisSourceSchema,
  input: z.object({ url: z.string().nullable(), message: z.string().nullable() }),
  verdict: VerdictSchema.nullable(),
  score: z.number().min(0).max(100).nullable(),
  summary: z.string().nullable(),
  recommendations: z.array(z.string()),
  signals: z.array(SignalSchema),
  url: UrlFactsSchema.nullable(),
  message: MessageFactsSchema.nullable(),
  profiles: z.array(ProfileObservationSchema),
  reputation: ReputationSchema.nullable(),
  ai: AiSummarySchema.nullable(),
  coverage: CoverageSchema,
  error: z.string().nullable(),
  label: UserLabelSchema.nullable(),
  note: z.string().nullable(),
  createdAt: z.string(),
  completedAt: z.string().nullable(),
  durationMs: z.number().nullable()
});
export type Report = z.infer<typeof ReportSchema>;

/** Compact row for history listings. */
export const ReportSummarySchema = ReportSchema.pick({
  id: true,
  status: true,
  source: true,
  verdict: true,
  score: true,
  label: true,
  createdAt: true
}).extend({
  target: z.string(),
  signalCount: z.number()
});
export type ReportSummary = z.infer<typeof ReportSummarySchema>;

export const UpdateReportRequestSchema = z.object({
  label: UserLabelSchema.nullable().optional(),
  note: z.string().max(4000).nullable().optional()
});
export type UpdateReportRequest = z.infer<typeof UpdateReportRequestSchema>;

/* ------------------------------------------------------------------ */
/* Progress events (SSE)                                               */
/* ------------------------------------------------------------------ */

export const ProgressEventSchema = z.object({
  seq: z.number(),
  analysisId: z.string(),
  stage: StageNameSchema.or(z.literal("analysis")),
  state: StageStateSchema.or(z.enum(["queued", "completed", "failed"])),
  message: z.string(),
  at: z.string()
});
export type ProgressEvent = z.infer<typeof ProgressEventSchema>;

/* ------------------------------------------------------------------ */
/* API envelopes                                                       */
/* ------------------------------------------------------------------ */

export interface ApiError {
  error: { code: string; message: string };
}

export interface ServerInfo {
  name: "threatlens";
  version: string;
  authRequired: boolean;
  integrations: { virustotal: boolean; ai: boolean; aiModel: string | null };
  limits: { maxUrlLength: number; maxMessageLength: number };
}
