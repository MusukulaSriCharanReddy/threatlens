import { z } from "zod";
import { UuidSchema, IsoDateTimeSchema } from "./common.js";
import { CoverageStateSchema } from "./profile.js";

export const AssessmentVerdictSchema = z.enum([
  "action_concern_supported",
  "related_evidence_found",
  "expected_flow_supported",
  "more_verification_needed",
  "investigation_incomplete",
  "no_concerning_behavior_observed"
]);
export type AssessmentVerdict = z.infer<typeof AssessmentVerdictSchema>;

export const SeverityBandSchema = z.enum([
  "low",
  "medium",
  "high",
  "critical",
  "inconclusive"
]);
export type SeverityBand = z.infer<typeof SeverityBandSchema>;

export const SeveritySchema = z.object({
  index: z.number().min(0).max(100).nullable(),
  band: SeverityBandSchema,
  policyVersion: z.string().default("v1")
});
export type Severity = z.infer<typeof SeveritySchema>;

export const EvidenceStrengthSchema = z.enum([
  "unresolved",
  "inferred_concern",
  "observed_action",
  "independently_corroborated"
]);
export type EvidenceStrength = z.infer<typeof EvidenceStrengthSchema>;

export const ReasonItemSchema = z.object({
  text: z.string().min(1),
  evidenceIds: z.array(UuidSchema).default([])
});
export type ReasonItem = z.infer<typeof ReasonItemSchema>;

export const ThreatIntelVendorSchema = z.object({
  engine: z.string(),
  category: z.string(),
  result: z.string()
});
export type ThreatIntelVendor = z.infer<typeof ThreatIntelVendorSchema>;

export const ThreatIntelReportSchema = z.object({
  provider: z.enum(["virustotal", "local_heuristic"]),
  target: z.string(),
  domain: z.string(),
  stats: z.object({
    malicious: z.number().default(0),
    suspicious: z.number().default(0),
    harmless: z.number().default(0),
    undetected: z.number().default(0)
  }),
  score: z.number().min(0).max(100),
  reputation: z.number().optional(),
  threatCategories: z.array(z.string()).default([]),
  detectedBy: z.array(ThreatIntelVendorSchema).default([]),
  permalink: z.string().optional(),
  scanDate: z.string().optional()
});
export type ThreatIntelReport = z.infer<typeof ThreatIntelReportSchema>;

export const AssessmentSchema = z.object({
  analysisId: UuidSchema,
  status: z.enum(["completed", "partial", "failed", "cancelled"]),
  verdict: AssessmentVerdictSchema,
  severity: SeveritySchema,
  evidenceStrength: EvidenceStrengthSchema,
  coverage: z.record(z.string(), CoverageStateSchema),
  reasons: z.array(ReasonItemSchema),
  nextSteps: z.array(z.string()).default([]),
  limitations: z.array(z.string()).default([]),
  threatIntel: ThreatIntelReportSchema.optional(),
  createdAt: IsoDateTimeSchema
});
export type Assessment = z.infer<typeof AssessmentSchema>;
