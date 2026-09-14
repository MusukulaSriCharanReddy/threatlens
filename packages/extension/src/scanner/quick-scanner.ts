import { QuickScanResult } from "../types.js";

const URGENCY_PATTERNS = [
  /\burgent\b/i,
  /\bimmediate(?:ly)?\b/i,
  /\baction required\b/i,
  /\baccount (?:flagged|suspended|terminated|locked)\b/i,
  /\bprevent (?:revocation|cancellation|suspension)\b/i,
  /\bwithin \d+ (?:hours?|minutes?)\b/i,
  /\bsecurity alert\b/i,
  /\bfinal notice\b/i,
  /\bunauthorized (?:access|activity|transaction)\b/i,
  /\bcritical (?:vulnerability|patch|update)\b/i
];

const CREDENTIAL_PATTERNS = [
  /\b(?:re-)?verify (?:your )?(?:account|credentials|password|identity)\b/i,
  /\bcampus password\b/i,
  /\b(?:student|network|employee) id\b/i,
  /\b(?:pin|otp|passcode|2fa|mfa token)\b/i,
  /\blogin credentials\b/i,
  /\bre-authenticate\b/i,
  /\bconfirm your credentials\b/i,
  /\benter your (?:password|passcode|pin)\b/i,
  /\bsign-?in to verify\b/i
];

const FINANCIAL_LURE_PATTERNS = [
  /\bdisbursement\b/i,
  /\bscholarship funds?\b/i,
  /\bclaim funds\b/i,
  /\bwire transfer\b/i,
  /\b\$\d+[\d,]*(?:\.\d{2})?\b/i,
  /\bunpaid (?:departmental )?vendor invoice\b/i,
  /\bpast due\b/i,
  /\b(?:visa|amazon|apple) (?:voucher|gift card)\b/i,
  /\breward claim\b/i
];

const SUSPICIOUS_TLDS = [".xyz", ".top", ".tk", ".zip", ".click", ".rest", ".cam", ".work", ".cc"];

const PIRACY_AND_SCAM_PATTERNS = [
  /netmirror/i,
  /fmovies/i,
  /123movies/i,
  /soap2day/i,
  /putlocker/i,
  /torrent/i,
  /yts\./i,
  /rarbg/i,
  /flixtor/i,
  /free-?movie/i,
  /watch(?:online|series|free)/i,
  /stream(?:ing)?(?:site|hub|zone|online|to|hd)?/i,
  /apk(?:pure|mod|mirror|download)/i,
  /crack(?:ed|ing)?/i
];

const MALVERTISING_AND_REDIRECT_PATTERNS = [
  /\bclick allow to (?:continue|verify|watch|download|proceed)\b/i,
  /\bverify you are (?:not a robot|human)\b/i,
  /\bpress allow to confirm\b/i,
  /\byour computer is (?:infected|compromised|damaged)\b/i,
  /\b\d+ viruses? (?:found|detected)\b/i,
  /\bupdate (?:chrome|browser|flash player) to continue\b/i,
  /\bdownload will start automatically\b/i,
  /\bturn off your adblocker to proceed\b/i
];

/**
 * Analyzes visible message text and extracted links on-device without network calls.
 */
export function quickScanVisibleText(
  visibleText: string,
  extractedUrls: string[]
): { result: QuickScanResult; relevantExcerpt: string } {
  const indicators: string[] = [];
  const reasons: string[] = [];

  // Check Urgency
  const hasUrgency = URGENCY_PATTERNS.some(p => p.test(visibleText));
  if (hasUrgency) {
    indicators.push("urgency_or_coercion");
    reasons.push("Message uses urgent or coercive language demanding immediate action.");
  }

  // Check Credential requests
  const hasCredentialRequest = CREDENTIAL_PATTERNS.some(p => p.test(visibleText));
  if (hasCredentialRequest) {
    indicators.push("credential_request");
    reasons.push("Message requests account credentials, passwords, or identity verification.");
  }

  // Check Financial/Scholarship Lure
  const hasFinancialLure = FINANCIAL_LURE_PATTERNS.some(p => p.test(visibleText));
  if (hasFinancialLure) {
    indicators.push("financial_lure");
    reasons.push("Message references pending funds, scholarships, or monetary disbursement.");
  }

  // Check Malvertising / Deceptive Popups / Scareware text
  const hasMalvertisingPrompt = MALVERTISING_AND_REDIRECT_PATTERNS.some(p => p.test(visibleText));
  if (hasMalvertisingPrompt) {
    indicators.push("deceptive_redirect_or_popup_trap");
    reasons.push("Page/message presents deceptive robot verification traps, fake download triggers, or scareware alerts.");
  }

  // Check Links
  let candidateLink: string | null = null;
  let hasSuspiciousLink = false;

  for (const url of extractedUrls) {
    try {
      const parsed = new URL(url);
      const pathname = parsed.pathname.toLowerCase();
      const hostname = parsed.hostname.toLowerCase();

      const isPhishPath = [
        "/scholarship", "/login", "/signin", "/auth", "/verify",
        "/credential-harvest", "/fake-update", "/payment-fraud", "/qr-phish", "/brand-clone"
      ].some(p => pathname.includes(p));

      const isPiracyOrScamSite = PIRACY_AND_SCAM_PATTERNS.some(p => p.test(hostname));
      const isSuspiciousTld = SUSPICIOUS_TLDS.some(tld => hostname.endsWith(tld));
      const isRawIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);

      if (isPiracyOrScamSite) {
        hasSuspiciousLink = true;
        candidateLink = url;
        indicators.push("piracy_scam_popunder_vector");
        reasons.push(`Domain '${hostname}' matches high-risk piracy/streaming network patterns known for aggressive popups, click-jacking, and forced redirects.`);
        break;
      } else if (isPhishPath || isSuspiciousTld || isRawIp) {
        hasSuspiciousLink = true;
        candidateLink = url;
        indicators.push("credential_collection_link");
        reasons.push(
          isRawIp
            ? `Destination link uses raw IP address instead of domain: ${hostname}`
            : isSuspiciousTld
            ? `Destination link uses high-risk TLD (${hostname})`
            : `Destination link targets a credential login endpoint: ${parsed.pathname}`
        );
        break;
      } else if (!candidateLink) {
        candidateLink = url;
      }
    } catch {
      // malformed URL
    }
  }

  // Formulate Verdict and Next Step
  let verdict: QuickScanResult["verdict"] = "benign";
  let confidence: QuickScanResult["confidence"] = "low";
  let recommendedNextStep = "No immediate risk observed. Proceed normally.";

  if (indicators.includes("piracy_scam_popunder_vector") || hasMalvertisingPrompt) {
    verdict = "concerning";
    confidence = "high";
    recommendedNextStep = "High risk of malicious popups and chained redirects. Do not click media players, allow notifications, or download files.";
  } else if (hasCredentialRequest && (hasUrgency || hasSuspiciousLink || hasFinancialLure)) {
    verdict = "concerning";
    confidence = hasSuspiciousLink ? "high" : "medium";
    recommendedNextStep = "Do not click link or enter credentials. Click 'Investigate' for deep ThreatLens analysis.";
  } else if (hasUrgency && candidateLink) {
    verdict = "concerning";
    confidence = "medium";
    recommendedNextStep = "Review destination before clicking. Click 'Investigate' to verify destination safely.";
  } else if (indicators.length === 0) {
    verdict = "benign";
    confidence = "high";
    reasons.push("Standard informational content with no credential or urgency requests.");
    recommendedNextStep = "No concerning behavior observed.";
  } else {
    verdict = "inconclusive";
    confidence = "low";
    reasons.push("Some unusual patterns detected, but insufficient evidence of a threat.");
    recommendedNextStep = "Exercise standard caution with unverified links.";
  }

  // Extract ONLY the relevant excerpt (sentence or window containing flagged terms or links)
  const relevantExcerpt = extractMinimalExcerpt(visibleText, candidateLink);

  return {
    result: {
      verdict,
      confidence,
      indicators,
      reasons,
      candidateLink,
      recommendedNextStep
    },
    relevantExcerpt
  };
}

/**
 * Extracts a concise snippet centered around the triggered indicator or link,
 * strictly avoiding sending the entire message or unrelated paragraphs.
 */
function extractMinimalExcerpt(text: string, candidateLink: string | null): string {
  if (!text) return "";

  // Split into sentences
  const sentences = text.split(/(?<=[.!?])\s+/);

  // Find the sentence containing the candidate link, credential prompt, or urgency
  for (const sentence of sentences) {
    if (
      (candidateLink && sentence.includes(candidateLink)) ||
      CREDENTIAL_PATTERNS.some(p => p.test(sentence)) ||
      URGENCY_PATTERNS.some(p => p.test(sentence))
    ) {
      return sentence.trim();
    }
  }

  // Fallback to first sentence or first 160 characters
  return (sentences[0] || text.slice(0, 160)).trim();
}
