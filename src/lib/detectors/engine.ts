import type {
  AnalysisRequestPayload,
  AttackTechnique,
  ConfidenceLevel,
  DeterministicAnalysisResult,
  RecommendedAction,
  RiskClassification,
  SuspiciousPhrase,
} from "@/lib/types/threat";
import { inspectEmailContent } from "./email";
import { inspectMessageText } from "./message";
import { checkGoogleSafeBrowsing } from "./safe-browsing";
import { inspectUrlStructure, normalizeAndValidateUrl } from "./url";

export class MalformedInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MalformedInputError";
  }
}

function dedupePhrases(items: SuspiciousPhrase[]): SuspiciousPhrase[] {
  const seen = new Set<string>();
  return items.filter((item) => {
    const key = item.phrase.toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function dedupeTechniques(items: AttackTechnique[]): AttackTechnique[] {
  const seen = new Set<string>();
  return items.filter((item) => {
    const key = item.name.toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function dedupeActions(items: RecommendedAction[]): RecommendedAction[] {
  const seen = new Set<string>();
  return items.filter((item) => {
    const key = item.action.toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function classifyRiskScore(
  score: number,
  insufficientEvidence: boolean
): RiskClassification {
  if (insufficientEvidence) return "Insufficient evidence";
  if (score >= 75) return "Critical";
  if (score >= 50) return "High";
  if (score >= 25) return "Medium";
  return "Low";
}

export function computeHeuristicConfidence(
  result: DeterministicAnalysisResult
): { level: ConfidenceLevel; rationale: string } {
  if (result.insufficientEvidence) {
    return {
      level: "Low",
      rationale:
        "Confidence is low because the supplied artifact lacks enough context, URLs, or headers for decisive verification.",
    };
  }
  const observedCount = result.evidence.filter((e) => e.source === "observed").length;
  if (observedCount >= 3 || result.safeBrowsing.status === "flagged") {
    return {
      level: "High",
      rationale: `High confidence based on ${observedCount} directly observed structural/lexical indicators.`,
    };
  }
  if (observedCount >= 1) {
    return {
      level: "Medium",
      rationale:
        "Moderate confidence from observed structural signals, bounded by the lack of live host or header verification.",
    };
  }
  return {
    level: "Low",
    rationale:
      "Low confidence: no overt scam patterns matched statically, but external infrastructure and sender intent remain unverified.",
  };
}

export function summarizeSubmittedInput(payload: AnalysisRequestPayload): string {
  if (payload.type === "url") {
    return payload.url.slice(0, 180);
  }
  if (payload.type === "message") {
    return payload.message.replace(/\s+/g, " ").trim().slice(0, 180);
  }
  const parts = [
    payload.subject ? `Subject: ${payload.subject}` : "",
    payload.sender ? `From: ${payload.sender}` : "",
    payload.body.replace(/\s+/g, " ").trim(),
  ].filter(Boolean);
  return parts.join(" | ").slice(0, 200);
}

export async function runDeterministicAnalysis(
  payload: AnalysisRequestPayload
): Promise<DeterministicAnalysisResult> {
  if (payload.type === "url") {
    const norm = normalizeAndValidateUrl(payload.url);
    if (!norm.valid || !norm.parsed || !norm.normalizedUrl) {
      throw new MalformedInputError(
        norm.error ?? "Invalid or malformed URL input."
      );
    }

    const urlInspection = inspectUrlStructure(norm.parsed, norm.assumedScheme);
    const safeBrowsing = await checkGoogleSafeBrowsing([norm.normalizedUrl]);

    let baselineScore = urlInspection.score;
    const evidence = [...urlInspection.evidence];
    const limitations = [...urlInspection.limitations];

    if (safeBrowsing.status === "flagged") {
      baselineScore = Math.min(100, baselineScore + 50);
      evidence.unshift({
        id: "safe-browsing-flagged",
        title: "Google Safe Browsing Threat Match",
        detail: `Google Safe Browsing flagged this URL: ${safeBrowsing.matches.join(", ")}.`,
        source: "observed",
        severity: "critical",
        category: "Reputation Blocklist",
      });
    } else if (safeBrowsing.status !== "clean") {
      limitations.push(safeBrowsing.detail);
    }

    return {
      normalizedUrl: norm.normalizedUrl,
      baselineScore,
      insufficientEvidence: false,
      evidence,
      suspiciousPhrases: dedupePhrases(urlInspection.suspiciousPhrases),
      attackTechniques: dedupeTechniques(urlInspection.attackTechniques),
      manipulationVectors: urlInspection.manipulationVectors,
      recommendedActions: dedupeActions(urlInspection.recommendedActions),
      limitations: Array.from(new Set(limitations)),
      extractedIndicators: {
        urls: [norm.normalizedUrl],
        domains: [urlInspection.hostname],
        emails: [],
        phones: [],
        paymentHandles: [],
      },
      safeBrowsing,
    };
  }

  if (payload.type === "message") {
    const msg = inspectMessageText(payload.message, {
      channel: payload.channel,
      senderLabel: payload.senderLabel,
    });
    const safeBrowsing = await checkGoogleSafeBrowsing(msg.extractedIndicators.urls);
    const evidence = [...msg.evidence];
    const limitations = [...msg.limitations];
    let baselineScore = msg.score;

    if (safeBrowsing.status === "flagged") {
      baselineScore = Math.min(100, baselineScore + 45);
      evidence.unshift({
        id: "safe-browsing-msg-flagged",
        title: "Embedded URL Flagged by Google Safe Browsing",
        detail: `Google Safe Browsing matched embedded URL(s): ${safeBrowsing.matches.join(", ")}.`,
        source: "observed",
        severity: "critical",
        category: "Reputation Blocklist",
      });
    } else if (msg.extractedIndicators.urls.length > 0 && safeBrowsing.status !== "clean") {
      limitations.push(safeBrowsing.detail);
    }

    return {
      baselineScore,
      insufficientEvidence: msg.insufficientEvidence,
      insufficiencyReason: msg.insufficiencyReason,
      evidence,
      suspiciousPhrases: dedupePhrases(msg.suspiciousPhrases),
      attackTechniques: dedupeTechniques(msg.attackTechniques),
      manipulationVectors: msg.manipulationVectors,
      recommendedActions: dedupeActions(msg.recommendedActions),
      limitations: Array.from(new Set(limitations)),
      extractedIndicators: msg.extractedIndicators,
      safeBrowsing,
    };
  }

  // Email analysis
  const emailRes = inspectEmailContent({
    sender: payload.sender,
    replyTo: payload.replyTo,
    subject: payload.subject,
    body: payload.body,
    rawHeaders: payload.rawHeaders,
    attachments: payload.attachments,
  });

  const safeBrowsing = await checkGoogleSafeBrowsing(
    emailRes.extractedIndicators.urls
  );
  const evidence = [...emailRes.evidence];
  const limitations = [...emailRes.limitations];
  let baselineScore = emailRes.score;

  if (safeBrowsing.status === "flagged") {
    baselineScore = Math.min(100, baselineScore + 45);
    evidence.unshift({
      id: "safe-browsing-email-flagged",
      title: "Email Link Flagged by Google Safe Browsing",
      detail: `Google Safe Browsing matched embedded URL(s): ${safeBrowsing.matches.join(", ")}.`,
      source: "observed",
      severity: "critical",
      category: "Reputation Blocklist",
    });
  } else if (
    emailRes.extractedIndicators.urls.length > 0 &&
    safeBrowsing.status !== "clean"
  ) {
    limitations.push(safeBrowsing.detail);
  }

  return {
    baselineScore,
    insufficientEvidence: emailRes.insufficientEvidence,
    insufficiencyReason: emailRes.insufficiencyReason,
    evidence,
    suspiciousPhrases: dedupePhrases(emailRes.suspiciousPhrases),
    attackTechniques: dedupeTechniques(emailRes.attackTechniques),
    manipulationVectors: emailRes.manipulationVectors,
    recommendedActions: dedupeActions(emailRes.recommendedActions),
    limitations: Array.from(new Set(limitations)),
    extractedIndicators: emailRes.extractedIndicators,
    safeBrowsing,
  };
}
