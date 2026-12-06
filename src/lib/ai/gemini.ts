import { GoogleGenAI } from "@google/genai";
import {
  classifyRiskScore,
  computeHeuristicConfidence,
  summarizeSubmittedInput,
} from "@/lib/detectors/engine";
import type {
  AnalysisRequestPayload,
  DeterministicAnalysisResult,
  EvidenceItem,
  ThreatReport,
} from "@/lib/types/threat";
import {
  aiInvestigationOutputSchema,
  assistantRequestSchema,
} from "@/lib/validation/schemas";
import {
  AI_RESPONSE_JSON_SCHEMA,
  ASSISTANT_SYSTEM_PROMPT,
  INVESTIGATION_SYSTEM_PROMPT,
  buildInvestigationUserPrompt,
} from "./prompts";
import type { z } from "zod";

const DEFAULT_MODEL = "gemini-2.5-flash";

export function getConfiguredGeminiModel(): string {
  return process.env.GEMINI_MODEL?.trim() || DEFAULT_MODEL;
}

export function isGeminiConfigured(): boolean {
  return Boolean(process.env.GEMINI_API_KEY?.trim());
}

function buildFallbackReport(
  id: string,
  payload: AnalysisRequestPayload,
  deterministic: DeterministicAnalysisResult,
  aiError?: string
): ThreatReport {
  const riskClassification = classifyRiskScore(
    deterministic.baselineScore,
    deterministic.insufficientEvidence
  );
  const confidence = computeHeuristicConfidence(deterministic);

  const observedFacts = deterministic.evidence
    .filter((e) => e.source === "observed")
    .map((e) => `${e.title}: ${e.detail}`);
  const inferredRisks = deterministic.evidence
    .filter((e) => e.source === "inferred")
    .map((e) => `${e.title}: ${e.detail}`);

  const limitations = [...deterministic.limitations];
  if (aiError) {
    limitations.unshift(
      `AI contextual synthesis unavailable (${aiError}). This report was generated solely by the deterministic detection engine.`
    );
  }

  let explanation = "";
  if (deterministic.insufficientEvidence) {
    explanation =
      deterministic.insufficiencyReason ??
      "Insufficient context or verifiable indicators were provided to determine whether this artifact is malicious or benign.";
  } else if (deterministic.baselineScore >= 50) {
    explanation = `Deterministic analysis identified ${deterministic.evidence.length} risk indicator(s) producing a baseline score of ${deterministic.baselineScore}/100 (${riskClassification}). Key observed signals indicate elevated social-engineering, spoofing, or phishing risk.`;
  } else if (deterministic.baselineScore >= 25) {
    explanation = `Deterministic analysis flagged ${deterministic.evidence.length} moderate indicator(s) (${deterministic.baselineScore}/100). Independent out-of-band verification is advised before interacting.`;
  } else {
    explanation = `Static heuristics detected no overt scam indicators (${deterministic.baselineScore}/100). However, absence of known lexical patterns does not prove safety or legitimacy—always verify unexpected requests independently.`;
  }

  return {
    id,
    createdAt: new Date().toISOString(),
    inputType: payload.type,
    submittedSummary: summarizeSubmittedInput(payload),
    rawInput: payload,
    normalizedUrl: deterministic.normalizedUrl,
    riskClassification,
    riskScore: deterministic.baselineScore,
    confidenceLevel: confidence.level,
    confidenceRationale: confidence.rationale,
    evidenceFound: deterministic.evidence,
    suspiciousPhrases: deterministic.suspiciousPhrases,
    attackTechniques: deterministic.attackTechniques,
    manipulationVectors: deterministic.manipulationVectors,
    explanation,
    observedVsInferred: {
      observedFacts:
        observedFacts.length > 0
          ? observedFacts
          : ["No high-risk lexical or structural anomalies were observed directly in the submitted text/URL."],
      inferredRisks:
        inferredRisks.length > 0
          ? inferredRisks
          : ["Intent, sender legitimacy, and destination behavior cannot be inferred purely from static inspection."],
    },
    recommendedActions: deterministic.recommendedActions,
    verificationLimitations: Array.from(new Set(limitations)),
    safeBrowsing: deterministic.safeBrowsing,
    extractedIndicators: deterministic.extractedIndicators,
    analysisMode: "heuristic-fallback",
    aiModel: null,
    aiError,
  };
}

function extractJsonText(rawText: string): string {
  const trimmed = rawText.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)\s*```/i);
  if (fenced) return fenced[1].trim();
  return trimmed;
}

export async function generateThreatReport(
  id: string,
  payload: AnalysisRequestPayload,
  deterministic: DeterministicAnalysisResult
): Promise<ThreatReport> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  const model = getConfiguredGeminiModel();

  if (!apiKey) {
    return buildFallbackReport(
      id,
      payload,
      deterministic,
      "GEMINI_API_KEY is not configured on the server"
    );
  }

  try {
    const ai = new GoogleGenAI({ apiKey });
    const prompt = buildInvestigationUserPrompt(payload, deterministic);

    const response = await ai.models.generateContent({
      model,
      contents: prompt,
      config: {
        systemInstruction: INVESTIGATION_SYSTEM_PROMPT,
        responseMimeType: "application/json",
        responseJsonSchema: AI_RESPONSE_JSON_SCHEMA,
        temperature: 0.2,
        abortSignal: AbortSignal.timeout(20000),
      },
    });

    const rawText = response.text;
    if (!rawText) {
      return buildFallbackReport(
        id,
        payload,
        deterministic,
        "Gemini returned an empty response"
      );
    }

    const parsedJson = JSON.parse(extractJsonText(rawText));
    const validated = aiInvestigationOutputSchema.safeParse(parsedJson);

    if (!validated.success) {
      return buildFallbackReport(
        id,
        payload,
        deterministic,
        "AI output failed strict Zod schema validation"
      );
    }

    const aiData = validated.data;

    // Guardrail: never allow prompt injection or LLM optimism to suppress deterministic critical/high facts
    const enforcedScore = deterministic.insufficientEvidence
      ? Math.min(aiData.riskScore, 20)
      : Math.max(deterministic.baselineScore, aiData.riskScore);

    const enforcedClassification = deterministic.insufficientEvidence
      ? "Insufficient evidence"
      : enforcedScore > aiData.riskScore
        ? classifyRiskScore(enforcedScore, false)
        : aiData.riskClassification;

    const mergedEvidence: EvidenceItem[] = [...deterministic.evidence];
    const existingTitles = new Set(
      mergedEvidence.map((e) => e.title.toLowerCase())
    );

    aiData.additionalEvidence.forEach((ev, idx) => {
      if (!existingTitles.has(ev.title.toLowerCase())) {
        mergedEvidence.push({
          id: `ai-ev-${idx + 1}`,
          ...ev,
        });
      }
    });

    const mergedPhrases = [...deterministic.suspiciousPhrases];
    const seenPhrase = new Set(
      mergedPhrases.map((p) => p.phrase.toLowerCase())
    );
    for (const phrase of aiData.suspiciousPhrases) {
      if (!seenPhrase.has(phrase.phrase.toLowerCase())) {
        mergedPhrases.push(phrase);
        seenPhrase.add(phrase.phrase.toLowerCase());
      }
    }

    const mergedTechniques = [...deterministic.attackTechniques];
    const seenTech = new Set(mergedTechniques.map((t) => t.name.toLowerCase()));
    for (const tech of aiData.attackTechniques) {
      if (!seenTech.has(tech.name.toLowerCase())) {
        mergedTechniques.push(tech);
        seenTech.add(tech.name.toLowerCase());
      }
    }

    const mergedActions = [...deterministic.recommendedActions];
    const seenAction = new Set(mergedActions.map((a) => a.action.toLowerCase()));
    for (const act of aiData.recommendedActions) {
      if (!seenAction.has(act.action.toLowerCase())) {
        mergedActions.push(act);
        seenAction.add(act.action.toLowerCase());
      }
    }

    const mergedVectors =
      aiData.manipulationVectors.length > 0
        ? aiData.manipulationVectors
        : deterministic.manipulationVectors;

    const mergedLimitations = Array.from(
      new Set([
        ...deterministic.limitations,
        ...aiData.verificationLimitations,
      ])
    );

    return {
      id,
      createdAt: new Date().toISOString(),
      inputType: payload.type,
      submittedSummary: summarizeSubmittedInput(payload),
      rawInput: payload,
      normalizedUrl: deterministic.normalizedUrl,
      riskClassification: enforcedClassification,
      riskScore: enforcedScore,
      confidenceLevel: aiData.confidenceLevel,
      confidenceRationale: aiData.confidenceRationale,
      evidenceFound: mergedEvidence,
      suspiciousPhrases: mergedPhrases,
      attackTechniques: mergedTechniques,
      manipulationVectors: mergedVectors,
      explanation: aiData.explanation,
      observedVsInferred: {
        observedFacts: aiData.observedFacts,
        inferredRisks: aiData.inferredRisks,
      },
      recommendedActions: mergedActions,
      verificationLimitations: mergedLimitations,
      safeBrowsing: deterministic.safeBrowsing,
      extractedIndicators: deterministic.extractedIndicators,
      analysisMode: "gemini-hybrid",
      aiModel: model,
    };
  } catch (err) {
    const reason =
      err instanceof Error ? err.message : "Unknown Gemini API error";
    return buildFallbackReport(id, payload, deterministic, reason);
  }
}

export async function runAssistantFollowUp(
  input: z.infer<typeof assistantRequestSchema>
): Promise<{
  answer: string;
  mode: "gemini" | "fallback";
  model: string | null;
  error?: string;
}> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  const model = getConfiguredGeminiModel();

  if (!apiKey) {
    return {
      mode: "fallback",
      model: null,
      error: "GEMINI_API_KEY is not configured.",
      answer: `AI Investigation Assistant is running in offline guidance mode because GEMINI_API_KEY is not configured on the server.\n\nBased on this report (${input.report.riskClassification}, ${input.report.riskScore}/100): ${input.report.explanation}\n\nKey recommended action: ${input.report.recommendedActions[0]?.action ?? "Verify the request independently through official channels."}`,
    };
  }

  try {
    const ai = new GoogleGenAI({ apiKey });
    const historyTranscript = (input.history ?? [])
      .map((m) => `${m.role.toUpperCase()}: ${m.content}`)
      .join("\n");

    const prompt = `Investigation Report Context:
${JSON.stringify(input.report, null, 2)}

${historyTranscript ? `Conversation History:\n${historyTranscript}\n` : ""}
User Question:
${input.question}`;

    const response = await ai.models.generateContent({
      model,
      contents: prompt,
      config: {
        systemInstruction: ASSISTANT_SYSTEM_PROMPT,
        temperature: 0.3,
        abortSignal: AbortSignal.timeout(15000),
      },
    });

    const text = response.text?.trim();
    if (!text) {
      throw new Error("Empty response from Gemini assistant");
    }

    return {
      answer: text,
      mode: "gemini",
      model,
    };
  } catch (err) {
    const reason =
      err instanceof Error ? err.message : "Unknown Gemini API error";
    return {
      mode: "fallback",
      model: null,
      error: reason,
      answer: `I couldn't reach the Gemini AI service right now (${reason}). Here is what the verified investigation report indicates:\n\n• Risk Level: ${input.report.riskClassification} (${input.report.riskScore}/100, ${input.report.confidenceLevel} confidence)\n• Core Summary: ${input.report.explanation}\n• Next Step: ${input.report.recommendedActions[0]?.action ?? "Avoid clicking links or sharing sensitive details until independently verified."}`,
    };
  }
}
