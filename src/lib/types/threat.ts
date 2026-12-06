export type InputType = "url" | "message" | "email";

export type RiskClassification =
  | "Critical"
  | "High"
  | "Medium"
  | "Low"
  | "Insufficient evidence";

export type ConfidenceLevel = "High" | "Medium" | "Low";

export type EvidenceSource = "observed" | "inferred";

export type SeverityLevel = "critical" | "high" | "medium" | "low" | "info";

export interface AttachmentMetadata {
  filename: string;
  contentType?: string;
  sizeBytes?: number;
}

export type MessageChannel =
  | "sms"
  | "whatsapp"
  | "telegram"
  | "social"
  | "other";

export type AnalysisRequestPayload =
  | {
      type: "url";
      url: string;
      context?: string;
    }
  | {
      type: "message";
      message: string;
      channel?: MessageChannel;
      senderLabel?: string;
    }
  | {
      type: "email";
      sender?: string;
      replyTo?: string;
      subject?: string;
      body: string;
      rawHeaders?: string;
      attachments?: AttachmentMetadata[];
    };

export interface EvidenceItem {
  id: string;
  title: string;
  detail: string;
  source: EvidenceSource;
  severity: SeverityLevel;
  category: string;
}

export interface SuspiciousPhrase {
  phrase: string;
  reason: string;
  technique: string;
}

export interface AttackTechnique {
  name: string;
  category: string;
  description: string;
  howItManipulates: string;
  severity: "critical" | "high" | "medium" | "low";
}

export interface ManipulationVector {
  tactic: string;
  score: number;
}

export interface RecommendedAction {
  priority: "immediate" | "short_term" | "preventive";
  action: string;
  rationale: string;
}

export interface SafeBrowsingStatus {
  checked: boolean;
  status: "clean" | "flagged" | "skipped" | "error";
  matches: string[];
  detail: string;
}

export interface ExtractedIndicators {
  urls: string[];
  domains: string[];
  emails: string[];
  phones: string[];
  paymentHandles: string[];
}

export interface ThreatReport {
  id: string;
  createdAt: string;
  inputType: InputType;
  submittedSummary: string;
  rawInput: AnalysisRequestPayload;
  normalizedUrl?: string;
  riskClassification: RiskClassification;
  riskScore: number;
  confidenceLevel: ConfidenceLevel;
  confidenceRationale: string;
  evidenceFound: EvidenceItem[];
  suspiciousPhrases: SuspiciousPhrase[];
  attackTechniques: AttackTechnique[];
  manipulationVectors: ManipulationVector[];
  explanation: string;
  observedVsInferred: {
    observedFacts: string[];
    inferredRisks: string[];
  };
  recommendedActions: RecommendedAction[];
  verificationLimitations: string[];
  safeBrowsing: SafeBrowsingStatus;
  extractedIndicators: ExtractedIndicators;
  analysisMode: "gemini-hybrid" | "heuristic-fallback";
  aiModel: string | null;
  aiError?: string;
  integrityToken?: string;
  isSyntheticSample?: boolean;
  sampleLabel?: string;
}

export interface DeterministicAnalysisResult {
  normalizedUrl?: string;
  baselineScore: number;
  insufficientEvidence: boolean;
  insufficiencyReason?: string;
  evidence: EvidenceItem[];
  suspiciousPhrases: SuspiciousPhrase[];
  attackTechniques: AttackTechnique[];
  manipulationVectors: ManipulationVector[];
  recommendedActions: RecommendedAction[];
  limitations: string[];
  extractedIndicators: ExtractedIndicators;
  safeBrowsing: SafeBrowsingStatus;
}

export interface AssistantChatMessage {
  role: "user" | "assistant";
  content: string;
  timestamp: string;
}
