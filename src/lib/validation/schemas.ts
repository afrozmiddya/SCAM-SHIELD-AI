import { z } from "zod";

export const attachmentSchema = z.object({
  filename: z
    .string()
    .trim()
    .min(1, "Attachment filename cannot be empty")
    .max(255, "Attachment filename is too long"),
  contentType: z.string().trim().max(120).optional(),
  sizeBytes: z.number().int().nonnegative().max(1024 * 1024 * 1024).optional(),
});

export const urlAnalysisInputSchema = z.object({
  type: z.literal("url"),
  url: z
    .string()
    .trim()
    .min(1, "Please enter a URL to inspect.")
    .max(2048, "URL exceeds maximum supported length of 2048 characters."),
  context: z.string().trim().max(1000).optional(),
});

export const messageAnalysisInputSchema = z.object({
  type: z.literal("message"),
  message: z
    .string()
    .trim()
    .min(1, "Please enter a message to analyze.")
    .max(12000, "Message exceeds maximum supported length of 12,000 characters."),
  channel: z
    .enum(["sms", "whatsapp", "telegram", "social", "other"])
    .optional(),
  senderLabel: z.string().trim().max(200).optional(),
});

export const emailAnalysisInputSchema = z.object({
  type: z.literal("email"),
  sender: z.string().trim().max(320).optional(),
  replyTo: z.string().trim().max(320).optional(),
  subject: z.string().trim().max(500).optional(),
  body: z
    .string()
    .trim()
    .min(1, "Please provide the email body content to analyze.")
    .max(25000, "Email body exceeds maximum supported length of 25,000 characters."),
  rawHeaders: z.string().trim().max(25000).optional(),
  attachments: z.array(attachmentSchema).max(20).optional(),
});

export const analysisRequestSchema = z.discriminatedUnion("type", [
  urlAnalysisInputSchema,
  messageAnalysisInputSchema,
  emailAnalysisInputSchema,
]);

export const riskClassificationSchema = z.enum([
  "Critical",
  "High",
  "Medium",
  "Low",
  "Insufficient evidence",
]);

export const confidenceLevelSchema = z.enum(["High", "Medium", "Low"]);

export const aiInvestigationOutputSchema = z.object({
  riskClassification: riskClassificationSchema,
  riskScore: z.number().int().min(0).max(100),
  confidenceLevel: confidenceLevelSchema,
  confidenceRationale: z.string().min(5).max(1000),
  additionalEvidence: z
    .array(
      z.object({
        title: z.string().min(2).max(160),
        detail: z.string().min(5).max(800),
        source: z.enum(["observed", "inferred"]),
        severity: z.enum(["critical", "high", "medium", "low", "info"]),
        category: z.string().min(2).max(80),
      })
    )
    .max(12),
  suspiciousPhrases: z
    .array(
      z.object({
        phrase: z.string().min(1).max(300),
        reason: z.string().min(3).max(500),
        technique: z.string().min(2).max(120),
      })
    )
    .max(15),
  attackTechniques: z
    .array(
      z.object({
        name: z.string().min(2).max(140),
        category: z.string().min(2).max(100),
        description: z.string().min(5).max(600),
        howItManipulates: z.string().min(5).max(600),
        severity: z.enum(["critical", "high", "medium", "low"]),
      })
    )
    .max(10),
  manipulationVectors: z
    .array(
      z.object({
        tactic: z.string().min(2).max(80),
        score: z.number().int().min(0).max(100),
      })
    )
    .max(8),
  explanation: z.string().min(15).max(3000),
  observedFacts: z.array(z.string().min(3).max(500)).max(12),
  inferredRisks: z.array(z.string().min(3).max(500)).max(12),
  recommendedActions: z
    .array(
      z.object({
        priority: z.enum(["immediate", "short_term", "preventive"]),
        action: z.string().min(3).max(400),
        rationale: z.string().min(3).max(600),
      })
    )
    .max(10),
  verificationLimitations: z.array(z.string().min(3).max(500)).max(10),
});

export type AIInvestigationOutput = z.infer<typeof aiInvestigationOutputSchema>;

export const assistantRequestSchema = z.object({
  question: z
    .string()
    .trim()
    .min(2, "Please enter a question about this investigation.")
    .max(1200, "Question is too long."),
  integrityToken: z.string().trim().max(128).optional(),
  report: z.object({
    id: z.string(),
    inputType: z.enum(["url", "message", "email"]),
    submittedSummary: z.string().max(1000),
    riskClassification: riskClassificationSchema,
    riskScore: z.number().min(0).max(100),
    confidenceLevel: confidenceLevelSchema,
    explanation: z.string().max(4000),
    evidenceFound: z
      .array(
        z.object({
          title: z.string(),
          detail: z.string(),
          source: z.enum(["observed", "inferred"]),
          severity: z.enum(["critical", "high", "medium", "low", "info"]),
        })
      )
      .max(25),
    attackTechniques: z
      .array(
        z.object({
          name: z.string(),
          howItManipulates: z.string(),
        })
      )
      .max(15),
    verificationLimitations: z.array(z.string()).max(15),
    recommendedActions: z
      .array(
        z.object({
          priority: z.string(),
          action: z.string(),
        })
      )
      .max(15),
  }),
  history: z
    .array(
      z.object({
        role: z.enum(["user", "assistant"]),
        content: z.string().max(2000),
      })
    )
    .max(10)
    .optional(),
});
