import crypto from "node:crypto";

export interface SignableReportContext {
  id: string;
  inputType: "url" | "message" | "email";
  submittedSummary: string;
  riskClassification: string;
  riskScore: number;
  confidenceLevel: string;
  explanation: string;
  evidenceFound: Array<{
    title: string;
    detail: string;
    source: "observed" | "inferred";
    severity: "critical" | "high" | "medium" | "low" | "info";
  }>;
  attackTechniques: Array<{
    name: string;
    howItManipulates: string;
  }>;
  verificationLimitations: string[];
  recommendedActions: Array<{
    priority: string;
    action: string;
  }>;
}

const EPHEMERAL_DEV_SECRET = crypto.randomBytes(32).toString("hex");

function getSigningSecret(): string {
  const configured = process.env.REPORT_SIGNING_SECRET?.trim();
  if (configured) return configured;
  const geminiKey = process.env.GEMINI_API_KEY?.trim();
  if (geminiKey) {
    return crypto
      .createHash("sha256")
      .update(`scam-shield-report-hmac:${geminiKey}`)
      .digest("hex");
  }
  return EPHEMERAL_DEV_SECRET;
}

function canonicalizeReportContext(ctx: SignableReportContext): string {
  return JSON.stringify({
    id: ctx.id,
    inputType: ctx.inputType,
    submittedSummary: ctx.submittedSummary,
    riskClassification: ctx.riskClassification,
    riskScore: ctx.riskScore,
    confidenceLevel: ctx.confidenceLevel,
    explanation: ctx.explanation,
    evidenceFound: ctx.evidenceFound.map((e) => ({
      title: e.title,
      detail: e.detail,
      source: e.source,
      severity: e.severity,
    })),
    attackTechniques: ctx.attackTechniques.map((t) => ({
      name: t.name,
      howItManipulates: t.howItManipulates,
    })),
    verificationLimitations: ctx.verificationLimitations,
    recommendedActions: ctx.recommendedActions.map((a) => ({
      priority: a.priority,
      action: a.action,
    })),
  });
}

export function signReportContext(ctx: SignableReportContext): string {
  const payload = canonicalizeReportContext(ctx);
  return crypto
    .createHmac("sha256", getSigningSecret())
    .update(payload)
    .digest("hex");
}

export function verifyReportContextSignature(
  ctx: SignableReportContext,
  token: string | undefined
): boolean {
  if (!token || !/^[a-f0-9]{64}$/i.test(token)) {
    return false;
  }
  const expected = signReportContext(ctx);
  const a = Buffer.from(expected, "hex");
  const b = Buffer.from(token.toLowerCase(), "hex");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
