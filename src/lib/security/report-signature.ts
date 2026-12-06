import crypto from "node:crypto";
import { isProductionEnv } from "@/lib/config/env";

export const MIN_SECRET_LENGTH = 32;
export const DEFAULT_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_FUTURE_SKEW_MS = 60 * 1000;
const LOCAL_DEV_FALLBACK_SECRET =
  "scam-shield-local-dev-only-secret-do-not-use-in-prod-32bytes";

export class SigningConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SigningConfigurationError";
  }
}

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

function getVerificationSecrets(): { primary: string; previous: string | null } {
  const configured = process.env.REPORT_SIGNING_SECRET?.trim();
  const previous = process.env.REPORT_SIGNING_SECRET_PREVIOUS?.trim() || null;

  if (isProductionEnv()) {
    if (!configured) {
      throw new SigningConfigurationError(
        "REPORT_SIGNING_SECRET is required in production."
      );
    }
    if (configured.length < MIN_SECRET_LENGTH) {
      throw new SigningConfigurationError(
        `REPORT_SIGNING_SECRET must be at least ${MIN_SECRET_LENGTH} characters in production.`
      );
    }
    if (previous && previous.length < MIN_SECRET_LENGTH) {
      throw new SigningConfigurationError(
        `REPORT_SIGNING_SECRET_PREVIOUS must be at least ${MIN_SECRET_LENGTH} characters when set.`
      );
    }
    return { primary: configured, previous };
  }

  if (configured && configured.length < MIN_SECRET_LENGTH) {
    throw new SigningConfigurationError(
      `REPORT_SIGNING_SECRET must be at least ${MIN_SECRET_LENGTH} characters.`
    );
  }

  return {
    primary: configured || LOCAL_DEV_FALLBACK_SECRET,
    previous:
      previous && previous.length >= MIN_SECRET_LENGTH ? previous : null,
  };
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

function computeHmacHex(
  secret: string,
  issuedAtMs: number,
  canonicalPayload: string
): string {
  return crypto
    .createHmac("sha256", secret)
    .update(`v1.${issuedAtMs}.${canonicalPayload}`)
    .digest("hex");
}

function timingSafeHexEquals(aHex: string, bHex: string): boolean {
  const a = Buffer.from(aHex, "hex");
  const b = Buffer.from(bHex, "hex");
  if (a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}

export function signReportContext(
  ctx: SignableReportContext,
  issuedAtMs: number = Date.now()
): string {
  const { primary } = getVerificationSecrets();
  const canonicalPayload = canonicalizeReportContext(ctx);
  const macHex = computeHmacHex(primary, issuedAtMs, canonicalPayload);
  return `v1.${issuedAtMs}.${macHex}`;
}

export function verifyReportContextSignature(
  ctx: SignableReportContext,
  token: string | undefined,
  options?: { nowMs?: number; ttlMs?: number }
): boolean {
  if (!token) return false;

  const match = token.match(/^v1\.(\d{10,16})\.([a-f0-9]{64})$/i);
  if (!match) return false;

  const issuedAtMs = Number(match[1]);
  const providedHex = match[2].toLowerCase();
  if (!Number.isFinite(issuedAtMs)) return false;

  const nowMs = options?.nowMs ?? Date.now();
  const ttlMs = options?.ttlMs ?? DEFAULT_TOKEN_TTL_MS;

  if (issuedAtMs - nowMs > MAX_FUTURE_SKEW_MS) return false;
  if (nowMs - issuedAtMs > ttlMs) return false;

  const { primary, previous } = getVerificationSecrets();
  const canonicalPayload = canonicalizeReportContext(ctx);

  const expectedPrimary = computeHmacHex(primary, issuedAtMs, canonicalPayload);
  if (timingSafeHexEquals(expectedPrimary, providedHex)) {
    return true;
  }

  if (previous) {
    const expectedPrev = computeHmacHex(previous, issuedAtMs, canonicalPayload);
    if (timingSafeHexEquals(expectedPrev, providedHex)) {
      return true;
    }
  }

  return false;
}
