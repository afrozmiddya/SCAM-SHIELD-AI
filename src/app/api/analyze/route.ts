import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { generateThreatReport } from "@/lib/ai/gemini";
import {
  MalformedInputError,
  runDeterministicAnalysis,
} from "@/lib/detectors/engine";
import { readJsonBodyWithLimit } from "@/lib/security/body-limit";
import {
  buildRateLimitHeaders,
  checkRateLimit,
  resolveClientIdentity,
} from "@/lib/security/rate-limit";
import { SigningConfigurationError } from "@/lib/security/report-signature";
import { analysisRequestSchema } from "@/lib/validation/schemas";

const MAX_BODY_BYTES = 64 * 1024;
const ANALYZE_RATE_LIMIT = 20;
const ANALYZE_WINDOW_SECONDS = 60;

export async function POST(request: Request) {
  const identity = resolveClientIdentity(request);
  if (!identity.trusted || !identity.id) {
    return NextResponse.json(
      {
        error:
          "Unable to verify client network identity under the active proxy trust policy.",
        code: "CLIENT_IDENTITY_UNAVAILABLE",
      },
      { status: 503 }
    );
  }

  const rl = await checkRateLimit(
    "analyze",
    identity.id,
    ANALYZE_RATE_LIMIT,
    ANALYZE_WINDOW_SECONDS
  );
  const rlHeaders = buildRateLimitHeaders(rl);

  if (rl.unavailable) {
    return NextResponse.json(
      {
        error:
          "Distributed rate-limiting service is currently unavailable. Please retry shortly.",
        code: "RATE_LIMITER_UNAVAILABLE",
      },
      { status: 503, headers: rlHeaders }
    );
  }

  if (!rl.allowed) {
    return NextResponse.json(
      {
        error: "Rate limit exceeded. Please wait before submitting another scan.",
        code: "RATE_LIMIT_EXCEEDED",
      },
      { status: 429, headers: rlHeaders }
    );
  }

  const bodyResult = await readJsonBodyWithLimit(request, MAX_BODY_BYTES);
  if (!bodyResult.ok) {
    return NextResponse.json(
      { error: bodyResult.error, code: bodyResult.code },
      { status: bodyResult.status, headers: rlHeaders }
    );
  }

  const parsed = analysisRequestSchema.safeParse(bodyResult.data);
  if (!parsed.success) {
    return NextResponse.json(
      {
        error:
          parsed.error.issues[0]?.message ??
          "Invalid analysis request parameters.",
        code: "VALIDATION_ERROR",
        issues: parsed.error.issues.map((i) => ({
          path: i.path.join("."),
          message: i.message,
        })),
      },
      { status: 400, headers: rlHeaders }
    );
  }

  try {
    const deterministic = await runDeterministicAnalysis(parsed.data);
    const id = `inv_${crypto.randomUUID().slice(0, 12)}`;
    const report = await generateThreatReport(id, parsed.data, deterministic);

    return NextResponse.json({ report }, { status: 200, headers: rlHeaders });
  } catch (err) {
    if (err instanceof MalformedInputError) {
      return NextResponse.json(
        { error: err.message, code: "MALFORMED_INPUT" },
        { status: 400, headers: rlHeaders }
      );
    }

    if (err instanceof SigningConfigurationError) {
      console.error("[SCAM_SHIELD_CONFIG_ERROR] Missing or weak signing secret");
      return NextResponse.json(
        {
          error:
            "Server security configuration is incomplete. Unable to issue signed investigation report.",
          code: "SERVICE_MISCONFIGURED",
        },
        { status: 503, headers: rlHeaders }
      );
    }

    const errCode = err instanceof Error ? err.name : "UnknownError";
    console.error(`[SCAM_SHIELD_ANALYZE_ERROR] type=${errCode}`);
    return NextResponse.json(
      {
        error: "Internal error while processing threat investigation.",
        code: "INTERNAL_ERROR",
      },
      { status: 500, headers: rlHeaders }
    );
  }
}
