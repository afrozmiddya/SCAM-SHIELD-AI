import { NextResponse } from "next/server";
import { runAssistantFollowUp } from "@/lib/ai/gemini";
import { readJsonBodyWithLimit } from "@/lib/security/body-limit";
import {
  buildRateLimitHeaders,
  checkRateLimit,
  resolveClientIdentity,
} from "@/lib/security/rate-limit";
import {
  SigningConfigurationError,
  verifyReportContextSignature,
} from "@/lib/security/report-signature";
import { assistantRequestSchema } from "@/lib/validation/schemas";

const MAX_BODY_BYTES = 32 * 1024;
const ASSISTANT_RATE_LIMIT = 30;
const ASSISTANT_WINDOW_SECONDS = 60;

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
    "assistant",
    identity.id,
    ASSISTANT_RATE_LIMIT,
    ASSISTANT_WINDOW_SECONDS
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
        error: "Assistant rate limit exceeded. Please wait a moment.",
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

  const parsed = assistantRequestSchema.safeParse(bodyResult.data);
  if (!parsed.success) {
    return NextResponse.json(
      {
        error:
          parsed.error.issues[0]?.message ??
          "Invalid assistant request parameters.",
        code: "VALIDATION_ERROR",
      },
      { status: 400, headers: rlHeaders }
    );
  }

  let isSignatureValid = false;
  try {
    isSignatureValid = verifyReportContextSignature(
      parsed.data.report,
      parsed.data.integrityToken
    );
  } catch (err) {
    if (err instanceof SigningConfigurationError) {
      console.error("[SCAM_SHIELD_CONFIG_ERROR] Missing or weak signing secret");
      return NextResponse.json(
        {
          error:
            "Server security configuration is incomplete. Unable to verify report integrity.",
          code: "SERVICE_MISCONFIGURED",
        },
        { status: 503, headers: rlHeaders }
      );
    }
    throw err;
  }

  if (!isSignatureValid) {
    return NextResponse.json(
      {
        error:
          "Report integrity verification failed or token expired. Please re-run the scan before using the assistant.",
        code: "INVALID_REPORT_SIGNATURE",
      },
      { status: 403, headers: rlHeaders }
    );
  }

  try {
    const reply = await runAssistantFollowUp(parsed.data);
    return NextResponse.json(reply, { status: 200, headers: rlHeaders });
  } catch (err) {
    const errCode = err instanceof Error ? err.name : "UnknownError";
    console.error(`[SCAM_SHIELD_ASSISTANT_ERROR] type=${errCode}`);
    return NextResponse.json(
      {
        error: "Unable to process assistant request.",
        code: "INTERNAL_ERROR",
      },
      { status: 500, headers: rlHeaders }
    );
  }
}
