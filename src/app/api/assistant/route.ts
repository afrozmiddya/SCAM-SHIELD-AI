import { NextResponse } from "next/server";
import { runAssistantFollowUp } from "@/lib/ai/gemini";
import {
  buildRateLimitHeaders,
  checkRateLimit,
  getClientIp,
} from "@/lib/security/rate-limit";
import { verifyReportContextSignature } from "@/lib/security/report-signature";
import { assistantRequestSchema } from "@/lib/validation/schemas";

const MAX_BODY_BYTES = 32 * 1024;
const ASSISTANT_RATE_LIMIT = 30;
const ASSISTANT_WINDOW_SECONDS = 60;

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const rl = await checkRateLimit(
    "assistant",
    ip,
    ASSISTANT_RATE_LIMIT,
    ASSISTANT_WINDOW_SECONDS
  );
  const rlHeaders = buildRateLimitHeaders(rl);

  if (!rl.allowed) {
    return NextResponse.json(
      {
        error: "Assistant rate limit exceeded. Please wait a moment.",
        code: "RATE_LIMIT_EXCEEDED",
      },
      { status: 429, headers: rlHeaders }
    );
  }

  const contentLength = Number(request.headers.get("content-length") ?? "0");
  if (contentLength > MAX_BODY_BYTES) {
    return NextResponse.json(
      {
        error: "Request payload exceeds maximum allowed size (32 KB).",
        code: "PAYLOAD_TOO_LARGE",
      },
      { status: 413, headers: rlHeaders }
    );
  }

  let rawBodyText: string;
  try {
    rawBodyText = await request.text();
  } catch {
    return NextResponse.json(
      { error: "Unable to read request body.", code: "INVALID_BODY" },
      { status: 400, headers: rlHeaders }
    );
  }

  if (Buffer.byteLength(rawBodyText, "utf8") > MAX_BODY_BYTES) {
    return NextResponse.json(
      {
        error: "Request payload exceeds maximum allowed size (32 KB).",
        code: "PAYLOAD_TOO_LARGE",
      },
      { status: 413, headers: rlHeaders }
    );
  }

  let body: unknown;
  try {
    body = JSON.parse(rawBodyText);
  } catch {
    return NextResponse.json(
      { error: "Malformed JSON request body.", code: "INVALID_JSON" },
      { status: 400, headers: rlHeaders }
    );
  }

  const parsed = assistantRequestSchema.safeParse(body);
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

  const isSignatureValid = verifyReportContextSignature(
    parsed.data.report,
    parsed.data.integrityToken
  );

  if (!isSignatureValid) {
    return NextResponse.json(
      {
        error:
          "Report integrity verification failed. Please re-run the scan to generate a server-signed report before using the assistant.",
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
