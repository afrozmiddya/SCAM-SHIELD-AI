import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { generateThreatReport } from "@/lib/ai/gemini";
import {
  MalformedInputError,
  runDeterministicAnalysis,
} from "@/lib/detectors/engine";
import {
  buildRateLimitHeaders,
  checkRateLimit,
  getClientIp,
} from "@/lib/security/rate-limit";
import { analysisRequestSchema } from "@/lib/validation/schemas";

const MAX_BODY_BYTES = 64 * 1024;
const ANALYZE_RATE_LIMIT = 20;
const ANALYZE_WINDOW_SECONDS = 60;

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const rl = await checkRateLimit(
    "analyze",
    ip,
    ANALYZE_RATE_LIMIT,
    ANALYZE_WINDOW_SECONDS
  );
  const rlHeaders = buildRateLimitHeaders(rl);

  if (!rl.allowed) {
    return NextResponse.json(
      {
        error: "Rate limit exceeded. Please wait before submitting another scan.",
        code: "RATE_LIMIT_EXCEEDED",
      },
      { status: 429, headers: rlHeaders }
    );
  }

  const contentLength = Number(request.headers.get("content-length") ?? "0");
  if (contentLength > MAX_BODY_BYTES) {
    return NextResponse.json(
      {
        error: "Request payload exceeds maximum allowed size (64 KB).",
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
        error: "Request payload exceeds maximum allowed size (64 KB).",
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
      {
        error: "Malformed JSON request body.",
        code: "INVALID_JSON",
      },
      { status: 400, headers: rlHeaders }
    );
  }

  const parsed = analysisRequestSchema.safeParse(body);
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
        {
          error: err.message,
          code: "MALFORMED_INPUT",
        },
        { status: 400, headers: rlHeaders }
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
