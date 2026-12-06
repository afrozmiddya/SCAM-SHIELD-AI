import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { generateThreatReport } from "@/lib/ai/gemini";
import {
  MalformedInputError,
  runDeterministicAnalysis,
} from "@/lib/detectors/engine";
import { analysisRequestSchema } from "@/lib/validation/schemas";

export async function POST(request: Request) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      {
        error: "Malformed JSON request body.",
        code: "INVALID_JSON",
      },
      { status: 400 }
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
      { status: 400 }
    );
  }

  try {
    const deterministic = await runDeterministicAnalysis(parsed.data);
    const id = `inv_${crypto.randomUUID().slice(0, 12)}`;
    const report = await generateThreatReport(id, parsed.data, deterministic);

    return NextResponse.json({ report }, { status: 200 });
  } catch (err) {
    if (err instanceof MalformedInputError) {
      return NextResponse.json(
        {
          error: err.message,
          code: "MALFORMED_INPUT",
        },
        { status: 400 }
      );
    }

    console.error("Analysis route error:", err);
    return NextResponse.json(
      {
        error: "Internal error while processing threat investigation.",
        code: "INTERNAL_ERROR",
      },
      { status: 500 }
    );
  }
}
