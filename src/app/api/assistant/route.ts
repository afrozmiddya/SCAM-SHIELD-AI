import { NextResponse } from "next/server";
import { runAssistantFollowUp } from "@/lib/ai/gemini";
import { assistantRequestSchema } from "@/lib/validation/schemas";

export async function POST(request: Request) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { error: "Malformed JSON request body.", code: "INVALID_JSON" },
      { status: 400 }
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
      { status: 400 }
    );
  }

  try {
    const reply = await runAssistantFollowUp(parsed.data);
    return NextResponse.json(reply, { status: 200 });
  } catch (err) {
    console.error("Assistant route error:", err);
    return NextResponse.json(
      {
        error: "Unable to process assistant request.",
        code: "INTERNAL_ERROR",
      },
      { status: 500 }
    );
  }
}
