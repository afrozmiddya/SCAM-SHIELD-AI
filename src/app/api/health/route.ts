import { NextResponse } from "next/server";
import { getConfiguredGeminiModel, isGeminiConfigured } from "@/lib/ai/gemini";

export async function GET() {
  return NextResponse.json(
    {
      status: "operational",
      service: "SCAM SHIELD AI",
      timestamp: new Date().toISOString(),
      capabilities: {
        deterministicEngine: true,
        geminiAI: isGeminiConfigured(),
        geminiModel: isGeminiConfigured() ? getConfiguredGeminiModel() : null,
        safeBrowsing: Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()),
      },
    },
    { status: 200 }
  );
}
