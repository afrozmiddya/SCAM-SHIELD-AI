import { NextResponse } from "next/server";
import {
  checkGeminiReachability,
  getConfiguredGeminiModel,
} from "@/lib/ai/gemini";
import { getRateLimitStoreMode } from "@/lib/security/rate-limit";

export async function GET() {
  const geminiStatus = await checkGeminiReachability();
  const safeBrowsingConfigured = Boolean(
    process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()
  );

  const overallStatus =
    geminiStatus.reachable === "reachable" ? "operational" : "degraded";

  return NextResponse.json(
    {
      status: overallStatus,
      service: "SCAM SHIELD AI",
      timestamp: new Date().toISOString(),
      capabilities: {
        deterministicEngine: true,
        geminiConfigured: geminiStatus.configured,
        geminiReachable: geminiStatus.reachable,
        geminiDetail: geminiStatus.detail,
        geminiModel: geminiStatus.configured ? getConfiguredGeminiModel() : null,
        safeBrowsingConfigured,
        rateLimitingMode: getRateLimitStoreMode(),
      },
    },
    { status: 200 }
  );
}
