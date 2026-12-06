import { NextResponse } from "next/server";
import {
  checkGeminiReachability,
  getConfiguredGeminiModel,
} from "@/lib/ai/gemini";
import { validateProductionConfig } from "@/lib/config/env";
import {
  checkRedisReachability,
  getRateLimitStoreMode,
} from "@/lib/security/rate-limit";

export async function GET() {
  const config = validateProductionConfig();
  const [geminiStatus, redisStatus] = await Promise.all([
    checkGeminiReachability(),
    checkRedisReachability(),
  ]);

  const rateLimitingMode = getRateLimitStoreMode();
  const isOperational =
    geminiStatus.reachable === "reachable" &&
    (!config.isProduction ||
      (config.valid && redisStatus.reachable === "reachable"));

  return NextResponse.json(
    {
      status: isOperational ? "operational" : "degraded",
      service: "SCAM SHIELD AI",
      timestamp: new Date().toISOString(),
      environment: config.isProduction ? "production" : "non-production",
      capabilities: {
        deterministicEngine: true,
        geminiConfigured: geminiStatus.configured,
        geminiReachable: geminiStatus.reachable,
        geminiDetail: geminiStatus.detail,
        geminiModel: geminiStatus.configured ? getConfiguredGeminiModel() : null,
        redisConfigured: redisStatus.configured,
        redisReachable: redisStatus.reachable,
        rateLimitingMode,
        reportSigningValid: !config.missingRequired.includes("REPORT_SIGNING_SECRET") &&
          !config.invalidFormat.some((f) => f.startsWith("REPORT_SIGNING_SECRET")),
        safeBrowsingConfigured: config.optionalConfigured.googleSafeBrowsing,
        productionConfigValid: config.valid,
        missingRequiredConfig: config.missingRequired,
        invalidConfigFormat: config.invalidFormat,
      },
    },
    { status: 200 }
  );
}
