import { NextResponse } from "next/server";
import {
  checkGeminiReachability,
  getConfiguredGeminiModel,
} from "@/lib/ai/gemini";
import { validateProductionConfig } from "@/lib/config/env";
import {
  checkRedisReachability,
  getRateLimitStoreMode,
  getTrustedProxyPlatform,
} from "@/lib/security/rate-limit";

export async function GET(request: Request) {
  const url = new URL(request.url);
  const probe = url.searchParams.get("probe");

  if (probe === "liveness") {
    return NextResponse.json(
      {
        status: "alive",
        probe: "liveness",
        service: "SCAM SHIELD AI",
        timestamp: new Date().toISOString(),
      },
      { status: 200 }
    );
  }

  const config = validateProductionConfig();
  const [geminiStatus, redisStatus] = await Promise.all([
    checkGeminiReachability(),
    checkRedisReachability(),
  ]);

  const rateLimitingMode = getRateLimitStoreMode();
  const isReady =
    geminiStatus.reachable === "reachable" &&
    (!config.isProduction ||
      (config.valid && redisStatus.reachable === "reachable"));

  return NextResponse.json(
    {
      status: isReady ? "operational" : "degraded",
      probe: "readiness",
      ready: isReady,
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
        trustedProxyPlatform: getTrustedProxyPlatform(),
        reportSigningValid:
          !config.missingRequired.includes("REPORT_SIGNING_SECRET") &&
          !config.invalidFormat.some((f) =>
            f.startsWith("REPORT_SIGNING_SECRET")
          ),
        safeBrowsingConfigured: config.optionalConfigured.googleSafeBrowsing,
        productionConfigValid: config.valid,
        missingRequiredConfig: config.missingRequired,
        invalidConfigFormat: config.invalidFormat,
      },
    },
    { status: isReady ? 200 : 503 }
  );
}
