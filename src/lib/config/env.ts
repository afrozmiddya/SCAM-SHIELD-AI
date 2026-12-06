export interface ConfigValidationResult {
  isProduction: boolean;
  valid: boolean;
  missingRequired: string[];
  invalidFormat: string[];
  optionalConfigured: {
    googleSafeBrowsing: boolean;
    reportSigningPrevious: boolean;
  };
}

export function isProductionEnv(): boolean {
  return (
    process.env.NODE_ENV === "production" ||
    process.env.VERCEL_ENV === "production"
  );
}

export function isEmergencyMemoryRateLimitAllowed(): boolean {
  return process.env.RATE_LIMIT_ALLOW_IN_MEMORY_FALLBACK === "true";
}

export function validateProductionConfig(): ConfigValidationResult {
  const isProd = isProductionEnv();
  const missingRequired: string[] = [];
  const invalidFormat: string[] = [];

  const geminiKey = process.env.GEMINI_API_KEY?.trim();
  const signingSecret = process.env.REPORT_SIGNING_SECRET?.trim();
  const redisUrl = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const redisToken = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();
  const prevSecret = process.env.REPORT_SIGNING_SECRET_PREVIOUS?.trim();

  if (!geminiKey) missingRequired.push("GEMINI_API_KEY");
  if (!signingSecret) {
    missingRequired.push("REPORT_SIGNING_SECRET");
  } else if (signingSecret.length < 32) {
    invalidFormat.push("REPORT_SIGNING_SECRET (must be at least 32 characters)");
  }

  if (!redisUrl) {
    missingRequired.push("UPSTASH_REDIS_REST_URL");
  } else if (!/^https:\/\/.+/.test(redisUrl)) {
    invalidFormat.push("UPSTASH_REDIS_REST_URL (must be an https:// URL)");
  }

  if (!redisToken) {
    missingRequired.push("UPSTASH_REDIS_REST_TOKEN");
  }

  if (prevSecret && prevSecret.length < 32) {
    invalidFormat.push(
      "REPORT_SIGNING_SECRET_PREVIOUS (must be at least 32 characters when set)"
    );
  }

  return {
    isProduction: isProd,
    valid: missingRequired.length === 0 && invalidFormat.length === 0,
    missingRequired,
    invalidFormat,
    optionalConfigured: {
      googleSafeBrowsing: Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()),
      reportSigningPrevious: Boolean(prevSecret),
    },
  };
}
