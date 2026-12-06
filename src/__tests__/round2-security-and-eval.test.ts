import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { validateProductionConfig } from "@/lib/config/env";
import { runSyntheticEvaluation } from "@/lib/evaluation/runner";
import { readJsonBodyWithLimit } from "@/lib/security/body-limit";
import { checkRateLimit, getClientIp } from "@/lib/security/rate-limit";
import {
  SigningConfigurationError,
  signReportContext,
  verifyReportContextSignature,
  type SignableReportContext,
} from "@/lib/security/report-signature";
import { POST as analyzePost } from "@/app/api/analyze/route";
import { POST as assistantPost } from "@/app/api/assistant/route";
import { GET as healthGet } from "@/app/api/health/route";

const SAMPLE_CTX: SignableReportContext = {
  id: "inv_test_123",
  inputType: "url",
  submittedSummary: "https://example.com",
  riskClassification: "Low",
  riskScore: 0,
  confidenceLevel: "Medium",
  explanation: "No static anomalies detected.",
  evidenceFound: [],
  attackTechniques: [],
  verificationLimitations: ["Static only"],
  recommendedActions: [{ priority: "preventive", action: "Verify independently" }],
};

describe("Round 2 Security, Reliability & Evaluation Audit Suite", () => {
  const originalEnv = { ...process.env };

  beforeEach(() => {
    vi.restoreAllMocks();
    process.env = { ...originalEnv };
    delete process.env.UPSTASH_REDIS_REST_URL;
    delete process.env.UPSTASH_REDIS_REST_TOKEN;
    delete process.env.RATE_LIMIT_ALLOW_IN_MEMORY_FALLBACK;
    delete process.env.REPORT_SIGNING_SECRET;
    delete process.env.REPORT_SIGNING_SECRET_PREVIOUS;
    delete process.env.GEMINI_API_KEY;
    delete process.env.VERCEL_ENV;
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    process.env = originalEnv;
  });

  describe("1. Redis Rate Limiting & Fail-Closed Production Behaviour", () => {
    it("enforces Upstash Redis pipeline counts and returns HTTP 429 when exceeded", async () => {
      vi.stubEnv("NODE_ENV", "production");
      process.env.UPSTASH_REDIS_REST_URL = "https://redis.example.upstash.io";
      process.env.UPSTASH_REDIS_REST_TOKEN = "test-redis-token";

      const fetchSpy = vi
        .spyOn(globalThis, "fetch")
        .mockResolvedValueOnce(
          new Response(
            JSON.stringify([{ result: 1 }, { result: 1 }, { result: 60 }]),
            { status: 200 }
          )
        )
        .mockResolvedValueOnce(
          new Response(
            JSON.stringify([{ result: 21 }, { result: 0 }, { result: 45 }]),
            { status: 200 }
          )
        );

      const okRes = await checkRateLimit("analyze", "203.0.113.10", 20, 60);
      expect(okRes.allowed).toBe(true);
      expect(okRes.store).toBe("upstash-redis");
      expect(okRes.remaining).toBe(19);

      const blockedRes = await checkRateLimit("analyze", "203.0.113.10", 20, 60);
      expect(blockedRes.allowed).toBe(false);
      expect(blockedRes.store).toBe("upstash-redis");
      expect(blockedRes.remaining).toBe(0);
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    });

    it("fails closed with HTTP 503 in production when Redis is missing or unreachable", async () => {
      vi.stubEnv("NODE_ENV", "production");
      vi.stubEnv("VERCEL", "1");
      process.env.REPORT_SIGNING_SECRET = "prod-secret-at-least-32-characters-long!";

      const reqMissing = new Request("http://localhost/api/analyze", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-vercel-forwarded-for": "198.51.100.77",
        },
        body: JSON.stringify({ type: "url", url: "https://example.com" }),
      });
      const resMissing = await analyzePost(reqMissing);
      expect(resMissing.status).toBe(503);
      const jsonMissing = await resMissing.json();
      expect(jsonMissing.code).toBe("RATE_LIMITER_UNAVAILABLE");
      expect(resMissing.headers.get("X-RateLimit-Store")).toBe(
        "unavailable-fail-closed"
      );

      // Redis configured but network failure
      process.env.UPSTASH_REDIS_REST_URL = "https://redis.example.upstash.io";
      process.env.UPSTASH_REDIS_REST_TOKEN = "test-redis-token";
      vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(
        new Error("Redis connection refused")
      );

      const reqDown = new Request("http://localhost/api/assistant", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-vercel-forwarded-for": "198.51.100.77",
        },
        body: JSON.stringify({ question: "Hello", report: SAMPLE_CTX }),
      });
      const resDown = await assistantPost(reqDown);
      expect(resDown.status).toBe(503);
    });

    it("supports explicit emergency memory fallback in production when explicitly enabled", async () => {
      vi.stubEnv("NODE_ENV", "production");
      process.env.RATE_LIMIT_ALLOW_IN_MEMORY_FALLBACK = "true";

      const rl = await checkRateLimit("analyze", "198.51.100.88", 5, 60);
      expect(rl.allowed).toBe(true);
      expect(rl.store).toBe("memory-emergency-fallback");
    });
  });

  describe("2. Streaming Request Body Size & Content-Type Protection", () => {
    it("rejects non-JSON Content-Type with HTTP 415", async () => {
      const req = new Request("http://localhost/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: "hello",
      });
      const res = await analyzePost(req);
      expect(res.status).toBe(415);
    });

    it("aborts and cancels stream with HTTP 413 when Content-Length is omitted or spoofed", async () => {
      let chunksPulled = 0;
      const hugeStream = new ReadableStream<Uint8Array>({
        pull(controller) {
          chunksPulled += 1;
          controller.enqueue(new Uint8Array(20 * 1024).fill(65));
          if (chunksPulled >= 10) controller.close();
        },
      });

      const req = new Request("http://localhost/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: hugeStream,
        // @ts-expect-error Node fetch RequestInit supports duplex for streams
        duplex: "half",
      });

      const result = await readJsonBodyWithLimit(req, 64 * 1024);
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.status).toBe(413);
        expect(result.code).toBe("PAYLOAD_TOO_LARGE");
      }
      // Cancelled mid-stream instead of buffering all 10 chunks (200KB)
      expect(chunksPulled).toBeLessThan(6);
    });
  });

  describe("3. Trusted Client IP & Proxy Header Hardening", () => {
    it("ignores spoofed leftmost X-Forwarded-For and prefers trusted edge headers", () => {
      vi.stubEnv("TRUSTED_PROXY_PLATFORM", "reverse-proxy");
      const spoofedReq = new Request("http://localhost/api/analyze", {
        headers: {
          "x-forwarded-for": "1.1.1.1, 203.0.113.55",
        },
      });
      expect(getClientIp(spoofedReq)).toBe("203.0.113.55");

      vi.stubEnv("VERCEL", "1");
      const vercelReq = new Request("http://localhost/api/analyze", {
        headers: {
          "x-forwarded-for": "9.9.9.9",
          "x-vercel-forwarded-for": "198.51.100.24",
        },
      });
      expect(getClientIp(vercelReq)).toBe("198.51.100.24");

      const malformedReq = new Request("http://localhost/api/analyze", {
        headers: {
          "x-vercel-forwarded-for": "evil<script>",
          "x-real-ip": "not-an-ip",
        },
      });
      expect(getClientIp(malformedReq)).toBe("untrusted-client");
    });
  });

  describe("4. Persistent HMAC Report Signing & Rotation", () => {
    it("requires strong persistent REPORT_SIGNING_SECRET in production and fails safely when missing/weak", () => {
      vi.stubEnv("NODE_ENV", "production");
      expect(() => signReportContext(SAMPLE_CTX)).toThrow(
        SigningConfigurationError
      );

      process.env.REPORT_SIGNING_SECRET = "too-short";
      expect(() => signReportContext(SAMPLE_CTX)).toThrow(
        SigningConfigurationError
      );
    });

    it("verifies persistent signatures across restarts, rejects tampering/expiry, and supports key rotation", () => {
      const oldSecret = "old-persistent-secret-at-least-32-chars!";
      const newSecret = "new-persistent-secret-at-least-32-chars!";

      vi.stubEnv("NODE_ENV", "production");
      process.env.REPORT_SIGNING_SECRET = oldSecret;

      const now = 1_700_000_000_000;
      const tokenFromOldSecret = signReportContext(SAMPLE_CTX, now);
      expect(
        verifyReportContextSignature(SAMPLE_CTX, tokenFromOldSecret, { nowMs: now })
      ).toBe(true);

      // Tampered payload rejected
      expect(
        verifyReportContextSignature(
          { ...SAMPLE_CTX, riskScore: 99 },
          tokenFromOldSecret,
          { nowMs: now }
        )
      ).toBe(false);

      // Expired token (> 24h) rejected
      expect(
        verifyReportContextSignature(SAMPLE_CTX, tokenFromOldSecret, {
          nowMs: now + 25 * 60 * 60 * 1000,
        })
      ).toBe(false);

      // Secret rotation: primary updated to newSecret, oldSecret in PREVIOUS
      process.env.REPORT_SIGNING_SECRET = newSecret;
      process.env.REPORT_SIGNING_SECRET_PREVIOUS = oldSecret;
      expect(
        verifyReportContextSignature(SAMPLE_CTX, tokenFromOldSecret, { nowMs: now })
      ).toBe(true);

      // Unknown forged secret rejected even during rotation
      const forgedToken = `v1.${now}.${"a".repeat(64)}`;
      expect(
        verifyReportContextSignature(SAMPLE_CTX, forgedToken, { nowMs: now })
      ).toBe(false);
    });
  });

  describe("5. Production Config Validation & Health Checks", () => {
    it("flags missing/weak production configuration accurately without exposing secrets", async () => {
      vi.stubEnv("NODE_ENV", "production");
      process.env.GEMINI_API_KEY = "AIza-secret-should-not-leak";
      process.env.REPORT_SIGNING_SECRET = "short";

      const cfg = validateProductionConfig();
      expect(cfg.valid).toBe(false);
      expect(cfg.missingRequired).toContain("UPSTASH_REDIS_REST_URL");
      expect(cfg.invalidFormat[0]).toContain("REPORT_SIGNING_SECRET");

      vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
        new Response("{}", { status: 200 })
      );
      const res = await healthGet(new Request("http://localhost/api/health"));
      expect(res.status).toBe(503);
      const json = await res.json();
      expect(json.status).toBe("degraded");
      expect(json.capabilities.productionConfigValid).toBe(false);
      expect(JSON.stringify(json)).not.toContain("AIza-secret");
    });
  });

  describe("6. Reproducible 230-Example Synthetic Detection Evaluation", () => {
    it("evaluates 100 scam, 100 benign, and 30 ambiguous synthetic examples and reports exact metrics", async () => {
      const metrics = await runSyntheticEvaluation();

      console.info(
        "\n[ROUND 2 EVALUATION METRICS]",
        JSON.stringify(
          {
            totalExamples: metrics.totalExamples,
            totalUniqueTemplates: metrics.totalUniqueTemplates,
            scamCount: metrics.scamCount,
            benignCount: metrics.benignCount,
            ambiguousCount: metrics.ambiguousCount,
            TP: metrics.truePositives,
            FP: metrics.falsePositives,
            TN: metrics.trueNegatives,
            FN: metrics.falseNegatives,
            precision: Number(metrics.precision.toFixed(4)),
            recall: Number(metrics.recall.toFixed(4)),
            f1Score: Number(metrics.f1Score.toFixed(4)),
            accuracy: Number(metrics.accuracy.toFixed(4)),
            ambiguousHandledAsInsufficient:
              metrics.ambiguousHandledAsInsufficient,
            perCategory: metrics.perCategory,
          },
          null,
          2
        )
      );

      expect(metrics.scamCount).toBeGreaterThanOrEqual(100);
      expect(metrics.benignCount).toBeGreaterThanOrEqual(100);
      expect(metrics.ambiguousCount).toBeGreaterThanOrEqual(30);
      expect(metrics.truePositives + metrics.falseNegatives).toBe(
        metrics.scamCount
      );
      expect(metrics.trueNegatives + metrics.falsePositives).toBe(
        metrics.benignCount
      );
    });
  });

  describe("7. Adversarial Input Validation Edge Cases", () => {
    it("rejects invalid enum values, missing fields, and oversized text cleanly with HTTP 400", async () => {
      const badEnumReq = new Request("http://localhost/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "fax", message: "hello" }),
      });
      expect((await analyzePost(badEnumReq)).status).toBe(400);

      const missingFieldReq = new Request("http://localhost/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "email", subject: "No body" }),
      });
      expect((await analyzePost(missingFieldReq)).status).toBe(400);

      const longMsgReq = new Request("http://localhost/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "message", message: "x".repeat(13000) }),
      });
      expect((await analyzePost(longMsgReq)).status).toBe(400);
    });
  });
});
