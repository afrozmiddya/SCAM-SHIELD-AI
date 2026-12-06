import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { isStrictJsonContentType } from "@/lib/security/body-limit";
import { runDeterministicAnalysis } from "@/lib/detectors/engine";
import { extractIndicatorsFromText } from "@/lib/detectors/message";
import nextConfig from "../../next.config";
import {
  checkRateLimit,
  parseAndValidateRedisPipeline,
  resolveClientIdentity,
} from "@/lib/security/rate-limit";
import { POST as analyzePost } from "@/app/api/analyze/route";
import { GET as healthGet } from "@/app/api/health/route";

describe("Round 2.1 Independent Review Remediation Suite", () => {
  const originalEnv = { ...process.env };

  beforeEach(() => {
    vi.restoreAllMocks();
    process.env = { ...originalEnv };
    delete process.env.VERCEL;
    delete process.env.TRUSTED_PROXY_PLATFORM;
    delete process.env.RATE_LIMIT_ALLOW_IN_MEMORY_FALLBACK;
    delete process.env.UPSTASH_REDIS_REST_URL;
    delete process.env.UPSTASH_REDIS_REST_TOKEN;
    delete process.env.GEMINI_API_KEY;
    delete process.env.REPORT_SIGNING_SECRET;
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    process.env = originalEnv;
  });

  describe("1. Upstash Redis Pipeline Response Validation", () => {
    it("rejects malformed JSON, empty arrays, missing entries, null results, invalid counts, and command errors", () => {
      expect(parseAndValidateRedisPipeline(null, 60).ok).toBe(false);
      expect(parseAndValidateRedisPipeline([], 60).ok).toBe(false);
      expect(parseAndValidateRedisPipeline([{ result: 1 }], 60).ok).toBe(false);
      expect(
        parseAndValidateRedisPipeline(
          [{ result: null }, { result: 1 }, { result: 60 }],
          60
        ).ok
      ).toBe(false);
      expect(
        parseAndValidateRedisPipeline(
          [{ result: 0 }, { result: 1 }, { result: 60 }],
          60
        ).ok
      ).toBe(false);
      expect(
        parseAndValidateRedisPipeline(
          [{ result: "1" }, { result: 1 }, { result: 60 }],
          60
        ).ok
      ).toBe(false);
      expect(
        parseAndValidateRedisPipeline(
          [{ result: 1.5 }, { result: 1 }, { result: 60 }],
          60
        ).ok
      ).toBe(false);
      expect(
        parseAndValidateRedisPipeline(
          [
            { error: "ERR max daily request limit exceeded" },
            { result: 1 },
            { result: 60 },
          ],
          60
        ).ok
      ).toBe(false);
      expect(
        parseAndValidateRedisPipeline(
          [{ result: 2 }, { result: "OK" }, { result: 60 }],
          60
        ).ok
      ).toBe(false);

      const valid = parseAndValidateRedisPipeline(
        [{ result: 3 }, { result: 0 }, { result: 42 }],
        60
      );
      expect(valid).toEqual({ ok: true, count: 3, ttl: 42 });
    });

    it("fails closed in production on HTTP 200 Redis command error or malformed JSON, while preserving local dev", async () => {
      vi.stubEnv("NODE_ENV", "production");
      process.env.UPSTASH_REDIS_REST_URL = "https://redis.example.upstash.io";
      process.env.UPSTASH_REDIS_REST_TOKEN = "test-token";

      // HTTP 200 with Redis command error
      vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
        new Response(
          JSON.stringify([
            { error: "ERR command failed" },
            { result: 1 },
            { result: 60 },
          ]),
          { status: 200 }
        )
      );
      const errRes = await checkRateLimit("analyze", "198.51.100.1", 20, 60);
      expect(errRes.allowed).toBe(false);
      expect(errRes.unavailable).toBe(true);
      expect(errRes.store).toBe("unavailable-fail-closed");

      // HTTP 200 with malformed JSON
      vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
        new Response("{bad-json", { status: 200 })
      );
      const badJsonRes = await checkRateLimit("analyze", "198.51.100.1", 20, 60);
      expect(badJsonRes.allowed).toBe(false);
      expect(badJsonRes.unavailable).toBe(true);

      // Local dev preserves memory fallback
      vi.stubEnv("NODE_ENV", "test");
      vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
        new Response("[]", { status: 200 })
      );
      const devRes = await checkRateLimit("analyze", "local-dev-client", 20, 60);
      expect(devRes.allowed).toBe(true);
      expect(devRes.store).toBe("memory-dev-only");
    });
  });

  describe("2. Client IP Trust Model", () => {
    it("ignores spoofed proxy headers when no trusted proxy platform is active and fails closed in production", async () => {
      vi.stubEnv("NODE_ENV", "production");

      const spoofedReq = new Request("http://localhost/api/analyze", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-vercel-forwarded-for": "1.2.3.4",
          "cf-connecting-ip": "5.6.7.8",
          "x-real-ip": "9.10.11.12",
          "x-forwarded-for": "13.14.15.16",
        },
        body: JSON.stringify({ type: "url", url: "https://example.com" }),
      });

      const identity = resolveClientIdentity(spoofedReq);
      expect(identity.trusted).toBe(false);
      expect(identity.id).toBeNull();

      const res = await analyzePost(spoofedReq);
      expect(res.status).toBe(503);
      const json = await res.json();
      expect(json.code).toBe("CLIENT_IDENTITY_UNAVAILABLE");
    });

    it("rejects conflicting or malformed Vercel edge headers and accepts consistent Vercel edge headers", () => {
      vi.stubEnv("NODE_ENV", "production");
      vi.stubEnv("VERCEL", "1");

      const conflicting = new Request("http://localhost/api/analyze", {
        headers: {
          "x-vercel-forwarded-for": "198.51.100.10",
          "x-real-ip": "203.0.113.99",
        },
      });
      expect(resolveClientIdentity(conflicting).trusted).toBe(false);

      const missing = new Request("http://localhost/api/analyze");
      expect(resolveClientIdentity(missing).trusted).toBe(false);

      const malformed = new Request("http://localhost/api/analyze", {
        headers: { "x-vercel-forwarded-for": "999.999.999.999" },
      });
      expect(resolveClientIdentity(malformed).trusted).toBe(false);

      const valid = new Request("http://localhost/api/analyze", {
        headers: {
          "x-vercel-forwarded-for": "198.51.100.10",
          "x-real-ip": "198.51.100.10",
        },
      });
      expect(resolveClientIdentity(valid)).toEqual({
        trusted: true,
        id: "198.51.100.10",
        source: "vercel-edge",
      });
    });

    it("assigns local-dev-client in local development without trusting spoofed headers", () => {
      vi.stubEnv("NODE_ENV", "development");
      const req = new Request("http://localhost/api/analyze", {
        headers: { "x-forwarded-for": "8.8.8.8" },
      });
      expect(resolveClientIdentity(req)).toEqual({
        trusted: true,
        id: "local-dev-client",
        source: "local-dev",
      });
    });
  });

  describe("3. Strict Content-Type Validation", () => {
    it("accepts application/json with valid utf-8 charset and rejects jsonp, text/json, and invalid params", () => {
      expect(isStrictJsonContentType("application/json")).toBe(true);
      expect(isStrictJsonContentType("application/json; charset=utf-8")).toBe(
        true
      );
      expect(isStrictJsonContentType('APPLICATION/JSON; charset="UTF-8"')).toBe(
        true
      );

      expect(isStrictJsonContentType("application/jsonp")).toBe(false);
      expect(isStrictJsonContentType("text/json")).toBe(false);
      expect(isStrictJsonContentType("application/vnd.api+json")).toBe(false);
      expect(isStrictJsonContentType("application/json; charset=utf-16")).toBe(
        false
      );
      expect(isStrictJsonContentType("application/json;")).toBe(false);
      expect(isStrictJsonContentType(null)).toBe(false);
    });
  });

  describe("4. Health Liveness vs. Readiness", () => {
    it("returns HTTP 200 for liveness probe and HTTP 503 for readiness probe when degraded", async () => {
      const liveRes = await healthGet(
        new Request("http://localhost/api/health?probe=liveness")
      );
      expect(liveRes.status).toBe(200);
      const liveJson = await liveRes.json();
      expect(liveJson.status).toBe("alive");
      expect(liveJson.probe).toBe("liveness");

      const readyRes = await healthGet(
        new Request("http://localhost/api/health")
      );
      expect(readyRes.status).toBe(503);
      const readyJson = await readyRes.json();
      expect(readyJson.status).toBe("degraded");
      expect(readyJson.ready).toBe(false);
    });
  });

  describe("5. Bare-Domain & www URL Extraction Regression", () => {
    it("extracts bare-domain shortlinks like u3.mnge.co/vURq9p and www links while excluding emails", async () => {
      const indicators = extractIndicatorsFromText(
        "Dear Afroz your financial well-being is in jeopardy. Legal alert is active. Follow The Link u3.mnge.co/vURq9p or contact support@example.com and visit www.test-site.org/login"
      );

      expect(indicators.urls).toContain("u3.mnge.co/vURq9p");
      expect(indicators.urls).toContain("www.test-site.org/login");
      expect(indicators.domains).toContain("u3.mnge.co");
      expect(indicators.domains).toContain("www.test-site.org");
      expect(indicators.emails).toContain("support@example.com");

      const res = await runDeterministicAnalysis({
        type: "message",
        channel: "sms",
        message:
          "Dear Afroz your financial well-being is in jeopardy. Legal alert is active. Follow The Link u3.mnge.co/vURq9p",
      });
      expect(res.extractedIndicators.domains).toContain("u3.mnge.co");
      expect(res.baselineScore).toBeGreaterThanOrEqual(20);
    });
  });

  describe("6. Security Headers Configuration", () => {
    it("configures standard security headers in next.config.ts", async () => {
      const headerRules = await nextConfig.headers?.();
      expect(headerRules).toBeDefined();
      const allHeaders = headerRules?.[0]?.headers ?? [];
      const keys = allHeaders.map((h) => h.key);
      expect(keys).toContain("X-Content-Type-Options");
      expect(keys).toContain("X-Frame-Options");
      expect(keys).toContain("Referrer-Policy");
      expect(keys).toContain("Permissions-Policy");
    });
  });
});
