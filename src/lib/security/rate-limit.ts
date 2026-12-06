import { isIP } from "node:net";
import {
  isEmergencyMemoryRateLimitAllowed,
  isProductionEnv,
} from "@/lib/config/env";

export type RateLimitStoreMode =
  | "upstash-redis"
  | "memory-dev-only"
  | "memory-emergency-fallback"
  | "unavailable-fail-closed";

export interface RateLimitResult {
  allowed: boolean;
  unavailable?: boolean;
  limit: number;
  remaining: number;
  resetAtEpochSeconds: number;
  store: RateLimitStoreMode;
}

interface MemoryBucket {
  count: number;
  resetAtMs: number;
}

const MEMORY_BUCKETS = new Map<string, MemoryBucket>();
const MAX_MEMORY_KEYS = 2000;

function normalizeValidatedIp(candidate: string | null | undefined): string | null {
  if (!candidate) return null;
  let trimmed = candidate.trim();
  if (!trimmed) return null;
  // Strip IPv4 port suffix if present (e.g. "203.0.113.5:12345")
  if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(trimmed)) {
    trimmed = trimmed.split(":")[0];
  }
  return isIP(trimmed) !== 0 ? trimmed : null;
}

/**
 * Extracts client IP using deployment-trusted proxy headers.
 * Never trusts client-spoofable leftmost X-Forwarded-For entries:
 * 1. Vercel's edge-injected `x-vercel-forwarded-for`
 * 2. Cloudflare's `cf-connecting-ip` or reverse-proxy `x-real-ip`
 * 3. Rightmost trusted hop from `x-forwarded-for` (default 1 hop from right)
 */
export function getClientIp(request: Request): string {
  const vercelIp = normalizeValidatedIp(
    request.headers.get("x-vercel-forwarded-for")?.split(",").pop()
  );
  if (vercelIp) return vercelIp;

  const cfIp = normalizeValidatedIp(request.headers.get("cf-connecting-ip"));
  if (cfIp) return cfIp;

  const realIp = normalizeValidatedIp(request.headers.get("x-real-ip"));
  if (realIp) return realIp;

  const xff = request.headers.get("x-forwarded-for");
  if (xff) {
    const parts = xff.split(",").map((p) => p.trim()).filter(Boolean);
    const trustedHops = Math.max(
      1,
      Number(process.env.TRUSTED_PROXY_HOPS ?? "1") || 1
    );
    const idx = Math.max(0, parts.length - trustedHops);
    const rightmostTrusted = normalizeValidatedIp(parts[idx]);
    if (rightmostTrusted) return rightmostTrusted;
  }

  return "unverified-client";
}

function checkMemoryRateLimit(
  key: string,
  limit: number,
  windowSeconds: number,
  store: "memory-dev-only" | "memory-emergency-fallback"
): RateLimitResult {
  const now = Date.now();
  const windowMs = windowSeconds * 1000;

  if (MEMORY_BUCKETS.size > MAX_MEMORY_KEYS) {
    for (const [k, v] of MEMORY_BUCKETS.entries()) {
      if (v.resetAtMs <= now) MEMORY_BUCKETS.delete(k);
    }
  }

  const existing = MEMORY_BUCKETS.get(key);
  if (!existing || existing.resetAtMs <= now) {
    const resetAtMs = now + windowMs;
    MEMORY_BUCKETS.set(key, { count: 1, resetAtMs });
    return {
      allowed: true,
      limit,
      remaining: Math.max(0, limit - 1),
      resetAtEpochSeconds: Math.ceil(resetAtMs / 1000),
      store,
    };
  }

  existing.count += 1;
  const allowed = existing.count <= limit;
  return {
    allowed,
    limit,
    remaining: Math.max(0, limit - existing.count),
    resetAtEpochSeconds: Math.ceil(existing.resetAtMs / 1000),
    store,
  };
}

export function getRateLimitStoreMode(): RateLimitStoreMode {
  const url = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const token = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();
  if (url && token) return "upstash-redis";
  if (isProductionEnv()) {
    return isEmergencyMemoryRateLimitAllowed()
      ? "memory-emergency-fallback"
      : "unavailable-fail-closed";
  }
  return "memory-dev-only";
}

export async function checkRedisReachability(): Promise<{
  configured: boolean;
  reachable: "reachable" | "unreachable" | "unconfigured";
}> {
  const redisUrl = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const redisToken = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();
  if (!redisUrl || !redisToken) {
    return { configured: false, reachable: "unconfigured" };
  }

  try {
    const res = await fetch(`${redisUrl.replace(/\/$/, "")}/ping`, {
      method: "GET",
      headers: { Authorization: `Bearer ${redisToken}` },
      signal: AbortSignal.timeout(2000),
    });
    return {
      configured: true,
      reachable: res.ok ? "reachable" : "unreachable",
    };
  } catch {
    return { configured: true, reachable: "unreachable" };
  }
}

function handleRedisUnavailable(
  key: string,
  limit: number,
  windowSeconds: number
): RateLimitResult {
  if (!isProductionEnv()) {
    return checkMemoryRateLimit(key, limit, windowSeconds, "memory-dev-only");
  }
  if (isEmergencyMemoryRateLimitAllowed()) {
    return checkMemoryRateLimit(
      key,
      limit,
      windowSeconds,
      "memory-emergency-fallback"
    );
  }
  return {
    allowed: false,
    unavailable: true,
    limit,
    remaining: 0,
    resetAtEpochSeconds: Math.ceil(Date.now() / 1000) + 30,
    store: "unavailable-fail-closed",
  };
}

/**
 * Distributed rate limiting via Upstash Redis REST API.
 * In production, FAILS CLOSED (HTTP 503) if Redis is missing or unreachable,
 * unless RATE_LIMIT_ALLOW_IN_MEMORY_FALLBACK=true is explicitly set.
 */
export async function checkRateLimit(
  bucketName: string,
  clientKey: string,
  limit: number,
  windowSeconds: number
): Promise<RateLimitResult> {
  const redisUrl = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const redisToken = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();
  const key = `scamshield:rl:${bucketName}:${clientKey}`;

  if (!redisUrl || !redisToken) {
    return handleRedisUnavailable(key, limit, windowSeconds);
  }

  try {
    const pipelineRes = await fetch(`${redisUrl.replace(/\/$/, "")}/pipeline`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${redisToken}`,
        "Content-Type": "application/json",
      },
      signal: AbortSignal.timeout(2000),
      body: JSON.stringify([
        ["INCR", key],
        ["EXPIRE", key, windowSeconds, "NX"],
        ["TTL", key],
      ]),
    });

    if (!pipelineRes.ok) {
      return handleRedisUnavailable(key, limit, windowSeconds);
    }

    const data = (await pipelineRes.json()) as Array<{ result?: number }>;
    const count = Number(data?.[0]?.result ?? 1);
    const ttl = Math.max(1, Number(data?.[2]?.result ?? windowSeconds));

    return {
      allowed: count <= limit,
      limit,
      remaining: Math.max(0, limit - count),
      resetAtEpochSeconds: Math.ceil(Date.now() / 1000) + ttl,
      store: "upstash-redis",
    };
  } catch {
    return handleRedisUnavailable(key, limit, windowSeconds);
  }
}

export function buildRateLimitHeaders(
  rl: RateLimitResult
): Record<string, string> {
  const retryAfter = Math.max(
    1,
    rl.resetAtEpochSeconds - Math.floor(Date.now() / 1000)
  );
  return {
    "X-RateLimit-Limit": String(rl.limit),
    "X-RateLimit-Remaining": String(rl.remaining),
    "X-RateLimit-Reset": String(rl.resetAtEpochSeconds),
    "X-RateLimit-Store": rl.store,
    ...(rl.allowed ? {} : { "Retry-After": String(retryAfter) }),
  };
}
