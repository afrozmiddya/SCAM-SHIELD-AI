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
  reason?: string;
  limit: number;
  remaining: number;
  resetAtEpochSeconds: number;
  store: RateLimitStoreMode;
}

export interface ClientIdentityResult {
  trusted: boolean;
  id: string | null;
  source:
    | "vercel-edge"
    | "cloudflare-edge"
    | "trusted-proxy-xff"
    | "local-dev"
    | "untrusted";
  reason?: string;
}

interface MemoryBucket {
  count: number;
  resetAtMs: number;
}

const MEMORY_BUCKETS = new Map<string, MemoryBucket>();
const MAX_MEMORY_KEYS = 2000;

function normalizeValidatedIp(
  candidate: string | null | undefined
): string | null {
  if (!candidate) return null;
  let trimmed = candidate.trim();
  if (!trimmed) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(trimmed)) {
    trimmed = trimmed.split(":")[0];
  }
  return isIP(trimmed) !== 0 ? trimmed : null;
}

export function getTrustedProxyPlatform():
  | "vercel"
  | "cloudflare"
  | "reverse-proxy"
  | "none" {
  if (
    process.env.VERCEL === "1" ||
    process.env.TRUSTED_PROXY_PLATFORM === "vercel"
  ) {
    return "vercel";
  }
  if (process.env.TRUSTED_PROXY_PLATFORM === "cloudflare") {
    return "cloudflare";
  }
  if (process.env.TRUSTED_PROXY_PLATFORM === "reverse-proxy") {
    return "reverse-proxy";
  }
  return "none";
}

/**
 * Resolves client IP strictly according to the verified deployment proxy model.
 * - On Vercel (`VERCEL=1` or `TRUSTED_PROXY_PLATFORM=vercel`), trusts
 *   `x-vercel-forwarded-for` (rightmost entry) and rejects conflicting `x-real-ip`.
 * - On Cloudflare (`TRUSTED_PROXY_PLATFORM=cloudflare`), trusts `cf-connecting-ip`.
 * - Behind a configured reverse proxy (`TRUSTED_PROXY_PLATFORM=reverse-proxy`),
 *   reads `TRUSTED_PROXY_HOPS` from the right of `x-forwarded-for`.
 * - In local non-production without a proxy platform, assigns `"local-dev-client"`
 *   rather than trusting arbitrary client-supplied forwarding headers.
 * - In production without a trustworthy client IP, fails closed (`trusted: false`).
 */
export function resolveClientIdentity(request: Request): ClientIdentityResult {
  const platform = getTrustedProxyPlatform();

  if (platform === "vercel") {
    const rawVercelXff = request.headers.get("x-vercel-forwarded-for");
    const vercelIp = normalizeValidatedIp(
      rawVercelXff?.split(",").pop()
    );
    const rawRealIp = request.headers.get("x-real-ip");
    const realIp = normalizeValidatedIp(rawRealIp);

    if (rawRealIp && !realIp) {
      return {
        trusted: false,
        id: null,
        source: "untrusted",
        reason: "Malformed x-real-ip header on Vercel edge.",
      };
    }

    if (vercelIp && realIp && vercelIp !== realIp) {
      return {
        trusted: false,
        id: null,
        source: "untrusted",
        reason: "Conflicting Vercel edge client IP headers.",
      };
    }

    const resolved = vercelIp ?? realIp;
    if (!resolved) {
      return {
        trusted: false,
        id: null,
        source: "untrusted",
        reason: "Missing or malformed Vercel edge client IP.",
      };
    }

    return { trusted: true, id: resolved, source: "vercel-edge" };
  }

  if (platform === "cloudflare") {
    const cfIp = normalizeValidatedIp(request.headers.get("cf-connecting-ip"));
    if (!cfIp) {
      return {
        trusted: false,
        id: null,
        source: "untrusted",
        reason: "Missing or malformed Cloudflare connecting IP.",
      };
    }
    return { trusted: true, id: cfIp, source: "cloudflare-edge" };
  }

  if (platform === "reverse-proxy") {
    const xff = request.headers.get("x-forwarded-for");
    if (!xff) {
      return {
        trusted: false,
        id: null,
        source: "untrusted",
        reason: "Missing X-Forwarded-For from configured reverse proxy.",
      };
    }
    const parts = xff.split(",").map((p) => p.trim()).filter(Boolean);
    const trustedHops = Math.max(
      1,
      Number(process.env.TRUSTED_PROXY_HOPS ?? "1") || 1
    );
    if (parts.length < trustedHops) {
      return {
        trusted: false,
        id: null,
        source: "untrusted",
        reason: "Insufficient proxy hops in X-Forwarded-For.",
      };
    }
    const ip = normalizeValidatedIp(parts[parts.length - trustedHops]);
    if (!ip) {
      return {
        trusted: false,
        id: null,
        source: "untrusted",
        reason: "Malformed IP in trusted X-Forwarded-For hop.",
      };
    }
    return { trusted: true, id: ip, source: "trusted-proxy-xff" };
  }

  // No trusted proxy platform configured
  if (!isProductionEnv()) {
    return {
      trusted: true,
      id: "local-dev-client",
      source: "local-dev",
    };
  }

  return {
    trusted: false,
    id: null,
    source: "untrusted",
    reason:
      "Untrusted proxy environment in production: no verified edge IP source configured.",
  };
}

export function getClientIp(request: Request): string {
  const identity = resolveClientIdentity(request);
  return identity.id ?? "untrusted-client";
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
  windowSeconds: number,
  reason: string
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
    reason,
    limit,
    remaining: 0,
    resetAtEpochSeconds: Math.ceil(Date.now() / 1000) + 30,
    store: "unavailable-fail-closed",
  };
}

interface UpstashPipelineEntry {
  result?: unknown;
  error?: unknown;
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

/**
 * Strictly validates Upstash Redis /pipeline output for [INCR, EXPIRE NX, TTL].
 * Never defaults missing/null/malformed results to 1.
 */
export function parseAndValidateRedisPipeline(
  raw: unknown,
  windowSeconds: number
): { ok: true; count: number; ttl: number } | { ok: false; reason: string } {
  if (!Array.isArray(raw) || raw.length < 3) {
    return { ok: false, reason: "Malformed Redis pipeline array" };
  }

  const [incrEntry, expireEntry, ttlEntry] = raw as UpstashPipelineEntry[];
  if (
    !isPlainObject(incrEntry) ||
    !isPlainObject(expireEntry) ||
    !isPlainObject(ttlEntry)
  ) {
    return { ok: false, reason: "Malformed Redis pipeline entry" };
  }

  if (
    incrEntry.error !== undefined ||
    expireEntry.error !== undefined ||
    ttlEntry.error !== undefined
  ) {
    return { ok: false, reason: "Redis command error in pipeline response" };
  }

  const count = incrEntry.result;
  if (typeof count !== "number" || !Number.isInteger(count) || count < 1) {
    return { ok: false, reason: "Invalid INCR result from Redis" };
  }

  const expireRes = expireEntry.result;
  if (expireRes !== 0 && expireRes !== 1) {
    return { ok: false, reason: "Invalid EXPIRE result from Redis" };
  }

  const ttl = ttlEntry.result;
  if (
    typeof ttl !== "number" ||
    !Number.isInteger(ttl) ||
    ttl < 1 ||
    ttl > windowSeconds + 5
  ) {
    return { ok: false, reason: "Invalid TTL result from Redis" };
  }

  return { ok: true, count, ttl };
}

/**
 * Distributed rate limiting via Upstash Redis REST API.
 * In production, FAILS CLOSED (HTTP 503) if Redis is missing, unreachable,
 * or returns malformed/error pipeline responses.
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
    return handleRedisUnavailable(
      key,
      limit,
      windowSeconds,
      "Redis credentials not configured"
    );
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
      return handleRedisUnavailable(
        key,
        limit,
        windowSeconds,
        `Redis HTTP ${pipelineRes.status}`
      );
    }

    let rawJson: unknown;
    try {
      rawJson = await pipelineRes.json();
    } catch {
      return handleRedisUnavailable(
        key,
        limit,
        windowSeconds,
        "Malformed JSON from Redis"
      );
    }

    const validated = parseAndValidateRedisPipeline(rawJson, windowSeconds);
    if (!validated.ok) {
      return handleRedisUnavailable(
        key,
        limit,
        windowSeconds,
        validated.reason
      );
    }

    return {
      allowed: validated.count <= limit,
      limit,
      remaining: Math.max(0, limit - validated.count),
      resetAtEpochSeconds: Math.ceil(Date.now() / 1000) + validated.ttl,
      store: "upstash-redis",
    };
  } catch {
    return handleRedisUnavailable(
      key,
      limit,
      windowSeconds,
      "Redis network or timeout error"
    );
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
