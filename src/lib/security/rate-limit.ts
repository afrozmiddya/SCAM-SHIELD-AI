export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAtEpochSeconds: number;
  store: "upstash-redis" | "memory-per-instance";
}

interface MemoryBucket {
  count: number;
  resetAtMs: number;
}

const MEMORY_BUCKETS = new Map<string, MemoryBucket>();
const MAX_MEMORY_KEYS = 2000;

export function getClientIp(request: Request): string {
  const forwarded = request.headers.get("x-forwarded-for");
  if (forwarded) {
    const first = forwarded.split(",")[0]?.trim();
    if (first) return first;
  }
  const realIp = request.headers.get("x-real-ip")?.trim();
  if (realIp) return realIp;
  return "unknown-client";
}

function checkMemoryRateLimit(
  key: string,
  limit: number,
  windowSeconds: number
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
      store: "memory-per-instance",
    };
  }

  existing.count += 1;
  const allowed = existing.count <= limit;
  return {
    allowed,
    limit,
    remaining: Math.max(0, limit - existing.count),
    resetAtEpochSeconds: Math.ceil(existing.resetAtMs / 1000),
    store: "memory-per-instance",
  };
}

export function getRateLimitStoreMode(): "upstash-redis" | "memory-per-instance" {
  const url = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const token = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();
  return url && token ? "upstash-redis" : "memory-per-instance";
}

/**
 * Enforces rate limiting using Upstash Redis REST API when configured
 * (globally consistent across Vercel serverless instances), with a
 * bounded per-instance in-memory fallback for local/single-instance runs.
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
    return checkMemoryRateLimit(key, limit, windowSeconds);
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
      return checkMemoryRateLimit(key, limit, windowSeconds);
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
    return checkMemoryRateLimit(key, limit, windowSeconds);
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
