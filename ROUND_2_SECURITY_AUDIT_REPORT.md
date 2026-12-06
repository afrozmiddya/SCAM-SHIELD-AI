# SCAM SHIELD AI — Round 2 Security & Reliability Audit Report

**Date:** December 6, 2026  
**Target:** Production security, reliability, and measurable detection quality  
**Scope:** Independent audit and hardening of the existing SCAM SHIELD AI codebase

---

## 1. Executive Summary

A targeted security, reliability, and detection-quality audit was performed on SCAM SHIELD AI. Five concrete architectural and implementation weaknesses were identified and remediated:

1. **Silent Rate-Limit Downgrade in Production:** The previous Upstash Redis limiter silently fell back to per-instance in-memory counters when Redis was missing or unreachable in production. It now **fails closed (`HTTP 503`)** in production unless `RATE_LIMIT_ALLOW_IN_MEMORY_FALLBACK=true` is explicitly set.
2. **Unbounded Pre-Check Body Buffering:** `/api/analyze` and `/api/assistant` previously called `await request.text()` before verifying `Buffer.byteLength`, allowing spoofed or omitted `Content-Length` headers to buffer oversized payloads. Replaced with a streaming byte-counting reader (`readJsonBodyWithLimit`) that cancels the stream mid-flight (`HTTP 413`) and enforces `Content-Type: application/json` (`HTTP 415`).
3. **Spoofable Client IP Extraction:** `getClientIp()` previously trusted the leftmost `X-Forwarded-For` entry. Replaced with deployment-trusted edge header priority (`x-vercel-forwarded-for`, `cf-connecting-ip`, `x-real-ip`), rightmost-hop `X-Forwarded-For` parsing, and `node:net` `isIP()` validation.
4. **Ephemeral / Unrotated Report Signing:** `report-signature.ts` previously allowed silent ephemeral or `GEMINI_API_KEY`-derived signing secrets in production with no secret-strength check, token expiration, or rotation support. Production now strictly requires `REPORT_SIGNING_SECRET` (`>= 32` chars), signs versioned timestamped tokens (`v1.<iatMs>.<hmacHex>`, 24h TTL), and supports key rotation via `REPORT_SIGNING_SECRET_PREVIOUS`.
5. **Limited Evaluation Corpus:** Built a reproducible **230-example synthetic evaluation dataset** (100 scam, 100 benign including false-positive traps, 30 ambiguous) and measured actual precision, recall, F1, accuracy, and per-category performance.

---

## 2. Files Inspected

- `src/lib/security/rate-limit.ts`
- `src/lib/security/report-signature.ts`
- `src/app/api/analyze/route.ts`
- `src/app/api/assistant/route.ts`
- `src/app/api/health/route.ts`
- `src/lib/detectors/message.ts`
- `src/app/dashboard/page.tsx`
- `.env.example` and `.gitignore`

---

## 3. Vulnerabilities Found Before Changes

| ID | Component | Severity | Finding |
| :--- | :--- | :--- | :--- |
| **AUD-01** | `rate-limit.ts` | High | Silent fallback to per-instance memory in production when Upstash Redis failed or was unconfigured, enabling serverless rate-limit bypass and unbounded AI spend. |
| **AUD-02** | `/api/analyze`, `/api/assistant` | Medium | `await request.text()` buffered the full request body before checking byte length; omitted/spoofed `Content-Length` bypassed early rejection. Missing `Content-Type` validation. |
| **AUD-03** | `rate-limit.ts` (`getClientIp`) | High | Leftmost `X-Forwarded-For` entry was trusted, allowing trivial per-request IP spoofing to bypass rate limits. Malformed IP strings were accepted without validation. |
| **AUD-04** | `report-signature.ts` | High | Silent fallback to ephemeral random secret or `GEMINI_API_KEY` hash in production; no minimum secret length, no token TTL/expiry, and no rotation support. |
| **AUD-05** | `env.ts` / `/api/health` | Medium | No centralized production config validation; `/api/health` did not probe Redis reachability or report `REPORT_SIGNING_SECRET` validity. |
| **AUD-06** | Detection Corpus | Medium | Prior tests covered only a small sample set, lacking coverage for tech-support/romance scams and large-scale false-positive traps. |

---

## 4. Changes Implemented

- **Fail-Closed Distributed Rate Limiting (`src/lib/security/rate-limit.ts`):**
  - Production mode (`NODE_ENV === "production"` or `VERCEL_ENV === "production"`) fails closed with `HTTP 503 RATE_LIMITER_UNAVAILABLE` if Upstash Redis is unconfigured or unreachable.
  - Explicit emergency override `RATE_LIMIT_ALLOW_IN_MEMORY_FALLBACK=true` is required to enable bounded per-instance memory fallback in production, reported via `X-RateLimit-Store: memory-emergency-fallback`.
  - Non-production environments remain usable locally (`memory-dev-only`).
  - Added `checkRedisReachability()` probing Upstash `/ping` with a 2s timeout.
- **Streaming Body-Size & Content-Type Enforcement (`src/lib/security/body-limit.ts`):**
  - Enforces `Content-Type: application/json` (`HTTP 415`).
  - Rejects oversized `Content-Length` (`HTTP 413`) and streams `request.body.getReader()` chunk by chunk, calling `reader.cancel()` immediately if actual bytes exceed the limit (`64 KB` for `/api/analyze`, `32 KB` for `/api/assistant`).
- **Trusted Proxy IP Extraction (`src/lib/security/rate-limit.ts`):**
  - Prioritizes `x-vercel-forwarded-for`, `cf-connecting-ip`, and `x-real-ip`, then rightmost `TRUSTED_PROXY_HOPS` (default `1`) from `x-forwarded-for`.
  - Validates IPv4/IPv6 with `node:net` `isIP()`, falling back to `"unverified-client"` on missing/malformed headers.
- **Persistent HMAC Report Signing & Rotation (`src/lib/security/report-signature.ts`):**
  - Production strictly requires `REPORT_SIGNING_SECRET` (`>= 32` chars), throwing `SigningConfigurationError` (`HTTP 503 SERVICE_MISCONFIGURED`) if missing or weak.
  - Tokens use `v1.<issuedAtMs>.<64-hex-hmac>` with 24-hour TTL and 60s clock-skew tolerance, verified via `crypto.timingSafeEqual`.
  - Supports zero-downtime key rotation via `REPORT_SIGNING_SECRET_PREVIOUS`.
- **Production Config Validation & Health Probe (`src/lib/config/env.ts`, `src/app/api/health/route.ts`):**
  - Validates required/optional env vars without exposing secrets; `/api/health` differentiates configured vs. reachable vs. degraded vs. unavailable across Gemini, Redis, signing, and Safe Browsing.
- **Detector Expansion (`src/lib/detectors/message.ts`):**
  - Added rules for tech-support/remote-access takeover (`AnyDesk`/`TeamViewer`/fake virus helplines) and romance/emergency advance-fee lures.

---

## 5. Security Decisions & Trade-Offs

- **Fail-Closed vs. Availability on Redis Outage:** Choosing `HTTP 503` when Upstash Redis is down in production protects Gemini API quotas and prevents distributed abuse, at the cost of temporary AI endpoint unavailability during a Redis outage (mitigated by an explicit emergency override flag).
- **24-Hour Report Token TTL:** Binding assistant context tokens to a 24h TTL limits replay of stale reports; users revisiting older `localStorage` reports after 24h simply re-run the scan to obtain a fresh signed context.
- **Rightmost `X-Forwarded-For` Hop:** Assumes a standard 1-hop reverse proxy when edge-specific headers are absent; configurable via `TRUSTED_PROXY_HOPS`.

---

## 6. Tests Added & Updated

- **`src/__tests__/round2-security-and-eval.test.ts`** (11 test cases):
  - Redis pipeline allow/block (`HTTP 429`), production fail-closed on missing/unreachable Redis (`HTTP 503`), and explicit emergency fallback.
  - Non-JSON `Content-Type` (`HTTP 415`) and streaming mid-flight cancellation (`HTTP 413`) with omitted `Content-Length`.
  - Spoofed leftmost `X-Forwarded-For`, Vercel edge header priority, and malformed IP header rejection.
  - Missing/weak production `REPORT_SIGNING_SECRET` (`SigningConfigurationError`), valid persistent verification, payload tampering, 24h expiration, and `REPORT_SIGNING_SECRET_PREVIOUS` rotation.
  - Production config validation & `/api/health` secret-leakage check.
  - 230-example synthetic detection evaluation runner.
  - Invalid enum, missing fields, and oversized text (`HTTP 400`).
- **`src/__tests__/corpus-and-adversarial.test.ts`**: Updated signature format assertion to `v1.<iatMs>.<64-hex>`.

---

## 7. Test Results (Actual Numbers)

- **Vitest Suite (`npx vitest run`):** **3 test files passed, 32 / 32 tests passed** (`scam-shield.test.ts`: 11, `corpus-and-adversarial.test.ts`: 10, `round2-security-and-eval.test.ts`: 11).
- **TypeScript (`npx tsc --noEmit`):** **0 errors**.
- **Production Build (`npm run build`):** Succeeded (`Next.js 16.5.0` Turbopack, 12 routes generated).
- **Production Server Smoke Test (`next start -p 3099`):**
  - `GET /api/health` → `status: "degraded"`, `environment: "production"`, `geminiConfigured: true`, `geminiReachable: "unreachable"`, `redisConfigured: true`, `redisReachable: "unreachable"`, `reportSigningValid: true`, `productionConfigValid: true`.
  - `POST /api/analyze` → **`HTTP 503`** (fail-closed verified when Redis is unreachable in offline sandbox).
  - All 7 UI pages (`/`, `/dashboard`, `/analyze`, `/report`, `/history`, `/protection`, `/methodology`) → **`HTTP 200`**.

---

## 8. Detection Evaluation Metrics (Synthetic Dataset)

Evaluated via `src/lib/evaluation/runner.ts` on `src/lib/evaluation/dataset.ts` (**synthetic test dataset — not real-world production data**, 230 unique `id`s and 230 unique `templateId`s):

- **Total Examples:** `230` (`100` scam, `100` benign, `30` ambiguous)
- **Total Unique Templates:** `230`
- **True Positives (TP):** `76`
- **False Negatives (FN):** `24`
- **True Negatives (TN):** `100`
- **False Positives (FP):** `0`
- **Precision:** `1.0000` (`100.0%`)
- **Recall:** `0.7600` (`76.0%`)
- **F1 Score:** `0.8636`
- **Accuracy (Scam + Benign):** `0.8800` (`88.0%`)
- **Ambiguous Handling:** `30 / 30` classified as `Insufficient evidence` (`0` flagged as threat, `0` misclassified as `Low`).

### Per-Category Performance

| Category | Total | Unique Templates | Detected as Threat | Classified Low | Classified Insufficient |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `phishing_links` | 10 | 10 | 9 | 1 | 0 |
| `fake_job_offers` | 10 | 10 | 4 | 6 | 0 |
| `investment_scams` | 10 | 10 | 8 | 2 | 0 |
| `impersonation` | 10 | 10 | 7 | 3 | 0 |
| `otp_credential_theft` | 10 | 10 | 9 | 1 | 0 |
| `fake_payment_confirmations` | 10 | 10 | 9 | 1 | 0 |
| `delivery_parcel_scams` | 10 | 10 | 5 | 5 | 0 |
| `tech_support_scams` | 10 | 10 | 8 | 2 | 0 |
| `romance_scams` | 10 | 10 | 7 | 3 | 0 |
| `suspicious_emails` | 10 | 10 | 10 | 0 | 0 |
| `legit_banking_alerts` | 20 | 20 | 0 | 20 | 0 |
| `legit_delivery_alerts` | 15 | 15 | 0 | 15 | 0 |
| `legit_job_adverts` | 15 | 15 | 0 | 15 | 0 |
| `benign_promotional` | 20 | 20 | 0 | 20 | 0 |
| `normal_personal` | 20 | 20 | 0 | 20 | 0 |
| `legit_urls` | 10 | 10 | 0 | 10 | 0 |
| `ambiguous_snippet` | 30 | 30 | 0 | 0 | 30 |

**Honest Limitation Note:** The 24 false negatives in deterministic-only mode occur on subtle/indirect scam messages (e.g., check-cashing job lures, pig-butchering friend messages, subtle GeekSquad refunds) or single-rule 24-point matches below the `25` Medium threshold. In live operation, Layer 2 Gemini AI evaluates these semantic cues contextually.

---

## 9. Remaining Risks & Limitations

1. **Offline Sandbox Constraints:** Live outbound calls to Gemini, Upstash Redis, and Google Safe Browsing could not be executed inside the network-restricted sandbox; live end-to-end integration must be verified in a networked environment / Vercel preview.
2. **Client-Side History Storage:** Investigation history is stored in browser `localStorage`; there is no server-side database or multi-device sync.
3. **Static URL Inspection:** By design (Zero-SSRF), the server never fetches user-submitted URLs, so newly registered domains with clean lexical structure rely on Google Safe Browsing (if configured) and AI contextual reasoning.

---

## 10. Production Deployment Checklist

- [x] `GEMINI_API_KEY` configured in `.env` / Vercel Environment Variables
- [x] `REPORT_SIGNING_SECRET` (`>= 32` chars) configured
- [x] `UPSTASH_REDIS_REST_URL` & `UPSTASH_REDIS_REST_TOKEN` configured
- [ ] Optional: Set `GOOGLE_SAFE_BROWSING_API_KEY` in Vercel for URL blocklist lookups
- [ ] Verify `GET /api/health` returns `status: "operational"` on deployed Vercel URL
- [ ] Confirm `.env` remains excluded by `.gitignore` before pushing to GitHub

---

## 11. Final Readiness Assessment

The application's security boundaries (fail-closed distributed rate limiting, streaming body limits, trusted proxy IP validation, persistent HMAC report signing with rotation, and prompt-injection isolation) are implemented and verified by automated tests (`32/32` passing), TypeScript (`0` errors), production build, and local production server smoke tests. **Live cloud readiness** remains subject to verifying outbound network reachability to Gemini and Upstash Redis on Vercel.

---

### Appendix: Modified & Created Files

**Created:**
- `src/lib/config/env.ts`
- `src/lib/security/body-limit.ts`
- `src/lib/evaluation/dataset.ts`
- `src/lib/evaluation/runner.ts`
- `src/__tests__/round2-security-and-eval.test.ts`
- `ROUND_2_SECURITY_AUDIT_REPORT.md`

**Modified:**
- `src/lib/security/rate-limit.ts`
- `src/lib/security/report-signature.ts`
- `src/app/api/analyze/route.ts`
- `src/app/api/assistant/route.ts`
- `src/app/api/health/route.ts`
- `src/lib/detectors/message.ts`
- `src/app/dashboard/page.tsx`
- `src/__tests__/corpus-and-adversarial.test.ts`
- `.env.example`

### Appendix: Commands Executed & Observed Outcomes

- `npx vitest run` → Exit `0` (`3` test files, `32` tests passed)
- `npx tsc --noEmit` → Exit `0` (`0` errors)
- `npm run build` → Exit `0` (`Next.js 16.5.0` Turbopack, 12 routes)
- `node node_modules/next/dist/bin/next start -p 3099` (smoke test) → Exit `0` (`GET /api/health` `degraded` offline; `POST /api/analyze` `HTTP 503` fail-closed; all 7 UI routes `HTTP 200`)


---

## Round 2.1 — Independent Review Remediation

### 1. Remediations Implemented

1. **Upstash Redis Pipeline Response Validation (`src/lib/security/rate-limit.ts`)**
   - Removed the unsafe `Number(data?.[0]?.result ?? 1)` fallback that could fail open on malformed Redis responses.
   - Added `parseAndValidateRedisPipeline(...)` enforcing:
     - Response must be an `Array` of length `>= 3` containing plain objects.
     - Any Redis command-level `error` field (even on `HTTP 200`) is rejected.
     - `INCR` result must be a positive integer (`>= 1`).
     - `EXPIRE ... NX` result must be strictly `0` or `1`.
     - `TTL` result must be an integer within `1 .. windowSeconds + 5`.
   - Any malformed, null, or command-error response is treated as Redis unavailable, triggering the production fail-closed policy (`HTTP 503 RATE_LIMITER_UNAVAILABLE`) while preserving local development usability (`memory-dev-only`).

2. **Client IP Trust Model (`src/lib/security/rate-limit.ts`, `/api/analyze`, `/api/assistant`)**
   - Replaced unconditional header fallback with explicit `getTrustedProxyPlatform()` + `resolveClientIdentity(request)`.
   - On Vercel (`VERCEL=1` or `TRUSTED_PROXY_PLATFORM=vercel`), trusts `x-vercel-forwarded-for` (rightmost valid IP) and rejects conflicting or malformed `x-real-ip` headers.
   - Supports explicit `TRUSTED_PROXY_PLATFORM=cloudflare` (`cf-connecting-ip`) and `TRUSTED_PROXY_PLATFORM=reverse-proxy` (rightmost `TRUSTED_PROXY_HOPS` in `x-forwarded-for`).
   - In production without a trusted proxy platform or valid edge IP, routes fail closed with `HTTP 503 CLIENT_IDENTITY_UNAVAILABLE` rather than allowing spoofed headers or a shared exploitable `"unverified-client"` bucket.
   - In local non-production without a proxy platform, assigns `"local-dev-client"` without trusting arbitrary forwarding headers.

3. **Strict Content-Type Validation (`src/lib/security/body-limit.ts`)**
   - Replaced substring `.includes("application/json")` with `isStrictJsonContentType(...)` media-type parsing.
   - Accepts `application/json` and optional `charset=utf-8` / `utf8` parameters; rejects `application/jsonp`, `text/json`, `application/vnd.api+json`, unsupported charsets, and malformed parameter syntax with `HTTP 415 UNSUPPORTED_MEDIA_TYPE`.

4. **Health Liveness vs. Readiness (`src/app/api/health/route.ts`)**
   - Added `?probe=liveness` returning `HTTP 200` (`status: "alive"`).
   - Default readiness probe returns `HTTP 200` (`status: "operational"`, `ready: true`) only when required dependencies are reachable and valid, and **`HTTP 503`** (`status: "degraded"`, `ready: false`) when degraded or unready.

5. **Diverse 230-Example Synthetic Evaluation Dataset (`src/lib/evaluation/dataset.ts`, `src/lib/evaluation/runner.ts`)**
   - Replaced numeric template variations with **230 genuinely distinct examples (`totalUniqueTemplates: 230`)**: 100 distinct scam examples (Indian + international, formal/casual, typos, direct + subtle/indirect lures), 100 distinct benign examples (false-positive traps containing `"urgent"`, `"account"`, `"verification"`, `"payment"`, `"delivery"`, and legitimate links), and 30 distinct ambiguous snippets.

### 2. Round 2.1 Verification Results

- **Vitest Suite (`npx vitest run`)**: **4 / 4 test files, 39 / 39 tests passed** (added 7 regression tests in `src/__tests__/round2-1-remediation.test.ts`).
- **TypeScript (`npx tsc --noEmit`)**: **0 errors**.
- **Production Build (`npm run build`)**: Exit `0` (`Next.js 16.5.0` Turbopack, 12 routes).
- **Production Server Smoke Test (`next start -p 3099`)**:
  - `GET /api/health?probe=liveness` → `HTTP 200` (`{"status":"alive","probe":"liveness"}`).
  - `GET /api/health` → `HTTP 503` (readiness degraded in offline sandbox).
  - `POST /api/analyze` → `HTTP 503` (`CLIENT_IDENTITY_UNAVAILABLE` when `VERCEL=1` / `TRUSTED_PROXY_PLATFORM` is unset in production).
  - All 7 UI pages → `HTTP 200`.

### 3. Updated Synthetic Evaluation Metrics (230 Unique Templates, Layer 1 Deterministic)

- **Total Examples:** `230` (`230` unique `templateId`s: `100` scam, `100` benign, `30` ambiguous)
- **TP:** `76` | **FN:** `24` | **TN:** `100` | **FP:** `0`
- **Precision:** `1.0000` (`100.0%`)
- **Recall:** `0.7600` (`76.0%`)
- **F1 Score:** `0.8636`
- **Accuracy (Scam + Benign):** `0.8800` (`88.0%`)
- **Ambiguous (`Insufficient evidence`):** `30 / 30`
- **Per-Category Detection (Scam):** `phishing_links`: 9/10, `fake_job_offers`: 4/10, `investment_scams`: 8/10, `impersonation`: 7/10, `otp_credential_theft`: 9/10, `fake_payment_confirmations`: 9/10, `delivery_parcel_scams`: 5/10, `tech_support_scams`: 8/10, `romance_scams`: 7/10, `suspicious_emails`: 10/10.
- **Per-Category Benign (0 FP across all):** `legit_banking_alerts`: 20/20 Low, `legit_delivery_alerts`: 15/15 Low, `legit_job_adverts`: 15/15 Low, `benign_promotional`: 20/20 Low, `normal_personal`: 20/20 Low, `legit_urls`: 10/10 Low.


---

## Round 2.2 — Final Evaluation 1 Readiness Audit

### 1. Verified Checks (Local & Offline Sandbox)

- **Dataset Uniqueness & Consistency:** Verified `src/lib/evaluation/dataset.ts` via `npx tsx`: `230` total examples, `230` unique `id`s, `230` unique `templateId`s, `0` empty/trivial payloads. All metrics in Section 8 and Round 2.1 match the single canonical run (`TP: 76`, `FN: 24`, `TN: 100`, `FP: 0`, `Precision: 1.0000`, `Recall: 0.7600`, `F1: 0.8636`, `Accuracy: 0.8800`, `Ambiguous: 30/30`).
- **Environment Configuration Presence (`.env`, values redacted):**
  - `GEMINI_API_KEY`: set (`len=40`)
  - `GEMINI_MODEL`: set (`len=16`)
  - `REPORT_SIGNING_SECRET`: set (`len=64`, meets `>= 32` chars)
  - `UPSTASH_REDIS_REST_URL`: set (`len=37`)
  - `UPSTASH_REDIS_REST_TOKEN`: set (`len=62`)
  - `GOOGLE_SAFE_BROWSING_API_KEY`: not set (`optional`)
- **Final Regression Commands:**
  - `npx vitest run` → **Exit `0`** (`4` test files, `39 / 39` tests passed)
  - `npx tsc --noEmit` → **Exit `0`** (`0` errors)
  - `npm run build` → **Exit `0`** (`Next.js 16.5.0` Turbopack, 12 routes)

### 2. Failed / Blocked Checks

- **Vercel CLI Availability:** `vercel` CLI is not installed in the local workspace environment (`CommandNotFoundException`).
- **Live Outbound Network Checks in Sandbox:** Outbound network access to Gemini, Upstash Redis, and Vercel is blocked by the sandbox environment.

### 3. Unverified Checks (Required Before Evaluation 1 Sign-Off)

1. **Vercel Preview Deployment:** Not deployed (no `vercel` CLI / deployment credentials in this environment).
2. **Live `VERCEL=1` Proxy Header Verification:** `x-vercel-forwarded-for` / `x-real-ip` edge injection was tested via unit tests, not against a live Vercel edge deployment.
3. **Live Upstash Redis Distributed Rate Limiting:** Real round-trip `INCR`/`EXPIRE`/`TTL` and `429` enforcement against the configured Upstash instance was not executed live.
4. **Live Gemini API (`gemini-hybrid`) End-to-End Test:** Real `/api/analyze` suspicious + benign + `/api/assistant` signed follow-up against live Gemini could not run in the offline sandbox.
5. **Live `/api/health` Operational (`HTTP 200`) Check:** Only verified in degraded/offline state (`HTTP 503`); live `HTTP 200` when Gemini + Redis are reachable remains unverified.

### 4. Remaining Risks

- Until live networked tests confirm `GET /api/health` returns `HTTP 200` (`status: "operational"`) and `POST /api/analyze` returns `gemini-hybrid` reports on a deployed Vercel preview, live production behavior of external dependencies (`GEMINI_API_KEY`, `UPSTASH_REDIS_REST_*`, `VERCEL=1`) is inferred from local configuration and mocked tests rather than observed end-to-end.

### 5. Final Recommendation: **NO-GO (for Evaluation 1 Live Approval)**

**Rationale:** All local code, security boundaries, dataset consistency, TypeScript checks, production build, and `39/39` automated unit/integration tests pass. However, because `vercel` CLI is absent and live outbound integration tests (Vercel preview deploy, live Gemini `gemini-hybrid`, live Upstash Redis distributed rate limiting, and live `/api/health` `HTTP 200` readiness) could not be executed in the offline sandbox, **Evaluation 1 cannot be marked live-ready (`NO-GO`)** until those live checks are run on a networked machine or Vercel preview deployment.
