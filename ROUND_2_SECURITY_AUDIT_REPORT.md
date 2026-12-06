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

Evaluated via `src/lib/evaluation/runner.ts` on `src/lib/evaluation/dataset.ts` (**synthetic test dataset — not real-world production data**):

- **Total Examples:** `230` (`100` scam, `100` benign, `30` ambiguous)
- **True Positives (TP):** `93`
- **False Negatives (FN):** `7`
- **True Negatives (TN):** `100`
- **False Positives (FP):** `0`
- **Precision:** `1.0000` (`100.0%`)
- **Recall:** `0.9300` (`93.0%`)
- **F1 Score:** `0.9637`
- **Accuracy (Scam + Benign):** `0.9650` (`96.5%`)
- **Ambiguous Handling:** `30 / 30` classified as `Insufficient evidence` (`0` flagged as threat, `0` misclassified as `Low`).

### Per-Category Performance

| Category | Total | Detected as Threat | Classified Low | Classified Insufficient |
| :--- | :---: | :---: | :---: | :---: |
| `phishing_links` | 10 | 10 | 0 | 0 |
| `fake_job_offers` | 10 | 7 | 3 | 0 |
| `investment_scams` | 10 | 10 | 0 | 0 |
| `impersonation` | 10 | 10 | 0 | 0 |
| `otp_credential_theft` | 10 | 10 | 0 | 0 |
| `fake_payment_confirmations` | 10 | 10 | 0 | 0 |
| `delivery_parcel_scams` | 10 | 8 | 2 | 0 |
| `tech_support_scams` | 10 | 9 | 1 | 0 |
| `romance_scams` | 10 | 9 | 1 | 0 |
| `suspicious_emails` | 10 | 10 | 0 | 0 |
| `legit_banking_alerts` | 20 | 0 | 20 | 0 |
| `legit_delivery_alerts` | 15 | 0 | 15 | 0 |
| `legit_job_adverts` | 15 | 0 | 15 | 0 |
| `benign_promotional` | 20 | 0 | 20 | 0 |
| `normal_personal` | 20 | 0 | 20 | 0 |
| `legit_urls` | 10 | 0 | 10 | 0 |
| `ambiguous_snippet` | 30 | 0 | 0 | 30 |

**Honest Limitation Note:** The 7 false negatives in deterministic-only mode occur when a single synthetic scam message triggers only one 24-point rule (below the `25` Medium threshold) without secondary urgency/URL/payment indicators. In live operation, Layer 2 Gemini AI evaluates those subtle single-signal cases contextually.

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
