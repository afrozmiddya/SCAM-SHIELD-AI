# SCAM SHIELD AI — Complete Production Audit & Verification Report

**Production URL:** `https://scam-shield-ai-ruby-three.vercel.app/`  
**Repository:** `https://github.com/afrozmiddya/SCAM-SHIELD-AI`  
**Audit Date:** December 6, 2026  

---

## 1. Executive Summary

An end-to-end production audit was executed against `https://scam-shield-ai-ruby-three.vercel.app/` across health/configuration, Gemini AI synthesis, URL extraction and Safe Browsing, HMAC report signing and assistant verification, Upstash Redis rate limiting and HTTP security, all 7 UI pages (desktop & mobile), and local regression tests.

**Key Findings:**
- **Distributed Rate Limiting (Upstash Redis), Report Signing (`v1.<iatMs>.<hmacHex>`), Tampered Context Rejection (`HTTP 403`), Body Size Limits (`HTTP 413`), Strict Content-Type (`HTTP 415`), and all 7 UI Pages** are **working in production**.
- **CRITICAL BLOCKER 1 — Gemini AI is Failing in Production (`ApiError` / `HTTP 400`):** Every `/api/analyze` and `/api/assistant` call on production is falling back to `heuristic-fallback` / `fallback` mode. Direct verification of the configured key against `generativelanguage.googleapis.com` returned **`400 INVALID_ARGUMENT (API_KEY_INVALID)`**.
- **MEDIUM BUG — Bare-Domain & `www.` URL Extraction Gap:** `extractIndicatorsFromText()` in `src/lib/detectors/message.ts` only matched `https?://...` and 8 hardcoded shorteners, causing `"Dear Afroz your financial well-being is in jeopardy. Legal alert is active. Follow The Link u3.mnge.co/vURq9p"` on production to return `score=0, Low, urls=, domains=`. **Fixed locally** with regression tests added (not yet deployed to Vercel).
- **DEPLOYMENT LAG:** Live `/api/health?probe=liveness` and `/api/health` on Vercel both returned `HTTP 200` with `status: "degraded"` and lacked Round 2.1's `probe: "liveness"` / `HTTP 503` readiness behavior, confirming Vercel is running an earlier build prior to Round 2.1 & 2.2 local fixes.

**Final Evaluation 1 Decision:** **`NO-GO`** (Gemini AI is non-functional due to `API_KEY_INVALID`, and local Round 2.1 + URL-extraction fixes are not yet deployed to Vercel).

---

## 2. Production Environment Status (`GET /api/health`)

Tested directly against `https://scam-shield-ai-ruby-three.vercel.app`:

| Endpoint | HTTP Status | Observed Response Summary |
| :--- | :---: | :--- |
| `GET /api/health?probe=liveness` | `200` | `status: "degraded"`, `environment: "production"` (Round 2 build; lacks Round 2.1 `probe: "liveness"` handler) |
| `GET /api/health` | `200` | `status: "degraded"`, `geminiConfigured: true`, `geminiReachable: "unreachable"`, `geminiDetail: "Gemini endpoint returned HTTP 400."`, `geminiModel: "gemini-2.5-flash"`, `redisConfigured: true`, `redisReachable: "reachable"`, `rateLimitingMode: "upstash-redis"`, `reportSigningValid: true`, `safeBrowsingConfigured: false`, `productionConfigValid: true` |

**Diagnosis:** `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN`, `REPORT_SIGNING_SECRET`, and `GEMINI_MODEL` (`gemini-2.5-flash`) are configured and valid on Vercel. `GOOGLE_SAFE_BROWSING_API_KEY` is unset (optional). `status` is `"degraded"` solely because Gemini returned `HTTP 400`.

---

## 3. Gemini AI Integration Results (Phase 2)

Tested live via `POST https://scam-shield-ai-ruby-three.vercel.app/api/analyze`:

| Test Case | HTTP | Gemini Invoked? | AI Succeeded? | Mode | Score / Class | Confidence | Error |
| :--- | :---: | :---: | :---: | :--- | :--- | :--- | :--- |
| Phishing SMS | `200` | Yes | **No** | `heuristic-fallback` | `71 / High` | `High` | `ApiError` |
| Benign Everyday Message | `200` | Yes | **No** | `heuristic-fallback` | `0 / Low` | `Low` | `ApiError` |
| Fake Job Offer | `200` | Yes | **No** | `heuristic-fallback` | `54 / High` | `Medium` | `ApiError` |
| Investment Scam | `200` | Yes | **No** | `heuristic-fallback` | `26 / Medium` | `Medium` | `ApiError` |
| Bank Impersonation & OTP | `200` | Yes | **No** | `heuristic-fallback` | `75 / Critical` | `High` | `ApiError` |
| Suspicious Email (BEC + `.pdf.exe`) | `200` | Yes | **No** | `heuristic-fallback` | `100 / Critical` | `High` | `ApiError` |
| Ambiguous Message (`"Call me back"`) | `200` | Yes | **No** | `heuristic-fallback` | `0 / Insufficient evidence` | `Low` | `ApiError` |

**Root Cause of `ApiError`:**  
Probing `GET https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash` with the configured `GEMINI_API_KEY` returned:
- `HTTP 400` · `status: "INVALID_ARGUMENT"` · `reason: "API_KEY_INVALID"` · `"API key not valid. Please pass a valid API key."`
- Confirmed **not** a model, schema, timeout, or billing issue—the API key itself is invalid and must be replaced in Google AI Studio and Vercel Environment Variables.

---

## 4. URL Extraction & Safe Browsing Results (Phase 3)

Tested live via `POST https://scam-shield-ai-ruby-three.vercel.app/api/analyze`:

| Input | HTTP | Score / Class | Extracted URLs | Extracted Domains |
| :--- | :---: | :--- | :--- | :--- |
| `https://example.com` | `200` | `0 / Low` | `https://example.com/` | `example.com` |
| `http://example.com` | `200` | `14 / Low` | `http://example.com/` | `example.com` |
| `www.example.com` | `200` | `0 / Low` | `https://www.example.com/` | `www.example.com` |
| `example.com` | `200` | `0 / Low` | `https://example.com/` | `example.com` |
| `https://bit.ly/3xTestPhish` | `200` | `22 / Low` | `https://bit.ly/3xTestPhish` | `bit.ly` |
| `"not a valid url"` | `400` | — | — | `MALFORMED_INPUT` |
| `"Check https://example.com and bit.ly/abc123 or www.test-site.org/login"` | `200` | `12 / Low` | `https://example.com, bit.ly/abc123` *(missed `www.test-site.org/login`)* | `example.com, bit.ly` |
| `"Dear Afroz your financial well-being is in jeopardy. Legal alert is active. Follow The Link u3.mnge.co/vURq9p"` | `200` | **`0 / Low`** | **(none)** | **(none)** |

- **Root Cause for `u3.mnge.co/vURq9p` Failure:** `extractIndicatorsFromText()` in `src/lib/detectors/message.ts` only matched `https?://...` and 8 hardcoded shorteners (`bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `cutt.ly`, `rb.gy`, `wa.me`, `t.me`), missing bare `domain.tld/path` and `www.` links. Additionally, `"legal alert"` / `"in jeopardy"` were not covered in `msg-fear-suspension`.
- **Safe Browsing & SSRF:** Skipped lookups are clearly disclosed in `verificationLimitations` (`GOOGLE_SAFE_BROWSING_API_KEY is not configured`). Arbitrary user URLs are never fetched by the server.

---

## 5. Report Signing & Assistant Results (Phase 4)

- **Signed Report Generation:** Production `/api/analyze` returned `integrityToken: v1.<iatMs>.<64-hex>`.
- **Signed `/api/assistant` Follow-Up:** Returned **`HTTP 200`** with `mode: "fallback"`, `err: "ApiError"` (accepted valid signature; AI synthesis failed due to invalid Gemini key).
- **Tampered Report Rejection:** Modifying `riskScore` to `0` while keeping the original `integrityToken` returned **`HTTP 403`** (`INVALID_REPORT_SIGNATURE`).

---

## 6. Redis Rate Limiting & Security Audit (Phase 5)

- **Upstash Redis Connectivity:** `X-RateLimit-Store: upstash-redis` and `X-RateLimit-Remaining` decremented accurately across live requests (`19 -> 18 -> 17 -> 16 -> 15 -> 14 -> 13`).
- **Content-Type Validation:** `Content-Type: text/plain` returned **`HTTP 415`**.
- **Body Size Limit:** `70 KB` payload returned **`HTTP 413`**.
- **Secret Protection:** Zero API keys, Redis tokens, or signing secrets appeared in `/api/health`, API error responses, or browser output.

---

## 7. Complete Application QA Results (Phase 6 — Live Browser)

Verified via headless browser on `https://scam-shield-ai-ruby-three.vercel.app/`:
- **All 7 Pages Loaded (`HTTP 200`, `0` console errors, `0` uncaught page errors):** `/`, `/dashboard`, `/analyze`, `/report`, `/history`, `/protection`, `/methodology`.
- **End-to-End Workspace Flow (`/analyze` → `/report` → `/history` → `/dashboard`):**
  - Loaded `Fake Banking KYC SMS`, submitted scan (`inv_3eb2a8f7-462`, `Critical 100/100`, `Heuristic Fallback Mode`).
  - `Copy Report` toggled to `Copied Markdown`; `Export JSON` and `Export Markdown` downloaded valid files.
  - `/history` persisted `inv_3eb2a8f7-462` in `localStorage`.
  - `/dashboard` updated live metrics (`Total Investigations: 1`, `Mean Risk Score: 100/100`) and displayed `Gemini AI Synthesis: Configured (Unreachable — Fallback)` and `Safe Browsing & Rate Limit: SB Unset · Redis RL`.
- **Mobile Responsiveness (`375x812`):** Mobile drawer opened cleanly with all 6 nav links; zero horizontal overflow on `/` and `/analyze`.

---

## 8. Bugs Discovered, Root Causes & Local Fixes Implemented

| Severity | Issue | Root Cause | Local Fix Status |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | Gemini AI fails in production (`ApiError` / `HTTP 400`) | `GEMINI_API_KEY` is invalid (`API_KEY_INVALID`) | **Manual Vercel/env fix required** |
| **MEDIUM** | Bare domains (`u3.mnge.co/vURq9p`) & `www.` links not extracted from SMS | Hardcoded 8-shortener regex in `src/lib/detectors/message.ts` | **Fixed locally** + regression test added (pending deploy) |
| **MEDIUM** | Live deployment lacks Round 2.1 `probe=liveness`, `HTTP 503` readiness, strict `Content-Type`, and pipeline validation | Vercel is serving an earlier commit | **Fixed locally** (pending push & deploy) |

---

## 9. Local Regression & Synthetic Benchmark Results (Phase 7)

- **Vitest Suite (`npx vitest run`)**: **4 / 4 test files, 40 / 40 tests passed** (`EXIT_VITEST=0`) after final fix.
- **TypeScript (`npx tsc --noEmit`)**: **0 errors** (`EXIT_TSC=0`).
- **Production Build (`npm run build`)**: **Exit `0`** (`Next.js 16.5.0` Turbopack, 12 routes).
- **Synthetic Benchmark (230 Unique Templates, Layer 1 Deterministic — NOT real-world validation):**
  - `TP: 76` | `FN: 24` | `TN: 100` | `FP: 0`
  - **Precision:** `1.0000` | **Recall:** `0.7600` | **F1:** `0.8636` | **Accuracy:** `0.8800`
  - **Ambiguous (`Insufficient evidence`):** `30 / 30`

---

## 10. Remaining Manual Requirements & Final Recommendation

1. **Replace `GEMINI_API_KEY`:** Generate a valid Gemini API key in Google AI Studio and update `GEMINI_API_KEY` in Vercel Project Settings (and local `.env`).
2. **Optional:** Add `GOOGLE_SAFE_BROWSING_API_KEY` in Vercel if live Safe Browsing lookups are desired.
3. **Deploy Local Fixes:** With your permission, commit and push the Round 2.1 + URL-extraction fixes to GitHub so Vercel builds the latest code, then re-verify `/api/health` (`HTTP 200`, `status: "operational"`) and `gemini-hybrid` mode on `/api/analyze`.

**Final Evaluation 1 Recommendation:** **`NO-GO`** until a valid `GEMINI_API_KEY` is configured on Vercel, the local fixes are deployed, and `gemini-hybrid` AI synthesis is verified live in production.
