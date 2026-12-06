# SCAM SHIELD AI — Full Engineering & Production Audit Report

**Audit Timestamp:** 2026-12-06T12:41:00+05:30  
**Tested Git Commit:** `6e200d8` (branch `main`, plus local uncommitted security-header fix in `next.config.ts` and regression test in `src/__tests__/round2-1-remediation.test.ts`)  
**Production URL:** `https://scam-shield-ai-ruby-three.vercel.app/`  
**Repository:** `https://github.com/afrozmiddya/SCAM-SHIELD-AI`

**Status Legend:**
- `PASS` — verified with evidence.
- `FAIL` — reproduced failure.
- `BLOCKED` — could not verify due to external dependency or environment block.
- `NOT TESTED` — not executed.
- `RISK` — working but has a meaningful weakness.

---

## 1. Executive Summary

A full engineering, security, static-quality, and live production audit was conducted on SCAM SHIELD AI.

- **Deployment Sync:** Vercel is now serving commit `6e200d8` (verified via `/api/health?probe=liveness` returning `{"status":"alive","probe":"liveness"}`, `/api/health` returning `HTTP 503` readiness `degraded`, and `u3.mnge.co/vURq9p` extracting `u3.mnge.co` on `/api/analyze`).
- **CRITICAL BLOCKER (`FAIL`) — Gemini AI Unavailable (`HTTP 403 PERMISSION_DENIED`):** Every live `/api/analyze` and `/api/assistant` call on production falls back to deterministic `heuristic-fallback` / `fallback` mode (`aiError: "ApiError"`). Direct probe of `generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash` with the configured key returned **`403 PERMISSION_DENIED` (`ACCESS_DENIED`)** — the Generative Language API is not enabled or is restricted for that key/project.
- **Security Header Gap Found & Fixed Locally (`RISK` in production until deployed):** Live production responses lacked `X-Frame-Options` and `X-Content-Type-Options` headers. Added `headers()` in `next.config.ts` locally with regression test coverage (pending push/deploy).
- **Dependency Advisory (`RISK`):** `npm audit --omit=dev` flagged 1 high-severity advisory in `zod < 4.6.6` (`GHSA-mrhx-c7xc-m3w5`, memory exhaustion on oversized collections), mitigated by strict `64 KB` / `32 KB` streaming body limits and `.max()` schema bounds.

**Final Recommendation:** **`NO-GO`** for hackathon/Evaluation 1 live approval until `GEMINI_API_KEY` is fixed (`generativelanguage.googleapis.com` enabled / fresh Google AI Studio key) and live `gemini-hybrid` mode is verified on Vercel.

---

## 2. Environment & Deployment Details

- **Production Runtime:** Vercel (`trustedProxyPlatform: "vercel"`, `environment: "production"`).
- **Required Env Vars (Presence & Validity Only — Values Redacted):**
  - `GEMINI_API_KEY`: `PASS` (present) — **API Authorization:** `FAIL` (`HTTP 403 PERMISSION_DENIED`)
  - `GEMINI_MODEL`: `PASS` (`gemini-2.5-flash`)
  - `UPSTASH_REDIS_REST_URL` & `UPSTASH_REDIS_REST_TOKEN`: `PASS` (present, reachable)
  - `REPORT_SIGNING_SECRET`: `PASS` (present, `>= 32` chars, `reportSigningValid: true`)
  - `GOOGLE_SAFE_BROWSING_API_KEY`: `NOT CONFIGURED` (optional; skipped lookups disclosed honestly)

---

## 3. Commands Executed & Exact Results

| Command | Exit Code | Result / Evidence |
| :--- | :---: | :--- |
| `git status --short` / `git log -n 3 --oneline` | `0` | Clean tree on `main` at `6e200d8` prior to local `next.config.ts` security-header fix |
| `npx vitest run` | `0` | `4` test files, `41 / 41` tests passed |
| `npx tsc --noEmit` | `0` | `0` TypeScript errors |
| `npm run build` | `0` | `Next.js 16.5.0` Turbopack compiled cleanly (12 routes) |
| `npm audit --omit=dev` (outside sandbox) | `1` | `1` high-severity advisory: `zod < 4.6.6` (`GHSA-mrhx-c7xc-m3w5`) |
| `Select-String` static scan (`dangerouslySetInnerHTML`, `as any`, `TODO`, `console.log`) | `0` | `0` matches across `src/**/*.ts` and `src/**/*.tsx` |
| ESLint (`eslint`) | `N/A` | `NOT TESTED` — ESLint is not configured (`package.json` `"lint"` runs `tsc --noEmit`) |

---

## 4. Test Cases & Verification Matrix

### A. Production Health & External Integrations
| Check | Status | Evidence |
| :--- | :---: | :--- |
| `GET /api/health?probe=liveness` | `PASS` | `HTTP 200` `{"status":"alive","probe":"liveness"}` |
| `GET /api/health` (readiness) | `PASS` (honest) | `HTTP 503` `{"status":"degraded","ready":false,"geminiReachable":"unreachable","geminiDetail":"Gemini endpoint returned HTTP 403.","redisReachable":"reachable"}` |
| Gemini AI Live Synthesis (`gemini-hybrid`) | `FAIL` | `403 PERMISSION_DENIED` (`ACCESS_DENIED` on `generativelanguage.googleapis.com`); all live scans fell back to `heuristic-fallback` |
| Upstash Redis Distributed Rate Limiting | `PASS` | `X-RateLimit-Store: upstash-redis`, live `X-RateLimit-Remaining` decrement (`19 -> 13`), `redisReachable: "reachable"` |
| Google Safe Browsing API | `NOT TESTED` | Optional `GOOGLE_SAFE_BROWSING_API_KEY` unset; skipped state clearly disclosed in report limitations |

### B. Functional, URL Extraction & Signing Tests (Production + Local)
| Check | Status | Evidence |
| :--- | :---: | :--- |
| Bare-domain & `www.` URL extraction (`u3.mnge.co/vURq9p`) | `PASS` | Production returned `urls=u3.mnge.co/vURq9p`, `domains=u3.mnge.co`, `score=20`; local unit test passes |
| Phishing SMS, Bank OTP, Fake Job, Investment, Suspicious Email | `PASS` (heuristic) | Triggered `Medium`/`High`/`Critical` accurately; `BLOCKED` for `gemini-hybrid` verification due to Gemini `403` |
| Benign & Ambiguous (`"Call me back"`) | `PASS` | Classified `Low` (`0`) and `Insufficient evidence` (`0`) respectively |
| Report Signing (`v1.<iatMs>.<64-hex>`) & Tamper Rejection | `PASS` | Signed report accepted by `/api/assistant` (`HTTP 200`, `mode: "fallback"`); tampered `riskScore` rejected with **`HTTP 403`** |
| Body Size (`70 KB`) & Strict `Content-Type` (`text/plain`) | `PASS` | Production returned `HTTP 413` and `HTTP 415` respectively |
| Malformed URL (`"not a valid url"`) | `PASS` | Production returned `HTTP 400` (`MALFORMED_INPUT`) |
| Secret Leakage Check | `PASS` | Zero secrets in `/api/health`, API responses, or logs |
| Rate-Limit `429` Burst Exhaustion on Production | `NOT TESTED` | Avoided high-volume load against production per audit rules; verified in Vitest (`corpus-and-adversarial.test.ts` & `round2-security-and-eval.test.ts`) |

### C. Live Browser QA (All 7 Routes)
| Route / Flow | Status | Evidence |
| :--- | :---: | :--- |
| `/`, `/dashboard`, `/analyze`, `/report`, `/history`, `/protection`, `/methodology` | `PASS` | All 7 routes loaded (`HTTP 200`), `0` console errors, `0` uncaught page errors |
| Workspace Scan → Report → Copy/Export → History → Dashboard | `PASS` | `Fake Banking KYC SMS` produced `inv_3eb2a8f7-462` (`Critical 100/100`), persisted in `localStorage`, exported JSON/MD, updated `/dashboard` |
| Mobile Responsiveness (`375x812`) | `PASS` | Mobile drawer functional; `0` horizontal overflow on `/` and `/analyze` |

---

## 5. Confirmed Bugs, Root Causes & Files Changed

| Severity | Issue | Root Cause | Status & File |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | Gemini API fails (`HTTP 403`) | `GEMINI_API_KEY` lacks permission for `generativelanguage.googleapis.com` (`ACCESS_DENIED`) | **Open — User Vercel/Google AI Studio action required** |
| **MEDIUM** | Missing HTTP security headers (`X-Frame-Options`, `X-Content-Type-Options`, etc.) | `next.config.ts` omitted `headers()` configuration | **Fixed locally** in `next.config.ts` + test in `src/__tests__/round2-1-remediation.test.ts` (pending deploy) |
| **LOW/RISK** | `zod < 4.6.6` advisory (`GHSA-mrhx-c7xc-m3w5`) | Using `zod@^3.24.2`; upgrading to `zod@4` is breaking | **Mitigated** by 64KB/32KB streaming body limits + `.max()` bounds |
| **LOW/RISK** | No ESLint configured | `"lint"` script runs `tsc --noEmit` only | **Documented** |

---

## 6. Synthetic Benchmark Results & Limitations

*(Synthetic deterministic Layer 1 benchmark — NOT real-world validation data)*
- **Dataset:** `230` unique examples (`100` scam, `100` benign, `30` ambiguous; `230` unique `templateId`s)
- **Metrics:** `TP: 76`, `FN: 24`, `TN: 100`, `FP: 0` | **Precision:** `1.0000` | **Recall:** `0.7600` | **F1:** `0.8636` | **Accuracy:** `0.8800` | **Ambiguous (`Insufficient evidence`):** `30 / 30`
- **Limitation:** Subtle single-cue scams (`24` FN) rely on Layer 2 Gemini AI semantic reasoning, which is currently blocked in production by the `403` API key issue.

---

## 7. Evaluation-Readiness Assessment & Final Decision

- **Strongest Dimensions:** Security architecture (Zero-SSRF, fail-closed Upstash Redis, streaming body limits, HMAC signed report context, strict Zod schemas), explainability (`Observed` vs. `Inferred`, explicit verification limitations), and UI polish across all 7 routes.
- **Weakest Dimension:** **Live AI Integration** — because Gemini returns `HTTP 403`, judges testing the live URL right now only see `heuristic-fallback` mode instead of live Gemini synthesis and interactive AI Assistant responses.
- **Final Decision:** **`NO-GO`** until:
  1. A working Google AI Studio `GEMINI_API_KEY` (with `generativelanguage.googleapis.com` enabled) is set in Vercel Environment Variables.
  2. Local `next.config.ts` security headers are pushed/deployed (with your authorization).
  3. `GET /api/health` returns `HTTP 200` (`status: "operational"`, `geminiReachable: "reachable"`) and `POST /api/analyze` returns `analysisMode: "gemini-hybrid"`.


---

## 8. Gemini Recovery & Release Verification (2026-12-06T12:52:30+05:30)

### A. Gemini Root Cause Diagnosis
- **Initial `403 PERMISSION_DENIED`:** Resolved after user updated API/project permissions; `GET /v1beta/models?pageSize=5` and `GET /v1beta/models/gemini-2.5-flash` now return `HTTP 200`.
- **True Root Cause of Live `ApiError` (`gemini-hybrid` failure):** Direct `POST /v1beta/models/gemini-2.5-flash:generateContent` returned **`HTTP 404 NOT_FOUND`**:
  > `"This model models/gemini-2.5-flash is no longer available to new users. Please update your code to use models/gemini-3.5-flash-lite for the latest features and improvements."`
- **Why `/api/health` gave a false-positive `reachable`:** `checkGeminiReachability()` previously called `GET /v1beta/models/${model}`, which returned `HTTP 200` metadata even when `generateContent` was disabled (`404`).

### B. Code Fixes Implemented Locally (Pending Push & Deploy)
1. **`src/lib/ai/gemini.ts`:**
   - Updated `DEFAULT_MODEL` from `"gemini-2.5-flash"` to `"gemini-3.5-flash-lite"`.
   - Upgraded `checkGeminiReachability()` to probe `POST /v1beta/models/${model}:countTokens` (zero generation tokens; verified `gemini-2.5-flash` returns `HTTP 404` while `gemini-3.5-flash-lite` returns `HTTP 200`).
   - Added `formatSanitizedAiError(err)` to surface HTTP status codes (e.g., `ApiError (HTTP 404)`) without leaking keys.
2. **`.env.example` & `README.md`:** Updated `GEMINI_MODEL=gemini-3.5-flash-lite`.
3. **`next.config.ts` & `src/__tests__/round2-1-remediation.test.ts`:** Configured `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, and `X-DNS-Prefetch-Control: off` across `/:path*` with unit test verification.

### C. Live Verification Results
- **Local Live Gemini (`gemini-3.5-flash-lite`) Verification:**
  - `checkGeminiReachability()` → `PASS` (`reachable: "reachable"`, `countTokens` HTTP `200`)
  - Phishing SMS (`generateThreatReport`) → `PASS` (`mode: "gemini-hybrid"`, `model: "gemini-3.5-flash-lite"`, `score: 95`, `class: "Critical"`, `conf: "High"`)
  - Benign Message (`generateThreatReport`) → `PASS` (`mode: "gemini-hybrid"`, `model: "gemini-3.5-flash-lite"`, `score: 0`, `class: "Low"`, `conf: "Medium"`)
  - Assistant (`runAssistantFollowUp`) → `PASS` (`mode: "gemini"`, `model: "gemini-3.5-flash-lite"`, `answerLen: 1447`)
- **Deployed Production (`https://scam-shield-ai-ruby-three.vercel.app/`, commit `6e200d8`):**
  - `GET /api/health` → `HTTP 200` (`status: "operational"`), **but** still using `gemini-2.5-flash`
  - `POST /api/analyze` (phishing & benign) → `FAIL` (`mode: "heuristic-fallback"`, `aiErr: "ApiError"`)
  - `POST /api/assistant` (signed) → `FAIL` (`mode: "fallback"`, `err: "ApiError"`)
  - Security headers (`X-Frame-Options`, `X-Content-Type-Options`) → `FAIL` (absent on live site until `next.config.ts` is deployed)

### D. Zod Dependency Advisory (`GHSA-mrhx-c7xc-m3w5`)
- **Installed Version & Path:** `scam-shield-ai@1.0.0 -> zod@3.25.76` (direct dependency `"zod": "^3.24.2"`).
- **Patched Version:** `zod >= 4.6.6` (`latest: 4.6.7`), which is a **major breaking upgrade** (`v3 -> v4`).
- **Risk & Mitigation:** Major upgrade deferred to avoid breaking schema APIs without dedicated migration testing; risk is mitigated by streaming `64 KB` / `32 KB` body limits (`body-limit.ts`) and explicit `.max()` bounds on all Zod arrays and strings.

### E. Final Regression & GO / NO-GO Decision
- `npx vitest run` → **Exit `0`** (`4` test files, `41 / 41` tests passed)
- `npx tsc --noEmit` → **Exit `0`** (`0` errors)
- `npm run build` → **Exit `0`** (`Next.js 16.5.0` Turbopack, 12 routes)
- **Final Evaluation 1 Decision:** **`NO-GO`** — Live production on `https://scam-shield-ai-ruby-three.vercel.app/` is still falling back to `heuristic-fallback` on `gemini-2.5-flash` and missing security headers. **Action Required:** Authorize pushing the local changes (`gemini-3.5-flash-lite`, `:countTokens` health probe, `next.config.ts` security headers) and set `GEMINI_MODEL=gemini-3.5-flash-lite` in Vercel Environment Variables, then re-verify `gemini-hybrid` live.
