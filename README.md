# SCAM SHIELD AI

**AI-Powered Digital Scam Detection & Threat Investigation Platform**  
Built for **PromptWars x Sphoorthy Engineering College**

SCAM SHIELD AI inspects suspicious **URLs**, **messages (SMS/WhatsApp/Telegram/DMs)**, and **emails** using a two-layer hybrid architecture: deterministic structural/lexical security heuristics paired with server-side **Google Gemini AI** structured reasoning.

---

## Architecture Overview

1. **Validation & Normalization Layer (`src/lib/validation/schemas.ts`)**
   - Strict Zod schemas validate all API requests (`/api/analyze`, `/api/assistant`) and enforce length limits, URL normalization, and malformed input rejection (`HTTP 400`).
2. **Layer 1 — Deterministic Detection Engine (`src/lib/detectors/`)**
   - **URL Analyzer (`url.ts`)**: Parses schemes, punycode (`xn--`) and Unicode homographs, raw/obfuscated IPv4/IPv6 hosts, `@` userinfo obfuscation, URL shorteners, subdomain brand spoofing, typosquatting distance, and open-redirect parameters. **Never visits arbitrary user-supplied URLs from the server (SSRF-safe).**
   - **Message Analyzer (`message.ts`)**: Extracts URLs, emails, phone numbers, and UPI payment handles; detects urgency, fear/coercion, OTP/PIN/KYC/seed harvesting, UPI QR/PIN-to-receive traps, and fake job/task scams; flags overly brief inputs as `Insufficient evidence`.
   - **Email Analyzer (`email.ts`)**: Checks display-name vs. free-webmail spoofing, `From` vs. `Reply-To` mismatches, optional `SPF/DKIM/DMARC` headers, Business Email Compromise (BEC) lures, and risky attachment extensions (e.g., `.pdf.exe`, `.docm`, `.html`). Explicitly flags verification gaps when raw email headers are absent.
   - **Google Safe Browsing v4 (`safe-browsing.ts`)**: Optional server-side threat lookup when `GOOGLE_SAFE_BROWSING_API_KEY` is configured.
3. **Layer 2 — Server-Side Gemini AI Investigation (`src/lib/ai/`)**
   - Invokes Gemini securely via `@google/genai` with strict JSON schema output validated by Zod.
   - Wraps user-submitted content in untrusted-data delimiters to resist prompt injection and enforces a deterministic risk-score floor so AI cannot suppress critical static findings.
   - Distinguishes **Observed Facts** from **Inferred Risks**, surfaces **Verification Limitations**, and transparently enters `heuristic-fallback` mode if `GEMINI_API_KEY` is missing or an API outage occurs.

---

## Pages Implemented

- `/` — **Landing Page**: Product overview, two-layer pipeline, and forensic capabilities.
- `/dashboard` — **Security Dashboard**: Live engine capability telemetry (`/api/health`), Recharts risk/vector visualizations, and recent investigations.
- `/analyze` — **Threat Analysis Workspace**: Tabbed URL, Message, and Email analyzers with one-click labeled synthetic test cases.
- `/report` & `/report/[id]` — **Investigation Report**: Risk gauge, phrase highlighter, explainable evidence filter (`Observed` vs. `Inferred`), manipulation breakdown chart, interactive defense checklist, JSON/Markdown export, and contextual **AI Investigation Assistant**.
- `/history` — **Analysis History**: Persistent browser `localStorage` archive with search and type/risk filters.
- `/protection` — **Protection Centre**: Real-world scam playbooks with psychological triggers, red flags, verification protocols, and one-click workspace loading.
- `/methodology` — **About & Methodology**: Full transparency on scoring calibration, anti-SSRF guarantees, and epistemic boundaries.

---

## Environment Variables

Copy `.env.example` to `.env.local` for local development or configure in Vercel Project Settings:

```bash
# Required for Gemini AI Threat Investigation & Follow-up Assistant
GEMINI_API_KEY=

# Optional: Override default Gemini model (defaults to gemini-3.5-flash-lite)
GEMINI_MODEL=gemini-3.5-flash-lite

# Required in Production: Persistent HMAC secret (>= 32 chars) for signing Investigation Reports
REPORT_SIGNING_SECRET=

# Required in Production for Distributed Rate Limiting (Upstash Redis REST)
UPSTASH_REDIS_REST_URL=
UPSTASH_REDIS_REST_TOKEN=

# Optional: Google Safe Browsing Lookup API v4 key
GOOGLE_SAFE_BROWSING_API_KEY=

# Optional: Trusted proxy platform ("vercel" | "cloudflare" | "reverse-proxy")
TRUSTED_PROXY_PLATFORM=
```

All API keys remain strictly server-side (`process.env`) and are never exposed to the browser.

---

## Local Setup & Commands

```bash
# 1. Install dependencies
npm install

# 2. Configure environment variables
cp .env.example .env.local
# Add your GEMINI_API_KEY in .env.local

# 3. Run development server
npm run dev

# 4. Run automated test suite (Vitest)
npm test

# 5. Type-check & build for production
npm run lint
npm run build
```

---

## Testing Coverage (`src/__tests__/`)

Automated Vitest suite (4 test files, 41 tests) verifies:
- Fake banking SMS detection
- Suspicious UPI / QR payment request detection
- Fake remote job / task scam detection
- Phishing URL detection (subdomain spoof, punycode, `@` obfuscation, IP host, open redirect) with zero server-side URL fetching
- Legitimate URL handling (low score + verification limitations without false "verified safe" claims)
- Normal personal message baseline
- Impersonation BEC email with double-extension attachment & missing-header disclosure
- Insufficient evidence classification for ambiguous short inputs
- Malformed input rejection (`HTTP 400`)
- AI API unavailability / missing key graceful `heuristic-fallback` handling
- Google Safe Browsing network error resilience

---

## Deploying to Vercel

1. Push this repository to GitHub.
2. Import the repository in [Vercel](https://vercel.com/new).
3. Add `GEMINI_API_KEY` (and optionally `GOOGLE_SAFE_BROWSING_API_KEY`) under **Environment Variables**.
4. Deploy (`vercel.json` is pre-configured for Next.js App Router with 30s serverless function duration for AI routes).
