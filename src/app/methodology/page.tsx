import Link from "next/link";
import {
  AlertTriangle,
  ArrowRight,
  BookOpen,
  Cpu,
  Lock,
  Scale,
  ShieldCheck,
} from "lucide-react";

export default function MethodologyPage() {
  return (
    <div className="mx-auto max-w-5xl px-4 py-8 sm:px-6 lg:px-8 space-y-10">
      <div className="space-y-2 border-b border-slate-800/80 pb-5">
        <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-cyan-400">
          <BookOpen className="h-4 w-4" />
          <span>Methodology &amp; Security Architecture</span>
        </div>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100">
          How SCAM SHIELD AI Evaluates Threats Responsibly
        </h1>
        <p className="text-sm text-slate-400">
          Transparent documentation of our two-layer detection pipeline,
          prompt-injection safeguards, scoring calibration, and epistemic limits.
        </p>
      </div>

      {/* Two-Layer Pipeline */}
      <section className="grid gap-5 md:grid-cols-2">
        <div className="rounded-lg border border-slate-800 bg-[#0b111a] p-6 space-y-3">
          <div className="flex items-center gap-2 text-cyan-400">
            <ShieldCheck className="h-5 w-5" />
            <h2 className="text-base font-semibold text-slate-100">
              Layer 1: Deterministic Static Engine
            </h2>
          </div>
          <p className="text-xs leading-relaxed text-slate-300">
            Before any AI model runs, deterministic TypeScript analyzers inspect
            the exact submitted structure:
          </p>
          <ul className="space-y-1.5 text-xs text-slate-400 list-disc pl-4">
            <li>
              <strong>URLs:</strong> Scheme validation, Punycode/IDN homographs,
              IPv4/hex/IPv6 literals, `@` userinfo spoofing, URL shorteners,
              subdomain brand masquerading, typosquatting distance, and
              open-redirect query parameters.
            </li>
            <li>
              <strong>Messages:</strong> Urgency/fear coercion, OTP/PIN/KYC/seed
              harvesting, UPI QR/collect payment traps, fake job/task baits, and
              embedded URL extraction.
            </li>
            <li>
              <strong>Emails:</strong> Display-name vs. domain spoofing,
              Reply-To mismatches, optional SPF/DKIM/DMARC header checks, BEC
              wire/secrecy cues, and risky double-extension or macro
              attachments.
            </li>
          </ul>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0b111a] p-6 space-y-3">
          <div className="flex items-center gap-2 text-emerald-400">
            <Cpu className="h-5 w-5" />
            <h2 className="text-base font-semibold text-slate-100">
              Layer 2: Server-Side Gemini AI Synthesis
            </h2>
          </div>
          <p className="text-xs leading-relaxed text-slate-300">
            The server invokes Gemini via <code>@google/genai</code> using
            strict JSON schema enforcement validated by Zod:
          </p>
          <ul className="space-y-1.5 text-xs text-slate-400 list-disc pl-4">
            <li>
              <strong>Untrusted Data Isolation:</strong> User submissions are
              wrapped in delimited blocks; system instructions prohibit obeying
              embedded commands or jailbreaks.
            </li>
            <li>
              <strong>Deterministic Score Floor:</strong> AI cannot suppress
              critical static findings (such as Safe Browsing matches or
              double-extension executables).
            </li>
            <li>
              <strong>Graceful Fallback:</strong> If the API key is missing or
              Gemini fails/times out, the platform falls back transparently to
              Layer 1 heuristics and discloses the limitation.
            </li>
          </ul>
        </div>
      </section>

      {/* Security Boundaries */}
      <section className="rounded-lg border border-cyan-500/25 bg-[#0b111a] p-6 space-y-4">
        <div className="flex items-center gap-2">
          <Lock className="h-5 w-5 text-cyan-400" />
          <h2 className="text-base font-semibold text-slate-100">
            Non-Negotiable Safety &amp; Anti-SSRF Guarantees
          </h2>
        </div>
        <div className="grid gap-4 sm:grid-cols-3 text-xs text-slate-300">
          <div className="rounded border border-slate-800 bg-[#06090f] p-4 space-y-1">
            <p className="font-semibold text-slate-100">No Live URL Crawling</p>
            <p className="text-slate-400">
              The backend never sends HTTP requests to user-submitted URLs,
              preventing SSRF attacks and drive-by malware interaction.
            </p>
          </div>
          <div className="rounded border border-slate-800 bg-[#06090f] p-4 space-y-1">
            <p className="font-semibold text-slate-100">
              No Fabricated Reputation
            </p>
            <p className="text-slate-400">
              Unless <code>GOOGLE_SAFE_BROWSING_API_KEY</code> is configured,
              external blocklist status is marked &ldquo;Skipped&rdquo;—never
              invented.
            </p>
          </div>
          <div className="rounded border border-slate-800 bg-[#06090f] p-4 space-y-1">
            <p className="font-semibold text-slate-100">
              Low Risk != Verified Safe
            </p>
            <p className="text-slate-400">
              A 0–24 score indicates no static scam signals matched; newly
              created sites or compromised legitimate accounts can still pose
              risk.
            </p>
          </div>
        </div>
      </section>

      {/* Classification Scale */}
      <section className="rounded-lg border border-slate-800 bg-[#0b111a] p-6 space-y-4">
        <div className="flex items-center gap-2">
          <Scale className="h-5 w-5 text-amber-400" />
          <h2 className="text-base font-semibold text-slate-100">
            Risk Classification Calibration
          </h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-mono uppercase">
                <th className="py-2 pr-4">Category</th>
                <th className="py-2 pr-4">Score Band</th>
                <th className="py-2">Interpretation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              <tr>
                <td className="py-2.5 pr-4 font-semibold text-red-400">
                  Critical
                </td>
                <td className="py-2.5 pr-4 font-mono">75 – 100</td>
                <td className="py-2.5">
                  Strong multiple scam/phishing/malware indicators observed; do
                  not interact.
                </td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4 font-semibold text-orange-400">
                  High
                </td>
                <td className="py-2.5 pr-4 font-mono">50 – 74</td>
                <td className="py-2.5">
                  Clear social-engineering, spoofing, or structural deception
                  markers detected.
                </td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4 font-semibold text-amber-400">
                  Medium
                </td>
                <td className="py-2.5 pr-4 font-mono">25 – 49</td>
                <td className="py-2.5">
                  Suspicious or ambiguous anomalies (e.g., shorteners, urgency)
                  requiring out-of-band verification.
                </td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4 font-semibold text-emerald-400">
                  Low
                </td>
                <td className="py-2.5 pr-4 font-mono">0 – 24</td>
                <td className="py-2.5">
                  No overt static indicators observed; subject to verification
                  limitations and not a safety guarantee.
                </td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4 font-semibold text-slate-300">
                  Insufficient evidence
                </td>
                <td className="py-2.5 pr-4 font-mono">Unclassified</td>
                <td className="py-2.5">
                  Input is too brief or lacks context/links/headers to evaluate
                  reliably.
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div className="flex items-start gap-2 rounded border border-amber-500/30 bg-amber-500/5 p-3.5 text-xs text-amber-200">
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-amber-400" />
          <span>
            Always inspect the <strong>Verification Limitations</strong> panel
            on every report—especially when evaluating emails without raw
            SPF/DKIM/DMARC headers.
          </span>
        </div>
      </section>

      <div className="flex justify-end">
        <Link
          href="/analyze"
          className="inline-flex items-center gap-2 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
        >
          Test the Detection Engine
          <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      </div>
    </div>
  );
}
