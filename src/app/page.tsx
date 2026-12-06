import Link from "next/link";
import {
  Activity,
  ArrowRight,
  BookOpen,
  Cpu,
  Eye,
  Globe,
  Lock,
  Mail,
  MessageSquareWarning,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";

export default function LandingPage() {
  return (
    <div className="mx-auto max-w-7xl px-4 py-12 sm:px-6 lg:px-8 space-y-16">
      {/* Hero Section */}
      <section className="relative overflow-hidden rounded-lg border border-cyan-500/25 bg-[#0b111a] p-6 sm:p-10 lg:p-12">
        <div className="pointer-events-none absolute -right-24 -top-24 h-72 w-72 rounded-full bg-cyan-500/10 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-24 left-1/3 h-64 w-64 rounded-full bg-emerald-500/10 blur-3xl" />

        <div className="relative z-10 grid gap-10 lg:grid-cols-12 lg:items-center">
          <div className="lg:col-span-7 space-y-6">
            <div className="inline-flex items-center gap-2 rounded border border-cyan-500/35 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] uppercase tracking-widest text-cyan-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse" />
              Explainable Scam Intelligence Platform
            </div>

            <h1 className="text-3xl sm:text-5xl font-bold tracking-tight text-slate-50 leading-[1.1]">
              Detect, Deconstruct &amp; Neutralize{" "}
              <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyan-400 to-emerald-400">
                Digital Scams
              </span>{" "}
              Before They Strike.
            </h1>

            <p className="text-sm sm:text-base leading-relaxed text-slate-300 max-w-2xl">
              SCAM SHIELD AI pairs deterministic static security heuristics with
              server-side Gemini AI reasoning to investigate suspicious URLs,
              SMS/WhatsApp messages, and phishing emails—separating directly
              observed evidence from inferred risk without ever visiting risky links.
            </p>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <Link
                href="/analyze"
                className="inline-flex items-center gap-2 rounded-md border border-cyan-400/60 bg-cyan-500/20 px-5 py-3 text-xs font-bold uppercase tracking-wider text-cyan-100 transition-all hover:bg-cyan-500/30"
              >
                <Terminal className="h-4 w-4" />
                Launch Threat Workspace
                <ArrowRight className="h-4 w-4" />
              </Link>
              <Link
                href="/dashboard"
                className="inline-flex items-center gap-2 rounded-md border border-slate-700 bg-slate-900/90 px-5 py-3 text-xs font-semibold uppercase tracking-wider text-slate-200 transition-colors hover:border-slate-500"
              >
                <Activity className="h-4 w-4 text-emerald-400" />
                Security Dashboard
              </Link>
              <Link
                href="/protection"
                className="inline-flex items-center gap-2 rounded-md border border-slate-800 bg-[#070b12] px-4 py-3 text-xs font-medium text-slate-300 transition-colors hover:border-cyan-500/40 hover:text-cyan-200"
              >
                <ShieldAlert className="h-4 w-4 text-amber-400" />
                Protection Centre
              </Link>
            </div>
          </div>

          {/* Live Architecture Telemetry Card */}
          <div className="lg:col-span-5 rounded-md border border-slate-800 bg-[#06090f] p-5 space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <span className="text-cyan-400 font-semibold">
                DETECTION PIPELINE // v1.0
              </span>
              <span className="rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 text-[10px] text-emerald-300">
                SSRF-SAFE
              </span>
            </div>

            <div className="space-y-3">
              {[
                {
                  step: "01",
                  title: "Zod Normalization & Bounds",
                  desc: "Validates URL syntax, rejects dangerous schemes, extracts embedded indicators.",
                },
                {
                  step: "02",
                  title: "Deterministic Heuristics",
                  desc: "Punycode, subdomain spoofing, UPI/payment traps, attachment double-extensions.",
                },
                {
                  step: "03",
                  title: "Gemini Structured Synthesis",
                  desc: "Prompt-injection isolated JSON analysis with Observed vs. Inferred provenance.",
                },
                {
                  step: "04",
                  title: "Interactive Report & Assistant",
                  desc: "Calibrated 0–100 score, highlighted phrases, action checklist & Q&A.",
                },
              ].map((item) => (
                <div
                  key={item.step}
                  className="flex items-start gap-3 rounded border border-slate-800/80 bg-[#0b111a] p-3"
                >
                  <span className="text-cyan-400 font-bold">{item.step}</span>
                  <div>
                    <p className="text-slate-100 font-semibold">{item.title}</p>
                    <p className="text-[11px] text-slate-400 mt-0.5 font-sans">
                      {item.desc}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Three Primary Inspection Vectors */}
      <section className="space-y-6">
        <div className="flex flex-col gap-2">
          <span className="font-mono text-xs uppercase tracking-widest text-cyan-400">
            Core Detection Vectors
          </span>
          <h2 className="text-2xl font-bold text-slate-100">
            Three Specialized Forensic Analyzers
          </h2>
        </div>

        <div className="grid gap-5 md:grid-cols-3">
          {[
            {
              icon: Globe,
              title: "URL Structural Inspector",
              accent: "text-cyan-400",
              points: [
                "Detects punycode (xn--) & Unicode homographs",
                "Flags subdomain brand spoofing & typosquatting",
                "Catches IP literals, '@' userinfo & open redirects",
                "Optional Google Safe Browsing v4 lookup (never visits URL)",
              ],
            },
            {
              icon: MessageSquareWarning,
              title: "Message & Social-Engineering Engine",
              accent: "text-emerald-400",
              points: [
                "Exposes artificial urgency & account-lockout fear",
                "Identifies UPI QR / PIN-to-receive & gift-card traps",
                "Flags OTP, CVV, KYC & seed-phrase harvesting",
                "Extracts and inspects embedded shortened/raw links",
              ],
            },
            {
              icon: Mail,
              title: "Email & BEC Forensics",
              accent: "text-amber-400",
              points: [
                "Detects display-name spoofing & Reply-To mismatches",
                "Evaluates SPF/DKIM/DMARC header signals when supplied",
                "Flags double-extension (.pdf.exe) & macro attachments",
                "Explicitly discloses limits when raw headers are absent",
              ],
            },
          ].map((card) => {
            const Icon = card.icon;
            return (
              <div
                key={card.title}
                className="rounded-lg border border-slate-800 bg-[#0b111a] p-6 space-y-4 hover:border-cyan-500/35 transition-colors"
              >
                <div className="flex items-center gap-3">
                  <div className="flex h-10 w-10 items-center justify-center rounded-md border border-slate-800 bg-[#06090f]">
                    <Icon className={`h-5 w-5 ${card.accent}`} />
                  </div>
                  <h3 className="text-base font-semibold text-slate-100">
                    {card.title}
                  </h3>
                </div>
                <ul className="space-y-2 text-xs text-slate-400">
                  {card.points.map((pt) => (
                    <li key={pt} className="flex items-start gap-2">
                      <span className="mt-1.5 h-1 w-1 rounded-full bg-cyan-400 shrink-0" />
                      <span>{pt}</span>
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </div>
      </section>

      {/* Epistemic Rigor & Differentiating Principles */}
      <section className="rounded-lg border border-slate-800 bg-[#0b111a] p-6 sm:p-8 space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <span className="font-mono text-xs uppercase tracking-widest text-emerald-400">
              Built for Credibility &amp; Trust
            </span>
            <h2 className="mt-1 text-xl font-bold text-slate-100">
              Why SCAM SHIELD AI Never Fakes Certainty
            </h2>
          </div>
          <Link
            href="/methodology"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-400 hover:text-cyan-300"
          >
            <BookOpen className="h-4 w-4" />
            Read Full Methodology
          </Link>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[
            {
              icon: Eye,
              title: "Observed vs. Inferred",
              desc: "Every finding explicitly tags whether it was directly observed in the payload or inferred as attacker intent.",
            },
            {
              icon: Lock,
              title: "Zero Server-Side Crawling",
              desc: "Arbitrary user URLs are never fetched from our server—eliminating SSRF and malicious payload execution.",
            },
            {
              icon: Cpu,
              title: "Prompt-Injection Hardened",
              desc: "Untrusted submissions are isolated in strict delimiters and checked against deterministic score floors.",
            },
            {
              icon: Sparkles,
              title: "Honest Uncertainty",
              desc: "Brief texts return 'Insufficient evidence', and 'Low' risk never pretends to guarantee safety.",
            },
          ].map((item) => {
            const Icon = item.icon;
            return (
              <div
                key={item.title}
                className="rounded-md border border-slate-800 bg-[#06090f] p-4 space-y-2"
              >
                <Icon className="h-4 w-4 text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  {item.title}
                </h3>
                <p className="text-xs leading-relaxed text-slate-400">
                  {item.desc}
                </p>
              </div>
            );
          })}
        </div>
      </section>

      {/* Bottom CTA */}
      <section className="flex flex-col sm:flex-row items-center justify-between gap-4 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-6">
        <div className="flex items-center gap-3">
          <ShieldCheck className="h-8 w-8 text-emerald-400 shrink-0" />
          <div>
            <h3 className="text-base font-semibold text-slate-100">
              Ready to test with real-world synthetic scam cases?
            </h3>
            <p className="text-xs text-slate-400">
              Load fake banking SMS, UPI QR traps, BEC emails, phishing URLs, or benign controls in one click.
            </p>
          </div>
        </div>
        <Link
          href="/analyze"
          className="inline-flex items-center gap-2 rounded-md border border-emerald-400/60 bg-emerald-500/20 px-4 py-2.5 text-xs font-bold uppercase tracking-wider text-emerald-100 hover:bg-emerald-500/30 shrink-0"
        >
          Open Workspace
          <ArrowRight className="h-4 w-4" />
        </Link>
      </section>
    </div>
  );
}
