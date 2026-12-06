"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { SCAM_PLAYBOOKS, type ScamPlaybook } from "@/lib/data/playbooks";

const HANDOFF_KEY = "scam_shield_pending_payload_v1";

export default function ProtectionCentrePage() {
  const router = useRouter();
  const [selectedCategory, setSelectedCategory] = useState<string>("All");

  const categories = [
    "All",
    ...Array.from(new Set(SCAM_PLAYBOOKS.map((p) => p.category))),
  ];

  const visiblePlaybooks =
    selectedCategory === "All"
      ? SCAM_PLAYBOOKS
      : SCAM_PLAYBOOKS.filter((p) => p.category === selectedCategory);

  function inspectPlaybook(playbook: ScamPlaybook) {
    if (typeof window !== "undefined") {
      window.sessionStorage.setItem(
        HANDOFF_KEY,
        JSON.stringify({
          payload: playbook.tryPayload,
          label: `Playbook: ${playbook.title}`,
        })
      );
    }
    router.push("/analyze");
  }

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8 space-y-8">
      <div className="flex flex-col gap-2 border-b border-slate-800/80 pb-5">
        <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-emerald-400">
          <ShieldAlert className="h-4 w-4" />
          <span>Educational Protection Centre</span>
        </div>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100">
          Digital Scam Playbooks &amp; Defense Protocols
        </h1>
        <p className="text-sm text-slate-400 max-w-3xl">
          Learn how real-world social engineering attacks manipulate victims,
          review red flags, and load synthetic examples directly into the Threat
          Analysis Workspace to see the detection engine in action.
        </p>
      </div>

      {/* Category Filter */}
      <div className="flex flex-wrap gap-2">
        {categories.map((cat) => (
          <button
            key={cat}
            type="button"
            onClick={() => setSelectedCategory(cat)}
            className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
              selectedCategory === cat
                ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                : "border-slate-800 bg-[#0b111a] text-slate-400 hover:text-slate-200"
            }`}
          >
            {cat}
          </button>
        ))}
      </div>

      {/* Playbook Cards */}
      <div className="space-y-6">
        {visiblePlaybooks.map((playbook) => (
          <article
            key={playbook.id}
            className="rounded-lg border border-slate-800 bg-[#0b111a] p-5 sm:p-6 space-y-5"
          >
            <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                      playbook.severity === "Critical"
                        ? "border-red-500/40 bg-red-500/15 text-red-300"
                        : "border-orange-500/40 bg-orange-500/15 text-orange-300"
                    }`}
                  >
                    {playbook.severity} Risk Pattern
                  </span>
                  <span className="text-xs font-mono text-slate-400">
                    {playbook.category}
                  </span>
                </div>
                <h2 className="text-lg font-bold text-slate-100">
                  {playbook.title}
                </h2>
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed max-w-3xl">
                  {playbook.summary}
                </p>
              </div>

              <button
                type="button"
                onClick={() => inspectPlaybook(playbook)}
                className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 shrink-0"
              >
                <Sparkles className="h-3.5 w-3.5" />
                Inspect in Workspace
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            {/* Synthetic Example Box */}
            <div className="rounded border border-slate-800 bg-[#06090f] p-3.5">
              <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500 mb-1">
                Synthetic Example Lure
              </p>
              <p className="font-mono text-xs text-slate-300">
                {playbook.syntheticExample}
              </p>
            </div>

            {/* 3-Column Breakdown */}
            <div className="grid gap-4 md:grid-cols-3">
              <div className="rounded border border-slate-800/80 bg-[#070b12] p-4 space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-amber-300">
                  Psychological Triggers
                </h3>
                <ul className="space-y-1.5 text-xs text-slate-400 list-disc pl-4">
                  {playbook.psychologicalTriggers.map((t) => (
                    <li key={t}>{t}</li>
                  ))}
                </ul>
              </div>

              <div className="rounded border border-slate-800/80 bg-[#070b12] p-4 space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-red-300 flex items-center gap-1.5">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  Key Red Flags
                </h3>
                <ul className="space-y-1.5 text-xs text-slate-400 list-disc pl-4">
                  {playbook.redFlags.map((r) => (
                    <li key={r}>{r}</li>
                  ))}
                </ul>
              </div>

              <div className="rounded border border-slate-800/80 bg-[#070b12] p-4 space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-emerald-300 flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  How to Verify Safely
                </h3>
                <ul className="space-y-1.5 text-xs text-slate-400 list-disc pl-4">
                  {playbook.howToVerify.map((v) => (
                    <li key={v}>{v}</li>
                  ))}
                </ul>
              </div>
            </div>
          </article>
        ))}
      </div>
    </div>
  );
}
