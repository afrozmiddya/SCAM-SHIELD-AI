"use client";

import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckSquare,
  Copy,
  Download,
  ExternalLink,
  Eye,
  FileWarning,
  Info,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  Terminal,
} from "lucide-react";
import type { EvidenceSource, ThreatReport } from "@/lib/types/threat";
import { formatReportAsMarkdown } from "@/lib/storage/history";
import {
  ConfidenceBadge,
  RiskBadge,
  getRiskVisuals,
  getSeverityBadgeClass,
} from "@/components/ui/RiskBadge";
import {
  ManipulationVectorsChart,
  RiskScoreMeter,
} from "@/components/report/RiskScoreChart";
import { InvestigationAssistant } from "@/components/report/InvestigationAssistant";

function HighlightedArtifact({
  text,
  phrases,
}: {
  text: string;
  phrases: string[];
}) {
  const segments = useMemo(() => {
    const clean = phrases
      .map((p) => p.trim())
      .filter((p) => p.length >= 3)
      .slice(0, 12);
    if (clean.length === 0) return [{ text, highlighted: false }];

    const escaped = clean
      .sort((a, b) => b.length - a.length)
      .map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    const regex = new RegExp(`(${escaped.join("|")})`, "gi");
    const parts = text.split(regex);
    return parts.map((part) => ({
      text: part,
      highlighted: clean.some((p) => p.toLowerCase() === part.toLowerCase()),
    }));
  }, [text, phrases]);

  return (
    <p className="font-mono text-xs leading-relaxed text-slate-300 break-words whitespace-pre-wrap">
      {segments.map((seg, idx) =>
        seg.highlighted ? (
          <mark
            key={idx}
            className="rounded-sm border border-red-500/40 bg-red-500/20 px-1 py-0.5 text-red-200"
          >
            {seg.text}
          </mark>
        ) : (
          <span key={idx}>{seg.text}</span>
        )
      )}
    </p>
  );
}

export function ThreatReportView({ report }: { report: ThreatReport }) {
  const [evidenceFilter, setEvidenceFilter] = useState<"all" | EvidenceSource>("all");
  const [checkedActions, setCheckedActions] = useState<Record<number, boolean>>({});
  const [copied, setCopied] = useState(false);

  const visuals = getRiskVisuals(report.riskClassification);

  const rawArtifactText = useMemo(() => {
    if (report.rawInput.type === "url") return report.rawInput.url;
    if (report.rawInput.type === "message") return report.rawInput.message;
    return [
      report.rawInput.sender ? `From: ${report.rawInput.sender}` : "",
      report.rawInput.replyTo ? `Reply-To: ${report.rawInput.replyTo}` : "",
      report.rawInput.subject ? `Subject: ${report.rawInput.subject}` : "",
      "",
      report.rawInput.body,
    ]
      .filter((l) => l !== undefined)
      .join("\n");
  }, [report]);

  const filteredEvidence = useMemo(() => {
    if (evidenceFilter === "all") return report.evidenceFound;
    return report.evidenceFound.filter((e) => e.source === evidenceFilter);
  }, [report.evidenceFound, evidenceFilter]);

  function downloadFile(content: string, filename: string, mime: string) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function copySummary() {
    try {
      await navigator.clipboard.writeText(formatReportAsMarkdown(report));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Ignore clipboard failures
    }
  }

  return (
    <div className="space-y-6">
      {/* Top Executive Verdict Banner */}
      <section
        className={`rounded-lg border ${visuals.borderAccent} bg-[#0b111a] p-5 sm:p-6`}
      >
        <div className="flex flex-col gap-5 lg:flex-row lg:items-start lg:justify-between">
          <div className="space-y-3 max-w-3xl">
            <div className="flex flex-wrap items-center gap-2">
              <RiskBadge
                classification={report.riskClassification}
                score={report.riskScore}
              />
              <ConfidenceBadge level={report.confidenceLevel} />
              <span className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-[11px] uppercase text-slate-300">
                {report.inputType} scan
              </span>
              <span
                className={`inline-flex items-center gap-1 rounded border px-2.5 py-1 font-mono text-[11px] ${
                  report.analysisMode === "gemini-hybrid"
                    ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-300"
                    : "border-amber-500/40 bg-amber-500/10 text-amber-300"
                }`}
              >
                <Sparkles className="h-3 w-3" />
                {report.analysisMode === "gemini-hybrid"
                  ? `AI + Heuristics (${report.aiModel})`
                  : "Heuristic Fallback Mode"}
              </span>
            </div>

            <p className="text-sm sm:text-base leading-relaxed text-slate-100">
              {report.explanation}
            </p>

            <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400">
              <span className="font-mono">ID: {report.id}</span>
              <span>
                Analyzed: {new Date(report.createdAt).toLocaleString()}
              </span>
              <span>{report.confidenceRationale}</span>
            </div>
          </div>

          <div className="w-full lg:w-72 shrink-0 rounded-md border border-slate-800 bg-[#070b12] p-4">
            <RiskScoreMeter
              score={report.riskScore}
              classification={report.riskClassification}
            />
          </div>
        </div>

        {/* Action toolbar */}
        <div className="mt-5 flex flex-wrap items-center gap-2 border-t border-slate-800/80 pt-4">
          <button
            type="button"
            onClick={copySummary}
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200 transition-colors"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
            {copied ? "Copied Markdown" : "Copy Report"}
          </button>
          <button
            type="button"
            onClick={() =>
              downloadFile(
                JSON.stringify(report, null, 2),
                `${report.id}-report.json`,
                "application/json"
              )
            }
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200 transition-colors"
          >
            <Download className="h-3.5 w-3.5" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={() =>
              downloadFile(
                formatReportAsMarkdown(report),
                `${report.id}-report.md`,
                "text/markdown"
              )
            }
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200 transition-colors"
          >
            <Download className="h-3.5 w-3.5" />
            Export Markdown
          </button>
        </div>
      </section>

      {/* AI Error / Safe Browsing Status Strip */}
      {(report.aiError || report.safeBrowsing.status !== "skipped") && (
        <div className="grid gap-3 md:grid-cols-2">
          {report.aiError && (
            <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3.5 text-xs text-amber-200 flex items-start gap-2.5">
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-amber-400" />
              <div>
                <span className="font-semibold block">
                  AI Synthesis Unavailable — Deterministic Fallback Active
                </span>
                <span className="text-amber-300/90">{report.aiError}</span>
              </div>
            </div>
          )}
          <div
            className={`rounded-md border p-3.5 text-xs flex items-start gap-2.5 ${
              report.safeBrowsing.status === "flagged"
                ? "border-red-500/40 bg-red-500/10 text-red-200"
                : "border-slate-800 bg-[#0b111a] text-slate-300"
            }`}
          >
            <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5 text-cyan-400" />
            <div>
              <span className="font-semibold block">
                Google Safe Browsing: {report.safeBrowsing.status.toUpperCase()}
              </span>
              <span className="text-slate-400">{report.safeBrowsing.detail}</span>
            </div>
          </div>
        </div>
      )}

      {/* Inspected Artifact with Highlighted Phrases + Manipulation Vectors */}
      <div className="grid gap-6 lg:grid-cols-12">
        <div className="lg:col-span-7 rounded-lg border border-slate-800 bg-[#0b111a] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Terminal className="h-4 w-4 text-cyan-400" />
              Inspected Artifact &amp; Phrase Highlighting
            </h2>
            <span className="font-mono text-[11px] text-slate-400">
              {report.suspiciousPhrases.length} flagged token(s)
            </span>
          </div>

          <div className="rounded border border-slate-800 bg-[#06090f] p-4 max-h-64 overflow-y-auto">
            <HighlightedArtifact
              text={rawArtifactText}
              phrases={report.suspiciousPhrases.map((p) => p.phrase)}
            />
          </div>

          {/* Suspicious Phrases Legend */}
          {report.suspiciousPhrases.length > 0 && (
            <div className="space-y-2">
              <p className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
                Suspicious Phrases Breakdown
              </p>
              <div className="space-y-2">
                {report.suspiciousPhrases.map((sp, i) => (
                  <div
                    key={i}
                    className="rounded border border-slate-800/90 bg-slate-950/60 px-3 py-2 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-red-300">
                        &ldquo;{sp.phrase}&rdquo;
                      </span>
                      <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10px] text-cyan-300">
                        {sp.technique}
                      </span>
                    </div>
                    <p className="mt-1 text-slate-400">{sp.reason}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="lg:col-span-5 rounded-lg border border-slate-800 bg-[#0b111a] p-5 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Manipulation Tactics Breakdown
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Intensity of psychological and structural attack vectors detected
            </p>
          </div>
          <ManipulationVectorsChart vectors={report.manipulationVectors} />

          {/* Extracted Indicators */}
          <div className="border-t border-slate-800 pt-3 space-y-2">
            <p className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              Extracted Technical Indicators
            </p>
            <div className="flex flex-wrap gap-1.5 text-[11px] font-mono">
              {report.extractedIndicators.domains.map((d) => (
                <span
                  key={d}
                  className="inline-flex items-center gap-1 rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-cyan-200"
                >
                  <ExternalLink className="h-3 w-3" />
                  {d}
                </span>
              ))}
              {report.extractedIndicators.paymentHandles.map((p) => (
                <span
                  key={p}
                  className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-amber-200"
                >
                  UPI/Pay: {p}
                </span>
              ))}
              {report.extractedIndicators.emails.map((em) => (
                <span
                  key={em}
                  className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300"
                >
                  {em}
                </span>
              ))}
              {report.extractedIndicators.domains.length === 0 &&
                report.extractedIndicators.paymentHandles.length === 0 &&
                report.extractedIndicators.emails.length === 0 && (
                  <span className="text-slate-500">
                    No external domains, emails, or payment handles extracted.
                  </span>
                )}
            </div>
          </div>
        </div>
      </div>

      {/* Explainable Evidence Section */}
      <section className="rounded-lg border border-slate-800 bg-[#0b111a] p-5 space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Eye className="h-4 w-4 text-emerald-400" />
              Explainable Threat Intelligence ({report.evidenceFound.length})
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Every indicator distinguishes directly observed evidence from inferred analytical risks.
            </p>
          </div>
          <div className="flex items-center gap-1 rounded border border-slate-800 bg-slate-950 p-1 text-xs">
            {(["all", "observed", "inferred"] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setEvidenceFilter(tab)}
                className={`rounded px-2.5 py-1 capitalize transition-colors ${
                  evidenceFilter === tab
                    ? "bg-cyan-500/20 text-cyan-200 font-medium"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {tab}
              </button>
            ))}
          </div>
        </div>

        {filteredEvidence.length === 0 ? (
          <div className="rounded border border-slate-800 bg-slate-950/60 p-4 text-xs text-slate-400">
            No {evidenceFilter === "all" ? "" : evidenceFilter} risk indicators were recorded for this filter.
          </div>
        ) : (
          <div className="grid gap-3 md:grid-cols-2">
            {filteredEvidence.map((item) => (
              <div
                key={item.id}
                className="rounded-md border border-slate-800 bg-[#070b12] p-4 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${getSeverityBadgeClass(
                      item.severity
                    )}`}
                  >
                    {item.severity}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <span className="rounded border border-slate-800 bg-slate-900 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                      {item.source}
                    </span>
                    <span className="text-[11px] text-slate-500">
                      {item.category}
                    </span>
                  </div>
                </div>
                <h3 className="text-sm font-semibold text-slate-100">
                  {item.title}
                </h3>
                <p className="text-xs leading-relaxed text-slate-400">
                  {item.detail}
                </p>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Observed Facts vs Inferred Risks + Attack Techniques */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-800 bg-[#0b111a] p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-100">
            Observed Facts vs. Inferred Risks
          </h2>
          <div className="space-y-4">
            <div className="rounded border border-emerald-500/25 bg-emerald-500/5 p-3.5">
              <p className="font-mono text-[11px] uppercase tracking-wider text-emerald-400 mb-2">
                Directly Observed Facts
              </p>
              <ul className="space-y-1.5 text-xs text-slate-300 list-disc pl-4">
                {report.observedVsInferred.observedFacts.map((fact, i) => (
                  <li key={i}>{fact}</li>
                ))}
              </ul>
            </div>

            <div className="rounded border border-amber-500/25 bg-amber-500/5 p-3.5">
              <p className="font-mono text-[11px] uppercase tracking-wider text-amber-400 mb-2">
                Inferred Analytical Risks
              </p>
              <ul className="space-y-1.5 text-xs text-slate-300 list-disc pl-4">
                {report.observedVsInferred.inferredRisks.map((risk, i) => (
                  <li key={i}>{risk}</li>
                ))}
              </ul>
            </div>
          </div>
        </section>

        <section className="rounded-lg border border-slate-800 bg-[#0b111a] p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-100">
            Scam Pattern &amp; Attack Techniques
          </h2>
          {report.attackTechniques.length === 0 ? (
            <p className="text-xs text-slate-400">
              No specialized social-engineering or deception attack techniques were identified in the supplied artifact.
            </p>
          ) : (
            <div className="space-y-3">
              {report.attackTechniques.map((tech, idx) => (
                <div
                  key={idx}
                  className="rounded border border-slate-800 bg-[#070b12] p-3.5 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-cyan-300">
                      {tech.name}
                    </span>
                    <span className="font-mono text-[10px] uppercase text-slate-400">
                      {tech.category}
                    </span>
                  </div>
                  <p className="text-xs text-slate-300">{tech.description}</p>
                  <p className="text-xs text-slate-400 border-t border-slate-800/70 pt-1.5">
                    <span className="font-semibold text-slate-300">
                      How it manipulates:{" "}
                    </span>
                    {tech.howItManipulates}
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Recommended Actions Checklist + Verification Limitations */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-800 bg-[#0b111a] p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            Recommended Protection Actions
          </h2>
          <div className="space-y-2.5">
            {report.recommendedActions.map((act, idx) => {
              const checked = Boolean(checkedActions[idx]);
              return (
                <button
                  key={idx}
                  type="button"
                  onClick={() =>
                    setCheckedActions((prev) => ({
                      ...prev,
                      [idx]: !prev[idx],
                    }))
                  }
                  className={`w-full text-left rounded border p-3.5 transition-colors flex items-start gap-3 ${
                    checked
                      ? "border-emerald-500/40 bg-emerald-500/10"
                      : "border-slate-800 bg-[#070b12] hover:border-slate-700"
                  }`}
                >
                  {checked ? (
                    <CheckSquare className="h-4 w-4 shrink-0 mt-0.5 text-emerald-400" />
                  ) : (
                    <Square className="h-4 w-4 shrink-0 mt-0.5 text-slate-500" />
                  )}
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                        {act.priority.replace("_", " ")}
                      </span>
                      <span
                        className={`text-xs font-semibold ${
                          checked
                            ? "line-through text-slate-400"
                            : "text-slate-100"
                        }`}
                      >
                        {act.action}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400">{act.rationale}</p>
                  </div>
                </button>
              );
            })}
          </div>
        </section>

        <section className="rounded-lg border border-amber-500/30 bg-[#0b111a] p-5 space-y-4">
          <h2 className="text-sm font-semibold text-amber-200 flex items-center gap-2">
            <FileWarning className="h-4 w-4 text-amber-400" />
            Verification Limitations &amp; Uncertainty Disclosure
          </h2>
          <ul className="space-y-2 text-xs leading-relaxed text-slate-300">
            {report.verificationLimitations.map((lim, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2 rounded border border-slate-800/80 bg-[#070b12] p-3"
              >
                <Info className="h-3.5 w-3.5 shrink-0 mt-0.5 text-amber-400" />
                <span>{lim}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>

      {/* AI Investigation Assistant */}
      <InvestigationAssistant report={report} />
    </div>
  );
}
