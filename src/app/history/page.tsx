"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  ArrowUpRight,
  Globe,
  History as HistoryIcon,
  Mail,
  MessageSquareWarning,
  Search,
  Trash2,
} from "lucide-react";
import type {
  InputType,
  RiskClassification,
  ThreatReport,
} from "@/lib/types/threat";
import {
  clearHistoryReports,
  deleteReportFromHistory,
  loadHistoryReports,
} from "@/lib/storage/history";
import { RiskBadge } from "@/components/ui/RiskBadge";

export default function HistoryPage() {
  const [reports, setReports] = useState<ThreatReport[]>([]);
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState<"all" | InputType>("all");
  const [riskFilter, setRiskFilter] = useState<"all" | RiskClassification>("all");

  useEffect(() => {
    setReports(loadHistoryReports());
  }, []);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return reports.filter((r) => {
      if (typeFilter !== "all" && r.inputType !== typeFilter) return false;
      if (riskFilter !== "all" && r.riskClassification !== riskFilter)
        return false;
      if (!q) return true;
      return (
        r.id.toLowerCase().includes(q) ||
        r.submittedSummary.toLowerCase().includes(q) ||
        r.explanation.toLowerCase().includes(q)
      );
    });
  }, [reports, search, typeFilter, riskFilter]);

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-cyan-400">
            <HistoryIcon className="h-4 w-4" />
            <span>Investigation Archive</span>
          </div>
          <h1 className="mt-1 text-2xl sm:text-3xl font-bold tracking-tight text-slate-100">
            Analysis History ({reports.length})
          </h1>
        </div>

        <div className="flex items-center gap-2">
          {reports.length > 0 && (
            <button
              type="button"
              onClick={() => {
                clearHistoryReports();
                setReports([]);
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs font-medium text-red-300 hover:bg-red-500/20"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear All
            </button>
          )}
          <Link
            href="/analyze"
            className="rounded-md border border-cyan-500/50 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
          >
            New Scan
          </Link>
        </div>
      </div>

      {/* Filters */}
      <div className="grid gap-3 md:grid-cols-12 rounded-lg border border-slate-800 bg-[#0b111a] p-4">
        <div className="md:col-span-6 relative">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by artifact summary, ID, or explanation..."
            className="w-full rounded border border-slate-800 bg-[#06090f] pl-9 pr-3 py-2 text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/50 focus:outline-none"
          />
        </div>
        <div className="md:col-span-3">
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value as "all" | InputType)}
            className="w-full rounded border border-slate-800 bg-[#06090f] px-3 py-2 text-xs text-slate-200 focus:border-cyan-500/50 focus:outline-none"
          >
            <option value="all">All Input Types</option>
            <option value="url">URL</option>
            <option value="message">Message</option>
            <option value="email">Email</option>
          </select>
        </div>
        <div className="md:col-span-3">
          <select
            value={riskFilter}
            onChange={(e) =>
              setRiskFilter(e.target.value as "all" | RiskClassification)
            }
            className="w-full rounded border border-slate-800 bg-[#06090f] px-3 py-2 text-xs text-slate-200 focus:border-cyan-500/50 focus:outline-none"
          >
            <option value="all">All Classifications</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Insufficient evidence">Insufficient evidence</option>
          </select>
        </div>
      </div>

      {/* Results list */}
      {filtered.length === 0 ? (
        <div className="rounded-lg border border-slate-800 bg-[#0b111a] p-10 text-center space-y-3">
          <p className="text-sm text-slate-300">
            {reports.length === 0
              ? "No investigations saved yet. Run an analysis to build your forensic archive."
              : "No investigations match your current filters."}
          </p>
          <Link
            href="/analyze"
            className="inline-flex items-center gap-1.5 rounded border border-cyan-500/50 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200"
          >
            Open Threat Workspace
          </Link>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((report) => (
            <div
              key={report.id}
              className="rounded-lg border border-slate-800 bg-[#0b111a] p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between hover:border-slate-700 transition-colors"
            >
              <div className="space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <RiskBadge
                    classification={report.riskClassification}
                    score={report.riskScore}
                  />
                  <span className="inline-flex items-center gap-1 rounded border border-slate-800 bg-slate-900 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                    {report.inputType === "url" ? (
                      <Globe className="h-3 w-3 text-cyan-400" />
                    ) : report.inputType === "email" ? (
                      <Mail className="h-3 w-3 text-amber-400" />
                    ) : (
                      <MessageSquareWarning className="h-3 w-3 text-emerald-400" />
                    )}
                    {report.inputType}
                  </span>
                  {report.isSyntheticSample && (
                    <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] text-cyan-300">
                      SYNTHETIC SAMPLE
                    </span>
                  )}
                  <span className="font-mono text-[11px] text-slate-500">
                    {new Date(report.createdAt).toLocaleString()}
                  </span>
                </div>

                <p className="text-sm font-medium text-slate-100 truncate">
                  {report.submittedSummary}
                </p>
                <p className="text-xs text-slate-400 line-clamp-2">
                  {report.explanation}
                </p>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <Link
                  href={`/report/${report.id}`}
                  className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20"
                >
                  Open Report
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </Link>
                <button
                  type="button"
                  onClick={() => setReports(deleteReportFromHistory(report.id))}
                  aria-label={`Delete ${report.id}`}
                  className="rounded border border-slate-800 bg-slate-900 p-2 text-slate-400 hover:border-red-500/40 hover:text-red-400"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
