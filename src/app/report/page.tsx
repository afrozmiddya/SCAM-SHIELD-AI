"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, FileSearch, ShieldAlert } from "lucide-react";
import type { ThreatReport } from "@/lib/types/threat";
import { loadHistoryReports } from "@/lib/storage/history";
import { ThreatReportView } from "@/components/report/ThreatReportView";

export default function LatestReportPage() {
  const [reports, setReports] = useState<ThreatReport[]>([]);
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    setReports(loadHistoryReports());
    setLoaded(true);
  }, []);

  const latest = reports[0];

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-cyan-400">
            <FileSearch className="h-4 w-4" />
            <span>Investigation Report</span>
          </div>
          <h1 className="mt-1 text-2xl sm:text-3xl font-bold tracking-tight text-slate-100">
            {latest ? "Latest Threat Investigation" : "No Report Selected"}
          </h1>
        </div>

        <div className="flex items-center gap-3">
          <Link
            href="/history"
            className="rounded-md border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40"
          >
            Browse History ({reports.length})
          </Link>
          <Link
            href="/analyze"
            className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
          >
            New Investigation
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
      </div>

      {!loaded ? (
        <div className="h-64 animate-pulse rounded-lg border border-slate-800 bg-[#0b111a]" />
      ) : latest ? (
        <ThreatReportView report={latest} />
      ) : (
        <div className="rounded-lg border border-slate-800 bg-[#0b111a] p-10 text-center space-y-4">
          <ShieldAlert className="mx-auto h-10 w-10 text-cyan-400" />
          <div className="space-y-1">
            <h2 className="text-lg font-semibold text-slate-100">
              No saved investigations yet
            </h2>
            <p className="text-sm text-slate-400 max-w-md mx-auto">
              Run your first URL, message, or email scan in the Threat Analysis
              Workspace—or load one of the labeled synthetic test cases.
            </p>
          </div>
          <Link
            href="/analyze"
            className="inline-flex items-center gap-2 rounded-md border border-cyan-500/50 bg-cyan-500/20 px-4 py-2 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30"
          >
            Open Threat Workspace
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
      )}
    </div>
  );
}
