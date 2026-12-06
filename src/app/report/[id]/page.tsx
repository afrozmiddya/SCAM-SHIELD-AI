"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { ArrowLeft, FileSearch, ShieldAlert } from "lucide-react";
import type { ThreatReport } from "@/lib/types/threat";
import { getReportById } from "@/lib/storage/history";
import { ThreatReportView } from "@/components/report/ThreatReportView";

export default function ReportByIdPage() {
  const params = useParams<{ id: string }>();
  const [report, setReport] = useState<ThreatReport | null>(null);
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    if (params?.id) {
      setReport(getReportById(params.id));
    }
    setLoaded(true);
  }, [params?.id]);

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-cyan-400">
            <FileSearch className="h-4 w-4" />
            <span>Investigation Report</span>
          </div>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-100 font-mono">
            {params?.id}
          </h1>
        </div>
        <Link
          href="/history"
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to History
        </Link>
      </div>

      {!loaded ? (
        <div className="h-64 animate-pulse rounded-lg border border-slate-800 bg-[#0b111a]" />
      ) : report ? (
        <ThreatReportView report={report} />
      ) : (
        <div className="rounded-lg border border-slate-800 bg-[#0b111a] p-10 text-center space-y-4">
          <ShieldAlert className="mx-auto h-10 w-10 text-amber-400" />
          <h2 className="text-lg font-semibold text-slate-100">
            Investigation report not found in local history
          </h2>
          <p className="text-sm text-slate-400 max-w-md mx-auto">
            Investigations are stored privately in your browser&apos;s local
            storage. This ID may have been cleared or created on another browser.
          </p>
          <Link
            href="/analyze"
            className="inline-flex items-center gap-2 rounded-md border border-cyan-500/50 bg-cyan-500/20 px-4 py-2 text-xs font-semibold text-cyan-100"
          >
            Run New Investigation
          </Link>
        </div>
      )}
    </div>
  );
}
