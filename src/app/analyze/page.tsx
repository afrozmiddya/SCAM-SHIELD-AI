import { AnalyzerWorkspace } from "@/components/analyze/AnalyzerWorkspace";
import { ShieldCheck } from "lucide-react";

export default async function AnalyzePage({
  searchParams,
}: {
  searchParams: Promise<{ sample?: string }>;
}) {
  const params = await searchParams;

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8 space-y-6">
      <div className="flex flex-col gap-2 border-b border-slate-800/80 pb-5">
        <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-cyan-400">
          <ShieldCheck className="h-4 w-4" />
          <span>Threat Analysis Workspace</span>
        </div>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100">
          Inspect Suspicious URLs, Messages &amp; Emails
        </h1>
        <p className="text-sm text-slate-400 max-w-3xl">
          Combine deterministic structural &amp; lexical security heuristics with
          Gemini AI explainable threat intelligence. Every finding separates
          directly observed evidence from inferred risks.
        </p>
      </div>

      <AnalyzerWorkspace initialSampleId={params.sample} />
    </div>
  );
}
