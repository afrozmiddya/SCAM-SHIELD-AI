import type {
  ConfidenceLevel,
  RiskClassification,
  SeverityLevel,
} from "@/lib/types/threat";
import {
  AlertOctagon,
  AlertTriangle,
  HelpCircle,
  Info,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

export function getRiskVisuals(classification: RiskClassification) {
  switch (classification) {
    case "Critical":
      return {
        badgeClass:
          "border-red-500/50 bg-red-500/15 text-red-300",
        barColor: "#ef4444",
        accentText: "text-red-400",
        borderAccent: "border-red-500/40",
        Icon: AlertOctagon,
      };
    case "High":
      return {
        badgeClass:
          "border-orange-500/50 bg-orange-500/15 text-orange-300",
        barColor: "#f97316",
        accentText: "text-orange-400",
        borderAccent: "border-orange-500/40",
        Icon: ShieldAlert,
      };
    case "Medium":
      return {
        badgeClass:
          "border-amber-500/50 bg-amber-500/15 text-amber-300",
        barColor: "#f59e0b",
        accentText: "text-amber-400",
        borderAccent: "border-amber-500/40",
        Icon: AlertTriangle,
      };
    case "Low":
      return {
        badgeClass:
          "border-emerald-500/50 bg-emerald-500/15 text-emerald-300",
        barColor: "#10b981",
        accentText: "text-emerald-400",
        borderAccent: "border-emerald-500/40",
        Icon: ShieldCheck,
      };
    case "Insufficient evidence":
    default:
      return {
        badgeClass:
          "border-slate-600/60 bg-slate-800/70 text-slate-300",
        barColor: "#64748b",
        accentText: "text-slate-300",
        borderAccent: "border-slate-700",
        Icon: HelpCircle,
      };
  }
}

export function getSeverityBadgeClass(severity: SeverityLevel): string {
  switch (severity) {
    case "critical":
      return "border-red-500/40 bg-red-500/15 text-red-300";
    case "high":
      return "border-orange-500/40 bg-orange-500/15 text-orange-300";
    case "medium":
      return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    case "low":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
    case "info":
    default:
      return "border-cyan-500/40 bg-cyan-500/15 text-cyan-300";
  }
}

export function RiskBadge({
  classification,
  score,
}: {
  classification: RiskClassification;
  score?: number;
}) {
  const { badgeClass, Icon } = getRiskVisuals(classification);
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-semibold uppercase tracking-wide ${badgeClass}`}
    >
      <Icon className="h-3.5 w-3.5" />
      <span>{classification}</span>
      {typeof score === "number" && (
        <span className="ml-1 font-mono opacity-90">({score}/100)</span>
      )}
    </span>
  );
}

export function ConfidenceBadge({ level }: { level: ConfidenceLevel }) {
  const cls =
    level === "High"
      ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-300"
      : level === "Medium"
        ? "border-slate-600 bg-slate-800/80 text-slate-200"
        : "border-amber-500/40 bg-amber-500/10 text-amber-300";

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-medium ${cls}`}
    >
      <Info className="h-3.5 w-3.5" />
      <span>Confidence: {level}</span>
    </span>
  );
}
