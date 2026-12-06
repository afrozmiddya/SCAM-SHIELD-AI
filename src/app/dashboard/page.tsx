"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  Activity,
  ArrowRight,
  Cpu,
  Globe,
  Mail,
  MessageSquareWarning,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type { ThreatReport } from "@/lib/types/threat";
import { loadHistoryReports } from "@/lib/storage/history";
import { SYNTHETIC_SAMPLES } from "@/lib/data/samples";
import { RiskBadge } from "@/components/ui/RiskBadge";

interface HealthPayload {
  status: "operational" | "degraded";
  capabilities: {
    deterministicEngine: boolean;
    geminiConfigured: boolean;
    geminiReachable: "reachable" | "unreachable" | "unconfigured";
    geminiDetail: string;
    geminiModel: string | null;
    safeBrowsingConfigured: boolean;
    rateLimitingMode:
      | "upstash-redis"
      | "memory-dev-only"
      | "memory-emergency-fallback"
      | "unavailable-fail-closed";
  };
}

const RISK_COLORS: Record<string, string> = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#f59e0b",
  Low: "#10b981",
  "Insufficient evidence": "#64748b",
};

export default function DashboardPage() {
  const [reports, setReports] = useState<ThreatReport[]>([]);
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
    setReports(loadHistoryReports());
    fetch("/api/health")
      .then((r) => r.json())
      .then((d) => setHealth(d))
      .catch(() => setHealth(null));
  }, []);

  const stats = useMemo(() => {
    const total = reports.length;
    const highOrCritical = reports.filter(
      (r) => r.riskClassification === "Critical" || r.riskClassification === "High"
    ).length;
    const avgScore =
      total > 0
        ? Math.round(reports.reduce((acc, r) => acc + r.riskScore, 0) / total)
        : 0;
    const aiPoweredCount = reports.filter(
      (r) => r.analysisMode === "gemini-hybrid"
    ).length;

    const byRisk = [
      "Critical",
      "High",
      "Medium",
      "Low",
      "Insufficient evidence",
    ].map((label) => ({
      name: label,
      count: reports.filter((r) => r.riskClassification === label).length,
      color: RISK_COLORS[label],
    }));

    const byType = [
      {
        type: "URL",
        count: reports.filter((r) => r.inputType === "url").length,
      },
      {
        type: "Message",
        count: reports.filter((r) => r.inputType === "message").length,
      },
      {
        type: "Email",
        count: reports.filter((r) => r.inputType === "email").length,
      },
    ];

    const techniqueCounts = new Map<string, number>();
    for (const r of reports) {
      for (const t of r.attackTechniques) {
        techniqueCounts.set(t.name, (techniqueCounts.get(t.name) ?? 0) + 1);
      }
    }
    const topTechniques = Array.from(techniqueCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);

    return {
      total,
      highOrCritical,
      avgScore,
      aiPoweredCount,
      byRisk,
      byType,
      topTechniques,
    };
  }, [reports]);

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8 space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-widest text-cyan-400">
            <Activity className="h-4 w-4" />
            <span>Security Operations Dashboard</span>
          </div>
          <h1 className="mt-1 text-2xl sm:text-3xl font-bold tracking-tight text-slate-100">
            Threat Telemetry &amp; Engine Status
          </h1>
        </div>
        <Link
          href="/analyze"
          className="inline-flex items-center gap-2 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
        >
          <Terminal className="h-4 w-4" />
          New Investigation
        </Link>
      </div>

      {/* Live Engine Capability Strip */}
      <section className="grid gap-3 sm:grid-cols-3">
        <div className="rounded-md border border-slate-800 bg-[#0b111a] p-4 flex items-center justify-between">
          <div>
            <p className="text-[11px] font-mono uppercase text-slate-400">
              Deterministic Engine
            </p>
            <p className="text-sm font-semibold text-emerald-300 mt-0.5">
              Operational (Zero-SSRF)
            </p>
          </div>
          <ShieldCheck className="h-5 w-5 text-emerald-400" />
        </div>

        <div className="rounded-md border border-slate-800 bg-[#0b111a] p-4 flex items-center justify-between">
          <div>
            <p className="text-[11px] font-mono uppercase text-slate-400">
              Gemini AI Synthesis
            </p>
            <p
              className={`text-sm font-semibold mt-0.5 ${
                health?.capabilities.geminiReachable === "reachable"
                  ? "text-cyan-300"
                  : "text-amber-300"
              }`}
            >
              {health
                ? health.capabilities.geminiReachable === "reachable"
                  ? `Reachable (${health.capabilities.geminiModel})`
                  : health.capabilities.geminiReachable === "unreachable"
                    ? "Configured (Unreachable — Fallback)"
                    : "Unconfigured (Fallback Active)"
                : "Checking..."}
            </p>
          </div>
          <Cpu className="h-5 w-5 text-cyan-400" />
        </div>

        <div className="rounded-md border border-slate-800 bg-[#0b111a] p-4 flex items-center justify-between">
          <div>
            <p className="text-[11px] font-mono uppercase text-slate-400">
              Safe Browsing &amp; Rate Limit
            </p>
            <p
              className={`text-sm font-semibold mt-0.5 ${
                health?.capabilities.safeBrowsingConfigured
                  ? "text-emerald-300"
                  : "text-slate-300"
              }`}
            >
              {health
                ? `${health.capabilities.safeBrowsingConfigured ? "SB Configured" : "SB Unset"} · ${
                    health.capabilities.rateLimitingMode === "upstash-redis"
                      ? "Redis RL"
                      : health.capabilities.rateLimitingMode === "unavailable-fail-closed"
                        ? "Fail-Closed"
                        : health.capabilities.rateLimitingMode === "memory-emergency-fallback"
                          ? "Emergency Mem RL"
                          : "Dev Mem RL"
                  }`
                : "Checking..."}
            </p>
          </div>
          <Globe className="h-5 w-5 text-slate-400" />
        </div>
      </section>

      {/* KPI Metrics */}
      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[
          {
            label: "Total Investigations",
            value: String(stats.total),
            sub: "Stored in local session history",
            accent: "text-slate-100",
          },
          {
            label: "High / Critical Threats",
            value: String(stats.highOrCritical),
            sub: "Actionable scam alerts detected",
            accent: "text-red-400",
          },
          {
            label: "Mean Risk Score",
            value: `${stats.avgScore}/100`,
            sub: "Across all inspected artifacts",
            accent: "text-cyan-400",
          },
          {
            label: "AI-Synthesized Scans",
            value: String(stats.aiPoweredCount),
            sub: "Gemini structured investigations",
            accent: "text-emerald-400",
          },
        ].map((kpi) => (
          <div
            key={kpi.label}
            className="rounded-lg border border-slate-800 bg-[#0b111a] p-5"
          >
            <p className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
              {kpi.label}
            </p>
            <p className={`mt-2 text-3xl font-bold font-mono ${kpi.accent}`}>
              {kpi.value}
            </p>
            <p className="mt-1 text-xs text-slate-500">{kpi.sub}</p>
          </div>
        ))}
      </section>

      {/* Charts & Telemetry */}
      {reports.length === 0 ? (
        <section className="rounded-lg border border-slate-800 bg-[#0b111a] p-8 text-center space-y-4">
          <ShieldAlert className="mx-auto h-10 w-10 text-cyan-400" />
          <div className="space-y-1">
            <h2 className="text-lg font-semibold text-slate-100">
              No investigations recorded yet
            </h2>
            <p className="text-xs sm:text-sm text-slate-400 max-w-lg mx-auto">
              Dashboard charts populate automatically from real investigations you
              run. Launch a synthetic test case below to inspect live telemetry.
            </p>
          </div>
          <div className="flex flex-wrap justify-center gap-2 pt-2">
            {SYNTHETIC_SAMPLES.slice(0, 4).map((sample) => (
              <Link
                key={sample.id}
                href={`/analyze?sample=${sample.id}`}
                className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-[#06090f] px-3 py-1.5 text-xs text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200"
              >
                <span>Test: {sample.label}</span>
                <ArrowRight className="h-3 w-3" />
              </Link>
            ))}
          </div>
        </section>
      ) : (
        <div className="grid gap-6 lg:grid-cols-12">
          <section className="lg:col-span-6 rounded-lg border border-slate-800 bg-[#0b111a] p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-100">
              Risk Classification Distribution
            </h2>
            {mounted && (
              <div className="h-60 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={stats.byRisk.filter((d) => d.count > 0)}
                      dataKey="count"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={52}
                      outerRadius={84}
                      paddingAngle={3}
                    >
                      {stats.byRisk
                        .filter((d) => d.count > 0)
                        .map((entry, idx) => (
                          <Cell key={idx} fill={entry.color} />
                        ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b111a",
                        borderColor: "rgba(6, 182, 212, 0.3)",
                        borderRadius: "6px",
                        fontSize: "12px",
                        color: "#e2e8f0",
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            )}
            <div className="flex flex-wrap gap-3 text-xs text-slate-300">
              {stats.byRisk.map((r) => (
                <span key={r.name} className="inline-flex items-center gap-1.5">
                  <span
                    className="h-2.5 w-2.5 rounded-sm"
                    style={{ backgroundColor: r.color }}
                  />
                  {r.name}: {r.count}
                </span>
              ))}
            </div>
          </section>

          <section className="lg:col-span-6 rounded-lg border border-slate-800 bg-[#0b111a] p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-100">
              Scans by Input Vector
            </h2>
            {mounted && (
              <div className="h-60 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={stats.byType}>
                    <XAxis
                      dataKey="type"
                      tick={{ fill: "#cbd5e1", fontSize: 12 }}
                      axisLine={{ stroke: "#1e293b" }}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fill: "#64748b", fontSize: 11 }}
                      axisLine={{ stroke: "#1e293b" }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b111a",
                        borderColor: "rgba(6, 182, 212, 0.3)",
                        borderRadius: "6px",
                        fontSize: "12px",
                        color: "#e2e8f0",
                      }}
                    />
                    <Bar
                      dataKey="count"
                      fill="#06b6d4"
                      radius={[4, 4, 0, 0]}
                      barSize={42}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </section>
        </div>
      )}

      {/* Recent Investigations + Observed Attack Techniques */}
      {reports.length > 0 && (
        <div className="grid gap-6 lg:grid-cols-12">
          <section className="lg:col-span-8 rounded-lg border border-slate-800 bg-[#0b111a] p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">
                Recent Investigations
              </h2>
              <Link
                href="/history"
                className="text-xs text-cyan-400 hover:text-cyan-300"
              >
                View All
              </Link>
            </div>
            <div className="space-y-2.5">
              {reports.slice(0, 5).map((r) => (
                <Link
                  key={r.id}
                  href={`/report/${r.id}`}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 rounded border border-slate-800 bg-[#070b12] p-3.5 hover:border-cyan-500/40 transition-colors"
                >
                  <div className="flex items-start gap-2.5 min-w-0">
                    {r.inputType === "url" ? (
                      <Globe className="h-4 w-4 text-cyan-400 shrink-0 mt-0.5" />
                    ) : r.inputType === "email" ? (
                      <Mail className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
                    ) : (
                      <MessageSquareWarning className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
                    )}
                    <div className="min-w-0">
                      <p className="text-xs font-medium text-slate-200 truncate">
                        {r.submittedSummary}
                      </p>
                      <p className="font-mono text-[10px] text-slate-500 mt-0.5">
                        {r.id} · {new Date(r.createdAt).toLocaleString()}
                      </p>
                    </div>
                  </div>
                  <div className="shrink-0">
                    <RiskBadge
                      classification={r.riskClassification}
                      score={r.riskScore}
                    />
                  </div>
                </Link>
              ))}
            </div>
          </section>

          <section className="lg:col-span-4 rounded-lg border border-slate-800 bg-[#0b111a] p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-100">
              Top Observed Attack Techniques
            </h2>
            {stats.topTechniques.length === 0 ? (
              <p className="text-xs text-slate-400">
                No attack techniques triggered in stored scans yet.
              </p>
            ) : (
              <ul className="space-y-2.5">
                {stats.topTechniques.map(([name, count]) => (
                  <li
                    key={name}
                    className="flex items-center justify-between rounded border border-slate-800 bg-[#070b12] px-3 py-2.5 text-xs"
                  >
                    <span className="text-slate-200 truncate pr-2">{name}</span>
                    <span className="font-mono font-semibold text-cyan-400">
                      {count}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
