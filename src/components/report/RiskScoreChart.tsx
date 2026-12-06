"use client";

import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { ManipulationVector, RiskClassification } from "@/lib/types/threat";
import { getRiskVisuals } from "@/components/ui/RiskBadge";

export function RiskScoreMeter({
  score,
  classification,
}: {
  score: number;
  classification: RiskClassification;
}) {
  const { barColor, accentText } = getRiskVisuals(classification);

  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-end justify-between">
        <div>
          <p className="text-[11px] font-mono uppercase tracking-widest text-slate-400">
            Composite Risk Score
          </p>
          <div className="mt-1 flex items-baseline gap-1.5">
            <span className={`text-4xl font-bold font-mono ${accentText}`}>
              {score}
            </span>
            <span className="text-sm font-mono text-slate-500">/ 100</span>
          </div>
        </div>
        <span className="rounded border border-slate-800 bg-slate-900/90 px-2 py-1 font-mono text-[11px] text-slate-400">
          {classification === "Insufficient evidence" ? "UNCLASSIFIED" : "0–100 SCALE"}
        </span>
      </div>

      <div className="h-2.5 w-full overflow-hidden rounded-sm bg-slate-900 border border-slate-800">
        <div
          className="h-full transition-all duration-700 ease-out"
          style={{
            width: `${Math.max(4, score)}%`,
            backgroundColor: barColor,
          }}
        />
      </div>

      <div className="flex justify-between font-mono text-[10px] text-slate-500">
        <span>0 LOW</span>
        <span>25 MED</span>
        <span>50 HIGH</span>
        <span>75 CRIT</span>
        <span>100</span>
      </div>
    </div>
  );
}

export function ManipulationVectorsChart({
  vectors,
}: {
  vectors: ManipulationVector[];
}) {
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  if (!vectors || vectors.length === 0) {
    return (
      <div className="flex h-48 items-center justify-center rounded border border-slate-800 bg-slate-950/50 text-xs text-slate-500">
        No manipulation vector signals computed.
      </div>
    );
  }

  if (!mounted) {
    return (
      <div className="h-52 w-full animate-pulse rounded border border-slate-800 bg-slate-950/60" />
    );
  }

  return (
    <div className="h-52 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart
          data={vectors}
          layout="vertical"
          margin={{ top: 4, right: 16, left: 8, bottom: 4 }}
        >
          <XAxis
            type="number"
            domain={[0, 100]}
            tick={{ fill: "#64748b", fontSize: 10 }}
            axisLine={{ stroke: "#1e293b" }}
            tickLine={false}
          />
          <YAxis
            type="category"
            dataKey="tactic"
            width={118}
            tick={{ fill: "#cbd5e1", fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip
            cursor={{ fill: "rgba(6, 182, 212, 0.06)" }}
            contentStyle={{
              backgroundColor: "#0b111a",
              borderColor: "rgba(6, 182, 212, 0.3)",
              borderRadius: "6px",
              fontSize: "12px",
              color: "#e2e8f0",
            }}
          />
          <Bar dataKey="score" radius={[0, 3, 3, 0]} barSize={14}>
            {vectors.map((entry, idx) => {
              const fill =
                entry.score >= 70
                  ? "#ef4444"
                  : entry.score >= 40
                    ? "#f59e0b"
                    : entry.score > 0
                      ? "#06b6d4"
                      : "#334155";
              return <Cell key={`cell-${idx}`} fill={fill} />;
            })}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
