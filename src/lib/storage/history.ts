import type { ThreatReport } from "@/lib/types/threat";

const STORAGE_KEY = "scam_shield_ai_history_v1";
const MAX_ITEMS = 50;

export function loadHistoryReports(): ThreatReport[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as ThreatReport[]) : [];
  } catch {
    return [];
  }
}

export function saveReportToHistory(report: ThreatReport): ThreatReport[] {
  if (typeof window === "undefined") return [];
  const existing = loadHistoryReports().filter((r) => r.id !== report.id);
  const updated = [report, ...existing].slice(0, MAX_ITEMS);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
  } catch {
    // Ignore storage quota errors gracefully
  }
  return updated;
}

export function getReportById(id: string): ThreatReport | null {
  const reports = loadHistoryReports();
  return reports.find((r) => r.id === id) ?? null;
}

export function deleteReportFromHistory(id: string): ThreatReport[] {
  if (typeof window === "undefined") return [];
  const updated = loadHistoryReports().filter((r) => r.id !== id);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
  } catch {
    // Ignore
  }
  return updated;
}

export function clearHistoryReports(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore
  }
}

export function formatReportAsMarkdown(report: ThreatReport): string {
  const lines: string[] = [
    `# SCAM SHIELD AI — Threat Investigation Report`,
    ``,
    `- **Investigation ID:** ${report.id}`,
    `- **Timestamp:** ${new Date(report.createdAt).toLocaleString()}`,
    `- **Input Type:** ${report.inputType.toUpperCase()}`,
    `- **Risk Classification:** ${report.riskClassification} (${report.riskScore}/100)`,
    `- **Confidence Level:** ${report.confidenceLevel} — ${report.confidenceRationale}`,
    `- **Analysis Mode:** ${report.analysisMode}${report.aiModel ? ` (${report.aiModel})` : ""}`,
    ``,
    `## Summary`,
    report.explanation,
    ``,
    `## Observed Facts vs. Inferred Risks`,
    `### Observed Facts`,
    ...report.observedVsInferred.observedFacts.map((f) => `- ${f}`),
    ``,
    `### Inferred Risks`,
    ...report.observedVsInferred.inferredRisks.map((r) => `- ${r}`),
    ``,
    `## Evidence Found (${report.evidenceFound.length})`,
    ...report.evidenceFound.map(
      (e) =>
        `- **[${e.severity.toUpperCase()} | ${e.source}] ${e.title}:** ${e.detail}`
    ),
    ``,
    `## Recommended Actions`,
    ...report.recommendedActions.map(
      (a) => `- **[${a.priority.toUpperCase()}]** ${a.action} — _${a.rationale}_`
    ),
    ``,
    `## Verification Limitations`,
    ...report.verificationLimitations.map((l) => `- ${l}`),
  ];

  return lines.join("\n");
}
