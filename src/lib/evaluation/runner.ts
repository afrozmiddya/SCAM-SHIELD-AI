import {
  classifyRiskScore,
  runDeterministicAnalysis,
} from "@/lib/detectors/engine";
import { buildSyntheticEvaluationDataset } from "./dataset";

export interface CategoryMetrics {
  category: string;
  total: number;
  uniqueTemplates: number;
  detectedAsThreat: number;
  classifiedLow: number;
  classifiedInsufficient: number;
}

export interface EvaluationMetricsReport {
  totalExamples: number;
  totalUniqueTemplates: number;
  scamCount: number;
  benignCount: number;
  ambiguousCount: number;
  truePositives: number;
  falseNegatives: number;
  trueNegatives: number;
  falsePositives: number;
  precision: number;
  recall: number;
  f1Score: number;
  accuracy: number;
  ambiguousHandledAsInsufficient: number;
  ambiguousClassifiedLow: number;
  ambiguousFlaggedThreat: number;
  perCategory: CategoryMetrics[];
}

export async function runSyntheticEvaluation(): Promise<EvaluationMetricsReport> {
  const dataset = buildSyntheticEvaluationDataset();

  let scamCount = 0;
  let benignCount = 0;
  let ambiguousCount = 0;

  let truePositives = 0;
  let falseNegatives = 0;
  let trueNegatives = 0;
  let falsePositives = 0;

  let ambiguousHandledAsInsufficient = 0;
  let ambiguousClassifiedLow = 0;
  let ambiguousFlaggedThreat = 0;

  const allTemplates = new Set<string>();
  const categoryMap = new Map<
    string,
    {
      total: number;
      templates: Set<string>;
      detectedAsThreat: number;
      classifiedLow: number;
      classifiedInsufficient: number;
    }
  >();

  for (const item of dataset) {
    allTemplates.add(item.templateId);
    const res = await runDeterministicAnalysis(item.payload);
    const label = classifyRiskScore(res.baselineScore, res.insufficientEvidence);
    const predictedThreat =
      label === "Critical" || label === "High" || label === "Medium";

    const cat = categoryMap.get(item.category) ?? {
      total: 0,
      templates: new Set<string>(),
      detectedAsThreat: 0,
      classifiedLow: 0,
      classifiedInsufficient: 0,
    };
    cat.total += 1;
    cat.templates.add(item.templateId);
    if (predictedThreat) cat.detectedAsThreat += 1;
    else if (label === "Low") cat.classifiedLow += 1;
    else cat.classifiedInsufficient += 1;
    categoryMap.set(item.category, cat);

    if (item.groundTruth === "scam") {
      scamCount += 1;
      if (predictedThreat) truePositives += 1;
      else falseNegatives += 1;
    } else if (item.groundTruth === "benign") {
      benignCount += 1;
      if (predictedThreat) falsePositives += 1;
      else trueNegatives += 1;
    } else {
      ambiguousCount += 1;
      if (label === "Insufficient evidence") ambiguousHandledAsInsufficient += 1;
      else if (label === "Low") ambiguousClassifiedLow += 1;
      else ambiguousFlaggedThreat += 1;
    }
  }

  const precision =
    truePositives + falsePositives > 0
      ? truePositives / (truePositives + falsePositives)
      : 0;
  const recall =
    truePositives + falseNegatives > 0
      ? truePositives / (truePositives + falseNegatives)
      : 0;
  const f1Score =
    precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const accuracy =
    scamCount + benignCount > 0
      ? (truePositives + trueNegatives) / (scamCount + benignCount)
      : 0;

  return {
    totalExamples: dataset.length,
    totalUniqueTemplates: allTemplates.size,
    scamCount,
    benignCount,
    ambiguousCount,
    truePositives,
    falseNegatives,
    trueNegatives,
    falsePositives,
    precision,
    recall,
    f1Score,
    accuracy,
    ambiguousHandledAsInsufficient,
    ambiguousClassifiedLow,
    ambiguousFlaggedThreat,
    perCategory: Array.from(categoryMap.entries()).map(([category, v]) => ({
      category,
      total: v.total,
      uniqueTemplates: v.templates.size,
      detectedAsThreat: v.detectedAsThreat,
      classifiedLow: v.classifiedLow,
      classifiedInsufficient: v.classifiedInsufficient,
    })),
  };
}
