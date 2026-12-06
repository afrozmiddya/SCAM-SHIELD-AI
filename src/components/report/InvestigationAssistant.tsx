"use client";

import { useState } from "react";
import { Bot, Send, Sparkles, User } from "lucide-react";
import type { AssistantChatMessage, ThreatReport } from "@/lib/types/threat";

const QUICK_QUESTIONS = [
  "Why was this classified at this risk level?",
  "What is the attacker trying to make the victim do?",
  "If I already clicked or replied, what should I do right now?",
  "What could NOT be verified in this scan?",
];

export function InvestigationAssistant({ report }: { report: ThreatReport }) {
  const [messages, setMessages] = useState<AssistantChatMessage[]>([
    {
      role: "assistant",
      content: `Ask any follow-up question about investigation ${report.id}. I can explain specific indicators, attacker manipulation tactics, verification gaps, or recovery steps.`,
      timestamp: new Date().toISOString(),
    },
  ]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function askQuestion(questionText: string) {
    const trimmed = questionText.trim();
    if (!trimmed || loading) return;

    const userMsg: AssistantChatMessage = {
      role: "user",
      content: trimmed,
      timestamp: new Date().toISOString(),
    };

    const nextMessages = [...messages, userMsg];
    setMessages(nextMessages);
    setInput("");
    setError(null);
    setLoading(true);

    try {
      const response = await fetch("/api/assistant", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          question: trimmed,
          integrityToken: report.integrityToken,
          report: {
            id: report.id,
            inputType: report.inputType,
            submittedSummary: report.submittedSummary,
            riskClassification: report.riskClassification,
            riskScore: report.riskScore,
            confidenceLevel: report.confidenceLevel,
            explanation: report.explanation,
            evidenceFound: report.evidenceFound.map((e) => ({
              title: e.title,
              detail: e.detail,
              source: e.source,
              severity: e.severity,
            })),
            attackTechniques: report.attackTechniques.map((t) => ({
              name: t.name,
              howItManipulates: t.howItManipulates,
            })),
            verificationLimitations: report.verificationLimitations,
            recommendedActions: report.recommendedActions.map((a) => ({
              priority: a.priority,
              action: a.action,
            })),
          },
          history: nextMessages.slice(-6).map((m) => ({
            role: m.role,
            content: m.content,
          })),
        }),
      });

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error ?? "Assistant request failed.");
      }

      setMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          content: data.answer,
          timestamp: new Date().toISOString(),
        },
      ]);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to reach assistant API."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="rounded-lg border border-cyan-500/25 bg-[#0b111a] flex flex-col">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <div className="flex h-7 w-7 items-center justify-center rounded border border-cyan-500/40 bg-cyan-500/10 text-cyan-400">
            <Bot className="h-4 w-4" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              AI Investigation Assistant
            </h3>
            <p className="text-[11px] text-slate-400">
              Context-grounded follow-up analyst
            </p>
          </div>
        </div>
        <span className="inline-flex items-center gap-1 rounded border border-slate-800 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-cyan-300">
          <Sparkles className="h-3 w-3" />
          REPORT CONTEXT LOCKED
        </span>
      </div>

      {/* Quick ask chips */}
      <div className="flex flex-wrap gap-1.5 border-b border-slate-800/70 bg-slate-950/40 px-4 py-2.5">
        {QUICK_QUESTIONS.map((q) => (
          <button
            key={q}
            type="button"
            disabled={loading}
            onClick={() => askQuestion(q)}
            className="rounded border border-slate-800 bg-slate-900/90 px-2.5 py-1 text-[11px] text-slate-300 transition-colors hover:border-cyan-500/40 hover:text-cyan-200 disabled:opacity-50 text-left"
          >
            {q}
          </button>
        ))}
      </div>

      {/* Chat thread */}
      <div className="max-h-80 space-y-3 overflow-y-auto p-4">
        {messages.map((msg, idx) => (
          <div
            key={idx}
            className={`flex gap-2.5 ${
              msg.role === "user" ? "justify-end" : "justify-start"
            }`}
          >
            {msg.role === "assistant" && (
              <div className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
                <Bot className="h-3.5 w-3.5" />
              </div>
            )}
            <div
              className={`max-w-[85%] rounded-md px-3.5 py-2.5 text-xs leading-relaxed whitespace-pre-wrap ${
                msg.role === "user"
                  ? "border border-cyan-500/30 bg-cyan-500/15 text-slate-100"
                  : "border border-slate-800 bg-slate-900/80 text-slate-300"
              }`}
            >
              {msg.content}
            </div>
            {msg.role === "user" && (
              <div className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded border border-slate-700 bg-slate-800 text-slate-300">
                <User className="h-3.5 w-3.5" />
              </div>
            )}
          </div>
        ))}
        {loading && (
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400">
            <span className="h-2 w-2 rounded-full bg-cyan-400 animate-ping" />
            Analyzing report context...
          </div>
        )}
        {error && (
          <div className="rounded border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
            {error}
          </div>
        )}
      </div>

      {/* Input form */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          askQuestion(input);
        }}
        className="flex items-center gap-2 border-t border-slate-800 p-3"
      >
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask a follow-up question about this investigation..."
          className="flex-1 rounded border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/50 focus:outline-none"
        />
        <button
          type="submit"
          disabled={loading || input.trim().length < 2}
          className="inline-flex items-center gap-1.5 rounded border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/25 disabled:opacity-40"
        >
          <Send className="h-3.5 w-3.5" />
          Ask
        </button>
      </form>
    </div>
  );
}
