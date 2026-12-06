"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertCircle,
  ArrowUpRight,
  ChevronDown,
  ChevronUp,
  Globe,
  Mail,
  MessageSquareWarning,
  Paperclip,
  Plus,
  ScanSearch,
  Sparkles,
  Trash2,
} from "lucide-react";
import type {
  AnalysisRequestPayload,
  AttachmentMetadata,
  InputType,
  MessageChannel,
  ThreatReport,
} from "@/lib/types/threat";
import { SYNTHETIC_SAMPLES } from "@/lib/data/samples";
import { saveReportToHistory } from "@/lib/storage/history";
import { ThreatReportView } from "@/components/report/ThreatReportView";

const HANDOFF_KEY = "scam_shield_pending_payload_v1";

export function AnalyzerWorkspace({ initialSampleId }: { initialSampleId?: string }) {
  const [activeTab, setActiveTab] = useState<InputType>("url");

  // URL state
  const [urlInput, setUrlInput] = useState("");
  const [urlContext, setUrlContext] = useState("");

  // Message state
  const [msgText, setMsgText] = useState("");
  const [msgChannel, setMsgChannel] = useState<MessageChannel>("sms");
  const [msgSender, setMsgSender] = useState("");

  // Email state
  const [emailSender, setEmailSender] = useState("");
  const [emailReplyTo, setEmailReplyTo] = useState("");
  const [emailSubject, setEmailSubject] = useState("");
  const [emailBody, setEmailBody] = useState("");
  const [emailHeaders, setEmailHeaders] = useState("");
  const [showHeaders, setShowHeaders] = useState(false);
  const [attachments, setAttachments] = useState<AttachmentMetadata[]>([]);
  const [attFilename, setAttFilename] = useState("");
  const [attContentType, setAttContentType] = useState("");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<ThreatReport | null>(null);
  const [activePresetLabel, setActivePresetLabel] = useState<string | null>(null);

  function applyPayloadToForm(payload: AnalysisRequestPayload, label?: string) {
    setError(null);
    setActivePresetLabel(label ?? null);
    setActiveTab(payload.type);

    if (payload.type === "url") {
      setUrlInput(payload.url);
      setUrlContext(payload.context ?? "");
    } else if (payload.type === "message") {
      setMsgText(payload.message);
      setMsgChannel(payload.channel ?? "sms");
      setMsgSender(payload.senderLabel ?? "");
    } else {
      setEmailSender(payload.sender ?? "");
      setEmailReplyTo(payload.replyTo ?? "");
      setEmailSubject(payload.subject ?? "");
      setEmailBody(payload.body);
      setEmailHeaders(payload.rawHeaders ?? "");
      setShowHeaders(Boolean(payload.rawHeaders));
      setAttachments(payload.attachments ?? []);
    }
  }

  useEffect(() => {
    if (initialSampleId) {
      const preset = SYNTHETIC_SAMPLES.find((s) => s.id === initialSampleId);
      if (preset) {
        applyPayloadToForm(preset.payload, preset.label);
        return;
      }
    }

    if (typeof window !== "undefined") {
      const pending = window.sessionStorage.getItem(HANDOFF_KEY);
      if (pending) {
        try {
          const parsed = JSON.parse(pending) as {
            payload: AnalysisRequestPayload;
            label?: string;
          };
          applyPayloadToForm(parsed.payload, parsed.label);
        } catch {
          // Ignore invalid handoff
        } finally {
          window.sessionStorage.removeItem(HANDOFF_KEY);
        }
      }
    }
  }, [initialSampleId]);

  function addAttachment() {
    const clean = attFilename.trim();
    if (!clean) return;
    setAttachments((prev) => [
      ...prev,
      {
        filename: clean,
        contentType: attContentType.trim() || undefined,
      },
    ]);
    setAttFilename("");
    setAttContentType("");
  }

  function buildPayload(): AnalysisRequestPayload {
    if (activeTab === "url") {
      return {
        type: "url",
        url: urlInput,
        context: urlContext.trim() || undefined,
      };
    }
    if (activeTab === "message") {
      return {
        type: "message",
        message: msgText,
        channel: msgChannel,
        senderLabel: msgSender.trim() || undefined,
      };
    }
    return {
      type: "email",
      sender: emailSender.trim() || undefined,
      replyTo: emailReplyTo.trim() || undefined,
      subject: emailSubject.trim() || undefined,
      body: emailBody,
      rawHeaders: emailHeaders.trim() || undefined,
      attachments: attachments.length > 0 ? attachments : undefined,
    };
  }

  async function handleAnalyze(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      const payload = buildPayload();
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error ?? "Analysis request failed.");
      }

      const generatedReport = data.report as ThreatReport;
      if (activePresetLabel) {
        generatedReport.isSyntheticSample = true;
        generatedReport.sampleLabel = activePresetLabel;
      }

      saveReportToHistory(generatedReport);
      setReport(generatedReport);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Network error while contacting investigation engine."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-8">
      {/* Synthetic Sample Quick-Load Bar */}
      <section className="rounded-lg border border-slate-800 bg-[#0b111a] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-cyan-400" />
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Synthetic Test Cases (Click to Load)
            </h2>
          </div>
          <span className="font-mono text-[11px] text-slate-400">
            All samples are synthetic &amp; labeled for safe evaluation
          </span>
        </div>

        <div className="flex flex-wrap gap-2">
          {SYNTHETIC_SAMPLES.map((sample) => (
            <button
              key={sample.id}
              type="button"
              onClick={() => applyPayloadToForm(sample.payload, sample.label)}
              title={sample.description}
              className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1.5 text-xs transition-colors ${
                activePresetLabel === sample.label
                  ? "border-cyan-400 bg-cyan-500/15 text-cyan-200"
                  : "border-slate-800 bg-[#070b12] text-slate-300 hover:border-slate-600 hover:text-white"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  sample.category === "Scam"
                    ? "bg-red-400"
                    : sample.category === "Benign"
                      ? "bg-emerald-400"
                      : "bg-slate-400"
                }`}
              />
              <span>{sample.label}</span>
            </button>
          ))}
        </div>
      </section>

      {/* Main Analyzer Form */}
      <section className="relative overflow-hidden rounded-lg border border-slate-800 bg-[#0b111a] p-5 sm:p-6">
        {loading && (
          <div className="pointer-events-none absolute inset-x-0 top-0 h-16 bg-gradient-to-b from-cyan-500/15 to-transparent animate-scanline" />
        )}

        {/* Input Type Tabs */}
        <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-4">
          {(
            [
              { id: "url", label: "URL Inspection", icon: Globe },
              { id: "message", label: "Message / SMS / Chat", icon: MessageSquareWarning },
              { id: "email", label: "Email Investigation", icon: Mail },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  setActiveTab(tab.id);
                  setError(null);
                }}
                className={`inline-flex items-center gap-2 rounded-md border px-4 py-2 text-xs font-semibold transition-all ${
                  active
                    ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                    : "border-slate-800 bg-[#070b12] text-slate-400 hover:border-slate-700 hover:text-slate-200"
                }`}
              >
                <Icon className="h-4 w-4" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        <form onSubmit={handleAnalyze} className="mt-5 space-y-5">
          {activeTab === "url" && (
            <div className="space-y-4">
              <div>
                <label
                  htmlFor="url-input"
                  className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2"
                >
                  Target URL (Evaluated statically — never fetched by server)
                </label>
                <input
                  id="url-input"
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example-login.com/verify"
                  className="w-full rounded-md border border-slate-800 bg-[#06090f] px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                />
              </div>
              <div>
                <label
                  htmlFor="url-context"
                  className="block text-xs font-medium text-slate-400 mb-1.5"
                >
                  Optional Context (Where did you receive this link?)
                </label>
                <input
                  id="url-context"
                  type="text"
                  value={urlContext}
                  onChange={(e) => setUrlContext(e.target.value)}
                  placeholder="e.g., Received via SMS claiming bank KYC expiration"
                  className="w-full rounded-md border border-slate-800 bg-[#06090f] px-3.5 py-2 text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                />
              </div>
            </div>
          )}

          {activeTab === "message" && (
            <div className="space-y-4">
              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="msg-channel"
                    className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5"
                  >
                    Channel
                  </label>
                  <select
                    id="msg-channel"
                    value={msgChannel}
                    onChange={(e) => setMsgChannel(e.target.value as MessageChannel)}
                    className="w-full rounded-md border border-slate-800 bg-[#06090f] px-3 py-2 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                  >
                    <option value="sms">SMS / Text Message</option>
                    <option value="whatsapp">WhatsApp</option>
                    <option value="telegram">Telegram</option>
                    <option value="social">Social Media DM</option>
                    <option value="other">Other</option>
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="msg-sender"
                    className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5"
                  >
                    Sender ID / Number (Optional)
                  </label>
                  <input
                    id="msg-sender"
                    type="text"
                    value={msgSender}
                    onChange={(e) => setMsgSender(e.target.value)}
                    placeholder="e.g., VK-SBIALERT or +91-98..."
                    className="w-full rounded-md border border-slate-800 bg-[#06090f] px-3 py-2 text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="msg-body"
                  className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5"
                >
                  Message Content
                </label>
                <textarea
                  id="msg-body"
                  rows={5}
                  value={msgText}
                  onChange={(e) => setMsgText(e.target.value)}
                  placeholder="Paste the suspicious SMS, WhatsApp, or DM text here..."
                  className="w-full rounded-md border border-slate-800 bg-[#06090f] p-3.5 text-sm text-slate-100 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                />
              </div>
            </div>
          )}

          {activeTab === "email" && (
            <div className="space-y-4">
              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="email-sender"
                    className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5"
                  >
                    From / Sender (Optional)
                  </label>
                  <input
                    id="email-sender"
                    type="text"
                    value={emailSender}
                    onChange={(e) => setEmailSender(e.target.value)}
                    placeholder='"PayPal Support" <alert@gmail.com>'
                    className="w-full rounded-md border border-slate-800 bg-[#06090f] px-3 py-2 text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="email-replyto"
                    className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5"
                  >
                    Reply-To Address (Optional)
                  </label>
                  <input
                    id="email-replyto"
                    type="text"
                    value={emailReplyTo}
                    onChange={(e) => setEmailReplyTo(e.target.value)}
                    placeholder="billing@external-domain.xyz"
                    className="w-full rounded-md border border-slate-800 bg-[#06090f] px-3 py-2 text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="email-subject"
                  className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5"
                >
                  Subject Line (Optional)
                </label>
                <input
                  id="email-subject"
                  type="text"
                  value={emailSubject}
                  onChange={(e) => setEmailSubject(e.target.value)}
                  placeholder="Urgent: Invoice payment overdue"
                  className="w-full rounded-md border border-slate-800 bg-[#06090f] px-3 py-2 text-sm text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="email-body"
                  className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5"
                >
                  Email Body
                </label>
                <textarea
                  id="email-body"
                  rows={5}
                  value={emailBody}
                  onChange={(e) => setEmailBody(e.target.value)}
                  placeholder="Paste the email content here..."
                  className="w-full rounded-md border border-slate-800 bg-[#06090f] p-3.5 text-sm text-slate-100 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                />
              </div>

              {/* Attachment Metadata Inspector */}
              <div className="rounded-md border border-slate-800 bg-[#070b12] p-3.5 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                    <Paperclip className="h-3.5 w-3.5 text-cyan-400" />
                    Attachment Filenames &amp; Metadata (Optional)
                  </span>
                  <span className="text-[11px] text-slate-500">
                    Inspected by name &amp; MIME only
                  </span>
                </div>

                <div className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={attFilename}
                    onChange={(e) => setAttFilename(e.target.value)}
                    placeholder="Filename (e.g., Invoice_88.pdf.exe)"
                    className="flex-1 min-w-[180px] rounded border border-slate-800 bg-[#06090f] px-3 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                  />
                  <input
                    type="text"
                    value={attContentType}
                    onChange={(e) => setAttContentType(e.target.value)}
                    placeholder="MIME type (optional)"
                    className="w-48 rounded border border-slate-800 bg-[#06090f] px-3 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={addAttachment}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    Add
                  </button>
                </div>

                {attachments.length > 0 && (
                  <div className="flex flex-wrap gap-2">
                    {attachments.map((att, idx) => (
                      <span
                        key={idx}
                        className="inline-flex items-center gap-2 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-xs text-slate-200"
                      >
                        {att.filename}
                        {att.contentType ? ` (${att.contentType})` : ""}
                        <button
                          type="button"
                          onClick={() =>
                            setAttachments((prev) =>
                              prev.filter((_, i) => i !== idx)
                            )
                          }
                          className="text-slate-400 hover:text-red-400"
                          aria-label={`Remove ${att.filename}`}
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {/* Optional Raw Headers toggle */}
              <div>
                <button
                  type="button"
                  onClick={() => setShowHeaders((prev) => !prev)}
                  className="inline-flex items-center gap-1.5 text-xs text-cyan-400 hover:text-cyan-300"
                >
                  {showHeaders ? (
                    <ChevronUp className="h-3.5 w-3.5" />
                  ) : (
                    <ChevronDown className="h-3.5 w-3.5" />
                  )}
                  {showHeaders
                    ? "Hide Raw Email Headers"
                    : "Include Raw Email Headers (SPF / DKIM / DMARC)"}
                </button>
                {showHeaders && (
                  <textarea
                    rows={4}
                    value={emailHeaders}
                    onChange={(e) => setEmailHeaders(e.target.value)}
                    placeholder="Paste Authentication-Results / Received-SPF / DKIM-Signature headers if available..."
                    className="mt-2 w-full rounded-md border border-slate-800 bg-[#06090f] p-3 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                  />
                )}
              </div>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-md border border-red-500/40 bg-red-500/10 p-3.5 text-xs text-red-200"
            >
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5 text-red-400" />
              <div>
                <span className="font-semibold block">Input / Scan Error</span>
                <span>{error}</span>
              </div>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-4 border-t border-slate-800/80 pt-4">
            <p className="text-[11px] text-slate-400">
              Submitted artifacts are treated strictly as untrusted data and saved locally to your browser history.
            </p>
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center gap-2 rounded-md border border-cyan-400/60 bg-cyan-500/20 px-5 py-2.5 text-xs font-bold uppercase tracking-wider text-cyan-100 transition-all hover:bg-cyan-500/30 disabled:opacity-50"
            >
              <ScanSearch className="h-4 w-4" />
              {loading ? "Running Deep Investigation..." : "Analyze Threat"}
            </button>
          </div>
        </form>
      </section>

      {/* Live Inline Investigation Report */}
      {report && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-lg font-bold text-slate-100">
              Investigation Output
            </h2>
            <Link
              href={`/report/${report.id}`}
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Open Standalone Report View
              <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>
          <ThreatReportView report={report} />
        </div>
      )}
    </div>
  );
}
