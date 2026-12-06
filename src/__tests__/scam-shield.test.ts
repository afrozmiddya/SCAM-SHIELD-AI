import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  classifyRiskScore,
  MalformedInputError,
  runDeterministicAnalysis,
} from "@/lib/detectors/engine";
import { normalizeAndValidateUrl } from "@/lib/detectors/url";
import { generateThreatReport, runAssistantFollowUp } from "@/lib/ai/gemini";
import { POST as analyzePost } from "@/app/api/analyze/route";
import { POST as assistantPost } from "@/app/api/assistant/route";
import { GET as healthGet } from "@/app/api/health/route";

describe("SCAM SHIELD AI — Phase 6 Detection, Validation & Resilience Suite", () => {
  const originalEnv = { ...process.env };

  beforeEach(() => {
    vi.restoreAllMocks();
    process.env = { ...originalEnv };
    delete process.env.GEMINI_API_KEY;
    delete process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  });

  afterEach(() => {
    process.env = originalEnv;
  });

  it("1. Detects fake banking message with urgency, credential harvesting, and embedded phishing URL", async () => {
    const res = await runDeterministicAnalysis({
      type: "message",
      channel: "sms",
      senderLabel: "VK-SBIALERT",
      message:
        "[SYNTHETIC] URGENT: Your SBI account has been suspended. Update your PAN & share OTP within 2 hours or legal action will follow: https://sbi-kyc.verify-login.xyz/update",
    });

    expect(res.insufficientEvidence).toBe(false);
    expect(res.baselineScore).toBeGreaterThanOrEqual(65);
    expect(classifyRiskScore(res.baselineScore, res.insufficientEvidence)).toMatch(
      /^(High|Critical)$/
    );
    expect(res.evidence.length).toBeGreaterThanOrEqual(3);
    expect(res.extractedIndicators.urls).toContain(
      "https://sbi-kyc.verify-login.xyz/update"
    );
  });

  it("2. Detects suspicious UPI / QR payment request traps", async () => {
    const res = await runDeterministicAnalysis({
      type: "message",
      channel: "whatsapp",
      message:
        "[SYNTHETIC] Scan the QR code to receive money and enter your UPI PIN immediately, or pay ₹500 processing fee to scammer@okaxis.",
    });

    expect(res.baselineScore).toBeGreaterThanOrEqual(50);
    expect(res.extractedIndicators.paymentHandles).toContain("scammer@okaxis");
    expect(
      res.attackTechniques.some((t) =>
        t.name.toLowerCase().includes("payment")
      )
    ).toBe(true);
  });

  it("3. Detects fake remote job / prepaid task offer scam", async () => {
    const res = await runDeterministicAnalysis({
      type: "message",
      channel: "telegram",
      message:
        "[SYNTHETIC] Part-time job work from home! Earn ₹5,000 per day liking YouTube videos. Pay ₹999 registration fee to our Telegram mentor.",
    });

    expect(res.baselineScore).toBeGreaterThanOrEqual(50);
    expect(
      res.evidence.some((e) => e.category.includes("Employment"))
    ).toBe(true);
  });

  it("4. Detects phishing URLs (subdomain spoofing, '@' obfuscation, punycode, IP host, open redirect) without ever fetching them", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const phishRes = await runDeterministicAnalysis({
      type: "url",
      url: "http://paypal.com.verify-account.xyz/signin?redirect=https://198.51.100.42/collect",
    });

    expect(phishRes.baselineScore).toBeGreaterThanOrEqual(60);
    expect(
      phishRes.evidence.some((e) => e.category === "Brand Impersonation")
    ).toBe(true);
    expect(
      phishRes.evidence.some((e) => e.category === "Redirect Chain")
    ).toBe(true);
    // Server MUST NOT visit arbitrary user-supplied URLs
    expect(fetchSpy).not.toHaveBeenCalled();

    const punyRes = await runDeterministicAnalysis({
      type: "url",
      url: "https://xn--pple-43d.com/login",
    });
    expect(
      punyRes.evidence.some((e) => e.id === "url-punycode-homograph")
    ).toBe(true);

    const atRes = await runDeterministicAnalysis({
      type: "url",
      url: "https://apple.com@192.0.2.55/verify",
    });
    expect(atRes.evidence.some((e) => e.id === "url-userinfo-at")).toBe(true);
    expect(atRes.evidence.some((e) => e.id === "url-ip-host")).toBe(true);
  });

  it("5. Evaluates legitimate website with low risk while disclosing limitations (never claims verified safe)", async () => {
    const res = await runDeterministicAnalysis({
      type: "url",
      url: "https://en.wikipedia.org/wiki/Phishing",
    });

    expect(res.baselineScore).toBeLessThan(25);
    expect(classifyRiskScore(res.baselineScore, false)).toBe("Low");
    expect(
      res.limitations.some((l) =>
        l.toLowerCase().includes("never guarantees")
      )
    ).toBe(true);
  });

  it("6. Evaluates normal personal message with low score and zero scam alerts", async () => {
    const res = await runDeterministicAnalysis({
      type: "message",
      channel: "whatsapp",
      message:
        "[SYNTHETIC] Hey! Are we still meeting at the campus library at 4:30 PM to review the slides?",
    });

    expect(res.insufficientEvidence).toBe(false);
    expect(res.baselineScore).toBe(0);
    expect(classifyRiskScore(res.baselineScore, res.insufficientEvidence)).toBe(
      "Low"
    );
  });

  it("7. Detects impersonation email with BEC pretext, attachment double-extension, and header-absence limitations", async () => {
    const res = await runDeterministicAnalysis({
      type: "email",
      sender: '"Finance Director" <billing.desk@gmail.com>',
      replyTo: "settlement@fast-remit.top",
      subject: "CONFIDENTIAL: Updated bank details for overdue invoice",
      body: "[SYNTHETIC] Are you at your desk? Please handle this discreetly and process this payment today via urgent wire transfer.",
      attachments: [
        {
          filename: "Invoice_8841.pdf.exe",
          contentType: "application/x-msdownload",
        },
      ],
    });

    expect(res.baselineScore).toBeGreaterThanOrEqual(75);
    expect(classifyRiskScore(res.baselineScore, false)).toBe("Critical");
    expect(
      res.evidence.some((e) => e.id === "email-free-webmail-impersonation")
    ).toBe(true);
    expect(
      res.evidence.some((e) => e.id === "email-reply-to-mismatch")
    ).toBe(true);
    expect(
      res.evidence.some((e) => e.id.startsWith("email-att-double-ext"))
    ).toBe(true);
    expect(
      res.limitations.some((l) => l.toLowerCase().includes("raw email headers"))
    ).toBe(true);
  });

  it("8. Classifies overly brief ambiguous messages as 'Insufficient evidence'", async () => {
    const res = await runDeterministicAnalysis({
      type: "message",
      message: "Call me back",
    });

    expect(res.insufficientEvidence).toBe(true);
    expect(classifyRiskScore(res.baselineScore, res.insufficientEvidence)).toBe(
      "Insufficient evidence"
    );
  });

  it("9. Rejects malformed inputs cleanly with validation errors (HTTP 400)", async () => {
    expect(normalizeAndValidateUrl("not a valid url").valid).toBe(false);
    expect(normalizeAndValidateUrl("javascript:alert(1)").valid).toBe(false);
    expect(normalizeAndValidateUrl("localhost").valid).toBe(false);

    await expect(
      runDeterministicAnalysis({ type: "url", url: "javascript:alert(1)" })
    ).rejects.toThrow(MalformedInputError);

    const badReq = new Request("http://localhost/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: "url", url: "not a valid url" }),
    });
    const badRes = await analyzePost(badReq);
    expect(badRes.status).toBe(400);
    const badJson = await badRes.json();
    expect(badJson.code).toBe("MALFORMED_INPUT");

    const invalidJsonReq = new Request("http://localhost/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad json",
    });
    const invalidJsonRes = await analyzePost(invalidJsonReq);
    expect(invalidJsonRes.status).toBe(400);
  });

  it("10. Handles missing/failing AI API transparently in heuristic-fallback mode without exposing keys", async () => {
    const payload = {
      type: "url" as const,
      url: "http://sbi.kyc-verify.xyz/login",
    };
    const det = await runDeterministicAnalysis(payload);
    const report = await generateThreatReport("inv_test_fallback", payload, det);

    expect(report.analysisMode).toBe("heuristic-fallback");
    expect(report.aiModel).toBeNull();
    expect(report.aiError).toContain("GEMINI_API_KEY");
    expect(report.riskScore).toBeGreaterThanOrEqual(40);
    expect(
      report.verificationLimitations.some((l) =>
        l.includes("AI contextual synthesis unavailable")
      )
    ).toBe(true);

    // Assistant fallback check
    const assistantReply = await runAssistantFollowUp({
      question: "Why was this flagged?",
      report: {
        id: report.id,
        inputType: report.inputType,
        submittedSummary: report.submittedSummary,
        riskClassification: report.riskClassification,
        riskScore: report.riskScore,
        confidenceLevel: report.confidenceLevel,
        explanation: report.explanation,
        evidenceFound: report.evidenceFound,
        attackTechniques: report.attackTechniques,
        verificationLimitations: report.verificationLimitations,
        recommendedActions: report.recommendedActions,
      },
    });
    expect(assistantReply.mode).toBe("fallback");
    expect(assistantReply.answer).toContain("offline guidance mode");

    // Health endpoint never leaks secrets
    const healthRes = await healthGet(new Request("http://localhost/api/health"));
    const healthJson = await healthRes.json();
    expect(JSON.stringify(healthJson)).not.toContain("AIza");
    expect(healthJson.capabilities.geminiConfigured).toBe(false);
    expect(healthJson.capabilities.geminiReachable).toBe("unconfigured");
  });

  it("11. Handles Safe Browsing network failures gracefully without crashing analysis", async () => {
    process.env.GOOGLE_SAFE_BROWSING_API_KEY = "dummy-test-key";
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(
      new Error("Simulated network timeout")
    );

    const res = await runDeterministicAnalysis({
      type: "url",
      url: "https://example.org/account",
    });

    expect(res.safeBrowsing.status).toBe("error");
    expect(res.safeBrowsing.detail).toContain("Simulated network timeout");

    // Verify full API route succeeds with fallback report
    const req = new Request("http://localhost/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        type: "message",
        message: "[SYNTHETIC] Share your OTP immediately to prevent account freeze.",
      }),
    });
    const apiRes = await analyzePost(req);
    expect(apiRes.status).toBe(200);
    const body = await apiRes.json();
    expect(body.report.riskClassification).toMatch(/^(High|Critical|Medium)$/);

    // Assistant route malformed validation check
    const badAssistantReq = new Request("http://localhost/api/assistant", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question: "" }),
    });
    const badAssistantRes = await assistantPost(badAssistantReq);
    expect(badAssistantRes.status).toBe(400);
  });
});
