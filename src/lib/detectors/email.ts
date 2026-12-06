import type {
  AttachmentMetadata,
  EvidenceItem,
  ManipulationVector,
  RecommendedAction,
} from "@/lib/types/threat";
import { inspectMessageText } from "./message";

const FREE_WEBMAIL_DOMAINS = new Set([
  "gmail.com",
  "yahoo.com",
  "yahoo.co.in",
  "outlook.com",
  "hotmail.com",
  "live.com",
  "proton.me",
  "protonmail.com",
  "mail.ru",
  "yandex.com",
  "rediffmail.com",
  "aol.com",
]);

const HIGH_RISK_EXECUTABLE_EXT = new Set([
  "exe",
  "scr",
  "pif",
  "bat",
  "cmd",
  "com",
  "vbs",
  "vbe",
  "js",
  "jse",
  "wsf",
  "ps1",
  "hta",
  "msi",
  "jar",
  "lnk",
  "iso",
  "img",
  "vhd",
]);

const MACRO_OFFICE_EXT = new Set(["docm", "xlsm", "pptm", "dotm", "xltm"]);
const HTML_SMUGGLING_EXT = new Set(["html", "htm", "svg", "mht", "mhtml"]);
const ARCHIVE_EXT = new Set(["zip", "rar", "7z", "tar", "gz"]);

const BEC_RULES = [
  {
    id: "email-bec-wire-change",
    regex: /\b(updated\s+bank\s+details|new\s+bank\s+account|changed\s+(?:our\s+)?(?:banking|remittance|routing)\s+details|urgent\s+wire\s+transfer|process\s+this\s+payment\s+today|overdue\s+invoice|payroll\s+direct\s+deposit)\b/gi,
    title: "Business Email Compromise (BEC) / Payment Diversion Signal",
    detail: "Contains phrasing commonly used in invoice fraud, vendor bank-change scams, or payroll diversion.",
    severity: "critical" as const,
    points: 26,
  },
  {
    id: "email-bec-executive-secrecy",
    regex: /\b(are\s+you\s+at\s+your\s+desk|handle\s+this\s+discreetly|keep\s+this\s+confidential|in\s+a\s+meeting\s+can'?t\s+talk|need\s+you\s+to\s+buy\s+gift\s+cards|reply\s+only\s+via\s+email)\b/gi,
    title: "Executive Impersonation / Secrecy Pretext",
    detail: "Uses urgency and secrecy cues typical of CEO/executive impersonation to bypass phone verification.",
    severity: "high" as const,
    points: 22,
  },
];

function extractEmailAddressAndDisplay(raw?: string): {
  display: string;
  email: string;
  domain: string;
} {
  if (!raw) return { display: "", email: "", domain: "" };
  const angleMatch = raw.match(/^(.*?)\s*<([^<>@\s]+@[^<>@\s]+\.[^<>@\s]+)>$/);
  if (angleMatch) {
    const email = angleMatch[2].toLowerCase().trim();
    return {
      display: angleMatch[1].replace(/^["']|["']$/g, "").trim(),
      email,
      domain: email.split("@")[1] ?? "",
    };
  }
  const plainMatch = raw.match(/\b([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))\b/);
  if (plainMatch) {
    return {
      display: "",
      email: plainMatch[1].toLowerCase(),
      domain: plainMatch[2].toLowerCase(),
    };
  }
  return { display: raw.trim(), email: "", domain: "" };
}

export interface EmailInspectionParams {
  sender?: string;
  replyTo?: string;
  subject?: string;
  body: string;
  rawHeaders?: string;
  attachments?: AttachmentMetadata[];
}

export function inspectEmailContent(params: EmailInspectionParams) {
  const combinedText = [params.subject ?? "", params.body].filter(Boolean).join("\n\n");
  const baseResult = inspectMessageText(combinedText);

  const evidence: EvidenceItem[] = [...baseResult.evidence];
  const limitations: string[] = [...baseResult.limitations];
  const recommendedActions: RecommendedAction[] = [...baseResult.recommendedActions];
  const attackTechniques = [...baseResult.attackTechniques];
  const suspiciousPhrases = [...baseResult.suspiciousPhrases];

  let score = baseResult.score;
  let spoofingScore = 0;

  const senderInfo = extractEmailAddressAndDisplay(params.sender);
  const replyToInfo = extractEmailAddressAndDisplay(params.replyTo);

  // 1. Sender vs Display Name spoofing / Free webmail pretending to be enterprise
  if (senderInfo.email) {
    if (
      senderInfo.display &&
      /\b(bank|paypal|amazon|microsoft|apple|support|security|admin|hr|payroll|finance|ceo|director|tax|irs|sbi|hdfc|icici)\b/i.test(
        senderInfo.display
      ) &&
      FREE_WEBMAIL_DOMAINS.has(senderInfo.domain)
    ) {
      score += 26;
      spoofingScore += 75;
      evidence.push({
        id: "email-free-webmail-impersonation",
        title: "Official-Sounding Display Name Using Consumer Webmail",
        detail: `Sender display name "${senderInfo.display}" uses consumer webmail domain "${senderInfo.domain}" (${senderInfo.email}). Consumer webmail is commonly abused to impersonate established banks, corporations, and government agencies, though small independent organizations occasionally use it.`,
        source: "observed",
        severity: "high",
        category: "Sender Spoofing",
      });
      attackTechniques.push({
        name: "Display Name Spoofing",
        category: "Sender Impersonation",
        description:
          "Pairs an authoritative display name with an unrelated free webmail address.",
        howItManipulates:
          "Many mobile mail clients hide the underlying email address and prominently show only the display name.",
        severity: "high",
      });
    }
  } else if (!params.sender?.trim()) {
    limitations.push(
      "Sender email address was not supplied; sender domain reputation and display-name alignment could not be inspected."
    );
  }

  // 2. From vs Reply-To mismatch
  if (
    senderInfo.domain &&
    replyToInfo.domain &&
    senderInfo.domain !== replyToInfo.domain
  ) {
    score += 24;
    spoofingScore += 80;
    evidence.push({
      id: "email-reply-to-mismatch",
      title: "Sender / Reply-To Domain Mismatch",
      detail: `From domain "${senderInfo.domain}" differs from Reply-To domain "${replyToInfo.domain}". Replies are routed to a different domain.`,
      source: "observed",
      severity: "high",
      category: "Sender Spoofing",
    });
  }

  // 3. Raw Header inspection (SPF / DKIM / DMARC)
  if (params.rawHeaders && params.rawHeaders.trim().length > 0) {
    const headersLower = params.rawHeaders.toLowerCase();
    const authFailures: string[] = [];
    if (/\bspf=(?:fail|softfail)\b/.test(headersLower)) authFailures.push("SPF failed");
    if (/\bdkim=fail\b/.test(headersLower)) authFailures.push("DKIM failed");
    if (/\bdmarc=fail\b/.test(headersLower)) authFailures.push("DMARC failed");

    if (authFailures.length > 0) {
      score += 28;
      spoofingScore += 90;
      evidence.push({
        id: "email-header-auth-fail",
        title: `Pasted Header Claims Indicate Auth Failure (${authFailures.join(", ")})`,
        detail: `User-supplied header text reports authentication failure: ${authFailures.join(", ")}. This strongly suggests spoofing or unauthorized sending infrastructure.`,
        source: "observed",
        severity: "critical",
        category: "Header Authentication",
      });
    } else if (
      /\bspf=pass\b/.test(headersLower) ||
      /\bdkim=pass\b/.test(headersLower) ||
      /\bdmarc=pass\b/.test(headersLower)
    ) {
      evidence.push({
        id: "email-header-auth-pass",
        title: "Self-Reported / Pasted Header Claims (Unverified)",
        detail:
          "User-pasted header text contains SPF/DKIM/DMARC pass strings. Pasted text is NOT independently verified against live DNS records or cryptographic DKIM signatures, and compromised or lookalike domains can still pass SPF/DKIM.",
        source: "observed",
        severity: "info",
        category: "Header Authentication",
      });
      limitations.push(
        "SPF/DKIM/DMARC pass values were parsed from user-pasted header text only and were NOT independently verified against live DNS or mail-server cryptographic signatures."
      );
    }
  } else {
    limitations.unshift(
      "Original raw email headers (Received chain, SPF, DKIM, DMARC) were not provided. Sender authenticity cannot be cryptographically verified from body text and display addresses alone."
    );
  }

  // 4. Attachment filename & metadata inspection
  for (const att of params.attachments ?? []) {
    const fname = att.filename.trim();
    const parts = fname.toLowerCase().split(".").filter(Boolean);
    const ext = parts[parts.length - 1] ?? "";
    const prevExt = parts.length >= 3 ? parts[parts.length - 2] : "";

    if (parts.length >= 3 && HIGH_RISK_EXECUTABLE_EXT.has(ext)) {
      score += 38;
      evidence.push({
        id: `email-att-double-ext-${fname}`,
        title: `Double-Extension Executable Attachment ("${fname}")`,
        detail: `Attachment "${fname}" masks an executable/script (.${ext}) behind a benign-looking .${prevExt} extension—a classic malware delivery technique.`,
        source: "observed",
        severity: "critical",
        category: "Malicious Attachment",
      });
      attackTechniques.push({
        name: "Masqueraded Double-Extension Payload",
        category: "Malware Delivery",
        description: `Disguises an executable .${ext} payload as a .${prevExt} document.`,
        howItManipulates:
          "Relies on file explorers hiding the final extension or users trusting the first extension they read.",
        severity: "critical",
      });
    } else if (HIGH_RISK_EXECUTABLE_EXT.has(ext)) {
      score += 34;
      evidence.push({
        id: `email-att-exec-${fname}`,
        title: `High-Risk Executable / Script Attachment ("${fname}")`,
        detail: `Attachment "${fname}" has extension .${ext} (${att.contentType ?? "unspecified MIME"}), which can execute code or mount disk images directly on a device.`,
        source: "observed",
        severity: "critical",
        category: "Malicious Attachment",
      });
    } else if (MACRO_OFFICE_EXT.has(ext)) {
      score += 24;
      evidence.push({
        id: `email-att-macro-${fname}`,
        title: `Macro-Enabled Office Document ("${fname}")`,
        detail: `Attachment "${fname}" (.${ext}) supports embedded VBA macros frequently abused for malware droppers.`,
        source: "observed",
        severity: "high",
        category: "Attachment Risk",
      });
    } else if (HTML_SMUGGLING_EXT.has(ext)) {
      score += 24;
      evidence.push({
        id: `email-att-html-${fname}`,
        title: `HTML / Scriptable Document Attachment ("${fname}")`,
        detail: `Attachment "${fname}" (.${ext}) is commonly used in HTML smuggling and offline credential-harvesting login forms.`,
        source: "observed",
        severity: "high",
        category: "HTML Smuggling",
      });
    } else if (
      ARCHIVE_EXT.has(ext) &&
      /\b(invoice|payment|remittance|urgent|statement|court|scan|doc|order)\b/i.test(fname)
    ) {
      score += 18;
      evidence.push({
        id: `email-att-archive-${fname}`,
        title: `Suspicious Archive Attachment ("${fname}")`,
        detail: `Compressed archive "${fname}" uses an urgent/financial lure name commonly employed to bypass gateway attachment scanners.`,
        source: "inferred",
        severity: "medium",
        category: "Attachment Risk",
      });
    }

    if (
      att.contentType &&
      ext === "pdf" &&
      !att.contentType.toLowerCase().includes("pdf")
    ) {
      score += 20;
      evidence.push({
        id: `email-att-mime-mismatch-${fname}`,
        title: `Attachment Extension / MIME Type Mismatch ("${fname}")`,
        detail: `File claims .pdf extension but reports content type "${att.contentType}".`,
        source: "observed",
        severity: "high",
        category: "Metadata Anomaly",
      });
    }
  }

  // 5. BEC & financial fraud rules
  for (const rule of BEC_RULES) {
    const matches = Array.from(combinedText.matchAll(rule.regex));
    if (matches.length === 0) continue;
    score += rule.points;
    evidence.push({
      id: rule.id,
      title: rule.title,
      detail: `${rule.detail} Matched: "${matches[0][0]}".`,
      source: "observed",
      severity: rule.severity,
      category: "Financial Fraud / BEC",
    });
    suspiciousPhrases.push({
      phrase: matches[0][0],
      reason: rule.detail,
      technique: rule.title,
    });
  }

  const clampedScore = Math.min(100, score);

  if (clampedScore >= 50 && (params.attachments?.length ?? 0) > 0) {
    recommendedActions.unshift({
      priority: "immediate",
      action: "Do NOT open or extract any email attachments; quarantine or delete the message.",
      rationale: "High-risk attachment formats or spoofing indicators were detected.",
    });
  }

  const manipulationVectors: ManipulationVector[] = [
    ...baseResult.manipulationVectors.slice(0, 5),
    { tactic: "Sender Spoofing", score: Math.min(100, spoofingScore) },
  ];

  const insufficientEvidence =
    baseResult.insufficientEvidence &&
    !params.sender &&
    !params.subject &&
    (params.attachments?.length ?? 0) === 0;

  return {
    ...baseResult,
    score: clampedScore,
    insufficientEvidence,
    evidence,
    suspiciousPhrases,
    attackTechniques,
    manipulationVectors,
    recommendedActions,
    limitations: Array.from(new Set(limitations)),
  };
}
