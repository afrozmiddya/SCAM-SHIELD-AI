import type {
  AttackTechnique,
  EvidenceItem,
  ExtractedIndicators,
  ManipulationVector,
  RecommendedAction,
  SuspiciousPhrase,
} from "@/lib/types/threat";
import { inspectUrlStructure, normalizeAndValidateUrl } from "./url";

interface PatternRule {
  id: string;
  regex: RegExp;
  category: string;
  technique: string;
  reason: string;
  severity: "critical" | "high" | "medium" | "low";
  points: number;
  vector: "urgency" | "impersonation" | "payment" | "credential" | "fear" | "bait";
}

const MESSAGE_RULES: PatternRule[] = [
  {
    id: "msg-urgency-window",
    regex: /\b(within\s+\d+\s*(hours?|hrs?|minutes?|mins?)|immediately|act\s+now|urgent(?:ly)?|final\s+notice|last\s+warning|expires?\s+(?:today|soon|in\s+\d+)|right\s+away)\b/gi,
    category: "Urgency & Time Pressure",
    technique: "Artificial Urgency",
    reason: "Creates artificial time pressure to rush the target into acting before verifying.",
    severity: "high",
    points: 16,
    vector: "urgency",
  },
  {
    id: "msg-fear-suspension",
    regex: /\b(account\s+(?:has\s+been\s+)?(?:suspended|blocked|frozen|locked|terminated|deactivated)|unauthorized\s+(?:login|transaction|access)|legal\s+(?:action|alert|notice)|in\s+jeopardy|arrest\s+warrant|cyber\s+crime|police\s+complaint|court\s+notice|customs\s+seized|penalty\s+charges)\b/gi,
    category: "Fear & Coercion",
    technique: "Fear / Account-Lockout Coercion",
    reason: "Threatens severe consequences (account suspension, legal/police action, or unauthorized activity) to trigger panic.",
    severity: "high",
    points: 20,
    vector: "fear",
  },
  {
    id: "msg-cred-harvesting",
    regex: /(?<!never\s)(?<!do not\s)(?<!don't\s)\b(share\s+(?:your\s+)?(?:otp|pin|cvv|password)|enter\s+(?:your\s+)?(?:otp|pin|cvv|password)|confirm\s+your\s+card\s+cvv|(?:12|24)[-\s]?word\s+(?:seed|recovery)\s+phrase|private\s+key|update\s+(?:your\s+)?(?:kyc|pan|aadhaar|ssn)|verify\s+(?:your\s+)?(?:kyc|identity|bank\s+account|card)|confirm\s+your\s+password|redeem\s+(?:your\s+)?(?:reward|credit\s+card)\s+points\s+(?:before|today|now)|(?:6[-\s]?digit\s+(?:login\s+)?verification\s+code.{0,45}read\s+it\s+back)|reply\s+with\s+your\s+bank\s+routing\s+number)\b/gi,
    category: "Credential Harvesting",
    technique: "Sensitive Credential Solicitation",
    reason: "Requests secret authentication factors (OTP, PIN, CVV, password, KYC, or wallet seed phrase) or lures users into fake reward/KYC portals.",
    severity: "critical",
    points: 28,
    vector: "credential",
  },
  {
    id: "msg-courier-customs",
    regex: /\b(parcel\s+(?:held|seized|stopped)\s+(?:at|by)\s+customs|customs\s+(?:duty|clearance|fee)|illegal\s+items?\s+in\s+(?:your\s+)?parcel|narcotics\s+(?:department|bureau)|pay\s+(?:[^\n]{0,16}?)(?:re-?delivery|customs|clearance|warehouse\s+storage)\s+(?:fee|duty|charges?))\b/gi,
    category: "Courier / Customs Fraud",
    technique: "Fake Parcel / Customs Extortion",
    reason: "Fabricates a seized parcel or customs clearance fee to coerce urgent payment or personal ID disclosure.",
    severity: "high",
    points: 26,
    vector: "fear",
  },
  {
    id: "msg-govt-subsidy-utility",
    regex: /\b(electricity\s+(?:power|connection)\s+will\s+be\s+disconnected\s+tonight|pm\s+(?:kisan|awas|mudra|yojana)\s+(?:subsidy|bonus|scheme)|government\s+(?:subsidy|grant|scheme)\s+(?:claim|approved|beneficiary)|free\s+(?:govt|government)\s+(?:laptop|solar|recharge))\b/gi,
    category: "Utility / Subsidy Impersonation",
    technique: "Fake Government Subsidy / Disconnection Lure",
    reason: "Impersonates utility providers or government welfare schemes to harvest fees, banking info, or clicks.",
    severity: "high",
    points: 24,
    vector: "impersonation",
  },
  {
    id: "msg-investment-crypto",
    regex: /\b(guaranteed\s+(?:daily|weekly|monthly)\s+(?:returns?|profit)|double\s+your\s+(?:money|crypto|investment)|vip\s+(?:trading|stock|crypto)\s+group|usdt\s+(?:mining|arbitrage)|100%\s+risk[-\s]?free\s+(?:returns?|profit)|instant\s+profit\s+(?:on|via)\s+telegram)\b/gi,
    category: "Investment / Crypto Fraud",
    technique: "Guaranteed-Return Investment Lure",
    reason: "Promises unrealistic guaranteed or doubled financial/crypto returns, a classic signature of advance-fee and pig-butchering scams.",
    severity: "high",
    points: 26,
    vector: "bait",
  },
  {
    id: "msg-whatsapp-impersonation",
    regex: /\b((?:hi|hey)\s+(?:mom|dad|maa|papa).{0,45}(?:new\s+number|lost\s+my\s+phone|need\s+money|urgent\s+transfer)|this\s+is\s+(?:your\s+)?(?:boss|ceo|manager|director).{0,45}(?:new\s+whatsapp|need\s+(?:you\s+to\s+)?(?:buy\s+gift|urgent\s+transfer)))\b/gi,
    category: "WhatsApp / Contact Impersonation",
    technique: "Family / Executive New-Number Impersonation",
    reason: "Claims to be a family member or manager texting from a new number with an urgent financial request.",
    severity: "high",
    points: 26,
    vector: "impersonation",
  },
  {
    id: "msg-tech-support-remote",
    regex: /\b((?:install|download|open)\s+(?:anydesk|teamviewer|quicksupport|rustdesk)|(?:windows|computer|device)\s+(?:is\s+)?(?:infected|hacked|compromised).{0,40}(?:call|support|helpline)|toll[-\s]?free\s+(?:tech|microsoft|apple)\s+support)\b/gi,
    category: "Tech Support / Remote Access Fraud",
    technique: "Fake Tech Support & Remote-Access Takeover",
    reason: "Claims a device is infected or compromised and pressures the user to call a fake helpline or install remote-control software.",
    severity: "high",
    points: 26,
    vector: "fear",
  },
  {
    id: "msg-romance-advance-fee",
    regex: /\b((?:stuck|stranded)\s+(?:at\s+)?(?:airport|customs|overseas).{0,45}(?:send\s+money|wire|gift\s+card|flight\s+ticket)|(?:offshore|oil\s+rig|military\s+deployment).{0,50}(?:customs\s+fee|package\s+of\s+(?:cash|gold)|wire\s+transfer)|my\s+love.{0,40}(?:urgent\s+medical|hospital\s+bill|send\s+(?:usdt|gift\s+card|money))|private\s+usdt\s+trading\s+app|visa\s+processing\s+fee\s+via\s+(?:bitcoin|btc|usdt|crypto))\b/gi,
    category: "Romance / Emergency Financial Lure",
    technique: "Romance Trust & Emergency Money Pretext",
    reason: "Combines emotional intimacy or stranded-traveler stories with urgent requests for untraceable money, crypto, or gift cards.",
    severity: "high",
    points: 26,
    vector: "bait",
  },
  {
    id: "msg-payment-bait",
    regex: /\b(scan\s+(?:the\s+)?qr\s+code\s+to\s+receive|accept\s+collect\s+request|enter\s+upi\s+pin\s+to\s+receive|processing\s+fee|registration\s+fee|security\s+deposit|refundable\s+deposit|buy\s+(?:apple|google\s+play|steam|amazon)\s+gift\s*cards?|send\s+(?:usdt|bitcoin|btc|eth|crypto)|wire\s+transfer\s+urgently)\b/gi,
    category: "Fraudulent Payment Request",
    technique: "Advance-Fee / Payment Diversion",
    reason: "Requests irreversible payments, gift cards, crypto transfers, or entering a PIN/scanning QR 'to receive money' (which actually debits the victim).",
    severity: "critical",
    points: 30,
    vector: "payment",
  },
  {
    id: "msg-job-task-scam",
    regex: /\b(part[-\s]?time\s+job|work\s+from\s+home.{0,40}(?:earn|income|daily)|earn\s+(?:₹|rs\.?|\$|inr)?\s*\d[\d,]*\s*(?:per\s+day|daily|weekly)|like\s+(?:youtube|instagram)\s+videos?\s+and\s+earn|prepaid\s+task|telegram\s+(?:mentor|receptionist|task)|no\s+experience\s+required.{0,30}whatsapp|courier\s*&\s*onboarding\s+kit\s+fee|verification\s+deposit|check\s+for\s+office\s+supplies.{0,30}forward|load\s+(?:[^\n]{0,15})?(?:usdt|crypto|bitcoin)\s+into\s+(?:the\s+)?test\s+wallet)\b/gi,
    category: "Employment / Task Fraud",
    technique: "Fake Job / Prepaid Task Bait",
    reason: "Promises unusually high daily payouts for trivial social-media tasks or unverified remote roles, a hallmark of advance-fee task scams.",
    severity: "high",
    points: 26,
    vector: "bait",
  },
  {
    id: "msg-lottery-prize",
    regex: /\b(congratulations.{0,40}(?:won|winner|selected)|lottery\s+(?:winner|prize)|claim\s+(?:your\s+)?(?:reward|prize|cashback|refund)|unclaimed\s+(?:parcel|package|refund))\b/gi,
    category: "Reward / Refund Lure",
    technique: "Too-Good-To-Be-True Reward Bait",
    reason: "Uses unexpected prizes, refunds, or unclaimed deliveries to entice clicks or fee payments.",
    severity: "medium",
    points: 16,
    vector: "bait",
  },
  {
    id: "msg-impersonation",
    regex: /\b(rbi|reserve\s+bank|income\s+tax\s+department|irs|trai|fedex|dhl|india\s+post|sbi\s+customer\s+care|hdfc\s+support|icici\s+team|paypal\s+security|amazon\s+security|hr\s+department|recruiting\s+team)\b/gi,
    category: "Authority / Brand Impersonation",
    technique: "Authority Impersonation",
    reason: "Claims affiliation with a bank, regulator, courier, or corporate department to establish false credibility.",
    severity: "medium",
    points: 14,
    vector: "impersonation",
  },
];

export function extractIndicatorsFromText(text: string): ExtractedIndicators {
  const urlMatches =
    text.match(
      /(?:https?:\/\/[^\s<>"{}|\\^`[\]]+)|(?:\bwww\.[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?:\/[^\s<>"{}|\\^`[\]]*)?)|(?:(?<![@\w.-])(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,12}\/[^\s<>"{}|\\^`[\]]+)/gi
    ) ?? [];
  const emailMatches =
    text.match(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g) ?? [];
  const phoneMatches =
    text.match(/(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3,5}\)?[\s-]?)\d{3,5}[\s-]?\d{3,5}/g) ?? [];
  const upiMatches =
    text.match(
      /\b[a-zA-Z0-9._-]{2,}@(?:okaxis|okicici|oksbi|okhdfcbank|ybl|ibl|axl|paytm|upi|apl)\b/gi
    ) ?? [];

  const cleanUrls = Array.from(
    new Set(urlMatches.map((u) => u.replace(/[),.;!?]+$/, "")))
  ).slice(0, 12);

  const domains = Array.from(
    new Set(
      cleanUrls
        .map((u) => {
          const norm = normalizeAndValidateUrl(u);
          return norm.parsed?.hostname.toLowerCase() ?? "";
        })
        .filter(Boolean)
    )
  );

  return {
    urls: cleanUrls,
    domains,
    emails: Array.from(new Set(emailMatches)).slice(0, 10),
    phones: Array.from(
      new Set(phoneMatches.map((p) => p.trim()).filter((p) => p.replace(/\D/g, "").length >= 10))
    ).slice(0, 10),
    paymentHandles: Array.from(new Set(upiMatches)).slice(0, 10),
  };
}

export interface MessageInspectionOutput {
  score: number;
  insufficientEvidence: boolean;
  insufficiencyReason?: string;
  evidence: EvidenceItem[];
  suspiciousPhrases: SuspiciousPhrase[];
  attackTechniques: AttackTechnique[];
  manipulationVectors: ManipulationVector[];
  recommendedActions: RecommendedAction[];
  limitations: string[];
  extractedIndicators: ExtractedIndicators;
}

export function inspectMessageText(
  text: string,
  options?: { channel?: string; senderLabel?: string }
): MessageInspectionOutput {
  const trimmed = text.trim();
  const extractedIndicators = extractIndicatorsFromText(trimmed);

  const evidence: EvidenceItem[] = [];
  const suspiciousPhrases: SuspiciousPhrase[] = [];
  const attackTechniques: AttackTechnique[] = [];
  const recommendedActions: RecommendedAction[] = [];
  const limitations: string[] = [
    "Message inspection evaluates text semantics and extracted URLs; it cannot verify carrier caller-ID/SMS sender registration or out-of-band identity.",
    "A low risk score means no obvious scam indicators were matched in the text, not that the sender is verified trustworthy.",
  ];

  const vectorScores = {
    urgency: 0,
    impersonation: 0,
    payment: 0,
    credential: 0,
    fear: 0,
    bait: 0,
  };

  let score = 0;

  for (const rule of MESSAGE_RULES) {
    const matches = Array.from(trimmed.matchAll(rule.regex));
    if (matches.length === 0) continue;

    score += rule.points;
    vectorScores[rule.vector] = Math.min(100, vectorScores[rule.vector] + rule.points * 3);

    const uniquePhrases = Array.from(
      new Set(matches.map((m) => m[0].trim()))
    ).slice(0, 3);

    evidence.push({
      id: rule.id,
      title: rule.category,
      detail: `${rule.reason} Matched: ${uniquePhrases.map((p) => `"${p}"`).join(", ")}.`,
      source: "observed",
      severity: rule.severity,
      category: rule.category,
    });

    for (const phrase of uniquePhrases) {
      suspiciousPhrases.push({
        phrase,
        reason: rule.reason,
        technique: rule.technique,
      });
    }

    attackTechniques.push({
      name: rule.technique,
      category: rule.category,
      description: rule.reason,
      howItManipulates: rule.reason,
      severity: rule.severity,
    });
  }

  // Inspect any embedded URLs using the static URL analyzer
  for (const rawUrl of extractedIndicators.urls) {
    const norm = normalizeAndValidateUrl(rawUrl);
    if (!norm.valid || !norm.parsed) continue;
    const urlResult = inspectUrlStructure(norm.parsed, norm.assumedScheme);
    if (urlResult.score > 0) {
      score += Math.round(urlResult.score * 0.55);
      for (const ev of urlResult.evidence.filter((e) => e.severity !== "info")) {
        evidence.push({
          ...ev,
          id: `${ev.id}-embedded`,
          title: `Embedded Link: ${ev.title}`,
        });
      }
      suspiciousPhrases.push(...urlResult.suspiciousPhrases);
      attackTechniques.push(...urlResult.attackTechniques);
    }
  }

  if (extractedIndicators.paymentHandles.length > 0) {
    score += 12;
    vectorScores.payment = Math.min(100, vectorScores.payment + 35);
    evidence.push({
      id: "msg-upi-handle",
      title: "Direct Payment Handle Detected",
      detail: `Observed payment handle(s): ${extractedIndicators.paymentHandles.join(", ")}. Verify recipient identity independently before transferring funds.`,
      source: "observed",
      severity: "medium",
      category: "Payment Indicator",
    });
  }

  if (
    options?.senderLabel &&
    /\b(bank|rbi|support|kyc|tax|police|hr)\b/i.test(options.senderLabel) &&
    score >= 16
  ) {
    score += 10;
    vectorScores.impersonation = Math.min(100, vectorScores.impersonation + 30);
  }

  // Check insufficient evidence: very short/ambiguous input with zero signals
  const wordCount = trimmed.split(/\s+/).filter(Boolean).length;
  const hasAnyIndicator =
    extractedIndicators.urls.length > 0 ||
    extractedIndicators.emails.length > 0 ||
    extractedIndicators.paymentHandles.length > 0 ||
    evidence.length > 0;

  const insufficientEvidence = !hasAnyIndicator && (trimmed.length < 24 || wordCount < 4);
  let insufficiencyReason: string | undefined;
  if (insufficientEvidence) {
    insufficiencyReason =
      "The submitted snippet is too brief or lacks verifiable context (no links, sender metadata, claims, or requests) to classify risk reliably.";
    limitations.unshift(insufficiencyReason);
  }

  const clampedScore = Math.min(100, score);

  if (insufficientEvidence) {
    recommendedActions.push({
      priority: "preventive",
      action: "Request or inspect the full message context, sender details, and any accompanying links before acting.",
      rationale: "Short ambiguous messages cannot be reliably distinguished as safe or malicious in isolation.",
    });
  } else if (clampedScore >= 50) {
    recommendedActions.push(
      {
        priority: "immediate",
        action: "Do not reply, click embedded links, scan QR codes, or share OTPs/PINs/KYC documents.",
        rationale: "Multiple high-confidence social-engineering and scam markers were observed.",
      },
      {
        priority: "short_term",
        action: "Contact the purported organization only via its official app or phone number printed on your card/statement.",
        rationale: "Out-of-band verification neutralizes spoofed sender numbers and urgency traps.",
      },
      {
        priority: "preventive",
        action: "Block the sender and report the message to your messaging platform or national cybercrime helpline (e.g., 1930 / cybercrime.gov.in in India).",
        rationale: "Reporting helps disrupt active scam campaigns.",
      }
    );
  } else if (clampedScore >= 20) {
    recommendedActions.push({
      priority: "immediate",
      action: "Verify the sender's request through a trusted secondary channel before taking any action.",
      rationale: "Moderate persuasion or unverified link signals require independent confirmation.",
    });
  } else {
    recommendedActions.push({
      priority: "preventive",
      action: "Stay cautious if the sender asks for money, credentials, or unexpected favors later in the conversation.",
      rationale: "Many social-engineering scams start with benign greeting messages before introducing the lure.",
    });
  }

  const manipulationVectors: ManipulationVector[] = [
    { tactic: "Urgency", score: vectorScores.urgency },
    { tactic: "Fear / Coercion", score: vectorScores.fear },
    { tactic: "Impersonation", score: vectorScores.impersonation },
    { tactic: "Credential Theft", score: vectorScores.credential },
    { tactic: "Payment Pressure", score: vectorScores.payment },
    { tactic: "Reward / Job Bait", score: vectorScores.bait },
  ];

  return {
    score: clampedScore,
    insufficientEvidence,
    insufficiencyReason,
    evidence,
    suspiciousPhrases,
    attackTechniques,
    manipulationVectors,
    recommendedActions,
    limitations,
    extractedIndicators,
  };
}
