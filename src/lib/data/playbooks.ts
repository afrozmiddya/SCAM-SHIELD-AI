import type { AnalysisRequestPayload } from "@/lib/types/threat";

export interface ScamPlaybook {
  id: string;
  title: string;
  category: string;
  severity: "Critical" | "High" | "Medium";
  summary: string;
  psychologicalTriggers: string[];
  redFlags: string[];
  howToVerify: string[];
  syntheticExample: string;
  tryPayload: AnalysisRequestPayload;
}

export const SCAM_PLAYBOOKS: ScamPlaybook[] = [
  {
    id: "kyc-account-suspension",
    title: "Urgent KYC / Account Suspension Phishing",
    category: "Banking & Financial Fraud",
    severity: "Critical",
    summary:
      "Attackers send SMS or WhatsApp alerts claiming your bank account, wallet, or SIM card will be blocked within hours unless you click a lookalike link and submit PAN, Aadhaar, or OTPs.",
    psychologicalTriggers: [
      "Artificial deadline ('within 2 hours')",
      "Fear of losing access to funds or essential services",
      "Authority impersonation (bank/regulator sender IDs)",
    ],
    redFlags: [
      "Embedded link uses a shortened URL or third-party domain (e.g. .xyz, .top) with the bank's name in a subdomain.",
      "Requests OTP, CVV, PIN, or full card details on a web form.",
      "Threatens immediate suspension or legal penalties.",
    ],
    howToVerify: [
      "Open your bank's official mobile app directly—never through an SMS link.",
      "Call the official customer care number printed on the back of your debit/credit card.",
      "Remember: banks never ask for OTPs or PINs to 'prevent suspension'.",
    ],
    syntheticExample:
      "[SYNTHETIC] Dear Customer, your HDFC Bank account will be blocked today. Complete e-KYC immediately at http://hdfc.kyc-portal.xyz/verify or lose access.",
    tryPayload: {
      type: "message",
      channel: "sms",
      senderLabel: "AD-HDFCALERT",
      message:
        "[SYNTHETIC EXAMPLE] Dear Customer, your HDFC Bank account will be blocked within 2 hours due to pending PAN KYC. Verify immediately at http://hdfc.kyc-portal.xyz/verify and confirm OTP.",
    },
  },
  {
    id: "upi-qr-collect-scam",
    title: "UPI QR Code & 'Receive Money' PIN Trap",
    category: "Instant Payment Fraud",
    severity: "Critical",
    summary:
      "Fraudsters posing as buyers on classified marketplaces or fake refund agents send a QR code or UPI collect request, claiming you must scan it and enter your PIN to receive money.",
    psychologicalTriggers: [
      "Eagerness to close a sale or receive an overdue refund",
      "Confusion between 'paying' and 'receiving' flows in UPI apps",
      "Rushing the victim on a live phone call",
    ],
    redFlags: [
      "Claims you need to scan a QR code or enter your UPI PIN to receive funds.",
      "Asks for a small 'refundable verification deposit' first.",
      "Sends edited screenshots of 'payment pending' screens.",
    ],
    howToVerify: [
      "You NEVER need to enter a UPI PIN or scan a QR code to receive money.",
      "Verify incoming payments only by checking your actual bank balance/passbook—not screenshots.",
      "Decline any unexpected UPI collect requests immediately.",
    ],
    syntheticExample:
      "[SYNTHETIC] I have transferred ₹8,000 via UPI. Scan this QR code and enter your PIN to credit the amount to your bank account.",
    tryPayload: {
      type: "message",
      channel: "whatsapp",
      message:
        "[SYNTHETIC EXAMPLE] Sir I sent ₹8,000 for the bike. Scan the QR code to receive money and enter UPI PIN immediately so the transfer clears.",
    },
  },
  {
    id: "task-job-scam",
    title: "Prepaid Task & Fake Remote Job Offers",
    category: "Employment & Advance-Fee Fraud",
    severity: "High",
    summary:
      "Unsolicited WhatsApp/Telegram messages offer high daily pay for liking videos or rating products. After small initial payouts to build trust, victims are pressured to deposit larger 'prepaid task' sums.",
    psychologicalTriggers: [
      "Easy-money allure ('₹5,000/day, no experience')",
      "Reciprocity bias from an initial tiny payout",
      "Sunk-cost trap once deposits escalate",
    ],
    redFlags: [
      "Recruitment happens exclusively on WhatsApp or Telegram without formal interviews.",
      "Requires paying registration fees, security deposits, or 'merchant task upgrades'.",
      "Uses generic @gmail.com or encrypted handle contacts for major brands.",
    ],
    howToVerify: [
      "Legitimate employers never ask candidates to pay money to unlock work or withdraw salary.",
      "Verify job openings on the company's official careers domain.",
      "Stop immediately if asked to transfer funds into a 'task wallet'.",
    ],
    syntheticExample:
      "[SYNTHETIC] Work from home part-time job! Earn ₹3,000–₹8,000 daily just by liking YouTube videos. Message our Telegram receptionist to claim your ₹500 bonus.",
    tryPayload: {
      type: "message",
      channel: "telegram",
      message:
        "[SYNTHETIC EXAMPLE] Part-time job work from home! Earn ₹6,000 per day liking YouTube videos. Pay ₹1,000 refundable security deposit to start prepaid tasks.",
    },
  },
  {
    id: "bec-invoice-spoofing",
    title: "Business Email Compromise (BEC) & Invoice Diversion",
    category: "Corporate & Email Fraud",
    severity: "Critical",
    summary:
      "Attackers spoof an executive, vendor, or payroll contact—often via free webmail or lookalike domains—requesting an urgent wire transfer, updated bank details, or malicious invoice attachment.",
    psychologicalTriggers: [
      "Deference to senior authority ('CEO/Director')",
      "Manufactured confidentiality ('handle this discreetly')",
      "End-of-day payment urgency",
    ],
    redFlags: [
      "Display name shows an executive or vendor, but email address is @gmail.com or a lookalike domain.",
      "Reply-To address points to a different domain than the From address.",
      "Attachment uses double extensions (e.g., .pdf.exe) or macro-enabled .xlsm/.docm files.",
    ],
    howToVerify: [
      "Confirm any bank-detail change or urgent wire by calling the vendor/executive on a previously known phone number.",
      "Inspect full email headers (SPF, DKIM, DMARC) before trusting sender identity.",
      "Never open executable, script, HTML, or double-extension attachments.",
    ],
    syntheticExample:
      "[SYNTHETIC] From: Finance VP <vp.finance.desk@gmail.com> — Handle this discreetly: process wire transfer to our updated bank details before 5 PM.",
    tryPayload: {
      type: "email",
      sender: '"Finance VP" <vp.finance.desk@gmail.com>',
      replyTo: "settlement@vendor-remit.top",
      subject: "Urgent: Updated bank details for today's wire transfer",
      body: "[SYNTHETIC EXAMPLE] Are you at your desk? Please handle this discreetly and process this payment today using our updated bank details attached.",
      attachments: [
        { filename: "Wire_Instructions.pdf.exe", contentType: "application/octet-stream" },
      ],
    },
  },
  {
    id: "homograph-subdomain-phish",
    title: "Lookalike Domains, Subdomain Spoofing & Open Redirects",
    category: "Web Infrastructure Deception",
    severity: "High",
    summary:
      "Phishing links place trusted brand names before the real domain (e.g. paypal.com.verify.xyz), substitute Unicode homoglyphs (xn--), or hide malicious targets inside redirect parameters.",
    psychologicalTriggers: [
      "Rapid left-to-right reading habit",
      "Familiar brand terms in path (/signin, /billing, /wallet)",
      "Visual similarity of Unicode characters",
    ],
    redFlags: [
      "Trusted brand appears before a different root domain (read right-to-left before the first '/').",
      "Raw IP address or Punycode (xn--) in the hostname.",
      "URL contains '@' or '?redirect=https://...' pointing to an external domain.",
    ],
    howToVerify: [
      "Locate the first single '/' after 'https://', then read the two labels immediately to its left—that is the true controlling domain.",
      "Never sign in via emailed/messaged links; type the official domain manually.",
      "Use SCAM SHIELD AI's URL Analyzer before clicking unfamiliar links.",
    ],
    syntheticExample:
      "http://microsoft.com.security-session-check.xyz/login?redirect=https://198.51.100.12/auth",
    tryPayload: {
      type: "url",
      url: "http://microsoft.com.security-session-check.xyz/login?redirect=https://198.51.100.12/auth",
      context: "Testing subdomain spoofing + open redirect detection.",
    },
  },
];
