import type { AnalysisRequestPayload } from "@/lib/types/threat";

export interface SyntheticSamplePreset {
  id: string;
  label: string;
  badge: string;
  category: "Scam" | "Benign" | "Edge Case";
  description: string;
  payload: AnalysisRequestPayload;
}

export const SYNTHETIC_SAMPLES: SyntheticSamplePreset[] = [
  {
    id: "sample-fake-bank-sms",
    label: "Fake Banking KYC SMS",
    badge: "SYNTHETIC SCAM",
    category: "Scam",
    description:
      "Urgent account-suspension SMS with KYC lure and lookalike URL.",
    payload: {
      type: "message",
      channel: "sms",
      senderLabel: "VK-SBIALERT",
      message:
        "[SYNTHETIC EXAMPLE] URGENT: Your SBI YONO account has been suspended due to expired KYC. Update your PAN & share OTP within 2 hours or legal action will follow: https://sbi-kyc.verify-login.xyz/update?next=https://evil-collect.top",
    },
  },
  {
    id: "sample-payment-upi",
    label: "Suspicious UPI / QR Payment",
    badge: "SYNTHETIC SCAM",
    category: "Scam",
    description:
      "Marketplace buyer trying the 'scan QR / enter PIN to receive money' trick.",
    payload: {
      type: "message",
      channel: "whatsapp",
      senderLabel: "Unknown Buyer",
      message:
        "[SYNTHETIC EXAMPLE] Hi, I am sending ₹14,500 advance for your listing. Scan the QR code to receive money and enter your UPI PIN immediately, or send ₹500 refundable security deposit to merchant.pay@okaxis right away.",
    },
  },
  {
    id: "sample-fake-job",
    label: "Fake Remote Job / Task Scam",
    badge: "SYNTHETIC SCAM",
    category: "Scam",
    description:
      "High daily payout lure for liking videos and completing prepaid Telegram tasks.",
    payload: {
      type: "message",
      channel: "telegram",
      senderLabel: "HR_Mentor_88",
      message:
        "[SYNTHETIC EXAMPLE] Congratulations! Our HR recruiting team selected you for a part-time job work from home. Like YouTube videos and earn ₹5,000 per day! No experience required, contact our Telegram mentor after paying ₹999 registration fee.",
    },
  },
  {
    id: "sample-phishing-url",
    label: "Phishing URL (Subdomain Spoof)",
    badge: "SYNTHETIC PHISH",
    category: "Scam",
    description:
      "PayPal subdomain masquerade combined with an open-redirect bounce parameter.",
    payload: {
      type: "url",
      url: "http://paypal.com.account-verify-session.xyz/signin/confirm?redirect=https://198.51.100.42/harvest",
      context:
        "Received via unexpected email claiming unauthorized billing activity.",
    },
  },
  {
    id: "sample-impersonation-email",
    label: "BEC & Malware Attachment Email",
    badge: "SYNTHETIC BEC",
    category: "Scam",
    description:
      "Display-name spoofing, Reply-To mismatch, wire-change pretext, and double extension.",
    payload: {
      type: "email",
      sender: '"Finance Director (Urgent)" <accounts.team.billing@gmail.com>',
      replyTo: "settlement-desk@fast-remit-corp.xyz",
      subject: "CONFIDENTIAL: Updated bank details for overdue invoice #8841",
      body: "[SYNTHETIC EXAMPLE] Are you at your desk? Please handle this discreetly—our vendor updated bank details this morning. Process this payment today via urgent wire transfer and review the attached invoice before 4 PM.",
      attachments: [
        {
          filename: "Invoice_8841_Remittance.pdf.exe",
          contentType: "application/x-msdownload",
          sizeBytes: 428190,
        },
      ],
    },
  },
  {
    id: "sample-legitimate-url",
    label: "Legitimate Reference URL",
    badge: "SYNTHETIC BENIGN",
    category: "Benign",
    description:
      "Standard Wikipedia HTTPS link demonstrating low structural risk without false 'verified safe' claims.",
    payload: {
      type: "url",
      url: "https://en.wikipedia.org/wiki/Phishing",
      context: "Educational reference link on phishing.",
    },
  },
  {
    id: "sample-normal-message",
    label: "Normal Personal Message",
    badge: "SYNTHETIC BENIGN",
    category: "Benign",
    description:
      "Ordinary team message with zero financial, urgency, or credential requests.",
    payload: {
      type: "message",
      channel: "whatsapp",
      senderLabel: "Rohan (Project Team)",
      message:
        "[SYNTHETIC EXAMPLE] Hey! Are we still meeting at the library at 4:30 PM to review the presentation slides? Let me know if you need the projector adapter.",
    },
  },
  {
    id: "sample-insufficient",
    label: "Insufficient Evidence Snippet",
    badge: "EDGE CASE",
    category: "Edge Case",
    description:
      "Ambiguous short text demonstrating honest 'Insufficient evidence' classification.",
    payload: {
      type: "message",
      channel: "sms",
      message: "Call me back asap",
    },
  },
];
