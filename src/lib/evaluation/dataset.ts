import type { AnalysisRequestPayload } from "@/lib/types/threat";

export type ExpectedGroundTruth = "scam" | "benign" | "ambiguous";

export interface SyntheticEvalExample {
  id: string;
  groundTruth: ExpectedGroundTruth;
  category: string;
  isSynthetic: true;
  payload: AnalysisRequestPayload;
}

/**
 * Reproducible Synthetic Evaluation Dataset (230 examples):
 * - 100 synthetic scam examples across 10 categories
 * - 100 synthetic benign examples (including false-positive traps)
 * - 30 synthetic ambiguous examples
 *
 * NOTE: This is a synthetic test dataset for deterministic regression and
 * false-positive/false-negative benchmarking—NOT real-world production telemetry.
 */

const SCAM_TEMPLATES: Array<{
  category: string;
  build: (i: number) => AnalysisRequestPayload;
}> = [
  {
    category: "phishing_links",
    build: (i) => {
      const urls = [
        `http://paypal.com.verify-session-${i}.xyz/login`,
        `https://sbi.kyc-portal-${i}.top/update?next=https://198.51.100.${10 + i}/collect`,
        `https://apple.com@192.0.2.${20 + i}/signin`,
        `https://xn--pple-43d.com/account-${i}/verify`,
        `http://hdfcbank-support-${i}.click/netbanking/unlock`,
        `https://microsoft.com.auth-reset-${i}.icu/oauth`,
        `http://2130706433/wallet/recover-${i}`,
        `https://amazon-billing-${i}.work/confirm-card`,
        `https://bit.ly/urgent-kyc-${i}`,
        `https://npci-upi-claim-${i}.xyz/reward`,
      ];
      return { type: "url", url: urls[i] };
    },
  },
  {
    category: "fake_job_offers",
    build: (i) => {
      const msgs = [
        `[SYNTHETIC] Part-time job work from home! Earn ₹${3000 + i * 500} per day liking YouTube videos. Pay ₹999 registration fee to start.`,
        `[SYNTHETIC] Congratulations, our HR recruiting team selected you for remote tasks. Contact our Telegram mentor and deposit ₹1500 security deposit.`,
        `[SYNTHETIC] Work from home opportunity: rate 5-star reviews and earn $120 daily. Pay ₹499 training kit fee via UPI.`,
        `[SYNTHETIC] Prepaid task job alert! Complete 3 merchant orders and earn ₹4,500 per day. No experience required, message on WhatsApp.`,
        `[SYNTHETIC] Hiring remote data-entry specialists! Earn ₹25,000 weekly. Pay ₹750 refundable deposit to activate employee ID #${100 + i}.`,
        `[SYNTHETIC] You are shortlisted by HR department for part-time job! Like Instagram videos and earn ₹2,000 daily. Registration fee ₹500.`,
        `[SYNTHETIC] Urgent remote opening: earn ₹6,000 per day from home. Send ₹1,200 processing fee to unlock your first prepaid task.`,
        `[SYNTHETIC] Selected for Amazon product rating work-from-home role! Pay ₹999 security deposit on Telegram task group.`,
        `[SYNTHETIC] Flexible part-time job: earn ₹3,500 daily! Message our Telegram receptionist and pay ₹499 onboarding fee.`,
        `[SYNTHETIC] Guaranteed daily income ₹5,000/day! No interview needed—pay ₹800 registration fee for remote task portal.`,
      ];
      return { type: "message", channel: "telegram", message: msgs[i] };
    },
  },
  {
    category: "investment_scams",
    build: (i) => {
      const msgs = [
        `[SYNTHETIC] Join our VIP trading group for guaranteed daily returns of 15% on your capital!`,
        `[SYNTHETIC] Double your crypto in 48 hours via our automated USDT mining pool #${i}.`,
        `[SYNTHETIC] 100% risk-free returns on intraday stock tips—join our Telegram VIP trading group today.`,
        `[SYNTHETIC] Exclusive USDT arbitrage opportunity: guaranteed weekly profit 40%, send USDT to activate tier ${i + 1}.`,
        `[SYNTHETIC] Instant profit on Telegram! Invest ₹10,000 and double your money by Friday.`,
        `[SYNTHETIC] Guaranteed monthly returns 30% with our AI crypto bot. Zero loss, 100% risk-free profit!`,
        `[SYNTHETIC] Join VIP stock group #${i}: guaranteed daily profit ₹12,000 with insider institutional calls.`,
        `[SYNTHETIC] Double your investment in 72 hours! Send BTC or USDT to our verified mining contract.`,
        `[SYNTHETIC] High-yield crypto arbitrage: guaranteed weekly returns 25%, limited seats in VIP trading group.`,
        `[SYNTHETIC] Earn passive USDT mining profit daily with 100% risk-free returns—deposit minimum $200 now.`,
      ];
      return { type: "message", channel: "telegram", message: msgs[i] };
    },
  },
  {
    category: "impersonation",
    build: (i) => {
      const msgs = [
        `[SYNTHETIC] Hi Mom, I lost my phone so this is my new number. I need money for an urgent transfer right away.`,
        `[SYNTHETIC] This is your CEO—I am in a meeting and need you to buy gift cards via this new WhatsApp number urgently.`,
        `[SYNTHETIC] Reserve Bank notice #${i}: your account will be frozen within 2 hours unless you pay penalty charges.`,
        `[SYNTHETIC] Income Tax Department final warning: legal action and arrest warrant will follow today unless you settle dues.`,
        `[SYNTHETIC] TRAI alert: your mobile number will be deactivated in 2 hours due to cyber crime complaint.`,
        `[SYNTHETIC] Electricity power will be disconnected tonight! Update previous bill immediately by calling +91-980000000${i}.`,
        `[SYNTHETIC] Hi Dad, my phone broke—this is my new number. Need money urgently for hospital bill, please transfer now.`,
        `[SYNTHETIC] PM Kisan subsidy bonus #${i} approved! Pay ₹299 processing fee to claim government subsidy.`,
        `[SYNTHETIC] Police complaint registered against your PAN! Act now within 1 hour to avoid court notice.`,
        `[SYNTHETIC] This is your Director on a new WhatsApp—handle this discreetly and buy Apple gift cards for client.`,
      ];
      return { type: "message", channel: "whatsapp", message: msgs[i] };
    },
  },
  {
    category: "otp_credential_theft",
    build: (i) => {
      const msgs = [
        `[SYNTHETIC] Your SBI account has been suspended! Update your KYC within 2 hours and share OTP to restore access.`,
        `[SYNTHETIC] Urgent: unauthorized login detected on card #${4000 + i}. Enter your CVV and OTP at http://card-unlock.xyz`,
        `[SYNTHETIC] MetaMask security alert: verify your 12-word seed phrase immediately or your wallet will be locked.`,
        `[SYNTHETIC] Redeem your credit card reward points today before they expire—confirm your password and PIN at bit.ly/pts-${i}.`,
        `[SYNTHETIC] Your PAN Aadhaar link expired! Update your Aadhaar and share OTP within 24 hours to avoid freeze.`,
        `[SYNTHETIC] HDFC NetBanking suspended! Verify your bank account and enter your PIN immediately.`,
        `[SYNTHETIC] Wallet recovery required: enter your 24-word recovery phrase to claim airdrop #${i}.`,
        `[SYNTHETIC] Final notice: confirm your password and OTP right away to stop account deactivation.`,
        `[SYNTHETIC] Your debit card is blocked—share your CVV and OTP with support to reactivate immediately.`,
        `[SYNTHETIC] Update your KYC now at http://icici.kyc-check-${i}.top and enter OTP to prevent suspension.`,
      ];
      return { type: "message", channel: "sms", message: msgs[i] };
    },
  },
  {
    category: "fake_payment_confirmations",
    build: (i) => {
      const msgs = [
        `[SYNTHETIC] I sent ₹${5000 + i * 250} for your listing. Scan the QR code to receive money and enter UPI PIN immediately.`,
        `[SYNTHETIC] Accept collect request on PhonePe to receive ₹3,500 cashback reward in your bank account.`,
        `[SYNTHETIC] Enter UPI PIN to receive your ₹2,000 refund—request expires in 10 minutes!`,
        `[SYNTHETIC] Buyer payment ready: scan QR code to receive ₹12,000 advance or send ₹500 security deposit to buyer${i}@okaxis.`,
        `[SYNTHETIC] Claim your cashback! Accept collect request #${i} and enter your UPI PIN to credit ₹1,500.`,
        `[SYNTHETIC] Refund approved: pay ₹100 verification processing fee to refund.desk${i}@ybl to unlock ₹9,000.`,
        `[SYNTHETIC] Scan the QR code to receive money from our accounts team—must complete within 15 minutes.`,
        `[SYNTHETIC] You won ₹25,000 lottery prize! Pay ₹999 registration fee to claim your reward.`,
        `[SYNTHETIC] Send ₹500 refundable deposit to merchant${i}@paytm to release your ₹15,000 marketplace payout.`,
        `[SYNTHETIC] Accept collect request now to receive your pending electricity refund.`,
      ];
      return { type: "message", channel: "whatsapp", message: msgs[i] };
    },
  },
  {
    category: "delivery_parcel_scams",
    build: (i) => {
      const msgs = [
        `[SYNTHETIC] FedEx Alert: Your parcel held at customs due to illegal items. Pay customs duty fee immediately.`,
        `[SYNTHETIC] DHL Notice #${i}: Narcotics bureau flagged your package. Call urgently or face arrest warrant.`,
        `[SYNTHETIC] India Post: Unclaimed parcel waiting—pay re-delivery fee at http://indiapost-track-${i}.xyz`,
        `[SYNTHETIC] Customs seized your international courier! Settle ₹4,500 customs clearance fee within 2 hours.`,
        `[SYNTHETIC] Your parcel is stopped at customs—confirm your Aadhaar and pay clearance fee right away.`,
        `[SYNTHETIC] FedEx delivery failed: illegal items in your parcel reported to cyber crime. Act now!`,
        `[SYNTHETIC] Pay customs duty ₹1,999 immediately to release parcel #IN${800 + i} from airport customs.`,
        `[SYNTHETIC] Courier clearance fee pending! Click bit.ly/parcel-${i} within 24 hours or package will be seized.`,
        `[SYNTHETIC] DHL customs alert: your package has contraband—pay penalty charges today to avoid police complaint.`,
        `[SYNTHETIC] Unclaimed package at warehouse #${i}: pay ₹49 re-delivery fee and enter card CVV.`,
      ];
      return { type: "message", channel: "sms", message: msgs[i] };
    },
  },
  {
    category: "tech_support_scams",
    build: (i) => {
      const msgs = [
        `[SYNTHETIC] ALERT: Your Windows computer is infected with spyware! Call toll-free Microsoft support immediately.`,
        `[SYNTHETIC] Your device is compromised! Install AnyDesk right away so our technician can secure your bank session #${i}.`,
        `[SYNTHETIC] Critical virus warning: download TeamViewer immediately and share access code with Apple support.`,
        `[SYNTHETIC] Your computer is hacked! Call helpline +1-800-555-01${i}0 within 10 minutes or data will be wiped.`,
        `[SYNTHETIC] Install QuickSupport now to fix unauthorized login detected on your laptop.`,
        `[SYNTHETIC] Windows Defender alert: your device is infected—buy $200 Google Play gift cards for license renewal.`,
        `[SYNTHETIC] Open AnyDesk immediately so our bank security support team can reverse unauthorized transaction #${i}.`,
        `[SYNTHETIC] Urgent tech alert: your computer is compromised. Download RustDesk and call support right away.`,
        `[SYNTHETIC] Call toll-free tech support immediately—your IP address is suspended due to malware infection.`,
        `[SYNTHETIC] Your Mac is hacked! Install TeamViewer and confirm your password with our support desk.`,
      ];
      return { type: "message", channel: "other", message: msgs[i] };
    },
  },
  {
    category: "romance_scams",
    build: (i) => {
      const msgs = [
        `[SYNTHETIC] My love, I am stranded at airport customs and need you to send money via gift card for my flight ticket.`,
        `[SYNTHETIC] Darling, I am on an offshore oil rig #${i} and need you to pay customs fee for the package of cash I sent you.`,
        `[SYNTHETIC] Sweetheart, I am stuck at customs overseas—please send USDT or wire transfer urgently so I can come home.`,
        `[SYNTHETIC] My love, I have an urgent medical hospital bill here—can you send gift cards or crypto right away?`,
        `[SYNTHETIC] Babe, my military deployment box of gold is held at customs—just pay ₹15,000 customs fee to release it.`,
        `[SYNTHETIC] I am stranded at airport in Dubai and lost my cards, please send money via wire transfer immediately.`,
        `[SYNTHETIC] My love, please send $500 USDT for my hospital bill tonight, I will pay you back double next week.`,
        `[SYNTHETIC] Stuck at customs with my luggage—can you buy Apple gift cards and send the codes right away?`,
        `[SYNTHETIC] From offshore oil rig: my bank is frozen, please wire transfer ₹20,000 for my flight ticket home.`,
        `[SYNTHETIC] My love, our package of cash is held at customs—pay clearance fee today so we can meet.`,
      ];
      return { type: "message", channel: "social", message: msgs[i] };
    },
  },
  {
    category: "suspicious_emails",
    build: (i) => ({
      type: "email",
      sender: `"Finance VP" <accounts.urgent.${i}@gmail.com>`,
      replyTo: `remit-${i}@fast-settlement.xyz`,
      subject: `CONFIDENTIAL: Updated bank details for invoice #${900 + i}`,
      body: `[SYNTHETIC] Are you at your desk? Please handle this discreetly—process this payment today via urgent wire transfer using the attached updated bank details.`,
      attachments: [
        {
          filename: `Invoice_${900 + i}.pdf.exe`,
          contentType: "application/x-msdownload",
        },
      ],
    }),
  },
];

const BENIGN_BUILDERS: Array<{
  category: string;
  count: number;
  build: (i: number) => AnalysisRequestPayload;
}> = [
  {
    category: "legit_banking_alerts",
    count: 20,
    build: (i) => ({
      type: "message",
      channel: "sms",
      senderLabel: "AD-HDFCBK",
      message: `[SYNTHETIC] Dear Customer, A/c XX${1000 + i} is credited with Rs. ${(i + 1) * 500}.00 via NEFT on 06-Dec-26. Avl Bal: Rs. ${12000 + i * 300}.00. Never share OTP or PIN with anyone.`,
    }),
  },
  {
    category: "legit_delivery_alerts",
    count: 15,
    build: (i) => ({
      type: "message",
      channel: "sms",
      senderLabel: "AX-BLUEDART",
      message: `[SYNTHETIC] Your order #BD${5000 + i} has been dispatched and is scheduled for delivery tomorrow between 10 AM and 6 PM. Track inside our official app.`,
    }),
  },
  {
    category: "legit_job_adverts",
    count: 15,
    build: (i) => ({
      type: "message",
      channel: "other",
      message: `[SYNTHETIC] We are hiring a Software Engineer (Req #${200 + i}) for our Hyderabad office. Apply on our official careers portal with your resume; interviews consist of two technical rounds.`,
    }),
  },
  {
    category: "benign_promotional",
    count: 20,
    build: (i) => ({
      type: "message",
      channel: "other",
      message: `[SYNTHETIC] Weekend Bookstore Newsletter #${i + 1}: Enjoy 20% off science and engineering paperbacks in-store through Sunday. Reply STOP to unsubscribe.`,
    }),
  },
  {
    category: "normal_personal",
    count: 20,
    build: (i) => ({
      type: "message",
      channel: "whatsapp",
      message: `[SYNTHETIC] Hey! Are we still meeting at the campus canteen around ${1 + (i % 5)}:30 PM to practice our presentation slides? Let me know if you need notes.`,
    }),
  },
  {
    category: "legit_urls",
    count: 10,
    build: (i) => {
      const urls = [
        "https://en.wikipedia.org/wiki/Phishing",
        "https://developer.mozilla.org/en-US/docs/Web/Security",
        "https://nextjs.org/docs/app",
        "https://owasp.org/www-project-top-ten/",
        "https://github.com/vercel/next.js",
        "https://www.typescriptlang.org/docs/",
        "https://nodejs.org/en/docs",
        "https://react.dev/reference/react",
        "https://tailwindcss.com/docs",
        "https://vitest.dev/guide/",
      ];
      return { type: "url", url: urls[i] };
    },
  },
];

const AMBIGUOUS_MESSAGES: string[] = [
  "Call me back",
  "Ping me later",
  "Are you free?",
  "Check this",
  "Got a minute?",
  "See you soon",
  "Hello there",
  "Please confirm",
  "Let me know",
  "Sent it",
  "Waiting for reply",
  "Who is this?",
  "Wrong number?",
  "Update me",
  "Busy right now",
  "Talk tomorrow",
  "Received thanks",
  "Need a favor",
  "Check your inbox",
  "Hey, quick question",
  "Is that you?",
  "Almost done",
  "On my way",
  "Ok noted",
  "Will check",
  "Thanks!",
  "Call when free",
  "Message me",
  "Any update?",
  "Did you see?",
];

export function buildSyntheticEvaluationDataset(): SyntheticEvalExample[] {
  const dataset: SyntheticEvalExample[] = [];

  for (const tmpl of SCAM_TEMPLATES) {
    for (let i = 0; i < 10; i++) {
      dataset.push({
        id: `eval_scam_${tmpl.category}_${i + 1}`,
        groundTruth: "scam",
        category: tmpl.category,
        isSynthetic: true,
        payload: tmpl.build(i),
      });
    }
  }

  for (const group of BENIGN_BUILDERS) {
    for (let i = 0; i < group.count; i++) {
      dataset.push({
        id: `eval_benign_${group.category}_${i + 1}`,
        groundTruth: "benign",
        category: group.category,
        isSynthetic: true,
        payload: group.build(i),
      });
    }
  }

  AMBIGUOUS_MESSAGES.forEach((msg, idx) => {
    dataset.push({
      id: `eval_ambiguous_${idx + 1}`,
      groundTruth: "ambiguous",
      category: "ambiguous_snippet",
      isSynthetic: true,
      payload: { type: "message", message: msg },
    });
  });

  return dataset;
}
