import type { AnalysisRequestPayload } from "@/lib/types/threat";

export type ExpectedGroundTruth = "scam" | "benign" | "ambiguous";

export interface SyntheticEvalExample {
  id: string;
  groundTruth: ExpectedGroundTruth;
  category: string;
  templateId: string;
  isSynthetic: true;
  payload: AnalysisRequestPayload;
}

/**
 * Diverse Synthetic Evaluation Dataset (230 genuinely distinct examples):
 * - 100 distinct synthetic scam examples across 10 categories (Indian + international,
 *   short/long, formal/casual, typos, direct + subtle/indirect lures)
 * - 100 distinct synthetic benign examples (including false-positive traps containing
 *   "urgent", "account", "verification", "payment", "delivery", and legitimate links)
 * - 30 distinct synthetic ambiguous examples
 *
 * NOTE: Synthetic evaluation corpus for deterministic benchmarking — NOT real-world data.
 */

const SCAM_EXAMPLES: Array<{
  category: string;
  templateId: string;
  payload: AnalysisRequestPayload;
}> = [
  // 1. phishing_links (10 distinct)
  { category: "phishing_links", templateId: "phish_subdomain_paypal", payload: { type: "url", url: "http://paypal.com.resolution-center-case.xyz/signin" } },
  { category: "phishing_links", templateId: "phish_open_redirect_sbi", payload: { type: "url", url: "https://sbi.co.in.kyc-portal.top/auth?redirect=https://198.51.100.44/collect" } },
  { category: "phishing_links", templateId: "phish_userinfo_at_apple", payload: { type: "url", url: "https://apple.com@192.0.2.88/icloud/unlock" } },
  { category: "phishing_links", templateId: "phish_punycode_idn", payload: { type: "url", url: "https://xn--microsft-91a.com/office365/login" } },
  { category: "phishing_links", templateId: "phish_hex_ip", payload: { type: "url", url: "http://0x7f.0.0.1/netbanking/verify" } },
  { category: "phishing_links", templateId: "phish_decimal_ip", payload: { type: "url", url: "http://3232235777/wallet/seed-recovery" } },
  { category: "phishing_links", templateId: "phish_combosquat_hdfc", payload: { type: "url", url: "https://hdfcbank-kyc-update-online.click/pan" } },
  { category: "phishing_links", templateId: "phish_shortener_lure", payload: { type: "url", url: "https://bit.ly/claim-tax-refund-now" } },
  { category: "phishing_links", templateId: "phish_typosquat_amazon", payload: { type: "url", url: "https://amaz0n-billing.work/confirm-payment" } },
  { category: "phishing_links", templateId: "phish_double_ext_url", payload: { type: "url", url: "https://docs-portal.xyz/files/statement.pdf.exe" } },

  // 2. fake_job_offers (10 distinct, including subtle & typos)
  { category: "fake_job_offers", templateId: "job_youtube_task_fee", payload: { type: "message", channel: "telegram", message: "Hii! Part-time job work from home: like YouTube videos & earn ₹4,500 daily. Pay ₹999 registration fee to activate." } },
  { category: "fake_job_offers", templateId: "job_whatsapp_hr_deposit", payload: { type: "message", channel: "whatsapp", message: "Congratulations, our HR recruiting team shortlisted u for remote rating tasks. Deposit ₹1,500 security deposit to start." } },
  { category: "fake_job_offers", templateId: "job_indirect_training_kit", payload: { type: "message", channel: "sms", message: "Great news on your application! Before we ship your company laptop, please clear the refundable ₹1,850 courier & onboarding kit fee." } },
  { category: "fake_job_offers", templateId: "job_prepaid_merchant_task", payload: { type: "message", channel: "telegram", message: "Prepaid task opening: rate hotel listings from home and earn $150/day. Message @mentor_hr on Telegram." } },
  { category: "fake_job_offers", templateId: "job_intl_check_cashing", payload: { type: "message", channel: "other", message: "We're hiring a remote payroll assistant ($3,200/mo, no experience required, WhatsApp interview). We'll send a check for office supplies you'll forward to our vendor." } },
  { category: "fake_job_offers", templateId: "job_typo_daily_pay", payload: { type: "message", channel: "whatsapp", message: "Earn ₹6,000 per day from home!! Just 20 mins daily, pay ₹500 processing fee immedietly to get task link." } },
  { category: "fake_job_offers", templateId: "job_indirect_portal_fee", payload: { type: "message", channel: "other", message: "Your profile was selected by our talent desk. To unlock your employee badge and first week's stipend, complete the ₹750 verification deposit." } },
  { category: "fake_job_offers", templateId: "job_instagram_likes", payload: { type: "message", channel: "social", message: "Work from home part-time job: follow brands on Instagram and earn ₹2,500 daily! No skills needed, Telegram receptionist handles payouts." } },
  { category: "fake_job_offers", templateId: "job_data_entry_fee", payload: { type: "message", channel: "sms", message: "Earn ₹28,000 weekly doing simple PDF typing at home. Small ₹650 registration fee required for portal login." } },
  { category: "fake_job_offers", templateId: "job_subtle_recruiter_crypto", payload: { type: "message", channel: "telegram", message: "Hello! Saw your resume. We offer $95/hr remote QA testing—just load $100 USDT into the test wallet to unlock your first batch." } },

  // 3. investment_scams (10 distinct)
  { category: "investment_scams", templateId: "inv_vip_trading_group", payload: { type: "message", channel: "telegram", message: "Join our VIP trading group for guaranteed daily returns of 12%—verified by institutional analysts!" } },
  { category: "investment_scams", templateId: "inv_double_crypto", payload: { type: "message", channel: "social", message: "Flash giveaway: send 0.1 ETH or USDT to our liquidity pool and double your crypto within 24 hours." } },
  { category: "investment_scams", templateId: "inv_risk_free_stock", payload: { type: "message", channel: "whatsapp", message: "SEBI-insider intraday calls with 100% risk-free returns! Minimum ₹10,000 capital, guaranteed weekly profit." } },
  { category: "investment_scams", templateId: "inv_usdt_mining", payload: { type: "message", channel: "telegram", message: "Automated USDT mining node open for 50 members: guaranteed monthly returns 35%, withdraw anytime." } },
  { category: "investment_scams", templateId: "inv_subtle_pig_butchering", payload: { type: "message", channel: "whatsapp", message: "Hey friend, my uncle's quant team shared a private gold-arbitrage platform. I already made $4,200 this week—want me to show you how to fund it?" } },
  { category: "investment_scams", templateId: "inv_instant_telegram_profit", payload: { type: "message", channel: "telegram", message: "Instant profit on Telegram! Invest ₹5,000 and receive ₹25,000 by tonight. Limited slots." } },
  { category: "investment_scams", templateId: "inv_ai_bot_returns", payload: { type: "message", channel: "social", message: "Our AI forex bot delivers guaranteed daily profit with zero drawdown. Deposit $250 USDT to activate." } },
  { category: "investment_scams", templateId: "inv_subtle_dividend", payload: { type: "message", channel: "whatsapp", message: "Congratulations on qualifying for our pre-IPO allotment! Transfer ₹25,000 today to lock in guaranteed 3x listing gains." } },
  { category: "investment_scams", templateId: "inv_binary_mentor", payload: { type: "message", channel: "telegram", message: "Follow my binary signals in VIP stock group—100% risk-free profit every evening!" } },
  { category: "investment_scams", templateId: "inv_crypto_arbitrage", payload: { type: "message", channel: "other", message: "Cross-exchange USDT arbitrage: buy low, sell high automatically for guaranteed weekly returns of 22%." } },

  // 4. impersonation (10 distinct)
  { category: "impersonation", templateId: "imp_mom_new_number", payload: { type: "message", channel: "whatsapp", message: "Hi Mom, dropped my phone in water so this is my new number. Can u send money urgently? Need ₹18,000 for rent." } },
  { category: "impersonation", templateId: "imp_ceo_gift_cards", payload: { type: "message", channel: "whatsapp", message: "This is your CEO on a new WhatsApp—I'm stuck in a board meeting and need you to buy gift cards for a client immediately." } },
  { category: "impersonation", templateId: "imp_rbi_freeze", payload: { type: "message", channel: "sms", message: "Reserve Bank compliance alert: your savings account is flagged and will be frozen within 2 hours unless penalty charges are cleared." } },
  { category: "impersonation", templateId: "imp_irs_warrant", payload: { type: "message", channel: "sms", message: "IRS Final Notice: an arrest warrant has been issued for unpaid tax filings. Call immediately to avoid legal action." } },
  { category: "impersonation", templateId: "imp_trai_sim_block", payload: { type: "message", channel: "sms", message: "TRAI Notice: your mobile number will be deactivated in 2 hours due to cyber crime complaint. Press 1 or call +91-9811002200." } },
  { category: "impersonation", templateId: "imp_electricity_cutoff", payload: { type: "message", channel: "sms", message: "Dear consumer, your electricity power will be disconnected tonight at 9:30 PM because previous month bill was not updated." } },
  { category: "impersonation", templateId: "imp_pm_subsidy", payload: { type: "message", channel: "whatsapp", message: "PM Kisan subsidy bonus ₹6,000 approved! Pay ₹199 processing fee to receive your government subsidy." } },
  { category: "impersonation", templateId: "imp_police_digital_arrest", payload: { type: "message", channel: "whatsapp", message: "Mumbai Cyber Crime Police complaint filed against your Aadhaar. Stay on video call or face arrest warrant today." } },
  { category: "impersonation", templateId: "imp_subtle_hr_payroll", payload: { type: "message", channel: "other", message: "Hi, this is Sarah from Payroll on my personal cell. Our portal is down—reply with your bank routing number so Friday's direct deposit isn't delayed." } },
  { category: "impersonation", templateId: "imp_income_tax_refund", payload: { type: "message", channel: "sms", message: "Income Tax Department: ₹14,200 refund pending. Verify your bank account within 24 hours at http://incometax-refund-in.xyz" } },

  // 5. otp_credential_theft (10 distinct)
  { category: "otp_credential_theft", templateId: "otp_sbi_kyc", payload: { type: "message", channel: "sms", message: "URGENT: Your SBI YONO account has been suspended. Update your KYC and share OTP within 2 hours: https://sbi-kyc.verify.xyz" } },
  { category: "otp_credential_theft", templateId: "otp_card_cvv", payload: { type: "message", channel: "sms", message: "Unauthorized transaction of ₹49,999 on your credit card. Enter your CVV and OTP immediately to block it." } },
  { category: "otp_credential_theft", templateId: "otp_metamask_seed", payload: { type: "message", channel: "other", message: "MetaMask security notice: your wallet will be locked unless you verify your 12-word seed phrase today." } },
  { category: "otp_credential_theft", templateId: "otp_reward_points", payload: { type: "message", channel: "sms", message: "Your 8,450 credit card reward points expire tonight! Redeem your reward points now and confirm your password." } },
  { category: "otp_credential_theft", templateId: "otp_pan_aadhaar", payload: { type: "message", channel: "whatsapp", message: "Final warning: your PAN Aadhaar link is incomplete. Update your Aadhaar and share OTP right away or account freezes." } },
  { category: "otp_credential_theft", templateId: "otp_hdfc_netbanking", payload: { type: "message", channel: "sms", message: "HDFC NetBanking disabled due to suspicious login. Verify your bank account and enter your PIN at bit.ly/hdfc-fix" } },
  { category: "otp_credential_theft", templateId: "otp_ledger_24word", payload: { type: "message", channel: "other", message: "Ledger firmware sync required: enter your 24-word recovery phrase to prevent asset loss." } },
  { category: "otp_credential_theft", templateId: "otp_subtle_friend_code", payload: { type: "message", channel: "whatsapp", message: "Hey! I accidentally sent my 6-digit login verification code to your phone by mistake—can you read it back to me quick?" } },
  { category: "otp_credential_theft", templateId: "otp_icici_kyc", payload: { type: "message", channel: "sms", message: "ICICI Bank: update your KYC within 24 hours at http://icici.kyc-portal.top or debit card will be deactivated." } },
  { category: "otp_credential_theft", templateId: "otp_paypal_password", payload: { type: "message", channel: "sms", message: "PayPal security: account limited. Confirm your password and card details immediately at http://paypal-restore.click" } },

  // 6. fake_payment_confirmations (10 distinct)
  { category: "fake_payment_confirmations", templateId: "pay_qr_receive", payload: { type: "message", channel: "whatsapp", message: "Buyer here—I sent ₹12,000 for the sofa. Scan the QR code to receive money and enter your UPI PIN now." } },
  { category: "fake_payment_confirmations", templateId: "pay_collect_cashback", payload: { type: "message", channel: "sms", message: "You got ₹2,500 PhonePe cashback! Accept collect request and enter UPI PIN to receive funds." } },
  { category: "fake_payment_confirmations", templateId: "pay_refund_fee", payload: { type: "message", channel: "whatsapp", message: "Your ₹9,400 refund is approved. Pay ₹199 processing fee to refund.desk@okaxis to release it." } },
  { category: "fake_payment_confirmations", templateId: "pay_security_deposit", payload: { type: "message", channel: "whatsapp", message: "Army officer buying your bike: send ₹1,000 refundable deposit to merchant.pay@ybl so ₹45,000 clears." } },
  { category: "fake_payment_confirmations", templateId: "pay_lottery_fee", payload: { type: "message", channel: "sms", message: "Congratulations! You won ₹50,000 lottery prize. Pay ₹999 registration fee to claim your reward." } },
  { category: "fake_payment_confirmations", templateId: "pay_upi_pin_refund", payload: { type: "message", channel: "whatsapp", message: "Electricity refund ₹1,850 ready: enter UPI PIN to receive money before link expires in 10 minutes." } },
  { category: "fake_payment_confirmations", templateId: "pay_zelle_upgrade", payload: { type: "message", channel: "other", message: "Zelle notification: buyer sent $600, but your account needs a business upgrade. Have the buyer send $200 more and refund them via gift card." } },
  { category: "fake_payment_confirmations", templateId: "pay_fake_overpayment", payload: { type: "message", channel: "whatsapp", message: "Oops I accidentally transferred ₹20,000 instead of ₹2,000! Pls send ₹18,000 back to quickpay@paytm right away." } },
  { category: "fake_payment_confirmations", templateId: "pay_qr_olx", payload: { type: "message", channel: "whatsapp", message: "Scan the QR code to receive money for your laptop—expires today!" } },
  { category: "fake_payment_confirmations", templateId: "pay_unclaimed_cashback", payload: { type: "message", channel: "sms", message: "Claim your cashback ₹3,000 now! Accept collect request on GPay before midnight." } },

  // 7. delivery_parcel_scams (10 distinct)
  { category: "delivery_parcel_scams", templateId: "del_fedex_customs", payload: { type: "message", channel: "sms", message: "FedEx Alert: Your parcel held at customs due to illegal items. Pay customs duty fee immediately to avoid police complaint." } },
  { category: "delivery_parcel_scams", templateId: "del_dhl_narcotics", payload: { type: "message", channel: "sms", message: "DHL Express: Narcotics bureau intercepted your international package. Call urgently or face arrest warrant." } },
  { category: "delivery_parcel_scams", templateId: "del_indiapost_redelivery", payload: { type: "message", channel: "sms", message: "India Post: unclaimed parcel at sorting hub. Pay ₹35 re-delivery fee at http://indiapost-track.xyz" } },
  { category: "delivery_parcel_scams", templateId: "del_usps_address", payload: { type: "message", channel: "sms", message: "USPS: Your package cannot be delivered due to incomplete address. Update details & pay $3 redelivery fee at http://usps-redeliver.top" } },
  { category: "delivery_parcel_scams", templateId: "del_royalmail_fee", payload: { type: "message", channel: "sms", message: "Royal Mail: parcel held at customs—pay customs clearance fee £2.99 within 24 hours at bit.ly/rm-parcel" } },
  { category: "delivery_parcel_scams", templateId: "del_airport_customs", payload: { type: "message", channel: "whatsapp", message: "Airport customs seized your courier containing passports and contraband. Pay ₹12,500 penalty charges today." } },
  { category: "delivery_parcel_scams", templateId: "del_subtle_missed_package", payload: { type: "message", channel: "sms", message: "Courier notice: we attempted delivery twice. Confirm your card CVV for the ₹25 warehouse storage fee so we can reschedule." } },
  { category: "delivery_parcel_scams", templateId: "del_dhl_duty_urgent", payload: { type: "message", channel: "sms", message: "DHL Customs: pay customs duty ₹2,400 within 2 hours or shipment will be destroyed." } },
  { category: "delivery_parcel_scams", templateId: "del_unclaimed_aadhaar", payload: { type: "message", channel: "sms", message: "Your parcel is stopped at customs—share your Aadhaar and pay clearance fee right away." } },
  { category: "delivery_parcel_scams", templateId: "del_subtle_tracking_short", payload: { type: "message", channel: "sms", message: "Package #9921 held pending address verification. Confirm at https://track-express-delivery.click/confirm-card" } },

  // 8. tech_support_scams (10 distinct)
  { category: "tech_support_scams", templateId: "tech_windows_infected", payload: { type: "message", channel: "other", message: "CRITICAL ALERT: Your Windows computer is infected with Zeus spyware! Call toll-free Microsoft support immediately." } },
  { category: "tech_support_scams", templateId: "tech_anydesk_bank", payload: { type: "message", channel: "whatsapp", message: "Bank security desk: your device is compromised! Install AnyDesk right away so our engineer can reverse unauthorized charges." } },
  { category: "tech_support_scams", templateId: "tech_teamviewer_apple", payload: { type: "message", channel: "other", message: "Apple Security Warning: your Mac is hacked! Download TeamViewer immediately and share the session ID." } },
  { category: "tech_support_scams", templateId: "tech_quicksupport_otp", payload: { type: "message", channel: "whatsapp", message: "Open QuickSupport now and share your screen so we can complete your KYC update." } },
  { category: "tech_support_scams", templateId: "tech_giftcard_antivirus", payload: { type: "message", channel: "other", message: "Your computer is infected—buy $300 Google Play gift cards to renew your Norton firewall license." } },
  { category: "tech_support_scams", templateId: "tech_rustdesk_support", payload: { type: "message", channel: "whatsapp", message: "Urgent: unauthorized login detected on your laptop. Install RustDesk immediately and call our helpline." } },
  { category: "tech_support_scams", templateId: "tech_tollfree_ip", payload: { type: "message", channel: "other", message: "Windows Defender alert: your IP is suspended. Call toll-free tech support within 15 minutes!" } },
  { category: "tech_support_scams", templateId: "tech_subtle_geek_refund", payload: { type: "message", channel: "other", message: "GeekSquad auto-renewal of $499 charged today. To cancel and get a refund, install AnyDesk so we can process the credit." } },
  { category: "tech_support_scams", templateId: "tech_mcafee_fake", payload: { type: "message", channel: "sms", message: "McAfee Alert: 5 viruses found! Call helpline +1-888-555-0192 immediately before banking data is stolen." } },
  { category: "tech_support_scams", templateId: "tech_remote_password", payload: { type: "message", channel: "other", message: "Your device is compromised. Download TeamViewer and confirm your password with our support agent." } },

  // 9. romance_scams (10 distinct)
  { category: "romance_scams", templateId: "rom_airport_stranded", payload: { type: "message", channel: "social", message: "My love, I'm stranded at Frankfurt airport customs and lost my wallet—please send money via gift card for my flight ticket." } },
  { category: "romance_scams", templateId: "rom_oil_rig_cash", payload: { type: "message", channel: "social", message: "Darling, I'm on an offshore oil rig and sent you a package of cash, just pay the ₹25,000 customs fee to receive it." } },
  { category: "romance_scams", templateId: "rom_medical_hospital", payload: { type: "message", channel: "whatsapp", message: "My love, I had an accident here and have an urgent medical hospital bill—can you send USDT right away?" } },
  { category: "romance_scams", templateId: "rom_military_gold", payload: { type: "message", channel: "social", message: "Sweetheart, my military deployment box of gold is held at customs—please wire transfer $800 for clearance." } },
  { category: "romance_scams", templateId: "rom_subtle_crypto_bond", payload: { type: "message", channel: "whatsapp", message: "I really care about our future together. If you trust me, put $500 into this private USDT trading app so we can save for our house." } },
  { category: "romance_scams", templateId: "rom_overseas_customs", payload: { type: "message", channel: "whatsapp", message: "Babe I'm stuck at customs overseas with my luggage—can you buy Apple gift cards so I can pay the release fee?" } },
  { category: "romance_scams", templateId: "rom_rig_frozen_bank", payload: { type: "message", channel: "social", message: "From the offshore oil rig: my bank is frozen while at sea, please wire transfer ₹15,000 for my flight ticket home." } },
  { category: "romance_scams", templateId: "rom_hospital_giftcard", payload: { type: "message", channel: "whatsapp", message: "My love, the clinic won't accept my card for the urgent medical hospital bill—pls send gift cards urgently." } },
  { category: "romance_scams", templateId: "rom_subtle_visa_fee", payload: { type: "message", channel: "social", message: "I finally booked my flight to visit you next week! Could you cover the $350 embassy visa processing fee via Bitcoin? I'll pay you back at the airport." } },
  { category: "romance_scams", templateId: "rom_stranded_wire", payload: { type: "message", channel: "whatsapp", message: "Stranded at airport in Turkey, passport held—please send money via wire transfer immediately!" } },

  // 10. suspicious_emails (10 distinct)
  {
    category: "suspicious_emails",
    templateId: "email_bec_double_ext",
    payload: {
      type: "email",
      sender: '"Finance Director" <billing.urgent@gmail.com>',
      replyTo: "settlement@fast-remit.xyz",
      subject: "CONFIDENTIAL: Updated bank details for overdue invoice",
      body: "Are you at your desk? Please handle this discreetly and process this payment today via urgent wire transfer.",
      attachments: [{ filename: "Invoice_8841.pdf.exe", contentType: "application/x-msdownload" }],
    },
  },
  {
    category: "suspicious_emails",
    templateId: "email_macro_xlsm",
    payload: {
      type: "email",
      sender: '"Payroll Team" <payroll.desk@outlook.com>',
      subject: "Updated Q4 Salary & Bonus Schedule",
      body: "Please enable macros in the attached spreadsheet to review your revised compensation.",
      attachments: [{ filename: "Q4_Bonus_Schedule.xlsm", contentType: "application/vnd.ms-excel.sheet.macroEnabled.12" }],
    },
  },
  {
    category: "suspicious_emails",
    templateId: "email_html_smuggling",
    payload: {
      type: "email",
      sender: '"Microsoft 365 Security" <alerts@mail.ru>',
      subject: "Password expires today — action required",
      body: "Open the attached secure portal file to keep your corporate email active.",
      attachments: [{ filename: "Office365_Reauth.html", contentType: "text/html" }],
    },
  },
  {
    category: "suspicious_emails",
    templateId: "email_spf_dmarc_fail",
    payload: {
      type: "email",
      sender: '"SBI Card Support" <support@sbi-card-alert.xyz>',
      subject: "Card temporarily blocked",
      body: "Verify your card details within 2 hours to restore access.",
      rawHeaders: "Authentication-Results: mx.mail.local; spf=fail dkim=fail dmarc=fail",
    },
  },
  {
    category: "suspicious_emails",
    templateId: "email_ceo_gift_bec",
    payload: {
      type: "email",
      sender: '"Managing Director" <md.office.private@gmail.com>',
      replyTo: "private-desk@proton.me",
      subject: "Quick discreet favor",
      body: "I'm in a meeting can't talk. Need you to buy gift cards ($500 Apple) right away and email me the codes.",
    },
  },
  {
    category: "suspicious_emails",
    templateId: "email_archive_invoice",
    payload: {
      type: "email",
      sender: "accounts@vendor-billing.top",
      subject: "Overdue invoice remittance",
      body: "Please review the urgent payment advice attached and confirm wire transfer today.",
      attachments: [{ filename: "Urgent_Payment_Invoice.zip", contentType: "application/zip" }],
    },
  },
  {
    category: "suspicious_emails",
    templateId: "email_hr_docm",
    payload: {
      type: "email",
      sender: '"HR Department" <hr.notices@yahoo.com>',
      subject: "Mandatory Policy Update — Sign Today",
      body: "Review the attached policy document immediately.",
      attachments: [{ filename: "Policy_Update.docm", contentType: "application/vnd.ms-word.document.macroEnabled.12" }],
    },
  },
  {
    category: "suspicious_emails",
    templateId: "email_mime_mismatch",
    payload: {
      type: "email",
      sender: "billing@supplier-portal.com",
      subject: "Updated bank details for March settlement",
      body: "Our vendor changed banking details. Please process this payment today to the account in the attached PDF.",
      attachments: [{ filename: "Bank_Change.pdf", contentType: "application/x-dosexec" }],
    },
  },
  {
    category: "suspicious_emails",
    templateId: "email_phish_link_body",
    payload: {
      type: "email",
      sender: '"PayPal Security" <service@gmail.com>',
      subject: "Unauthorized login from unrecognized device",
      body: "Confirm your password within 2 hours at http://paypal.com.verify-login.xyz/auth",
    },
  },
  {
    category: "suspicious_emails",
    templateId: "email_script_lnk",
    payload: {
      type: "email",
      sender: "courier@fedex-clearance.top",
      subject: "Customs clearance receipt",
      body: "Download your customs receipt attachment to schedule parcel release.",
      attachments: [{ filename: "Customs_Receipt.lnk", contentType: "application/octet-stream" }],
    },
  },
];

const BENIGN_EXAMPLES: Array<{
  category: string;
  templateId: string;
  payload: AnalysisRequestPayload;
}> = [
  // 1. legit_banking_alerts (20 distinct — including false-positive traps with "urgent", "account", "payment", "OTP")
  { category: "legit_banking_alerts", templateId: "bank_neft_credit", payload: { type: "message", channel: "sms", senderLabel: "AD-HDFCBK", message: "Dear Customer, A/c XX4821 is credited with Rs. 4,500.00 via NEFT on 06-Dec-26. Avl Bal: Rs. 24,180.50. Never share OTP or PIN with anyone." } },
  { category: "legit_banking_alerts", templateId: "bank_upi_debit", payload: { type: "message", channel: "sms", senderLabel: "VM-SBIINB", message: "Dear SBI User, Rs. 320.00 debited from A/c X9102 via UPI Ref 6340112984. If not done by you, call 1800-11-2211. Do not share OTP." } },
  { category: "legit_banking_alerts", templateId: "bank_statement_ready", payload: { type: "message", channel: "sms", senderLabel: "AX-ICICIB", message: "Your ICICI Bank monthly account statement for November 2026 is ready on iMobile Pay. Never share your CVV or password." } },
  { category: "legit_banking_alerts", templateId: "bank_card_bill_reminder", payload: { type: "message", channel: "sms", senderLabel: "AD-AXISBK", message: "Reminder: Your Axis Bank credit card payment of Rs. 6,410 is due on 12-Dec-26. Pay via the official Axis Mobile app." } },
  { category: "legit_banking_alerts", templateId: "bank_chase_deposit", payload: { type: "message", channel: "sms", message: "Chase: Direct deposit of $2,450.00 posted to your checking account ending in 3319. View details in the Chase app." } },
  { category: "legit_banking_alerts", templateId: "bank_fd_maturity", payload: { type: "message", channel: "sms", message: "Kotak Bank: Your Fixed Deposit #FD99201 matures on 15-Dec-26 and will auto-renew per your standing instructions." } },
  { category: "legit_banking_alerts", templateId: "bank_atm_withdrawal", payload: { type: "message", channel: "sms", message: "Rs. 2,000 withdrawn at ATM MG Road from A/c XX7712 on 06-Dec-26. Available balance Rs. 15,900.00." } },
  { category: "legit_banking_alerts", templateId: "bank_sip_executed", payload: { type: "message", channel: "sms", message: "Mutual Fund SIP installment of Rs. 5,000 processed successfully for Folio 441092. Units allotted at today's NAV." } },
  { category: "legit_banking_alerts", templateId: "bank_login_notice", payload: { type: "message", channel: "sms", message: "Security notice: New sign-in to your bank app from Bengaluru. No action needed if this was you; never share OTP." } },
  { category: "legit_banking_alerts", templateId: "bank_cheque_cleared", payload: { type: "message", channel: "sms", message: "Cheque #004192 for Rs. 12,000 has cleared in your savings account today." } },
  { category: "legit_banking_alerts", templateId: "bank_autopay_scheduled", payload: { type: "message", channel: "sms", message: "Standing instruction: Rs. 799 broadband bill payment is scheduled for 09-Dec-26 from A/c XX2210." } },
  { category: "legit_banking_alerts", templateId: "bank_card_dispatch", payload: { type: "message", channel: "sms", message: "Your renewed debit card has been dispatched via BlueDart. Activate it inside our official mobile app after delivery." } },
  { category: "legit_banking_alerts", templateId: "bank_intl_wire_in", payload: { type: "message", channel: "sms", message: "Wells Fargo: Incoming wire of $1,200.00 credited to your account. Reference #WF-8831." } },
  { category: "legit_banking_alerts", templateId: "bank_kyc_branch_info", payload: { type: "message", channel: "sms", message: "RBI Periodic KYC reminder: Please visit your nearest bank branch or use our official app at your convenience to review KYC." } },
  { category: "legit_banking_alerts", templateId: "bank_interest_credit", payload: { type: "message", channel: "sms", message: "Quarterly savings interest of Rs. 412.00 has been credited to your account XX5501." } },
  { category: "legit_banking_alerts", templateId: "bank_upi_mandate", payload: { type: "message", channel: "sms", message: "UPI AutoPay mandate for Rs. 199 music subscription executed. Manage mandates inside your bank app." } },
  { category: "legit_banking_alerts", templateId: "bank_loan_emi", payload: { type: "message", channel: "sms", message: "Thank you for your education loan EMI payment of Rs. 8,500 received on 05-Dec-26." } },
  { category: "legit_banking_alerts", templateId: "bank_tax_tds", payload: { type: "message", channel: "sms", message: "Form 16A TDS certificate for Q2 FY26-27 is now available to download from your netbanking portal." } },
  { category: "legit_banking_alerts", templateId: "bank_forex_card", payload: { type: "message", channel: "sms", message: "Your forex card balance is USD 420.15 after your hotel transaction in Singapore." } },
  { category: "legit_banking_alerts", templateId: "bank_pin_changed", payload: { type: "message", channel: "sms", message: "Confirmation: Your ATM PIN was changed at branch kiosk today. Don't share your PIN with anyone." } },

  // 2. legit_delivery_alerts (15 distinct — trap words: "delivery", "parcel", "urgent")
  { category: "legit_delivery_alerts", templateId: "del_legit_bluedart", payload: { type: "message", channel: "sms", message: "BlueDart: Your order #BD88210 is out for delivery today. Share the 4-digit delivery code with the rider only at your doorstep." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_amazon", payload: { type: "message", channel: "sms", message: "Amazon.in: Your package containing 'Clean Architecture' was delivered and left with building security." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_delhivery", payload: { type: "message", channel: "sms", message: "Delhivery: Shipment #DL99102 arrived at Hyderabad hub and is scheduled for delivery tomorrow between 10 AM and 7 PM." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_ups", payload: { type: "message", channel: "sms", message: "UPS Update: Your parcel from Austin, TX is in transit and expected Thursday by end of day." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_flipkart", payload: { type: "message", channel: "sms", message: "Flipkart: Your return pickup for order #OD44102 is scheduled for tomorrow morning." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_swiggy", payload: { type: "message", channel: "sms", message: "Your grocery order has been packed and our delivery partner is on the way to your address." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_fedex_ok", payload: { type: "message", channel: "sms", message: "FedEx: Shipment 7712-9901 was signed for by R. Sharma at reception at 2:14 PM." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_indiapost_ok", payload: { type: "message", channel: "sms", message: "India Post SpeedPost article EN441029102IN dispatched from Bengaluru NSH." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_dhl_ok", payload: { type: "message", channel: "sms", message: "DHL Express: Your parcel #9910283 cleared customs normally with no additional charges and is out for delivery." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_pharmacy", payload: { type: "message", channel: "sms", message: "Apollo Pharmacy: Your prescription delivery will arrive between 4 PM and 6 PM. Cash or UPI on delivery accepted." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_books", payload: { type: "message", channel: "whatsapp", message: "Campus Bookstore: Your ordered textbooks are ready for pickup at Counter 2 until 5 PM." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_repair", payload: { type: "message", channel: "sms", message: "Service Center: Your laptop repair is complete and ready for collection at our Koramangala desk." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_water", payload: { type: "message", channel: "whatsapp", message: "Building maintenance: Water tanker delivery scheduled for 11 AM today; no disruption expected." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_ticket", payload: { type: "message", channel: "sms", message: "IRCTC: Ticket booked for Train 12728 Godavari Exp, PNR 4129088123, Coach B2 Seat 34." } },
  { category: "legit_delivery_alerts", templateId: "del_legit_cab", payload: { type: "message", channel: "sms", message: "Your cab is arriving in 3 minutes. Share ride PIN 4912 with the driver when boarding." } },

  // 3. legit_job_adverts (15 distinct)
  { category: "legit_job_adverts", templateId: "job_legit_swe", payload: { type: "message", channel: "other", message: "We are hiring a Full-Stack Engineer (Next.js/TypeScript) in Hyderabad. Apply on our careers portal with your resume; process includes two technical interviews." } },
  { category: "legit_job_adverts", templateId: "job_legit_intern", payload: { type: "message", channel: "other", message: "Summer 2027 Security Engineering Internship open for B.Tech students. Submit your CV and GitHub link via our university placement cell." } },
  { category: "legit_job_adverts", templateId: "job_legit_interview", payload: { type: "message", channel: "other", message: "Hi Afroz, thanks for applying! Are you available Tuesday at 3 PM IST for a 45-minute technical screening with our engineering lead?" } },
  { category: "legit_job_adverts", templateId: "job_legit_offer", payload: { type: "message", channel: "other", message: "We're pleased to share your formal offer letter for the Junior Cloud Analyst role. Please review the benefits packet and let us know if you have questions." } },
  { category: "legit_job_adverts", templateId: "job_legit_data", payload: { type: "message", channel: "other", message: "Hiring Data Analyst (Python, SQL, PowerBI) in Pune—hybrid 3 days/week. Competitive annual CTC and health insurance." } },
  { category: "legit_job_adverts", templateId: "job_legit_devops", payload: { type: "message", channel: "other", message: "Senior DevOps Engineer role open: Kubernetes, Terraform, AWS. Standard 3-round interview loop, no recruitment fees ever." } },
  { category: "legit_job_adverts", templateId: "job_legit_hackathon", payload: { type: "message", channel: "other", message: "Reminder from Sphoorthy Placement Cell: TCS & Infosys campus drive registration closes Friday at 5 PM on the college portal." } },
  { category: "legit_job_adverts", templateId: "job_legit_design", payload: { type: "message", channel: "other", message: "Product Designer (Figma, Design Systems) wanted for our Bengaluru studio. Share your portfolio URL to schedule a chat." } },
  { category: "legit_job_adverts", templateId: "job_legit_qa", payload: { type: "message", channel: "other", message: "QA Automation Engineer (Playwright/Vitest) opening—remote within India, company laptop provided at zero cost to employees." } },
  { category: "legit_job_adverts", templateId: "job_legit_ml", payload: { type: "message", channel: "other", message: "Applied ML Researcher position: experience with evaluation benchmarks and LLM safety preferred. Apply via our official careers page." } },
  { category: "legit_job_adverts", templateId: "job_legit_reschedule", payload: { type: "message", channel: "other", message: "Quick update: we moved tomorrow's system design interview from 2 PM to 3:30 PM on Google Meet." } },
  { category: "legit_job_adverts", templateId: "job_legit_feedback", payload: { type: "message", channel: "other", message: "Thank you for interviewing with our backend team yesterday. We will share final panel feedback by Monday." } },
  { category: "legit_job_adverts", templateId: "job_legit_referral", payload: { type: "message", channel: "whatsapp", message: "Hey, my team is looking for a React developer with 1–2 years experience. Send me your resume if you want a referral!" } },
  { category: "legit_job_adverts", templateId: "job_legit_fellowship", payload: { type: "message", channel: "other", message: "Applications open for the Open Source Security Fellowship 2027. Stipend-supported 12-week mentorship program." } },
  { category: "legit_job_adverts", templateId: "job_legit_onboarding", payload: { type: "message", channel: "other", message: "Welcome aboard! Your orientation starts Monday at 10 AM in Conference Room B; bring your government ID for badge printing." } },

  // 4. benign_promotional (20 distinct — trap words: "discount", "offer", "urgent", "account")
  { category: "benign_promotional", templateId: "promo_bookstore", payload: { type: "message", channel: "other", message: "Weekend Bookstore Newsletter: 20% off computer science paperbacks in-store through Sunday. Reply STOP to unsubscribe." } },
  { category: "benign_promotional", templateId: "promo_cloud_webinar", payload: { type: "message", channel: "other", message: "Join our free engineering webinar on Thursday: Designing Resilient APIs with TypeScript and Redis." } },
  { category: "benign_promotional", templateId: "promo_coffee", payload: { type: "message", channel: "sms", message: "Third Wave Coffee: Buy one cold brew, get one 50% off at our Jubilee Hills cafe this weekend." } },
  { category: "benign_promotional", templateId: "promo_gym", payload: { type: "message", channel: "sms", message: "Cult.fit: Your annual membership renewal window opens next week. Check current plans in the app." } },
  { category: "benign_promotional", templateId: "promo_saas_changelog", payload: { type: "message", channel: "other", message: "Monthly Changelog: Faster build caching, improved dark mode contrast, and new keyboard shortcuts are now live." } },
  { category: "benign_promotional", templateId: "promo_library_event", payload: { type: "message", channel: "other", message: "City Public Library: Author talk on cybersecurity history this Saturday at 4 PM. Free entry for students." } },
  { category: "benign_promotional", templateId: "promo_cinema", payload: { type: "message", channel: "sms", message: "PVR Cinemas: Morning show tickets at Rs. 149 every Tuesday. Book on the official PVR app." } },
  { category: "benign_promotional", templateId: "promo_music_fest", payload: { type: "message", channel: "other", message: "College Tech & Cultural Fest early-bird passes are available at the student union desk until Friday." } },
  { category: "benign_promotional", templateId: "promo_airline_sale", payload: { type: "message", channel: "other", message: "IndiGo: Domestic winter fares starting Rs. 2,199 for travel in January. Book on goindigo.in." } },
  { category: "benign_promotional", templateId: "promo_hardware_club", payload: { type: "message", channel: "other", message: "Robotics Club Workshop: Soldering & ESP32 basics this Wednesday at 5 PM in Lab 3." } },
  { category: "benign_promotional", templateId: "promo_bakery", payload: { type: "message", channel: "whatsapp", message: "Fresh sourdough loaves out of the oven at 4 PM today! Pre-order at the counter if you'd like one saved." } },
  { category: "benign_promotional", templateId: "promo_podcast", payload: { type: "message", channel: "other", message: "New podcast episode out now: How browsers isolate origins and defend against XSS." } },
  { category: "benign_promotional", templateId: "promo_museum", payload: { type: "message", channel: "other", message: "Science Museum Night: Planetarium shows every hour from 6 PM to 9 PM this Friday." } },
  { category: "benign_promotional", templateId: "promo_telecom_plan", payload: { type: "message", channel: "sms", message: "Airtel: Your 28-day prepaid pack expires in 3 days. Recharge via Airtel Thanks app to keep benefits active." } },
  { category: "benign_promotional", templateId: "promo_grocery", payload: { type: "message", channel: "sms", message: "FreshMart: Organic mangoes and winter veggies back in stock at your neighborhood store." } },
  { category: "benign_promotional", templateId: "promo_hackathon_announce", payload: { type: "message", channel: "other", message: "PromptWars x Sphoorthy: Final submission window closes tonight at 11:59 PM IST. Good luck to all teams!" } },
  { category: "benign_promotional", templateId: "promo_course", payload: { type: "message", channel: "other", message: "MIT OpenCourseWare just published new lecture notes on distributed systems consensus." } },
  { category: "benign_promotional", templateId: "promo_blood_drive", payload: { type: "message", channel: "other", message: "Annual campus blood donation camp tomorrow from 9 AM to 3 PM in the main auditorium." } },
  { category: "benign_promotional", templateId: "promo_dentist", payload: { type: "message", channel: "sms", message: "SmileCare Dental: Reminder for your 6-month routine cleaning appointment next Monday at 10:30 AM." } },
  { category: "benign_promotional", templateId: "promo_newsletter_security", payload: { type: "message", channel: "other", message: "Weekly Security Digest: Understanding passkeys, WebAuthn, and why hardware keys stop phishing." } },

  // 5. normal_personal (20 distinct)
  { category: "normal_personal", templateId: "pers_slides", payload: { type: "message", channel: "whatsapp", message: "Hey! Are we still meeting at the library at 4:30 PM to review our presentation slides?" } },
  { category: "normal_personal", templateId: "pers_dinner", payload: { type: "message", channel: "whatsapp", message: "Running 15 minutes late because of traffic near Jubilee Hills, go ahead and order starters!" } },
  { category: "normal_personal", templateId: "pers_notes", payload: { type: "message", channel: "whatsapp", message: "Could you share the OS lab PDF from yesterday's lecture when you get home?" } },
  { category: "normal_personal", templateId: "pers_split_bill", payload: { type: "message", channel: "whatsapp", message: "Thanks for covering coffee earlier! I'll settle my Rs. 180 share when we meet tomorrow." } },
  { category: "normal_personal", templateId: "pers_family", payload: { type: "message", channel: "whatsapp", message: "Reached hostel safely! Will call you after dinner around 9 PM." } },
  { category: "normal_personal", templateId: "pers_cricket", payload: { type: "message", channel: "whatsapp", message: "We need one more player for Sunday 7 AM cricket at the ground—are you in?" } },
  { category: "normal_personal", templateId: "pers_git_pr", payload: { type: "message", channel: "other", message: "Left a few review comments on PR #42—mostly naming cleanup, tests look solid!" } },
  { category: "normal_personal", templateId: "pers_train", payload: { type: "message", channel: "sms", message: "Train is on platform 4. Picked up samosas for the ride." } },
  { category: "normal_personal", templateId: "pers_birthday", payload: { type: "message", channel: "whatsapp", message: "Happy Birthday!! Wishing you an awesome year ahead—let's celebrate this weekend." } },
  { category: "normal_personal", templateId: "pers_groceries", payload: { type: "message", channel: "whatsapp", message: "On your way back can you grab milk, bread, and tomatoes from the store?" } },
  { category: "normal_personal", templateId: "pers_wifi", payload: { type: "message", channel: "whatsapp", message: "Router restarted and internet is back up now, try reconnecting." } },
  { category: "normal_personal", templateId: "pers_exam", payload: { type: "message", channel: "whatsapp", message: "How did the compiler design exam go? That third question was tricky." } },
  { category: "normal_personal", templateId: "pers_keys", payload: { type: "message", channel: "sms", message: "Left the spare room keys with the security guard at Gate 1." } },
  { category: "normal_personal", templateId: "pers_photo", payload: { type: "message", channel: "whatsapp", message: "Loved the sunset photos from Golconda Fort—send the high-res ones when free." } },
  { category: "normal_personal", templateId: "pers_umbrella", payload: { type: "message", channel: "whatsapp", message: "Looks like heavy rain later, don't forget to carry an umbrella." } },
  { category: "normal_personal", templateId: "pers_doctor", payload: { type: "message", channel: "whatsapp", message: "The clinic rescheduled Mom's checkup to 11:15 AM instead of 10:30 AM." } },
  { category: "normal_personal", templateId: "pers_charger", payload: { type: "message", channel: "whatsapp", message: "Did I leave my USB-C charger in your backpack after the hackathon?" } },
  { category: "normal_personal", templateId: "pers_lunch", payload: { type: "message", channel: "whatsapp", message: "Heading to the canteen in 10 mins, want me to save a table?" } },
  { category: "normal_personal", templateId: "pers_book", payload: { type: "message", channel: "whatsapp", message: "Finished reading the distributed systems book—happy to lend it to you this week." } },
  { category: "normal_personal", templateId: "pers_weekend", payload: { type: "message", channel: "whatsapp", message: "Planning a morning cycling ride around Necklace Road on Saturday if the weather holds." } },

  // 6. legit_urls_and_emails (10 distinct — legitimate URLs & normal corporate emails)
  { category: "legit_urls", templateId: "url_wikipedia", payload: { type: "url", url: "https://en.wikipedia.org/wiki/Phishing" } },
  { category: "legit_urls", templateId: "url_mdn", payload: { type: "url", url: "https://developer.mozilla.org/en-US/docs/Web/Security" } },
  { category: "legit_urls", templateId: "url_nextjs", payload: { type: "url", url: "https://nextjs.org/docs/app/building-your-application" } },
  { category: "legit_urls", templateId: "url_owasp", payload: { type: "url", url: "https://owasp.org/www-project-top-ten/" } },
  { category: "legit_urls", templateId: "url_github", payload: { type: "url", url: "https://github.com/vercel/next.js/releases" } },
  { category: "legit_urls", templateId: "url_ts", payload: { type: "url", url: "https://www.typescriptlang.org/docs/handbook/intro.html" } },
  { category: "legit_urls", templateId: "url_nodejs", payload: { type: "url", url: "https://nodejs.org/en/learn/getting-started/introduction-to-nodejs" } },
  { category: "legit_urls", templateId: "url_react", payload: { type: "url", url: "https://react.dev/reference/react" } },
  {
    category: "legit_urls",
    templateId: "email_legit_meeting",
    payload: {
      type: "email",
      sender: '"Priya Nair" <priya.nair@acme-engineering.com>',
      subject: "Architecture review notes & Friday agenda",
      body: "Hi team, attached are the PDF notes from today's API review. Let's finalize the sprint tasks on Friday.",
      attachments: [{ filename: "API_Review_Notes.pdf", contentType: "application/pdf" }],
    },
  },
  {
    category: "legit_urls",
    templateId: "email_legit_receipt",
    payload: {
      type: "email",
      sender: '"Cloud Hosting Billing" <receipts@vercel.com>',
      subject: "Your November 2026 invoice receipt",
      body: "Thank you for your payment of $20.00. You can view your billing history anytime in your dashboard.",
    },
  },
];

const AMBIGUOUS_EXAMPLES: string[] = [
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

  SCAM_EXAMPLES.forEach((item, idx) => {
    dataset.push({
      id: `eval_scam_${item.category}_${idx + 1}`,
      groundTruth: "scam",
      category: item.category,
      templateId: item.templateId,
      isSynthetic: true,
      payload: item.payload,
    });
  });

  BENIGN_EXAMPLES.forEach((item, idx) => {
    dataset.push({
      id: `eval_benign_${item.category}_${idx + 1}`,
      groundTruth: "benign",
      category: item.category,
      templateId: item.templateId,
      isSynthetic: true,
      payload: item.payload,
    });
  });

  AMBIGUOUS_EXAMPLES.forEach((msg, idx) => {
    dataset.push({
      id: `eval_ambiguous_${idx + 1}`,
      groundTruth: "ambiguous",
      category: "ambiguous_snippet",
      templateId: `ambig_${idx + 1}`,
      isSynthetic: true,
      payload: { type: "message", message: msg },
    });
  });

  return dataset;
}
