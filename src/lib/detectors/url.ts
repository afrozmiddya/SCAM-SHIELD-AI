import type {
  AttackTechnique,
  EvidenceItem,
  ManipulationVector,
  RecommendedAction,
  SuspiciousPhrase,
} from "@/lib/types/threat";

const URL_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "ow.ly",
  "is.gd",
  "cutt.ly",
  "rb.gy",
  "shorturl.at",
  "rebrand.ly",
  "tiny.cc",
  "lnkd.in",
  "buff.ly",
  "surl.li",
  "bit.do",
  "v.gd",
  "t.ly",
  "bl.ink",
  "trib.al",
  "clck.ru",
]);

const HIGH_ABUSE_TLDS = new Set([
  "xyz",
  "top",
  "click",
  "loan",
  "work",
  "gq",
  "tk",
  "ml",
  "cf",
  "ga",
  "buzz",
  "icu",
  "cam",
  "rest",
  "zip",
  "mov",
  "support",
  "vip",
  "quest",
]);

const PROTECTED_BRANDS: Array<{ name: string; officialDomains: string[] }> = [
  { name: "paypal", officialDomains: ["paypal.com", "paypal.me"] },
  { name: "google", officialDomains: ["google.com", "accounts.google.com", "gmail.com"] },
  { name: "microsoft", officialDomains: ["microsoft.com", "live.com", "office.com", "outlook.com"] },
  { name: "apple", officialDomains: ["apple.com", "icloud.com"] },
  { name: "amazon", officialDomains: ["amazon.com", "amazon.in", "amazon.co.uk"] },
  { name: "netflix", officialDomains: ["netflix.com"] },
  { name: "meta", officialDomains: ["facebook.com", "instagram.com", "whatsapp.com", "meta.com"] },
  { name: "whatsapp", officialDomains: ["whatsapp.com", "wa.me"] },
  { name: "telegram", officialDomains: ["telegram.org", "t.me"] },
  { name: "sbi", officialDomains: ["sbi.co.in", "onlinesbi.sbi"] },
  { name: "hdfc", officialDomains: ["hdfcbank.com"] },
  { name: "icici", officialDomains: ["icicibank.com"] },
  { name: "axis", officialDomains: ["axisbank.com"] },
  { name: "paytm", officialDomains: ["paytm.com"] },
  { name: "phonepe", officialDomains: ["phonepe.com"] },
  { name: "npci", officialDomains: ["npci.org.in"] },
  { name: "uidai", officialDomains: ["uidai.gov.in"] },
  { name: "incometax", officialDomains: ["incometax.gov.in"] },
  { name: "fedex", officialDomains: ["fedex.com"] },
  { name: "dhl", officialDomains: ["dhl.com"] },
  { name: "binance", officialDomains: ["binance.com"] },
  { name: "coinbase", officialDomains: ["coinbase.com"] },
  { name: "metamask", officialDomains: ["metamask.io"] },
  { name: "chase", officialDomains: ["chase.com"] },
  { name: "docusign", officialDomains: ["docusign.com", "docusign.net"] },
  { name: "stripe", officialDomains: ["stripe.com"] },
  { name: "linkedin", officialDomains: ["linkedin.com"] },
];

const SUSPICIOUS_PATH_KEYWORDS = [
  "login",
  "signin",
  "verify",
  "verification",
  "kyc",
  "suspend",
  "suspended",
  "unlock",
  "update-account",
  "billing",
  "wallet",
  "seed",
  "recovery",
  "claim",
  "refund",
  "webscr",
  "secure-auth",
  "otp",
  "banking",
  "confirm",
];

const REDIRECT_PARAM_NAMES = new Set([
  "redirect",
  "redirect_uri",
  "redirect_url",
  "next",
  "url",
  "target",
  "dest",
  "destination",
  "continue",
  "return",
  "return_to",
  "returnto",
  "goto",
  "u",
  "r",
]);

export interface UrlNormalizationResult {
  valid: boolean;
  normalizedUrl?: string;
  parsed?: URL;
  assumedScheme?: boolean;
  error?: string;
}

export function normalizeAndValidateUrl(raw: string): UrlNormalizationResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, error: "URL input cannot be empty." };
  }

  if (/\s/.test(trimmed)) {
    return {
      valid: false,
      error: "Malformed URL: URLs cannot contain unencoded spaces.",
    };
  }

  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith("javascript:") ||
    lower.startsWith("data:") ||
    lower.startsWith("vbscript:") ||
    lower.startsWith("file:")
  ) {
    return {
      valid: false,
      error: `Unsupported or dangerous URI scheme detected (${lower.split(":")[0]}:). Only http:// and https:// web URLs are accepted for structural inspection.`,
    };
  }

  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !hasScheme) {
    return {
      valid: false,
      error: "Malformed URL scheme. Expected http:// or https://.",
    };
  }

  const candidate = hasScheme ? trimmed : `https://${trimmed}`;

  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return {
        valid: false,
        error: `Unsupported protocol "${parsed.protocol}". Only HTTP and HTTPS URLs are supported.`,
      };
    }

    if (!parsed.hostname) {
      return { valid: false, error: "Malformed URL: missing hostname." };
    }

    const host = parsed.hostname;
    const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
    const isIpv6 = host.startsWith("[") && host.endsWith("]");
    const isNumericHost = /^(0x[0-9a-f]+|\d+)$/i.test(host);

    if (!isIpv4 && !isIpv6 && !isNumericHost && !host.includes(".")) {
      return {
        valid: false,
        error:
          "Malformed URL: hostname must be a valid domain name (with a TLD) or IP literal.",
      };
    }

    if (host.startsWith(".") || host.endsWith(".") || host.includes("..")) {
      return {
        valid: false,
        error: "Malformed URL: invalid dot placement in hostname.",
      };
    }

    return {
      valid: true,
      normalizedUrl: parsed.toString(),
      parsed,
      assumedScheme: !hasScheme,
    };
  } catch {
    return {
      valid: false,
      error:
        "Malformed URL syntax. Please provide a valid web link such as https://example.com/path.",
    };
  }
}

function levenshtein(a: string, b: string): number {
  const dp: number[][] = Array.from({ length: a.length + 1 }, () =>
    Array(b.length + 1).fill(0)
  );
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[a.length][b.length];
}

function getRegistrableDomain(hostname: string): string {
  const parts = hostname.toLowerCase().split(".").filter(Boolean);
  if (parts.length <= 2) return hostname.toLowerCase();
  const secondLevel = parts[parts.length - 2];
  const commonSlds = new Set(["co", "com", "org", "net", "gov", "ac", "edu"]);
  if (
    parts.length >= 3 &&
    parts[parts.length - 1].length === 2 &&
    commonSlds.has(secondLevel)
  ) {
    return parts.slice(-3).join(".");
  }
  return parts.slice(-2).join(".");
}

function isIpLiteralOrObfuscated(hostname: string): {
  isIp: boolean;
  isPrivate: boolean;
  isObfuscated: boolean;
} {
  const ipv4Match = hostname.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map(Number);
    const valid = octets.every((o) => o >= 0 && o <= 255);
    if (valid) {
      const [a, b] = octets;
      const isPrivate =
        a === 10 ||
        a === 127 ||
        a === 0 ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        (a === 169 && b === 254);
      return { isIp: true, isPrivate, isObfuscated: false };
    }
  }

  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    const inner = hostname.slice(1, -1).toLowerCase();
    const isPrivate = inner === "::1" || inner.startsWith("fe80:") || inner.startsWith("fc") || inner.startsWith("fd");
    return { isIp: true, isPrivate, isObfuscated: false };
  }

  // Hex / octal / integer IP hostnames e.g. 0x7f.0.0.1 or 2130706433
  if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(hostname) || /^0x[0-9a-f]+\./i.test(hostname)) {
    return { isIp: true, isPrivate: false, isObfuscated: true };
  }

  return { isIp: false, isPrivate: false, isObfuscated: false };
}

export interface UrlInspectionOutput {
  normalizedUrl: string;
  hostname: string;
  registrableDomain: string;
  score: number;
  evidence: EvidenceItem[];
  suspiciousPhrases: SuspiciousPhrase[];
  attackTechniques: AttackTechnique[];
  manipulationVectors: ManipulationVector[];
  recommendedActions: RecommendedAction[];
  limitations: string[];
}

export function inspectUrlStructure(
  parsed: URL,
  assumedScheme = false
): UrlInspectionOutput {
  const evidence: EvidenceItem[] = [];
  const suspiciousPhrases: SuspiciousPhrase[] = [];
  const attackTechniques: AttackTechnique[] = [];
  const recommendedActions: RecommendedAction[] = [];
  const limitations: string[] = [
    "Static structural inspection only: SCAM SHIELD AI never fetches or visits arbitrary user-submitted URLs from the server.",
    "Live page DOM, visual brand cloning, server-side HTTP redirects, SSL certificate age, and WHOIS registration dates are not inspected.",
    "A low structural risk score never guarantees that a website is safe or legitimate.",
  ];

  let score = 0;
  let deceptionScore = 0;
  let impersonationScore = 0;
  let credentialScore = 0;
  let redirectScore = 0;

  const hostname = parsed.hostname.toLowerCase();
  const registrable = getRegistrableDomain(hostname);
  const fullUrl = parsed.toString();

  if (assumedScheme) {
    evidence.push({
      id: "url-assumed-scheme",
      title: "Protocol Scheme Omitted",
      detail:
        "No protocol (http:// or https://) was specified; normalized using https:// for structural parsing.",
      source: "observed",
      severity: "info",
      category: "URL Structure",
    });
  }

  // 1. Plain HTTP check
  if (parsed.protocol === "http:") {
    score += 14;
    deceptionScore += 25;
    evidence.push({
      id: "url-http-plaintext",
      title: "Unencrypted HTTP Transport",
      detail:
        "The URL uses http:// instead of https://, meaning any submitted credentials or form data would be sent unencrypted.",
      source: "observed",
      severity: "medium",
      category: "Transport Security",
    });
  }

  // 2. Userinfo '@' obfuscation
  if (parsed.username || parsed.password || fullUrl.includes("@")) {
    const beforeAt = fullUrl.split("@")[0];
    if (beforeAt.includes("://") && !parsed.pathname.includes("@")) {
      score += 34;
      deceptionScore += 80;
      impersonationScore += 55;
      evidence.push({
        id: "url-userinfo-at",
        title: "Credential / Userinfo '@' Obfuscation",
        detail: `The URL embeds userinfo before '@' (${parsed.username || "credentials"}), a classic phishing trick where browsers ignore the prefix and navigate to "${hostname}".`,
        source: "observed",
        severity: "critical",
        category: "URL Obfuscation",
      });
      suspiciousPhrases.push({
        phrase: `${parsed.username || "userinfo"}@${hostname}`,
        reason: "Uses '@' authority confusion to disguise the true destination host.",
        technique: "URL Authority Spoofing",
      });
      attackTechniques.push({
        name: "URL Authority / '@' Obfuscation",
        category: "Deception",
        description:
          "Places a trusted domain or keyword before '@' so victims misread the destination.",
        howItManipulates:
          "Exploits how users scan URLs left-to-right while the browser connects only to the host after '@'.",
        severity: "critical",
      });
    }
  }

  // 3. IP-based URL check
  const ipInfo = isIpLiteralOrObfuscated(hostname);
  if (ipInfo.isIp) {
    score += ipInfo.isObfuscated ? 40 : 30;
    deceptionScore += 70;
    evidence.push({
      id: "url-ip-host",
      title: ipInfo.isObfuscated
        ? "Obfuscated Numeric/Hex IP Host"
        : "Direct IP Address Hostname",
      detail: ipInfo.isPrivate
        ? `The URL targets a private/local IP address (${hostname}), which is abnormal for public services and may indicate local-network probing or misconfiguration.`
        : `The URL uses a raw IP host (${hostname}) instead of a registered domain name, a common evasion pattern in disposable phishing infrastructure.`,
      source: "observed",
      severity: "high",
      category: "Host Anomaly",
    });
    attackTechniques.push({
      name: "Raw IP Hosting",
      category: "Infrastructure Evasion",
      description:
        "Serves phishing or malware pages directly from an IP address without a recognizable domain.",
      howItManipulates:
        "Bypasses domain-based reputation filters and prevents users from spotting domain mismatches.",
      severity: "high",
    });
  }

  // 4. Punycode & Homograph check
  const hasPunycode = hostname.split(".").some((label) => label.startsWith("xn--"));
  const hasNonAscii = /[^\x00-\x7F]/.test(hostname);
  if (hasPunycode || hasNonAscii) {
    score += 32;
    deceptionScore += 75;
    impersonationScore += 65;
    evidence.push({
      id: "url-punycode-homograph",
      title: "Punycode / Internationalized Domain Characters",
      detail: `Hostname "${hostname}" contains Punycode (xn--) or non-ASCII characters, which can be abused in IDN homograph attacks to visually mimic trusted brands.`,
      source: "observed",
      severity: "high",
      category: "Homograph / Spoofing",
    });
    attackTechniques.push({
      name: "IDN Homograph Spoofing",
      category: "Visual Deception",
      description:
        "Substitutes visually similar Unicode characters (such as Cyrillic letters) to imitate a legitimate domain.",
      howItManipulates:
        "Deceives users who rely on visual recognition of a familiar brand name in the address bar.",
      severity: "high",
    });
  }

  // 5. URL Shortener check
  if (URL_SHORTENERS.has(registrable) || URL_SHORTENERS.has(hostname)) {
    score += 22;
    deceptionScore += 45;
    evidence.push({
      id: "url-shortener",
      title: "URL Shortener Masks Final Destination",
      detail: `Domain "${registrable}" is a known URL shortening service. The true destination cannot be determined without expanding or inspecting the target safely.`,
      source: "observed",
      severity: "medium",
      category: "Destination Masking",
    });
    limitations.push(
      "URL shorteners hide the ultimate destination domain; static inspection only evaluates the shortener link itself."
    );
  }

  // 6. Excessive subdomains
  const hostLabels = hostname.split(".").filter(Boolean);
  if (!ipInfo.isIp && hostLabels.length >= 4) {
    score += 18;
    deceptionScore += 40;
    evidence.push({
      id: "url-excessive-subdomains",
      title: "Deeply Nested Subdomain Structure",
      detail: `Hostname has ${hostLabels.length} dot-separated labels (${hostname}). Attackers often prepend legitimate-looking labels as subdomains before an unrelated root domain "${registrable}".`,
      source: "observed",
      severity: "medium",
      category: "URL Structure",
    });
  }

  // 7. Brand impersonation & typosquatting in hostname
  if (!ipInfo.isIp) {
    const sld = registrable.split(".")[0] ?? "";
    const subdomainPrefix = hostLabels.slice(0, Math.max(0, hostLabels.length - 2)).join(".");

    for (const brand of PROTECTED_BRANDS) {
      const isOfficial = brand.officialDomains.some(
        (d) => hostname === d || hostname.endsWith(`.${d}`)
      );
      if (isOfficial) continue;

      if (subdomainPrefix.includes(brand.name)) {
        score += 35;
        impersonationScore += 85;
        deceptionScore += 70;
        evidence.push({
          id: `url-brand-subdomain-${brand.name}`,
          title: `Misleading Brand Reference in Subdomain ("${brand.name}")`,
          detail: `The subdomain references "${brand.name}", but the actual controlling domain is "${registrable}" rather than an official ${brand.name} domain.`,
          source: "observed",
          severity: "critical",
          category: "Brand Impersonation",
        });
        suspiciousPhrases.push({
          phrase: hostname,
          reason: `Places "${brand.name}" in a subdomain while hosted on unrelated root domain "${registrable}".`,
          technique: "Subdomain Brand Spoofing",
        });
        attackTechniques.push({
          name: "Subdomain Brand Masquerading",
          category: "Brand Impersonation",
          description: `Uses "${brand.name}" as a prefix subdomain on an attacker-controlled root domain (${registrable}).`,
          howItManipulates:
            "Tricks users into trusting the familiar brand name at the start of the URL while ignoring the true root domain.",
          severity: "critical",
        });
        break;
      }

      if (sld.includes(brand.name) && sld !== brand.name) {
        score += 28;
        impersonationScore += 75;
        evidence.push({
          id: `url-brand-lookalike-${brand.name}`,
          title: `Lookalike Domain Containing "${brand.name}"`,
          detail: `Domain "${registrable}" combines "${brand.name}" with extra words or hyphens (e.g., "-login", "-kyc", "-support"), a frequent phishing registration pattern.`,
          source: "inferred",
          severity: "high",
          category: "Brand Impersonation",
        });
        suspiciousPhrases.push({
          phrase: registrable,
          reason: `Combo-squatting pattern referencing "${brand.name}" outside official domains.`,
          technique: "Combo-squatting",
        });
        break;
      }

      if (
        brand.name.length >= 5 &&
        sld.length >= 5 &&
        Math.abs(sld.length - brand.name.length) <= 1 &&
        levenshtein(sld, brand.name) === 1
      ) {
        score += 32;
        impersonationScore += 85;
        deceptionScore += 75;
        evidence.push({
          id: `url-typosquat-${brand.name}`,
          title: `Potential Typosquatting of "${brand.name}"`,
          detail: `Domain "${registrable}" differs from "${brand.name}" by only 1 character, indicating a possible lookalike typosquatting domain.`,
          source: "inferred",
          severity: "high",
          category: "Typosquatting",
        });
        attackTechniques.push({
          name: "Typosquatting / Lookalike Domain",
          category: "Brand Impersonation",
          description: `Registers a 1-character variation of "${brand.name}" to capture misread or mistyped links.`,
          howItManipulates:
            "Relies on rapid visual scanning where subtle character swaps (e.g. 0 vs o, 1 vs l) go unnoticed.",
          severity: "high",
        });
        break;
      }
    }
  }

  // 8. High-abuse TLD
  const tld = hostLabels[hostLabels.length - 1] ?? "";
  if (!ipInfo.isIp && HIGH_ABUSE_TLDS.has(tld)) {
    score += 14;
    deceptionScore += 30;
    evidence.push({
      id: "url-high-abuse-tld",
      title: `Elevated-Risk Top-Level Domain (.${tld})`,
      detail: `The .${tld} TLD is statistically overrepresented in low-cost phishing campaigns, though legitimate sites also exist on it.`,
      source: "inferred",
      severity: "low",
      category: "Domain Signal",
    });
  }

  // 9. Suspicious path / query keywords
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const matchedKeywords = SUSPICIOUS_PATH_KEYWORDS.filter((kw) =>
    pathAndQuery.includes(kw)
  );
  if (matchedKeywords.length > 0) {
    const pts = Math.min(24, matchedKeywords.length * 8);
    score += pts;
    credentialScore += Math.min(85, matchedKeywords.length * 25);
    evidence.push({
      id: "url-suspicious-keywords",
      title: "Credential / Account-Action Keywords in Path or Query",
      detail: `Observed sensitive action terms in URL path/query: ${matchedKeywords
        .map((k) => `"${k}"`)
        .join(", ")}.`,
      source: "observed",
      severity: matchedKeywords.length >= 2 ? "high" : "medium",
      category: "Credential Harvesting Signal",
    });
    suspiciousPhrases.push({
      phrase: matchedKeywords.join(", "),
      reason: "Path/query mimics authentication, KYC, billing, or wallet recovery flows.",
      technique: "Credential Harvesting Lure",
    });
  }

  // 10. Open-redirect / nested URL in query params
  for (const [key, val] of parsed.searchParams.entries()) {
    const decodedVal = decodeURIComponent(val);
    if (
      REDIRECT_PARAM_NAMES.has(key.toLowerCase()) &&
      (/https?:\/\//i.test(decodedVal) || decodedVal.startsWith("//"))
    ) {
      score += 24;
      redirectScore += 75;
      deceptionScore += 60;
      evidence.push({
        id: `url-open-redirect-${key}`,
        title: `Nested Redirect Parameter ("${key}")`,
        detail: `Query parameter "${key}" carries an embedded destination URL (${decodedVal.slice(0, 120)}), which can be abused as an open-redirect bounce.`,
        source: "observed",
        severity: "high",
        category: "Redirect Chain",
      });
      attackTechniques.push({
        name: "Open Redirect Chaining",
        category: "Evasion & Trust Abuse",
        description:
          "Appends an external destination inside a redirect query parameter to abuse the reputation of the host domain.",
        howItManipulates:
          "Convinces victims and security scanners that the link belongs to the initial host before bouncing elsewhere.",
        severity: "high",
      });
      break;
    }
  }

  // 11. Unusual port or double file extension in path
  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
    score += 18;
    evidence.push({
      id: "url-unusual-port",
      title: `Non-Standard Web Port (:${parsed.port})`,
      detail: `URL specifies port :${parsed.port} instead of standard web ports (80/443).`,
      source: "observed",
      severity: "medium",
      category: "Host Anomaly",
    });
  }

  if (/\.(pdf|docx?|xlsx?|jpg|png)\.(exe|scr|js|vbs|bat|ps1|zip|html)$/i.test(parsed.pathname)) {
    score += 36;
    deceptionScore += 80;
    evidence.push({
      id: "url-double-ext",
      title: "Masqueraded Double File Extension in Path",
      detail: `Path "${parsed.pathname}" ends with a disguised executable/script double extension.`,
      source: "observed",
      severity: "critical",
      category: "Malware Delivery",
    });
  }

  // 12. Excessive length / encoded noise
  if (fullUrl.length > 140) {
    score += 8;
    evidence.push({
      id: "url-excessive-length",
      title: "Unusually Long URL String",
      detail: `URL length is ${fullUrl.length} characters, which can obscure the domain or hide tracking/redirect parameters on mobile screens.`,
      source: "observed",
      severity: "low",
      category: "URL Structure",
    });
  }

  const clampedScore = Math.min(100, score);

  if (clampedScore >= 50) {
    recommendedActions.push(
      {
        priority: "immediate",
        action: "Do not open this link or enter any credentials, OTPs, or payment details.",
        rationale: "Multiple structural deception or impersonation signals were detected in the URL.",
      },
      {
        priority: "short_term",
        action: "Navigate to the organization's official website independently using a trusted bookmark or search.",
        rationale: "Independently verifying the official domain eliminates lookalike and subdomain spoofing risks.",
      }
    );
  } else if (clampedScore >= 20) {
    recommendedActions.push({
      priority: "immediate",
      action: "Verify the root domain independently before signing in or sharing sensitive data.",
      rationale: "Moderate structural anomalies (such as shorteners, HTTP, or redirect parameters) were observed.",
    });
  } else {
    recommendedActions.push({
      priority: "preventive",
      action: "Confirm the site's identity via HTTPS padlock details and official channels if the link arrived unexpectedly.",
      rationale: "Even when static URL structure appears normal, a newly registered or compromised site can still be malicious.",
    });
  }

  const manipulationVectors: ManipulationVector[] = [
    { tactic: "URL Deception", score: Math.min(100, deceptionScore) },
    { tactic: "Brand Spoofing", score: Math.min(100, impersonationScore) },
    { tactic: "Credential Lure", score: Math.min(100, credentialScore) },
    { tactic: "Redirect / Masking", score: Math.min(100, redirectScore || (URL_SHORTENERS.has(registrable) ? 60 : 0)) },
  ];

  return {
    normalizedUrl: fullUrl,
    hostname,
    registrableDomain: registrable,
    score: clampedScore,
    evidence,
    suspiciousPhrases,
    attackTechniques,
    manipulationVectors,
    recommendedActions,
    limitations,
  };
}
