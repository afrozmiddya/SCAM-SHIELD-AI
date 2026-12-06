import type { SafeBrowsingStatus } from "@/lib/types/threat";

interface SafeBrowsingThreatMatch {
  threatType?: string;
  platformType?: string;
  threat?: { url?: string };
}

interface SafeBrowsingApiResponse {
  matches?: SafeBrowsingThreatMatch[];
}

export async function checkGoogleSafeBrowsing(
  urls: string[]
): Promise<SafeBrowsingStatus> {
  const uniqueUrls = Array.from(new Set(urls.filter(Boolean))).slice(0, 10);

  if (uniqueUrls.length === 0) {
    return {
      checked: false,
      status: "skipped",
      matches: [],
      detail: "No URLs were extracted for Safe Browsing reputation lookup.",
    };
  }

  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  if (!apiKey) {
    return {
      checked: false,
      status: "skipped",
      matches: [],
      detail:
        "Google Safe Browsing lookup skipped (GOOGLE_SAFE_BROWSING_API_KEY is not configured). Analysis relies on structural heuristics and AI reasoning.",
    };
  }

  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(
      apiKey
    )}`;

    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(4500),
      body: JSON.stringify({
        client: {
          clientId: "scam-shield-ai",
          clientVersion: "1.0.0",
        },
        threatInfo: {
          threatTypes: [
            "MALWARE",
            "SOCIAL_ENGINEERING",
            "UNWANTED_SOFTWARE",
            "POTENTIALLY_HARMFUL_APPLICATION",
          ],
          platformTypes: ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries: uniqueUrls.map((url) => ({ url })),
        },
      }),
    });

    if (!response.ok) {
      return {
        checked: false,
        status: "error",
        matches: [],
        detail: `Google Safe Browsing API returned HTTP ${response.status}. Reputation status could not be verified.`,
      };
    }

    const data = (await response.json()) as SafeBrowsingApiResponse;
    const matches = (data.matches ?? []).map(
      (m) => `${m.threatType ?? "THREAT"} (${m.threat?.url ?? "unknown URL"})`
    );

    if (matches.length > 0) {
      return {
        checked: true,
        status: "flagged",
        matches,
        detail: `Google Safe Browsing flagged ${matches.length} threat match(es).`,
      };
    }

    return {
      checked: true,
      status: "clean",
      matches: [],
      detail:
        "No matches found in Google Safe Browsing at check time. Absence from blocklists does not guarantee a site is safe or legitimate.",
    };
  } catch (err) {
    const reason =
      err instanceof Error ? err.message : "Unknown network/timeout error";
    return {
      checked: false,
      status: "error",
      matches: [],
      detail: `Google Safe Browsing lookup failed (${reason}). Proceeding with structural heuristics.`,
    };
  }
}
