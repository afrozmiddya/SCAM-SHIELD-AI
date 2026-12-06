export type BodyReadResult =
  | { ok: true; data: unknown }
  | { ok: false; status: 400 | 413 | 415; code: string; error: string };

/**
 * Reads and parses a JSON request body using a streaming byte counter.
 * Rejects oversized Content-Length immediately AND cancels the stream
 * mid-flight if the actual received bytes exceed maxBytes.
 */
export async function readJsonBodyWithLimit(
  request: Request,
  maxBytes: number
): Promise<BodyReadResult> {
  const contentType = request.headers.get("content-type")?.toLowerCase() ?? "";
  if (!contentType.includes("application/json")) {
    return {
      ok: false,
      status: 415,
      code: "UNSUPPORTED_MEDIA_TYPE",
      error: "Content-Type must be application/json.",
    };
  }

  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const declaredLength = Number(contentLengthHeader);
    if (!Number.isFinite(declaredLength) || declaredLength < 0) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_CONTENT_LENGTH",
        error: "Malformed Content-Length header.",
      };
    }
    if (declaredLength > maxBytes) {
      return {
        ok: false,
        status: 413,
        code: "PAYLOAD_TOO_LARGE",
        error: `Request payload exceeds maximum allowed size (${Math.round(
          maxBytes / 1024
        )} KB).`,
      };
    }
  }

  if (!request.body) {
    return {
      ok: false,
      status: 400,
      code: "EMPTY_BODY",
      error: "Request body is required.",
    };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel("Payload limit exceeded").catch(() => undefined);
        return {
          ok: false,
          status: 413,
          code: "PAYLOAD_TOO_LARGE",
          error: `Request payload exceeds maximum allowed size (${Math.round(
            maxBytes / 1024
          )} KB).`,
        };
      }
      chunks.push(value);
    }
  } catch {
    await reader.cancel("Stream read error").catch(() => undefined);
    return {
      ok: false,
      status: 400,
      code: "INVALID_BODY",
      error: "Unable to read request body stream.",
    };
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder("utf-8", { fatal: false }).decode(combined);
  if (!text.trim()) {
    return {
      ok: false,
      status: 400,
      code: "EMPTY_BODY",
      error: "Request JSON body cannot be empty.",
    };
  }

  try {
    const data = JSON.parse(text);
    return { ok: true, data };
  } catch {
    return {
      ok: false,
      status: 400,
      code: "INVALID_JSON",
      error: "Malformed JSON request body.",
    };
  }
}
