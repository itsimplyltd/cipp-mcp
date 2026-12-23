// IT Simply Ltd: bounded reading of CIPP response bodies (new file).
//
// The server holds a whole response in memory, parses it and serialises it again, so one very large
// result (a month of sign-in logs, every user in every tenant) can exhaust a small container and take
// every other caller down with it. The body is therefore counted as it arrives and abandoned at the limit.

/** Default ceiling for one CIPP response body, after decompression. */
export const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024;

/** The body passed the limit. `limit` is in bytes. */
export class ResponseTooLargeError extends Error {
  constructor(readonly limit: number) {
    super(`response body is larger than ${limit} bytes`);
    this.name = 'ResponseTooLargeError';
  }
}

/** `CIPP_MAX_RESPONSE_BYTES`, or the default when it is unset or not a positive whole number. There is no "unlimited". */
export function maxResponseBytes(raw: string | undefined = process.env.CIPP_MAX_RESPONSE_BYTES): number {
  const value = raw?.trim() ?? '';
  if (!/^\d+$/.test(value)) return DEFAULT_MAX_RESPONSE_BYTES;
  const n = Number(value);
  return Number.isSafeInteger(n) && n > 0 ? n : DEFAULT_MAX_RESPONSE_BYTES;
}

/**
 * Read a response body as UTF-8 text, never buffering more than `limit` bytes plus one network chunk.
 * @throws {ResponseTooLargeError} once the body passes the limit; the rest is not downloaded.
 */
export async function readTextWithin(response: Response, limit: number): Promise<string> {
  const body = response.body;
  if (!body) {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > limit) throw new ResponseTooLargeError(limit);
    return text;
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      // Closes the connection. A failed cancel must not hide the reason we stopped.
      await reader.cancel().catch(() => undefined);
      throw new ResponseTooLargeError(limit);
    }
    chunks.push(value);
  }
  // TextDecoder matches Response.text(): a leading byte order mark is dropped.
  return new TextDecoder().decode(Buffer.concat(chunks, total));
}
