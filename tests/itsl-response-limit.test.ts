// IT Simply Ltd: one CIPP response may not exceed a size limit (src/itsl/response-limit.ts).

import { CippService } from '../src/services/cipp.service.js';
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  maxResponseBytes,
  readTextWithin,
  ResponseTooLargeError,
} from '../src/itsl/response-limit.js';
import { jsonResponse } from './helpers.js';

const KB = new Uint8Array(1024).fill(0x61);

/** A streamed body of `chunks` 1 KB pieces that records how many were pulled and whether it was cancelled. */
function streamed(chunks: number, status = 200) {
  const seen = { pulled: 0, cancelled: false };
  const body = new ReadableStream<Uint8Array>(
    {
      pull(ctl) {
        if (seen.pulled >= chunks) return ctl.close();
        seen.pulled += 1;
        ctl.enqueue(KB);
      },
      cancel() {
        seen.cancelled = true;
      },
    },
    { highWaterMark: 0 }
  );
  return { seen, response: new Response(body, { status }) };
}

describe('readTextWithin', () => {
  it('returns a body of exactly the limit', async () => {
    const { response } = streamed(4);
    expect(await readTextWithin(response, 4096)).toHaveLength(4096);
  });

  it('stops downloading at the limit and cancels the stream', async () => {
    const { response, seen } = streamed(1000);
    await expect(readTextWithin(response, 4096)).rejects.toBeInstanceOf(ResponseTooLargeError);
    expect(seen.pulled).toBe(5);
    expect(seen.cancelled).toBe(true);
  });

  it('decodes a multi-byte character split across chunks', async () => {
    const bytes = new TextEncoder().encode('Māori ✓');
    const body = new ReadableStream<Uint8Array>({
      start(ctl) {
        for (const b of bytes) ctl.enqueue(Uint8Array.of(b));
        ctl.close();
      },
    });
    expect(await readTextWithin(new Response(body), 100)).toBe('Māori ✓');
  });

  it('counts bytes, not characters, when there is no stream to read', async () => {
    const noStream = { text: async () => 'ā'.repeat(3) } as unknown as Response;
    expect(await readTextWithin(noStream, 6)).toBe('āāā');
    await expect(readTextWithin(noStream, 5)).rejects.toBeInstanceOf(ResponseTooLargeError);
  });
});

describe('maxResponseBytes', () => {
  it.each([undefined, '', ' ', '0', '-1', '1.5', '10MB', 'unlimited', '99999999999999999999'])('%p falls back to the default', (raw) => {
    expect(maxResponseBytes(raw)).toBe(DEFAULT_MAX_RESPONSE_BYTES);
  });
  it('accepts a positive whole number of bytes', () => {
    expect(maxResponseBytes(' 2048 ')).toBe(2048);
  });
});

describe('CippService with a response over the limit', () => {
  const realFetch = global.fetch;
  const logger = { debug: jest.fn(), info: jest.fn(), warn: jest.fn(), error: jest.fn() };
  const service = () => new CippService({ cipp: { baseUrl: 'https://cipp.example.com', apiKey: 'k' } }, logger as never);
  const respondWith = (r: Response) => {
    global.fetch = jest.fn(async () => r) as unknown as typeof fetch;
  };

  beforeEach(() => {
    process.env.CIPP_MAX_RESPONSE_BYTES = '4096';
    jest.clearAllMocks();
  });
  afterEach(() => {
    delete process.env.CIPP_MAX_RESPONSE_BYTES;
    global.fetch = realFetch;
  });

  it('tells the caller to narrow a read, and does not log the query', async () => {
    respondWith(streamed(1000).response);
    const call = service().callEndpoint('GET', 'ListGraphRequest', { $filter: 'private-value' });
    await expect(call).rejects.toThrow(/over this server's 4\.00 KB limit.*one tenant.*shorter date range.*select/);
    await expect(call).rejects.not.toThrow(/may have taken effect/);
    expect(logger.warn).toHaveBeenCalledWith('CIPP response over the size limit', { method: 'GET', endpoint: 'ListGraphRequest', limitBytes: 4096 });
  });

  it('says a write may have taken effect', async () => {
    respondWith(streamed(1000).response);
    await expect(service().callEndpoint('POST', 'ExecThing', { a: 'private-value' })).rejects.toThrow(/may have taken effect/);
    expect(JSON.stringify(logger.warn.mock.calls)).not.toContain('private-value');
  });

  it('keeps the HTTP status when an error page is over the limit', async () => {
    const { response, seen } = streamed(1000, 502);
    respondWith(response);
    await expect(service().callEndpoint('GET', 'ListUsers')).rejects.toThrow(/HTTP 502/);
    expect(seen.cancelled).toBe(true);
  });

  it('does not download the body of a 401 before retrying', async () => {
    const rejected = streamed(1000, 401);
    const token = { access_token: 'x', expires_in: 3600 };
    let apiCalls = 0;
    global.fetch = jest.fn(async (url: string) => {
      if (!String(url).startsWith('https://cipp.example.com')) return jsonResponse(token);
      apiCalls += 1;
      return apiCalls === 1 ? rejected.response : jsonResponse([{ id: 1 }]);
    }) as unknown as typeof fetch;
    const oauth = new CippService(
      { cipp: { baseUrl: 'https://cipp.example.com', tenantId: 't', clientId: 'c', clientSecret: 's' } },
      logger as never
    );
    await expect(oauth.callEndpoint('GET', 'ListUsers')).resolves.toEqual([{ id: 1 }]);
    expect(apiCalls).toBe(2);
    expect(rejected.seen).toEqual({ pulled: 0, cancelled: true });
  });

  it('leaves a normal response alone', async () => {
    respondWith(jsonResponse([{ id: 1 }]));
    await expect(service().callEndpoint('GET', 'ListUsers')).resolves.toEqual([{ id: 1 }]);
  });
});
