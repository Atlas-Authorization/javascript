import { describe, expect, it, vi } from 'vitest';
import { createAtlasFetch } from './session-token';

const ok = () => new Response('{}', { status: 200 });

describe('createAtlasFetch', () => {
  it('sends the bearer token to an allowed origin only', async () => {
    const seen: Array<{ url: string; auth: string | null }> = [];
    const fetchSpy = vi.fn(async (r: Request) => {
      seen.push({ url: r.url, auth: r.headers.get('authorization') });
      return ok();
    });
    const f = createAtlasFetch({ getToken: async () => 'jwt-1' }, { allowedOrigins: ['https://api.example.com'], fetch: fetchSpy as never });
    await f('https://api.example.com/posts');
    await f('https://other.example.net/steal');
    expect(seen).toEqual([
      { url: 'https://api.example.com/posts', auth: 'Bearer jwt-1' },
      { url: 'https://other.example.net/steal', auth: null },
    ]);
  });

  it('retries a 401 once with a freshly minted token', async () => {
    const tokens: Array<boolean | undefined> = [];
    const getToken = vi.fn(async (o?: { skipCache?: boolean }) => {
      tokens.push(o?.skipCache);
      return o?.skipCache ? 'fresh' : 'stale';
    });
    const auths: Array<string | null> = [];
    const fetchSpy = vi.fn(async (r: Request) => {
      auths.push(r.headers.get('authorization'));
      return new Response('', { status: auths.length === 1 ? 401 : 200 });
    });
    const f = createAtlasFetch({ getToken }, { allowedOrigins: ['https://api.example.com'], fetch: fetchSpy as never });
    const res = await f('https://api.example.com/posts', { method: 'POST', body: '{"a":1}' });
    expect(res.status).toBe(200);
    expect(auths).toEqual(['Bearer stale', 'Bearer fresh']);
    expect(tokens).toEqual([undefined, true]);
  });

  it('sends the request unchanged, and does not retry, when signed out', async () => {
    const fetchSpy = vi.fn(async () => new Response('', { status: 401 }));
    const f = createAtlasFetch({ getToken: async () => null }, { allowedOrigins: ['https://api.example.com'], fetch: fetchSpy as never });
    const res = await f('https://api.example.com/posts');
    expect(res.status).toBe(401);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });
});
