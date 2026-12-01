import { describe, expect, it, vi } from 'vitest';
import { Hono } from 'hono';
import { atlasMiddleware, getPrincipal, requireKind, requireScope, type ApiKeysClientLike } from './index';

const ISSUER = 'https://auth.example.com';
const KEY = 'ak_abc_secretsecret';

function verification(over: Record<string, unknown> = {}) {
  return {
    object: 'api_key_verification',
    valid: true,
    id: 'eak_1',
    subject_type: 'user',
    subject_id: 'user_1',
    claims: { plan: 'pro' },
    effective_scopes: ['posts:read', 'posts:write'],
    organization: { id: 'org_1', role: 'admin', permissions: [] },
    last_used_at: null,
    ...over,
  };
}

function build(client: ApiKeysClientLike, apiKeys: Record<string, unknown> = {}) {
  const app = new Hono();
  app.use('*', atlasMiddleware({ jwksUrl: `${ISSUER}/.well-known/jwks.json`, issuer: ISSUER, apiKeys: { client, ...apiKeys } }) as never);
  app.get('/p', (c) => c.json(getPrincipal(c as never)));
  app.post('/posts', requireScope('posts:write') as never, requireKind('api_key') as never, (c) => c.json({ ok: true }));
  app.get('/admin', requireScope('admin:all') as never, (c) => c.json({ ok: true }));
  return app;
}

const stub = (verify: ApiKeysClientLike['verify'], listRevoked?: ApiKeysClientLike['listRevoked']): ApiKeysClientLike => ({
  verify,
  listRevoked: listRevoked ?? (async () => ({ data: [], next_cursor: null, has_more: false })),
});

describe('atlasMiddleware apiKeys principal', () => {
  it('resolves an API key into one principal', async () => {
    const app = build(stub(async () => verification() as never));
    const res = await app.request('https://api.example.com/p', { headers: { authorization: `Bearer ${KEY}` } });
    expect(await res.json()).toMatchObject({ kind: 'api_key', orgId: 'org_1', userId: 'user_1', role: 'admin', scopes: ['posts:read', 'posts:write'], keyId: 'eak_1' });
  });

  it('maps an organization key to its organization', async () => {
    const app = build(stub(async () => verification({ subject_type: 'organization', subject_id: 'org_9', organization: undefined, created_by_user_id: 'user_2' }) as never));
    const res = await app.request('https://api.example.com/p', { headers: { authorization: `Bearer ${KEY}` } });
    expect(await res.json()).toMatchObject({ orgId: 'org_9', userId: 'user_2' });
  });

  it('caches an online verification for cacheTtl', async () => {
    const verify = vi.fn(async () => verification() as never);
    const app = build(stub(verify));
    for (let i = 0; i < 3; i++) await app.request('https://api.example.com/p', { headers: { authorization: `Bearer ${KEY}` } });
    expect(verify).toHaveBeenCalledTimes(1);
  });

  it('verifies every request with cacheTtl 0', async () => {
    const verify = vi.fn(async () => verification() as never);
    const app = build(stub(verify), { cacheTtl: 0 });
    for (let i = 0; i < 2; i++) await app.request('https://api.example.com/p', { headers: { authorization: `Bearer ${KEY}` } });
    expect(verify).toHaveBeenCalledTimes(2);
  });

  it('drops a cached key once the revoked feed lists it', async () => {
    let revoked = false;
    const verify = vi.fn(async () => (revoked ? ({ object: 'api_key_verification', valid: false } as never) : (verification() as never)));
    const listRevoked = vi.fn(async (q?: { since?: string }) =>
      q?.since && revoked ? { data: [{ id: 'eak_1' }], next_cursor: 'c2', has_more: false } : { data: [], next_cursor: 'c1', has_more: false },
    );
    const app = build(stub(verify, listRevoked as never), { revocationFeed: { intervalMs: 0 } });
    const headers = { authorization: `Bearer ${KEY}` };
    expect(((await (await app.request('https://api.example.com/p', { headers })).json()) as { kind: string }).kind).toBe('api_key');
    revoked = true;
    await app.request('https://api.example.com/p', { headers }); // starts the background poll
    await new Promise((r) => setTimeout(r, 5));
    expect(await (await app.request('https://api.example.com/p', { headers })).json()).toBeNull();
  });

  it('answers anonymous with null, 401 from requireScope', async () => {
    const app = build(stub(async () => verification() as never));
    expect(await (await app.request('https://api.example.com/p')).json()).toBeNull();
    expect((await app.request('https://api.example.com/posts', { method: 'POST' })).status).toBe(401);
  });

  it('403s a missing scope and an invalid key is anonymous', async () => {
    const app = build(stub(async () => verification() as never));
    const res = await app.request('https://api.example.com/admin', { headers: { authorization: `Bearer ${KEY}` } });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ errors: [{ code: 'insufficient_scope', missing_scopes: ['admin:all'] }] });
    const bad = build(stub(async () => ({ object: 'api_key_verification', valid: false }) as never));
    expect((await bad.request('https://api.example.com/posts', { method: 'POST', headers: { authorization: `Bearer ${KEY}` } })).status).toBe(401);
  });

  it('fails closed when Atlas is unreachable', async () => {
    const app = build(stub(async () => { throw new Error('down'); }));
    expect(await (await app.request('https://api.example.com/p', { headers: { authorization: `Bearer ${KEY}` } })).json()).toBeNull();
  });
});
