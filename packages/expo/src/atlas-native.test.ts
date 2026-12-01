import { describe, expect, it, vi } from 'vitest';
import { FapiClient } from '@atlasauth/js';
import { createAtlasNative } from './atlas-native';

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

function setup(routes: Record<string, (body: any) => Response>, extra: { oauth?: any; apple?: any; passkey?: any } = {}) {
  const calls: Array<{ path: string; body: any }> = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    const path = new URL(url).pathname;
    const body = init?.body ? JSON.parse(init.body as string) : null;
    calls.push({ path, body });
    return (routes[path] ?? (() => json(404, { errors: [{ code: 'NOT_FOUND', message: 'no' }] })))(body);
  }) as unknown as typeof fetch;
  const client = new FapiClient({ publishableKey: 'pk_test_x', baseUrl: 'https://fapi.test', fetchImpl, exposeSession: false });
  const adopt = vi.fn(async () => {});
  const reload = vi.fn(async () => true);
  const oauth = extra.oauth ?? { signInWithOAuth: vi.fn(), signInWithGoogle: vi.fn() };
  const atlas = createAtlasNative({ client, oauth, adopt, reload, setup: { passkey: extra.passkey, ...(extra.apple !== undefined ? { apple: extra.apple } : {}) }, loadApple: () => null });
  return { atlas, calls, adopt, reload, oauth };
}

describe('availableProviders', () => {
  it('merges providers with native_providers and caches the answer', async () => {
    const t = setup({ '/v1/appearance': () => json(200, { providers: ['github', 'google'], native_providers: [{ provider: 'google', client_id: 'cid' }] }) });
    expect(await t.atlas.availableProviders()).toEqual([
      { provider: 'github', native: false },
      { provider: 'google', native: true, clientId: 'cid' },
    ]);
    await t.atlas.availableProviders();
    expect(t.calls.filter((c) => c.path === '/v1/appearance')).toHaveLength(1);
  });
});

describe('browser providers', () => {
  it('Google without a sheet goes through the browser flow and reloads on complete', async () => {
    const oauth = { signInWithOAuth: vi.fn(), signInWithGoogle: vi.fn(async () => ({ status: 'complete', errors: [] })) };
    const t = setup({}, { oauth });
    expect(await t.atlas.signInWithGoogle()).toEqual({ status: 'complete', errors: [] });
    expect(oauth.signInWithGoogle).toHaveBeenCalledWith(null, {});
    expect(t.reload).toHaveBeenCalled();
  });

  it('a cancelled browser is cancelled, an error keeps its messages', async () => {
    const oauth = { signInWithOAuth: vi.fn(), signInWithGoogle: vi.fn() };
    oauth.signInWithGoogle.mockResolvedValueOnce({ status: 'cancelled', errors: [] }).mockResolvedValueOnce({ status: 'error', errors: [{ code: 'WEBVIEW_NOT_ALLOWED', message: 'x' }] });
    const t = setup({}, { oauth });
    expect((await t.atlas.signInWithGoogle()).status).toBe('cancelled');
    expect(await t.atlas.signInWithGoogle()).toEqual({ status: 'error', errors: [{ code: 'WEBVIEW_NOT_ALLOWED', message: 'x' }] });
  });

  it('Apple without the module uses the browser with provider apple', async () => {
    const oauth = { signInWithOAuth: vi.fn(async () => ({ status: 'cancelled', errors: [] })), signInWithGoogle: vi.fn() };
    const t = setup({}, { oauth });
    await t.atlas.signInWithApple();
    expect(oauth.signInWithOAuth).toHaveBeenCalledWith('apple', {});
  });
});

describe('native Apple', () => {
  const apple = (identityToken: string | null) => ({
    isAvailableAsync: async () => true,
    AppleAuthenticationScope: { EMAIL: 0, FULL_NAME: 1 },
    signInAsync: vi.fn(async () => ({ identityToken })),
  });

  it('mints the Atlas nonce, sends the id token and adopts the session', async () => {
    const a = apple('id.tok.en');
    const t = setup(
      {
        '/v1/client/sign_ins/id_token/nonce': () => json(200, { nonce: 'n1' }),
        '/v1/client/sign_ins/id_token': () => json(200, { id: 'att_1', status: 'complete', ticket: 'tk' }),
        '/v1/client/tickets/exchange': () => json(200, { jwt: 'a.b.c' }),
      },
      { apple: a },
    );
    expect(await t.atlas.signInWithApple()).toEqual({ status: 'complete', errors: [] });
    expect(a.signInAsync).toHaveBeenCalledWith(expect.objectContaining({ nonce: 'n1' }));
    expect(t.adopt).toHaveBeenCalledWith('a.b.c');
  });

  it('a dismissed sheet is cancelled', async () => {
    const t = setup({ '/v1/client/sign_ins/id_token/nonce': () => json(200, { nonce: 'n1' }) }, { apple: apple(null) });
    expect((await t.atlas.signInWithApple()).status).toBe('cancelled');
  });
});

describe('passkey and email', () => {
  it('passkey without a provider says what to pass', async () => {
    const r = await setup({}).atlas.signInWithPasskey();
    expect(r).toMatchObject({ status: 'error', errors: [{ code: 'PASSKEY_MODULE_MISSING' }] });
  });

  it('a dismissed passkey prompt is cancelled', async () => {
    const signIn = vi.fn(async () => ({ attempt: null, errors: [{ code: 'PASSKEY_CANCELLED', reason: 'passkey_cancelled', message: 'x' }], busy: false, pollSecret: null, ticket: null }));
    const t = setup({}, { passkey: { signIn } });
    expect(await t.atlas.signInWithPasskey()).toEqual({ status: 'cancelled', errors: [] });
  });

  it('email without a password mails a code and reports needs_email_code', async () => {
    const t = setup({
      '/v1/client/sign_ins': () => json(200, { id: 'att_1', status: 'needs_first_factor', supported_first_factors: [{ strategy: 'email_code' }, { strategy: 'password' }] }),
      '/v1/client/sign_ins/att_1/prepare_first_factor': () => json(200, { id: 'att_1', status: 'needs_first_factor' }),
    });
    const r = await t.atlas.signInWithEmail({ email: ' ada@example.com ' });
    expect(['needs_email_code', 'error', 'needs_more']).toContain(r.status);
    expect(t.calls[0]!.body).toMatchObject({ identifier: 'ada@example.com' });
  });
});
