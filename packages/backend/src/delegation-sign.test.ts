import { describe, expect, it, vi } from 'vitest';
import { SignJWT, exportJWK, generateKeyPair, importPKCS8, importSPKI } from 'jose';
import { createDelegationSigner, generateDelegationKeyPair } from './delegation-sign';
import { verifyDelegationToken } from './credential-verify';
import type { DelegationTokenReportResult } from './client/delegation-signing-keys';

const issuer = 'https://auth.example.com';
const aud = 'https://shop.example.com';

async function setup(allow: Record<string, unknown> | null = { audiences: [{ audience: aud, scopes: ['orders:read'] }], max_ttl_seconds: 60, not_after: null }) {
  const pair = await generateDelegationKeyPair();
  const jwk = await exportJWK(await importSPKI(pair.publicKeyPem, 'ES256'));
  const localKeys = { keys: [{ ...jwk, kid: 'dsk_1', alg: 'ES256', use: 'sig', ...(allow ? { atlas_delegation: allow } : {}) }] };
  // The instance's own key set: a different key, so a local kid is never found there.
  const instance = await generateKeyPair('ES256');
  const keys = { keys: [{ ...(await exportJWK(instance.publicKey)), kid: 'inst_1', alg: 'ES256', use: 'sig' }] };
  const signer = await createDelegationSigner({ keyId: 'dsk_1', privateKeyPem: pair.privateKeyPem, issuer, flushIntervalMs: 0 });
  return { pair, localKeys, keys, signer, instance };
}

const opts = (s: Awaited<ReturnType<typeof setup>>, extra: Record<string, unknown> = {}) => ({ issuer, keys: s.keys, localKeys: s.localKeys, audience: aud, ...extra });

describe('createDelegationSigner + verifyDelegationToken({ localKeys })', () => {
  it('a locally signed token verifies, with the user and the actor', async () => {
    const s = await setup();
    const { token } = await s.signer.sign({ userId: 'user_1', audience: aud, scopes: ['orders:read'], actor: { sub: 'svc_checkout', type: 'service' }, ttlSeconds: 60 });
    const r = await verifyDelegationToken(token, opts(s, { requiredScopes: ['orders:read'] }));
    expect(r.valid).toBe(true);
    if (r.valid) {
      expect(r.claims.sub).toBe('user_1');
      expect(r.claims.act).toEqual({ sub: 'svc_checkout', typ: 'service' });
    }
  });

  it('is refused without localKeys: the instance keys never vouch for it', async () => {
    const s = await setup();
    const { token } = await s.signer.sign({ userId: 'user_1', audience: aud, scopes: ['orders:read'], actor: { sub: 'a' } });
    expect(await verifyDelegationToken(token, { issuer, keys: s.keys, audience: aud })).toEqual({ valid: false, code: 'invalid_token' });
  });

  it('refuses anything outside the published allowlist, whatever the signer did', async () => {
    const s = await setup();
    // A signer that skipped its own checks: sign by hand.
    const privateKey = await importPKCS8(s.pair.privateKeyPem, 'ES256');
    const hand = (claims: Record<string, unknown>, o: { aud?: string; ttl?: number; typ?: string } = {}) => {
      const iat = Math.floor(Date.now() / 1000);
      return new SignJWT({ scope: 'orders:read', act: { sub: 'svc' }, token_use: 'delegation', ...claims })
        .setProtectedHeader({ alg: 'ES256', kid: 'dsk_1', typ: o.typ ?? 'delegation+jwt' })
        .setIssuer(issuer).setSubject('user_1').setAudience(o.aud ?? aud).setJti('jti_12345678').setIssuedAt(iat).setExpirationTime(iat + (o.ttl ?? 30))
        .sign(privateKey);
    };
    const okToken = await hand({});
    expect((await verifyDelegationToken(okToken, opts(s))).valid).toBe(true);
    const bad: Array<[string, string]> = [
      ['scope outside the key', await hand({ scope: 'orders:read orders:write' })],
      ['lifetime over the key cap', await hand({}, { ttl: 61 })],
      ['no act', await hand({ act: undefined })],
      ['not a delegation token', await hand({ token_use: 'session' })],
      ['wrong header type', await hand({}, { typ: 'JWT' })],
      ['another audience for the verifier', await hand({}, { aud: 'https://other.example.com' })],
    ];
    for (const [label, token] of bad) {
      expect((await verifyDelegationToken(token, opts(s))).valid, label).toBe(false);
    }
    // requireAct: false never relaxes a locally signed token.
    expect((await verifyDelegationToken(await hand({ act: undefined }), opts(s, { requireAct: false }))).valid).toBe(false);
  });

  it('fails closed when the key set carries no allowlist, the key is gone, or the key has expired', async () => {
    const s = await setup(null);
    const { token } = await s.signer.sign({ userId: 'user_1', audience: aud, scopes: ['orders:read'], actor: { sub: 'a' } });
    expect((await verifyDelegationToken(token, opts(s))).valid).toBe(false);
    const gone = await setup();
    const t2 = (await gone.signer.sign({ userId: 'user_1', audience: aud, scopes: ['orders:read'], actor: { sub: 'a' } })).token;
    expect((await verifyDelegationToken(t2, { ...opts(gone), localKeys: { keys: [] } })).valid).toBe(false);
    const expired = await setup({ audiences: [{ audience: aud, scopes: ['orders:read'] }], max_ttl_seconds: 60, not_after: 1 });
    const t3 = (await expired.signer.sign({ userId: 'user_1', audience: aud, scopes: ['orders:read'], actor: { sub: 'a' } })).token;
    expect((await verifyDelegationToken(t3, opts(expired))).valid).toBe(false);
  });
});

describe('the signer', () => {
  it('refuses what Atlas would refuse before it signs', async () => {
    const s = await setup();
    await expect(s.signer.sign({ userId: 'u', audience: aud, scopes: [], actor: { sub: 'a' } })).rejects.toThrow();
    await expect(s.signer.sign({ userId: 'u', audience: aud, scopes: ['x'], actor: { sub: ' ' } })).rejects.toThrow();
    await expect(s.signer.sign({ userId: 'u', audience: aud, scopes: ['x'], actor: { sub: 'a' }, ttlSeconds: 301 })).rejects.toThrow();
  });

  it('reports the per-call reason with the token, and refuses a reason over 200 characters', async () => {
    const pair = await generateDelegationKeyPair();
    const sent: unknown[] = [];
    const reporter = { report: async (body: { tokens: unknown[] }): Promise<DelegationTokenReportResult> => { sent.push(...body.tokens); return { object: 'delegation_token_report', data: [], recorded: body.tokens.length, duplicates: 0, rejected: 0 }; } };
    const signer = await createDelegationSigner({ keyId: 'dsk_1', privateKeyPem: pair.privateKeyPem, issuer, reporter: reporter as never, flushIntervalMs: 0 });
    const { token } = await signer.sign({ userId: 'u', audience: aud, scopes: ['orders:read'], actor: { sub: 'a' }, reason: 'Refund order 42' });
    const plain = await signer.sign({ userId: 'u', audience: aud, scopes: ['orders:read'], actor: { sub: 'a' } });
    await signer.close();
    expect(sent).toEqual([{ token, reason: 'Refund order 42' }, plain.token]);
    // The reason is for the audit trail only, never a claim.
    expect(JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString())).not.toHaveProperty('reason');
    await expect(signer.sign({ userId: 'u', audience: aud, scopes: ['x'], actor: { sub: 'a' }, reason: 'x'.repeat(201) })).rejects.toThrow(RangeError);
  });

  it('batches reports, keeps tokens queued on failure and flushes on close', async () => {
    const pair = await generateDelegationKeyPair();
    const calls: string[][] = [];
    let fail = true;
    const reporter = {
      report: vi.fn(async (body: { tokens: string[] }): Promise<DelegationTokenReportResult> => {
        if (fail) throw new Error('down');
        calls.push(body.tokens);
        return { object: 'delegation_token_report', data: [], recorded: body.tokens.length, duplicates: 0, rejected: 0 };
      }),
    };
    const onError = vi.fn();
    const signer = await createDelegationSigner({ keyId: 'dsk_1', privateKeyPem: pair.privateKeyPem, issuer, reporter, flushIntervalMs: 0, batchSize: 2, onError });
    for (let i = 0; i < 3; i++) await signer.sign({ userId: `u${i}`, audience: aud, scopes: ['orders:read'], actor: { sub: 'a' } });
    await signer.flush();
    expect(onError).toHaveBeenCalled();
    expect(signer.pending()).toBe(3);
    fail = false;
    await signer.close();
    expect(signer.pending()).toBe(0);
    expect(calls.flat()).toHaveLength(3);
    expect(calls.every((c) => c.length <= 2)).toBe(true);
  });
});
