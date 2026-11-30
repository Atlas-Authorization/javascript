import { describe, expect, it } from 'vitest';
import { createAccessTokenDenyList, createRevocationMirror } from './revocation-mirror';
import type { RevocationFrame } from './revocation-stream';

const frame = (over: Partial<RevocationFrame>): RevocationFrame => ({
  object: 'revocation', id: 'evt_1', seq: 1, type: 'oauth_tokens.revoked', kind: 'access_token', at: 1_000_000, user_id: null, ids: {}, reason: 'client_revoked', actor: { type: 'system', id: null }, revoked_at: 1_000_000, ...over,
});

describe('access token deny list', () => {
  it('denies a jti until the token expires, and a family by fid', () => {
    let now = 1_000_000;
    const list = createAccessTokenDenyList({ now: () => now, maxTokenLifetimeSeconds: 3600 });
    list.apply(frame({ ids: { jti: 'j1', resource_server: 'https://api.example.com' }, exp: Math.floor(now / 1000) + 600 }));
    list.apply(frame({ kind: 'token_family', ids: { family_id: 'f1' } }));
    expect(list.isRevoked({ jti: 'j1' })).toBe(true);
    expect(list.isRevoked({ jti: 'j2' })).toBe(false);
    expect(list.isRevoked({ jti: 'j9', fid: 'f1' })).toBe(true);
    now += 700_000; // past the token's exp (plus its grace)
    expect(list.isRevoked({ jti: 'j1' })).toBe(false);
  });

  it('a client cut-off with scopes denies only older tokens holding one of them; without scopes, every older token', () => {
    const now = 1_000_000;
    const list = createAccessTokenDenyList({ now: () => now });
    list.apply(frame({ kind: 'client', ids: { client_id: 'client_a' }, scopes: ['billing:write', 'orders:*'] }));
    const issuedBefore = Math.floor(now / 1000) - 5;
    const issuedAfter = Math.floor(now / 1000) + 5;
    expect(list.isRevoked({ azp: 'client_a', iat: issuedBefore, scope: 'openid billing:write' })).toBe(true);
    expect(list.isRevoked({ azp: 'client_a', iat: issuedBefore, scope: 'orders:read' })).toBe(true);
    expect(list.isRevoked({ azp: 'client_a', iat: issuedBefore, scope: 'openid profile' })).toBe(false);
    expect(list.isRevoked({ azp: 'client_a', iat: issuedAfter, scope: 'billing:write' })).toBe(false);
    expect(list.isRevoked({ azp: 'client_b', iat: issuedBefore, scope: 'billing:write' })).toBe(false);
    list.apply(frame({ id: 'evt_2', kind: 'client', ids: { client_id: 'client_b' }, scopes: null }));
    expect(list.isRevoked({ azp: 'client_b', iat: issuedBefore, scope: 'openid' })).toBe(true);
  });

  it('the mirror feeds it from frames and ignores a replayed one', async () => {
    const mirror = createRevocationMirror({ secretKey: 'sk_test_x' });
    const f = frame({ ids: { jti: 'j1' }, exp: Math.floor(Date.now() / 1000) + 60 });
    await mirror.apply(f);
    await mirror.apply(f);
    expect(mirror.accessTokens.isRevoked({ jti: 'j1' })).toBe(true);
    expect(mirror.accessTokens.size()).toBe(1);
  });
});
