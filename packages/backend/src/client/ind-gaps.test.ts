import { describe, expect, it, vi } from 'vitest';
import { createAtlasClient } from './index';

function mock(body: unknown = {}) {
  const calls: Array<{ url: string; method: string; body?: string }> = [];
  const impl = vi.fn(async (url: string | URL, init?: RequestInit) => {
    calls.push({ url: String(url), method: init?.method ?? 'GET', body: init?.body as string | undefined });
    return new Response(JSON.stringify(body), { status: 200 });
  });
  return { client: createAtlasClient({ secretKey: 'sk_test_x', apiUrl: 'https://api.example.test', fetch: impl as unknown as typeof fetch }), calls };
}

describe('apiKeys.verify require_metadata', () => {
  it('passes require_metadata through and decodes a metadata_mismatch answer', async () => {
    const { client, calls } = mock({ object: 'api_key_verification', valid: false, code: 'metadata_mismatch', id: 'eak_1', mismatched_keys: ['item'] });
    const v = await client.apiKeys.verify('ak_x', { require_metadata: { item: 'doc_1' } });
    expect(JSON.parse(calls[0]!.body!)).toEqual({ secret: 'ak_x', require_metadata: { item: 'doc_1' } });
    expect(!v.valid && 'code' in v && v.code === 'metadata_mismatch' && v.mismatched_keys).toEqual(['item']);
  });
});

describe('entitlements PATCH', () => {
  it('merges through PATCH while assign still uses PUT', async () => {
    const { client, calls } = mock({ object: 'assigned_entitlements' });
    await client.flags.patchOrganizationEntitlements('org_1', { features: ['sso'], remove_features: ['old'], limits: { seats: null } });
    await client.flags.assignUserEntitlements('usr_1', { plan: 'pro' });
    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      'PATCH https://api.example.test/v1/organizations/org_1/entitlements',
      'PUT https://api.example.test/v1/users/usr_1/entitlements',
    ]);
  });
});
