import { describe, expect, it, vi } from 'vitest';
import { createHash } from 'node:crypto';
import { AtlasApiError } from './client/error';
import { createKeyMirror, hashApiKeySecret, memoryKeyMirrorStore } from './key-mirror';

const KEY = {
  object: 'api_key' as const,
  subject_type: 'organization' as const,
  subject_id: 'org_1',
  name: 'CI',
  prefix: 'ak_0123',
  claims: {},
  scopes: ['calls:write'],
  last_used_at: null,
  expires_at: null,
  revoked_at: null,
  created_at: 1,
};

function fakeAtlas() {
  const revoked: { id: string; revoked_at: number }[] = [];
  const api = {
    create: vi.fn(async (body: Record<string, unknown>) =>
      body.import
        ? { ...KEY, id: 'eak_imp', prefix: (body.import as { prefix: string }).prefix }
        : { ...KEY, id: 'eak_new', secret: 'ak_0123_secret', note: '' },
    ),
    delete: vi.fn(async (id: string) => ({ object: 'api_key' as const, id, revoked: true as const })),
    // A two-row-per-page feed whose cursor is the index of the last row served.
    listRevoked: vi.fn(async (q: { since?: string }) => {
      const from = q.since ? Number(q.since) + 1 : 0;
      const page = revoked.slice(from, from + 2);
      return {
        data: page.map((r) => ({ object: 'api_key' as const, ...r })),
        has_more: from + 2 < revoked.length,
        next_cursor: page.length > 0 ? String(from + page.length - 1) : null,
      };
    }),
  };
  return { api, revoked };
}

describe('createKeyMirror', () => {
  it('hashes like sha256 hex', () => {
    expect(hashApiKeySecret('pm')).toBe(createHash('sha256').update('pm').digest('hex'));
  });

  it('mints at Atlas, mirrors the hash, and verifies locally with implications', async () => {
    const { api } = fakeAtlas();
    const store = memoryKeyMirrorStore();
    const mirror = createKeyMirror({
      store,
      apiKeys: api as never,
      scopeImplications: { 'calls:write': ['calls:read'] },
    });
    const made = await mirror.mint({ subject_type: 'organization', subject_id: 'org_1', scopes: ['calls:write'] });
    expect(store.keys.get('eak_new')!.hash).toBe(hashApiKeySecret(made.secret!));
    expect(JSON.stringify([...store.keys.values()])).not.toContain('ak_0123_secret');

    const ok = await mirror.verify('ak_0123_secret', { requiredScopes: ['calls:read'] });
    expect(ok).toMatchObject({ valid: true, effective_scopes: ['calls:read', 'calls:write'] });
    expect(await mirror.verify('ak_0123_secret', { requiredScopes: ['leads:read'] })).toEqual({
      valid: false,
      code: 'insufficient_scope',
      missing_scopes: ['leads:read'],
    });
    expect(await mirror.verify('nope')).toEqual({ valid: false });
    // The metadata the key was minted with (here none) cannot satisfy a required value.
    expect(await mirror.verify('ak_0123_secret', { requireMetadata: { item: 'doc_1' } })).toEqual({
      valid: false,
      code: 'metadata_mismatch',
      mismatched_keys: ['item'],
    });
    expect(await mirror.verify('ak_0123_secret', { requireMetadata: {} })).toMatchObject({ valid: true });
    expect(await mirror.verify('')).toEqual({ valid: false });
  });

  it('a key disabled at Atlas stops verifying locally once api_key.updated arrives, and works again when re-enabled', async () => {
    const { api } = fakeAtlas();
    const store = memoryKeyMirrorStore();
    const mirror = createKeyMirror({ store, apiKeys: api as never });
    await mirror.mint({ subject_type: 'organization', subject_id: 'org_1', scopes: ['calls:write'] });
    expect((await mirror.verify('ak_0123_secret')).valid).toBe(true);
    expect(await mirror.applyWebhook({ type: 'api_key.updated', data: { ...KEY, id: 'eak_new', enabled: false } })).toBe(true);
    expect(await mirror.verify('ak_0123_secret')).toEqual({ valid: false });
    await mirror.applyWebhook({ type: 'api_key.updated', data: { ...KEY, id: 'eak_new', enabled: true } });
    expect((await mirror.verify('ak_0123_secret')).valid).toBe(true);
  });

  it('imports by sha256 hex without sending the secret', async () => {
    const { api } = fakeAtlas();
    const store = memoryKeyMirrorStore();
    const mirror = createKeyMirror({ store, apiKeys: api as never });
    await mirror.import({ subject_type: 'organization', subject_id: 'org_1', secret: 'legacy_live_abc', prefix: 'legacy_live_abc'.slice(0, 8) });
    const sent = api.create.mock.calls[0]![0] as Record<string, unknown>;
    expect(sent.import).toEqual({ secret_hash: hashApiKeySecret('legacy_live_abc'), hash_algorithm: 'sha256_hex', prefix: 'legacy_l' });
    expect(JSON.stringify(sent)).not.toContain('legacy_live_abc');
    expect((await mirror.verify('legacy_live_abc')).valid).toBe(true);
    await expect(mirror.import({ subject_type: 'user', subject_id: 'u', secretHash: 'xyz', prefix: 'p' })).rejects.toThrow(TypeError);
  });

  it('imports a bcrypt hash, then verifies at Atlas once and locally after', async () => {
    const { api } = fakeAtlas();
    const store = memoryKeyMirrorStore();
    const verify = vi.fn(async () => ({ object: 'api_key_verification' as const, valid: true as const, id: 'eak_imp', subject_type: 'organization' as const, subject_id: 'org_1', claims: {}, last_used_at: null }));
    const get = vi.fn(async () => ({ ...KEY, id: 'eak_imp' }));
    const mirror = createKeyMirror({ store, apiKeys: { ...api, verify, get } as never, verifyAtAtlas: true });
    const bcryptHash = `$2b$10$${'a'.repeat(53)}`;
    await mirror.import({ subject_type: 'organization', subject_id: 'org_1', bcryptHash, prefix: 'pat_live_ab' });
    expect((api.create.mock.calls[0]![0] as { import: unknown }).import).toEqual({ secret_hash: bcryptHash, hash_algorithm: 'bcrypt', prefix: 'pat_live_ab' });
    expect((await mirror.verify('pat_live_ab_secret')).valid).toBe(true);
    expect((await mirror.verify('pat_live_ab_secret')).valid).toBe(true);
    expect(verify).toHaveBeenCalledTimes(1);
  });

  it('revokes locally first, even when the Atlas call fails', async () => {
    const { api } = fakeAtlas();
    const store = memoryKeyMirrorStore();
    const mirror = createKeyMirror({ store, apiKeys: api as never });
    await mirror.mint({ subject_type: 'user', subject_id: 'u' });
    api.delete.mockRejectedValueOnce(new AtlasApiError(503, [{ code: 'UNAVAILABLE', message: 'down' }]));
    await expect(mirror.revoke('eak_new')).rejects.toThrow('down');
    expect((await mirror.verify('ak_0123_secret')).valid).toBe(false);

    // Already revoked / unknown at Atlas counts as done.
    api.delete.mockRejectedValueOnce(new AtlasApiError(404, [{ code: 'NOT_FOUND', message: 'gone' }]));
    await expect(mirror.revoke('eak_new')).resolves.toBeUndefined();
  });

  it('sync() applies an Atlas-side revoke within one tick and resumes from its cursor', async () => {
    const { api, revoked } = fakeAtlas();
    const store = memoryKeyMirrorStore();
    const mirror = createKeyMirror({ store, apiKeys: api as never });
    await mirror.mint({ subject_type: 'user', subject_id: 'u' });
    revoked.push({ id: 'eak_other1', revoked_at: 1 }, { id: 'eak_other2', revoked_at: 2 }, { id: 'eak_new', revoked_at: 3 });
    expect(await mirror.sync()).toEqual({ revoked: 3 });
    expect((await mirror.verify('ak_0123_secret')).valid).toBe(false);
    expect(store.keys.get('eak_new')!.revoked_at).toBe(3);
    // Caught up: the next tick reads from the stored cursor and finds nothing new.
    expect(await mirror.sync()).toEqual({ revoked: 0 });
    expect(await store.getCursor()).toBe('2');
  });

  it('applyWebhook revokes and refreshes keys it holds, ignores the rest', async () => {
    const { api } = fakeAtlas();
    const store = memoryKeyMirrorStore();
    const mirror = createKeyMirror({ store, apiKeys: api as never, now: () => 42 });
    await mirror.mint({ subject_type: 'user', subject_id: 'u' });
    expect(await mirror.applyWebhook({ type: 'api_key.updated', data: { id: 'eak_new', scopes: ['leads:read'], name: 'Renamed' } })).toBe(true);
    expect(store.keys.get('eak_new')).toMatchObject({ scopes: ['leads:read'], name: 'Renamed' });
    expect(await mirror.applyWebhook({ type: 'api_key.updated', data: { id: 'eak_unknown' } })).toBe(false);
    expect(await mirror.applyWebhook({ type: 'user.updated', data: { id: 'eak_new' } })).toBe(false);
    expect(await mirror.applyWebhook({ type: 'api_key.revoked', data: { id: 'eak_new' } })).toBe(true);
    expect(store.keys.get('eak_new')!.revoked_at).toBe(42);
    expect((await mirror.verify('ak_0123_secret')).valid).toBe(false);
  });

  it('applyWebhook lifts a revocation on api_key.restored, and only a revocation', async () => {
    const { api } = fakeAtlas();
    const store = memoryKeyMirrorStore();
    const mirror = createKeyMirror({ store, apiKeys: api as never, now: () => 42 });
    await mirror.mint({ subject_type: 'user', subject_id: 'u' });
    // Not revoked: nothing to restore.
    expect(await mirror.applyWebhook({ type: 'api_key.restored', data: { id: 'eak_new', revoked_at: null } })).toBe(false);
    await mirror.applyWebhook({ type: 'api_key.revoked', data: { id: 'eak_new', revoked_reason: 'user_banned' } });
    expect((await mirror.verify('ak_0123_secret')).valid).toBe(false);
    expect(await mirror.applyWebhook({ type: 'api_key.restored', data: { id: 'eak_new', revoked_at: null } })).toBe(true);
    expect(store.keys.get('eak_new')).toMatchObject({ revoked_at: null, revoked_reason: null });
    expect((await mirror.verify('ak_0123_secret')).valid).toBe(true);
  });

  it('rotate adds the successor and moves the old key to the end of its overlap', async () => {
    const { api } = fakeAtlas();
    const store = memoryKeyMirrorStore();
    const rotate = vi.fn(async (id: string, body: { overlap_seconds?: number }) => ({
      ...KEY,
      id: 'eak_next',
      secret: 'ak_next_secret',
      note: '',
      rotated_from_id: id,
      overlap_seconds: body.overlap_seconds ?? 86400,
      previous_key: { id, prefix: 'ak_0123', expires_at: body.overlap_seconds === 0 ? null : 5000, revoked: body.overlap_seconds === 0 },
    }));
    const mirror = createKeyMirror({ store, apiKeys: { ...api, rotate } as never, now: () => 42 });
    await mirror.mint({ subject_type: 'user', subject_id: 'u' });
    await mirror.rotate('eak_new', { overlap_seconds: 60 });
    expect(store.keys.get('eak_next')!.hash).toBe(hashApiKeySecret('ak_next_secret'));
    expect(store.keys.get('eak_new')!.expires_at).toBe(5000);
    expect((await mirror.verify('ak_0123_secret')).valid).toBe(true);
    await mirror.rotate('eak_new', { overlap_seconds: 0 });
    expect(store.keys.get('eak_new')).toMatchObject({ revoked_at: 42, revoked_reason: 'rotated' });
    expect((await mirror.verify('ak_0123_secret')).valid).toBe(false);
  });

  it('rotate needs a client that can rotate', async () => {
    const { api } = fakeAtlas();
    const mirror = createKeyMirror({ store: memoryKeyMirrorStore(), apiKeys: api as never });
    await expect(mirror.rotate('eak_new')).rejects.toBeInstanceOf(TypeError);
  });

  it('refuses an expired key', async () => {
    const { api } = fakeAtlas();
    api.create.mockResolvedValueOnce({ ...KEY, id: 'eak_exp', expires_at: 100, secret: 'ak_exp', note: '' } as never);
    const mirror = createKeyMirror({ store: memoryKeyMirrorStore(), apiKeys: api as never, now: () => 100 });
    await mirror.mint({ subject_type: 'user', subject_id: 'u' });
    expect((await mirror.verify('ak_exp')).valid).toBe(false);
  });
});

describe('allowed_ips on the mirror', () => {
  it('ipInAllowlist matches IPv4 and IPv6 ranges and rejects garbage', async () => {
    const { ipInAllowlist } = await import('./key-mirror');
    expect(ipInAllowlist('203.0.113.9', ['203.0.113.0/24'])).toBe(true);
    expect(ipInAllowlist('203.0.114.9', ['203.0.113.0/24'])).toBe(false);
    expect(ipInAllowlist('198.51.100.1', ['198.51.100.1'])).toBe(true);
    expect(ipInAllowlist('2001:db8::5', ['2001:db8::/32'])).toBe(true);
    expect(ipInAllowlist('2001:db9::5', ['2001:db8::/32'])).toBe(false);
    expect(ipInAllowlist('203.0.113.9', ['2001:db8::/32'])).toBe(false);
    expect(ipInAllowlist('nope', ['0.0.0.0/0'])).toBe(false);
  });

  it('refuses a key with allowed_ips without a client IP, and outside the range', async () => {
    const { createKeyMirror, memoryKeyMirrorStore } = await import('./key-mirror');
    const store = memoryKeyMirrorStore();
    const mirror = createKeyMirror({
      store,
      apiKeys: {
        create: async () => ({ id: 'eak_1', prefix: 'ak_x', subject_type: 'user', subject_id: 'u', allowed_ips: ['203.0.113.0/24'], secret: 'ak_x_secret' }) as never,
        delete: async () => ({}) as never,
        listRevoked: async () => ({ data: [], has_more: false, next_cursor: null }) as never,
      },
    });
    await mirror.mint({ subject_type: 'user', subject_id: 'u', allowed_ips: ['203.0.113.0/24'] });
    expect(await mirror.verify('ak_x_secret')).toEqual({ valid: false, code: 'client_ip_required' });
    expect(await mirror.verify('ak_x_secret', { clientIp: '198.51.100.1' })).toEqual({ valid: false, code: 'ip_not_allowed' });
    expect((await mirror.verify('ak_x_secret', { clientIp: '203.0.113.5' })).valid).toBe(true);
  });

  it('import returns the outcome and keeps an already_present answer', async () => {
    const { api } = fakeAtlas();
    const mirror = createKeyMirror({ store: memoryKeyMirrorStore(), apiKeys: api as never });
    const first = await mirror.import({ subject_type: 'user', subject_id: 'u', secret: 'ak_x_secret', prefix: 'ak_x' });
    expect(first.outcome).toBe('created');
    api.create.mockResolvedValueOnce({ ...KEY, id: 'eak_imp', prefix: 'ak_x', outcome: 'already_present' } as never);
    const retry = await mirror.import({ subject_type: 'user', subject_id: 'u', secret: 'ak_x_secret', prefix: 'ak_x' });
    expect(retry).toMatchObject({ id: 'eak_imp', outcome: 'already_present' });
  });

  it('answers a distinct stale verdict until a sync completes within maxStalenessMs', async () => {
    const { api } = fakeAtlas();
    let t = 1_000;
    const mirror = createKeyMirror({ store: memoryKeyMirrorStore(), apiKeys: api as never, maxStalenessMs: 60_000, now: () => t });
    await mirror.mint({ subject_type: 'user', subject_id: 'u' });
    expect(await mirror.lastSyncAt()).toBeNull();
    expect(await mirror.verify('ak_0123_secret')).toEqual({ valid: false, code: 'stale', lastSyncAt: null });
    await mirror.sync();
    expect(await mirror.lastSyncAt()).toBe(1_000);
    expect((await mirror.verify('ak_0123_secret')).valid).toBe(true);
    expect(await mirror.verify('ak_unknown')).toEqual({ valid: false });
    t = 62_000;
    expect(await mirror.verify('ak_0123_secret')).toEqual({ valid: false, code: 'stale', lastSyncAt: 1_000 });
  });

  it('never reports stale when maxStalenessMs is unset', async () => {
    const { api } = fakeAtlas();
    const mirror = createKeyMirror({ store: memoryKeyMirrorStore(), apiKeys: api as never });
    await mirror.mint({ subject_type: 'user', subject_id: 'u' });
    expect((await mirror.verify('ak_0123_secret')).valid).toBe(true);
  });
});

describe('createKeyMirror: keys bound to an organization', () => {
  const BOUND = { ...KEY, subject_type: 'user' as const, subject_id: 'usr_1', organization_id: 'org_1', scopes: ['calls:write', 'calls:read'] };
  const bound = (membership?: Parameters<typeof createKeyMirror>[0]['membership']) => {
    const { api } = fakeAtlas();
    api.create.mockResolvedValue({ ...BOUND, id: 'eak_b', secret: 'ak_0123_bound', note: '' } as never);
    const store = memoryKeyMirrorStore();
    return { mirror: createKeyMirror({ store, apiKeys: api as never, membership }), store, api };
  };

  it('narrows the scopes to what the current membership covers, and drops the key when there is none', async () => {
    let held: { id: string; role: string; permissions: string[] } | null = { id: 'org_1', role: 'org:member', permissions: ['calls:read'] };
    const { mirror } = bound(async () => held);
    await mirror.mint({ subject_type: 'user', subject_id: 'usr_1', organization_id: 'org_1', scopes: ['calls:write', 'calls:read'] });
    const ok = await mirror.verify('ak_0123_bound');
    expect(ok).toMatchObject({ valid: true, effective_scopes: ['calls:read'], organization: { role: 'org:member' } });
    held = null;
    expect(await mirror.verify('ak_0123_bound')).toEqual({ valid: false });
  });

  it('without a membership source it refuses rather than answering from the key scopes', async () => {
    const { mirror, api } = bound();
    // The fake client has no verify, so there is nothing to resolve the membership with.
    await mirror.mint({ subject_type: 'user', subject_id: 'usr_1', organization_id: 'org_1' });
    expect(api.create).toHaveBeenCalled();
    expect(await mirror.verify('ak_0123_bound')).toMatchObject({ valid: false, code: 'membership_unresolved' });
  });

  it('drops the keys of a removed member from the membership webhook and from the feed', async () => {
    const { mirror, store } = bound(async () => ({ id: 'org_1', role: 'org:member', permissions: ['calls:read'] }));
    await mirror.mint({ subject_type: 'user', subject_id: 'usr_1', organization_id: 'org_1' });
    expect(await mirror.applyWebhook({ type: 'organization_membership.deleted', data: { user_id: 'usr_1', organization_id: 'org_1' } })).toBe(true);
    expect(await mirror.verify('ak_0123_bound')).toEqual({ valid: false });
    expect((await store.get('eak_b'))?.revoked_reason).toBe('membership_ended');
  });
});

describe('createKeyMirror: serveStaleForMs', () => {
  it('keeps answering from the last sync for the grace, flags it, then refuses', async () => {
    const { api } = fakeAtlas();
    let t = 1_000;
    const served: Array<{ lastSyncAt: number | null; staleForMs: number }> = [];
    const mirror = createKeyMirror({
      store: memoryKeyMirrorStore(),
      apiKeys: api as never,
      maxStalenessMs: 60_000,
      serveStaleForMs: 30_000,
      onServeStale: (i) => served.push(i),
      now: () => t,
    });
    await mirror.mint({ subject_type: 'user', subject_id: 'u' });
    await mirror.sync();
    t = 31_000;
    const fresh = await mirror.verify('ak_0123_secret');
    expect(fresh.valid).toBe(true);
    expect('stale' in fresh).toBe(false);
    t = 70_000; // 9s past maxStalenessMs: inside the grace
    const graced = await mirror.verify('ak_0123_secret');
    expect(graced).toMatchObject({ valid: true, stale: true });
    expect(served).toEqual([{ lastSyncAt: 1_000, staleForMs: 9_000 }]);
    t = 95_000; // 34s past: grace spent
    expect(await mirror.verify('ak_0123_secret')).toEqual({ valid: false, code: 'stale', lastSyncAt: 1_000 });
  });

  it('never serves before the first sync, and defaults to no grace', async () => {
    const { api } = fakeAtlas();
    const mirror = createKeyMirror({ store: memoryKeyMirrorStore(), apiKeys: api as never, maxStalenessMs: 60_000, serveStaleForMs: 1e9, now: () => 5 });
    await mirror.mint({ subject_type: 'user', subject_id: 'u' });
    expect(await mirror.verify('ak_0123_secret')).toEqual({ valid: false, code: 'stale', lastSyncAt: null });
  });

  it('keeps the key metadata and returns it from verify with no call to Atlas', async () => {
    const { api } = fakeAtlas();
    api.create.mockResolvedValueOnce({ ...KEY, id: 'eak_meta', secret: 'ak_0123_meta', metadata: { team: 'ops', label: 'ci' }, dies_with: 'sign_out_everywhere' } as never);
    const mirror = createKeyMirror({ store: memoryKeyMirrorStore(), apiKeys: api as never });
    await mirror.mint({ subject_type: 'organization', subject_id: 'org_1', metadata: { team: 'ops', label: 'ci' } });
    const res = await mirror.verify('ak_0123_meta');
    expect(res.valid).toBe(true);
    if (res.valid) {
      expect(res.metadata).toEqual({ team: 'ops', label: 'ci' });
      expect(res.key.dies_with).toBe('sign_out_everywhere');
    }
  });
});
