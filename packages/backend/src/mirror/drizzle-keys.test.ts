import { describe, expect, it } from 'vitest';
import { drizzleKeyMirrorStore } from './drizzle';
import { createKeyMirror } from '../key-mirror';
import { hashApiKeySecret } from '../key-mirror';

// A tiny in-memory stand-in for the slice of the Drizzle builder the store calls.
function fakeDb() {
  const rows: Record<string, unknown>[] = [];
  const match = (cond: any) => (r: Record<string, unknown>) => cond(r);
  const db = {
    rows,
    select: () => ({ from: () => ({ where: (cond: any) => ({ limit: async () => rows.filter(match(cond)).slice(0, 1) }) }) }),
    insert: () => ({
      values: (row: Record<string, unknown>) => ({
        onConflictDoUpdate: async ({ set }: { set: Record<string, unknown> }) => {
          const at = rows.findIndex((r) => r.id === row.id);
          if (at >= 0) Object.assign(rows[at]!, set);
          else rows.push({ ...row });
        },
      }),
    }),
    update: () => ({
      set: (set: Record<string, unknown>) => ({
        where: async (cond: any) => {
          for (const r of rows.filter(match(cond))) Object.assign(r, set);
        },
      }),
    }),
  };
  return db;
}

const table = Object.fromEntries(['id', 'hash', 'prefix', 'subject_type', 'subject_id', 'scopes', 'expires_at', 'revoked_at', 'revoked_reason', 'organization_id'].map((c) => [c, c]));
const orm = {
  and: (...c: any[]) => (r: any) => c.every((f) => f(r)),
  eq: (col: string, v: unknown) => (r: any) => r[col] === v,
  isNull: (col: string) => (r: any) => r[col] === null || r[col] === undefined,
};

function store(db = fakeDb()) {
  let cursor: string | null = null;
  return {
    db,
    s: drizzleKeyMirrorStore({ db, orm, table, cursor: { get: async () => cursor, set: async (_d, c) => void (cursor = c) } }),
  };
}

const key = (over = {}) => ({
  id: 'eak_1', hash: hashApiKeySecret('ak_x_secret'), prefix: 'ak_x', subject_type: 'user', subject_id: 'user_1',
  name: 'ignored: no column', scopes: ['a'], expires_at: null, revoked_at: null, organization_id: 'org_1', ...over,
});

describe('drizzleKeyMirrorStore', () => {
  it('puts, reads by id and hash, and keeps only columns the table has', async () => {
    const { s, db } = store();
    await s.put(key());
    expect((await s.getByHash(key().hash))?.id).toBe('eak_1');
    expect((await s.get('eak_1'))?.scopes).toEqual(['a']);
    expect(db.rows[0]).not.toHaveProperty('name');
  });

  it('revokes once and records the reason', async () => {
    const { s } = store();
    await s.put(key());
    await s.markRevoked('eak_1', 100, 'rotated');
    await s.markRevoked('eak_1', 200, 'other');
    expect(await s.get('eak_1')).toMatchObject({ revoked_at: 100, revoked_reason: 'rotated' });
  });

  it('ends the keys of a removed member only', async () => {
    const { s } = store();
    await s.put(key());
    await s.put(key({ id: 'eak_2', hash: 'h2', organization_id: 'org_2' }));
    await s.markMembershipEnded!('user_1', 'org_1', 50);
    expect((await s.get('eak_1'))?.revoked_at).toBe(50);
    expect((await s.get('eak_2'))?.revoked_at).toBeNull();
  });

  it('refuses a table missing a required column', () => {
    expect(() => drizzleKeyMirrorStore({ db: fakeDb(), orm, table: { id: 'id' }, cursor: { get: async () => null, set: async () => {} } })).toThrow(/no column/);
  });

  it('backs createKeyMirror: verify locally, then revoked through the feed', async () => {
    const { s } = store();
    // Not bound to an organization: a bound key also needs the membership resolver, which this store test leaves out.
    await s.put(key({ organization_id: null }));
    const mirror = createKeyMirror({
      store: s,
      apiKeys: { create: (async () => ({})) as never, delete: (async () => ({})) as never, listRevoked: (async () => ({ data: [{ id: 'eak_1', revoked_at: 9 }], next_cursor: 'c', has_more: false })) as never },
    });
    expect((await mirror.verify('ak_x_secret')).valid).toBe(true);
    await mirror.sync();
    expect((await mirror.verify('ak_x_secret')).valid).toBe(false);
  });
});
