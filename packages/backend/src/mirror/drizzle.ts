/**
 * `@atlasauth/backend/mirror/drizzle`: a mirror store that writes into YOUR Drizzle tables
 * (Postgres or SQLite), one table per resource type, through a column map. No dependency on
 * `drizzle-orm`: you pass the module in, so it uses your version.
 */
import type { ChangeResourceType } from '../client/changes';
import type { ChangeMirrorStore, MirroredRecord } from './types';

/** The operators of `drizzle-orm` the store uses: pass `import * as orm from 'drizzle-orm'`. */
export interface DrizzleOperators {
  and: (...c: any[]) => any;
  or: (...c: any[]) => any;
  eq: (col: any, v: unknown) => any;
  lt: (col: any, v: unknown) => any;
  lte: (col: any, v: unknown) => any;
  isNull: (col: any) => any;
}

export interface DrizzleMirrorTable {
  /** The Drizzle table object. */
  table: any;
  /** Property names on the table. `version` is a number column; leave it NULL on rows you own so the mirror never touches them. */
  columns: { id: string; version: string; deletedAt?: string };
  /** Atlas resource (webhook shape) to your row, keyed by property name. Do not return the id or version columns. */
  map: (data: Record<string, unknown>) => Record<string, unknown>;
  /** `soft` (needs `columns.deletedAt`) sets it instead of deleting the row. Default `hard`. */
  onDelete?: 'hard' | 'soft';
  /** The value written to `deletedAt`. Default `new Date()`. */
  deletedValue?: () => unknown;
}

export interface DrizzleMirrorOptions {
  /** A Drizzle database (`pg`, `postgres-js`, `node-postgres`, `better-sqlite3` ...). */
  db: any;
  orm: DrizzleOperators;
  tables: Partial<Record<ChangeResourceType, DrizzleMirrorTable>>;
  /** Where the feed position lives (one row in a table of yours). */
  cursor: { get(db: any): Promise<number | null>; set(db: any, seq: number): Promise<void> };
}

export function drizzleMirrorStore(options: DrizzleMirrorOptions): ChangeMirrorStore {
  const { orm, tables } = options;
  const cfg = (type: ChangeResourceType): DrizzleMirrorTable => {
    const t = tables[type];
    if (!t) throw new Error(`drizzleMirrorStore: no table configured for '${type}'.`);
    if (t.onDelete === 'soft' && !t.columns.deletedAt) throw new Error(`drizzleMirrorStore: '${type}' uses soft delete but has no columns.deletedAt.`);
    return t;
  };

  const build = (db: any): ChangeMirrorStore => {
    const live = (t: DrizzleMirrorTable) => (t.onDelete === 'soft' ? [orm.isNull(t.table[t.columns.deletedAt!])] : []);
    const toRecord = (type: ChangeResourceType, t: DrizzleMirrorTable, row: any): MirroredRecord => ({
      resource_type: type,
      resource_id: String(row[t.columns.id]),
      version: Number(row[t.columns.version]),
      data: row,
    });
    /** Delete (hard) or mark (soft) rows matching `where`; returns the ids. */
    const retire = async (t: DrizzleMirrorTable, where: any, version?: number): Promise<string[]> => {
      const idCol = t.table[t.columns.id];
      const rows =
        t.onDelete === 'soft'
          ? await db
              .update(t.table)
              .set({ [t.columns.deletedAt!]: (t.deletedValue ?? (() => new Date()))(), ...(version === undefined ? {} : { [t.columns.version]: version }) })
              .where(where)
              .returning({ id: idCol })
          : await db.delete(t.table).where(where).returning({ id: idCol });
      return rows.map((r: { id: unknown }) => String(r.id));
    };

    return {
      async getCursor() {
        return options.cursor.get(db);
      },
      async setCursor(seq) {
        await options.cursor.set(db, seq);
      },
      async upsert(r) {
        const t = cfg(r.resource_type);
        const mapped = {
          ...t.map(r.data),
          [t.columns.version]: r.version,
          // A re-created resource is live again.
          ...(t.onDelete === 'soft' ? { [t.columns.deletedAt!]: null } : {}),
        };
        const idCol = t.table[t.columns.id];
        const verCol = t.table[t.columns.version];
        const rows = await db
          .insert(t.table)
          .values({ ...mapped, [t.columns.id]: r.resource_id })
          .onConflictDoUpdate({ target: idCol, set: mapped, setWhere: orm.or(orm.isNull(verCol), orm.lt(verCol, r.version)) })
          .returning({ id: idCol });
        return rows.length > 0;
      },
      async remove(type, id, version) {
        const t = cfg(type);
        const where = orm.and(orm.eq(t.table[t.columns.id], id), orm.lte(t.table[t.columns.version], version), ...live(t));
        return (await retire(t, where, version)).length > 0;
      },
      async get(type, id) {
        const t = cfg(type);
        const rows = await db
          .select()
          .from(t.table)
          .where(orm.and(orm.eq(t.table[t.columns.id], id), ...live(t)));
        return rows[0] ? toRecord(type, t, rows[0]) : null;
      },
      async list(type) {
        const t = cfg(type);
        const rows = await db
          .select()
          .from(t.table)
          .where(orm.and(...live(t)));
        return rows.map((row: any) => toRecord(type, t, row));
      },
      async pruneBefore(type, version) {
        const t = cfg(type);
        return retire(t, orm.and(orm.lt(t.table[t.columns.version], version), ...live(t)));
      },
      async transaction(fn) {
        return db.transaction((tx: any) => fn(build(tx)));
      },
    };
  };
  return build(options.db);
}

// ── API key mirror ──────────────────────────────────────────────────────────

import type { KeyMirrorStore, MirroredApiKey } from '../key-mirror';

export interface DrizzleKeyMirrorOptions {
  /** A Drizzle database (`pg`, `postgres-js`, `node-postgres`, `better-sqlite3` ...). */
  db: any;
  orm: Pick<DrizzleOperators, 'and' | 'eq' | 'isNull'>;
  /** Your Drizzle table for the keys. Needs a unique/primary key on the `id` column. */
  table: any;
  /**
   * Property name on `table` for each mirrored field, when it differs from the field's own name
   * (`{ subject_id: 'subjectId' }`). Fields you have no column for are not kept; `id`, `hash`, `prefix`, `subject_type`,
   * `subject_id`, `scopes`, `expires_at` and `revoked_at` are required. `scopes` and `allowed_ips` need a JSON or array column,
   * `metadata` and `constraints` a JSON column, `expires_at` / `revoked_at` a number (epoch ms) column.
   */
  columns?: Partial<Record<keyof MirroredApiKey, string>>;
  /** Where the revoked-feed position lives (one row in a table of yours). */
  cursor: { get(db: any): Promise<string | null>; set(db: any, cursor: string): Promise<void> };
  /** Where the last completed sync lives; without it the mirror keeps it in memory (a restart reads as never synced). */
  lastSyncAt?: { get(db: any): Promise<number | null>; set(db: any, at: number): Promise<void> };
}

const REQUIRED_KEY_FIELDS = ['id', 'hash', 'prefix', 'subject_type', 'subject_id', 'scopes', 'expires_at', 'revoked_at'] as const;

/**
 * A `createKeyMirror` store that keeps the keys in YOUR Drizzle table. No dependency on `drizzle-orm`: pass the module
 * in. The assertion `jti` replay guard is not kept here (the mirror holds it in process memory); add
 * `claimAssertionJti` to the returned store if you verify key-pair assertions on more than one instance.
 */
export function drizzleKeyMirrorStore(options: DrizzleKeyMirrorOptions): KeyMirrorStore {
  const { db, orm, table } = options;
  const col = (field: keyof MirroredApiKey): string => options.columns?.[field] ?? field;
  for (const f of REQUIRED_KEY_FIELDS) {
    if (table[col(f)] === undefined) throw new Error(`drizzleKeyMirrorStore: the table has no column '${col(f)}' for '${f}'.`);
  }
  const has = (field: keyof MirroredApiKey) => table[col(field)] !== undefined;
  const fields = (Object.keys(MIRRORED_FIELD_NAMES) as Array<keyof MirroredApiKey>).filter(has);
  const toRow = (key: MirroredApiKey) => Object.fromEntries(fields.filter((f) => key[f] !== undefined).map((f) => [col(f), key[f]]));
  const fromRow = (row: Record<string, unknown>): MirroredApiKey => {
    const out: Record<string, unknown> = {};
    for (const f of fields) if (row[col(f)] !== undefined) out[f] = row[col(f)];
    for (const f of ['expires_at', 'revoked_at'] as const) out[f] = out[f] === null || out[f] === undefined ? null : Number(out[f]);
    return out as unknown as MirroredApiKey;
  };
  const one = async (where: any) => {
    const rows = await db.select().from(table).where(where).limit(1);
    return rows[0] ? fromRow(rows[0]) : null;
  };
  const live = (extra: any[]) => orm.and(...extra, orm.isNull(table[col('revoked_at')]));

  return {
    async put(key) {
      const row = toRow(key);
      await db.insert(table).values(row).onConflictDoUpdate({ target: table[col('id')], set: row });
    },
    get: (id) => one(orm.eq(table[col('id')], id)),
    getByHash: (hash) => one(orm.eq(table[col('hash')], hash)),
    async markRevoked(id, revokedAt, reason) {
      const set: Record<string, unknown> = { [col('revoked_at')]: revokedAt };
      if (reason && has('revoked_reason')) set[col('revoked_reason')] = reason;
      await db.update(table).set(set).where(live([orm.eq(table[col('id')], id)]));
    },
    async markMembershipEnded(userId, organizationId, revokedAt) {
      if (!has('organization_id')) return;
      const set: Record<string, unknown> = { [col('revoked_at')]: revokedAt };
      if (has('revoked_reason')) set[col('revoked_reason')] = 'membership_ended';
      await db
        .update(table)
        .set(set)
        .where(live([orm.eq(table[col('subject_type')], 'user'), orm.eq(table[col('subject_id')], userId), orm.eq(table[col('organization_id')], organizationId)]));
    },
    getCursor: () => options.cursor.get(db),
    setCursor: (c) => options.cursor.set(db, c),
    ...(options.lastSyncAt ? { getLastSyncAt: () => options.lastSyncAt!.get(db), setLastSyncAt: (at: number) => options.lastSyncAt!.set(db, at) } : {}),
  };
}

/** Every `MirroredApiKey` field name (a runtime list, kept in step with the interface by the compiler). */
const MIRRORED_FIELD_NAMES: Record<keyof MirroredApiKey, true> = {
  id: true, hash: true, prefix: true, subject_type: true, subject_id: true, name: true, scopes: true, allowed_ips: true,
  expires_at: true, revoked_at: true, organization_id: true, revoked_reason: true, metadata: true, constraints: true,
  created_by_user_id: true, dies_with: true, credential: true, enabled: true, publicKeyPem: true, audience: true,
  max_token_lifetime_seconds: true,
};
