/* eslint-disable @typescript-eslint/no-explicit-any */
import type { Engine, RouteDef } from '../engine';
import { EmulatorError } from '../errors';
import type { Obj } from '../openapi';
import { Table, paginate } from '../store';
import { engineState } from './support';
import { pageOf } from './util';

/**
 * Three small stateful resources: webhook signature profiles (stored and served, the profile is not applied to any
 * delivery), delegation signing keys (the SPKI public key is parsed for real; nothing verifies a locally signed token),
 * and vault data keys (envelope encryption with an AES-256-GCM key kept in memory, bound to the key context).
 */
const bad = (message: string, param?: string) => new EmulatorError('VALIDATION_FAILED', message, param);
const b64 = (u: Uint8Array): string => btoa(String.fromCharCode(...u));
const unb64 = (s: string): Uint8Array => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (ch) => ch.charCodeAt(0));
const b64url = (u: Uint8Array): string => b64(u).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const buf = (u: Uint8Array): ArrayBuffer => u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength) as ArrayBuffer;

interface State {
  profiles: Table;
  keys: Table;
  dataKeys: Table;
  kek?: CryptoKey;
}
const st = engineState((e: Engine): State => ({ profiles: new Table('webhook_signature_profiles', e.clock.now, 'wsp'), keys: new Table('delegation_signing_keys', e.clock.now, 'dsk'), dataKeys: new Table('vault_data_keys', e.clock.now, 'vdk') }));

// ── webhook signature profiles ──

const SCHEMES = ['t_v1_hex', 'hex_body', 'sha256_hex_body'];
const profileView = (e: Engine, p: Obj): Obj => {
  const until = p.standard_headers_until ?? null;
  return { object: 'webhook_signature_profile', ...p, standard_headers_active: p.keep_standard_headers === true && (until === null || until > e.clock.now()) };
};

function profileFields(body: Obj): Obj {
  const out: Obj = {};
  const str = (k: string) => {
    if (body[k] === undefined) return;
    if (typeof body[k] !== 'string' || !body[k] || (body[k] as string).length > 256) throw bad(`${k} must be a non-empty string.`, k);
    out[k] = body[k];
  };
  str('name');
  str('signature_header');
  for (const k of ['scheme', 'legacy_scheme']) {
    if (body[k] === undefined || (k === 'legacy_scheme' && body[k] === null)) {
      if (body[k] === null) out[k] = null;
      continue;
    }
    if (!SCHEMES.includes(body[k])) throw bad(`${k} must be one of ${SCHEMES.join(', ')}.`, k);
    out[k] = body[k];
  }
  if (body.legacy_header !== undefined) out.legacy_header = body.legacy_header === null ? null : String(body.legacy_header);
  if (body.event_types !== undefined) {
    if (body.event_types !== null && (!Array.isArray(body.event_types) || body.event_types.some((t: unknown) => typeof t !== 'string'))) throw bad('event_types must be a list of event type names or null.', 'event_types');
    out.event_types = body.event_types;
  }
  if (body.envelope !== undefined) out.envelope = body.envelope;
  if (body.keep_standard_headers !== undefined) out.keep_standard_headers = body.keep_standard_headers === true;
  if (body.active !== undefined) out.active = body.active !== false;
  if (body.standard_headers_until !== undefined) {
    const v = body.standard_headers_until;
    const ms = v === null ? null : typeof v === 'number' ? v : Date.parse(String(v));
    if (ms !== null && !Number.isFinite(ms)) throw bad('standard_headers_until must be epoch milliseconds or an ISO 8601 time.', 'standard_headers_until');
    out.standard_headers_until = ms;
  }
  return out;
}

// ── delegation signing keys ──

type Alg = 'ES256' | 'EdDSA';
async function parseSpki(pem: unknown): Promise<{ alg: Alg; jkt: string }> {
  if (typeof pem !== 'string' || !/-----BEGIN PUBLIC KEY-----/.test(pem)) throw bad('public_key must be an SPKI PEM public key (P-256 or Ed25519).', 'public_key');
  const der = unb64(pem.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, ''));
  const attempts: Array<[Alg, any]> = [['ES256', { name: 'ECDSA', namedCurve: 'P-256' }], ['EdDSA', { name: 'Ed25519' }]];
  for (const [alg, algo] of attempts) {
    try {
      const key = await crypto.subtle.importKey('spki', buf(der), algo, true, ['verify']);
      const jwk = (await crypto.subtle.exportKey('jwk', key)) as any;
      const canonical = alg === 'ES256' ? `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}","y":"${jwk.y}"}` : `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}"}`;
      return { alg, jkt: b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical)))) };
    } catch {
      /* try the next algorithm */
    }
  }
  throw bad('public_key must be an SPKI PEM public key (P-256 or Ed25519).', 'public_key');
}

const iso = (ms: number | null): string | null => (ms === null || ms === undefined ? null : new Date(ms).toISOString());
const keyView = (e: Engine, k: Obj): Obj => {
  const expired = k.expires_at !== null && k.expires_at <= e.clock.now();
  const status = k.revoked_at !== null ? 'revoked' : expired ? 'expired' : 'active';
  return { object: 'delegation_signing_key', id: k.id, name: k.name, alg: k.alg, public_key: k.public_key, public_key_jkt: k.public_key_jkt, audiences: k.audiences, effective_audiences: k.audiences, max_ttl_seconds: k.max_ttl_seconds, effective_max_ttl_seconds: k.max_ttl_seconds, status, expires_at: iso(k.expires_at), revoked_at: iso(k.revoked_at), revoked_reason: k.revoked_reason, last_reported_at: null, created_at: iso(k.created_at) };
};

// ── vault data keys ──

const contextOf = (raw: unknown): Record<string, string> => {
  const o = raw as Obj;
  const entries = o && typeof o === 'object' && !Array.isArray(o) ? Object.entries(o) : [];
  if (entries.length < 1 || entries.length > 10 || entries.some(([, v]) => typeof v !== 'string')) throw bad('key_context must be 1 to 10 string labels.', 'key_context');
  return Object.fromEntries(entries.sort(([a], [z]) => (a < z ? -1 : 1))) as Record<string, string>;
};

async function kekOf(e: Engine): Promise<CryptoKey> {
  const s = st(e);
  return (s.kek ??= await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']));
}
async function wrap(e: Engine, dek: Uint8Array, context: Record<string, string>): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(JSON.stringify(context)) }, await kekOf(e), buf(dek)));
  return b64url(new Uint8Array([...iv, ...ct]));
}
async function unwrap(e: Engine, wrapped: string, context: Record<string, string>): Promise<Uint8Array> {
  const raw = unb64(wrapped);
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf(raw.slice(0, 12)), additionalData: new TextEncoder().encode(JSON.stringify(context)) }, await kekOf(e), buf(raw.slice(12))));
  } catch {
    throw new EmulatorError('FORBIDDEN', 'This data key does not unwrap under that key_context.');
  }
}
const packWrapped = (k: Obj): string => `wdk.${k.id}.${k.wrapped}`;
const dataKeyView = (k: Obj): Obj => ({ object: 'vault_data_key', id: k.id, name: k.name, key_context: k.key_context, key_provider: 'atlas', created_at: k.created_at, rewrapped_at: k.rewrapped_at, revoked_at: k.revoked_at });

export function emu5KeysProfilesHandlers(): RouteDef[] {
  const profile = (e: Engine, idOrName: string | undefined): Obj => {
    const p = st(e).profiles.get(idOrName) ?? st(e).profiles.find((x) => x.name === idOrName);
    if (!p) throw new EmulatorError('NOT_FOUND', 'Unknown signature profile.');
    return p;
  };
  const dsk = (e: Engine, id: string | undefined): Obj => {
    const k = st(e).keys.get(id);
    if (!k) throw new EmulatorError('NOT_FOUND', 'Unknown delegation signing key.');
    return k;
  };
  const dataKey = (e: Engine, id: string | undefined): Obj => {
    const k = st(e).dataKeys.get(id);
    if (!k) throw new EmulatorError('NOT_FOUND', 'Unknown vault data key.');
    return k;
  };
  const live = (k: Obj): Obj => {
    if (k.revoked_at !== null) throw new EmulatorError('CONFLICT', 'This data key was revoked and no longer unwraps.');
    return k;
  };
  return [
    // ── webhook signature profiles ──
    {
      method: 'GET',
      pattern: '/v1/webhook_signature_profiles',
      handler: (c) => ({ body: { object: 'list', data: st(c.engine).profiles.all().map((p) => profileView(c.engine, p)), has_more: false } }),
    },
    {
      method: 'POST',
      pattern: '/v1/webhook_signature_profiles',
      handler: (c) => {
        const e = c.engine;
        const f = profileFields(c.body);
        if (!f.name) throw bad('name is required.', 'name');
        if (!f.signature_header) throw bad('signature_header is required.', 'signature_header');
        if (st(e).profiles.some((p) => p.name === f.name)) throw new EmulatorError('CONFLICT', 'A signature profile with this name already exists.', 'name');
        const now = e.clock.now();
        const row = st(e).profiles.insert({ event_types: null, scheme: 't_v1_hex', legacy_header: null, legacy_scheme: null, envelope: null, keep_standard_headers: false, standard_headers_until: null, active: true, ...f, created_at: now, updated_at: now } as any);
        return { status: 201, body: profileView(e, row) };
      },
    },
    { method: 'GET', pattern: '/v1/webhook_signature_profiles/:id', handler: (c) => ({ body: profileView(c.engine, profile(c.engine, c.params.id)) }) },
    {
      method: 'PATCH',
      pattern: '/v1/webhook_signature_profiles/:id',
      handler: (c) => {
        const e = c.engine;
        const p = profile(e, c.params.id);
        const f = profileFields(c.body);
        if (f.name && f.name !== p.name && st(e).profiles.some((x) => x.name === f.name)) throw new EmulatorError('CONFLICT', 'A signature profile with this name already exists.', 'name');
        Object.assign(p, f, { updated_at: e.clock.now() });
        return { body: profileView(e, p) };
      },
    },
    {
      method: 'DELETE',
      pattern: '/v1/webhook_signature_profiles/:id',
      handler: (c) => {
        const p = profile(c.engine, c.params.id);
        st(c.engine).profiles.delete(p.id);
        return { body: { object: 'webhook_signature_profile', id: p.id, deleted: true } };
      },
    },

    // ── delegation signing keys ──
    {
      method: 'POST',
      pattern: '/v1/delegation_signing_keys',
      handler: async (c) => {
        const e = c.engine;
        const { alg, jkt } = await parseSpki(c.body.public_key);
        const aud = c.body.audiences;
        if (!Array.isArray(aud) || aud.length === 0 || aud.some((a: Obj) => typeof a?.audience !== 'string' || !Array.isArray(a.scopes) || a.scopes.some((s: unknown) => typeof s !== 'string'))) throw bad('audiences must be a non-empty list of { audience, scopes }.', 'audiences');
        const ttl = c.body.max_ttl_seconds;
        if (ttl !== undefined && (!Number.isInteger(ttl) || ttl < 30 || ttl > 300)) throw bad('max_ttl_seconds must be between 30 and 300.', 'max_ttl_seconds');
        const exp = c.body.expires_at === undefined ? null : Date.parse(String(c.body.expires_at));
        if (exp !== null && !Number.isFinite(exp)) throw bad('expires_at must be an ISO 8601 time.', 'expires_at');
        if (st(e).keys.some((k) => k.public_key_jkt === jkt && k.revoked_at === null)) throw new EmulatorError('CONFLICT', 'This public key is already registered.', 'public_key');
        const row = st(e).keys.insert({ name: c.body.name ?? null, alg, public_key: c.body.public_key, public_key_jkt: jkt, audiences: aud, max_ttl_seconds: ttl ?? null, expires_at: exp, revoked_at: null, revoked_reason: null, created_at: e.clock.now() } as any);
        return { status: 201, body: keyView(e, row) };
      },
    },
    {
      method: 'GET',
      pattern: '/v1/delegation_signing_keys',
      handler: (c) => {
        const all = c.query.get('include_revoked') === 'true';
        const rows = st(c.engine).keys.all().filter((k) => all || k.revoked_at === null);
        return { body: { object: 'list', data: rows.map((k) => keyView(c.engine, k)), has_more: false } };
      },
    },
    { method: 'GET', pattern: '/v1/delegation_signing_keys/:id', handler: (c) => ({ body: keyView(c.engine, dsk(c.engine, c.params.id)) }) },
    {
      method: 'POST',
      pattern: '/v1/delegation_signing_keys/:id/revoke',
      handler: (c) => {
        const k = dsk(c.engine, c.params.id);
        if (k.revoked_at === null) Object.assign(k, { revoked_at: c.engine.clock.now(), revoked_reason: typeof c.body.reason === 'string' ? c.body.reason : null });
        return { body: keyView(c.engine, k) };
      },
    },

    // ── vault data keys ──
    {
      method: 'POST',
      pattern: '/v1/vault/data_keys',
      handler: async (c) => {
        const e = c.engine;
        const context = contextOf(c.body.key_context);
        if (c.body.name !== undefined && c.body.name !== null && (typeof c.body.name !== 'string' || !c.body.name.trim() || c.body.name.length > 256)) throw bad('name must be a string of 1 to 256 characters.', 'name');
        const dek = crypto.getRandomValues(new Uint8Array(32));
        const row = st(e).dataKeys.insert({ name: typeof c.body.name === 'string' ? c.body.name.trim() : null, key_context: context, wrapped: await wrap(e, dek, context), created_at: e.clock.now(), rewrapped_at: null, revoked_at: null } as any);
        return { status: 201, body: { ...dataKeyView(row), algorithm: 'AES-256-GCM', wrapped_key: packWrapped(row), plaintext_key: b64(dek) } };
      },
    },
    {
      method: 'POST',
      pattern: '/v1/vault/data_keys/unwrap',
      handler: async (c) => {
        const e = c.engine;
        const context = contextOf(c.body.key_context);
        if ((c.body.wrapped_key === undefined) === (c.body.id === undefined)) throw bad('Send wrapped_key, or id, not both and not neither.', 'wrapped_key');
        let k: Obj;
        let wrapped: string;
        if (c.body.wrapped_key !== undefined) {
          const m = /^wdk\.([^.]+)\.(.+)$/.exec(String(c.body.wrapped_key));
          if (!m) throw bad('wrapped_key is not a wrapped data key.', 'wrapped_key');
          k = live(dataKey(e, m[1]));
          wrapped = m[2]!;
        } else {
          k = live(dataKey(e, String(c.body.id)));
          wrapped = k.wrapped;
        }
        return { body: { object: 'vault_data_key_plaintext', id: k.id, plaintext_key: b64(await unwrap(e, wrapped, context)) } };
      },
    },
    {
      method: 'GET',
      pattern: '/v1/vault/data_keys',
      handler: (c) => {
        const page = paginate(st(c.engine).dataKeys.all(), pageOf(c));
        return { body: { object: 'list', data: page.data.map(dataKeyView), has_more: page.has_more, next_cursor: page.next_cursor } };
      },
    },
    { method: 'GET', pattern: '/v1/vault/data_keys/:id', handler: (c) => ({ body: dataKeyView(dataKey(c.engine, c.params.id)) }) },
    {
      method: 'POST',
      pattern: '/v1/vault/data_keys/:id/rewrap',
      handler: async (c) => {
        const e = c.engine;
        const context = contextOf(c.body.key_context);
        const k = live(dataKey(e, c.params.id));
        const dek = await unwrap(e, k.wrapped, context);
        k.wrapped = await wrap(e, dek, context);
        k.rewrapped_at = e.clock.now();
        return { body: { ...dataKeyView(k), wrapped_key: packWrapped(k) } };
      },
    },
    {
      method: 'DELETE',
      pattern: '/v1/vault/data_keys/:id',
      handler: (c) => {
        const k = dataKey(c.engine, c.params.id);
        if (k.revoked_at === null) k.revoked_at = c.engine.clock.now();
        return { body: dataKeyView(k) };
      },
    },
  ];
}
