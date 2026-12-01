import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { sameEvents } from '../webhook-presets';
import { tmpdir } from 'node:os';
import { dirname, extname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { list, str, type ParsedArgs, type Values } from '../args';
import { createConfigHttp, isNotFound, type ConfigHttp, type UnknownFieldsNotice } from '../config-http';

/** A resource the target instance's API predates reads as absent, not as a failed export. */
async function orNotFound<T, F>(p: Promise<T>, fallback: F): Promise<T | F> {
  try {
    return await p;
  } catch (err) {
    if (isNotFound(err)) return fallback;
    throw err;
  }
}
import type { RunContext } from '../context';
import { CliError } from '../errors';
import {
  canonicalize,
  deepEqual,
  deserialize,
  serialize,
  type Format,
  type Json,
} from '../serialize';
import { AtlasApiError, DEFAULT_API_URL } from '@atlasauth/backend';
import { registeredConfigTypes } from './config-types';
import {
  applyRequires,
  fetchConfigLimits,
  resolveCodeFiles,
  runPreflight,
  setKeysOf,
  sortSets,
  switchableHttp,
  validateAgainstLimits,
  type PreflightReport,
} from './config-rollout';
import { CLIENT_ONLY_KEYS, configJsonSchema } from './config-types/schema';
import { BRANDING_KEY_TREE, type KeyTree } from './config-types/branding-keys';
import { EMAIL_PROVIDER_FIX, envApiUrl, resolveAuth } from './shared';
import { configHistory } from './config-history';
import { getVersion } from '../version';
import { signupUsabilityError } from './signup-usable';
import { parseDotenv, productDir, renderDotenv, writeSecretFile } from '../secrets';
import { REDACTED, isPlaceholder, isSecretKey, redactDeep, rememberResolved, revealingSecrets } from '../redact';

// ───────────────────────────── resource model ─────────────────────────────

/** A config document ready for disk / comparison: a plain, redacted JSON value. */
type Config = Json;

const BRANDING_ALIASES: Record<string, string> = { favicon: 'faviconUrl', favicon_url: 'faviconUrl', account_portal: 'accountPortal' };
/** Rename branding aliases to the names the API reads back (the canonical name wins when both are set). */
export function brandingAliases(c: Config): Config {
  if (!c || typeof c !== 'object' || Array.isArray(c)) return c;
  const out: Record<string, Json> = { ...(c as Record<string, Json>) };
  for (const [alias, name] of Object.entries(BRANDING_ALIASES)) {
    if (!(alias in out)) continue;
    if (!(name in out)) out[name] = out[alias] === '' ? null : out[alias]!;
    delete out[alias];
  }
  return out;
}

/** One live resource: its natural key, its redacted projection, and its API id. */
export interface LiveEntry {
  key: string;
  config: Config;
  /** The server id/name used to address an update or delete. */
  id: string;
  /** Owned by a connected platform (its id): listed apart, never diffed, pruned or exported. */
  managedBy?: string;
  /** Created by a developer's own Atlas user (owner `user_…`) or by code at runtime (an external ref): left out of the diff unless declared or `--include-owned`. */
  owned?: boolean;
  /** The `external_ref` a client was created with: matched before the name, which a strict type never matches. */
  ref?: string;
}

/**
 * A collection resource — many instances addressed by a natural key (a name, a
 * slug, a url). The engine lists live entries, matches them to the desired file
 * by key, and applies the create / update / delete the diff implies.
 */
export interface CollectionSpec {
  kind: 'collection';
  type: string;
  /** Natural key of a desired config read from a file (must match LiveEntry.key). */
  keyOf(config: Config): string;
  /** A file entry's `id` matches the live entry with that id before the key does (a rename is an update); the `id` is not part of the config. */
  matchById?: boolean;
  /** Match by id, then `external_ref`; never by name unless `--match-by-name` (deprecated). A name-only hit plans a create and a warning. */
  strictMatch?: boolean;
  fetchLive(http: ConfigHttp): Promise<LiveEntry[]>;
  create(http: ConfigHttp, config: Config): Promise<void>;
  /** Apply an update to an existing resource; omit when the resource is immutable. */
  update?(http: ConfigHttp, live: LiveEntry, config: Config): Promise<void>;
  /** Delete an existing resource (only ever called under `--prune`); omit when unsupported. */
  remove?(http: ConfigHttp, live: LiveEntry): Promise<void>;
  /** Every key a file may set: what export writes plus what only goes in (a secret). */
  fileKeys: readonly string[];
  /** The live side shows a set secret as "(secret set)", so an absent one really is unset. */
  reportsSecrets?: boolean;
  /** Keys the server fills with a default: no drift when the file leaves them out, even under --prune. */
  defaulted?: readonly string[];
  /** Keys the API takes but never returns: a file value cannot be compared. */
  writeOnly?: readonly string[];
  /** `false`: live entries missing from the file are deleted only when named with `--prune-type <type>`, never by a bare `--prune`. */
  prune?: false;
  /** Ask the API whether the file's secret differs from the stored one; null when it cannot say. */
  secretChanged?(http: ConfigHttp, live: LiveEntry, config: Config): Promise<boolean | null>;
  /** Return the live config with any field that is equivalent to the file's value set to the file's value, so it is not drift. */
  align?(live: Config, desired: Config): Config;
  /** Advice about a desired entry, shown with the plan. */
  warnings?(config: Config, live: Config | undefined): string[];
  /** Local format errors in a desired entry, with `${VAR}` resolved. Never put a secret's value in one. */
  validate?(config: Config): string[];
}

/** A singleton resource — exactly one document per instance (the instance config, a schema). */
export interface SingletonSpec {
  kind: 'singleton';
  type: string;
  /** The current document, or null when none is set (a 404). */
  fetchLive(http: ConfigHttp): Promise<Config | null>;
  apply(http: ConfigHttp, config: Config, opts: ApplyOpts): Promise<void>;
  /**
   * Bring the live and the desired document to one comparable (and printable)
   * shape: both forms of an origin list, a secret shown as "(secret set)". Only
   * the comparison and the plan output use it; apply always sends the file as written.
   */
  normalize?(config: Config): Config;
  /** Adjust the live document (already trimmed to the keys the file sets) before comparing, given the desired one. */
  align?(live: Config, desired: Config): Config;
  /** Local format errors in the desired document, with `${VAR}` resolved. */
  validate?(config: Config): string[];
  /** Every top-level key a file may set; omit for a document the server validates itself. */
  fileKeys?: readonly string[];
  /** The write is a partial patch: a key the file omits is never removed, so --prune must not show it as a change (an explicit null still unsets). */
  partialWrite?: boolean;
  /** Allowed keys inside a top-level object key. */
  nestedKeys?: Record<string, readonly string[]>;
  /** Every allowed key at every depth (replaces `fileKeys` / `nestedKeys` for the unknown-key check). */
  keyTree?: KeyTree;
  /** The live side shows a set secret as "(secret set)", so an absent one really is unset. */
  reportsSecrets?: boolean;
}

/** Flags that reach a singleton's apply. */
interface ApplyOpts {
  /** Enable a hook even when its test call fails (`?force=true`). */
  forceHook: boolean;
}

/** The refusal `rotate_secret` answers when the secret is the one already stored. */
const isSameSecretRefusal = (err: unknown) => err instanceof AtlasApiError && err.status === 422 && /must differ/.test(err.message);

export type ResourceSpec = CollectionSpec | SingletonSpec;

// ───────────────────────────── small helpers ─────────────────────────────

/** GET a `{ data: [...] }` list envelope, tolerating an absent/garbled body. */
async function listData<T>(http: ConfigHttp, path: string): Promise<T[]> {
  const res = await http.get<{ data?: T[] }>(path);
  return Array.isArray(res?.data) ? res.data : [];
}

/** Build a config object from a row, keeping only the named keys and dropping null/undefined. */
function pick<T extends Record<string, unknown>>(row: T, keys: readonly string[]): Config {
  const out: Record<string, Json> = {};
  for (const k of keys) {
    const v = row[k];
    if (v === null || v === undefined) continue;
    out[k] = v as Json;
  }
  return out;
}

/**
 * The write body: strip null/undefined. On a PATCH (`keepNull`) an explicit file
 * `null` is kept so it clears a nullable field; an absent key stays unmanaged.
 */
function compact(config: Config, keepNull = false): Record<string, Json> {
  const out: Record<string, Json> = {};
  if (config && typeof config === 'object' && !Array.isArray(config)) {
    for (const [k, v] of Object.entries(config)) {
      if (v === undefined || (v === null && !keepNull)) continue;
      out[k] = v;
    }
  }
  return out;
}

/** `owner` is an Atlas user id for a developer's own app; `external_ref` marks one a customer's code created. */
export function isOwnedClient(r: Record<string, unknown>): boolean {
  return (typeof r.owner === 'string' && r.owner.startsWith('user_')) || (typeof r.external_ref === 'string' && r.external_ref !== '');
}

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

// ───────────────────────────── the registry ─────────────────────────────

/**
 * The email / SMS provider singleton (`/v1/messaging_providers/<channel>`). Secrets
 * (api_key, auth_token, …) are write-only: the live side shows "(secret set)".
 */
function messagingProviderSpec(channel: 'email' | 'sms' | 'push'): SingletonSpec {
  const path = `/v1/messaging_providers/${channel}`;
  return {
    kind: 'singleton',
    type: `${channel}_provider`,
    async fetchLive(http) {
      let p: Record<string, unknown>;
      try {
        p = await http.get<Record<string, unknown>>(path);
      } catch (err) {
        if (isNotFound(err)) return null;
        throw err;
      }
      if (!p || p.configured === false) return null;
      const config: Record<string, Json> = { ...obj((p.config ?? null) as Json) };
      const set = obj((p.secrets_set ?? null) as Json);
      const names = Array.isArray(p.secrets_set) ? (p.secrets_set as string[]) : Object.keys(set).filter((k) => set[k] === true);
      // The server sends the first 8 hex of sha256(value) per set secret: compare, instead of a blind "cannot be detected".
      const fps = obj((p.secret_fingerprints ?? null) as Json);
      for (const k of names) config[k] = typeof fps[k] === 'string' && /^[0-9a-f]{8}$/.test(fps[k] as string) ? fpMark(fps[k] as string) : SECRET_SET;
      return pick({ ...p, config }, channel === 'push' ? ['transport', 'config'] : ['transport', 'from_address', 'config']);
    },
    async apply(http, config) {
      await http.put(path, compact(withoutMarkers(config)));
    },
    fileKeys: channel === 'email' ? ['transport', 'from_address', 'mode', 'config'] : channel === 'push' ? ['transport', 'config'] : ['transport', 'from_address', 'config'],
    validate(config) {
      const sid = obj(obj(config).config ?? null).messaging_service_sid;
      return channel === 'sms' && typeof sid === 'string' && sid !== '' && !/^MG[0-9a-fA-F]{32}$/.test(sid)
        ? ['sms_provider config.messaging_service_sid must be MG followed by 32 hex characters.']
        : [];
    },
    reportsSecrets: true,
  };
}


/**
 * The single source of truth for what `atlas config` round-trips — the same
 * resource set the Terraform provider manages. Each entry maps a resource type
 * to its list/create/update/delete endpoints and its redacted projection.
 * SECRETS ARE NEVER PART OF A PROJECTION: the management API never returns them
 * on a read, so they never reach disk; a credential that must be (re)written is
 * supplied at import time via a `${ENV_VAR}` placeholder in the file.
 */
function registry(): ResourceSpec[] {
  const specs: ResourceSpec[] = [
    // 0. Email provider — first, because email sign-in strategies need one. Secrets
    //    (api_key, …) are write-only: the live side shows "(secret set)", never a value.
    messagingProviderSpec('email'),
    // 0b. SMS provider — same shape as the email provider, minus `mode`.
    messagingProviderSpec('sms'),
    // 0c. Push provider (apns_fcm | expo) — APNS/FCM/Expo credentials are write-only secrets.
    messagingProviderSpec('push'),

    // 1. Instance config (auth_config + allowed origins) — the §9.3 singleton.
    {
      kind: 'singleton',
      type: 'instance',
      fileKeys: ['allowed_origins', 'auth_config'],
      // PATCH /v1/instance is partial: omitted keys (including the server's own defaults) are never removed.
      partialWrite: true,
      async fetchLive(http) {
        const inst = await http.get<{ allowed_origins?: Json; allowed_origin_integrations?: Json; auth_config?: Json }>('/v1/instance');
        const hints = obj(inst.allowed_origin_integrations ?? null);
        const origins = originStrings(inst.allowed_origins ?? []).map((o): Json => (hints[o] ? { origin: o, integration: hints[o]! } : o));
        return { allowed_origins: origins, auth_config: stripOriginIntegrations(inst.auth_config ?? {}) };
      },
      async apply(http, config) {
        const c = compact(config);
        // Integration hints live in auth_config.originIntegrations server-side and a
        // write replaces auth_config, so carry the live hints over for any origin the
        // file names as a plain string (the plan ignores hints the file does not set).
        const live = await http.get<{ allowed_origin_integrations?: Json; auth_config?: Json }>('/v1/instance');
        const liveHints = obj(live.allowed_origin_integrations ?? null);
        const authConfig: Record<string, Json> = stripOriginIntegrations(c.auth_config ?? {});
        const body: Record<string, Json> = { auth_config: authConfig };
        if (c.allowed_origins !== undefined) {
          // A file without allowed_origins leaves the live origins alone (a partial
          // document, e.g. one produced by `atlas migrate better-auth config`).
          body.allowed_origins = (Array.isArray(c.allowed_origins) ? c.allowed_origins : []).map((e): Json =>
            typeof e === 'string' && liveHints[e] ? { origin: e, integration: liveHints[e]! } : e,
          );
        } else {
          const kept = obj(live.auth_config ?? null).originIntegrations;
          if (kept !== undefined) authConfig.originIntegrations = kept;
        }
        await http.patch('/v1/instance', body);
      },
      normalize(c) {
        const d = obj(c);
        const hints: Record<string, Json> = {};
        for (const e of Array.isArray(d.allowed_origins) ? d.allowed_origins : []) {
          const o = obj(e);
          if (o.integration) hints[String(o.origin)] = o.integration;
        }
        const out: Record<string, Json> = {};
        if (d.allowed_origins !== undefined) out.allowed_origins = originStrings(d.allowed_origins);
        if (Object.keys(hints).length) out.allowed_origin_integrations = hints;
        if (d.auth_config !== undefined) out.auth_config = stripOriginIntegrations(d.auth_config);
        return out;
      },
    },

    // 2. Org settings schema (P1-5) — a singleton JSON Schema; 404 when unset.
    {
      kind: 'singleton',
      type: 'org_settings_schema',
      fileKeys: ['schema'],
      async fetchLive(http) {
        try {
          const s = await http.get<{ schema?: Json }>('/v1/organization_settings_schema');
          return { schema: s.schema ?? {} };
        } catch (err) {
          if (isNotFound(err)) return null;
          throw err;
        }
      },
      async apply(http, config) {
        const c = compact(config);
        await http.put('/v1/organization_settings_schema', { schema: c.schema ?? {} });
      },
    },

    // 3. Redirect URL allowlist — key = the (normalised) url; immutable, so no update.
    {
      kind: 'collection',
      type: 'redirect_urls',
      fileKeys: ['url'],
      keyOf: (c) => String(obj(c).url ?? ''),
      async fetchLive(http) {
        const rows = await listData<{ id: string; url: string }>(http, '/v1/redirect_urls');
        return rows.map((r) => ({ key: r.url, id: r.id, config: pick(r, ['url']) }));
      },
      async create(http, config) {
        await http.post('/v1/redirect_urls', { url: obj(config).url });
      },
      async remove(http, live) {
        await http.delete(`/v1/redirect_urls/${enc(live.id)}`);
      },
    },

    // 4. OAuth clients (first-party / M2M apps) — key = name.
    {
      kind: 'collection',
      type: 'oauth_clients',
      fileKeys: ['id', ...OAUTH_CLIENT_KEYS, ...OAUTH_CLIENT_WRITE_KEYS],
      matchById: true,
      strictMatch: true,
      keyOf: (c) => String(obj(c).name ?? ''),
      async fetchLive(http) {
        const rows = await listData<Record<string, unknown>>(http, '/v1/oauth_clients');
        return rows.map((r) => ({
          key: String(r.name ?? ''),
          id: String(r.id ?? ''),
          owned: isOwnedClient(r),
          ref: typeof r.external_ref === 'string' && r.external_ref ? r.external_ref : undefined,
          config: pick(r, OAUTH_CLIENT_KEYS),
        }));
      },
      async create(http, config) {
        await http.post('/v1/oauth_clients', compact(config));
      },
      async update(http, live, config) {
        await http.patch(`/v1/oauth_clients/${enc(live.id)}`, compact(config, true));
      },
      async remove(http, live) {
        await http.delete(`/v1/oauth_clients/${enc(live.id)}`);
      },
    },

    // 4b. Hooks — after the clients. before_user_create: url, timeout_ms, fail_closed,
    //     enabled; the signing secret is write-only ("(secret set)").
    {
      kind: 'singleton',
      type: 'hooks',
      async fetchLive(http) {
        let h: Record<string, unknown>;
        try {
          h = await http.get<Record<string, unknown>>('/v1/instance/hooks/before_user_create');
        } catch (err) {
          if (isNotFound(err)) return null;
          throw err;
        }
        if (!h || (h.url == null && h.enabled !== true)) return null;
        const bu = pick(h, ['url', 'timeout_ms', 'fail_closed', 'enabled']) as Record<string, Json>;
        if (h.pending === true) bu.enabled = 'pending';
        if (h.signing_secret_set === true) bu.signing_secret = SECRET_SET;
        return { before_user_create: bu };
      },
      async apply(http, config, opts) {
        const bu = compact(obj(withoutMarkers(config)).before_user_create ?? {}, true);
        if (Object.keys(bu).length === 0) return;
        try {
          await http.patch(`/v1/instance/hooks/before_user_create${opts.forceHook ? '?force=true' : ''}`, bu);
        } catch (err) {
          const refused = err instanceof AtlasApiError && err.status === 409 ? err.errors.find((e) => e.code === 'HOOK_TEST_FAILED') : undefined;
          if (refused) {
            throw new CliError(
              `hooks.before_user_create: the change was refused because the hook test call failed (HOOK_TEST_FAILED): ${refused.message} ` +
                'The hook was left as it was. Deploy the route, or pass --force-hook to apply it anyway.',
            );
          }
          throw err;
        }
      },
      // `enabled: pending` is satisfied by a hook that is pending OR already live (the check passed since).
      align(live, desired) {
        const want = obj((obj(desired).before_user_create ?? {}) as Config);
        const have = obj((obj(live).before_user_create ?? {}) as Config);
        return want.enabled === 'pending' && have.enabled === true ? { ...obj(live), before_user_create: { ...have, enabled: 'pending' } } : live;
      },
      fileKeys: ['before_user_create'],
      nestedKeys: { before_user_create: ['url', 'timeout_ms', 'fail_closed', 'enabled', 'signing_secret'] },
      reportsSecrets: true,
    },

    // 5. Social / enterprise OAuth providers — key = the catalog provider slug.
    {
      kind: 'collection',
      type: 'oauth_providers',
      fileKeys: [...OAUTH_PROVIDER_KEYS, 'client_secret', 'values', 'settings'],
      validate(config) {
        const { provider, mode, settings } = obj(config);
        const out: string[] = [];
        const sharedKeys = obj(config).use_shared_dev_credentials;
        if (sharedKeys !== undefined && typeof sharedKeys !== 'boolean' && !hasPlaceholder(sharedKeys)) {
          out.push(`oauth_providers ${String(provider)}: use_shared_dev_credentials must be true or false.`);
        }
        if (sharedKeys === true && (obj(config).client_id !== undefined || obj(config).client_secret !== undefined || obj(config).values !== undefined)) {
          out.push(`oauth_providers ${String(provider)}: use_shared_dev_credentials: true cannot be combined with your own client_id / client_secret / values (development instances only).`);
        }
        if (!(mode === undefined || mode === 'native' || mode === 'redirect' || mode === 'app_only' || hasPlaceholder(mode))) {
          out.push(`oauth_providers ${String(provider)}: mode must be native, redirect or app_only, got ${JSON.stringify(mode)}.`);
        }
        const nci = settings && typeof settings === 'object' && !Array.isArray(settings) ? (settings as Record<string, Json>).native_client_ids : undefined;
        if (nci !== undefined && nci !== null && typeof nci !== 'string' && !(Array.isArray(nci) && nci.every((x) => typeof x === 'string'))) {
          out.push(`oauth_providers ${String(provider)}: settings.native_client_ids must be a string or a list of strings.`);
        }
        return out;
      },
      // A comma string and a list (any order) of native_client_ids are the same audiences.
      align(live, desired) {
        const want = nativeIds(obj(obj(desired).settings ?? null).native_client_ids);
        const l = obj(live);
        const ls = obj(l.settings ?? null);
        if (want === null) return live;
        // An empty list is satisfied by a provider with none stored.
        const have = ls.native_client_ids === undefined ? [] : nativeIds(ls.native_client_ids);
        if (have === null || [...have].sort().join('\n') !== [...want].sort().join('\n')) return live;
        return { ...l, settings: { ...ls, native_client_ids: obj(obj(desired).settings ?? null).native_client_ids! } };
      },
      reportsSecrets: true,
      defaulted: ['mode', 'use_shared_dev_credentials'],
      writeOnly: ['values'],
      warnings(config, live) {
        const c = obj(config);
        const lv = obj(live ?? null);
        const inFile = typeof c.client_secret === 'string' && c.client_secret !== '';
        const out: string[] = [];
        if (c.mode === 'redirect' && !inFile && !lv.client_secret) {
          out.push(`oauth_providers ${String(c.provider)}: mode redirect needs a client_secret, and neither the file nor the instance has one.`);
        }
        if ((c.mode ?? lv.mode) === 'native' && inFile) {
          out.push(`oauth_providers ${String(c.provider)}: secret unused in native mode. Remove client_secret, or set mode: redirect.`);
        }
        return out;
      },
      keyOf: (c) => String(obj(c).provider ?? ''),
      async fetchLive(http) {
        const rows = await listData<Record<string, unknown>>(http, '/v1/oauth_providers');
        return rows
          .filter((r) => r.configured === true || r.use_shared_dev_credentials === true)
          .map((r) => ({
            key: String(r.provider ?? ''),
            id: String(r.provider ?? ''),
            config: {
              ...obj(pick(r, OAUTH_PROVIDER_KEYS)),
              ...(() => {
                const settings: Record<string, Json> = { ...obj((r.setting_values ?? null) as Json) };
                if (Array.isArray(r.native_client_ids) && r.native_client_ids.length) settings.native_client_ids = r.native_client_ids as Json;
                return Object.keys(settings).length ? { settings } : {};
              })(),
              ...(r.has_secret === true ? { client_secret: SECRET_SET } : {}),
            } as Json,
          }));
      },
      create: putProvider,
      update: (http, _live, config) => putProvider(http, config),
      async remove(http, live) {
        await http.delete(`/v1/oauth_providers/${enc(live.id)}`);
      },
    },

    // 5b. Custom (generic) OAuth 2.0 / OIDC login providers — key = provider_key.
    {
      kind: 'collection',
      type: 'custom_oauth_providers',
      fileKeys: [...CUSTOM_PROVIDER_KEYS, ...CUSTOM_PROVIDER_WRITE_KEYS],
      reportsSecrets: true,
      keyOf: (c) => String(obj(c).provider_key ?? ''),
      async fetchLive(http) {
        const rows = await listData<Record<string, unknown>>(http, '/v1/custom_oauth_providers');
        return rows.map((r) => ({
          key: String(r.provider_key ?? ''),
          id: String(r.id ?? ''),
          config: { ...obj(pick(r, [...CUSTOM_PROVIDER_KEYS, ...CUSTOM_PROVIDER_WRITE_KEYS.filter((k) => k !== 'client_secret')])), ...(r.has_secret === true ? { client_secret: SECRET_SET } : {}) },
        }));
      },
      async create(http, config) {
        await http.post('/v1/custom_oauth_providers', compact(config));
      },
      async update(http, live, config) {
        const body = compact(config, true);
        delete body.provider_key; // immutable
        await http.patch(`/v1/custom_oauth_providers/${enc(live.id)}`, body);
      },
      async remove(http, live) {
        await http.delete(`/v1/custom_oauth_providers/${enc(live.id)}`);
      },
    },

    // 6. Resource servers (API audiences) — key = identifier.
    {
      kind: 'collection',
      type: 'resource_servers',
      fileKeys: [...RESOURCE_SERVER_KEYS, ...RESOURCE_SERVER_SETTINGS],
      keyOf: (c) => String(obj(c).identifier ?? ''),
      async fetchLive(http) {
        const rows = await listData<Record<string, unknown>>(http, '/v1/resource_servers');
        return rows.map((r) => ({
          key: String(r.identifier ?? ''),
          id: String(r.id ?? ''),
          config: pick(r, [...RESOURCE_SERVER_KEYS, ...RESOURCE_SERVER_SETTINGS]),
        }));
      },
      async create(http, config) {
        const body = compact(config);
        delete body.signing_alg; // read-only (reported, not settable)
        await http.post('/v1/resource_servers', body);
      },
      async update(http, live, config) {
        const body = compact(config, true);
        delete body.identifier; // immutable
        delete body.signing_alg; // read-only
        await http.patch(`/v1/resource_servers/${enc(live.id)}`, body);
      },
      async remove(http, live) {
        await http.delete(`/v1/resource_servers/${enc(live.id)}`);
      },
    },

    // 6b. Scope catalogue — the whole list is replaced on write (PUT /v1/instance/scopes).
    {
      kind: 'singleton',
      type: 'scopes',
      // `confirm_empty` only says "I mean to remove every scope"; it is never sent.
      fileKeys: ['scopes', 'confirm_empty'],
      align(live, desired) {
        const d = obj(desired);
        const base = obj(d.confirm_empty === undefined ? live : { ...obj(live), confirm_empty: d.confirm_empty });
        // A key the file leaves out means "the default": a live scope holding that default is not a change.
        const wanted = new Map(asArray(d.scopes ?? []).map((e) => [String(obj(e).name ?? ''), obj(e)] as const));
        const scopes = asArray(base.scopes ?? []).map((e) => {
          const l: Record<string, Json> = { ...obj(e) };
          const w = wanted.get(String(l.name ?? ''));
          if (w) for (const [k, def] of SCOPE_DEFAULTS) if (!(k in w) && l[k] === def) delete l[k];
          return l;
        });
        return { ...base, scopes };
      },
      validate(config) {
        // The API refuses over-length text (it never cuts it); say so before apply.
        const limits: Array<[string, number]> = [['description', SCOPE_DESCRIPTION_MAX], ['label', SCOPE_LABEL_MAX]];
        // The whole list is replaced on write: a missing or empty list must never be read as "no scopes".
        const list = obj(config).scopes;
        if (!Array.isArray(list)) return ['scopes: the file must be a mapping with a `scopes:` list (a bare list or a missing `scopes:` would wipe the catalogue).'];
        const out: string[] = [];
        if (list.length === 0 && obj(config).confirm_empty !== true) out.push('scopes: an empty list removes every scope; add `confirm_empty: true` to confirm it.');
        asArray(obj(config).scopes ?? []).forEach((entry, i) => {
          const scope = obj(entry);
          const name = String(scope.name ?? `#${i + 1}`);
          for (const [field, max] of limits) {
            const value = scope[field];
            const texts: Array<[string, unknown]> =
              typeof value === 'string' ? [[field, value]] : Object.entries(obj(value as Json)).map(([locale, v]) => [`${field}.${locale}`, v]);
            for (const [path, text] of texts) {
              if (typeof text === 'string' && text.length > max) out.push(`scopes '${name}': ${path} is ${text.length} characters; the limit is ${max}.`);
            }
          }
        });
        return out;
      },
      async fetchLive(http) {
        const rows = await orNotFound(listData<Record<string, unknown>>(http, '/v1/instance/scopes'), []);
        if (rows.length === 0) return null;
        return { scopes: rows.map((r) => pick(r, ['name', 'label', 'description', 'sensitive', 'requires_verified_client', 'requires_client_level', 'owner_exempt', 'optional'])) };
      },
      async apply(http, config) {
        const scopes = obj(config).scopes;
        if (!Array.isArray(scopes)) throw new CliError('scopes: refusing to replace the catalogue without a `scopes:` list.');
        await http.put('/v1/instance/scopes', { scopes });
      },
    },

    // 7. JWT templates — key = name; claims is a flat template map, settings the lifetime/audience/algorithm.
    //    settings.signing_secret (HS256) is write-only: live shows "(secret set)", never a value.
    {
      kind: 'collection',
      type: 'jwt_templates',
      fileKeys: ['name', 'claims', 'settings'],
      reportsSecrets: true,
      keyOf: (c) => String(obj(c).name ?? ''),
      async fetchLive(http) {
        const rows = await listData<{ name: string; claims: Json; settings?: Record<string, Json> }>(http, '/v1/jwt_templates');
        return rows.map((r) => {
          const settings: Record<string, Json> = pick(r.settings ?? {}, ['lifetime_seconds', 'audience', 'algorithm']) as Record<string, Json>;
          if (r.settings?.has_signing_secret) settings.signing_secret = SECRET_SET;
          return {
            key: r.name,
            id: r.name,
            config: { name: r.name, claims: r.claims ?? {}, ...(Object.keys(settings).length ? { settings } : {}) },
          };
        });
      },
      async create(http, config) {
        const c = obj(config);
        await http.post('/v1/jwt_templates', { name: c.name, claims: c.claims ?? {}, ...(c.settings ? { settings: jwtSettingsBody(c.settings) } : {}) });
      },
      async update(http, live, config) {
        const c = obj(config);
        await http.patch(`/v1/jwt_templates/${enc(live.id)}`, { claims: c.claims ?? {}, ...(c.settings ? { settings: jwtSettingsBody(c.settings) } : {}) });
      },
      async remove(http, live) {
        await http.delete(`/v1/jwt_templates/${enc(live.id)}`);
      },
    },

    // 7b. Custom permissions — key = key. Before roles, which grant them. System ones skipped.
    {
      kind: 'collection',
      type: 'permissions',
      fileKeys: PERMISSION_KEYS,
      keyOf: (c) => String(obj(c).key ?? ''),
      async fetchLive(http) {
        const rows = await listData<Record<string, unknown>>(http, '/v1/permissions');
        return rows
          .filter((r) => r.is_system !== true)
          .map((r) => ({ key: String(r.key ?? ''), id: String(r.id ?? ''), config: pick(r, PERMISSION_KEYS) }));
      },
      async create(http, config) {
        await http.post('/v1/permissions', compact(config));
      },
      async update(http, live, config) {
        const c = obj(config);
        await http.patch(`/v1/permissions/${enc(live.id)}`, { name: c.name, description: c.description ?? null, ...(c.implies !== undefined ? { implies: c.implies } : {}) });
      },
      async remove(http, live) {
        await http.delete(`/v1/permissions/${enc(live.id)}`);
      },
    },

    // 8. Roles — key = key; label via PATCH, permission set via PUT. System roles skipped.
    {
      kind: 'collection',
      type: 'roles',
      fileKeys: [...ROLE_KEYS, 'visibility'],
      keyOf: (c) => String(obj(c).key ?? ''),
      async fetchLive(http) {
        const rows = await listData<Record<string, unknown>>(http, '/v1/roles');
        return rows
          .filter((r) => r.is_system !== true)
          .map((r) => ({
            key: String(r.key ?? ''),
            id: String(r.id ?? ''),
            config: pick(r, ROLE_KEYS),
          }));
      },
      async create(http, config) {
        await http.post('/v1/roles', compact(config));
      },
      async update(http, live, config) {
        const c = obj(config);
        await http.patch(`/v1/roles/${enc(live.id)}`, {
          name: c.name,
          description: c.description ?? null,
        });
        await http.put(`/v1/roles/${enc(live.id)}/permissions`, {
          permissions: Array.isArray(c.permissions) ? c.permissions : [],
        });
      },
      async remove(http, live) {
        await http.delete(`/v1/roles/${enc(live.id)}`);
      },
    },

    // 9. Webhook endpoints — key = url.
    {
      kind: 'collection',
      type: 'webhook_endpoints',
      fileKeys: [...WEBHOOK_KEYS, 'secret'],
      // A row saved with an expanded list equals a file that names the preset.
      align(live, desired) {
        const l = obj(live).enabled_events;
        const d = obj(desired).enabled_events;
        const strs = (x: Json | undefined): x is string[] => Array.isArray(x) && x.every((e) => typeof e === 'string');
        const base = strs(l) && strs(d) && sameEvents(l, d) ? { ...obj(live), enabled_events: d } : obj(live);
        // `active: golive` is never a difference: golive owns the switch.
        return obj(desired).active === 'golive' ? { ...base, active: 'golive' } : base;
      },
      // `active: golive`: off until `atlas golive` passes a test delivery, then never diffed or reverted.
      warnings(config, live) {
        const c = obj(config);
        if (c.active !== false || obj(live ?? {}).active !== true) return [];
        return [`webhook_endpoints ${String(c.url)}: the file says active: false but the endpoint is active (atlas golive activates endpoints after a test delivery), so apply would switch it off. Write active: golive to leave it to golive.`];
      },
      validate(config) {
        const { url, secret, active } = obj(config);
        if (active !== undefined && typeof active !== 'boolean' && active !== 'golive') {
          return [`webhook_endpoints ${String(url)}: active must be true, false or golive (off until atlas golive passes a test delivery).`];
        }
        if (secret === undefined || secret === null || hasPlaceholder(secret)) return [];
        if (typeof secret === 'string' && WEBHOOK_SECRET.test(secret)) return [];
        return [`webhook_endpoints ${String(url)}: secret must start with "whsec_" followed by 32 to 256 characters (letters, digits, + / = _ -). Omit it and Atlas generates one.`];
      },
      // A dry-run rotation tells a new secret from the stored one without revealing either.
      async secretChanged(http, live, config) {
        try {
          await http.post(`/v1/webhook_endpoints/${enc(live.id)}/rotate_secret?dry_run=true`, { secret: obj(config).secret });
          return true;
        } catch (err) {
          return isSameSecretRefusal(err) ? false : null;
        }
      },
      keyOf: (c) => String(obj(c).url ?? ''),
      async fetchLive(http) {
        const rows = await listData<Record<string, unknown>>(http, '/v1/webhook_endpoints');
        return rows.map((r) => ({
          key: String(r.url ?? ''),
          id: String(r.id ?? ''),
          config: pick(r, WEBHOOK_KEYS),
          // Sign-up forwarding endpoints (`atlas integrations forwarding`) carry no managed_by but are not config-as-code's: never planned, never pruned.
          ...(typeof r.managed_by === 'string' && r.managed_by
            ? { managedBy: r.managed_by }
            : typeof r.description === 'string' && r.description.startsWith('Sign-up forwarding to ')
              ? { managedBy: 'integration_forwarding' }
              : {}),
        }));
      },
      async create(http, config) {
        const c = obj(config);
        await http.post('/v1/webhook_endpoints', {
          url: c.url,
          enabled_events: c.enabled_events ?? [],
          // Sent on create so a paused endpoint is never live, even briefly.
          ...(typeof c.active === 'boolean' ? { active: c.active } : c.active === 'golive' ? { active: false } : {}),
          ...(typeof c.secret === 'string' ? { secret: c.secret } : {}),
          ...(Array.isArray(c.signature_versions) ? { signature_versions: c.signature_versions } : {}),
          ...(c.filters !== undefined ? { filters: c.filters } : {}),
          ...(c.max_rps !== undefined ? { max_rps: c.max_rps } : {}),
          ...(c.include_private_membership !== undefined ? { include_private_membership: c.include_private_membership } : {}),
          ...(typeof c.external_ref === 'string' ? { external_ref: c.external_ref } : {}),
        });
      },
      async update(http, live, config) {
        // PATCH leaves the signing secret alone; only rotate_secret changes it.
        // external_ref is the idempotency key of the create: it is never re-sent.
        const { secret, external_ref: _ref, ...withActive } = obj(config);
        const { active, ...noActive } = withActive;
        const rest = active === 'golive' ? noActive : withActive;
        await http.patch(`/v1/webhook_endpoints/${enc(live.id)}`, compact(rest, true));
        if (typeof secret !== 'string' || !secret) return;
        try {
          await http.post(`/v1/webhook_endpoints/${enc(live.id)}/rotate_secret`, { secret });
        } catch (err) {
          if (!isSameSecretRefusal(err)) throw err;
        }
      },
      async remove(http, live) {
        await http.delete(`/v1/webhook_endpoints/${enc(live.id)}`);
      },
    },

    // 10. SSO connections — key = a stable identifier derived from the connection.
    {
      kind: 'collection',
      type: 'sso_connections',
      fileKeys: [...SSO_KEYS, ...SSO_WRITE_KEYS],
      reportsSecrets: true,
      writeOnly: ['saml_idp_certificate'],
      keyOf: ssoKey,
      async fetchLive(http) {
        const rows = await listData<Record<string, unknown>>(http, '/v1/sso_connections');
        return rows.map((r) => {
          const config = { ...obj(pick(r, SSO_KEYS)), ...(r.has_secret === true ? { oidc_client_secret: SECRET_SET, discourse_secret: SECRET_SET } : {}) };
          return { key: ssoKey(config), id: String(r.id ?? ''), config };
        });
      },
      async create(http, config) {
        await http.post('/v1/sso_connections', compact(config));
      },
      async update(http, live, config) {
        const body = compact(config, true);
        delete body.type; // fixed at creation; PATCH does not take it
        await http.patch(`/v1/sso_connections/${enc(live.id)}`, body);
      },
      async remove(http, live) {
        await http.delete(`/v1/sso_connections/${enc(live.id)}`);
      },
    },

    // 10b. SSO onboarding profiles (hosted setup links) — key = name. After the SSO
    //      connections; a profile may name an organization that already exists.
    {
      kind: 'collection',
      type: 'sso_onboarding_profiles',
      fileKeys: SSO_PROFILE_KEYS,
      keyOf: (c) => String(obj(c).name ?? ''),
      async fetchLive(http) {
        let rows: Record<string, unknown>[];
        try {
          rows = await listData<Record<string, unknown>>(http, '/v1/sso_onboarding_profiles');
        } catch (err) {
          if (isNotFound(err)) return [];
          throw err;
        }
        return rows.map((r) => {
          const config = pick(r, SSO_PROFILE_KEYS);
          return { key: String(r.name ?? ''), id: String(r.id ?? ''), config };
        });
      },
      async create(http, config) {
        await http.post('/v1/sso_onboarding_profiles', compact(config));
      },
      async update(http, live, config) {
        await http.patch(`/v1/sso_onboarding_profiles/${enc(live.id)}`, compact(config, true));
      },
      async remove(http, live) {
        await http.delete(`/v1/sso_onboarding_profiles/${enc(live.id)}`);
      },
    },

    // 11. Billing plans — key = slug.
    {
      kind: 'collection',
      type: 'billing_plans',
      fileKeys: [...BILLING_KEYS, 'grace_days', 'provider_price_id', 'annual_amount', 'seat_feature_id', 'promotion'],
      keyOf: (c) => String(obj(c).slug ?? ''),
      async fetchLive(http) {
        const rows = await listData<Record<string, unknown>>(http, '/v1/billing/plans');
        return rows.map((r) => ({
          key: String(r.slug ?? ''),
          id: String(r.id ?? ''),
          config: pick(r, BILLING_KEYS),
        }));
      },
      async create(http, config) {
        await http.post('/v1/billing/plans', compact(config));
      },
      async update(http, live, config) {
        const body = compact(config, true);
        delete body.slug; // immutable
        await http.patch(`/v1/billing/plans/${enc(live.id)}`, body);
      },
      async remove(http, live) {
        await http.delete(`/v1/billing/plans/${enc(live.id)}`);
      },
    },

    // 12. Notification templates (P2-12) — key = name; replace via PUT.
    {
      kind: 'collection',
      type: 'notification_templates',
      fileKeys: NOTIFICATION_KEYS,
      keyOf: (c) => String(obj(c).name ?? ''),
      async fetchLive(http) {
        const rows = await listData<Record<string, unknown>>(http, '/v1/notification_templates');
        return rows.map((r) => {
          const config = pick(r, NOTIFICATION_KEYS) as Record<string, Json>;
          // No language variants is the same as not declaring any.
          if (r.locales && typeof r.locales === 'object' && Object.keys(r.locales).length === 0) delete config.locales;
          return { key: String(r.name ?? ''), id: String(r.name ?? ''), config };
        });
      },
      async create(http, config) {
        await http.post('/v1/notification_templates', compact(config));
      },
      async update(http, live, config) {
        const body = compact(config, true);
        delete body.name; // the name is the URL key
        await http.put(`/v1/notification_templates/${enc(live.id)}`, body);
      },
      async remove(http, live) {
        await http.delete(`/v1/notification_templates/${enc(live.id)}`);
      },
    },

    // 13. Email templates (§11.1) — key = name; only the CUSTOMISED overrides are config.
    {
      kind: 'collection',
      type: 'email_templates',
      fileKeys: EMAIL_KEYS,
      keyOf: (c) => String(obj(c).name ?? ''),
      async fetchLive(http) {
        const rows = await listData<{
          name: string;
          customised?: boolean;
          override?: { subject?: string; text?: string } | null;
        }>(http, '/v1/email_templates');
        return rows
          .filter((r) => r.customised && r.override)
          .map((r) => ({
            key: r.name,
            id: r.name,
            config: pick({ name: r.name, ...(r.override ?? {}) }, EMAIL_KEYS),
          }));
      },
      async create(http, config) {
        await putEmail(http, config);
      },
      async update(http, _live, config) {
        await putEmail(http, config);
      },
      async remove(http, live) {
        await http.delete(`/v1/email_templates/${enc(live.id)}`);
      },
    },

    // 14. Organization policies — key = organization_id; attaches to existing orgs.
    {
      kind: 'collection',
      type: 'organization_policies',
      fileKeys: ORG_POLICY_KEYS,
      keyOf: (c) => String(obj(c).organization_id ?? ''),
      async fetchLive(http) {
        const orgs = await listData<{ id: string }>(http, '/v1/organizations');
        const out: LiveEntry[] = [];
        for (const org of orgs) {
          // There is no GET for org policy; an empty PATCH returns it unchanged.
          const res = await http.patch<{ policy?: Record<string, unknown> }>(
            `/v1/organizations/${enc(org.id)}/policy`,
            {},
          );
          const policy = res?.policy ?? {};
          const config = pick({ organization_id: org.id, ...policy }, ORG_POLICY_KEYS);
          // Only orgs with a real (non-default) policy are config.
          if (Object.keys(obj(config)).length > 1) {
            out.push({ key: org.id, id: org.id, config });
          }
        }
        return out;
      },
      async create(http, config) {
        await patchOrgPolicy(http, config);
      },
      async update(http, _live, config) {
        await patchOrgPolicy(http, config);
      },
      // No delete: pruning a policy would silently loosen an org's security, so
      // org policies are never deleted by import (reported as skipped).
    },

    // 14b. Organization branding — key = organization_id; an organization's own name, logo and colour over the instance brand.
    {
      kind: 'collection',
      type: 'organization_branding',
      fileKeys: ORG_BRANDING_KEYS,
      keyOf: (c) => String(obj(c).organization_id ?? ''),
      async fetchLive(http) {
        const orgs = await listData<{ id: string }>(http, '/v1/organizations');
        const out: LiveEntry[] = [];
        for (const org of orgs) {
          const b = await http.get<Record<string, Json>>(`/v1/organizations/${enc(org.id)}/branding`);
          const config = pick({ organization_id: org.id, ...obj(b ?? null) }, ORG_BRANDING_KEYS);
          // Only organizations with a field set are config.
          if (Object.keys(obj(config)).length > 1) out.push({ key: org.id, id: org.id, config });
        }
        return out;
      },
      async create(http, config) {
        await putOrgBranding(http, config);
      },
      async update(http, _live, config) {
        await putOrgBranding(http, config);
      },
      // No delete: to drop an override, set the field to null in the file.
    },

    // 12. Branding — the hosted-page appearance; a partial merge on write (PATCH).
    {
      kind: 'singleton',
      type: 'branding',
      fileKeys: Object.keys(BRANDING_KEY_TREE),
      keyTree: BRANDING_KEY_TREE,
      async fetchLive(http) {
        let b: Record<string, Json>;
        try {
          b = await http.get<Record<string, Json>>('/v1/branding');
        } catch (err) {
          if (isNotFound(err)) return null;
          throw err;
        }
        const { object: _o, resolved: _r, ...fields } = b ?? {};
        const out = compact(fields);
        // A row saved before clearing an override dropped the empty map.
        const sb = out.socialButtons;
        if (sb && typeof sb === 'object' && !Array.isArray(sb)) {
          const kept = Object.fromEntries(Object.entries(sb).filter(([, v]) => !(v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 0)));
          if (Object.keys(kept).length) out.socialButtons = kept;
          else delete out.socialButtons;
        }
        return Object.keys(out).length ? out : null;
      },
      // The API takes `favicon` / `favicon_url` / `account_portal` as aliases but reads back only the
      // canonical names: compare under those, or a file using an alias would show drift forever.
      normalize: brandingAliases,
      async apply(http, config) {
        await http.patch('/v1/branding', compact(config, true));
      },
    },

    // 13. Cookie-consent banner — last: it only needs the instance. PUT replaces the
    //     whole setting and needs script_url, so apply merges the file over the live one.
    {
      kind: 'singleton',
      type: 'cookie_consent',
      fileKeys: COOKIE_CONSENT_KEYS,
      async fetchLive(http) {
        let cc: Record<string, Json>;
        try {
          cc = await http.get<Record<string, Json>>('/v1/instance/cookie_consent');
        } catch (err) {
          if (isNotFound(err)) return null;
          throw err;
        }
        const out = pick(cc ?? {}, COOKIE_CONSENT_KEYS) as Record<string, Json>;
        // A site named by reference compares by the reference, not the id it resolved to.
        if (out.site) delete out.site_id;
        return Object.keys(out).length ? out : null;
      },
      async apply(http, config) {
        const live = await http.get<Record<string, Json>>('/v1/instance/cookie_consent');
        const body: Record<string, Json> = { ...(pick(live ?? {}, COOKIE_CONSENT_KEYS) as Record<string, Json>), ...compact(config, true) };
        // `site` and `site_id` are exclusive: the file's choice wins, else the live reference.
        const c = obj(config);
        if (c.site !== undefined && c.site !== null) delete body.site_id;
        else if (c.site_id !== undefined && c.site_id !== null) delete body.site;
        else if (body.site) delete body.site_id;
        if (body.script_url === undefined || body.script_url === null) {
          throw new CliError('cookie_consent needs a script_url (the consent manager script) when none is set on the instance.');
        }
        await http.put('/v1/instance/cookie_consent', body);
      },
    },

    // 14. "Sign in with Atlas" button on the hosted pages. The file says whether it
    //     is on; `connection_id` (optional) links an SSO connection the instance
    //     already has instead of the preset one. Only `enabled` is exported or
    //     compared: the connection id is this instance's own.
    {
      kind: 'singleton',
      type: 'sign_in_with_atlas',
      fileKeys: ['enabled', 'connection_id'],
      async fetchLive(http) {
        let live: { enabled?: Json };
        try {
          live = await http.get<{ enabled?: Json }>('/v1/instance/sign_in_with_atlas');
        } catch (err) {
          if (isNotFound(err)) return null;
          throw err;
        }
        return { enabled: live?.enabled === true };
      },
      normalize: (c) => ({ enabled: obj(c).enabled === true }),
      async apply(http, config) {
        const c = obj(config);
        if (typeof c.enabled !== 'boolean') throw new CliError('sign_in_with_atlas needs enabled: true or false.');
        await http.patch('/v1/instance/sign_in_with_atlas', {
          enabled: c.enabled,
          ...(c.connection_id !== undefined ? { connection_id: c.connection_id } : {}),
        });
      },
    },

    // 15. Staged signing-key rotation: `prepublish_days` (1..90) publishes each new key
    //     that many days before it signs; null or 0 turns it off. Only the policy, never keys.
    {
      kind: 'singleton',
      type: 'signing_key_policy',
      fileKeys: ['prepublish_days'],
      async fetchLive(http) {
        let live: { prepublish_days?: Json };
        try {
          live = await http.get<{ prepublish_days?: Json }>('/v1/instance/signing_key_policy');
        } catch (err) {
          if (isNotFound(err)) return null;
          throw err;
        }
        return live?.prepublish_days ? { prepublish_days: live.prepublish_days } : null;
      },
      normalize: (c) => ({ prepublish_days: obj(c).prepublish_days || null }),
      async apply(http, config) {
        const d = obj(config).prepublish_days ?? null;
        if (d !== null && (typeof d !== 'number' || !Number.isInteger(d) || d < 0 || d > 90)) {
          throw new CliError('signing_key_policy.prepublish_days must be a whole number of days from 1 to 90, or null / 0 to turn it off.');
        }
        await http.patch('/v1/instance/signing_key_policy', { prepublish_days: d || null });
      },
    },
    // 16. Custom domains — key = host (a path mount: host + base_path). Created/claimed only;
    //     a domain is deleted only under --prune. A changed domain is immutable: recreate it.
    {
      kind: 'collection',
      type: 'domains',
      fileKeys: ['host', 'method', 'base_path'],
      keyOf: (c) => domainKey(obj(c).host, obj(c).method, obj(c).base_path),
      async fetchLive(http) {
        const rows = await orNotFound(listData<Record<string, unknown>>(http, '/v1/domains'), []);
        return rows.map((r) => ({ key: domainKey(r.host, r.method, r.base_path), id: String(r.id ?? ''), config: pick(r, ['host', 'method', 'base_path']) }));
      },
      async create(http, config) {
        const c = compact(config);
        await http.post('/v1/domains', c.method === 'path' ? { ...c, hostname: c.host } : c);
      },
      async remove(http, live) {
        await http.delete(`/v1/domains/${enc(live.id)}`);
      },
    },

    // 17. Identity integrations (chatly, forumulate, cookiemunch, referalli, custom) — key = id.
    //     PUT replaces the connection, so create and update are the same call. The partner API
    //     keys (forumulate_api_key, chatly_api_key) is used for that call only and never stored.
    {
      kind: 'collection',
      type: 'integrations',
      fileKeys: [...INTEGRATION_KEYS, 'forumulate_api_key', 'chatly_api_key', 'replace_existing'],
      writeOnly: ['forumulate_api_key', 'chatly_api_key', 'replace_existing'],
      // Live spaces are `{ id, redeem_url, redeem_urls }`; a bare id (or partial object) in the file equals the stored one with that id.
      align(live, desired) {
        const l = obj(live).spaces;
        const d = obj(desired).spaces;
        if (!Array.isArray(l) || !Array.isArray(d)) return live;
        const want = new Map<string, Json>();
        for (const e of d) want.set(typeof e === 'string' ? e : String(obj(e).id ?? ''), e);
        const order = [...want.keys()];
        const rank = (e: Json) => { const i = order.indexOf(typeof e === 'string' ? e : String(obj(e).id ?? '')); return i < 0 ? order.length : i; };
        const aligned = l.map((e) => {
          const w = want.get(String(obj(e).id ?? ''));
          if (w === undefined) return e;
          if (typeof w === 'string') return w;
          const lo = obj(e);
          return Object.fromEntries(Object.keys(obj(w)).filter((k) => k in lo).map((k) => [k, lo[k] as Json]));
        });
        return { ...obj(live), spaces: aligned.map((e, i) => [e, i] as const).sort((a, b) => rank(a[0]) - rank(b[0]) || a[1] - b[1]).map((x) => x[0]) };
      },
      keyOf: (c) => String(obj(c).id ?? ''),
      async fetchLive(http) {
        const rows = await orNotFound(listData<Record<string, unknown>>(http, '/v1/instance/integrations'), []);
        return rows.filter((r) => r.connected === true).map((r) => ({ key: String(r.id ?? ''), id: String(r.id ?? ''), config: pick(r, INTEGRATION_KEYS) }));
      },
      async create(http, config) {
        await putIntegration(http, config);
      },
      async update(http, _live, config) {
        await putIntegration(http, config);
      },
      async remove(http, live) {
        await http.delete(`/v1/instance/integrations/${enc(live.id)}`);
      },
    },

    // 18. Referral attribution settings — a singleton; signing_secret, api_key, inbound_secret are write-only.
    {
      kind: 'singleton',
      type: 'referrals',
      fileKeys: [...REFERRAL_KEYS, ...REFERRAL_SECRETS],
      async fetchLive(http) {
        const r = await orNotFound(http.get<Record<string, unknown>>('/v1/instance/referrals'), null);
        if (!r || r.object !== 'referral_settings') return null;
        const config = pick(r, REFERRAL_KEYS) as Record<string, Json>;
        for (const k of REFERRAL_SECRETS) if (r[`${k}_set`] === true) config[k] = SECRET_SET;
        return config;
      },
      async apply(http, config) {
        await http.patch('/v1/instance/referrals', compact(withoutMarkers(config), true));
      },
      reportsSecrets: true,
    },

    // 19. Data-rights (privacy) orchestrator — a singleton; api_key is write-only.
    {
      kind: 'singleton',
      type: 'privacy_orchestrator',
      fileKeys: [...PRIVACY_KEYS, 'api_key'],
      async fetchLive(http) {
        const r = await orNotFound(http.get<Record<string, unknown>>('/v1/instance/privacy_orchestrator'), null);
        if (!r || r.configured !== true) return null;
        const config = pick(r, PRIVACY_KEYS) as Record<string, Json>;
        if (r.api_key_set === true) config.api_key = SECRET_SET;
        return config;
      },
      async apply(http, config) {
        await http.put('/v1/instance/privacy_orchestrator', compact(withoutMarkers(config), true));
      },
      reportsSecrets: true,
    },

    // 20. The trusted reverse-proxy secret: `set: true` creates it when none exists. The secret
    //     is shown once; apply writes it to a 0600 file and never prints it. Rotate with
    //     `atlas api POST /v1/instance/proxy_secret` (apply still saves the new value).
    {
      kind: 'singleton',
      type: 'proxy_secret',
      fileKeys: ['set', 'overlap_seconds'],
      async fetchLive(http) {
        const r = await orNotFound(http.get<{ set?: boolean }>('/v1/instance/proxy_secret'), null);
        if (!r) return null;
        return { set: r?.set === true };
      },
      normalize: (c) => ({ set: obj(c).set !== false }),
      async apply(http, config) {
        if (obj(config).set === false) {
          await http.delete('/v1/instance/proxy_secret');
          return;
        }
        const overlap = obj(config).overlap_seconds;
        await http.post('/v1/instance/proxy_secret', typeof overlap === 'number' ? { overlap_seconds: overlap } : {});
      },
    },

    // 21. Hosted-page redirects: send /hosted/sign-in, /hosted/sign-up and /hosted/user to the
    //     app's own pages. A null clears one. Validated against the allowed origins (see `instance`).
    {
      kind: 'singleton',
      type: 'hosted_pages',
      fileKeys: HOSTED_PAGES_KEYS,
      async fetchLive(http) {
        const live = await orNotFound(http.get<Record<string, unknown>>('/v1/instance/hosted_pages'), null);
        const c = live ? obj(pick(live as Record<string, Json>, HOSTED_PAGES_KEYS) as Config) : {};
        return Object.keys(c).length ? c : null;
      },
      async apply(http, config) {
        await http.patch('/v1/instance/hosted_pages', compact(config, true));
      },
    },

    // 22. Connection OAuth clients (bring-your-own app credentials), instance-wide (no `owner`)
    //     and per owner. Key = owner/provider/environment. The client secret is write-only.
    {
      kind: 'collection',
      type: 'connection_oauth_clients',
      fileKeys: CONNECTION_CLIENT_KEYS,
      defaulted: ['environment', 'scopes', 'host_params', 'enabled', 'auth_method'],
      keyOf: (c) => connectionClientKey(obj(c).owner, obj(c).provider, obj(c).environment),
      async fetchLive(http) {
        const rows = await orNotFound(listData<Record<string, unknown>>(http, '/v1/connections/oauth_clients'), []);
        return rows.map((r) => {
          const o = obj((r.owner ?? null) as Json);
          const owner = o.type && o.type !== 'instance' ? { type: o.type, id: o.id ?? null } : undefined;
          // key_alg and mtls_cert are null unless the auth method uses them: absent, so a plain client has nothing to differ on.
          const live = obj(pick(r as Record<string, Json>, CONNECTION_CLIENT_KEYS.filter((k) => k !== 'owner' && k !== 'client_secret' && k !== 'credentials')) as Config);
          for (const k of ['key_alg', 'mtls_cert']) if (live[k] === null) delete live[k];
          return { key: connectionClientKey(o, r.provider, r.environment), id: String(r.id ?? ''), config: { ...live, ...(owner ? { owner } : {}) } as Config };
        });
      },
      validate: (c) => (typeof obj(c).provider === 'string' && obj(c).provider ? [] : ['connection_oauth_clients: every client needs a provider.']),
      create: putConnectionClient,
      update: (http, _live, config) => putConnectionClient(http, config),
      async remove(http, live) {
        await http.delete(`/v1/connections/oauth_clients/${enc(live.id)}`);
      },
    },

    // 23. Migration bridge sources — key = source. Configured sources only; the shared secret is write-only.
    {
      kind: 'collection',
      type: 'migration_bridges',
      fileKeys: ['source', ...BRIDGE_KEYS, 'shared_secret'],
      keyOf: (c) => String(obj(c).source ?? ''),
      async fetchLive(http) {
        const sources = await orNotFound(listData<Record<string, unknown>>(http, '/v1/migrations/sources'), []);
        const out: LiveEntry[] = [];
        for (const s of sources) {
          const source = String(s.source ?? '');
          const b = await orNotFound(http.get<Record<string, unknown>>(`/v1/migrations/${enc(source)}/bridge`), null);
          if (!b || b.created_at === null || b.created_at === undefined) continue;
          out.push({ key: source, id: source, config: { source, ...obj(pick(b as Record<string, Json>, BRIDGE_KEYS) as Config) } as Config });
        }
        return out;
      },
      // The API reads `ends_at` as epoch milliseconds and takes an ISO date or milliseconds.
      align(live, desired) {
        const e = obj(desired).ends_at;
        const l = obj(live);
        if (typeof e === 'string' && typeof l.ends_at === 'number' && new Date(e).getTime() === l.ends_at) return { ...l, ends_at: e };
        return live;
      },
      create: putBridge,
      update: (http, _live, config) => putBridge(http, config),
      async remove(http, live) {
        await http.delete(`/v1/migrations/${enc(live.id)}/bridge`);
      },
    },

    // 24. Staff impersonation policy: reason codes, time limit, second-staff approval, notice, read-only default.
    {
      kind: 'singleton',
      type: 'impersonation_policy',
      fileKeys: IMPERSONATION_KEYS,
      async fetchLive(http) {
        const live = await orNotFound(http.get<Record<string, unknown>>('/v1/instance/impersonation_policy'), null);
        return live ? pick(live, IMPERSONATION_KEYS) : null;
      },
      async apply(http, config) {
        await http.put('/v1/instance/impersonation_policy', compact(config));
      },
    },

    // 25. Connection token rate limits (requests per minute): per key, per connection, per app
    //     client and per provider. A provider missing from the file is removed on apply.
    {
      kind: 'singleton',
      type: 'connection_token_limits',
      fileKeys: TOKEN_LIMIT_KEYS,
      async fetchLive(http) {
        const v = await orNotFound(http.get<Record<string, unknown>>('/v1/connections/token_limits'), null);
        if (!v) return null;
        const out: Record<string, Json> = {};
        for (const k of ['per_key', 'per_connection', 'per_app'] as const) {
          const n = limitOf(v[k]);
          if (n !== undefined) out[k] = n;
        }
        const providers: Record<string, Json> = {};
        for (const [p, x] of Object.entries(obj((v.providers ?? null) as Json))) {
          const n = limitOf(x);
          if (n !== undefined) providers[p] = n;
        }
        if (Object.keys(providers).length) out.providers = providers;
        return out;
      },
      async apply(http, config) {
        const c = compact(config, true);
        if (isObj(c.providers)) {
          const live = obj(((await orNotFound(http.get<Record<string, unknown>>('/v1/connections/token_limits'), null))?.providers ?? null) as Json);
          const providers: Record<string, Json> = { ...c.providers };
          for (const p of Object.keys(live)) if (!(p in providers)) providers[p] = null;
          c.providers = providers;
        }
        await http.put('/v1/connections/token_limits', c);
      },
    },

    // 26a. Business topics per provider (Shopify orders/create, eBay ItemSold, ...). The file's map replaces the live one.
    {
      kind: 'singleton',
      type: 'connection_provider_topics',
      fileKeys: ['topics'],
      async fetchLive(http) {
        const v = await orNotFound(http.get<Record<string, unknown>>('/v1/connection_provider_topics'), null);
        return v ? { topics: (v.topics ?? {}) as Json } : null;
      },
      async apply(http, config) {
        await http.put('/v1/connection_provider_topics', { topics: compact(config).topics ?? {} });
      },
    },

    // 26b. Hosted reconnect: whether the owner is emailed a reconnect link when a connection needs authorization again.
    {
      kind: 'singleton',
      type: 'connection_reconnect',
      fileKeys: ['enabled', 'link_ttl_hours', 'return_url', 'providers'],
      async fetchLive(http) {
        const v = await orNotFound(http.get<Record<string, unknown>>('/v1/connection_reconnect_settings'), null);
        return v ? pick(v, ['enabled', 'link_ttl_hours', 'return_url', 'providers']) : null;
      },
      async apply(http, config) {
        await http.put('/v1/connection_reconnect_settings', compact(config));
      },
    },

    // 26c. Referral rewards: the terms for the credits a referral earns (off by default).
    {
      kind: 'singleton',
      type: 'referral_reward_rules',
      fileKeys: ['enabled', 'trigger', 'referrer_amount', 'referee_amount', 'currency', 'hold_days', 'max_rewards_per_referrer'],
      async fetchLive(http) {
        const v = await orNotFound(http.get<Record<string, unknown>>('/v1/referral_reward_rules'), null);
        return v ? pick(v, ['enabled', 'trigger', 'referrer_amount', 'referee_amount', 'currency', 'hold_days', 'max_rewards_per_referrer']) : null;
      },
      async apply(http, config) {
        await http.put('/v1/referral_reward_rules', compact(config, true));
      },
    },

    // 26. Connection relay size limits (bytes; defaults 256 KiB request, 1 MiB response, up to 25 MiB).
    {
      kind: 'singleton',
      type: 'connection_relay_limits',
      fileKeys: ['request_bytes', 'response_bytes'],
      async fetchLive(http) {
        const v = await orNotFound(http.get<Record<string, unknown>>('/v1/connections/relay_limits'), null);
        return v ? pick(v, ['request_bytes', 'response_bytes']) : null;
      },
      async apply(http, config) {
        await http.put('/v1/connections/relay_limits', compact(config));
      },
    },

    // 27. Signed-bot (Web Bot Auth) allow and block lists. An entry is `https://host` or { directory, name }.
    {
      kind: 'singleton',
      type: 'web_bot_auth',
      fileKeys: ['allow', 'block'],
      async fetchLive(http) {
        const v = await orNotFound(http.get<Record<string, unknown>>('/v1/web_bot_auth'), null);
        if (!v) return null;
        const entries = (list: unknown): Json =>
          (Array.isArray(list) ? list : []).map((e: { directory: string; name?: string | null }) => (e.name ? { directory: e.directory, name: e.name } : e.directory));
        return { allow: entries(v.allow), block: entries(v.block) };
      },
      async apply(http, config) {
        const c = compact(config);
        await http.put('/v1/web_bot_auth', { allow: c.allow ?? [], block: c.block ?? [] });
      },
    },
  ];
  // Types added through config-types/: after every spec above, so today's order is unchanged.
  specs.push(...registeredConfigTypes());
  return specs;
}

const HOSTED_PAGES_KEYS = ['sign_in_url', 'sign_up_url', 'user_url', 'device_url'] as const;
const CONNECTION_CLIENT_KEYS = ['owner', 'provider', 'environment', 'client_id', 'client_secret', 'credentials', 'scopes', 'host_params', 'enabled', 'redirect_uri', 'auth_method', 'key_alg', 'mtls_cert'] as const;
const BRIDGE_KEYS = ['enabled', 'ends_at', 'mode', 'preset', 'preset_vars', 'issuer', 'jwks_url', 'audience', 'algorithms', 'claim_map', 'expired_grace_seconds', 'cookie_names', 'create_users'] as const;
const IMPERSONATION_KEYS = ['require_reason', 'reason_codes', 'max_duration_seconds', 'require_approval', 'read_only_default', 'notify_user'] as const;
const TOKEN_LIMIT_KEYS = ['per_key', 'per_connection', 'per_app', 'providers'] as const;

/** A limit the API reports either as a number or as `{ limit, ... }`. */
const limitOf = (x: unknown): number | undefined => (typeof x === 'number' ? x : typeof (x as { limit?: unknown } | null)?.limit === 'number' ? (x as { limit: number }).limit : undefined);

/** A connection client's natural key; no owner (or type "instance") is the instance's own client. */
function connectionClientKey(owner: unknown, provider: unknown, environment: unknown): string {
  const o = obj((owner ?? null) as Json);
  const who = o.type && o.type !== 'instance' ? `${String(o.type)}:${String(o.id ?? '')}` : 'instance';
  return `${who}/${String(provider ?? '')}/${typeof environment === 'string' && environment ? environment : 'production'}`;
}

/** PUT is an upsert, so create and update are the same call. An instance client is sent without `owner`. */
async function putConnectionClient(http: ConfigHttp, config: Config): Promise<void> {
  const c = compact(config);
  const o = obj((c.owner ?? null) as Json);
  if (!o.type || o.type === 'instance') delete c.owner;
  await http.put('/v1/connections/oauth_clients', c);
}

async function putBridge(http: ConfigHttp, config: Config): Promise<void> {
  const { source, ...body } = compact(config);
  await http.put(`/v1/migrations/${enc(String(source ?? ''))}/bridge`, body);
}

/** A domain's natural key: its host, plus the mount prefix for a path mount (default `/__atlas`). */
function domainKey(host: unknown, method: unknown, basePath: unknown): string {
  return method === 'path' || typeof basePath === 'string' ? `${String(host ?? '')}${typeof basePath === 'string' ? basePath : '/__atlas'}` : String(host ?? '');
}

const INTEGRATION_KEYS = ['id', 'enabled', 'audience', 'name', 'role', 'claims', 'ttl_seconds', 'events_url', 'backchannel_logout_url', 'oauth_client_id', 'external_ref', 'principal_claim', 'ext_claim', 'verify_error_report_url', 'cmp', 'atlas_id_users', 'per_call_audience', 'audience_format', 'channel', 'org_id', 'spaces'] as const;
const REFERRAL_KEYS = [
  'enabled', 'provider', 'endpoint_url', 'program_id', 'connection_id', 'url_params', 'context_cookies', 'consent_category', 'consent_fallback_category',
  'auto_enroll_users', 'link_template', 'partner_portal_url', 'timeout_ms', 'tracking_token', 'code_lookup_url', 'signup_code_field', 'browser_sources',
] as const;
const REFERRAL_SECRETS = ['signing_secret', 'api_key', 'inbound_secret'] as const;
const PRIVACY_KEYS = [
  'provider', 'name', 'enabled', 'case_url', 'cancel_url', 'auth_header', 'auth_scheme', 'use_partner_link', 'partner_link_id', 'site_id',
  'open_closure_cases', 'cancel_deletion_on_sign_in',
] as const;

async function putIntegration(http: ConfigHttp, config: Config): Promise<void> {
  const { id, ...body } = compact(withoutMarkers(config), true);
  await http.put(`/v1/instance/integrations/${enc(String(id))}`, body);
}

const OAUTH_CLIENT_KEYS = [
  'name',
  'redirect_uris',
  'allowed_scopes',
  'grant_types',
  'token_endpoint_auth_method',
  'logo_url',
  'client_uri',
  'policy_uri',
  'tos_uri',
  'first_party',
  'post_logout_redirect_uris',
  'claims_redirect_uris',
  'backchannel_logout_uri',
  'backchannel_logout_session_required',
  'frontchannel_logout_uri',
  'frontchannel_logout_session_required',
  'skip_logout_confirmation',
  'refresh_touches_session',
  'require_verified_email',
  'require_consent',
  'consent_per_organization',
  'require_pkce',
  'default_scopes',
  'default_resource',
  'require_openid',
  'login_url',
  'consent_url',
  'delegate_consent',
  'device_url',
  'subject_type',
  'subject_fallback',
  'sector_identifier_uri',
  'access_token_format',
  'token_lifetimes',
  'external_ref',
] as const;
/** What a file may also send on an OAuth client: accepted on write, never exported. */
const OAUTH_CLIENT_WRITE_KEYS = [
  'application_type',
  'client_secret',
  'secret_expires_in_seconds',
  'jwks',
  'jwks_uri',
  'tls_client_auth_subject_dn',
  'frontchannel_logout_session_required',
  'disabled',
  'certified',
  'metadata',
  'add_redirect_origins',
] as const;
const OAUTH_PROVIDER_KEYS = [
  'provider',
  'enabled',
  'allow_sign_in',
  'allow_sign_up',
  'scopes',
  'client_id',
  'mode',
  'use_shared_dev_credentials',
] as const;
const RESOURCE_SERVER_KEYS = [
  'identifier',
  'name',
  'scopes',
  'token_ttl_seconds',
  'signing_alg',
] as const;
/** What else a resource server carries: the metadata flag, token formats and lifetimes, scope presets and introspecting clients. */
const RESOURCE_SERVER_SETTINGS = ['scope_presets', 'publish_resource_metadata', 'access_token_format', 'refresh_token_absolute_ttl_seconds', 'refresh_token_idle_ttl_seconds', 'introspection_client_ids', 'grant_metadata_claims', 'default_login_url', 'default_consent_url', 'open_clients_offline_access'] as const;
const ROLE_KEYS = ['key', 'name', 'description', 'permissions'] as const;
const PERMISSION_KEYS = ['key', 'name', 'description', 'implies'] as const;
const CUSTOM_PROVIDER_KEYS = [
  'provider_key',
  'display_name',
  'icon_url',
  'protocol',
  'issuer',
  'discovery_url',
  'authorization_endpoint',
  'token_endpoint',
  'userinfo_endpoint',
  'jwks_uri',
  'scopes',
  'pkce',
  'authorization_params',
  'token_params',
  'token_endpoint_auth_method',
  'profile_source',
  'profile_mapping',
  'client_id',
  'enabled',
  'allow_sign_in',
  'allow_sign_up',
] as const;
const CUSTOM_PROVIDER_WRITE_KEYS = [
  'client_secret',
  'end_session_endpoint',
  'revocation_endpoint',
  'host_params_schema',
  'data_only',
  'token_request_format',
  'token_response_mapping',
  'external_id_source',
  'account_endpoint',
  'external_id_path',
  'scope_separator',
  'userinfo_auth',
  'client_assertion_audience',
  'oidc_max_age_seconds',
  'logout',
  'idp_initiated_login',
] as const;
const WEBHOOK_KEYS = ['url', 'enabled_events', 'active', 'signature_versions', 'filters', 'max_rps', 'include_private_membership', 'external_ref'] as const;
const SSO_KEYS = [
  'type',
  'status',
  'organization_id',
  'oidc_issuer',
  'oidc_client_id',
  'saml_idp_entity_id',
  'saml_idp_sso_url',
  'saml_sp_entity_id',
  'saml_allow_idp_initiated',
  'saml_sign_authn_requests',
  'saml_want_response_signed',
  'discourse_provider_url',
  'allowed_domains',
  'claim_role_mappings',
  'default_role_id',
] as const;
const SSO_WRITE_KEYS = [
  'oidc_client_secret',
  'saml_idp_certificate',
  'saml_single_logout',
  'saml_idp_slo_url',
  'saml_idp_slo_response_url',
  'saml_idp_slo_binding',
  'saml_idp_slo_soap_url',
  'saml_require_encrypted_assertions',
  'saml_honor_idp_session_lifetime',
  'saml_acs_path',
  'saml_artifact_resolution_url',
  'saml_artifact_mtls',
  'require_consent_screen',
  'discourse_secret',
  'provisioning_mode',
  'manual_endpoints',
  'github_access',
  'attribute_mapping',
  'oidc_scopes',
  'rerole_on_sign_in',
  'account_linking',
  'profile_mapping',
  'token_endpoint_auth_method',
  'client_assertion_audience',
  'logout',
  'idp_initiated_login',
] as const;
const SSO_PROFILE_KEYS = ['name', 'allowed_connection_types', 'organization_id', 'company_name', 'allow_scim', 'intents', 'return_url'] as const;
const COOKIE_CONSENT_KEYS = ['enabled', 'script_url', 'script_id', 'site_id', 'site', 'blocking_mode', 'extra_origins', 'settings_link', 'culture', 'host_aliases'] as const;
const BILLING_KEYS = [
  'name',
  'slug',
  'stripe_price_id',
  'interval',
  'amount',
  'currency',
  'features',
  'limits',
  'audience',
  'active',
  'pricing_model',
  'trial_days',
  'stripe_meter_id',
  'usage_unit',
  'provider',
  'annual_price_id',
  'kind',
  'description',
  'badge',
  'sort_order',
] as const;
const NOTIFICATION_KEYS = ['name', 'subject', 'body', 'category', 'locales'] as const;
const EMAIL_KEYS = ['name', 'subject', 'text'] as const;
const ORG_POLICY_KEYS = [
  'organization_id',
  'requireMfa',
  'ssoRequired',
  'sessionIdleOverrideMs',
  'allowedSignInMethods',
  'ipAllowlist',
  'maxSessionAgeSeconds',
  'maxSessions',
  'ssoMultiConnection',
] as const;

/** Narrow a Config to a plain string-keyed record for field access. */
/** The writable settings of a JWT template (null clears one); anything else in the file is left out. */
function jwtSettingsBody(settings: Json): Record<string, Json> {
  const src = obj(settings);
  const out: Record<string, Json> = {};
  for (const k of ['lifetime_seconds', 'audience', 'algorithm', 'signing_secret']) if (src[k] !== undefined) out[k] = src[k]!;
  return out;
}

function obj(config: Config): Record<string, Json> {
  return config && typeof config === 'object' && !Array.isArray(config)
    ? (config as Record<string, Json>)
    : {};
}

/** What a write-only secret looks like on the live side, and in a plan. */
const SECRET_SET = '(secret set)';
/** A set secret the server fingerprinted: `(secret …<first 8 hex of sha256(value)>)`. */
const fpMark = (fp: string) => `(secret …${fp})`;
const fpOf = (v: unknown): string | undefined => (typeof v === 'string' ? /^\(secret …([0-9a-f]{8})\)$/.exec(v)?.[1] : undefined);
const fingerprint = (value: string) => createHash('sha256').update(value).digest('hex').slice(0, 8);

const isObj = (x: Json | undefined): x is { [k: string]: Json } => x !== null && typeof x === 'object' && !Array.isArray(x);

/**
 * Bring a file's secrets and the live document to one comparable shape. A secret
 * value becomes "(secret set)", so a plan never holds it and it compares equal to
 * the live marker. `unverifiable` lists the secrets set on both sides, or that the
 * API never reports (`reported` false): Atlas cannot say whether they differ, so
 * they are not drift, and the plan says so. A secret the API reports as unset stays
 * a difference. An unresolved ${VAR} stays visible (apply refuses it), as does an
 * empty value.
 */
function reconcileSecrets(desired: Json, live: Json | undefined, reported: boolean, prefix = ''): { desired: Json; live: Json | undefined; unverifiable: string[] } {
  if (!isObj(desired)) return { desired, live, unverifiable: [] };
  const d: { [k: string]: Json } = { ...desired };
  const l: { [k: string]: Json } = isObj(live) ? { ...live } : {};
  const unverifiable: string[] = [];
  for (const [k, v] of Object.entries(desired)) {
    const path = prefix ? `${prefix}.${k}` : k;
    if (isObj(v)) {
      const inner = reconcileSecrets(v, l[k], reported, path);
      d[k] = inner.desired;
      if (isObj(l[k])) l[k] = inner.live as Json;
      unverifiable.push(...inner.unverifiable);
    } else if (isSecretKey(k) && typeof v === 'string' && v !== '' && v !== SECRET_SET && !isPlaceholder(v)) {
      if (fpOf(l[k]) !== undefined) {
        // Same fingerprint: equal, silent. Different: a real change that apply sends (no --rotate-secret needed).
        d[k] = fpMark(fingerprint(v));
      } else if (l[k] === SECRET_SET) {
        d[k] = SECRET_SET;
        unverifiable.push(path);
      } else if (l[k] === undefined || l[k] === null) {
        d[k] = SECRET_SET;
        if (!reported) {
          l[k] = SECRET_SET;
          unverifiable.push(path);
        }
      }
    }
  }
  return { desired: d, live: isObj(live) || unverifiable.length ? l : live, unverifiable };
}

/** The live document without the secret markers and server defaults the file says nothing about. */
function withoutUnstated(live: Json, desired: Json, defaulted: readonly string[] = []): Json {
  if (!isObj(live)) return live;
  const want = isObj(desired) ? desired : {};
  const out: { [k: string]: Json } = {};
  for (const [k, v] of Object.entries(live)) {
    if (!(k in want) && (v === SECRET_SET || fpOf(v) !== undefined || defaulted.includes(k))) continue;
    out[k] = isObj(v) && isObj(want[k]) ? withoutUnstated(v, want[k]!) : v;
  }
  return out;
}

/** How close two key names are (edit distance). */
function distance(a: string, b: string): number {
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) row[j] = Math.min(prev[j]! + 1, row[j - 1]! + 1, prev[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = row;
  }
  return prev[b.length]!;
}

export function didYouMean(key: string, known: readonly string[]): string {
  const norm = (x: string) => x.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
  const best = [...known].sort((a, b) => distance(norm(key), a) - distance(norm(key), b))[0];
  return best && distance(norm(key), best) <= Math.max(2, Math.floor(key.length / 3)) ? ` (did you mean ${best}?)` : '';
}

/** The value of an unknown key as an error shows it: scalars only, a secret-named key never. */
function shownValue(key: string, value: Json | undefined): string {
  if (isSecretKey(key)) return REDACTED;
  if (value === null || typeof value === 'boolean' || typeof value === 'number') return String(value);
  if (typeof value === 'string') return hasPlaceholder(value) ? value : JSON.stringify(value.length > 40 ? `${value.slice(0, 40)}…` : value);
  return Array.isArray(value) ? '[…]' : '{…}';
}

/**
 * Said under every refused field or value: a file written for a newer release names settings this CLI does not
 * know, and the CLI is the part to update.
 */
export function upgradeHint(): string {
  return `If the file was written for a newer release, upgrade the CLI (this is @atlasauth/cli ${getVersion()}): npm install -g @atlasauth/cli@latest, or pin the current version in your CI.`;
}

const EXTERNAL_ID_REF = /\{\{\s*user\.(?:external_id|externalId)\s*\}\}/;

/** A claim template that reads `user.external_id` renders empty for every user the app never set one on. */
function emptyClaimWarnings(sections: ConfigPlan['sections']): string[] {
  const out: string[] = [];
  const walk = (v: Json, path: string) => {
    if (typeof v === 'string') {
      if (EXTERNAL_ID_REF.test(v)) out.push(`${path}: the template reads user.external_id, which renders empty for users that have none. Set external_id on every user, or keep the claim optional in the consumer.`);
    } else if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${path}[${i}]`));
    else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) walk(x, `${path}.${k}`);
  };
  for (const sec of sections) walk(sec.doc, sec.type);
  return out;
}

/** What a scope reads as when the file does not state the key. */
const SCOPE_DEFAULTS = [['sensitive', false], ['requires_verified_client', false], ['requires_client_level', 'any'], ['owner_exempt', false], ['optional', false]] as const;

/** Spellings people try that live somewhere else: where the setting really is. */
const MOVED_KEYS: Record<string, string> = {
  'branding.privacyPolicyUrl': 'branding.legal.privacyUrl',
  'branding.privacy_policy_url': 'branding.legal.privacyUrl',
  'branding.privacyUrl': 'branding.legal.privacyUrl',
  'branding.termsUrl': 'branding.legal.termsUrl',
  'branding.termsOfServiceUrl': 'branding.legal.termsUrl',
  'branding.termsOfUseUrl': 'branding.legal.termsUrl',
  'branding.tosUrl': 'branding.legal.termsUrl',
  'branding.terms_url': 'branding.legal.termsUrl',
};

/** Walk a document against a key tree: `'*'` is a map with free keys, `'[]'` a list of objects, null a leaf. */
function walkKeyTree(value: Json | undefined, tree: KeyTree | null, label: string, path: string, out: string[]): void {
  if (!tree || value === undefined || value === null) return;
  if ('[]' in tree) {
    asArray(value).forEach((item, i) => walkKeyTree(item, tree['[]']!, label, `${path}[${i}]`, out));
    return;
  }
  if (!isObj(value)) return;
  const known = Object.keys(tree);
  for (const [k, v] of Object.entries(value)) {
    if ('*' in tree) walkKeyTree(v, tree['*']!, label, `${path}.${k}`, out);
    else if (!(k in tree)) out.push(`UNKNOWN_FIELD_VALUE ${path}.${k}=${shownValue(k, v)}  (${label}: ${k}${MOVED_KEYS[`${path}.${k}`] ? ` is not a branding field: it lives at ${MOVED_KEYS[`${path}.${k}`]} (a url under branding: legal: { privacyUrl, termsUrl })` : didYouMean(k, known)})`);
    else walkKeyTree(v, tree[k]!, label, `${path}.${k}`, out);
  }
}

/**
 * The keys in one parsed resource file that no spec knows, each as `UNKNOWN_FIELD_VALUE <path>=<value>` and then
 * the section, the key and its nearest real key.
 */
function unknownFileKeys(spec: ResourceSpec, doc: Json): string[] {
  const out: string[] = [];
  const check = (value: Json, known: readonly string[], label: string, path: string) => {
    if (!isObj(value)) return;
    for (const k of Object.keys(value)) {
      if (!known.includes(k)) out.push(`UNKNOWN_FIELD_VALUE ${path}.${k}=${shownValue(k, value[k])}  (${label}: ${k}${didYouMean(k, known)})`);
    }
  };
  if (spec.kind === 'collection') {
    for (const entry of asArray(doc)) {
      const key = spec.keyOf(entry);
      check(entry, spec.fileKeys, `${spec.type} ${key || '(no key)'}`, `${spec.type}[${key || '?'}]`);
    }
  } else if (spec.keyTree) {
    walkKeyTree(doc, spec.keyTree, spec.type, spec.type, out);
  } else if (spec.fileKeys) {
    check(doc, spec.fileKeys, spec.type, spec.type);
    for (const [k, known] of Object.entries(spec.nestedKeys ?? {})) if (isObj(doc)) check(doc[k]!, known, `${spec.type}.${k}`, `${spec.type}.${k}`);
  }
  return out;
}

/** The API's rule for a client-chosen webhook signing secret, including its `atlas_<env>_whsec_` form. */
const WEBHOOK_SECRET = /^(?:atlas_(?:live|test)_)?whsec_[A-Za-z0-9+/=_-]{32,256}$/;

/** A `${VAR}` still in a value: there is nothing to check yet, and apply refuses it on its own. */
const hasPlaceholder = (v: Json | undefined): boolean => typeof v === 'string' && /\$\{[A-Z0-9_]+\}/.test(v);

/** Longest consent-screen text of a scope (a description, per locale) and its label. */
const SCOPE_DESCRIPTION_MAX = 2000;
const SCOPE_LABEL_MAX = 500;

/** What one resource file's values break, from each spec's own rules. */
function invalidFileValues(spec: ResourceSpec, doc: Json): string[] {
  if (spec.kind === 'singleton') {
    // A document with keys is a mapping: a list or a scalar there would otherwise read as "nothing set".
    if (spec.fileKeys && doc !== null && !isObj(doc)) return [`${spec.type}: must be a mapping of settings, not ${Array.isArray(doc) ? 'a list' : 'a single value'}.`];
    return spec.validate?.(doc as Config) ?? [];
  }
  if (!spec.validate) return [];
  const out: string[] = [];
  for (const entry of asArray(doc)) out.push(...spec.validate(entry));
  return out;
}

/** A document without any "(secret set)" marker: what an export writes and what apply sends. */
function withoutMarkers(value: Json): Json {
  if (Array.isArray(value)) return value.map(withoutMarkers);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== SECRET_SET && fpOf(v) === undefined).map(([k, v]) => [k, withoutMarkers(v)]));
  }
  return value;
}

/** An origin list in either form (strings, or { origin, integration }) as plain strings. */
function originStrings(list: Json): string[] {
  return (Array.isArray(list) ? list : []).map((e) => (typeof e === 'string' ? e : String(obj(e).origin ?? '')));
}

/** auth_config without the integration hints, which belong to allowed_origins. */
function stripOriginIntegrations(authConfig: Json): Record<string, Json> {
  const { originIntegrations: _hints, ...rest } = obj(authConfig);
  return rest;
}

/** A stable natural key for an SSO connection, which has no name field. */
function ssoKey(config: Config): string {
  const c = obj(config);
  const type = String(c.type ?? 'sso');
  const id =
    c.oidc_issuer ?? c.saml_idp_entity_id ?? c.saml_sp_entity_id ?? c.discourse_provider_url ?? '';
  return `${type}:${String(id)}`;
}

/** Configure an OAuth provider: credentials/scopes (PUT), then scope + enabled toggles. */
/** native_client_ids as a trimmed list, from a comma/space string or a list; null when absent or not a string/list. */
function nativeIds(v: Json | undefined): string[] | null {
  const parts = typeof v === 'string' ? v.split(/[\s,]+/) : Array.isArray(v) && v.every((x) => typeof x === 'string') ? (v as string[]).flatMap((x) => x.split(/[\s,]+/)) : null;
  return parts ? parts.filter(Boolean) : null;
}

async function putProvider(http: ConfigHttp, config: Config): Promise<void> {
  const c = obj(config);
  // Provider settings (a tenant, a domain, Apple's team/key ids) ride along in `values`.
  const values: Record<string, Json> = { ...obj(c.values ?? null) };
  if (c.client_id !== undefined && c.client_id !== null) values.client_id = c.client_id;
  // A secret only exists here when the file carried a ${ENV} placeholder for it.
  if (c.client_secret !== undefined && c.client_secret !== null) {
    values.client_secret = c.client_secret;
  }
  const body: Record<string, Json> = {};
  if (Object.keys(values).length) body.values = values;
  if (Array.isArray(c.scopes)) body.scopes = c.scopes;
  // Credential-less providers (siwe, siws, siwb, siwf) take verifier settings instead.
  if (c.settings && typeof c.settings === 'object' && !Array.isArray(c.settings)) {
    const settings: Record<string, Json> = { ...c.settings };
    // The API takes native_client_ids as a comma string; "" clears the stored list.
    const ids = nativeIds(settings.native_client_ids);
    if (ids !== null) settings.native_client_ids = ids.join(',');
    body.settings = settings;
  }
  if (c.mode !== undefined) body.mode = c.mode;
  const provider = String(c.provider ?? '');
  // Atlas's shared development credentials (development instances): its own request, before enabling.
  if (c.use_shared_dev_credentials === true || (c.use_shared_dev_credentials === false && !Object.keys(body).length)) {
    await http.put(`/v1/oauth_providers/${enc(provider)}`, { use_shared_dev_credentials: c.use_shared_dev_credentials });
  }
  const scoped = c.allow_sign_in !== undefined || c.allow_sign_up !== undefined;
  // A credentials write carries scope and enabled in the same call, so a new provider is never checked
  // (or created) in a separate step that could miss it. Without credentials they need their own calls.
  if (body.values !== undefined) {
    if (scoped) {
      body.allow_sign_in = c.allow_sign_in ?? true;
      body.allow_sign_up = c.allow_sign_up ?? true;
    }
    if (typeof c.enabled === 'boolean') body.enabled = c.enabled;
    await http.put(`/v1/oauth_providers/${enc(provider)}`, body);
    return;
  }
  if (Object.keys(body).length) {
    await http.put(`/v1/oauth_providers/${enc(provider)}`, body);
  }
  if (scoped) {
    await http.post(`/v1/oauth_providers/${enc(provider)}/scope`, {
      allow_sign_in: c.allow_sign_in ?? true,
      allow_sign_up: c.allow_sign_up ?? true,
    });
  }
  if (c.enabled !== undefined) {
    await http.post(`/v1/oauth_providers/${enc(provider)}/enabled`, { enabled: c.enabled });
  }
}

async function putEmail(http: ConfigHttp, config: Config): Promise<void> {
  const c = obj(config);
  const body: Record<string, Json> = {};
  if (c.subject !== undefined) body.subject = c.subject;
  if (c.text !== undefined) body.text = c.text;
  await http.put(`/v1/email_templates/${enc(String(c.name ?? ''))}`, body);
}

const ORG_BRANDING_KEYS = ['organization_id', 'display_name', 'logo_url', 'primary_color', 'support_url', 'custom_domain'] as const;

async function putOrgBranding(http: ConfigHttp, config: Config): Promise<void> {
  const c = obj(config);
  const body: Record<string, Json> = {};
  for (const k of ORG_BRANDING_KEYS) {
    if (k === 'organization_id') continue;
    // null clears the field back to the instance brand; absent leaves it alone.
    if (c[k] !== undefined) body[k] = c[k] as Json;
  }
  await http.put(`/v1/organizations/${enc(String(c.organization_id ?? ''))}/branding`, body);
}

async function patchOrgPolicy(http: ConfigHttp, config: Config): Promise<void> {
  const c = obj(config);
  const body: Record<string, Json> = {};
  for (const k of ORG_POLICY_KEYS) {
    if (k === 'organization_id') continue;
    if (c[k] !== undefined && c[k] !== null) body[k] = c[k];
  }
  await http.patch(`/v1/organizations/${enc(String(c.organization_id ?? ''))}/policy`, body);
}

// ───────────────────────────── the command ─────────────────────────────

/** `atlas config export|import` — Auth0 `deploy-cli`-style config-as-code. */
/** `atlas config schema [--out <file>]`: the JSON Schema of atlas.yaml, built from the registry (no login needed). */
async function schemaConfig(ctx: RunContext, values: Values): Promise<number> {
  const text = `${JSON.stringify(configJsonSchema(registry()), null, 2)}\n`;
  const out = str(values, 'out');
  if (out) {
    writeFileSync(out, text);
    ctx.io.out(`Wrote the atlas.yaml JSON Schema to ${out}.`);
  } else ctx.io.out(text.trimEnd());
  return 0;
}

export async function config(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const sub = args.positionals[1];
  switch (sub) {
    case 'export':
      return exportConfig(ctx, args.values);
    case 'import':
      return importConfig(ctx, args.values);
    case 'plan':
      return planConfig(ctx, args.values, { dir: resolveDir(args.values), format: resolveFormat(args.values), env: readSecretsEnv(ctx, args.values) });
    case 'promote':
      return promoteConfig(ctx, args.values);
    case 'schema':
      return schemaConfig(ctx, args.values);
    case 'snapshot':
    case 'snapshots':
    case 'diff':
    case 'restore':
      return configHistory(ctx, args);
    default:
      throw new CliError(
        sub
          ? `Unknown subcommand 'config ${sub}'. Try: export, import, plan, promote, schema, snapshot, snapshots, diff, restore.`
          : 'config needs a subcommand: export, import, plan, promote, schema, snapshot, snapshots, diff, restore.',
      );
  }
}

export function resolveFormat(values: Values): Format {
  const raw = str(values, 'format');
  if (raw === undefined) return 'json';
  if (raw !== 'json' && raw !== 'yaml') {
    throw new CliError(`--format must be 'json' or 'yaml', got '${raw}'.`);
  }
  return raw;
}

function resolveDir(values: Values): string {
  return str(values, 'dir') || './atlas-config';
}

/** Build the config HTTP client from the resolved profile credential. */
function requireHttp(ctx: RunContext, values: Values, onUnknownFields?: (n: UnknownFieldsNotice) => void): ConfigHttp {
  const auth = resolveAuth(ctx, values);
  const make = ctx.makeHttp ?? createConfigHttp;
  return make({ secretKey: auth.secretKey, apiUrl: auth.apiUrl, ...(onUnknownFields ? { onUnknownFields } : {}) });
}

/** Write every resource type's live config to `dir` (deterministic, secrets omitted); returns the file count. */
async function writeExport(http: ConfigHttp, dir: string, format: Format): Promise<number> {
  const ext = format === 'json' ? 'json' : 'yaml';
  mkdirSync(dir, { recursive: true });
  let fileCount = 0;

  for (const spec of registry()) {
    if (spec.kind === 'singleton') {
      const live = await spec.fetchLive(http);
      if (live === null) continue; // nothing to write (e.g. no schema registered)
      writeFileSync(join(dir, `${spec.type}.${ext}`), serialize(withoutMarkers(live), format));
      fileCount += 1;
    } else {
      const entries = (await spec.fetchLive(http)).filter((e) => !e.managedBy);
      // Deterministic: entries sorted by natural key, keys sorted inside each.
      const sorted = [...entries].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
      // A type that binds by id exports it, so export -> import matches the same live entry (never by name).
      const doc = sorted.map((e) => canonicalize(withoutMarkers(spec.matchById && e.id ? { id: e.id, ...(e.config as Record<string, unknown>) } : e.config)));
      writeFileSync(join(dir, `${spec.type}.${ext}`), serialize(doc, format));
      fileCount += 1;
    }
  }
  return fileCount;
}

async function exportConfig(ctx: RunContext, values: Values): Promise<number> {
  const http = requireHttp(ctx, values);
  const dir = resolveDir(values);
  const format = resolveFormat(values);
  const fileCount = await writeExport(http, dir, format);

  ctx.io.out(`Exported ${fileCount} resource file(s) to ${dir} (${format}).`);
  ctx.io.out('Secrets are never exported — supply any credential at import via a ${ENV} placeholder.');
  return 0;
}

export interface Change {
  type: string;
  action: 'create' | 'update' | 'delete';
  key: string;
  /** The live document (absent on a create). Carried for `atlas config plan`'s field diff. */
  before?: Config;
  /** The desired document (absent on a delete). A secret value appears only as "(secret set)". */
  after?: Config;
  /** The file's document with its real values: what `--show-secrets` prints. */
  raw?: Config;
  /** Secrets known to differ, or being re-sent, that the documents alone do not show. */
  changedSecrets?: string[];
}

/** A planned change and the call that applies it. */
export interface PlannedChange extends Change {
  apply: () => Promise<void>;
}

/** What `atlas config import` would do: the changes, the unchanged count and the skipped deletes. */
export interface ConfigPlan {
  changes: PlannedChange[];
  unchanged: number;
  skippedDeletes: Change[];
  /** Live user-owned / external entries left out of the diff (see --include-owned). */
  skippedOwned: Change[];
  /** Live resources owned by a connected platform: shown for information, never changed. */
  managed: Array<{ type: string; key: string; managedBy: string }>;
  /** Advice about the file (a secret unused in native mode, …). */
  warnings: string[];
  /** Error-level findings printed with the plan (they do not change the exit code): e.g. no usable sign-up method. */
  errors?: string[];
  /** Secrets in the file that Atlas cannot compare with what it stores. */
  unverifiableSecrets: Array<{ type: string; key: string; path: string }>;
  /** Each section of the file after `requires:` and `code_file` were resolved (a skipped section is absent): what the limit checks read. */
  sections: Array<{ type: string; doc: Json }>;
  /** Dry-run every change against the server (writes only inside its rolled-back dry run). */
  preflight: () => Promise<PreflightReport>;
}

const INSTANCE_PLACEHOLDERS = ['fapi_host', 'frontend_api_url', 'id'] as const;

/**
 * Values for `${instance.fapi_host}`, `${instance.frontend_api_url}` and `${instance.id}`, read
 * from the instance the key targets. One GET, and only when the config text uses one.
 */
async function instancePlaceholderValues(http: ConfigHttp, text: string): Promise<Record<string, string>> {
  const used = [...text.matchAll(/\$\{instance\.([A-Za-z0-9_]*)\}/g)].map((m) => m[1]!);
  if (used.length === 0) return {};
  const bad = used.filter((n) => !(INSTANCE_PLACEHOLDERS as readonly string[]).includes(n));
  if (bad.length) {
    throw new CliError(
      `Unknown placeholder(s): ${[...new Set(bad)].map((n) => `\${instance.${n}}`).join(', ')}. Allowed: ${INSTANCE_PLACEHOLDERS.map((n) => `\${instance.${n}}`).join(', ')}.`,
    );
  }
  const inst = await http.get<{ id?: string; frontend_api_host?: string | null }>('/v1/instance');
  const host = inst.frontend_api_host ?? '';
  if (!host && used.some((n) => n !== 'id')) throw new CliError('This instance has no Frontend API host yet, so ${instance.fapi_host} and ${instance.frontend_api_url} cannot be filled in.');
  return { 'instance.fapi_host': host, 'instance.frontend_api_url': `https://${host}`, 'instance.id': inst.id ?? '' };
}

/**
 * Diff a config directory against the live instance. Nothing is written: the
 * returned changes carry their own `apply`. Used by `atlas config import` and by
 * `atlas migrate better-auth` (which shows the plan before applying it).
 */
export async function planConfigImport(
  rawHttp: ConfigHttp,
  opts: { dir: string; format: Format; env: NodeJS.ProcessEnv; prune: boolean; pruneTypes?: readonly string[]; forceHook?: boolean; rotateSecrets?: boolean; baseDir?: string; includeOwned?: boolean; matchByName?: boolean },
): Promise<ConfigPlan> {
  const { dir, format } = opts;
  // Every change's apply runs through `gate`, so the pre-flight pass can turn the same calls into the server's dry run.
  const gate = switchableHttp(rawHttp);
  const http = gate.http;
  let env = opts.env;
  const applyOpts: ApplyOpts = { forceHook: opts.forceHook === true };
  const ext = format === 'json' ? 'json' : 'yaml';
  if (!existsSync(dir)) {
    throw new CliError(`Config directory not found: ${dir}. Run 'atlas config export' first.`);
  }
  const present = new Set(readdirSync(dir));

  // `requires:` first (an unset variable drops the section or entry and is never a deletion), then `code_file`.
  const requiresNotes: string[] = [];
  const prepared = new Map<string, { doc: Json; skippedKeys: Set<string>; skippedSection: boolean }>();
  const files = registry().flatMap((spec) => {
    if (!present.has(`${spec.type}.${ext}`)) return [];
    const req = applyRequires(spec.type, bareUrlItems(spec.type, deserialize(readFileSync(join(dir, `${spec.type}.${ext}`), 'utf8'), format)), env, spec.kind === 'collection' ? (e) => spec.keyOf(e) : undefined);
    requiresNotes.push(...req.notes);
    const doc = req.skippedSection ? null : resolveCodeFiles(spec.type, req.doc, opts.baseDir ?? dir);
    prepared.set(spec.type, { doc, skippedKeys: req.skippedKeys, skippedSection: req.skippedSection });
    return req.skippedSection ? [] : [{ spec, doc }];
  });
  env = { ...env, ...(await instancePlaceholderValues(http, JSON.stringify(files.map((f) => f.doc)))) };
  // A ${VAR} nobody supplied is an error for plan as for apply: it would otherwise plan, and be stored, as the literal text.
  const unset = unresolvedIn(files.map(({ doc }) => interpolate(doc, env)));
  if (unset.length) throw new CliError(`Unresolved placeholder(s): ${unset.map((n) => `\${${n}}`).join(', ')}. Set them in the environment or in --secrets-file.`);
  const unknown = files.flatMap(({ spec, doc }) => unknownFileKeys(spec, doc));
  if (unknown.length) throw new CliError(`Unknown key(s) in the config:\n  ${unknown.join('\n  ')}\n${upgradeHint()}`);
  const invalid = files.flatMap(({ spec, doc }) => invalidFileValues(spec, interpolate(doc, env)));
  if (invalid.length) throw new CliError(`Invalid value(s) in the config:\n  ${invalid.join('\n  ')}`);

  const rotate = opts.rotateSecrets === true;
  const warnings: string[] = [...requiresNotes];
  const sections: ConfigPlan['sections'] = [];
  const unverifiableSecrets: ConfigPlan['unverifiableSecrets'] = [];
  const changes: PlannedChange[] = [];
  let unchanged = 0;
  const skippedDeletes: Change[] = [];
  const skippedOwned: Change[] = [];
  const managed: ConfigPlan['managed'] = [];

  for (const spec of registry()) {
    // A `prune: false` type is deleted only when named in --prune-type, never by a bare --prune.
    const prune = spec.kind === 'collection' && spec.prune === false ? (opts.pruneTypes ?? []).includes(spec.type) : opts.prune;
    const file = `${spec.type}.${ext}`;
    // A type with no file is simply NOT MANAGED — leave live untouched.
    if (!present.has(file)) continue;
    const prep = prepared.get(spec.type)!;
    if (prep.skippedSection) continue;
    const parsed = interpolate(prep.doc, env);
    sections.push({ type: spec.type, doc: parsed });
    const setKeys = setKeysOf(spec.type);

    if (spec.kind === 'singleton') {
      const desired = parsed;
      const liveRaw = await spec.fetchLive(http);
      const norm = spec.normalize ?? ((c: Config) => c);
      const desiredN = norm(desired);
      // A section that only clears fields (all null) against nothing live is already satisfied.
      if (liveRaw === null && onlyNulls(desiredN)) {
        unchanged += 1;
        continue;
      }
      if (liveRaw === null) {
        const masked = reconcileSecrets(desiredN, undefined, true).desired;
        changes.push({ type: spec.type, action: 'create', key: '', after: masked, raw: desiredN, apply: () => spec.apply(http, desired, applyOpts) });
        continue;
      }
      const trimmed = withoutUnstated(comparable(norm(liveRaw), desiredN, prune && spec.partialWrite !== true), desiredN);
      const seen = spec.align ? spec.align(trimmed as Config, desiredN) : trimmed;
      const r = reconcileSecrets(desiredN, seen, spec.reportsSecrets === true);
      const forced = rotate ? r.unverifiable : [];
      if (!rotate) unverifiableSecrets.push(...r.unverifiable.map((path) => ({ type: spec.type, key: '', path })));
      // A set-valued field compares without its order (a re-plan after apply shows nothing).
      const sortedDesired = sortSets(r.desired, setKeys);
      const sortedLive = sortSets(r.live as Json, setKeys);
      if (forced.length === 0 && deepEqual(sortedDesired, sortedLive)) {
        unchanged += 1;
        continue;
      }
      changes.push({ type: spec.type, action: 'update', key: '', before: sortedLive, after: sortedDesired, raw: desiredN, changedSecrets: forced, apply: () => spec.apply(http, desired, applyOpts) });
      continue;
    }

    // Collection: diff desired-by-key against live-by-key.
    const desiredList = asArray(parsed);
    const desiredByKey = new Map<string, Config>();
    const wantedIds = new Set<string>();
    for (const raw of desiredList) {
      // The id only picks the live entry; it is not a field to diff or send.
      const id = spec.matchById ? obj(raw).id : undefined;
      if (typeof id === 'string' && id) wantedIds.add(id);
    }
    const desiredId = new Map<string, string>();
    const desiredRef = new Map<string, string>();
    const wantedRefs = new Set<string>();
    for (const raw of desiredList) {
      // Only types that match by id drop it; elsewhere `id` is a real field (an integration's id is its key).
      const { id, ...rest } = obj(raw);
      const cfg = spec.matchById ? rest : raw;
      if (spec.matchById && typeof id === 'string' && id) desiredId.set(spec.keyOf(cfg), id);
      desiredByKey.set(spec.keyOf(cfg), cfg);
      const ref = spec.strictMatch ? obj(cfg).external_ref : undefined;
      if (typeof ref === 'string' && ref) {
        desiredRef.set(spec.keyOf(cfg), ref);
        wantedRefs.add(ref);
      }
    }
    const byName = !spec.strictMatch || opts.matchByName === true;
    const all = await spec.fetchLive(http);
    for (const e of all) if (e.managedBy) managed.push({ type: spec.type, key: e.key, managedBy: e.managedBy });
    // Owned entries stay out unless declared (by id or name) or asked for.
    const live = all.filter((e) => {
      if (e.managedBy) return false;
      if (!e.owned || opts.includeOwned || wantedIds.has(e.id) || (e.ref !== undefined && wantedRefs.has(e.ref)) || (byName && desiredByKey.has(e.key))) return true;
      skippedOwned.push({ type: spec.type, action: 'delete', key: e.key, before: e.config });
      return false;
    });
    const liveByKey = new Map(live.map((e) => [e.key, e]));
    const liveById = new Map(live.map((e) => [e.id, e]));
    const liveByRef = new Map(live.filter((e) => e.ref).map((e) => [e.ref!, e]));
    const matched = new Set<LiveEntry>();

    for (const [key, cfg] of desiredByKey) {
      const wantId = desiredId.get(key);
      const wantRef = desiredRef.get(key);
      const existing = (wantId ? liveById.get(wantId) : undefined) ?? (wantRef ? liveByRef.get(wantRef) : undefined) ?? (byName ? liveByKey.get(key) : undefined);
      const sameName = !existing && !wantId && !wantRef ? all.find((e) => !e.managedBy && e.key === key) : undefined;
      if (sameName) warnings.push(`${spec.type} '${key}': a live entry (${sameName.id}) has this name but the file gives no id or external_ref, so it is planned as a create, not matched by name. Add id: ${sameName.id} (or an external_ref) to bind it, or pass --match-by-name (deprecated).`);
      if (existing) matched.add(existing);
      warnings.push(...(spec.warnings?.(cfg, existing?.config) ?? []));
      if (!existing) {
        changes.push({ type: spec.type, action: 'create', key, after: reconcileSecrets(cfg, undefined, true).desired, raw: cfg, apply: () => spec.create(http, cfg) });
        continue;
      }
      const seen = spec.align ? spec.align(withoutUnstated(comparable(existing.config, cfg, prune), cfg, spec.defaulted), cfg) : withoutUnstated(comparable(existing.config, cfg, prune), cfg, spec.defaulted);
      const r = reconcileSecrets(cfg, seen, spec.reportsSecrets === true);
      const unverifiable = [...r.unverifiable];
      const liveSeen = obj(r.live as Json);
      for (const k of spec.writeOnly ?? []) {
        if (obj(r.desired)[k] === undefined) continue;
        liveSeen[k] = obj(r.desired)[k]!;
        unverifiable.push(k);
      }
      let forced = rotate ? unverifiable : [];
      let unknownToApi = rotate ? [] : unverifiable;
      if (spec.secretChanged && unverifiable.length) {
        const changed = await spec.secretChanged(http, existing, cfg);
        if (changed !== null) {
          forced = changed ? unverifiable : [];
          unknownToApi = [];
        }
      }
      unverifiableSecrets.push(...unknownToApi.map((path) => ({ type: spec.type, key, path })));
      const sortedDesired = sortSets(r.desired, setKeys);
      const sortedLive = sortSets(liveSeen, setKeys);
      if (forced.length === 0 && deepEqual(sortedDesired, sortedLive)) {
        unchanged += 1;
        continue;
      }
      if (!spec.update) {
        throw new CliError(
          `${spec.type} '${key}' changed but is immutable; recreate it instead.`,
        );
      }
      const upd = spec.update;
      changes.push({ type: spec.type, action: 'update', key, before: sortedLive, after: sortedDesired, raw: cfg, changedSecrets: forced, apply: () => upd(http, existing, cfg) });
    }

    for (const entry of live) {
      if (matched.has(entry)) continue;
      // An entry `requires:` left out is not in the file on purpose: its live counterpart is never a deletion.
      if (prep.skippedKeys.has(entry.key)) continue;
      const change: Change = { type: spec.type, action: 'delete', key: entry.key, before: entry.config };
      if (!spec.remove) {
        skippedDeletes.push(change);
        continue;
      }
      if (prune) {
        const rm = spec.remove;
        changes.push({ ...change, apply: () => rm(http, entry) });
      } else {
        skippedDeletes.push(change);
      }
    }
  }
  // Email methods in the file with no sender anywhere: they stay inactive, so say how to fix it.
  const strategies = obj(obj(sections.find((x) => x.type === 'instance')?.doc ?? null).auth_config ?? null).strategies;
  if (isObj(strategies) && ['password', 'emailCode', 'emailLink'].some((k) => strategies[k] === true) && !present.has(`email_provider.${ext}`)) {
    try {
      const p = await http.get<{ configured?: boolean }>('/v1/messaging_providers/email');
      if (p?.configured === false) {
        // The API's own rule (instance `inactive_methods` / `limited_methods`): the code and link methods are off without a sender;
        // password stays on for people who already have one, and loses reset and (with email verification on) sign-up.
        const codes = (['emailCode', 'emailLink'] as const).filter((k) => strategies[k] === true);
        if (codes.length) warnings.push(`strategies ${codes.join(' / ')} are on but no email provider is set, so they stay inactive. ${EMAIL_PROVIDER_FIX}`);
        if (strategies.password === true) {
          const verifies = obj(obj(sections.find((x) => x.type === 'instance')?.doc ?? null).auth_config ?? null).requireEmailVerification !== false;
          warnings.push(`strategy password is on and stays active, but password reset${verifies ? ' and sign-up (which verifies the address by email)' : ''} need an email provider. ${EMAIL_PROVIDER_FIX}`);
        }
      }
    } catch {
      // Advice only: never fail a plan over it.
    }
  }
  // Providers this plan creates or changes: say which redirect URIs must be registered with each.
  const touched = new Set(changes.filter((c) => c.type === 'oauth_providers' && c.action !== 'delete').map((c) => c.key));
  if (touched.size) warnings.push(...(await providerRedirectUriWarnings(http, sections, touched)));
  // The instance, once this file is applied, must still let someone sign up.
  const section = (type: string) => sections.find((x) => x.type === type)?.doc;
  const errors: string[] = [];
  const noSignup = await signupUsabilityError(http, {
    instance: section('instance'),
    signInWithAtlas: section('sign_in_with_atlas'),
    oauthProviders: section('oauth_providers'),
    emailProviderInFile: present.has(`email_provider.${ext}`),
  });
  if (noSignup) errors.push(noSignup);
  const typeOrder = new Map(registry().map((s, i) => [s.type, i] as const));
  const preflight = () => runPreflight(changes, gate, typeOrder, (c) => unresolvedPlaceholders([c]).length > 0);
  warnings.push(...emptyClaimWarnings(sections));
  return { changes, unchanged, skippedDeletes, skippedOwned, managed, warnings, errors, unverifiableSecrets, sections, preflight };
}

/** True for a non-empty object whose every leaf is `null` (a file that only clears fields). */
function onlyNulls(x: Json | undefined): boolean {
  if (x === null) return true;
  if (typeof x !== 'object' || Array.isArray(x) || x === undefined) return false;
  const vals = Object.values(x);
  return vals.length > 0 && vals.every(onlyNulls);
}

/**
 * The live document as the plan compares it. With `--prune` the whole live
 * document (keys the file leaves unset show as drift). Without it only the keys
 * the file sets, recursively, so a freshly applied file plans clean. A desired
 * `null` means "unset", so it matches a live key that is absent.
 */
function comparable(live: Config, desired: Config, prune: boolean): Config {
  if (prune) return live;
  if (!isObj(live) || !isObj(desired)) return live;
  const out: { [k: string]: Json } = {};
  for (const k of Object.keys(desired)) {
    const l = live[k];
    if (l === undefined || l === null) {
      if (desired[k] === null) out[k] = null;
      continue;
    }
    out[k] = comparable(l, desired[k]!, false);
  }
  return out;
}

/** The stored credential of a named profile (one profile per environment). */
function profileHttp(ctx: RunContext, name: string): { http: ConfigHttp; secretKey: string } {
  const stored = ctx.config.load().profiles[name];
  if (!stored?.secret_key) {
    throw new CliError(`No profile named '${name}'. Run 'atlas login --profile ${name}' with that environment's secret key.`);
  }
  const secretKey = stored.secret_key;
  const apiUrl = envApiUrl(ctx.env) || stored.api_url || DEFAULT_API_URL;
  const make = ctx.makeHttp ?? createConfigHttp;
  return { http: make({ secretKey, apiUrl }), secretKey };
}

/** True for a production (live) secret key: `atlas_live_sk_…` or `sk_live_…`. */
const isLiveKey = (key: string) => /(?:^|_)live_/.test(key);

/**
 * `atlas config promote --from <profile> --to <profile>`: copy one environment's
 * configuration to another (development → staging → production) through the same
 * plan/apply engine as `config import`. Each environment is a profile holding that
 * instance's secret key. Secrets never travel: `${ENV}` placeholders stay as they
 * are and credentials are set per environment. `--dry-run` prints the plan only;
 * applying to a live (production) key needs `--yes`.
 */
async function promoteConfig(ctx: RunContext, values: Values): Promise<number> {
  const from = str(values, 'from');
  const to = str(values, 'to');
  if (!from || !to) throw new CliError('promote needs --from <profile> and --to <profile> (one profile per environment).');
  if (from === to) throw new CliError('--from and --to name the same profile.');
  const format = resolveFormat(values);
  const dryRun = values['dry-run'] === true;
  const prune = values.prune === true;

  const source = profileHttp(ctx, from);
  const target = profileHttp(ctx, to);
  if (source.secretKey === target.secretKey) {
    throw new CliError(`Profiles '${from}' and '${to}' hold the same secret key — they are the same environment.`);
  }
  if (!dryRun && isLiveKey(target.secretKey) && values.yes !== true) {
    throw new CliError(`'${to}' is a live (production) environment. Review with --dry-run, then re-run with --yes to apply.`);
  }

  const dir = mkdtempSync(join(tmpdir(), 'atlas-promote-'));
  try {
    await writeExport(source.http, dir, format);
    const plan = await planConfigImport(target.http, { dir, format, env: ctx.env, prune, pruneTypes: list(values, 'prune-type'), includeOwned: values['include-owned'] === true, matchByName: values['match-by-name'] === true });
    ctx.io.out(`Promoting ${from} -> ${to}`);
    printPlan(ctx, plan.changes, plan.unchanged, plan.skippedDeletes, { dryRun, prune });
    printPlanNotes(ctx, plan);
    // Same pre-flight as plan/apply, against the target: nothing is written when it would refuse a change.
    const validation = await validatePlan(target.http, plan, values);
    printValidation(ctx, validation);
    if (validationErrors(validation).length) {
      ctx.io.out(`Nothing applied: ${validationErrors(validation).length} change(s) would be refused.`);
      return 1;
    }
    if (dryRun) return 0;
    for (const change of plan.changes) await change.apply();
    ctx.io.out(plan.changes.length ? `Applied ${plan.changes.length} change(s) to ${to}.` : 'No changes to apply.');
    return 0;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function importConfig(ctx: RunContext, values: Values): Promise<number> {
  const http = requireHttp(ctx, values);
  const dir = resolveDir(values);
  const format = resolveFormat(values);
  const dryRun = values['dry-run'] === true;
  const prune = values.prune === true;

  const plan = await planConfigImport(http, { dir, format, env: readSecretsEnv(ctx, values), prune, pruneTypes: list(values, 'prune-type'), includeOwned: values['include-owned'] === true, matchByName: values['match-by-name'] === true, forceHook: values['force-hook'] === true, rotateSecrets: values['rotate-secret'] === true });
  printPlan(ctx, plan.changes, plan.unchanged, plan.skippedDeletes, { dryRun, prune });
  printPlanNotes(ctx, plan);

  // Same pre-flight as plan/apply: nothing is written when the server would refuse a change.
  const validation = await validatePlan(http, plan, values);
  printValidation(ctx, validation);
  if (validationErrors(validation).length) {
    ctx.io.out(`Nothing applied: ${validationErrors(validation).length} change(s) would be refused. Fix them and run again.`);
    return 1;
  }
  if (dryRun) return 0;
  // --snapshot: save the live configuration first, so `atlas config restore` can undo this apply.
  if (values.snapshot === true && plan.changes.length) {
    const snap = await http.post<{ version: number }>('/v1/instance/config_snapshots', { label: 'Before atlas config import' });
    ctx.io.out(`Saved the current configuration as version ${snap.version}.`);
  }
  for (const change of plan.changes) await change.apply();
  if (plan.changes.length) ctx.io.out(`Applied ${plan.changes.length} change(s).`);
  else ctx.io.out('No changes to apply.');
  return 0;
}

/** One differing field between the live and the desired document. */
export interface FieldDiff {
  path: string;
  before?: Json;
  after?: Json;
}

/** Leaf-level differences between two documents, as dotted paths (arrays compare whole). */
export function diffFields(before: Json | undefined, after: Json | undefined, path = ''): FieldDiff[] {
  if (isObj(before) && isObj(after)) {
    const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
    return keys.flatMap((k) => diffFields(before[k], after[k], path ? `${path}.${k}` : k));
  }
  if (before !== undefined && after !== undefined && deepEqual(before, after)) return [];
  if (before === undefined && after === undefined) return [];
  return [{ path: path || '(document)', ...(before === undefined ? {} : { before }), ...(after === undefined ? {} : { after }) }];
}

const show = (v: Json | undefined) => (v === undefined ? '(unset)' : typeof v === 'string' ? JSON.stringify(v) : JSON.stringify(v));

/** One printable difference: a secret carries only that it changed. */
export interface PrintedField extends FieldDiff {
  /** A fingerprinted secret that changed: `before`/`after` are the short fingerprints, never a value. */
  fingerprint?: true;
  redacted?: true;
  changed?: true;
}

/**
 * The only form a change's fields are printed or serialised in. A secret-named
 * string is `<redacted>` with a changed flag, whatever the resource; everything else
 * goes through the deep redactor.
 */
export function printedFields(c: Change): PrintedField[] {
  const reveal = revealingSecrets();
  const diffs = diffFields(c.before, reveal ? (c.raw ?? c.after) : c.after);
  const rows: PrintedField[] = diffs.map((f) => {
    const leaf = f.path.split('.').pop()!;
    const was = fpOf(f.before);
    const now = fpOf(f.after);
    if (was !== undefined && now !== undefined) return { path: f.path, fingerprint: true, before: was, after: now };
    const textual = [f.before, f.after].every((v) => v === undefined || v === null || typeof v === 'string');
    if (!reveal && isSecretKey(leaf) && textual && !isPlaceholder(f.after)) return { path: f.path, redacted: true, changed: true };
    return { path: f.path, ...(f.before === undefined ? {} : { before: redactDeep(f.before, leaf) }), ...(f.after === undefined ? {} : { after: redactDeep(f.after, leaf) }) };
  });
  for (const path of c.changedSecrets ?? []) if (!rows.some((r) => r.path === path)) rows.push({ path, redacted: true, changed: true });
  return rows;
}

const printedLine = (f: PrintedField) => (f.fingerprint ? `${f.path}: …${f.before as string} -> …${f.after as string}` : f.redacted ? `${f.path}: ${REDACTED} (changed)` : `${f.path}: ${show(f.before)} -> ${show(f.after)}`);

/** The plan's advice: warnings, and the secrets Atlas cannot compare. */
function printPlanNotes(ctx: RunContext, plan: Pick<ConfigPlan, 'warnings' | 'unverifiableSecrets' | 'errors'>): void {
  for (const e of plan.errors ?? []) ctx.io.out(`error: ${e}`);
  for (const w of plan.warnings) ctx.io.out(`warning: ${w}`);
  for (const u of plan.unverifiableSecrets) {
    ctx.io.out(`note: ${u.type}${u.key ? ` ${u.key}` : ''} ${u.path}: Atlas does not return this value, so a change to it cannot be detected. Send it again with --rotate-secret.`);
  }
}

/**
 * `atlas config plan`: a Terraform-style, read-only diff of a config directory
 * (`atlas config export` output, committed to git) against the live instance.
 * Field-level for updates, `--json` for tooling, and `--exit-code` to exit 2
 * when there is drift so CI can gate on it. Never writes anything.
 */
async function planConfig(ctx: RunContext, values: Values, source: ConfigSource): Promise<number> {
  const http = requireHttp(ctx, values);
  const { dir, format, env } = source;
  const where = source.label ?? dir;
  const prune = values.prune === true;
  const plan = await planConfigImport(http, { dir, format, env, prune, pruneTypes: list(values, 'prune-type'), includeOwned: values['include-owned'] === true, matchByName: values['match-by-name'] === true, rotateSecrets: values['rotate-secret'] === true, baseDir: source.baseDir });
  // The checks apply would hit, so a plan that passes is an apply that will: published limits plus the server's dry run.
  const validation = await validatePlan(http, plan, values);
  const invalid = validationErrors(validation);
  const deletes: Change[] = prune ? [] : plan.skippedDeletes;
  const all: Change[] = plan.changes;
  const rows = all.map((c) => ({
    type: c.type,
    key: c.key || null,
    action: c.action,
    fields: c.action === 'update' ? printedFields(c) : [],
  }));
  const pending = rows.length;

  if (values.json === true) {
    ctx.io.out(
      JSON.stringify(
        {
          object: 'config_plan',
          changes: rows,
          unchanged: plan.unchanged,
          skipped_owned: plan.skippedOwned.length,
          unmanaged_live: deletes.map((d) => ({ type: d.type, key: d.key || null })),
          managed_by_platform: plan.managed.map((m) => ({ type: m.type, key: m.key, managed_by: m.managedBy })),
          warnings: plan.warnings,
          errors: plan.errors ?? [],
          unverifiable_secrets: plan.unverifiableSecrets.map((u) => ({ type: u.type, key: u.key || null, path: u.path })),
          validation: validationJson(validation),
          apply_order: configTypes(),
          has_errors: invalid.length > 0,
          has_changes: pending > 0,
        },
        null,
        2,
      ),
    );
  } else {
    ctx.io.out(`Plan: ${pending} to change, ${plan.unchanged} unchanged${deletes.length ? `, ${deletes.length} live but not in config` : ''}.`);
    const sign = { create: '+', update: '~', delete: '-' } as const;
    for (const c of [...all].sort(sortChange)) {
      const label = c.key ? `${c.type} ${c.key}` : c.type;
      ctx.io.out('');
      ctx.io.out(`${sign[c.action]} ${label} (${c.action})`);
      if (c.action === 'update') {
        for (const f of printedFields(c)) ctx.io.out(`    ${printedLine(f)}`);
      }
    }
    if (deletes.length) {
      ctx.io.out('');
      ctx.io.out(`Live but not in ${where} (kept; pass --prune to plan their deletion, or --prune-type <type> for a type that needs it named):`);
      for (const d of deletes) ctx.io.out(`    ${d.type}${d.key ? ` ${d.key}` : ''}`);
    }
    if (plan.skippedOwned.length) {
      ctx.io.out('');
      ctx.io.out(`Skipped ${plan.skippedOwned.length} live object(s) owned by a user or created by code (pass --include-owned to include them).`);
    }
    if (plan.managed.length) {
      ctx.io.out('');
      ctx.io.out('Managed by a connected platform (not part of this file; never pruned):');
      for (const m of plan.managed) ctx.io.out(`    ${m.type} ${m.key} (${m.managedBy})`);
    }
    if (plan.warnings.length || plan.unverifiableSecrets.length || plan.errors?.length) ctx.io.out('');
    printPlanNotes(ctx, plan);
    printValidation(ctx, validation);
    if (pending === 0) ctx.io.out(`No drift: the instance matches ${where}.`);
  }
  // A file apply would refuse is worse than drift: exit 1, with or without --check.
  if (invalid.length > 0) return 1;
  return wantsCheck(values) && (pending > 0 || (values['fail-on-unmanaged'] === true && deletes.length > 0)) ? 2 : 0;
}

/** What validating a plan found: the published-limit errors and the server's dry-run report (null when it was skipped). */
interface PlanValidation {
  limitErrors: string[];
  report: PreflightReport | null;
}

/**
 * The redirect URIs an operator must register at each social provider this plan touches, so a missing one is named
 * here instead of by the provider's redirect_uri_mismatch at sign-in. A provider in native mode with no client secret
 * needs none for in-page sign-in (and none at all for Google, which Atlas bridges on its own origin); a provider with a
 * client secret, or in redirect mode, needs Atlas's callback. Advice only: an older server or a failed read gives none.
 */
export async function providerRedirectUriWarnings(http: ConfigHttp, sections: Array<{ type: string; doc: Json }>, only?: Set<string>): Promise<string[]> {
  const entries = sections.filter((s) => s.type === 'oauth_providers').flatMap((s) => asArray(s.doc));
  if (!entries.length) return [];
  let catalog: Array<{ provider: string; mode?: string; native?: boolean; redirect_uris?: { redirect: string[]; native: string[] } }>;
  try {
    catalog = (await http.get<{ data?: typeof catalog }>('/v1/oauth_providers'))?.data ?? [];
  } catch {
    return [];
  }
  const out: string[] = [];
  for (const e of entries) {
    const o = obj(e);
    const key = String(o.provider ?? '');
    if (only && !only.has(key)) continue;
    const row = catalog.find((p) => p.provider === key);
    if (!row?.redirect_uris) continue;
    const hasSecret = typeof o.client_secret === 'string' && o.client_secret !== '';
    const nativeMode = row.native === true && !hasSecret && (o.mode ?? row.mode) !== 'redirect';
    const uris = nativeMode ? row.redirect_uris.native : row.redirect_uris.redirect;
    if (uris.length) out.push(`oauth_providers ${key}: register ${uris.length > 1 ? 'these redirect URIs' : 'this redirect URI'} at the provider; without it the sign-ins that go through the provider's page fail with redirect_uri_mismatch: ${uris.join(', ')}`);
  }
  return out;
}

/**
 * A connection OAuth client in the file that lacks a setting its provider requires (TikTok Shop's service_id in `host_params`),
 * read from the provider catalog. The server's dry run refuses the same, but skips an entry that still has a `${VAR}`.
 * Unknown keys and malformed values are left to that dry run.
 */
export async function connectionClientExtraErrors(http: ConfigHttp, sections: Array<{ type: string; doc: Json }>): Promise<string[]> {
  const clients = sections.filter((s) => s.type === 'connection_oauth_clients').flatMap((s) => asArray(s.doc));
  if (!clients.length) return [];
  let catalog: Array<{ provider: string; connection_extras?: Array<{ key: string; label: string; required: boolean }> }>;
  try {
    catalog = (await http.get<{ data?: typeof catalog }>('/v1/oauth_providers'))?.data ?? [];
  } catch {
    return [];
  }
  const out: string[] = [];
  for (const c of clients) {
    const o = obj(c);
    const required = catalog.find((p) => p.provider === o.provider)?.connection_extras?.filter((x) => x.required) ?? [];
    const given = obj((o.host_params ?? {}) as Json);
    for (const x of required) {
      if (given[x.key] === undefined || given[x.key] === null || given[x.key] === '') {
        out.push(`connection_oauth_clients ${String(o.provider)}: host_params.${x.key} (${x.label}) is required for this provider.`);
      }
    }
  }
  return out;
}

/**
 * Check a plan before it is applied: the file against the limits the server publishes
 * (`GET /v1/config/limits`), then every change against the server's own dry run. `--skip-validate`
 * leaves out the dry run. An older server with no limits endpoint is simply checked by the dry run.
 */
async function validatePlan(http: ConfigHttp, plan: ConfigPlan, values: Values): Promise<PlanValidation> {
  const limits = await fetchConfigLimits(http).catch(() => null);
  const limitErrors = [...(limits ? validateAgainstLimits(plan.sections, limits) : []), ...(await connectionClientExtraErrors(http, plan.sections))];
  const report = values['skip-validate'] === true || plan.changes.length === 0 ? null : await plan.preflight();
  return { limitErrors, report };
}

const issueLine = (i: { type: string; key: string | null; action: string; message: string }) => `${i.type}${i.key ? ` ${i.key}` : ''} (${i.action}): ${i.message}`;
const validationErrors = (v: PlanValidation): string[] => [...v.limitErrors, ...(v.report?.errors ?? []).map(issueLine)];

function validationJson(v: PlanValidation) {
  return {
    errors: validationErrors(v),
    limit_errors: v.limitErrors,
    checked: v.report?.checked ?? 0,
    deferred: (v.report?.deferred ?? []).map((i) => ({ type: i.type, key: i.key, message: i.message })),
    skipped: v.report?.skipped ?? [],
    unavailable: v.report?.unavailable ?? null,
  };
}

function printValidation(ctx: RunContext, v: PlanValidation): void {
  const errors = validationErrors(v);
  if (errors.length) {
    ctx.io.out('');
    ctx.io.out(`Validation: ${errors.length} error(s) apply would hit:`);
    for (const e of errors) ctx.io.out(`    ${e}`);
    // The server refused a field or value it does not know: usually a file written for a newer release than this CLI.
    if (errors.some((e) => /UNKNOWN_FIELD|unknown (?:field|key|setting)|not a valid (?:value|option)/i.test(e))) ctx.io.out(`    ${upgradeHint()}`);
  }
  for (const i of v.report?.deferred ?? []) ctx.io.out(`note: ${issueLine(i)} (not validated before apply: it could not be checked against the other changes of this plan)`);
  for (const s of v.report?.skipped ?? []) ctx.io.out(`note: ${s.type}${s.key ? ` ${s.key}` : ''} was not validated: ${s.reason}.`);
  if (v.report?.unavailable) ctx.io.out(`note: ${v.report.unavailable}.`);
}

/** `--check` (CI) and `--exit-code` (Terraform's name) both mean: exit 2 when there is drift. */
const wantsCheck = (values: Values) => values['exit-code'] === true || values.check === true;

/** Where a plan reads its desired config from: a directory of per-type files, and the env for `${VAR}`. */
interface ConfigSource {
  dir: string;
  format: Format;
  env: NodeJS.ProcessEnv;
  /** What the user passed (a file or directory as typed); messages name this, never a working directory. */
  label?: string;
  /** The directory a `code_file` path is relative to: the config file's own directory (or the directory itself). */
  baseDir?: string;
}

/**
 * The environment `${VAR}` placeholders resolve against: the process env, then
 * `--secrets-file` (a dotenv file) on top. The file holds credentials, so it
 * must be readable by its owner only (mode 0600 or stricter); anything looser
 * is refused rather than read. POSIX only: Windows has no such mode bits.
 */
export function readSecretsEnv(ctx: RunContext, values: Values): NodeJS.ProcessEnv {
  const file = str(values, 'secrets-file');
  if (!file) return ctx.env;
  let mode: number;
  try {
    mode = statSync(file).mode;
  } catch {
    throw new CliError(`--secrets-file not found: ${file}.`);
  }
  if (process.platform !== 'win32' && (mode & 0o077) !== 0) {
    throw new CliError(
      `--secrets-file ${file} is readable by others (mode ${(mode & 0o777).toString(8)}). Run 'chmod 600 ${file}' and try again.`,
    );
  }
  return { ...ctx.env, ...parseDotenv(ctx.readFile(file)) };
}

/** Every `${VAR}` left in already-interpolated documents, sorted, each name once. */
function unresolvedIn(docs: Json[]): string[] {
  const names = new Set<string>();
  for (const d of docs) for (const m of JSON.stringify(d ?? null).matchAll(/\$\{([A-Z0-9_]+)\}/g)) names.add(m[1]!);
  return [...names].sort();
}

/** `redirect_urls: [ "https://…" ]` reads as `[ { url: "https://…" } ]`. */
function bareUrlItems(type: string, doc: Json): Json {
  return type === 'redirect_urls' && Array.isArray(doc) ? doc.map((i) => (typeof i === 'string' ? { url: i } : i)) : doc;
}

/** `${VAR}` placeholders still in a planned change (no env value and no --secrets-file entry). */
export function unresolvedPlaceholders(changes: Change[]): string[] {
  const names = new Set<string>();
  for (const c of changes) {
    for (const m of JSON.stringify(c.after ?? null).matchAll(/\$\{([A-Z0-9_]+)\}/g)) names.add(m[1]!);
  }
  return [...names].sort();
}

/** The resource types a single config file may hold, in the order they are applied. */
export function configTypes(): string[] {
  return registry().map((s) => s.type);
}

/** Every registered resource spec (the core types and the registry groups), for the round-trip and coverage guards. */
export function allConfigSpecs(): ResourceSpec[] {
  return registry();
}

/**
 * Resolve `atlas plan|apply [<path>]`: a directory of per-type files (as
 * `atlas config export` writes), or ONE file whose top-level keys are resource
 * types (`instance`, `webhook_endpoints`, …), split into a temp directory.
 * `cleanup` removes that temp directory.
 */
/** Config files `atlas plan` / `atlas apply` pick up from the current directory when given no path. */
export const DEFAULT_CONFIG_FILES = ['atlas.config.ts', 'atlas.config.mts', 'atlas.config.mjs', 'atlas.config.js', 'atlas.yaml', 'atlas.yml', 'atlas.json'];
const CODE_EXTS = new Set(['.ts', '.mts', '.cts', '.js', '.mjs', '.cjs']);

// The CLI compiles to CommonJS, where tsc turns import() into require(), which cannot load ESM or .ts,
// so the real import() is reached through Function. A vm context with no import hook (a test runner)
// cannot run that one, and gets the plain import() the runner itself transforms.
const nativeImport = async (url: string): Promise<unknown> => {
  try {
    return await (new Function('url', 'return import(url)') as (url: string) => Promise<unknown>)(url);
  } catch (err) {
    if ((err as { code?: string }).code !== 'ERR_VM_DYNAMIC_IMPORT_CALLBACK_MISSING') throw err;
    return import(url);
  }
};

/**
 * Load an `atlas.config.ts` (or .js/.mjs): its default export is the config
 * object, or a function (sync or async) returning it. A .ts file runs on
 * Node's own type stripping (Node 22.18+ / 23.6+), so it adds no dependency.
 */
export async function loadCodeConfig(path: string): Promise<unknown> {
  let mod: { default?: unknown };
  try {
    mod = (await nativeImport(pathToFileURL(resolve(path)).href)) as { default?: unknown };
  } catch (err) {
    const msg = (err as Error).message;
    if (/\.ts|Unknown file extension|ERR_UNKNOWN_FILE_EXTENSION/.test(msg) && /\.[cm]?ts$/.test(path)) {
      throw new CliError(`${path}: this Node (${process.version}) cannot load TypeScript directly. Use Node 22.18+ (or 23.6+), or rename it to atlas.config.mjs.`);
    }
    throw new CliError(`${path}: ${msg}`);
  }
  const exported = mod.default;
  if (exported === undefined) throw new CliError(`${path} has no default export. Write: export default defineConfig({ ... }).`);
  return typeof exported === 'function' ? await (exported as () => unknown)() : exported;
}

/** A top-level key that is really a field of a resource (schema-driven from each spec's `fileKeys`): say where it belongs. */
export function misplacedKeyHint(key: string): string[] {
  return registry()
    .filter((s) => s.kind === 'singleton' && s.fileKeys?.includes(key))
    .map((s) => `\`${key}\` is a field of \`${s.type}\`, not a resource: indent it under \`${s.type}:\`.`);
}

async function resolveSource(ctx: RunContext, args: ParsedArgs): Promise<ConfigSource & { cleanup: () => void }> {
  const flagFile = str(args.values, 'file');
  if (flagFile !== undefined && args.positionals[1] !== undefined && flagFile !== args.positionals[1]) {
    throw new CliError(`Pass the config once: either '${args.positionals[1]}' or --file ${flagFile}, not both.`);
  }
  const path =
    args.positionals[1] ??
    flagFile ??
    (str(args.values, 'dir') ? resolveDir(args.values) : (DEFAULT_CONFIG_FILES.find((f) => existsSync(f)) ?? resolveDir(args.values)));
  const env = readSecretsEnv(ctx, args.values);
  let isFile = false;
  try {
    isFile = statSync(path).isFile();
  } catch {
    throw new CliError(`Config not found: ${path}. Pass a config file (atlas.config.ts / atlas.yaml / atlas.json) or a directory from 'atlas config export'.`);
  }
  if (!isFile) return { dir: path, label: path, baseDir: path, format: resolveFormat(args.values), env, cleanup: () => undefined };

  const ext = extname(path).toLowerCase();
  const format: Format = ext === '.yaml' || ext === '.yml' ? 'yaml' : ext === '.json' ? 'json' : resolveFormat(args.values);
  // A round-trip through JSON keeps only plain data (no functions, Dates become strings), like a .json file.
  const doc = CODE_EXTS.has(ext) ? (JSON.parse(JSON.stringify((await loadCodeConfig(path)) ?? null)) as unknown) : deserialize(ctx.readFile(path), format);
  if (doc === null || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new CliError(`${path} must be an object keyed by resource type (${configTypes().join(', ')}).`);
  }
  const known = new Set(configTypes());
  const unknown = Object.keys(doc).filter((k) => !known.has(k) && !(k in CLIENT_ONLY_KEYS));
  if (unknown.length) {
    const hints = unknown.flatMap((k) => misplacedKeyHint(k));
    throw new CliError(`${path}: unknown resource type(s) ${unknown.join(', ')}. Known: ${configTypes().join(', ')}.${hints.length ? `\n${hints.join('\n')}` : ''}`);
  }
  const dir = mkdtempSync(join(tmpdir(), 'atlas-apply-'));
  for (const [type, value] of Object.entries(doc)) if (!(type in CLIENT_ONLY_KEYS)) writeFileSync(join(dir, `${type}.json`), serialize(value, 'json'));
  return { dir, label: path, baseDir: dirname(resolve(path)), format: 'json', env, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

/**
 * `atlas plan [<file|dir>]`: the read-only diff of `atlas config plan`, taking
 * a single config file as well. `--check` exits 2 on drift for CI.
 */
export async function planCommand(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const source = await resolveSource(ctx, args);
  try {
    return await planConfig(ctx, args.values, source);
  } finally {
    source.cleanup();
  }
}

/**
 * `atlas apply [<file|dir>]`: plan, show it, confirm, then apply in the fixed
 * resource order (see {@link configTypes}). `--yes` skips the question (needed
 * when there is no terminal); `--check` only plans and exits 2 on drift.
 * Refuses to apply while any `${VAR}` placeholder is unresolved, so a missing
 * secret is never sent as the literal text.
 */
export async function applyCommand(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const values = args.values;
  if (values.check === true || values['exit-code'] === true) return planCommand(ctx, args);
  const json = values.json === true;
  if (json && values.yes !== true) throw new CliError('--json needs --yes: there is no prompt to answer.');
  const source = await resolveSource(ctx, args);
  try {
    const onUnknownFields = (n: UnknownFieldsNotice) =>
      ctx.io.err(`atlas: warning: ${n.method} ${n.path} ignored field(s) ${n.fields}${n.suggestions ? ` (did you mean: ${n.suggestions})` : ''}. This instance is lenient; set auth_config.strictRequestBodies to refuse them.`);
    const secretsOut = str(values, 'secrets-out');
    const collected: Record<string, string> = {};
    const kept = keepingSecrets(requireHttp(ctx, values, onUnknownFields), str(values, 'out') || productDir(ctx.env, 'atlas'), secretsOut ? collected : undefined);
    const prune = values.prune === true;
    const plan = await planConfigImport(kept.http, { dir: source.dir, format: source.format, env: source.env, prune, pruneTypes: list(values, 'prune-type'), includeOwned: values['include-owned'] === true, matchByName: values['match-by-name'] === true, forceHook: values['force-hook'] === true, rotateSecrets: values['rotate-secret'] === true, baseDir: source.baseDir });
    const out = (line: string) => {
      if (!json) ctx.io.out(line);
    };
    if (!json) {
      printPlan(ctx, plan.changes, plan.unchanged, plan.skippedDeletes, { dryRun: false, prune });
      for (const c of plan.changes) {
        if (c.action !== 'update') continue;
        const fields = printedFields(c);
        if (fields.length) ctx.io.out(`  ~ ${c.key ? `${c.type} ${c.key}` : c.type}:`);
        for (const f of fields) ctx.io.out(`      ${printedLine(f)}`);
      }
      printPlanNotes(ctx, plan);
    }
    const refOf = (c: Change) => ({ type: c.type, key: c.key || null, action: c.action });
    if (plan.changes.length === 0) {
      if (json) ctx.io.out(JSON.stringify({ object: 'config_apply', applied: [], failed: null, not_applied: [], warnings: plan.warnings, errors: plan.errors ?? [] }, null, 2));
      else ctx.io.out('No changes to apply.');
      if (secretsOut) await writeSecretsOut(ctx, kept.http, source, plan, collected, secretsOut);
      return 0;
    }
    const missing = unresolvedPlaceholders(plan.changes);
    if (missing.length) {
      throw new CliError(`Unresolved placeholder(s): ${missing.map((n) => `\${${n}}`).join(', ')}. Set them in the environment or in --secrets-file.`);
    }
    // Pre-flight: every change is validated (published limits, then the server's own dry run) before anything is written.
    const validation = await validatePlan(kept.http, plan, values);
    const invalid = validationErrors(validation);
    if (!json) printValidation(ctx, validation);
    if (invalid.length) {
      if (json) {
        ctx.io.out(JSON.stringify({ object: 'config_apply', applied: [], failed: null, not_applied: plan.changes.map(refOf), validation: validationJson(validation), warnings: plan.warnings, errors: plan.errors ?? [] }, null, 2));
      } else {
        ctx.io.out(`Nothing applied: ${invalid.length} change(s) would be refused. Fix them and run again.`);
      }
      return 1;
    }
    if (values.yes !== true) {
      const answer = (await ctx.prompt.text(`Apply ${plan.changes.length} change(s)? [y/N]`, { default: 'n' })).trim().toLowerCase();
      if (answer !== 'y' && answer !== 'yes') {
        ctx.io.out('Nothing applied.');
        return 1;
      }
    }
    const applied: Change[] = [];
    let failed: { change: Change; error: string } | null = null;
    for (const change of plan.changes) {
      try {
        await change.apply();
        applied.push(change);
        const wantsOff = obj(change.raw ?? {}).active;
        if (change.type === 'webhook_endpoints' && change.action === 'create' && (wantsOff === false || wantsOff === 'golive')) {
          out(`  webhook_endpoints ${change.key}: created inactive; atlas golive activates it after a test delivery (or PATCH /v1/webhook_endpoints/{id} {"active": true}).`);
        }
      } catch (err) {
        failed = { change, error: err instanceof Error ? err.message : String(err) };
        break;
      }
    }
    const notApplied = plan.changes.slice(applied.length + (failed ? 1 : 0));
    if (json) {
      ctx.io.out(
        JSON.stringify(
          {
            object: 'config_apply',
            applied: applied.map(refOf),
            failed: failed ? { ...refOf(failed.change), error: failed.error } : null,
            not_applied: notApplied.map(refOf),
            validation: validationJson(validation),
            warnings: plan.warnings, errors: plan.errors ?? [],
          },
          null,
          2,
        ),
      );
    } else if (failed) {
      const label = (c: Change) => `${c.action} ${c.key ? `${c.type} ${c.key}` : c.type}`;
      ctx.io.err(`atlas: ${label(failed.change)} failed: ${failed.error}`);
      ctx.io.out(`Applied ${applied.length} of ${plan.changes.length} change(s) before it failed:`);
      for (const c of applied) ctx.io.out(`  applied      ${label(c)}`);
      ctx.io.out(`  FAILED       ${label(failed.change)} (it may have been partly applied)`);
      for (const c of notApplied) ctx.io.out(`  not applied  ${label(c)}`);
      ctx.io.out('Fix the cause and run apply again: what was applied is now a no-op.');
    } else {
      ctx.io.out(`Applied ${plan.changes.length} change(s).`);
    }
    // Secrets minted before a failure still exist: say where they were kept.
    for (const path of kept.saved) out(`A new secret was written to ${path} (mode 0600). It is shown only once.`);
    if (secretsOut) await writeSecretsOut(ctx, kept.http, source, plan, collected, secretsOut);
    return failed ? 1 : 0;
  } finally {
    source.cleanup();
  }
}

/**
 * The API, but a create that answers with a one-time secret (a new OAuth
 * client's `client_secret`, a new webhook endpoint's `secret`) writes it to a
 * 0600 dotenv file in `dir` (default `~/.config/atlas`, or `--out`) instead of
 * dropping it. The file names are the hosted-redirect env names.
 */
function keepingSecrets(http: ConfigHttp, dir: string, into?: Record<string, string>): { http: ConfigHttp; saved: string[] } {
  const saved: string[] = [];
  const wrapped: ConfigHttp = {
    get: <T>(path: string) => http.get<T>(path),
    async put<T>(path: string, body: unknown): Promise<T> {
      const res = await http.put<T>(path, body);
      const secret = (res as { webhook_secret?: unknown } | null)?.webhook_secret;
      // A client's webhook signing secret is shown once, on the create that mints it.
      if (/^\/v1\/oauth_clients\/[^/]+\/webhook$/.test(path) && typeof secret === 'string') {
        const id = decodeURIComponent(path.split('/')[3]!).replace(/[^A-Za-z0-9_-]/g, '_');
        if (into) Object.assign(into, { ATLAS_CLIENT_WEBHOOK_SECRET: secret });
        else saved.push(writeSecretFile(dir, `client-webhook-${id}.env`, { ATLAS_CLIENT_WEBHOOK_SECRET: secret }, { comment: `Written by atlas apply. client webhook ${id}.` }).path);
      }
      return res;
    },
    patch: <T>(path: string, body: unknown) => http.patch<T>(path, body),
    delete: (path: string, body?: unknown) => http.delete(path, body),
    async post<T>(path: string, body: unknown): Promise<T> {
      const res = await http.post<T>(path, body);
      const r = (res ?? {}) as Record<string, unknown>;
      const id = String(path === '/v1/instance/proxy_secret' ? `${Date.now()}` : (r.id ?? r.client_id ?? 'new')).replace(/[^A-Za-z0-9_-]/g, '_');
      let entries: Record<string, string> | null = null;
      if (path === '/v1/oauth_clients' && typeof r.client_secret === 'string') {
        entries = { ATLAS_CLIENT_ID: String(r.client_id ?? ''), ATLAS_CLIENT_SECRET: r.client_secret };
      } else if (path === '/v1/webhook_endpoints' && typeof r.secret === 'string' && !(body as { secret?: unknown } | null)?.secret) {
        // A secret the file chose is already the caller's; only a minted one needs keeping.
        entries = { ATLAS_WEBHOOK_SECRET: r.secret };
      }
      if (path === '/v1/instance/proxy_secret' && typeof r.secret === 'string') entries = { ATLAS_PROXY_SECRET: r.secret };
      if (entries && into) Object.assign(into, entries);
      else if (entries) {
        const kind = path === '/v1/oauth_clients' ? 'oauth-client' : path === '/v1/instance/proxy_secret' ? 'proxy-secret' : 'webhook';
        saved.push(writeSecretFile(dir, `${kind}-${id}.env`, entries, { comment: `Written by atlas apply. ${kind} ${id}.` }).path);
      }
      return res;
    },
  };
  return { http: wrapped, saved };
}

/** Merge `entries` into a dotenv file: other lines stay, a re-generated key is replaced, a new one appended. */
function mergeDotenv(path: string, existing: string, entries: Record<string, string>): void {
  const left = { ...entries };
  const lines = existing === '' ? [] : existing.replace(/\n$/, '').split('\n');
  const out = lines.map((line) => {
    const key = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line)?.[1];
    if (key === undefined || !(key in left)) return line;
    const rendered = renderDotenv({ [key]: left[key]! }).trimEnd();
    delete left[key];
    return rendered;
  });
  for (const [k, v] of Object.entries(left)) out.push(renderDotenv({ [k]: v }).trimEnd());
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = join(dir, `.${Date.now()}-${process.pid}.tmp`);
  writeFileSync(tmp, out.join('\n') + '\n', { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, path);
}

/**
 * `--secrets-out <file>`: put every secret this apply generated into ONE dotenv file, and (without
 * rotating anything) re-read a webhook secret the file does not hold yet. Prints the path and key names only.
 */
async function writeSecretsOut(
  ctx: RunContext,
  http: ConfigHttp,
  source: ConfigSource,
  plan: ConfigPlan,
  collected: Record<string, string>,
  path: string,
): Promise<void> {
  let existing = '';
  try {
    existing = ctx.readFile(path);
  } catch {
    /* new file */
  }
  const have = parseDotenv(existing);
  const entries = { ...collected };
  const ext = source.format === 'json' ? 'json' : 'yaml';
  // Same ${instance.*} values as the plan, so a url written with one matches the live endpoint.
  const fileEntries = async (type: string): Promise<Config[]> => {
    const f = join(source.dir, `${type}.${ext}`);
    if (!existsSync(f)) return [];
    let text = readFileSync(f, 'utf8');
    const values = await instancePlaceholderValues(http, text);
    for (const [k, v] of Object.entries(values)) text = text.split(`\${${k}}`).join(v);
    return asArray(deserialize(text, source.format));
  };
  const created = (type: string, key: string) => plan.changes.some((c) => c.type === type && c.action === 'create' && c.key === key);

  if (!('ATLAS_WEBHOOK_SECRET' in entries) && !have.ATLAS_WEBHOOK_SECRET) {
    // A secret the file chose belongs to the caller; only an endpoint Atlas minted one for needs reading back.
    const wanted = (await fileEntries('webhook_endpoints')).filter((e) => obj(e).secret === undefined && !created('webhook_endpoints', String(obj(e).url ?? '')));
    if (wanted.length) {
      const rows = await listData<Record<string, unknown>>(http, '/v1/webhook_endpoints');
      const row = rows.find((r) => r.url === obj(wanted[0]!).url && !r.managed_by);
      if (row) {
        const res = await http.post<{ secret?: string }>(`/v1/webhook_endpoints/${enc(String(row.id))}/reveal_secret`, {});
        if (typeof res?.secret === 'string') entries.ATLAS_WEBHOOK_SECRET = res.secret;
      }
    }
  }
  if (!('ATLAS_CLIENT_SECRET' in entries) && !have.ATLAS_CLIENT_SECRET) {
    const old = (await fileEntries('oauth_clients')).filter((e) => !created('oauth_clients', String(obj(e).name ?? '')));
    if (old.length) {
      const rows = await listData<Record<string, unknown>>(http, '/v1/oauth_clients');
      for (const e of old) {
        const row = rows.find((r) => r.name === obj(e).name);
        if (row) ctx.io.out(`OAuth client "${String(row.name)}": its secret can no longer be shown and was not changed. To issue a new one (the old one stops working unless you keep an overlap), run: atlas client rotate ${String(row.client_id)}`);
      }
    }
  }
  const names = Object.keys(entries);
  if (names.length === 0) return;
  mergeDotenv(path, existing, entries);
  ctx.io.out(`Secrets written to ${path} (mode 0600): ${names.join(', ')}.`);
}

export function printPlan(
  ctx: RunContext,
  changes: Change[],
  unchanged: number,
  skippedDeletes: Change[],
  opts: { dryRun: boolean; prune: boolean },
): void {
  const heading = opts.dryRun ? 'Plan (dry run — nothing applied):' : 'Plan:';
  ctx.io.out(heading);
  if (changes.length === 0) {
    ctx.io.out('  (no changes)');
  }
  const sign = { create: '+', update: '~', delete: '-' } as const;
  for (const c of [...changes].sort(sortChange)) {
    const label = c.key ? `${c.type} ${c.key}` : c.type;
    ctx.io.out(`  ${sign[c.action]} ${c.action} ${label}`);
  }
  if (!opts.prune && skippedDeletes.length) {
    ctx.io.out(
      `  ${skippedDeletes.length} resource(s) exist live but not in config — pass --prune to delete (--prune-type <type> for the types that need to be named).`,
    );
  }
  ctx.io.out(`  ${unchanged} unchanged.`);
}

function sortChange(a: Change, b: Change): number {
  if (a.type !== b.type) return a.type < b.type ? -1 : 1;
  if (a.action !== b.action) return a.action < b.action ? -1 : 1;
  return a.key < b.key ? -1 : a.key > b.key ? 1 : 0;
}

function asArray(value: Json): Config[] {
  if (Array.isArray(value)) return value;
  // A map keyed by id (`integrations: { forumulate: { … } }`) reads as the same list.
  if (isObj(value)) return Object.entries(value).flatMap(([id, v]) => (isObj(v) ? [{ id, ...v }] : []));
  return [];
}

/**
 * Replace `${ENV_VAR}` placeholders inside any string with the environment's
 * value — the one sanctioned way a secret enters an import without ever living
 * on disk. An unset variable is left verbatim so the plan surfaces it rather
 * than silently blanking a credential.
 */
export function interpolate(value: Json, env: NodeJS.ProcessEnv, key?: string): Json {
  if (typeof value === 'string') {
    return value.replace(/\$\{([A-Z0-9_]+|instance\.[a-z_]+)\}/g, (match, name: string) => {
      const resolved = env[name];
      if (resolved === undefined) return match;
      rememberResolved(key, resolved);
      return resolved;
    });
  }
  if (Array.isArray(value)) return value.map((v) => interpolate(v, env, key));
  if (value !== null && typeof value === 'object') {
    const out: { [k: string]: Json } = {};
    for (const [k, v] of Object.entries(value)) out[k] = interpolate(v, env, k);
    return out;
  }
  return value;
}
