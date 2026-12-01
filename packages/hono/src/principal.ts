/**
 * One principal for "a signed-in browser session OR an API key": `atlasMiddleware({ apiKeys })` resolves
 * whichever the request carries into the same shape, and `requireScope` / `requireKind` gate on it.
 */
import { createAtlasClient, hashApiKeySecret, type ApiKeyVerification, type KeyMirror } from '@atlasauth/backend';
import type { HonoContextLike, MiddlewareHandler } from './index';

export const ATLAS_PRINCIPAL_KEY = 'atlasPrincipal' as const;

export interface AtlasPrincipal {
  /** `session`: a browser session token. `api_key`: an end-user API key (`ak_...`). */
  kind: 'session' | 'api_key';
  /** The organization the call acts in: the session's active organization, the key's bound organization, or the organization an organization key belongs to. */
  orgId: string | null;
  /** The person: the session's user, a user key's user, or the member who created an organization key. */
  userId: string | null;
  /** The member's role in `orgId`, when known. */
  role: string | null;
  /** What the principal may do: a session's organization permissions, a key's effective scopes (implications applied). */
  scopes: string[];
  /** An api_key principal: the key id (`eak_...`) and what its subject is. */
  keyId?: string;
  subjectType?: 'user' | 'organization';
  /** An api_key principal: the key's own metadata (the `claims` you set when you minted it). */
  metadata?: Record<string, unknown>;
}

/** The slice of `createAtlasClient(...).apiKeys` the middleware calls. */
export interface ApiKeysClientLike {
  verify(secret: string, options?: { client_ip?: string }): Promise<ApiKeyVerification>;
  listRevoked(query?: { since?: string; limit?: number }): Promise<{ data: Array<{ id: string }>; next_cursor?: string | null; has_more?: boolean }>;
}

export interface AtlasApiKeysOptions {
  /**
   * Verify against a local mirror (`createKeyMirror`, e.g. backed by `drizzleKeyMirrorStore`): no call to Atlas per
   * request. Without it, a key is verified online through `secretKey` and the answer cached for `cacheTtl`.
   */
  mirror?: KeyMirror;
  /** Override the Atlas client (tests). Default: built from `secretKey` / `bapiBaseUrl`. */
  client?: ApiKeysClientLike;
  /** Seconds an online verification is reused. Default 60; 0 verifies every request. Ignored with `mirror` (already local). */
  cacheTtl?: number;
  /**
   * Drop a key from the cache (or the mirror) shortly after it is revoked at Atlas, by polling the revoked feed
   * (no timer: it runs on a request once `intervalMs` has passed). Default off. `true` = every 10 s.
   */
  revocationFeed?: boolean | { intervalMs?: number };
  /** The end caller's address, forwarded to Atlas for keys with an IP allowlist. Only return one you trust (not a raw `x-forwarded-for`). */
  clientIp?: (c: HonoContextLike) => string | undefined;
}

const looksLikeJwt = (t: string) => /^[\w-]+\.[\w-]+\.[\w-]*$/.test(t);

export function sessionPrincipal(auth: { userId: string | null; orgId: string | null; orgRole: string | null; claims: { org_permissions?: unknown } | null }): AtlasPrincipal | null {
  if (!auth.userId) return null;
  const perms = auth.claims?.org_permissions;
  return {
    kind: 'session',
    orgId: auth.orgId,
    userId: auth.userId,
    role: auth.orgRole,
    scopes: Array.isArray(perms) ? perms.filter((p): p is string => typeof p === 'string') : [],
  };
}

/** Build the api-key resolver: bearer secret in, principal (or null) out. */
export function createApiKeyResolver(options: AtlasApiKeysOptions, secretKey: string | undefined, bapiBaseUrl: string | undefined) {
  const client: ApiKeysClientLike | undefined =
    options.client ?? (secretKey ? (createAtlasClient({ secretKey, ...(bapiBaseUrl ? { apiUrl: bapiBaseUrl } : {}) }).apiKeys as unknown as ApiKeysClientLike) : undefined);
  if (!options.mirror && !client) throw new Error('atlasMiddleware `apiKeys` needs `secretKey` (online verify) or a `mirror`.');
  const ttlMs = (options.cacheTtl ?? 60) * 1000;
  const cache = new Map<string, { principal: AtlasPrincipal | null; until: number }>();
  const feed = options.revocationFeed ? (options.revocationFeed === true ? {} : options.revocationFeed) : null;
  const intervalMs = feed?.intervalMs ?? 10_000;
  let cursor: string | undefined;
  let lastPoll = 0;
  let polling: Promise<void> | null = null;
  let polledOnce = false;

  async function poll(): Promise<void> {
    if (options.mirror) {
      await options.mirror.sync();
      return;
    }
    if (!client) return;
    // shortcut: the first poll pages the whole revoked history once (nothing cached yet needs it), then follows the cursor.
    for (;;) {
      const page = await client.listRevoked({ ...(cursor ? { since: cursor } : {}), limit: 100 });
      if (polledOnce) for (const ref of page.data) for (const [k, v] of cache) if (v.principal?.keyId === ref.id) cache.delete(k);
      if (page.next_cursor) cursor = page.next_cursor;
      if (!page.has_more || !page.next_cursor) return;
    }
  }
  async function maybePoll(): Promise<void> {
    if (!feed) return;
    if (Date.now() - lastPoll >= intervalMs && !polling) {
      lastPoll = Date.now();
      polling = poll().then(() => { polledOnce = true; }, () => undefined).finally(() => { polling = null; });
    }
    // The first poll must finish before the first answer is trusted; later polls run in the background.
    if (!polledOnce && !options.mirror) await polling;
  }

  function fromVerification(v: ApiKeyVerification): AtlasPrincipal | null {
    if (!v.valid || !('subject_id' in v)) return null;
    const org = v.organization;
    const isOrgKey = v.subject_type === 'organization';
    return {
      kind: 'api_key',
      keyId: v.id,
      subjectType: v.subject_type,
      orgId: org?.id ?? (isOrgKey ? v.subject_id : null),
      userId: isOrgKey ? (v.created_by_user_id ?? null) : v.subject_id,
      role: org?.role ?? null,
      scopes: v.effective_scopes ?? v.scopes ?? [],
      metadata: v.claims,
    };
  }

  return async (secret: string, ip?: string): Promise<AtlasPrincipal | null> => {
    await maybePoll();
    if (options.mirror) {
      const r = await options.mirror.verify(secret, ip ? { clientIp: ip } : {});
      if (!r.valid) return null;
      const k = r.key;
      const isOrgKey = k.subject_type === 'organization';
      return {
        kind: 'api_key',
        keyId: k.id,
        subjectType: k.subject_type as 'user' | 'organization',
        orgId: r.organization?.id ?? k.organization_id ?? (isOrgKey ? k.subject_id : null),
        userId: isOrgKey ? null : k.subject_id,
        role: r.organization?.role ?? null,
        scopes: r.effective_scopes,
        metadata: r.metadata,
      };
    }
    const cacheKey = `${hashApiKeySecret(secret)}|${ip ?? ''}`;
    const hit = cache.get(cacheKey);
    if (hit && hit.until > Date.now()) return hit.principal;
    const principal = fromVerification(await client!.verify(secret, ip ? { client_ip: ip } : {}));
    if (ttlMs > 0 && principal) {
      if (cache.size >= 5000) cache.delete(cache.keys().next().value as string);
      cache.set(cacheKey, { principal, until: Date.now() + ttlMs });
    }
    return principal;
  };
}

/** The principal `atlasMiddleware` resolved (a session or an API key), or null when the request is anonymous. */
export function getPrincipal(c: HonoContextLike): AtlasPrincipal | null {
  return (c.get(ATLAS_PRINCIPAL_KEY) as AtlasPrincipal | null | undefined) ?? null;
}

/** The bearer a request carries when it is an API key rather than a JWT. */
export function apiKeyBearer(header: string | undefined): string | undefined {
  const t = header?.startsWith('Bearer ') ? header.slice(7).trim() : undefined;
  return t && !looksLikeJwt(t) ? t : undefined;
}

const refuse = (status: 401 | 403, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

/** Require every listed scope (a session's organization permissions or a key's effective scopes; `*` covers all). 401 anonymous, 403 missing. */
export function requireScope(...scopes: string[]): MiddlewareHandler {
  return async (c, next) => {
    const p = getPrincipal(c);
    if (!p) return refuse(401, { errors: [{ code: 'unauthenticated' }] });
    const missing = p.scopes.includes('*') ? [] : scopes.filter((s) => !p.scopes.includes(s));
    if (missing.length > 0) return refuse(403, { errors: [{ code: 'insufficient_scope', missing_scopes: missing }] });
    await next();
  };
}

/** Require the principal to be of this kind, e.g. `requireKind('api_key')` on an API-only route refuses browser sessions. 401 anonymous, 403 wrong kind. */
export function requireKind(kind: AtlasPrincipal['kind']): MiddlewareHandler {
  return async (c, next) => {
    const p = getPrincipal(c);
    if (!p) return refuse(401, { errors: [{ code: 'unauthenticated' }] });
    if (p.kind !== kind) return refuse(403, { errors: [{ code: 'wrong_credential_kind', required: kind }] });
    await next();
  };
}
