import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, type JWTPayload } from 'jose';
import { ATLAS_SIGNING_ALGS } from './algs';
import { JwksCache, checkJwksCacheTuning, type Jwks, type JwksCacheTuning } from './jwks-cache';

/**
 * Verify machine and API-key credentials LOCALLY: no call to Atlas per request.
 *
 * Both are short-lived JWTs Atlas signs with the instance's keys, so a service checks the signature
 * against the instance's published keys (cached, refetched on an unknown `kid`), then the claims.
 * Revocation is bounded by the token's lifetime; pass `isRevoked` (fed by the key revocation feed
 * or the `api_key.revoked` webhook) to cut that window to your sync interval.
 */

/** Where the keys come from: a cache that fetches the instance JWKS, or a fixed key set (tests, CI). */
export type CredentialKeySource = JwksCache | Jwks | { jwksUrl: string; fetchImpl?: typeof fetch; jwksCache?: JwksCacheTuning };

export interface VerifyCredentialOptions {
  /** The instance issuer the token must carry (`issuer` in the mint response; `https://<frontend host>`). */
  issuer: string;
  keys: CredentialKeySource;
  /** The audience your service expects, when the token was minted for one. A token with an audience nobody named is refused. */
  audience?: string | string[];
  now?: Date;
}

export interface VerifyApiKeyTokenOptions extends VerifyCredentialOptions {
  /** Every one of these must be among the token's `scopes`. */
  requiredScopes?: string[];
  /** Deny-list hook: true when this API key id was revoked (the revocation feed). Called with the token's `sub`. */
  isRevoked?: (keyId: string) => boolean | Promise<boolean>;
  /**
   * For a proof-of-possession key (the token carries `cnf.jkt`): the RFC 7638 thumbprint of the key the caller
   * just proved it holds. Without it such a token is refused with `proof_required`.
   */
  holderKeyThumbprint?: string;
}

export interface VerifyMachineTokenOptions extends VerifyCredentialOptions {
  /** Every one of these must be among the token's `scope` (space-separated) or `scopes` claim. */
  requiredScopes?: string[];
  /** Accept a token that carries an audience even though {@link VerifyCredentialOptions.audience} is not set. */
  anyAudience?: boolean;
  /**
   * Deny-list hook: true when this machine (or its grant for the token's audience) was revoked at or after the
   * token was issued. Plug in `createMachineDenyList().isRevoked`, kept current by the revocation stream or the
   * `/v1/machines/revoked` feed, to cut a revoked machine token's life from its lifetime to seconds.
   */
  isRevoked?: (claims: MachineTokenClaims) => boolean | Promise<boolean>;
}

export interface VerifyDelegationTokenOptions extends Omit<VerifyCredentialOptions, 'audience'> {
  /** Your service's audience. Required: a delegation token is for one named service. */
  audience: string | string[];
  /** Every one of these must be among the token's `scope`. */
  requiredScopes?: string[];
  /** Refuse a token with no `act` claim (default true; it is always present on tokens Atlas mints). */
  requireAct?: boolean;
  /** Refuse unless the outermost actor is one of these (`act.sub`). */
  allowedActors?: string[];
  /** Called with the token id; return true to refuse a token you already know is revoked. */
  isRevoked?: (jti: string) => boolean | Promise<boolean>;
  /**
   * The published keys of tokens your own server signs locally (`GET {issuer}/.well-known/delegation-keys.json`, or
   * `{ jwksUrl }` pointing at it). A token whose `kid` is one of these is verified against that key ONLY, never the
   * instance keys, and must also stay inside the allowlist the key is published with: one audience on its list, only
   * scopes on its list, a lifetime within its cap, an `act` claim (always required for these, whatever `requireAct` says),
   * and an `iat` before the key's expiry. A key Atlas revoked is gone from the set within 30 seconds. Without this
   * option a locally signed token is refused as `invalid_token`.
   */
  localKeys?: CredentialKeySource;
}

export interface DelegationTokenClaims extends JWTPayload {
  /** The user the token acts for. */
  sub: string;
  jti: string;
  token_use: 'delegation';
  scope: string;
  /** Who is acting for the user. */
  act: { sub: string; typ?: string; act?: unknown };
  org_id?: string;
}

export type CredentialFailure =
  | 'invalid_token'
  | 'wrong_token_type'
  | 'insufficient_scope'
  | 'revoked'
  | 'proof_required'
  | 'proof_mismatch'
  | 'keys_unavailable';

export type CredentialResult<C> = { valid: true; claims: C } | { valid: false; code: CredentialFailure };

export interface ApiKeyTokenClaims extends JWTPayload {
  /** The API key id the token was minted from. */
  sub: string;
  jti: string;
  token_use: 'api_key';
  scopes: string[];
  constraints: Record<string, unknown>;
  cnf?: { jkt: string };
  organization?: { id: string; role: string; permissions: string[] };
  /** The key's metadata, signed in when the token was minted with `include_metadata`. */
  meta?: Record<string, unknown>;
}

export interface MachineTokenClaims extends JWTPayload {
  /** The machine id. */
  sub: string;
  jti: string;
  token_use: 'm2m';
  org_id?: string;
  scope?: string;
  scopes?: string[];
}

async function keysFor(source: JwksCache | Jwks, token: string): Promise<Jwks | null> {
  let kid: string | undefined;
  try {
    kid = decodeProtectedHeader(token).kid;
  } catch {
    return null;
  }
  return source instanceof JwksCache ? source.get(kid) : source;
}

/** One cache per URL, so `{ jwksUrl }` callers keep their keys between calls. */
const urlCaches = new Map<string, JwksCache>();
function resolveSource(source: CredentialKeySource): JwksCache | Jwks {
  if (source instanceof JwksCache || 'keys' in source) return source;
  const tuning = checkJwksCacheTuning(source.jwksCache);
  // A different tuning is a different cache; the stale hook of the first caller with a given tuning is the one used.
  const cacheKey = `${source.jwksUrl}|${tuning?.ttlMs ?? ''}|${tuning?.maxStaleMs ?? ''}`;
  let cache = urlCaches.get(cacheKey);
  if (!cache || source.fetchImpl) {
    cache = new JwksCache({ url: source.jwksUrl, ...(source.fetchImpl ? { fetchImpl: source.fetchImpl } : {}), ...tuning });
    if (!source.fetchImpl) urlCaches.set(cacheKey, cache);
  }
  return cache;
}

async function verifySigned(
  token: string,
  opts: VerifyCredentialOptions,
): Promise<{ ok: true; payload: JWTPayload } | { ok: false; code: CredentialFailure }> {
  if (typeof token !== 'string' || token.split('.').length !== 3) return { ok: false, code: 'invalid_token' };
  const jwks = await keysFor(resolveSource(opts.keys), token);
  if (!jwks) return { ok: false, code: 'keys_unavailable' };
  try {
    const { payload } = await jwtVerify(token, createLocalJWKSet(jwks as unknown as Parameters<typeof createLocalJWKSet>[0]), {
      algorithms: [...ATLAS_SIGNING_ALGS],
      issuer: opts.issuer,
      ...(opts.audience !== undefined ? { audience: opts.audience } : {}),
      clockTolerance: 5,
      currentDate: opts.now,
    });
    return { ok: true, payload };
  } catch {
    return { ok: false, code: 'invalid_token' };
  }
}

/**
 * Verify an API-key token (`POST /v1/api_keys/token`) with no call to Atlas. Checks the signature, issuer,
 * expiry and audience, that it really is an API-key token (a session or machine token signed with the same
 * key is refused), the required scopes, the holder proof of a proof-of-possession key, and your deny-list.
 */
export async function verifyApiKeyToken(token: string, opts: VerifyApiKeyTokenOptions): Promise<CredentialResult<ApiKeyTokenClaims>> {
  const signed = await verifySigned(token, opts);
  if (!signed.ok) return { valid: false, code: signed.code };
  const claims = signed.payload as unknown as ApiKeyTokenClaims;
  if (claims.token_use !== 'api_key' || typeof claims.sub !== 'string') return { valid: false, code: 'wrong_token_type' };
  const jkt = claims.cnf?.jkt;
  if (jkt) {
    if (!opts.holderKeyThumbprint) return { valid: false, code: 'proof_required' };
    if (opts.holderKeyThumbprint !== jkt) return { valid: false, code: 'proof_mismatch' };
  }
  const held = new Set(Array.isArray(claims.scopes) ? claims.scopes : []);
  if ((opts.requiredScopes ?? []).some((s) => !held.has(s))) return { valid: false, code: 'insufficient_scope' };
  if (opts.isRevoked && (await opts.isRevoked(claims.sub))) return { valid: false, code: 'revoked' };
  return { valid: true, claims };
}

/**
 * Verify a machine token (`token_use: m2m`) with no call to Atlas: signature, issuer, expiry, the m2m marker
 * (a session token is refused), an audience nobody named, and the required scopes.
 */
export async function verifyMachineToken(token: string, opts: VerifyMachineTokenOptions): Promise<CredentialResult<MachineTokenClaims>> {
  const signed = await verifySigned(token, opts);
  if (!signed.ok) return { valid: false, code: signed.code };
  const claims = signed.payload as unknown as MachineTokenClaims;
  if (claims.token_use !== 'm2m' || typeof claims.sub !== 'string') return { valid: false, code: 'wrong_token_type' };
  // A token bound to a resource server is for that server alone.
  if (claims.aud !== undefined && opts.audience === undefined && !opts.anyAudience) return { valid: false, code: 'invalid_token' };
  const held = new Set([
    ...(typeof claims.scope === 'string' ? claims.scope.split(/\s+/).filter(Boolean) : []),
    ...(Array.isArray(claims.scopes) ? claims.scopes : []),
  ]);
  if ((opts.requiredScopes ?? []).some((s) => !held.has(s))) return { valid: false, code: 'insufficient_scope' };
  if (opts.isRevoked && (await opts.isRevoked(claims))) return { valid: false, code: 'revoked' };
  return { valid: true, claims };
}

/** A locally signed key set is fetched fresh: a revoked key must leave it within seconds, not an hour. */
const LOCAL_KEYS_CACHE: JwksCacheTuning = { ttlMs: 30_000, maxStaleMs: 60_000 };
const LOCAL_MAX_TTL_CEILING_SECONDS = 300;

/**
 * The locally signed path of `verifyDelegationToken`. Returns null when the token is not signed by one of the local keys
 * (so the instance keys decide), and a verdict when it is. Fail closed: a local key set that cannot be read, a key
 * without its published allowlist, or any claim outside it is a refusal.
 */
async function verifyLocalSigned(
  token: string,
  opts: VerifyDelegationTokenOptions,
): Promise<{ ok: true; payload: JWTPayload } | { ok: false; code: CredentialFailure } | null> {
  if (typeof token !== 'string' || token.split('.').length !== 3) return null;
  let kid: string | undefined;
  try {
    kid = decodeProtectedHeader(token).kid;
  } catch {
    return null;
  }
  if (!kid) return null;
  // A kid the instance's own key set holds is an Atlas-signed token: never routed to the local keys.
  const instanceKeys = await keysFor(resolveSource(opts.keys), token);
  if (instanceKeys?.keys.some((k) => k.kid === kid)) return null;

  const source = opts.localKeys!;
  const tuned: CredentialKeySource = !(source instanceof JwksCache) && !('keys' in source) && !source.jwksCache ? { ...source, jwksCache: LOCAL_KEYS_CACHE } : source;
  const local = await keysFor(resolveSource(tuned), token);
  const jwk = local?.keys.find((k) => k.kid === kid) as ({ alg?: string; atlas_delegation?: { audiences?: Array<{ audience?: unknown; scopes?: unknown }>; max_ttl_seconds?: unknown; not_after?: unknown } } & Record<string, unknown>) | undefined;
  if (!local) return { ok: false, code: 'keys_unavailable' };
  if (!jwk) return { ok: false, code: 'invalid_token' };
  const allow = jwk.atlas_delegation;
  if (!allow || !Array.isArray(allow.audiences) || typeof allow.max_ttl_seconds !== 'number') return { ok: false, code: 'invalid_token' };
  if (jwk.alg !== 'ES256' && jwk.alg !== 'EdDSA') return { ok: false, code: 'invalid_token' };
  try {
    const header = decodeProtectedHeader(token);
    if (header.typ !== 'delegation+jwt' || header.alg !== jwk.alg || (header as { crit?: unknown }).crit !== undefined) return { ok: false, code: 'invalid_token' };
    const { payload } = await jwtVerify(token, createLocalJWKSet({ keys: [jwk] } as unknown as Parameters<typeof createLocalJWKSet>[0]), {
      algorithms: [jwk.alg],
      issuer: opts.issuer,
      audience: opts.audience,
      clockTolerance: 5,
      currentDate: opts.now,
    });
    // One audience, a string: a token for several services is never a delegation token.
    if (typeof payload.aud !== 'string') return { ok: false, code: 'invalid_token' };
    const entry = allow.audiences.find((a) => a.audience === payload.aud);
    const scopes = typeof payload.scope === 'string' ? payload.scope.split(/\s+/).filter(Boolean) : [];
    if (!entry || !Array.isArray(entry.scopes) || scopes.length === 0 || scopes.some((x) => !(entry.scopes as unknown[]).includes(x))) return { ok: false, code: 'invalid_token' };
    const { iat, exp } = payload;
    if (typeof iat !== 'number' || typeof exp !== 'number' || exp <= iat) return { ok: false, code: 'invalid_token' };
    if (exp - iat > Math.min(allow.max_ttl_seconds, LOCAL_MAX_TTL_CEILING_SECONDS)) return { ok: false, code: 'invalid_token' };
    if (typeof allow.not_after === 'number' && iat >= allow.not_after) return { ok: false, code: 'invalid_token' };
    return { ok: true, payload };
  } catch {
    return { ok: false, code: 'invalid_token' };
  }
}

/**
 * Verify a delegation token (`POST /v1/users/{id}/delegation_tokens`) with no call to Atlas: signature, issuer, expiry,
 * that it really is a delegation token (a session, machine or API-key token signed with the same key is refused), that
 * it was minted for YOUR audience, the required scopes, and an `act` claim naming who is acting. The result's `claims.sub`
 * is the user and `claims.act.sub` the actor.
 */
export async function verifyDelegationToken(token: string, opts: VerifyDelegationTokenOptions): Promise<CredentialResult<DelegationTokenClaims>> {
  if (opts.audience === undefined || opts.audience === '' || (Array.isArray(opts.audience) && opts.audience.length === 0)) {
    throw new TypeError('verifyDelegationToken: audience is required');
  }
  const local = opts.localKeys ? await verifyLocalSigned(token, opts) : null;
  const signed = local ?? (await verifySigned(token, opts));
  if (!signed.ok) return { valid: false, code: signed.code };
  const claims = signed.payload as unknown as DelegationTokenClaims;
  if (claims.token_use !== 'delegation' || typeof claims.sub !== 'string' || typeof claims.jti !== 'string') {
    return { valid: false, code: 'wrong_token_type' };
  }
  const actSub = claims.act && typeof claims.act === 'object' ? (claims.act as { sub?: unknown }).sub : undefined;
  if ((local !== null || (opts.requireAct ?? true)) && typeof actSub !== 'string') return { valid: false, code: 'wrong_token_type' };
  if (opts.allowedActors && (typeof actSub !== 'string' || !opts.allowedActors.includes(actSub))) {
    return { valid: false, code: 'wrong_token_type' };
  }
  const held = new Set(typeof claims.scope === 'string' ? claims.scope.split(/\s+/).filter(Boolean) : []);
  if ((opts.requiredScopes ?? []).some((x) => !held.has(x))) return { valid: false, code: 'insufficient_scope' };
  if (opts.isRevoked && (await opts.isRevoked(claims.jti))) return { valid: false, code: 'revoked' };
  return { valid: true, claims };
}
