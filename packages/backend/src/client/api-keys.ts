import { enc, type RequestFn } from './request';
import type { CursorPage, ListPage } from './types';
import type { ResolvedRateLimit } from './rate-limit-policies';
import type { DiesWith } from './machines';

export type ApiKeySubjectType = 'user' | 'organization';

/**
 * An end-user API key — Clerk `api_keys` parity. A tenant mints these for ITS OWN
 * users/organizations and later asks Atlas to {@link ApiKeysResource.verify} one a
 * subject presented. Only a hash is stored, so the `ak_` secret is shown exactly
 * once at mint (see {@link ApiKeyWithSecret}); a read reports only the `prefix`.
 */
export interface ApiKey {
  object: 'api_key';
  id: string;
  subject_type: ApiKeySubjectType;
  subject_id: string;
  name: string | null;
  /** Enough to tell two keys apart in a listing; not enough to use one. */
  prefix: string;
  /** The key type segment (`ak_<type>_<id>_<secret>`), or null for an untyped key. */
  type?: string | null;
  claims: Record<string, unknown>;
  /** The same object as `claims`, under the name most integrators use. Settable as `metadata` on create and update. */
  metadata?: Record<string, unknown>;
  /** `sign_out_everywhere`: the key is revoked when its user subject signs out everywhere. Null = independent of sessions. */
  dies_with?: DiesWith | null;
  /** Always answered once the key ended: `revoked_reason`, else `revoked_by_api` / `revoked_by_admin`. Null while live. */
  end_reason?: string | null;
  /** Epoch ms the key ended (the same value as `revoked_at`). */
  ended_at?: number | null;
  /** Who revoked the key. Null while live and for keys revoked before this was recorded. */
  revoked_by?: { type: string; id: string | null } | null;
  /** Delegated-token / verify scopes on the key; null when none are set. */
  scopes?: string[] | null;
  /** Per-key spend caps, or `null` when the key has none. */
  limits?: ApiKeyLimit[] | null;
  /** Each cap with its current-window usage (empty when the key has no caps). */
  usage?: ApiKeyLimitState[];
  /** A disabled key fails verify until re-enabled (it is not revoked). */
  enabled?: boolean;
  /** Per-key verify rate limit, or null. */
  rate_limit?: ApiKeyRateLimit | null;
  /** Uses left (each successful verify spends one); null = unlimited. */
  remaining?: number | null;
  /** CIDR allowlist; verify refuses a caller outside it. null = any caller. */
  allowed_ips?: string[] | null;
  last_used_at: number | null;
  expires_at: number | null;
  revoked_at: number | null;
  /** Why it was revoked when a person did not: `membership_ended`, `creator_departed`, `organization_deleted`, `user_banned` (restorable) or `rotated`. */
  revoked_reason?: string | null;
  /** The organization a user key is bound to; null = unbound. */
  organization_id?: string | null;
  /** The member who created an organization key, when recorded. */
  created_by_user_id?: string | null;
  /** Rotation: the key this one replaced; null for a key that replaced none. */
  rotated_from_id?: string | null;
  /** Rotation: the key that replaced this one (this key ends at `expires_at`); null when not rotated. */
  rotated_to_id?: string | null;
  /** `secret` (a shared `ak_` secret) or `key_pair` (Atlas holds only the public key; the holder signs short-lived assertions). */
  credential?: 'secret' | 'key_pair';
  /** The `aud` a key-pair assertion must carry; null for a secret key. */
  audience?: string | null;
  /** The key's `id`, which is the `kid` of its assertions. */
  key_id?: string;
  /** Key pair: the public key (SPKI PEM) and its JWK thumbprint. */
  public_key?: string | null;
  public_key_jkt?: string | null;
  /** Longest assertion or minted-token lifetime in seconds; null = the default (3600). */
  max_token_lifetime_seconds?: number | null;
  created_at: number;
}

/** The current membership a key bound to an organization stands for. */
export interface ApiKeyOrganization {
  id: string;
  /** The member's role key in the organization. */
  role: string;
  /** The permissions the role (and the member's groups) grant. */
  permissions: string[];
}

/** What an import answered: a new row (`created`) or the same key already stored (`already_present`). */
export type ApiKeyImportOutcome = 'created' | 'already_present';

/** At most `max` successful verifies per `window_seconds`. */
export interface ApiKeyRateLimit {
  max: number;
  window_seconds: number;
}

/** Controls shared by create and update. */
export interface ApiKeyControls {
  /** Default true. A disabled key fails verify and cannot mint tokens. */
  enabled?: boolean;
  /** Per-key verify rate limit; null removes it. */
  rate_limit?: ApiKeyRateLimit | null;
  /** Uses left; null = unlimited. */
  remaining?: number | null;
  /**
   * IPv4/IPv6 addresses or CIDR ranges (at most 100) the key may be used from;
   * null or [] removes the limit. A key with an allowlist verifies only when the
   * request names the end caller's `client_ip`.
   */
  allowed_ips?: string[] | null;
}

/**
 * The window a spend cap counts over. `request` caps a single debit; `second`/`minute`
 * are fixed rate windows aligned to the UTC clock; `day`/`month` are UTC calendar
 * windows; `total` never resets.
 */
export type ApiKeyLimitPeriod = 'request' | 'second' | 'minute' | 'day' | 'month' | 'total';

/** A per-key spend cap, metered with {@link apiKeysResource} `recordUsage`. */
export interface ApiKeyLimit {
  /** App-defined unit, e.g. `"requests"` or `"usd_cents"`. */
  unit: string;
  /** The cap, in `unit`. */
  amount: number;
  period: ApiKeyLimitPeriod;
}

/** A spend cap with its current-window usage. */
export interface ApiKeyLimitState {
  unit: string;
  period: ApiKeyLimitPeriod;
  amount: number;
  /** Used in the current window (always 0 for a per-request cap). */
  used: number;
  /** `amount - used`, never below 0 (the cap itself for a per-request cap). */
  remaining: number;
  /** Epoch ms the current window started; null for a per-request cap. */
  window_start: number | null;
  /** Epoch ms the current window ends; null for per-request and total caps. */
  resets_at: number | null;
}

/** A raw usage counter for one unit in its current window. */
export interface ApiKeyUsageCounter {
  unit: string;
  period: 'second' | 'minute' | 'day' | 'month' | 'total';
  used: number;
  window_start: number;
  /** Epoch ms the window ends; null for `total`. */
  resets_at: number | null;
}

/** Body of `POST /v1/api_keys/{id}/usage`. */
export interface RecordApiKeyUsageBody {
  /** How much to debit, in `unit` (a positive integer). */
  amount: number;
  /** The unit to debit, matching the unit of the caps it should count against. */
  unit: string;
  /** Retry-safe key: the same value returns the first outcome without counting again (kept 24 hours). */
  idempotency_key?: string;
}

/**
 * The outcome of a usage debit. A refusal is NOT an error: it resolves with
 * `allowed: false` and `code: 'LIMIT_EXCEEDED'`, and nothing was recorded.
 */
export interface ApiKeyUsageDebit {
  object: 'api_key_usage_debit';
  key_id: string;
  unit: string;
  amount: number;
  /** true when the debit was recorded; false when it would exceed a cap. */
  allowed: boolean;
  /** Present only when `allowed` is false. */
  code?: 'LIMIT_EXCEEDED';
  /** The caps that refused the debit (empty when allowed). */
  exceeded: ApiKeyLimitState[];
  /** Every cap on the key after this call. */
  usage: ApiKeyLimitState[];
  /** The debited unit's day, month and total counters after this call. */
  counters: ApiKeyUsageCounter[];
  /** true when this is the stored outcome of an earlier call with the same idempotency key. */
  idempotent_replay: boolean;
}

/** A key's current-window usage (`GET /v1/api_keys/{id}/usage`). */
export interface ApiKeyUsage {
  object: 'api_key_usage';
  key_id: string;
  limits: ApiKeyLimit[] | null;
  usage: ApiKeyLimitState[];
  /** Current-window counters for every unit the key has been debited in, capped or not. */
  counters: ApiKeyUsageCounter[];
}

/** Body of `POST /v1/api_keys/{id}/rotate`. */
export interface RotateApiKeyBody {
  /** How long the old key keeps working, in seconds (default 86400, at most 604800). 0 revokes it at once. */
  overlap_seconds?: number;
  /** A new name for the successor (default: the old key's name). */
  name?: string | null;
  /** Epoch ms the successor expires. Not with `expires_in_seconds`. */
  expires_at?: number | null;
  expires_in_seconds?: number;
  /** Your own secret for the successor (16-256 printable characters). Needs `prefix`; it must start with it. */
  secret?: string;
  /** With `secret`: the public head of the secret, shown in listings. Alone: the brand for a generated secret. */
  prefix?: string;
  /** Key-pair key: the successor's own public key (SPKI PEM, P-256 or Ed25519). Omitted: Atlas generates a pair. */
  public_key?: string;
}

/** The rotation answer: the successor with its secret (shown once) and what became of the old key. */
export interface ApiKeyRotation extends ApiKeyWithSecret {
  previous_key: {
    id: string;
    prefix: string;
    /** When the old key stops working (epoch ms); null when it was revoked at once. */
    expires_at: number | null;
    revoked: boolean;
  };
  overlap_seconds: number;
}

export type ApiKeyPostureIssue = 'never_used' | 'stale' | 'over_scoped' | 'no_expiry' | 'no_ip_allowlist';

export interface ApiKeyPostureQuery {
  /** Only keys with this finding. */
  issue?: ApiKeyPostureIssue;
  /** Unused for this many days is stale (default 90). */
  stale_days?: number;
  /** Never used and older than this many days is flagged (default 7). */
  never_used_days?: number;
  /** More scopes than this is over-scoped (default 20; a wildcard scope always is). */
  max_scopes?: number;
  limit?: number;
  starting_after?: string;
}

/** `GET /v1/api_keys/posture`: live keys worth a second look. */
export interface ApiKeyPosture {
  object: 'api_key_posture';
  generated_at: number;
  thresholds: { stale_days: number; never_used_days: number; max_scopes: number };
  totals: { live_keys: number; flagged_keys: number };
  summary: Record<ApiKeyPostureIssue, number>;
  truncated: boolean;
  data: Array<{
    object: 'api_key_posture_finding';
    key_id: string;
    prefix: string;
    name: string | null;
    subject_type: string;
    subject_id: string;
    organization_id: string | null;
    issues: ApiKeyPostureIssue[];
    last_used_at: number | null;
    expires_at: number | null;
    created_at: number;
  }>;
  has_more: boolean;
  next_cursor: string | null;
}

export interface ApiKeyCallerCount {
  value: string;
  requests: number;
  last_seen_at: number;
}

/** `GET /v1/api_keys/{id}/callers`: who uses a key. */
export interface ApiKeyCallers {
  object: 'api_key_callers';
  key_id: string;
  window_days: number;
  since_day: string;
  live: boolean;
  ip: ApiKeyCallerCount[];
  user_agent: ApiKeyCallerCount[];
  route: ApiKeyCallerCount[];
}

/**
 * The mint response: the key plus its secret, revealed exactly once. A key-pair key has no
 * secret (`null`); when Atlas generated the pair, `private_key` (PKCS#8 PEM) is revealed once instead.
 */
export interface ApiKeyWithSecret extends ApiKey {
  secret: string | null;
  /** Key pair generated by Atlas: the PKCS#8 PEM private key, shown exactly once and never stored. */
  private_key?: string;
  note: string;
}

export interface CreateApiKeyBody extends ApiKeyControls {
  subject_type: ApiKeySubjectType;
  subject_id: string;
  /**
   * Bind a USER key (`subject_type: 'user'`) to an organization the user belongs to:
   * verify and token mints resolve the current membership, `effective_scopes` is the
   * key's scopes the membership's permissions cover, and the key is revoked with
   * reason `membership_ended` when the membership ends.
   */
  organization_id?: string;
  /** An ORGANIZATION key: the member who created it (must belong to the organization). */
  created_by_user_id?: string;
  /** `sign_out_everywhere`: revoke the key when its user subject signs out everywhere (user keys only). */
  dies_with?: DiesWith;
  /** The same object as `claims`; send one or the other. */
  metadata?: Record<string, unknown>;
  name?: string;
  claims?: Record<string, unknown>;
  /** Epoch ms; null never expires (omitted: the instance default lifetime, if any). */
  expires_at?: number | null;
  /** Relative expiry; mutually exclusive with `expires_at`. */
  expires_in_seconds?: number;
  /** Custom secret prefix (e.g. `acme` gives `acme_<id>_<secret>`). */
  prefix?: string;
  /** Key type (e.g. `sk` gives `ak_sk_<id>_<secret>`); required when the instance sets `keyTypes`. Also valid with `import`. */
  type?: string;
  /** Scopes the key carries (checked by verify's `required_scopes`). */
  scopes?: string[];
  /** `key_pair`: no shared secret; Atlas returns a PKCS#8 `private_key` once and the holder signs assertions (see `signApiKeyAssertion`). Default `secret`. */
  credential?: 'secret' | 'key_pair';
  /** Key pair only: the `aud` assertions must carry (1-256 chars). Default: the instance id. */
  audience?: string;
  /** Key pair only: bring your own public key (SPKI PEM, P-256 or Ed25519); no private key is returned. */
  public_key?: string;
  /** Per-key spend caps, metered with `recordUsage`. */
  limits?: ApiKeyLimit[] | null;
  /**
   * Import an existing key by its hash instead of minting one: the response has
   * no `secret`, and the original secret verifies from then on.
   */
  import?: {
    secret_hash: string;
    /** `bcrypt` / `argon2id`: `secret_hash` is the full hash string; verified on first use, then re-hashed to sha256. */
    hash_algorithm?: 'sha256' | 'sha256_hex' | 'bcrypt' | 'argon2id';
    prefix: string;
  };
}

export interface UpdateApiKeyBody extends ApiKeyControls {
  name?: string | null;
  claims?: Record<string, unknown>;
  /** The same object as `claims`; send one or the other. */
  metadata?: Record<string, unknown>;
  /** `sign_out_everywhere`, or `null` to detach the key from sessions (user keys only). */
  dies_with?: DiesWith | null;
  expires_at?: number | null;
  /** Replace the spend caps; `null` clears them (counters are kept). */
  limits?: ApiKeyLimit[] | null;
}

/** Why a key-pair assertion was refused. */
export type ApiKeyAssertionRefusal =
  | 'invalid_assertion'
  | 'assertion_expired'
  | 'assertion_not_yet_valid'
  | 'wrong_audience'
  | 'assertion_lifetime_too_long'
  | 'assertion_replayed'
  | 'scope_not_granted';

/**
 * The verify verdict. Every negative — unknown, malformed, revoked, expired, or a
 * key whose subject was since deleted — resolves to the SAME `{ valid: false }`,
 * so a caller learns nothing about which keys exist.
 */
export type ApiKeyVerification =
  | { object: 'api_key_verification'; valid: false }
  | {
      /**
       * A live key refused by its own policy: `insufficient_scope` (see
       * `missing_scopes`), `rate_limited` (retry after `retry_after_ms`) or
       * `usage_exhausted` (no uses left), `ip_not_allowed` (the caller is outside
       * the key's `allowed_ips`) or `client_ip_required` (the key has `allowed_ips`
       * and the request sent no `client_ip`).
       */
      object: 'api_key_verification';
      valid: false;
      code:
        | 'insufficient_scope'
        | 'rate_limited'
        | 'usage_exhausted'
        | 'ip_not_allowed'
        | 'client_ip_required'
        | 'metadata_mismatch'
        | ApiKeyAssertionRefusal;
      id: string;
      missing_scopes?: string[];
      /** `metadata_mismatch`: the `require_metadata` keys that did not match (names only). */
      mismatched_keys?: string[];
      retry_after_ms?: number;
      remaining?: number;
    }
  | {
      object: 'api_key_verification';
      valid: true;
      id: string;
      subject_type: ApiKeySubjectType;
      subject_id: string;
      name?: string | null;
      claims: Record<string, unknown>;
      /** The same object as `claims`. */
      metadata?: Record<string, unknown>;
      /** `sign_out_everywhere` when the key ends with its user's sign-out everywhere. */
      dies_with?: DiesWith | null;
      scopes?: string[] | null;
      /**
       * The held scopes expanded through the instance scope implications
       * (`calls:write` ⇒ `calls:read`, `admin` ⇒ `*`). `required_scopes` is checked
       * against this set; equals the held scopes when none are configured.
       */
      effective_scopes?: string[];
      /** A key bound to an organization: the user's CURRENT membership there. Absent for an unbound key. */
      organization?: ApiKeyOrganization;
      /** The member who created an organization key, when recorded. */
      created_by_user_id?: string;
      constraints?: Record<string, unknown>;
      /** The key's spend caps (null when none). */
      limits?: ApiKeyLimit[] | null;
      /** Each cap with its current-window usage. */
      usage?: ApiKeyLimitState[];
      /** `key_pair` when the presented credential was a signed assertion. */
      credential?: 'secret' | 'key_pair';
      /** Assertion verifies: the assertion's `jti` (when it carried one) and `exp` (epoch seconds). */
      jti?: string;
      exp?: number;
      last_used_at: number | null;
      expires_at?: number | null;
      /** Uses left after this verify (null = unlimited). */
      remaining?: number | null;
      /** The limit your own API should apply to this key: override, the key's own rate_limit, plan policy or default policy. null when none applies. */
      rate_limit?: ResolvedRateLimit | null;
    };

/**
 * §P1-8 a short-lived, offline-verifiable access JWT minted from a long-lived
 * `ak_` key (`POST /v1/api_keys/token`). Signed with the instance's RS256 key, so
 * any resource server verifies it against the public JWKS without a round trip.
 */
export interface ApiKeyToken {
  object: 'api_key_token';
  token: string;
  token_type: 'Bearer';
  jti: string;
  key_id: string;
  subject_type: ApiKeySubjectType;
  subject_id: string;
  scopes: string[];
  constraints: Record<string, unknown>;
  /** A key bound to an organization: the membership at mint time (`scopes` is then the effective scopes). */
  organization?: ApiKeyOrganization;
  expires_in: number;
  expires_at: number;
  /** Which JWKS/issuer a verifier should check, so it needn't parse the JWT first. */
  issuer: string;
}

export interface MintApiKeyTokenBody {
  /** The long-lived `ak_` secret to mint from. Send this or `assertion`. */
  secret?: string;
  /** A key-pair assertion (see `signApiKeyAssertion`) to exchange; the token never outlives its `exp` and carries no `cnf`. */
  assertion?: string;
  /** Requested lifetime; clamped to the key's ceiling, its expiry, and the global cap. */
  ttl_seconds?: number;
  audience?: string | string[];
  /** The end caller's address; required when minting for a key with `allowed_ips` using an `sk_` key. */
  client_ip?: string;
  /** Sign the key's metadata into the token as the `meta` claim, so a resource reads it offline. */
  include_metadata?: boolean;
}

/** One entry in the revocation feed: an id and when it was revoked. */
export interface RevokedApiKeyRef {
  object: 'api_key';
  id: string;
  revoked_at: number | null;
  /** Why, when a person did not revoke it: `membership_ended`, `creator_departed`, `organization_deleted`, `user_banned` or `rotated`. */
  revoked_reason?: string | null;
  /** Always answered once the key ended (`revoked_by_api` / `revoked_by_admin` when a person revoked it). */
  end_reason?: string | null;
  revoked_by?: { type: string; id: string | null } | null;
  subject_type?: ApiKeySubjectType;
  subject_id?: string;
  /** The organization the key was bound to, if any. */
  organization_id?: string | null;
}

export interface ListRevokedApiKeysQuery {
  /** An ISO-8601 instant, epoch-millis, or a `next_cursor` from a previous page. */
  since?: string;
  /** Page size (server clamps to its own maximum). */
  limit?: number;
}

export function apiKeysResource(request: RequestFn) {
  return {
    /** Optionally narrowed to one subject. */
    list(query?: {
      subject_type?: ApiKeySubjectType;
      subject_id?: string;
      type?: string;
      /** Only user keys bound to this organization. */
      organization_id?: string;
    }): Promise<ListPage<ApiKey>> {
      return request({ method: 'GET', path: '/v1/api_keys', query });
    },
    /** Mint a key. The secret is returned once, here. */
    create(body: CreateApiKeyBody, idempotencyKey?: string): Promise<ApiKeyWithSecret> {
      return request({ method: 'POST', path: '/v1/api_keys', body, idempotencyKey });
    },
    /** Check a presented secret. Rate-limited — it is an online credential check. */
    /**
     * Verify a presented key. `required_scopes`: every one must be on the key,
     * else `{ valid: false, code: 'insufficient_scope' }`. `require_metadata`: each
     * key must hold exactly that value in the key's metadata, else
     * `{ valid: false, code: 'metadata_mismatch', mismatched_keys }` (an answer, not an error).
     */
    verify(
      secretOrToken: string | { token: string },
      options: { required_scopes?: string[]; require_metadata?: Record<string, unknown>; client_ip?: string } = {},
    ): Promise<ApiKeyVerification> {
      const credential = typeof secretOrToken === 'string' ? { secret: secretOrToken } : { token: secretOrToken.token };
      return request({ method: 'POST', path: '/v1/api_keys/verify', body: { ...credential, ...options } });
    },
    get(id: string): Promise<ApiKey> {
      return request({ method: 'GET', path: `/v1/api_keys/${enc(id)}` });
    },
    update(id: string, body: UpdateApiKeyBody): Promise<ApiKey> {
      return request({ method: 'PATCH', path: `/v1/api_keys/${enc(id)}`, body });
    },
    /** Revoke a key. It stays queryable but never authenticates again. */
    delete(id: string): Promise<{ object: 'api_key'; id: string; revoked: true }> {
      return request({ method: 'DELETE', path: `/v1/api_keys/${enc(id)}` });
    },
    /**
     * Meter usage against a key's spend caps, atomically. When the debit fits
     * every cap for `unit` it is recorded and `allowed` is true; when it would
     * exceed one, nothing is recorded and the call resolves (it does not throw)
     * with `allowed: false` and `code: 'LIMIT_EXCEEDED'`. Reusing an
     * `idempotency_key` with a different unit or amount is a 409
     * `IDEMPOTENCY_CONFLICT`; a revoked or expired key is a 409 `CONFLICT`.
     */
    recordUsage(id: string, body: RecordApiKeyUsageBody): Promise<ApiKeyUsageDebit> {
      return request({ method: 'POST', path: `/v1/api_keys/${enc(id)}/usage`, body });
    },
    /** A key's current-window usage: each cap's state plus every unit's counters. */
    getUsage(id: string): Promise<ApiKeyUsage> {
      return request({ method: 'GET', path: `/v1/api_keys/${enc(id)}/usage` });
    },
    /**
     * §P1-8 mint a short-lived delegated token from an `ak_` key. Rate-limited —
     * presenting the secret is the same online credential surface as verify.
     */
    mintToken(body: MintApiKeyTokenBody): Promise<ApiKeyToken> {
      return request({ method: 'POST', path: '/v1/api_keys/token', body });
    },
    /**
     * Rotate a key with an overlap: the successor (same owner, scopes, limits and controls) comes back
     * with its secret, and the old key keeps working for `overlap_seconds`. A key rotates once; rotate
     * the successor next.
     */
    rotate(id: string, body: RotateApiKeyBody = {}, idempotencyKey?: string): Promise<ApiKeyRotation> {
      return request({ method: 'POST', path: `/v1/api_keys/${enc(id)}/rotate`, body, idempotencyKey });
    },
    /** Live keys that are never used, stale, over-scoped, without an expiry or without a network allowlist. */
    posture(query: ApiKeyPostureQuery = {}): Promise<ApiKeyPosture> {
      return request({ method: 'GET', path: '/v1/api_keys/posture', query: { ...query } });
    },
    /** The busiest caller addresses, user agents and route buckets of a key over the last days (1-35). */
    callers(id: string, query: { window_days?: number; limit?: number } = {}): Promise<ApiKeyCallers> {
      return request({ method: 'GET', path: `/v1/api_keys/${enc(id)}/callers`, query: { ...query } });
    },
    /**
     * §P1-8 the revocation feed a resource server polls to deny-list revoked keys
     * while their delegated tokens are still live. Keyset-paginated via `since`.
     */
    listRevoked(query: ListRevokedApiKeysQuery = {}): Promise<CursorPage<RevokedApiKeyRef>> {
      return request({ method: 'GET', path: '/v1/api_keys/revoked', query: { ...query } });
    },
  };
}
