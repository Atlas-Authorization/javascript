import { enc, type RequestFn } from './request';

export interface DelegationKeyAudience {
  audience: string;
  scopes: string[];
}

export interface DelegationSigningKey {
  object: 'delegation_signing_key';
  /** The key id: put it in the `kid` header of every token the key signs. */
  id: string;
  name: string | null;
  alg: 'ES256' | 'EdDSA';
  public_key: string;
  public_key_jkt: string;
  /** The key's own audience and scope list. */
  audiences: DelegationKeyAudience[];
  /** What it may sign for right now: its own list narrowed by the instance's `delegationTokens` settings. */
  effective_audiences: DelegationKeyAudience[];
  max_ttl_seconds: number | null;
  effective_max_ttl_seconds: number | null;
  status: 'active' | 'revoked' | 'expired';
  expires_at: string | null;
  revoked_at: string | null;
  revoked_reason: string | null;
  last_reported_at: string | null;
  created_at: string;
}

export interface CreateDelegationSigningKeyBody {
  name?: string;
  /** SPKI PEM public key (P-256 or Ed25519). Generate the pair with `generateDelegationKeyPair()`; the private half never leaves your server. */
  public_key: string;
  audiences: DelegationKeyAudience[];
  /** 30 to 300; never raises the instance's own caps. */
  max_ttl_seconds?: number;
  /** ISO time after which the key signs nothing. */
  expires_at?: string;
}

export type DelegationReportRefusal =
  | 'invalid_token'
  | 'unknown_key'
  | 'key_revoked'
  | 'key_expired'
  | 'local_signing_disabled'
  | 'outside_allowlist'
  | 'lifetime_too_long'
  | 'too_old'
  | 'not_yet_valid'
  | 'unknown_user';

export interface DelegationTokenReportResult {
  object: 'delegation_token_report';
  data: Array<{ jti: string | null; status: 'recorded' | 'duplicate' | 'rejected'; reason?: DelegationReportRefusal; user_id?: string }>;
  recorded: number;
  duplicates: number;
  rejected: number;
}

/** Operations on `/v1/delegation_signing_keys` and `/v1/delegation_tokens/report`. */
export function delegationSigningKeysResource(request: RequestFn) {
  return {
    /** `POST /v1/delegation_signing_keys`: register the public key your server signs delegation tokens with locally. Needs `delegation_tokens:write`. */
    create(body: CreateDelegationSigningKeyBody, idempotencyKey?: string): Promise<DelegationSigningKey> {
      return request({ method: 'POST', path: '/v1/delegation_signing_keys', body, idempotencyKey });
    },
    /** `GET /v1/delegation_signing_keys`: your keys (revoked ones only with `include_revoked`). Needs `delegation_tokens:read`. */
    list(params: { include_revoked?: boolean } = {}): Promise<{ object: 'list'; data: DelegationSigningKey[]; has_more: boolean }> {
      return request({ method: 'GET', path: '/v1/delegation_signing_keys', query: { ...(params.include_revoked ? { include_revoked: 'true' } : {}) } });
    },
    get(id: string): Promise<DelegationSigningKey> {
      return request({ method: 'GET', path: `/v1/delegation_signing_keys/${enc(id)}` });
    },
    /** `POST /v1/delegation_signing_keys/{id}/revoke`: the key leaves the published key set at once; tokens it signs afterwards are refused. */
    revoke(id: string, body: { reason?: string } = {}, idempotencyKey?: string): Promise<DelegationSigningKey> {
      return request({ method: 'POST', path: `/v1/delegation_signing_keys/${enc(id)}/revoke`, body, idempotencyKey });
    },
    /** `POST /v1/delegation_tokens/report`: put up to 100 locally signed tokens on their users' audit trails. `createDelegationSigner` calls this for you. */
    /** Each entry is the compact token, or `{ token, reason }` with the per-call reason (at most 200 characters) for the user's audit trail. */
    report(body: { tokens: Array<string | { token: string; reason?: string }> }): Promise<DelegationTokenReportResult> {
      return request({ method: 'POST', path: '/v1/delegation_tokens/report', body });
    },
  };
}
