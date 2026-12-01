import { enc, type RequestFn } from './request';
import type { CursorParams, ListPage } from './types';
import type { ConnectionProviderPolicy } from './connections-extras';

export type ConnectionOwnerType = 'organization' | 'user' | 'external';
export type ConnectionEnvironment = 'production' | 'sandbox';
export type ConnectionRelayMethod = 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export type ConnectionStatus = 'connected' | 'needs_reauth' | 'revoked' | 'error' | 'not_connected';

/**
 * A connection: one provider account that an organization or a user owns. An OAuth connection holds its own
 * token set (sealed in the vault), independent of any user, and is never a sign-in method.
 */
export interface Connection {
  object: 'connection';
  id: string;
  owner: { type: ConnectionOwnerType; id: string };
  kind: string;
  provider: string;
  name: string;
  allowed_hosts: string[];
  config: Record<string, unknown>;
  status: ConnectionStatus;
  /** Always `data`: connecting adds no sign-in method. */
  purpose: 'data';
  environment: ConnectionEnvironment;
  sandbox: boolean;
  /** The provider-side account this connection covers (a realm, a workspace, a hub, a user id). */
  external_id: string | null;
  host_params: Record<string, string>;
  oauth_client_id: string | null;
  /** Connections from one grant (a Xero split connect) share this id and one token set; null = the connection owns its tokens. */
  token_family_id: string | null;
  scopes: string[];
  /** Epoch ms. */
  expires_at: number | null;
  /** When the provider retires the refresh token (epoch ms); `connection.expiring` goes out 14, 3 and 1 days before. */
  refresh_expires_at: number | null;
  metadata: Record<string, string>;
  authorized_by_user_id: string | null;
  connected_at: number | null;
  last_refreshed_at: number | null;
  status_changed_at: number | null;
  /** Why the connection left `connected`, or why the last refresh failed: the provider's own error code and HTTP status. */
  last_error: { code: string; message: string; httpStatus?: number | null; at: number } | null;
  /** Consecutive failed refreshes; 0 when healthy. */
  refresh_failures: number;
  /** When the keep-alive worker next refreshes this connection (epoch ms). */
  next_refresh_at: number | null;
  /** @deprecated Always null: a connection owns its tokens. */
  external_account_id: null;
  has_secret: boolean;
  /** When the entered credential expires (epoch ms); `connection.secret_expiring` reminders go out 30, 7 and 1 days before. */
  secret_expires_at: number | null;
  /** While a rotation's overlap window is open: when the replaced version stops being accepted. */
  previous_valid_until: number | null;
  allowed_methods: ConnectionRelayMethod[];
  /** The forward proxy relayed calls leave through, or null (they leave directly). The credential is never returned. */
  egress_proxy: { url: string; has_credential: boolean } | null;
  created_at: number;
  updated_at: number;
}

/** The forward proxy a connection's relayed calls leave through (an `http(s)` host that is public; the call is tunnelled with CONNECT). */
export interface ConnectionEgressProxyInput {
  url: string;
  /** `user:password` for Proxy-Authorization, sealed and never returned. `null` drops it; omit to keep the stored one. */
  credential?: string | null;
}

export interface CreateConnectionBody {
  owner: { type: ConnectionOwnerType; id: string };
  kind: string;
  provider: string;
  name?: string;
  allowed_hosts: string[];
  config?: Record<string, unknown>;
  environment?: ConnectionEnvironment;
  /** Values that fill the provider's host templates, e.g. `{ subdomain: 'acme' }`. Validated per provider. */
  host_params?: Record<string, string>;
  /** Relay verbs this connection may use; GET, HEAD and POST unless set. */
  allowed_methods?: ConnectionRelayMethod[];
  /** Send relayed calls through a registered egress proxy, so the provider sees its address. */
  egress_proxy?: ConnectionEgressProxyInput;
}

export interface UpdateConnectionBody {
  name?: string;
  allowed_hosts?: string[];
  config?: Record<string, unknown>;
  /** Transfer to another owner; the stored tokens move with it. */
  owner?: { type: ConnectionOwnerType; id: string };
  environment?: ConnectionEnvironment;
  host_params?: Record<string, string>;
  shared_by_user_id?: string;
  allowed_methods?: ConnectionRelayMethod[];
  /** OAuth connections: extra named credentials (an app API key next to the token), `{ api_key: '...' }`; `null` removes one. Returned by `tokens.get` under `credentials`. */
  credentials?: Record<string, string | null>;
  /** A proxy to send relayed calls through; `null` removes it. */
  egress_proxy?: ConnectionEgressProxyInput | null;
}

export interface ListConnectionsParams extends CursorParams {
  owner_type?: ConnectionOwnerType;
  owner_id?: string;
  provider?: string;
  /** The provider-side account, across every owner of the instance. */
  external_id?: string;
  environment?: ConnectionEnvironment;
  status?: ConnectionStatus;
}

export interface ConnectConnectionBody {
  redirect_url: string;
  host_params?: Record<string, string>;
  environment?: ConnectionEnvironment;
  additional_scopes?: string[];
  login_hint?: string;
  display?: 'redirect' | 'popup';
  /** A different provider account than the connection holds creates a sibling instead of answering 409. */
  create_if_new?: boolean;
  /** One grant covering several accounts (Xero organisations) becomes one connection per account, sharing one token set. */
  split_tenants?: boolean;
  connect_user_id?: string;
}

export interface ConnectionAuthorization {
  object: 'connection_authorization';
  connection_id: string;
  authorization_url: string;
  attempt_id: string;
}

export interface ConnectionToken {
  object: 'connection_token';
  connection_id: string;
  access_token: string;
  expires_at: number | null;
  scopes: string[];
  metadata: Record<string, string>;
  token_response: Record<string, unknown>;
  /** Further credentials by name (Slack: `user`). */
  credentials: Record<string, { access_token: string; expires_at: number | null; scopes: string[]; needs_reauth?: boolean }>;
  external_id: string | null;
  environment: ConnectionEnvironment;
  host_params: Record<string, string>;
  refreshed: boolean;
  /** jwt_bearer: the user the token acts as (domain-wide delegation). */
  subject?: string;
  /** `DPoP` for a sender-constrained token (Bluesky): send it with a proof from `dpopProof`. Absent for a bearer token. */
  token_type?: 'DPoP';
}

/** One account a connection's grant reaches (a Facebook Page, a LinkedIn organization page). */
export interface ConnectionChildAccount {
  object: 'child_account';
  id: string;
  name: string;
  picture_url?: string | null;
  /** `own`: the account has its own token. `shared`: it uses the parent's token. */
  token: 'own' | 'shared';
  metadata: Record<string, string>;
  /** The owner's connection for this account, or null. */
  connection_id: string | null;
}

export interface ConnectionChildAccountList {
  object: 'list';
  parent_connection_id: string;
  /** What the provider calls one account: Page, organization page. */
  account_label: string;
  data: ConnectionChildAccount[];
  has_more: boolean;
}

export interface ConnectionChildAccountsConnected {
  object: 'list';
  parent_connection_id: string;
  /** The connections, each with `created: false` when the account already had one. */
  data: Array<Connection & { created: boolean }>;
  has_more: boolean;
}

/** A DPoP proof for one request, with the token it is bound to. */
export interface ConnectionDpopProof {
  object: 'connection_dpop_proof';
  connection_id: string;
  /** The proof JWT: send it as the `DPoP` header. */
  dpop: string;
  access_token: string;
  token_type: 'DPoP';
  /** The `Authorization` header value: `DPoP <access_token>`. */
  authorization: string;
  method: string;
  url: string;
  /** When the access token expires (epoch milliseconds), or null. */
  expires_at: number | null;
  /** When the proof stops being accepted (epoch milliseconds). */
  proof_expires_at: number;
}

/** What the provider said when a token was revoked. The local token is cleared in every case. */
export interface ProviderRevokeResult {
  /** `true` the provider confirmed; `'unsupported'` it has no revoke endpoint; `false` it refused or was unreachable (see `provider_error`). */
  provider_revoked: boolean | 'unsupported' | 'not_connected';
  provider_status: number | null;
  provider_error: { code: string; description: string | null } | null;
  local_cleared: true;
}

export type ConnectionRevoked = Connection & ProviderRevokeResult;

export interface ConnectionDeletion extends ProviderRevokeResult {
  object: 'connection_deletion';
  id: string;
  deleted: true;
}

export interface ConnectionTokenBatchItem {
  id: string;
  status: 'ok' | 'error';
  token?: ConnectionToken;
  error?: { code: 'connection_required' | 'not_found' | 'rate_limited'; reason?: 'not_connected' | 'needs_reauth' | 'revoked' | 'refresh_failed' | 'unknown_connection' | 'provider_limit' };
}

/** One row of a bulk import. `external_id` is the provider-side account; a re-import of it updates the same connection. */
export interface ImportConnectionRow {
  /** `oauth` (default) takes tokens; another credential kind (`api_key`, `bearer`, `basic`, `custom_header`, `hmac_secret`, `client_credentials`, `oauth1`...) takes `credentials` and `allowed_hosts`. */
  kind?: string;
  /** Credential kinds only: the kind's secret fields (oauth1: `consumer_key`, `consumer_secret`, `token`, `token_secret`). Write-only. */
  credentials?: Record<string, string>;
  provider: string;
  owner: { type: ConnectionOwnerType; id: string };
  external_id: string;
  refresh_token?: string;
  access_token?: string;
  /** Epoch ms or ISO 8601. */
  expires_at?: number | string;
  scopes?: string[] | string;
  metadata?: Record<string, string | number | boolean>;
  environment?: ConnectionEnvironment;
  host_params?: Record<string, string>;
  name?: string;
  allowed_hosts?: string[];
  /** When the provider retires the refresh token: epoch ms or ISO 8601. */
  refresh_token_expires_at?: number | string;
  /** OAuth rows: `scopes`. Credential kinds: the kind's non-secret config (placement, name, signing, preset...). */
  config?: { scopes?: string[] } & Record<string, unknown>;
}

export interface ImportConnectionsBody {
  /** 1 to 500 rows. */
  connections: ImportConnectionRow[];
  /** Spend each refresh token against the provider and store what it issues (default true). */
  validate?: boolean;
  /** Validate each row and store nothing. A provider that rotates refresh tokens is only shape-checked (`ok_unverified`) unless `verify` is set. */
  dry_run?: boolean;
  /** With `dry_run`: also refresh rotating providers' rows, accepting that the token you sent is replaced at the provider. */
  verify?: boolean;
  /** Swap each imported non-expiring Shopify offline token for an expiring access token and a refresh token (a dry run never does). A refusal keeps the original token. */
  exchange_expiring?: boolean;
}

export interface ImportConnectionResult {
  index: number;
  status: 'created' | 'updated' | 'would_create' | 'would_update' | 'failed';
  /** Dry run only. */
  check?: 'ok' | 'ok_unverified' | 'refresh_refused' | 'provider_unavailable' | 'invalid_row';
  connection_id: string | null;
  validated: boolean;
  refreshed: boolean;
  /** With `exchange_expiring`: whether the token was swapped for an expiring one. */
  exchanged?: boolean;
  /** When `exchanged` is false: the provider's error code. */
  exchange_error?: string;
  error: { code: string; message: string; field?: string; provider_error?: { code: string; description: string | null; http_status: number | null } } | null;
}

export interface ImportConnectionsResult {
  object: 'connection_import';
  total: number;
  dry_run: boolean;
  validated: boolean;
  created: number;
  updated: number;
  would_create: number;
  would_update: number;
  failed: number;
  data: ImportConnectionResult[];
}

export interface ExportConnectionsBody {
  /** Export only these connections (a rollback of one). */
  connection_ids?: string[];
  owner_type?: ConnectionOwnerType;
  owner_id?: string;
  provider?: string;
  environment?: ConnectionEnvironment;
  status?: ConnectionStatus;
  limit?: number;
  starting_after?: string;
  /** Include the tokens, sealed to `recipient_public_key`. Needs the `connections:export_secrets` scope. */
  include_secrets?: boolean;
  /** A public JWK: RSA (3072 bits or more) or EC P-256/384/521. Never the private half. */
  recipient_public_key?: Record<string, unknown>;
}

export interface ExportedConnection {
  /** The connection kind. A non-oauth row imports with `credentials` and `config`. */
  kind: string;
  /** Non-secret config of a non-oauth connection. */
  config?: Record<string, unknown>;
  provider: string;
  owner: { type: ConnectionOwnerType; id: string };
  external_id: string | null;
  environment: ConnectionEnvironment;
  host_params: Record<string, string>;
  scopes: string[];
  metadata: Record<string, string>;
  name: string;
  allowed_hosts: string[];
  status: ConnectionStatus;
  expires_at: number | null;
  refresh_token?: string;
  access_token?: string;
  /** Sealed export: for a non-oauth connection the entered credential as credential entry takes it (api keys, OAuth 1.0a secrets and RSA private key, `cookies` of a cookie_jar). */
  credentials?: Record<string, unknown>;
}

export interface RehomeConnectionsBody {
  /** The id of the OAuth client the connections hold now. */
  from_client: string;
  /** The id of the OAuth client to move them to. */
  to_client: string;
  connection_ids?: string[];
  dry_run?: boolean;
  /** Default true. false is accepted only when both clients are the same provider app. */
  verify?: boolean;
}

export interface ConnectionRehomeResult {
  object: 'connection_rehome';
  from_client: string;
  to_client: string;
  dry_run: boolean;
  same_app: boolean;
  moved: number;
  would_move: number;
  failed: number;
  skipped: number;
  data: Array<{ connection_id: string; status: 'moved' | 'would_move' | 'would_verify' | 'failed' | 'skipped'; reason?: string }>;
}

export interface ConnectionTemplate {
  object: 'connection_template';
  provider: string;
  name: string;
  kind: string;
  flow: 'connect' | 'credentials';
  secrets: string[];
  config: Record<string, unknown>;
  allowed_hosts: string[];
  host_params: string[];
  signature: string;
  note: string;
}

export type ExportConnectionsResult =
  | { object: 'connection_export'; sealed: false; count: number; has_more: boolean; next_cursor: string | null; connections: ExportedConnection[] }
  | { object: 'connection_export'; sealed: true; count: number; has_more: boolean; next_cursor: string | null; recipient_key_id: string; bundle: string };

export interface TokenReadOptions {
  /** Refresh first unless at least this many seconds of validity remain (0 to 3600). */
  minTtlSeconds?: number;
  /** Force a refresh now. Prefer {@link refreshToken}, which does not refresh again when a peer already did. */
  refresh?: boolean;
  /** Skip the in-process cache for this call. */
  noCache?: boolean;
  /** jwt_bearer only: act as this user (Google domain-wide delegation). Never cached. */
  subject?: string;
}

/** An owner's own OAuth client (BYOK) for a provider. The secret is write-only. */
export interface ConnectionOAuthClient {
  object: 'connection_oauth_client';
  id: string;
  /** `{type: 'instance'}` (no id) for the instance-wide client. */
  owner: { type: ConnectionOwnerType | 'instance'; id?: string };
  provider: string;
  environment: ConnectionEnvironment;
  client_id: string;
  has_secret: true;
  /** Whether the client carries extra named credentials (an app API key). */
  has_extra_credentials?: boolean;
  scopes: string[];
  host_params: Record<string, string>;
  enabled: boolean;
  /** Your own https redirect URI for this client, or null when Atlas's callback is used. */
  redirect_uri?: string | null;
  /** eBay: the RuName consent runs with. */
  ru_name?: string | null;
  /** The redirect URI to register on this client at the provider: `redirect_uri` when set, else Atlas's callback. */
  callback_url: string;
  /** Where your `redirect_uri` page can 302 the browser (keeping code and state) to let Atlas finish the connect. */
  forward_url?: string;
  auth_method?: 'client_secret' | 'private_key_jwt' | 'tls_client_auth';
  key_id?: string | null;
  key_alg?: string | null;
  /** private_key_jwt: the public key (the private half never leaves Atlas). */
  public_jwk?: Record<string, unknown> | null;
  /** private_key_jwt: a public URL serving the key set, to register as the client's jwks_uri. */
  jwks_url?: string | null;
  mtls_cert?: string | null;
  registered_via?: 'dcr' | null;
  registration_client_uri?: string | null;
  created_at: number;
  updated_at: number;
}

export interface SetConnectionOAuthClientBody {
  /** Omit, or `{type: 'instance'}`, for the instance-wide client. */
  owner?: { type: ConnectionOwnerType; id: string } | { type: 'instance' };
  provider: string;
  environment?: ConnectionEnvironment;
  client_id: string;
  /** Required when the client is first created; omit to keep the stored secret. */
  client_secret?: string;
  scopes?: string[];
  host_params?: Record<string, string>;
  enabled?: boolean;
  /** An https redirect URI on your own domain, registered at the provider as this app's redirect URI; `null` clears it. */
  redirect_uri?: string | null;
  /** client_secret (default), private_key_jwt (RFC 7523: send `generate_key` or your key in `client_secret`) or tls_client_auth (mutual TLS: `mtls_cert` plus its key in `client_secret`). */
  auth_method?: 'client_secret' | 'private_key_jwt' | 'tls_client_auth';
  /** private_key_jwt: have Atlas generate the key pair. */
  generate_key?: boolean;
  /** private_key_jwt signing algorithm (default RS256). */
  key_alg?: 'RS256' | 'PS256' | 'ES256';
  /** tls_client_auth: the client certificate, PEM. */
  mtls_cert?: string;
  /** eBay only: the RuName registered for your eBay app. Shorthand for `host_params.ru_name`: sent as redirect_uri on both legs so the owner consents at Atlas (register the client's callback_url as the RuName's accepted URL). `null` clears it. */
  ru_name?: string | null;
}

/** Forward what your own redirect page received: finishes a connect started with a client that has a `redirect_uri`. */
export interface CompleteConnectionOAuthBody {
  code: string;
  state: string;
  /** Optional check: exactly the client's registered redirect_uri. */
  redirect_uri?: string;
  /** Optional check: the id of the client the connect was started with. */
  oauth_client_id?: string;
  /** Other query parameters of the provider redirect (for example a Shopify hmac). */
  query?: Record<string, string>;
}

/**
 * Finish an install that was started outside Atlas (the provider's app redirected to your own install page): no `state`, the
 * account is named by `external_id`. The code is exchanged with the owner's registered client for exactly that client's
 * redirect_uri; the same account reconnects the same connection.
 */
export interface CompleteExternalInstallBody {
  code: string;
  owner: { type: ConnectionOwnerType; id: string };
  provider: string;
  /** The provider-side account (installation) the code was issued for. */
  external_id: string;
  /** Complete this existing connection instead of finding or creating one by `external_id`. */
  connection_id?: string;
  host_params?: Record<string, string>;
  environment?: ConnectionEnvironment;
  oauth_client_id?: string;
  redirect_uri?: string;
  /** The PKCE verifier your install page used, when it used PKCE. */
  code_verifier?: string;
  name?: string;
  allowed_hosts?: string[];
  query?: Record<string, string>;
}

export interface ConnectionAppIngress {
  object: 'connection_app_ingress';
  id: string;
  provider: string;
  environment: ConnectionEnvironment;
  oauth_client_id: string | null;
  scheme: string;
  /** JSON path in the delivery body to the installation id (a connection's `external_id`). */
  route_path: string;
  revoke_path: string | null;
  revoke_equals: string | null;
  forward_url: string;
  /** The one URL to register with the provider app for every installation. */
  ingress_url: string;
  options: Record<string, string>;
  enabled: boolean;
  last_delivery_at: number | null;
  created_at: number;
  updated_at: number;
  /** Only on create, shown once: verifies the Atlas-signed deliveries sent to `forward_url`. */
  forward_secret?: string;
}

export interface CreateConnectionAppIngressBody {
  provider: string;
  environment?: ConnectionEnvironment;
  /** Only connections issued by this owner client are routed. */
  oauth_client_id?: string | null;
  scheme: ConnectionWebhookScheme;
  route_path: string;
  /** With `revoke_equals`: a body whose value at this path equals it ends the connection (an uninstall notice). */
  revoke_path?: string | null;
  revoke_equals?: string | null;
  forward_url: string;
  options?: Record<string, string>;
}

export interface UpdateConnectionAppIngressBody {
  oauth_client_id?: string | null;
  route_path?: string;
  revoke_path?: string | null;
  revoke_equals?: string | null;
  forward_url?: string;
  options?: Record<string, string>;
  enabled?: boolean;
}

export interface ConnectionOAuthCompletion {
  object: 'connection_oauth_completion';
  connection: Record<string, unknown>;
  connection_ids: string[];
  created: boolean;
  reconnected_existing: boolean;
  /** The page the connect was started to return to; null for an install started outside Atlas. */
  redirect_url: string | null;
}

const SKEW_MS = 60_000;

async function sha256Hex(text: string): Promise<string> {
  const d = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * The credential fields of a connection's kind (write-only). api_key `{api_key}`, bearer `{token}`, basic
 * `{username, password}`, custom_header `{value}`, hmac_secret `{secret}`, client_credentials `{client_id,
 * client_secret, token_url...}`, jwt_bearer `{private_key | service_account_json | generate_key | assertion}`,
 * oauth1 `{consumer_key, consumer_secret, token?, token_secret?}` (RSA-SHA1/RSA-SHA256: `{consumer_key, private_key, token?, token_secret?}`), cookie_jar `{cookies: [{name, value, domain, path?, expires?, secure?, http_only?, same_site?}], bundle?: {...}}` (`bundle`: JSON side-data up to 64 KiB kept with the cookies as one version), github_app_installation `{private_key}`.
 * The kind's non-secret settings may ride along or go in `config`.
 */
export interface SetConnectionCredentialsBody {
  [field: string]: unknown;
  /** Epoch milliseconds or an ISO date. Reminders go out at 30, 7 and 1 days before. */
  expires_at?: number | string;
  config?: Record<string, unknown>;
}

export interface RotateConnectionCredentialsBody extends SetConnectionCredentialsBody {
  /** How long the replaced version stays valid, 0 to 30 days. Default 3600. */
  overlap_seconds?: number;
}

export interface ConnectionSecret {
  object: 'connection_secret';
  connection_id: string;
  kind: 'api_key' | 'bearer' | 'basic' | 'custom_header' | 'hmac_secret' | 'cookie_jar';
  version: number;
  /** api_key `{api_key}`, bearer `{token}`, basic `{username, password}`, custom_header `{value}`, hmac_secret `{secret}`, cookie_jar `{cookies}` (a JSON string of the cookie list). */
  secret: Record<string, string>;
  /** cookie_jar: the side-data stored with the cookies (null when none). */
  bundle?: Record<string, unknown> | null;
  config: Record<string, unknown>;
  expires_at: number | null;
}

export interface ConnectionSecretVersions {
  object: 'list';
  connection_id: string;
  current_version: number | null;
  previous_valid_until: number | null;
  data: Array<{ object: 'connection_secret_version'; version: number; current: boolean; previous: boolean; created_at: number; valid_until: number | null }>;
  has_more: false;
}

export interface ConnectionSignature {
  object: 'connection_signature';
  connection_id: string;
  /** The `Authorization: OAuth ...` header value, valid for this method, URL and body only. */
  authorization: string;
  method: string;
  url: string;
}

export type ConnectionWebhookScheme = 'hubspot_v3' | 'shopify_hmac' | 'intercom' | 'zoom' | 'slack_v0' | 'calendly' | 'stripe' | 'generic_hmac_sha256';

export interface VerifyConnectionWebhookBody {
  scheme: ConnectionWebhookScheme;
  /** The delivery's headers. */
  headers: Record<string, string>;
  /** The body exactly as received. */
  raw_body: string;
  raw_body_encoding?: 'utf8' | 'base64';
  /** hubspot_v3: the method and the full URL the provider posted to. */
  method?: string;
  url?: string;
  /** Use this webhook endpoint's signing secret and options. */
  endpoint_id?: string;
  tolerance_seconds?: number;
  /** generic_hmac_sha256: `signature_header`, `encoding`, `prefix`, `algorithm`. */
  options?: Record<string, string>;
  /** false checks without remembering the delivery for replay protection. */
  record_replay?: boolean;
}

export interface ConnectionWebhookVerification {
  object: 'connection_webhook_verification';
  connection_id: string;
  scheme: ConnectionWebhookScheme;
  valid: boolean;
  reason: 'missing_signature' | 'missing_timestamp' | 'malformed_signature' | 'stale_timestamp' | 'bad_signature' | 'url_required' | 'replayed' | null;
  replayed: boolean;
  timestamp: number | null;
  delivery_id: string | null;
  /** Zoom endpoint.url_validation or Slack url_verification: answer the provider with this body. */
  handshake: Record<string, string> | null;
}

export interface ConnectionWebhookEndpoint {
  object: 'connection_webhook_endpoint';
  id: string;
  connection_id: string;
  scheme: ConnectionWebhookScheme;
  forward_url: string;
  /** Give this URL to the provider. */
  ingress_url: string;
  options: Record<string, string>;
  has_signing_secret: boolean;
  enabled: boolean;
  last_delivery_at: number | null;
  created_at: number;
  updated_at: number;
  /** Only in the create response, once: verifies the Atlas-signed deliveries sent to `forward_url`. */
  forward_secret?: string;
}

export interface CreateConnectionWebhookEndpointBody {
  scheme: ConnectionWebhookScheme;
  /** https URL that receives verified deliveries as Atlas-signed webhooks. */
  forward_url: string;
  /** Write-only provider signing secret for this endpoint. */
  signing_secret?: string;
  options?: Record<string, string>;
}

/** Org- or user-owned provider connections and their stored tokens. */
export function connectionsResource(request: RequestFn) {
  // Tokens read by this client, reused until shortly before the provider's `expires_at`. A token with no expiry is never cached.
  const cache = new Map<string, ConnectionToken>();
  const live = (t: ConnectionToken | undefined, minTtlSeconds: number): t is ConnectionToken =>
    !!t && t.expires_at !== null && t.expires_at - Date.now() > Math.max(minTtlSeconds * 1000, SKEW_MS);
  const remember = (t: ConnectionToken): ConnectionToken => {
    if (t.expires_at !== null) cache.set(t.connection_id, t);
    else cache.delete(t.connection_id);
    return t;
  };
  return {
    create(body: CreateConnectionBody, idempotencyKey?: string): Promise<Connection> {
      return request({ method: 'POST', path: '/v1/connections', body, idempotencyKey });
    },
    list(params: ListConnectionsParams = {}): Promise<ListPage<Connection>> {
      return request({ method: 'GET', path: '/v1/connections', query: { ...params } });
    },
    get(id: string): Promise<Connection> {
      return request({ method: 'GET', path: `/v1/connections/${enc(id)}` });
    },
    update(id: string, body: UpdateConnectionBody): Promise<Connection> {
      return request({ method: 'PATCH', path: `/v1/connections/${enc(id)}`, body });
    },
    /** Move a connection to another owner without reconnecting; the stored tokens go with it. Audited and announced as `connection.owner_changed`. */
    transfer(id: string, owner: { type: ConnectionOwnerType; id: string }): Promise<Connection> {
      return request({ method: 'POST', path: `/v1/connections/${enc(id)}/transfer`, body: { owner } });
    },
    /** Delete a connection. Pass `{ revoke: true }` to revoke at the provider first and learn what it said. */
    delete<R extends boolean = false>(id: string, options: { revoke?: R } = {}): Promise<R extends true ? ConnectionDeletion : void> {
      cache.delete(id);
      return request({ method: 'DELETE', path: `/v1/connections/${enc(id)}`, query: options.revoke ? { revoke: 'true' } : undefined });
    },
    /** Start the provider authorization; send the owner to `authorization_url`. */
    connect(id: string, body: ConnectConnectionBody): Promise<ConnectionAuthorization> {
      return request({ method: 'POST', path: `/v1/connections/${enc(id)}/connect`, body });
    },
    /** Revoke at the provider and forget the stored token. The answer says what the provider said (`provider_revoked`). */
    revoke(id: string): Promise<ConnectionRevoked> {
      cache.delete(id);
      return request({ method: 'POST', path: `/v1/connections/${enc(id)}/revoke` });
    },
    /**
     * The live token for your backend (refreshed when needed). Needs the `connections:token` scope.
     * Reads are cached in this client until shortly before `expires_at` (and a cached read is `refreshed: false`),
     * so calling it in a hot loop costs one request per connection per token lifetime.
     */
    async token(id: string, options: TokenReadOptions = {}): Promise<ConnectionToken> {
      const minTtl = options.minTtlSeconds ?? 0;
      const hit = cache.get(id);
      if (options.subject) {
        return request<ConnectionToken>({ method: 'GET', path: `/v1/connections/${enc(id)}/token`, query: { subject: options.subject, ...(options.refresh ? { refresh: 'true' } : {}) } });
      }
      if (!options.refresh && !options.noCache && live(hit, minTtl)) return { ...hit, refreshed: false };
      const t = await request<ConnectionToken>({
        method: 'GET',
        path: `/v1/connections/${enc(id)}/token`,
        query: { ...(options.refresh ? { refresh: 'true' } : {}), ...(minTtl ? { min_ttl_seconds: String(minTtl) } : {}) },
      });
      return remember(t);
    },
    /**
     * Call this when the provider answers 401 to a token you got from here. Pass the access token you were refused with
     * (`staleAccessToken`): if Atlas already holds a newer one, you get it back without another call to the provider.
     */
    async refreshToken(id: string, options: { staleAccessToken?: string; reason?: 'provider_401' | 'expired' | 'manual' } = {}): Promise<ConnectionToken> {
      cache.delete(id);
      const t = await request<ConnectionToken>({
        method: 'POST',
        path: `/v1/connections/${enc(id)}/token/refresh`,
        body: { reason: options.reason ?? 'provider_401', ...(options.staleAccessToken ? { stale_token_hash: await sha256Hex(options.staleAccessToken) } : {}) },
      });
      return remember(t);
    },
    /**
     * A token limited to a subset of the granted scopes, for a less-trusted caller. Not cached and never replaces the
     * connection's own token. Refused with 422 `invalid_scope` or `downscope_unsupported` (the provider cannot narrow).
     */
    downscopeToken(id: string, scopes: string[]): Promise<{ object: 'connection_token'; connection_id: string; access_token: string; expires_at: number | null; scopes: string[]; downscoped: true }> {
      return request({ method: 'POST', path: `/v1/connections/${enc(id)}/token/downscope`, body: { scopes } });
    },
    /**
     * One consent, many accounts: the provider accounts the connection's grant reaches (Facebook Pages with their Instagram
     * account, LinkedIn organization pages), each marked with the connection already made for it. Needs `oauth_tokens:read`.
     */
    childAccounts(id: string): Promise<ConnectionChildAccountList> {
      return request({ method: 'GET', path: `/v1/connections/${enc(id)}/child_accounts` });
    },
    /** Make one connection per picked account (ids from `childAccounts`). An account that is already connected keeps its connection and gets the new token. Needs `oauth_tokens:read` and `organizations:write`. */
    connectChildAccounts(id: string, accounts: Array<string | { id: string }>): Promise<ConnectionChildAccountsConnected> {
      return request({ method: 'POST', path: `/v1/connections/${enc(id)}/child_accounts/connect`, body: { accounts } });
    },
    /**
     * A DPoP proof for a Bluesky (AT Protocol) connection, to call the account's PDS yourself: send `Authorization: DPoP <access_token>`
     * and `DPoP: <dpop>`. The key stays in Atlas; the proof is bound to the method, the URL (the PDS or authorization server only)
     * and the token, and lasts about a minute. When a server answers `use_dpop_nonce`, call again with its `DPoP-Nonce` as `nonce`.
     * Needs the `connections:token` scope and is not cached.
     */
    dpopProof(id: string, body: { method: string; url: string; nonce?: string }): Promise<ConnectionDpopProof> {
      return request({ method: 'POST', path: `/v1/connections/${enc(id)}/dpop_proof`, body });
    },
    /** Read up to 100 connections' tokens in one call. Each id has its own result, so one dead connection does not fail the rest. */
    async tokens(ids: string[], options: { minTtlSeconds?: number } = {}): Promise<{ object: 'list'; data: ConnectionTokenBatchItem[]; has_more: false }> {
      const r = await request<{ object: 'list'; data: ConnectionTokenBatchItem[]; has_more: false }>({
        method: 'POST',
        path: '/v1/connections/tokens/batch',
        body: { ids, ...(options.minTtlSeconds ? { min_ttl_seconds: options.minTtlSeconds } : {}) },
      });
      for (const item of r.data) if (item.status === 'ok' && item.token) remember(item.token);
      return r;
    },
    /** Bulk-import existing provider refresh tokens (up to 500 per call). Needs the `connections:import` scope. */
    importConnections(body: ImportConnectionsBody, idempotencyKey?: string): Promise<ImportConnectionsResult> {
      return request({ method: 'POST', path: '/v1/connections/import', body, idempotencyKey });
    },
    /**
     * Export connections. Without `include_secrets` it lists metadata. With it (scope `connections:export_secrets`) the tokens
     * come back as one compact JWE sealed to `recipient_public_key`; open it with the matching private key.
     */
    exportConnections(body: ExportConnectionsBody = {}): Promise<ExportConnectionsResult> {
      return request({ method: 'POST', path: '/v1/connections/export', body, headers: body.include_secrets ? { 'x-atlas-confirm': 'export-secrets' } : undefined });
    },
    /** Enter the credential of a non-OAuth connection (write-only; sealed in the vault, never returned). */
    setCredentials(id: string, body: SetConnectionCredentialsBody): Promise<Connection> {
      return request({ method: 'PUT', path: `/v1/connections/${enc(id)}/credentials`, body });
    },
    /** Rotate the credential; the replaced version stays valid for `overlap_seconds`. */
    rotateCredentials(id: string, body: RotateConnectionCredentialsBody): Promise<Connection> {
      return request({ method: 'POST', path: `/v1/connections/${enc(id)}/credentials/rotate`, body });
    },
    /** The credential's vault versions (numbers and times, never values). */
    secretVersions(id: string): Promise<ConnectionSecretVersions> {
      return request({ method: 'GET', path: `/v1/connections/${enc(id)}/credentials/versions` });
    },
    /**
     * Read an api_key, bearer, basic, custom_header, hmac_secret or cookie_jar credential. Needs the `connections:secret_read`
     * scope; every read is audited. `version` is `current` (default), `previous` (inside a rotation's overlap
     * window) or a number. With `organizationId` the connection must belong to that organization (404 otherwise).
     */
    secret(id: string, options: { version?: 'current' | 'previous' | number; organizationId?: string } = {}): Promise<ConnectionSecret> {
      const path = options.organizationId ? `/v1/organizations/${enc(options.organizationId)}/connections/${enc(id)}/secret` : `/v1/connections/${enc(id)}/secret`;
      return request({ method: 'GET', path, query: options.version === undefined ? undefined : { version: String(options.version) } });
    },
    /**
     * `secret` as a conditional read: pass the `etag` of the version you hold and an unchanged credential answers
     * `{ not_modified: true }` with no body (audited in aggregate, like token reads). A changed one returns the credential and its new ETag.
     */
    async secretIfChanged(id: string, options: { etag?: string; organizationId?: string } = {}): Promise<{ not_modified: true; etag: string | null } | { not_modified: false; etag: string | null; secret: ConnectionSecret }> {
      const path = options.organizationId ? `/v1/organizations/${enc(options.organizationId)}/connections/${enc(id)}/secret` : `/v1/connections/${enc(id)}/secret`;
      const r = await request<{ status: number; etag: string | null; data?: ConnectionSecret }>({ method: 'GET', path, conditional: true, headers: options.etag ? { 'if-none-match': options.etag } : undefined });
      return r.status === 304 || !r.data ? { not_modified: true, etag: r.etag } : { not_modified: false, etag: r.etag, secret: r.data };
    },
    /** Have Atlas sign a request with an oauth1 connection (needs `connections:sign`). */
    oauth1Sign(id: string, body: { method?: string; url: string; body?: string; content_type?: string }): Promise<ConnectionSignature> {
      return request({ method: 'POST', path: `/v1/connections/${enc(id)}/oauth1/sign`, body });
    },
    webhooks: {
      /** Verify a provider webhook signature (needs `connections:webhook_verify`). */
      verify(id: string, body: VerifyConnectionWebhookBody): Promise<ConnectionWebhookVerification> {
        return request({ method: 'POST', path: `/v1/connections/${enc(id)}/webhooks/verify`, body });
      },
      createEndpoint(id: string, body: CreateConnectionWebhookEndpointBody): Promise<ConnectionWebhookEndpoint> {
        return request({ method: 'POST', path: `/v1/connections/${enc(id)}/webhook_endpoints`, body });
      },
      listEndpoints(id: string): Promise<ListPage<ConnectionWebhookEndpoint>> {
        return request({ method: 'GET', path: `/v1/connections/${enc(id)}/webhook_endpoints` });
      },
      updateEndpoint(id: string, endpointId: string, body: { forward_url?: string; enabled?: boolean; signing_secret?: string }): Promise<ConnectionWebhookEndpoint> {
        return request({ method: 'PATCH', path: `/v1/connections/${enc(id)}/webhook_endpoints/${enc(endpointId)}`, body });
      },
      deleteEndpoint(id: string, endpointId: string): Promise<void> {
        return request({ method: 'DELETE', path: `/v1/connections/${enc(id)}/webhook_endpoints/${enc(endpointId)}` });
      },
    },
    /** App-level ingress: one URL per provider app, verified with the app's client secret, routed to a connection by a body path. */
    appIngress: {
      create(body: CreateConnectionAppIngressBody): Promise<ConnectionAppIngress> {
        return request({ method: 'POST', path: '/v1/connection_app_ingress', body });
      },
      list(params: { provider?: string } = {}): Promise<ListPage<ConnectionAppIngress>> {
        return request({ method: 'GET', path: '/v1/connection_app_ingress', query: { ...params } });
      },
      get(id: string): Promise<ConnectionAppIngress> {
        return request({ method: 'GET', path: `/v1/connection_app_ingress/${enc(id)}` });
      },
      update(id: string, body: UpdateConnectionAppIngressBody): Promise<ConnectionAppIngress> {
        return request({ method: 'PATCH', path: `/v1/connection_app_ingress/${enc(id)}`, body });
      },
      delete(id: string): Promise<void> {
        return request({ method: 'DELETE', path: `/v1/connection_app_ingress/${enc(id)}` });
      },
    },
    oauthClients: {
      /** `POST /v1/connections/oauth/complete`: forward the code and state your own redirect page received, or (no state) finish an install started outside Atlas. */
      complete(body: CompleteConnectionOAuthBody | CompleteExternalInstallBody): Promise<ConnectionOAuthCompletion> {
        return request({ method: 'POST', path: '/v1/connections/oauth/complete', body });
      },
      set(body: SetConnectionOAuthClientBody): Promise<ConnectionOAuthClient> {
        return request({ method: 'PUT', path: '/v1/connections/oauth_clients', body });
      },
      list(params: { owner_type?: ConnectionOwnerType | 'instance'; owner_id?: string; provider?: string } = {}): Promise<ListPage<ConnectionOAuthClient>> {
        return request({ method: 'GET', path: '/v1/connections/oauth_clients', query: { ...params } });
      },
      get(id: string): Promise<ConnectionOAuthClient> {
        return request({ method: 'GET', path: `/v1/connections/oauth_clients/${enc(id)}` });
      },
      /** With `rehomeTo`, every connection moves to that client first (each proven with a refresh); the client is deleted only when all moved. */
      delete(id: string, options: { rehomeTo?: string } = {}): Promise<void> {
        return request({ method: 'DELETE', path: `/v1/connections/oauth_clients/${enc(id)}`, query: options.rehomeTo ? { rehome_to: options.rehomeTo } : undefined });
      },
    },
    /** `POST /v1/connections/rehome`: move connections from one owner OAuth client to another. */
    rehome(body: RehomeConnectionsBody): Promise<ConnectionRehomeResult> {
      return request({ method: 'POST', path: '/v1/connections/rehome', body });
    },
    /** `GET /v1/connection_templates`: kind, secrets, hosts and config per marketplace connection. */
    templates(): Promise<ListPage<ConnectionTemplate>> {
      return request({ method: 'GET', path: '/v1/connection_templates' });
    },
    /** `GET /v1/connection_providers/policies`: every provider policy the instance set (never secrets). */
    providerPolicies(): Promise<ListPage<ConnectionProviderPolicy>> {
      return request({ method: 'GET', path: '/v1/connection_providers/policies' });
    },
  };
}
