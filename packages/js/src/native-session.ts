/**
 * Native session — the first-party OAuth→session exchange, cookie-free.
 *
 * A FIRST-PARTY OAuth client (the app IS the tenant's own property, not a
 * third-party integration) already holds an Atlas OAuth access token. On the web
 * that token would ride in a cookie and the browser would carry the session for
 * free; a native app — React Native, Electron, an extension service worker — has
 * no cookie jar against the FAPI origin, so it trades that OAuth access token for
 * a real Atlas SESSION and then carries the session itself, by hand, as a bearer.
 *
 * This module is the framework-agnostic, SSR-safe half of that:
 *
 *   1. {@link exchangeForSession} — POST the RFC 8693 token-exchange form to
 *      `/oauth2/token` and get back a {@link NativeSession}.
 *   2. {@link refreshNativeSession} — rotate the session WITHOUT a cookie, via
 *      `POST /v1/client/sessions/:sid/tokens` with the stored refresh token.
 *   3. {@link NativeSessionManager} — holds the current session, hands out a live
 *      JWT (auth-refreshing near expiry), and fires `onChange` so a platform's
 *      secure store can persist each rotated refresh token.
 *
 * Nothing here touches a DOM, a cookie, or a global besides `fetch` (which is
 * injectable), so the same code runs in a browser, a service worker, Node SSR,
 * and a React Native runtime. Neither network helper ever throws — a failure is
 * a `null`, the caller's cue to re-run the OAuth flow rather than crash.
 */

import { REFRESH_LEAD_MS, readExpiry } from './token-cache';
import { deviceProof, type DeviceKey } from './native-device-key';

/** RFC 8693 token-exchange grant. */
const TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
/** The subject token the first-party app presents is an OAuth access token. */
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
/** What we ask for in return: an Atlas session, not another OAuth token. */
const SESSION_TOKEN_TYPE = 'urn:atlas:token-type:session';

/**
 * A live Atlas session held outside a cookie.
 *
 * `sessionToken` is the short-lived (~60s) session JWT sent as `Authorization:
 * Bearer …` on `/v1/client/me/*`. `refreshToken` mints the next one and ROTATES
 * on every refresh — store the new value, discard the old. `expiresInSeconds` is
 * the lifetime the server reported for `sessionToken`, a scheduling hint only.
 */
export interface NativeSession {
  /** The short-lived session JWT. Bearer it on `/v1/client/me/*`. */
  sessionToken: string;
  /** The rotating refresh token. Persist the latest; the previous one is dead. */
  refreshToken: string;
  /** The session id (`sess_…`), the path segment the refresh call needs. */
  sessionId: string;
  /** Reported lifetime of `sessionToken`, in seconds. A hint, not a guarantee. */
  expiresInSeconds: number;
  /** `'device_key'` when the refresh token is bound to this device's key: every refresh then needs a proof from it. */
  binding?: 'device_key';
  /** RFC 7638 thumbprint of the key the session is bound to (a reference, never key material). */
  deviceKeyId?: string;
}

/** The shape `/oauth2/token` answers a successful token-exchange with. */
interface TokenExchangeResponse {
  access_token?: unknown;
  issued_token_type?: unknown;
  token_type?: unknown;
  expires_in?: unknown;
  refresh_token?: unknown;
  session_id?: unknown;
}

/** The shape `/v1/client/sessions/:sid/tokens` answers a refresh with. */
interface SessionTokensResponse {
  object?: unknown;
  jwt?: unknown;
  session_id?: unknown;
  expires_in?: unknown;
  refresh_token?: unknown;
}

const asNumber = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? v : 0);

/**
 * Exchange a first-party OAuth access token for an Atlas session.
 *
 * POSTs the RFC 8693 token-exchange form to `{baseUrl}/oauth2/token` and parses
 * the result into a {@link NativeSession}. Returns `null` — never throws — on a
 * network failure, a non-2xx, or a body missing the session token or id, so a
 * caller treats a failed exchange as "re-run OAuth" rather than a crash.
 *
 * Uses `opts.fetchImpl` when supplied (tests, a bearer-wrapped fetch), else the
 * global `fetch`; makes no assumption about `window`, so it is SSR-safe.
 */
export async function exchangeForSession(opts: {
  /** The instance's FAPI origin, e.g. `https://fapi.acme.atlasauth.net`. */
  baseUrl: string;
  /** The first-party OAuth client id. */
  clientId: string;
  /** The OAuth access token the app already holds. */
  accessToken: string;
  fetchImpl?: typeof fetch;
}): Promise<NativeSession | null> {
  return postSessionExchange(opts, ACCESS_TOKEN_TYPE, opts.accessToken);
}

/** The subject token type of a Google access token traded for an Atlas session. */
const GOOGLE_ACCESS_TOKEN_TYPE = 'urn:atlas:token-type:google_access_token';

/**
 * Exchange a GOOGLE access token for an Atlas session (an RFC 8693 profile), for a first-party app such as a browser
 * extension that signed the user in with Google (`chrome.identity.getAuthToken`). Atlas checks the token with Google:
 * it must have been issued to a Google client id the instance named, and the client must be allowed to do this
 * (`oauthProvider.advanced.googleTokenExchange` on the instance). Same contract as {@link exchangeForSession}:
 * returns `null`, never throws, so a failure is the cue to show a sign-in rather than crash.
 */
export async function exchangeGoogleTokenForSession(opts: {
  baseUrl: string;
  /** The first-party Atlas OAuth client id the instance allowed for this exchange. */
  clientId: string;
  /** The Google access token. */
  googleAccessToken: string;
  /** A label for the device list. */
  deviceName?: string;
  fetchImpl?: typeof fetch;
}): Promise<NativeSession | null> {
  return postSessionExchange(opts, GOOGLE_ACCESS_TOKEN_TYPE, opts.googleAccessToken, opts.deviceName);
}

async function postSessionExchange(
  opts: { baseUrl: string; clientId: string; fetchImpl?: typeof fetch },
  subjectTokenType: string,
  subjectToken: string,
  deviceName?: string,
): Promise<NativeSession | null> {
  const doFetch = opts.fetchImpl ?? fetch;

  // Form-urlencoded, per the grant. `URLSearchParams` escapes the token values.
  const form = new URLSearchParams({
    grant_type: TOKEN_EXCHANGE_GRANT,
    client_id: opts.clientId,
    subject_token: subjectToken,
    subject_token_type: subjectTokenType,
    requested_token_type: SESSION_TOKEN_TYPE,
    ...(deviceName ? { device_name: deviceName } : {}),
  });

  let response: Response;
  try {
    response = await doFetch(`${opts.baseUrl}/oauth2/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
    });
  } catch {
    return null;
  }

  if (!response.ok) return null;

  let body: TokenExchangeResponse | null = null;
  try {
    body = (await response.json()) as TokenExchangeResponse;
  } catch {
    return null;
  }

  // A session is only a session if it carries both the JWT and the id the
  // refresh path needs; anything short of that is unusable, so report it as a
  // failed exchange rather than hand back a half-session.
  if (!body || typeof body.access_token !== 'string' || typeof body.session_id !== 'string') {
    return null;
  }

  return {
    sessionToken: body.access_token,
    refreshToken: typeof body.refresh_token === 'string' ? body.refresh_token : '',
    sessionId: body.session_id,
    expiresInSeconds: asNumber(body.expires_in),
  };
}

/**
 * Rotate a native session WITHOUT a cookie.
 *
 * POSTs the stored refresh token to `/v1/client/sessions/{sessionId}/tokens`
 * with the publishable-key header, and returns the rotated {@link NativeSession}.
 * Each refresh ROTATES the refresh token: the returned session carries the new
 * one, and the old one is dead the moment this resolves — so the caller MUST
 * persist what comes back. If the server omits a fresh `refresh_token` (it may,
 * when it reuses the presented one), the presented token is carried forward.
 *
 * Returns `null` — never throws — on a network failure, a non-2xx (an expired or
 * already-rotated refresh token answers 4xx), or a body with no `jwt`. A null is
 * the caller's cue that the session is gone and OAuth must run again.
 */
export async function refreshNativeSession(opts: RefreshNativeSessionOptions): Promise<NativeSession | null> {
  const result = await refreshNativeSessionResult(opts);
  return result.ok ? result.session : null;
}

/** What {@link refreshNativeSession} takes. */
export type RefreshNativeSessionOptions = {
  baseUrl: string;
  publishableKey: string;
  sessionId: string;
  refreshToken: string;
  fetchImpl?: typeof fetch;
  /** Set on a session whose `binding` is `'device_key'`: the refresh then carries a proof from this key. */
  deviceKey?: DeviceKey;
  /** The session's `binding`; a bound session cannot refresh without `deviceKey`. */
  binding?: 'device_key';
  /** The session's `deviceKeyId`, carried onto the rotated session. */
  deviceKeyId?: string;
  /** The latest server nonce (`DPoP-Nonce`), if one is known. */
  nonce?: string;
  /** Told the latest nonce the server issued, to keep for the next refresh. */
  onNonce?: (nonce: string) => void;
};

/**
 * The typed answer of a refresh. `ended: true` means the session is over and a new sign-in is the only way back (Atlas
 * answered 401 about the session itself: revoked, expired, idle-expired, or ended for unusual activity). `ended: false`
 * means keep the session and retry later: no network, a 5xx, a 403/429, or a 401 that is about the request (a missing or
 * invalid device-key proof). `status` is the HTTP status (0 when no response arrived) and `code` a stable lower-case
 * string: `session_revoked`, `session_expired`, `network_error`, `device_key_required`, `invalid_response`, or the
 * error code Atlas returned (lower-cased, e.g. `rate_limited`), else `http_<status>`.
 */
export type NativeRefreshResult =
  | { ok: true; session: NativeSession }
  | { ok: false; ended: boolean; status: number; code: string };

/** 401 reasons that describe the request (the device-key proof), not the session. */
const REQUEST_LEVEL_401_REASONS = new Set(['session_binding_required', 'dpop_proof_invalid', 'dpop_binding_required', 'use_dpop_nonce']);

async function failureFrom(response: Response): Promise<Extract<NativeRefreshResult, { ok: false }>> {
  type FailureBody = { signed_out_reason?: unknown; errors?: Array<{ code?: unknown; reason?: unknown }> };
  let body: FailureBody | null = null;
  try {
    body = (await response.json()) as FailureBody | null;
  } catch {
    body = null;
  }
  const first = body?.errors?.[0];
  const reason = typeof first?.reason === 'string' ? first.reason : undefined;
  const signedOut = body?.signed_out_reason;
  const ended = response.status === 401 && (signedOut === 'revoked' || signedOut === 'session_expired' || !(reason && REQUEST_LEVEL_401_REASONS.has(reason)));
  const code =
    signedOut === 'revoked'
      ? 'session_revoked'
      : signedOut === 'session_expired'
        ? 'session_expired'
        : reason && REQUEST_LEVEL_401_REASONS.has(reason)
          ? reason
          : typeof first?.code === 'string'
            ? first.code.toLowerCase()
            : `http_${response.status}`;
  return { ok: false, ended, status: response.status, code };
}

/**
 * {@link refreshNativeSession} with a typed outcome instead of `null`: tells "the session is over" (`ended: true`) from
 * "no signal / server trouble / refused this request" (`ended: false`). Never throws.
 */
export async function refreshNativeSessionResult(opts: RefreshNativeSessionOptions): Promise<NativeRefreshResult> {
  const doFetch = opts.fetchImpl ?? fetch;
  if (opts.binding === 'device_key' && !opts.deviceKey) return { ok: false, ended: false, status: 0, code: 'device_key_required' };
  const url = `${opts.baseUrl}/v1/client/sessions/${encodeURIComponent(opts.sessionId)}/tokens`;
  let nonce = opts.nonce;

  const send = async (): Promise<Response> => {
    const headers: Record<string, string> = { 'content-type': 'application/json', 'x-publishable-key': opts.publishableKey };
    if (opts.binding === 'device_key' && opts.deviceKey) headers.DPoP = await deviceProof(opts.deviceKey, 'POST', url, { refreshToken: opts.refreshToken, nonce });
    const res = await doFetch(url, { method: 'POST', headers, body: JSON.stringify({ refresh_token: opts.refreshToken }) });
    const next = res.headers.get('DPoP-Nonce');
    if (next) opts.onNonce?.(next);
    return res;
  };

  let response: Response;
  try {
    response = await send();
    // A server that wants a (newer) nonce answers 401 with `DPoP-Nonce`: retry once with it.
    const next = response.headers.get('DPoP-Nonce');
    if (response.status === 401 && next && next !== nonce) {
      nonce = next;
      response = await send();
    }
  } catch {
    return { ok: false, ended: false, status: 0, code: 'network_error' };
  }

  if (!response.ok) return failureFrom(response);

  let body: SessionTokensResponse | null = null;
  try {
    body = (await response.json()) as SessionTokensResponse;
  } catch {
    return { ok: false, ended: false, status: response.status, code: 'invalid_response' };
  }

  if (!body || typeof body.jwt !== 'string') return { ok: false, ended: false, status: response.status, code: 'invalid_response' };

  const session: NativeSession = {
    sessionToken: body.jwt,
    // Carry the rotated token; fall back to the presented one if the server
    // reused it rather than issuing a new value.
    refreshToken: typeof body.refresh_token === 'string' ? body.refresh_token : opts.refreshToken,
    sessionId: typeof body.session_id === 'string' ? body.session_id : opts.sessionId,
    expiresInSeconds: asNumber(body.expires_in),
    ...(opts.binding ? { binding: opts.binding } : {}),
    ...(opts.deviceKeyId ? { deviceKeyId: opts.deviceKeyId } : {}),
  };
  return { ok: true, session };
}

/**
 * Serialize a session for a secure store. The wrappers persist the WHOLE session
 * (not just the refresh token) because the refresh call needs the session id too,
 * and a rehydrated manager needs the current JWT to answer the first request
 * before any refresh. It is plain JSON — the store supplies the encryption.
 */
export function serializeNativeSession(session: NativeSession): string {
  return JSON.stringify(session);
}

/**
 * Parse a session a secure store held, validating the shape. Returns null for
 * anything that is not a complete session (absent, malformed JSON, missing a
 * field) so a wrapper boots signed-out rather than trusting a half-value.
 */
export function parseNativeSession(raw: string | null | undefined): NativeSession | null {
  if (typeof raw !== 'string' || raw === '') return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object') return null;
  const s = parsed as Record<string, unknown>;
  if (
    typeof s.sessionToken !== 'string' ||
    typeof s.refreshToken !== 'string' ||
    typeof s.sessionId !== 'string' ||
    typeof s.expiresInSeconds !== 'number'
  ) {
    return null;
  }
  return {
    sessionToken: s.sessionToken,
    refreshToken: s.refreshToken,
    sessionId: s.sessionId,
    expiresInSeconds: s.expiresInSeconds,
    ...(s.binding === 'device_key' ? { binding: 'device_key' as const } : {}),
    ...(typeof s.deviceKeyId === 'string' ? { deviceKeyId: s.deviceKeyId } : {}),
  };
}

/** A callback handed the session after every change, so a store can persist it. */
export type NativeSessionListener = (session: NativeSession) => void;

export interface NativeSessionManagerOptions {
  /** The instance's FAPI origin. */
  baseUrl: string;
  /** The publishable key, sent on the refresh call and in {@link NativeSessionManager.authHeaders}. */
  publishableKey: string;
  /** The first-party OAuth client id (kept for a future in-manager exchange; optional). */
  clientId?: string;
  /** Seed the manager with a session the app already holds (e.g. loaded from a secure store). */
  initial?: NativeSession;
  /** Injectable for tests; defaults to the platform `fetch`. */
  fetchImpl?: typeof fetch;
  /**
   * Called with the session after every change (set or rotate). The one hook a
   * secure-store wrapper needs to persist each rotated refresh token. Equivalent
   * to registering an {@link NativeSessionManager.onChange} listener at
   * construction — both fire.
   */
  persist?: (session: NativeSession) => void;
  /** Injectable clock, epoch ms. Defaults to `Date.now`. Keeps refresh timing testable. */
  now?: () => number;
  /**
   * Read the freshest persisted session from the store this session is shared through (an extension's
   * `chrome.storage`, a native secure store). With it, a refresh runs under a Web Lock (`navigator.locks`, present in
   * tabs, popups and service workers) and first reads the store: if another context already rotated, its session is
   * adopted and no second refresh is made, so the rotating refresh token never races. The refresh token itself is
   * never broadcast; contexts share it only through this store.
   */
  reload?: () => NativeSession | null | Promise<NativeSession | null>;
  /**
   * Called when a refresh did not rotate the session, with the typed outcome: `ended: true` is "the session is over,
   * sign in again", `ended: false` is "no signal or server trouble, keep the session and retry". Fires for every
   * failed refresh, including the ones `getToken()` absorbs.
   */
  onRefreshFailure?: (failure: Extract<NativeRefreshResult, { ok: false }>) => void;
  /** The key a `binding: 'device_key'` session refreshes with. Without it such a session cannot refresh (it needs a new sign-in). */
  deviceKey?: DeviceKey;
}

/**
 * Holds the current {@link NativeSession} and keeps its JWT live.
 *
 * The manager is deliberately pure: it owns no timer and reaches for no global
 * besides the injected `fetch` and clock, so it is as happy in a service worker
 * or an SSR render as in a React Native runtime, and a test drives its whole
 * lifecycle with a fake fetch and a fake clock.
 *
 * It refreshes LAZILY — on {@link getToken}/{@link authHeaders}, when the token
 * is within {@link REFRESH_LEAD_MS} of expiry — rather than on an interval,
 * because the native hosts this backs (an MV3 worker, a backgrounded app) cannot
 * keep a long-lived timer alive anyway. Each rotation fires `persist` and every
 * {@link onChange} listener so the platform's secure store captures the new
 * refresh token; the previous one is dead.
 */
export class NativeSessionManager {
  private session: NativeSession | null = null;
  /** Absolute expiry of the current `sessionToken`, epoch ms. */
  private expiresAt = 0;
  private readonly listeners = new Set<NativeSessionListener>();
  /** Single-flight guard: concurrent getToken() calls share one refresh. */
  private refreshing: Promise<NativeRefreshResult> | null = null;

  private readonly baseUrl: string;
  private readonly publishableKey: string;
  readonly clientId?: string;
  private readonly fetchImpl?: typeof fetch;
  private readonly now: () => number;
  private readonly reload?: NativeSessionManagerOptions['reload'];
  private readonly deviceKey?: DeviceKey;
  private readonly onRefreshFailure?: NativeSessionManagerOptions['onRefreshFailure'];
  /** The latest server nonce, in memory only (it lives 5 minutes). */
  private nonce?: string;

  constructor(options: NativeSessionManagerOptions) {
    this.reload = options.reload;
    this.deviceKey = options.deviceKey;
    this.onRefreshFailure = options.onRefreshFailure;
    this.baseUrl = options.baseUrl;
    this.publishableKey = options.publishableKey;
    this.clientId = options.clientId;
    this.fetchImpl = options.fetchImpl;
    this.now = options.now ?? (() => Date.now());
    if (options.persist) this.listeners.add(options.persist);
    // Seed without notifying — the caller already has this session (it loaded it
    // from the store), so persisting it back on construction would be a no-op
    // write and could clobber a newer value.
    if (options.initial) {
      this.session = options.initial;
      this.expiresAt = this.now() + options.initial.expiresInSeconds * 1000;
    }
  }

  /** The current session, or null when signed out. Does NOT refresh. */
  get current(): NativeSession | null {
    return this.session;
  }

  /**
   * Replace the current session (e.g. right after {@link exchangeForSession}) and
   * notify listeners so it is persisted. Recomputes the absolute expiry off the
   * injected clock.
   */
  setSession(session: NativeSession): void {
    this.session = session;
    this.expiresAt = this.now() + session.expiresInSeconds * 1000;
    this.notify(session);
  }

  /** Forget the session (sign-out). Does not notify — there is nothing to persist. */
  clear(): void {
    this.session = null;
    this.expiresAt = 0;
    this.refreshing = null;
  }

  /**
   * Register a listener fired with the session after every change, and get back
   * an unsubscribe. A secure-store wrapper uses this to persist each rotated
   * refresh token.
   */
  onChange(cb: NativeSessionListener): () => void {
    this.listeners.add(cb);
    return () => this.listeners.delete(cb);
  }

  private notify(session: NativeSession): void {
    for (const cb of this.listeners) {
      try {
        cb(session);
      } catch {
        // A listener that throws must not break a refresh or sibling listeners.
      }
    }
  }

  /** Whether the current token is within the refresh lead of expiry (or gone). */
  private needsRefresh(): boolean {
    if (!this.session) return false;
    return this.expiresAt - REFRESH_LEAD_MS <= this.now();
  }

  /**
   * The current session JWT, refreshed first if it is within ~10s of expiry.
   *
   * Returns null when signed out. When a refresh is owed it is attempted
   * (single-flight, so twenty concurrent callers make one call); if the refresh
   * fails the EXISTING token is handed back rather than null — the server will
   * reject a truly-dead token on use, which is a better failure than pre-emptive
   * sign-out on a flaky connection. A refresh that fails because the session is
   * genuinely gone leaves `current` in place; the caller detects the dead session
   * on the 401 and re-runs OAuth.
   */
  async getToken(): Promise<string | null> {
    if (!this.session) return null;
    if (this.needsRefresh()) {
      const rotated = await this.refresh();
      if (rotated) return rotated.sessionToken;
    }
    return this.session.sessionToken;
  }

  /**
   * The headers an authenticated `/v1/client/me/*` call needs: a fresh bearer
   * (auto-refreshed like {@link getToken}) plus the publishable key. When signed
   * out, only the publishable key is returned — there is no bearer to add.
   */
  async authHeaders(): Promise<Record<string, string>> {
    const token = await this.getToken();
    return token
      ? { Authorization: `Bearer ${token}`, 'x-publishable-key': this.publishableKey }
      : { 'x-publishable-key': this.publishableKey };
  }

  /**
   * Rotate the session now. Single-flight: a refresh already in progress is
   * shared rather than duplicated. On success the new session is stored and
   * listeners fire; on failure the current session is left untouched and null is
   * returned.
   */
  async refresh(): Promise<NativeSession | null> {
    const result = await this.refreshResult();
    return result.ok ? result.session : null;
  }

  /**
   * {@link refresh} with a typed outcome: `{ ok: true, session }`, or `{ ok: false, ended, status, code }` where
   * `ended` says the session is over (revoked, expired) and `false` says keep it and retry (offline, 5xx, a refused
   * request). Signed out answers `{ ok: false, ended: true, status: 0, code: 'signed_out' }`.
   */
  async refreshResult(): Promise<NativeRefreshResult> {
    if (this.refreshing) return this.refreshing;
    const session = this.session;
    if (!session) return { ok: false, ended: true, status: 0, code: 'signed_out' };

    const locks = typeof navigator === 'undefined' ? undefined : (navigator as { locks?: LockManager }).locks;
    const run = () => this.refreshOnce();
    this.refreshing = (this.reload && locks?.request
      ? (locks.request(`atlas-native-refresh:${this.publishableKey}:${session.sessionId}`, run) as unknown as Promise<NativeRefreshResult>)
      : run()
    ).finally(() => {
      this.refreshing = null;
    });
    return this.refreshing;
  }

  /**
   * Take a session another context persisted (it rotated the refresh token). Does not notify listeners: the other
   * context already wrote it to the shared store, and writing it back could overwrite a newer rotation. Ignored when it
   * is the same refresh token or belongs to another session.
   */
  adopt(stored: NativeSession | null): boolean {
    if (!stored || !this.session || stored.sessionId !== this.session.sessionId || stored.refreshToken === this.session.refreshToken) return false;
    this.session = stored;
    this.expiresAt = readExpiry(stored.sessionToken) ?? this.now() + stored.expiresInSeconds * 1000;
    return true;
  }

  private async refreshOnce(): Promise<NativeRefreshResult> {
    if (this.reload) {
      // A peer context may have rotated while this one waited for the lock: its refresh token is the live one.
      try {
        if (this.adopt(await this.reload()) && !this.needsRefresh() && this.session) return { ok: true, session: this.session };
      } catch {
        // An unreadable store changes nothing: refresh with what is held.
      }
    }
    const session = this.session;
    if (!session) return { ok: false, ended: true, status: 0, code: 'signed_out' };
    const rotated = await refreshNativeSessionResult({
      baseUrl: this.baseUrl,
      publishableKey: this.publishableKey,
      sessionId: session.sessionId,
      refreshToken: session.refreshToken,
      fetchImpl: this.fetchImpl,
      deviceKey: this.deviceKey,
      binding: session.binding,
      deviceKeyId: session.deviceKeyId,
      nonce: this.nonce,
      onNonce: (n) => {
        this.nonce = n;
      },
    });
    if (rotated.ok) this.setSession(rotated.session);
    else {
      try {
        this.onRefreshFailure?.(rotated);
      } catch {
        // A throwing callback must not break the refresh.
      }
    }
    return rotated;
  }
}
