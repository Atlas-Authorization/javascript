import { readSessionCookie } from '@atlasauth/backend';
import { ATLAS_PRINCIPAL_KEY, apiKeyBearer, createApiKeyResolver, sessionPrincipal, type AtlasApiKeysOptions, type AtlasPrincipal } from './principal';
import {
  AtlasBackend,
  createBetterAuthBridge,
  createMigrationBridge,
  serializeBridgeCookie,
  type MigrationBridgeDecision,
  type MigrationBridgeRequest,
  type MigrationTokenExtractor,
  type TokenFormat,
  type LegacyIssuer,
  ForbiddenError,
  evaluate,
  hasFromClaims,
  type ProtectCondition,
  type SessionClaims,
  deriveAuthStatus,
  type AuthStatus,
} from '@atlasauth/backend';

/**
 * `@atlasauth/hono` — the Hono adapter, the edge/Workers twin of
 * `@atlasauth/nextjs`. Hono runs on Cloudflare Workers, Deno, Bun and Node, so
 * the whole point is the SAME §7.3 verification `@atlasauth/nextjs` does at the
 * Next.js edge: read the token a request carries, verify it LOCALLY against
 * cached JWKS (no call to Atlas on the hot path), and hand the route a resolved
 * auth object. A Worker handling a burst of requests cannot make one outbound
 * verification call per request, and one that did would make Atlas's latency and
 * availability its own — which is exactly what local verification exists to
 * avoid.
 *
 * Mirrors Clerk's `@clerk/hono` idiom: `atlasMiddleware()` sets the auth on the
 * Hono context, `getAuth(c)` reads it back.
 *
 * @example
 * ```ts
 * import { Hono } from 'hono';
 * import { atlasMiddleware, getAuth } from '@atlasauth/hono';
 *
 * const app = new Hono();
 * app.use('*', atlasMiddleware({ jwksUrl, issuer }));
 *
 * app.get('/me', (c) => {
 *   const { userId } = getAuth(c);
 *   if (!userId) return c.json({ error: 'signed out' }, 401);
 *   return c.json({ userId });
 * });
 * ```
 */

// Re-export the backend surface so an integrator imports `AtlasBackend` and the
// shared authorization primitives from `@atlasauth/hono` directly, the same way
// `@atlasauth/nextjs` lets them.
export { AtlasBackend, ForbiddenError, evaluate, hasFromClaims } from '@atlasauth/backend';
export type {
  SessionClaims,
  ProtectCondition,
  ProtectOutcome,
  ProtectReason,
  AuthzClaims,
  VerifyResult,
  AuthorizedSession,
  AtlasBackendOptions,
} from '@atlasauth/backend';

/**
 * The Hono context variable key the auth object is stored under. `getAuth(c)`
 * reads it back; parallel to Clerk's `'clerkAuth'`.
 */
export const ATLAS_CONTEXT_KEY = 'atlas' as const;

/**
 * §7.5 the session cookie name. Same across every Atlas SDK — `__session` is the
 * script-readable cookie the frontend refreshes; the backend reads whichever of
 * the header or this cookie a request carries.
 */
export const SESSION_COOKIE = '__session' as const;

import {
  createServerCsrfGate,
  fetchPublicInitialState,
  type ServerCsrfOptions,
  type ServerInitialStateOptions,
  type SidListRevocation,
} from '@atlasauth/backend';

export interface AtlasMiddlewareOptions {
  /** The instance's JWKS URL — where the signing keys are fetched and cached. */
  jwksUrl: string;
  /** Expected `iss`. Required: an unchecked issuer accepts any Atlas instance. */
  issuer: string;
  /**
   * Former issuers still accepted during a sign-in host change. A list, or `'discovery'` to read them (each with its own
   * end date) from the instance's discovery document, so nothing is maintained by hand. Absent: the comma-separated
   * `ATLAS_PREVIOUS_ISSUERS` (which may itself be `discovery`), else only `issuer`.
   */
  previousIssuers?: readonly string[] | 'discovery';
  /**
   * §7.3 optional `azp` allowlist. When set, a token minted for a different
   * origin is refused, so a token issued to one of the customer's apps cannot be
   * replayed against another.
   */
  authorizedParties?: readonly string[];
  /**
   * The instance publishable key. Accepted for Clerk parity and so a future
   * client-facing feature can derive the FAPI origin from it; verification is
   * purely local and never uses it, so it is optional.
   */
  publishableKey?: string;
  /** Override `fetch` (JWKS retrieval). For tests and non-standard runtimes. */
  fetchImpl?: typeof fetch;
  /**
   * Moving from Better Auth: on a GET/HEAD request carrying a Better Auth
   * session cookie and no Atlas session, exchange it ONCE for an Atlas session
   * (server-side), set the Atlas cookies, clear the Better Auth ones and
   * redirect to the same URL. Needs `publishableKey`.
   */
  betterAuthBridge?: boolean | BetterAuthBridgeConfig;
  /**
   * Moving from any other vendor (Auth0, Clerk, Cognito, Firebase, Supabase …):
   * the same zero-logout exchange for that vendor's session cookie or token.
   * Needs `publishableKey`. See {@link MigrationBridgeConfig}.
   */
  migrationBridge?: MigrationBridgeConfig;
  /** The Atlas Frontend API origin. Defaults to the origin of `jwksUrl`. */
  fapiOrigin?: string;
  /** Also accept your old provider's JWTs for a bounded window (see `AtlasBackendOptions.legacyIssuers`). */
  legacyIssuers?: readonly LegacyIssuer[];
  /**
   * The instance secret key. Used by `legacyIssuers` to map an old `sub` to the Atlas user, and by
   * `betterAuthBridge` to exchange through the Backend API (limited per instance for a bulk cutover,
   * the user's IP and user agent forwarded) instead of the per-IP Frontend API.
   */
  secretKey?: string;
  bapiBaseUrl?: string;
  /**
   * Also reject a token whose session Atlas has revoked (sign-out everywhere, admin revoke),
   * within `intervalMs` instead of the token lifetime. Needs `secretKey` with `sessions:read`.
   * `true` uses the defaults (poll every 15 s).
   */
  revocation?: boolean | Omit<SidListRevocation, 'mode'>;
  /**
   * CSRF protection for cookie-authenticated browsers (same rules as the Next.js proxy):
   * a session-bound token lives in the `__atlas_csrf` cookie and unsafe methods must echo it
   * in `x-atlas-csrf`, else 403 `CSRF_TOKEN_INVALID`. Bearer, signed-out and mount-path
   * requests are skipped. Read the token with {@link getCsrfToken}. Needs `secretKey` or `ATLAS_CSRF_SECRET`.
   */
  csrf?: boolean | ServerCsrfOptions;
  /**
   * Also accept an end-user API key (`Authorization: Bearer ak_...`, any non-JWT bearer) and resolve both
   * credentials into one `getPrincipal(c)`. Needs `secretKey` (online verify, cached) or a `mirror`.
   */
  apiKeys?: AtlasApiKeysOptions;
}

/** Options for {@link AtlasMiddlewareOptions.betterAuthBridge}. */
export interface BetterAuthBridgeConfig {
  /** Better Auth's `advanced.cookiePrefix` (default `better-auth`). */
  cookiePrefix?: string;
  /** The session cookie's full name, when the old app overrode it. */
  cookieName?: string;
  /** The domain the Better Auth cookies were set on, so they clear. */
  cookieDomain?: string;
  /** Where a user who still owes a second factor finishes signing in. Default: the requested URL. */
  signInUrl?: string;
  /** Mark the Atlas cookies Secure. Default true. */
  secure?: boolean;
}

/** Options for {@link AtlasMiddlewareOptions.migrationBridge}. */
export interface MigrationBridgeConfig {
  /** The vendor you are moving from (`auth0`, `clerk`, `cognito`, `supabase`, …). */
  source: string;
  /** The bridge preset (default: the one named like `source`). */
  preset?: string;
  /** Variables the preset's cookie names need (`client_id`, `project_ref`, …). */
  presetVars?: Record<string, string>;
  /** Cookie names to read instead of the preset's (`*` wildcards allowed). */
  cookieNames?: string[];
  /** Cookie names to clear after an exchange instead of the preset's. */
  clearCookieNames?: string[];
  tokenFormat?: TokenFormat;
  /** Open an encrypted vendor cookie locally and return the token inside. */
  extractToken?: MigrationTokenExtractor;
  /** Also read `Authorization: Bearer` tokens from the vendor. */
  bearer?: boolean;
  /** The domain the old cookies were set on, so they clear. */
  cookieDomain?: string;
  /** Where a user who still owes a second factor finishes signing in. Default: the requested URL. */
  signInUrl?: string;
  /** Mark the Atlas cookies Secure. Default true. */
  secure?: boolean;
}

export {
  createBetterAuthBridge,
  createMigrationBridge,
  exchangeMigrationSession,
  type MigrationBridgeDecision,
  type MigrationExchangeResult,
  type MigrationTokenExtractor,
  exchangeBetterAuthSession,
  readBetterAuthSessionCookie,
  type BetterAuthBridgeDecision,
  type BetterAuthExchangeResult,
  type LegacyIssuer,
} from '@atlasauth/backend';

/** The plain, serializable auth state resolved from a request. */
export interface AtlasAuthState {
  userId: string | null;
  sessionId: string | null;
  orgId: string | null;
  orgRole: string | null;
  claims: SessionClaims | null;
  /** Why the request is or is not signed in. `session_expired` means renew, do not sign out. */
  status: AuthStatus;
  /** The underlying verify reason (`no_token`, `expired`, `malformed`, `invalid`, `revoked`, ...); absent when signed in. */
  reason?: string;
}

/**
 * The auth object stored on the Hono context and returned by `getAuth`. Carries
 * the same ergonomic `has`/`protect` helpers as the Next.js `auth()` and the
 * React `<Protect>`, bound to this request's claims and delegating to the shared
 * `@atlasauth/authz` primitive — so a check reads identically everywhere.
 */
export interface AtlasAuth extends AtlasAuthState {
  /**
   * Convenience flag: `true` exactly when `userId` is non-null. Present so the
   * Hono `getAuth()` matches `@atlasauth/express` and `@atlasauth/fastify` — a
   * route reads `getAuth(c).isSignedIn` instead of re-deriving `userId !== null`.
   */
  isSignedIn: boolean;
  /**
   * True when the claims satisfy the condition (an empty condition means
   * "signed in"). Full condition set: permission / role / anyPermission /
   * allPermissions / plan / feature.
   */
  has(condition?: ProtectCondition): boolean;
  /**
   * Assert access, throwing `ForbiddenError` when unmet. With no argument it
   * asserts signed-in (anonymous access is a bug); with a condition it also
   * asserts the permission/role, like Clerk's `auth().protect({ permission })`.
   */
  protect(condition?: ProtectCondition): asserts this is AtlasAuth & { userId: string };
}

/**
 * Minimal, STRUCTURAL Hono typings. The package declares `hono` as a
 * peerDependency but does not import it, so it builds even when Hono is not yet
 * installed and never pins the consumer to a specific Hono version. Any real
 * Hono `Context` / `MiddlewareHandler` satisfies these shapes, so the middleware
 * drops straight into `app.use()`.
 */
export interface HonoRequestLike {
  /** Read a request header (case-insensitive), Hono's `c.req.header(name)`. */
  header(name: string): string | undefined;
  /** The method and full URL (always present on a real Hono request); the Better Auth bridge reads them. */
  method?: string;
  url?: string;
}
export interface HonoContextLike {
  req: HonoRequestLike;
  /** Hono's `c.header(name, value, { append })`; needed only for `csrf` to set its cookie. */
  header?(name: string, value: string, options?: { append?: boolean }): void;
  get(key: string): unknown;
  set(key: string, value: unknown): void;
}
export type NextLike = () => Promise<void>;
export type MiddlewareHandler = (c: HonoContextLike, next: NextLike) => Promise<void | Response>;


/** Bind `has`/`protect` to a resolved state — the single construction point. */
function buildAuth(state: AtlasAuthState): AtlasAuth {
  return {
    ...state,
    // Derived from the resolved state so it can never drift from `userId`.
    isSignedIn: state.userId !== null,
    has(condition: ProtectCondition = {}) {
      return hasFromClaims(state.claims, condition);
    },
    protect(condition: ProtectCondition = {}) {
      const outcome = evaluate(state.claims, condition);
      if (!outcome.allowed) throw new ForbiddenError(outcome.reason, condition);
    },
  };
}

/** The signed-out auth object — every field null, `has()` false, `protect()` throws. */
export const SIGNED_OUT: AtlasAuth = buildAuth({
  userId: null,
  sessionId: null,
  orgId: null,
  orgRole: null,
  claims: null,
  status: 'signed_out',
});

function signedOutAuth(status: Exclude<AuthStatus, 'signed_in'>, reason?: string): AtlasAuth {
  return buildAuth({ ...SIGNED_OUT, status, ...(reason ? { reason } : {}) });
}

/**
 * Resolve auth from whatever a request carries. The `Authorization: Bearer`
 * header wins over the `__session` cookie — a caller that set the header
 * deliberately should not be overridden by a stale cookie (§7.5).
 *
 * A token that fails verification resolves to SIGNED_OUT, NEVER a thrown error:
 * a middleware that throws takes the whole route down, whereas treating an
 * unverifiable token as "not signed in" degrades to the app's signed-out path,
 * which is what the caller needs anyway.
 */
export async function resolveAuth(
  backend: AtlasBackend,
  c: HonoContextLike,
  revocation?: Omit<SidListRevocation, 'mode'>,
): Promise<AtlasAuth> {
  const header = c.req.header('authorization') ?? c.req.header('Authorization');
  const bearer = header?.startsWith('Bearer ') ? header.slice(7) : undefined;
  const cookieHeader = c.req.header('cookie') ?? c.req.header('Cookie');
  const cookie = readSessionCookie(cookieHeader, backend.cookieSuffix);

  const token = bearer ?? cookie;
  if (!token) {
    const { status, reason } = deriveAuthStatus(null, cookieHeader, backend.cookieSuffix);
    return signedOutAuth(status as Exclude<AuthStatus, 'signed_in'>, reason);
  }

  // With `revocation`, the session-revocation list is consulted too (fails closed without a secret key).
  // The full Cookie header goes through so the refresh cookie / signed-in hint can make the status `session_expired`.
  const result = await backend.authenticateRequest(
    { headers: { authorization: header, cookie: cookieHeader } },
    revocation ? { revocation: { mode: 'sid_list', ...revocation } } : {},
  );
  if (!result.ok) {
    return signedOutAuth(result.status as Exclude<AuthStatus, 'signed_in'>, result.status === 'token_invalid' ? result.reason : 'expired');
  }

  return buildAuth({
    userId: result.claims.sub,
    sessionId: result.claims.sid,
    orgId: result.claims.org_id ?? null,
    orgRole: result.claims.org_role ?? null,
    claims: result.claims,
    status: 'signed_in',
  });
}

/**
 * Atlas middleware for Hono. Reads the token a request carries, verifies it
 * locally against cached JWKS, and stores the resolved auth object on the
 * context under `'atlas'`. Read it back with `getAuth(c)`.
 *
 * Networkless on the hot path — the only outbound call is a cold JWKS fetch on
 * an unknown `kid`, at most one a minute, cached in-process by
 * `@atlasauth/backend`.
 */
export function atlasMiddleware(options: AtlasMiddlewareOptions): MiddlewareHandler {
  const backend = new AtlasBackend({
    jwksUrl: options.jwksUrl,
    issuer: options.issuer,
    previousIssuers: options.previousIssuers,
    authorizedParties: options.authorizedParties,
    fetchImpl: options.fetchImpl,
    legacyIssuers: options.legacyIssuers,
    secretKey: options.secretKey,
    bapiBaseUrl: options.bapiBaseUrl,
  });
  const revocation = options.revocation ? (options.revocation === true ? {} : options.revocation) : undefined;
  const csrfGate = options.csrf ? createServerCsrfGate(options.csrf, options.secretKey, backend) : null;
  const resolveKey = options.apiKeys ? createApiKeyResolver(options.apiKeys, options.secretKey, options.bapiBaseUrl) : null;
  const bridges: Array<(c: HonoContextLike) => Promise<Response | undefined>> = [];
  if (options.betterAuthBridge) bridges.push(betterAuthBridge({ ...options, config: options.betterAuthBridge === true ? {} : options.betterAuthBridge }));
  if (options.migrationBridge) bridges.push(migrationBridge({ ...options, config: options.migrationBridge }));

  return async function middleware(c, next) {
    for (const bridge of bridges) {
      const redirect = await bridge(c);
      if (redirect) return redirect;
    }
    let auth: AtlasAuth;
    const keySecret = resolveKey ? apiKeyBearer(c.req.header('authorization') ?? c.req.header('Authorization')) : undefined;
    if (resolveKey && keySecret) {
      // An API key is not a session: the auth object stays signed out, the principal carries the key.
      auth = signedOutAuth('token_invalid', 'api_key');
      let principal: AtlasPrincipal | null = null;
      try {
        principal = await resolveKey(keySecret, options.apiKeys?.clientIp?.(c));
      } catch {
        // Atlas unreachable: fail closed, the request is anonymous.
      }
      if (principal) auth = signedOutAuth('signed_out');
      c.set(ATLAS_PRINCIPAL_KEY, principal);
    } else {
      try {
        auth = await resolveAuth(backend, c, revocation);
      } catch {
        auth = signedOutAuth('token_invalid', 'error');
      }
      c.set(ATLAS_PRINCIPAL_KEY, sessionPrincipal(auth));
    }
    c.set(ATLAS_CONTEXT_KEY, auth);
    if (csrfGate) {
      const decision = await csrfGate({
        method: c.req.method ?? 'GET',
        path: new URL(c.req.url ?? '/', 'http://x').pathname,
        headers: { get: (name) => c.req.header(name) ?? null },
        sessionId: auth.sessionId,
        https: (c.req.url ?? '').startsWith('https:'),
      });
      if (decision.action !== 'skip') {
        c.set('atlasCsrfToken', decision.token);
        if (decision.setCookie) c.header?.('set-cookie', decision.setCookie, { append: true });
        if (decision.action === 'refuse') {
          const headers = new Headers({ 'content-type': 'application/json' });
          if (decision.setCookie) headers.append('set-cookie', decision.setCookie);
          return new Response(JSON.stringify({ errors: [{ code: 'CSRF_TOKEN_INVALID' }] }), { status: 403, headers });
        }
      }
    }
    await next();
  };
}

/**
 * The Better Auth session bridge for Hono: resolves to a redirect `Response`
 * (carrying the new Atlas cookies and clearing the Better Auth ones) when it
 * acted, or undefined to carry on. {@link atlasMiddleware} runs it when
 * `betterAuthBridge` is set.
 */
export function betterAuthBridge(
  options: Pick<AtlasMiddlewareOptions, 'jwksUrl' | 'publishableKey' | 'fapiOrigin' | 'fetchImpl' | 'secretKey' | 'bapiBaseUrl'> & {
    config?: BetterAuthBridgeConfig;
  },
): (c: HonoContextLike) => Promise<Response | undefined> {
  if (!options.publishableKey) throw new Error('betterAuthBridge needs `publishableKey`.');
  const config = options.config ?? {};
  const bridge = createBetterAuthBridge({
    fapiOrigin: options.fapiOrigin ?? new URL(options.jwksUrl).origin,
    publishableKey: options.publishableKey,
    cookiePrefix: config.cookiePrefix,
    cookieName: config.cookieName,
    betterAuthCookieDomain: config.cookieDomain,
    secure: config.secure,
    // With the secret key the exchange uses the Backend API (per-instance limit, user IP forwarded).
    secretKey: options.secretKey,
    bapiBaseUrl: options.bapiBaseUrl,
    fetchImpl: options.fetchImpl,
  });
  return bridgeResponder(bridge, config.signInUrl);
}

/**
 * The zero-logout bridge for any vendor, for Hono: resolves to a redirect
 * `Response` when it acted, or undefined to carry on. {@link atlasMiddleware}
 * runs it when `migrationBridge` is set.
 */
export function migrationBridge(
  options: Pick<AtlasMiddlewareOptions, 'jwksUrl' | 'publishableKey' | 'fapiOrigin' | 'fetchImpl' | 'secretKey' | 'bapiBaseUrl'> & {
    config: MigrationBridgeConfig;
  },
): (c: HonoContextLike) => Promise<Response | undefined> {
  if (!options.publishableKey) throw new Error('migrationBridge needs `publishableKey`.');
  const config = options.config;
  const bridge = createMigrationBridge({
    source: config.source,
    preset: config.preset,
    presetVars: config.presetVars,
    cookieNames: config.cookieNames,
    clearCookieNames: config.clearCookieNames,
    tokenFormat: config.tokenFormat,
    extractToken: config.extractToken,
    bearer: config.bearer,
    oldCookieDomain: config.cookieDomain,
    secure: config.secure,
    fapiOrigin: options.fapiOrigin ?? new URL(options.jwksUrl).origin,
    publishableKey: options.publishableKey,
    secretKey: options.secretKey,
    bapiBaseUrl: options.bapiBaseUrl,
    fetchImpl: options.fetchImpl,
  });
  return bridgeResponder(bridge, config.signInUrl);
}

function bridgeResponder(
  bridge: (request: MigrationBridgeRequest) => Promise<MigrationBridgeDecision>,
  signInUrl: string | undefined,
): (c: HonoContextLike) => Promise<Response | undefined> {
  return async (c) => {
    const method = (c.req.method ?? 'GET').toUpperCase();
    if ((method !== 'GET' && method !== 'HEAD') || !c.req.url) return undefined;
    let outcome: MigrationBridgeDecision;
    try {
      outcome = await bridge({ headers: { get: (name: string) => c.req.header(name) ?? null } });
    } catch {
      return undefined;
    }
    if (outcome.action === 'none' || (outcome.action === 'refused' && outcome.cookies.length === 0)) return undefined;
    const here = c.req.url;
    const location =
      outcome.action === 'needs_mfa'
        ? outcome.continuationUrl(signInUrl ? new URL(signInUrl, here).toString() : here)
        : here;
    const headers = new Headers({ location });
    for (const cookie of outcome.cookies) headers.append('set-cookie', serializeBridgeCookie(cookie));
    return new Response(null, { status: 307, headers });
  };
}

/**
 * Read the auth object `atlasMiddleware` stored on the context. Returns
 * SIGNED_OUT when the middleware has not run (rather than throwing), so a route
 * that renders differently for anonymous callers — the normal case — just works.
 */
export function getAuth(c: HonoContextLike): AtlasAuth {
  const auth = c.get(ATLAS_CONTEXT_KEY);
  return (auth as AtlasAuth | undefined) ?? SIGNED_OUT;
}

/** The CSRF token for this session (with `csrf`), to render into a page or send to your JS; else `null`. */
export function getCsrfToken(c: HonoContextLike): string | null {
  return (c.get('atlasCsrfToken') as string | undefined) ?? null;
}

/**
 * Everything the React / JS client needs to hydrate without a flash, for server-rendered
 * pages: the instance's appearance and sign-in environment (cached in process), the signed-in
 * state of this request, and the CSRF token. Serialize it into the page and pass it as
 * `initialState` to `<AtlasProvider>`. Never throws. `publishableKey` / `frontendApi` default to
 * `ATLAS_PUBLISHABLE_KEY` / `ATLAS_FRONTEND_API`.
 */
export async function getInitialState(c: HonoContextLike, options: ServerInitialStateOptions = {}) {
  const auth = getAuth(c);
  return {
    ...(await fetchPublicInitialState(options)),
    auth: { userId: auth.userId, sessionId: auth.sessionId, orgId: auth.orgId, orgRole: auth.orgRole },
    csrfToken: getCsrfToken(c),
  };
}

// ── Protecting an API / MCP server with Atlas-issued OAuth access tokens ────

import { createAccessTokenVerifier, type AccessTokenClaims, type AccessTokenVerifierOptions } from '@atlasauth/backend';
export {
  createAccessTokenVerifier,
  protectedResourceMetadata,
  protectedResourceMetadataPath,
  type AccessTokenClaims,
  type AccessTokenResult,
  type AccessTokenVerifierOptions,
} from '@atlasauth/backend';

/** The structural slice of a Hono `Context` the access-token gate needs. */
export interface HonoTokenContextLike {
  req: { method: string; url: string; header(name: string): string | undefined };
  set(key: string, value: unknown): void;
  json(body: unknown, status?: number, headers?: Record<string, string>): Response;
  /** Set a response header (Hono's `c.header`); used for `DPoP-Nonce`. */
  header?(name: string, value: string): void;
}

/**
 * Hono middleware gating a route on an Atlas-issued OAuth access token for YOUR
 * API (audience, scopes, DPoP when bound). Failures return 401/403 with the
 * RFC 6750 / RFC 9728 challenge; on success `c.get('atlasToken')` holds it.
 */
export function requireAccessToken(options: AccessTokenVerifierOptions & { /** Refuse (403 `org_required`) a token that names no organization (`org_id`). For a product whose MCP / API is organization-scoped. */ requireOrganization?: boolean }) {
  const verify = createAccessTokenVerifier(options);
  return async (c: HonoTokenContextLike, next: NextLike): Promise<Response | void> => {
    const result = await verify({
      method: c.req.method,
      url: c.req.url,
      headers: { get: (name: string) => c.req.header(name) ?? null },
    });
    if (!result.ok) {
      return c.json(
        result.error ? { error: result.error, error_description: result.description } : { error: 'unauthorized' },
        result.status,
        {
          'WWW-Authenticate': result.wwwAuthenticate,
          ...(result.dpopNonce ? { 'DPoP-Nonce': result.dpopNonce } : {}),
        },
      );
    }
    // RFC 9449 §8 — the server nonce goes on successful responses too.
    if (result.dpopNonce) c.header?.('DPoP-Nonce', result.dpopNonce);
    const orgId = typeof result.claims.org_id === 'string' ? result.claims.org_id : null;
    if (options.requireOrganization && !orgId) {
      return c.json({ error: 'org_required', error_description: 'The access token names no organization.' }, 403);
    }
    c.set('atlasToken', { claims: result.claims, subject: result.subject, clientId: result.clientId, scopes: result.scopes, orgId });
    await next();
  };
}

/** What `requireAccessToken` stored: the verified OAuth access token for your own API / MCP server. */
export interface AtlasAccessToken {
  claims: AccessTokenClaims;
  /** The user (`sub`), or the machine id for a machine token. */
  subject: string;
  clientId?: string;
  scopes: string[];
  /** The organization the token was issued for (`org_id`), or null. */
  orgId: string | null;
}

/** Read the access token `requireAccessToken` verified, or null when the gate has not run. */
export function getAccessToken(c: { get(key: string): unknown }): AtlasAccessToken | null {
  return (c.get('atlasToken') as AtlasAccessToken | undefined) ?? null;
}

// One principal for a session or an API key (see ./principal).
export { getPrincipal, requireScope, requireKind, type AtlasPrincipal, type AtlasApiKeysOptions, type ApiKeysClientLike } from './principal';

// Rate limiting and grant usage (see ./limits).
export { atlasRateLimit, atlasGrantUsage, atlasStepUp, type StepUpCheck, type StepUpOptions, type AtlasLimitOptions, type GrantUsageCheck, type GrantUsageOptions, type RateLimitCheck, type RateLimiter, type LimitClaims, type LimitVerdict, atlasRequireFeature, type FeatureCheck, type FeatureOptions } from './limits';
