import { SidRevocationList, type SidListRevocation } from './sid-revocation';
import { deriveAuthStatus, type AuthStatus } from './auth-status';
import { createLocalJWKSet, jwtVerify } from 'jose';
import {
  ForbiddenError,
  evaluate,
  hasFromClaims,
  type AppPermissionKey,
  type AppRoleKey,
  type OrgRoleKey,
  type PermissionKey,
  type ProtectCondition,
  type RegisteredSessionClaims,
} from '@atlasauth/authz';
import { PreviousIssuersFeed } from './previous-issuers';
import { AtlasConfigError } from './mount';
import { DEFAULT_API_URL } from './client/request';
import { verifyCsrfJws } from './csrf-jws';
import { cookieNameFor, readSessionCookie, resolveCookieSuffix } from './cookie-names';
import type { CsrfRequest } from './csrf';
import { JwksCache, checkJwksCacheTuning, readKid, type Jwks, type JwksCacheTuning } from './jwks-cache';
import { JwksDiscovery, instanceIdFromPublishableKey } from './discovery';
import {
  checkLogoutToken,
  type LogoutTokenCheckOptions,
  type LogoutTokenResult,
} from './logout-token';
import {
  oidcCallback,
  oidcClearCookie,
  oidcLogoutUrl,
  oidcStart,
  oidcVerifyIdToken,
  type OidcCallbackOptions,
  type OidcLogoutUrlOptions,
  type OidcStartOptions,
  type VerifyIdTokenOptions,
} from './oidc';

/** An `oidc` option set with `issuer` (and `fetchImpl`/`now`) defaulted from the {@link AtlasBackend}. */
type BoundOidc<T extends { issuer: string }> = Omit<T, 'issuer'> & { issuer?: string };

/** `atlas.oidc`: the relying-party helpers with this backend's issuer, fetch and clock filled in. */
export interface AtlasBackendOidc {
  start(options: BoundOidc<OidcStartOptions>): ReturnType<typeof oidcStart>;
  callback(options: BoundOidc<OidcCallbackOptions>): ReturnType<typeof oidcCallback>;
  logoutUrl(options: BoundOidc<OidcLogoutUrlOptions>): ReturnType<typeof oidcLogoutUrl>;
  verifyIdToken(idToken: string, options: BoundOidc<VerifyIdTokenOptions>): ReturnType<typeof oidcVerifyIdToken>;
  clearCookie: typeof oidcClearCookie;
}

// Re-export the shared authorization primitive so a backend customer imports
// `has`, `protect`, `ProtectCondition`, etc. from `@atlasauth/backend` directly —
// the same contract `@atlasauth/react` and `@atlasauth/nextjs` evaluate.
export {
  type AuthzClaims,
  type ProtectCondition,
  type ProtectOutcome,
  type ProtectReason,
  evaluate,
  hasFromClaims,
  protectFromClaims,
  ForbiddenError,
  isRoleKey,
  isPermissionKey,
} from '@atlasauth/authz';
import { ATLAS_SIGNING_ALGS } from './algs';
import { LegacyIssuerVerifier, peekIssuer, type LegacyIssuer } from './legacy-issuers';

/**
 * §7.3 verification by customer backends.
 *
 * "verifies signature, exp/nbf with 5 s clock-skew tolerance, iss, and
 * optionally azp against an allowlist."
 *
 * The design constraint that matters is what this does NOT do: it never calls
 * Atlas on the hot path. A customer's API handling ten thousand requests a
 * second cannot make ten thousand outbound calls to verify them, and a verifier
 * that did would make Atlas's availability the customer's availability. So the
 * default path is local, against cached JWKS, and the revocation window is
 * bounded instead by the 60-second token lifetime.
 *
 * `verifyOnline` exists for the cases where 60 seconds is too long, and is
 * documented as the slow path so nobody reaches for it by default.
 */

/** §7.3: five seconds either side, matching the server's minting tolerance. */
export const CLOCK_SKEW_SECONDS = 5;

export interface SessionClaimsBase {
  iss: string;
  sub: string;
  sid: string;
  exp: number;
  nbf?: number;
  iat?: number;
  /**
   * §S4 audience — the instance this token is FOR (the stable instance id by
   * default, or the value pinned via `authConfig.session.audience`). Verified
   * only when `AtlasBackend` is configured with an expected `audience`.
   */
  aud?: string | string[];
  azp?: string;
  sv?: number;
  mfa?: boolean;
  /**
   * The session's second factor is satisfied — by an MFA challenge, a step-up,
   * or an enterprise SSO sign-in the instance trusts for MFA. Read it through
   * {@link mfaSatisfied}, which falls back to the older claims when absent.
   */
  mfa_satisfied?: boolean;
  /** The active organization requires MFA (`requireMfa`, `mfaMaxAgeSeconds` or `allowedMfaFactors`). Present only then; read it through {@link mfaOrgSatisfied}. */
  org_mfa_required?: true;
  /** With `org_mfa_required`: this session currently meets the organization's MFA policy. */
  org_mfa_ok?: boolean;
  /** An active organization is set but its claims (org_id, org_role, ...) are withheld: `mfa_required` (the organization's MFA bar is not met) or `sign_in_method` (the seat does not allow this session's sign-in method). Absent when claims are present or there is no active organization. */
  org_claims_withheld?: 'mfa_required' | 'sign_in_method';
  /** Opt-in (`session.includeResourceRoleClaims`): the user's direct resource role assignments, `{ type: { external_id: [role] } }`, or `{ type: { role: [external_id] } }` when `session.resourceRoleClaimsFormat` is `by_role`; read it with {@link resourceRoles}. Capped (up to 200); see `resource_claims_truncated`. As stale as `org_permissions`: not for revoke-critical checks. */
  res?: Record<string, Record<string, string[]>>;
  /** Set instead of `res` when the user holds more assignments than the instance's cap. */
  resource_claims_truncated?: true;
  /** The session's last activity when this token was minted, epoch seconds (for idle checks). */
  last_active_at?: number;
  /** When the user last authenticated (first factor or step-up), epoch seconds. */
  auth_time?: number;
  /** Authentication context class: `urn:atlas:acr:basic`, `urn:atlas:acr:mfa` or `urn:atlas:acr:step_up`. */
  acr?: string;
  /** RFC 8176 authentication methods (`pwd`, `otp`, `mfa`, …). */
  amr?: string[];
  org_id?: string;
  org_slug?: string;
  org_role?: string;
  org_permissions?: string[];
  /** The organization's external_id (your tenant id). */
  org_external_id?: string;
  /** Your product's name for org_role (the organization's role_mappings). */
  org_role_mapped?: string;
  /**
   * Enterprise SSO: present only when the session was signed in through an
   * enterprise SSO connection. `sso_organization_id` is the organization that
   * OWNS the connection (independent of `org_id`; absent for an instance-wide
   * connection). Scope a per-organization "require SSO" rule on it.
   */
  sso_connection_id?: string;
  sso_organization_id?: string;
  sso_connection_type?: 'saml' | 'oidc';
  /** App-level (instance-wide) role keys; gate with `has({ appRole })`. Absent when none. */
  app_roles?: string[];
  /** Permissions granted by the app roles; gate with `has({ appPermission })`. Absent when none. */
  app_permissions?: string[];
  /** USR-03: slugs of the instance groups the user belongs to (and their ancestors), when any. */
  groups?: string[];
  /** §billing entitlement — active plan slug; gate with `has({ plan })`. */
  pla?: string;
  /** §billing entitlement — granted feature keys; gate with `has({ feature })`. */
  fea?: string[];
  /**
   * §impersonation — RFC 8693 actor claim. Present ONLY on an impersonation
   * session (the dashboard "impersonate" action, or a redeemed actor token); its
   * `sub` is the operator acting AS this user. Absent on an ordinary session.
   * Informational, never an authorization input — the operator's privilege was
   * proven when the token was minted — so read it to render the mandatory
   * "viewing as X" banner and to tag audit entries as impersonated, not to
   * grant access.
   */
  act?: { sub: string };
  /**
   * §migration R3 — the subject's primary verified email. Present ONLY when the
   * instance opted in (`session.includeEmailClaim`); absent otherwise. Lets an
   * integrator provision a first-login user from the token alone, with no
   * `GET /v1/users/:sub` round-trip. It is a snapshot at mint time, not a live
   * lookup — treat it as identity, not as an always-current address.
   *
   * OMITTED, never a placeholder, when the user has no real address (an internal
   * `@no-email.invalid` stand-in is never put in a token). Test for `email`
   * before you use it.
   */
  email?: string;
  /**
   * Whether `email` was proven (a verification code, link or a trusted
   * provider). An address held without proof carries `false`. Always present
   * when `email` is (see {@link SessionClaims}).
   */
  email_verified?: boolean;
  /**
   * §migration R3 — the subject's `external_id`, when set (e.g. a SCIM
   * `externalId` or an id carried over from a migration). Present only alongside
   * `email` under the same opt-in, and only when the user carries one.
   */
  external_id?: string;
  /** Display name, with `session.includeEmailClaim`, when the user has one. */
  name?: string;
  /** Given name, with `session.includeEmailClaim`, when known. */
  given_name?: string;
  /** Family name, with `session.includeEmailClaim`, when known. */
  family_name?: string;
  /** Profile picture URL, with `session.includeEmailClaim`, when the user has one. */
  picture?: string;
  /**
   * Present ONLY on a token accepted through `legacyIssuers` (a cutover from
   * another provider): which issuer minted it and the subject it carried there.
   * `sub` is already the Atlas user id.
   */
  legacy?: { kind: string; issuer: string; sub: string };
  [claim: string]: unknown;
}

/**
 * The verified session claims. `email_verified` is a boolean whenever `email`
 * is a string (Atlas always emits the two together), so `if (claims.email)`
 * narrows `claims.email_verified` to `boolean`.
 */
export type SessionClaims = SessionClaimsBase &
  ({ email?: undefined; email_verified?: boolean } | { email: string; email_verified: boolean }) &
  // `unknown` (a no-op) until `atlas types generate` registers your template and opt-in claims.
  RegisteredSessionClaims;

/**
 * A verified session, carrying the ergonomic authorization helpers bound to its
 * claims — the server-side equivalent of Clerk's `auth()`. `has()` answers a
 * condition; `protect()` asserts one, throwing `ForbiddenError` (which the app
 * maps to 401/403). Both delegate to the shared `@atlasauth/authz` primitive, so a
 * check reads identically here, in the React `<Protect>`, and in Next.js.
 */
export interface AuthorizedSession {
  ok: true;
  claims: SessionClaims;
  /**
   * The impersonator when this is an impersonation session — the RFC 8693 `act`
   * claim (`{ sub }`), else null. The server-side parallel of Clerk's
   * `auth().actor`: branch on it to render the mandatory "viewing as X" banner
   * and to tag audit entries, without reaching into `claims` untyped.
   */
  actor: { sub: string } | null;
  /** True when the claims satisfy the condition (empty condition = "signed in"). */
  has(condition?: ProtectCondition): boolean;
  /** Assert the condition; returns the claims on success, throws ForbiddenError otherwise. */
  protect(condition?: ProtectCondition): SessionClaims;
}

export type VerifyResult =
  | AuthorizedSession
  | {
      ok: false;
      reason: 'malformed' | 'invalid' | 'no_keys' | 'unauthorized_party' | 'revoked' | 'revocation_unavailable';
      /**
       * Set with `no_keys` when the key set could not be obtained — e.g. OIDC
       * discovery failed — saying why. A configuration diagnostic, never a
       * statement about the token.
       */
      detail?: string;
    };

const EXPIRED = { ok: false, reason: 'invalid', expired: true } as const;

/** Build the success result with `has`/`protect` bound to the verified claims. */
function authorized(claims: SessionClaims): AuthorizedSession {
  return {
    ok: true,
    claims,
    // Normalize to a typed `{ sub }` or null — never leak a malformed `act`
    // (e.g. `act` present but `sub` missing) through as a truthy actor.
    actor:
      claims.act && typeof claims.act.sub === 'string' && claims.act.sub
        ? { sub: claims.act.sub }
        : null,
    has: (condition = {}) => hasFromClaims(claims, condition),
    protect: (condition = {}) => {
      const outcome = evaluate(claims, condition);
      if (!outcome.allowed) throw new ForbiddenError(outcome.reason, condition);
      return claims;
    },
  };
}

export interface AtlasBackendOptions {
  /**
   * The instance's JWKS URL. Optional: when neither `jwksUrl` nor `jwks` is
   * given, the URL is discovered from `${issuer}/.well-known/openid-configuration`
   * (cached like the JWKS itself). With a static `jwks`, verification is fully
   * offline. `jwksUrl` and `jwks` are mutually exclusive.
   */
  jwksUrl?: string;
  /**
   * Only for discovery on an instance WITHOUT its own frontend API domain (the
   * shared host): its tokens carry the shared issuer, so discovery must use the
   * per-instance document. Pass the instance id (`ins_…`), or `publishableKey`.
   * Ignored when `jwksUrl` or `jwks` is set.
   */
  instanceId?: string;
  /** Alternative to `instanceId`: the instance id is read from the publishable key. */
  publishableKey?: string;
  /**
   * With per-instance cookie isolation (`session.cookieIsolation`) on, the suffix of this instance's cookie names
   * (`__session_<suffix>`). Normally not needed: it is derived from `publishableKey`, `instanceId` or
   * `ATLAS_PUBLISHABLE_KEY`. Pass an empty string to force the plain names.
   */
  cookieSuffix?: string;
  /**
   * A static JSON Web Key Set to verify against, INSTEAD of fetching from a URL.
   * When set, verification makes NO network call — the hermetic path a
   * customer's CI uses to validate Atlas-minted test session JWTs (§1.3c). The
   * `@atlasauth/backend/testing` `createTestIssuer()` helper produces a matching
   * `{ jwks }`. Signature, issuer, `token_use` and `azp` checks are unchanged;
   * only where the keys come from differs. Mutually exclusive with `jwksUrl`.
   */
  jwks?: Jwks;
  /** Expected `iss`. Required — an unchecked issuer accepts any Atlas instance. */
  issuer: string;
  /**
   * Earlier issuers of THIS instance, also accepted: its old sign-in host while
   * the instance moves to a new one (a custom domain or a path mount going
   * active). The keys are the instance's own, so nothing else changes. The
   * instance's discovery document lists them in `atlas_previous_issuers` with
   * an `accepted_until`; remove them after that. Pass `'discovery'` (or set
   * `ATLAS_PREVIOUS_ISSUERS=discovery`) to read that list from the document instead:
   * each issuer is accepted until its own end date, and issuers you declared as
   * aliases are included.
   */
  previousIssuers?: readonly string[] | 'discovery';
  /** How the JWKS cache behaves (TTL, how long stale keys are served, a stale hook). `maxStaleMs: 0` is strict. Default unchanged. */
  jwksCache?: JwksCacheTuning;
  /**
   * §7.3 optional azp allowlist. When set, a token minted for a different
   * origin is refused, which is what stops a token issued to one of the
   * customer's apps being replayed against another.
   */
  authorizedParties?: readonly string[];
  /**
   * §S4 optional expected audience. When set, a verified token's `aud` MUST
   * contain this value (or one of these values), which is what stops a verifier
   * with a mis-set `issuer` — or a JWKS shared across instances — from accepting
   * a token minted for a DIFFERENT instance. Pass your instance id (the stable
   * `ins_…` embedded in your publishable key) here, which is what Atlas stamps
   * as `aud` by default; or the specific value your instance pins via
   * `authConfig.session.audience`. When UNSET, `aud` is not checked at all —
   * tokens that carry one still verify — so adopting this is strictly opt-in and
   * backwards compatible.
   */
  audience?: string | readonly string[];
  /**
   * Which kind of Atlas token this verifier accepts. `'session'` (default): a session
   * token. `'template'`: a token minted from a JWT template
   * (`POST /v1/sessions/{id}/tokens/{template}`), which carries `token_use: "template"`
   * and the template's own `aud`. Set `audience` too, so a template token minted for
   * another service is refused. A verifier accepts one kind: a session token is
   * refused by a `'template'` verifier, and the reverse.
   */
  tokenUse?: 'session' | 'template';
  /** Secret key for `verifyOnline`, revocation and legacy-issuer mapping. Default: `ATLAS_SECRET_KEY`. */
  secretKey?: string;
  /** Backend API origin. Default: `ATLAS_API_URL`, else `https://api.atlasauth.net`. */
  bapiBaseUrl?: string;
  fetchImpl?: typeof fetch;
  now?: () => number;
  /**
   * Cutover from another auth provider (Better Auth): ALSO accept JWTs from
   * these issuers until each one's `until`, verified against that issuer's own
   * key set, with `sub` mapped to the Atlas user id (the old id is the user's
   * `external_id`; mapped through the Backend API unless the issuer has a
   * `resolveSubject`). The verified claims carry `sub` = the Atlas user id,
   * `external_id` = the old id and `legacy` = `{ kind, issuer, sub }`, so code
   * that needs to tell the two apart can. Atlas tokens are unaffected.
   */
  legacyIssuers?: readonly LegacyIssuer[];
}

/** Split a comma/space separated issuer list (an env var value): trimmed, empties dropped. */
export function parseIssuerList(raw: string | undefined | null): string[] {
  return (raw ?? '').split(/[\s,]+/).filter(Boolean);
}

const warnedJwksHosts = new Set<string>();

/** One-time warning: a `jwksUrl` on another host than the issuer is usually a stale value after a move to a new origin. */
function warnJwksHostMismatch(issuer: string, jwksUrl: string): void {
  let ih: string;
  let jh: string;
  try {
    ih = new URL(issuer).host;
    jh = new URL(jwksUrl).host;
  } catch {
    return;
  }
  if (ih === jh || warnedJwksHosts.has(`${ih}|${jh}`)) return;
  warnedJwksHosts.add(`${ih}|${jh}`);
  console.warn(
    `AtlasBackend: jwksUrl host (${jh}) differs from the issuer host (${ih}). If you moved the instance to a new origin, remove jwksUrl (and ATLAS_JWKS_URL): the keys are discovered from the issuer.`,
  );
}

export class AtlasBackend {
  private readonly jwks: JwksCache;
  private readonly legacy?: LegacyIssuerVerifier;
  private sidList?: SidRevocationList;
  private previousFeed?: PreviousIssuersFeed;

  /**
   * The server-side OIDC relying party (hosted-redirect sign-in) for this
   * instance: `start`, `callback`, `logoutUrl`, `verifyIdToken`. `issuer`,
   * `fetchImpl` and `now` default to this backend's; pass `issuer` to override.
   */
  readonly oidc: AtlasBackendOidc;

  /** The suffix this instance's cookie names carry (`''` when its cookies are not isolated or the key is unknown). */
  readonly cookieSuffix: string;

  /** A Frontend API cookie name as this instance sets it: `cookieName('__atlas_csrf')`. */
  cookieName(base: string): string {
    return cookieNameFor(base, this.cookieSuffix);
  }

  constructor(private readonly options: AtlasBackendOptions) {
    // Option not passed: ATLAS_SECRET_KEY / ATLAS_API_URL, then the public API origin.
    const env = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env ?? {};
    this.options = {
      ...options,
      secretKey: options.secretKey || env.ATLAS_SECRET_KEY || undefined,
      bapiBaseUrl: options.bapiBaseUrl || env.ATLAS_API_URL || DEFAULT_API_URL,
    };
    // Option not passed: fall back to ATLAS_PREVIOUS_ISSUERS so every adapter gets it for free.
    if (options.previousIssuers === undefined) {
      const fromEnv = parseIssuerList(
        (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.ATLAS_PREVIOUS_ISSUERS,
      );
      if (fromEnv.length) this.options = { ...this.options, previousIssuers: fromEnv };
    }
    const declared = this.options.previousIssuers;
    if (Array.isArray(declared) && declared.length === 1 && declared[0] === 'discovery') {
      this.options = { ...this.options, previousIssuers: 'discovery' };
    }
    this.cookieSuffix = resolveCookieSuffix({
      cookieSuffix: options.cookieSuffix,
      publishableKey: options.publishableKey ?? options.instanceId ?? env.ATLAS_PUBLISHABLE_KEY,
    });
    checkJwksCacheTuning(options.jwksCache);
    // Exactly one key source. Two would be ambiguous (which wins?), and zero
    // leaves nothing to verify against — either is a configuration error worth
    // failing loudly on rather than silently accepting or rejecting every token.
    const hasUrl = typeof options.jwksUrl === 'string' && options.jwksUrl.length > 0;
    const hasStatic = options.jwks !== undefined;
    if (hasUrl && hasStatic) {
      throw new Error(
        'AtlasBackend takes one key source: `jwksUrl` (fetch from the instance) OR `jwks` (a static key set for offline verification), not both. Omit both to discover the JWKS URL from the issuer.',
      );
    }
    if (hasUrl && typeof options.issuer === 'string') warnJwksHostMismatch(options.issuer, options.jwksUrl as string);
    if (typeof options.issuer !== 'string' || !options.issuer) {
      throw new Error('AtlasBackend needs `issuer` (your instance\'s frontend API origin, the `iss` of its tokens).');
    }

    let discovery: JwksDiscovery | undefined;
    if (!hasUrl && !hasStatic) {
      const instanceId =
        options.instanceId ??
        (options.publishableKey ? instanceIdFromPublishableKey(options.publishableKey) : undefined);
      if (options.publishableKey && !options.instanceId && !instanceId) {
        throw new Error('AtlasBackend: `publishableKey` does not carry an instance id; pass `instanceId` or `jwksUrl` instead.');
      }
      discovery = new JwksDiscovery({
        issuer: options.issuer,
        instanceId,
        fetchImpl: options.fetchImpl,
        now: options.now,
      });
    }

    const bind = <T extends { issuer?: string }>(o: T) => ({
      fetchImpl: options.fetchImpl,
      now: options.now,
      jwksCache: options.jwksCache,
      ...o,
      issuer: o.issuer ?? options.issuer,
    });
    this.oidc = {
      start: (o) => oidcStart(bind(o)),
      callback: (o) => oidcCallback(bind(o)),
      logoutUrl: (o) => oidcLogoutUrl(bind(o)),
      verifyIdToken: (token, o) => oidcVerifyIdToken(token, bind(o)),
      clearCookie: oidcClearCookie,
    };

    if (options.legacyIssuers && options.legacyIssuers.length > 0) {
      if (options.legacyIssuers.some((l) => l.issuer === options.issuer)) {
        throw new Error('AtlasBackend: a legacy issuer cannot be the Atlas `issuer` itself.');
      }
      this.legacy = new LegacyIssuerVerifier({
        issuers: options.legacyIssuers,
        secretKey: this.options.secretKey,
        bapiBaseUrl: this.options.bapiBaseUrl,
        fetchImpl: options.fetchImpl,
        now: options.now,
        clockToleranceSeconds: CLOCK_SKEW_SECONDS,
      });
    }

    this.jwks = new JwksCache({
      url: hasUrl ? options.jwksUrl : undefined,
      staticJwks: options.jwks,
      resolveUrl: discovery ? () => discovery.jwksUri() : undefined,
      fetchImpl: options.fetchImpl,
      now: options.now,
      ...options.jwksCache,
    });
    if (this.options.previousIssuers === 'discovery') {
      this.previousFeed = new PreviousIssuersFeed({
        issuer: options.issuer,
        instanceId:
          options.instanceId ?? (options.publishableKey ? instanceIdFromPublishableKey(options.publishableKey) : undefined),
        fetchImpl: options.fetchImpl,
        now: options.now,
      });
    }
  }

  /** The earlier issuers accepted right now: the fixed list, or the discovery document's. */
  private async acceptedPrevious(): Promise<readonly string[]> {
    const p = this.options.previousIssuers;
    if (p === 'discovery') return (await this.previousFeed?.get()) ?? [];
    return p ?? [];
  }

  /**
   * Verify a state-changing request against Atlas's CSRF cookie (the instance setting `session.csrfCookie`): the
   * submitted token must equal the `__atlas_csrf` cookie and be signed by this instance for session `sid` (the `sid`
   * of the session token you just verified). Uses this backend's issuer and key cache; no shared secret.
   */
  verifyCsrf(request: CsrfRequest, options: { sid: string }): Promise<boolean> {
    return verifyCsrfJws(request, {
      sid: options.sid,
      issuer: this.options.issuer,
      jwks: (kid) => this.jwks.get(kid),
      now: this.options.now,
      cookieSuffix: this.cookieSuffix,
    });
  }

  /**
   * Verify an OIDC back-channel `logout_token` signed by this instance (same
   * issuer and key cache as {@link verify}). `clientId` is the audience the
   * token must carry — your session-exchange app's audience or OAuth client id.
   */
  verifyLogoutToken(
    token: string,
    options: Omit<LogoutTokenCheckOptions, 'issuer' | 'now'>,
  ): Promise<LogoutTokenResult> {
    return checkLogoutToken(token, this.jwks, {
      ...options,
      issuer: this.options.issuer,
      now: this.options.now,
    });
  }

  /**
   * Verify locally. No network call unless the `kid` is unknown, and at most
   * one of those a minute.
   */
  async verify(token: string): Promise<VerifyResult> {
    const result = await this.verifyWithExpiry(token);
    if (result.ok || !('expired' in result)) return result;
    // The public contract stays one `invalid` reason for every failure.
    return { ok: false, reason: 'invalid' };
  }

  /**
   * `verify`, but a token whose signature, issuer, audience, `azp` and token kind
   * all check out and that is ONLY past its `exp` (beyond the clock skew) comes
   * back as `{ ok: false, reason: 'invalid', expired: true }`. Everything else
   * fails exactly as in `verify`. Used to tell "renew this session" from "refuse
   * this token"; never treat `expired` as authorized.
   * @internal
   */
  async verifyWithExpiry(token: string): Promise<VerifyResult | { ok: false; reason: 'invalid'; expired: true }> {
    if (!token || token.split('.').length !== 3) return { ok: false, reason: 'malformed' };

    // A token from a configured legacy issuer (within its window) is verified
    // against THAT issuer's keys only — never the Atlas keys, and an Atlas
    // token never reaches the legacy path (the `iss` routes, the signature decides).
    if (this.legacy) {
      const entry = this.legacy.match(peekIssuer(token));
      if (entry) {
        const outcome = await this.legacy.verify(token, entry);
        if (!outcome.ok) return { ok: false, reason: outcome.reason };
        const claims = outcome.claims as unknown as SessionClaims;
        if (this.options.authorizedParties?.length && claims.azp !== undefined) {
          if (!this.options.authorizedParties.includes(claims.azp)) return { ok: false, reason: 'unauthorized_party' };
        }
        return authorized(claims);
      }
    }

    const keys: Jwks | null = await this.jwks.get(readKid(token));
    if (!keys || keys.keys.length === 0) {
      return this.jwks.lastError
        ? { ok: false, reason: 'no_keys', detail: this.jwks.lastError }
        : { ok: false, reason: 'no_keys' };
    }

    const previous = await this.acceptedPrevious();
    let claims: SessionClaims;
    let expired = false;
    try {
      const { payload } = await jwtVerify(token, createLocalJWKSet(keys as never), {
        // Pinned. Without this, a token whose header says `alg: none` — or any
        // algorithm the key material can be coerced into — verifies.
        algorithms: ATLAS_SIGNING_ALGS,
        issuer: previous.length ? [this.options.issuer, ...previous] : this.options.issuer,
        // §S4 enforce `aud` ONLY when the caller configured an expected audience.
        // Unset leaves `aud` unchecked, so a token carrying its default
        // instance-id audience still verifies (backwards compatible).
        ...(this.options.audience !== undefined
          ? { audience: this.options.audience as string | string[] }
          : {}),
        clockTolerance: CLOCK_SKEW_SECONDS,
        currentDate: this.options.now ? new Date(this.options.now()) : undefined,
      });
      claims = payload as unknown as SessionClaims;
    } catch (err) {
      // jose checks signature, issuer and audience before `exp`, so an
      // ERR_JWT_EXPIRED error carries a payload that is already authentic.
      const e = err as { code?: string; payload?: unknown };
      if (e?.code !== 'ERR_JWT_EXPIRED' || !e.payload || typeof e.payload !== 'object') {
      /**
       * One reason for every failure. Telling a caller whether the signature,
       * the issuer or the expiry was wrong helps someone refining a forged
       * token far more than it helps a developer debug a real one.
       */
      return { ok: false, reason: 'invalid' };
      }
      claims = e.payload as SessionClaims;
      expired = true;
    }

    /**
     * §13.1 token-confusion guard. An OP access token (`token_use:'access_token'`)
     * and an id_token (carries `aud`) are signed with the SAME per-instance RS256
     * key, issuer and `typ:'JWT'` header as a first-party session JWT. Reject any
     * token carrying an OP marker so a "Sign in with Atlas" RP cannot replay one
     * as a customer session. An ABSENT `token_use`/`aud` is a valid session
     * (backward-compat for tokens minted before the `token_use:'session'` marker),
     * so this never mass-invalidates a live fleet.
     */
    const tokenUse = (claims as { token_use?: unknown }).token_use;
    if (this.options.tokenUse === 'template') {
      if (tokenUse !== 'template') return { ok: false, reason: 'invalid' };
      if (this.options.authorizedParties?.length && (!claims.azp || !this.options.authorizedParties.includes(claims.azp))) {
        return { ok: false, reason: 'unauthorized_party' };
      }
      return expired ? EXPIRED : authorized(claims);
    }
    const isSessionMarked = tokenUse === 'session';
    // §S4: a first-party session token now carries `aud` (its instance id), so
    // `aud`-present no longer distinguishes an id_token. The positive
    // `token_use:'session'` marker is the discriminator: reject an OP access
    // token (token_use present, not 'session') and an id_token (carries `aud`
    // but NOT the marker); a legacy session token (neither) and a new session
    // token (aud + marker) both pass.
    if (tokenUse !== undefined && !isSessionMarked) {
      return { ok: false, reason: 'invalid' };
    }
    if (claims.aud !== undefined && !isSessionMarked) {
      return { ok: false, reason: 'invalid' };
    }

    if (this.options.authorizedParties?.length) {
      if (!claims.azp || !this.options.authorizedParties.includes(claims.azp)) {
        return { ok: false, reason: 'unauthorized_party' };
      }
    }

    if (expired) return EXPIRED;

    // The single success-construction point — verifyOnline and
    // authenticateRequest both return this result, so the bound has()/protect()
    // ride along every verification path.
    return authorized(claims);
  }

  /**
   * §7.3 the documented slow path: ask Atlas whether the session is still live.
   *
   * Costs a round trip on every call, so it is for the handful of operations
   * where a 60-second revocation window is genuinely unacceptable — deleting an
   * account, moving money. Using it everywhere makes Atlas's availability the
   * customer's availability, which is the thing local verification exists to
   * avoid.
   */
  async verifyOnline(token: string): Promise<VerifyResult> {
    const local = await this.verify(token);
    if (!local.ok) return local;

    if (!this.options.secretKey) {
      throw new AtlasConfigError(
        'secret_key_missing',
        'verifyOnline needs a secret key: pass the `secretKey` option or set ATLAS_SECRET_KEY. Without it it would silently fall back to local verification, which is the opposite of what the caller asked for.',
        ['secretKey'],
      );
    }

    try {
      const response = await (this.options.fetchImpl ?? fetch)(
        `${(this.options.bapiBaseUrl ?? DEFAULT_API_URL).replace(/\/+$/, '')}/v1/tokens/verify`,
        {
          method: 'POST',
          headers: {
            authorization: `Bearer ${this.options.secretKey}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ token }),
        },
      );

      if (!response.ok) return { ok: false, reason: 'invalid' };
      const body = (await response.json()) as { verified?: boolean };
      return body.verified ? local : { ok: false, reason: 'invalid' };
    } catch {
      /**
       * Fails CLOSED. The caller reached for verifyOnline precisely because a
       * stale answer was unacceptable, so returning the local result on an
       * outage would give them the thing they explicitly refused.
       */
      return { ok: false, reason: 'invalid' };
    }
  }

  /**
   * Verify whatever a request carries.
   *
   * §7.5: `__session` is readable by script for Authorization-header mode, so
   * both carriers are legitimate. The header wins, because a caller that set it
   * deliberately should not be overridden by a stale cookie.
   */
  async authenticateRequest(
    request: {
      headers: { get(name: string): string | null } | Record<string, string | undefined>;
    },
    options: { revocation?: SidListRevocation } = {},
  ): Promise<VerifyResult & { status: AuthStatus }> {
    const header = readHeader(request.headers, 'authorization');
    const cookie = readHeader(request.headers, 'cookie');

    const bearer = header?.startsWith('Bearer ') ? header.slice(7) : undefined;
    const fromCookie = cookie ? readSessionCookie(cookie, this.cookieSuffix) : undefined;

    const token = bearer ?? fromCookie;
    if (!token) return { ok: false, reason: 'malformed', status: deriveAuthStatus(null, cookie, this.cookieSuffix).status };

    const raw = await this.verifyWithExpiry(token);
    const status = deriveAuthStatus(raw, cookie, this.cookieSuffix).status;
    const result: VerifyResult = raw.ok || !('expired' in raw) ? raw : { ok: false, reason: 'invalid' };
    if (!result.ok || !options.revocation) return { ...result, status };
    if (!this.options.secretKey) {
      throw new Error('authenticateRequest with `revocation` needs `secretKey` (with sessions:read) on the AtlasBackend.');
    }
    this.sidList ??= new SidRevocationList(options.revocation, {
      secretKey: this.options.secretKey,
      baseUrl: this.options.bapiBaseUrl,
      fetchImpl: this.options.fetchImpl,
      now: this.options.now ?? Date.now,
    });
    if (await this.sidList.isRevoked(result.claims.sid, { sub: result.claims.sub, iat: result.claims.iat })) return { ok: false, reason: 'revoked', status: 'token_invalid' };
    return this.sidList.unavailable()
      ? { ok: false, reason: 'revocation_unavailable', status: 'token_invalid' }
      : { ...result, status };
  }

  /**
   * §migration — redirect forwarding.
   *
   * Build the URL your provider callback should 302 to when you KEPT your own,
   * already-registered provider callback (a connection's `custom_redirect_uri`)
   * instead of registering Atlas's `<fapi>/v1/oauth/callback/<provider>`. The
   * provider redirects to your callback with `?code&state`; you forward those to
   * Atlas, which holds the `client_secret`, completes the exchange and issues the
   * session. Your handler is then a one-liner:
   *
   *   res.redirect(302, atlas.oauthCallbackForwardUrl('github', req.url));
   *
   * The target is derived from the configured `issuer` (your instance's FAPI
   * host), so it's correct on the shared host and on a custom domain alike. Only
   * the OAuth callback params are carried across — there is no open-ended
   * passthrough of caller-controlled query into Atlas's callback — and `state`
   * (which Atlas minted and validates) rides along so the forward can't strip it.
   */
  oauthCallbackForwardUrl(
    provider: string,
    incoming: string | URLSearchParams | Record<string, string | string[] | undefined>,
  ): string {
    if (!/^[a-z0-9_]+$/i.test(provider)) {
      throw new Error(`Invalid provider key: ${JSON.stringify(provider)}`);
    }
    const src = toForwardParams(incoming);
    const out = new URLSearchParams();
    for (const key of ['code', 'state', 'error', 'error_description', 'error_uri', 'iss']) {
      const v = src.get(key);
      if (v != null && v !== '') out.set(key, v);
    }
    const base = this.options.issuer.replace(/\/+$/, '');
    const qs = out.toString();
    return `${base}/v1/oauth/callback/${provider}${qs ? `?${qs}` : ''}`;
  }
}

/**
 * Normalise whatever a framework hands a callback handler — Node's `req.url`
 * (path+query), a full URL, a bare query string, Express's `req.query` object, or
 * a `URLSearchParams` — into query params, so `oauthCallbackForwardUrl` accepts
 * them all.
 */
function toForwardParams(
  incoming: string | URLSearchParams | Record<string, string | string[] | undefined>,
): URLSearchParams {
  if (incoming instanceof URLSearchParams) return incoming;
  if (typeof incoming === 'object' && incoming !== null) {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(incoming)) {
      if (Array.isArray(v)) {
        if (v[0] != null) p.set(k, String(v[0]));
      } else if (v != null) {
        p.set(k, String(v));
      }
    }
    return p;
  }
  const s = String(incoming);
  const qIdx = s.indexOf('?');
  if (qIdx >= 0) return new URLSearchParams(s.slice(qIdx + 1));
  // No '?': a bare query string ("code=…&state=…") vs a bare path ("/cb").
  return s.includes('=') ? new URLSearchParams(s) : new URLSearchParams();
}

function readHeader(
  headers: { get(name: string): string | null } | Record<string, string | undefined>,
  name: string,
): string | undefined {
  if (typeof (headers as { get?: unknown }).get === 'function') {
    return (headers as { get(name: string): string | null }).get(name) ?? undefined;
  }
  const record = headers as Record<string, string | undefined>;
  return record[name] ?? record[name.toLowerCase()];
}

/**
 * §8.2 permission check, for gating a customer's own routes.
 *
 * Reads `org_permissions` off the token rather than calling Atlas, which is the
 * whole point of putting them in the claims — and it means a permission change
 * takes effect within one token lifetime, the same bound as revocation.
 */
export function hasPermission(claims: SessionClaims, permission: PermissionKey): boolean {
  return hasFromClaims(claims, { permission });
}

export function hasRole(claims: SessionClaims, role: OrgRoleKey): boolean {
  return hasFromClaims(claims, { role });
}

/**
 * The roles the token's `res` claim grants on one resource, whichever `resourceRoleClaimsFormat` the instance uses.
 * Empty when the claim is absent or truncated (`resource_claims_truncated`): ask the API then, never assume no access.
 */
export function resourceRoles(claims: SessionClaims, type: string, externalId: string): string[] {
  const t = claims.res?.[type];
  if (!t) return [];
  const direct = t[externalId];
  if (direct) return [...direct];
  // by_role: { role: [external_id] }
  return Object.entries(t).filter(([, ids]) => ids.includes(externalId)).map(([role]) => role);
}

/**
 * App-level permission check: reads `app_permissions` off the token (the union
 * of the user's instance-wide app roles). Needs no active organization.
 */
export function hasAppPermission(claims: SessionClaims, permission: AppPermissionKey): boolean {
  return hasFromClaims(claims, { appPermission: permission });
}

/** App-level role check: reads `app_roles` off the token. Needs no active organization. */
export function hasAppRole(claims: SessionClaims, role: AppRoleKey): boolean {
  return hasFromClaims(claims, { appRole: role });
}

/**
 * The full-condition check for a bare claims object — the standalone twin of the
 * bound `result.has()`, for code that already holds claims (e.g. from a JWT it
 * decoded itself). Supports permission / role / anyPermission / allPermissions.
 */
export function has(claims: SessionClaims, condition: ProtectCondition = {}): boolean {
  return hasFromClaims(claims, condition);
}

/**
 * Assert a condition against a bare claims object, throwing `ForbiddenError`
 * when unmet. The standalone twin of the bound `result.protect()`.
 */
export function protect(claims: SessionClaims, condition: ProtectCondition = {}): SessionClaims {
  const outcome = evaluate(claims, condition);
  if (!outcome.allowed) throw new ForbiddenError(outcome.reason, condition);
  return claims;
}
