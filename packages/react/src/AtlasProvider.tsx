'use client';

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {
  FapiClient,
  configureAttribution,
  type AttributionOptions,
  orgStepUpErrorFromResponse,
  journeyRedirectFrom,
  captureMarketing,
  flushMarketing,
  SessionTombstones,
  catalogLocale,
  SignOutError,
  TokenCache,
  bestChannel,
  getProviderToken as fetchProviderToken,
  msUntilRefresh,
  readExpiry,
  readRedirectResult,
  completeOAuthPopupLanding,
  closeOAuthPopupAfterSignIn,
  mapOAuthPopupPayload,
  type RedirectResult,
  resolveFrontendApi,
  revokeSession,
  followUpstreamLogout,
  endImpersonation as endImpersonationRequest,
  type EndImpersonationResult,
  stripRedirectParams,
  type Channel,
  type ProviderToken,
  type RevokeSessionOutcome,
  type SignOutOptions,
  type SignOutResult,
  type TombstoneStore,
  type AtlasInitialState,
  runFrontChannelLogoutFromResponse,
  SDK_HEADER,
  SignOutNotifier,
  getAtlasIdIntegrationToken,
  getIntegrationToken,
  getTemplateToken,
  reportSdkAdvisory,
  sdkHeaderValue,
  signOutReasonFromClient,
  signOutReasonFromRefresh,
  type SignOutReason,
  atlasReady,
  markAtlasReady,
  resetAtlasReady,
  onWake,
  coordinatedRefresh,
  REFRESH_LEAD_MS,
  type SignOutEvent,
  type SignOutListener,
  configureReferralCapture,
  referralCacheKeyFor,
  seedReferralConfig,
  rememberEnvironment,
  lastGoodEnvironment,
  type ReferralConsent,
  withDevBrowser,
  csrfHeadersFor,
} from '@atlasauth/js';
import { useStableReferralConsent } from './referral';
import { ATLAS_REACT_SDK } from './version';
import { publishActiveAtlas, setIntegrations, type AtlasIntegrationSpec, type GetTokenOptions } from './active-atlas';
import { localeDirection, resolveLocale, type SupportedLocale } from '@atlasauth/localizations';
import {
  classFor,
  instanceDesignFrom,
  renderAppearance,
  type Appearance,
  type InstanceDesign,
} from './appearance';
import { ATLAS_STYLES_CSS, ATLAS_STYLE_ELEMENT_ID } from './styles';
import { EN_US, withFallback, type Catalog } from './i18n';
import { instanceSettingsFrom, type InstanceSettings } from './instance-settings';
import type {
  AtlasOrganizationMembership,
  AtlasSession,
  AtlasSessionResource,
  AtlasUser,
  SessionClaims,
} from './types';
import { withClaimEmail } from './user-email-fallback';

/**
 * §10.1 `<AtlasProvider publishableKey>`.
 *
 * Holds exactly one thing that matters: the token, in memory. Not
 * localStorage, not a cookie this code writes — the refresh token is HttpOnly
 * so browser script never touches it, and the short-lived JWT lives only as
 * long as the tab. A provider that persisted either would survive the tab and
 * become the thing an XSS reads first.
 */

export type AuthStatus = 'loading' | 'signed_in' | 'signed_out';

interface AtlasContextValue {
  publishableKey: string;
  frontendApi: string;
  /** True when the provider has no publishable key: signed out, no network, and the sign-in UI renders nothing. */
  inert?: boolean;
  status: AuthStatus;
  /** Seeded by a server-fetched `initialState`: the server drew the forms, so the first client render must match. */
  serverRendered?: boolean;
  user: AtlasUser | null;
  session: AtlasSession | null;
  /**
   * §L1 every account signed in on this browser (multi-session), active first.
   * A single-session client is a one-element list. Surfaced by `useSessionList`.
   */
  sessions: AtlasSessionResource[];
  claims: SessionClaims | null;
  memberships: AtlasOrganizationMembership[];
  appearance?: Appearance;
  /**
   * The instance's public sign-in / sign-up settings (per-flow captcha, sign-up
   * fields, legal consent) from `GET /v1/appearance`. Null until loaded, or when
   * the server could not be reached — the components then fall back to their
   * defaults and the server still enforces every gate.
   */
  instanceSettings: InstanceSettings | null;
  /**
   * The raw `GET /v1/client/environment` body (sign-in methods, social buttons),
   * or null until loaded. Seeded from `initialState` when the server fetched it.
   */
  environment: unknown;
  /** The raw `GET /v1/appearance` body, or null until loaded (seeded from `initialState`). */
  appearanceData: unknown;
  /**
   * Fetch the client environment once for the whole provider and share it: the
   * social buttons and the Google button read the same response instead of each
   * requesting it. Resolves null when the server can't be reached.
   */
  loadEnvironment(): Promise<unknown>;
  /** §oauth popup mode — app-wide default for social/OIDC sign-in (see AtlasProviderProps). */
  oauthMode?: 'popup' | 'redirect';
  catalog: Catalog;
  /**
   * The language layer of `catalog` — the `locale` bundle plus `localization`,
   * WITHOUT the English defaults underneath (en-US itself when neither is set).
   * Server errors are looked up here (`error.<reason>`), so a key the app's
   * language lacks falls back to the server's own (localised) message rather
   * than to an English catalog string.
   */
  errorCatalog?: Catalog;
  /**
   * The tag sent to the Frontend API as `Accept-Language`: the `locale` prop,
   * else the `locale` a `localization` bundle declares. Undefined sends none.
   */
  locale?: string;
  /**
   * §5.3: a sign-in attempt handed back by an OAuth redirect that still needs a
   * second factor (no session was issued). Null in the ordinary case. The
   * <SignIn> flow seeds itself from this so the user resumes at the 2FA step
   * instead of starting over.
   */
  pendingAttempt: { id: string; status: string; policyToken?: string } | null;
  /**
   * The session JWT; with `{ for }` a short-lived token for a configured
   * identity integration (a preset such as `'chatly'`, or a custom integration
   * id); with `{ template }` a token from a named JWT template. Null when
   * signed out, or the integration / template does not exist.
   */
  getToken(options?: GetTokenOptions): Promise<string | null>;
  /**
   * Listen for sign-out on every path (this tab, another tab, session expiry,
   * a session ended elsewhere detected on the next refresh). Returns the
   * unsubscribe. `<AtlasProvider onSignOut>` and `useSignOutListener` wrap it.
   */
  addSignOutListener(listener: SignOutListener): () => void;
  /**
   * §6.6 the signed-in user's OWN live token at a connected provider (Google,
   * GitHub, …), so the app can call that provider's API. Null when there is no
   * usable token — no linked account, or the provider granted / kept none. The
   * server refreshes a stale token on read; the refresh token is never exposed.
   */
  getProviderToken(provider: string): Promise<ProviderToken | null>;
  /**
   * Sign out of the active session: revoke it on the Frontend API (retried
   * once), run front-channel logout, drop local state and sign sibling tabs out.
   *
   * Resolves `{ revoked, activeSessionId? }`. `revoked: false` means the server
   * could not confirm the revoke; the user is still signed out locally and this
   * browser never re-adopts that session. `activeSessionId` is set when another
   * account signed in on this browser was promoted (multi-session) — the
   * provider adopts it. With `{ strict: true }` a failed revoke rejects with a
   * `SignOutError` (after the local sign-out).
   */
  signOut(options?: SignOutOptions): Promise<SignOutResult>;
  /**
   * Tell other tabs of this app that auth changed here, so they re-check.
   * `reload()` deliberately does not do this (a received signal must not loop);
   * call it after completing a sign-in yourself.
   */
  broadcastSessionChange(): void;
  setActiveOrganization(organizationId: string | null): Promise<void>;
  /**
   * §L1 switch which signed-in account is active on this browser (Clerk
   * `setActive({ session })`). Accepts a session id or a session resource from
   * `useSessionList()`. Re-boots the client and nudges other tabs.
   */
  setActiveSession(session: string | { id: string }): Promise<void>;
  /**
   * End the active impersonation ("return to admin"). When the impersonation
   * began in a browser where the impersonator was signed in, their own session
   * becomes active again with no sign-in (`resumed: true`); otherwise another
   * account signed in here is promoted, or the browser is signed out.
   */
  endImpersonation(): Promise<EndImpersonationResult>;
  /** Re-boot from the Frontend API. Resolves true when a session now exists in this browser. */
  reload(): Promise<boolean>;
}

const AtlasContext = createContext<AtlasContextValue | null>(null);

/** §R3.2 the cross-tab "auth changed here, re-check" signal. Carries no token —
 *  a receiving tab re-boots from the shared cookies, never from the channel. */
const SESSION_SIGNAL = 'atlas:session';

/** The cross-tab signal. `signedOut` carries session ids (never tokens) a tab
 *  signed out of, so siblings refuse to re-adopt them on their re-check. */
interface SessionSignal {
  type: typeof SESSION_SIGNAL;
  signedOut?: string[];
}

export interface AtlasProviderProps {
  /**
   * The instance's publishable key. Optional when `frontendApi` is a path mount (`"/atlas"`, or
   * `"https://app.example.com/__atlas"`) or the instance's own Frontend API host (a development instance's, or a custom domain): the
   * provider then asks that Frontend API which instance it serves (`GET /v1/environment`, no key needed). Where the server cannot tell,
   * a missing key leaves the provider inert, as before.
   */
  publishableKey?: string;
  /**
   * Identity integrations a third-party script on this page may mint tokens for through
   * `window.Atlas.session.getToken({ for: 'partner' })`: `['chatly']`, or an entry with defaults,
   * `{ for: 'forumulate', spaceId: 'sp_1' }`. Registered while this provider is mounted. Unset: every
   * integration the instance defines is reachable. Set: only the listed ones (others answer null).
   */
  integrations?: AtlasIntegrationSpec[];
  /**
   * Keep the session fresh across background throttling and sleep: when the tab becomes visible again or the
   * network returns, refresh the token at once if it is expired or within 30 seconds of expiring, instead of
   * waiting for a timer a sleeping browser may have delayed. Default true; `false` leaves refresh to the timer.
   */
  keepSessionAlive?: boolean;
  /**
   * What the provider renders around its children. `'dom'` (browsers, server rendering): the base and design
   * `<style>`, font `<link>`s and the `.atlas-root` `<div>`. `'native'` (React Native): the context only, since
   * those host elements do not exist there. `@atlasauth/expo` passes `'native'`. Default: `'native'` when
   * running under React Native, else `'dom'`.
   */
  host?: 'dom' | 'native';
  /**
   * The instance's Frontend API origin — REQUIRED.
   *
   * The publishable key is `pk_(live|test)_<instanceId>`: it encodes the
   * instance id (sent as the `x-publishable-key` header on every request) but
   * NOT a host, so the FAPI origin cannot be derived from the key. An unclaimed
   * instance has no per-instance subdomain provisioned either, so synthesising
   * `https://<instanceId>.atlasauth.net` would point at a host that does not
   * resolve. The origin is therefore passed explicitly:
   *   - on the hosted fleet, before you verify a custom domain, the shared host
   *     `https://atlasauth.net` (FAPI resolves the instance from the key);
   *   - once a custom domain is verified, that host, e.g. `https://auth.acme.com`;
   *   - `"same-origin"` (or a path such as `"/atlas"`) for a reverse-proxy setup
   *     where you serve FAPI under your own origin (requests then go to
   *     relative paths).
   *
   * `""` is the deprecated same-origin spelling: it still works, with a
   * one-time console warning. Missing or malformed values throw an `AtlasConfigError`
   * (`code: 'FRONTEND_API_REQUIRED'` / `'FRONTEND_API_INVALID'`) when the
   * provider renders, instead of silently sending requests to the app's own
   * origin. Plain `http:` is accepted only for localhost and local development
   * hosts.
   */
  frontendApi: string;
  appearance?: Appearance;
  /**
   * The UI language, as a BCP-47 tag: `"en"`, `"en-US"`, `"es"`, `"es-ES"`,
   * `"fr"`, `"fr-FR"`, `"de"`, `"de-DE"`, `"pt-BR"`, `"ja"`, `"nl"`, … A region
   * the catalogs don't have falls back to its language (`"es-MX"` → Spanish);
   * an unknown language falls back to English. Defaults to English.
   */
  locale?: SupportedLocale | (string & {});
  /**
   * String overrides, key by key (`{ 'signIn.title': 'Welcome back' }`), or a
   * whole bundle from `@atlasauth/localizations`. Applied on top of `locale`.
   */
  localization?: Catalog;
  /**
   * §oauth popup mode — the app-wide default for social/OIDC sign-in. `"popup"`
   * completes in a GSI-style popup (no page navigation), auto-falling back to a
   * redirect when the popup is blocked. A `<SignIn oauthMode>` overrides it per
   * mount. Defaults to `"redirect"`.
   */
  oauthMode?: 'popup' | 'redirect';
  /**
   * Fires ONCE when a user goes from signed-out to signed-in — the reliable
   * "sign-in completed" hook, including right after a popup handoff (where the
   * opener re-boots via a session reload). Does NOT fire on a page load that
   * boots already-signed-in from a cached session, so it's safe for one-time
   * actions (redirect, toast, analytics).
   */
  onSignedIn?: (user: AtlasUser) => void;
  /**
   * Fires ONCE when a signed-in user becomes signed out, whatever the path:
   * `reason` is `user` (this tab signed out), `other_tab`, `session_expired`,
   * `revoked` (ended elsewhere: another device, an admin, a ban — detected on
   * the next token refresh, within the token lifetime) or `unknown`. The place
   * to reset embedded third parties (a chat widget, a docs reader session).
   * Not fired on a page load that boots signed out. The same event is also
   * dispatched on `window` as `atlas:signout`.
   */
  onSignOut?: (event: SignOutEvent) => void;
  children: ReactNode;
  fetchImpl?: typeof fetch;
  /**
   * Where to keep the ids of sessions this app signed out of, for a runtime
   * without `localStorage` (React Native / Expo, Electron's main process, an
   * extension service worker). A two-method adapter over the platform's
   * persistent store (`getItem` / `setItem`, sync or async). Without it the
   * tombstones live in `localStorage` per Frontend API (memory only where there
   * is none, so an app restart could re-adopt a session whose revoke failed).
   * Read once, on first render.
   */
  tombstoneStore?: TombstoneStore;
  /**
   * The instance's public sign-in data, fetched on the server with
   * `fetchAtlasInitialState()` (or `getAtlasInitialState()` from
   * `@atlasauth/nextjs/server`). With it the panel renders fully styled, with its
   * social buttons, in the server HTML, and the browser skips those requests.
   * Without it everything is fetched in the browser, as before.
   */
  initialState?: AtlasInitialState;
  /**
   * Referral attribution, app-wide. The prebuilt forms send the referral the
   * visitor arrived with on sign-in / sign-up when the instance has referrals
   * on; `false` turns that off everywhere (a `<SignIn referral>` /
   * `<SignUp referral>` prop overrides per mount).
   */
  referral?: false;
  /**
   * The app's own consent decision for the referral tracking cookie, used only
   * when Cookie Munch is not on the page: `'granted'` (or a function returning
   * it) lets the forms read the cookie. Default: the cookie is not read.
   */
  referralConsent?: ReferralConsent;
  /**
   * Page values to copy into every sign-up's `unsafe_metadata` (and so onto `user.created`), e.g.
   * `{ seolyticize_visit: { global: 'seolyticize', globalArg: 'visitToken' } }`. Each key reads a
   * `cookie`, URL parameter (`query`), `window` `global` or your own `read()`.
   */
  attribution?: AttributionOptions;
}

let warnedNoKey = false;

const NOOP_ASYNC = async () => null;
const INERT_VALUE: AtlasContextValue = {
  publishableKey: '',
  frontendApi: '',
  inert: true,
  status: 'signed_out',
  user: null,
  session: null,
  sessions: [],
  claims: null,
  memberships: [],
  instanceSettings: null,
  environment: null,
  appearanceData: null,
  loadEnvironment: NOOP_ASYNC,
  catalog: EN_US,
  pendingAttempt: null,
  getToken: NOOP_ASYNC,
  addSignOutListener: () => () => {},
  getProviderToken: NOOP_ASYNC,
  signOut: async () => ({ revoked: true }) as SignOutResult,
  broadcastSessionChange: () => {},
  setActiveOrganization: async () => {},
  setActiveSession: async () => {},
  endImpersonation: async () => ({ ended: false, resumed: false }) as EndImpersonationResult,
  reload: async () => false,
};

/**
 * A missing or empty `publishableKey` (an env var that shipped empty) must not
 * take the host page down: the provider goes inert (signed out, no requests,
 * the sign-in UI renders nothing) and warns once.
 */
/** The least time between two proactive session-token refreshes of one provider. */
const MIN_REFRESH_GAP_MS = 5_000;

export function AtlasProvider(props: AtlasProviderProps) {
  if (typeof props.publishableKey !== 'string' || props.publishableKey.trim() === '') {
    return <AtlasProviderKeyless {...props} />;
  }
  return <AtlasProviderLive {...props} publishableKey={props.publishableKey} />;
}

function warnNoKey(): void {
  if (!warnedNoKey && typeof console !== 'undefined') {
    warnedNoKey = true;
    console.warn(
      '[Atlas] <AtlasProvider> has no publishableKey, so sign-in is disabled on this page. ' +
        'In Next.js pass it from NEXT_PUBLIC_ATLAS_PUBLISHABLE_KEY (inlined at build) or read ATLAS_PUBLISHABLE_KEY on the server and pass it as a prop.',
    );
  }
}

/**
 * No publishable key. On a path mount (`frontendApi` a path on this origin, or an absolute URL with a path) the Frontend API itself says which
 * instance it serves, so ask it; anywhere else (or if it will not say) go inert and warn once.
 */
function AtlasProviderKeyless(props: AtlasProviderProps) {
  const mount = useMemo(() => {
    try {
      const base = resolveFrontendApi(props.frontendApi, { component: '<AtlasProvider>' });
      // Same-origin, a path on this origin, or any absolute Frontend API URL: the server names the instance from the path
      // mount or from the host (an instance's own Frontend API host), and answers 400 where it cannot (then the provider stays inert and warns).
      return base === '' || base.startsWith('/') || /^https?:\/\/[^/]+/.test(base) ? base.replace(/\/+$/, '') : null;
    } catch {
      return null;
    }
  }, [props.frontendApi]);
  const [discovered, setDiscovered] = useState<string | null>(null);
  const fetchImpl = props.fetchImpl;
  useEffect(() => {
    if (mount === null) return warnNoKey();
    let live = true;
    (fetchImpl ?? fetch)(`${mount}/v1/environment`, { headers: { accept: 'application/json' } })
      .then((r) => (r.ok ? r.json() : null))
      .then((body: { publishable_key?: unknown } | null) => {
        const key = typeof body?.publishable_key === 'string' ? body.publishable_key.trim() : '';
        if (!live) return;
        if (key) setDiscovered(key);
        else warnNoKey();
      })
      .catch(() => live && warnNoKey());
    return () => {
      live = false;
    };
  }, [mount, fetchImpl]);
  if (discovered) return <AtlasProviderLive {...props} publishableKey={discovered} />;
  return <AtlasContext.Provider value={INERT_VALUE}>{props.children}</AtlasContext.Provider>;
}

function AtlasProviderLive(props: AtlasProviderProps & { publishableKey: string }) {
  const { publishableKey, children, appearance, localization, locale } = props;
  // What the Frontend API is told the UI language is, so its error messages
  // match the components'.
  const requestLocale = locale ?? catalogLocale(localization);
  // Throws an AtlasConfigError at render for a missing/malformed value — the
  // old silent `?? ''` fallback sent every request to the app's own origin.
  const baseUrl = useMemo(
    () => resolveFrontendApi(props.frontendApi, { component: '<AtlasProvider>' }),
    [props.frontendApi],
  );
  // Development instances keep the session in a header where the browser blocks the cookie.
  const doFetch = useMemo(() => withDevBrowser(publishableKey, props.fetchImpl ?? fetch), [publishableKey, props.fetchImpl]);

  // Referral attribution: the app-wide options every FAPI client on the page
  // falls back to (set during render, so the first form already sees them).
  const referralConsent = useStableReferralConsent(props.referralConsent);
  useMemo(
    () => configureReferralCapture({ referral: props.referral, referralConsent }),
    [props.referral, referralConsent],
  );
  useMemo(() => configureAttribution(props.attribution), [props.attribution]);
  const referralKey = referralCacheKeyFor(baseUrl, publishableKey);

  const [status, setStatus] = useState<AuthStatus>('loading');
  const [user, setUser] = useState<AtlasUser | null>(null);
  const [session, setSession] = useState<AtlasSession | null>(null);
  const [sessions, setSessions] = useState<AtlasSessionResource[]>([]);
  const [claims, setClaims] = useState<SessionClaims | null>(null);
  const [memberships, setMemberships] = useState<AtlasOrganizationMembership[]>([]);
  // Filled from GET /v1/appearance (see the effect beside the dashboard design).
  // Read once: a server-fetched `initialState` seeds the first render, so the
  // server HTML and the hydrating client agree, and the browser skips the fetch.
  const [initial] = useState(() => {
    const state = props.initialState ?? {};
    // A server-fetched environment / appearance carries the referral config.
    if (state.environment) seedReferralConfig(referralKey, state.environment);
    if (state.appearance) seedReferralConfig(referralKey, state.appearance);
    return state;
  });
  const [instanceSettings, setInstanceSettings] = useState<InstanceSettings | null>(() =>
    initial.appearance ? instanceSettingsFrom(initial.appearance) : null,
  );
  const [environment, setEnvironment] = useState<unknown>(initial.environment ?? null);
  const [appearanceData, setAppearanceData] = useState<unknown>(initial.appearance ?? null);

  const cache = useRef(new TokenCache());
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastRefreshAt = useRef(0);
  // §R3.2 cross-tab session channel + refs the tab-propagation effect reads
  // without re-subscribing on every render.
  const channel = useRef<Channel | null>(null);
  const statusRef = useRef<AuthStatus>('loading');
  const reloadRef = useRef<() => Promise<boolean>>(() => Promise.resolve(false));
  // Sessions this browser signed out of (shared by every tab, per Frontend
  // API): never re-adopted from a still-valid refresh cookie, even when the
  // revoke did not reach the server — not by a reload, nor by a tab opened later.
  const tombstones = useRef<SessionTombstones | null>(null);
  if (!tombstones.current) {
    tombstones.current = new SessionTombstones({
      frontendApi: baseUrl,
      ...(props.tombstoneStore ? { store: props.tombstoneStore } : {}),
    });
  }
  const sessionIdRef = useRef<string | null>(null);
  // ATL-S-30 sign-out events: one notifier per provider; reasons are hinted by
  // the code path that is about to sign the tab out, and fired on the
  // signed_in → signed_out transition below.
  const notifier = useRef<SignOutNotifier | null>(null);
  if (!notifier.current) notifier.current = new SignOutNotifier();

  /**
   * Captured synchronously during the first render (not in an effect) so it is
   * already in context before <SignIn> reads it — a needs_second_factor redirect
   * carries a status but no ticket, and that is what the 2FA resume seeds from.
   */
  const [pendingAttempt] = useState<{ id: string; status: string; policyToken?: string } | null>(() => {
    if (!hasBrowserUrl()) return null;
    const result = readRedirectResult(window.location.search);
    return result?.status && !result.ticket
      ? { id: result.attemptId, status: result.status, ...(result.policyToken ? { policyToken: result.policyToken } : {}) }
      : null;
  });

  const call = useCallback(
    async (path: string, init?: RequestInit) => {
      const response = await doFetch(`${baseUrl}${path}`, {
        ...init,
        // Cookies carry the session; a fetch without this looks identical to
        // being signed out.
        credentials: 'include',
        headers: {
          'x-publishable-key': publishableKey,
          // Names this SDK so the Frontend API can flag a version with a known bug.
          [SDK_HEADER]: sdkHeaderValue(ATLAS_REACT_SDK),
          // The sid-bound token from `__atlas_csrf` (when the instance set it) on state-changing calls, as `FapiClient` does.
          ...csrfHeadersFor(init?.method, publishableKey),
          ...(init?.body ? { 'content-type': 'application/json' } : {}),
          ...init?.headers,
        },
      });
      reportSdkAdvisory(response, ATLAS_REACT_SDK);
      return response;
    },
    [baseUrl, doFetch, publishableKey],
  );

  const applyToken = useCallback((jwt: string, sessionId: string) => {
    // A refresh that was in flight when the user signed out must not put the
    // signed-out session's token back.
    if (tombstones.current?.has(sessionId)) return;
    const expiresAt = readExpiry(jwt);
    if (!expiresAt) return;

    cache.current.set({ jwt, expiresAt, sessionId });
    setClaims(decodeClaims(jwt));
  }, []);

  const reload = useCallback(async (fallbackReason?: SignOutReason): Promise<boolean> => {
    try {
      // A custom tombstone store may answer asynchronously: never decide whether
      // to adopt a session before it has (settled at once for localStorage).
      await tombstones.current?.ready;
      const response = await call('/v1/client');
      if (!response.ok) throw new Error('boot failed');

      const body = (await response.json()) as {
        session: AtlasSession | null;
        sessions?: AtlasSessionResource[];
        user: AtlasUser | null;
        jwt?: string;
        organization_memberships?: AtlasOrganizationMembership[];
      };

      const tombstoned = body.session ? tombstones.current?.has(body.session.id) : false;
      if (tombstoned && body.session) {
        // The browser still holds a refresh cookie for a session this tab signed
        // out of (the revoke never landed). Stay signed out, and try the revoke
        // again in the background — when it lands the server clears the cookies
        // (or promotes a parked account, which the next re-check adopts), and
        // the tombstone has done its job.
        const staleId = body.session.id;
        void revokeSession(call, staleId, { retries: 0 }).then((outcome) => {
          if (outcome.revoked) tombstones.current?.remove(staleId);
        });
      }

      if (!body.session || !body.user || tombstoned) {
        // Why we are signed out, when we were signed in: a path that already
        // said (this tab, another tab) wins; otherwise the server's reason.
        if (sessionIdRef.current) {
          const fromServer = signOutReasonFromClient(body);
          notifier.current?.expect(
            tombstoned ? 'other_tab' : fromServer === 'unknown' && fallbackReason ? fallbackReason : fromServer,
          );
        }
        sessionIdRef.current = null;
        cache.current.clear();
        setStatus('signed_out');
        setUser(null);
        setSession(null);
        setSessions([]);
        setClaims(null);
        setMemberships([]);
        return false;
      }

      sessionIdRef.current = body.session.id;
      // Still (or newly) signed in: a hint from a signal that did not sign us
      // out must not be reported by a later, unrelated sign-out.
      notifier.current?.clear();
      setUser(body.user);
      setSession(body.session);
      // §L1 the multi-session list, active first. Older servers omit it; fall
      // back to a one-element list built from the active session + user.
      setSessions(
        body.sessions ?? [
          {
            object: 'session',
            id: body.session.id,
            status: body.session.status,
            last_active_organization_id: body.session.last_active_organization_id,
            user: body.user,
          },
        ],
      );
      setMemberships(body.organization_memberships ?? []);
      if (body.jwt) applyToken(body.jwt, body.session.id);
      setStatus('signed_in');
      return true;
    } catch {
      /**
       * A failed boot is NOT signed-out. Rendering a sign-in form because the
       * network hiccuped throws away a perfectly good session and makes the
       * user re-authenticate for no reason.
       */
      setStatus((current) => (current === 'loading' ? 'signed_out' : current));
      return false;
    }
  }, [applyToken, call]);

  const refresh = useCallback(async () => {
    const current = cache.current.peek();
    if (!current) return;
    lastRefreshAt.current = Date.now();

    try {
      // One network refresh across every tab of this app; the others adopt the
      // winner's token from the channel.
      const token = await coordinatedRefresh(`session:${publishableKey}`, async () => {
        const response = await call(`/v1/client/sessions/${current.sessionId}/tokens`, {
          method: 'POST',
        });
        if (!response.ok) {
          const body = await response.json().catch(() => null);
          throw Object.assign(new Error('refresh failed'), { status: response.status, body });
        }
        const body = (await response.json()) as { jwt: string; session_id: string };
        const expiresAt = readExpiry(body.jwt);
        return expiresAt ? { jwt: body.jwt, expiresAt, sessionId: body.session_id } : null;
      });
      if (!token || token.sessionId !== current.sessionId) throw new Error('refresh failed');
      applyToken(token.jwt, token.sessionId);
    } catch (err) {
      // The session may genuinely be gone. Re-boot rather than guess; if that
      // ends the session, say why (the server's reason wins over ours).
      const { status, body } = err as { status?: number; body?: unknown };
      await reload(signOutReasonFromRefresh(status ?? null, body));
    }
  }, [applyToken, call, reload, publishableKey]);

  /** §7.4: proactive, jittered refresh scheduled from the token's own expiry. */
  useEffect(() => {
    if (status !== 'signed_in') return;
    const token = cache.current.peek();
    if (!token) return;

    // A token already inside its lead window (a failed refresh re-booted into the same near-expiry token, or a very
    // short lifetime) reschedules at once, so keep proactive refreshes apart: never a hot loop of requests and token writes.
    const now = Date.now();
    const delay = Math.max(msUntilRefresh({ token, now }), lastRefreshAt.current + MIN_REFRESH_GAP_MS - now);
    timer.current = setTimeout(() => void refresh(), delay);

    return () => {
      if (timer.current) clearTimeout(timer.current);
    };
  }, [status, claims, refresh]);

  const keepAlive = props.keepSessionAlive !== false;
  useEffect(() => {
    if (!keepAlive || status !== 'signed_in' || !hasBrowserUrl()) return;
    // No hidden->visible gating: a throttled background tab lets the 60 s token
    // lapse, and the wake that brings it back is exactly when to renew it.
    return onWake(() => {
      const token = cache.current.peek();
      if (token && token.expiresAt - Date.now() <= REFRESH_LEAD_MS) void refresh();
    });
  }, [keepAlive, status, refresh]);

  /** §R3.2 tell sibling tabs that auth changed here, so they re-check. */
  const announceSessionChange = useCallback((signedOut?: string[]) => {
    const message: SessionSignal = signedOut?.length
      ? { type: SESSION_SIGNAL, signedOut }
      : { type: SESSION_SIGNAL };
    channel.current?.post(message);
  }, []);
  const broadcastSessionChange = useCallback(() => announceSessionChange(), [announceSessionChange]);

  // Keep refs current for the once-mounted tab-propagation effect below, so it
  // reads live `status`/`reload` without re-subscribing every render.
  useEffect(() => {
    statusRef.current = status;
  }, [status]);
  useEffect(() => {
    reloadRef.current = reload;
  }, [reload]);

  /**
   * §R3.2 cross-tab + on-focus session propagation — THE stranded-tab fix.
   *
   * A redirect sign-in (or one that completes in a popup/new tab, like the
   * Google button's fallback) leaves the tab that STARTED it sitting on the
   * sign-in form, because nothing tells it a session now exists. Two signals
   * close that gap:
   *   - a BroadcastChannel (with a localStorage fallback) message that a
   *     signing-in/out tab posts, which sibling tabs answer by re-booting from
   *     the shared cookies;
   *   - a visibility/focus listener, so a tab the user simply returns to
   *     re-checks even when no channel is available (Safari private mode) or the
   *     message was missed. It re-checks only when NOT already signed in, so a
   *     focused signed-in tab never reloads on every alt-tab.
   *
   * `reload()` never broadcasts, so a received signal cannot loop.
   */
  useEffect(() => {
    if (!hasBrowserUrl()) return;
    const ch = bestChannel('atlas-session');
    channel.current = ch;
    const unsub = ch?.subscribe((msg) => {
      const signal = msg as Partial<SessionSignal> | null;
      if (signal?.type !== SESSION_SIGNAL) return;
      // Learn the sessions a sibling signed out of BEFORE re-checking, so this
      // tab cannot re-adopt one from a refresh cookie the revoke did not clear.
      if (Array.isArray(signal.signedOut)) {
        const ids = signal.signedOut.filter((id): id is string => typeof id === 'string');
        tombstones.current?.add(...ids);
        if (sessionIdRef.current && ids.includes(sessionIdRef.current)) {
          notifier.current?.expect('other_tab');
          cache.current.clear();
        }
      }
      void reloadRef.current();
    });
    // Another tab signed out of THIS session (its tombstone reached the shared
    // store before, or without, its broadcast): drop the token and re-check.
    const unsubTombstones = tombstones.current?.subscribe((ids) => {
      if (sessionIdRef.current && ids.includes(sessionIdRef.current)) {
        notifier.current?.expect('other_tab');
        cache.current.clear();
        void reloadRef.current();
      }
    });
    const onVisible = () => {
      if (document.visibilityState === 'visible' && statusRef.current !== 'signed_in') {
        void reloadRef.current();
      }
    };
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('focus', onVisible);
    return () => {
      unsub?.();
      unsubTombstones?.();
      ch?.close();
      channel.current = null;
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('focus', onVisible);
    };
  }, []);

  /**
   * §6.3 step 3: complete a redirect-based sign-in. An OAuth or hosted-page flow
   * lands back here with a one-time ticket in the URL; exchange it for cookies,
   * scrub the URL so a reload can't replay it, THEN boot. A redirect that only
   * carries a `__atlas_status` (a second factor is still owed) has no ticket, so
   * nothing is exchanged and the app boots signed-out — exactly as intended.
   *
   * §oauth popup mode: this page may also be running INSIDE the sign-in popup.
   *   - As the landing of a popup whose opener was severed by a
   *     Cross-Origin-Opener-Policy (`#atlas_popup_result=…`): relay the result
   *     to the opener over BroadcastChannel and close. If no opener takes it
   *     (its tab is gone), finish the sign-in here like a redirect.
   *   - After finishing a sign-in here (the redirect flow ran in the popup): tell
   *     the waiting opener and close the popup.
   */
  useEffect(() => {
    const fromUrl = hasBrowserUrl() ? readRedirectResult(window.location.search) : null;

    void (async () => {
      let result: RedirectResult | null = fromUrl;
      const landing = hasBrowserUrl() ? await completeOAuthPopupLanding().catch(() => null) : null;
      if (landing && !landing.delivered) {
        const outcome = mapOAuthPopupPayload(landing.payload);
        if (outcome?.ticket && outcome.attemptId) {
          result = { attemptId: outcome.attemptId, ticket: outcome.ticket };
        } else if (outcome?.continuationUrl) {
          // A second factor / connect / provider error: the redirect flow's page.
          window.location.replace(outcome.continuationUrl);
          return;
        }
      }
      let exchanged = false;
      let journeyUrl: string | null = null;
      if (result?.ticket) {
        const response = await call('/v1/client/tickets/exchange', {
          method: 'POST',
          body: JSON.stringify({ attempt_id: result.attemptId, ticket: result.ticket }),
        }).catch(() => undefined);
        exchanged = !!response?.ok;
        journeyUrl = await journeyRedirectFrom(response);
      }
      if (fromUrl && hasBrowserUrl()) {
        window.history.replaceState({}, document.title, stripRedirectParams(window.location.href));
      }
      markAtlasReady(await reload());
      // §R3.2 if this was the tab that completed a sign-in, wake any sibling tab
      // (e.g. the one that opened the Google window) so it leaves the form too.
      if (result?.ticket) announceSessionChange();
      // Signed in inside the Atlas popup: hand back to the opener and close.
      if (exchanged) void closeOAuthPopupAfterSignIn();
      // The sign-in journey names where to go next (not inside a popup, which closes itself).
      if (journeyUrl && hasBrowserUrl() && !window.opener) window.location.assign(journeyUrl);
    })();
    // Runs once on mount (empty deps): the redirect is handled exactly once, and
    // re-running would only re-read an already-scrubbed URL. `reload`/`call` are
    // stable across renders.
  }, []);

  const getToken = useCallback(
    async (options?: GetTokenOptions) => {
      if (options?.for && options.atlasIdAccessToken) {
        // A Sign in with Atlas user who is not on this instance: the token is
        // minted from their Atlas ID access token, with no session.
        return (
          (
            await getAtlasIdIntegrationToken(fapiClientRef.current!, options.for, options.atlasIdAccessToken, {
              dpop: options.dpop,
              audience: options.audience,
              cbid: options.cbid,
              audienceParams: options.audienceParams,
            })
          )?.jwt ??
          null
        );
      }
      if (options?.for) {
        // An integration token for the current session; minted fresh (never
        // cached): short-lived and handed to the integrated service once.
        const sessionId = cache.current.peek()?.sessionId ?? sessionIdRef.current;
        if (!sessionId) return null;
        return (
          (
            await getIntegrationToken(fapiClientRef.current!, sessionId, options.for, {
              spaceId: options.spaceId,
              audience: options.audience,
              cbid: options.cbid,
              audienceParams: options.audienceParams,
            })
          )?.jwt ?? null
        );
      }
      if (options?.template) {
        // A named-template token for the current session; minted fresh (never
        // cached): it is short-lived and usually handed to a third party once.
        const sessionId = cache.current.peek()?.sessionId ?? sessionIdRef.current;
        if (!sessionId) return null;
        return (await getTemplateToken(fapiClientRef.current!, sessionId, options.template))?.jwt ?? null;
      }
      // Never answer null while the first boot is still running: wait for it (10 s cap).
      if (statusRef.current === 'loading') {
        let timer: ReturnType<typeof setTimeout> | undefined;
        await Promise.race([
          atlasReady(),
          new Promise((resolve) => (timer = setTimeout(resolve, 10_000))),
        ]);
        if (timer) clearTimeout(timer);
      }
      // A 5s skew so a token that would die inside the caller's request is
      // refreshed first rather than handed over.
      const usable = options?.skipCache ? null : cache.current.get(5_000);
      if (usable) return usable.jwt;

      await refresh();
      return cache.current.get(5_000)?.jwt ?? null;
    },
    [refresh],
  );

  /**
   * The FAPI client for the token-vault read. Reuses the exact same
   * credentials-and-publishable-key request `call` makes, so the browser sends
   * one consistent shape and the framework-agnostic `@atlasauth/js` helper is the
   * single implementation the React SDK surfaces.
   */
  const fapiClient = useMemo(
    () => new FapiClient({ publishableKey, baseUrl, fetchImpl: doFetch, locale: requestLocale, sdk: ATLAS_REACT_SDK }),
    [publishableKey, baseUrl, doFetch, requestLocale],
  );
  const fapiClientRef = useRef(fapiClient);
  fapiClientRef.current = fapiClient;

  // ADM-08 marketing attribution: capture the campaign parameters the visitor
  // arrived with (instance setting + consent decide; a no-op otherwise), and send
  // them for the user once they are signed in. The server only attributes a newly
  // created user, so a returning user is untouched.
  useEffect(() => {
    void captureMarketing(fapiClient).catch(() => undefined);
  }, [fapiClient]);
  useEffect(() => {
    if (status === 'signed_in') void flushMarketing(fapiClient).catch(() => undefined);
  }, [status, fapiClient]);

  const getProviderToken = useCallback(
    (provider: string) => fetchProviderToken(fapiClient, provider),
    [fapiClient],
  );

  const signOut = useCallback(
    async (options?: SignOutOptions): Promise<SignOutResult> => {
      // The session to end: from the token cache, else the booted session, else
      // (no state yet — e.g. called before boot finished) whatever session the
      // browser's cookies carry. The revoke route works from the cookies, so a
      // missing in-memory token never skips the server-side sign-out.
      let sessionId = cache.current.peek()?.sessionId ?? sessionIdRef.current;
      let outcome: RevokeSessionOutcome = { revoked: true, status: 200 };
      if (!sessionId) {
        try {
          const response = await call('/v1/client');
          if (!response.ok) throw new Error('boot failed');
          const body = (await response.json()) as { session?: { id?: string } | null };
          sessionId = body.session?.id ?? null;
        } catch {
          outcome = { revoked: false, status: 0 };
        }
      }
      notifier.current?.expect('user');
      if (sessionId) {
        // Remember it first: from here on nothing in this tab may re-adopt it.
        tombstones.current?.add(sessionId);
        outcome = await revokeSession(call, sessionId, {
          ...(options?.returnUrl ? { returnUrl: options.returnUrl } : {}),
          ...(options?.samlLogoutRedirectUrl ? { samlLogoutRedirectUrl: options.samlLogoutRedirectUrl } : {}),
        });
        // OIDC Front-Channel Logout: let the apps signed in through this session
        // clear theirs in this browser (hidden iframes, capped at 5 s). Best-effort.
        if (options?.frontchannel !== false) await runFrontChannelLogoutFromResponse(outcome.response);
      }

      sessionIdRef.current = null;
      cache.current.clear();
      setStatus('signed_out');
      setUser(null);
      setSession(null);
      setSessions([]);
      setClaims(null);
      setMemberships([]);

      // §L1 the server promoted another account signed in on this browser: adopt
      // it deliberately (the revoke response already set its cookies).
      if (outcome.activeSessionId && !tombstones.current?.has(outcome.activeSessionId)) {
        await reload();
      }

      // §R3.2 sign every sibling tab out too, so a shared device doesn't leave a
      // live-looking session in another tab after the user signed out here.
      announceSessionChange(sessionId ? [sessionId] : undefined);

      if (!outcome.revoked && options?.strict) {
        throw new SignOutError(sessionId ?? '', outcome.status);
      }
      // Upstream (RP-initiated) logout: signed out locally, now end the upstream
      // provider's session too — unless the app handles it itself.
      // A browser follows one logout redirect: the upstream provider's first
      // (it has no server-to-server fallback), else SAML Single Logout — not
      // when another account was promoted (the user is still signed in here).
      const followedUpstream =
        outcome.upstreamLogoutUrl && options?.upstreamLogout !== false
          ? followUpstreamLogout(outcome.upstreamLogoutUrl)
          : false;
      if (
        !followedUpstream &&
        outcome.samlLogoutUrl &&
        options?.samlLogout !== false &&
        !outcome.activeSessionId &&
        typeof window !== 'undefined' &&
        typeof window.location?.assign === 'function'
      ) {
        window.location.assign(outcome.samlLogoutUrl);
      }
      return {
        revoked: outcome.revoked,
        ...(outcome.activeSessionId ? { activeSessionId: outcome.activeSessionId } : {}),
        ...(outcome.upstreamLogoutUrl ? { upstreamLogoutUrl: outcome.upstreamLogoutUrl } : {}),
        ...(outcome.samlLogoutUrl ? { samlLogoutUrl: outcome.samlLogoutUrl } : {}),
      };
    },
    [announceSessionChange, call, reload],
  );

  const setActiveOrganization = useCallback(
    async (organizationId: string | null) => {
      const current = cache.current.peek();
      if (!current) return;

      const response = await call(`/v1/client/sessions/${current.sessionId}/touch`, {
        method: 'POST',
        body: JSON.stringify({ active_organization_id: organizationId }),
      });
      if (!response.ok) {
        // An org that needs a fresh second factor (policy `require_step_up`): let the caller step up and retry.
        const needsStepUp = await orgStepUpErrorFromResponse(response);
        if (needsStepUp) throw needsStepUp;
        return;
      }

      const body = (await response.json()) as { jwt: string };
      // The new token carries the new org claims; re-boot would work too but
      // costs a round trip for information already in hand.
      applyToken(body.jwt, current.sessionId);
      await reload();
      // §R3.2 the active org is session state other tabs reflect — nudge them.
      announceSessionChange();
    },
    [announceSessionChange, applyToken, call, reload],
  );

  const setActiveSession = useCallback(
    async (target: string | { id: string }) => {
      const id = typeof target === 'string' ? target : target.id;
      const response = await call(`/v1/client/sessions/${id}/set_active`, { method: 'POST' });
      if (!response.ok) return;
      const body = (await response.json()) as { jwt?: string; id?: string };
      // The response mints the newly-active session's JWT; apply it before the
      // re-boot so an immediate getToken() already reflects the switch.
      if (body.jwt && body.id) applyToken(body.jwt, body.id);
      await reload();
      // §R3.2 the active account is session state other tabs reflect — nudge them.
      announceSessionChange();
    },
    [announceSessionChange, applyToken, call, reload],
  );

  const endImpersonation = useCallback(async (): Promise<EndImpersonationResult> => {
    const sessionId = cache.current.peek()?.sessionId ?? sessionIdRef.current;
    if (!sessionId) return { ended: false, resumed: false, status: 0 };
    const outcome = await endImpersonationRequest(call, sessionId);
    if (!outcome.ended) return outcome;
    // The impersonation session is over: never re-adopt it from a stale cookie.
    tombstones.current?.add(sessionId);
    if (outcome.activeSessionId && outcome.jwt) {
      applyToken(outcome.jwt, outcome.activeSessionId);
    } else if (!outcome.activeSessionId) {
      notifier.current?.expect('user');
    }
    await reload();
    announceSessionChange([sessionId]);
    return outcome;
  }, [announceSessionChange, applyToken, call, reload]);

  const catalog = useMemo(() => {
    // A built-in language bundle, then the app's own overrides key by key.
    const base = locale ? resolveLocale(locale) : undefined;
    if (locale && !base) warnUnknownLocale(locale);
    if (!base && !localization) return EN_US;
    return withFallback({ ...(base as unknown as Catalog | undefined), ...localization });
  }, [locale, localization]);

  const errorCatalog = useMemo<Catalog>(() => {
    const base = locale ? resolveLocale(locale) : undefined;
    if (!locale && !localization) return EN_US;
    return { ...(base as unknown as Catalog | undefined), ...localization };
  }, [locale, localization]);

  // §onSignedIn: fire once on a genuine signed_out → signed_in transition (a NEW
  // sign-in, including the post-popup re-boot), never on a cached-boot load. Uses
  // a ref for the callback so a new function identity each render can't re-fire it.
  const onSignedInRef = useRef(props.onSignedIn);
  onSignedInRef.current = props.onSignedIn;
  const prevStatusRef = useRef<AuthStatus>('loading');
  // ATL-S-30 the session that was signed in, for the sign-out event.
  const lastSessionRef = useRef<string | null>(null);
  useEffect(() => {
    const was = prevStatusRef.current;
    prevStatusRef.current = status;
    if (was === 'signed_out' && status === 'signed_in' && user) {
      onSignedInRef.current?.(user);
    }
    if (status === 'signed_in') lastSessionRef.current = session?.id ?? lastSessionRef.current;
    if (was === 'signed_in' && status === 'signed_out') {
      const ended = lastSessionRef.current;
      lastSessionRef.current = null;
      notifier.current?.signedOut(ended);
      resetAtlasReady();
      markAtlasReady(false);
    }
  }, [status, user, session]);

  // `<AtlasProvider onSignOut>`: through a ref, so a new function each render
  // neither re-subscribes nor fires twice.
  const onSignOutRef = useRef(props.onSignOut);
  onSignOutRef.current = props.onSignOut;
  useEffect(() => notifier.current!.subscribe((event) => onSignOutRef.current?.(event)), []);
  const addSignOutListener = useCallback(
    (listener: SignOutListener) => notifier.current!.subscribe(listener),
    [],
  );

  const environmentRequest = useRef<Promise<unknown> | null>(
    initial.environment ? Promise.resolve(initial.environment) : null,
  );
  const loadEnvironment = useCallback((): Promise<unknown> => {
    if (!environmentRequest.current) {
      environmentRequest.current = call('/v1/client/environment')
        .then(async (response) => {
          if (!response.ok) return null;
          const fresh = (await response.json()) as unknown;
          rememberEnvironment(publishableKey, fresh);
          return fresh;
        })
        .catch(() => null)
        // When Atlas cannot be reached, draw from the last environment this browser saw.
        .then((body) => body ?? lastGoodEnvironment(publishableKey))
        .then((body) => {
          // A failure is not cached, so a later mount can try again.
          if (body) seedReferralConfig(referralKey, body);
          if (body) setEnvironment(body);
          else environmentRequest.current = null;
          return body;
        });
    }
    return environmentRequest.current;
  }, [call, referralKey, publishableKey]);

  const userWithEmail = useMemo(() => withClaimEmail(user, claims), [user, claims]);

  const value = useMemo<AtlasContextValue>(
    () => ({
      publishableKey,
      frontendApi: baseUrl,
      oauthMode: props.oauthMode,
      status,
      serverRendered: props.initialState !== undefined,
      user: userWithEmail,
      session,
      sessions,
      claims,
      memberships,
      appearance,
      instanceSettings,
      environment,
      appearanceData,
      loadEnvironment,
      catalog,
      errorCatalog,
      locale: requestLocale,
      pendingAttempt,
      getToken,
      addSignOutListener,
      getProviderToken,
      signOut,
      broadcastSessionChange,
      setActiveOrganization,
      setActiveSession,
      endImpersonation,
      reload,
    }),
    [
      appearance,
      instanceSettings,
      environment,
      appearanceData,
      loadEnvironment,
      baseUrl,
      broadcastSessionChange,
      publishableKey,
      props.oauthMode,
      catalog,
      errorCatalog,
      requestLocale,
      claims,
      getToken,
      addSignOutListener,
      getProviderToken,
      memberships,
      pendingAttempt,
      reload,
      session,
      sessions,
      setActiveOrganization,
      setActiveSession,
      endImpersonation,
      signOut,
      status,
      userWithEmail,
      props.initialState,
    ],
  );

  // The imperative compat helpers (`nextAuthSignOut()`, `getSupabaseUserCompat()`,
  // …) act on the mounted provider without a hook: publish its state to them.
  useEffect(() => {
    publishActiveAtlas(value);
  }, [value]);
  useEffect(() => () => publishActiveAtlas(null), []);
  const integrationsKey = JSON.stringify(props.integrations ?? null);
  useEffect(() => {
    setIntegrations(props.integrations ?? null);
    return () => setIntegrations(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- keyed by content: an inline array literal must not re-register every render
  }, [integrationsKey]);

  /**
   * The design configured in the Atlas dashboard, from `GET /v1/appearance`.
   * Best-effort: a failure (older server, network) leaves it null and the
   * components render exactly as before. Skipped when the app opted out.
   */
  const wantsInstanceDesign = appearance?.instanceDesign !== false;
  const [instanceDesign, setInstanceDesign] = useState<InstanceDesign | null>(() =>
    initial.appearance && wantsInstanceDesign ? instanceDesignFrom(initial.appearance) : null,
  );
  useEffect(() => {
    // Already in hand from the server: nothing to fetch.
    if (initial.appearance) return;
    let alive = true;
    void (async () => {
      try {
        const response = await call('/v1/appearance');
        if (!response.ok) return;
        const body: unknown = await response.json();
        if (!alive) return;
        // The sign-in / sign-up settings (captcha, fields, consent) are read even
        // when the app opted out of the dashboard DESIGN: they are behaviour, not
        // styling, and the server enforces them either way.
        setAppearanceData(body);
        // Carries the referral config too: the forms need no second request.
        seedReferralConfig(referralKey, body);
        setInstanceSettings(instanceSettingsFrom(body));
        if (wantsInstanceDesign) setInstanceDesign(instanceDesignFrom(body));
      } catch {
        // No dashboard design / default settings are the safe fallback.
      }
    })();
    return () => {
      alive = false;
    };
  }, [call, wantsInstanceDesign, initial, referralKey]);

  const rendered = useMemo(
    () => renderAppearance(appearance, instanceDesign, { frontendApi: baseUrl }),
    [appearance, instanceDesign, baseUrl],
  );
  const style = rendered.style as React.CSSProperties;

  // React Native has no <style>/<link>/<div> host elements: rendering one crashes the app.
  if ((props.host ?? (isReactNative() ? 'native' : 'dom')) === 'native') return <AtlasContext.Provider value={value}>{children}</AtlasContext.Provider>;

  return (
    <AtlasContext.Provider value={value}>
      {/*
        §10.3 base component styles, rendered in the provider's own output so
        they are present in the SERVER HTML (no SSR flash of unstyled content)
        AND on the client — the prebuilt components are styled on first paint
        with no stylesheet import. Rendering it (rather than a client-only
        effect) is what makes SSR zero-FOUC. `.atlas-root`-scoped + token-driven,
        so customer CSS / appearance.elements still layer on top. A stable id
        lets `injectAtlasStyles()` (exported for manual use) no-op when present.
      */}
      <style id={ATLAS_STYLE_ELEMENT_ID} dangerouslySetInnerHTML={{ __html: ATLAS_STYLES_CSS }} />
      {/*
        The design stylesheet: custom properties only, compiled client-side from
        validated settings (never the raw text of a prop or a response), scoped
        to `.atlas-root[data-atlas-design="<key>"]` so two providers with
        different designs cannot collide. Rendered in the provider's output like
        the base styles, so a code-level preset/design is in the SERVER HTML.
      */}
      {rendered.css ? (
        <style data-atlas-design={rendered.key} dangerouslySetInnerHTML={{ __html: rendered.css }} />
      ) : null}
      {/*
        Connection hints, in the server HTML: open the connection to the Frontend
        API early, and start downloading Google's sign-in script before the
        component asks for it when the instance uses native Google sign-in.
      */}
      <link rel="preconnect" href={baseUrl} crossOrigin="use-credentials" />
      {usesNativeGoogleEnv(environment) ? <link rel="preload" as="script" href={GSI_SCRIPT_URL} /> : null}
      {rendered.fontStylesheets.map((href) => (
        <link key={href} rel="stylesheet" href={href} data-atlas-font="" />
      ))}
      {/* Tokens land as CSS variables on a host-DOM element — no iframe. */}
      <div
        {...rendered.attributes}
        className={classFor('root', appearance, 'atlas-root')}
        dir={localeDirection(requestLocale)}
        style={style}
      >
        {children}
      </div>
    </AtlasContext.Provider>
  );
}

/** True in React Native (Expo, bare RN), where `window` exists but has no DOM. The fallback when `host` is not set. */
export function isReactNative(): boolean {
  return typeof navigator !== 'undefined' && navigator.product === 'ReactNative';
}

/** A real browser page: `window.location` and `document` exist (not SSR, not React Native). */
function hasBrowserUrl(): boolean {
  return typeof document !== 'undefined' && typeof window !== 'undefined' && !!window.location;
}

export function useAtlas(): AtlasContextValue {
  const value = useContext(AtlasContext);
  if (!value) {
    /**
     * A thrown error rather than a null-ish default. A hook returning
     * `{ user: null }` outside the provider is indistinguishable from a
     * signed-out user, and the developer spends an afternoon on it.
     */
    throw new Error('Atlas hooks must be used inside <AtlasProvider>.');
  }
  return value;
}

const warnedLocales = new Set<string>();
function warnUnknownLocale(locale: string): void {
  if (warnedLocales.has(locale) || typeof console === 'undefined') return;
  warnedLocales.add(locale);
  console.warn(`[Atlas] No built-in strings for locale "${locale}"; falling back to English.`);
}

function decodeClaims(jwt: string): SessionClaims | null {
  const parts = jwt.split('.');
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(atob(parts[1]!.replace(/-/g, '+').replace(/_/g, '/'))) as SessionClaims;
  } catch {
    return null;
  }
}

const GSI_SCRIPT_URL = 'https://accounts.google.com/gsi/client';

/** Whether the environment lists Google as a native (GSI) provider with a client id. */
function usesNativeGoogleEnv(environment: unknown): boolean {
  const providers = (environment as { social_providers?: unknown } | null)?.social_providers;
  if (!Array.isArray(providers)) return false;
  return providers.some((p) => {
    const entry = p as { provider?: unknown; native?: unknown; mode?: unknown; client_id?: unknown; allow_sign_in?: unknown } | null;
    return (
      entry?.provider === 'google' &&
      entry.native === true &&
      entry.mode !== 'redirect' &&
      entry.allow_sign_in !== false &&
      typeof entry.client_id === 'string' &&
      entry.client_id !== ''
    );
  });
}
