/**
 * Native session for Capacitor.
 *
 * A thin wiring of the framework-agnostic {@link NativeSessionManager} from
 * `@atlasauth/js` to this package's {@link TokenStore}. The core manager owns the
 * exchange / refresh / rotation logic; this file's only job is to PERSIST each
 * rotated session into the store (so the rotating refresh token survives an app
 * restart) and to rehydrate the manager from it on boot.
 *
 * The whole session is stored as one JSON string under the store's single slot —
 * the refresh token (which rotates and must survive a restart) alongside the
 * session id the refresh call needs and the current JWT. Give the native session
 * its OWN store/key, separate from any other value the app keeps.
 */

import {
  NativeSessionManager,
  parseNativeSession,
  resolveFrontendApi,
  serializeNativeSession,
  type NativeSession,
  type NativeSessionManagerOptions,
} from '@atlasauth/js';
import { createInMemoryTokenStore, type TokenStore } from './token-store';

export interface NativeSessionConfig {
  /** The instance's FAPI origin, e.g. `https://fapi.acme.atlasauth.net`. */
  frontendApi: string;
  /** The publishable key — sent on the refresh call and in `authHeaders()`. */
  publishableKey: string;
  /** The first-party OAuth client id (for a later in-manager exchange). */
  clientId?: string;
  /**
   * Where the rotated session is persisted. Defaults to a NON-persistent
   * in-memory store — ship a `@capacitor/preferences` (or secure-storage) store
   * (see {@link TokenStore}) in production.
   */
  storage?: TokenStore;
  /** Injectable for tests; defaults to the platform `fetch`. */
  fetchImpl?: typeof fetch;
  /** Injectable clock, epoch ms. Defaults to `Date.now`. */
  now?: () => number;
  /**
   * Asked before a session is adopted from the store on boot, and before a
   * (rotated) session is persisted. Return true for a session the app signed
   * out of: it is not seeded (and is cleared from the store), nor written back
   * by a refresh that was still in flight at sign-out. `createAtlasCapacitor`
   * wires this to its `SignOutGuard`.
   */
  refuse?: (session: NativeSession) => boolean;
  /** Told why a refresh did not rotate the session: `ended: true` = signed out for good, `false` = keep it and retry. */
  onRefreshFailure?: NativeSessionManagerOptions['onRefreshFailure'];
}

/**
 * Build a {@link NativeSessionManager} wired to a Capacitor token store.
 *
 * Async because the store may be async: it reads whatever session the store
 * holds and seeds the manager with it, so a returning user is signed in before
 * the first request. Thereafter every rotation is written straight back to the
 * store via the manager's `persist` hook.
 */
export async function createNativeSessionManager(
  config: NativeSessionConfig,
): Promise<NativeSessionManager> {
  // A native app has no origin of its own, so "same-origin" / a bare path is
  // refused along with a missing value.
  const baseUrl = resolveFrontendApi(config.frontendApi, {
    component: 'createNativeSessionManager()',
    allowSameOrigin: false,
  });
  const storage = config.storage ?? createInMemoryTokenStore();
  let initial = parseNativeSession(await storage.getToken()) ?? undefined;
  if (initial && config.refuse?.(initial)) {
    // A session this app signed out of (the clear never landed, or a refresh
    // in flight at sign-out wrote it back): boot signed out.
    initial = undefined;
    await Promise.resolve()
      .then(() => storage.clearToken())
      .catch(() => undefined);
  }

  return new NativeSessionManager({
    baseUrl,
    publishableKey: config.publishableKey,
    clientId: config.clientId,
    initial,
    fetchImpl: config.fetchImpl,
    now: config.now,
    onRefreshFailure: config.onRefreshFailure,
    // The manager calls this on every set/rotate; persist the fresh session so
    // the rotated refresh token survives an app restart. Fire-and-forget — the
    // store may be async, and a write failure must not break the live session.
    persist: (session: NativeSession) => {
      if (config.refuse?.(session)) return;
      void Promise.resolve(storage.setToken(serializeNativeSession(session))).catch(
        () => undefined,
      );
    },
  });
}

/** Clear the persisted native session (sign-out). */
export async function clearNativeSession(storage: TokenStore): Promise<void> {
  await storage.clearToken();
}

export {
  NativeSessionManager,
  exchangeForSession,
  refreshNativeSession,
  refreshNativeSessionResult,
  type NativeSession,
  type NativeRefreshResult,
  type NativeSessionManagerOptions,
} from '@atlasauth/js';
