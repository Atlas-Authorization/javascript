/**
 * Native session for a Chrome / MV3 extension.
 *
 * A thin wiring of the framework-agnostic {@link NativeSessionManager} from
 * `@atlasauth/js` to this package's {@link TokenStore} over `chrome.storage`.
 * The core manager owns the exchange/refresh/rotation; this file persists each
 * rotated session into `chrome.storage.local` (so the rotating refresh token
 * survives the service worker being torn down AND is readable from every
 * extension surface) and rehydrates the manager from it on each cold start.
 *
 * The whole session is stored as one JSON string under its OWN key, separate
 * from {@link StorageCache}'s session-token slot, so the two coexist.
 */

import {
  NativeSessionManager,
  type NativeSessionManagerOptions,
  parseNativeSession,
  resolveFrontendApi,
  serializeNativeSession,
  type NativeSession,
} from '@atlasauth/js';
import { StorageCache, type TokenStore } from './storage';

/** The `chrome.storage` key the serialized native session is kept under. */
export const DEFAULT_NATIVE_SESSION_KEY = '__atlas_native_session';

export interface NativeSessionOptions {
  /** The instance's FAPI origin, e.g. `https://fapi.acme.atlasauth.net`. */
  frontendApi: string;
  /** The publishable key — sent on the refresh call and in `authHeaders()`. */
  publishableKey: string;
  /** The first-party OAuth client id (for a later in-manager exchange). */
  clientId?: string;
  /**
   * Where the session is persisted. Defaults to a {@link StorageCache} over
   * `chrome.storage.local` under {@link DEFAULT_NATIVE_SESSION_KEY}. Inject a
   * memory-backed store (see `createMemoryStorageArea`) in tests.
   */
  store?: TokenStore;
  /** Injectable for tests; defaults to the platform `fetch`. */
  fetchImpl?: typeof fetch;
  /** Injectable clock, epoch ms. Defaults to `Date.now`. */
  now?: () => number;
  /** Told why a refresh did not rotate the session: `ended: true` = signed out for good, `false` = keep it and retry. */
  onRefreshFailure?: NativeSessionManagerOptions['onRefreshFailure'];
}

/**
 * Build a {@link NativeSessionManager} wired to `chrome.storage`.
 *
 * Async because `chrome.storage` is async: it reads whatever session the store
 * holds and seeds the manager, so a freshly-woken service worker (or a reopened
 * popup) is signed in before its first request. Thereafter every rotation is
 * written straight back through the manager's `persist` hook, so the next
 * surface — and the next cold start — picks up the rotated refresh token.
 */
export async function createNativeSessionManager(
  options: NativeSessionOptions,
): Promise<NativeSessionManager> {
  // An extension's own origin (chrome-extension://…) is not where the Frontend
  // API lives, so "same-origin" / a bare path is refused along with a missing value.
  const baseUrl = resolveFrontendApi(options.frontendApi, {
    component: 'createNativeSessionManager()',
    allowSameOrigin: false,
  });
  const store = options.store ?? new StorageCache({ key: DEFAULT_NATIVE_SESSION_KEY });
  const initial = parseNativeSession(await store.getToken()) ?? undefined;

  const manager = new NativeSessionManager({
    baseUrl,
    publishableKey: options.publishableKey,
    clientId: options.clientId,
    initial,
    fetchImpl: options.fetchImpl,
    now: options.now,
    onRefreshFailure: options.onRefreshFailure,
    // The popup and the service worker share this store: a refresh runs under a Web Lock and reads it first, so only
    // one of them rotates the refresh token and the other adopts the result.
    reload: async () => parseNativeSession(await store.getToken()),
    // Fire-and-forget: `chrome.storage` writes are async and a failure must not
    // break the live session held in memory.
    persist: (session: NativeSession) => {
      void store.setToken(serializeNativeSession(session)).catch(() => undefined);
    },
  });

  // Another extension context rotated while this one was idle: take its session at once, not at the next refresh.
  // Only for the default store, whose key is known here.
  const onChanged = (globalThis as { chrome?: { storage?: { onChanged?: { addListener(cb: (changes: Record<string, { newValue?: unknown }>, area: string) => void): void } } } }).chrome?.storage?.onChanged;
  if (!options.store && onChanged) {
    onChanged.addListener((changes, area) => {
      const next = changes[DEFAULT_NATIVE_SESSION_KEY]?.newValue;
      if (area === 'local' && typeof next === 'string') manager.adopt(parseNativeSession(next));
    });
  }
  return manager;
}

/** Clear the persisted native session (sign-out). */
export async function clearNativeSession(store: TokenStore): Promise<void> {
  await store.removeToken();
}

export { NativeSessionManager, type NativeSession, type NativeRefreshResult } from '@atlasauth/js';
export { exchangeForSession, exchangeGoogleTokenForSession, refreshNativeSession, refreshNativeSessionResult } from '@atlasauth/js';
