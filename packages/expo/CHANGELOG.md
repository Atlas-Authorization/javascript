# @atlasauth/expo changelog

## 0.18.0

- New `useAtlas()`: everything `@atlasauth/react`'s `useAtlas()` returns, plus `availableProviders()` (the buttons the instance offers, from its public settings), `signInWithGoogle()`, `signInWithApple()`, `signInWithPasskey()`, `signInWithEmail()`, `submitEmailCode()`, `submitSecondFactor()` and `sendSecondFactorCode()`. Every sign-in resolves with the same `{ status, factors?, step?, errors }`, and a browser or Apple sign-in that owes a second factor continues with `submitSecondFactor()`.
- Google and Apple without a native sheet sign in through the system browser; providers set up with a client id only go through Atlas's hosted page, so the app never handles a redirect URI. Apple uses `expo-apple-authentication` when it is installed (an optional peer).

## 0.17.0

- Re-exports `refreshNativeSessionResult`, `NativeRefreshResult` and the `onRefreshFailure` option (needs `@atlasauth/js` 0.59.0).

## 0.16.2

- **behaviour:** Fixed: a device-bound session never refreshed on a device (the refresh went out with no token and was refused with 401). Needs `@atlasauth/js` 0.58.2, which hashes the refresh token with a pure-JS SHA-256 when `crypto.subtle` is missing (Hermes).

## 0.16.1

- **behaviour:** Fixed: right after a native sign-in, the app could stay signed out. The new session token was saved to the token cache in the background, so the provider's next request went out before the save finished and carried no token. The save now finishes before the response is returned. A failed secure-store write still never fails the request.

## 0.16.0

- **behaviour:** Apps stay signed in with no code change, in Expo Go, development builds and production builds. `<AtlasProvider>` now makes a device key (P-256, kept only in the token cache, so in `expo-secure-store` when you pass `createSecureStoreTokenCache`), sends its public key on sign-in, keeps the device-bound refresh token the server returns, and proves possession on every refresh. When the server does not return a refresh token (an unregistered app on a production instance whose policy is `refuse`, a second factor still owed), a development build logs why and links the guide. Pass `deviceKey={false}` to opt out, or your own key.
- New `createExpoDeviceKey({ cache?, storageKey? })`. Needs `expo-crypto` for the key's random bytes (an optional peer you likely already have for sign-in).
- Needs `@atlasauth/js` 0.54.0 and `@atlasauth/react-native` 0.11.0 or later.

## 0.15.0

- **breaking:** `@atlasauth/react` and `@atlasauth/react-native` are now required peer dependencies instead of dependencies. Install with `npx expo install @atlasauth/expo @atlasauth/js @atlasauth/react @atlasauth/react-native expo-secure-store`.
- New `@atlasauth/expo/session` entry loads the session pieces without React Native.
- Native sessions refresh once across a popup and a service worker.

## 0.14.3

- A token cache that cannot be written (for example the iOS Keychain in a build without its entitlement) no longer fails the sign-in: `<AtlasProvider>` keeps the session in memory for the app run and warns in development that it will not survive a restart. Clearing the token on sign-out still reports a store failure.

## 0.14.2

- The default callback is `Linking.createURL('atlas-oauth')`, which is `<your scheme>://atlas-oauth` in a build. It was `createURL('/atlas-oauth')`, which is `<your scheme>:///atlas-oauth` and never matched the registered URL (`CALLBACK_NOT_REGISTERED`).
- A token store that cannot be read (for example the iOS Keychain in a build without its entitlement) no longer turns every request into `NETWORK`: the request goes out without a token.

## 0.14.1

- `signInWithOAuth` and `signInWithSSO` work in a built app: PKCE needs `crypto.getRandomValues`, which Hermes does not have, so the call returned `NO_SECURE_RANDOM` before opening the browser. The SDK now uses `expo-crypto` (a new optional peer: `npx expo install expo-crypto`) when the global is missing, and returns `EXPO_CRYPTO_MISSING` if neither exists.
- README: in a build the SDK returns to `<your scheme>://atlas-oauth` unless you pass `{ callback }`; register that URL.

## 0.14.0

- `useSignIn().signInWithSSO({ identifier?, connectionId?, strategy? })` and `createExpoOAuth().signInWithSSO`: enterprise sign-in (OIDC SSO, SAML or WS-Federation) through `expo-web-browser` with PKCE, with the same Expo callback handling as `signInWithOAuth`.


## 0.13.0

- `useSignIn().signInWithOAuth(provider)` and `createExpoOAuth`: PKCE sign-in through `expo-web-browser`, with the callback built by `expo-linking`. In Expo Go it uses the hosted native callback, so nothing needs registering for development.
- `signInWithGoogle` / `signInWithApple` use the native modules when present and fall back to the browser flow.
- `<AtlasProvider appId>` sends `X-Atlas-App-Id`. `isExpoGo()`.
- Optional peers `expo-constants` and `expo-linking`. Needs `@atlasauth/js` 0.50.0.

## 0.12.3

- `<AtlasProvider>` tells the web provider explicitly that it runs natively (`host: 'native'`) instead of relying on React Native detection (needs `@atlasauth/react` 0.40.2).

## 0.12.2

- Fixes the crash at launch: `<AtlasProvider>` no longer renders browser elements under React Native (needs `@atlasauth/react` 0.40.1).

## 0.12.1

- Built against `@atlasauth/react` 0.40, whose `@atlasauth/design` 0.5 has no zod dependency.

## 0.12.0

- Re-exports `stepUpFactorInfo`, `STEP_UP_FACTORS` and their types from `@atlasauth/js`.

## 0.11.0

- Default React Native sign-in, sign-up, second-factor and security screens; the sign-up screen view-model handles second-factor setup and required actions.
- Breaking for type imports: the exported types are now named `SecuritySectionViewModel`, `SignInScreenViewModel` and `SignUpScreenViewModel`.

## 0.9.0 — 2026-11-14

- `useSignInScreen()` and `useSecuritySection(kind)` drive your own native sign-in and account-security screens, with step-up handled inside.

## 0.8.0 — 2026-11-14

- `useStepUp()` / `withStepUp(fn)` re-verify the bearer session with the factors the account holds (passkey through `@atlasauth/expo-passkeys`) and retry the wrapped call.
- `useAccountSecurity` / `createAccountSecurityActions` carry the security-page helpers from `@atlasauth/js`.
- New entry `@atlasauth/expo/account-security`: no React Native import, `sideEffects: false`, usable in plain Node.

## 0.7.0 — 2026-11-13

- `useAccountSecurity` / `createAccountSecurityActions` add `revokeAllTrustedDevices`.
- Needs `@atlasauth/js` 0.41.0 or later.

## 0.6.0 — 2026-11-13

- `useAccountSecurity` and `createAccountSecurityActions`; `linkWithIdToken`; captcha solved automatically on Hermes/JSC.
- `@atlasauth/js` is now a peer dependency, so the app and every Atlas SDK share one copy.

## 0.5.1 — 2026-11-12

- Picks up `@atlasauth/design` 0.4.0 (zod 4, fixes a zod 3 memory-exhaustion advisory). No API change.

## 0.5.0 — 2026-11-12

- `useAppApproval`, `exchangeLegacyToken` (upgrade bridge), `signInWithApple` / `signInWithGoogle` / `signInWithIdToken`.

## Unreleased

## 0.10.0 — 2026-11-14

- `usePushDevices()` registers a phone for "Approve in your app" without enrolling push as a second factor.
- `useStepUp` offers a texted code (`phone_code`) when the account has a verified phone.
- Requires `@atlasauth/js` 0.44.0 or later.

### Added

- `useAppApproval(id)`: approve-in-your-app for the signed-in app. Reads the pending request, polls while it is pending, and offers `approve(number)` and `deny()` with the shuffled number choices.
- `exchangeLegacyToken(client, { source, token, clear, storage })`: the upgrade bridge. Trades the legacy session token an existing app still holds for an Atlas session, with no sign-in screen.
- `signInWithApple`, `signInWithGoogle` and `signInWithIdToken`: native system-sheet sign-in over the provider's client.

## 0.4.0 — 2026-10-26

### Changed

- `<AtlasProvider>` provides the bearer client it builds over the token cache to the policy hooks.

## 0.3.0 — 2026-10-24
Requires `@atlasauth/react-native` with policy acceptance (new dependency).
- **Policy acceptance** (terms of service, privacy, any policy the app defines). `<PolicyConsent>`, `<PolicyClickwrap>`,
  `<PolicyAcceptStep>`, `<PolicyScrollHost>`, `<PolicyScrollModal>`, `<PolicyViewer>` and `<PolicyDocument>` are the
  `@atlasauth/react-native` components, re-exported; `usePolicies()`, `usePendingPolicies()`, `usePolicyGate()` and
  `<PolicyGate>` are bound to this package's `<AtlasProvider>`. `<AtlasProvider>` now also provides the bearer client it
  builds over the token cache: `useExpoFapiClient()`, for `@atlasauth/js` calls such as `startSignUp({ policyAcceptances })` and
  `acceptAttemptPolicies(...)`.

## 0.2.1
- **Fixed:** depends on `@atlasauth/react` `^0.9.0` instead of one exact version. With an exact pin, an app that also
  installed a newer `@atlasauth/react` got two copies, and hooks from one couldn't see the other's
  `<AtlasProvider>` ("Atlas hooks must be used inside <AtlasProvider>").

## 0.2.0
- **Signing out clears the stored session token.** `createCacheFetch()` now clears the token in the
  `TokenCache` when `POST /v1/client/sessions/:id/revoke` succeeds (2xx, or 404 — already gone) for the
  session the token belongs to (its `sid`), before the response is returned. Previously a sign-out left
  the token in the cache. A failed revoke keeps the token, so the background re-try can still
  authenticate; a `jwt` a revoke response carries is still persisted.
- **A failed sign-out survives an app restart.** `<AtlasProvider>` passes `@atlasauth/react` a
  `tombstoneStore` backed by the same `TokenCache`, so the ids of sessions the app signed out of persist
  (React Native has no `localStorage`; they were memory-only). After a restart a session whose revoke
  failed is refused — and its revoke re-tried — instead of re-adopted from the token.
- **Added `tombstoneStoreFor(cache: TokenCache): TombstoneStore`** — the adapter (`getItem` →
  `cache.getToken`, `setItem` → `cache.saveToken`; the key is rewritten to `[A-Za-z0-9._-]` for
  `expo-secure-store`).
- **Added `tombstoneStore?: TombstoneStore` to `AtlasProviderProps`** (inherited from `@atlasauth/react`
  0.7.0); defaults to `tombstoneStoreFor(tokenCache)`.

## 0.1.2
- Picks up `@atlasauth/react` 0.6.0 / `@atlasauth/js` 0.7.0: popup sign-in completes when the opener page
  sends `Cross-Origin-Opener-Policy: same-origin`; a tab opened after a failed sign-out stays signed out
  (sign-out tombstones shared across tabs); the default focus ring keeps 3:1 contrast. No API changes.

## 0.1.1
- **`frontendApi` is validated at mount (via `@atlasauth/react`) and in `createNativeSessionManager()`.** A missing, empty or malformed value now throws an
  `AtlasConfigError` (from `@atlasauth/js`; `code: 'FRONTEND_API_REQUIRED'` or `'FRONTEND_API_INVALID'`)
  instead of silently sending requests to relative URLs on the app's own origin. Accepted: an absolute
  `https:` URL (`http:` only for localhost / local development hosts). Native apps have no origin of their own, so `"same-origin"` is refused by the native session manager.

## 0.1.0

First published release.

### Added
- `AtlasProvider` for Expo that carries the session as a bearer token instead of a cookie.
- `createSecureStoreTokenCache()` backed by `expo-secure-store`, and `createInMemoryTokenCache()` for Expo Go and tests.
- `createCacheFetch()`, `tokenStorageFor()` and `createInMemoryStorage()` token-storage helpers.
- Native session management: `createNativeSessionManager()` and `clearNativeSession()`.
- Re-exports `useAuth`, `useUser`, `useSession`, `useSessionList`, `useOrganization`, `SignedIn`, `SignedOut`, `Protect`, `AtlasLoading` and `AtlasLoaded` from `@atlasauth/react`.
- `expo-secure-store`, `expo-web-browser` and `expo-auth-session` are optional peers.
