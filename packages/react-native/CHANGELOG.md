# @atlasauth/react-native changelog

## 0.12.0

- Re-exports `refreshNativeSessionResult`, `NativeRefreshResult` and the `onRefreshFailure` option (needs `@atlasauth/js` 0.59.0).

## 0.11.1

- Imports the policy viewer from @atlasauth/js/policy-dom (@atlasauth/js 0.55.0).

## 0.11.0

- Device-bound sessions on a bare React Native app. Pass `deviceStorage` (a Keychain / Keystore slot, its own key) to `<AtlasProvider>` or `createAtlasStore`: sign-in then sends the device's public key and asks for a refresh token bound to it, every refresh carries a proof from that key, and the app stays signed in after the session token expires. New `createSecureDeviceKey({ storage, random? })` (a P-256 key in pure JavaScript, private key only in the secure slot) and `splitDeviceStorage`. Pass `deviceKey` to use your own, or `deviceKey: false` to opt out. Without `deviceStorage` nothing changes.
- Needs `@atlasauth/js` 0.54.0 or later.

## 0.10.0

- `signInWithSSO({ identifier?, connectionId?, strategy? }, { browser })` on the store and `useSignIn()`: enterprise sign-in (OIDC SSO, SAML or WS-Federation) in the system browser with PKCE, next to `signInWithOAuth`. Exports `NativeBrowserOptions`.


## 0.9.0

- `signInWithOAuth(provider)`: one call does PKCE, opens the system browser, and returns the session (or the attempt and `codeVerifier` when a second factor is needed).
- Needs `@atlasauth/js` 0.50.0.

## 0.8.0 — 2026-11-13

- Sign-in, sign-up and password reset solve Atlas captcha on Hermes/JSC with no app code.
- `@atlasauth/js` is now a peer dependency, so the app and every Atlas SDK share one copy.

## 0.7.0 — 2026-10-26

### Changed

- `<AtlasProvider>`, the FAPI client and the store carry the bearer client through to policy acceptance flows.

## 0.6.0 — 2026-10-24
Requires `@atlasauth/js` with policy acceptance.
- **Policy acceptance** (terms of service, privacy, any policy the app defines).
  - Hooks: `usePolicies({ combined?, signIn? })` loads the instance's policies into a `PolicyAcceptanceController`
    (`canSubmit`, `build()`); `usePendingPolicies(result)` builds the controller for a sign-in held at
    `needs_policy_acceptance`; `usePolicyGate()` is the signed-in re-acceptance state. `useSignUp().signUpWithPassword`
    takes `policyAcceptances`; `useSignIn().acceptPolicies({ attemptId, acceptances, policyToken })` continues a held
    attempt. A `FlowResult` held at `needs_policy_acceptance` carries `policyToken` and `pendingPolicies`; so does
    `completeOAuthRedirect(url)` (from `__atlas_policy_token`).
  - Components: `<PolicyConsent>` (checkbox, combined or per policy, with an in-app document viewer), `<PolicyClickwrap>`,
    `<PolicyScrollHost>` / `<PolicyScrollModal>` (unskippable modal: back button swallowed, Accept once the end is seen or
    the text fits, Decline cancels), `<PolicyAcceptStep>`, `<PolicyGate>` (banner plus re-acceptance), `<PolicyViewer>`,
    `<PolicyDocument>`. Documents are drawn natively from the server's sanitised HTML (`parsePolicyHtml`), no web view.
    `strings` overrides any `policy.*` text; `styles` merges styles.
  - Store: `acceptPolicies`, `loadPolicies`, `policyControllerFor`, `createPolicyGate`, `fapi`. The `*With` hooks
    (`usePoliciesWith`, `usePendingPoliciesWith`, `usePolicyGateWith`) take an explicit client, for other providers (Expo).

## 0.5.0
Requires `@atlasauth/js` 0.9.0.
- **New `locale?: string`** on `AtlasProviderProps` and `AtlasStoreConfig`: sent as `Accept-Language` on every
  Frontend API request, so error `message`s come back in the app's language.
- **`FlowResult.errors[]` gains `reason?: string` and `meta?: Record<string, unknown>`** (the server's stable
  reason, e.g. `form_password_incorrect`, and its interpolation values).
- **`firstErrorMessage(result, strings?)`** — pass a `@atlasauth/localizations` bundle (e.g. `esES`) or your own
  `{ 'error.<reason>': '…' }` catalog to get the error's `error.<reason>` string, else the server's message.


## 0.4.0
- **Safer sign-out.** `signOut(options?: SignOutOptions)` (on `AtlasStore` and `useAuth()`) now revokes the
  session on the Frontend API (`POST /v1/client/sessions/:id/revoke`, retried once) with the token being
  dropped, then clears the stored token, and resolves `SignOutResult` (`{ revoked: boolean; activeSessionId?: string }`)
  instead of `void`. Existing `await signOut()` call sites keep working.
  - `{ strict: true }` rejects with `SignOutError` (`code: 'SIGN_OUT_REVOKE_FAILED'`, `sessionId`, `status`)
    when the revoke was not confirmed, after the local sign-out.
  - The session id is remembered (a tombstone) before the revoke, so `bootstrap()` never re-adopts a
    signed-out session from a token that survived the sign-out; a refused session's revoke is re-tried in
    the background (bound to its own token) and the tombstone dropped once the server confirms. A token
    adapter whose `clearToken()` throws no longer makes `signOut()` reject.
  - `activeSessionId` is reported when the server names a promoted session, but not adopted: a bearer
    client receives no token for it (the Frontend API does not promote on a bearer revoke today).
  - A session with no `sid` in the stored token is found with `GET /v1/client` before revoking.
- **Added `AtlasStoreConfig.tombstoneStore?: TombstoneStore`** / `<AtlasProvider tombstoneStore>`: where the
  signed-out session ids are kept (session ids only, never tokens). Defaults to memory; pass an AsyncStorage /
  `expo-secure-store` adapter to keep them across restarts. Added `createInMemoryTombstoneStore()` and the
  `TombstoneStore` type export.
- **Added `AtlasStoreConfig.signOutRetryDelaysMs?: number[]`**: delays between background revoke re-tries
  (default `[15000, 60000, 300000]`).
- **Added `AtlasStore.dispose()`**: cancels scheduled background re-tries (`<AtlasProvider>` calls it on unmount).
- **Added email-delivery facts for apps drawing their own screens** (this SDK ships no prebuilt sign-in /
  sign-up UI): `AtlasStore.getInstanceSettings(): Promise<InstanceSettings | null>`,
  `AtlasStore.getEmailDelivery(): Promise<EmailDelivery>` (all `true` when unknown) and the
  `useEmailDelivery(): { isLoaded: boolean; emailDelivery: EmailDelivery | null }` hook.
- **Re-exported from `@atlasauth/js`:** `SignOutError`, `SignOutResult`, `SignOutOptions`, `EmailDelivery`,
  `InstanceSettings`, `EMAIL_DELIVERY_UNKNOWN`, `EMAIL_UNAVAILABLE_MESSAGE`, `offeredFirstFactors`.

## 0.3.0
- **Fixed: `signUpWithPassword` now creates accounts.** It posted `email_address` (and top-level
  `first_name` / `last_name`), which the Frontend API does not read, so every sign-up was refused for a
  missing email. It now posts `email`, and sends names as the `first_name` / `last_name` sign-up fields.
- **Fixed:** an immediately-complete sign-up stored the one-time ticket as the session token; it now
  exchanges the ticket for a token first, like every other completion.
- **Added to `signUpWithPassword`:** `fields?: Record<string, string>` (the instance's configured
  sign-up fields), `consent?: boolean` (legal-consent agreement), `captchaToken?: string`.
- **Added to `signInWithPassword`:** `captchaToken?: string`; a sign-in the server answers with a
  captcha challenge now asks for a token and continues, or returns `CAPTCHA_REQUIRED` instead of a
  `needs_more` with status `needs_captcha`.
- **Added captcha support without a WebView:** `AtlasStoreConfig.getCaptchaToken` /
  `<AtlasProvider getCaptchaToken>` — `(request: CaptchaTokenRequest) => Promise<string | null>`, called
  only when the instance requires a token, with `{ flow: 'signUp' | 'signIn', captcha: FlowCaptcha | null }`
  (the public provider / site key / widget mode); the request is retried once with the token.
- **Added** the `CaptchaTokenRequest` type, `ATLAS_ERROR_CODES.CAPTCHA_REQUIRED` /
  `ATLAS_ERROR_CODES.CAPTCHA_FAILED`, and `isCaptchaRequired(result)`.
- **`frontendApi` is validated at `AtlasStore` / `createNativeClient()` / `createNativeSessionManager()`.** A missing, empty or malformed value now throws an
  `AtlasConfigError` (from `@atlasauth/js`; `code: 'FRONTEND_API_REQUIRED'` or `'FRONTEND_API_INVALID'`)
  instead of silently sending requests to relative URLs on the app's own origin. Accepted: an absolute
  `https:` URL (`http:` only for localhost / local development hosts). Native apps have no origin of their own, so `"same-origin"` is refused.

## 0.2.2

### Added
- Named server error codes: `ATLAS_ERROR_CODES` (including `EMAIL_DELIVERY_NOT_CONFIGURED`, `VALIDATION_FAILED`, `RATE_LIMITED`, `IDENTIFIER_NOT_FOUND`, `IDENTIFIER_EXISTS`, `VERIFICATION_EXPIRED`, `VERIFICATION_FAILED`, `EMAIL_NOT_VERIFIED`, `TOO_MANY_ATTEMPTS`, `PASSWORD_BREACHED`, `PASSWORD_POLICY`, `LOCKED`) and the `AtlasErrorCode` type.
- Error helpers for `FlowResult` errors: `hasErrorCode()`, `isEmailDeliveryNotConfigured()` and `firstErrorMessage()`.

## 0.2.1

### Added
- `useAuth()` now also returns `status` (`loading` | `signed_in` | `signed_out`) and `session` (the active session, or `null`) alongside `isLoaded` / `isSignedIn`.

### Changed
- README examples use the published `@atlasauth/*` package names.

## 0.2.0

### Added
- Native-session support: `createNativeSessionManager()` returns a `NativeSessionManager` backed by your `TokenStorage`, rehydrating a stored session and persisting each rotated refresh token, so an app can hold a full Atlas session without cookies. Options are typed as `NativeSessionConfig`.
- `clearNativeSession()` to remove the persisted native session on sign-out.
- Re-exports `NativeSessionManager`, `NativeSession`, `exchangeForSession()` and `refreshNativeSession()` from `@atlasauth/js`.

## 0.1.1

First published release.

### Added
- `AtlasProvider` for React Native and Expo, holding the session token in a `TokenStorage` adapter you supply (for example `expo-secure-store` or AsyncStorage) and sending it as a bearer header; `createInMemoryStorage()` as a non-persistent default.
- Hooks: `useAuth()` (including `has()` for permission, role, `anyPermission` and `allPermissions` checks), `useUser()`, `useSession()`, `useSignIn()` and `useSignUp()`, plus `useAtlasStore()` / `useAtlasState()`.
- `AtlasStore` / `createAtlasStore()` for the session state outside React.
- Client helpers: `createNativeClient()`, `bearerFetch()`, `startOAuthSignIn()`, `exchangeTicketForToken()`, `fetchCurrentUser()` and `decodeClaims()`.
- Types `AtlasUser`, `AtlasSession`, `SessionClaims`, `AuthStatus` and `FlowResult`.

