# @atlasauth/js changelog

## 0.62.0

- Fix: an Atlas provider (React, Angular, Lit, the embed widget) removes `__atlas_status` and `__atlas_attempt` from the address bar when the page loads, so an app that read `__atlas_status=connected` itself after a Connections or connect-provider redirect saw nothing. `getRedirectOutcome()` returns `{ status, attemptId, connectionId }` for the redirect the page landed on, whether or not a provider already cleaned the URL.

## 0.61.0

- `listOrganizationChildAccounts()` and `connectOrganizationChildAccounts()`: after an organization connects a Facebook or LinkedIn account, list the Pages or organization pages the consent reaches and make one connection per picked account.

## 0.60.0

- `createAtlasSession({ publishableKey, baseUrl, allowedOrigins })` gives a framework-free `getToken()` and `atlasFetch()` (bearer token attached, one retry on a 401 with a fresh token), and `getToken()` / `atlasFetch()` / `createAtlasFetch()` work on any page whose session an SDK already owns. The token is sent only to the page's own origin and the origins you list.
- `getToken({ skipCache: true })` on the page session global mints a fresh token.

## 0.59.0

- `NativeSessionManager.refreshResult()`, `refreshNativeSessionResult()` and the `onRefreshFailure` option: a typed refresh outcome that says whether the session ended (`session_revoked`, `session_expired`) or only failed. `refresh()` still answers `null`.

## 0.58.2

- **behaviour:** a device-bound native session on React Native now refreshes. The proof's `ath` was hashed with `crypto.subtle`, which Hermes does not have, so building the proof threw, the client sent the refresh with no token and no proof, and every refresh was answered 401 "No refresh token was presented" (the session never rotated). The hash falls back to the pure-JS SHA-256 the PKCE challenge already uses. In development a failed proof now logs a warning instead of falling through silently.

## 0.58.1

- **behaviour:** a device-bound native session's refresh goes out with `credentials: 'omit'`. On iOS the HTTP stack kept the server's `Set-Cookie` and sent the rotated refresh cookie next to the body token; the server prefers the cookie, so the proof no longer matched and the rotated token was never returned in the body: the first refresh worked and every later one was refused (401), which with the provider's re-check looped.

## 0.58.0

- **behaviour:** Back from a provider Checkout, the billing controller reads the session id from the return URL (`atlas_checkout_session` or `session_id`) and records the purchase with `POST /v1/client/billing/checkout/sync` before it loads the subscription, so a subscription shows up without a Stripe webhook. New `syncCheckoutReturn` does the same on demand.

## 0.57.0

- **behaviour:** Reads and writes the instance's suffixed cookies and CSRF cookie when `session.cookieIsolation` is on.

## 0.56.0

- **behaviour:** `attribution` `read()` and `global` functions may return a Promise (1.5 s limit), so a late visit id is no longer lost.
- Supports hosted-page sign-in method filters (`allowed_methods`) and the `inactive_methods` field of the client environment.

## 0.55.1

- **behaviour:** `withDeviceBoundSession` now refreshes a device-bound session (with its device proof) before the start-up `GET /v1/client` when the stored session token is missing or about to expire, and sends that check with the fresh token. Before, a native app reopened after its short-lived token expired showed signed out.

## 0.55.0

- **Breaking: the policy UI moved to its own import path.** `@atlasauth/js` no longer exports the vanilla-DOM policy viewer (`injectPolicyStyles`, `POLICY_CSS`, `mountPolicyConsent`, `mountPolicyClickwrap`, `mountPolicyAcceptStep`, `openPolicyModal`, `runScrollPolicies`, `confirmPolicies`, `policyRequiredMessage`, `sanitizePolicyHtml`, `renderPolicyContent` and the types `PolicyT`, `PolicyClasses`, `MountedPolicyUi`, `MountedPolicyStep`, `PolicyModalOptions`, `PolicyModalHandle`, `PolicyAcceptStepOptions`). Import them from `@atlasauth/js/policy-dom`.
  - Before: `import { mountPolicyConsent, injectPolicyStyles } from '@atlasauth/js';`
  - After: `import { mountPolicyConsent, injectPolicyStyles } from '@atlasauth/js/policy-dom';`
  - Everything else in the policy flow (`PolicyAcceptanceController`, `policyHtml`, `policyTranslator`, `buildPolicyAcceptances`, ...) stays on `@atlasauth/js`. A background script or service worker that imports the root no longer carries the viewer.
- ESM build next to the CommonJS one. Bundlers (esbuild, webpack, Rollup, Vite) resolve the `module` condition for both `import` and `require`, so an app gets one copy of the package; Node keeps loading CommonJS.
- `sideEffects` is declared, so unused modules are dropped from bundles. Only the referral capture module runs code when loaded, and it is listed.
- The policy sanitizer no longer assigns HTML to an element. It parses in an inert document and copies an allow-list of tags and attributes: scripts, frames, `on*` attributes and `style` are removed, and links and images keep only http, https, mailto, tel or relative URLs. Links open with `rel="noopener noreferrer"`. `sanitizePolicyHtml(html): string` still works; `sanitizePolicyFragment` and `renderPolicyFragment` return a `DocumentFragment` for hosts that can take nodes.

## 0.54.1

- The development warning for a withheld refresh token links to the guide at its real address.

## 0.54.0

- Device-bound native sessions. `createWebCryptoDeviceKey()` and the `DeviceKey` interface (a P-256 key that signs raw 64-byte `r||s`), `deviceProof(key, method, url, { refreshToken, nonce })` (a DPoP proof with `ath` of the refresh token), and `withDeviceBoundSession(fetch, { deviceKey, slot })`: a fetch wrapper that asks for a refresh token with the device's public key on sign-in, keeps the bound token, proves possession on every refresh and answers the server's `DPoP-Nonce` once. `exchangeTicketForNativeSession(...)` does the same for one ticket exchange.
- `NativeSession` gains optional `binding` and `deviceKeyId`; stored sessions without them still parse. `refreshNativeSession` and `NativeSessionManager` take a `deviceKey` and send the proof for a bound session.
- In development, a refresh token the server withheld logs a warning naming the reason and the guide.
- `dpop.ts` exports its encoding helpers (`b64uJson`, `htuOf`, `sha256Base64Url`, `jwkThumbprint`).

## 0.53.1

- A native browser sign-in that the provider refused now resolves as an error (or `cancelled` when the person backed out) instead of a pending step: the callback's `__atlas_error` is read.
- Providers with no client secret whose sign-in page returns an id_token (Google, Apple, Microsoft, Twitch) now complete `signInWithNativeBrowser` / `signInWithOAuth` with only the client ID (server side; no API change).

## 0.53.0

- `waitForSignIn` waits on an email-link or approve-in-your-app sign-in; `listPendingApprovals` lists what is waiting on the signed-in user; `createBrowserHandoff` opens a signed-in browser from a signed-in app.
- `getSecuritySummary` and the `SecuritySummary` type; `getCsrfToken()` plus an automatic CSRF header when the CSRF cookie is on; device-approval helpers.
- `createGoogleNonceSession` reuses one nonce across button re-renders.
- Native sessions refresh once across a popup and a service worker (Web Lock plus shared store); the session manager can reload and adopt a session.
- The sign-in configuration falls back to the cacheable environment response.

## 0.52.1

- React Native: `signInWithNativeBrowser` (and so `signInWithOAuth` / `signInWithSSO` in `@atlasauth/expo` and `@atlasauth/react-native`) threw `TypeError: Cannot read property 'search' of undefined` before opening the browser. React Native has a `window` with no `location`; the SDK now checks for `window.location` wherever it reads the page URL.

## 0.52.0

- Native sign-in through enterprise connections: `signInWithNativeBrowser` and `startOAuthSignIn` take `strategy: 'oauth' | 'sso' | 'saml' | 'wsfed'` (default `'oauth'`) with `identifier` (the work email) and `connectionId`. The provider is only needed for `'oauth'`. The same PKCE code is redeemed at `POST /v1/client/sign_ins/oauth/token`. Needs a server with native enterprise start routes.
- New exports: `NativeSignInStrategy`. `StartOAuthSignInInput.provider` and `NativeOAuthOptions.provider` are now optional (type-widening).


## 0.51.0

- Session continuity for background tabs: `mayHaveSession()` and `SIGNED_IN_HINT_COOKIE` read the signed-in hint cookie; `onWake(cb)` fires when the page becomes visible, gains focus, comes back online or is restored from the back/forward cache (coalesced to once a second); `coordinatedRefresh(key, fn)` makes tabs that wake together share one token refresh.
- `atlasReady()` resolves once a provider finished its first boot (`markAtlasReady(signedIn)` is for framework providers).
- `SignOutReason` gains `'refresh_failed'` and `'token_invalid'` (type-widening: an exhaustive `switch` over `SignOutReason` needs the two new cases). `signOutReasonFromRefresh(status, body)` maps a failed refresh to a reason.

## 0.50.0

- Native OAuth with PKCE: `signInWithNativeBrowser`, `startOAuthSignIn` (sends `code_challenge`, `native_app_id`, `callback`) and `redeemOAuthCode` (`POST /v1/client/sign_ins/oauth/token`). `createPkcePair` works without WebCrypto (Hermes).
- `readRedirectResult` returns the `code` of a native return URL. `FapiClient` takes `appId` (sent as `X-Atlas-App-Id`).
- The sign-in flow resumes a native attempt that needs a second factor (`resumeAttempt` with its `codeVerifier`) and redeems the code with the verifier at the end.
- `NATIVE_OAUTH_ERRORS`: each native sign-in error code with its fix.

## 0.49.0

- Sign-in and sign-up starts send the visitor's `atlas_visit` token (read from the page URL or its `redirect_url`) so a connected analytics platform can credit the sign-up to the visit. Invalid tokens are dropped silently.

## 0.48.0

- Approvals: decide with a `note`, `approveWithStepUp()` for requests that name a step-up policy, and `excludeRequester` / `stepUpPolicy` on the approval type.

## 0.47.0

- `stepUpFactorInfo(factor)` returns `{ factor, label, needsInput, inputKind }` for any step-up factor, including ones this version does not know yet, and `STEP_UP_FACTORS` lists the known ones. Render factors from it instead of switching over `StepUpFactor`, and new factors appear without an app release.
- **type-widening:** identity verification statuses gain `processing`; checks carry `last_error` and `attempts`.

## 0.46.0

- `bindSession` and the `sessionBinding` option bind a session to a DPoP key; native navigation tickets let a bound session open hosted pages.
- `exchangeGoogleTokenForSession` trades a Google access token for an Atlas session.
- `presentToVerifier` for the Digital Credentials API; cookie consent helpers; `getReferralRewards` and `describeReferralTerms`.

## 0.45.0

- `withStepUp(policy, fn)`, `createStepUp(...).withPolicy`, `startStepUpPush`, `startStepUpDuo` and `getStepUpPolicy`; step-up polls push and Duo answers.
- `getMfaCampaignPrompt` and `reportMfaCampaignEvent` for MFA rollout campaigns.
- Sign-up journeys: `createSignUpFlow` handles second-factor setup and required actions; new field types (multi-select, phone, date, checkbox with a link, file) with real file upload and saved drafts.
- `createReconnectController`, `CheckoutController`, `UsageController`, `validatePlanCoupon`, `describeDiscount`.
- Approval and API key helpers for the new client routes.

## 0.44.1

- Permission checks are typed from a generated `atlas-types.d.ts` when present (via `@atlasauth/authz`).

## 0.44.0 — 2026-11-14

- `listSessions` returns each session's `signInMethod`, `provider` and `amr`.
- Step-up with a texted code: `phone_code` in `StepUpFactor`, `sendStepUpPhoneCode`, and `heldStepUpFactors` / `createStepUp` offer it when the account has a verified phone.
- Approvals-only push devices: `registerApprovalDevice`, `respondToPushDevice`, `listPushDevices`, `removePushDevice`.
- `resendInvitation` takes `redirectUrl`, and invitations carry `email_sent` when Atlas mails them.

## 0.43.0 — 2026-11-14

- `createSignInScreen` and `createSecuritySection`: framework-free view-models for your own sign-in and account-security screens (every sign-in step, second-factor setup, policies, required actions; sessions, factors, passkeys, phones, recovery codes, connected accounts, password), with step-up and readable error messages handled.
- `createMachineEnrolmentCode` mints a short single-use enrolment code for a device from the signed-in session.
- Organization invitations: accept a link invitation with `acceptOrganizationInvitationByToken`, and pass `delivery`, `acceptBy`, metadata, permissions and allowed sign-in methods when inviting.

## 0.42.0 — 2026-11-14

- Typed helpers for a signed-in security page: `listSessions`, `revokeAccountSession`, `revokeAllSessions`, `listMfaFactors`, `startTotp`/`verifyTotp` (with `qrSvg`), `startSms`/`verifySms`, `removeMfaFactor`, `regenerateBackupCodes`, `listPasskeys`/`removePasskey`, `unlinkExternalAccount`, `getNotificationPreferences`/`updateNotificationPreferences`. Each failure reports `stepUpRequired`.
- `createStepUp` re-verifies a session-token (bearer) session with the factors the account holds and retries the refused call.
- `createSignInFlow` lists only the second factors the account holds, and its snapshots carry `attemptId` and, after a code is sent, `sentTo`.
- `signInWithPasskey({ remember: false })` leaves a browser-session cookie instead of a persistent one.

## 0.41.0 — 2026-11-13

- `completePasskeySecondFactor(client, attemptId, opts)` finishes the passkey second factor of an attempt your own code started.
- `createSignInFlow({ passkeyAssertion })` offers and runs the passkey second factor where there is no WebAuthn (React Native).
- `revokeAllTrustedDevices` forgets every trusted device.

## 0.40.0 — 2026-11-13

- `changePassword`, `setPassword`, `listTrustedDevices`, `revokeTrustedDevice`; TOTP enrolment returns `qr_svg`.
- Headless sign-in offers a passkey second factor (`submitPasskeySecondFactor`) and identity-verified MFA recovery (`canRecover`, `startRecovery`, `checkRecovery`).
- `linkExternalAccountWithIdToken` links a Google or Apple id_token to the signed-in user.
- `setHeadlessCaptchaSolver` / `getHeadlessCaptchaSolver` let native runtimes answer captcha with no app code.

## 0.39.0 — 2026-11-12

- API key types: `createApiKey` takes `type`, keys carry `type`, `listApiKeys({ type })` filters.
- Headless flow: typed `needs_mfa_enrollment` (`startTotpEnrollment`, `sendEnrollmentPhone`, `submitEnrollmentCode`), `show_recovery_codes` (`acknowledgeRecoveryCodes`) and `needs_required_action` steps (`updatePassword`, `sendEmailVerification`, `submitEmailVerificationCode`, `updateProfile`, `submitRequiredFields`, `startIdentityVerification`, `checkIdentityVerification`); `completeRequiredAction` takes `redirect_url` and `step: 'start'`.

## 0.38.0 — 2026-11-12

- `createSignInFlow` / `createSignUpFlow` (headless typed steps with captcha wired to the right flow), `requireStepUp` / `retryWithStepUp`, `reasonMessage`, `createDpopClient`, `hasToken`, `createDeveloperPortal`, `revokeAllAgentAccess`.

## 0.37.0 — 2026-11-11

- New app-approval sign-in: `prepareAppApproval`, `prepareAppApprovalSecondFactor`, `pollAppApprovalSecondFactor`, and for the approving app `getAppApproval`, `approveSignIn`, `denySignIn`.
- `getToken({ for, context })` sends per-call context claims, checked against the integration's allow-list.
- `attribution` now also applies to OAuth, SSO and the other sign-in start calls.

## 0.36.0 — 2026-11-11

- New `attribution` client option and `configureAttribution()`: copy browser values (a cookie, a query parameter, a `window` global or a function) into `unsafe_metadata` on sign-up, so they arrive on `user.created`. `startSignUp` takes `unsafeMetadata`; new `updateSignUp()`.

## 0.35.1 — 2026-11-11

- `error.email_address_unreachable` ("We can't send email to this address. Use a different email address or contact the app owner."), shown for the new `EMAIL_ADDRESS_UNREACHABLE` error when the app's email provider refuses an address.

## 0.35.0 — 2026-11-11

- New `activateOrgOrStepUp`, `runOrgStepUp`, `orgStepUpOptions`, `orgStepUpErrorFromResponse`, `isOrgStepUpError`: the shared logic behind the org switchers' step-up prompt (detect `org_mfa_step_up_required`, step up by authenticator code or passkey, retry).

## 0.34.7 — 2026-11-06

- `pollAnswerStale()`. `codeWaitText` says `1 second`. The enrolment controller exposes `resent`.

## 0.34.6 — 2026-11-06

- `createCodeWaits()`, `codeWaitText()`, `codeWaitSeconds()`: a limited send counts down. `holdsSecondFactor` answers true after 3 seconds if the question hangs. The enrolment controller exposes `wait` and `waitTicking` when a text is limited.

## 0.34.5 — 2026-11-06

- `holdsSecondFactor(client, attemptId, factor)` and `secondFactorSendText(error, t)`. `sendOnlyWaySecondFactorCode` takes `onWait`, and a limited `prepareSecondFactorCode` error carries `retryAfter`.

## 0.34.2 — 2026-11-06

- A passkey that can't run on this page's origin sends the step to the hosted page instead of showing the browser's error. New `continueOnHostedPage`, `passkeyRunsHere` and `sendOnlyWaySecondFactorCode`.

## 0.34.1 — 2026-11-06

- `createMfaEnrollment`: a device that already holds one of the account's passkeys signs for the factor when the create call refuses.

## 0.34.0 — 2026-11-06

- Breaking: `previewCrossDeviceLink` no longer returns a match code. Flow state carries `matchCode`, the tab stores its secret for the link page, and enrolment supports HOTP, YubiKey, Duo and passkey. A sign-up resend rotates the secret; `finished_elsewhere` ends the wait.

## 0.33.1 — 2026-11-05

- A sign-up polls only while it waits for a proof, so a poll can no longer collect a ticket past the recovery codes.

## 0.33.0 — 2026-11-05

- Existing-account sign-up helpers: `signInAfterProofUrl`, `signUpProvedByLink`, and session exchange as recovery codes appear.

## 0.32.0 — 2026-11-05

### Fixed

- `pollAttempt` stops and sets `passwordHold.released` when a sign-in link only lifted a password hold (`password_hold_released` on the attempt), so the tab asks for the password instead of polling until the attempt expires.

### Also

- The existing-account notice after a sign-up reaches an account on hold (`FlowState.existingAccount`), and the `account_deleted` error reason.

## 0.31.0 — 2026-11-05

### Added

- `FlowState.passwordHold`, set by `advance` when a correct password is refused with `password_not_yet_usable`, plus `preparePasswordHoldProof` and `attemptPasswordHoldProof`: email the code that verifies the address through the sign-up verification routes, which work with email-code sign-in switched off. The password then signs in on the same attempt.

## 0.30.0 — 2026-11-05

### Added

- `ERROR_REASONS` lists `password_not_yet_usable` (the password is correct, but it was imported to wait until an email on the account is verified).

## 0.29.1 — 2026-11-04

### Fixed

- `ERROR_REASONS` lists `sign_up_denied` (the app's sign-up hook refused the sign-up) and `github_team_required` (the GitHub account is not in an allowed organization or team), matching the Frontend API.

## 0.29.0 — 2026-11-02

### Added

- `window.Atlas.session` (`getToken`, `getIdToken`, `user`, `isSignedIn`) and `window.Atlas.billing.customerMetadata()`: any page script can get the current session JWT (null when signed out), and an `atlas:session` event fires when the user changes. A `FapiClient` registers it in a browser unless `exposeSession: false`; an existing `window.Atlas` is extended, never replaced. Exports `installSessionGlobal`, `createClientSessionSource`, `customerMetadataFor`.

## 0.28.0 — 2026-11-01

### Added

- `setAvatar(client, file)` and `removeAvatar(client)`: upload (PNG, JPEG, GIF or WebP, 5 MB max) or remove the signed-in user's profile picture.

## 0.27.0 — 2026-10-30

### Added

- `scopeImplications` on the user's API key list, plus the `impliedScopes()` and `scopeGrid()` helpers for a resource by read/write scope picker.
- `signInWithPasskey`, `startConditionalPasskeySignIn` and `createPasskeySignInController`: usernameless passkey sign-in (button and autofill) for any prebuilt or custom form; a cancelled prompt is a `PASSKEY_CANCELLED` error, never a throw.
- `InstanceSettings.passkeySignIn` says whether the instance offers passkey sign-in.
- One `POST /v1/client/tickets/exchange` per ticket: a second exchange of the same ticket within 10 seconds (React StrictMode, a double-mounted router) shares the first answer instead of failing with 400.

## 0.26.1 — 2026-10-28

- The SDK reports its own version correctly again (the previous release still identified itself as the release before).

## 0.26.0 — 2026-10-28

- CIBA approvals and PIN (`listCibaRequests`, `decideCibaRequest`, `getCibaPin`, `setCibaPin`, `clearCibaPin`)
- Cross-device magic link (`prepareFactor(..., { crossDevice: true })`, `previewCrossDeviceLink`, `confirmCrossDeviceLink`)
- Passkey hints, conditional create and `getClientCapabilities`
- Resource sharing client and connector directory facets

## 0.25.0 — 2026-10-27

- `signInWithSrp` and `srpClientStart`: SRP-6a password sign-in (RFC 5054, 3072-bit group, SHA-256), so the password never leaves the browser.
- `listAuthorizedApps`, `disconnectAuthorizedApp` and `revokeAppGrant`: the apps a user authorized, with the OpenID Grant Management grants each holds.
- Identity governance for the signed-in user: `listAccessCatalog`, `requestAccess`, `listMyAccess`, `listMyAccessRequests`, `getAccessRequest`, `cancelAccessRequest`, `listPendingApprovals`, `decideAccessRequest`, `listAccessReviews`, `decideAccessReview`, `listAccessDelegations`, `delegateApprovals` and `endDelegation`.
- Connections: `revokeMyConnection` and `revokeOrganizationConnection` return `provider_revoked` (true, false or `'unsupported'`), `provider_status`, `provider_error` and `local_cleared`; `AppConnection.last_error` carries the provider's code and HTTP status and `refresh_failures`.
- Connections: `setOrganizationConnectionCredentials` takes every credential field (bearer token, basic username and password, custom header value, HMAC secret, signing key, OAuth 1.0a keys), `expiresAt` and `config`; `AppConnection.kind` lists the new kinds and carries `secret_expires_at`. There is still no call that reads a credential back.
- Connections: `connectMyConnection`, `connectOrganizationConnection`, `revokeOrganizationConnection`, `listOrganizationOAuthClients`, `setOrganizationOAuthClient`, `deleteOrganizationOAuthClient`; `AppConnection` carries `environment`, `external_id`, `host_params`, `scopes`, `metadata` and `last_error`, and its status adds `revoked` and `error`.
- User-managed access for resource owners: `listUmaResources`, `shareUmaResource`, `unshareUmaResource`, `listUmaAccessRequests` and `decideUmaAccessRequest`, with a typed `UmaError`, plus `umaClaimsUrl` and `parseUmaClaimsRedirect` for the claims-gathering redirect.

## 0.24.0 — 2026-10-26

- Additional factors: `startHotp`, `verifyHotp`, `resyncHotp`; `enrollYubikey`, `looksLikeYubicoOtp`; `startDuoEnrollment`, `finishDuoEnrollment`, `prepareDuo`, `pollDuo`; `getSecurityQuestions`, `setSecurityQuestions`, `removeSecurityQuestions`, `getResetSecurityQuestions`; `signInWithSmartCard`. `advancePasswordReset` and `pollPasswordReset` take `{ askQuestions }` and a reset flow reports `securityQuestions` at the new-password step (send the answers as `securityAnswers`). `account.mfa` reads `hotp`, `yubikey`, `duo`, `securityQuestions` and `smartCard`; `MfaChoices.duo`.

## 0.23.1 — 2026-10-25

- `ATLAS_JS_VERSION` reports 0.23.1 (0.23.0 still reported 0.22.0 to the SDK advisory check).

## 0.23.0 — 2026-10-25

- `stepUp(client, { strategy, … })` and `sendStepUpEmailCode(client)`: re-authenticate the signed-in user in place (`POST /v1/client/me/step_up`) and get a token with a fresh `auth_time`; `authenticatedWithin(claims, maxAgeSeconds)` checks it.

## 0.22.0 — 2026-10-24

- Per-call integration audiences (`getToken({ for, cbid })`), partner platforms, operator tokens for partner products.

## 0.21.0 — 2026-10-24

- SSO organization claims, app adoption, validating dry runs, sealed secrets, consent API adapters; see the Atlas changelog.

## 0.20.0 — 2026-10-24

### Added

- Referral config reads `context_cookies` (a list of tracking cookies tried in order; `contextCookies` on the config) and falls back to the single `context_cookie`.

### Changed

- The `referally` browser source id is read as `referalli`.

- `loadSignInWithAtlas({ version?, integrity?, nonce? })`: load the Sign in with Atlas button script from your bundle; a Content-Security-Policy block is logged as `[Atlas] blocked by CSP: add <origin> to <directive> (…)` and rejects with `csp_blocked`. Plus `signInWithAtlasScriptUrl()` and `cspBlockedMessage()`.

## 0.19.0 — 2026-10-24

### Added

- Policy acceptance (terms of service, privacy, any policy): `getPolicies()`, `buildPolicyAcceptances()`, `acceptAttemptPolicies()` (continue a sign-in at `needs_policy_acceptance`), `getMyPolicies()` and `acceptPolicies()`; `startSignUp({ policyAcceptances })` and `startPasskeySignUp({ policyAcceptances })`.
- The `needs_policy_acceptance` attempt status and the `accept_policies` step (`pending_policies`, `policy_acceptance_token` on `AttemptView`; `FlowState.policyToken`); `advance` posts the step's acceptances with the held attempt's token. `readRedirectResult` and popup outcomes carry `policyToken` (`__atlas_policy_token`).
- Policy UI building blocks: `loadPolicies()` / `loadMyPolicies()` (camel-cased `Policy` lists), `PolicyAcceptanceController` (per-policy tick, in-page viewer clock, scroll-to-end, `build()` for the `policy_acceptances` body), `PolicyGateController` for in-app re-acceptance, `observeScrollEnd()`, `trapFocus()`, `mountPolicyConsent()` / `mountPolicyClickwrap()` / `openPolicyModal()` / `mountPolicyAcceptStep()` (the DOM the Vue, Svelte, Angular, Solid and embed UIs host) and `POLICY_STRINGS`.

## 0.18.0 — 2026-10-24

### Added

- Better Auth session bridge for apps whose Better Auth cookie is readable by script: exchanges it once for an Atlas session.

## 0.17.0 — 2026-10-24

### Added

- `@atlasauth/js/compat`: `createAuth0CompatClient` / `Auth0CompatClient`, a drop-in for `@auth0/auth0-spa-js` on Atlas for framework-free browser apps (`loginWithRedirect`, `handleRedirectCallback`, `loginWithPopup`, `isAuthenticated`, `getUser`, `getIdTokenClaims`, `getTokenSilently` incl. templates and `detailedResponse`, `getTokenWithPopup`, `checkSession`, `logout`), with `Auth0CompatError` codes. What `atlas migrate code --from auth0` rewrites auth0-spa-js onto.
- Device sign-in approval on your own page (RFC 8628): `lookupDeviceAuthorization(client, userCode)`, `approveDeviceAuthorization(client, authorization)` and `denyDeviceAuthorization(...)` over `/v1/client/me/device_authorizations`, with `formatUserCode`, `userCodeFromUrl` and `DeviceAuthorizationError` (`needsReverification` when the app requires a recent re-authentication to approve, `isInvalidCode`).
- SAML Single Logout on sign-out: when the server returns `saml_logout_url`, `signOut()` sends the browser there after the local sign-out, so the identity provider's session ends too. It does not when another account was promoted. `signOut({ samlLogout: false })` keeps the page, `signOut({ samlLogoutRedirectUrl })` picks where the IdP returns the browser, and `SignOutResult.samlLogoutUrl` reports the URL. Also `safeSamlLogoutUrl`.
- Upstream (RP-initiated) logout on sign-out: when the session came from a custom OAuth/OIDC provider or an enterprise OIDC connection with RP-initiated logout on, the server returns `upstream_logout_url` and `signOut()` follows it after the local sign-out. `signOut({ upstreamLogout: false })` keeps the page, `signOut({ returnUrl })` picks where the user lands, and `SignOutResult.upstreamLogoutUrl` reports the URL. `SignOutGuard` takes a `navigate` opener (native hosts), used for SAML Single Logout too.
- A browser follows one logout redirect: if a sign-out returns both `upstream_logout_url` and `saml_logout_url`, the upstream URL is followed and the SAML identity provider is told server-to-server (SOAP back-channel logout, when configured); both URLs are reported. `samlLogoutRedirectUrl` defaults to `returnUrl`.
- WebAuthn PRF: `getPasskeyAssertion` and passkey registration take `prf` (`PasskeyPrfRequest`: `eval`, `evalByCredential`) and `onExtensionResults` (`PasskeyExtensionResults`); the outputs go to your code only and the `finish` body is unchanged. `passkeyExtensionsInput`, `readExtensionResults`.
- Check an emailed one-time code without using it up: `checkEmailCode(client, target, code)` (`EmailCodeCheck` with `expires_at` and `attempts_remaining`) for sign-in first and second factor, sign-up verification, step-up and email-address verification; `emailCodeCheckRequest`, `emailCodeTargetForAttempt`.
- Captcha providers CaptchaFox and Vercel BotID (`attestation_url` / `attestationUrl`, `fetchBotIdAttestation`); `isRenderableCaptcha(provider, flow)` takes the flow.

## 0.16.0 — 2026-10-23

### Added

- `createOrganizationAuditLog(client, { pageSize, action })`: the framework-agnostic pager behind every SDK's `<OrganizationAuditLog/>`, with `organizationAuditLogPath`, `describeAuditAction` and the `OrganizationAuditLogEntry` type.
- Sign-up starts, and every start that can create an account (social, enterprise SSO and SAML, DiscourseConnect, native id_token, external JWT, LDAP, Telegram and wallet sign-ins), send the stable device id, so an instance's accounts-per-device limit counts devices rather than networks, across email and social sign-ups alike. `DEVICE_ID_ROUTES` lists them.
- The recovery codes an MFA enrolment completes the sign-in with: `advance` moves `backup_codes` off the attempt into `FlowState.recoveryCodes` (memory only), and the components show them before exchanging the ticket with `pendingRecoveryCodes`, `acknowledgeRecoveryCodes`, `copyRecoveryCodes`, `downloadRecoveryCodes` / `canDownloadRecoveryCodes` (a `recovery-codes.txt` file), `recoveryCodesText` and `recoveryCodesFrom`.
- The sign-in's MFA steps, shared by every framework SDK: `createMfaEnrollment` (the enrolment step's state and requests: authenticator app with `qrCode`, or a texted code), `prepareMfaEnrollment`, `enrollmentSubmitKey`, `groupSetupKey`, `prepareSecondFactorCode` (`sms` or `email_code`) and `mfaChoicesFrom`.
- `requestForStep` posts a texted enrolment as `{ factor_id, code }` (values with `enrollStrategy: 'phone_code'`).
- `AccountUx.mfa` (`{ totp, sms, totpCodes }`), read from `account.mfa` when the server sends it.
- `beginPasskeySignIn(client, { captcha })`: the passkey sign-in start (`sign_ins/passkey/begin`) with the sign-in captcha folded in. It sends `captcha_token` when the token source has one, and after a `CAPTCHA_REQUIRED` / `CAPTCHA_FAILED` refusal asks once for a fresh token and retries once.

## 0.15.0

### Added

- Referral capture works with any referral program and any consent manager: it reads Referally, Rewardful, Tolt, PromoteKit, FirstPromoter, PartnerStack and Dub (the instance's `browser_sources`), and asks Cookie Munch, OneTrust, Cookiebot, Didomi, Usercentrics, Osano, CookieYes, Complianz, Klaro, any IAB TCF v2 manager or Google Consent Mode for consent (the instance's `consent_provider`).
- `referralSource` (client option, `configureReferralCapture`, and `source` on `signIn` / `referralParams`): your own reader for any other program.
- `detectConsent`, `detectConsentProvider`, `detectReferralSource`, `REFERRAL_BROWSER_SOURCES` and `CONSENT_PROVIDERS` are exported.
- A captured referral says where it came from (`source`) and who decided consent (`consent_by`), also as `ref_source` / `ref_consent_by` on redirects, for the delivery log.

### Changed

- A consent manager on the page decides; `referralConsent` applies when there is none (or when the instance's `consent_provider` is `app`).

### Fixed

- Development instances: sign-in from `localhost` keeps working where the browser blocks the instance's cookie as third-party (Chrome, Safari). On a `pk_test_` key the SDK keeps the session's refresh token in `localStorage` and sends it as `x-refresh-token`; production keys never do.
- After a sign-in completes, the panel says "You're signed in" only once this browser holds the session, and says plainly when the browser didn't keep it, instead of "you are signed in where you started". That message is now shown only for a sign-in completed on another device.
- `withDevBrowser`, `devBrowserEnabled`, `devBrowserToken` and `forgetDevBrowserToken` are exported for custom fetch layers.

## 0.14.0
- **Referral capture v2.** One source per referral, in precedence order and never mixed: the page's referral script (`window.aff.getReferral()` → `{code, clickId, anonId, ts}`), explicit `ref_*` URL parameters (`ref`, `ref_click_id`, `ref_anon_id`, `ref_consent`, `ref_captured_at`), a code in the instance's URL parameters, then the tracking cookie. A URL code no longer travels with the cookie's click id. Click and anonymous ids are sent only with consent (Cookie Munch, `referralConsent`, or `ref_consent=granted` on the URL); without it only the code goes. The cookie may carry `ts` (becomes `captured_at`) and `exp` (an expired cookie is ignored).
- **New redirect helpers:** `signIn({ url | frontendApi, redirectUrl?, referral?: false | 'auto', consent?, config?, navigate? })` / `signUp(...)` go to the hosted page (or any URL, e.g. `/oauth2/authorize`) with the referral as `ref_*` query parameters; `referralParams(options)` and `withReferralParams(url, options)` for your own redirects.
- **New `lookupReferralCode(configOrTemplate, code, { fetchImpl?, timeoutMs? })`** → `{ valid, partnerDisplayName?, refereeReward? } | null` (the instance's public code lookup; null on any failure).
- `ReferralConfig` gains `codeLookupUrl` and `signupCodeField` (from `referrals.code_lookup_url` / `referrals.signup_code_field`). `FapiClientOptions.referral` and `ReferralCaptureOptions.referral` accept `'auto'` (the default). New exports: `referralTime`, `referralFromScript`, `explicitReferralFromSearch`, types `ReferralSourceFields`, `ReferralRedirectOptions`, `HostedRedirectOptions`, `ReferralCodeLookup`. `ReferralPage` gains `aff`. `parseReferralCookie` takes an optional `now`.

## 0.13.0
- **New: referral attribution.** A `FapiClient` captures the referral the visitor arrived with and sends it as `referral: { code, click_id, anon_id, consent, captured_at }` on every sign-in / sign-up start (`/v1/client/sign_ups`, `/v1/client/sign_ins`, OAuth / SSO / SAML / native id_token / passkey / wallet starts) and the steps that continue one, when the instance has referrals on. The code comes from the instance's URL parameters (default `ref`, `via`, `aff`) on the current page, the page the SDK loaded on, and their `redirect_url` / `after_url`. The instance's tracking cookie is read only under consent: Cookie Munch on the page decides (the instance's category, else its fallback category); otherwise the new `referralConsent` option (`'granted'` or a function) does. The SDK never writes the cookie. New `FapiClientOptions.referral?: false` (opt out) and `referralConsent?`; page-wide `configureReferralCapture({ referral, referralConsent })`. The config is read from `referrals` in `GET /v1/client/environment` / `GET /v1/appearance` (one read per page; nothing is fetched when there is no query and no config yet).
- **Referred sign-up challenge.** `fetchInstanceSettings` switches the sign-up and sign-in captcha on when a referral code was captured and the instance's `referrals.challenge_referred_signups` is `always` (as long as a captcha provider is configured). New exports: `referralChallengeRequired`, `withReferralChallenge`, `referralChallengeFlows`, `captureReferral`, `referralConfigFrom`, `parseReferralCookie`, `acceptsReferral`, `seedReferralConfig`, `referralCacheKeyFor`, types `ReferralConfig`, `ReferralCapture`, `ReferralConsent`, `ReferralCaptureOptions`.
- `FapiClient.post` is now `async` (it already returned a promise).

## 0.12.0
- **New: SDK identity and advisories.** `FapiClientOptions.sdk?: AtlasSdkInfo` (`{ name, version }`, default
  `@atlasauth/js`) is sent as `X-Atlas-SDK: <name>/<version>`; an `Atlas-SDK-Advisory` response header is logged once
  per advisory per page load. New exports: `ATLAS_JS_VERSION`, `ATLAS_JS_SDK`, `AtlasSdkInfo`, `SDK_HEADER`,
  `SDK_ADVISORY_HEADER`, `sdkHeaderValue()`, `parseSdkAdvisory()`, `reportSdkAdvisory()`, `resetSdkAdvisoryLog()`,
  `SdkAdvisoryNotice`.
- **New: sign-out events.** `SignOutNotifier` (`subscribe`, `expect(reason)`, `clear`, `signedOut(sessionId, fallback?)`),
  `SignOutEvent` (`{ reason, sessionId }`), `SignOutReason` (`'user' | 'other_tab' | 'session_expired' | 'revoked' |
  'unknown'`), `SignOutListener`, `SIGN_OUT_EVENT` (`'atlas:signout'`), `dispatchSignOutEvent()`, `onAtlasSignOut()` and
  `signOutReasonFromClient()` (reads the new `signed_out_reason` of a signed-out `GET /v1/client`). Every framework
  provider drives one.
- **New: `getTemplateToken(client, sessionId, template)`** → `{ jwt, expiresIn } | null` (`getToken({ template })`), and
  **`getForumulateReaderToken(client, spaceId?)`** → `{ jwt, expiresIn, orgId, spaceId, redeemUrl } | null`
  (`GET /v1/client/forumulate/reader_token`).
- **New: the Atlas captcha (provider `atlas`).** Atlas's own captcha needs no provider account or keys.
  `renderCaptchaWidget` (and so every prebuilt form using `createCaptchaController`) draws it when a flow's provider is
  `atlas`: it fetches a challenge, solves the proof of work in Web Workers (on the page when workers are blocked) and
  shows the shape-matching step only when the server asks for it, with an accessible alternative.
- **New exports:** `renderAtlasCaptcha(container, { fetchChallenge?, challengeUrl?, mode?, labels?, workers? })` →
  `{ token: Promise<string>; stale(): boolean; remove(): void }`, `solveAtlasChallenge(challenge, { workers?, cancelled? })`
  → `Promise<{ n, worker }>`, `searchAtlasRange`, `fetchAtlasChallenge(url, accessible?)`, `encodeAtlasToken(solution)`,
  `ATLAS_CAPTCHA_LABELS`, types `AtlasChallenge`, `AtlasCaptchaOptions`, `AtlasCaptchaLabels`, `AtlasCaptchaHandle`.
- **Added `FlowCaptcha.challengeUrl?: string`** (read from `/v1/appearance` `captchaFlows[flow].challengeUrl`).
- **Added `CaptchaWidgetHandle.stale?(): boolean`**: a solved token about to expire unspent; the captcha controller
  draws a fresh widget instead of sending it.
- **Added an optional third argument to `renderCaptchaWidget` / `getCaptchaToken`:** `{ atlas?: { fetchChallenge?, labels?, workers? } }`.
- `captcha(client).protect(el, action?)` supports `atlas` (the challenge is fetched through the client).
- **New: `atlasCaptchaLabels(lookup)`** → `Partial<AtlasCaptchaLabels>` from a translator or a flat catalog (keys in
  `ATLAS_CAPTCHA_LABEL_KEYS`, e.g. `captcha.puzzleTile`); unknown or echoed keys keep the English default.
- **New: second argument to `createCaptchaController(initial?, settings?)`**: `{ atlasLabels?: () => Partial<AtlasCaptchaLabels> }`,
  read each time a widget is drawn. New type `CaptchaControllerSettings`.

## 0.11.0
- **New: `fetchAtlasInitialState({ publishableKey, frontendApi, fetchImpl?, init?, timeoutMs? })`** →
  `Promise<AtlasInitialState>` (`{ appearance?: unknown; environment?: unknown }`). Fetches `/v1/appearance` and
  `/v1/client/environment` in parallel on the server, for a provider's `initialState`. Never throws: a part that
  fails or takes longer than `timeoutMs` (default 1500) is left out. `init` is passed to both requests (for example
  `{ next: { revalidate: 60 } }`).
- New types `AtlasInitialState` and `FetchInitialStateOptions`.

## 0.10.0
- **New: `planFirstFactor(offered)`** → `{ password: boolean; email: ('email_code' | 'email_link')[]; autoSend: 'email_code' | 'email_link' | null }`.
  The rule every prebuilt sign-in form follows: a password field only when the server offers `password`; with no
  password on offer, send the emailed code (else link) straight away.
- **New: `retryAfterSeconds(errors)`** → the `retry_after` seconds of a 429, or `null`, so a "Resend" button can wait it out.
- **New: `EmailFactor` type** (`'email_code' | 'email_link'`) and `FirstFactorPlan`.
- **Added `FlowState.prepared?: 'email_code' | 'email_link' | null`**: the emailed factor `prepareFactor` sent for the
  current attempt. `advance` keeps it while the attempt and status are unchanged (a wrong code) and clears it otherwise.
- **Changed `prepareFactor`**: keeps `poll_secret` only for `email_link`. A code is typed into this tab, so there is
  nothing to poll for.

## 0.9.1
- **Fixed** the invisible Google sign-in overlay: Google gives its button frame a -10px side margin, which left a strip on the right of the host button where clicks missed Google's button. The margin is now zeroed so the overlay covers the button exactly.

## 0.9.0
- **Added `reason?: string` and `meta?: Record<string, unknown>` to `FieldError`**, parsed from the Frontend API
  error envelope (`{ code, message, reason?, param?, meta? }`). `code` is unchanged. A network failure now carries
  the client-side reason `network`.
- **Added `reason?: string` and `meta?: Record<string, unknown>` to `ApiKeyRequestError`** (new optional
  constructor arguments `reason`, `meta` after `param`). `reauthenticate()` errors carry `.reason` too.
- **New: `localizedErrorMessage(error, strings?, fallback?)`** → the text to show for a server error: the catalog
  string `error.<reason>` (placeholders filled from `meta`), else the server's `message`, else `error.generic`,
  else an English generic sentence — never blank. `strings` is a flat catalog or a `(key) => string | undefined`
  lookup (a lookup that echoes the key counts as missing). `ErrorStrings` accepts any object, so an
  `interface`-typed bundle such as `esES` from `@atlasauth/localizations` passes without a cast.
- **New: `ERROR_REASONS`** (the 38 reasons the shipped catalogs translate), type **`ErrorReason`**,
  **`errorReasonKey(reason)`** (`error.<reason>`), types **`ErrorLike`** and **`ErrorStrings`**, and
  **`catalogLocale(catalog)`** (a bundle's own `locale` tag).
- **New: `FapiClientOptions.locale?: string`** — sent as `Accept-Language` on every request so the server's
  `message` comes back in that language; `FapiClient.locale` getter and **`acceptLanguageFor(tag)`** (normalises
  `pt_BR` → `pt-BR`, rejects anything that is not a plain BCP-47 tag). **`ReauthOptions.locale?: string`** does the
  same for `reauthenticate()`.


## 0.8.0
- **New: `SignOutGuard`** — the safer sign-out every framework provider now drives, so they all behave like
  `@atlasauth/react`: `new SignOutGuard({ request, frontendApi?, store?, tombstones?, retryDelaysMs?,
  frontChannelLogout? })` (`SignOutGuardOptions`). Methods: `revoke(sessionId, { frontchannel?, request? })` →
  `SignOutAttempt` (`{ sessionId, outcome }`; finds the cookie session with `GET /v1/client` when the id is unknown,
  tombstones it before revoking, revokes with one retry, runs front-channel logout, and re-tries a failed revoke in
  the background after 15 s, 1 min and 5 min); `settle(attempt, { strict? })` → `SignOutResult` (throws
  `SignOutError` under `strict`); `promoted(attempt)` → the server-promoted session id to adopt, or null;
  `refuse(sessionId)` → whether a booted session must not be adopted (re-tries its revoke in the background and
  removes the tombstone once it lands); `isSignedOut(id)`; `signal(attempt)` / `learn(message)` for the cross-tab
  `{ signedOut: string[] }` message; `watch(current, onSignedOut)` (another tab signed out of this session);
  `ready`; `dispose()`; `tombstones`. **Added types** `FapiRequest`, `SignOutGuardOptions`, `SignOutAttempt`,
  `SignedOutSignal`.
- **Tombstones on platforms without `localStorage`.** `SessionTombstonesOptions.store?: TombstoneStore` (new type:
  `{ getItem(key), setItem(key, value) }`, sync or async) keeps the tombstones in the platform's own store
  (AsyncStorage, `expo-secure-store`, `chrome.storage`, Capacitor Preferences…). **Added**
  `SessionTombstones.ready: Promise<void>` (settles once the store has been read; immediate for `localStorage`).
- **Email delivery.** `InstanceSettings.emailDelivery: EmailDelivery` (new type: `{ available, passwordReset,
  passwordSignUp }`, read from `email_delivery` on `GET /v1/appearance`; all `true` on a server that does not send
  it). **New helpers:** `emailDeliveryFrom(body)` (an environment / appearance body or the object itself),
  `offeredFirstFactors(strategies, delivery)` (drops `email_code` / `email_link` while email can't be delivered),
  and the constants `EMAIL_DELIVERY_UNKNOWN`, `EMAIL_UNAVAILABLE_MESSAGE`, `EMAIL_FIRST_FACTORS`.
- **New: typed client environment.** `fetchClientEnvironment(client)` → `ClientEnvironment | null` and
  `clientEnvironmentFrom(body)` for `GET /v1/client/environment`: `{ firstFactors, strategies, emailDelivery,
  socialProviders }`, with the new `EnvironmentSocialProvider` type (`provider`, `native`, `mode`, `label`,
  `display_name`, `icon`, `allow_sign_in`, `allow_sign_up`, `client_id?`, `bot_username?`).

## 0.7.0
- **Popup OAuth completes when the opener page sends `Cross-Origin-Opener-Policy: same-origin`.** That
  header puts the provider popup in another browsing-context group: `popup.closed` reads `true` at once and
  the popup has no `window.opener`, so the result could never be posted back and the flow settled as a
  cancel while the popup stayed open. Now the popup lands back on your page with the result in the URL
  fragment (`#atlas_popup_result=…`, never the query string), the SDK there hands it to the opener over
  `BroadcastChannel('atlas:oauth:<nonce>')` (a `localStorage` `storage` event where BroadcastChannel is
  missing) and closes the popup.
- **Changed `startOauthPopup` cancel semantics.** `popup.closed` turning true within 1.5 s of opening means
  the opener link was severed, not that the user closed it: the flow keeps waiting, probing `GET /v1/client`
  with back-off, for up to 5 minutes, and settles as `popup_closed` only on that timeout, an explicit error
  result, `signal` aborting, or a newer popup flow starting. A close after 1.5 s is a cancel after one final
  session probe (as before).
- **Changed `startOauthPopup` request.** It now sends `popup_nonce` and `opener_origin`
  (`window.location.origin`) with `mode: 'popup'`, and opens the popup with the window name `atlas:oauth`.
- **Added** to `startOauthPopup`: `input.signal?: AbortSignal`, `handlers.onSevered?: () => void`,
  `PopupStartResult.severed?: boolean`; new `OAuthPopupInput` type; `POPUP_SEVERED_WINDOW_MS` (1500) and
  `POPUP_SEVERED_TIMEOUT_MS` (300000); `mapOAuthPopupPayload(data)` (the payload half of
  `parseOAuthPopupMessage`).
- **Added popup channel helpers:** `completeOAuthPopupLanding({ win?, ackTimeoutMs? })` →
  `PopupLanding | null` (`{ payload, delivered }`; reads and scrubs the fragment, relays the result and
  closes once the opener acknowledges — call it on startup), `closeOAuthPopupAfterSignIn({ win?, ackTimeoutMs? })`
  (a page that finished a sign-in inside the Atlas popup closes itself when an opener is waiting),
  `listenForPopupResult(nonce, { onResult, onSignedIn? })`, `readPopupLanding(hash)`, `popupChannelName(nonce)`,
  `createPopupNonce()`, `PopupRelayMessage`, and the constants `OAUTH_POPUP_WINDOW_NAME`
  (`'atlas:oauth'`), `POPUP_RESULT_FRAGMENT` (`'atlas_popup_result'`), `POPUP_SIGNAL_CHANNEL`.
- **Sign-out tombstones are shared by every tab.** `SessionTombstones` moved from `sessionStorage` to
  `localStorage`, so after a failed revoke a newly opened tab no longer re-adopts the session. Entries are
  `{ id, at }`, at most 20, kept 30 days, pruned on every read, and keyed per Frontend API origin
  (`atlas:signed-out-sessions:<origin>`). `sessionStorage` is used only when `localStorage` throws; tombstones
  an earlier version kept in `sessionStorage` are carried over.
- **Changed** `new SessionTombstones(options?)`: accepts `{ frontendApi?, storageKey?, now? }`
  (`SessionTombstonesOptions`); a bare storage-key string is still accepted. **Added** `remove(...ids)` (forget
  a tombstone once a later revoke is confirmed) and `subscribe(listener)` (another tab's changes, via the
  `storage` event). `has()`/`list()` re-read storage, so other tabs' changes are seen.

## 0.6.0
- **Per-flow captcha widget rendering**, shared by the prebuilt sign-in / sign-up UIs:
  `renderCaptchaWidget(flow, container)` → `{ token: Promise<string>, remove() }`,
  `getCaptchaToken(flow, container)`, `loadCaptchaProvider(provider, siteKey, win)`,
  `isRenderableCaptcha(provider)`, `flowNeedsCaptcha(flow)`, `isCaptchaError(error)` and
  `CAPTCHA_ERROR_CODES`. Renders Turnstile, hCaptcha, reCAPTCHA v2, v3 and Enterprise, honouring the
  `invisible` / `managed` / `visible` widget mode. A failed script load is retried on the next render.
- **Added types** `FlowCaptcha` (`{ enabled, provider?, siteKey?, widget? }` — one entry of
  `/v1/appearance` `captchaFlows`), `CaptchaFlowKey`, `CaptchaWidgetMode`, `CaptchaWidgetHandle`.
- **Framework-agnostic captcha lifecycle** for the prebuilt forms of every framework SDK:
  `createCaptchaController(options?)` → `CaptchaController` (`needed`, `configure(options)`,
  `attach(el)`, `getToken()`, `reset()`, `destroy()`), with the new `CaptchaControllerOptions` type
  (`{ flow, active, eager?, onSolved? }`); `localizeCaptchaErrors(errors, t)`.
- **Sign-in / sign-up submit helpers:** `signInCaptchaOptions(flow, state, onChallengeSolved)`,
  `advanceWithCaptcha(client, state, values, { captcha?, identifier?, t })` → `{ state, identifier }`
  (adds the captcha token on the identifier / `needs_captcha` step, reports a rejected token as
  `CAPTCHA_FAILED` and draws a fresh widget), and `createSignUp(client, values, { consent, captcha?, t })`
  (posts `/v1/client/sign_ups` with the sign-up captcha's token).
- **Instance settings:** `fetchInstanceSettings(client)` (`GET /v1/appearance`, null on failure),
  `instanceSettingsFrom(body)`, `toSignUpInput(values, consent, captchaToken?)`, and the types
  `InstanceSettings` (`{ captchaFlows, signUpFields, legal }`) and `PublicSignUpField` (moved here from
  `@atlasauth/react`, which re-exports them unchanged).

- **New: `resolveFrontendApi(value, { component?, allowSameOrigin? })`** — validates a provider's
  `frontendApi` and returns the request base URL. Throws an **`AtlasConfigError`** (new, exported;
  `code: AtlasConfigErrorCode` = `'FRONTEND_API_REQUIRED' | 'FRONTEND_API_INVALID'`) when the value is
  missing, non-string, blank, not an absolute `https:` URL (`http:` only for localhost / local development hosts), or
  carries credentials, a query or a fragment. `"same-origin"` (new constant `SAME_ORIGIN_FRONTEND_API`)
  resolves to `""` and a root-relative path such as `"/atlas"` is kept, for reverse proxies; both are refused
  with `allowSameOrigin: false` (native apps). An explicit `""` is the **deprecated** same-origin spelling: it
  still resolves to `""` (one-time console warning pointing at `"same-origin"`), and is refused with
  `allowSameOrigin: false`. Every framework SDK now uses it instead of `frontendApi ?? ''`.
- **New: `revokeSession(request, sessionId, { retries = 1 })`** → `RevokeSessionOutcome`
  (`{ revoked, status, response?, activeSessionId? }`). Retries once on a network failure, 5xx or 429; a 404
  counts as revoked; `activeSessionId` is the parked session the server promoted.
- **New: `SessionTombstones`** — remembers (memory + `sessionStorage`, bounded to 20) the session ids a tab
  signed out of, so a re-boot from a still-valid refresh cookie never re-adopts them.
- **New types:** `SignOutResult` (`{ revoked: boolean; activeSessionId?: string }`), `SignOutError`
  (`code: 'SIGN_OUT_REVOKE_FAILED'`, `sessionId`, `status`), `ResolveFrontendApiOptions`, `RevokeSessionOutcome`.
- **`SignOutOptions.strict?: boolean`** added (reject with `SignOutError` when the revoke fails; honoured by
  `@atlasauth/react`).
- **Popup OAuth:** when the popup closes without posting a result, `startOauthPopup()` checks
  `GET /v1/client` once; if a session now exists it resolves `{ error: 'popup_closed', sessionDetected: true }`
  (new `PopupStartResult.sessionDetected?: boolean`) so the caller re-boots instead of treating it as a cancel.
- **End-user API key self-service.** New `listApiKeys(client, { organizationId? })`,
  `createApiKey(client, input)`, `updateApiKey(client, id, { name })` and
  `revokeApiKey(client, id)` drive `/v1/client/me/api_keys` through a `FapiClient`.
  Added types: `UserApiKey` (`id`, `subject_type`, `subject_id`, `name`, `prefix`, `claims`,
  `scopes`, optional `limits`, `last_used_at`, `expires_at`, `revoked_at`, `created_at`),
  `CreatedUserApiKey` (adds the one-time `secret`, `note`), `UserApiKeyList` (`data`,
  `allowedScopes`, `allowedClaims`, `maxActiveKeys`, `activeCount`) and `CreateUserApiKeyInput`
  (`name`, `expiresAt`, `expiresInSeconds`, `scopes`, `claims`, `organizationId`). A refused call
  throws the new `ApiKeyRequestError` (`code`, `status`, `param`, `needsReverification`).

## 0.5.0
- **OIDC Front-Channel Logout helpers.** `runFrontChannelLogout(urls, { timeoutMs })` loads each
  front-channel logout URL in a hidden, sandboxed iframe and resolves once they have all loaded or
  after the timeout (default 5 s); it never throws, only loads `https:` URLs (and `http://localhost`
  for development), and is a no-op without a DOM (SSR). `runFrontChannelLogoutFromResponse(res)`
  reads `frontchannel_logout_urls` from a Frontend API sign-out response. The framework SDKs'
  `signOut()` uses them; the new `SignOutOptions` type (`{ frontchannel?: boolean }`) is the option
  they accept.


## 0.4.0
- `AttemptView` now carries `id` (`string | null`; `null` only on the pre-attempt captcha
  challenge), plus optional `object`, `identifier` and `expires_at`, matching what the server
  returns, so consumers can read `attempt.id` without a cast.

## 0.3.0
- **Captcha for any action.** New `captcha(client)` returns `config(action?)` (fetch the
  centrally managed public provider + site key), `verify(token, action?)` (server-side check)
  and `protect(element, action?)` (load the provider's widget script, render it, resolve the
  solved token) — so an app can protect any action without hardcoding provider keys.
- New `CaptchaWidgetConfig` and `CaptchaVerification` types, plus `loadCaptchaScript()` /
  `resetCaptchaScripts()`.

## 0.2.0
- **Native-session helpers** for apps without a cookie jar (React Native, Electron, extension
  service workers): `exchangeForSession()` trades a first-party OAuth access token for an Atlas
  session, and `refreshNativeSession()` rotates it without cookies. Both return `null` instead
  of throwing on failure.
- `NativeSessionManager` holds the current session, hands out a fresh session JWT and fires
  `onChange` on every rotation so the new refresh token can be persisted.
  `serializeNativeSession()` / `parseNativeSession()` help store it. New `NativeSession` type.

## 0.1.9
- Fixed: the invisible Google overlay now uses a near-zero opacity instead of exactly `0`.
  Google's button treats an element at `opacity: 0` as not visible and silently ignores the
  click; the overlay stays invisible to users but now receives the click.

## 0.1.8
- Fixed: the native Google overlay now stretches Google's button iframe, which Google injects
  asynchronously, to cover the whole wrapper (re-applied via a `MutationObserver`), so clicks
  near the edges no longer miss.

## 0.1.7
- Added: `renderGoogleOverlayButton` accepts `visible` — `false` (default) keeps Google's button
  as an invisible click target over your own styled button; `true` shows Google's own button.
- Added: `diagnoseProvider()` reports a provider's resolved mode, client id, overlay geometry and
  whether a credential was minted this session, for debugging a dead Google button. New `Rect`,
  `OverlayGeometry` and `ProviderDiagnosis` types; `resetGoogleCredentialFlag()`.
- Changed: the invisible Google overlay is stretched to fill its wrapper, and in development it
  warns in the console when it is misaligned or undersized.

## 0.1.6
- Added: `reportProviderUnavailable(client, provider, reason)` sends a best-effort beacon when a
  native provider (Google) can't be used, so the failure shows up in the dashboard. New
  `ProviderUnavailableReason` type (`'script_blocked' | 'not_rendered'`).
- Changed: device telemetry honours Do-Not-Track — when it is on, no persistent device id is
  stored. New `doNotTrackEnabled()`.

## 0.1.5
- Added: popup-mode social / OIDC sign-in. `startOauthPopup(client, { provider, redirectUrl })`
  opens the provider in a popup, accepts the result only from the Frontend API origin, and falls
  back to a full-page redirect when the popup is blocked. New `parseOAuthPopupMessage()`,
  `PopupOutcome`, `PopupStartResult` and `OAuthPopupHandlers`.
- Added: `FapiClient.frontendApiOrigin`.

## 0.1.4
- Added: `startOauthRedirect(client, { provider, redirectUrl })` starts a redirect OAuth sign-in
  and returns the provider's authorization URL.

## 0.1.3
- Added: `renderGoogleOverlayButton` accepts `oneTap` to also show Google One Tap (off by
  default).

## 0.1.2
- Added: native Google sign-in with replay protection. `mintNativeNonce(client, provider)` gets a
  single-use nonce from Atlas and `nativeSignIn(client, { provider, idToken, nonce })` signs in
  with a provider id token, returning the same `FlowState` as the other sign-in flows.

## 0.1.1
- First published release.
- Sign-in / sign-up flow driver over the Frontend API (`FapiClient`, `initialFlow`, `advance`,
  `startSignUp`, `prepareFactor`, `pollAttempt`) with attempt helpers (`nextStep`, `fieldErrors`,
  `formErrors`).
- Session token cache with refresh scheduling (`TokenCache`) and cross-tab refresh election
  (`winsElection`, `bestChannel`).
- Google Identity Services helpers (`loadGoogleIdentityServices`, `renderGoogleButton`,
  `renderGoogleOverlayButton`), passkeys (`createPasskey`, `getPasskeyAssertion`,
  `passkeysSupported`), Telegram and Sign-In with Ethereum request builders.
- Redirect handling (`readRedirectResult`, `stripRedirectParams`), password reset
  (`startPasswordReset`, `advancePasswordReset`), step-up re-authentication
  (`reauthenticate`), connecting an extra provider (`connectExternalAccount`) and provider
  tokens (`getProviderToken`).
- Silent cross-site session check (`checkSession`, `handleSilentCallback`) and device
  telemetry (`sendTelemetry`).
- Authorization helpers re-exported from `@atlasauth/authz` (`hasFromClaims`,
  `protectFromClaims`, `evaluate`, `ForbiddenError`, …).
