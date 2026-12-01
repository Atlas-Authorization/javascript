# @atlasauth/testing changelog

## 0.8.0

- `getSessionToken({ organizationId })` returns a token already scoped to that organization (one call, no active-organization switch or refresh), and `createOrganization: { name }` makes a throwaway one with the user as its admin. The result also carries `refreshToken` and `organizationId`.

## 0.7.0

- **behaviour:** Cypress helpers use the instance's suffixed cookie names when cookie isolation is on.

## 0.6.0

- New `createTestUser`, `createTestOrg`, `createTestMembership`, `createTestRole`, `seedScenario`, `waitForMessage` and `signWebhook` helpers for the emulator.

## 0.5.0 — 2026-11-12

- `@atlasauth/testing/e2e`: Playwright fixtures for throwaway users, testing-token sign-in through your own pages, TOTP codes, a virtual passkey device and cleanup.

## Unreleased

## 0.5.1 — 2026-11-14

- Takes `@atlasauth/backend` as a peer dependency (`>=0.49.0 <1.0.0`) instead of pinning one exact version, so an app has a single copy of it.

### Added

- `@atlasauth/testing/e2e`: Playwright fixtures. `base.extend<AtlasFixtures>(atlasFixtures({ secretKey }))` adds `newUser` (throwaway users on a development instance, deleted when the test ends), `atlasPage` (testing token installed, so the captcha is waived) and `passkeyDevice` (WebAuthn virtual authenticator). Also `createTestUser` (optionally with a known TOTP secret), `deleteTestUser`, `totpCode`, `signInViaPage` and `addVirtualAuthenticator`. A production key is refused.

## 0.4.0 — 2026-11-02

### Added

- `getSessionToken({ secretKey, userId | email })` returns `{ jwt, sessionId }` for a test user on a development instance; a production key is refused.

## 0.3.0 — 2026-10-30

### Added
- `signInAs(page, userId, { secretKey, redirectUrl? })` in `@atlasauth/testing/playwright`: signs the page in as a user through the real Atlas sign-in (a one-time URL from `POST /v1/testing/sign_in_url`, development instances), then waits for the SDK to finish the exchange.
- `getSignInUrl()` (framework-neutral, for Cypress tasks, WebDriver, Puppeteer) and `AtlasSignInError`. These throw on failure instead of failing soft.

### Fixed
- `getTestingToken()` reads the `jwt` field the Backend API returns; it resolved to `null` before, so the testing token was never attached.

## 0.2.0

### Added
- Re-exports `createTestIssuer`, `TEST_TOKEN_TAMPERS` and their types (`TestIssuer`, `CreateTestIssuerOptions`, `MintIdTokenOptions`, `TestAuthorizeOptions`, `TestAuthorizeResult`, `TestTokenTamper`) from `@atlasauth/backend` 0.9.0, so backend unit tests can mint session and ID tokens and run a redirect sign-in offline from the same import as the end-to-end helpers.

## 0.1.0

First published release.

### Added
- `getTestingToken()` mints a short-lived testing token from a secret key so end-to-end suites bypass bot/abuse protection.
- `atlasSetup()` returns a shared setup whose `getToken()` mints the testing token once and reuses it across the suite.
- `@atlasauth/testing/playwright`: `setupAtlasTestingToken()` and `createTestingTokenRoute()` attach the token to Atlas requests.
- `@atlasauth/testing/cypress`: `addAtlasCommands()` registers Cypress commands.
- Fail-soft: if a token cannot be minted, helpers resolve to `null` or no-op instead of throwing.
