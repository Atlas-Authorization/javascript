'use client';
import type { PasskeyExtensionResults, PasskeyPrfRequest } from '@atlasauth/js';

import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
} from 'react';
import {
  journeyRedirectUrl,
  flowNeedsCaptcha,
  atlasCaptchaLabels,
  acknowledgeExistingAccount,
  continueOnHostedPage,
  acknowledgeRecoveryCodes,
  pendingExistingAccountNotice,
  enrollmentSubmitKey,
  pendingRecoveryCodes,
  fetchLastSignInMethod,
  isLastUsed,
  lastUsedMethodLabel,
  mintNativeNonce,
  nativeSignIn,
  attemptPasswordHoldProof,
  nextStep,
  offeredFirstFactors,
  planFirstFactor,
  prepareAppApproval,
  prepareFactor,
  preparePasswordHoldProof,
  resendSignUpVerification,
  retryAfterSeconds,
  renderGoogleOverlayButton,
  reportProviderUnavailable,
  startOauthRedirect,
  startOauthPopup,
  signUp as hostedSignUp,
  filterFactors,
  methodAllowed,
  type AttemptView,
  type EmailFactor,
  type FieldError,
  type ReferralConsent,
} from '@atlasauth/js';
import { useAtlas } from './AtlasProvider';
import { useAllowedMethods, useMethodFilterToken } from './allowed-methods';
import { runSignedIn as runSignedInHooks, type ExchangeError, type SignedInContext } from './signed-in';
import {
  FapiClient,
  advance,
  flowFromPending,
  pollAttempt,
  shouldKeepPolling,
  pollAnswerStale,
  type FlowState,
} from './fapi';
import { useClass, useClasses, useErrorText, useFapiClient, useText } from './components-shared';
import { localizeCaptchaErrors, useCaptcha } from './captcha';
import { forceCaptchaFlow, useReferralChallenge, useStableReferralConsent } from './referral';
import {
  AppApprovalSecondFactorOption,
  DuoSecondFactorOption,
  MfaEnrollmentFields,
  RecoveryCodes,
  SecondFactorCodeOption,
  PasskeySecondFactorOption,
  useMfaChoices,
  useMfaEnrollment,
} from './mfa-steps';
import { PolicyAcceptStep } from './policies';
import { ATLAS_REACT_SDK } from './version';

/**
 * §10.2 components.
 *
 * `<SignIn/>` and `<SignUp/>` are "full multi-step flows driven entirely by the
 * server-side attempt status". That phrase is the design: this file contains no
 * decision about what comes next. It renders whatever `status` the server
 * returned, via the exhaustive mapping in @atlasauth/js — so adding a step to the
 * flow is a server change, and a client that has not shipped yet degrades to a
 * visible "needs an update" rather than a blank screen.
 *
 * This module holds the shared flow shell (`<AttemptFlow>`), the driver hook
 * (`useFlow`) and the social sign-in buttons; `<SignIn>`/`<SignUp>` compose them
 * from their own sibling files.
 */

export interface FlowProps {
  /** Where to send the user once the flow completes. */
  afterUrl?: string;
  /**
   * Runs once the session is held, BEFORE the redirect to `afterUrl`, and is awaited: the panel shows its
   * pending state meanwhile and navigates only when it resolves. A returned string overrides `afterUrl`;
   * a throw keeps the user on the panel with an error and does not navigate. Use it to trade the Atlas
   * token for your own session. Runs after `exchange` when both are set.
   */
  onSignedIn?: (ctx: SignedInContext) => Promise<string | void>;
  /**
   * A path on your app (`/api/auth/atlas/session`) that receives `POST` with the session token (as
   * `{ token }` and as a bearer `Authorization` header) once the session is held. The panel navigates only
   * after it answers 2xx; any other answer keeps the user on the panel with an error. Pair it with
   * `createSessionExchange` from `@atlasauth/nextjs/server`.
   */
  exchange?: string;
  /**
   * Called when `exchange` is refused (any non-2xx answer) with the answer's `status`, its `code`
   * and `message` when the JSON body has them, and the parsed `body`. The panel shows that `message`
   * (instead of a generic error) and stays on the page.
   */
  onExchangeError?: (error: ExchangeError) => void;
  /**
   * Sign the Atlas session out when `exchange` is refused, so `useAuth().isSignedIn` becomes false and
   * your app and Atlas agree the person is not signed in. Default `true`; pass `false` to keep the session.
   */
  signOutOnRefuse?: boolean;
  /**
   * Offer only these sign-in methods: `password`, `email_code`, `email_link`, `phone_code`, `passkey`,
   * `oauth_<provider>` (`oauth_google`), a family (`oauth`, `enterprise_sso`). It narrows what the instance has on,
   * never adds a method. A plain list only changes what the panel draws. Pass the signed token instead
   * (`token` from `pageTemplates.hostedMethodFilter` in `@atlasauth/backend`) and the server enforces it too:
   * it is sent with every call, bound to each attempt, and no session is created for a method outside it.
   */
  allowedMethods?: string[] | string;
  /**
   * `<SignUp>`: offer the instance's plans as a step before the account form and,
   * once the account exists, send the user straight to Checkout for the chosen
   * plan (they return to `afterUrl`, else the current page). `required` makes the
   * choice mandatory; `optional` lets them skip. Only user (B2C) plans are shown.
   */
  planSelection?: 'optional' | 'required';
  /**
   * `<SignIn>`: where "No account? Sign up" goes. Default: the instance's hosted
   * sign-up page (carrying the visitor's referral). `null` hides the link (your
   * page has its own). It is always shown, never only after a failed sign-in, so
   * it says nothing about whether an email has an account.
   */
  signUpUrl?: string | null;
  /**
   * `<SignUp>`: where the existing-account notice's "Forgot password?" goes.
   * Default: the instance's hosted sign-in page. `null` hides the link.
   */
  resetPasswordUrl?: string | null;
  /**
   * `<SignUp>`: where "Sign in" goes once an emailed link confirmed the address and
   * made no session here. Default: the instance's hosted sign-in page. `null` hides it.
   */
  signInUrl?: string | null;
  /**
   * Also show Google One-Tap above the "Sign in with Google" button. OFF by
   * default: the button alone (a user-initiated popup) converts better and never
   * surprises the user with an auto-prompt. One-Tap is a separate GSI call, so
   * this only adds it — the button is unaffected.
   */
  googleOneTap?: boolean;
  /**
   * §10 hide the panel's own title. The `<SignIn>`/`<SignUp>` card renders its
   * own heading; set this when your page already has a "Sign in" heading above
   * the panel, so the word doesn't appear twice.
   */
  hideTitle?: boolean;
  /**
   * `<SignIn>`: once the user is signed in, show the dismissible "add a passkey" prompt in place of
   * the form. It appears only when the instance's rollout or a running passkey campaign says so, and
   * respects the cooldown. Leave `afterUrl` unset (or navigate yourself from `onAdded`) so the page is
   * still there to show it.
   */
  passkeyPrompt?: boolean;
  /**
   * §oauth popup mode — `"popup"` completes social/OIDC sign-in in a popup
   * (GSI-style: click, approve, it closes, you're signed in, the page never
   * navigates), falling back to a full redirect when the popup is blocked.
   * Defaults to the `<AtlasProvider oauthMode>` value, else `"redirect"`.
   */
  oauthMode?: 'popup' | 'redirect';
  /**
   * Fired once when a native (in-page) provider — today Google (GSI) — could not be
   * used and its button has fallen back to the redirect flow: the library was blocked
   * (`'script_blocked'`) or drew no button (`'not_rendered'`). The button keeps
   * working via redirect regardless; this is purely so your page can show honest copy
   * ("Google sign-in is blocked by your browser") without inspecting Atlas's DOM.
   */
  onProviderUnavailable?: (provider: string, reason: ProviderUnavailableReason) => void;
  /**
   * Referral attribution. The form sends the referral the visitor arrived with
   * (the instance's URL parameters, and its tracking cookie under consent) on
   * sign-in / sign-up, when the instance has referrals on. `false` turns that off.
   */
  referral?: false;
  /**
   * The app's own consent decision for the referral tracking cookie, used only
   * when Cookie Munch is not on the page: `'granted'` (or a function returning
   * it) lets the form read the cookie. Default: the cookie is not read.
   */
  referralConsent?: ReferralConsent;
  /**
   * customer spec 4.5 — how the native Google sign-in button is rendered. This is
   * the spec's `appearance:"host"|"google"`; it is named `googleButton` (NOT
   * `appearance`) because `appearance` is already the THEMING prop on
   * `<AtlasProvider>`.
   *
   * - `'host'` (default, = today's behaviour): render the app's OWN styled button —
   *   themed by the `appearance` design tokens / `socialButton` element — with
   *   Google's real GSI button overlaid INVISIBLY on top. The user sees your
   *   button; the click lands on Google's, minting an id_token in-page (no secret,
   *   no redirect). Use this to keep one consistent button look across providers.
   * - `'google'`: render Google's OWN "Sign in with Google" GSI button, VISIBLY, in
   *   place of the styled host button. Google controls that button's look (you can't
   *   theme it); pick this if you'd rather not maintain a styled button at all.
   *
   * In BOTH modes the button still falls back to the ordinary redirect OAuth flow
   * (and fires {@link FlowProps.onProviderUnavailable}) if GSI is blocked or never
   * renders — a dead GSI is never a blank, unclickable surface. Stops teams
   * hand-rolling the invisible-overlay technique themselves.
   */
  googleButton?: GoogleButtonMode;
  /**
   * Request the WebAuthn `prf` extension in the passkey ceremony: when `<SignUp>`
   * creates a passkey, and when `<SignIn>` signs in with one (the button or
   * autofill). A secret derived from the passkey and your salt, for client-side
   * encryption keys. The outputs go to {@link FlowProps.onPasskeyExtensionResults}
   * only and never reach Atlas.
   */
  passkeyPrf?: PasskeyPrfRequest;
  /** Receives the passkey ceremony's client extension results (the PRF outputs). */
  onPasskeyExtensionResults?: (results: PasskeyExtensionResults) => void;
  /**
   * Policy acceptance (terms, privacy, any policy the instance publishes):
   * `'combined'` (default) shows one checkbox for every checkbox-mode policy,
   * `'separate'` one checkbox per policy.
   */
  policyConsent?: 'combined' | 'separate';
  /**
   * Where `<SignIn>` draws its alternative methods (the passkey button and the
   * social / "Continue with Atlas" buttons): `'inside'` the card, under the form;
   * `'below'` the card (the default, as before); or `'above'` it. `<SignUp>`
   * keeps its alternatives inside the card already.
   */
  layout?: { alternativeMethods?: 'inside' | 'below' | 'above' };
  /**
   * Prefill the form: `email` goes in the email (identifier) field. Without it,
   * a `login_hint` or `email` query parameter on the page URL is used.
   */
  initialValues?: { email?: string };
}

/**
 * The form's values, with the email field prefilled from `email`, else (after
 * mount, so a server render matches) the page's `login_hint` / `email` query.
 * `key` null turns the prefill off.
 */
export function usePrefilledValues(key: string | null, email?: string) {
  const [values, setValues] = useState<Record<string, string>>(() => (key && email ? { [key]: email } : {}));
  useEffect(() => {
    if (!key || email || typeof window === 'undefined') return;
    const query = new URLSearchParams(window.location.search);
    const hint = query.get('login_hint') || query.get('email');
    if (hint) setValues((v) => (v[key] ? v : { ...v, [key]: hint }));
  }, [key, email]);
  return [values, setValues] as const;
}

/** What lifts a password hold on this instance: the emailed code, or a link where it verifies by link only. */
function passwordHoldProof(emailVerification: string | null | undefined): EmailFactor {
  return emailVerification === 'link' ? 'email_link' : 'email_code';
}

/**
 * The server-driven flow shell.
 *
 * Every branch comes from `nextStep`, which is exhaustive — including the
 * `unknown` case, which renders an honest message instead of nothing.
 */
// A stable default: the cleared-errors check below compares by identity.
const NO_ERRORS: FieldError[] = [];

export function AttemptFlow({
  attempt,
  onSubmit,
  busy,
  errors: errorsGiven = NO_ERRORS,
  titleKey,
  hideTitle,
  captcha,
  prepared = null,
  matchCode = null,
  onLinkResent,
  onPrepare,
  onUsePassword,
  sessionKept,
  recoveryCodes = null,
  onRecoveryCodesSaved,
  onUploadFile,
  onPolicyDecline,
  prefill,
  alternatives,
  passwordHold = null,
  signInHref = null,
}: {
  attempt: AttemptView | null;
  onSubmit(values: Record<string, string>): void;
  busy: boolean;
  errors?: FieldError[];
  titleKey: string;
  hideTitle?: boolean;
  /**
   * The captcha widget slot (see `useCaptcha`), drawn above the submit button on
   * the identifier step (an always-on sign-in captcha) and on the challenge step
   * the server demands with `needs_captcha`.
   */
  captcha?: ReactNode;
  /**
   * §5.3 the emailed factor this attempt was sent (`FlowState.prepared`): the
   * first-factor step then collects the code, or says to open the link.
   */
  prepared?: EmailFactor | 'app_approval' | null;
  /** `FlowState.matchCode`: shown while a mailed link waits, to type if it's opened on another device; for `app_approval`, the number to tap in the app. */
  matchCode?: string | null;
  /** A sign-up's link was re-sent: its new code and poll secret replace the old ones. */
  onLinkResent?(next: FlowState): void;
  /**
   * Send (or resend) an emailed factor (`useFlow().prepare`). Without it the
   * first-factor step offers the password only.
   */
  onPrepare?(strategy: EmailFactor | 'app_approval'): void;
  /** Back from the emailed factor to the password field. */
  onUsePassword?(): void;
  /** `FlowState.sessionKept`: whether this browser kept the session the sign-in created. */
  sessionKept?: boolean;
  /**
   * The recovery codes an MFA enrolment just completed the sign-in with
   * (`pendingRecoveryCodes(state)`): drawn once instead of the form, and
   * "I've saved my codes" calls {@link onRecoveryCodesSaved} to finish.
   */
  recoveryCodes?: string[] | null;
  onRecoveryCodesSaved?(): void;
  /** A journey `file` field: upload the picked file, answer its upload id (or null with the reason in `errors`). Absent = a text box for the reference. */
  onUploadFile?(field: string, file: File): Promise<string | null>;
  /** The user declined a policy the sign-in was waiting on: cancel the attempt (`needs_policy_acceptance`). */
  onPolicyDecline?(policy: { key: string; title: string }): void;
  /** Prefill the identifier (see {@link FlowProps.initialValues}); absent = no prefill. */
  prefill?: FlowProps['initialValues'];
  /** Drawn inside the card, under the form (`layout.alternativeMethods: 'inside'`). */
  alternatives?: ReactNode;
  /** `FlowState.passwordHold`: offers the emailed proof, whichever factors the instance signs in with. */
  passwordHold?: FlowState['passwordHold'];
  /** Sign-up only: the sign-in link beside the code step's "an account already uses this email". */
  signInHref?: string | null;
}) {
  const t = useText();
  const errorText = useErrorText();
  const { instanceSettings } = useAtlas();
  const cardClass = useClass('card', 'atlas-card');
  const titleClass = useClass('headerTitle', 'atlas-title');
  const inputClass = useClass('formFieldInput', 'atlas-input');
  const buttonClass = useClass('formButtonPrimary', 'atlas-button');
  const errorClass = useClass('formFieldError', 'atlas-error');
  const cls = useClasses();

  const [values, setValues] = usePrefilledValues(prefill ? 'identifier' : null, prefill?.email);
  const step = attempt ? nextStep(attempt) : { kind: 'collect_identifier' as const };
  // A journey form the person left half done comes back with what they saved: seed it once per form.
  const owedForm = attempt?.pending_required_actions?.[0];
  const owedFormId = owedForm?.action === 'journey_form' ? owedForm.id : null;
  useEffect(() => {
    if (!owedFormId || !owedForm?.fields) return;
    const seed: Record<string, string> = {};
    for (const f of owedForm.fields) if (f.value !== undefined) seed[`field:${f.key}`] = Array.isArray(f.value) ? f.value.join(',') : String(f.value);
    if (Object.keys(seed).length) setValues((cur) => ({ ...seed, ...cur }));
  }, [owedFormId]); // eslint-disable-line react-hooks/exhaustive-deps
  // The MFA steps: what the app offers, and the enrolment step's own state.
  const allowedMethods = useAllowedMethods();
  const mfaChoices = useMfaChoices();
  const enrolment = useMfaEnrollment(attempt?.id ?? null, step.kind === 'enroll_second_factor');
  const enrolSubmitKey = step.kind === 'enroll_second_factor' ? enrollmentSubmitKey(enrolment.state) : null;
  /**
   * The first factors this form may offer: the server's list, minus email code /
   * link while the app can't deliver email (a capability of the app, never a
   * per-identifier filter). When nothing is left there is no factor this form
   * can collect, so it says why instead of asking for a password.
   */
  const firstFactors =
    step.kind === 'collect_first_factor'
      ? filterFactors(offeredFirstFactors(step.strategies, instanceSettings?.emailDelivery), allowedMethods)
      : [];
  const noFirstFactor =
    step.kind === 'collect_first_factor' && step.strategies.length > 0 && firstFactors.length === 0;
  /**
   * Password only when the server offers it; otherwise `useFlow` has already
   * emailed the code (or link) and this step collects it. See `planFirstFactor`.
   */
  const plan = planFirstFactor(firstFactors);
  const holdOption =
    passwordHold && !passwordHold.released && instanceSettings?.emailDelivery?.available !== false
      ? passwordHoldProof(instanceSettings?.account?.emailVerification)
      : null;
  const emailOptions = onPrepare ? (holdOption && !plan.email.includes(holdOption) ? [...plan.email, holdOption] : plan.email) : [];
  const sent = step.kind === 'collect_first_factor' && !noFirstFactor ? prepared : null;
  // Sending on its own (no password on offer): nothing to type until it lands.
  const sending =
    step.kind === 'collect_first_factor' && !noFirstFactor && sent === null && !plan.password && emailOptions.length > 0;
  const identifier = passwordHold?.email ?? (attempt as { identifier?: string | null } | null)?.identifier ?? '';
  // A sign-up on an instance that verifies by link only: nothing to type — the
  // tab polls until the emailed link is opened (anywhere).
  const linkOnlySignUp =
    step.kind === 'collect_email_code' &&
    attempt?.object === 'sign_up_attempt' &&
    instanceSettings?.account?.emailVerification === 'link';

  /**
   * "Resend" waits out the server's `retry_after` when it answered 429, rather
   * than letting the user hit the same limit again.
   */
  // A wrong code's message no longer applies once a new code has gone out.
  const [clearedErrors, setClearedErrors] = useState<FieldError[] | null>(null);
  const errors = clearedErrors === errorsGiven ? [] : errorsGiven;
  const clearShownErrors = () => setClearedErrors(errorsGiven);
  const waitFor = step.kind === 'collect_first_factor' ? retryAfterSeconds(errors) : null;
  const [cooldown, setCooldown] = useState(0);
  useEffect(() => {
    if (!waitFor) return;
    setCooldown(waitFor);
    const timer = setInterval(() => setCooldown((s) => (s <= 1 ? 0 : s - 1)), 1_000);
    return () => clearInterval(timer);
  }, [waitFor, errors]);

  const field = (
    name: string,
    labelKey: string,
    type = 'text',
    extra: { autoComplete?: string; inputMode?: 'numeric' | 'tel' } = {},
  ) => (
    <label key={name} className={cls('formField', 'atlas-field')}>
      <span className={cls('formFieldLabel', 'atlas-field-label')}>{t(labelKey)}</span>
      <input
        className={inputClass}
        type={type}
        name={name}
        autoComplete={extra.autoComplete}
        inputMode={extra.inputMode}
        value={values[name] ?? ''}
        onChange={(event) => setValues((v) => ({ ...v, [name]: event.target.value }))}
      />
      {errors
        .filter((error) => error.param === name)
        .map((error) => (
          <span key={error.code} className={errorClass}>
            {errorText(error)}
          </span>
        ))}
    </label>
  );

  const fields = () => {
    switch (step.kind) {
      case 'collect_identifier':
        // `webauthn`: saved passkeys appear in this field's autofill while <SignIn> holds a conditional request.
        return [field('identifier', 'signIn.identifierLabel', 'email', { autoComplete: 'username webauthn' })];
      case 'collect_first_factor':
        if (noFirstFactor) {
          return [
            <p key="email-unavailable" className={errorClass} role="alert" data-atlas-email-unavailable="">
              {t('signUp.emailUnavailable')}
            </p>,
          ];
        }
        if (sent === 'email_code') {
          return [
            <p key="code-sent" className={cls('text', 'atlas-text')} data-atlas-code-sent="">
              {t('signIn.codeSentTo', { email: identifier })}
            </p>,
            field('code', 'signIn.emailCodeLabel', 'text', { autoComplete: 'one-time-code', inputMode: 'numeric' }),
          ];
        }
        if (sent === 'email_link') {
          return [
            <p key="link-sent" className={cls('text', 'atlas-text')} data-atlas-link-sent="">
              {t('signIn.linkSentTo', { email: identifier })}
            </p>,
            matchCode ? <MatchCodeHint key="match-code" code={matchCode} /> : null,
          ];
        }
        if (sent === 'app_approval') {
          return [
            <p key="approval-sent" className={cls('text', 'atlas-text')} data-atlas-approval-sent="">
              {t('signIn.appApprovalTapNumber')}
            </p>,
            matchCode ? (
              <p key="approval-number" className={cls('text', 'atlas-text')} data-atlas="approval-number">
                <strong><code>{matchCode}</code></strong>
              </p>
            ) : null,
          ];
        }
        if (sending) {
          return [
            <p key="sending" className={cls('text', 'atlas-text')} aria-live="polite">
              {t('signIn.sending')}
            </p>,
          ];
        }
        return [
          ...(passwordHold?.released
            ? [
                <p key="released" className={cls('text', 'atlas-text')} data-atlas-password-released="">
                  {t('signIn.passwordHoldReleased')}
                </p>,
              ]
            : []),
          field('password', 'signIn.passwordLabel', 'password', { autoComplete: 'current-password' }),
        ];
      case 'collect_second_factor':
        // "Text me a code instead" / "Email me a code instead", where the app offers them.
        return [
          field('code', 'mfa.codeLabel'),
          ...(mfaChoices.sms && attempt?.id
            ? [<SecondFactorCodeOption key="sms-2fa" attemptId={attempt.id} strategy="sms" onSent={clearShownErrors} />]
            : []),
          ...(mfaChoices.emailCode && attempt?.id
            ? [<SecondFactorCodeOption key="email-2fa" attemptId={attempt.id} strategy="email_code" onSent={clearShownErrors} />]
            : []),
          ...(instanceSettings?.account?.appApproval?.stepUp && attempt?.id
            ? [
                <AppApprovalSecondFactorOption
                  key="app-approval-2fa"
                  attemptId={attempt.id}
                  onSubmit={onSubmit}
                  stopped={errors.some((e) => e.reason === 'app_approval_denied' || e.reason === 'app_approval_expired')}
                />,
              ]
            : []),
          ...(mfaChoices.duo && attempt?.id
            ? [<DuoSecondFactorOption key="duo-2fa" attemptId={attempt.id} onSubmit={onSubmit} />]
            : []),
          ...(mfaChoices.passkey && mfaChoices.passkeyCeremony?.hostedSignInUrl && attempt?.id
            ? [
                <PasskeySecondFactorOption key="passkey-2fa" attemptId={attempt.id} onChoose={() => continueOnHostedPage(mfaChoices, attempt.id!, 'needs_second_factor')} />,
              ]
            : []),
        ];
      case 'enroll_second_factor':
        /**
         * The authenticator app (QR code, setup key, then its code — two
         * consecutive codes where the app asks for them, §5.6) or, where the
         * app can text, a phone number and the texted code.
         */
        return [
          <MfaEnrollmentFields
            key="enrol"
            controller={enrolment.controller}
            state={enrolment.state}
            busy={busy}
            field={field}
            clearValues={() => setValues({})}
          />,
        ];
      case 'collect_email_code':
        if (linkOnlySignUp) {
          return [
            <p key="link-sent" className={cls('text', 'atlas-text')} data-atlas-link-sent="" aria-live="polite">
              {t('signUp.linkSentTo', { email: attempt?.identifier ?? '' })}
            </p>,
            matchCode ? <MatchCodeHint key="match-code" code={matchCode} /> : null,
            attempt ? <ResendSignUpLink key="resend" attempt={attempt} onResent={onLinkResent} /> : null,
          ];
        }
        return [field('code', 'signIn.emailCodeLabel'), matchCode ? <MatchCodeHint key="match-code" code={matchCode} /> : null];
      case 'collect_new_password':
        return [field('password', 'reset.newPasswordLabel', 'password')];
      case 'complete_required_action': {
        // The user owes a step (USR-04): ask for what the first one needs.
        const owed = step.actions[0];
        if (owed?.action === 'update_password') return [field('password', 'reset.newPasswordLabel', 'password', { autoComplete: 'new-password' })];
        if (owed?.action === 'update_profile') {
          return [
            field('first_name', 'requiredAction.firstNameLabel', 'text', { autoComplete: 'given-name' }),
            field('last_name', 'requiredAction.lastNameLabel', 'text', { autoComplete: 'family-name' }),
          ];
        }
        if (owed?.action === 'complete_profile') {
          // Progressive profiling: the fields the application asked for; optional-only steps can be skipped.
          const asked = owed.fields ?? [];
          return [
            ...asked.map((f) => (
              <label key={f.key} className={cls('formField', 'atlas-field')}>
                <span className={cls('formFieldLabel', 'atlas-field-label')}>{f.label}{f.required ? ' *' : ''}</span>
                <input
                  className={inputClass}
                  type={f.type === 'tel' || f.type === 'email' || f.type === 'url' || f.type === 'number' || f.type === 'date' ? f.type : 'text'}
                  name={`field:${f.key}`}
                  placeholder={f.placeholder ?? undefined}
                  value={values[`field:${f.key}`] ?? ''}
                  onChange={(event) => setValues((v) => ({ ...v, [`field:${f.key}`]: event.target.value }))}
                />
              </label>
            )),
            asked.every((f) => !f.required) ? (
              <button key="skip" type="button" className={buttonClass} disabled={busy} onClick={() => onSubmit({ action: 'complete_profile', skip: 'true' })}>
                {t('requiredAction.skip')}
              </button>
            ) : null,
          ];
        }
        if (owed?.action === 'journey_form') {
          // A server-driven form from the sign-in journey: rendered from its fields.
          const asked = owed.fields ?? [];
          const set = (key: string, v: string) => setValues((cur) => ({ ...cur, [`field:${key}`]: v }));
          return [
            owed.title ? <h2 key="title" className={cls('headerTitle', 'atlas-title')}>{owed.title}</h2> : null,
            owed.intro ? <p key="intro" className={cls('text', 'atlas-text')}>{owed.intro}</p> : null,
            ...asked.map((f) => {
              const name = `field:${f.key}`;
              // What the person typed, else what they saved earlier (a list is comma-joined, a checkbox 'true' / 'false').
              const saved = f.value === undefined ? '' : Array.isArray(f.value) ? f.value.join(',') : String(f.value);
              const val = values[name] ?? saved;
              const optionLabel = (o: string) => f.option_labels?.[o] ?? o;
              const label = <span className={cls('formFieldLabel', 'atlas-field-label')}>{f.label}{f.required ? ' *' : ''}</span>;
              const help = f.help ? <small key="help" className={cls('text', 'atlas-text')}>{f.help}</small> : null;
              if (f.type === 'checkbox') {
                return (
                  <label key={f.key} className={cls('formField', 'atlas-field')}>
                    <input type="checkbox" name={name} checked={val === 'true'} onChange={(event) => set(f.key, event.target.checked ? 'true' : 'false')} />
                    {label}
                    {f.link && f.link.url.startsWith('https://') ? <> <a href={f.link.url} target="_blank" rel="noopener noreferrer">{f.link.text}</a></> : null}
                    {help}
                  </label>
                );
              }
              if (f.type === 'multi_select') {
                const picked = val ? val.split(',').filter(Boolean) : [];
                return (
                  <fieldset key={f.key} className={cls('formField', 'atlas-field')}>
                    <legend>{label}</legend>
                    {f.options.map((o) => (
                      <label key={o}>
                        <input type="checkbox" name={name} value={o} checked={picked.includes(o)} onChange={(event) => set(f.key, (event.target.checked ? [...picked, o] : picked.filter((x) => x !== o)).join(','))} />
                        {optionLabel(o)}
                      </label>
                    ))}
                    {help}
                  </fieldset>
                );
              }
              if (f.type === 'select') {
                return (
                  <label key={f.key} className={cls('formField', 'atlas-field')}>
                    {label}
                    <select className={inputClass} name={name} value={val} onChange={(event) => set(f.key, event.target.value)}>
                      <option value="" />
                      {f.options.map((o) => <option key={o} value={o}>{optionLabel(o)}</option>)}
                    </select>
                    {help}
                  </label>
                );
              }
              if (f.type === 'textarea') {
                return (
                  <label key={f.key} className={cls('formField', 'atlas-field')}>
                    {label}
                    <textarea className={inputClass} name={name} rows={3} placeholder={f.placeholder ?? undefined} value={val} onChange={(event) => set(f.key, event.target.value)} />
                    {help}
                  </label>
                );
              }
              if (f.type === 'file' && onUploadFile) {
                return (
                  <label key={f.key} className={cls('formField', 'atlas-field')}>
                    {label}
                    <input
                      className={inputClass}
                      type="file"
                      name={name}
                      accept={f.accept?.join(',') || 'image/png,image/jpeg,image/gif,image/webp,application/pdf'}
                      disabled={busy}
                      onChange={async (event) => {
                        const file = event.target.files?.[0];
                        if (!file) return;
                        const id = await onUploadFile(f.key, file);
                        if (id) set(f.key, id);
                      }}
                    />
                    {val ? <span className={cls('text', 'atlas-text')}>{'\u2713'}</span> : null}
                    {help}
                  </label>
                );
              }
              return (
                <label key={f.key} className={cls('formField', 'atlas-field')}>
                  {label}
                  <input
                    className={inputClass}
                    type={f.type === 'phone' ? 'tel' : f.type === 'file' ? 'url' : f.type === 'email' || f.type === 'number' || f.type === 'date' ? f.type : 'text'}
                    name={name}
                    placeholder={f.placeholder ?? undefined}
                    autoComplete={f.type === 'phone' ? 'tel' : undefined}
                    value={val}
                    onChange={(event) => set(f.key, event.target.value)}
                  />
                  {help}
                </label>
              );
            }),
          ];
        }
        if (owed?.action === 'identity_verification') {
          return [<IdentityVerificationStep key="idv" attempt={attempt} busy={busy} onSubmit={onSubmit} />];
        }
        if (owed?.action === 'verify_email') {
          return [
            <p key="verify" className={cls('text', 'atlas-text')}>{t('requiredAction.verifyIntro')}</p>,
            <button
              key="send"
              type="button"
              className={buttonClass}
              disabled={busy}
              onClick={() => onSubmit({ action: 'verify_email', step: 'send' })}
            >
              {t('requiredAction.sendCode')}
            </button>,
            field('code', 'signIn.emailCodeLabel', 'text', { autoComplete: 'one-time-code', inputMode: 'numeric' }),
          ];
        }
        // An application-defined step: the app closes it, then the user signs in again.
        return [
          <p key="custom" className={cls('text', 'atlas-text')}>{t('requiredAction.customIntro')}</p>,
          owed?.url ? (
            <a key="go" className={buttonClass} href={owed.url} rel="noopener">
              {t('signIn.submit')}
            </a>
          ) : null,
        ];
      }
      case 'accept_policies':
        // A required policy changed: scroll-mode ones in their dialog, the rest as checkboxes.
        return [
          <PolicyAcceptStep
            key="policies"
            attempt={attempt}
            busy={busy}
            onSubmit={onSubmit}
            onDecline={onPolicyDecline}
          />,
        ];
      case 'collect_captcha':
        /**
         * §5 the server withheld the attempt until a captcha clears (an always-on
         * sign-in gate, or a risk-triggered challenge). The widget below yields
         * the token; solving it resubmits the identifier automatically, and the
         * button retries by hand.
         */
        return [
          <p key="captcha" className={cls('text', 'atlas-text')}>
            {t('captcha.prompt')}
          </p>,
        ];
      case 'await_oauth':
        return [<p key="oauth" className={cls('text', 'atlas-text')}>{t('signIn.magicLinkSent')}</p>];
      case 'done':
        // Say signed in only when this browser holds the session; say so plainly when it
        // didn't keep it (a blocked cookie). "Check the other tab" is for a sign-in that
        // completed on another device, where this tab never had a session to keep.
        if (sessionKept === true) return [<p key="done" className={cls('text', 'atlas-text')}>{t('signIn.signedIn')}</p>];
        if (sessionKept === false) return [<p key="done" className={errorClass} role="alert">{t('signIn.sessionNotKept')}</p>];
        // Still redeeming this tab's own ticket: nothing to say yet.
        if (busy) return [];
        return [<p key="done" className={cls('text', 'atlas-text')}>{t('signIn.checkOtherTab')}</p>];
      case 'restart':
        return [<p key="restart" className={cls('text', 'atlas-text')}>{t('error.generic')}</p>];
      default:
        /**
         * A status this SDK version does not know. Saying so beats rendering
         * nothing, which is a blank login box the user cannot act on.
         */
        return [
          <p key="unknown" className={errorClass}>
            {t('error.generic')}
          </p>,
        ];
    }
  };

  if (recoveryCodes && recoveryCodes.length && onRecoveryCodesSaved) {
    return <RecoveryCodes codes={recoveryCodes} busy={busy} onSaved={onRecoveryCodesSaved} />;
  }

  return (
    <div className={cardClass}>
      {hideTitle ? null : <h1 className={titleClass}>{t(titleKey)}</h1>}

      {errors
        .filter((error) => !error.param)
        .map((error) => (
          <p key={error.code} className={errorClass} role="alert">
            {errorText(error)}
            {signInHref && step.kind === 'collect_email_code' && error.code === 'IDENTIFIER_EXISTS' && error.meta?.['identifier'] !== 'username' ? (
              <>
                {' '}
                <a className="atlas-link" href={signInHref}>
                  {t('signIn.title')}
                </a>
              </>
            ) : null}
          </p>
        ))}

      <form
        onSubmit={(event) => {
          event.preventDefault();
          // The first-factor step sends only what is on screen: a code after an
          // emailed one, else the password. A stale value from the other method
          // must never pick the strategy.
          if (step.kind === 'collect_first_factor') {
            onSubmit(sent === 'email_code' ? { code: values.code ?? '' } : { password: values.password ?? '' });
            return;
          }
          // Enrolment: text the code to the typed number, or confirm the factor.
          if (step.kind === 'enroll_second_factor') {
            void enrolment.controller.submit(values).then((next) => {
              if (next) onSubmit(next);
            });
            return;
          }
          // Required actions: name the action; the emailed code is verified, not re-sent.
          if (step.kind === 'complete_required_action') {
            const owed = step.actions[0]?.action;
            onSubmit({ ...values, action: owed ?? '', ...(owed === 'verify_email' ? { step: 'verify' } : {}) });
            return;
          }
          onSubmit(values);
        }}
      >
        {fields()}
        {step.kind === 'collect_identifier' || step.kind === 'collect_captcha' ? captcha : null}
        {step.kind !== 'done' &&
        step.kind !== 'await_oauth' &&
        step.kind !== 'accept_policies' &&
        !(step.kind === 'complete_required_action' && step.actions[0]?.action === 'custom') &&
        !noFirstFactor &&
        sent !== 'email_link' &&
        sent !== 'app_approval' &&
        !sending &&
        !linkOnlySignUp &&
        (step.kind !== 'enroll_second_factor' || enrolSubmitKey) ? (
          <button className={buttonClass} disabled={busy || (step.kind === 'enroll_second_factor' && enrolment.state.busy)} type="submit">
            {t(enrolSubmitKey ?? 'signIn.submit')}
          </button>
        ) : null}
        {step.kind === 'collect_first_factor' && !noFirstFactor ? (
          <div className="atlas-alternatives">
            {sent && sent !== 'app_approval'
              ? (
                  <button
                    type="button"
                    className={cls('link', 'atlas-link')}
                    data-atlas-resend=""
                    disabled={busy || cooldown > 0}
                    onClick={() => onPrepare?.(sent)}
                  >
                    {cooldown > 0
                      ? t('signIn.resendIn', { seconds: String(cooldown) })
                      : t(sent === 'email_code' ? 'signIn.resendCode' : 'signIn.resendLink')}
                  </button>
                )
              : null}
            {emailOptions
              // While the automatic send is in flight there is nothing to choose; if
              // it failed, these are the retry.
              .filter((strategy) => strategy !== sent && !(sending && busy))
              .map((strategy) => (
                <button
                  key={strategy}
                  type="button"
                  className={cls('link', 'atlas-link')}
                  data-strategy={strategy}
                  disabled={busy || cooldown > 0}
                  onClick={() => {
                    setValues({});
                    onPrepare?.(strategy);
                  }}
                >
                  {t(strategy === 'email_code' ? 'signIn.emailCodeOption' : 'signIn.emailLinkOption')}
                </button>
              ))}
            {onPrepare && instanceSettings?.account?.appApproval?.firstFactor && sent !== 'app_approval' && !(sending && busy) ? (
              <button
                type="button"
                className={cls('link', 'atlas-link')}
                data-strategy="app_approval"
                disabled={busy || cooldown > 0}
                onClick={() => {
                  setValues({});
                  onPrepare('app_approval');
                }}
              >
                {t('signIn.appApprovalStart')}
              </button>
            ) : null}
            {sent && plan.password && onUsePassword ? (
              <button
                type="button"
                className={cls('link', 'atlas-link')}
                data-strategy="password"
                disabled={busy}
                onClick={() => {
                  setValues({});
                  onUsePassword();
                }}
              >
                {t('signIn.passwordOption')}
              </button>
            ) : null}
          </div>
        ) : null}
      </form>
      {alternatives}
    </div>
  );
}

/**
 * §10.2 `FlowProps.afterUrl` — the completion-redirect decision, pulled out as a
 * PURE function so it is unit-testable without a DOM (this package's tests are
 * pure-function). Returns the URL to navigate to once the flow completes, or
 * `null` to stay put. Unset or blank/whitespace is a no-op — today's behaviour.
 */
export function afterUrlTarget(afterUrl?: string): string | null {
  const trimmed = afterUrl?.trim();
  return trimmed ? trimmed : null;
}

/**
 * The sign-in finished but the session did not stick, so no redirect happens. Say why in the console:
 * the usual cause on a dev instance whose Frontend API host differs from the app is a browser that
 * drops its cross-site cookies (use a same-origin path mount, or a Frontend API on a sibling subdomain).
 */
function warnSessionNotKept(exchanged: boolean, afterUrl?: string): void {
  if (typeof console === 'undefined') return;
  console.warn(
    `[atlas] Sign-in completed but no session is active, so${afterUrl ? ` the redirect to ${afterUrl} was skipped` : ' nothing navigated'}. ` +
      (exchanged
        ? 'The follow-up GET /v1/client returned no session: the browser probably did not keep the session cookie, which happens when the Frontend API is on another site than this page (blocked third-party cookies). Serve the Frontend API under this origin or a sibling subdomain.'
        : 'The sign-in ticket could not be exchanged for a session.'),
  );
}

/**
 * Side-effecting companion to {@link afterUrlTarget}: navigate to `afterUrl` once
 * a flow has completed (and the provider has re-booted signed-in). No-op when
 * unset/blank or under SSR, so an unset `afterUrl` leaves the page exactly where
 * it was. Uses `location.assign` so a relative OR absolute URL both work.
 */
function navigateAfterComplete(afterUrl?: string): void {
  const target = afterUrlTarget(afterUrl);
  if (target && typeof window !== 'undefined') window.location.assign(target);
}

/**
 * Drives the flow through `advance`, which owns the step-to-endpoint mapping.
 * This component never decides what comes next — it renders the status the
 * server returned and posts whatever the driver says the current step needs.
 *
 * `afterUrl` (from {@link FlowProps}) is where to send the user once the flow
 * completes; it fires on EVERY completion path this hook owns (the step submit,
 * the native/popup social `onComplete`, and the cross-device poll), after the
 * session re-boot, so the destination page already sees a signed-in user.
 */
export function useFlow({
  afterUrl,
  onSignedIn,
  exchange,
  onExchangeError,
  signOutOnRefuse = true,
  afterSignIn,
  signInCaptcha = true,
  holdExistingAccountNotice = false,
  referral,
  referralConsent,
}: {
  afterUrl?: string;
  /** See {@link FlowProps.onSignedIn}. */
  onSignedIn?: FlowProps['onSignedIn'];
  /** See {@link FlowProps.exchange}. */
  exchange?: string;
  /** See {@link FlowProps.onExchangeError}. */
  onExchangeError?: FlowProps['onExchangeError'];
  /** See {@link FlowProps.signOutOnRefuse}. */
  signOutOnRefuse?: boolean;
  /** Wait for `continueAfterExistingAccount` (see `pendingExistingAccountNotice`). `<SignUp>` draws the notice. */
  holdExistingAccountNotice?: boolean;
  /**
   * Runs once the session is held (after the re-boot), before `afterUrl`. Resolve
   * `true` when it navigated the user itself (e.g. to a plan's Checkout), which
   * skips `afterUrl`. `<SignUp planSelection>` uses it.
   */
  afterSignIn?: (client: FapiClient) => Promise<boolean>;
  /** See {@link FlowProps.referral}. */
  referral?: false;
  /** See {@link FlowProps.referralConsent}. */
  referralConsent?: ReferralConsent;
  /**
   * Drive the sign-in captcha (always-on per-flow captcha and the server's
   * `needs_captcha` challenge). `<SignUp>` turns it off: its create step has its
   * own sign-up captcha, and it never posts a sign-in identifier.
   */
  signInCaptcha?: boolean;
} = {}) {
  const { publishableKey, frontendApi, locale, reload, pendingAttempt, instanceSettings, broadcastSessionChange, getToken, signOut } = useAtlas();
  const t = useText();
  const allowedMethods = useAllowedMethods();
  const methodFilterToken = useMethodFilterToken();
  const getTokenRef = useRef(getToken);
  getTokenRef.current = getToken;
  const onSignedInRef = useRef(onSignedIn);
  onSignedInRef.current = onSignedIn;
  const onExchangeErrorRef = useRef(onExchangeError);
  onExchangeErrorRef.current = onExchangeError;
  // Seeded from a redirect that came back mid-flow (e.g. OAuth needing a second
  // factor), so the user resumes at the demanded step instead of starting over.
  const [state, setState] = useState<FlowState>(() => flowFromPending(pendingAttempt));
  const heldJourneyUrl = useRef<string | null>(null);

  /**
   * §5 the sign-in captcha. Drawn on the identifier step when the instance
   * ALWAYS requires one for sign-in (so the first POST already carries the
   * token), and on the `needs_captcha` challenge step the server answers with
   * when it withheld the attempt (always-on, or risk-triggered) — where solving
   * it resubmits the identifier on its own.
   */
  const consent = useStableReferralConsent(referralConsent);
  const client = useMemo(
    () =>
      new FapiClient({
        publishableKey,
        baseUrl: frontendApi,
        locale,
        sdk: ATLAS_REACT_SDK,
        referral,
        referralConsent: consent,
        methodFilter: methodFilterToken ?? undefined,
      }),
    [frontendApi, publishableKey, locale, referral, consent, methodFilterToken],
  );
  // A referred sign-in / sign-up shows the challenge when the instance asks for it.
  const referralChallenge = useReferralChallenge(client, instanceSettings);
  const signInFlow = signInCaptcha
    ? forceCaptchaFlow(instanceSettings?.captchaFlows.signIn, referralChallenge)
    : undefined;
  const stepKind = state.attempt ? nextStep(state.attempt).kind : 'collect_identifier';
  const challenged = stepKind === 'collect_captcha';
  const identifierRef = useRef('');
  const submitRef = useRef<(values: Record<string, string>) => void>(() => undefined);
  const captcha = useCaptcha(signInFlow, {
    active: challenged || (stepKind === 'collect_identifier' && flowNeedsCaptcha(signInFlow)),
    // On the challenge step the widget is the only thing to do: draw it (even an
    // invisible one) straight away and continue once it is solved.
    eager: challenged ? true : undefined,
    onSolved: challenged ? () => submitRef.current({}) : undefined,

    atlasLabels: atlasCaptchaLabels(t),
  });

  /**
   * `exchange` then `onSignedIn`, once the session is held. `failed` keeps the user on the panel with an
   * error (no navigation); `url` is an `onSignedIn` override of `afterUrl`.
   */
  const runSignedIn = useCallback(
    () =>
      runSignedInHooks({
        exchange,
        onSignedIn: onSignedInRef.current,
        getToken: (o) => getTokenRef.current(o),
      }),
    [exchange],
  );

  /** A failed hook: show the server's message, tell the app, and (default) end the Atlas session the app refused. */
  const hookFailed = useCallback(
    async (hook: { exchangeError?: ExchangeError }) => {
      const e = hook.exchangeError;
      setState((cur) => ({
        ...cur,
        busy: false,
        errors: [{ code: e?.code ?? 'SIGNED_IN_HOOK_FAILED', message: e?.message ?? t('error.generic') }],
      }));
      if (!e) return;
      try {
        onExchangeErrorRef.current?.(e);
      } catch {
        // an app callback that throws must not block the sign-out
      }
      if (signOutOnRefuse) await signOut().catch(() => undefined);
    },
    [signOut, signOutOnRefuse, t],
  );

  // Apply a driver result to the UI, and — on completion — exchange the one-time
  // ticket (§7.1) for cookies over a same-origin request (FAPI is cross-origin
  // to the app and cannot set the cookie on the completion response itself),
  // THEN re-boot so the rest of the app sees a signed-in user. Shared by the
  // password/flow `submit` and the native (Google) button, so both complete a
  // sign-in identically.
  const finish = useCallback(
    async (next: FlowState) => {
      // An enrolment's recovery codes are shown first; `saveRecoveryCodes` finishes.
      if (pendingRecoveryCodes(next)) {
        // The ticket dies in 60 seconds and saving the codes can take longer: redeem it now,
        // and `saveRecoveryCodes` finishes. A refused exchange keeps the ticket, so the save reports it.
        setState({ ...next, busy: true });
        const res = next.ticket
          ? await client.post('/v1/client/tickets/exchange', { attempt_id: (next.attempt as { id?: string }).id, ticket: next.ticket })
          : null;
        if (res?.ok) heldJourneyUrl.current = journeyRedirectUrl(res.data);
        setState({ ...next, busy: false, ticket: res?.ok ? null : next.ticket });
        return;
      }
      if (next.attempt?.status !== 'complete') {
        setState(next);
        return;
      }
      // Stay busy until this browser actually holds the session: the completion
      // alone says nothing about whether the cookie was kept.
      setState({ ...next, busy: true });
      let exchanged = true;
      // Where the sign-in journey sends the user next, when it names a place.
      let journeyUrl = heldJourneyUrl.current;
      if (next.ticket) {
        const res = await client.post('/v1/client/tickets/exchange', {
          attempt_id: (next.attempt as { id?: string }).id,
          ticket: next.ticket,
        });
        exchanged = res.ok;
        journeyUrl = res.ok ? journeyRedirectUrl(res.data) : null;
      }
      if (exchanged && holdExistingAccountNotice && pendingExistingAccountNotice(next)) {
        heldJourneyUrl.current = journeyUrl;
        setState({ ...next, ticket: null, busy: false });
        return;
      }
      const kept = exchanged && (await reload());
      const hooked = !!(onSignedInRef.current || exchange);
      setState({ ...next, busy: kept && hooked, sessionKept: kept });
      if (!kept) {
        warnSessionNotKept(exchanged, afterUrl);
        return;
      }
      // §R3.2 wake sibling tabs now, rather than when they next gain focus.
      broadcastSessionChange();
      // Await the app's own session exchange before navigating (pending state = busy).
      const hook = await runSignedIn();
      if (hooked) {
        if (hook.failed) {
          await hookFailed(hook);
          return;
        }
        if (!(hook.url ?? afterUrlTarget(afterUrl) ?? journeyUrl)) setState((cur) => ({ ...cur, busy: false }));
      }
      if (afterSignIn && (await afterSignIn(client))) return;
      if (journeyUrl && typeof window !== 'undefined') {
        window.location.assign(journeyUrl);
        return;
      }
      // §10.2 send the user on once signed-in — no-op when afterUrl is unset.
      navigateAfterComplete(hook.url ?? afterUrl);
    },
    [afterSignIn, afterUrl, broadcastSessionChange, client, exchange, holdExistingAccountNotice, hookFailed, reload, runSignedIn, t],
  );

  const submit = useCallback(
    (values: Record<string, string>) => {
      void (async () => {
        setState((current) => ({ ...current, busy: true, errors: [] }));

        const kind = state.attempt ? nextStep(state.attempt).kind : 'collect_identifier';
        // A code that lifts a password hold goes to its own attempt, not this sign-in.
        if (
          kind === 'collect_first_factor' &&
          state.passwordHold &&
          !state.passwordHold.released &&
          state.prepared === 'email_code' &&
          passwordHoldProof(instanceSettings?.account?.emailVerification) === 'email_code'
        ) {
          setState(await attemptPasswordHoldProof(client, state, values.code ?? ''));
          return;
        }
        let input = values;
        let sentToken = false;
        if (kind === 'collect_identifier' || kind === 'collect_captcha') {
          if (values.identifier) identifierRef.current = values.identifier;
          if (captcha.needed) {
            const token = await captcha.getToken();
            if (token) {
              // The challenge marker carries no attempt; re-issue the identifier
              // POST with the token to create the real attempt.
              const identifier =
                identifierRef.current ||
                ((state.attempt as { identifier?: string | null } | null)?.identifier ?? '');
              input = { ...values, identifier, captcha_token: token };
              sentToken = true;
            } else if (kind === 'collect_captcha') {
              // Nothing to send until the widget yields a token.
              setState((current) => ({
                ...current,
                busy: false,
                errors: [{ code: 'CAPTCHA_REQUIRED', message: t('captcha.required') }],
              }));
              return;
            }
          }
        }

        let next = await advance(client, state, input);

        // A token the provider rejected comes back as the same challenge (the
        // server does not say why); say so, and draw a fresh widget — tokens are
        // single-use.
        const rechallenged = !!next.attempt && nextStep(next.attempt).kind === 'collect_captcha';
        if (sentToken && rechallenged) {
          next = { ...next, errors: [{ code: 'CAPTCHA_FAILED', message: t('captcha.failed') }] };
        }
        const localized = localizeCaptchaErrors(next.errors, t);
        next = { ...next, errors: localized.errors };
        if (sentToken && (rechallenged || next.errors.length > 0)) captcha.reset();

        await finish(next);
      })();
    },
    [captcha, client, finish, instanceSettings, state, t],
  );
  submitRef.current = submit;

  /**
   * §5.3 send (or resend) an emailed code or link for the current first-factor
   * step. A refusal — a 429 with `retry_after`, or the app unable to send email —
   * stays on the step with the server's error, so the form never claims a code is
   * on its way when none is.
   */
  const prepare = useCallback(
    (strategy: EmailFactor | 'app_approval') => {
      void (async () => {
        setState((current) => ({ ...current, busy: true, errors: [] }));
        if (strategy === 'app_approval') {
          const asked = await prepareAppApproval(client, { ...state, busy: true });
          setState(asked.errors.length > 0 ? { ...asked, prepared: state.prepared ?? null } : asked);
          return;
        }
        const holdProof = passwordHoldProof(instanceSettings?.account?.emailVerification);
        const next =
          state.passwordHold && !state.passwordHold.released && strategy === holdProof
            ? await preparePasswordHoldProof(client, { ...state, busy: true }, holdProof)
            : await prepareFactor(client, { ...state, busy: true }, strategy);
        // A failed resend keeps the step the user was on.
        setState(next.errors.length > 0 ? { ...next, prepared: state.prepared ?? null } : next);
      })();
    },
    [client, instanceSettings, state],
  );

  /** Back from the emailed factor to the password field. */
  const usePassword = useCallback(() => {
    setState((current) => ({ ...current, prepared: null, pollSecret: null, errors: [] }));
  }, []);

  /**
   * With no password on offer, email the code (or link) as soon as the server
   * asks for a first factor — once per attempt, so a failed send waits for the
   * user to retry instead of looping.
   */
  const step = state.attempt ? nextStep(state.attempt) : null;
  const autoSend =
    step?.kind === 'collect_first_factor'
      ? planFirstFactor(filterFactors(offeredFirstFactors(step.strategies, instanceSettings?.emailDelivery), allowedMethods)).autoSend
      : null;
  const attemptId = state.attempt?.id ?? null;
  const autoSentFor = useRef<string | null>(null);
  useEffect(() => {
    if (!autoSend || !attemptId || state.prepared || autoSentFor.current === attemptId) return;
    autoSentFor.current = attemptId;
    prepare(autoSend);
  }, [autoSend, attemptId, prepare, state.prepared]);

  const latestState = useRef(state);
  latestState.current = state;
  /** §5.3: collect a sign-in completed by a link opened on another device. */
  useEffect(() => {
    if (!shouldKeepPolling(state)) return;

    const timer = setInterval(() => {
      void (async () => {
        const { state: next, ticket } = await pollAttempt(client, state);
        if (pollAnswerStale(latestState.current, state)) return;
        // Busy until the session is held: only a sign-in that finished with no ticket here says "other tab".
        setState(ticket ? { ...next, busy: true } : next);
        if (!ticket || !next.attempt) return;

        // The ticket is exchanged by a normal request, so no session token has
        // ever appeared in a URL.
        const res = await client.post('/v1/client/tickets/exchange', {
          attempt_id: (next.attempt as { id?: string }).id,
          ticket,
        });
        const kept = res.ok && (await reload());
        const hooked = !!(onSignedInRef.current || exchange);
        setState((current) => ({ ...current, busy: kept && hooked, sessionKept: kept }));
        if (!kept) {
          warnSessionNotKept(res.ok, afterUrl);
          return;
        }
        const hook = await runSignedIn();
        if (hook.failed) {
          await hookFailed(hook);
          return;
        }
        if (hooked) setState((current) => ({ ...current, busy: false }));
        const journeyUrl = journeyRedirectUrl(res.data);
        if (journeyUrl && typeof window !== 'undefined') {
          window.location.assign(journeyUrl);
          return;
        }
        // §10.2 a cross-device sign-in that completes here redirects too.
        navigateAfterComplete(hook.url ?? afterUrl);
      })();
    }, 2_000);

    return () => clearInterval(timer);
  }, [afterUrl, client, exchange, hookFailed, reload, runSignedIn, state, t]);

  /** "I've saved my codes": forget the recovery codes and finish the sign-in. */
  const saveRecoveryCodes = useCallback(() => {
    void finish(acknowledgeRecoveryCodes(state));
  }, [finish, state]);

  const continueAfterExistingAccount = useCallback(() => {
    void finish(acknowledgeExistingAccount(state));
  }, [finish, state]);

  return { state, setState, submit, client, finish, captcha, prepare, usePassword, saveRecoveryCodes, continueAfterExistingAccount };
}

/** Google's multi-color "G" mark — trusted, static, first-party SVG. */
function GoogleMark() {
  return (
    <svg
      className="atlas-social-icon"
      width="18"
      height="18"
      viewBox="0 0 24 24"
      aria-hidden="true"
      focusable="false"
    >
      <path
        fill="#4285F4"
        d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"
      />
      <path
        fill="#34A853"
        d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"
      />
      <path
        fill="#FBBC05"
        d="M5.84 14.1c-.22-.66-.35-1.36-.35-2.1s.13-1.44.35-2.1V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l3.66-2.84z"
      />
      <path
        fill="#EA4335"
        d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84C6.71 7.31 9.14 5.38 12 5.38z"
      />
    </svg>
  );
}

/**
 * A social provider as it appears in `/v1/client/environment`.
 *
 * §2.1a `mode` is the per-provider render mode the server resolves: `"redirect"`
 * forces the ordinary redirect OAuth button and suppresses the in-page GSI
 * library for that provider (its origin isn't a registered "Authorized
 * JavaScript origin", so native GSI would 403 the button iframe and do nothing,
 * while the redirect flow works with only the already-registered redirect URI);
 * `"native"` — or absent, the current default — keeps today's native behaviour.
 */
export interface EnvSocialProvider {
  provider: string;
  native?: boolean;
  allow_sign_in?: boolean;
  client_id?: string;
  label?: string | null;
  icon?: { type: 'svg' | 'url'; value: string } | null;
  mode?: 'native' | 'redirect';
}

/**
 * §2.1a whether a provider should light up the in-page native Google (GSI) flow:
 * Google, configured native with a public client_id, allowed for sign-in, and NOT
 * pinned to redirect mode. When the server resolves `mode:"redirect"`, this is
 * false, so the button renders as an ordinary redirect button and the GSI library
 * is never loaded for it.
 */
export function usesNativeGoogle(p: EnvSocialProvider): boolean {
  return (
    p.provider === 'google' &&
    p.native === true &&
    !!p.client_id &&
    p.allow_sign_in !== false &&
    p.mode !== 'redirect'
  );
}

/**
 * §2.1b did GSI actually draw its button? An origin not registered in the Google
 * client 403s the button iframe WITHOUT throwing, so initialize()/renderButton()
 * both resolve but no real button is ever drawn. A genuinely rendered button has
 * a GSI iframe of non-trivial height; anything less is a silent failure to fall
 * back from.
 */
export function gsiButtonRendered(
  frame: { getBoundingClientRect(): { height: number } } | null | undefined,
): boolean {
  return !!frame && frame.getBoundingClientRect().height >= 8;
}

/**
 * customer spec 4.5 — how a native Google provider's button is rendered. This is
 * the spec's `appearance:"host"|"google"`, named `googleButton` here so it never
 * collides with the `appearance` THEMING prop on `<AtlasProvider>`.
 *
 * - `'host'` (the default, = today's behaviour): the app's OWN styled button, with
 *   Google's real GSI button overlaid INVISIBLY on top (the overlay technique).
 * - `'google'`: Google's OWN GSI button rendered VISIBLY, instead of the styled
 *   host button — Google controls that button's look. For teams who'd rather not
 *   maintain a styled button at all.
 */
export type GoogleButtonMode = 'host' | 'google';

/**
 * §4.5 the render-mode decision, pulled out as a PURE function so it is unit-testable
 * without a DOM (this package's tests are pure-function; there is no DOM render
 * harness). It answers the two questions {@link GoogleSignInButton} asks:
 *
 * - `visible`: should Google's GSI button be drawn visibly (its own look), or as the
 *   transparent overlay on the host button? Depends on `googleButton` ALONE, so it can
 *   be computed before the overlay hook runs. True only in `'google'` mode.
 * - `showHostChrome`: should the app's styled button chrome (the Google mark + label)
 *   be drawn? Always in `'host'` mode. In `'google'` mode only when GSI is NOT the live
 *   click path (`active` false) — i.e. GSI was blocked or never rendered — so the
 *   button degrades to a visible, clickable REDIRECT fallback instead of a blank,
 *   unclickable surface. A dead/blocked GSI therefore still falls back to redirect in
 *   BOTH modes. `active` defaults to true (GSI live) when a caller only needs `visible`.
 */
export function resolveGoogleButtonRender(input: {
  googleButton?: GoogleButtonMode;
  active?: boolean;
}): { mode: GoogleButtonMode; visible: boolean; showHostChrome: boolean } {
  const mode: GoogleButtonMode = input.googleButton === 'google' ? 'google' : 'host';
  const active = input.active ?? true;
  return {
    mode,
    visible: mode === 'google',
    showHostChrome: mode === 'host' || !active,
  };
}

/** §2.1b grace period before the watchdog decides GSI never rendered a button. */
const GSI_RENDER_GRACE_MS = 2_500;

/**
 * Why a native (in-page) provider is unavailable, reported to `onProviderUnavailable`.
 * `'script_blocked'`: the provider's library threw or was blocked from loading (an
 * extension or privacy list). `'not_rendered'`: it loaded but drew no usable button
 * within the grace period (an unregistered JavaScript origin, or a blocked iframe).
 * In both cases the button has already fallen back to the redirect flow.
 */
export type ProviderUnavailableReason = 'script_blocked' | 'not_rendered';

/**
 * §6 shared native-Google wiring, reused by the built-in {@link GoogleSignInButton}
 * AND the headless `<SocialSignInButton provider="google">` primitive — so a team
 * that renders its OWN Google button gets the same in-page GSI flow, never a
 * redirect that strands the tab.
 *
 * It discovers — dynamically, from `/v1/client/environment`, so it always honours
 * the tenant's own Connections config — whether the instance exposes Google as a
 * native (id_token / GSI) provider with a public client_id. When it does, it mints
 * a single-use replay-binding nonce and overlays Google's real (but transparent)
 * button onto `ref`'s node, so a click there mints an id_token in-page. Each
 * resulting credential is handed to `onCredential(idToken, nonce)` — the caller
 * decides how to complete the sign-in (post to the native endpoint, exchange the
 * ticket, react to a second factor). `active` reports whether the overlay is
 * currently the live click path, so a caller can suppress its own redirect handler
 * while Google is handled in page and fall back to redirect/popup when it is not.
 * `configured` reports whether native Google was discovered at all (a client_id in
 * `native` mode) regardless of whether the GSI attempt later failed — a caller
 * that renders its own Google button uses it to decide whether to render one.
 *
 * §2.1a/§2.1b native is never a dead end. The overlay only counts as `active` once
 * GSI has actually drawn its button; if the GSI library can't initialize — script
 * blocked/unavailable (throws), or the page's origin isn't a registered Authorized
 * JavaScript origin, which 403s the button iframe silently — the overlay is torn
 * down, `active` flips to false, and the caller's redirect handler takes over. And
 * `mode:"redirect"` from the environment (§2.1a) is honoured up front: `configured`
 * is false, so the GSI library is never loaded for that provider.
 *
 * `enabled` (default true) lets a caller opt out entirely, e.g. for a non-Google
 * provider — the discovery fetch and overlay are then skipped.
 */
export function useGoogleNativeOverlay(
  ref: { current: HTMLElement | null },
  opts: {
    client: FapiClient;
    onCredential: (idToken: string, nonce: string) => void | Promise<void>;
    oneTap?: boolean;
    enabled?: boolean;
    /**
     * §4.5 render Google's GSI button VISIBLY (its own look) rather than as the
     * invisible overlay on the host button. Threaded straight to
     * {@link renderGoogleOverlayButton}'s `visible`. Default false (overlay).
     */
    visible?: boolean;
    /**
     * §2.1b/ask#3 fired once when native Google was configured but its in-page
     * library could not be used, so the button has fallen back to redirect. Lets a
     * caller render its own honest copy instead of inspecting our DOM.
     */
    onUnavailable?: (reason: ProviderUnavailableReason) => void;
  },
): { active: boolean; configured: boolean } {
  const { client, onCredential, oneTap, enabled = true, visible = false } = opts;
  const { environment, loadEnvironment } = useAtlas();
  // The Google client_id, from the provider's shared environment (server-seeded
  // or fetched once for every button) — null until known, or when not native.
  const clientId = useMemo(() => {
    if (!enabled) return null;
    const providers = (environment as { social_providers?: EnvSocialProvider[] } | null)?.social_providers;
    return providers?.find(usesNativeGoogle)?.client_id ?? null;
  }, [enabled, environment]);
  // Kept in a ref so passing an inline `onUnavailable` doesn't re-run the overlay
  // effect (which would re-init GSI) on every render.
  const onUnavailableRef = useRef(opts.onUnavailable);
  onUnavailableRef.current = opts.onUnavailable;
  // §2.1b set once the GSI attempt is known to have failed (it threw, or the
  // watchdog found no rendered button). When it flips, `active` goes false and the
  // caller's redirect handler becomes the live click path — the native button
  // degrades to the ordinary redirect OAuth flow instead of doing nothing.
  const [failed, setFailed] = useState(false);

  // Discover the Google client_id — exposed only for a provider the instance
  // resolved to NATIVE mode with a public client_id (see {@link usesNativeGoogle}).
  // A `mode:"redirect"` Google is skipped here, so the GSI library never loads for
  // it and it renders as an ordinary redirect button instead.
  useEffect(() => {
    if (enabled && environment == null) void loadEnvironment();
  }, [enabled, environment, loadEnvironment]);

  // Overlay Google's invisible button on the caller's node once client_id is known.
  useEffect(() => {
    const wrapper = ref.current;
    if (!enabled || !clientId || !wrapper) return;
    // Fresh attempt for a newly discovered client_id: clear any prior failure.
    setFailed(false);
    let cancelled = false;
    let notified = false;
    let handle: { destroy: () => void } | undefined;
    let watchdog: ReturnType<typeof setTimeout> | undefined;
    // Tear the (transparent, click-swallowing) overlay down and fall back, and tell
    // the caller ONCE why native Google is unavailable (so it can render honest copy
    // instead of poking at our DOM). `reason`: 'script_blocked' = the GSI script/init
    // threw or was blocked (extension / privacy list); 'not_rendered' = init resolved
    // but no button iframe appeared (origin not allowed, or the iframe was blocked).
    const fail = (reason: ProviderUnavailableReason) => {
      if (cancelled) return;
      handle?.destroy();
      handle = undefined;
      setFailed(true);
      if (!notified) {
        notified = true;
        // Tell the customer's page (its own honest-copy hook)...
        onUnavailableRef.current?.(reason);
        // ...and tell Atlas, once, for the dashboard provider-health signal.
        // Best-effort: never throws, swallows all errors, no-op under SSR.
        reportProviderUnavailable(client, 'google', reason);
      }
    };
    void (async () => {
      const nonce = await mintNativeNonce(client, 'google');
      if (cancelled || !nonce || !ref.current) return;
      // §2.1b GSI can throw synchronously (script blocked/unavailable, renderButton
      // rejected). Catch it and fall back rather than leaving a dead button and an
      // unhandled rejection on every render.
      try {
        handle = await renderGoogleOverlayButton({
          wrapper,
          clientId,
          nonce,
          oneTap: oneTap ?? false,
          visible,
          onCredential: (idToken) => {
            void onCredential(idToken, nonce);
          },
        });
      } catch {
        fail('script_blocked');
        return;
      }
      if (cancelled) {
        handle.destroy();
        return;
      }
      // §2.1b the silent failure: an unregistered origin 403s the button iframe, so
      // initialize()/renderButton() both resolve but no real button is drawn. After
      // a short grace period, if no GSI iframe of non-trivial height exists under
      // our node, tear the overlay down and fall back to redirect.
      watchdog = setTimeout(() => {
        if (cancelled) return;
        if (!gsiButtonRendered(ref.current?.querySelector('iframe'))) fail('not_rendered');
      }, GSI_RENDER_GRACE_MS);
    })();
    return () => {
      cancelled = true;
      if (watchdog) clearTimeout(watchdog);
      handle?.destroy();
    };
  }, [ref, client, clientId, oneTap, enabled, visible, onCredential]);

  const configured = enabled && clientId != null;
  return { active: configured && !failed, configured };
}

/**
 * §6 the native "Sign in with Google" button (GSI id_token flow — no secret, no
 * redirect). Discovers whether Google native sign-in is enabled for the instance
 * via `/v1/client/environment`; if so it mints a single-use replay-binding nonce
 * and renders OUR OWN themed button, backed by Google's real (but transparent)
 * GSI button overlaid on top. The user sees a button that inherits the app's
 * appearance (the `socialButton` element key / `atlas-social-button` class, so
 * `appearance.elements.socialButton` and the design tokens theme it like every
 * other control) — NOT Google's fixed, unstyleable button. On a returned
 * credential the id_token is posted to the native endpoint and completes through
 * the shared `finish`. Renders nothing when Google isn't a native provider for the
 * instance (a `mode:"redirect"` Google renders in the redirect list instead).
 *
 * §2.1b when native Google IS configured but GSI can't initialize (origin not
 * registered / script blocked), the overlay is torn down and this same styled
 * button falls back to the redirect OAuth flow via `onRedirect` — it is never a
 * dead button. That mirrors the hosted page's fallback.
 *
 * §4.5 `googleButton` chooses what the user SEES when GSI works:
 *   - `'host'` (default): the styled host button above, with Google's real button
 *     overlaid invisibly — today's behaviour, unchanged.
 *   - `'google'`: Google's OWN button, rendered visibly in place of the host
 *     chrome (Google controls its look). The host chrome is drawn only if GSI
 *     fails, so the redirect fallback is still a visible, clickable button.
 * The fallback + `onUnavailable` behaviour is identical in both modes.
 *
 * One-Tap stays off unless `oneTap` is set (see {@link FlowProps.googleOneTap}).
 */
function GoogleSignInButton({
  client,
  onComplete,
  oneTap,
  onRedirect,
  onUnavailable,
  googleButton,
}: {
  client: FapiClient;
  onComplete: (next: FlowState) => void | Promise<void>;
  oneTap?: boolean;
  /** Start the ordinary redirect OAuth flow for Google (the §2.1b fallback). */
  onRedirect: () => void;
  /** Fired once when native Google fell back to redirect (see {@link ProviderUnavailableReason}). */
  onUnavailable?: (reason: ProviderUnavailableReason) => void;
  /** §4.5 render mode: `'host'` (styled button + invisible overlay, default) or
   * `'google'` (Google's own visible button). See {@link resolveGoogleButtonRender}. */
  googleButton?: GoogleButtonMode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const socialButtonClass = useClass('socialButton', 'atlas-social-button');
  const cls = useClasses();
  const onCredential = useCallback(
    async (idToken: string, nonce: string) => {
      const next = await nativeSignIn(client, { provider: 'google', idToken, nonce });
      await onComplete(next);
    },
    [client, onComplete],
  );
  // `visible` depends on the mode alone, so it is settled before the overlay hook
  // runs and can be threaded straight in.
  const { visible } = resolveGoogleButtonRender({ googleButton });
  const { active, configured } = useGoogleNativeOverlay(ref, {
    client,
    onCredential,
    oneTap,
    visible,
    onUnavailable,
  });

  // Google isn't a native provider here (or it's mode:"redirect"): the redirect
  // Google button is rendered by SocialSignInButtons' provider list instead.
  if (!configured) return null;
  // When the overlay is live it catches the click (native id_token in-page, no
  // redirect); once GSI has failed and the overlay is torn down, `active` is false
  // and this handler is the live path — the native button falls back to redirect.
  const fallback = () => {
    if (!active) onRedirect();
  };
  // `showHostChrome`: in 'host' mode always (GSI overlays it invisibly). In 'google'
  // mode only once GSI has FAILED — then the host chrome is the visible redirect
  // fallback; while GSI is live, Google's own visible button covers the node and the
  // host chrome is omitted so Google's look wins.
  const { showHostChrome } = resolveGoogleButtonRender({ googleButton, active });
  // Our styled button; GSI's real button is overlaid onto this node (invisibly in
  // 'host' mode, visibly in 'google' mode). Defaults are driven by the appearance
  // design tokens (`--atlas-*` set on `.atlas-root`), so the button matches the app's
  // theme out of the box AND updates when a customer sets `appearance.variables`;
  // `appearance.elements.socialButton` (appended to the class) still layers CSS on top.
  // In 'google' mode while GSI is live we drop the host border/background (its own
  // button draws the surface) but keep the sizing box so the overlay has one to fill.
  const style = showHostChrome ? DEFAULT_SOCIAL_BUTTON_STYLE : GOOGLE_MODE_CONTAINER_STYLE;
  return (
    <div
      ref={ref}
      className={socialButtonClass}
      data-atlas="google-signin"
      data-atlas-provider="google"
      data-atlas-google-button={googleButton === 'google' ? 'google' : 'host'}
      role="button"
      tabIndex={0}
      style={style}
      onClick={fallback}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') fallback();
      }}
    >
      {showHostChrome ? (
        <>
          <GoogleMark />
          <span className={cls('socialButtonText', 'atlas-social-label')}>Continue with Google</span>
        </>
      ) : null}
    </div>
  );
}

/** Theme-token defaults so the social button looks right with no customer CSS. */
const DEFAULT_SOCIAL_BUTTON_STYLE: CSSProperties = {
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  gap: '8px',
  width: '100%',
  boxSizing: 'border-box',
  // Each value reads the design variable first (defined only when a design is
  // active) and falls back to the legacy token, so with no design the button is
  // exactly as before.
  minHeight: 'var(--atlas-control-height, 40px)',
  padding: '10px 16px',
  border: 'var(--atlas-border-width, 1px) solid var(--atlas-color-border, #e4e4e9)',
  borderRadius: 'var(--atlas-radius-control, var(--atlas-border-radius, 8px))',
  background: 'var(--atlas-color-surface, var(--atlas-color-background, #ffffff))',
  color: 'var(--atlas-color-text, #1c1c1f)',
  fontFamily: 'var(--atlas-font-family, var(--atlas-font-body, inherit))',
  fontWeight: 500,
  cursor: 'pointer',
  userSelect: 'none',
};

/**
 * §4.5 `googleButton:"google"` container: Google draws its OWN button surface, so we
 * keep only the sizing box (so the visible overlay has a width to stretch to and a
 * height to center in) and drop the host border/background/padding. The overlay's
 * ResizeObserver tracks `width:100%`.
 */
const GOOGLE_MODE_CONTAINER_STYLE: CSSProperties = {
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  width: '100%',
  boxSizing: 'border-box',
  minHeight: '40px',
  cursor: 'pointer',
};

/** Human label for a provider key, for the redirect button text. */
const PROVIDER_LABEL: Record<string, string> = {
  github: 'GitHub',
  gitlab: 'GitLab',
  microsoft: 'Microsoft',
  apple: 'Apple',
  facebook: 'Facebook',
  discord: 'Discord',
  linkedin: 'LinkedIn',
  google: 'Google',
  x: 'X',
  twitter: 'X',
  slack: 'Slack',
  spotify: 'Spotify',
  twitch: 'Twitch',
  notion: 'Notion',
};
function providerLabel(p: string): string {
  return PROVIDER_LABEL[p] ?? p.charAt(0).toUpperCase() + p.slice(1).replace(/[_-]/g, ' ');
}

/** The SSO connection id for "Sign in with Atlas" when the instance has it enabled, else null. */
export function atlasSsoTarget(appearance: {
  sign_in_with_atlas?: { enabled: boolean; connection_id?: string };
}): string | null {
  const s = appearance.sign_in_with_atlas;
  return s?.enabled && s.connection_id ? s.connection_id : null;
}

export function AtlasSsoButton({
  onClick,
  className,
  labelClassName,
}: {
  onClick: () => void;
  className?: string;
  /** Class for the label (defaults to `atlas-social-label`). */
  labelClassName?: string;
}) {
  return (
    <div
      className={className}
      data-atlas="social-signin"
      data-atlas-provider="atlas"
      role="button"
      tabIndex={0}
      style={DEFAULT_SOCIAL_BUTTON_STYLE}
      onClick={onClick}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          // Space would also scroll the page; a real <button> doesn't.
          e.preventDefault();
          onClick();
        }
      }}
    >
      <span className={labelClassName ?? 'atlas-social-label'}>Continue with Atlas</span>
    </div>
  );
}

/**
 * §6 all enabled social sign-in providers, native-first.
 *
 * A provider with an in-page native flow (Google today) renders its secretless
 * button — no redirect, no new tab, no stranded initiating tab. Every OTHER
 * enabled provider (GitHub, Microsoft, Discord, …) renders a redirect button that
 * starts the OAuth flow and returns to THIS page, where `<AtlasProvider>` exchanges
 * the returned ticket for a session. Previously `<SignIn>` rendered only the
 * Google button, so an instance's other social providers never appeared.
 */
/** "Resend link" on a link-only sign-up: a fresh email (the earlier link stops working). */
/**
 * The `identity_verification` required action: a start button, then the
 * verification service's page in a new tab, and a poll (plus a manual
 * "I've finished") that re-reads the verdict. The sign-in continues on its own
 * once the check is approved; a declined or in-review check says so.
 */
export const IDENTITY_POLL_MS = 4_000;
export function IdentityVerificationStep({ attempt, busy, onSubmit }: { attempt: AttemptView | null; busy: boolean; onSubmit(values: Record<string, string>): void }) {
  const t = useText();
  const cls = useClasses();
  const buttonClass = useClass('formButtonPrimary', 'atlas-button');
  const idv = attempt?.identity_verification ?? null;
  const url = idv?.url ?? null;
  const submitRef = useRef(onSubmit);
  submitRef.current = onSubmit;
  useEffect(() => {
    if (!url) return;
    const timer = setInterval(() => submitRef.current({ action: 'identity_verification' }), IDENTITY_POLL_MS);
    return () => clearInterval(timer);
  }, [url]);
  const note = idv?.status === 'declined' ? t('requiredAction.idvDeclined') : idv?.status === 'needs_review' ? t('requiredAction.idvReview') : url ? t('requiredAction.idvWaiting') : null;
  const returnTo = typeof window !== 'undefined' && window.location.protocol === 'https:' ? window.location.href : undefined;
  return (
    <div data-atlas-identity-verification="">
      <p className={cls('text', 'atlas-text')}>{t('requiredAction.idvIntro')}</p>
      {url ? (
        <>
          <a className={buttonClass} href={url} target="_blank" rel="noopener noreferrer">
            {t('requiredAction.idvOpen')}
          </a>
          <button type="button" className={buttonClass} disabled={busy} onClick={() => onSubmit({ action: 'identity_verification' })}>
            {t('requiredAction.idvCheck')}
          </button>
        </>
      ) : (
        <button
          type="button"
          className={buttonClass}
          disabled={busy}
          onClick={() => onSubmit({ action: 'identity_verification', step: 'start', ...(returnTo ? { redirect_url: returnTo } : {}) })}
        >
          {t('requiredAction.idvStart')}
        </button>
      )}
      {note ? <p className={cls('text', 'atlas-text')} role="status" aria-live="polite">{note}</p> : null}
    </div>
  );
}

/** The code to type on another device. Only ever shown on the tab that started the flow. */
function MatchCodeHint({ code }: { code: string }) {
  const t = useText();
  const cls = useClasses();
  return (
    <p className={cls('text', 'atlas-text')} data-atlas="link-match-code">
      {t('link.matchCodeHint')} <strong><code>{code}</code></strong>
    </p>
  );
}

function ResendSignUpLink({ attempt, onResent }: { attempt: AttemptView; onResent?: ((next: FlowState) => void) | undefined }) {
  const client = useFapiClient();
  const t = useText();
  const errorText = useErrorText();
  const cls = useClasses();
  const [state, setState] = useState<{ busy?: boolean; sent?: boolean; error?: FieldError }>({});
  const send = () => {
    setState({ busy: true });
    void resendSignUpVerification(client, { attempt, errors: [], busy: true, pollSecret: null, ticket: null }).then((next) => {
      setState(next.errors[0] ? { error: next.errors[0] } : { sent: true });
      if (!next.errors[0]) onResent?.(next);
    });
  };
  return (
    <>
      <button type="button" className={cls('link', 'atlas-link')} data-atlas-resend="" disabled={state.busy} onClick={send}>
        {state.busy ? t('signIn.sending') : t('signIn.resendLink')}
      </button>
      {state.error ? (
        <div className={cls('alert', 'atlas-alert')} role="alert">
          {errorText(state.error)}
        </div>
      ) : null}
    </>
  );
}

/**
 * The method this browser last signed in with (`password`, `oauth_github`, …),
 * for the "Last used" badge — null until known, when none is remembered, or
 * when the instance turned the hint off.
 */
export function useLastSignInMethod(client: FapiClient): string | null {
  const { instanceSettings } = useAtlas();
  const enabled = instanceSettings?.account?.lastSignInMethod === true;
  const [method, setMethod] = useState<string | null>(null);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    void fetchLastSignInMethod(client).then((m) => {
      if (live) setMethod(m);
    });
    return () => {
      live = false;
    };
  }, [client, enabled]);
  return enabled ? method : null;
}

/** The small "Last used" badge on a sign-in option. */
export function LastUsedBadge() {
  const t = useText();
  const cls = useClasses();
  return (
    <span className={cls('badge', 'atlas-badge atlas-last-used')} data-atlas="last-used" style={LAST_USED_BADGE_STYLE}>
      {t('signIn.lastUsed')}
    </span>
  );
}

const LAST_USED_BADGE_STYLE = {
  marginInlineStart: 'auto',
  fontSize: '0.75em',
  padding: '1px 6px',
  borderRadius: 999,
  border: '1px solid currentColor',
  opacity: 0.7,
  whiteSpace: 'nowrap',
} as const;

/**
 * Above the identifier step: which first-party method (password, email code,
 * passkey, phone) this browser used last. Social methods are badged on their
 * own buttons instead.
 */
export function LastUsedHint({ client }: { client: FapiClient }) {
  const last = useLastSignInMethod(client);
  const t = useText();
  const cls = useClasses();
  const label = lastUsedMethodLabel(last, t);
  if (!label) return null;
  return (
    <p className={cls('text', 'atlas-text atlas-last-used-hint')} data-atlas="last-used" data-atlas-method={last}>
      {t('signIn.lastUsed')}: {label}
    </p>
  );
}

export function SocialSignInButtons({
  client,
  onComplete,
  oneTap,
  oauthMode,
  onProviderUnavailable,
  googleButton,
}: {
  client: FapiClient;
  onComplete: (next: FlowState) => void | Promise<void>;
  oneTap?: boolean;
  oauthMode?: 'popup' | 'redirect';
  onProviderUnavailable?: (provider: string, reason: ProviderUnavailableReason) => void;
  /** §4.5 native Google button render mode (see {@link FlowProps.googleButton}). */
  googleButton?: GoogleButtonMode;
}) {
  const socialButtonClass = useClass('socialButton', 'atlas-social-button');
  const cls = useClasses();
  const { oauthMode: providerOauthMode } = useAtlas();
  const errorText = useErrorText();
  const effectiveMode = oauthMode ?? providerOauthMode ?? 'redirect';
  const { environment, loadEnvironment, appearanceData } = useAtlas();
  const allowedMethods = useAllowedMethods();
  const lastMethod = useLastSignInMethod(client);
  // From the provider's own `/v1/appearance` (server-seeded or fetched once); no
  // Atlas button until it is known.
  const atlasConnection = useMemo(
    () =>
      appearanceData && typeof appearanceData === 'object' && methodAllowed('sso_oidc', allowedMethods)
        ? atlasSsoTarget(appearanceData as { sign_in_with_atlas?: { enabled: boolean; connection_id?: string } })
        : null,
    [appearanceData, allowedMethods],
  );
  const [atlasError, setAtlasError] = useState<string | null>(null);

  const startAtlas = useCallback(() => {
    void (async () => {
      if (typeof window === 'undefined' || !atlasConnection) return;
      setAtlasError(null);
      try {
        const res = await client.post<{ authorization_url?: string }>('/v1/client/sign_ins/sso', {
          connection_id: atlasConnection,
          redirect_url: window.location.href,
        });
        const url = res.data?.authorization_url;
        if (url) window.location.assign(url);
        else setAtlasError(res.errors?.[0] ? errorText(res.errors[0]) : 'Could not start Sign in with Atlas.');
      } catch {
        setAtlasError('Could not start Sign in with Atlas.');
      }
    })();
  }, [client, atlasConnection, errorText]);

  // The redirect buttons, from the provider's shared environment: in the server
  // HTML when it was fetched there, else as soon as the one shared request lands.
  const redirectProviders = useMemo(() => {
    const list = ((environment as { social_providers?: EnvSocialProvider[] } | null)?.social_providers ?? [])
      .filter((p) => p.allow_sign_in !== false && methodAllowed(`oauth_${p.provider}`, allowedMethods))
      // Google renders as the native GSI button below — UNLESS the instance
      // resolved it to redirect mode (§2.1a), in which case it needs an ordinary
      // redirect button here (GoogleSignInButton renders nothing for a non-native
      // Google). Any other native provider gets its own in-page button in a later
      // pass; the rest use redirect.
      .filter((p) => p.provider !== 'google' || p.mode === 'redirect')
      // Carry the per-instance branding label override (e.g. "Continue with
      // Discord") and the resolved icon (built-in brand SVG or a tenant
      // override URL) through to the button — so github (native) and a custom
      // provider both render their mark, not label-only.
      .map((p) => ({ provider: p.provider, label: p.label, icon: p.icon }));
    return list;
  }, [environment, allowedMethods]);
  useEffect(() => {
    if (environment == null) void loadEnvironment();
  }, [environment, loadEnvironment]);

  const startSocial = useCallback(
    (provider: string) => {
      void (async () => {
        if (typeof window === 'undefined') return;
        const redirectUrl = window.location.href;

        if (effectiveMode === 'popup') {
          const out = await startOauthPopup(client, { provider, redirectUrl });
          // Popup blocked → fall back to a full redirect (always safe to enable).
          if (out.blocked && out.authorizationUrl) {
            window.location.href = out.authorizationUrl;
            return;
          }
          // Completed in the popup → drive the SAME completion path as the native
          // (Google) button: exchange the one-time ticket + re-boot signed-in.
          if (out.ticket) {
            await onComplete({
              attempt: { id: out.attemptId, status: 'complete' },
              ticket: out.ticket,
              errors: [],
            } as unknown as FlowState);
            return;
          }
          // 2FA / connect / provider error → hand off to the redirect continuation
          // so the existing status handling takes over in the opener.
          if (out.continuationUrl) {
            window.location.href = out.continuationUrl;
            return;
          }
          // Closed without posting back, but the session now exists: the popup
          // finished the sign-in itself (the browser severed window.opener). Drive
          // the same completion path, minus the ticket the cookies already used.
          if (out.sessionDetected) {
            await onComplete({ attempt: { status: 'complete' }, errors: [] } as unknown as FlowState);
            return;
          }
          // popup_closed / start_failed → the user cancelled; nothing to do.
          return;
        }

        const res = await startOauthRedirect(client, { provider, redirectUrl });
        if (res) window.location.href = res.authorizationUrl;
      })();
    },
    [client, effectiveMode, onComplete],
  );

  return (
    <>
      {methodAllowed('oauth_google', allowedMethods) ? (
      <GoogleSignInButton
        client={client}
        onComplete={onComplete}
        oneTap={oneTap}
        googleButton={googleButton}
        onRedirect={() => startSocial('google')}
        onUnavailable={
          onProviderUnavailable ? (reason) => onProviderUnavailable('google', reason) : undefined
        }
      />
      ) : null}
      {isLastUsed(lastMethod, 'google') && !redirectProviders.some((p) => p.provider === 'google') ? (
        <div data-atlas-provider="google" style={{ display: 'flex' }}>
          <LastUsedBadge />
        </div>
      ) : null}
      {redirectProviders.map(({ provider, label, icon }) => (
        <div
          key={provider}
          className={socialButtonClass}
          data-atlas="social-signin"
          data-atlas-provider={provider}
          role="button"
          tabIndex={0}
          style={DEFAULT_SOCIAL_BUTTON_STYLE}
          onClick={() => startSocial(provider)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') startSocial(provider);
          }}
        >
          {/* Icon from the environment: a first-party brand SVG (safe to inline)
              or a resolved override URL (<img>). Fixes github (native, was
              icon-less in the SDK) and custom providers with an override. */}
          {icon?.type === 'svg' ? (
            <span
              className={cls('socialButtonIcon', 'atlas-social-icon')}
              aria-hidden
              dangerouslySetInnerHTML={{ __html: icon.value }}
            />
          ) : icon?.type === 'url' ? (
            <span className={cls('socialButtonIcon', 'atlas-social-icon')}>
              <img src={icon.value} width={18} height={18} alt="" loading="lazy" />
            </span>
          ) : null}
          <span className={cls('socialButtonText', 'atlas-social-label')}>
            {label ?? `Continue with ${providerLabel(provider)}`}
          </span>
          {isLastUsed(lastMethod, provider) ? <LastUsedBadge /> : null}
        </div>
      ))}
{atlasConnection ? (
        <AtlasSsoButton
          className={socialButtonClass}
          labelClassName={cls('socialButtonText', 'atlas-social-label')}
          onClick={startAtlas}
        />
      ) : null}
      {atlasError ? (
        <div className={cls('alert', 'atlas-alert')} role="alert" data-atlas="social-signin-error">
          {atlasError}
        </div>
      ) : null}
    </>
  );
}

/**
 * "No account? Sign up" under `<SignIn>`. Shown on every step before the
 * sign-in completes, whatever was typed, so a newcomer on a password-only
 * instance (who gets the same answer as a wrong password) always has a way in.
 */
export function SignUpPrompt({ signUpUrl, afterUrl }: { signUpUrl?: string | null; afterUrl?: string }) {
  const { frontendApi, environment } = useAtlas();
  const t = useText();
  const footerClass = useClass('footerAction', 'atlas-footer');
  // An invitation-only instance has no public sign-up page to link to; an explicit signUpUrl still wins.
  const restricted = (environment as { sign_up_mode?: string } | null)?.sign_up_mode === 'restricted';
  const href = useMemo(() => {
    if (signUpUrl === null) return null;
    if (signUpUrl) return signUpUrl;
    if (restricted) return null;
    try {
      const redirectUrl = afterUrl ?? (typeof window !== 'undefined' ? window.location.href : undefined);
      // A same-origin or path-mounted Frontend API ('', '/atlas', 'https://app.example.com/__atlas'): the hosted page
      // lives under that path, and a bare path has no host, so resolve it against the page's origin (with no window,
      // SSR, a path stays relative, which a browser resolves).
      const mounted = frontendApi === '' || frontendApi.startsWith('/') || /^https?:\/\/[^/]+\/./i.test(frontendApi);
      if (mounted) {
        const origin = !frontendApi.startsWith('http') && typeof window !== 'undefined' ? window.location.origin : '';
        const page = `${origin}${frontendApi}/hosted/sign-up`;
        return hostedSignUp({ url: redirectUrl ? `${page}?redirect_url=${encodeURIComponent(redirectUrl)}` : page, navigate: false });
      }
      return hostedSignUp({ frontendApi, redirectUrl, navigate: false });
    } catch {
      return null;
    }
  }, [afterUrl, frontendApi, signUpUrl, restricted]);
  if (!href) return null;
  return (
    <p className={footerClass} data-atlas-sign-up-prompt="">
      {t('signIn.noAccount')}{' '}
      <a className="atlas-link" href={href}>
        {t('signIn.signUpLink')}
      </a>
    </p>
  );
}
