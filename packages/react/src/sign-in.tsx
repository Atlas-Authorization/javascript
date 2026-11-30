'use client';

import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore, type ReactNode, type ButtonHTMLAttributes } from 'react';
import {
  mintNativeNonce,
  nativeSignIn,
  passkeysSupported,
  pendingRecoveryCodes,
  signInWithPasskey,
  startConditionalPasskeySignIn,
  startOauthPopup,
  startOauthRedirect,
  type OAuthPopupHandlers,
  uploadJourneyFile,
} from '@atlasauth/js';
import { filterFactors, methodAllowed } from '@atlasauth/js';
import { useAtlas } from './AtlasProvider';
import { AllowedMethodsProvider, useAllowedMethods } from './allowed-methods';
import { FapiClient, initialFlow, type FlowState } from './fapi';
import { usePolicyText } from './policies';
import { CaptchaSlot } from './captcha';
import { PasskeyPrompt } from './account';
import {
  AttemptFlow,
  LastUsedHint,
  SignUpPrompt,
  SocialSignInButtons,
  resolveGoogleButtonRender,
  useFlow,
  useGoogleNativeOverlay,
  type FlowProps,
  type GoogleButtonMode,
  type ProviderUnavailableReason,
} from './flow';
import { ATLAS_REACT_SDK } from './version';
import { useClass, useText } from './components-shared';
import { EmailLinkPage, useEmailLink } from './email-link';
import type { CaptchaController } from './captcha';

const noopSubscribe = () => () => {};

const IDENTIFIER_FIRST_FACTORS = ['password', 'email_code', 'email_link', 'phone_code', 'username'];

/** True when the environment lists the enabled first factors and none of them starts with an identifier. */
function hasNoIdentifierStep(environment: unknown, allowed?: readonly string[] | null): boolean {
  const factors = (environment as { first_factors?: unknown } | null)?.first_factors;
  return Array.isArray(factors) && !filterFactors(factors as string[], allowed).some((f) => IDENTIFIER_FIRST_FACTORS.includes(f));
}

export function SignIn(props: FlowProps = {}) {
  const link = useEmailLink('sign_in');
  if (useAtlas().inert) return null;
  const body = link ? <EmailLinkPage link={link} hideTitle={props.hideTitle} /> : <SignInFlow {...props} />;
  return <AllowedMethodsProvider value={props.allowedMethods}>{body}</AllowedMethodsProvider>;
}

function SignInFlow(props: FlowProps) {
  const t = usePolicyText();
  const { state, setState, submit, client, finish, captcha, prepare, usePassword, saveRecoveryCodes } = useFlow({
    afterUrl: props.afterUrl,
    onSignedIn: props.onSignedIn,
    exchange: props.exchange,
    onExchangeError: props.onExchangeError,
    signOutOnRefuse: props.signOutOnRefuse,
    referral: props.referral,
    referralConsent: props.referralConsent,
  });
  const { status, serverRendered, environment, loadEnvironment } = useAtlas();
  // No identifier-first method (email code / link, password, phone, username) is on: the identifier box would
  // lead nowhere. Only decided once the environment has answered and says which first factors are on.
  const allowedMethods = useAllowedMethods();
  const noIdentifierStep = hasNoIdentifierStep(environment, allowedMethods);
  useEffect(() => {
    if (environment == null) void loadEnvironment();
  }, [environment, loadEnvironment]);
  // Already signed in and no flow of ours in progress (a held attempt covers the
  // recovery-codes and finish steps): draw nothing. Also nothing until the session check answers.
  // Nothing until the session check answers, except where the server drew the form (hydration must match).
  // False while hydrating, true on every later render: a held attempt read from the URL by the first client render must not draw a form the server never did.
  const mounted = useSyncExternalStore(noopSubscribe, () => true, () => false);
  const hidden = (status === 'signed_in' || (status === 'loading' && !serverRendered)) && (!state.attempt || !mounted) && !state.busy;
  const passkey = usePasskeySignIn({
    client,
    finish,
    setState,
    captcha,
    // Only on the first step, before an attempt exists (as the hosted page).
    atStart: !state.attempt && !hidden && methodAllowed('passkey', allowedMethods),
    prf: props.passkeyPrf,
    onExtensionResults: props.onPasskeyExtensionResults,
  });

  const placement = props.layout?.alternativeMethods ?? 'below';
  const alternatives = (
    <>
      {passkey.offered && methodAllowed('passkey', allowedMethods) ? <PasskeySignInButton busy={state.busy} onClick={passkey.signIn} /> : null}
      {/* Social buttons belong on the first step, not mid-flow (e.g. during a
          second factor). `!state.attempt` is exactly the initial identifier step. */}
      {!state.attempt ? (
        <SocialSignInButtons
          client={client}
          onComplete={finish}
          oneTap={props.googleOneTap}
          oauthMode={props.oauthMode}
          onProviderUnavailable={props.onProviderUnavailable}
          googleButton={props.googleButton}
        />
      ) : null}
    </>
  );

  if (hidden) return props.passkeyPrompt && status === 'signed_in' ? <PasskeyPrompt /> : null;
  // Developer notice, outside production builds only: methods switched on but not offered because the instance cannot send email.
  const inactive = (environment as { inactive_methods?: unknown } | null)?.inactive_methods;
  const showNotice = Array.isArray(inactive) && inactive.length > 0 && typeof process !== 'undefined' && process.env?.NODE_ENV !== 'production';
  return (
    <>
      {showNotice ? (
        <p role="note" data-atlas-dev-notice style={{ fontSize: 12, opacity: 0.8 }}>
          Developer notice: {(inactive as string[]).join(', ')} {inactive.length === 1 ? 'is' : 'are'} switched on but not offered, because this instance has no email provider. Set one with PUT /v1/messaging_providers/email.
        </p>
      ) : null}
      {!state.attempt ? <LastUsedHint client={client} /> : null}
      {placement === 'above' ? alternatives : null}
      {noIdentifierStep && !state.attempt ? (
        placement === 'inside' ? alternatives : null
      ) : (
      <AttemptFlow
        prefill={props.initialValues ?? {}}
        alternatives={placement === 'inside' ? alternatives : null}
        attempt={state.attempt}
        busy={state.busy}
        errors={state.errors}
        sessionKept={state.sessionKept}
        titleKey="signIn.title"
        hideTitle={props.hideTitle}
        onSubmit={(values) => {
          // Typing an identifier supersedes the passkey autofill request.
          passkey.stopAutofill();
          submit(values);
        }}
        captcha={<CaptchaSlot controller={captcha} />}
        prepared={state.prepared ?? null}
        matchCode={state.matchCode ?? null}
        onPrepare={prepare}
        onUsePassword={usePassword}
        passwordHold={state.passwordHold}
        recoveryCodes={pendingRecoveryCodes(state)}
        onRecoveryCodesSaved={saveRecoveryCodes}
        onUploadFile={async (field, file) => {
          const out = await uploadJourneyFile(client, state, field, file);
          if (out.ok) return out.id;
          setState((cur) => ({ ...cur, errors: out.errors.map((e) => ({ code: e.code ?? 'upload_failed', message: e.message })) }));
          return null;
        }}
        onPolicyDecline={(policy) =>
          // Declining cancels the attempt: back to the first step, saying why.
          setState({
            ...initialFlow,
            errors: [{ code: 'POLICY_DECLINED', message: t('policy.declined', { policy: policy.title }) }],
          })
        }
      />
      )}
      {state.attempt?.status !== 'complete' ? <SignUpPrompt signUpUrl={props.signUpUrl} afterUrl={props.afterUrl} /> : null}
      {placement === 'below' ? alternatives : null}
    </>
  );
}

/**
 * Passkey sign-in for the embedded `<SignIn>`, as the hosted page does it: a
 * "Sign in with a passkey" button on the first step when the instance has
 * passkeys on and the browser supports WebAuthn, plus conditional (autofill)
 * mediation so saved passkeys appear in the identifier field's suggestions
 * (`autocomplete="username webauthn"`). The finish sets the session cookies, so
 * completing goes through the same `finish` as every other method (re-boot,
 * `afterUrl`). A passkey without user verification on an account that owes MFA
 * continues at the second-factor step. PRF outputs go to `onExtensionResults` only.
 */
function usePasskeySignIn(input: {
  client: FapiClient;
  finish: (next: FlowState) => Promise<void>;
  setState: (update: (current: FlowState) => FlowState) => void;
  captcha: CaptchaController;
  atStart: boolean;
  prf?: FlowProps['passkeyPrf'];
  onExtensionResults?: FlowProps['onPasskeyExtensionResults'];
}) {
  const { instanceSettings } = useAtlas();
  const t = useText();
  const { client, finish, setState, captcha, atStart, prf, onExtensionResults } = input;
  // Read after mount: the server render has no WebAuthn, and the first client render must match it.
  const [supported, setSupported] = useState(false);
  useEffect(() => setSupported(passkeysSupported()), []);
  const offered = atStart && supported && instanceSettings?.passkeySignIn === true;
  const autofill = useRef<AbortController | null>(null);
  const extension = useRef({ prf, onExtensionResults });
  extension.current = { prf, onExtensionResults };

  const complete = useCallback(
    (next: FlowState) =>
      finish({
        ...next,
        errors: next.errors.map((e) => (e.code === 'PASSKEY_CANCELLED' ? { ...e, message: t('signIn.passkeyCancelled') } : e)),
      }),
    [finish, t],
  );

  const stopAutofill = useCallback(() => {
    autofill.current?.abort();
    autofill.current = null;
  }, []);

  // Armed while the first step shows; an always-on sign-in captcha needs the user
  // to act, so the button takes it instead of a background request.
  useEffect(() => {
    if (!offered || captcha.needed) return;
    const controller = new AbortController();
    autofill.current = controller;
    void startConditionalPasskeySignIn(client, {
      signal: controller.signal,
      ...(extension.current.prf ? { prf: extension.current.prf } : {}),
      ...(extension.current.onExtensionResults ? { onExtensionResults: extension.current.onExtensionResults } : {}),
      onResult: (next) => {
        setState((current) => ({ ...current, busy: true, errors: [] }));
        void complete(next);
      },
    });
    return () => controller.abort();
  }, [offered, captcha.needed, client, complete, setState]);

  const signIn = useCallback(() => {
    stopAutofill();
    void (async () => {
      setState((current) => ({ ...current, busy: true, errors: [] }));
      let spent = false;
      const next = await signInWithPasskey(client, {
        // An always-on sign-in captcha: its token rides in the begin.
        captcha: captcha.needed
          ? async () => {
              const token = await captcha.getToken();
              if (token) spent = true;
              return token;
            }
          : null,
        ...(extension.current.prf ? { prf: extension.current.prf } : {}),
        ...(extension.current.onExtensionResults ? { onExtensionResults: extension.current.onExtensionResults } : {}),
      });
      if (spent) captcha.reset();
      await complete(next);
    })();
  }, [captcha, client, complete, setState, stopAutofill]);

  return { offered, signIn, stopAutofill };
}

/**
 * The "Sign in with a passkey" button on the first step of `<SignIn>`: a
 * secondary button (`formButtonSecondary` / `.atlas-button-secondary`, on the
 * social-button base so its size matches the provider buttons).
 */
function PasskeySignInButton({ busy, onClick }: { busy: boolean; onClick: () => void }) {
  const t = useText();
  const className = `${useClass('socialButton', 'atlas-social-button')} ${useClass('formButtonSecondary', 'atlas-button-secondary')} atlas-passkey-button`;
  return (
    <button type="button" className={className} data-atlas-passkey-sign-in="" disabled={busy} onClick={onClick}>
      {t('signIn.passkeyButton')}
    </button>
  );
}

/**
 * §6 headless native sign-in, for a consumer that renders its OWN Google button
 * (or Apple / Facebook Limited Login). Mint a nonce with `mintNonce(provider)`,
 * hand it to the provider SDK, then pass the resulting id_token to
 * `signInWithIdToken` — it posts to the native endpoint, exchanges the ticket
 * for cookies and re-boots the app on completion, returning the flow state so
 * the caller can react to `needs_second_factor` etc.
 */
export function useSignIn() {
  const { publishableKey, frontendApi, locale, reload } = useAtlas();
  const client = useMemo(
    () => new FapiClient({ publishableKey, baseUrl: frontendApi, locale, sdk: ATLAS_REACT_SDK }),
    [frontendApi, publishableKey, locale],
  );

  const mintNonce = useCallback(
    (provider: string) => mintNativeNonce(client, provider),
    [client],
  );

  const signInWithIdToken = useCallback(
    async (input: { provider: string; idToken: string; nonce?: string }): Promise<FlowState> => {
      const next = await nativeSignIn(client, input);
      if (next.attempt?.status === 'complete' && next.ticket) {
        await client.post('/v1/client/tickets/exchange', {
          attempt_id: (next.attempt as { id?: string }).id,
          ticket: next.ticket,
        });
        await reload();
      }
      return next;
    },
    [client, reload],
  );

  /**
   * §oauth imperative — start a social/OIDC sign-in for your own button. In
   * `"popup"` mode it opens a GSI-style popup, exchanges the one-time ticket on
   * completion and re-boots signed-in (no navigation), falling back to a full
   * redirect if the popup is blocked. In `"redirect"` mode it navigates.
   */
  const startOauth = useCallback(
    async (input: {
      provider: string;
      mode?: 'popup' | 'redirect';
      redirectUrl?: string;
      handlers?: OAuthPopupHandlers;
      /** Popup mode: abort to stop waiting for the popup (e.g. a "Cancel" button). */
      signal?: AbortSignal;
    }): Promise<void> => {
      if (typeof window === 'undefined') return;
      const redirectUrl = input.redirectUrl ?? window.location.href;

      if (input.mode === 'popup') {
        const out = await startOauthPopup(
          client,
          { provider: input.provider, redirectUrl, signal: input.signal },
          input.handlers,
        );
        if (out.blocked && out.authorizationUrl) {
          window.location.href = out.authorizationUrl;
          return;
        }
        if (out.ticket) {
          await client.post('/v1/client/tickets/exchange', {
            attempt_id: out.attemptId,
            ticket: out.ticket,
          });
          await reload();
          return;
        }
        if (out.continuationUrl) {
          window.location.href = out.continuationUrl;
          return;
        }
        // The popup finished the sign-in itself (its link to this page was
        // severed): the cookies are set, so re-boot signed-in.
        if (out.sessionDetected) await reload();
        return;
      }

      const res = await startOauthRedirect(client, { provider: input.provider, redirectUrl });
      if (res) window.location.href = res.authorizationUrl;
    },
    [client, reload],
  );

  return { client, mintNonce, signInWithIdToken, startOauth };
}

/**
 * §10.2 `<SocialSignInButton>` — a headless social/OIDC sign-in button primitive
 * (a single provider). Lets a team keep their own login card and still get
 * Atlas's managed flow for a provider. `mode` defaults to the `<AtlasProvider oauthMode>`
 * value, else redirect. Lifecycle callbacks (`onOpen`/`onError`/`onBlockedFallback`)
 * fire only in popup mode.
 *
 * §6 GOOGLE is handled in-page: when the instance has Google enabled as a native
 * (GSI id_token) provider, this button keeps YOUR styling but overlays Google's
 * invisible real button on it, so a click mints an id_token in-page — no redirect,
 * no "close this tab" page, no stranded tab. That is the exact behaviour teams
 * were hand-rolling as a workaround; they can now drop it and just use this
 * primitive. It is fully dynamic: the native path lights up only when the tenant
 * has configured native Google, and otherwise (or for any other provider) the
 * button falls back to the managed popup/redirect flow. `disabled` (a native
 * button prop) is honoured either way.
 *
 * §4.5 `googleButton` (Google only) chooses the rendered button: `'host'` (default)
 * keeps YOUR button with Google's invisible button overlaid; `'google'` renders
 * Google's OWN button visibly on top of yours — yours then only shows as the
 * redirect fallback if GSI is blocked. See {@link FlowProps.googleButton}.
 */
export function SocialSignInButton({
  provider,
  mode,
  children,
  onOpen,
  onError,
  onBlockedFallback,
  onUnavailable,
  googleButton,
  ...buttonProps
}: {
  provider: string;
  mode?: 'popup' | 'redirect';
  children?: ReactNode;
  onOpen?: () => void;
  onError?: (code: string) => void;
  onBlockedFallback?: (authorizationUrl: string) => void;
  /** Native Google only: fired once when GSI can't be used and this button falls
   * back to the redirect flow (see {@link ProviderUnavailableReason}). */
  onUnavailable?: (reason: ProviderUnavailableReason) => void;
  /** §4.5 native Google only: `'host'` (default) overlays Google's invisible button
   * on yours; `'google'` renders Google's own visible button. See
   * {@link FlowProps.googleButton}. Ignored for non-Google providers. */
  googleButton?: GoogleButtonMode;
} & Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'onError'>) {
  const { client, signInWithIdToken, startOauth } = useSignIn();
  const { oauthMode } = useAtlas();
  const effectiveMode = mode ?? oauthMode ?? 'redirect';
  const isGoogle = provider === 'google';
  // `visible` is settled by the mode alone, so it can be threaded into the overlay
  // hook up front. In 'google' mode Google's own button is drawn visibly on top of
  // YOUR button; yours remains underneath as the redirect fallback if GSI fails.
  const { visible } = resolveGoogleButtonRender({ googleButton });

  // Native Google overlay: complete a returned credential through the shared
  // native path (post id_token → exchange ticket → reload). enabled:false for
  // every other provider skips the discovery fetch and overlay entirely.
  const wrapperRef = useRef<HTMLSpanElement>(null);
  const onCredential = useCallback(
    async (idToken: string, nonce: string) => {
      try {
        await signInWithIdToken({ provider: 'google', idToken, nonce });
      } catch {
        onError?.('native_sign_in_failed');
      }
    },
    [signInWithIdToken, onError],
  );
  const { active: googleNative } = useGoogleNativeOverlay(wrapperRef, {
    client,
    onCredential,
    enabled: isGoogle,
    visible: isGoogle && visible,
    onUnavailable,
  });

  const startRedirect = useCallback(() => {
    void startOauth({
      provider,
      mode: effectiveMode,
      handlers: { onOpen, onError, onBlockedFallback },
    });
  }, [startOauth, provider, effectiveMode, onOpen, onError, onBlockedFallback]);

  const button = (
    <button
      type="button"
      {...buttonProps}
      onClick={(e) => {
        buttonProps.onClick?.(e);
        // When the Google overlay is live it catches the click and mints the
        // id_token in-page; this fallback only fires before it is ready or when
        // native Google is not enabled for the instance.
        if (!googleNative) startRedirect();
      }}
    >
      {children ?? `Continue with ${isGoogle ? 'Google' : provider}`}
    </button>
  );

  // For Google, wrap the button in a positioned surface the invisible GSI button
  // is overlaid onto (a ResizeObserver keeps it matched to the button's box so
  // every click lands on it). inline-block shrinks the wrapper to the button so
  // YOUR sizing is untouched; a full-width button still fills it.
  if (isGoogle) {
    return (
      <span ref={wrapperRef} style={{ position: 'relative', display: 'inline-block' }}>
        {button}
      </span>
    );
  }
  return button;
}
