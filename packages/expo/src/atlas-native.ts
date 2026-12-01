/**
 * One object for native sign-in: `availableProviders()`, `signInWithGoogle()`, `signInWithApple()`,
 * `signInWithPasskey()`, `signInWithEmail()` and the second-factor continuation, all returning the same result.
 * No React here (testable in Node); the hook is `useAtlas()` in `./atlas-hook`.
 *
 * Everything runs on pieces this package already has: the browser flow (`createExpoOAuth`), the Apple / Google
 * sheets (`./social`) and the headless sign-in flow from `@atlasauth/js`. The session, its refresh token and its
 * device key are handled by `<AtlasProvider>`'s transport, so a caller never fetches or reads a redirect URI.
 */
import { createSignInFlow, type FapiClient, type FieldError, type FlowStep, type SignInFlow } from '@atlasauth/js';
import type { NativePasskeyProvider } from './screens';
import type { ExpoSignInOptions, createExpoOAuth } from './expo-oauth';
import { signInWithApple as signInWithAppleSheet, type AppleAuthenticationLike, type GoogleSigninLike } from './social';

export type AtlasSignInStatus = 'complete' | 'cancelled' | 'error' | 'needs_second_factor' | 'needs_email_code' | 'needs_required_action' | 'needs_more';

export interface AtlasSignInResult {
  status: AtlasSignInStatus;
  /** `needs_second_factor`: the strategies the account accepts (`totp`, `sms`, `backup_code`, `passkey`, …). Continue with `submitSecondFactor`. */
  factors?: string[];
  /** The step the sign-in is at when it owes something else (`needs_required_action`, `needs_more`), for `useSignInScreen()` or your own screen. */
  step?: FlowStep;
  errors: FieldError[];
}

/** One sign-in button the instance offers. `native` is true when the provider also has a system sheet (Google One-Tap style). */
export interface AvailableProvider {
  provider: string;
  native: boolean;
  clientId?: string;
}

export interface AtlasNativeSetup {
  /** `expo-apple-authentication`; loaded for you when installed. */
  apple?: AppleAuthenticationLike | null;
  /** `@react-native-google-signin/google-signin`'s `GoogleSignin`. Without it Google signs in through the system browser. */
  google?: GoogleSigninLike | null;
  /** `{ signIn: nativePasskeySignIn(Passkey), assertion: nativePasskeyAssertion(Passkey) }` from `@atlasauth/expo-passkeys`. */
  passkey?: NativePasskeyProvider;
}

type ExpoOAuth = ReturnType<typeof createExpoOAuth>;

const guarded = <T>(load: () => T): T | null => {
  try {
    return typeof require === 'function' ? load() ?? null : null;
  } catch {
    return null;
  }
};
// Metro needs the module name as a literal.
export const loadApple = () => guarded<AppleAuthenticationLike & { isAvailableAsync?: () => Promise<boolean> }>(() => require!('expo-apple-authentication'));

const err = (code: string, message: string): AtlasSignInResult => ({ status: 'error', errors: [{ code, message }] });

export function createAtlasNative(deps: {
  client: FapiClient;
  oauth: ExpoOAuth;
  /** Store a session JWT and refresh the provider's state. */
  adopt(jwt: string): Promise<void>;
  /** Refresh the provider's state (the transport has already stored the session). */
  reload(): Promise<unknown>;
  setup?: AtlasNativeSetup;
  /** Tests inject the Apple module (`null` = not installed). */
  loadApple?: () => (AppleAuthenticationLike & { isAvailableAsync?: () => Promise<boolean> }) | null;
}) {
  const setup = deps.setup ?? {};
  let flow: SignInFlow | null = null;
  const getFlow = (): SignInFlow =>
    (flow ??= createSignInFlow({
      client: deps.client,
      ...(setup.passkey?.assertion ? { passkeyAssertion: setup.passkey.assertion } : {}),
      ...(setup.passkey?.signIn ? { nativeSignIn: { passkey: setup.passkey.signIn } } : {}),
    }));

  /** Map the headless flow's step to the one result shape. A complete flow's session is already stored by the transport. */
  async function fromFlow(snap: { step: FlowStep; errors: FieldError[] }): Promise<AtlasSignInResult> {
    const { step, errors } = snap;
    if (step.type === 'complete') {
      await deps.reload();
      return { status: 'complete', errors: [] };
    }
    if (errors.length && step.type !== 'needs_second_factor') return { status: 'error', step, errors };
    if (step.type === 'needs_second_factor') return { status: 'needs_second_factor', factors: step.factors, errors };
    if (step.type === 'needs_required_action' || step.type === 'needs_mfa_enrollment' || step.type === 'show_recovery_codes') return { status: 'needs_required_action', step, errors };
    return { status: 'needs_more', step, errors };
  }

  /** A browser / sheet result that came back owing a step continues in the same headless flow, so one call shape finishes it. */
  async function fromOAuth(r: Awaited<ReturnType<ExpoOAuth['signInWithOAuth']>>): Promise<AtlasSignInResult> {
    if (r.status === 'error') return { status: 'error', errors: r.errors };
    if (!('attemptId' in r)) {
      if (r.status !== 'complete') return { status: 'cancelled', errors: [] };
      await deps.reload();
      return { status: 'complete', errors: [] };
    }
    const f = getFlow();
    await f.reset();
    return fromFlow(await f.resumeAttempt({ id: r.attemptId, status: r.attemptStatus, ...(r.policyToken ? { policyToken: r.policyToken } : {}), ...(r.codeVerifier ? { codeVerifier: r.codeVerifier } : {}) }));
  }

  let providers: Promise<AvailableProvider[]> | null = null;

  return {
    /**
     * The providers this instance offers, from `GET /v1/appearance` (`providers` plus `native_providers`), so the app
     * renders only the buttons that work. Cached after the first answer; `refresh: true` asks again.
     */
    availableProviders(opts: { refresh?: boolean } = {}): Promise<AvailableProvider[]> {
      if (providers && !opts.refresh) return providers;
      const p = (async () => {
        const res = await deps.client.get<{ providers?: unknown; native_providers?: unknown }>('/v1/appearance');
        if (!res.ok || !res.data) return [];
        const native = new Map<string, string | undefined>();
        if (Array.isArray(res.data.native_providers)) {
          for (const n of res.data.native_providers as Array<{ provider?: string; client_id?: string }>) if (typeof n?.provider === 'string') native.set(n.provider, n.client_id);
        }
        const ids = new Set<string>(Array.isArray(res.data.providers) ? (res.data.providers as unknown[]).filter((x): x is string => typeof x === 'string') : []);
        for (const k of native.keys()) ids.add(k);
        return [...ids].map((provider) => ({ provider, native: native.has(provider), ...(native.get(provider) ? { clientId: native.get(provider) } : {}) }));
      })();
      providers = p;
      // A failed read must not stick.
      p.catch(() => { if (providers === p) providers = null; });
      return p;
    },

    /** Google: the system sheet when `setup.google` is given (not in Expo Go), otherwise the system browser through Atlas's hosted bridge. */
    async signInWithGoogle(opts: ExpoSignInOptions = {}): Promise<AtlasSignInResult> {
      return fromOAuth(await deps.oauth.signInWithGoogle(setup.google ?? null, opts));
    },

    /** Apple: the iOS system sheet (nonce minted for you) when `expo-apple-authentication` is installed and available, otherwise the system browser. */
    async signInWithApple(opts: ExpoSignInOptions = {}): Promise<AtlasSignInResult> {
      const apple = setup.apple !== undefined ? setup.apple : (deps.loadApple ?? loadApple)();
      let usable = Boolean(apple);
      if (apple && 'isAvailableAsync' in apple && typeof apple.isAvailableAsync === 'function') {
        try { usable = await apple.isAvailableAsync(); } catch { usable = false; }
      }
      if (!apple || !usable) return fromOAuth(await deps.oauth.signInWithOAuth('apple', opts));
      const r = await signInWithAppleSheet(deps.client, apple);
      if (r.status === 'complete' && r.jwt) {
        await deps.adopt(r.jwt);
        return { status: 'complete', errors: [] };
      }
      if (r.status === 'cancelled') return { status: 'cancelled', errors: [] };
      if (r.status === 'needs_more' && r.attemptId) return fromOAuth({ status: 'needs_second_factor', attemptId: r.attemptId, attemptStatus: 'needs_second_factor', errors: [] });
      return { status: 'error', errors: r.errors.length ? r.errors : [{ code: 'APPLE_FAILED', message: 'Could not sign in with Apple.' }] };
    },

    /** Passkey sign-in with the platform prompt. Needs `setup.passkey` (from `@atlasauth/expo-passkeys`). A dismissed prompt is `cancelled`. */
    async signInWithPasskey(): Promise<AtlasSignInResult> {
      if (!setup.passkey?.signIn) return err('PASSKEY_MODULE_MISSING', 'Pass `passkey` ({ signIn: nativePasskeySignIn(Passkey) }) from @atlasauth/expo-passkeys to sign in with a passkey.');
      const f = getFlow();
      await f.reset();
      const snap = await f.signInWithPasskey();
      if (snap.reason === 'passkey_cancelled') return { status: 'cancelled', errors: [] };
      return fromFlow(snap);
    },

    /**
     * Email sign-in. With `password`: identifier then password in one call. Without: mails a code and answers
     * `needs_email_code`; finish with `submitEmailCode(code)`. A second factor answers `needs_second_factor`.
     */
    async signInWithEmail(input: { email: string; password?: string }): Promise<AtlasSignInResult> {
      const f = getFlow();
      await f.reset();
      const id = await f.submitIdentifier(input.email.trim());
      if (id.errors.length || id.step.type !== 'needs_first_factor') return fromFlow(id);
      if (input.password !== undefined) return fromFlow(await f.submitPassword(input.password));
      const sent = await f.sendEmailCode();
      return sent.errors.length ? fromFlow(sent) : { status: 'needs_email_code', step: sent.step, errors: [] };
    },

    /** After `signInWithEmail({ email })`: the mailed code. */
    async submitEmailCode(code: string): Promise<AtlasSignInResult> {
      return fromFlow(await getFlow().submitEmailCode(code));
    },

    /** After `needs_second_factor` (from any sign-in above): the code for `strategy` (default: authenticator app); `passkey` runs the prompt. */
    async submitSecondFactor(code: string, strategy?: Parameters<SignInFlow['submitSecondFactor']>[1], options?: { rememberDevice?: boolean }): Promise<AtlasSignInResult> {
      return fromFlow(await getFlow().submitSecondFactor(code, strategy, options));
    },

    /** After `needs_second_factor`: text or email a code (`sms` | `email_code`), then `submitSecondFactor(code, strategy)`. */
    async sendSecondFactorCode(strategy: 'sms' | 'email_code'): Promise<AtlasSignInResult> {
      const snap = await getFlow().sendSecondFactorCode(strategy);
      return fromFlow(snap);
    },
  };
}

export type AtlasNative = ReturnType<typeof createAtlasNative>;
