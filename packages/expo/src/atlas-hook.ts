import { useContext, useMemo } from 'react';
import { useAtlas as useReactAtlas } from '@atlasauth/react';
import { ExpoNativeContext } from './fapi-context';
import { createExpoOAuth } from './expo-oauth';
import { createAtlasNative, type AtlasNativeSetup } from './atlas-native';
import { useExpoFapiClient } from './policies';

/**
 * The whole native sign-in in one hook, on top of everything `@atlasauth/react`'s `useAtlas()` returns:
 *
 *   const { availableProviders, signInWithGoogle, signInWithApple, signInWithPasskey, signInWithEmail,
 *           submitEmailCode, submitSecondFactor } = useAtlas({ passkey });
 *
 * Every sign-in resolves with `{ status, factors?, step?, errors }`: `complete` (the session is stored and
 * `useAuth()` updates), `cancelled` (not an error), `needs_second_factor` (call `submitSecondFactor(code)`),
 * `needs_email_code`, `needs_required_action`, `needs_more`, or `error`. The app keeps only its UI: PKCE, the
 * token exchange, the refresh token, the device key and the secure-store write happen inside `<AtlasProvider>`.
 * Needs `<AtlasProvider appId="napp_…">` except in Expo Go on a development instance.
 */
export function useAtlas(setup: AtlasNativeSetup = {}) {
  const base = useReactAtlas();
  const client = useExpoFapiClient();
  const native = useContext(ExpoNativeContext);
  const { reload } = base;
  const actions = useMemo(() => {
    const adopt = async (jwt: string) => {
      await native?.saveToken(jwt);
      await reload();
    };
    const oauth = createExpoOAuth({ client, ...(native?.appId ? { appId: native.appId } : {}), adopt, setPending: (a) => native?.setPending(a) });
    return createAtlasNative({ client, oauth, adopt, reload, setup });
  }, [client, native, reload]); // eslint-disable-line react-hooks/exhaustive-deps
  return useMemo(() => ({ ...base, ...actions }), [base, actions]);
}
