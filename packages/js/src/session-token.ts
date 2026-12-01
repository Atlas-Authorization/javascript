/**
 * `getToken()` and `atlasFetch()` with no framework: for a plain SPA, a worker script or a
 * vanilla page that only needs "the signed-in user's bearer token" for calls to its own API.
 *
 *   const session = createAtlasSession({ publishableKey, baseUrl: frontendApi });
 *   const jwt = await session.getToken();                        // null when signed out
 *   const res = await session.atlasFetch('/api/posts');          // sends Authorization: Bearer <jwt>
 *
 * The token goes ONLY to the origins you allow (the page's own origin by default): a session
 * token handed to a third-party URL is a leaked session.
 */
import { FapiClient, type FapiClientOptions } from './fapi';
import { createClientSessionSource } from './session-global';
import type { SessionGlobalTokenOptions, SessionSource } from './session-global';

export interface AtlasFetchOptions {
  /** Origins the token may be sent to (`https://api.example.com`). Default: the page's own origin only. */
  allowedOrigins?: readonly string[];
  /** The `fetch` to call. Default: the global one. */
  fetch?: typeof fetch;
}

export type AtlasFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function pageOrigin(): string | null {
  return typeof location !== 'undefined' && location.origin ? location.origin : null;
}

/**
 * A `fetch` that adds `Authorization: Bearer <session token>` for allowed origins. A 401 is retried ONCE
 * with a freshly minted token (a token that died in flight); a signed-out caller sends the request
 * as it is. Pass any `{ getToken }`, e.g. `window.Atlas.session`.
 */
export function createAtlasFetch(source: Pick<SessionSource, 'getToken'>, options: AtlasFetchOptions = {}): AtlasFetch {
  const allowed = new Set([...(options.allowedOrigins ?? []).map((o) => new URL(o).origin), ...(pageOrigin() ? [pageOrigin()!] : [])]);
  const doFetch = (r: Request) => (options.fetch ?? fetch)(r);
  return async (input, init) => {
    const request = new Request(input, init);
    let origin: string;
    try {
      origin = new URL(request.url, pageOrigin() ?? undefined).origin;
    } catch {
      return doFetch(request);
    }
    if (!allowed.has(origin)) return doFetch(request);
    const retry = request.clone();
    const send = async (r: Request, skipCache: boolean) => {
      const jwt = await source.getToken(skipCache ? { skipCache } : undefined);
      if (jwt) r.headers.set('authorization', `Bearer ${jwt}`);
      return { jwt, response: await doFetch(r) };
    };
    const first = await send(request, false);
    if (first.response.status !== 401 || !first.jwt) return first.response;
    return (await send(retry, true)).response;
  };
}

export interface AtlasSession {
  /** The session JWT (refreshed as needed), or null when signed out. */
  getToken(options?: SessionGlobalTokenOptions): Promise<string | null>;
  /** `fetch` with the bearer token attached for the allowed origins. */
  atlasFetch: AtlasFetch;
}

/** A framework-free session: owns a Frontend API client, answers `getToken()`, and builds `atlasFetch`. */
export function createAtlasSession(options: FapiClientOptions & { allowedOrigins?: readonly string[] }): AtlasSession {
  const { allowedOrigins, ...client } = options;
  const source = createClientSessionSource(new FapiClient(client));
  return { getToken: (o) => source.getToken(o), atlasFetch: createAtlasFetch(source, { allowedOrigins, fetch: client.fetchImpl }) };
}

/**
 * The page's session token, from whichever SDK owns it (`window.Atlas.session`): null when signed out or
 * when nothing on the page has created a session yet (see {@link createAtlasSession}).
 */
export function getToken(options?: SessionGlobalTokenOptions): Promise<string | null> {
  const session = typeof window === 'undefined' ? undefined : window.Atlas?.session;
  return session ? session.getToken(options) : Promise.resolve(null);
}

/** `fetch` with the page session's bearer token, for the page's own origin; use {@link createAtlasFetch} to allow an API origin. */
export const atlasFetch: AtlasFetch = (input, init) => createAtlasFetch({ getToken })(input, init);
