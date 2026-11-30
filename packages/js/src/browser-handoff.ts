import type { FapiClient } from './fapi';

/**
 * Open a signed-in browser from a signed-in app. Returns a one-time link that redeems a short-lived ticket and lands on
 * `redirectUrl` (one of the application's allowed origins), where the browser SDK turns it into the browser's own
 * session. Needs the user's own session, a recent sign-in, and `session.browserHandoff` turned on for the application.
 * Resolves null when refused; the response errors say why (not enabled, step-up needed, origin not allowed).
 *
 * An app that signs in with an OAuth flow (the device flow, for example) holds an access token instead of a session:
 * pass it as `accessToken`. The token must come from your own first-party client and hold the `session:handoff` scope
 * (a valid token without it is refused with 403 INSUFFICIENT_SCOPE); no recent sign-in is needed on that path.
 */
export async function createBrowserHandoff(
  client: FapiClient,
  input: { redirectUrl: string; ttlSeconds?: number; accessToken?: string },
): Promise<{ url: string; expiresAt: string } | null> {
  const path = '/v1/client/me/browser_handoff';
  const body = { redirect_url: input.redirectUrl, ...(input.ttlSeconds !== undefined ? { ttl_seconds: input.ttlSeconds } : {}) };
  // The token goes in the bearer header and the call carries no cookies; the publishable key rides in the query for the preflight.
  const response = input.accessToken
    ? await client.request<{ url?: string; expires_at?: string }>(`${path}?publishable_key=${encodeURIComponent(client.publishableKey)}`, {
        method: 'POST',
        credentials: 'omit',
        headers: { authorization: `Bearer ${input.accessToken}` },
        body: JSON.stringify(body),
      })
    : await client.post<{ url?: string; expires_at?: string }>(path, body);
  const d = response.data;
  return response.ok && d?.url && d.expires_at ? { url: d.url, expiresAt: d.expires_at } : null;
}
