# @atlasauth/hono

The Hono adapter for Atlas.

## Rate limits and grant usage

Two gates sit behind your auth, both built on `@atlasauth/backend`: a rate limiter (`createRateLimiter`, fixed window, 429 with `Retry-After` and `RateLimit-*` headers) and a grant usage gate (`createUsageGate`, which consumes a named counter on a machine or agent grant: 429 when the counter is spent, 403 when the grant is missing or expired). Each wrapper takes the limiter or options, or a check you already built with `rateLimitRequest` / `requireGrantUsage`. A limit store or usage call that throws is an error, never an allow.

Build the limiter and the gate once at startup:

```ts
import { createAtlasClient, createRateLimiter, createUsageGate } from '@atlasauth/backend';

const atlas = createAtlasClient({ secretKey: process.env.ATLAS_SECRET_KEY! });
const limiter = createRateLimiter({ policies: [{ name: 'per-user', subject: 'user', limit: 100, windowSeconds: 60 }] });
const gate = createUsageGate({ client: atlas }); // or { mode: 'lease', leaseSize: 20 }
// atlasGrantUsage({ gate, counter: 'orders', amount: 1 }) spends the grant named by the token's grant_id claim.
```

```ts
import { atlasMiddleware, atlasRateLimit, atlasGrantUsage, requireAccessToken } from '@atlasauth/hono';

app.use('*', atlasMiddleware(opts), atlasRateLimit(limiter));
app.post('/orders', requireAccessToken(tokenOpts), atlasGrantUsage({ gate, counter: 'orders' }), handler);
```
The address comes from `x-forwarded-for`; pass `{ ip: (c) => ... }` when you are not behind a proxy that sets it.

## Sessions and API keys on the same routes

```ts
app.use('*', atlasMiddleware({ jwksUrl, issuer, secretKey, apiKeys: { cacheTtl: 60, revocationFeed: true } }));

app.post('/posts', requireScope('posts:write'), (c) => {
  const p = getPrincipal(c)!; // { kind: 'session' | 'api_key', orgId, userId, role, scopes }
  return c.json({ by: p.kind, orgId: p.orgId });
});
app.get('/export', requireKind('api_key'), handler); // API-only: browser sessions get 403
```

A `Bearer` token that is not a JWT is treated as an API key. Pass `apiKeys: { mirror }` (a `createKeyMirror`, for example over `drizzleKeyMirrorStore`) to verify with no call to Atlas. Without a mirror each key is verified once per `cacheTtl` seconds; `revocationFeed` polls the revoked-keys feed (no timers, on a request) and drops a revoked key from the cache.

## Your own MCP server or API (OAuth access tokens)

```ts
app.use('/mcp', requireAccessToken({ issuer, audience: 'https://api.example.com/mcp', requireOrganization: true, resourceMetadataUrl }));
app.post('/mcp', (c) => c.json({ orgId: getAccessToken(c)?.orgId }));
```
