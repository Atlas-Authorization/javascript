/**
 * Serve the Atlas Frontend API under a path of your app (a path mount), framework-neutral:
 * `Request -> Response` handlers that forward `/<base>/…` to your instance's Frontend API
 * host with the headers Atlas needs. `@atlasauth/nextjs` and `@atlasauth/fastify` wrap these.
 *
 * Web-standard only (`fetch`, `Headers`, `Response`), so it runs on the Node.js
 * and Edge runtimes.
 */

import { ATLAS_BACKEND_VERSION } from './version';
import { cookieNameFor, resolveCookieSuffix } from './cookie-names';

type Env = Record<string, string | undefined>;

function readEnv(): Env {
  return (globalThis as { process?: { env?: Env } }).process?.env ?? {};
}

export interface AtlasMountOptions {
  /**
   * Your instance's Frontend API host (`instructions.upstream` of the domain).
   * Default `ATLAS_UPSTREAM`. Give an ordered list (an array, or comma-separated in
   * `ATLAS_UPSTREAM`) to fail over: GET, HEAD and OPTIONS requests move to the next
   * origin on a connection error, a timeout before the response headers, or a 5xx
   * answer. Requests that change data go to the first origin only, never replayed.
   */
  upstream?: string | string[];
  /** With several upstreams: how long an origin may take to start answering before the next is tried. Default 10000. */
  upstreamTimeoutMs?: number;
  /** The instance proxy secret. Default `ATLAS_PROXY_SECRET`. */
  proxySecret?: string;
  /** The domain verification token (for {@link createVerifyHandler}). Default `ATLAS_VERIFY_TOKEN`. */
  verifyToken?: string;
  /** The mount's `base_path`, as registered with Atlas. Default `/atlas`. */
  basePath?: string;
  /**
   * Derive the client IP forwarded to Atlas as `X-Atlas-Client-IP` yourself
   * (for example from your platform's verified request IP). Takes precedence
   * over `trustedProxyHops`. A value that is not an IP address is dropped.
   */
  clientIp?: (request: Request) => string | undefined;
  /**
   * How many proxies in front of this app append to `X-Forwarded-For`. The
   * client IP is the entry that many places from the right (default 1: the
   * rightmost, appended by the nearest proxy). Entries further left are
   * browser-controlled and never used. `0` forwards no client IP.
   */
  trustedProxyHops?: number;
  /**
   * `'cloudflare'`: when the connecting peer (the rightmost `X-Forwarded-For` entry,
   * appended by your own proxy) is inside Cloudflare's published IP ranges, the client IP
   * is `CF-Connecting-IP`. From any other peer that header is ignored (a browser can forge it).
   * Ignored when `clientIp` is given. Default: off.
   */
  trustProxy?: 'cloudflare';
  /**
   * Which request cookies reach Atlas, replacing the default: `__session`,
   * `__client` and `__atlas_*` (and `__session_<suffix>` / `__client_<suffix>` of your instance with cookie
   * isolation on). Your app's own cookies stay on your side.
   */
  forwardCookies?: (name: string) => boolean;
  /** Your instance's publishable key (default `ATLAS_PUBLISHABLE_KEY`, else the `X-Publishable-Key` of the request): names its isolated cookies. */
  publishableKey?: string;
  /**
   * Which request headers reach Atlas (the name is lowercase), replacing the
   * default list of browser basics and what Atlas reads. It can't let through
   * hop-by-hop headers, `X-Forwarded-*`, or the `X-Atlas-*` headers Atlas trusts
   * from your proxy (proxy secret, forwarded host, client IP and other credentials).
   */
  forwardHeaders?: (name: string) => boolean;
  fetchImpl?: typeof fetch;
  /** Report this package's name and version to Atlas (`X-Atlas-SDK`) when the browser sent none. Default true; `false` opts out. */
  telemetry?: boolean;
  /** Who is reporting: the package name and version sent as `X-Atlas-SDK` and used in log lines. Wrappers set it. */
  sdk?: { name: string; version: string };
}

type Handler = (request: Request) => Promise<Response>;

/** Thrown when the SDK is misconfigured. Check `code`: `mount_env_missing` (path mount, at boot in production) or `secret_key_missing` (`verifyOnline` without `secretKey` / `ATLAS_SECRET_KEY`). */
export class AtlasConfigError extends Error {
  readonly code: 'mount_env_missing' | 'secret_key_missing';
  readonly missing: string[];
  constructor(code: 'mount_env_missing' | 'secret_key_missing', message: string, missing: string[]) {
    super(message);
    this.name = 'AtlasConfigError';
    this.code = code;
    this.missing = missing;
  }
}

/** In production, fail at creation (not on the first request) when the upstream or proxy secret is missing. */
function assertMountEnv(options: AtlasMountOptions, sdkName: string): void {
  const env = readEnv();
  // `next build` evaluates route modules with NODE_ENV=production but without runtime secrets.
  if (env.NODE_ENV !== 'production' || env.NEXT_PHASE === 'phase-production-build') return;
  const missing: string[] = [];
  if (!(options.upstream ?? env.ATLAS_UPSTREAM)) missing.push('ATLAS_UPSTREAM');
  if (!(options.proxySecret ?? env.ATLAS_PROXY_SECRET)) missing.push('ATLAS_PROXY_SECRET');
  if (missing.length) {
    throw new AtlasConfigError('mount_env_missing', `${sdkName} createMountHandler: set ${missing.join(' and ')} (or pass the option) before starting in production.`, missing);
  }
}

export interface AtlasMountHandlers {
  GET: Handler;
  POST: Handler;
  PUT: Handler;
  PATCH: Handler;
  DELETE: Handler;
  OPTIONS: Handler;
  HEAD: Handler;
}

const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'te', 'trailer', 'host', 'content-length']);
/** `X-Atlas-*` headers that carry trust or a credential (set by this mount, a proxy or an edge): never taken from the browser. Every other `X-Atlas-*` request header is forwarded unchanged. */
const TRUSTED_ATLAS_HEADERS = new Set([
  'x-atlas-proxy-secret', 'x-atlas-forwarded-host', 'x-atlas-client-ip', 'x-atlas-client-user-agent', 'x-atlas-edge-secret',
  'x-atlas-kerberos-secret', 'x-atlas-mtls-secret', 'x-atlas-hook-secret', 'x-atlas-secret-key', 'x-atlas-synthetic',
  'x-atlas-user-id', 'x-atlas-session-id', 'x-atlas-org-id', 'x-atlas-org-role', 'x-atlas-org-permissions', 'x-atlas-agent-id',
]);
/** Hop-by-hop headers and the ones Atlas believes from a proxy or edge: never taken from the browser, whatever `forwardHeaders` says. */
const neverForwardHeader = (name: string) =>
  HOP_BY_HOP.has(name) ||
  name.startsWith('proxy-') ||
  TRUSTED_ATLAS_HEADERS.has(name) ||
  name.startsWith('x-forwarded-') ||
  ['forwarded', 'x-real-ip', 'cf-connecting-ip', 'true-client-ip', 'ssl-client-cert', 'x-client-cert'].includes(name);
const FORWARDED_HEADERS = new Set([
  'accept', 'authorization', 'cache-control', 'content-encoding', 'content-type', 'cookie', 'last-event-id', 'origin', 'pragma', 'range', 'referer', 'user-agent',
  'if-match', 'if-modified-since', 'if-none-match', 'if-range', 'if-unmodified-since',
  // Sent by the Atlas SDKs.
  'atlas-attestation', 'x-atlas-sdk', 'x-atlas-app-version', 'x-publishable-key', 'x-refresh-token',
  // Read by the Frontend API and OpenID Provider routes under the mount.
  'dpop', 'idempotency-key', 'mcp-session-id', 'oauth-client-attestation', 'oauth-client-attestation-pop', 'pca-action', 'workload-identity-token', 'workload-proof-token',
]);
const forwardHeaderByDefault = (name: string) =>
  FORWARDED_HEADERS.has(name) || name.startsWith('x-atlas-') || name.startsWith('accept-') || name.startsWith('access-control-request-') || name.startsWith('sec-fetch-') || name.startsWith('sec-ch-');
/** What Atlas reads and sets. Exact `__session` / `__client`: other vendors' `__session_*` and `__client_uat` are not ours to receive. */
const forwardCookieByDefault = (name: string, suffix = '') =>
  name === '__session' || name === '__client' || name.startsWith('__atlas_') || (suffix !== '' && (name === cookieNameFor('__session', suffix) || name === cookieNameFor('__client', suffix)));
const DROP_RESPONSE = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'te', 'trailer', 'content-encoding', 'content-length', 'set-cookie']);
const NULL_BODY_STATUS = new Set([101, 204, 205, 304]);

function setCookies(headers: Headers): string[] {
  const h = headers as Headers & { getSetCookie?: () => string[] };
  if (typeof h.getSetCookie === 'function') return h.getSetCookie();
  const single = headers.get('set-cookie');
  return single ? [single] : [];
}

/** An IPv4/IPv6 address with any port or brackets stripped, or undefined when `raw` is not one. */
function normaliseIp(raw: string | undefined): string | undefined {
  let v = raw?.trim() ?? '';
  const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(v);
  if (bracketed) v = bracketed[1]!;
  else if (/^[\d.]+:\d+$/.test(v)) v = v.slice(0, v.lastIndexOf(':'));
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return v.split('.').every((o) => Number(o) <= 255) ? v : undefined;
  if (!v.includes(':') || !/^[0-9a-fA-F:.]+$/.test(v)) return undefined;
  try {
    new URL(`http://[${v}]/`); // the WHATWG URL parser validates IPv6 on every runtime
    return v;
  } catch {
    return undefined;
  }
}

// Source: https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6
// shortcut: copied by hand, refresh when Cloudflare changes its ranges.
const CLOUDFLARE_RANGES = [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20',
  '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
];

/** An IP as a bigint plus its family, or undefined (input is already validated by normaliseIp). */
function ipToBig(ip: string): { v6: boolean; n: bigint } | undefined {
  if (!ip.includes(':')) {
    const o = ip.split('.').map(Number);
    return o.length === 4 ? { v6: false, n: o.reduce((a, b) => (a << 8n) | BigInt(b), 0n) } : undefined;
  }
  let head = ip;
  let tail = '';
  if (ip.includes('::')) [head, tail] = ip.split('::') as [string, string];
  const groups = (part: string): string[] => {
    const g = part ? part.split(':') : [];
    const last = g[g.length - 1];
    if (last?.includes('.')) {
      const o = last.split('.').map(Number);
      g.splice(g.length - 1, 1, ((o[0]! << 8) | o[1]!).toString(16), ((o[2]! << 8) | o[3]!).toString(16));
    }
    return g;
  };
  const h = groups(head);
  const t = ip.includes('::') ? groups(tail) : [];
  const all = ip.includes('::') ? [...h, ...Array<string>(8 - h.length - t.length).fill('0'), ...t] : h;
  if (all.length !== 8) return undefined;
  return { v6: true, n: all.reduce((a, g) => (a << 16n) | BigInt(parseInt(g, 16)), 0n) };
}

const CLOUDFLARE_PARSED = CLOUDFLARE_RANGES.map((cidr) => {
  const [ip, bits] = cidr.split('/') as [string, string];
  return { ...ipToBig(ip)!, bits: Number(bits) };
});

function isCloudflareIp(ip: string): boolean {
  const x = ipToBig(ip);
  if (!x) return false;
  return CLOUDFLARE_PARSED.some((r) => {
    if (r.v6 !== x.v6) return false;
    const shift = BigInt((r.v6 ? 128 : 32) - r.bits);
    return x.n >> shift === r.n >> shift;
  });
}

/**
 * The client IP: `options.clientIp(request)` when given, else the
 * `X-Forwarded-For` entry `trustedProxyHops` from the right. The browser can
 * set any `X-Forwarded-For` / `X-Real-IP`, so leftmost entries are never trusted.
 */
function clientIp(request: Request, options: AtlasMountOptions): string | undefined {
  if (options.clientIp) return normaliseIp(options.clientIp(request));
  const hops = options.trustedProxyHops ?? 1;
  const entries = request.headers.get('x-forwarded-for')?.split(',') ?? [];
  if (options.trustProxy === 'cloudflare') {
    const peer = normaliseIp(entries[entries.length - 1]);
    const cf = peer && isCloudflareIp(peer) ? normaliseIp(request.headers.get('cf-connecting-ip') ?? undefined) : undefined;
    if (cf) return cf;
  }
  if (hops <= 0) return undefined;
  return entries.length < hops ? undefined : normaliseIp(entries[entries.length - hops]);
}

let loggedMisconfig = false;

/** `/atlas`, normalised: one leading slash, no trailing slash. */
export function normaliseMountBase(raw: string): string {
  const base = `/${raw.trim().replace(/^\/+|\/+$/g, '')}`;
  if (base === '/') throw new Error('createMountHandler: basePath must not be "/"');
  return base;
}

/** The `Cookie` header with only the allowed cookies, or undefined when none is left. */
function filterCookies(header: string, allow: (name: string) => boolean): string | undefined {
  const kept = header
    .split(';')
    .map((part) => part.trim())
    .filter((part) => part && allow(part.split('=', 1)[0]!.trim()));
  return kept.length ? kept.join('; ') : undefined;
}

/**
 * App Router handlers that forward the mount to Atlas: method, path (base
 * included: Atlas reads the prefix from it), query and streamed body unchanged.
 * Only allowlisted request headers and cookies go upstream: browser basics, what
 * Atlas reads, and the cookies `__session`, `__client` and `__atlas_*`
 * (`forwardHeaders` and `forwardCookies` replace those lists). Hop-by-hop headers
 * and the trusted incoming `X-Atlas-*` headers (proxy secret, forwarded host, client IP,
 * other credentials), `X-Forwarded-*`, `Forwarded` and `X-Real-IP` are always dropped,
 * then set as (every other `X-Atlas-*` request header, such as the native app id, is forwarded unchanged): `X-Atlas-Forwarded-Host`
 * from `Host`; `X-Atlas-Proxy-Secret` from config; `X-Atlas-Client-IP` and
 * `X-Forwarded-For` from `options.clientIp`, else the incoming `X-Forwarded-For`
 * entry `trustedProxyHops` (default 1) from the right, omitted when absent or not
 * an IP; `X-Forwarded-Proto` from the last incoming `X-Forwarded-Proto` entry (http or https only),
 * else the request URL's scheme. The response keeps its status, headers and EVERY
 * `Set-Cookie`; redirects are returned, not followed. Without an upstream or
 * proxy secret it answers 503 (logged once).
 */
export function createMountHandler(options: AtlasMountOptions = {}): AtlasMountHandlers {
  const sdk = options.sdk ?? { name: '@atlasauth/backend', version: ATLAS_BACKEND_VERSION };
  assertMountEnv(options, sdk.name);
  const handle: Handler = async (request) => {
    const env = readEnv();
    const upstream = options.upstream ?? env.ATLAS_UPSTREAM;
    const proxySecret = options.proxySecret ?? env.ATLAS_PROXY_SECRET;
    if (!upstream || !proxySecret) {
      if (!loggedMisconfig) {
        loggedMisconfig = true;
        console.error(
          !upstream
            ? `${sdk.name} createMountHandler: set ATLAS_UPSTREAM (your Frontend API host).`
            : `${sdk.name} createMountHandler: set ATLAS_PROXY_SECRET (POST /v1/instance/proxy_secret).`,
        );
      }
      return new Response('Atlas is not configured', {
        status: 503,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }
    const base = normaliseMountBase(options.basePath ?? '/atlas');

    const url = new URL(request.url);
    if (url.pathname !== base && !url.pathname.startsWith(`${base}/`)) {
      return new Response('Not found', { status: 404 });
    }
    const origins = (Array.isArray(upstream) ? upstream : upstream.split(','))
      .map((u) => u.trim())
      .filter(Boolean)
      .map((u) => new URL(/^https?:\/\//i.test(u) ? u : `https://${u}`).origin);

    const headers = new Headers();
    const cookieSuffix = resolveCookieSuffix({ publishableKey: options.publishableKey ?? env.ATLAS_PUBLISHABLE_KEY ?? request.headers.get('x-publishable-key') ?? undefined });
    const forwardHeader = options.forwardHeaders ?? forwardHeaderByDefault;
    request.headers.forEach((value, key) => {
      const name = key.toLowerCase();
      if (neverForwardHeader(name) || !forwardHeader(name)) return;
      const kept = name === 'cookie' ? filterCookies(value, options.forwardCookies ?? ((n) => forwardCookieByDefault(n, cookieSuffix))) : value;
      if (kept !== undefined) headers.set(key, kept);
    });
    if (options.telemetry !== false && !headers.has('x-atlas-sdk')) headers.set('x-atlas-sdk', `${sdk.name}/${sdk.version}`);
    headers.set('x-atlas-forwarded-host', request.headers.get('host') ?? url.host);
    headers.set('x-atlas-proxy-secret', proxySecret);
    const ip = clientIp(request, options);
    if (ip) {
      headers.set('x-atlas-client-ip', ip);
      headers.set('x-forwarded-for', ip);
    }
    // Rightmost entry (the nearest proxy's), http or https only: a browser-sent value cannot downgrade the scheme.
    const proto = request.headers.get('x-forwarded-proto')?.split(',').pop()?.trim().toLowerCase();
    headers.set('x-forwarded-proto', proto === 'http' || proto === 'https' ? proto : url.protocol.replace(':', ''));

    const method = request.method.toUpperCase();
    const hasBody = method !== 'GET' && method !== 'HEAD' && request.body !== null;
    const doFetch = options.fetchImpl ?? fetch;
    const idempotent = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
    const candidates = idempotent ? origins : origins.slice(0, 1);
    const timeoutMs = options.upstreamTimeoutMs ?? 10_000;
    let res: Response | undefined;
    for (let i = 0; i < candidates.length; i++) {
      const last = i === candidates.length - 1;
      // The timer covers only the wait for response headers, so a long-lived stream is never cut.
      const abort = new AbortController();
      const timer = candidates.length > 1 && idempotent && !last ? setTimeout(() => abort.abort(), timeoutMs) : undefined;
      try {
        const attempt = await doFetch(`${candidates[i]}${url.pathname}${url.search}`, {
          method,
          headers,
          body: hasBody ? request.body : undefined,
          redirect: 'manual',
          signal: abort.signal,
          // Required by fetch to stream a request body.
          ...(hasBody ? { duplex: 'half' } : {}),
        } as RequestInit);
        if (attempt.status >= 500 && !last) {
          await attempt.body?.cancel().catch(() => undefined);
          continue;
        }
        res = attempt;
        break;
      } catch (error) {
        if (!last) continue;
        console.error(`${sdk.name} createMountHandler: Atlas is unreachable (${error instanceof Error ? error.message : String(error)}).`);
      } finally {
        clearTimeout(timer);
      }
    }
    if (!res) {
      return new Response('Atlas is unreachable', { status: 502, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'retry-after': '5' } });
    }

    const out = new Headers();
    res.headers.forEach((value, key) => {
      if (!DROP_RESPONSE.has(key.toLowerCase())) out.append(key, value);
    });
    for (const cookie of setCookies(res.headers)) out.append('set-cookie', cookie);
    const body = method === 'HEAD' || NULL_BODY_STATUS.has(res.status) ? null : res.body;
    return new Response(body, { status: res.status, statusText: res.statusText, headers: out });
  };
  return { GET: handle, POST: handle, PUT: handle, PATCH: handle, DELETE: handle, OPTIONS: handle, HEAD: handle };
}

type VerifyContext = { params: { token?: string | string[] } | Promise<{ token?: string | string[] }> };

/**
 * The domain-verification file for `app/.well-known/atlas-verify/[token]/route.ts`:
 * 200 `text/plain` with the token when it equals `ATLAS_VERIFY_TOKEN`
 * (or `verifyToken`), else 404.
 */
export function createVerifyHandler(options: Pick<AtlasMountOptions, 'verifyToken'> = {}): {
  GET: (request: Request, context?: VerifyContext) => Promise<Response>;
} {
  return {
    async GET(request, context) {
      const expected = options.verifyToken ?? readEnv().ATLAS_VERIFY_TOKEN;
      const fromParams = context ? (await context.params).token : undefined;
      const token =
        (Array.isArray(fromParams) ? fromParams[0] : fromParams) ??
        decodeURIComponent(new URL(request.url).pathname.split('/').filter(Boolean).pop() ?? '');
      // Query string ignored (a verifier adds a cache-busting one); never cached, a hit or a miss.
      if (!expected || token !== expected) return new Response('Not found', { status: 404, headers: { 'cache-control': 'no-store' } });
      return new Response(token, { status: 200, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' } });
    },
  };
}
