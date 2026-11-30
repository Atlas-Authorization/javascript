import { ATLAS_BACKEND_VERSION } from '../version';
import { AtlasApiError, type AtlasErrorItem } from './error';
import { createInstrumentation, parseRetryAfter, resetRetryDelay, resolveRetry, retryDelay, type OtelOption, type RetryOptions } from './resilience';

/**
 * The shared HTTP core every resource namespace calls. One place decides how a
 * BAPI request is authenticated, serialized, and how a failure becomes an
 * {@link AtlasApiError} — so a namespace method is a one-liner naming a method,
 * a path, and its shapes.
 *
 * Deliberately built on nothing but `fetch`. `@atlasauth/backend` verifies tokens
 * on customers' hot paths — Node servers, edge workers, serverless — and a
 * management client that dragged in a Node-only HTTP stack would not run in
 * half of them. `fetch` is the one primitive present everywhere (Node 18+,
 * Deno, Bun, browsers, edge) and is injectable so tests need no network.
 */
export interface AtlasClientConfig {
  /**
   * The instance secret key (`sk_...`). Sent as `Authorization: Bearer <key>`
   * on every request and never logged, never placed in a URL.
   */
  secretKey: string;
  /**
   * Base URL of the instance's Backend API, e.g. `https://api.atlasauth.net`. The
   * `/v1/...` path is appended by each method. Trailing slashes are tolerated.
   */
  apiUrl?: string;
  /** Injectable `fetch`, for tests and non-global-fetch runtimes. */
  fetch?: typeof fetch;
  /**
   * Strict request bodies. `true` sends `Atlas-Strict: true` on every write, so
   * a body field the endpoint does not accept is refused with
   * `422 UNKNOWN_FIELD` (before anything changes) instead of being ignored.
   * `false` sends `Atlas-Strict: false`, opting out of an instance-wide strict
   * default. Unset sends nothing and the instance setting applies. Override it
   * for a single call with `client.withOptions({ strict })`.
   */
  strict?: boolean;
  /**
   * Called when a write succeeded but Atlas ignored some body fields (the
   * `Atlas-Unknown-Fields` response header) — usually a typo or a field from a
   * newer API version. Not called in strict mode, where the write fails instead.
   */
  onUnknownFields?: (event: UnknownFieldsEvent) => void;
  /**
   * Dry run: every write (POST/PUT/PATCH/DELETE) is sent with `?dry_run=true`,
   * so Atlas validates it and answers with the changes it WOULD make
   * ({@link DryRunResult}) without changing anything. Use it for a single plan
   * with `client.withOptions({ dryRun: true })`; the method's declared return
   * type is then a `DryRunResult` at runtime.
   */
  dryRun?: boolean;
  /**
   * Sealed secret delivery: an `x25519:<public key>` (see `generateSealKeyPair`
   * in `@atlasauth/backend`). Sent as `X-Secret-Recipient` on every request, so
   * every shown-once secret in a response arrives sealed (`sealed_secret`, …)
   * instead of in plaintext. Open it with `openSealedSecret`.
   */
  secretRecipient?: string;
  /**
   * Report this package's name and version to Atlas (`X-Atlas-SDK: @atlasauth/backend/<version>`)
   * so Atlas can show which SDK versions your instance runs and warn about a known bug.
   * Nothing else is sent. Default true; `false` turns it off.
   */
  telemetry?: boolean;
  /**
   * Status-aware retries: a 429 (any method) or 503 (GET, PUT, DELETE or a write with an
   * idempotency key) is retried up to `maxRetries` times (default 2), waiting for the
   * server's `Retry-After` or an exponential backoff with jitter. A `Retry-After` longer than
   * `maxDelayMs` (default 30 s) is not waited for: the error is thrown, with `retryAfterMs` set.
   * `false` turns retries off.
   */
  retry?: false | RetryOptions;
  /**
   * OpenTelemetry: one client span per request and the `atlas.client.requests`,
   * `atlas.client.retries` and `atlas.client.request.duration` metrics. `true` uses the global
   * tracer and meter of `@opentelemetry/api` (an optional peer dependency: nothing is loaded and
   * nothing is paid when this is unset); or pass `{ tracer, meter }`.
   */
  otel?: OtelOption;
}

/** One change a write would make (or made), in the config-changelog shape. */
export interface DryRunChange {
  section: string;
  before: unknown;
  after: unknown;
}

/** What a write answers with `?dry_run=true` (see {@link AtlasClientConfig.dryRun}). */
export interface DryRunResult {
  object: 'dry_run';
  dry_run: true;
  /**
   * `native`: the endpoint's own dry run, validated in full. `rollback`: the
   * real write ran in a transaction that was rolled back, every side effect
   * held back, validated in full. `plan`: validation could not run to the end
   * (a third-party call decided the outcome); see `validation_skipped`.
   */
  mode: 'native' | 'rollback' | 'plan';
  validated: boolean;
  method: string;
  path: string;
  changes: DryRunChange[];
  /** The same non-fatal warnings the real write returns (e.g. `origin_still_referenced`). */
  warnings?: Array<{ code: string; message?: string; [key: string]: unknown }>;
  would_return?: unknown;
  /** The status the real write would answer with (`rollback` mode). */
  would_return_status?: number;
  /** Side effects held back: `email`, `sms`, `voice`, `push`, `outbound_network`, `redis`, `cache`, `file`. */
  suppressed?: string[];
  /** `plan` mode: why validation did not run to the end. */
  validation_skipped?: { reason: 'external_call' | 'database' | 'unsupported_response'; detail: string };
  note: string;
}

/** What {@link AtlasClientConfig.onUnknownFields} receives. */
export interface UnknownFieldsEvent {
  method: RequestOptions['method'];
  /** The request path, e.g. `/v1/users/user_123`. */
  path: string;
  /** Every ignored field; nested fields as `parent.child`. */
  fields: string[];
}

/** Per-client settings `withOptions` can override. */
export type AtlasRequestSettings = Pick<AtlasClientConfig, 'strict' | 'onUnknownFields' | 'dryRun'>;

/** A raw (non-JSON) request body, e.g. image bytes for a design-asset upload. */
export interface RawBody {
  data: Blob | ArrayBuffer | ArrayBufferView;
  /** The body's media type, e.g. `image/png`. Defaults to a Blob's own `type`. */
  contentType?: string;
}

/** The default BAPI origin, overridable per instance via `apiUrl`. */
export const DEFAULT_API_URL = 'https://api.atlasauth.net';

export type QueryValue = string | number | boolean | undefined | null;
export type QueryParams = Record<string, QueryValue | QueryValue[]>;

export interface RequestOptions {
  method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
  /** Path beginning with `/v1/...`; already interpolated (no `:params`). */
  path: string;
  query?: QueryParams;
  /** JSON body; omitted entirely when undefined. */
  body?: unknown;
  /** A raw body sent as-is with its own content type (instead of `body`). */
  rawBody?: RawBody;
  /** Idempotency-Key header (§9.1), when a caller supplies one. */
  idempotencyKey?: string;
  /** When true, the raw text body is returned instead of parsed JSON (SAML XML). */
  raw?: boolean;
  /** When true, the response body is returned as bytes (a `Uint8Array`) instead of parsed JSON (gzip downloads). */
  binary?: boolean;
  /** Per-request override of {@link AtlasClientConfig.strict}. */
  strict?: boolean;
  /** Extra request headers. */
  headers?: Record<string, string>;
  /** A conditional GET: 304 is not an error, and the result is `{ status, etag, data }` (`data` is undefined on a 304). */
  conditional?: boolean;
}

/** Serialize a query object to a string, dropping null/undefined, spreading arrays. */
export function serializeQuery(query: QueryParams | undefined): string {
  if (!query) return '';
  const parts: string[] = [];
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null) continue;
    const values = Array.isArray(value) ? value : [value];
    for (const v of values) {
      if (v === undefined || v === null) continue;
      parts.push(`${encodeURIComponent(key)}=${encodeURIComponent(String(v))}`);
    }
  }
  return parts.length ? `?${parts.join('&')}` : '';
}

/** Percent-encode a single path segment (an id, slug, provider name). */
export function enc(segment: string): string {
  return encodeURIComponent(segment);
}

function joinUrl(base: string, path: string): string {
  return `${base.replace(/\/+$/, '')}${path.startsWith('/') ? path : `/${path}`}`;
}

/**
 * The bound request function each namespace receives. Resolves the config once
 * (base URL, fetch impl) so per-call sites stay declarative.
 */
export type RequestFn = <T>(options: RequestOptions) => Promise<T>;

export function createRequest(config: AtlasClientConfig): RequestFn {
  if (!config.secretKey) {
    throw new Error('createAtlasClient requires a secretKey.');
  }
  return createKeyedRequest(config.secretKey, config);
}

/** Settings shared by every keyed client (secret key or platform key). */
export interface KeyedRequestConfig extends AtlasRequestSettings {
  apiUrl?: string;
  fetch?: typeof fetch;
  secretRecipient?: string;
  telemetry?: boolean;
  retry?: false | RetryOptions;
  otel?: OtelOption;
}

/**
 * The request core for any bearer key: the secret key (`sk_...`) of the
 * management client or the platform key (`psk_...`) of the platform client.
 */
export function createKeyedRequest(key: string, config: KeyedRequestConfig): RequestFn {
  const base = config.apiUrl ?? DEFAULT_API_URL;
  const fetchImpl = config.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error(
      'No fetch implementation found. Pass { fetch } to createAtlasClient on a runtime without a global fetch.',
    );
  }

  const retryPolicy = resolveRetry(config.retry);
  const instrumentation = createInstrumentation(config.otel);

  return async function request<T>(options: RequestOptions): Promise<T> {
    const dryRun = config.dryRun === true && options.method !== 'GET';
    const url = joinUrl(base, options.path) + serializeQuery(dryRun ? { ...options.query, dry_run: 'true' } : options.query);

    const headers: Record<string, string> = {
      ...(options.headers ?? {}),
      authorization: `Bearer ${key}`,
      accept: 'application/json',
    };
    if (config.secretRecipient) headers['x-secret-recipient'] = config.secretRecipient;
    if (config.telemetry !== false) headers['x-atlas-sdk'] = `@atlasauth/backend/${ATLAS_BACKEND_VERSION}`;
    let body: RequestInit['body'];
    if (options.rawBody !== undefined) {
      const { data, contentType } = options.rawBody;
      const type =
        contentType ?? (typeof Blob !== 'undefined' && data instanceof Blob ? data.type : '');
      if (!type) {
        throw new Error('A raw upload needs a contentType (for example image/png).');
      }
      headers['content-type'] = type;
      body = data as RequestInit['body'];
    } else if (options.body !== undefined) {
      headers['content-type'] = 'application/json';
      body = JSON.stringify(options.body);
    }
    if (options.idempotencyKey && !dryRun) {
      headers['idempotency-key'] = options.idempotencyKey;
    }
    const strict = options.strict ?? config.strict;
    if (strict !== undefined && options.method !== 'GET') {
      headers['atlas-strict'] = strict ? 'true' : 'false';
    }

    const observer = await instrumentation?.start(options.method, options.path);
    let response: Response;
    try {
      let resetRetried = false;
      for (let attempt = 0; ; attempt++) {
        try {
          response = await fetchImpl(url, { method: options.method, headers, body });
        } catch (e) {
          const wait = retryPolicy.maxRetries > 0 ? resetRetryDelay(resetRetried, e, options.method, Boolean(options.idempotencyKey)) : undefined;
          if (wait === undefined) throw e;
          resetRetried = true;
          await retryPolicy.sleep(wait);
          attempt--; // a reset retry does not use up the status-retry budget
          continue;
        }
        if (response.ok || (options.conditional && response.status === 304)) break;
        const wait = retryDelay(retryPolicy, attempt, response.status, options.method, Boolean(options.idempotencyKey), response.headers?.get?.('retry-after'));
        if (wait === undefined) {
          const err = await toApiError(response);
          observer?.finish({ status: response.status, error: err });
          throw err;
        }
        observer?.retry(response.status, wait);
        await response.text().catch(() => ''); // release the connection before waiting
        await retryPolicy.sleep(wait);
      }
    } catch (e) {
      if (!(e instanceof AtlasApiError)) observer?.finish({ error: e });
      throw e;
    }
    observer?.finish({ status: response.status });

    if (config.onUnknownFields) {
      const ignored = response.headers?.get?.('atlas-unknown-fields');
      if (ignored) {
        const fields = ignored
          .split(',')
          .map((f) => f.trim())
          .filter(Boolean);
        if (fields.length) {
          config.onUnknownFields({ method: options.method, path: options.path, fields });
        }
      }
    }

    if (options.conditional) {
      const etag = response.headers?.get?.('etag') ?? null;
      const body = response.status === 304 ? '' : await response.text();
      return { status: response.status, etag, data: body ? JSON.parse(body) : undefined } as T;
    }

    // 204 and other empty bodies: nothing to parse.
    if (response.status === 204) return undefined as T;

    if (options.binary) {
      return new Uint8Array(await response.arrayBuffer()) as unknown as T;
    }

    if (options.raw) {
      return (await response.text()) as unknown as T;
    }

    const text = await response.text();
    if (!text) return undefined as T;
    return JSON.parse(text) as T;
  };
}

async function toApiError(response: Response): Promise<AtlasApiError> {
  let errors: AtlasErrorItem[] = [];
  let message: string | undefined;
  const text = await response.text().catch(() => '');
  if (text) {
    try {
      const parsed = JSON.parse(text) as { errors?: AtlasErrorItem[] };
      if (Array.isArray(parsed.errors) && parsed.errors.length) {
        errors = parsed.errors;
      } else {
        message = text.slice(0, 500);
      }
    } catch {
      // Non-JSON error body (e.g. an upstream proxy): keep it as the message.
      message = text.slice(0, 500);
    }
  }
  if (!errors.length) {
    errors = [
      {
        code: 'UNKNOWN',
        message: message ?? `Atlas API request failed with status ${response.status}`,
      },
    ];
  }
  const err = new AtlasApiError(response.status, errors);
  const asked = parseRetryAfter(response.headers?.get?.('retry-after'));
  if (asked !== undefined) err.retryAfterMs = asked;
  return err;
}
