import { DEFAULT_API_URL } from './client/request';

/** Tunables for `createAccessTokenVerifier({ revocation })`: poll the API's revoked-token feed and reject listed tokens. */
export interface OAuthTokenRevocationOptions {
  /** How often to poll, in milliseconds. Default 15000. This plus the token lifetime is the worst-case window. */
  intervalMs?: number;
  /** Your longest-lived access token, in seconds (Atlas allows up to 86400). A listed family or jti is remembered this long. Default 86400. */
  maxTokenLifetimeSeconds?: number;
  /**
   * What to do when the feed cannot be refreshed for longer than `staleAfterMs`. `allow` (default) keeps trusting the last
   * list; `reject` fails closed: every token is refused until a poll succeeds.
   */
  onStale?: 'allow' | 'reject';
  /** How long without a successful poll counts as stale. Default 120000. */
  staleAfterMs?: number;
  /** Called when a poll fails. The last list stays in force. */
  onError?: (error: unknown) => void;
}

interface Page {
  data: Array<{ kind?: 'family' | 'jti' | 'client'; family_id: string | null; jti: string | null; client_id?: string | null; scopes?: string[] | null; revoked_at: number }>;
  has_more: boolean;
  next_cursor: string | null;
  server_time: number;
}

/**
 * Whether a token's scope falls under a scoped client cut-off entry (a lowered client level): the entry itself, a
 * wildcard entry (`prefix:*`) covering it, or the entry carrying a `key=value` parameter.
 */
export function scopeMatchesCut(scope: string, entry: string): boolean {
  if (scope === entry) return true;
  if (entry.endsWith(':*') && entry.length > 2) return scope.length > entry.length - 1 && scope.startsWith(entry.slice(0, -1));
  return scope.startsWith(`${entry}:`) && /^[A-Za-z0-9_.-]{1,32}=/.test(scope.slice(entry.length + 1));
}

/**
 * One poller: an in-memory set of revoked token families (`fid` claim) and single
 * access tokens (`jti`), each kept until its token cannot be live any more. The
 * API's resource-server id is looked up by its identifier on the first poll when
 * not given.
 */
export class OAuthTokenRevocationList {
  private readonly revoked = new Map<string, number>();
  /** A deleted client's cut-off: its tokens issued at or before this (epoch ms) are revoked. Kept until none can be live. */
  private readonly clientCutoffs = new Map<string, number>();
  /** A client whose level was lowered: tokens issued at or before the cut-off that hold one of its scopes are revoked. */
  private readonly scopedCutoffs = new Map<string, Array<{ cutoff: number; scopes: string[] }>>();
  private since: number | undefined;
  private nextPollAt = 0;
  private inflight: Promise<void> | undefined;
  private lastSuccessAt: number | undefined;
  private resourceServerId: string | undefined;
  private readonly createdAt: number;
  private readonly intervalMs: number;
  private readonly lifetimeMs: number;

  constructor(
    private readonly opts: OAuthTokenRevocationOptions,
    private readonly io: {
      secretKey: string;
      resourceServerId?: string;
      /** The API identifier (audience), used to find the resource server when no id is given. */
      identifier?: string;
      baseUrl?: string;
      fetchImpl?: typeof fetch;
      now: () => number;
    },
  ) {
    this.intervalMs = opts.intervalMs ?? 15_000;
    this.lifetimeMs = (opts.maxTokenLifetimeSeconds ?? 86_400) * 1000;
    this.createdAt = io.now();
    this.resourceServerId = io.resourceServerId;
  }

  /** True when the feed could not be refreshed for `staleAfterMs` and the caller asked to fail closed. Call after `isRevoked`. */
  unavailable(): boolean {
    if (this.opts.onStale !== 'reject') return false;
    return this.io.now() - (this.lastSuccessAt ?? this.createdAt) > (this.opts.staleAfterMs ?? 120_000);
  }

  /** Is this token's family or jti on the feed? Refreshes the feed first when the interval has passed. */
  async isRevoked(claims: { fid?: unknown; jti?: unknown; azp?: unknown; iat?: unknown; scope?: unknown }): Promise<boolean> {
    const now = this.io.now();
    if (now >= this.nextPollAt) await (this.inflight ??= this.poll().finally(() => (this.inflight = undefined)));
    const live = (key: string) => (this.revoked.get(key) ?? 0) > now;
    if (typeof claims.azp === 'string') {
      const cutoff = this.clientCutoffs.get(claims.azp);
      const iatMs = typeof claims.iat === 'number' ? claims.iat * 1000 : 0;
      if (cutoff !== undefined && cutoff + this.lifetimeMs > now && iatMs <= cutoff) return true;
      const held = typeof claims.scope === 'string' ? claims.scope.split(' ').filter(Boolean) : [];
      for (const cut of this.scopedCutoffs.get(claims.azp) ?? []) {
        if (cut.cutoff + this.lifetimeMs > now && iatMs <= cut.cutoff && held.some((s) => cut.scopes.some((c) => scopeMatchesCut(s, c)))) return true;
      }
    }
    return (typeof claims.fid === 'string' && live(`fid:${claims.fid}`)) || (typeof claims.jti === 'string' && live(`jti:${claims.jti}`));
  }

  /** One client cut-off: every token of the client (no scopes) or only those holding one of `scopes`. */
  applyClientCutoff(clientId: string, revokedAt: number, scopes: string[] | null): void {
    if (scopes === null) {
      this.clientCutoffs.set(clientId, Math.max(this.clientCutoffs.get(clientId) ?? 0, revokedAt));
      return;
    }
    const list = this.scopedCutoffs.get(clientId) ?? [];
    // The poll re-reads a few seconds it already saw: the same cut-off is kept once.
    if (!list.some((c) => c.cutoff === revokedAt && c.scopes.length === scopes.length && c.scopes.every((s, i) => s === scopes[i]))) list.push({ cutoff: revokedAt, scopes });
    this.scopedCutoffs.set(clientId, list);
  }

  private base(): string {
    return (this.io.baseUrl ?? DEFAULT_API_URL).replace(/\/+$/, '');
  }

  private async resolveResourceServer(): Promise<string> {
    if (this.resourceServerId) return this.resourceServerId;
    if (!this.io.identifier) throw new Error('Token revocation needs `resourceServerId`, or a single string `audience` to look it up.');
    const res = await (this.io.fetchImpl ?? fetch)(`${this.base()}/v1/resource_servers`, {
      headers: { authorization: `Bearer ${this.io.secretKey}` },
    });
    if (!res.ok) throw new Error(`GET /v1/resource_servers answered ${res.status}`);
    const list = (await res.json()) as { data: Array<{ id: string; identifier: string }> };
    const found = list.data.find((r) => r.identifier === this.io.identifier);
    if (!found) throw new Error(`No resource server has the identifier ${this.io.identifier}.`);
    return (this.resourceServerId = found.id);
  }

  private async poll(): Promise<void> {
    const started = this.io.now();
    this.nextPollAt = started + this.intervalMs;
    try {
      const id = await this.resolveResourceServer();
      let cursor: string | undefined;
      let serverTime = started;
      do {
        const q = new URLSearchParams({ since: String(this.since ?? started - this.lifetimeMs), limit: '5000' });
        if (cursor) q.set('after', cursor);
        const res = await (this.io.fetchImpl ?? fetch)(`${this.base()}/v1/resource_servers/${encodeURIComponent(id)}/revoked_tokens?${q}`, {
          headers: { authorization: `Bearer ${this.io.secretKey}` },
        });
        if (!res.ok) throw new Error(`GET /v1/resource_servers/{id}/revoked_tokens answered ${res.status}`);
        const page = (await res.json()) as Page;
        for (const r of page.data) {
          if (r.kind === 'client' && r.client_id) this.applyClientCutoff(r.client_id, r.revoked_at, r.scopes ?? null);
          if (r.family_id) this.revoked.set(`fid:${r.family_id}`, r.revoked_at + this.lifetimeMs);
          if (r.jti) this.revoked.set(`jti:${r.jti}`, r.revoked_at + this.lifetimeMs);
        }
        serverTime = page.server_time;
        cursor = page.has_more && page.next_cursor ? page.next_cursor : undefined;
      } while (cursor);
      // Re-ask from a little before the answer's own clock, so a row committed late is not missed.
      this.since = serverTime - 10_000;
      this.lastSuccessAt = started;
      for (const [key, expiry] of this.revoked) if (expiry <= started) this.revoked.delete(key);
      for (const [key, cutoff] of this.clientCutoffs) if (cutoff + this.lifetimeMs <= started) this.clientCutoffs.delete(key);
      for (const [key, list] of this.scopedCutoffs) {
        const live = list.filter((c) => c.cutoff + this.lifetimeMs > started);
        if (live.length === 0) this.scopedCutoffs.delete(key);
        else this.scopedCutoffs.set(key, live);
      }
    } catch (error) {
      this.opts.onError?.(error);
    }
  }
}
