import type { RevokedMachineRef } from './client/machines';
import { createMachineDenyList, type MachineDenyList } from './machine-deny-list';
import { scopeMatchesCut } from './oauth-token-revocation';
import { revocationStream, type RevocationFrame, type RevocationStreamHandle, type RevocationStreamOptions } from './revocation-stream';

/** A deny list of sessions, fed by the revocation stream: plug it into `authenticateRequest({ revocation: { mode: 'sid_list', deny } })`. */
export interface SessionDenyList {
  /** True when the session was revoked, or the user's sessions were all ended after this token was issued. */
  isSessionRevoked(claims: { sid?: string; sub?: string; iat?: number }): boolean;
  /** Record one `session` / `user_sessions` / `user` frame. */
  apply(frame: RevocationFrame): void;
  size(): number;
}

export function createSessionDenyList(options: { maxTokenLifetimeSeconds?: number; now?: () => number } = {}): SessionDenyList {
  const now = options.now ?? Date.now;
  const lifetimeMs = (options.maxTokenLifetimeSeconds ?? 3600) * 1000;
  /** session id -> when to forget it */
  const sessions = new Map<string, number>();
  /** user id -> the cutoff (ms): tokens issued at or before it are dead (`kept` is the one session spared) */
  const users = new Map<string, { at: number; kept: string | null; forgetAt: number }>();
  const prune = () => {
    const t = now();
    for (const [k, v] of sessions) if (v <= t) sessions.delete(k);
    for (const [k, v] of users) if (v.forgetAt <= t) users.delete(k);
  };
  return {
    apply(frame) {
      const at = frame.revoked_at ?? frame.at;
      if (frame.kind === 'session' && frame.ids.session_id) sessions.set(frame.ids.session_id, at + lifetimeMs);
      else if ((frame.kind === 'user_sessions' || frame.kind === 'user') && frame.user_id) {
        const held = users.get(frame.user_id);
        // `user` frames (ban, deactivation, lock) end everything; a later cutoff wins.
        if (!held || at >= held.at) users.set(frame.user_id, { at, kept: frame.kind === 'user_sessions' ? frame.kept_session_id ?? null : null, forgetAt: at + lifetimeMs });
      }
    },
    isSessionRevoked(claims) {
      prune();
      if (claims.sid && sessions.has(claims.sid)) return true;
      const u = claims.sub ? users.get(claims.sub) : undefined;
      if (!u) return false;
      if (u.kept && claims.sid === u.kept) return false;
      return typeof claims.iat === 'number' ? claims.iat * 1000 <= u.at : true;
    },
    size: () => sessions.size + users.size,
  };
}

/**
 * A deny list of OAuth access tokens, fed by `access_token` frames (one token revoked on its own: its `jti`) and
 * `token_family` frames (a refresh-token family ended: the `fid` claim of its access tokens). Plug it into
 * `createAccessTokenVerifier({ denyList: mirror.accessTokens })` and the verifier needs no poll of the revoked-token feed.
 */
export interface AccessTokenDenyList {
  /** True when the token's `jti` or `fid` was revoked, or its client was cut off after it was issued (`azp`, `iat`, `scope`). */
  isRevoked(claims: { jti?: unknown; fid?: unknown; azp?: unknown; iat?: unknown; scope?: unknown }): boolean;
  /** Record one `access_token` / `token_family` / `client` frame; other kinds are ignored. */
  apply(frame: RevocationFrame): void;
  size(): number;
}

export function createAccessTokenDenyList(options: { maxTokenLifetimeSeconds?: number; now?: () => number } = {}): AccessTokenDenyList {
  const now = options.now ?? Date.now;
  const lifetimeMs = (options.maxTokenLifetimeSeconds ?? 86_400) * 1000;
  /** `jti:<id>` / `fid:<id>` -> when to forget it */
  const held = new Map<string, number>();
  /** public client id -> cut-offs: tokens issued at or before `at` (and, with `scopes`, holding one of them) are dead */
  const clients = new Map<string, Array<{ at: number; scopes: string[] | null; forgetAt: number }>>();
  const prune = () => {
    const t = now();
    for (const [k, v] of held) if (v <= t) held.delete(k);
    for (const [k, list] of clients) {
      const live = list.filter((c) => c.forgetAt > t);
      if (live.length === 0) clients.delete(k);
      else if (live.length !== list.length) clients.set(k, live);
    }
  };
  return {
    apply(frame) {
      const at = frame.revoked_at ?? frame.at;
      if (frame.kind === 'access_token' && frame.ids.jti) {
        // The token cannot be used after its own `exp`; without one, after the longest lifetime.
        held.set(`jti:${frame.ids.jti}`, typeof frame.exp === 'number' ? frame.exp * 1000 + 60_000 : at + lifetimeMs);
      } else if (frame.kind === 'token_family' && frame.ids.family_id) {
        held.set(`fid:${frame.ids.family_id}`, at + lifetimeMs);
      } else if (frame.kind === 'client' && frame.ids.client_id) {
        const list = clients.get(frame.ids.client_id) ?? [];
        // A replayed frame (at-least-once delivery) is kept once.
        if (!list.some((c) => c.at === at && JSON.stringify(c.scopes) === JSON.stringify(frame.scopes ?? null))) list.push({ at, scopes: frame.scopes ?? null, forgetAt: at + lifetimeMs });
        clients.set(frame.ids.client_id, list);
      }
    },
    isRevoked(claims) {
      prune();
      if ((typeof claims.jti === 'string' && held.has(`jti:${claims.jti}`)) || (typeof claims.fid === 'string' && held.has(`fid:${claims.fid}`))) return true;
      if (typeof claims.azp !== 'string') return false;
      const iatMs = typeof claims.iat === 'number' ? claims.iat * 1000 : 0;
      const tokenScopes = typeof claims.scope === 'string' ? claims.scope.split(' ').filter(Boolean) : [];
      return (clients.get(claims.azp) ?? []).some((c) => iatMs <= c.at && (c.scopes === null || tokenScopes.some((s) => c.scopes!.some((e) => scopeMatchesCut(s, e)))));
    },
    size: () => held.size + clients.size,
  };
}

export interface RevocationMirrorOptions extends Omit<RevocationStreamOptions, 'onEvent' | 'onReconnect'> {
  /** `createKeyMirror(...)`: `api_key` events revoke the key locally at once; `sync()` runs after every reconnect. */
  keyMirror?: { applyWebhook(event: { type: string; data: unknown }): Promise<boolean>; sync(): Promise<unknown> };
  /** Default: a new one (read it as `.machines`). Pass your own to share it with `verifyMachineToken({ isRevoked })`. */
  machineDenyList?: MachineDenyList;
  /** Default: a new one (read it as `.sessions`). */
  sessionDenyList?: SessionDenyList;
  /** Default: a new one (read it as `.accessTokens`). */
  accessTokenDenyList?: AccessTokenDenyList;
  /** Called for every frame after the built-in handling (your own fan-out: close sockets, purge caches). */
  onEvent?: (frame: RevocationFrame) => void | Promise<void>;
  /** Extra reconcile work after a reconnect; the mirror's own `sync()` calls run first. */
  onReconnect?: () => void | Promise<void>;
}

export interface RevocationMirror {
  /** Start consuming. Call `stop()` on the handle to end it. */
  start(): RevocationStreamHandle;
  sessions: SessionDenyList;
  machines: MachineDenyList;
  /** OAuth access tokens and token families the stream reported revoked. */
  accessTokens: AccessTokenDenyList;
  /** Apply one frame by hand (a webhook you received on the second channel). */
  apply(frame: RevocationFrame): Promise<void>;
}

/**
 * One consumer that keeps your local copies of "what was revoked" current from the revocation stream: the API key
 * mirror, a machine token deny list and a session deny list. Reconnects resume by cursor and re-sync the feeds first.
 *
 * Fail-closed guidance: while the stream is down nothing new arrives. Pair this with `maxStalenessMs` on the key
 * mirror (it refuses answers once `sync()` is overdue) and the sid list's `onStale: 'reject'`.
 */
export function createRevocationMirror(options: RevocationMirrorOptions): RevocationMirror {
  const sessions = options.sessionDenyList ?? createSessionDenyList();
  const machines = options.machineDenyList ?? createMachineDenyList();
  const accessTokens = options.accessTokenDenyList ?? createAccessTokenDenyList();

  const apply = async (frame: RevocationFrame): Promise<void> => {
    switch (frame.kind) {
      case 'api_key':
        if (options.keyMirror && frame.ids.api_key_id) {
          await options.keyMirror.applyWebhook({
            type: 'api_key.revoked',
            data: { id: frame.ids.api_key_id, revoked_at: frame.revoked_at ?? frame.at, revoked_reason: frame.reason },
          });
        }
        break;
      case 'machine':
        if (frame.ids.machine_id) machines.apply({ object: 'machine', id: frame.ids.machine_id, revoked_at: frame.revoked_at ?? frame.at } satisfies RevokedMachineRef);
        break;
      case 'machine_grant': {
        const { machine_id: machineId, audience } = frame.ids;
        if (machineId && audience) machines.apply({ object: 'machine_grant', id: frame.ids.machine_grant_id ?? frame.id, machine_id: machineId, audience, revoked_at: frame.revoked_at ?? frame.at });
        // Older events carry no audience: the feed does.
        else if (machines.canSync) await machines.sync();
        break;
      }
      case 'access_token':
      case 'token_family':
      case 'client':
        accessTokens.apply(frame);
        break;
      default:
        sessions.apply(frame);
    }
    await options.onEvent?.(frame);
  };

  return {
    sessions,
    machines,
    accessTokens,
    apply,
    start() {
      const { onEvent: _onEvent, onReconnect, keyMirror, machineDenyList: _m, sessionDenyList: _s, accessTokenDenyList: _a, ...stream } = options;
      return revocationStream({
        ...stream,
        onEvent: apply,
        onReconnect: async () => {
          await keyMirror?.sync();
          if (machines.canSync) await machines.sync();
          await onReconnect?.();
        },
      });
    },
  };
}
