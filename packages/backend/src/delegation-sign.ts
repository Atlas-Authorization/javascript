import { SignJWT, exportPKCS8, exportSPKI, generateKeyPair, importPKCS8, type KeyLike } from 'jose';
import type { DelegationTokenReportResult } from './client/delegation-signing-keys';

/**
 * Sign delegation tokens locally, with no call to Atlas on the request path, and report them in the background so each
 * one lands on the user's audit trail.
 *
 *   const key = await generateDelegationKeyPair();           // once; keep privateKeyPem in your secret store
 *   const { id } = await atlas.delegationSigningKeys.create({ public_key: key.publicKeyPem, audiences: [...] });
 *   const signer = await createDelegationSigner({ keyId: id, privateKeyPem: key.privateKeyPem, issuer, reporter: atlas.delegationSigningKeys });
 *   const { token } = await signer.sign({ userId, audience, scopes, actor: { sub: 'svc_checkout' } });
 *
 * The signer enforces the same limits Atlas does before it signs (an audience, scopes, an `act` claim, a lifetime of
 * 300 seconds at most); Atlas enforces the instance's allowlist when it publishes the key and when it records the report,
 * so a token outside it fails verification and is refused on the audit trail.
 */

export const DELEGATION_TOKEN_USE = 'delegation';
export const DELEGATION_JWT_TYP = 'delegation+jwt';
const MAX_TTL_SECONDS = 300;
const DEFAULT_TTL_SECONDS = 120;
const MAX_BATCH = 100;

export type DelegationKeyAlg = 'ES256' | 'EdDSA';

/** A fresh key pair for local signing. Register `publicKeyPem`; keep `privateKeyPem` on your server only. */
export async function generateDelegationKeyPair(alg: DelegationKeyAlg = 'ES256'): Promise<{ alg: DelegationKeyAlg; publicKeyPem: string; privateKeyPem: string }> {
  const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true, ...(alg === 'EdDSA' ? { crv: 'Ed25519' } : {}) });
  return { alg, publicKeyPem: (await exportSPKI(publicKey)).trim(), privateKeyPem: (await exportPKCS8(privateKey)).trim() };
}

export interface SignDelegationInput {
  /** The user the token acts for (`sub`). */
  userId: string;
  /** The one service the token is for. */
  audience: string;
  /** What it may do; must be on the key's list and the instance's list for the audience. */
  scopes: string[];
  /** Who is acting. Mandatory: it lands in the `act` claim. */
  actor: { sub: string; type?: string };
  /** Default 120, at most 300 (and at most what the key and instance allow, or verification refuses it). */
  ttlSeconds?: number;
  /** Speak for the user inside this organization (adds `org_id`). */
  orgId?: string;
  /** Why this call acts for the user (at most 200 characters): shown on the user's audit trail, never put in the token. */
  reason?: string;
}

/** One reported token: the compact JWT, or the JWT with the per-call reason for the user's audit trail. */
export type DelegationReportEntry = string | { token: string; reason?: string };

export interface SignedDelegation {
  token: string;
  jti: string;
  expiresAt: Date;
}

export interface DelegationReporter {
  report(body: { tokens: DelegationReportEntry[] }): Promise<DelegationTokenReportResult>;
}

export interface DelegationSignerOptions {
  /** The id Atlas gave the key (`dsk_...`): goes in the `kid` header. */
  keyId: string;
  alg?: DelegationKeyAlg;
  /** PKCS8 PEM private key; or a key object. */
  privateKeyPem?: string;
  privateKey?: KeyLike | Uint8Array;
  /** The instance issuer (`iss`) the token must carry: the `issuer` your verifier uses. */
  issuer: string;
  /** Reports issued tokens to Atlas, in batches (`atlas.delegationSigningKeys`). Without it nothing is reported (the audit trail then misses these tokens). */
  reporter?: DelegationReporter;
  /** How often queued tokens are sent, in milliseconds. Default 5000; `0` disables the timer (call `flush()` yourself). */
  flushIntervalMs?: number;
  /** Send at once when this many are waiting. Default 100 (the most one report takes). */
  batchSize?: number;
  /** Tokens kept while Atlas is unreachable; the oldest are dropped past it (and counted in `onDropped`). Default 10000. */
  maxQueue?: number;
  /** A report finished: `result.data` says which tokens Atlas refused and why. */
  onReport?: (result: DelegationTokenReportResult) => void;
  /** A report failed (network, 5xx): the tokens stay queued and are retried. */
  onError?: (error: unknown) => void;
  /** Tokens dropped from a full queue. */
  onDropped?: (count: number) => void;
  now?: () => number;
}

export interface DelegationSigner {
  sign(input: SignDelegationInput): Promise<SignedDelegation>;
  /** Send everything queued now. Resolves when the queue is empty or a report failed (the tokens stay queued). */
  flush(): Promise<void>;
  /** Stop the timer and flush once more. Call it on shutdown so the last tokens reach the audit trail. */
  close(): Promise<void>;
  /** Tokens waiting to be reported. */
  pending(): number;
}

export async function createDelegationSigner(options: DelegationSignerOptions): Promise<DelegationSigner> {
  if (!options.keyId) throw new TypeError('createDelegationSigner: keyId is required');
  if (!options.issuer) throw new TypeError('createDelegationSigner: issuer is required');
  const alg: DelegationKeyAlg = options.alg ?? 'ES256';
  if (alg !== 'ES256' && alg !== 'EdDSA') throw new TypeError('createDelegationSigner: alg must be ES256 or EdDSA');
  const key = options.privateKey ?? (options.privateKeyPem ? await importPKCS8(options.privateKeyPem, alg) : undefined);
  if (!key) throw new TypeError('createDelegationSigner: privateKeyPem or privateKey is required');
  const now = options.now ?? Date.now;
  const batchSize = Math.min(MAX_BATCH, Math.max(1, options.batchSize ?? MAX_BATCH));
  const maxQueue = Math.max(batchSize, options.maxQueue ?? 10_000);
  const queue: DelegationReportEntry[] = [];
  let flushing: Promise<void> | undefined;
  let timer: ReturnType<typeof setInterval> | undefined;

  const flushOnce = async (): Promise<boolean> => {
    if (!options.reporter || queue.length === 0) return false;
    const batch = queue.splice(0, batchSize);
    try {
      // Not inside `onReport?.(...)`: an optional call skips evaluating its argument, so the report would never be sent.
      const result = await options.reporter.report({ tokens: batch });
      options.onReport?.(result);
      return true;
    } catch (error) {
      // Keep them for the next attempt, ahead of anything newer.
      queue.unshift(...batch);
      options.onError?.(error);
      return false;
    }
  };
  const flush = (): Promise<void> => {
    flushing ??= (async () => {
      while (queue.length > 0 && (await flushOnce())) {
        /* keep sending until empty or a report fails */
      }
    })().finally(() => (flushing = undefined));
    return flushing;
  };

  const interval = options.flushIntervalMs ?? 5000;
  if (options.reporter && interval > 0) {
    timer = setInterval(() => void flush(), interval);
    (timer as { unref?: () => void }).unref?.();
  }

  return {
    async sign(input) {
      if (!input.userId) throw new TypeError('sign: userId is required');
      if (!input.audience) throw new TypeError('sign: audience is required');
      const scopes = [...new Set((input.scopes ?? []).map((s) => s.trim()).filter(Boolean))];
      if (scopes.length === 0) throw new TypeError('sign: at least one scope is required');
      if (scopes.some((s) => /\s/.test(s))) throw new TypeError('sign: a scope cannot contain spaces');
      if (!input.actor?.sub?.trim()) throw new TypeError('sign: actor.sub, naming who is acting, is required');
      if (input.reason !== undefined && (typeof input.reason !== 'string' || input.reason.length > 200)) throw new RangeError('sign: reason must be a string of at most 200 characters');
      const ttl = input.ttlSeconds ?? DEFAULT_TTL_SECONDS;
      if (!Number.isInteger(ttl) || ttl < 1 || ttl > MAX_TTL_SECONDS) throw new RangeError(`sign: ttlSeconds must be a whole number from 1 to ${MAX_TTL_SECONDS}`);
      const iat = Math.floor(now() / 1000);
      const jti = globalThis.crypto.randomUUID().replace(/-/g, '');
      const token = await new SignJWT({
        scope: scopes.join(' '),
        act: { sub: input.actor.sub.trim(), ...(input.actor.type ? { typ: input.actor.type } : {}) },
        token_use: DELEGATION_TOKEN_USE,
        ...(input.orgId ? { org_id: input.orgId } : {}),
      })
        .setProtectedHeader({ alg, kid: options.keyId, typ: DELEGATION_JWT_TYP })
        .setIssuer(options.issuer)
        .setSubject(input.userId)
        .setAudience(input.audience)
        .setJti(jti)
        .setIssuedAt(iat)
        .setExpirationTime(iat + ttl)
        .sign(key);
      if (options.reporter) {
        queue.push(input.reason ? { token, reason: input.reason } : token);
        if (queue.length > maxQueue) options.onDropped?.(queue.splice(0, queue.length - maxQueue).length);
        if (queue.length >= batchSize) void flush();
      }
      return { token, jti, expiresAt: new Date((iat + ttl) * 1000) };
    },
    flush,
    async close() {
      if (timer) clearInterval(timer);
      timer = undefined;
      await flush();
    },
    pending: () => queue.length,
  };
}
