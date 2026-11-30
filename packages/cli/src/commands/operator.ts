import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  DEFAULT_API_URL,
  AtlasApiError,
  OAuthFlowError,
  createAtlasClient,
  exchangeOperatorToken,
  exchangeOperatorTokenForAudience,
  generateSealKeyPair,
  openSealedSecret,
  pollOperatorLogin,
  revokeLeakedKeys,
  startOperatorLogin,
} from '@atlasauth/backend';
import { openInBrowser } from '@atlasauth/backend/cli';
import { timingSafeEqual } from 'node:crypto';
import { str, type ParsedArgs } from '../args';
import { httpFor } from '../project';
import { ttyOf, type RunContext } from '../context';
import { CliError } from '../errors';
import { printJson } from '../output';
import { envApiUrl, requireArg, resolveAuth, wantsJson } from './shared';
import { parseDuration } from './webhooks';
import { platformAuth } from './init';
import { KEYS_DATA, KEYS_OP, resourceCommand, shift } from './resources';

/**
 * `atlas login --device` — sign in as an OPERATOR through Atlas's own sign-in
 * (passkey, MFA) with the OAuth device flow, instead of pasting a key. Only
 * short-lived tokens are stored: the operator token (to swap later with
 * `atlas token`) and, with `--resource`, a one-hour token bound to that
 * instance or app, used as the profile credential. No long-lived key is written.
 */
export async function deviceLogin(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const { values } = args;
  const profile = str(values, 'profile') || 'default';
  const apiUrl = str(values, 'url') || envApiUrl(ctx.env) || DEFAULT_API_URL;
  const opts = { apiUrl, fetch: ctx.fetch };
  // --audience <id>: an operator token FOR another product that trusts Atlas's
  // operator issuer (one of /v1/operator `audiences`). It is printed, not
  // stored: Atlas's own token exchange refuses it.
  const audience = str(values, 'audience');
  let start;
  try {
    start = await startOperatorLogin({ ...opts, ...(audience ? { audience } : {}) });
  } catch (err) {
    throw new CliError(err instanceof Error ? err.message : String(err));
  }
  ctx.io.out(`Open ${start.verification_uri_complete}`);
  ctx.io.out(`and confirm the code ${start.user_code} (it expires in ${Math.round(start.expires_in / 60)} minutes).`);
  // The seam: a test sets ctx.openBrowser; production opens only on a terminal outside CI.
  if (!values['no-browser'] && !ctx.env.CI && ttyOf(ctx).stdout) (ctx.openBrowser ?? openInBrowser)(start.verification_uri_complete);
  let token;
  try {
    token = await pollOperatorLogin(start, { fetch: ctx.fetch, sleep: ctx.sleep });
  } catch (err) {
    if (err instanceof OAuthFlowError) throw new CliError(`Sign-in did not complete: ${err.message}`);
    throw err;
  }
  if (audience) {
    if (wantsJson(values)) printJson(ctx.io, { ...token, audience, issuer: start.config.issuer });
    else ctx.io.out(token.access_token);
    ctx.io.err(`An operator token for ${audience} (expires in ${Math.round(token.expires_in / 60)} minutes). Hand it to that product; it is not stored.`);
    return 0;
  }
  const now = Date.now();
  const file = ctx.config.load();
  const entry = file.profiles[profile] ?? { api_url: apiUrl, secret_key: '' };
  entry.api_url = apiUrl;
  entry.operator = { access_token: token.access_token, expires_at: now + token.expires_in * 1000, issuer: start.config.issuer };
  const resource = str(values, 'resource');
  if (resource) {
    const scope = str(values, 'scope') || 'read';
    const bound = await exchangeOrExplain(token.access_token, resource, scope, opts);
    entry.secret_key = bound.access_token;
    entry.expires_at = now + bound.expires_in * 1000;
    entry.resource = resource;
    entry.scope = bound.scope;
  }
  file.profiles[profile] = entry;
  file.active_profile = profile;
  ctx.config.save(file);
  ctx.io.out(`Signed in to ${start.config.issuer} as an operator (profile '${profile}').`);
  if (resource) ctx.io.out(`Profile credential: a one-hour token for ${resource} (${entry.scope}).`);
  else ctx.io.out("Run 'atlas token --resource <ins_… | app_…> --scope <scopes>' for a token bound to one instance or app.");
  return 0;
}

async function exchangeOrExplain(subject: string, resource: string, scope: string, opts: { apiUrl: string; fetch?: typeof fetch }) {
  try {
    return await exchangeOperatorToken(subject, { resource, scope }, opts);
  } catch (err) {
    if (err instanceof OAuthFlowError) throw new CliError(`Token exchange refused (${err.error}): ${err.message}`);
    throw err;
  }
}

/**
 * `atlas token --resource <ins_…|app_…|acct_…> --scope "<scopes>"` — swap the
 * stored operator token for a one-hour Atlas token bound to that resource.
 * Prints the token (or JSON with --json); `--profile` stores it as that
 * profile's credential instead.
 */
export async function token(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const { values } = args;
  const file = ctx.config.load();
  const profileName = str(values, 'profile') || file.active_profile || 'default';
  const profile = file.profiles[profileName];
  if (!profile?.operator || profile.operator.expires_at <= Date.now()) {
    throw new CliError("No current operator sign-in. Run 'atlas login --device' first.");
  }
  // --audience <id>: hand the sign-in to another product's CLI, no browser.
  const audience = str(values, 'audience');
  if (audience) {
    try {
      const handed = await exchangeOperatorTokenForAudience(profile.operator.access_token, { audience }, { apiUrl: profile.api_url, fetch: ctx.fetch });
      if (wantsJson(values)) {
        printJson(ctx.io, { access_token: handed.access_token, expires_in: handed.expires_in, audience: handed.audience, issuer: handed.issuer });
      } else ctx.io.out(handed.access_token);
      return 0;
    } catch (err) {
      if (err instanceof OAuthFlowError) throw new CliError(`Token exchange refused (${err.error}): ${err.message}`);
      throw err;
    }
  }
  const resource = str(values, 'resource');
  if (!resource) throw new CliError('--resource is required (an ins_…, app_… or acct_… id), or --audience <id> for another tool.');
  const scope = str(values, 'scope') || 'read';
  const bound = await exchangeOrExplain(profile.operator.access_token, resource, scope, { apiUrl: profile.api_url, fetch: ctx.fetch });
  if (wantsJson(values)) {
    printJson(ctx.io, bound);
    return 0;
  }
  ctx.io.out(bound.access_token);
  return 0;
}

/** Named scope sets a secret key can be minted or rotated to. */
const KEY_PRESETS = ['app-runtime', 'web-app', 'provisioning', 'operator', 'end-user-pools', 'oauth-apps', 'integrations'];

/** Write a secret to a 0600 file (directories 0700). */
function writeSecret(path: string, name: string, secret: string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(path, `${name}=${secret}\n`, { mode: 0o600 });
  chmodSync(path, 0o600);
}

/**
 * `atlas keys whoami|list|create|rotate|revoke|revoke-leaked`.
 *
 * create / rotate ask for the new secret SEALED to a key pair generated here
 * (X-Secret-Recipient), open it locally and write it to a 0600 file
 * (`--out`, default `.atlas/secret-key-<id>.env`), so the plaintext never
 * crosses a log or terminal. `--print-secret` prints it instead.
 */
/**
 * `atlas keys data shred`: remove customer-managed encryption, which crypto-shreds everything encrypted under it.
 * The caller types the instance id (or passes --confirm <instance id>); only an exact match sends { confirm: 'shred' }.
 */
async function shredDataKey(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const auth = resolveAuth(ctx, args.values);
  const http = httpFor(ctx, { secretKey: auth.secretKey, apiUrl: envApiUrl(ctx.env) ?? auth.apiUrl });
  const inst = await http.get<{ id?: string }>('/v1/instance');
  if (!inst?.id) throw new CliError('Could not read the instance id, so nothing was shredded.');
  const typed = str(args.values, 'confirm') ?? (await ctx.prompt.text(`This permanently destroys the data protected by your key and cannot be undone.\nType the instance id (${inst.id}) to continue`));
  const a = Buffer.from(typed.trim());
  const b = Buffer.from(inst.id);
  if (a.length !== b.length || !timingSafeEqual(a, b)) throw new CliError('That is not this instance id, so nothing was shredded.');
  await http.delete('/v1/instance/data_key_provider', { confirm: 'shred' });
  ctx.io.out('Customer-managed encryption removed; the data under it is shredded.');
  return 0;
}

/** `--expires 1h` as the ISO date the create call takes (the API allows at most a year). */
function expiresAtFrom(values: ParsedArgs['values']): string | undefined {
  const raw = str(values, 'expires');
  if (raw === undefined) return undefined;
  if (str(values, 'expires-at')) throw new CliError('Pass --expires or --expires-at, not both.');
  return new Date(Date.now() + parseDuration(raw, '--expires')).toISOString();
}

/**
 * `atlas keys create --platform --app <instance id> --scopes ... [--expires 1h]`: mint a key with scopes the
 * current key lacks, through the platform key. The platform route only hands out preset keys, so it mints a
 * throwaway full-scope key, uses it once to create the exact key asked for (with its expiry), and revokes it.
 * The key that is handed over expires on the server at its deadline; nothing here has to be running then.
 */
export async function createViaPlatformKey(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const { values } = args;
  const app = str(values, 'app');
  if (!app) throw new CliError('--platform needs --app <instance id> (ins_…): the app the new key is for.');
  const scopes = (str(values, 'scopes') || '').split(/[ ,]+/).filter(Boolean);
  const preset = str(values, 'preset') || undefined;
  if (scopes.length === 0 && !preset) throw new CliError('--scopes or --preset is required with --platform.');
  if (preset && scopes.length) throw new CliError('Pass --scopes or --preset, not both.');
  const expiresAt = expiresAtFrom(values) ?? str(values, 'expires-at') ?? new Date(Date.now() + 3_600_000).toISOString();
  const auth = platformAuth(ctx, args);
  const plat = httpFor(ctx, auth);
  const boot = await plat.post<{ id: string; secret?: string }>(`/v1/platform/apps/${encodeURIComponent(app)}/secret_keys`, {
    name: 'one-off bootstrap (revoked right away)',
    secret_key_preset: 'full',
    // Dies on the server within 10 minutes even if this process is killed before the revoke below.
    expires_at: Date.now() + 600_000,
  });
  if (!boot.secret) throw new CliError('The platform key route returned no secret, so no key was created.');
  const instance = httpFor(ctx, { secretKey: boot.secret, apiUrl: auth.apiUrl });
  try {
    const created = await instance.post<{ id: string; prefix?: string; scopes?: string[]; secret?: string }>('/v1/secret_keys', {
      ...(preset ? { preset } : { scopes }),
      name: str(values, 'name') || 'one-off key',
      owner: str(values, 'owner') || undefined,
      expires_at: expiresAt,
    });
    if (!created.secret) throw new CliError('The server returned no secret for the new key.');
    const path = str(values, 'out') || `.atlas/secret-key-${created.id}.env`;
    const envVar = str(values, 'env-var') ?? 'ATLAS_SECRET_KEY';
    if (!/^[A-Z_][A-Z0-9_]*$/.test(envVar)) throw new CliError(`--env-var must be an environment variable name such as ATLAS_PROVISIONING_KEY, got '${envVar}'.`);
    if (values['print-secret'] === true) ctx.io.out(created.secret);
    else {
      writeSecret(path, envVar, created.secret);
      ctx.io.out(`Secret written to ${path} (mode 0600).`);
    }
    ctx.io.out(`Created ${created.id} with ${(created.scopes ?? scopes).join(' ') || preset}. It stops working at ${expiresAt}; revoke it sooner with: atlas keys revoke ${created.id}`);
    return 0;
  } finally {
    // The throwaway key never outlives this call, success or not.
    await instance.post(`/v1/secret_keys/${encodeURIComponent(boot.id)}/revoke`, {}).catch(() => {
      ctx.io.err(`atlas: could not revoke the throwaway key ${boot.id}. Revoke it now: atlas keys revoke ${boot.id} (it holds every scope).`);
    });
  }
}

/** The error for a create the current key cannot cover: say it needs the platform key, with the command. */
function platformKeyHint(missing: string[], instanceId: string | undefined, values: ParsedArgs['values']): CliError {
  const scopes = str(values, 'scopes') ?? missing.join(' ');
  return new CliError(
    `This key does not hold ${missing.join(', ')}, and a key can only mint scopes it holds. Minting them needs the platform key (psk_…). ` +
      `Set ATLAS_PLATFORM_KEY and run: atlas keys create --platform --app ${instanceId ?? '<instance id>'} --scopes "${scopes}" --expires 1h --out ./one-off-key.env ` +
      '(a short-lived key; the platform key is used once and the key expires on its own).',
  );
}

export async function keys(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const { values, positionals } = args;
  const sub = positionals[1];
  if (sub === 'data' && positionals[2] === 'shred') return shredDataKey(ctx, args);
  if (sub === 'data') return resourceCommand('keys data', KEYS_DATA)(ctx, shift(args));
  if (sub === 'op') return resourceCommand('keys op', KEYS_OP)(ctx, shift(args));
  if (sub === 'revoke-leaked') {
    const secret = positionals[2] ?? (await ctx.prompt.secret('Leaked secret'));
    if (!secret) throw new CliError('Pass the leaked secret (or enter it at the prompt).');
    const apiUrl = str(values, 'url') || envApiUrl(ctx.env) || DEFAULT_API_URL;
    const res = await revokeLeakedKeys([secret], { apiUrl, fetch: ctx.fetch });
    ctx.io.out(`Result: ${res.results[0]?.outcome ?? 'unknown'}`);
    return 0;
  }
  if (sub === 'create' && values.platform === true) return createViaPlatformKey(ctx, args);
  const auth = resolveAuth(ctx, values);
  const pair = generateSealKeyPair();
  const atlas = createAtlasClient({ secretKey: auth.secretKey, apiUrl: auth.apiUrl, fetch: ctx.fetch, secretRecipient: pair.secretRecipient });
  const emit = (data: unknown, line: () => void) => (wantsJson(values) ? printJson(ctx.io, data) : line());
  const deliver = (id: string, sealed: string | undefined, plain: string | undefined) => {
    const secret = sealed ? openSealedSecret(sealed, pair) : plain;
    if (!secret) throw new CliError('The response carried no secret.');
    if (values['print-secret'] === true) return ctx.io.out(secret);
    const path = str(values, 'out') || `.atlas/secret-key-${id}.env`;
    const envVar = str(values, 'env-var') ?? 'ATLAS_SECRET_KEY';
    if (!/^[A-Z_][A-Z0-9_]*$/.test(envVar)) throw new CliError(`--env-var must be an environment variable name such as ATLAS_PROVISIONING_KEY, got '${envVar}'.`);
    writeSecret(path, envVar, secret);
    ctx.io.out(`Secret written to ${path} (mode 0600).`);
  };
  switch (sub) {
    case 'whoami': {
      const me = await atlas.whoami();
      emit(me, () => {
        ctx.io.out(`Key:      ${me.key.id} (${me.key.type}, ${me.key.prefix ?? ''}…)`);
        ctx.io.out(`Scopes:   ${me.key.scopes.join(' ')}`);
        ctx.io.out(`Instance: ${me.instance?.id ?? '-'}  Account: ${me.account.id ?? '-'}`);
        if (me.key.expires_at) ctx.io.out(`Expires:  ${new Date(me.key.expires_at).toISOString()}`);
      });
      return 0;
    }
    case 'list': {
      const page = await atlas.keys.list();
      emit(page, () => {
        for (const k of page.data) {
          ctx.io.out(`${k.id}  ${k.kind.padEnd(14)} ${k.prefix.padEnd(20)} ${k.status.padEnd(9)} owner=${k.owner ?? '-'} last_used=${k.last_used_at ? new Date(k.last_used_at).toISOString() : 'never'}`);
        }
      });
      return 0;
    }
    case 'create': {
      const scopes = (str(values, 'scopes') || '').split(/[ ,]+/).filter(Boolean);
      const preset = str(values, 'preset') || undefined;
      if (scopes.length === 0 && !preset) throw new CliError('--scopes or --preset is required, e.g. --scopes "instance:read webhooks:read", --scopes read_only or --preset app-runtime.');
      if (preset && scopes.length) throw new CliError('Pass --scopes or --preset, not both: a preset already names its scopes.');
      let created: Awaited<ReturnType<typeof atlas.secretKeys.create>>;
      try {
        created = await atlas.secretKeys.create({
        ...(preset ? { preset } : {}),
        // The API refuses scopes alongside a preset, so send scopes only when given.
        ...(scopes.length ? { scopes } : {}),
        name: str(values, 'name') || undefined,
        owner: str(values, 'owner') || undefined,
        expires_at: expiresAtFrom(values) ?? (str(values, 'expires-at') || undefined),
        allowed_ips: str(values, 'allowed-ips') ? (str(values, 'allowed-ips') ?? '').split(',').map((s) => s.trim()) : undefined,
        // `preset` (named scope set, e.g. app-runtime) is sent as-is; the API expands it.
        } as Parameters<typeof atlas.secretKeys.create>[0]);
      } catch (err) {
        const missing = err instanceof AtlasApiError && err.hasCode('INSUFFICIENT_SCOPE') ? err.errors[0]?.meta?.missing_scopes : undefined;
        if (!Array.isArray(missing) || missing.length === 0) throw err;
        const instanceId = await atlas.whoami().then((me) => me.instance?.id ?? undefined, () => undefined);
        throw platformKeyHint(missing.map(String), instanceId, values);
      }
      ctx.io.out(`Created ${created.id} (${created.prefix}…) with ${created.scopes.join(' ')}.`);
      deliver(created.id, created.sealed_secret, created.secret);
      return 0;
    }
    case 'rotate': {
      const id = requireArg(positionals, 2, 'key id');
      const overlap = str(values, 'overlap');
      const preset = str(values, 'preset');
      if (preset && !KEY_PRESETS.includes(preset)) throw new CliError(`--preset must be one of: ${KEY_PRESETS.join(', ')}.`);
      const rotated = await atlas.secretKeys.rotate(id, {
        ...(overlap ? { overlap_seconds: Math.round(parseDuration(overlap, '--overlap') / 1000) } : {}),
        ...(preset ? { preset } : {}),
      } as Parameters<typeof atlas.secretKeys.rotate>[1]);
      ctx.io.out(
        `Rotated ${id} → ${rotated.id}.` +
          (rotated.previous_key_expires_at ? ` The old key works until ${new Date(rotated.previous_key_expires_at).toISOString()}.` : ' The old key was revoked.'),
      );
      deliver(rotated.id, rotated.sealed_secret, rotated.secret);
      return 0;
    }
    case 'revoke': {
      const id = requireArg(positionals, 2, 'key id');
      await atlas.secretKeys.revoke(id);
      ctx.io.out(`Revoked ${id}.`);
      return 0;
    }
    default:
      throw new CliError('Usage: atlas keys whoami|list|create|rotate <id>|revoke <id>|revoke-leaked [secret]|data ...|op ...');
  }
}
