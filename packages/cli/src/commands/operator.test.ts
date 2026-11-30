import { describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../run';
import { defaultContext } from '../context';
import { FileConfigStore } from '../config';
import { sealBox } from '@atlasauth/backend';

function memIO() {
  const out: string[] = [];
  const err: string[] = [];
  return { out, err, io: { out: (s: string) => out.push(s), err: (s: string) => err.push(s) } };
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

describe('atlas login --device / atlas token', () => {
  it('runs the device flow, exchanges for a bound token and stores only short-lived tokens', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'atlas-cli-'));
    const config = new FileConfigStore(join(dir, 'config.json'));
    let polls = 0;
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      if (url.endsWith('/v1/operator')) {
        return json({
          issuer: 'https://atlasauth.test',
          device_authorization_endpoint: 'https://atlasauth.test/oauth2/device_authorization',
          token_endpoint: 'https://atlasauth.test/oauth2/token',
          client_id: 'atlas-cli',
          scope: 'openid atlas:operator',
          token_exchange_endpoint: 'https://api.test/v1/oauth/token',
          token_exchange_audience: 'atlas',
          root_action_max_mfa_age_seconds: 300,
        });
      }
      if (url.endsWith('/oauth2/device_authorization')) {
        return json({ device_code: 'dc', user_code: 'ABCD-EFGH', verification_uri: 'https://atlasauth.test/oauth2/device', verification_uri_complete: 'https://atlasauth.test/oauth2/device?user_code=ABCD-EFGH', expires_in: 600, interval: 1 });
      }
      if (url.endsWith('/oauth2/token')) {
        polls += 1;
        return polls < 2 ? json({ error: 'authorization_pending' }, 400) : json({ access_token: 'op-token', token_type: 'Bearer', expires_in: 3600 });
      }
      if (url.endsWith('/v1/oauth/token')) {
        const p = new URLSearchParams(String(init?.body));
        expect(p.get('subject_token')).toBe('op-token');
        expect(p.get('resource')).toBe('ins_1');
        return json({ access_token: 'atlas_live_at_bound', token_type: 'Bearer', expires_in: 3600, scope: 'read_only', resource: 'ins_1' });
      }
      return json({}, 404);
    }) as unknown as typeof fetch;
    const m = memIO();
    const ctx = defaultContext({ io: m.io, config, fetch: fetchImpl, sleep: async () => undefined, env: {} });
    const code = await run(['login', '--device', '--url', 'https://api.test', '--resource', 'ins_1'], ctx);
    expect(m.err).toEqual([]);
    expect(code).toBe(0);
    expect(m.out.join('\n')).toContain('ABCD-EFGH');
    const stored = config.load().profiles.default!;
    expect(stored.secret_key).toBe('atlas_live_at_bound');
    expect(stored.operator?.access_token).toBe('op-token');
    expect(stored.expires_at).toBeGreaterThan(Date.now());
    // POSIX permission bits only (Windows has no 0600).
    if (process.platform !== 'win32') expect(statSync(join(dir, 'config.json')).mode & 0o777).toBe(0o600);

    const t = memIO();
    expect(await run(['token', '--resource', 'ins_1', '--scope', 'read'], { ...ctx, io: t.io })).toBe(0);
    expect(t.out).toEqual(['atlas_live_at_bound']);
  });
});

describe('atlas login --device --audience', () => {
  it('asks for an operator token FOR that product (resource=<audience>), prints it and stores nothing', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'atlas-cli-'));
    const config = new FileConfigStore(join(dir, 'config.json'));
    let resource: string | null = 'unset';
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      if (url.endsWith('/v1/operator')) {
        return json({
          issuer: 'https://atlasauth.test',
          device_authorization_endpoint: 'https://atlasauth.test/oauth2/device_authorization',
          token_endpoint: 'https://atlasauth.test/oauth2/token',
          client_id: 'atlas-cli',
          scope: 'openid email atlas:operator',
          token_exchange_endpoint: 'https://api.test/v1/oauth/token',
          token_exchange_audience: 'atlas',
          root_action_max_mfa_age_seconds: 300,
          audiences: ['partner-console'],
        });
      }
      if (url.endsWith('/oauth2/device_authorization')) {
        resource = new URLSearchParams(String(init?.body)).get('resource');
        return json({ device_code: 'dc', user_code: 'WXYZ-ABCD', verification_uri: 'https://atlasauth.test/oauth2/device', verification_uri_complete: 'https://atlasauth.test/oauth2/device?user_code=WXYZ-ABCD', expires_in: 600, interval: 1 });
      }
      if (url.endsWith('/oauth2/token')) return json({ access_token: 'partner-op-token', token_type: 'Bearer', expires_in: 600 });
      throw new Error(`unexpected call ${url}`);
    }) as unknown as typeof fetch;
    const m = memIO();
    const ctx = defaultContext({ io: m.io, config, fetch: fetchImpl, sleep: async () => undefined, env: {} });
    expect(await run(['login', '--device', '--url', 'https://api.test', '--audience', 'partner-console'], ctx)).toBe(0);
    expect(resource).toBe('partner-console');
    expect(m.out.at(-1)).toBe('partner-op-token');
    expect(m.err.join('\n')).toContain('not stored');
    expect(config.load().profiles.default?.operator).toBeUndefined();
  });
});

describe('atlas token --audience', () => {
  const seed = (operator?: { access_token: string; expires_at: number; issuer: string }) => {
    const config = new FileConfigStore(join(mkdtempSync(join(tmpdir(), 'atlas-cli-')), 'config.json'));
    config.save({ active_profile: 'default', profiles: { default: { api_url: 'https://api.test', ...(operator ? { operator } : {}) } } } as never);
    return config;
  };

  it('hands the stored sign-in to another tool without a browser, as JSON', async () => {
    const config = seed({ access_token: 'op-token', expires_at: Date.now() + 600_000, issuer: 'https://atlasauth.test' });
    const fetchImpl = (async (_url: string, init?: RequestInit) => {
      const p = new URLSearchParams(String(init?.body));
      expect(p.get('subject_token')).toBe('op-token');
      expect(p.get('audience')).toBe('partner-console');
      return json({ access_token: 'for-partner', token_type: 'Bearer', expires_in: 600, audience: 'partner-console', issuer: 'https://atlasauth.test', scope: 'x' });
    }) as unknown as typeof fetch;
    const m = memIO();
    const ctx = defaultContext({ io: m.io, config, fetch: fetchImpl, env: {} });
    expect(await run(['token', '--audience', 'partner-console', '--json'], ctx)).toBe(0);
    expect(JSON.parse(m.out.join(''))).toEqual({ access_token: 'for-partner', expires_in: 600, audience: 'partner-console', issuer: 'https://atlasauth.test' });
  });

  it('says to sign in first when there is no current sign-in', async () => {
    const config = seed({ access_token: 'old', expires_at: Date.now() - 1000, issuer: 'https://atlasauth.test' });
    const m = memIO();
    const ctx = defaultContext({ io: m.io, config, fetch: (async () => json({}, 500)) as unknown as typeof fetch, env: {} });
    expect(await run(['token', '--audience', 'partner-console'], ctx)).not.toBe(0);
    expect(m.err.join('\n')).toContain("Run 'atlas login --device' first");
  });
});

describe('API base from the environment (operator commands)', () => {
  it('ATLAS_API_BASE is used, and wins over ATLAS_API_URL; the URL name still works alone', async () => {
    const seen: string[] = [];
    const fetchImpl = (async (url: string) => {
      seen.push(String(url));
      return json({ results: [{ outcome: 'not_found' }] });
    }) as unknown as typeof fetch;
    const run1 = async (env: Record<string, string>) => {
      const dir = mkdtempSync(join(tmpdir(), 'atlas-cli-'));
      const m = memIO();
      const ctx = defaultContext({ io: m.io, config: new FileConfigStore(join(dir, 'c.json')), fetch: fetchImpl, env });
      await run(['keys', 'revoke-leaked', 'sk_live_leaked'], ctx);
    };
    await run1({ ATLAS_API_BASE: 'https://base.test', ATLAS_API_URL: 'https://url.test' });
    await run1({ ATLAS_API_URL: 'https://url.test' });
    expect(seen[0]).toMatch(/^https:\/\/base\.test\//);
    expect(seen[1]).toMatch(/^https:\/\/url\.test\//);
  });
});

describe('atlas keys create', () => {
  it('asks for the secret sealed, opens it locally and writes a 0600 file', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'atlas-cli-'));
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      const headers = init?.headers as Record<string, string>;
      const recipient = headers['x-secret-recipient']!;
      expect(recipient).toMatch(/^x25519:/);
      const pk = Uint8Array.from(atob(recipient.slice(7)), (c) => c.charCodeAt(0));
      const sealed = btoa(String.fromCharCode(...sealBox('atlas_live_sk_secretvalue', pk)));
      expect(url).toBe('https://api.test/v1/secret_keys');
      return json({ object: 'secret_key', id: 'key_1', prefix: 'atlas_live_sk_abcd', scopes: ['read_only'], sealed_secret: sealed }, 201);
    }) as unknown as typeof fetch;
    const m = memIO();
    const out = join(dir, 'k.env');
    const ctx = defaultContext({ io: m.io, config: new FileConfigStore(join(dir, 'c.json')), fetch: fetchImpl, env: { ATLAS_SECRET_KEY: 'sk_live_x', ATLAS_API_URL: 'https://api.test' } });
    expect(await run(['keys', 'create', '--scopes', 'read_only', '--out', out], ctx)).toBe(0);
    expect(readFileSync(out, 'utf8')).toBe('ATLAS_SECRET_KEY=atlas_live_sk_secretvalue\n');
    if (process.platform !== 'win32') expect(statSync(out).mode & 0o777).toBe(0o600);
    expect(m.out.join('\n')).not.toContain('secretvalue');
  });

  it('--preset without --scopes sends no scopes key; both together is a CLI error', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'atlas-cli-'));
    const bodies: Array<Record<string, unknown>> = [];
    const fetchImpl = (async (_url: string, init?: RequestInit) => {
      bodies.push(JSON.parse(String(init?.body)));
      return json({ object: 'secret_key', id: 'key_1', prefix: 'atlas_live_sk_abcd', scopes: ['users:read'], secret: 'atlas_live_sk_v' }, 201);
    }) as unknown as typeof fetch;
    const m = memIO();
    const ctx = defaultContext({ io: m.io, config: new FileConfigStore(join(dir, 'c.json')), fetch: fetchImpl, env: { ATLAS_SECRET_KEY: 'sk_live_x', ATLAS_API_URL: 'https://api.test' } });
    expect(await run(['keys', 'create', '--preset', 'integrations', '--out', join(dir, 'k.env')], ctx)).toBe(0);
    expect(bodies[0]).toMatchObject({ preset: 'integrations' });
    expect(bodies[0]).not.toHaveProperty('scopes');
    expect(await run(['keys', 'create', '--preset', 'integrations', '--scopes', 'read_only'], ctx)).toBe(1);
    expect(m.err.join('\n')).toMatch(/not both/);
    expect(bodies).toHaveLength(1);
  });
});

describe('atlas keys rotate', () => {
  it('sends --preset and a duration overlap, writes the new secret to --out and says when the old key stops', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'atlas-cli-'));
    let body: Record<string, unknown> = {};
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      expect(url).toBe('https://api.test/v1/secret_keys/key_1/rotate');
      body = JSON.parse(String(init?.body));
      return json({ object: 'secret_key', id: 'key_2', prefix: 'atlas_live_sk_abcd', scopes: ['users:read'], secret: 'atlas_live_sk_newvalue', replaces: 'key_1', previous_key_expires_at: 1_900_000_000_000 }, 201);
    }) as unknown as typeof fetch;
    const m = memIO();
    const out = join(dir, 'k.env');
    const ctx = defaultContext({ io: m.io, config: new FileConfigStore(join(dir, 'c.json')), fetch: fetchImpl, env: { ATLAS_SECRET_KEY: 'sk_live_x', ATLAS_API_URL: 'https://api.test' } });
    expect(await run(['keys', 'rotate', 'key_1', '--preset', 'app-runtime', '--overlap', '72h', '--out', out], ctx)).toBe(0);
    expect(body).toMatchObject({ preset: 'app-runtime', overlap_seconds: 259200 });
    expect(readFileSync(out, 'utf8')).toBe('ATLAS_SECRET_KEY=atlas_live_sk_newvalue\n');
    expect(m.out.join('\n')).toContain('The old key works until');
    expect(m.out.join('\n')).not.toContain('newvalue');
  });
});

describe('atlas keys create: scopes the current key lacks', () => {
  it('names the platform key and gives the exact command', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'atlas-cli-'));
    const fetchImpl = (async (url: string) => {
      if (url.endsWith('/v1/whoami')) return json({ key: { id: 'k', scopes: [] }, account: {}, instance: { id: 'ins_9' } });
      return json({ errors: [{ code: 'INSUFFICIENT_SCOPE', message: 'missing', meta: { missing_scopes: ['users:write'] } }] }, 403);
    }) as unknown as typeof fetch;
    const m = memIO();
    const ctx = defaultContext({ io: m.io, config: new FileConfigStore(join(dir, 'c.json')), fetch: fetchImpl, env: { ATLAS_SECRET_KEY: 'sk_live_x', ATLAS_API_URL: 'https://api.test' } });
    expect(await run(['keys', 'create', '--scopes', 'users:write', '--out', join(dir, 'k.env')], ctx)).toBe(1);
    const err = m.err.join('\n');
    expect(err).toContain('needs the platform key');
    expect(err).toContain('atlas keys create --platform --app ins_9 --scopes "users:write" --expires 1h');
  });

  it('--platform mints through the platform key, creates the exact short-lived key and revokes the throwaway', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'atlas-cli-'));
    const calls: Array<{ key: string; path: string; body: Record<string, unknown> }> = [];
    const makeHttp = ({ secretKey }: { secretKey: string }) =>
      ({
        async post(path: string, body: Record<string, unknown>) {
          calls.push({ key: secretKey, path, body });
          if (path === '/v1/platform/apps/ins_9/secret_keys') return { id: 'key_boot', secret: 'sk_live_boot' };
          if (path === '/v1/secret_keys') return { id: 'key_import', scopes: ['users:write'], secret: 'sk_live_import' };
          return {};
        },
      }) as never;
    const m = memIO();
    const out = join(dir, 'import.env');
    const ctx = defaultContext({ io: m.io, config: new FileConfigStore(join(dir, 'c.json')), makeHttp, env: { ATLAS_PLATFORM_KEY: 'psk_live_p', ATLAS_API_URL: 'https://api.test' } });
    expect(await run(['keys', 'create', '--platform', '--app', 'ins_9', '--scopes', 'users:write', '--expires', '1h', '--out', out], ctx)).toBe(0);
    expect(calls[0]).toMatchObject({ key: 'psk_live_p', path: '/v1/platform/apps/ins_9/secret_keys' });
    // The throwaway full-scope key expires on the server within 10 minutes even if the revoke never runs.
    expect(Number(calls[0]!.body.expires_at) - Date.now()).toBeLessThanOrEqual(600_000);
    const create = calls.find((c) => c.path === '/v1/secret_keys')!;
    expect(create.key).toBe('sk_live_boot');
    expect(create.body.scopes).toEqual(['users:write']);
    const hours = (Date.parse(String(create.body.expires_at)) - Date.now()) / 3_600_000;
    expect(hours).toBeGreaterThan(0.9);
    expect(hours).toBeLessThanOrEqual(1);
    expect(calls.at(-1)).toMatchObject({ key: 'sk_live_boot', path: '/v1/secret_keys/key_boot/revoke' });
    expect(readFileSync(out, 'utf8')).toBe('ATLAS_SECRET_KEY=sk_live_import\n');
    expect(m.out.join('\n')).not.toContain('sk_live_import');
  });
});
