import { existsSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync, verify as cryptoVerify } from 'node:crypto';
import { AtlasApiError } from '@atlasauth/backend';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryConfigStore } from '../config';
import type { ConfigHttp } from '../config-http';
import type { ManagementClient, RunContext } from '../context';
import { captureIO, type CaptureIO } from '../io';
import { run } from '../run';

/**
 * `atlas init` / `preflight` / `env` / `client rotate` and the secrets-to-file
 * rule, against an in-memory Atlas: one fake that answers both the platform API
 * (psk_) and an instance's Backend API (sk_), and mutates its own state so a
 * re-run sees what the first run created.
 */

const SK = 'sk_test_instance_secret_value_0001';
const CLIENT_SECRET = 'oacs_client_secret_value_0001';
const WEBHOOK_SECRET = 'whsec_webhook_secret_value_0001';
const PROVIDER_KEY = 're_customer_own_provider_key_01';
const DEV_SK = 'sk_test_development_secret_value_0002';
const RUNTIME_SK = 'sk_test_runtime_secret_value_0003';
const PROV_SK = 'sk_test_provisioning_secret_value_0004';
const SECRETS = [RUNTIME_SK, PROV_SK, SK, DEV_SK, CLIENT_SECRET, WEBHOOK_SECRET, PROVIDER_KEY];

interface State {
  apps: Array<Record<string, unknown>>;
  instance: { strategies: Record<string, boolean>; issuer?: string; strict?: boolean };
  managed: null | { from_address: string; verified: boolean; records: unknown[] };
  development: boolean;
  emailProvider: null | { id: string; mode: string };
  domains: Array<Record<string, unknown>>;
  clients: Array<{ id: string; client_id: string; name: string; redirect_uris: string[] }>;
  hooks: Array<{ id: string; url: string }>;
  findings: Array<{ severity: string; code: string; message: string; fix: string; acknowledged?: { reason: string } }>;
  writes: Array<{ method: string; path: string; body: unknown; key: string }>;
  rotations: number;
  /** The server hands out scoped preset keys (a newer Atlas). */
  mint: boolean;
}

function fresh(): State {
  return {
    apps: [],
    instance: { strategies: { password: true, emailCode: false, passkey: false } },
    managed: null,
    development: false,
    emailProvider: null,
    domains: [],
    clients: [],
    hooks: [],
    findings: [],
    writes: [],
    rotations: 0,
    mint: false,
  };
}

const notFound = () => new AtlasApiError(404, [{ code: 'NOT_FOUND', message: 'not found' }]);

function fakeAtlas(state: State, key: string): ConfigHttp {
  const platform = key.startsWith('psk_');
  const record = (method: string, path: string, body: unknown) => state.writes.push({ method, path, body, key });
  return {
    async get<T>(path: string): Promise<T> {
      if (platform) {
        if (path === '/v1/platform/apps') return { data: state.apps.map(({ secret: _s, ...a }) => a) } as T;
        throw notFound();
      }
      if (state.mint && key === PROV_SK && path === '/v1/instance') return { id: 'ins_1', publishable_key: 'pk_test_1', frontend_api_host: 'acme-fapi.atlas.test', auth_config: { strictRequestBodies: true }, auth_config_resolved: { strategies: state.instance.strategies } } as T;
      if (state.mint && key === SK && path === '/v1/whoami') return { key: { id: 'key_boot' } } as T;
      if (key !== SK && !(state.mint && key === PROV_SK)) throw new AtlasApiError(401, [{ code: 'INVALID_KEY', message: 'bad key' }]);
      switch (path) {
        case '/v1/instance':
          return {
            id: 'ins_1',
            publishable_key: 'pk_test_1',
            frontend_api_host: 'acme-fapi.atlas.test',
            issuer: state.instance.issuer,
            auth_config: state.instance.strict === undefined ? {} : { strictRequestBodies: state.instance.strict },
            // As the server does: resolving turns "never set" into false.
            auth_config_resolved: { strategies: state.instance.strategies, strictRequestBodies: state.instance.strict ?? false },
          } as T;
        case '/v1/messaging_providers/email/managed':
          if (!state.managed) throw notFound();
          return state.managed as T;
        case '/v1/messaging_providers':
          return { email: state.emailProvider } as T;
        case '/v1/messaging_providers/email/development':
          if (state.emailProvider?.mode !== 'development') throw notFound();
          return { from_address: 'onboarding@resend.dev', active: true } as T;
        case '/v1/domains':
          return { data: state.domains } as T;
        case '/v1/oauth_clients':
          return { data: state.clients } as T;
        case '/v1/webhook_endpoints':
          return { data: state.hooks } as T;
        case '/v1/instance/preflight':
          return { ok: !state.findings.some((f) => f.severity === 'error'), findings: state.findings } as T;
        case '/v1/integration-health':
        case '/v1/integration-health?only=webhooks&probe=false': {
          const checks = state.findings.map((f) => ({ id: f.code, ok: f.severity === 'info' ? null : false, severity: f.severity, detail: f.message, fix: f.fix, source: 'preflight' }));
          const failing = checks.filter((c) => c.ok === false).length;
          return { ok: failing === 0, checks, summary: { failing, passing: 0, unknown: checks.length - failing }, lastPath: path } as T;
        }
        case '/v1/embed?instance=ins_1&shape=button&origin=https%3A%2F%2Fshop.example':
          return { tenant: { policy: 'script-src https://atlasauth.net', sources: {}, originAllowed: false } } as T;
      }
      throw notFound();
    },
    async post<T>(path: string, body: unknown): Promise<T> {
    if (path.includes('dry_run=true')) return {} as T; // pre-flight validates only
   
      record('POST', path, body);
      const b = (body ?? {}) as Record<string, unknown>;
      if (platform && path === '/v1/platform/apps') {
        const app = { id: 'ins_1', name: b.name, environment: b.environment, publishable_key: 'pk_test_1', frontend_api_host: 'acme-fapi.atlas.test', secret: SK };
        state.apps.push(app);
        if (b.create_development_sibling === true) {
          const sibling = { id: 'ins_dev', name: b.name, environment: 'development', publishable_key: 'pk_test_dev', frontend_api_host: 'acme-dev.atlas.test', secret: DEV_SK };
          state.apps.push(sibling);
          return { ...app, sibling_instance: sibling } as T;
        }
        return app as T;
      }
      if (platform && path === '/v1/platform/apps/ins_1/rotate_secret') {
        state.rotations++;
        return { secret: SK, previous_keys_expire_at: 1_900_000_000_000 } as T;
      }
      if (state.mint && path === '/v1/secret_keys') return { id: `key_${String(b.preset)}`, secret: b.preset === 'provisioning' ? PROV_SK : RUNTIME_SK } as T;
      if (path === '/v1/messaging_providers/email/managed') {
        if ((b.config as { api_key?: string } | undefined)?.api_key !== PROVIDER_KEY) {
          throw new AtlasApiError(422, [{ code: 'VALIDATION_FAILED', message: 'key', param: 'config.api_key' }]);
        }
        state.emailProvider = { id: 'msgp_1', mode: 'managed_domain' };
        state.managed = {
          from_address: b.from_address as string,
          verified: false,
          records: [{ type: 'TXT', name: 'resend._domainkey.mail.acme.example', value: 'p=MIGf' }],
        };
        return state.managed as T;
      }
      if (path === '/v1/messaging_providers/email/development') {
        const viaKey = (b.config as { api_key?: string } | undefined)?.api_key === PROVIDER_KEY;
        if (!viaKey && b.provider_id !== state.emailProvider?.id) {
          throw new AtlasApiError(422, [{ code: 'VALIDATION_FAILED', message: 'key', param: 'provider_id' }]);
        }
        state.development = true;
        state.emailProvider = { id: 'msgp_1', mode: 'development' };
        return { from_address: 'onboarding@resend.dev', active: true, note: 'Resend only delivers to your account address.' } as T;
      }
      if (path === '/v1/domains') {
        const d = { host: b.host, cname_target: 'cname.atlas.test', status: 'pending', live: false };
        state.domains.push(d);
        return d as T;
      }
      if (path === '/v1/oauth_clients') {
        const c = { id: 'oc_1', client_id: 'client_abc', name: b.name as string, redirect_uris: b.redirect_uris as string[] };
        state.clients.push(c);
        return { ...c, client_secret: CLIENT_SECRET } as T;
      }
      if (path === '/v1/oauth_clients/oc_1/rotate_secret') {
        const overlap = b.overlap_seconds as number | undefined;
        return {
          id: 'oc_1',
          client_id: 'client_abc',
          client_secret: 'oacs_rotated_secret_0002',
          previous_secret_expires_at: overlap === 0 ? null : 1_800_000_000_000,
        } as T;
      }
      if (path === '/v1/webhook_endpoints') {
        const h = { id: 'whe_1', url: b.url as string };
        state.hooks.push(h);
        return { ...h, secret: WEBHOOK_SECRET } as T;
      }
      return {} as T;
    },
    async put<T>(path: string, body: unknown): Promise<T> {
    if (path.includes('dry_run=true')) return {} as T; // pre-flight validates only
   
      record('PUT', path, body);
      return {} as T;
    },
    async patch<T>(path: string, body: unknown): Promise<T> {
    if (path.includes('dry_run=true')) return {} as T; // pre-flight validates only
   
      record('PATCH', path, body);
      if (path === '/v1/instance') {
        const sent = (body as { auth_config: { strategies?: Record<string, boolean>; strictRequestBodies?: boolean } }).auth_config;
        const st = sent.strategies;
        if (sent.strictRequestBodies !== undefined) state.instance.strict = sent.strictRequestBodies;
        // The server accepts email methods without a sender and reports them as inactive.
        Object.assign(state.instance.strategies, st);
        const canSend = state.development || state.managed?.verified;
        const inactive = canSend
          ? []
          : (['emailCode', 'emailLink'] as const)
              .filter((k) => state.instance.strategies[k])
              .map((k) => ({ method: k === 'emailCode' ? 'email_code' : 'email_link', reason: 'email_provider_required' }));
        return { inactive_methods: inactive } as T;
      }
      if (path === '/v1/oauth_clients/oc_1') {
        const b = body as { redirect_uris?: string[]; backchannel_logout_uri?: string };
        if (b.redirect_uris) state.clients[0]!.redirect_uris = b.redirect_uris;
        if (b.backchannel_logout_uri) (state.clients[0] as Record<string, unknown>).backchannel_logout_uri = b.backchannel_logout_uri;
      }
      return {} as T;
    },
    async delete(path: string): Promise<void> {
    if (path.includes('dry_run=true')) return;
   
      record('DELETE', path, undefined);
    },
  };
}

let home: string;
let state: State;

function ctxWith(io: CaptureIO, extra: Partial<RunContext> = {}): RunContext {
  return {
    io,
    env: { XDG_CONFIG_HOME: home, ATLAS_PLATFORM_KEY: 'psk_test_platform', ATLAS_API_URL: 'https://api.atlas.test' },
    config: new MemoryConfigStore(),
    prompt: { text: async () => 'y', secret: async () => '' },
    makeClient: () => ({}) as ManagementClient,
    makeHttp: ({ secretKey }) => fakeAtlas(state, secretKey),
    readFile: (path) => readFileSync(path, 'utf8'),
    ...extra,
  };
}

const mode = (p: string) => statSync(p).mode & 0o777;
const noSecrets = (io: CaptureIO) => {
  const all = `${io.stdout()}\n${io.stderr()}`;
  for (const s of SECRETS) expect(all).not.toContain(s);
};

let keyFile: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'atlas-cli-init-'));
  state = fresh();
  keyFile = join(home, 'resend.key');
  writeFileSync(keyFile, `RESEND_API_KEY=${PROVIDER_KEY}\n`, { mode: 0o600 });
});
afterEach(() => {
  rmSync(home, { recursive: true, force: true });
});

const INIT_BASE = [
  'init',
  '--product', 'acme',
  '--domain', 'acme.example',
  '--strategies', 'password,email_code,passkey',
  '--client-redirect', 'https://app.acme.example/callback',
  '--webhook-url', 'https://app.acme.example/hooks/atlas',
  '--yes',
];
const INIT = () => [...INIT_BASE, '--email-provider', 'resend', '--email-key-file', keyFile];

describe('atlas init: secret layouts and strict bodies', () => {
  const BASE = ['init', '--product', 'acme', '--allow-no-email', '--yes'];

  it('--with-dev creates the sibling and keeps each key in its own folder', async () => {
    const io = captureIO();
    expect(await run([...BASE, '--with-dev'], ctxWith(io))).toBe(0);
    noSecrets(io);
    expect(state.writes.find((w) => w.path === '/v1/platform/apps')?.body).toMatchObject({ create_development_sibling: true });
    const dir = join(home, 'acme');
    expect(readFileSync(join(dir, 'production', 'atlas.env'), 'utf8')).toContain(`ATLAS_SECRET_KEY=${SK}`);
    expect(readFileSync(join(dir, 'production', 'atlas.env'), 'utf8')).toContain('Use it in production only');
    expect(readFileSync(join(dir, 'development', 'atlas.env'), 'utf8')).toContain(`ATLAS_SECRET_KEY=${DEV_SK}`);
    expect(mode(join(dir, 'development', 'atlas.env'))).toBe(0o600);
    expect(existsSync(join(dir, 'production.env'))).toBe(false);
    const manifest = JSON.parse(readFileSync(join(dir, 'atlas.json'), 'utf8'));
    expect(manifest.instances.development.instance_id).toBe('ins_dev');
    expect(manifest.instances.production.secret_file).toBe(join(dir, 'production', 'atlas.env'));

    // Readers go through the manifest, so the new layout works for them.
    const pre = captureIO();
    expect(await run(['preflight', '--product', 'acme'], ctxWith(pre))).toBe(0);
    // And a re-run finds the key where it put it.
    expect(await run([...BASE, '--with-dev'], ctxWith(captureIO()))).toBe(0);
  });

  it('--with-dev on an app with a flat key file leaves that file where it is', async () => {
    const dir = join(home, 'acme');
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(join(dir, 'production.env'), `ATLAS_SECRET_KEY=${SK}\n`, { mode: 0o600 });
    state.apps.push({ id: 'ins_1', name: 'acme', environment: 'production', publishable_key: 'pk_test_1', frontend_api_host: null });
    expect(await run([...BASE, '--with-dev'], ctxWith(captureIO()))).toBe(0);
    expect(existsSync(join(dir, 'production.env'))).toBe(true);
    expect(existsSync(join(dir, 'production', 'atlas.env'))).toBe(false);
    expect(state.writes.filter((w) => w.path === '/v1/platform/apps').at(-1)?.body).toMatchObject({ environment: 'development' });
  });

  describe('each environment in its own folder', () => {
    const DEV = ['init', '--product', 'acme', '--instance-env', 'development', '--yes'];
    const dir = () => join(home, 'acme');
    /** What an older version left: a flat key for this environment, with its app. */
    const flat = (env: string, key: string) => {
      mkdirSync(dir(), { recursive: true, mode: 0o700 });
      writeFileSync(join(dir(), `${env}.env`), `ATLAS_SECRET_KEY=${key}\n`, { mode: 0o600 });
      state.apps.push({ id: `ins_${env}`, name: 'acme', environment: env, publishable_key: `pk_test_${env}`, frontend_api_host: null });
    };
    const scan = async () => run(['doctor', '--scan-dir', dir()], ctxWith(captureIO()));

    it.each([
      ['production first', BASE, DEV],
      ['development first', DEV, BASE],
    ])('%s: both are in their own folder, says so, and doctor --scan-dir exits 0', async (_name, first, second) => {
      const io = captureIO();
      expect(await run(first, ctxWith(io))).toBe(0);
      noSecrets(io);
      expect(io.stdout()).toContain('one folder per environment');
      expect(await run(second, ctxWith(captureIO()))).toBe(0);
      for (const env of ['production', 'development']) {
        expect(mode(join(dir(), env, 'atlas.env'))).toBe(0o600);
        expect(existsSync(join(dir(), `${env}.env`))).toBe(false);
        expect(JSON.parse(readFileSync(join(dir(), 'atlas.json'), 'utf8')).instances[env].secret_file).toBe(join(dir(), env, 'atlas.env'));
      }
      expect(await scan()).toBe(0);
    });

    it('atlas env reads each environment from its folder', async () => {
      expect(await run(BASE, ctxWith(captureIO()))).toBe(0);
      expect(await run(DEV, ctxWith(captureIO()))).toBe(0);
      for (const env of ['production', 'development']) {
        const io = captureIO();
        expect(await run(['env', '--product', 'acme', '--instance-env', env, '--format', 'dotenv'], ctxWith(io))).toBe(0);
        expect(io.stdout()).toContain(`ATLAS_SECRET_KEY_FILE=${join(dir(), env, 'atlas.env')}`);
      }
    });

    it('a re-run neither moves anything nor repeats the line', async () => {
      expect(await run(BASE, ctxWith(captureIO()))).toBe(0);
      const again = captureIO();
      expect(await run(BASE, ctxWith(again))).toBe(0);
      expect(again.stdout()).not.toContain('one folder per environment');
      expect(existsSync(join(dir(), 'production.env'))).toBe(false);
    });

    it('an existing flat file is not moved or overwritten; the new environment says so, and doctor reports the two', async () => {
      flat('production', SK);
      const before = readFileSync(join(dir(), 'production.env'), 'utf8');
      const io = captureIO();
      expect(await run(DEV, ctxWith(io))).toBe(0);
      noSecrets(io);
      expect(readFileSync(join(dir(), 'production.env'), 'utf8')).toBe(before);
      expect(existsSync(join(dir(), 'production', 'atlas.env'))).toBe(false);
      expect(existsSync(join(dir(), 'development', 'atlas.env'))).toBe(true);
      expect(io.stdout()).toContain(`already holds another environment's key, so the development files go in ${join(dir(), 'development')}`);
      expect(io.stdout()).toContain('atlas doctor --scan-dir');
    });

    it('a flat file for the same environment keeps its layout, even beside the other one', async () => {
      flat('production', SK);
      writeFileSync(join(dir(), 'development.env'), `ATLAS_SECRET_KEY=${DEV_SK}\n`, { mode: 0o600 });
      const io = captureIO();
      expect(await run(BASE, ctxWith(io))).toBe(0);
      expect(io.stdout()).not.toContain('already holds');
      expect(existsSync(join(dir(), 'production'))).toBe(false);
    });

    it('moving a flat key into its folder and re-running repairs the manifest', async () => {
      flat('production', SK);
      expect(await run(BASE, ctxWith(captureIO()))).toBe(0);
      mkdirSync(join(dir(), 'production'), { mode: 0o700 });
      renameSync(join(dir(), 'production.env'), join(dir(), 'production', 'atlas.env'));
      expect(await run(BASE, ctxWith(captureIO()))).toBe(0);
      expect(JSON.parse(readFileSync(join(dir(), 'atlas.json'), 'utf8')).instances.production.secret_file).toBe(join(dir(), 'production', 'atlas.env'));
    });

    it('--json stays valid: the line goes to stderr', async () => {
      const io = captureIO();
      expect(await run([...DEV, '--json'], ctxWith(io))).toBe(0);
      expect(JSON.parse(io.stdout()).secret_file).toBe(join(home, 'acme', 'development', 'atlas.env'));
      expect(io.stderr()).toContain('one folder per environment');
    });
  });

  it('--with-dev is refused for a development app', async () => {
    const io = captureIO();
    expect(await run([...BASE, '--with-dev', '--instance-env', 'development'], ctxWith(io))).toBe(1);
    expect(io.stderr()).toContain('--with-dev');
  });

  it('--no-env-files without --json refuses, names the paths and changes nothing', async () => {
    const io = captureIO();
    expect(await run([...BASE, '--no-env-files'], ctxWith(io))).toBe(1);
    expect(io.stderr()).toContain('needs --json');
    expect(io.stderr()).toContain(join(home, 'acme', 'production', 'atlas.env'));
    expect(state.writes).toEqual([]);
  });

  it('--no-env-files --json hands the secret over once on stdout and writes no secret file', async () => {
    const io = captureIO();
    expect(await run([...BASE, '--no-env-files', '--json'], ctxWith(io))).toBe(0);
    expect(JSON.parse(io.stdout()).secrets.production.ATLAS_SECRET_KEY).toBe(SK);
    expect(io.stderr()).not.toContain(SK);
    expect(existsSync(join(home, 'acme', 'production', 'atlas.env'))).toBe(false);
  });

  it('turns strict bodies on once, and leaves an opted-out instance alone', async () => {
    const strictWrites = () => state.writes.filter((w) => (w.body as { auth_config?: { strictRequestBodies?: boolean } })?.auth_config?.strictRequestBodies === true);
    expect(await run(BASE, ctxWith(captureIO()))).toBe(0);
    expect(strictWrites()).toHaveLength(1);
    expect(await run(BASE, ctxWith(captureIO()))).toBe(0);
    expect(strictWrites()).toHaveLength(1);

    state = fresh();
    state.instance.strict = false;
    rmSync(join(home, 'acme'), { recursive: true, force: true });
    const io = captureIO();
    expect(await run(BASE, ctxWith(io))).toBe(0);
    expect(strictWrites()).toHaveLength(0);
    expect(io.stdout()).toContain('opted out');
  });

  it('never flips an existing lenient instance to strict', async () => {
    const strictWrites = () => state.writes.filter((w) => (w.body as { auth_config?: { strictRequestBodies?: boolean } })?.auth_config?.strictRequestBodies === true);
    expect(await run(BASE, ctxWith(captureIO()))).toBe(0);
    // Pretend the instance predates strict bodies: the app exists, the setting was never written.
    state.instance.strict = undefined;
    state.writes = [];
    const io = captureIO();
    expect(await run(BASE, ctxWith(io))).toBe(0);
    expect(strictWrites()).toHaveLength(0);
    expect(io.stdout()).toContain('lenient_instance');
  });
});

describe('atlas init --next', () => {
  it('writes the yaml, both routes and a labelled .env.example, without a key', async () => {
    const io = captureIO();
    expect(await run(['init', '--next', '--mount', '/atlas', '--dir', home], { ...ctxWith(io), env: {} })).toBe(0);
    const route = readFileSync(join(home, 'app', 'atlas', '[[...path]]', 'route.ts'), 'utf8');
    expect(route).toContain("createMountHandler({ basePath: '/atlas' })");
    expect(route).toContain("from '@atlasauth/nextjs/server'");
    expect(readFileSync(join(home, 'app', '.well-known', 'atlas-verify', '[token]', 'route.ts'), 'utf8')).toContain('createVerifyHandler()');
    const env = readFileSync(join(home, '.env.example'), 'utf8');
    expect(env.indexOf('NEXT_PUBLIC_ATLAS_PUBLISHABLE_KEY')).toBeLessThan(env.indexOf('Runtime only'));
    expect(env.indexOf('Runtime only')).toBeLessThan(env.indexOf('ATLAS_SECRET_KEY'));
    expect(state.writes).toEqual([]);
  });

  it('the yaml it writes passes the unknown-key check', async () => {
    await run(['init', '--next', '--dir', home], { ...ctxWith(captureIO()), env: {} });
    const io = captureIO();
    const code = await run(['plan', join(home, 'atlas.yaml')], {
      ...ctxWith(io),
      env: { ATLAS_SECRET_KEY: SK, APP_ORIGIN: 'https://app.example.com' },
    });
    expect(io.stderr()).not.toContain('Unknown key');
    expect(code).toBe(0);
  });

  it('uses src/app when that is where the app is', async () => {
    mkdirSync(join(home, 'src', 'app'), { recursive: true });
    await run(['init', '--next', '--dir', home], { ...ctxWith(captureIO()), env: {} });
    expect(existsSync(join(home, 'src', 'app', 'atlas', '[[...path]]', 'route.ts'))).toBe(true);
  });

  it('refuses an underscore mount the App Router cannot serve', async () => {
    const io = captureIO();
    expect(await run(['init', '--next', '--mount', '/__atlas', '--dir', home], { ...ctxWith(io), env: {} })).toBe(1);
    expect(io.stderr()).toContain("none starting with '_'");
  });

  it('refuses to overwrite an existing file before writing anything, unless --force', async () => {
    writeFileSync(join(home, 'atlas.yaml'), 'mine\n');
    const io = captureIO();
    expect(await run(['init', '--next', '--dir', home], { ...ctxWith(io), env: {} })).toBe(1);
    expect(existsSync(join(home, '.env.example'))).toBe(false);
    expect(readFileSync(join(home, 'atlas.yaml'), 'utf8')).toBe('mine\n');
    expect(await run(['init', '--next', '--dir', home, '--force'], { ...ctxWith(captureIO()), env: {} })).toBe(0);
    expect(readFileSync(join(home, 'atlas.yaml'), 'utf8')).not.toBe('mine\n');
  });
});

describe('atlas init: scoped keys and email', () => {
  const ARGS = ['init', '--product', 'acme', '--allow-no-email', '--yes'];

  it('mints an app-runtime key and a separate provisioning key, then revokes the all-scope one', async () => {
    state.mint = true;
    const io = captureIO();
    expect(await run(ARGS, ctxWith(io))).toBe(0);
    noSecrets(io);
    const dir = join(home, 'acme', 'production');
    expect(readFileSync(join(dir, 'atlas.env'), 'utf8')).toContain(`ATLAS_SECRET_KEY=${RUNTIME_SK}`);
    expect(readFileSync(join(dir, 'provisioning.env'), 'utf8')).toContain(`ATLAS_PROVISIONING_KEY=${PROV_SK}`);
    expect(mode(join(dir, 'provisioning.env'))).toBe(0o600);
    const minted = state.writes.filter((w) => w.path === '/v1/secret_keys').map((w) => (w.body as { preset: string }).preset);
    expect(minted).toEqual(['app-runtime', 'provisioning']);
    // The API refuses scopes alongside a preset.
    for (const w of state.writes.filter((x) => x.path === '/v1/secret_keys')) expect(w.body).not.toHaveProperty('scopes');
    expect(state.writes).toContainEqual({ method: 'POST', path: '/v1/secret_keys/key_boot/revoke', body: {}, key: PROV_SK });
    // A re-run configures with the provisioning key and mints nothing.
    state.writes.length = 0;
    expect(await run(ARGS, ctxWith(captureIO()))).toBe(0);
    expect(state.writes.filter((w) => w.path === '/v1/secret_keys')).toEqual([]);
  });

  it('--key-preset app-runtime,operator,end-user-pools also mints those keys, before the all-scope key is revoked', async () => {
    state.mint = true;
    const io = captureIO();
    expect(await run([...ARGS, '--key-preset', 'app-runtime,operator,end-user-pools,oauth-apps'], ctxWith(io))).toBe(0);
    noSecrets(io);
    const dir = join(home, 'acme', 'production');
    expect(readFileSync(join(dir, 'operator.env'), 'utf8')).toContain('ATLAS_OPERATOR_KEY=');
    expect(readFileSync(join(dir, 'end-user-pools.env'), 'utf8')).toContain('ATLAS_END_USER_POOLS_KEY=');
    expect(readFileSync(join(dir, 'oauth-apps.env'), 'utf8')).toContain('ATLAS_OAUTH_APPS_KEY=');
    expect(mode(join(dir, 'operator.env'))).toBe(0o600);
    const minted = state.writes.filter((w) => w.path === '/v1/secret_keys').map((w) => (w.body as { preset: string }).preset);
    expect(minted).toEqual(['app-runtime', 'provisioning', 'operator', 'end-user-pools', 'oauth-apps']);
    const revoke = state.writes.findIndex((w) => w.path === '/v1/secret_keys/key_boot/revoke');
    expect(revoke).toBeGreaterThan(state.writes.findIndex((w) => (w.body as { preset?: string })?.preset === 'end-user-pools'));
    const bad = captureIO();
    expect(await run([...ARGS, '--key-preset', 'app-runtime,bogus'], ctxWith(bad))).toBe(1);
    expect(bad.stderr()).toContain('operator and end-user-pools');
  });

  it('--email-provider hermetica sets the provider directly with --email-from; managed is refused for it', async () => {
    const io = captureIO();
    expect(await run([...ARGS, '--email-provider', 'hermetica', '--email-from', 'login@acme.example', '--email-key-file', keyFile], ctxWith(io))).toBe(0);
    expect(state.writes).toContainEqual(expect.objectContaining({ method: 'PUT', path: '/v1/messaging_providers/email', body: { transport: 'hermetica', config: { api_key: PROVIDER_KEY }, from_address: 'login@acme.example' } }));
    noSecrets(io);
    const bad = captureIO();
    expect(await run([...ARGS, '--email', 'managed', '--domain', 'acme.example', '--email-provider', 'hermetica', '--email-key-file', keyFile], ctxWith(bad))).toBe(1);
    expect(bad.stderr()).toContain('set directly');
  });

  it('--key-preset all keeps the all-scope key and mints nothing', async () => {
    state.mint = true;
    expect(await run([...ARGS, '--key-preset', 'all'], ctxWith(captureIO()))).toBe(0);
    expect(readFileSync(join(home, 'acme', 'production', 'atlas.env'), 'utf8')).toContain(`ATLAS_SECRET_KEY=${SK}`);
    expect(state.writes.filter((w) => w.path === '/v1/secret_keys')).toEqual([]);
  });

  it('production with no email transport is refused, naming the flags and the yaml; --allow-no-email proceeds', async () => {
    const io = captureIO();
    expect(await run(['init', '--product', 'acme', '--yes'], ctxWith(io))).toBe(1);
    expect(io.stderr()).toContain('--email managed --domain');
    expect(io.stderr()).toContain('--allow-no-email');
    expect(io.stderr()).toContain('--email-provider brevo --email-from');
    expect(io.stderr()).toContain('PUT /v1/messaging_providers/email {"transport":"brevo"');
    expect(state.writes).toEqual([]);
  });

  it('--backchannel without --client-redirect says why and prints a command', async () => {
    const io = captureIO();
    expect(await run(['init', '--product', 'acme', '--allow-no-email', '--backchannel', 'https://app.example.com/atlas/backchannel'], ctxWith(io))).toBe(1);
    expect(io.stderr()).toContain('OAuth client');
    expect(io.stderr()).toContain('--client-redirect https://app.example.com/atlas/callback');
    expect(state.writes).toEqual([]);
  });

  it('--allow-no-email ends with the email reminder', async () => {
    const io = captureIO();
    expect(await run(['init', '--product', 'acme', '--allow-no-email', '--yes'], ctxWith(io))).toBe(0);
    expect(io.stdout()).toContain('Reminder: this instance has no email transport yet');
  });

  it('--email omitted on a terminal asks for the email mode, naming the methods that need it', async () => {
    const asked: string[] = [];
    const io = captureIO();
    const c = ctxWith(io, {
      tty: { stdin: true, stdout: true },
      prompt: { text: async (q: string) => (asked.push(q), 'development'), secret: async () => '' },
    });
    // The summary's own confirmation also goes through prompt.text, so it answers 'development' there too: only the first question matters.
    await run(['init', '--product', 'acme', '--instance-env', 'development', '--strategies', 'email_code'], c);
    expect(asked[0]).toContain('Email transport: managed / development / none');
    expect(asked[0]).toContain('email_code');
    expect(io.stdout()).toContain('email:      development');
  });

  it('--email omitted without a terminal announces that email is none and what is turned off', async () => {
    const io = captureIO();
    expect(await run(['init', '--product', 'acme', '--instance-env', 'development', '--strategies', 'email_code,password', '--yes'], ctxWith(io, { tty: { stdin: false, stdout: false } }))).toBe(0);
    expect(io.stdout()).toContain('!! --email not given, so email is none and email_code is turned off.');
    expect(io.stdout()).toContain('--email managed --domain');
  });

  it('never revokes a key on a re-run or for an existing app', async () => {
    state.mint = true;
    expect(await run(ARGS, ctxWith(captureIO()))).toBe(0);
    state.writes.length = 0;
    expect(await run(ARGS, ctxWith(captureIO()))).toBe(0);
    expect(state.writes.filter((w) => w.path.endsWith('/revoke'))).toEqual([]);
    // An existing app with its key file gone and --rotate-secret: the rotated key stays all-scope, nothing is minted or revoked.
    rmSync(join(home, 'acme'), { recursive: true, force: true });
    expect(await run([...ARGS, '--rotate-secret'], ctxWith(captureIO()))).toBe(0);
    expect(state.writes.filter((w) => w.path === '/v1/secret_keys' || w.path.endsWith('/revoke'))).toEqual([]);
  });

  it('development with no email transport warns which methods will not be offered', async () => {
    const io = captureIO();
    expect(await run(['init', '--product', 'acme', '--instance-env', 'development', '--strategies', 'email_code', '--yes'], ctxWith(io))).toBe(0);
    const out = io.stdout();
    expect(out).toContain('!! WARNING: this instance has no email transport.');
    expect(out).toContain('email_code');
    expect(out).toContain('development instances: --email development');
    expect(out).toContain('email_provider:');
  });
});

describe('atlas init', () => {
  it('creates app, email, domain, client and webhook; writes every secret to a 0600 file and prints none', async () => {
    const io = captureIO();
    expect(await run(INIT(), ctxWith(io))).toBe(0);
    noSecrets(io);

    const dir = join(home, 'acme');
    expect(mode(dir)).toBe(0o700);
    expect(mode(join(dir, 'production'))).toBe(0o700);
    expect(mode(join(dir, 'production', 'atlas.env'))).toBe(0o600);
    expect(readFileSync(join(dir, 'production', 'atlas.env'), 'utf8')).toContain(`ATLAS_SECRET_KEY=${SK}`);
    expect(readFileSync(join(dir, 'production', 'oauth-client.env'), 'utf8')).toContain(`ATLAS_CLIENT_SECRET=${CLIENT_SECRET}`);
    expect(mode(join(dir, 'production', 'oauth-client.env'))).toBe(0o600);
    expect(readFileSync(join(dir, 'production', 'webhook.env'), 'utf8')).toContain(`ATLAS_WEBHOOK_SECRET=${WEBHOOK_SECRET}`);

    // The app is created without a sibling, with the redirect origin allowed.
    expect(state.writes.find((w) => w.path === '/v1/platform/apps')?.body).toMatchObject({
      name: 'acme',
      environment: 'production',
      create_development_sibling: false,
      allowed_origins: ['https://app.acme.example'],
    });
    // Managed email from mail.<domain> on the customer's own key (read from the file), records printed.
    expect(state.managed?.from_address).toBe('noreply@mail.acme.example');
    expect(state.writes.find((w) => w.path === '/v1/messaging_providers/email/managed')?.body).toMatchObject({
      transport: 'resend',
      config: { api_key: PROVIDER_KEY },
    });
    expect(io.stdout()).toContain('resend._domainkey.mail.acme.example');
    expect(io.stdout()).toContain('CNAME auth.acme.example → cname.atlas.test');
    // Every method is switched on; email code is reported as not offered until the sender is ready.
    expect(state.instance.strategies).toMatchObject({ password: true, passkey: true, emailCode: true });
    expect(io.stdout()).toMatch(/Not offered to users yet.*email_code/);
    expect(state.clients[0]).toMatchObject({ name: 'acme (production)', redirect_uris: ['https://app.acme.example/callback'] });
    expect(state.writes.find((w) => w.path === '/v1/oauth_clients')?.body).toMatchObject({ first_party: true });

    // Summary: public values only; issuer derived from the Frontend API host when the API has none.
    expect(io.stdout()).toContain('pk_test_1');
    expect(io.stdout()).toContain('Issuer:            https://acme-fapi.atlas.test');
    const manifest = JSON.parse(readFileSync(join(dir, 'atlas.json'), 'utf8'));
    expect(manifest.instances.production).toMatchObject({
      instance_id: 'ins_1',
      publishable_key: 'pk_test_1',
      issuer: 'https://acme-fapi.atlas.test',
      discovery_url: 'https://acme-fapi.atlas.test/.well-known/openid-configuration',
      oauth_client: { client_id: 'client_abc' },
    });
    expect(JSON.stringify(manifest)).not.toContain(SK);
  });

  it('is idempotent: a re-run finds everything and only fills gaps', async () => {
    expect(await run(INIT(), ctxWith(captureIO()))).toBe(0);
    const writesAfterFirst = state.writes.length;
    state.instance.issuer = 'https://auth.acme.example';

    const io = captureIO();
    const again = [...INIT(), '--client-redirect', 'https://app.acme.example/callback2'];
    expect(await run(again, ctxWith(io))).toBe(0);
    noSecrets(io);
    const second = state.writes.slice(writesAfterFirst);
    // No new app, managed domain, custom domain, client or webhook.
    expect(second.filter((w) => w.method === 'POST')).toEqual([]);
    // Only the missing redirect URI is added.
    expect(second).toEqual([
      expect.objectContaining({
        method: 'PATCH',
        path: '/v1/oauth_clients/oc_1',
        body: { redirect_uris: ['https://app.acme.example/callback', 'https://app.acme.example/callback2'] },
      }),
    ]);
    expect(io.stdout()).toContain('Found app ins_1');
    // The issuer the API returns wins over the derived one.
    expect(io.stdout()).toContain('Issuer:            https://auth.acme.example');
  });

  // ATL-D14 --backchannel sets the client's back-channel logout URI (create, then patch on a re-run).
  it('sets the back-channel logout URI with --backchannel', async () => {
    const io = captureIO();
    expect(await run([...INIT(), '--backchannel', 'https://app.acme.example/auth/backchannel-logout'], ctxWith(io))).toBe(0);
    expect(state.writes.find((w) => w.path === '/v1/oauth_clients')?.body).toMatchObject({
      backchannel_logout_uri: 'https://app.acme.example/auth/backchannel-logout',
    });
    expect(io.stdout()).toContain('nextBackchannelLogout');
    const again = captureIO();
    expect(await run([...INIT(), '--backchannel', 'https://app.acme.example/bcl2'], ctxWith(again))).toBe(0);
    expect(state.writes.at(-1)).toMatchObject({ method: 'PATCH', path: '/v1/oauth_clients/oc_1', body: { backchannel_logout_uri: 'https://app.acme.example/bcl2' } });
    expect(await run(['init', '--product', 'acme', '--backchannel', 'http://evil.example/x', '--yes'], ctxWith(captureIO()))).toBe(1);
  });

  it('refuses to create a secret over an existing, different file unless --force', async () => {
    const dir = join(home, 'acme');
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'production.env'), 'ATLAS_SECRET_KEY=sk_test_someone_elses\n');
    const io = captureIO();
    expect(await run(INIT(), ctxWith(io))).toBe(1);
    expect(io.stderr()).toContain('already exists');
    expect(state.apps).toHaveLength(0);
    expect(readFileSync(join(dir, 'production.env'), 'utf8')).toContain('sk_test_someone_elses');

    expect(await run([...INIT(), '--force'], ctxWith(captureIO()))).toBe(0);
    expect(readFileSync(join(dir, 'production.env'), 'utf8')).toContain(SK);
  });

  it('an existing app whose secret file is gone needs --rotate-secret', async () => {
    state.apps.push({ id: 'ins_1', name: 'acme', environment: 'production', publishable_key: 'pk_test_1', frontend_api_host: null });
    const io = captureIO();
    expect(await run(['init', '--product', 'acme', '--allow-no-email', '--yes'], ctxWith(io))).toBe(1);
    expect(io.stderr()).toContain('--rotate-secret');

    const io2 = captureIO();
    expect(await run(['init', '--product', 'acme', '--allow-no-email', '--yes', '--rotate-secret'], ctxWith(io2))).toBe(0);
    expect(state.rotations).toBe(1);
    noSecrets(io2);
    expect(readFileSync(join(home, 'acme', 'production', 'atlas.env'), 'utf8')).toContain(SK);
  });

  it('uses the development sender with the customer key (read from stdin), and turns on email code', async () => {
    const io = captureIO();
    const reads: string[] = [];
    const ctx = ctxWith(io, {
      readFile: (path) => {
        reads.push(path);
        return `${PROVIDER_KEY}\n`;
      },
    });
    const code = await run(
      ['init', '--product', 'acme', '--instance-env', 'development', '--email', 'development', '--email-provider', 'resend', '--email-key-file', '-', '--strategies', 'email_code', '--yes'],
      ctx,
    );
    expect(code).toBe(0);
    expect(reads).toEqual(['/dev/stdin']);
    noSecrets(io);
    expect(state.development).toBe(true);
    expect(state.instance.strategies.emailCode).toBe(true);
    expect(io.stdout()).toContain('onboarding@resend.dev');
    expect(readFileSync(join(home, 'acme', 'development', 'atlas.env'), 'utf8')).toContain(SK);

    // A re-run without the key reuses the provider already in development mode.
    const again = captureIO();
    expect(
      await run(['init', '--product', 'acme', '--instance-env', 'development', '--email', 'development', '--yes'], ctxWith(again)),
    ).toBe(0);
  });

  it('managed or development email without a key says how to pass one; the key is never an argv flag', async () => {
    const io = captureIO();
    expect(await run([...INIT_BASE], ctxWith(io))).toBe(1);
    expect(io.stderr()).toContain('--email-key-file');
    const bad = captureIO();
    expect(await run(['init', '--product', 'acme', '--email-provider', 'ses', '--yes'], ctxWith(bad))).toBe(1);
    const argv = captureIO();
    expect(await run(['init', '--product', 'acme', '--email-key', PROVIDER_KEY, '--yes'], ctxWith(argv))).toBe(1);
    expect(argv.stderr()).toMatch(/Unknown option/);
  });

  it('validates its flags and needs a platform key', async () => {
    const io = captureIO();
    expect(await run(['init', '--yes'], ctxWith(io))).toBe(1);
    expect(io.stderr()).toContain('--product');
    const bad = captureIO();
    expect(await run(['init', '--product', '../etc', '--yes'], ctxWith(bad))).toBe(1);
    const dev = captureIO();
    expect(await run(['init', '--product', 'acme', '--email', 'development', '--yes'], ctxWith(dev))).toBe(1);
    expect(dev.stderr()).toContain('development');
    const nokey = captureIO();
    const ctx = ctxWith(nokey);
    ctx.env = { XDG_CONFIG_HOME: home };
    expect(await run(['init', '--product', 'acme', '--allow-no-email', '--yes'], ctx)).toBe(1);
    expect(nokey.stderr()).toContain('ATLAS_PLATFORM_KEY');
  });

  it('asks before changing anything without --yes', async () => {
    const io = captureIO();
    const ctx = ctxWith(io, { prompt: { text: async () => 'n', secret: async () => '' } });
    expect(await run(['init', '--product', 'acme', '--allow-no-email'], ctx)).toBe(1);
    expect(io.stderr()).toContain('Aborted');
    expect(state.writes).toEqual([]);
  });
});

describe('atlas preflight', () => {
  const findings = [
    { severity: 'warning', code: 'email_development_sender', message: 'Dev sender in use.', fix: 'Add a domain.' },
    { severity: 'info', code: 'email_sign_in_available', message: 'Email sign-in available.', fix: 'Turn it on.' },
  ];

  it('exits 0 with only warnings, 1 with --fail-on warning, 1 on an error', async () => {
    await run(['init', '--product', 'acme', '--allow-no-email', '--yes'], ctxWith(captureIO()));
    state.findings = findings;

    const ok = captureIO();
    expect(await run(['preflight', '--product', 'acme'], ctxWith(ok))).toBe(0);
    expect(ok.stdout()).toContain('email_development_sender');
    expect(ok.stdout()).toContain('Add a domain.');

    const strict = captureIO();
    expect(await run(['preflight', '--product', 'acme', '--fail-on', 'warning'], ctxWith(strict))).toBe(1);

    state.findings = [...findings, { severity: 'error', code: 'email_provider_missing', message: 'No email.', fix: 'Add one.' }];
    const err = captureIO();
    expect(await run(['preflight', '--instance', 'ins_1'], ctxWith(err))).toBe(1);
    expect(err.stderr()).toContain('preflight failed');

    const json = captureIO();
    expect(await run(['preflight', '--product', 'acme', '--json'], ctxWith(json))).toBe(1);
    expect(JSON.parse(json.stdout()).findings).toHaveLength(3);
    expect(JSON.parse(json.stdout()).checks).toHaveLength(3);
  });

  it('an acknowledged warning is shown but does not fail --fail-on warning', async () => {
    await run(['init', '--product', 'acme', '--allow-no-email', '--yes'], ctxWith(captureIO()));
    state.findings = [{ ...findings[0]!, acknowledged: { reason: 'expected until we add a domain' } }, findings[1]!];
    const io = captureIO();
    expect(await run(['preflight', '--product', 'acme', '--fail-on', 'warning'], ctxWith(io))).toBe(0);
    expect(io.stdout()).toContain('email_development_sender: acknowledged (expected until we add a domain)');
    expect(io.stdout()).toContain('0 warning(s), 1 info, 1 acknowledged.');
  });

  it('uses ATLAS_SECRET_KEY when no project is named', async () => {
    const io = captureIO();
    const ctx = ctxWith(io);
    ctx.env = { ...ctx.env, ATLAS_SECRET_KEY: SK };
    expect(await run(['preflight'], ctx)).toBe(0);
    expect(io.stdout()).toContain('Preflight passed');
  });

  it('rejects an unknown --fail-on', async () => {
    const io = captureIO();
    expect(await run(['preflight', '--fail-on', 'info'], ctxWith(io))).toBe(1);
  });
});

describe('atlas env', () => {
  beforeEach(async () => {
    await run(INIT(), ctxWith(captureIO()));
  });

  it('dotenv: public values and *_FILE paths, never a secret', async () => {
    const io = captureIO();
    expect(await run(['env', '--product', 'acme', '--format', 'dotenv'], ctxWith(io))).toBe(0);
    noSecrets(io);
    const out = io.stdout();
    expect(out).toContain('ATLAS_PUBLISHABLE_KEY=pk_test_1');
    expect(out).toContain('ATLAS_CLIENT_ID=client_abc');
    expect(out).toContain(`ATLAS_SECRET_KEY_FILE=${join(home, 'acme', 'production', 'atlas.env')}`);
    expect(out).toContain(`ATLAS_CLIENT_SECRET_FILE=${join(home, 'acme', 'production', 'oauth-client.env')}`);
    expect(out).toContain(`ATLAS_WEBHOOK_SECRET_FILE=${join(home, 'acme', 'production', 'webhook.env')}`);
  });

  it('coolify and vercel formats reference the files', async () => {
    const c = captureIO();
    expect(await run(['env', '--product', 'acme', '--format', 'coolify'], ctxWith(c))).toBe(0);
    noSecrets(c);
    expect(c.stdout()).toContain(`ATLAS_SECRET_KEY=@${join(home, 'acme', 'production', 'atlas.env')}`);

    const v = captureIO();
    expect(await run(['env', '--product', 'acme', '--format', 'vercel'], ctxWith(v))).toBe(0);
    noSecrets(v);
    expect(v.stdout()).toContain("vercel env add ATLAS_SECRET_KEY production");
    expect(v.stdout()).toContain(join(home, 'acme', 'production', 'atlas.env'));
  });

  it('k8s: a ConfigMap of public values and kubectl commands that read the secret files', async () => {
    const io = captureIO();
    expect(await run(['env', '--product', 'acme', '--format', 'k8s'], ctxWith(io))).toBe(0);
    noSecrets(io);
    const out = io.stdout();
    expect(out).toContain('kind: ConfigMap');
    expect(out).toContain('name: acme-atlas');
    expect(out).toContain('ATLAS_PUBLISHABLE_KEY: "pk_test_1"');
    expect(out).toContain(`kubectl create secret generic acme-atlas-atlas-secret-key --from-env-file='${join(home, 'acme', 'production', 'atlas.env')}'`);
    expect(out).toContain('secretKeyRef: { name: acme-atlas-atlas-secret-key, key: ATLAS_SECRET_KEY }');
  });

  it('prints both ATLAS_API_BASE and ATLAS_API_URL', async () => {
    const io = captureIO();
    expect(await run(['env', '--product', 'acme', '--format', 'dotenv'], ctxWith(io))).toBe(0);
    expect(io.stdout()).toContain('ATLAS_API_BASE=https://api.atlas.test');
    expect(io.stdout()).toContain('ATLAS_API_URL=https://api.atlas.test');
  });

  it('ATLAS_API_BASE is honoured like ATLAS_API_URL for project commands', async () => {
    const seen: string[] = [];
    const io = captureIO();
    const c = ctxWith(io, {
      env: { XDG_CONFIG_HOME: home, ATLAS_API_BASE: 'https://base.example' },
      makeHttp: (o) => {
        seen.push(o.apiUrl);
        return fakeAtlas(state, o.secretKey);
      },
    });
    expect(await run(['preflight', '--product', 'acme'], c)).toBe(0);
    expect(seen.every((u) => u === 'https://base.example')).toBe(true);
  });

  it('needs a known product and format', async () => {
    expect(await run(['env', '--format', 'dotenv'], ctxWith(captureIO()))).toBe(1);
    expect(await run(['env', '--product', 'nope'], ctxWith(captureIO()))).toBe(1);
    expect(await run(['env', '--product', 'acme', '--format', 'yaml'], ctxWith(captureIO()))).toBe(1);
  });
});

describe('atlas client rotate', () => {
  beforeEach(async () => {
    await run(INIT(), ctxWith(captureIO()));
  });

  it('writes the new secret to the client file and prints when the old one dies', async () => {
    const io = captureIO();
    expect(await run(['client', 'rotate', 'oc_1', '--product', 'acme', '--overlap', '3600'], ctxWith(io))).toBe(0);
    expect(io.stdout()).not.toContain('oacs_rotated_secret_0002');
    const file = join(home, 'acme', 'production', 'oauth-client.env');
    expect(readFileSync(file, 'utf8')).toContain('ATLAS_CLIENT_SECRET=oacs_rotated_secret_0002');
    expect(mode(file)).toBe(0o600);
    expect(io.stdout()).toContain(new Date(1_800_000_000_000).toISOString());
    expect(state.writes.at(-1)).toMatchObject({ path: '/v1/oauth_clients/oc_1/rotate_secret', body: { overlap_seconds: 3600 } });
  });

  it('with no known client file, writes beside the key in its folder', async () => {
    const manifestFile = join(home, 'acme', 'atlas.json');
    const manifest = JSON.parse(readFileSync(manifestFile, 'utf8'));
    manifest.instances.production.oauth_client.secret_file = null;
    writeFileSync(manifestFile, JSON.stringify(manifest));
    rmSync(join(home, 'acme', 'production', 'oauth-client.env'));
    expect(await run(['client', 'rotate', 'oc_1', '--product', 'acme'], ctxWith(captureIO()))).toBe(0);
    expect(readFileSync(join(home, 'acme', 'production', 'oauth-client.env'), 'utf8')).toContain('ATLAS_CLIENT_SECRET=oacs_rotated_secret_0002');
    expect(existsSync(join(home, 'acme', 'production-oauth-client.env'))).toBe(false);
  });

  it('--now sends overlap_seconds 0 and accepts the public client_id', async () => {
    const io = captureIO();
    expect(await run(['client', 'rotate', 'client_abc', '--product', 'acme', '--now'], ctxWith(io))).toBe(0);
    expect(state.writes.at(-1)).toMatchObject({ body: { overlap_seconds: 0 } });
    expect(io.stdout()).toContain('stopped working immediately');
  });

  it('refuses --now with --overlap', async () => {
    const io = captureIO();
    expect(await run(['client', 'rotate', 'oc_1', '--product', 'acme', '--now', '--overlap', '5'], ctxWith(io))).toBe(1);
  });
});

describe('secrets written by default', () => {
  it('api-keys create writes the key to a 0600 file; --print-secret prints it with a warning', async () => {
    const create = vi.fn(async () => ({
      object: 'api_key',
      id: 'ak_1',
      subject_type: 'user',
      subject_id: 'user_1',
      name: null,
      prefix: 'ak_test_abcd',
      secret: 'ak_test_the_secret_value',
    }));
    const client = { apiKeys: { create } } as unknown as ManagementClient;
    const io = captureIO();
    const ctx = ctxWith(io, { makeClient: () => client });
    ctx.env = { ...ctx.env, ATLAS_SECRET_KEY: SK };
    expect(await run(['api-keys', 'create', '--subject-type', 'user', '--subject-id', 'user_1'], ctx)).toBe(0);
    expect(io.stdout()).not.toContain('ak_test_the_secret_value');
    const file = join(home, 'atlasauth', 'api-key-ak_1.env');
    expect(readFileSync(file, 'utf8')).toContain('ATLAS_API_KEY=ak_test_the_secret_value');
    expect(mode(file)).toBe(0o600);

    const printed = captureIO();
    const ctx2 = ctxWith(printed, { makeClient: () => client });
    ctx2.env = { ...ctx2.env, ATLAS_SECRET_KEY: SK };
    expect(
      await run(['api-keys', 'create', '--subject-type', 'user', '--subject-id', 'user_1', '--print-secret'], ctx2),
    ).toBe(0);
    expect(printed.stdout()).toContain('ak_test_the_secret_value');
    expect(printed.stderr()).toContain('warning');
  });

  it('api-keys create --key-pair writes the private key to a 0600 .p8 file, refuses to overwrite, and --out - prints it', async () => {
    const pem = '-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMG\n-----END PRIVATE KEY-----\n';
    const create = vi.fn(async () => ({ object: 'api_key', id: 'ak_kp1', key_id: 'ak_kp1', credential: 'key_pair', audience: 'ins_1', secret: null, private_key: pem }));
    const client = { apiKeys: { create } } as unknown as ManagementClient;
    const io = captureIO();
    const ctx = ctxWith(io, { makeClient: () => client });
    ctx.env = { ...ctx.env, ATLAS_SECRET_KEY: SK };
    const argv = ['api-keys', 'create', '--key-pair', '--subject-type', 'user', '--subject-id', 'user_1'];
    expect(await run(argv, ctx)).toBe(0);
    expect(create).toHaveBeenCalledWith(expect.objectContaining({ credential: 'key_pair' }));
    expect(io.stdout()).not.toContain('PRIVATE KEY');
    const file = join(home, 'atlasauth', 'api-key-ak_kp1.p8');
    expect(readFileSync(file, 'utf8')).toBe(pem);
    expect(mode(file)).toBe(0o600);

    const again = captureIO();
    const ctx2 = ctxWith(again, { makeClient: () => client });
    ctx2.env = { ...ctx2.env, ATLAS_SECRET_KEY: SK };
    expect(await run(argv, ctx2)).toBe(1);
    expect(readFileSync(file, 'utf8')).toBe(pem);

    const printed = captureIO();
    const ctx3 = ctxWith(printed, { makeClient: () => client });
    ctx3.env = { ...ctx3.env, ATLAS_SECRET_KEY: SK };
    expect(await run([...argv, '--out', '-'], ctx3)).toBe(0);
    expect(printed.stdout()).toContain('BEGIN PRIVATE KEY');
  });

  it('api-keys sign-assertion prints a JWT the public key verifies', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const keyFile = join(home, 'test-key.p8');
    writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }) as string);
    const io = captureIO();
    expect(await run(['api-keys', 'sign-assertion', '--key', keyFile, '--key-id', 'ak_kp1', '--audience', 'https://api.example.com', '--ttl', '120', '--scope', 'a b'], ctxWith(io))).toBe(0);
    const [h, c, sig] = io.stdout().trim().split('.') as [string, string, string];
    expect(JSON.parse(Buffer.from(h, 'base64url').toString())).toEqual({ alg: 'ES256', kid: 'ak_kp1', typ: 'JWT' });
    const claims = JSON.parse(Buffer.from(c, 'base64url').toString());
    expect(claims).toMatchObject({ iss: 'ak_kp1', aud: 'https://api.example.com', scope: 'a b' });
    expect(claims.exp - claims.iat).toBe(120);
    expect(cryptoVerify('sha256', Buffer.from(`${h}.${c}`), { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig, 'base64url'))).toBe(true);
  });

  it('webhooks create writes the signing secret to a 0600 file', async () => {
    const io = captureIO();
    const ctx = ctxWith(io);
    ctx.env = { ...ctx.env, ATLAS_SECRET_KEY: SK };
    expect(await run(['webhooks', 'create', '--url', 'https://acme.example/hooks', '--json'], ctx)).toBe(0);
    noSecrets(io);
    const body = JSON.parse(io.stdout());
    expect(body.secret_file).toBe(join(home, 'atlasauth', 'webhook-whe_1.env'));
    expect(readFileSync(body.secret_file, 'utf8')).toContain(`ATLAS_WEBHOOK_SECRET=${WEBHOOK_SECRET}`);
  });
});

describe('atlas doctor', () => {
  beforeEach(async () => {
    await run(INIT(), ctxWith(captureIO()));
  });

  it('doctor exits 1 when a check fails and prints each fix', async () => {
    state.findings = [{ severity: 'error', code: 'email_provider_missing', message: 'No email.', fix: 'Add one.' }];
    const io = captureIO();
    expect(await run(['doctor', '--product', 'acme'], ctxWith(io))).toBe(1);
    expect(io.stdout()).toContain('email_provider_missing: Add one.');
    expect(io.stderr()).toContain('integration check(s) failing');
    state.findings = [];
    expect(await run(['doctor', '--product', 'acme', '--only', 'webhooks', '--no-probe'], ctxWith(captureIO()))).toBe(0);
  });

  it('doctor shows warnings as WARN, counts them apart and exits 0 unless --fail-on warning', async () => {
    state.findings = [
      { severity: 'warning', code: 'issuer_changed_recently', message: 'Issuer changed.', fix: 'Re-run atlas env.' },
      { severity: 'info', code: 'note_only', message: 'Fyi.', fix: 'None.' },
    ];
    const io = captureIO();
    expect(await run(['doctor', '--product', 'acme'], ctxWith(io))).toBe(0);
    expect(io.stdout()).toMatch(/WARN\s+issuer_changed_recently/);
    expect(io.stdout()).not.toContain('FAIL');
    expect(io.stdout()).toContain('0 failing, 1 warning, 0 passing, 1 not known');
    expect(await run(['doctor', '--product', 'acme', '--fail-on', 'warning'], ctxWith(captureIO()))).toBe(1);
    state.findings = [];
  });

});

describe('atlas init: dry run, case-insensitive lookup, social providers, forced backups', () => {
  const BASE = ['init', '--product', 'acme', '--allow-no-email', '--yes'];

  it('--dry-run makes no remote write and writes no file', async () => {
    const io = captureIO();
    expect(await run([...BASE, '--strategies', 'password,google', '--dry-run'], ctxWith(io))).toBe(0);
    expect(state.writes).toEqual([]);
    expect(existsSync(join(home, 'acme'))).toBe(false);
    expect(io.stdout()).toContain('Dry run: nothing was created or written.');
    expect(io.stdout()).toContain('google (social)');
  });

  it('--email development without --email-provider fails the same way in a dry run, before anything is created', async () => {
    const DEV = ['init', '--product', 'acme', '--instance-env', 'development', '--email', 'development', '--yes'];
    for (const extra of [['--dry-run'], []]) {
      const io = captureIO();
      expect(await run([...DEV, ...extra], ctxWith(io))).toBe(1);
      expect(io.stderr()).toContain('--email-provider');
      expect(io.stderr()).toContain('Nothing was changed.');
      expect(state.writes).toEqual([]);
      expect(existsSync(join(home, 'acme'))).toBe(false);
    }
  });

  it('writes social providers to strategies.oauthProviders, never an oauthGoogle key', async () => {
    expect(await run([...BASE, '--strategies', 'oauth_google,oauthGoogle,password'], ctxWith(captureIO()))).toBe(0);
    const patch = state.writes.find((w) => w.method === 'PATCH' && w.path === '/v1/instance')?.body as { auth_config: { strategies: Record<string, unknown> } };
    expect(patch.auth_config.strategies.oauthProviders).toEqual(['google']);
    expect(patch.auth_config.strategies).not.toHaveProperty('oauthGoogle');
  });

  it('finds the app regardless of name case and creates no second app', async () => {
    state.apps.push({ id: 'ins_1', name: 'Acme', environment: 'production', publishable_key: 'pk_test_1', frontend_api_host: null });
    const dir = join(home, 'acme', 'production');
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(join(dir, 'atlas.env'), `ATLAS_SECRET_KEY=${SK}\n`, { mode: 0o600 });
    expect(await run(BASE, ctxWith(captureIO()))).toBe(0);
    expect(state.writes.filter((w) => w.path === '/v1/platform/apps')).toEqual([]);
    expect(readFileSync(join(dir, 'atlas.env'), 'utf8')).toContain(`ATLAS_SECRET_KEY=${SK}`);
  });

  it('prefers the app id in the local manifest over the name', async () => {
    state.apps.push({ id: 'ins_other', name: 'acme', environment: 'production', publishable_key: 'pk_x', frontend_api_host: null });
    state.apps.push({ id: 'ins_1', name: 'Renamed', environment: 'production', publishable_key: 'pk_test_1', frontend_api_host: null });
    const dir = join(home, 'acme');
    mkdirSync(join(dir, 'production'), { recursive: true, mode: 0o700 });
    writeFileSync(join(dir, 'production', 'atlas.env'), `ATLAS_SECRET_KEY=${SK}\n`, { mode: 0o600 });
    writeFileSync(join(dir, 'atlas.json'), JSON.stringify({ product: 'acme', api_url: 'https://api.atlas.test', instances: { production: { instance_id: 'ins_1', environment: 'production', publishable_key: 'pk_test_1', frontend_api_host: null, issuer: null, discovery_url: null, jwks_uri: null, secret_file: join(dir, 'production', 'atlas.env') } } }));
    const io = captureIO();
    expect(await run(BASE, ctxWith(io))).toBe(0);
    expect(io.stdout()).toContain('Found app ins_1.');
  });

  it('refuses to overwrite an existing env file without --force, and --force keeps a backup', async () => {
    const dir = join(home, 'acme', 'production');
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(join(dir, 'atlas.env'), 'ATLAS_SECRET_KEY=sk_test_old_key_value_000000\n', { mode: 0o600 });
    expect(await run(BASE, ctxWith(captureIO()))).not.toBe(0);
    expect(readFileSync(join(dir, 'atlas.env'), 'utf8')).toContain('sk_test_old_key_value_000000');
    expect(state.writes.filter((w) => w.path === '/v1/platform/apps')).toEqual([]);
    expect(await run([...BASE, '--force'], ctxWith(captureIO()))).toBe(0);
    const backups = readdirSync(dir).filter((f) => f.startsWith('atlas.env.bak-'));
    expect(backups).toHaveLength(1);
    expect(readFileSync(join(dir, backups[0]!), 'utf8')).toContain('sk_test_old_key_value_000000');
    expect(readFileSync(join(dir, 'atlas.env'), 'utf8')).toContain(`ATLAS_SECRET_KEY=${SK}`);
  });
});
