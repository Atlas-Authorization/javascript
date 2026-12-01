import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { AtlasApiError, DEFAULT_API_URL } from '@atlasauth/backend';
import { list, str, type ParsedArgs } from '../args';
import type { RunContext } from '../context';
import { ttyOf } from '../context';
import { CliError } from '../errors';
import { printJson } from '../output';
import {
  httpFor,
  parseInstanceEnv,
  readManifest,
  writeManifest,
  type InstanceEnv,
  type ProjectInstance,
  type ProjectManifest,
} from '../project';
import { assertProductName, productDir, readEnvFile, writeSecretFile } from '../secrets';
import { folderHoldsKey } from './doctor-scan';
import { EMAIL_PROVIDERS, EMAIL_PROVIDER_FIX, EMAIL_PROVIDER_LIST, envApiUrl, wantsJson } from './shared';
import { INIT_TEMPLATES, scaffoldNext, scaffoldStack, scaffoldTemplate } from './init-next';

/**
 * `atlas init` — set up an Atlas app for a product in one idempotent command.
 *
 * It drives the platform API (a `psk_` platform key) to find or create the app
 * + instance, then the instance's own Backend API to set sign-in strategies,
 * the email sender, the custom domain, a first-party OAuth client and a
 * webhook endpoint. Re-running finds each thing by name / host / URL and only
 * fills what is missing.
 *
 * Every secret it receives goes straight into a 0600 file under
 * `~/.config/<product>/` (directory 0700); stdout carries only public values
 * and file paths. Before anything that would hand back a NEW secret is
 * created, the target file is checked: an existing, different file is refused
 * unless `--force`, so a secret is never minted only to be thrown away.
 */

const STRATEGY_ALIASES: Record<string, string> = {
  password: 'password',
  email_code: 'emailCode',
  email_link: 'emailLink',
  passkey: 'passkey',
  phone_code: 'phoneCode',
  username: 'username',
  siwe: 'siwe',
};
/** Every sign-in strategy that is a plain on/off switch in auth_config.strategies; anything else is an OAuth provider id. */
const FLAG_STRATEGIES = new Set([...Object.values(STRATEGY_ALIASES), 'siws', 'siwb', 'siwf', 'anonymous', 'kerberos']);
/** Strategies that need email delivery: turned on only once the instance can send. */
const EMAIL_STRATEGIES = new Set(['emailCode', 'emailLink']);

const MANAGED_EMAIL_PROVIDERS: readonly string[] = ['resend', 'brevo'];

/** The flags that give `atlas init` an email transport (the yaml equivalent is in {@link EMAIL_YAML_HINT}). */
const EMAIL_FLAGS_HINT = [
  'Add an email transport, either way:',
  `  your domain registered with the provider: --email managed --domain <your-domain> --email-provider ${EMAIL_PROVIDER_LIST} --email-key-file <path|->`,
  `  your provider account directly: --email-provider brevo --email-from noreply@<your-domain> --email-key-file <path|->  (or PUT /v1/messaging_providers/email {"transport":"brevo","from_address":"noreply@<your-domain>","config":{"api_key":"<key>"}})`,
  '  development instances: --email development',
].join('\n');
const EMAIL_YAML_HINT = [
  '  email_provider:',
  '    transport: resend            # or brevo, hermetica',
  '    from_address: noreply@example.com',
  '    config:',
  '      api_key: ${EMAIL_API_KEY}',
];
const snake = (s: string) => s.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);

/**
 * One `--strategies` entry: an on/off switch (`email_code`, `emailCode`) or a social provider
 * (`google`, `oauth_google`, `oauthGoogle`). The API has no `oauthGoogle` strategy key: social
 * providers are listed in `strategies.oauthProviders` as plain ids.
 */
export function classifyStrategy(raw: string): { flag: string } | { provider: string } {
  const key = STRATEGY_ALIASES[raw] ?? camel(raw);
  if (FLAG_STRATEGIES.has(key)) return { flag: key };
  const stripped = raw.replace(/^oauth[_-]?/i, '');
  const provider = snake(stripped.charAt(0).toLowerCase() + stripped.slice(1)).replace(/-/g, '_');
  if (!/^[a-z][a-z0-9_]*$/.test(provider)) throw new CliError(`--strategies: '${raw}' is neither a sign-in method nor a social provider id like google.`);
  return { provider };
}

type EmailMode = 'managed' | 'provider' | 'development' | 'none';
type EmailProvider = (typeof EMAIL_PROVIDERS)[number];

interface InitOptions {
  product: string;
  appName: string;
  environment: InstanceEnv;
  domain?: string;
  authHost?: string;
  strategies: string[];
  /** Social providers to list in strategies.oauthProviders (their credentials are set separately). */
  oauthProviders: string[];
  /** Print the plan and stop: no remote write, no local file. */
  dryRun: boolean;
  email: EmailMode;
  emailFrom?: string;
  emailProvider?: EmailProvider;
  emailKeyFile?: string;
  redirects: string[];
  webhookUrl?: string;
  /** ATL-D14 the app route that receives back-channel logouts (set on the OAuth client). */
  backchannelUrl?: string;
  force: boolean;
  rotateSecret: boolean;
  /** Write no secret file: hand each secret over once in the `--json` output. */
  noEnvFiles: boolean;
  /** Create the development sibling too; each environment's keys in its own folder. */
  withDev: boolean;
  /** `app-runtime` (default): the app key and a separate provisioning key are scoped presets; `all` keeps the all-scope key. */
  keyPreset: 'app-runtime' | 'all';
  /** Further preset keys to mint and save next to the app's (`--key-preset app-runtime,operator`): operator, end-user-pools, oauth-apps. */
  extraKeyPresets: string[];
  /** Production without an email transport is refused unless this is passed. */
  allowNoEmail: boolean;
  /** `--email` (or a `--domain`, which implies managed) was given: nothing to ask or announce. */
  emailGiven: boolean;
}

/**
 * Where one environment's secret files live: its own folder, so a script that reads
 * a folder's `*.env` never mixes a development and a production key. An existing flat
 * `<env>.env` keeps its layout: init never moves a file it didn't just write.
 */
function secretLayout(dir: string, env: InstanceEnv): { dir: string; key: string; client: string; webhook: string; provisioning: string; preset: (name: string) => string } {
  return existsSync(join(dir, `${env}.env`))
    ? { dir, key: `${env}.env`, client: `${env}-oauth-client.env`, webhook: `${env}-webhook.env`, provisioning: `${env}-provisioning.env`, preset: (n) => `${env}-${n}.env` }
    : { dir: join(dir, env), key: 'atlas.env', client: 'oauth-client.env', webhook: 'webhook.env', provisioning: 'provisioning.env', preset: (n) => `${n}.env` };
}

/** Presets `atlas init` can mint besides the app-runtime and provisioning keys it always makes, with the variable each key is saved under. */
const EXTRA_KEY_PRESETS: Record<string, string> = { operator: 'ATLAS_OPERATOR_KEY', 'end-user-pools': 'ATLAS_END_USER_POOLS_KEY', 'oauth-apps': 'ATLAS_OAUTH_APPS_KEY' };

/** Whether this folder already holds the other environment's key directly, as an older init left it. */
function holdsOtherFlat(dir: string, env: InstanceEnv): boolean {
  return existsSync(join(dir, `${env === 'production' ? 'development' : 'production'}.env`)) || folderHoldsKey(dir, env === 'production' ? 'test' : 'live');
}

function camel(s: string): string {
  return s.replace(/_([a-z])/g, (_m, c: string) => c.toUpperCase());
}

function parseOptions(args: ParsedArgs): InitOptions {
  const v = args.values;
  const product = str(v, 'product');
  if (!product) throw new CliError('atlas init requires --product <name>.');
  assertProductName(product);
  const environment = parseInstanceEnv(str(v, 'instance-env'), 'production');
  const domain = str(v, 'domain')?.trim().toLowerCase().replace(/\.$/, '');
  if (domain && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(domain)) {
    throw new CliError(`--domain must be a domain name like example.com, got '${domain}'.`);
  }
  const providerRaw = str(v, 'email-provider');
  // hermetica has no managed-domain registration: it is set directly (PUT) with --email-from.
  const emailRaw = str(v, 'email') ?? (providerRaw === 'hermetica' || (providerRaw && !domain && str(v, 'email-from')) ? 'provider' : domain ? 'managed' : 'none');
  if (emailRaw === 'managed' && providerRaw && !MANAGED_EMAIL_PROVIDERS.includes(providerRaw)) {
    throw new CliError(`--email managed registers your domain with ${MANAGED_EMAIL_PROVIDERS.join(' or ')}; ${providerRaw} is set directly: drop --email managed and pass --email-from <address> with --email-provider ${providerRaw}.`);
  }
  if (emailRaw !== 'managed' && emailRaw !== 'provider' && emailRaw !== 'development' && emailRaw !== 'none') {
    throw new CliError(`--email must be managed, development or none, got '${emailRaw}'.`);
  }
  if (emailRaw === 'provider' && !str(v, 'email-from')) throw new CliError(`--email-provider ${providerRaw} needs --email-from <sender address> and --email-key-file <path|->.`);
  if (emailRaw === 'managed' && !domain && !str(v, 'email-from')) {
    throw new CliError('--email managed needs --domain (or --email-from <address on your domain>).');
  }
  if (emailRaw === 'development' && environment !== 'development') {
    throw new CliError('--email development is only for --instance-env development. Use --email managed on production.');
  }
  if (v['with-dev'] === true && environment !== 'production') {
    throw new CliError('--with-dev creates a development sibling for a production app; drop --instance-env development.');
  }
  if (providerRaw !== undefined && !EMAIL_PROVIDERS.includes(providerRaw as EmailProvider)) {
    throw new CliError(
      `--email-provider must be ${EMAIL_PROVIDERS.join(' or ')}, got '${providerRaw}'. Configure other providers with PUT /v1/messaging_providers/email.`,
    );
  }
  const emailKeyFile = str(v, 'email-key-file');
  if (emailKeyFile !== undefined && !providerRaw) throw new CliError(`--email-key-file needs --email-provider ${EMAIL_PROVIDER_LIST}.`);
  // `--key-preset app-runtime|all`, optionally followed by more presets to mint: `--key-preset app-runtime,operator,end-user-pools`.
  const [keyPreset = 'app-runtime', ...extraKeyPresets] = (str(v, 'key-preset') ?? 'app-runtime').split(',').map((x) => x.trim()).filter(Boolean);
  if (keyPreset !== 'app-runtime' && keyPreset !== 'all') {
    throw new CliError(`--key-preset must start with app-runtime or all, got '${keyPreset}'. Extra presets follow after a comma: ${Object.keys(EXTRA_KEY_PRESETS).join(', ')}.`);
  }
  for (const x of extraKeyPresets) {
    if (!(x in EXTRA_KEY_PRESETS)) throw new CliError(`--key-preset can also mint ${Object.keys(EXTRA_KEY_PRESETS).join(' and ')}, got '${x}'.`);
  }
  const allowNoEmail = v['allow-no-email'] === true;
  const classified = list(v, 'strategies').map(classifyStrategy);
  const strategies = [...new Set(classified.flatMap((c) => ('flag' in c ? [c.flag] : [])))];
  const oauthProviders = [...new Set(classified.flatMap((c) => ('provider' in c ? [c.provider] : [])))];
  const redirects = list(v, 'client-redirect');
  for (const r of redirects) {
    try {
      new URL(r);
    } catch {
      throw new CliError(`--client-redirect must be an absolute URL, got '${r}'.`);
    }
  }
  const backchannelUrl = str(v, 'backchannel');
  if (backchannelUrl !== undefined) {
    let u: URL;
    try {
      u = new URL(backchannelUrl);
    } catch {
      throw new CliError(`--backchannel must be an absolute URL, got '${backchannelUrl}'.`);
    }
    if (u.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) {
      throw new CliError('--backchannel must be an https URL (http only on localhost).');
    }
    if (redirects.length === 0) {
      throw new CliError(
        `--backchannel is stored on the app's OAuth client, and init only creates an OAuth client when it is given a redirect URL. Add one: --client-redirect ${u.origin}/atlas/callback (the URL your app receives the sign-in on), then run the same command again.`,
      );
    }
  }
  return {
    product,
    appName: str(v, 'name') || product,
    environment,
    domain,
    authHost: str(v, 'auth-host') || (domain ? `auth.${domain}` : undefined),
    strategies,
    oauthProviders,
    dryRun: v['dry-run'] === true,
    email: emailRaw,
    emailGiven: str(v, 'email') !== undefined || Boolean(domain),
    emailFrom: str(v, 'email-from') || (emailRaw === 'managed' && domain ? `noreply@mail.${domain}` : undefined),
    emailProvider: providerRaw as EmailProvider | undefined,
    emailKeyFile,
    redirects,
    webhookUrl: str(v, 'webhook-url'),
    backchannelUrl,
    force: v.force === true,
    rotateSecret: v['rotate-secret'] === true,
    noEnvFiles: v['no-env-files'] === true,
    withDev: v['with-dev'] === true,
    keyPreset,
    extraKeyPresets: [...new Set(extraKeyPresets)],
    allowNoEmail,
  };
}

/** The platform key and API URL: ATLAS_PLATFORM_KEY, else a stored profile holding a psk_ key. */
export function platformAuth(ctx: RunContext, args: ParsedArgs): { secretKey: string; apiUrl: string } {
  const file = ctx.config.load();
  const profile = str(args.values, 'profile') || file.active_profile || 'default';
  const stored = file.profiles[profile];
  const envKey = ctx.env.ATLAS_PLATFORM_KEY?.trim();
  const key = envKey || ((stored?.secret_key?.startsWith('psk_') || /^atlas_(live|test)_psk_/.test(stored?.secret_key ?? '')) ? stored?.secret_key : undefined);
  if (!key) {
    throw new CliError(
      "atlas init needs a platform key (psk_…). Set ATLAS_PLATFORM_KEY, or store one with 'atlas login --secret-key psk_…'.",
    );
  }
  const apiUrl = envApiUrl(ctx.env) || stored?.api_url || DEFAULT_API_URL;
  return { secretKey: key, apiUrl };
}

interface ListBody<T> {
  data?: T[];
}
interface AppRow {
  id: string;
  name: string;
  environment: string;
  publishable_key: string;
  frontend_api_host: string | null;
  issuer?: string | null;
  discovery_url?: string | null;
  jwks_uri?: string | null;
  secret?: string;
  /** The development sibling, when the create asked for one. */
  sibling_instance?: AppRow;
}
interface InstanceRow {
  id: string;
  publishable_key: string;
  frontend_api_host: string | null;
  issuer?: string | null;
  discovery_url?: string | null;
  jwks_uri?: string | null;
  auth_config?: { strictRequestBodies?: boolean };
  auth_config_resolved?: { strategies?: Record<string, unknown> };
  /** Switched-on methods not offered to users until an email provider exists. */
  inactive_methods?: Array<{ method: string; reason: string }>;
}

/** The app recorded in the local manifest wins; otherwise the name, compared without regard to case. */
function findApp(apps: AppRow[], recordedId: string | undefined, name: string, env: string): AppRow | undefined {
  return (recordedId ? apps.find((a) => a.id === recordedId) : undefined) ?? apps.find((a) => a.name.toLowerCase() === name.toLowerCase() && a.environment === env);
}

const isStatus = (err: unknown, status: number) => err instanceof AtlasApiError && err.status === status;

/**
 * Read the customer's provider key from a file, or stdin with '-'. A bare key,
 * or a dotenv line (`RESEND_API_KEY=re_…`). Never from argv, never printed.
 */
function readProviderKey(ctx: RunContext, file: string): string {
  let text: string;
  try {
    text = ctx.readFile(file === '-' ? '/dev/stdin' : file);
  } catch {
    throw new CliError(`Could not read the email provider key from ${file === '-' ? 'stdin' : file}.`);
  }
  const line = text.split(/\r?\n/).map((l) => l.trim()).find((l) => l && !l.startsWith('#')) ?? '';
  const m = /^[A-Za-z_][A-Za-z0-9_]*=(.*)$/.exec(line);
  const key = (m ? m[1]! : line).trim().replace(/^"(.*)"$/, '$1');
  if (!key || /\s/.test(key)) throw new CliError(`No email provider key found in ${file === '-' ? 'stdin' : file}.`);
  return key;
}

/**
 * Every email flag problem, before anything is created: the same check the dry run and the real run share, so a
 * dry run that passes means the real run will not stop half way. A transport that sends through the customer's own
 * provider account needs the provider and its key; managed and development email need them only to register a new
 * app's sender (an existing app may already hold one, which init then reuses).
 */
function assertEmailTransportFlags(ctx: RunContext, opts: InitOptions, willCreateApp: boolean): void {
  const needsKey = opts.email === 'provider' || (willCreateApp && (opts.email === 'managed' || opts.email === 'development'));
  if (!needsKey) return;
  if (!opts.emailProvider || !opts.emailKeyFile) {
    throw new CliError(
      `--email ${opts.email} sends through your own email provider. Pass --email-provider ${EMAIL_PROVIDER_LIST} and --email-key-file <path> (or - to read it from stdin). Nothing was changed.`,
    );
  }
  if (opts.emailKeyFile !== '-') readProviderKey(ctx, opts.emailKeyFile);
}

/** Refuse up front when a NEW secret would land on an existing, different file. */
function assertFreeForNewSecret(path: string, force: boolean): void {
  if (existsSync(path) && !force) {
    throw new CliError(
      `${path} already exists. A new secret would be created and could not be saved there. Move the file aside, or re-run with --force to replace it.`,
    );
  }
}

export async function init(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const template = args.positionals[1] ?? str(args.values, 'template');
  if (template !== undefined) {
    if (!(INIT_TEMPLATES as readonly string[]).includes(template)) {
      throw new CliError(`Unknown template '${template}'. Available: ${INIT_TEMPLATES.join(', ')}.`);
    }
    return scaffoldTemplate(ctx, template, str(args.values, 'dir'));
  }
  const stack = str(args.values, 'stack');
  if (stack !== undefined || args.values.next === true) {
    if (stack !== undefined) scaffoldStack(ctx, args, stack);
    else scaffoldNext(ctx, args);
    // The files need no instance; with --product the instance is set up as well.
    if (!str(args.values, 'product')) return 0;
  }
  const opts = parseOptions(args);
  const json = wantsJson(args.values);
  const log = (line: string) => (json ? ctx.io.err(line) : ctx.io.out(line));
  const dir = productDir(ctx.env, opts.product);
  const env = opts.environment;
  const layout = secretLayout(dir, env);
  const secretFile = join(layout.dir, layout.key);
  const clientFile = join(layout.dir, layout.client);
  const webhookFile = join(layout.dir, layout.webhook);
  const provisioningFile = join(layout.dir, layout.provisioning);

  // A secret has to reach the caller once. With no file the one safe channel is stdout, when asked for by name.
  if (opts.noEnvFiles && !json) {
    throw new CliError(
      `--no-env-files hands each secret over once on stdout, so it needs --json. Without the flag they would be written to: ${secretFile}, ${clientFile}, ${webhookFile}. Nothing was changed.`,
    );
  }
  const handed: Record<string, Record<string, string>> = {};
  const saveSecret = (target: { dir: string }, forEnv: InstanceEnv, fileName: string, entries: Record<string, string>, options: { force?: boolean; backup?: boolean; comment: string }) => {
    if (opts.noEnvFiles) handed[forEnv] = { ...handed[forEnv], ...entries };
    else writeSecretFile(target.dir, fileName, entries, options);
  };
  const checkFree = (path: string, force: boolean) => {
    if (!opts.noEnvFiles) assertFreeForNewSecret(path, force);
  };
  const savedAt = (path: string) => (opts.noEnvFiles ? 'the JSON output' : path);
  const hasFile = (file: string, name: string) => !opts.noEnvFiles && Boolean(readEnvFile(file)?.[name]);

  // --email omitted: ask on a terminal, otherwise carry on with none (announced below) or refuse in production.
  const tty = ttyOf(ctx);
  if (!opts.emailGiven && tty.stdin && tty.stdout && !json && !opts.dryRun && args.values.yes !== true) {
    const needing = opts.strategies.filter((x) => EMAIL_STRATEGIES.has(x)).map(snake);
    const answer = (
      await ctx.prompt.text(
        `Email transport: managed / development / none${needing.length ? ` (${needing.join(', ')} need one and stay off with none)` : ''}`,
        { default: 'none' },
      )
    )
      .trim()
      .toLowerCase();
    if (answer !== 'managed' && answer !== 'development' && answer !== 'none') throw new CliError(`Email transport must be managed, development or none, got '${answer}'. Nothing was changed.`);
    if (answer === 'managed' && !opts.domain && !opts.emailFrom) throw new CliError('managed email needs --domain (or --email-from <address on your domain>). Nothing was changed.');
    if (answer === 'development' && env !== 'development') throw new CliError('development email is only for --instance-env development. Nothing was changed.');
    opts.email = answer;
    opts.emailFrom ??= answer === 'managed' && opts.domain ? `noreply@mail.${opts.domain}` : undefined;
    opts.emailGiven = true;
  }
  if (env === 'production' && opts.email === 'none' && !opts.allowNoEmail) {
    throw new CliError(
      `A production instance with no email transport cannot send sign-in codes, links or password resets. Nothing was changed.\n${EMAIL_FLAGS_HINT}\nOr pass --allow-no-email if this instance will not use email sign-in methods (password-only and social sign-in need no email transport).`,
    );
  }

  // The plan, then a confirmation unless --yes.
  log(`atlas init: ${opts.appName} (${env})`);
  const wanted = [...opts.strategies, ...opts.oauthProviders.map((p) => `${p} (social)`)];
  log(`  strategies: ${wanted.length ? wanted.join(', ') : '(instance defaults)'}`);
  log(
    `  email:      ${opts.email}${opts.email === 'managed' ? ` from ${opts.emailFrom}` : ''}${opts.emailProvider ? ` (your ${opts.emailProvider} account)` : ''}`,
  );
  if (opts.authHost) log(`  domain:     ${opts.authHost}`);
  if (opts.redirects.length) log(`  client:     first-party OAuth client → ${opts.redirects.join(', ')}`);
  if (opts.webhookUrl) log(`  webhook:    ${opts.webhookUrl}`);
  if (opts.withDev) log('  sibling:    a development instance, each environment in its own folder');
  log(opts.noEnvFiles ? '  secrets:    once, in the JSON output on stdout (no files)' : `  secrets:    ${dir} (0600 files, never printed)`);
  if (!opts.noEnvFiles && layout.dir !== dir && !existsSync(secretFile)) {
    log(
      holdsOtherFlat(dir, env)
        ? `  note:       ${dir} already holds another environment's key, so the ${env} files go in ${layout.dir}. That key stays where it is, and atlas doctor --scan-dir reports the two until you move it into its own folder.`
        : `  note:       the ${env} files go in ${layout.dir}, one folder per environment.`,
    );
  }
  if (opts.dryRun) {
    // Reads only: the platform key, when there is one, shows whether the app is found or would be created.
    let appPlan = 'create it (a platform key is needed to check whether it exists)';
    const previousRun = readManifest(ctx.env, opts.product);
    try {
      const listed = (await httpFor(ctx, platformAuth(ctx, args)).get<ListBody<AppRow>>('/v1/platform/apps')).data ?? [];
      const found = findApp(listed, previousRun?.instances[env]?.instance_id, opts.appName, env);
      appPlan = found ? `reuse ${found.id}` : 'create it';
    } catch (err) {
      if (!(err instanceof CliError)) throw err;
    }
    const files = opts.noEnvFiles ? [] : [secretFile, ...(opts.keyPreset !== 'all' ? [provisioningFile] : []), ...(opts.redirects.length ? [clientFile] : []), ...(opts.webhookUrl ? [webhookFile] : [])];
    log(`  app:        ${appPlan}`);
    assertEmailTransportFlags(ctx, opts, !appPlan.startsWith('reuse'));
    for (const f of files) log(`  would write: ${f}${existsSync(f) ? ' (exists: kept unless --force, which backs it up first)' : ''}`);
    log('Dry run: nothing was created or written.');
    if (json) printJson(ctx.io, { dry_run: true, app: appPlan, strategies: opts.strategies, oauth_providers: opts.oauthProviders, files });
    return 0;
  }
  if (args.values.yes !== true) {
    const answer = (await ctx.prompt.text('Proceed? (y/N)')).trim().toLowerCase();
    if (answer !== 'y' && answer !== 'yes') throw new CliError('Aborted. Nothing was changed.');
  }

  const platform = platformAuth(ctx, args);
  const plat = httpFor(ctx, platform);

  // --- 1. app + instance --------------------------------------------------
  const apps = (await plat.get<ListBody<AppRow>>('/v1/platform/apps')).data ?? [];
  const previous = readManifest(ctx.env, opts.product);
  let app = findApp(apps, previous?.instances[env]?.instance_id, opts.appName, env);
  let created = false;
  assertEmailTransportFlags(ctx, opts, !app);
  // True only for the all-scope key that came with an app created in THIS run: that is the only key init ever revokes.
  let bootstrap = false;
  if (!app) {
    checkFree(secretFile, opts.force);
    if (opts.keyPreset !== 'all') checkFree(provisioningFile, opts.force);
    for (const x of opts.extraKeyPresets) checkFree(join(layout.dir, layout.preset(x)), opts.force);
    const origins = [...new Set(opts.redirects.map((r) => new URL(r).origin).filter((o) => o.startsWith('http')))];
    app = await plat.post<AppRow>('/v1/platform/apps', {
      name: opts.appName,
      environment: env,
      create_development_sibling: opts.withDev,
      ...(origins.length ? { allowed_origins: origins } : {}),
    });
    created = true;
    bootstrap = true;
    saveSecret(layout, env, layout.key, { ATLAS_SECRET_KEY: app.secret ?? '' }, {
      force: opts.force,
        backup: opts.force,
      comment: `Atlas secret key for ${opts.appName} (${env}, ${app.id}). Server-side only. Use it in ${env} only.`,
    });
    log(`Created app ${app.id}. Secret key written to ${savedAt(secretFile)}.`);
  } else {
    log(`Found app ${app.id}.`);
  }

  // A re-run configures with the provisioning key when init minted one; the app key is then a narrow runtime key.
  // The key that came with the app this run wins over any file (a --force'd old provisioning file must not be used).
  let secretKey = (created ? app.secret : undefined) ?? handed[env]?.ATLAS_PROVISIONING_KEY ?? handed[env]?.ATLAS_SECRET_KEY ?? (opts.noEnvFiles ? undefined : readEnvFile(provisioningFile)?.ATLAS_PROVISIONING_KEY) ?? readEnvFile(secretFile)?.ATLAS_SECRET_KEY ?? (opts.noEnvFiles ? ctx.env.ATLAS_SECRET_KEY?.trim() : undefined);
  if (!secretKey) {
    if (!opts.rotateSecret) {
      throw new CliError(
        `App ${app.id} exists but its secret key is not in ${secretFile}. Re-run with --rotate-secret to mint a new one (existing keys keep working for the default overlap window).`,
      );
    }
    const rotated = await plat.post<{ secret: string; previous_keys_expire_at: number | null }>(
      `/v1/platform/apps/${app.id}/rotate_secret`,
      {},
    );
    saveSecret(layout, env, layout.key, { ATLAS_SECRET_KEY: rotated.secret }, {
      force: true,
      comment: `Atlas secret key for ${opts.appName} (${env}, ${app.id}). Server-side only. Use it in ${env} only.`,
    });
    secretKey = rotated.secret;
    const until = rotated.previous_keys_expire_at ? new Date(rotated.previous_keys_expire_at).toISOString() : 'now';
    log(`Minted a new secret key into ${savedAt(secretFile)}. Previous keys stop working: ${until}.`);
  }

  // --with-dev: the sibling, created with the app, or on its own for an app that already exists.
  let devRecord: ProjectInstance | undefined;
  if (opts.withDev) {
    const devLayout = secretLayout(dir, 'development');
    const devFile = join(devLayout.dir, devLayout.key);
    let dev = app.sibling_instance ?? findApp(apps, previous?.instances.development?.instance_id, opts.appName, 'development');
    if (!dev) {
      checkFree(devFile, opts.force);
      dev = await plat.post<AppRow>('/v1/platform/apps', { name: opts.appName, environment: 'development', create_development_sibling: false });
    }
    if (dev.secret) {
      saveSecret(devLayout, 'development', devLayout.key, { ATLAS_SECRET_KEY: dev.secret }, {
        force: opts.force,
        backup: opts.force,
        comment: `Atlas secret key for ${opts.appName} (development, ${dev.id}). Server-side only. Use it in development only.`,
      });
      log(`Development instance ${dev.id}. Secret key written to ${savedAt(devFile)}.`);
    } else if (!hasFile(devFile, 'ATLAS_SECRET_KEY')) {
      log(`Found development instance ${dev.id}, but its secret key is not in ${devFile}. Mint one with: atlas init --product ${opts.product} --instance-env development --rotate-secret`);
    }
    devRecord = {
      instance_id: dev.id,
      environment: 'development',
      publishable_key: dev.publishable_key,
      frontend_api_host: dev.frontend_api_host,
      issuer: dev.issuer ?? null,
      discovery_url: dev.discovery_url ?? null,
      jwks_uri: dev.jwks_uri ?? null,
      secret_file: devFile,
    };
  }

  const api = httpFor(ctx, { secretKey, apiUrl: platform.apiUrl });
  const record: ProjectInstance = {
    ...(previous?.instances[env] ?? {}),
    instance_id: app.id,
    environment: env,
    publishable_key: app.publishable_key,
    frontend_api_host: app.frontend_api_host,
    issuer: null,
    discovery_url: null,
    jwks_uri: null,
    secret_file: secretFile,
  };

  // --- 2. email sender (before strategies: email methods need it) ----------
  // Always the customer's own provider account: Atlas lends none. The key comes
  // from --email-key-file (or stdin) and is sent once; it is never printed.
  const providerKey = () => {
    if (!opts.emailProvider || !opts.emailKeyFile) {
      throw new CliError(
        `--email ${opts.email} sends through your own email provider. Pass --email-provider ${EMAIL_PROVIDER_LIST} and --email-key-file <path> (or - to read it from stdin).`,
      );
    }
    return { transport: opts.emailProvider, config: { api_key: readProviderKey(ctx, opts.emailKeyFile) } };
  };
  let emailReady = opts.email === 'none';
  if (opts.email === 'provider') {
    await api.put('/v1/messaging_providers/email', { ...providerKey(), from_address: opts.emailFrom });
    emailReady = true;
    record.email = { mode: 'provider', from_address: opts.emailFrom };
    log(`Email sender set: your ${opts.emailProvider} account, from ${opts.emailFrom}.`);
  } else if (opts.email === 'managed') {
    let managed: { from_address: string; verified: boolean; records?: Array<{ type: string; name: string; value: string; priority?: number }> };
    try {
      managed = await api.get('/v1/messaging_providers/email/managed');
    } catch (err) {
      if (!isStatus(err, 404)) throw err;
      managed = await api.post('/v1/messaging_providers/email/managed', { from_address: opts.emailFrom, ...providerKey() });
      log(`Registered ${opts.emailFrom} on your ${opts.emailProvider} account (managed email).`);
    }
    emailReady = managed.verified;
    record.email = { mode: 'managed', from_address: managed.from_address };
    if (!managed.verified) {
      log('Publish these DNS records for managed email, then run: atlas init again (or POST /v1/messaging_providers/email/managed/verify):');
      for (const r of managed.records ?? []) {
        log(`  ${r.type.padEnd(5)} ${r.name}  ${r.value}${r.priority !== undefined ? `  (priority ${r.priority})` : ''}`);
      }
    } else {
      log(`Managed email verified: ${managed.from_address}.`);
    }
  } else if (opts.email === 'development') {
    const providers = await api.get<{ email?: { id: string; mode?: string } | null }>('/v1/messaging_providers');
    let dev: { from_address: string; active: boolean; note?: string };
    if (providers.email?.mode === 'development' && !opts.emailKeyFile) {
      dev = await api.get('/v1/messaging_providers/email/development');
    } else if (providers.email && !opts.emailKeyFile) {
      dev = await api.post('/v1/messaging_providers/email/development', {
        provider_id: providers.email.id,
        ...(opts.emailFrom ? { from_address: opts.emailFrom } : {}),
      });
    } else {
      dev = await api.post('/v1/messaging_providers/email/development', {
        ...providerKey(),
        ...(opts.emailFrom ? { from_address: opts.emailFrom } : {}),
      });
    }
    emailReady = dev.active;
    record.email = { mode: 'development', from_address: dev.from_address };
    log(`Development email sender on: your provider, from ${dev.from_address} (capped, development instances only).`);
    if (dev.note) log(`  Note: ${dev.note}`);
  } else {
    record.email = { mode: 'none' };
  }

  // --- 3. strategies --------------------------------------------------------
  // Every requested method is switched on, even before the email sender is
  // ready: the instance accepts the write and simply does not offer a method
  // that needs email (it reports it under inactive_methods) until it can send.
  if (opts.strategies.length || opts.oauthProviders.length) {
    const current = (await api.get<InstanceRow>('/v1/instance')).auth_config_resolved?.strategies ?? {};
    const missing = opts.strategies.filter((s) => current[s] !== true);
    const haveProviders = Array.isArray(current.oauthProviders) ? (current.oauthProviders as string[]) : [];
    const missingProviders = opts.oauthProviders.filter((p) => !haveProviders.includes(p));
    if (missing.length || missingProviders.length) {
      try {
        const res = await api.patch<InstanceRow>('/v1/instance', {
          auth_config: {
            strategies: {
              ...Object.fromEntries(missing.map((s) => [s, true])),
              ...(missingProviders.length ? { oauthProviders: [...haveProviders, ...missingProviders] } : {}),
            },
          },
        });
        log(`Turned on: ${[...missing, ...missingProviders].join(', ')}.`);
        if (missingProviders.length) log(`Social providers also need their credentials: PUT /v1/oauth_providers/<id> (or oauth_providers in atlas.yaml).`);
        const inactive = (res?.inactive_methods ?? []).map((m) => m.method);
        if (inactive.length) {
          log(`Not offered to users yet (they need an email provider, and this instance cannot send email): ${inactive.join(', ')}. They become active once email can be sent. ${EMAIL_PROVIDER_FIX}`);
        }
      } catch (err) {
        // An older server refuses email methods without a sender: say so, keep going.
        if (!(err instanceof AtlasApiError && err.status === 422 && err.code === 'EMAIL_PROVIDER_REQUIRED')) throw err;
        log(`Not turned on yet: ${err.message} Re-run atlas init once email can be sent.`);
      }
    }
    if (!emailReady && missing.some((s) => EMAIL_STRATEGIES.has(s))) {
      log('Email code / email link need the email sender: they start working as soon as it is ready. ' + EMAIL_PROVIDER_FIX);
    }
  }

  // No email transport: the methods that need one are not offered. Say so loudly, with both fixes.
  if (opts.email === 'none') {
    const live0 = await api.get<InstanceRow>('/v1/instance');
    const methods = [
      ...new Set([...(live0.inactive_methods ?? []).map((m) => m.method), ...opts.strategies.filter((s) => EMAIL_STRATEGIES.has(s)).map(snake)]),
    ];
    if (methods.length) {
      log('');
      log('!! WARNING: this instance has no email transport.');
      if (!opts.emailGiven) log(`!! --email not given, so email is none and ${methods.join(', ')} ${methods.length === 1 ? 'is' : 'are'} turned off.`);
      log(`!! These sign-in methods will NOT be offered to users until it has one: ${methods.join(', ')}.`);
      log(`!! ${EMAIL_FLAGS_HINT}`);
      log('!! Or add this to atlas.yaml and run atlas apply:');
      for (const l of EMAIL_YAML_HINT) log(`!! ${l}`);
      log('');
    }
  }

  // Strict writes: a mistyped field is refused, not ignored. An explicit false is an opt-out and stays.
  const live = await api.get<InstanceRow>('/v1/instance');
  // The stored value, not the resolved one: resolving turns "never set" into false.
  const strict = live.auth_config?.strictRequestBodies;
  if (strict === false) {
    log('This instance opted out of strict request bodies; left as it is.');
  } else if (strict !== true && !created) {
    // An existing, still-lenient instance may have callers that send extra fields: flipping it from a tool run could 422 them in production.
    log('This instance still ignores unknown request-body fields. Run `atlas preflight` (finding lenient_instance), fix any call named in the unknown-fields report, then set auth_config.strictRequestBodies to true.');
  } else if (strict !== true) {
    await api.patch('/v1/instance', { auth_config: { strictRequestBodies: true } });
    log('Turned on strict request bodies: an unknown field is now refused with a 422 instead of being ignored.');
  }

  // --- 4. custom domain ------------------------------------------------------
  if (opts.authHost) {
    const domains = (await api.get<ListBody<{ host: string; cname_target: string | null; status: string; live?: boolean }>>('/v1/domains')).data ?? [];
    let d = domains.find((x) => x.host === opts.authHost);
    if (!d) {
      d = await api.post('/v1/domains', { host: opts.authHost, role: 'fapi' });
      log(`Added custom domain ${opts.authHost}.`);
    }
    record.custom_domain = { host: d!.host, cname_target: d!.cname_target, status: d!.status };
    if (!d!.live && d!.cname_target) {
      log(`Publish this DNS record for the sign-in domain: CNAME ${d!.host} → ${d!.cname_target} (DNS only, not proxied).`);
    }
  }

  // --- 5. first-party OAuth client -----------------------------------------
  if (opts.redirects.length) {
    const clientName = `${opts.appName} (${env})`;
    const clients = (
      await api.get<ListBody<{ id: string; client_id: string; name: string; redirect_uris: string[]; backchannel_logout_uri?: string | null }>>('/v1/oauth_clients')
    ).data ?? [];
    const existing = clients.find((c) => c.name === clientName);
    if (existing) {
      const missingUris = opts.redirects.filter((r) => !existing.redirect_uris.includes(r));
      if (missingUris.length) {
        await api.patch(`/v1/oauth_clients/${existing.id}`, { redirect_uris: [...existing.redirect_uris, ...missingUris] });
        log(`Added redirect URIs to OAuth client ${existing.client_id}: ${missingUris.join(', ')}.`);
      } else {
        log(`Found OAuth client ${existing.client_id}.`);
      }
      if (opts.backchannelUrl && existing.backchannel_logout_uri !== opts.backchannelUrl) {
        await api.patch(`/v1/oauth_clients/${existing.id}`, { backchannel_logout_uri: opts.backchannelUrl });
        log(`Set the back-channel logout URI of ${existing.client_id} to ${opts.backchannelUrl}.`);
      }
      const hasSecret = hasFile(clientFile, 'ATLAS_CLIENT_SECRET');
      if (!hasSecret) log(`Its secret is not in ${clientFile}. Mint one with: atlas client rotate ${existing.id} --product ${opts.product} --instance-env ${env}`);
      record.oauth_client = {
        id: existing.id,
        client_id: existing.client_id,
        redirect_uris: [...new Set([...existing.redirect_uris, ...missingUris])],
        secret_file: hasSecret ? clientFile : null,
      };
    } else {
      checkFree(clientFile, opts.force);
      const c = await api.post<{ id: string; client_id: string; redirect_uris: string[]; client_secret?: string }>('/v1/oauth_clients', {
        name: clientName,
        redirect_uris: opts.redirects,
        first_party: true,
        ...(opts.backchannelUrl ? { backchannel_logout_uri: opts.backchannelUrl } : {}),
      });
      if (c.client_secret) {
        saveSecret(layout, env, layout.client, { ATLAS_CLIENT_ID: c.client_id, ATLAS_CLIENT_SECRET: c.client_secret }, {
          force: opts.force,
        backup: opts.force,
          comment: `OAuth client ${c.id} for ${opts.appName} (${env}). Server-side only.`,
        });
      }
      record.oauth_client = { id: c.id, client_id: c.client_id, redirect_uris: c.redirect_uris, secret_file: c.client_secret && !opts.noEnvFiles ? clientFile : null };
      log(`Created first-party OAuth client ${c.client_id}. Secret written to ${savedAt(clientFile)}.`);
    }
  }

  if (opts.backchannelUrl) {
    log(
      `Back-channel logout goes to ${opts.backchannelUrl}. Serve it with @atlasauth/backend: expressBackchannelLogout, fastifyBackchannelLogoutPlugin or nextBackchannelLogout ({ issuer, clientId, onLogout }). Test it with POST /v1/oauth_clients/{id}/backchannel_logout/test.`,
    );
  }

  // --- 6. webhook endpoint ---------------------------------------------------
  if (opts.webhookUrl) {
    const hooks = (await api.get<ListBody<{ id: string; url: string }>>('/v1/webhook_endpoints')).data ?? [];
    const existing = hooks.find((h) => h.url === opts.webhookUrl);
    if (existing) {
      const hasSecret = hasFile(webhookFile, 'ATLAS_WEBHOOK_SECRET');
      record.webhook = { id: existing.id, url: existing.url, secret_file: hasSecret ? webhookFile : null };
      log(`Found webhook endpoint ${existing.id}.`);
    } else {
      checkFree(webhookFile, opts.force);
      const h = await api.post<{ id: string; url: string; secret?: string }>('/v1/webhook_endpoints', { url: opts.webhookUrl });
      if (h.secret) {
        saveSecret(layout, env, layout.webhook, { ATLAS_WEBHOOK_SECRET: h.secret }, {
          force: opts.force,
        backup: opts.force,
          comment: `Signing secret for webhook endpoint ${h.id} (${opts.webhookUrl}).`,
        });
      }
      record.webhook = { id: h.id, url: h.url, secret_file: h.secret && !opts.noEnvFiles ? webhookFile : null };
      log(`Created webhook endpoint ${h.id}. Signing secret written to ${savedAt(webhookFile)}.`);
    }
  }

  // --- 7. public endpoints, manifest, summary ----------------------------------
  const inst = await api.get<InstanceRow>('/v1/instance').catch(() => undefined);
  const host = inst?.frontend_api_host ?? app.frontend_api_host;
  const base = host ? `https://${host}` : null;
  record.publishable_key = inst?.publishable_key ?? app.publishable_key;
  record.frontend_api_host = host ?? null;
  record.issuer = inst?.issuer ?? app.issuer ?? base;
  record.discovery_url = inst?.discovery_url ?? app.discovery_url ?? (record.issuer ? `${record.issuer}/.well-known/openid-configuration` : null);
  record.jwks_uri = inst?.jwks_uri ?? app.jwks_uri ?? (base ? `${base}/.well-known/jwks.json` : null);

  // Mint and save the extra preset keys (operator, end-user-pools) with whatever key `mint` uses.
  const mintExtraKeys = async (mint: (preset: string, name: string) => Promise<{ id: string; secret?: string }>) => {
    for (const x of opts.extraKeyPresets) {
      const key = await mint(x, `${opts.appName} ${x}`);
      if (!key.secret) {
        log(`The server did not return the ${x} key. Mint it with: atlas keys create --preset ${x} --out <file>.`);
        continue;
      }
      const file = join(layout.dir, layout.preset(x));
      saveSecret(layout, env, layout.preset(x), { [EXTRA_KEY_PRESETS[x]!]: key.secret }, { force: true, comment: `Atlas ${x} key for ${opts.appName} (${env}, ${app.id}). Expires after a year.` });
      log(`Minted a ${x} key (${savedAt(file)}, ${EXTRA_KEY_PRESETS[x]}).`);
    }
  };

  // The app was created (or its key re-minted) with an all-scope key. Hand the app a runtime-only key and keep
  // a separate provisioning key for config-as-code, then retire the all-scope one.
  if (bootstrap && opts.keyPreset !== 'all') {
    const bootstrapId = (await api.get<{ key?: { id?: string } }>('/v1/whoami').catch(() => undefined))?.key?.id;
    try {
      const mint = (preset: string, name: string) => api.post<{ id: string; secret?: string }>('/v1/secret_keys', { preset, name });
      const runtime = await mint('app-runtime', `${opts.appName} app runtime`);
      const prov = await mint('provisioning', `${opts.appName} provisioning`);
      // Extra presets are minted while the app's own all-scope key can still mint them, before it is revoked below.
      await mintExtraKeys(mint);
      if (runtime.secret && prov.secret) {
        saveSecret(layout, env, layout.key, { ATLAS_SECRET_KEY: runtime.secret }, {
          force: true,
          comment: `Atlas app-runtime secret key for ${opts.appName} (${env}, ${app.id}). Server-side only. Use it in ${env} only.`,
        });
        saveSecret(layout, env, layout.provisioning, { ATLAS_PROVISIONING_KEY: prov.secret }, {
          force: true,
          comment: `Atlas provisioning key for ${opts.appName} (${env}, ${app.id}): atlas CLI and config-as-code only, never the deployed app.`,
        });
        record.provisioning_file = provisioningFile;
        log(`Minted an app-runtime key (${savedAt(secretFile)}, ATLAS_SECRET_KEY) and a provisioning key (${savedAt(provisioningFile)}, ATLAS_PROVISIONING_KEY).`);
        if (bootstrapId) {
          try {
            await httpFor(ctx, { secretKey: prov.secret, apiUrl: platform.apiUrl }).post(`/v1/secret_keys/${encodeURIComponent(bootstrapId)}/revoke`, {});
            log(`Revoked the all-scope key ${bootstrapId} that came with the app.`);
          } catch {
            log(`Could not revoke the all-scope key ${bootstrapId}: run atlas keys revoke ${bootstrapId} once nothing uses it.`);
          }
        }
      } else {
        log('The server did not return the scoped keys, so the all-scope key stays. Re-run with a newer Atlas, or use atlas keys create --preset app-runtime.');
      }
    } catch (err) {
      if (!(err instanceof AtlasApiError)) throw err;
      log(`Could not mint the scoped keys (${err.message}); the all-scope key stays. Move it later: atlas keys rotate <id> --preset app-runtime --out <file>.`);
    }
  }

  // Not a first run: the key in use may lack the scopes of the extra presets; say so instead of failing.
  if (!(bootstrap && opts.keyPreset !== 'all') && opts.extraKeyPresets.length > 0) {
    try {
      await mintExtraKeys((preset, name) => api.post<{ id: string; secret?: string }>('/v1/secret_keys', { preset, name }));
    } catch (err) {
      if (!(err instanceof AtlasApiError)) throw err;
      log(`Could not mint the ${opts.extraKeyPresets.join(', ')} key (${err.message}). Mint it with a key that holds those scopes: atlas keys create --preset <name> --out <file>.`);
    }
  }

  const manifest: ProjectManifest = {
    product: opts.product,
    api_url: platform.apiUrl,
    instances: { ...(previous?.instances ?? {}), [env]: record, ...(devRecord ? { development: devRecord } : {}) },
  };
  const manifestFile = writeManifest(ctx.env, manifest);

  if (json) {
    printJson(ctx.io, { created, manifest: manifestFile, ...record, ...(devRecord ? { development: devRecord } : {}), ...(opts.noEnvFiles ? { secrets: handed } : {}) });
    return 0;
  }
  ctx.io.out('');
  ctx.io.out(`Done. ${created ? 'Created' : 'Updated'} ${opts.appName} (${env}).`);
  ctx.io.out(`  Instance:          ${record.instance_id}`);
  ctx.io.out(`  Publishable key:   ${record.publishable_key}`);
  ctx.io.out(`  Frontend API:      ${base ?? '(not assigned)'}`);
  ctx.io.out(`  Issuer:            ${record.issuer ?? '(unknown)'}`);
  ctx.io.out(`  Discovery:         ${record.discovery_url ?? '(unknown)'}`);
  if (record.oauth_client) ctx.io.out(`  OAuth client id:   ${record.oauth_client.client_id}`);
  ctx.io.out(`  Secret key file:   ${secretFile}${bootstrap && opts.keyPreset !== 'all' && existsSync(provisioningFile) ? ' (app-runtime key)' : ''}`);
  if (!opts.noEnvFiles && existsSync(provisioningFile)) ctx.io.out(`  Provisioning key:  ${provisioningFile} (ATLAS_PROVISIONING_KEY: atlas CLI and config-as-code, not the deployed app)`);
  if (record.oauth_client?.secret_file) ctx.io.out(`  Client secret file: ${record.oauth_client.secret_file}`);
  if (record.webhook?.secret_file) ctx.io.out(`  Webhook secret file: ${record.webhook.secret_file}`);
  if (devRecord) ctx.io.out(`  Development key file: ${devRecord.secret_file}`);
  ctx.io.out(`  Project manifest:  ${manifestFile}`);
  ctx.io.out('  Keys expire after a year (atlas preflight warns 30 days before). Other jobs: atlas keys create --preset operator | end-user-pools | oauth-apps --out <file>');
  ctx.io.out(`  For a platform connect flow, mint its own key: atlas keys create --preset integrations --out <file> --env-var <NAME>`);
  if (opts.email === 'none' && opts.allowNoEmail) {
    ctx.io.out('Reminder: this instance has no email transport yet, so email codes, links and password resets are not offered. Add one before you rely on them:');
    ctx.io.out(EMAIL_FLAGS_HINT);
  }
  ctx.io.out(`Next: atlas preflight --product ${opts.product} --instance-env ${env}, and atlas env --product ${opts.product} --format dotenv`);
  return 0;
}

