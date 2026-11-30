import { AtlasApiError } from '@atlasauth/backend';
import { str, type ParsedArgs } from '../args';
import type { ConfigHttp } from '../config-http';
import type { RunContext } from '../context';
import { CliError } from '../errors';
import { printJson } from '../output';
import { redactDeep, scrubText } from '../redact';
import { httpFor, writeManifest } from '../project';
import { instanceCredential } from './project-commands';
import { wantsJson } from './shared';
import { connectCookieMunchSide, connectPartners, integrationsKeyHint, parsePartners, readConnectFields, readKeysFile, readVerifier } from './golive-connect';

/**
 * `atlas golive --origin <url>`: take an instance from "configured" to "live"
 * for one app origin. Runs the steps in order and stops at the first failure,
 * printing the fix. `--dry-run` sends every write with `?dry_run=true`, so the
 * server validates it and nothing changes.
 */

/** One result line. `ok: false` carries the fix. */
export interface CheckResult {
  id: string;
  ok: boolean;
  detail: string;
  fix?: string;
  /** A finding that does not stop go-live but that `atlas doctor` counts: shown with a warning mark, never a tick. */
  severity?: 'warning';
  /** The warnings behind a passing check (preflight), for a caller that prints them. */
  warnings?: CheckResult[];
}

interface Domain {
  id: string;
  role: string;
  host: string;
  status: string;
  method?: 'cname' | 'path';
  base_path?: string | null;
  action?: string | null;
  failure_reason?: string | null;
  verified?: boolean;
}

interface PreflightFinding {
  severity: 'error' | 'warning' | 'info';
  code: string;
  message: string;
  fix: string;
  acknowledged?: unknown;
}

/** The cookies the SDKs read: a consent manager that does not declare them may block sign-in. */
export const SDK_COOKIES = ['__session', '__atlas_uat', '__atlas_rt', '__client'] as const;

/** Parse `--origin` to a bare origin (scheme + host + port). */
export function parseOrigin(raw: string | undefined, command: string): URL {
  if (!raw) throw new CliError(`${command} needs --origin <https://your-app.example.com>.`);
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new CliError(`--origin must be a full origin such as https://app.example.com, got '${raw}'.`);
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new CliError(`--origin must be http(s), got '${raw}'.`);
  return new URL(u.origin);
}

/** The custom domain serving this origin's host: an exact host match, else the Frontend API domain. */
export function domainFor(domains: Domain[], host: string): Domain | undefined {
  return domains.find((d) => d.host === host) ?? domains.find((d) => d.role === 'fapi');
}

/** Warnings that have their own golive step (so the preflight step does not repeat them). */
const OWN_STEP_WARNINGS = new Set(['secret_key_unscoped_in_use']);

/** Issuer-move findings: moot for `verifier: api` apps, which pin no issuer or key set. */
export const ISSUER_PIN_WARNINGS = new Set(['issuer_changed_recently', 'env_values_stale']);

/** Unacknowledged preflight warnings, one per finding: the same ones `atlas doctor` counts. */
export function preflightWarnings(findings: PreflightFinding[]): CheckResult[] {
  return findings
    .filter((f) => f.severity === 'warning' && !f.acknowledged && !OWN_STEP_WARNINGS.has(f.code))
    .map((f) => ({ id: `preflight/${f.code}`, ok: true, severity: 'warning' as const, detail: f.message, fix: f.fix }));
}

export async function preflightCheck(api: ConfigHttp): Promise<CheckResult> {
  const report = await api.get<{ findings?: PreflightFinding[] }>('/v1/instance/preflight');
  const errors = (report.findings ?? []).filter((f) => f.severity === 'error' && !f.acknowledged);
  if (!errors.length) {
    const warnings = preflightWarnings(report.findings ?? []);
    return { id: 'preflight', ok: true, detail: warnings.length ? `no error findings, ${warnings.length} warning(s)` : 'no error findings', warnings };
  }
  return {
    id: 'preflight',
    ok: false,
    detail: errors.map((f) => `${f.code}: ${f.message}`).join('; '),
    fix: errors.map((f) => `${f.code}: ${f.fix}`).join(' | '),
  };
}

export async function loginReadinessCheck(api: ConfigHttp, origin: string): Promise<CheckResult> {
  const r = await api.get<{ ready: boolean; checks?: Array<{ name: string; pass: boolean; applies?: boolean; detail: string }> }>(
    `/v1/diagnostics/login_readiness?origin=${encodeURIComponent(origin)}&live=true`,
  );
  if (r.ready) return { id: 'login_readiness', ok: true, detail: `ready for ${origin}` };
  const failing = (r.checks ?? []).filter((c) => !c.pass && c.applies !== false);
  return {
    id: 'login_readiness',
    ok: false,
    // Name each failing hop with what the API says is wrong with it (which key, which fetch), not just the hop id.
    detail: `not ready for ${origin} (${failing.map((c) => (c.detail ? `${c.name}: ${c.detail}` : c.name)).join('; ') || 'unknown hop'})`,
    fix: failing.map((c) => c.detail).join(' ') || 'See GET /v1/diagnostics/login_readiness for the failing hop.',
  };
}

/** A path mount on the origin's host: verified (active) or the step still to do. */
export async function pathMountCheck(api: ConfigHttp, host: string): Promise<CheckResult> {
  const { data } = await api.get<{ data: Domain[] }>('/v1/domains');
  const mount = data.find((d) => d.method === 'path' && d.host === host);
  if (!mount) return { id: 'path_mount', ok: true, detail: `no path mount on ${host}` };
  if (mount.status === 'active') return { id: 'path_mount', ok: true, detail: `${host}${mount.base_path ?? ''} verified` };
  return {
    id: 'path_mount',
    ok: false,
    detail: `${host}${mount.base_path ?? ''} is ${mount.status}${mount.failure_reason ? `: ${mount.failure_reason}` : ''}`,
    fix: mount.action ?? `Publish the verification file, then POST /v1/domains/${mount.id}/verify.`,
  };
}

export async function declaredCookiesCheck(api: ConfigHttp): Promise<CheckResult> {
  const cc = await api.get<{ cookie_suffix?: string | null; declared_cookies?: Array<{ name: string | null }> }>('/v1/instance/cookie_consent');
  const names = new Set((cc.declared_cookies ?? []).map((c) => c.name));
  // With cookie isolation on, the declaration carries the suffixed names.
  const missing = SDK_COOKIES.filter((n) => !names.has(cc.cookie_suffix ? `${n}_${cc.cookie_suffix}` : n));
  if (!missing.length) return { id: 'declared_cookies', ok: true, detail: `declares ${SDK_COOKIES.join(', ')}` };
  return {
    id: 'declared_cookies',
    ok: false,
    detail: `cookie declaration is missing ${missing.join(', ')}`,
    fix: 'Re-import the storage declaration (GET /v1/instance/storage_declaration) into your consent manager as strictly necessary.',
  };
}

/** What verifying a domain would do to the issuer (`?dry_run=true`). */
interface IssuerPreview {
  issuer_before?: string | null;
  issuer_after?: string | null;
  /** Unix seconds. */
  previous_issuers_kept_until?: number | null;
}

const keptUntil = (v: number | null | undefined): string | null => (typeof v === 'number' ? new Date(v * 1000).toISOString() : null);

class StepFailed extends Error {
  constructor(
    readonly step: string,
    readonly problem: string,
    readonly fix: string,
  ) {
    super(problem);
  }
}

const trimSlash = (s: string) => s.replace(/\/+$/, '');

export async function golive(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const v = args.values;
  const origin = parseOrigin(str(v, 'origin'), 'golive');
  const dry = v['dry-run'] === true;
  const json = wantsJson(v);
  const cred = instanceCredential(ctx, args);
  const api = httpFor(ctx, cred);
  const fetchImpl = ctx.fetch ?? globalThis.fetch;
  const q = (path: string) => (dry ? `${path}${path.includes('?') ? '&' : '?'}dry_run=true` : path);
  const results: CheckResult[] = [];
  let current = 'domains';
  let issuerMoved = false;
  let envDiff: string[] = [];
  // What the project manifest held before this run (the values `atlas env` last printed).
  const before = cred.instance ? { ...cred.instance } : undefined;
  const issuerBefore = before?.issuer ? trimSlash(before.issuer) : null;

  const pass = (id: string, detail: string) => {
    results.push({ id, ok: true, detail });
    if (!json) ctx.io.out(`✓ ${id} — ${scrubText(detail)}`);
  };
  // One severity model with doctor: a finding doctor counts as a warning is never printed with a tick.
  const warn = (id: string, detail: string) => {
    results.push({ id, ok: true, severity: 'warning', detail });
    if (!json) ctx.io.out(`⚠ ${id} — ${scrubText(detail)}`);
  };
  const fail = (problem: string, fix: string): never => {
    throw new StepFailed(current, problem, fix);
  };
  const check = (r: CheckResult) => (r.ok ? pass(r.id, r.detail) : fail(r.detail, r.fix ?? ''));
  const would = (done: string, planned: string) => (dry ? `would ${planned} (dry run)` : done);

  try {
    // (1) domains
    const listed = await api.get<{ data: Domain[]; required?: boolean }>('/v1/domains');
    let domain = domainFor(listed.data ?? [], origin.host);
    if (!domain) {
      if (listed.required) fail(`no custom domain for ${origin.host}, and this instance needs one`, 'Add one: POST /v1/domains {"host": "auth.<your-domain>"} (or a path mount on your app host), then publish its DNS record or file.');
      pass('domains', 'no custom domain (not required for this instance)');
    } else if (domain.status === 'active') {
      pass('domains', `${domain.host}${domain.base_path ?? ''} verified`);
    } else {
      // Verifying can move the issuer, which breaks every verifier pinned to the old one: say so first.
      const preview = await api.post<IssuerPreview>(`/v1/domains/${domain.id}/verify?dry_run=true`, {});
      if (preview?.issuer_before && preview.issuer_after && preview.issuer_before !== preview.issuer_after) {
        const until = keptUntil(preview.previous_issuers_kept_until);
        const pair = `issuer moves from ${preview.issuer_before} to ${preview.issuer_after}`;
        const copy = `Add this to your token verifiers first: previousIssuers: ["${preview.issuer_before}"]${until ? ` (the old issuer is kept until ${until})` : ''}.`;
        if (!dry && v.yes !== true) fail(`verifying ${domain.host}: ${pair}`, `${copy} Then run golive again with --yes.`);
        issuerMoved = true;
        pass('issuer_move', `${pair}. ${copy}`);
      }
      const res = await api.post<Domain & { object?: string }>(q(`/v1/domains/${domain.id}/verify`), {});
      if (dry) pass('domains', would('', `verify ${domain.host}`));
      else if (!res.verified) fail(`${domain.host} is not verified yet (${res.status})`, res.action ?? res.failure_reason ?? 'Publish the DNS record or verification file, then run golive again.');
      else {
        domain = { ...domain, ...res };
        pass('domains', `${domain.host} verified`);
      }
    }

    // (2) issuer
    current = 'issuer';
    const instance = await api.get<{ issuer?: string | null; discovery_url?: string | null; jwks_uri?: string | null; frontend_api_host?: string | null; environment?: string }>('/v1/instance');
    const expected = instance.issuer ? trimSlash(instance.issuer) : null;
    if (!expected) fail('the instance reports no issuer', 'Check GET /v1/instance; a verified Frontend API domain sets it.');
    const base =
      domain?.method === 'path' && domain.host === origin.host
        ? `${origin.origin}${domain.base_path ?? ''}`
        : domain
          ? `https://${domain.host}${domain.base_path ?? ''}`
          : expected!;
    const discoveryUrl = `${trimSlash(base)}/.well-known/openid-configuration`;
    const probe = await probeDiscovery(discoveryUrl, fetchImpl, ctx.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))));
    if (!probe.ok) fail(probe.problem, probe.fix);
    const served = probe.ok ? probe.issuer : undefined;
    if (!served || trimSlash(served) !== expected) {
      fail(`${discoveryUrl} serves issuer ${served ?? '(none)'}, expected ${expected}`, 'Point that host/path at this instance\'s Frontend API, or verify the domain so the instance issues tokens for it.');
    }
    pass('issuer', `${expected}`);
    // Values `atlas env` copied into other systems carry the old issuer once it moved: say so, and keep the manifest current.
    const recorded = cred.instance?.issuer ? trimSlash(cred.instance.issuer) : null;
    if (issuerMoved || (recorded && recorded !== expected)) {
      // `verifier: api` (atlas.yaml): the app checks tokens with POST /v1/tokens/verify, so it holds no issuer or key-set variable to go stale.
      const apiVerifier = readVerifier(ctx, str(v, 'config')) === 'api';
      const product = cred.manifest?.product ?? '<product>';
      const envFlag = cred.instance && cred.instance.environment !== 'production' ? ` --instance-env ${cred.instance.environment}` : '';
      envDiff = envDiffLines(
        { issuer: recorded ?? issuerBefore, discovery: before?.discovery_url ?? null, jwks: before?.jwks_uri ?? null, fapi: before?.frontend_api_host ?? null },
        { issuer: expected!, discovery: instance.discovery_url ?? null, jwks: instance.jwks_uri ?? null, fapi: instance.frontend_api_host ?? before?.frontend_api_host ?? null },
      );
      if (apiVerifier) pass('env_values', `the issuer is now ${expected}; nothing to change: verifier is api (tokens are checked with POST /v1/tokens/verify)`);
      else warn('env_values_stale', `the issuer is now ${expected}${recorded && recorded !== expected ? ` (your last 'atlas env' wrote ${recorded})` : ''}. Change these in your hosting: ${envDiff.join('; ')}. Re-run: atlas env --product ${product}${envFlag} --format dotenv, and redeploy.`);
      if (!dry && cred.manifest && cred.instance) {
        cred.instance.issuer = expected;
        cred.instance.discovery_url = instance.discovery_url ?? `${expected}/.well-known/openid-configuration`;
        cred.instance.jwks_uri = instance.jwks_uri ?? `${expected}/.well-known/jwks.json`;
        writeManifest(ctx.env, cred.manifest);
      }
    }

    // (3) Sign in with Atlas
    current = 'sign_in_with_atlas';
    const siwa = await api.get<{ enabled: boolean; connection_id: string | null; turned_off_by_you?: boolean; available?: boolean; candidates?: Array<{ id: string }> }>(
      '/v1/instance/sign_in_with_atlas',
    );
    const declared = !siwa.turned_off_by_you && (siwa.connection_id !== null || (siwa.candidates?.length ?? 0) > 0);
    if (siwa.enabled) pass('sign_in_with_atlas', 'enabled');
    else if (!declared) pass('sign_in_with_atlas', 'not declared, skipped');
    else {
      if (siwa.available === false) fail('declared, but Sign in with Atlas is not available on this Atlas', 'Remove the declaration, or contact your Atlas operator.');
      const body = { enabled: true, ...(siwa.connection_id ? {} : { connection_id: siwa.candidates![0]!.id }) };
      const after = await api.patch<{ enabled?: boolean }>(q('/v1/instance/sign_in_with_atlas'), body);
      if (!dry && !after.enabled) fail('could not turn Sign in with Atlas on', 'PATCH /v1/instance/sign_in_with_atlas {"enabled": true} and read the error.');
      pass('sign_in_with_atlas', would('turned on', 'turn it on'));
    }

    // (4) webhooks: an inactive endpoint is turned on only after its test delivery succeeds.
    current = 'webhooks';
    const endpoints = (await api.get<{ data: Array<{ id: string; url: string; active: boolean }> }>('/v1/webhook_endpoints')).data ?? [];
    const inactive = endpoints.filter((e) => !e.active);
    for (const e of inactive) {
      const t = await api.post<{ status?: string; http_status?: number | null; error?: string | null }>(q(`/v1/webhook_endpoints/${e.id}/test?wait=10s`), {});
      if (!dry && t.status !== 'success') {
        fail(`test delivery to ${e.url} failed (${t.http_status ?? t.error ?? t.status ?? 'no answer'})`, `Fix the receiver, then 'atlas webhooks test ${e.id}' and run golive again.`);
      }
      await api.patch(q(`/v1/webhook_endpoints/${e.id}`), { active: true });
      pass('webhooks', would(`${e.url} tested and activated`, `test and activate ${e.url}`));
    }
    if (!inactive.length) pass('webhooks', `${endpoints.length} endpoint(s), none inactive`);

    // (5) hooks
    current = 'hooks';
    const hookPath = '/v1/instance/hooks/before_user_create';
    const hook = await api.get<{ enabled: boolean; url: string | null; signing_secret_set: boolean }>(hookPath);
    if (hook.enabled) pass('hooks', 'before_user_create enabled');
    else if (!hook.url || !hook.signing_secret_set) pass('hooks', 'no hook configured');
    else {
      const t = await api.post<{ ok: boolean; error?: { message?: string } | null }>(q(`${hookPath}/test`), {});
      if (!dry && !t.ok) fail(`before_user_create test call failed: ${t.error?.message ?? 'no answer'}`, `Fix the endpoint (GET ${hookPath}/calls?status=failed), then run golive again.`);
      await api.patch(q(hookPath), { enabled: true });
      pass('hooks', would('before_user_create tested and enabled', 'test and enable before_user_create'));
    }

    // (6) preflight + login readiness
    current = 'preflight';
    const pre = await preflightCheck(api);
    check(pre);
    // A live instance that declares email sign-in but cannot send: the methods are on and not offered. Never go live like that.
    const noEmail = (instance.environment ?? cred.instance?.environment) === 'production' ? (pre.warnings ?? []).find((w) => w.id === 'preflight/email_provider_missing') : undefined;
    if (noEmail) {
      fail(
        noEmail.detail,
        `Give the instance an email provider: atlas init --product <product> --email-provider brevo --email-from "Name <noreply@example.com>" --email-key-file <path|->, or PUT /v1/messaging_providers/email {"transport":"brevo","from_address":"Name <noreply@example.com>","config":{"api_key":"<key>"}}. Or turn the email methods off: PATCH /v1/instance with auth_config.strategies emailCode: false, emailLink: false, password: false. Then run golive again.`,
      );
    }
    const apiVerifierPre = readVerifier(ctx, str(v, 'config')) === 'api';
    for (const w of pre.warnings ?? []) {
      if (apiVerifierPre && ISSUER_PIN_WARNINGS.has(w.id.slice('preflight/'.length))) pass(w.id, 'not applicable: verifier is api (tokens are checked with POST /v1/tokens/verify, no issuer is pinned)');
      else warn(w.id, `${w.detail}${w.fix ? ` Fix: ${w.fix}` : ''}`);
    }
    current = 'login_readiness';
    check(await loginReadinessCheck(api, origin.origin));

    // (7a) --connect: connect partners from the keys file, then read each one back.
    const wanted = str(v, 'connect');
    // The connect and integration calls use ATLAS_INTEGRATIONS_KEY from the keys file when it holds one; every other step keeps the main key.
    const keys = wanted !== undefined ? readKeysFile(ctx, str(v, 'keys-file')) : {};
    const iapi = keys.ATLAS_INTEGRATIONS_KEY ? httpFor(ctx, { secretKey: keys.ATLAS_INTEGRATIONS_KEY, apiUrl: cred.apiUrl }) : api;
    let cmpConnected = false;
    let cmpSiteId: string | undefined;
    if (wanted !== undefined) {
      current = 'connect';
      const partners = parsePartners(wanted);
      const configFile = str(v, 'config');
      const fields = configFile ? readConnectFields(ctx, configFile) : {};
      const { table, failures } = await connectPartners(iapi, partners, keys, q, () => undefined, fields);
      if (!json) ctx.io.out(table);
      if (failures.length) fail(failures.join('; '), 'Fix the key or audience named above, then run golive again.');
      pass('connect', would(partners.join(', '), `connect ${partners.join(', ')}`));
      // Cookie Munch's half of the data-rights handshake, with the customer's own Cookie Munch key.
      const cmKey = keys.COOKIEMUNCH_API_KEY;
      if (partners.includes('cookiemunch') && cmKey) {
        current = 'connect/cookiemunch';
        const audience = (await iapi.get<{ audience?: string }>('/v1/instance/integrations/cookiemunch')).audience;
        const cbid = keys.COOKIEMUNCH_SITE_ID ?? (fields.privacy?.site_id as string | undefined) ?? audience?.replace(/^cookiemunch:/, '');
        if (!cbid) fail('no Cookie Munch site id for the data-rights handshake', 'Add COOKIEMUNCH_SITE_ID to the keys file, or privacy_orchestrator.site_id to --config.');
        cmpConnected = true;
        cmpSiteId = cbid;
        const issuer = instance.issuer ? trimSlash(instance.issuer) : expected!;
        const steps = await connectCookieMunchSide({ fetch: fetchImpl, apiBase: ctx.env.COOKIEMUNCH_API_URL, key: cmKey, cbid: cbid!, issuer, origin: origin.origin, dry });
        pass('connect/cookiemunch', steps.join('; '));
      }
    }

    // (7) integrations: only those the instance declares.
    current = 'integrations';
    const referrals = await optional(() =>
      api.get<{ endpoint_url: string | null; connection_id: string | null; signing_secret_set: boolean; connection?: { last_test?: { ok: boolean } | null } | null }>(
        '/v1/instance/referrals',
      ),
    );
    if (referrals && (referrals.endpoint_url || referrals.connection_id)) {
      current = 'integrations/referrals';
      if (!referrals.signing_secret_set) fail('referral connection has no signing secret', "Run 'atlas referrals connect' to finish it.");
      if (referrals.connection?.last_test?.ok === true) pass(current, 'connected');
      else {
        const t = await api.post<{ ok: boolean; error?: { message: string } | null }>(q('/v1/instance/referrals/test'), {});
        if (!dry && !t.ok) fail(`connection test failed: ${t.error?.message ?? 'no answer'}`, "Run 'atlas referrals status' for details.");
        pass(current, would('connection tested', 'test the connection'));
      }
    }
    const privacy = await optional(() => iapi.get<{ preset: string | null; connected: boolean }>('/v1/instance/privacy_integrations'));
    if (privacy?.preset) {
      current = 'integrations/privacy';
      if (!privacy.connected) {
        fail(`${privacy.preset} is declared but not connected`, 'Finish it in the dashboard, or POST /v1/instance/privacy_integrations/connect with the orchestrator key and completion webhook URL.');
      }
      pass(current, `${privacy.preset} connected`);
    }
    const identity = (await optional(() => iapi.get<{ data: Array<{ id: string; connected: boolean; enabled: boolean }> }>('/v1/instance/integrations')))?.data ?? [];
    for (const i of identity.filter((x) => x.connected)) pass(`integrations/${i.id}`, i.enabled ? 'on' : 'off');

    // (7b) a consent platform is connected but the hosted pages load no consent manager.
    current = 'cookie_consent';
    const consent = await optional(() => api.get<{ enabled?: boolean }>('/v1/instance/cookie_consent'));
    if (consent && consent.enabled === false && (cmpConnected || identity.some((i) => i.id === 'cookiemunch' && i.connected))) {
      const body = `{"enabled": true, "script_url": "<your consent manager script URL>"${cmpSiteId ? `, "site_id": "${cmpSiteId}"` : ''}}`;
      warn('cookie_consent', `a consent platform is connected, but the hosted sign-in pages load no consent manager (consent.cmp is empty). Set it: PUT /v1/instance/cookie_consent ${body}`);
    }

    // (8) platform-owned secret keys nobody uses: offer to revoke them.
    current = 'platform_keys';
    const stale = await staleSecretKeys(api);
    if (!stale.length) pass('platform_keys', 'no unused platform-owned keys');
    else {
      const names = stale.map((k) => `${k.name ?? k.id} (${k.id}, ${k.last_used_at ? `last used ${new Date(k.last_used_at).toISOString().slice(0, 10)}` : 'never used'})`).join(', ');
      let revoke = v['revoke-unused-platform-keys'] === true;
      if (!revoke && !dry && !json && v.yes !== true) {
        ctx.io.out(`Platform-owned keys unused for 14 days or more: ${names}`);
        revoke = ['y', 'yes'].includes((await ctx.prompt.text(`Revoke ${stale.length} key(s)? [y/N]`, { default: 'n' })).trim().toLowerCase());
      }
      if (revoke) {
        for (const k of stale) await api.post(q(`/v1/secret_keys/${encodeURIComponent(k.id)}/revoke`), {});
        pass('platform_keys', would(`revoked ${stale.length}: ${names}`, `revoke ${stale.length}: ${names}`));
      } else pass('platform_keys', `${stale.length} unused platform-owned key(s) left: ${names} (revoke with --revoke-unused-platform-keys)`);
    }
    // (9) an all-scope key still in use: doctor counts it as a warning, so golive shows it as one.
    current = 'unscoped_keys';
    const wide = await unscopedKeysInUse(api);
    if (!wide.length) pass('unscoped_keys', 'no all-scope keys in use');
    else warn('unscoped_keys', unscopedAdvice(wide));
  } catch (err) {
    const failed =
      err instanceof StepFailed
        ? err
        : err instanceof AtlasApiError
          ? new StepFailed(current, `API error (HTTP ${err.status})${err.code ? ` [${err.code}]` : ''}: ${err.message}`, (/^(connect|integrations)/.test(current) ? integrationsKeyHint(err) : undefined) ?? 'Check the key has the scopes this step needs, then run golive again.')
          : null;
    if (!failed) throw err;
    results.push({ id: failed.step, ok: false, detail: failed.problem, fix: failed.fix });
    if (json) printJson(ctx.io, redactDeep({ ok: false, dry_run: dry, origin: origin.origin, steps: results }));
    else ctx.io.out(scrubText(`✗ ${failed.step} — ${failed.problem}\n  fix: ${failed.fix}`));
    return 1;
  }
  if (json) printJson(ctx.io, redactDeep({ ok: true, dry_run: dry, origin: origin.origin, steps: results, ...(envDiff.length ? { env_diff: envDiff } : {}) }));
  else {
    if (envDiff.length) {
      ctx.io.out('Environment changes to deploy:');
      for (const l of envDiff) ctx.io.out(`  ${l}`);
    }
    if (dry) ctx.io.out('Dry run: nothing was written.');
  }
  return 0;
}

/** The rotation advice for in-use all-scope keys: what rotating ends, where the new secret goes, which keys to hold. */
export function unscopedAdvice(wide: Array<{ id: string }>): string {
  const ids = wide.map((k) => k.id).join(', ');
  return [
    `${wide.length} in-use key(s) hold every scope (*): ${ids}.`,
    'Rotating ends anything derived from the old secret (sessions or CSRF secrets your app derives from it), and every service holding the key must redeploy with the new one within the overlap.',
    'Use separate keys:',
    `(1) app-runtime for the deployed app, set as ATLAS_SECRET_KEY: atlas keys rotate ${wide[0]!.id} --preset app-runtime --overlap 72h --out ./atlas-app-runtime.env;`,
    '(2) provisioning for config-as-code and the CLI, set as ATLAS_PROVISIONING_KEY: atlas keys create --preset provisioning --name provisioning --out ./atlas-provisioning.env --env-var ATLAS_PROVISIONING_KEY;',
    '(3) integrations for platform connect flows, set as ATLAS_INTEGRATIONS_KEY: atlas keys create --preset integrations --name integrations --out ./atlas-integrations.env --env-var ATLAS_INTEGRATIONS_KEY.',
    wide.length > 1 ? 'Rotate each remaining key the same way.' : '',
  ]
    .filter(Boolean)
    .join(' ');
}

/** One env line per variable that must change after the issuer moved: old and new value, or "remove". */
export function envDiffLines(
  before: { issuer: string | null; discovery: string | null; jwks: string | null; fapi: string | null },
  after: { issuer: string; discovery: string | null; jwks: string | null; fapi: string | null },
): string[] {
  const fapi = after.fapi ? trimSlash(after.fapi.startsWith('http') ? after.fapi : `https://${after.fapi}`) : null;
  const next: Record<string, string | null> = {
    ATLAS_ISSUER: after.issuer,
    ATLAS_DISCOVERY_URL: after.discovery ?? `${after.issuer}/.well-known/openid-configuration`,
    ATLAS_JWKS_URI: after.jwks ?? `${after.issuer}/.well-known/jwks.json`,
    ATLAS_PREVIOUS_ISSUERS: fapi && fapi !== after.issuer ? fapi : null,
  };
  const prev: Record<string, string | null> = {
    ATLAS_ISSUER: before.issuer,
    ATLAS_DISCOVERY_URL: before.discovery,
    ATLAS_JWKS_URI: before.jwks,
    ATLAS_PREVIOUS_ISSUERS: null,
  };
  const lines: string[] = [];
  for (const [k, v] of Object.entries(next)) {
    if (!v || v === prev[k]) continue;
    lines.push(prev[k] ? `${k}: ${prev[k]} -> ${v}` : `${k}: set to ${v}`);
  }
  // The SDK derives the JWKS location from the issuer; a hand-set old variable is what breaks a path mount.
  lines.push('ATLAS_JWKS_URL: remove (derived from issuer)');
  return lines;
}

const sleepFor = [2000, 4000, 8000, 16000, 30000];

/**
 * Read the discovery document the way a verifier would. Sends `Accept-Encoding: identity`, retries with backoff for about a
 * minute (a domain just verified takes a moment to serve), and on failure reports what came back with a curl line that repeats it.
 * A document that answers with another issuer is final: no retry.
 */
export async function probeDiscovery(
  url: string,
  f: typeof fetch,
  sleep: (ms: number) => Promise<void>,
): Promise<{ ok: true; issuer: string | undefined } | { ok: false; problem: string; fix: string }> {
  let seen = '';
  let hint = 'Route that path to your Atlas Frontend API (see the domain instructions in GET /v1/domains).';
  for (let attempt = 0; attempt <= sleepFor.length; attempt++) {
    if (attempt > 0) await sleep(sleepFor[attempt - 1]!);
    let status: number | undefined;
    let encoding: string | null = null;
    let head = '';
    try {
      const res = await f(url, { headers: { accept: 'application/json', 'accept-encoding': 'identity' }, signal: AbortSignal.timeout(10_000) });
      status = res.status;
      encoding = res.headers.get('content-encoding');
      const text = await res.text();
      head = JSON.stringify(text.slice(0, 80));
      if (res.ok) return { ok: true, issuer: (JSON.parse(text) as { issuer?: string }).issuer };
      seen = `answered ${status}, content-encoding ${encoding ?? 'none'}, first bytes ${head}`;
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err);
      seen = status === undefined ? `unreachable (${why})` : `answered ${status} but the body could not be read as JSON (${why}), content-encoding ${encoding ?? 'none'}${head ? `, first bytes ${head}` : ''}`;
    }
    if (encoding && encoding !== 'identity') {
      hint = `The request asked for Accept-Encoding: identity but the response is ${encoding}-encoded: a proxy or CDN in front of the mount compresses it. Turn compression off for the mount path, or let it pass through unchanged. ${hint}`;
    }
  }
  const curl = `curl -sS -D - -H 'Accept: application/json' -H 'Accept-Encoding: identity' '${url}'`;
  return { ok: false, problem: `${url} ${seen} (tried ${sleepFor.length + 1} times over about a minute)`, fix: `${hint} Reproduce it with: ${curl}` };
}

/** A read that is absent on this instance (404) is "not declared". */
async function optional<T>(read: () => Promise<T>): Promise<T | undefined> {
  try {
    return await read();
  } catch (err) {
    if (err instanceof AtlasApiError && err.status === 404) return undefined;
    throw err;
  }
}

interface ListedKey {
  id: string;
  name?: string | null;
  owner?: unknown;
  last_used_at?: number | null;
  created_at?: number | null;
  revoked_at?: number | null;
  scopes?: string[];
}

/** Live secret keys with the `*` scope that have been used. */
export async function unscopedKeysInUse(api: ConfigHttp): Promise<ListedKey[]> {
  const res = await optional(() => api.get<{ data?: ListedKey[] }>('/v1/secret_keys'));
  return (res?.data ?? []).filter((k) => !k.revoked_at && typeof k.last_used_at === 'number' && Array.isArray(k.scopes) && k.scopes.includes('*'));
}

/** Live platform-owned secret keys not used for 14 days (or never, once older than that). Reads defensively: a response without owner or last_used_at lists nothing. */
export async function staleSecretKeys(api: ConfigHttp, now = Date.now()): Promise<ListedKey[]> {
  const cutoff = now - 14 * 86_400_000;
  const res = await optional(() => api.get<{ data?: ListedKey[] }>('/v1/secret_keys'));
  return (res?.data ?? []).filter(
    (k) =>
      k.owner === 'platform' &&
      !k.revoked_at &&
      (typeof k.last_used_at === 'number' ? k.last_used_at < cutoff : (k.last_used_at === null || k.last_used_at === undefined) && typeof k.created_at === 'number' && k.created_at < cutoff),
  );
}

/**
 * The mount seen from outside: the JWKS and the client environment answered through the
 * public origin (with a cache-busting query), as JSON, and not from a cache or an HTML page.
 */
export async function mountAliveCheck(origin: URL, basePath: string | null | undefined, f: typeof fetch = fetch): Promise<CheckResult[]> {
  const base = `${origin.origin}${(basePath ?? '').replace(/\/+$/, '')}`;
  const targets = [
    { id: 'mount_jwks', path: '/.well-known/jwks.json' },
    { id: 'mount_client_environment', path: '/v1/client/environment' },
  ];
  return Promise.all(
    targets.map(async ({ id, path }): Promise<CheckResult> => {
      const url = `${base}${path}?_atlas_probe=${Date.now()}`;
      try {
        const res = await f(url, { redirect: 'manual', signal: AbortSignal.timeout(8000), headers: { 'cache-control': 'no-cache' } });
        const type = res.headers.get('content-type') ?? '';
        const age = res.headers.get('age');
        const cache = res.headers.get('x-cache') ?? res.headers.get('cf-cache-status');
        const text = await res.text().catch(() => '');
        const seen = `${res.status} ${type || 'no content-type'}${age ? `, age ${age}s` : ''}${cache ? `, cache ${cache}` : ''}`;
        const html = /html/i.test(type) || /^\s*<(!doctype|html)/i.test(text);
        const cached = (age !== null && Number(age) > 0) || /\bhit\b/i.test(cache ?? '');
        const problem = res.status !== 200 ? `answered ${res.status}` : html ? 'answered HTML, not JSON: the request is not reaching Atlas (the host serves its own page)' : !/json/i.test(type) ? 'answered a non-JSON content type' : cached ? 'answered from a cache even with a cache-busting query: a cache or CDN sits in front of the mount' : '';
        return problem
          ? { id, ok: false, detail: `${url} ${problem} (${seen})`, fix: 'Route the mount path to Atlas and bypass caching for it (no-store); see the path-mount guide.' }
          : { id, ok: true, detail: `${path} ${seen}` };
      } catch (err) {
        return { id, ok: false, detail: `${url} did not answer (${(err as Error).message})`, fix: 'Check the origin is up and the mount path is routed to Atlas.' };
      }
    }),
  );
}
