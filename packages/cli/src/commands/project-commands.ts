import { basename, dirname } from 'node:path';
import { AtlasApiError } from '@atlasauth/backend';
import { str, type ParsedArgs } from '../args';
import type { RunContext } from '../context';
import { CliError } from '../errors';
import type { ConfigHttp } from '../config-http';
import { ttyOf } from '../context';
import { printJson, renderTable, type Column } from '../output';
import { redactDeep } from '../redact';
import {
  findInstance,
  httpFor,
  instanceSecretFromFile,
  parseInstanceEnv,
  readManifest,
  type ProjectInstance,
  type ProjectManifest,
} from '../project';
import { deliverSecret, productDir, writeSecretFile } from '../secrets';
import { envApiUrl, requireArg, resolveAuth, wantsJson } from './shared';
import { declaredCookiesCheck, loginReadinessCheck, mountAliveCheck, parseOrigin, pathMountCheck, preflightCheck } from './golive';
import { scanForSecrets } from './doctor-scan';
import { doctorResourceServer } from './doctor-rs';

/**
 * The project commands that sit beside `atlas init`: `preflight` (a CI gate),
 * `env` (deploy variables without secrets) and `client rotate` (a new OAuth
 * client secret, written straight to its file).
 */

/**
 * The instance credential a project command runs with:
 *  - `--instance <id>`: the instance's secret file from a project manifest;
 *  - `--product <name>` [`--instance-env`]: that project's instance;
 *  - otherwise the profile / ATLAS_SECRET_KEY, as every other command.
 */
export function instanceCredential(
  ctx: RunContext,
  args: ParsedArgs,
): { secretKey: string; apiUrl: string; manifest?: ProjectManifest; instance?: ProjectInstance } {
  const v = args.values;
  const instanceId = str(v, 'instance');
  const product = str(v, 'product');
  if (instanceId) {
    const found = findInstance(ctx.env, instanceId, product);
    if (!found) {
      throw new CliError(
        `No project manifest knows instance ${instanceId}${product ? ` (product '${product}')` : ''}. Run 'atlas init' for it, or use ATLAS_SECRET_KEY.`,
      );
    }
    return {
      secretKey: instanceSecretFromFile(found.instance),
      apiUrl: envApiUrl(ctx.env) || found.manifest.api_url,
      manifest: found.manifest,
      instance: found.instance,
    };
  }
  if (product) {
    const { manifest, instance } = projectInstance(ctx, args, product);
    return {
      secretKey: instanceSecretFromFile(instance),
      apiUrl: envApiUrl(ctx.env) || manifest.api_url,
      manifest,
      instance,
    };
  }
  const auth = resolveAuth(ctx, v);
  return { secretKey: auth.secretKey, apiUrl: auth.apiUrl };
}

/** The manifest instance for `--product` + `--instance-env` (default: production, else the only one). */
function projectInstance(
  ctx: RunContext,
  args: ParsedArgs,
  product: string,
): { manifest: ProjectManifest; instance: ProjectInstance } {
  const manifest = readManifest(ctx.env, product);
  if (!manifest) {
    throw new CliError(`No project '${product}' at ${productDir(ctx.env, product)}. Run 'atlas init --product ${product}' first.`);
  }
  const requested = str(args.values, 'instance-env');
  const envs = Object.keys(manifest.instances) as Array<keyof ProjectManifest['instances']>;
  const env = requested
    ? parseInstanceEnv(requested, 'production')
    : manifest.instances.production
      ? 'production'
      : envs.length === 1
        ? envs[0]!
        : 'production';
  const instance = manifest.instances[env];
  if (!instance) throw new CliError(`Project '${product}' has no ${env} instance. Run 'atlas init --product ${product} --instance-env ${env}'.`);
  return { manifest, instance };
}

// ---- atlas preflight ---------------------------------------------------------

interface PreflightFinding {
  severity: 'error' | 'warning' | 'info';
  code: string;
  message: string;
  fix: string;
  /** Known and accepted (never on an error): shown, not counted. */
  acknowledged?: { reason: string };
  /** The exact call that fixes it. */
  fix_call?: { method: string; path: string; body?: unknown };
  /** The CLI command that fixes it. */
  /** Applying `fix_call` cannot break anything: `--fix` may offer it. */
  safe_to_autofix?: boolean;
}

/** The only calls `--fix` makes: marked safe by the server, a write, on the Backend API. */
function canAutofix(f: PreflightFinding): boolean {
  const call = f.fix_call;
  return (
    f.safe_to_autofix === true &&
    !f.acknowledged &&
    !!call &&
    typeof call.path === 'string' &&
    ['POST', 'PUT', 'PATCH', 'DELETE'].includes(String(call.method).toUpperCase()) &&
    call.path.startsWith('/v1/') &&
    !call.path.includes('..')
  );
}

/** `--fix`: offer each safe finding, apply what is confirmed. A refused call does not stop the rest. */
async function applyFixes(ctx: RunContext, api: ConfigHttp, findings: PreflightFinding[], yes: boolean, log: (l: string) => void): Promise<void> {
  const fixable = findings.filter(canAutofix);
  if (!fixable.length) {
    log('Nothing here can be fixed automatically.');
    return;
  }
  log(`${fixable.length} finding(s) can be fixed:`);
  for (const f of fixable) log(`  ${f.code}: ${f.fix_call!.method} ${f.fix_call!.path}`);
  for (const f of fixable) {
    const call = f.fix_call!;
    if (!yes) {
      const answer = (await ctx.prompt.text(`Fix ${f.code} with ${call.method} ${call.path}? [y/N]`, { default: 'n' })).trim().toLowerCase();
      if (answer !== 'y' && answer !== 'yes') continue;
    }
    try {
      const method = call.method.toUpperCase();
      if (method === 'POST') await api.post(call.path, call.body ?? {});
      else if (method === 'PUT') await api.put(call.path, call.body ?? {});
      else if (method === 'PATCH') await api.patch(call.path, call.body ?? {});
      else await api.delete(call.path, call.body);
      log(`Fixed ${f.code}.`);
    } catch (err) {
      if (!(err instanceof AtlasApiError)) throw err;
      log(`Could not fix ${f.code}: ${err.message}`);
    }
  }
}

const FINDING_COLUMNS: Column<PreflightFinding>[] = [
  { header: 'SEVERITY', get: (f) => f.severity },
  { header: 'CODE', get: (f) => f.code },
  { header: 'MESSAGE', get: (f) => f.message },
];

/** One check in `--json`: a stable shape whatever the server adds to a finding. An acknowledged finding is `info`. */
export function checkRow(f: PreflightFinding): { id: string; status: 'error' | 'warning' | 'info' | 'ok'; detail: string; remedy: string | null } {
  const call = f.fix_call;
  return {
    id: f.code,
    status: f.acknowledged ? 'info' : f.severity,
    detail: f.message,
    remedy: call ? `${call.method} ${call.path}${call.body === undefined ? '' : ` ${JSON.stringify(call.body)}`}` : f.fix || null,
  };
}

/**
 * `--ack <code>`: accept a known warning or info finding (PUT /v1/instance/preflight/acks/{code}). It stays listed, marked
 * acknowledged, and stops counting. Errors are never acknowledgeable: the server refuses them.
 */
export async function ackFinding(ctx: RunContext, api: ConfigHttp, args: ParsedArgs, log: (l: string) => void): Promise<void> {
  const code = str(args.values, 'ack');
  if (code === undefined) return;
  if (!/^[a-z0-9_]+$/.test(code)) throw new CliError(`--ack must be a finding code such as issuer_changed_recently, got '${code}'.`);
  const reason = str(args.values, 'ack-reason') ?? `acknowledged from the CLI (atlas ${args.positionals[0] ?? 'preflight'} --ack)`;
  await api.put(`/v1/instance/preflight/acks/${encodeURIComponent(code)}`, { reason });
  log(`Acknowledged ${code}. It stays listed but no longer counts. Undo: DELETE /v1/instance/preflight/acks/${code}.`);
}

/** `atlas preflight` (alias `health`) — run the instance's setup checks; exit 1 on errors (or warnings with --fail-on warning). */
export async function preflight(ctx: RunContext, args: ParsedArgs, verb: 'preflight' | 'health' = 'preflight'): Promise<number> {
  const failOn = str(args.values, 'fail-on') ?? 'error';
  if (failOn !== 'error' && failOn !== 'warning' && failOn !== 'never') {
    throw new CliError(`--fail-on must be error, warning or never, got '${failOn}'.`);
  }
  const fix = args.values.fix === true;
  const tty = ttyOf(ctx);
  if (fix && args.values.yes !== true && !(tty.stdin && tty.stdout)) {
    throw new CliError('preflight --fix asks before each fix and there is no terminal here. Review the findings, then pass --yes.');
  }
  const cred = instanceCredential(ctx, args);
  const api = httpFor(ctx, cred);
  await ackFinding(ctx, api, args, (l) => (wantsJson(args.values) ? ctx.io.err(l) : ctx.io.out(l)));
  let raw = await api.get<{ ok: boolean; findings: PreflightFinding[] }>('/v1/instance/preflight');
  if (fix) {
    await applyFixes(ctx, api, raw.findings ?? [], args.values.yes === true, (l) => (wantsJson(args.values) ? ctx.io.err(l) : ctx.io.out(l)));
    raw = await api.get<{ ok: boolean; findings: PreflightFinding[] }>('/v1/instance/preflight');
  }
  // Fixes above use the raw calls; everything printed from here on is redacted.
  const report = redactDeep(raw);
  const findings = report.findings ?? [];
  const counted = findings.filter((f) => !f.acknowledged);
  const errors = counted.filter((f) => f.severity === 'error').length;
  const warnings = counted.filter((f) => f.severity === 'warning').length;
  const acknowledged = findings.length - counted.length;
  const failed = failOn !== 'never' && (errors > 0 || (failOn === 'warning' && warnings > 0));

  if (wantsJson(args.values)) {
    printJson(ctx.io, verb === 'health' ? findings.map(checkRow) : { ...report, checks: findings.map(checkRow) });
  } else if (findings.length === 0) {
    ctx.io.out('Preflight passed: no findings.');
  } else {
    ctx.io.out(renderTable(FINDING_COLUMNS, findings));
    ctx.io.out('');
    for (const f of counted.filter((x) => x.severity !== 'info')) {
      ctx.io.out(`${f.code}: ${f.fix}`);
      if (f.fix_call) ctx.io.out(`  call: ${f.fix_call.method} ${f.fix_call.path}${f.fix_call.body === undefined ? '' : ` ${JSON.stringify(f.fix_call.body)}`}`);
    }
    for (const f of findings.filter((x) => x.acknowledged)) {
      ctx.io.out(`${f.code}: acknowledged (${f.acknowledged!.reason})`);
    }
    ctx.io.out('');
    ctx.io.out(
      `${errors} error(s), ${warnings} warning(s), ${counted.length - errors - warnings} info${acknowledged ? `, ${acknowledged} acknowledged` : ''}.`,
    );
  }
  if (failed) {
    ctx.io.err(
      `atlas: preflight failed (${errors} error(s)${failOn === 'warning' ? `, ${warnings} warning(s)` : ''}).`,
    );
    return 1;
  }
  return 0;
}

// ---- atlas doctor ---------------------------------------------------------------

interface HealthCheckRow {
  id: string;
  ok: boolean | null;
  detail: string;
  fix: string | null;
  hop?: string;
  source: string;
  severity?: 'error' | 'warning' | 'info';
}

/** One state per row, same as `atlas health` and golive: errors FAIL, warnings WARN, info and unknown are notes. */
type RowState = 'ok' | 'FAIL' | 'WARN' | 'note';
export function rowState(c: Pick<HealthCheckRow, 'ok' | 'severity'>): RowState {
  if (c.ok === true) return 'ok';
  if (c.ok === null || c.severity === 'info') return 'note';
  return c.severity === 'warning' ? 'WARN' : 'FAIL';
}

const HEALTH_COLUMNS: Column<HealthCheckRow>[] = [
  { header: 'STATE', get: (c) => { const st = rowState(c); return st === 'note' ? '-' : st; } },
  { header: 'CHECK', get: (c) => c.id },
  { header: 'HOP', get: (c) => c.hop ?? '' },
  { header: 'DETAIL', get: (c) => c.detail },
];

/** `atlas doctor` — the integration-health report; exit 1 when a check fails. */
export async function doctor(ctx: RunContext, args: ParsedArgs): Promise<number> {
  // `atlas doctor rs <url>` probes a resource server from outside: no key.
  if (args.positionals[1] === 'rs') return doctorResourceServer(ctx, args.positionals[2], wantsJson(args.values));
  const scanDir = str(args.values, 'scan-dir');
  const scanImage = str(args.values, 'scan-image');
  if (scanDir !== undefined || scanImage !== undefined) return scanForSecrets(ctx, { dir: scanDir, image: scanImage, json: wantsJson(args.values) });
  const cred = instanceCredential(ctx, args);
  const q = new URLSearchParams();
  const only = str(args.values, 'only');
  if (only) q.set('only', only);
  if (args.values['no-probe'] === true) q.set('probe', 'false');
  const qs = q.toString();
  const api = httpFor(ctx, cred);
  await ackFinding(ctx, api, args, (l) => (wantsJson(args.values) ? ctx.io.err(l) : ctx.io.out(l)));
  const report = redactDeep(
    await api.get<{ ok: boolean; checks: HealthCheckRow[]; summary: { failing: number; passing: number; unknown: number; warning?: number } }>(`/v1/integration-health${qs ? `?${qs}` : ''}`),
  );
  // --origin: the go-live checks for that origin join the same report.
  const originRaw = str(args.values, 'origin');
  if (originRaw) {
    const origin = parseOrigin(originRaw, 'doctor');
    const domains = await api.get<{ data: Array<{ method?: string; host: string; base_path?: string | null }> }>('/v1/domains').catch(() => ({ data: [] }));
    const mount = domains.data.find((d) => d.method === 'path' && d.host === origin.host);
    const extra = (
      await Promise.all([
        preflightCheck(api),
        loginReadinessCheck(api, origin.origin),
        pathMountCheck(api, origin.host),
        declaredCookiesCheck(api),
        mountAliveCheck(origin, mount?.base_path, ctx.fetch),
      ])
    ).flat();
    for (const c of extra) {
      report.checks.push({ id: c.id, ok: c.ok, detail: c.detail, fix: c.fix ?? null, source: 'origin', ...(c.severity ? { severity: c.severity } : {}) });
    }
  }
  // One severity per row (the server's own counts treat every non-ok row as failing): recount from the rows so the summary matches what is printed.
  const states = report.checks.map(rowState);
  const count = (st: RowState) => states.filter((x) => x === st).length;
  report.summary = { failing: count('FAIL'), warning: count('WARN'), passing: count('ok'), unknown: count('note') };
  const failOn = str(args.values, 'fail-on') ?? 'error';
  if (!['error', 'warning', 'never'].includes(failOn)) throw new CliError(`--fail-on must be error, warning or never, got '${failOn}'.`);
  report.ok = failOn === 'never' || (report.summary.failing === 0 && !(failOn === 'warning' && (report.summary.warning ?? 0) > 0));
  if (wantsJson(args.values)) {
    printJson(ctx.io, report);
  } else {
    const rank = { FAIL: 0, WARN: 1, ok: 2, note: 3 } as const;
    const rows = [...report.checks].sort((a, b) => rank[rowState(a)] - rank[rowState(b)]);
    ctx.io.out(renderTable(HEALTH_COLUMNS, rows));
    const failing = rows.filter((c) => (rowState(c) === 'FAIL' || rowState(c) === 'WARN') && c.fix);
    if (failing.length) {
      ctx.io.out('');
      for (const c of failing) ctx.io.out(`${c.id}: ${c.fix}`);
    }
    ctx.io.out('');
    ctx.io.out(`${report.summary.failing} failing, ${report.summary.warning} warning, ${report.summary.passing} passing, ${report.summary.unknown} not known or not configured.`);
  }
  if (!report.ok) {
    ctx.io.err(`atlas: ${report.summary.failing} integration check(s) failing${report.summary.warning ? `, ${report.summary.warning} warning(s)` : ''}.`);
    return 1;
  }
  return 0;
}

// ---- atlas env ----------------------------------------------------------------

const FORMATS = ['dotenv', 'coolify', 'vercel', 'k8s', 'vite'] as const;
type EnvFormat = (typeof FORMATS)[number];

/**
 * When the issuer is a custom domain or path mount (not the Frontend API host), verifiers must fetch the keys from
 * that same issuer, and the Frontend API host is only the previous issuer they still accept.
 */
export function mountEndpoints(pub: Record<string, string>): void {
  const issuer = pub.ATLAS_ISSUER?.replace(/\/+$/, '');
  const fapi = pub.ATLAS_FRONTEND_API?.replace(/\/+$/, '');
  if (!issuer || !fapi || issuer === fapi) return;
  pub.ATLAS_DISCOVERY_URL = `${issuer}/.well-known/openid-configuration`;
  pub.ATLAS_JWKS_URI = `${issuer}/.well-known/jwks.json`;
  pub.ATLAS_PREVIOUS_ISSUERS = fapi;
}

/** Public values, then each secret as a reference to its file — never the value. */
export async function envCommand(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const format = (str(args.values, 'format') ?? 'dotenv') as EnvFormat;
  if (!FORMATS.includes(format)) throw new CliError(`--format must be one of: ${FORMATS.join(', ')} (got '${format}').`);
  const product = str(args.values, 'product');
  const pub: Record<string, string> = {};
  const secrets: Array<{ key: string; file: string }> = [];
  let environment: string;
  let label: string;

  if (product) {
    const { manifest, instance } = projectInstance(ctx, args, product);
    environment = instance.environment;
    label = product;
    pub.ATLAS_PUBLISHABLE_KEY = instance.publishable_key;
    pub.ATLAS_API_BASE = manifest.api_url;
    pub.ATLAS_API_URL = manifest.api_url;
    if (instance.frontend_api_host) pub.ATLAS_FRONTEND_API = `https://${instance.frontend_api_host}`;
    if (instance.issuer) pub.ATLAS_ISSUER = instance.issuer;
    if (instance.discovery_url) pub.ATLAS_DISCOVERY_URL = instance.discovery_url;
    if (instance.jwks_uri) pub.ATLAS_JWKS_URI = instance.jwks_uri;
    if (instance.oauth_client) pub.ATLAS_CLIENT_ID = instance.oauth_client.client_id;
    secrets.push({ key: 'ATLAS_SECRET_KEY', file: instance.secret_file });
    if (instance.oauth_client?.secret_file) secrets.push({ key: 'ATLAS_CLIENT_SECRET', file: instance.oauth_client.secret_file });
    if (instance.webhook?.secret_file) secrets.push({ key: 'ATLAS_WEBHOOK_SECRET', file: instance.webhook.secret_file });
  } else {
    // No project manifest: read the public values straight from the instance the credential belongs to.
    const cred = instanceCredential(ctx, args);
    const live = await httpFor(ctx, cred).get<{
      id: string;
      environment: string;
      publishable_key: string;
      frontend_api_host?: string | null;
      issuer?: string | null;
      discovery_url?: string | null;
      jwks_uri?: string | null;
    }>('/v1/instance');
    environment = live.environment;
    label = live.id;
    pub.ATLAS_PUBLISHABLE_KEY = live.publishable_key;
    pub.ATLAS_API_BASE = cred.apiUrl;
    pub.ATLAS_API_URL = cred.apiUrl;
    if (live.frontend_api_host) pub.ATLAS_FRONTEND_API = `https://${live.frontend_api_host}`;
    if (live.issuer) pub.ATLAS_ISSUER = live.issuer;
    if (live.discovery_url) pub.ATLAS_DISCOVERY_URL = live.discovery_url;
    if (live.jwks_uri) pub.ATLAS_JWKS_URI = live.jwks_uri;
  }

  mountEndpoints(pub);

  if (wantsJson(args.values)) {
    printJson(ctx.io, { product: product ?? null, environment, public: pub, secret_files: Object.fromEntries(secrets.map((s) => [s.key, s.file])) });
    return 0;
  }

  const out = (l: string) => ctx.io.out(l);
  if (format === 'dotenv') {
    out(`# ${label} (${environment}): public values`);
    for (const [k, v] of Object.entries(pub)) out(`${k}=${v}`);
    out('# ATLAS_JWKS_URL is not part of the set: the SDKs derive the key set URL from ATLAS_ISSUER, so remove it if your hosting still has it.');
    out('# Secrets are not printed. Each *_FILE variable names the 0600 file that holds it.');
    for (const s of secrets) out(`${s.key}_FILE=${s.file}`);
  } else if (format === 'vite') {
    // Vite inlines only VITE_-prefixed variables into the browser bundle: the publishable key and the Frontend API are public, nothing else may carry the prefix.
    out(`# ${label} (${environment}): browser bundle (Vite inlines VITE_ variables at build time; these two are public).`);
    out(`VITE_ATLAS_PUBLISHABLE_KEY=${pub.ATLAS_PUBLISHABLE_KEY}`);
    if (pub.ATLAS_FRONTEND_API) out(`VITE_ATLAS_FRONTEND_API=${pub.ATLAS_FRONTEND_API}`);
    out('# Server (your Hono API), never VITE_-prefixed:');
    for (const [k, v] of Object.entries(pub)) if (k !== 'ATLAS_PUBLISHABLE_KEY') out(`${k}=${v}`);
    for (const s of secrets) out(`${s.key}_FILE=${s.file}`);
  } else if (format === 'coolify') {
    out(`# ${label} (${environment}): paste into Coolify → Environment Variables (Developer view).`);
    for (const [k, v] of Object.entries(pub)) out(`${k}=${v}`);
    out('# Secrets: copy each value from its file (mark them as secret in Coolify):');
    for (const s of secrets) out(`${s.key}=@${s.file}`);
  } else if (format === 'k8s') {
    out(k8sManifest(label, environment, pub, secrets));
  } else {
    out(`# ${label} (${environment}): Vercel CLI commands. Secrets are piped from their files, never echoed.`);
    const target = environment === 'production' ? 'production' : 'preview';
    for (const [k, v] of Object.entries(pub)) out(`printf '%s' '${v.replace(/'/g, "'\\''")}' | vercel env add ${k} ${target}`);
    for (const s of secrets) out(`sed -n 's/^${s.key}=//p' '${s.file}' | tr -d '\\n' | vercel env add ${s.key} ${target}`);
  }
  return 0;
}

/** DNS-1123 name fragment for a Kubernetes resource. */
function k8sName(raw: string): string {
  return raw.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'atlas';
}

/** YAML double-quoted scalar (JSON strings are valid YAML). */
const yamlStr = (v: string) => JSON.stringify(v);

/**
 * Kubernetes output: a ConfigMap with the public values, `kubectl create secret`
 * commands that read each secret straight from its 0600 file (so a value never
 * passes through this output), and the container `envFrom` / `secretKeyRef`
 * snippet that wires both in.
 */
export function k8sManifest(
  product: string,
  environment: string,
  pub: Record<string, string>,
  secrets: Array<{ key: string; file: string }>,
): string {
  const base = `${k8sName(product)}-atlas`;
  const lines: string[] = [
    `# ${product} (${environment}): Kubernetes. Public values go in a ConfigMap; secrets are created from their 0600 files.`,
    'apiVersion: v1',
    'kind: ConfigMap',
    'metadata:',
    `  name: ${base}`,
    'data:',
    ...Object.entries(pub).map(([k, v]) => `  ${k}: ${yamlStr(v)}`),
    '---',
    '# Create each secret from its file (nothing is printed or stored in this manifest):',
  ];
  for (const s of secrets) {
    lines.push(`#   kubectl create secret generic ${base}-${k8sName(s.key)} --from-env-file='${s.file.replace(/'/g, "'\\''")}'`);
  }
  lines.push(
    '---',
    '# Container spec fragment:',
    '#   envFrom:',
    `#     - configMapRef: { name: ${base} }`,
    '#   env:',
  );
  for (const s of secrets) {
    lines.push(`#     - name: ${s.key}`, `#       valueFrom: { secretKeyRef: { name: ${base}-${k8sName(s.key)}, key: ${s.key} } }`);
  }
  return lines.join('\n');
}

// ---- atlas client rotate ----------------------------------------------------------

/** `atlas client rotate <id> [--now | --overlap <seconds>]` — the new secret goes straight to its file. */
export async function client(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const sub = args.positionals[1];
  if (sub !== 'rotate') {
    throw new CliError(sub ? `Unknown subcommand 'client ${sub}'. Try: rotate.` : 'client needs a subcommand: rotate.');
  }
  const ref = requireArg(args.positionals, 2, 'client-id');
  const v = args.values;
  const overlapRaw = str(v, 'overlap');
  if (v.now === true && overlapRaw !== undefined) throw new CliError('Pass --now or --overlap, not both.');
  let overlapSeconds: number | undefined;
  if (v.now === true) overlapSeconds = 0;
  else if (overlapRaw !== undefined) {
    const n = Number(overlapRaw);
    if (!Number.isInteger(n) || n < 0) throw new CliError(`--overlap must be a whole number of seconds, got '${overlapRaw}'.`);
    overlapSeconds = n;
  }

  const cred = instanceCredential(ctx, args);
  const api = httpFor(ctx, cred);

  // Accept the internal id or the public client_id.
  let id = ref;
  if (ref.startsWith('client_')) {
    const rows = (await api.get<{ data?: Array<{ id: string; client_id: string }> }>('/v1/oauth_clients')).data ?? [];
    const match = rows.find((c) => c.client_id === ref);
    if (!match) throw new CliError(`No OAuth client with client_id ${ref} on this instance.`);
    id = match.id;
  }

  let res: { id: string; client_id: string; client_secret: string; previous_secret_expires_at?: number | null };
  try {
    res = await api.post(`/v1/oauth_clients/${id}/rotate_secret`, overlapSeconds === undefined ? {} : { overlap_seconds: overlapSeconds });
  } catch (err) {
    if (err instanceof AtlasApiError && err.status === 404) throw new CliError(`No OAuth client ${ref} on this instance.`);
    throw err;
  }

  const product = str(v, 'product') ?? cred.manifest?.product;
  const env = cred.instance?.environment;
  const known = cred.instance?.oauth_client?.id === res.id ? cred.instance.oauth_client.secret_file : null;
  // Beside the key, in the layout that key's file is in.
  const keyFile = cred.instance?.secret_file;
  const nested = keyFile !== undefined && basename(keyFile) === 'atlas.env' && cred.instance?.oauth_client?.id === res.id;
  const fileName = known ? basename(known) : nested ? 'oauth-client.env' : product && env && cred.instance?.oauth_client?.id === res.id ? `${env}-oauth-client.env` : `oauth-client-${res.id}.env`;
  const entries = { ATLAS_CLIENT_ID: res.client_id, ATLAS_CLIENT_SECRET: res.client_secret };
  if (v['print-secret'] === true) {
    deliverSecret({ io: ctx.io, env: ctx.env, product: product ?? 'atlasauth', fileName, entries, label: 'The new client secret', printSecret: true });
  } else {
    // A rotation replaces the file by design: the old secret is the one being retired.
    const { path } = writeSecretFile(known ? dirname(known) : nested ? dirname(keyFile!) : productDir(ctx.env, product ?? 'atlasauth'), fileName, entries, {
      force: true,
      comment: `OAuth client ${res.id}. Server-side only.`,
    });
    ctx.io.out(`New client secret for ${res.client_id} written to ${path} (mode 0600).`);
  }

  const expires = res.previous_secret_expires_at;
  if (overlapSeconds === 0 || expires === null) ctx.io.out('The previous secret stopped working immediately.');
  else if (typeof expires === 'number') ctx.io.out(`The previous secret keeps working until ${new Date(expires).toISOString()}.`);
  else ctx.io.out('The API did not say when the previous secret stops working; assume immediately and deploy the new one now.');
  return 0;
}
