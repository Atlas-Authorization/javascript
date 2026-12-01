import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { str, type ParsedArgs } from '../args';
import type { RunContext } from '../context';
import { CliError } from '../errors';

/**
 * `atlas init --next --mount <path>`: the files a Next.js App Router app needs for
 * a path mount. Offline: nothing here needs a key. An existing file is refused
 * unless `--force`, before anything is written; an existing .env.example only gets the Atlas variables it lacks appended. `--dry-run` writes nothing.
 */

const SEGMENT = /^[a-z0-9-~][a-z0-9_~.-]*$/;

function parseMount(raw: string | undefined): string {
  const path = raw ?? '/atlas';
  const segments = path.split('/').slice(1);
  if (!path.startsWith('/') || path.endsWith('/') || segments.length > 4 || !segments.every((s) => SEGMENT.test(s))) {
    throw new CliError(
      `--mount must look like /atlas: up to 4 lowercase segments, no trailing slash, none starting with '_' (the App Router never routes those). Got '${path}'.`,
    );
  }
  return path;
}

const mountRoute = (base: string) => `import { createMountHandler } from '@atlasauth/nextjs/server';

// The mount proxies live requests: run it on Node and never cache it.
export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

// If this app has a middleware.ts (or proxy.ts), keep it off the mount and the verify route:
//   export const config = { matcher: ['/((?!${base.slice(1)}(?:/|$)|\\\\.well-known/atlas-verify|_next/static|_next/image|favicon.ico).*)'] };
export const { GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD } = createMountHandler({ basePath: '${base}' });
`;

const VERIFY_ROUTE = `import { createVerifyHandler } from '@atlasauth/nextjs/server';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export const { GET } = createVerifyHandler();
`;

const YAML = `# Atlas config for this app. Plan with: atlas plan atlas.yaml
# Apply with: atlas apply atlas.yaml --secrets-file <a 0600 dotenv file>
instance:
  allowed_origins:
    - \${APP_ORIGIN}
  # Everything below is also an instance setting, so it is indented under instance: (a top-level auth_config: is refused).
  # auth_config:
  #   strategies:
  #     passkey: true

# Redirect URLs: a plain string or { url } both work.
# redirect_urls:
#   - \${APP_ORIGIN}/atlas/callback

# Privacy policy and terms links live under branding.legal (not branding.privacyPolicyUrl).
# branding:
#   legal:
#     privacyUrl: \${APP_ORIGIN}/privacy
#     termsUrl: \${APP_ORIGIN}/terms
#
# Every \${NAME} must be set in the environment or the --secrets-file, or plan and apply stop and list the missing names.

# oauth_providers:
#   - provider: google
#     client_id: \${GOOGLE_CLIENT_ID}
#     mode: native          # needs no client_secret; mode: redirect does

# webhook_endpoints:
#   - url: \${APP_ORIGIN}/api/webhooks/atlas
#     enabled_events: ['user.created']
#     secret: \${ATLAS_WEBHOOK_SECRET}
#     active: golive          # off until \`atlas golive\` passes a test delivery; plan and apply never revert it
`;

const ENV_EXAMPLE = `# Build args: safe to bake into an image. The publishable key is the only one.
NEXT_PUBLIC_ATLAS_PUBLISHABLE_KEY=

# Runtime only. Never pass these as build args: build args stay in the image metadata.
# Check with: atlas doctor --scan-dir .
ATLAS_SECRET_KEY=
ATLAS_WEBHOOK_SECRET=
ATLAS_PROXY_SECRET=

# Runtime, not secret.
ATLAS_UPSTREAM=
ATLAS_VERIFY_TOKEN=
ATLAS_ISSUER=
# No ATLAS_JWKS_URL: the SDK derives the key set URL from ATLAS_ISSUER.
APP_ORIGIN=
`;

/** Write the files; the paths written. */
export function scaffoldNext(ctx: RunContext, args: ParsedArgs): string[] {
  const base = parseMount(str(args.values, 'mount'));
  const root = resolve(str(args.values, 'dir') ?? '.');
  const app = !existsSync(join(root, 'app')) && existsSync(join(root, 'src', 'app')) ? join('src', 'app') : 'app';
  const files: Record<string, string> = {
    'atlas.yaml': YAML,
    [join(app, ...base.split('/').slice(1), '[[...path]]', 'route.ts')]: mountRoute(base),
    [join(app, '.well-known', 'atlas-verify', '[token]', 'route.ts')]: VERIFY_ROUTE,
    '.env.example': ENV_EXAMPLE,
  };
  return writeScaffold(ctx, args, root, files, `Next: run 'atlas setup-guide' for the calls that claim ${base} and take it live.`);
}

/** The stacks `atlas init --stack <name>` scaffolds. */
export const INIT_STACKS = ['vite-hono'] as const;

const VITE_HONO_SERVER = `import { Hono } from 'hono';
import { atlasMiddleware, getAuth, getPrincipal, requireKind, requireScope } from '@atlasauth/hono';

const issuer = process.env.ATLAS_ISSUER!;

export const app = new Hono();

// One middleware for both credentials: a browser session token (Authorization: Bearer <jwt>)
// and an end-user API key (Authorization: Bearer ak_...). The API key check is cached for 60 s and
// dropped within seconds of a revoke through the revoked feed.
app.use(
  '*',
  atlasMiddleware({
    issuer,
    jwksUrl: \`\${issuer.replace(/\\/+$/, '')}/.well-known/jwks.json\`,
    // Former issuers (after a sign-in host change) are read from the instance's discovery document, each with its own end date.
    previousIssuers: 'discovery',
    secretKey: process.env.ATLAS_SECRET_KEY,
    apiKeys: { cacheTtl: 60, revocationFeed: true },
  }),
);

app.get('/api/me', (c) => {
  const { userId, orgId } = getAuth(c);
  return userId ? c.json({ userId, orgId }) : c.json({ error: 'unauthorized' }, 401);
});

// Works for a signed-in browser and for an API key that carries the scope.
app.post('/api/posts', requireScope('posts:write'), (c) => c.json({ ok: true, by: getPrincipal(c)?.kind }));

// API-only: browser sessions are refused.
app.get('/api/export', requireKind('api_key'), (c) => c.json({ orgId: getPrincipal(c)?.orgId }));
`;

const VITE_HONO_PROVIDER = `import { AtlasProvider } from '@atlasauth/react';
import type { ReactNode } from 'react';

// Both values are public and are inlined by Vite at build time. Print them with: atlas env --format vite
export function Atlas({ children }: { children: ReactNode }) {
  return (
    <AtlasProvider
      publishableKey={import.meta.env.VITE_ATLAS_PUBLISHABLE_KEY}
      frontendApi={import.meta.env.VITE_ATLAS_FRONTEND_API}
    >
      {children}
    </AtlasProvider>
  );
}
`;

const VITE_HONO_ENV = `# Browser bundle: Vite inlines VITE_ variables. Both are public. Fill them with: atlas env --format vite
VITE_ATLAS_PUBLISHABLE_KEY=
VITE_ATLAS_FRONTEND_API=

# Server (Hono): runtime only, never VITE_-prefixed. Check with: atlas doctor --scan-dir .
ATLAS_SECRET_KEY=
ATLAS_WEBHOOK_SECRET=
ATLAS_ISSUER=
APP_ORIGIN=
`;

/** `atlas init --stack vite-hono`: a Vite + React SPA with a Hono API. Offline: nothing here needs a key. */
export function scaffoldStack(ctx: RunContext, args: ParsedArgs, stack: string): string[] {
  if (!(INIT_STACKS as readonly string[]).includes(stack)) throw new CliError(`Unknown stack '${stack}'. Available: ${INIT_STACKS.join(', ')}.`);
  const root = resolve(str(args.values, 'dir') ?? '.');
  const files: Record<string, string> = {
    'atlas.yaml': YAML,
    [join('server', 'atlas.ts')]: VITE_HONO_SERVER,
    [join('src', 'atlas-provider.tsx')]: VITE_HONO_PROVIDER,
    '.env.example': VITE_HONO_ENV,
  };
  return writeScaffold(
    ctx,
    args,
    root,
    files,
    "Next: install @atlasauth/hono and @atlasauth/react, wrap your app in <Atlas>, then run 'atlas init --product <name> --instance-env development' and 'atlas env --format vite'.",
  );
}

function writeScaffold(ctx: RunContext, args: ParsedArgs, root: string, files: Record<string, string>, nextLine: string): string[] {
  const force = args.values.force === true;
  const dryRun = args.values['dry-run'] === true;
  // Decide every file first, write after: a refusal leaves nothing half-written.
  const plan: Array<{ file: string; content: string; verb: string }> = [];
  const taken: string[] = [];
  for (const [file, content] of Object.entries(files)) {
    const path = join(root, file);
    if (!existsSync(path)) {
      plan.push({ file, content, verb: 'Wrote' });
      continue;
    }
    const current = readFileSync(path, 'utf8');
    if (current === content) continue;
    if (file === '.env.example' && !force) {
      const extra = missingEnvLines(current, content);
      if (extra.length) plan.push({ file, content: `${current}${current.endsWith('\n') || !current ? '' : '\n'}\n# Atlas\n${extra.join('\n')}\n`, verb: 'Appended to' });
    } else if (force) {
      plan.push({ file, content, verb: 'Wrote' });
    } else {
      taken.push(file);
    }
  }
  if (taken.length) {
    throw new CliError(`Already there: ${taken.join(', ')}. Nothing was written. Move them aside, or re-run with --force.`);
  }
  for (const { file, content, verb } of plan) {
    if (dryRun) {
      ctx.io.out(`Would ${verb === 'Wrote' ? 'write' : 'append to'} ${file}`);
      continue;
    }
    mkdirSync(dirname(join(root, file)), { recursive: true });
    writeFileSync(join(root, file), content);
    ctx.io.out(`${verb} ${file}`);
  }
  if (dryRun) ctx.io.out('Dry run: nothing was written.');
  ctx.io.out(nextLine);
  return plan.map((p) => p.file);
}

/** The KEY= lines of `template` whose KEY has no uncommented line in `current`. */
function missingEnvLines(current: string, template: string): string[] {
  const have = new Set(current.split(/\r?\n/).map((l) => /^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=/.exec(l)?.[1]).filter(Boolean));
  return template.split('\n').filter((l) => {
    const name = /^([A-Z][A-Z0-9_]*)=/.exec(l)?.[1];
    return name !== undefined && !have.has(name);
  });
}

/** The create-atlas-app templates `atlas init <template>` (or `--template`) hands over to. */
export const INIT_TEMPLATES = ['nextjs-local-users'] as const;

/**
 * `atlas init nextjs-local-users [--dir <app>]`: scaffold the starter app that keeps your own user
 * table in step with Atlas, by running the published create-atlas-app generator. Offline files
 * only; nothing here needs a key. Returns the generator's exit code.
 */
export async function scaffoldTemplate(ctx: RunContext, template: string, dir: string | undefined): Promise<number> {
  const target = dir ?? 'my-atlas-app';
  const args = ['--yes', '@atlasauth/create-atlas-app@latest', target, '--template', template, '--yes'];
  ctx.io.out(`Scaffolding ${template} into ${target} with create-atlas-app...`);
  const run =
    ctx.exec ??
    ((cmd: string, a: string[], o: { cwd: string }) =>
      new Promise<number>((done) => {
        const child = spawn(cmd, a, { cwd: o.cwd, stdio: 'inherit', shell: process.platform === 'win32' });
        child.on('error', () => done(127));
        child.on('exit', (code) => done(code ?? 1));
      }));
  const code = await run('npx', args, { cwd: process.cwd() });
  if (code !== 0) ctx.io.err(`create-atlas-app exited ${code}. Run it yourself: npx @atlasauth/create-atlas-app ${target} --template ${template}`);
  return code;
}
