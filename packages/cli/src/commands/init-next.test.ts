import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { MemoryConfigStore } from '../config';
import type { ManagementClient, RunContext } from '../context';
import { captureIO } from '../io';
import { run } from '../run';

describe('atlas init <template>', () => {
  const make = (exec: RunContext['exec']): RunContext => ({
    io: captureIO(),
    env: {},
    config: new MemoryConfigStore({ active_profile: 'default', profiles: {} }),
    prompt: { text: async () => '', secret: async () => '' },
    makeClient: () => ({}) as ManagementClient,
    readFile: () => '',
    exec,
  });

  it('runs create-atlas-app with the template and the directory', async () => {
    const seen: Array<{ cmd: string; args: string[] }> = [];
    const code = await run(['init', 'nextjs-local-users', '--dir', 'shop'], make(async (cmd, args) => (seen.push({ cmd, args }), 0)));
    expect(code).toBe(0);
    expect(seen[0]!.cmd).toBe('npx');
    expect(seen[0]!.args).toEqual(expect.arrayContaining(['shop', '--template', 'nextjs-local-users']));
  });

  it('refuses an unknown template without running anything', async () => {
    const seen: string[] = [];
    const code = await run(['init', 'nope'], make(async (cmd) => (seen.push(cmd), 0)));
    expect(code).not.toBe(0);
    expect(seen).toEqual([]);
  });
});

describe('atlas init --next', () => {
  it('writes a Node, non-cached mount, the matcher exclusion and working commented config examples', async () => {
    const root = mkdtempSync(join(tmpdir(), 'init-next-'));
    const ctx: RunContext = {
      io: captureIO(),
      env: {},
      config: new MemoryConfigStore({ active_profile: 'default', profiles: {} }),
      prompt: { text: async () => '', secret: async () => '' },
      makeClient: () => ({}) as ManagementClient,
      readFile: () => '',
    };
    expect(await run(['init', '--next', '--dir', root], ctx)).toBe(0);
    const route = readFileSync(join(root, 'app', 'atlas', '[[...path]]', 'route.ts'), 'utf8');
    expect(route).toContain("export const runtime = 'nodejs';");
    expect(route).toContain("export const dynamic = 'force-dynamic';");
    expect(route).toContain('matcher:');
    const yaml = readFileSync(join(root, 'atlas.yaml'), 'utf8');
    expect(yaml).toContain('# redirect_urls:');
    expect(yaml).toContain('privacyUrl');
    expect(yaml).toContain('indented under instance:');
    expect(readFileSync(join(root, '.env.example'), 'utf8')).not.toContain('ATLAS_JWKS_URL=');
  });
});

describe('atlas init --next with existing files', () => {
  const ctxOf = (): RunContext => ({
    io: captureIO(),
    env: {},
    config: new MemoryConfigStore({ active_profile: 'default', profiles: {} }),
    prompt: { text: async () => '', secret: async () => '' },
    makeClient: () => ({}) as ManagementClient,
    readFile: () => '',
  });

  it('appends only the missing Atlas variables to an existing .env.example, and a second run adds nothing', async () => {
    const root = mkdtempSync(join(tmpdir(), 'init-next-env-'));
    writeFileSync(join(root, '.env.example'), 'DATABASE_URL=\nATLAS_SECRET_KEY=keep-me\n');
    expect(await run(['init', '--next', '--dir', root], ctxOf())).toBe(0);
    const once = readFileSync(join(root, '.env.example'), 'utf8');
    expect(once).toContain('DATABASE_URL=');
    expect(once).toContain('ATLAS_SECRET_KEY=keep-me');
    expect(once.match(/^ATLAS_SECRET_KEY=/gm)).toHaveLength(1);
    expect(once).toContain('NEXT_PUBLIC_ATLAS_PUBLISHABLE_KEY=');
    expect(await run(['init', '--next', '--dir', root], ctxOf())).toBe(0);
    expect(readFileSync(join(root, '.env.example'), 'utf8')).toBe(once);
  });

  it('--dry-run writes nothing', async () => {
    const root = mkdtempSync(join(tmpdir(), 'init-next-dry-'));
    const ctx = ctxOf();
    expect(await run(['init', '--next', '--dry-run', '--dir', root], ctx)).toBe(0);
    expect(existsSync(join(root, 'atlas.yaml'))).toBe(false);
    expect(existsSync(join(root, '.env.example'))).toBe(false);
  });
});

describe('atlas init --stack vite-hono', () => {
  const ctxOf = (): RunContext => ({
    io: captureIO(),
    env: {},
    config: new MemoryConfigStore({ active_profile: 'default', profiles: {} }),
    prompt: { text: async () => '', secret: async () => '' },
    makeClient: () => ({}) as ManagementClient,
    readFile: () => '',
  });

  it('writes the Hono middleware, the provider and VITE_ variable names', async () => {
    const root = mkdtempSync(join(tmpdir(), 'init-vite-hono-'));
    expect(await run(['init', '--stack', 'vite-hono', '--dir', root], ctxOf())).toBe(0);
    const server = readFileSync(join(root, 'server', 'atlas.ts'), 'utf8');
    expect(server).toContain("from '@atlasauth/hono'");
    expect(server).toContain('apiKeys: { cacheTtl: 60, revocationFeed: true }');
    expect(server).toContain("replace(/\\/+$/, '')");
    const provider = readFileSync(join(root, 'src', 'atlas-provider.tsx'), 'utf8');
    expect(provider).toContain('import.meta.env.VITE_ATLAS_PUBLISHABLE_KEY');
    expect(provider).toContain('import.meta.env.VITE_ATLAS_FRONTEND_API');
    const env = readFileSync(join(root, '.env.example'), 'utf8');
    expect(env).toContain('VITE_ATLAS_PUBLISHABLE_KEY=');
    expect(env).not.toMatch(/VITE_ATLAS_(SECRET|WEBHOOK)/);
    expect(existsSync(join(root, 'atlas.yaml'))).toBe(true);
  });

  it('refuses an unknown stack and leaves existing files alone without --force', async () => {
    const root = mkdtempSync(join(tmpdir(), 'init-vite-hono-'));
    expect(await run(['init', '--stack', 'nope', '--dir', root], ctxOf())).not.toBe(0);
    writeFileSync(join(root, 'atlas.yaml'), 'mine');
    expect(await run(['init', '--stack', 'vite-hono', '--dir', root], ctxOf())).not.toBe(0);
    expect(readFileSync(join(root, 'atlas.yaml'), 'utf8')).toBe('mine');
    expect(existsSync(join(root, 'server'))).toBe(false);
  });
});
