import { describe, expect, it } from 'vitest';
import { MemoryConfigStore } from '../config';
import type { ManagementClient, RunContext } from '../context';
import { captureIO } from '../io';
import { run } from '../run';
import { compareVersions, entriesBetween } from './upgrade';

const CHANGELOG = `# @atlasauth/backend changelog

## 0.72.0

- **breaking:** \`createThing()\` now needs \`issuer\`.
  It used to default it.
- A new helper.

## 0.71.0

- **behaviour:** Tokens expire sooner.

## 0.70.0

- Old entry.
`;

function ctx(files: Record<string, string>) {
  const io = captureIO();
  const c: RunContext = {
    io,
    env: {},
    config: new MemoryConfigStore({ active_profile: 'default', profiles: {} }),
    prompt: { text: async () => '', secret: async () => '' },
    makeClient: () => ({}) as ManagementClient,
    readFile: (p) => {
      const hit = Object.entries(files).find(([k]) => p.endsWith(k));
      if (!hit) throw new Error('ENOENT');
      return hit[1];
    },
  };
  return { c, io };
}

describe('entriesBetween', () => {
  it('keeps versions after --from up to the installed one, with tags and wrapped lines', () => {
    const e = entriesBetween(CHANGELOG, '0.70.0', '0.72.0');
    expect(e.map((x) => [x.version, x.tag])).toEqual([['0.72.0', 'breaking'], ['0.72.0', 'change'], ['0.71.0', 'behaviour']]);
    expect(e[0]!.text).toContain('It used to default it.');
    expect(entriesBetween(CHANGELOG, '0.70.0', '0.71.0')).toHaveLength(1);
  });

  it('compares numerically, not as text', () => {
    expect(compareVersions('0.9.0', '0.10.0')).toBeLessThan(0);
  });
});

describe('atlas upgrade', () => {
  const files = { 'node_modules/@atlasauth/backend/package.json': '{"version":"0.72.0"}', 'node_modules/@atlasauth/backend/CHANGELOG.md': CHANGELOG };

  it('lists breaking changes first from the installed package changelog', async () => {
    const { c, io } = ctx(files);
    expect(await run(['upgrade', '--from', '0.70.0', '--package', '@atlasauth/backend'], c)).toBe(0);
    const out = io.stdout();
    expect(out).toContain('@atlasauth/backend: 0.70.0 -> 0.72.0');
    expect(out.indexOf('[breaking]')).toBeLessThan(out.indexOf('[behaviour]'));
    expect(out).toContain('1 breaking, 2 other.');
  });

  it('takes name@version, and names the package when a bare version has none', async () => {
    const { c, io } = ctx(files);
    expect(await run(['upgrade', '--from', '@atlasauth/backend@0.71.0'], c)).toBe(0);
    expect(io.stdout()).toContain('1 breaking, 1 other.');
    const bare = ctx(files);
    expect(await run(['upgrade', '--from', '0.70.0'], bare.c)).toBe(1);
    expect(bare.io.stderr()).toContain('--package');
  });

  it('says so when the package is not installed', async () => {
    const { c, io } = ctx({});
    expect(await run(['upgrade', '--from', '0.1.0', '--package', '@atlasauth/backend'], c)).toBe(1);
    expect(io.stderr()).toContain('is not installed');
  });
});
