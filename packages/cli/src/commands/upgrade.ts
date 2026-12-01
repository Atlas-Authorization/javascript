import { dirname, join, resolve } from 'node:path';
import { str, type ParsedArgs } from '../args';
import type { RunContext } from '../context';
import { CliError } from '../errors';
import { printJson } from '../output';
import { wantsJson } from './shared';

/**
 * `atlas upgrade --from <version> --package <name>` (or `--from name@version[,name@version]`): what changed in
 * the @atlasauth packages installed here since the version you were on. It reads each installed package's own
 * CHANGELOG.md (shipped inside the package), so it needs no network and always matches the version you have.
 * Breaking entries come first. To move the dependency versions themselves, run `npx @atlasauth/upgrade`.
 */

export type ChangeTag = 'breaking' | 'security' | 'behaviour' | 'type_widening' | 'change';

export interface UpgradeEntry {
  version: string;
  tag: ChangeTag;
  text: string;
}

const TAG = /^\*\*(breaking|security|behaviour|behavior|type_widening)\s*:?\*\*:?\s*/i;

/** Numeric semver compare on major.minor.patch (a prerelease suffix is ignored). */
export function compareVersions(a: string, b: string): number {
  const parts = (v: string) => v.replace(/^v/, '').split('-')[0]!.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
  return 0;
}

/** Every bullet of a package CHANGELOG.md whose version is after `from` and at most `to`, tagged by its leading **tag:**. */
export function entriesBetween(changelog: string, from: string, to: string): UpgradeEntry[] {
  const out: UpgradeEntry[] = [];
  let version: string | null = null;
  let open: UpgradeEntry | null = null;
  for (const line of changelog.split(/\r?\n/)) {
    const heading = /^##\s+v?(\d+\.\d+\.\d+\S*)/.exec(line);
    if (heading) {
      version = heading[1]!;
      open = null;
      continue;
    }
    if (version === null || compareVersions(version, from) <= 0 || compareVersions(version, to) > 0) continue;
    const bullet = /^\s*[-*]\s+(.*)$/.exec(line);
    if (bullet) {
      const m = TAG.exec(bullet[1]!);
      const tag = (m ? (m[1]!.toLowerCase() === 'behavior' ? 'behaviour' : m[1]!.toLowerCase()) : 'change') as ChangeTag;
      open = { version, tag, text: m ? bullet[1]!.slice(m[0].length) : bullet[1]! };
      out.push(open);
    } else if (open && /^\s{2,}\S/.test(line)) {
      open.text += ` ${line.trim()}`;
    }
  }
  return out;
}

const ORDER: ChangeTag[] = ['breaking', 'security', 'behaviour', 'type_widening', 'change'];

function readInstalled(ctx: RunContext, root: string, pkg: string): { version: string; changelog: string } | null {
  for (let dir = resolve(root); ; dir = dirname(dir)) {
    const base = join(dir, 'node_modules', ...pkg.split('/'));
    try {
      const version = (JSON.parse(ctx.readFile(join(base, 'package.json'))) as { version?: string }).version;
      if (version) return { version, changelog: ctx.readFile(join(base, 'CHANGELOG.md')) };
    } catch {
      // not here: look in the parent folder's node_modules
    }
    if (dirname(dir) === dir) return null;
  }
}

function parseFrom(raw: string, pkg: string | undefined): Array<{ pkg: string; from: string }> {
  const items = raw.split(',').map((x) => x.trim()).filter(Boolean);
  return items.map((item) => {
    const at = item.lastIndexOf('@');
    if (at > 0) return { pkg: item.slice(0, at), from: item.slice(at + 1) };
    if (!pkg) throw new CliError(`--from ${item} needs --package <name> (version numbers differ per package), or write --from @atlasauth/backend@${item}.`);
    return { pkg, from: item };
  });
}

export async function upgrade(ctx: RunContext, args: ParsedArgs): Promise<number> {
  const raw = str(args.values, 'from');
  if (!raw) throw new CliError('atlas upgrade needs --from <version> --package <name> (or --from @atlasauth/backend@0.47.0,@atlasauth/react@0.30.0).');
  const targets = parseFrom(raw, str(args.values, 'package'));
  for (const t of targets) {
    if (!/^@atlasauth\/[a-z0-9-]+$/.test(t.pkg)) throw new CliError(`--package must be an @atlasauth package, got '${t.pkg}'.`);
    if (!/^\d+\.\d+\.\d+/.test(t.from)) throw new CliError(`--from must be a version like 0.47.0, got '${t.from}'.`);
  }
  const root = str(args.values, 'dir') ?? '.';
  const report = targets.map((t) => {
    const installed = readInstalled(ctx, root, t.pkg);
    if (!installed) throw new CliError(`${t.pkg} is not installed under ${resolve(root)}/node_modules. Install the version you are moving to, then run this again.`);
    const entries = entriesBetween(installed.changelog, t.from, installed.version).sort((a, b) => ORDER.indexOf(a.tag) - ORDER.indexOf(b.tag));
    return { package: t.pkg, from: t.from, to: installed.version, entries };
  });

  if (wantsJson(args.values)) {
    printJson(ctx.io, { packages: report });
    return 0;
  }
  for (const r of report) {
    ctx.io.out(`${r.package}: ${r.from} -> ${r.to}`);
    if (compareVersions(r.from, r.to) >= 0) ctx.io.out('  Nothing to read: the installed version is not newer than --from.');
    else if (r.entries.length === 0) ctx.io.out('  No changelog entries between these versions.');
    for (const e of r.entries) ctx.io.out(`  ${e.tag === 'change' ? '-' : `[${e.tag}]`} ${e.version}: ${e.text}`);
    const breaking = r.entries.filter((e) => e.tag === 'breaking').length;
    ctx.io.out(`  ${breaking} breaking, ${r.entries.length - breaking} other.`);
  }
  ctx.io.out('To move your dependency versions, run: npx @atlasauth/upgrade');
  return 0;
}
