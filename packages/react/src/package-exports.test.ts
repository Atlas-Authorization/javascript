import { describe, expect, it } from 'vitest';
import pkg from '../package.json';

describe('package exports', () => {
  it('exports ./i18n and the dist deep imports people already use', () => {
    const exp = pkg.exports as Record<string, unknown>;
    expect(exp['./i18n']).toEqual({ types: './dist/i18n.d.ts', default: './dist/i18n.js' });
    expect(exp['./dist/*.js']).toEqual({ types: './dist/*.d.ts', default: './dist/*.js' });
  });
});
