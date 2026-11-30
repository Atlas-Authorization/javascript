import { describe, expect, it } from 'vitest';
import { resourceRoles, type SessionClaims } from './verify';

const claims = (res: Record<string, Record<string, string[]>> | undefined, extra: object = {}) => ({ res, ...extra }) as unknown as SessionClaims;

describe('resourceRoles', () => {
  it('reads the by_resource shape', () => {
    expect(resourceRoles(claims({ store: { s1: ['owner', 'editor'] } }), 'store', 's1')).toEqual(['owner', 'editor']);
    expect(resourceRoles(claims({ store: { s1: ['owner'] } }), 'store', 's2')).toEqual([]);
  });

  it('reads the compact by_role shape', () => {
    const c = claims({ store: { owner: ['s1', 's2'], editor: ['s2'] } });
    expect(resourceRoles(c, 'store', 's2').sort()).toEqual(['editor', 'owner']);
    expect(resourceRoles(c, 'store', 's1')).toEqual(['owner']);
  });

  it('is empty without res, for another type, or when the claim was truncated', () => {
    expect(resourceRoles(claims(undefined, { resource_claims_truncated: true }), 'store', 's1')).toEqual([]);
    expect(resourceRoles(claims({ store: { s1: ['owner'] } }), 'folder', 's1')).toEqual([]);
  });
});
