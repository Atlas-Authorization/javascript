import { describe, expect, it } from 'vitest';
import * as react from './index';
import { organizationConnectionState } from './organization-connections';

describe('organization connections', () => {
  it('is exported', () => {
    expect(typeof react.OrganizationConnections).toBe('function');
    expect(typeof react.useOrganizationConnections).toBe('function');
    expect(react.CHILD_ACCOUNT_PROVIDERS).toEqual(expect.arrayContaining(['facebook_pages', 'linkedin']));
  });

  it('shows a connected connection whose renewal credential ends within 14 days as expiring', () => {
    const now = Date.parse('2026-12-01T00:00:00Z');
    const day = 86_400_000;
    expect(organizationConnectionState({ status: 'connected', refresh_expires_at: now + 5 * day }, now)).toBe('expiring');
    expect(organizationConnectionState({ status: 'connected', refresh_expires_at: now + 30 * day }, now)).toBe('connected');
    expect(organizationConnectionState({ status: 'connected', refresh_expires_at: null }, now)).toBe('connected');
    expect(organizationConnectionState({ status: 'needs_reauth', refresh_expires_at: now + day }, now)).toBe('needs_reauth');
    // Already lapsed: the status says it, not the warning.
    expect(organizationConnectionState({ status: 'connected', refresh_expires_at: now - day }, now)).toBe('connected');
  });
});
