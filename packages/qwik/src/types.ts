/**
 * The public auth shapes, identical to the React and Vue SDKs so a team moving
 * between frameworks reads the same `user` / `session` / `claims` everywhere.
 */

export interface SessionClaims {
  sub: string;
  sid: string;
  exp: number;
  org_id?: string;
  org_slug?: string;
  org_role?: string;
  org_permissions?: string[];
  mfa?: boolean;
  [claim: string]: unknown;
}

export interface AtlasUser {
  id: string;
  first_name: string | null;
  last_name: string | null;
  username: string | null;
  image_url: string | null;
  public_metadata: Record<string, unknown>;
  unsafe_metadata: Record<string, unknown>;
  mfa_enabled: boolean;
  has_password: boolean;
  email_addresses?: Array<{
    id: string;
    email_address: string;
    verified: boolean;
    primary: boolean;
  }>;
}

export interface AtlasOrganizationMembership {
  /** The membership id (`orgmem_…`). */
  id?: string;
  role: string;
  /** Extra permissions this seat holds on top of its role. */
  permissions?: string[];
  /** This seat's public metadata (the organization's own is on `organization`). */
  public_metadata?: Record<string, unknown>;
  organization: {
    id: string;
    name: string;
    slug: string;
    image_url: string | null;
    public_metadata?: Record<string, unknown>;
  };
}

export interface AtlasSession {
  id: string;
  status: string;
  last_active_organization_id: string | null;
}

/** `loading` until the first boot settles, then `signed_in` / `signed_out`. */
export type AuthStatus = 'loading' | 'signed_in' | 'signed_out';

/**
 * The plain, serializable snapshot of auth state.
 *
 * This is the ONLY part of the SDK that crosses Qwik's SSR→client serialization
 * boundary: every field is a plain value (string, object, array, null), never a
 * function, a `TokenCache` or a timer. The live client that produces these
 * snapshots is held separately as a {@link import('@builder.io/qwik').NoSerialize}
 * value so Qwik never tries to serialize its closures.
 */
export interface AtlasSnapshot {
  status: AuthStatus;
  user: AtlasUser | null;
  session: AtlasSession | null;
  claims: SessionClaims | null;
  memberships: AtlasOrganizationMembership[];
}
