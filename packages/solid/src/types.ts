/**
 * The public auth shapes the Solid SDK surfaces.
 *
 * Kept identical to `@atlasauth/vue`'s `types.ts` on purpose: a customer moving
 * a component between frameworks should read the same `user.first_name` and the
 * same `claims.org_role`, not relearn the model. These mirror the FAPI
 * `/v1/client` response, so the field names are the server's, not ours.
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
