import { temporaryAccessResource, type CreateTemporaryAccessBody, type TemporaryAccessPass } from './risk-containment';
import { enc, type RequestFn } from './request';
import type { ImportedMfa } from './mfa-factors';
import type { CursorPage, CursorParams, DeletedObject, ListPage, Metadata } from './types';

/** A user's soft restriction (see `UsersResource.restrict`). */
export interface UserRestriction {
  reason: string | null;
  public_reason: string | null;
  set_by: string | null;
  /** Epoch ms the restriction began (kept when its reasons change). */
  since: number;
}

/** The body of `UsersResource.restrict`. */
export interface RestrictUserBody {
  /** Why, as a code or short sentence your backend understands (at most 128 characters). Rides the session token. */
  reason: string;
  /** What the person may read about it (at most 500 characters). Rides the session token. */
  public_reason?: string | null;
}

/** A user as the BAPI serves it. `private_metadata` is never returned. */
export interface User {
  object: 'user';
  id: string;
  username: string | null;
  first_name: string | null;
  last_name: string | null;
  image_url: string | null;
  public_metadata: Metadata;
  /** A test user: set at create only. Atlas sends it no message, does not bill it, and its tokens carry `env: "sandbox"`. */
  sandbox?: boolean;
  mfa_enabled: boolean;
  /** Factor classes this user must always use; empty = none. */
  required_factors?: string[];
  banned: boolean;
  /** A timed ban's expiry (epoch ms); null for a permanent ban or none. */
  ban_expires_at?: number | null;
  /** A soft restriction stands: the person can still sign in. See `restriction`. */
  restricted?: boolean;
  /** The soft restriction (your `reason` code, the person-readable `public_reason`, who set it and since when in epoch ms), or null. */
  restriction?: UserRestriction | null;
  locked: boolean;
  /** One account state, as the ID token's `account_status` (deactivation is a ban). Also on user webhooks. */
  status?: 'active' | 'suspended' | 'banned';
  /** Epoch milliseconds, or null if never signed in. */
  last_sign_in_at: number | null;
  /** Epoch ms when ALL of the user's sessions last ended together; null = never. Also on the `user.sessions_revoked` event. */
  sessions_revoked_at?: number | null;
  /** A scheduled deletion: when it was scheduled and when it runs (epoch ms); null = none. */
  deletion_scheduled_at?: number | null;
  deletion_effective_at?: number | null;
  /** A `pre_user_deletion` Action put the scheduled deletion on hold until the person re-confirms: when, and its reason (null = not on hold). */
  deletion_paused_at?: number | null;
  deletion_pause_reason?: string | null;
  created_at: number;
  updated_at: number;
  /**
   * Strictly increases with every change to the user; user webhook payloads
   * carry the same value. Apply an update only if its version is higher than
   * the one you hold. (Absent from servers older than this field.)
   */
  version?: number;
  /**
   * How the user arrived through a referral program, when the instance has
   * referral attribution on and the platform matched a referrer; null when not
   * referred, not answered yet, or referrals are off. (Absent from servers
   * older than this field.)
   */
  referral?: UserReferral | null;
  /**
   * The user's own referral code: set once the referral platform enrolled the
   * user as a partner (its answer carried a code) or an admin set one; null
   * otherwise (not enrolled, referrals off, or the code was cleared).
   */
  referral_code?: string | null;
  /**
   * The user's own share link: the link the referral platform returned for
   * the partner, else the referral settings' `link_template` with `{code}`
   * replaced by the URL-encoded code. Null while there is no code (or neither
   * a platform link nor a template).
   */
  referral_link?: string | null;
  /**
   * Every linked provider identity (sign-in, connect, imported on create or by
   * bulk import); the same set `identities.list` returns. (Absent from servers
   * older than this field.)
   */
  external_accounts?: UserExternalAccount[];
  /** Every phone number of the user (read, list, create and update responses; user webhooks). */
  phone_numbers?: UserPhoneNumberView[];
  /** The primary phone number (E.164): the one the person made primary, else their oldest verified one; null when none. */
  primary_phone_number?: string | null;
  /** True only when the primary phone number was proven. */
  phone_number_verified?: boolean;
}

/** A phone number as the user object carries it. */
export interface UserPhoneNumberView {
  object: 'phone_number';
  id: string;
  phone_number: string;
  verified: boolean;
  primary: boolean;
}

/** `GET /v1/users/{id}/security_summary`: how an account is protected, in one read. Ids and labels only, never a secret. */
export interface UserSecuritySummary {
  object: 'security_summary';
  user_id: string;
  password_enabled: boolean;
  /** Epoch milliseconds; null when the account has no password or it was never changed. */
  password_changed_at: number | null;
  mfa_enabled: boolean;
  has_passkey: boolean;
  /** What the user can sign in with right now, e.g. `password`, `passkey`, `email_code`, `oauth_google`. */
  sign_in_methods: string[];
  linked_providers: Array<{
    id: string;
    provider: string;
    provider_user_id: string;
    email_address: string | null;
    email_verified: boolean;
  }>;
  mfa_factors: Array<{ id: string; type: string; verified: true; created_at: number }>;
  backup_codes_remaining: number | null;
  passkeys: Array<{ id: string; name: string | null; created_at: number; last_used_at: number | null }>;
  trusted_devices: Array<{
    kind: 'remembered_browser' | 'device_key';
    id: string;
    label: string | null;
    created_at: number;
    last_used_at: number | null;
    expires_at: number | null;
  }>;
  active_sessions: {
    count: number;
    latest: { id: string; last_active_at: number; ip_address: string | null; country: string | null } | null;
  };
}

/** A provider identity linked to a user. Tokens are never included. */
export interface UserExternalAccount {
  object: 'external_account';
  id: string;
  provider: string;
  provider_user_id: string;
  /** The provider's address at the last sign-in or import: a snapshot, not proof of ownership. */
  provider_email: string | null;
  email_verified: boolean;
  first_name?: string | null;
  last_name?: string | null;
  /** The provider's avatar for this identity. */
  image_url?: string | null;
  /** Epoch milliseconds. */
  connected_at: number;
}

/** The inbound referral the referral platform matched for a user. */
export interface UserReferral {
  /** The platform's id for the referring partner. */
  partner_id: string | null;
  /** The referrer as the platform knows them (your `external_id` for that user, or their Atlas id). */
  referrer_external_id: string | null;
  /** The referrer's Atlas user id, when they are a user of this instance. */
  referrer_user_id: string | null;
  /** How the platform matched the referral, e.g. `code`, `click`, `coupon`. */
  matched_via: string | null;
  /**
   * The attribution status: `pending` (the platform has not answered yet),
   * `attributed`, `none`, `failed`, `held` or `flagged`. Servers before
   * referral attribution v2 sent the platform's own status here; that is now
   * `referral_status`.
   */
  status: string | null;
  /** The referrer as the platform knows them. Same value as `referrer_external_id`. */
  partner_external_ref?: string | null;
  /** The platform's own status for the referral, e.g. `active`. */
  referral_status?: string | null;
  /** The platform's reasoning notes (why it matched, or why not). */
  notes?: string[] | null;
  /** The risk level Atlas assessed at sign-up, when one was. */
  risk_level?: 'low' | 'medium' | 'high' | null;
  /** An admin marked the referral fraudulent (`users.flagReferral`). */
  flagged?: boolean;
}

/**
 * An imported referral on `users.create`: how the user arrived. With referral
 * attribution on, the user is reported to the referral platform. Each id is
 * 3-64 characters of `A-Z a-z 0-9 _ -`.
 */
export interface CreateUserReferralInput {
  code?: string;
  click_id?: string;
  anon_id?: string;
}

/** `POST /v1/users/:id/referral/flag`. */
export interface UserReferralFlag {
  object: 'user_referral';
  user_id: string;
  /** `flagged` after this call. */
  status: string;
  flagged: boolean;
  flag_reason: string | null;
  /** Epoch ms. */
  flagged_at: number | null;
  risk_level: 'low' | 'medium' | 'high' | null;
}

/** `POST /v1/users/:id/referral/resync`: the user's sign-up call sent again, and where the answer left their referral. */
export interface UserReferralResync {
  object: 'referral_resync';
  user_id: string;
  /** The sign-up call in the referral delivery log. */
  call_id: string | null;
  call_status: 'pending' | 'succeeded' | 'retrying' | 'failed' | 'held' | 'skipped' | null;
  /** Why the call did not succeed, when it did not. */
  error: string | null;
  /** The user's referral record after the answer (as `GET /v1/users/:id/referral`). */
  referral: Record<string, unknown> | null;
}

/**
 * The `data` of a `user.referral_attributed` webhook: the referral platform
 * answered after `user.created` was sent.
 */
export interface UserReferralAttributedEvent {
  object: 'user_referral';
  user_id: string;
  /** `attributed`, `not_referred`, `failed`, … (`not_referred`: the platform found no referrer). */
  attribution_status: string;
  referral: UserReferral | null;
  referral_code: string | null;
  referral_link: string | null;
  /** Epoch ms. */
  signed_up_at: number;
  updated_at: number;
}

/**
 * The `data` of a `user.referral_resolved` webhook: a referral call that was
 * still pending when `user.created` was sent has a final result (attributed,
 * none or failed). `user.referral_attributed` still fires too when attributed.
 */
export type UserReferralResolvedEvent = UserReferralAttributedEvent;

/**
 * `GET /v1/users/:id/referral`: the stored result of the user's referral
 * calls, with no call to the platform. 404 when the user was never reported.
 */
export interface UserReferralResult {
  object: 'user_referral';
  user_id: string;
  /** `pending`, `attributed`, `none`, `failed`, `held` or `flagged`. */
  status: 'pending' | 'attributed' | 'none' | 'failed' | 'held' | 'flagged';
  /** The id Atlas reports the user under: their `external_id`, else the Atlas user id. */
  customer_ref: string;
  partner_id: string | null;
  /** The referrer as the platform knows them. */
  partner_external_ref: string | null;
  referrer_user_id: string | null;
  matched_via: string | null;
  /** The platform's own status for the referral. */
  referral_status: string | null;
  /** The platform's reasoning notes. */
  notes: string[];
  referral_code: string | null;
  referral_link: string | null;
  /** The referral captured at sign-up, as sent (camelCase). */
  context: Record<string, unknown> | null;
  risk_level: 'low' | 'medium' | 'high' | null;
  flagged: boolean;
  /** Why the call is held, while `held`. */
  hold_reason: string | null;
  /** Epoch ms. */
  signed_up_at: number;
  updated_at: number;
}

export interface EmailAddress {
  object: 'email_address';
  id: string;
  email_address: string;
  /**
   * True only when the address was proven (an emailed code or link, a provider
   * that vouches for it, or your backend). An address that signed up while
   * `requireEmailVerification` was false is `false`.
   */
  verified: boolean;
  /**
   * `status` mirrors `verified`. `strategy` says how it was verified
   * (`email_code`, `email_link`, `oauth`, `admin`, `import`, `scim`, `lti`), or
   * `skipped` for an address held for sign-in but never proven; `null` when not
   * verified. (Absent from servers older than this field.)
   */
  verification?: { status: 'verified' | 'unverified'; strategy?: string | null };
  primary: boolean;
  created_at: number;
}

export interface UserSession {
  object: 'session';
  id: string;
  user_id: string;
  status: string;
  last_active_at: number;
  expire_at: number;
  abandon_at: number;
  /** Epoch ms the session ends from inactivity unless there is activity first (same value as `abandon_at`). */
  idle_expires_at?: number;
  last_active_organization_id?: string | null;
  impersonated_by?: string | null;
  created_at: number;
}

/** `GET /v1/users` search, filters and sort. Every filter is optional and they AND together. */
export interface ListUsersParams extends CursorParams {
  /** Substring match over id, names, username, emails, phone numbers and external_id. */
  query?: string;
  /** Exact (case-insensitive) match on any of the user's email addresses. */
  email_address?: string;
  username?: string;
  phone_number?: string;
  external_id?: string;
  /** With `provider_user_id`: the user who holds that identity at that provider (both are required together). */
  provider?: string;
  /** The provider's own id for the person, e.g. a Discord user id. Needs `provider`. */
  provider_user_id?: string;
  banned?: boolean;
  /** true = only users under a soft restriction; false = only users who are not. */
  restricted?: boolean;
  /** true = has at least one verified email; false = has none. */
  email_verified?: boolean;
  /** Only members of this organization. */
  organization_id?: string;
  /** Batch lookup: at most 100 user ids. The users that exist come back in one page; an unknown or deleted id is simply absent. */
  ids?: string[];
  /** Return only id, names, username, image_url and external_id (no emails, phones or metadata). */
  slim?: boolean;
  /** Unix ms bounds on `created_at` (inclusive). */
  created_after?: number;
  created_before?: number;
  /** Default `-created_at`. `last_sign_in_at` orders page with `offset`, not `starting_after`. */
  order_by?: 'created_at' | '-created_at' | 'last_sign_in_at' | '-last_sign_in_at';
  offset?: number;
  /** Adds `total_count` (a COUNT over the filters) to the page. */
  include_total_count?: boolean;
  /** Also list soft-deleted users still in their scrub window (each with `deleted_at` set). Default false. */
  include_deleted?: boolean;
}

export interface CreateUserBody {
  email_address: string;
  password?: string;
  /** An existing hash to import instead of a plaintext `password`. */
  password_hash?: string;
  password_hash_algorithm?: string;
  password_hash_params?: Record<string, string | number | boolean>;
  password_salt?: string;
  /** The Unicode form the old system hashed the password in: `nfkc`, `nfc` or `none` (default). */
  password_normalize?: 'nfkc' | 'nfc' | 'none';
  first_name?: string;
  last_name?: string;
  /** The profile picture: an https URL, stored as given. */
  image_url?: string;
  /** Alias of `image_url`. */
  profile_image_url?: string;
  email_verified?: boolean;
  /** The user must choose a new password at their first sign-in (`update_password` required action). */
  password_change_required?: boolean;
  /**
   * A sandbox user for tests and developer sandboxes: nothing is ever sent to it (email, SMS, push, voice, WhatsApp),
   * it is not billed or counted as active, and its tokens carry `env: "sandbox"`. Set at creation, never changed.
   */
  sandbox?: boolean;
  public_metadata?: Metadata;
  private_metadata?: Metadata;
  unsafe_metadata?: Metadata;
  /**
   * Whether creating the user may notify them. Defaults to false, which
   * guarantees no email, SMS or push is sent as a consequence of the create.
   */
  notify?: boolean;
  /**
   * Import a referral (how the user arrived). With referral attribution on,
   * the user is reported to the referral platform.
   */
  referral?: CreateUserReferralInput;
  /** The user's own referral code; unique per instance (`409 REFERRAL_CODE_TAKEN`). */
  referral_code?: string;
  /** An existing authenticator (TOTP or HOTP) and recovery codes to import, so the user keeps their second factor. */
  mfa?: ImportedMfa;
}

/**
 * `PUT /v1/users/by_external_id/{id}`. On create the fields are those of {@link CreateUserBody} (`email_address` is
 * required); on update only the profile fields apply (names, image, metadata bags, password, referral_code) and the
 * rest is ignored.
 */
export interface UpsertUserByExternalIdBody extends Partial<CreateUserBody> {
  /**
   * Adopt an existing user that has the address but no `external_id` yet. Honoured only when that address is verified
   * in Atlas (your own `email_verified` is not trusted for this); without it that case is a 409 naming the holder.
   */
  link_by_verified_email?: boolean;
  /** Create-only (inherited from the create body): ignored when this call updates or adopts an existing user. */
  sandbox?: boolean;
  /**
   * What happens to a `password` or `password_hash` you send when this call creates the user: `until_email_verified`
   * holds it until an address on the account is proven, `active` (default) leaves it usable at once. Omitted: the
   * instance's `accountUx.passwordImport.importedPasswordPolicy`.
   */
  password_policy?: 'active' | 'until_email_verified';
}

export interface UpdateUserBody {
  /** Force a second factor at every sign-in; `null`/`[]` clears. */
  required_factors?: Array<'totp' | 'sms' | 'passkey' | 'push'> | null;
  first_name?: string;
  last_name?: string;
  /** The profile picture: an https URL; `null` clears. */
  image_url?: string | null;
  /** Alias of `image_url`. */
  profile_image_url?: string | null;
  /**
   * Your own id for the user; `null` clears. With referral attribution on, a
   * change after sign-up is forwarded to the referral platform as an alias,
   * so events under the new id still match.
   */
  external_id?: string | null;
  public_metadata?: Metadata;
  private_metadata?: Metadata;
  /** The user's own referral code; `null` clears. Unique per instance (`409 REFERRAL_CODE_TAKEN`). */
  referral_code?: string | null;
}

export interface ReplaceUserMetadataBody {
  public_metadata?: Metadata;
  private_metadata?: Metadata;
  unsafe_metadata?: Metadata;
}

export interface CreateDelegationTokenBody {
  /** The service the token is for; must be listed in the instance's `delegationTokens.audiences`. */
  audience: string;
  /** What the token may do; each must be listed for the audience. */
  scopes: string[];
  /** Who is acting: a service name or a staff user id. Lands in the `act` claim. */
  actor: { sub: string; type?: string };
  /** Up to 300 seconds (or the instance's lower cap); default 120. */
  ttl_seconds?: number;
  /** Speak for the user inside this organization; they must be a member. */
  org_id?: string;
  /** Why, up to 500 characters, kept in the audit row. */
  reason?: string;
}

export interface DelegationToken {
  object: 'delegation_token';
  /** The signed JWT, shown once. */
  token: string;
  token_type: 'Bearer';
  user_id: string;
  audience: string;
  scopes: string[];
  actor: { sub: string; type?: string };
  jti: string;
  expires_at: string;
  expires_in: number;
}

export function usersResource(request: RequestFn) {
  return {
    /** `GET /v1/users` — search, filter and sort; cursor- (or offset-) paginated. */
    list(params: ListUsersParams = {}): Promise<CursorPage<User> & { total_count?: number }> {
      const { ids, ...rest } = params;
      return request({ method: 'GET', path: '/v1/users', query: { ...rest, ...(ids ? { ids: ids.join(',') } : {}) } });
    },
    /** `GET /v1/users/deleted` — users deleted at or after `since` (Unix ms or ISO 8601): id, external_id, deleted_at only. Reconcile a missed `user.deleted`; page with `starting_after`. */
    listDeleted(params: { since: number | string; limit?: number; starting_after?: string }): Promise<{
      object: 'list';
      data: Array<{ object: 'deleted_user'; id: string; external_id: string | null; deleted_at: number }>;
      has_more: boolean;
      next_cursor: string | null;
    }> {
      return request({ method: 'GET', path: '/v1/users/deleted', query: { ...params } });
    },
    get(id: string): Promise<User> {
      return request({ method: 'GET', path: `/v1/users/${enc(id)}` });
    },
    /**
     * `POST /v1/users/{id}/delegation_tokens`: mint a short-lived (300 s at most), audience- and scope-limited token that
     * lets your server act as this user. The audience and scopes must be on the instance's `delegationTokens` settings;
     * the token carries an `act` claim naming `actor.sub`, and the mint is on the user's audit trail. Needs the
     * `delegation_tokens:write` scope. Verify it in your service with `verifyDelegationToken`.
     */
    createDelegationToken(id: string, body: CreateDelegationTokenBody, idempotencyKey?: string): Promise<DelegationToken> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/delegation_tokens`, body, idempotencyKey });
    },
    /**
     * Issue a temporary access pass: a time-limited code the user signs in with
     * (`strategy: "temporary_access_pass"`), which counts as MFA for that sign-in and makes them register a
     * passkey or second factor. The `code` is returned once.
     */
    createTemporaryAccess(id: string, body: CreateTemporaryAccessBody = {}): Promise<TemporaryAccessPass & { code: string }> {
      return temporaryAccessResource(request).create(id, body);
    },
    create(body: CreateUserBody, idempotencyKey?: string): Promise<User> {
      return request({ method: 'POST', path: '/v1/users', body, idempotencyKey });
    },
    /**
     * Create the user with this `external_id`, or update it if it exists
     * (`PUT /v1/users/by_external_id/{external_id}`): 201 when created, 200 when updated or adopted. Race-safe:
     * parallel calls for one id create one user. An existing user with the same address is adopted only with
     * `link_by_verified_email: true` and an address Atlas has verified; otherwise it is a 409 `IDENTIFIER_EXISTS`
     * naming the holder in `meta.user_id`.
     */
    upsertByExternalId(externalId: string, body: UpsertUserByExternalIdBody, idempotencyKey?: string): Promise<User> {
      return request({ method: 'PUT', path: `/v1/users/by_external_id/${enc(externalId)}`, body, idempotencyKey });
    },
    /** `GET /v1/users/{id}/security_summary` (scope `users:read`): sign-in methods, providers, second factors, passkeys, devices and sessions in one read. */
    securitySummary(id: string): Promise<UserSecuritySummary> {
      return request({ method: 'GET', path: `/v1/users/${enc(id)}/security_summary` });
    },
    /**
     * The user who holds an identity at a provider, or null: `GET /v1/users?provider=&provider_user_id=` (for
     * example `findByProviderIdentity('discord', '80351110224678912')`).
     */
    async findByProviderIdentity(provider: string, providerUserId: string): Promise<User | null> {
      const page = await request<CursorPage<User>>({ method: 'GET', path: '/v1/users', query: { provider, provider_user_id: providerUserId, limit: 1 } });
      return page.data[0] ?? null;
    },
    update(id: string, body: UpdateUserBody): Promise<User> {
      return request({ method: 'PATCH', path: `/v1/users/${enc(id)}`, body });
    },
    /**
     * Set (or clear with `null`) the user's `external_id`: `PATCH
     * /v1/users/:id`. With referral attribution on, Atlas forwards the change
     * to the referral platform as an alias (old id, or the Atlas user id, to
     * the new one), so billing events under your id earn the referrer.
     */
    setExternalId(id: string, externalId: string | null): Promise<User> {
      return request({ method: 'PATCH', path: `/v1/users/${enc(id)}`, body: { external_id: externalId } });
    },
    /** `PUT /v1/users/:id/metadata` — replaces the named bags wholesale. */
    replaceMetadata(id: string, body: ReplaceUserMetadataBody): Promise<User> {
      return request({ method: 'PUT', path: `/v1/users/${enc(id)}/metadata`, body });
    },
    /**
     * `POST /v1/users/:id/ban` — ban and revoke every session. Permanent unless
     * `expires_in_seconds` or `expires_at` (Unix ms) is sent: a timed ban lifts
     * itself (`user.unbanned` is sent when it does).
     */
    ban(
      id: string,
      body: { reason?: string; note?: string; expires_in_seconds?: number; expires_at?: number } = {},
    ): Promise<User> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/ban`, body });
    },
    unban(id: string): Promise<User> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/unban` });
    },
    /**
     * `POST /v1/users/:id/restrict` — a soft restriction: the user still signs in and reads why, your backend refuses
     * the rest. Revokes nothing and has no expiry. Their session token carries `restricted: { reason, public_reason?,
     * since }` from the next token, and `user.restricted` fires. `reason` rides that token (a code, never a private
     * note). Restricting again changes the reasons; the same reasons change nothing.
     */
    restrict(id: string, body: RestrictUserBody): Promise<User> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/restrict`, body });
    },
    /** `POST /v1/users/:id/unrestrict` — lift a soft restriction (`user.unrestricted`); the claim leaves the next session token. */
    unrestrict(id: string): Promise<User> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/unrestrict` });
    },
    lock(id: string, body: { duration_in_seconds?: number; reason?: string } = {}): Promise<User> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/lock`, body });
    },
    unlock(id: string): Promise<User> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/unlock` });
    },
    /**
     * `POST /v1/users/:id/referral/flag` — mark the user's referral fraudulent.
     * The referral reads `flagged: true`, the referral platform is sent a
     * `fraud_confirmed` signal (when referrals are on) and the action is
     * audited. The user's account is not changed. 404 when the user has no
     * referral. `reason` (at most 500 characters) is sent to the platform.
     */
    flagReferral(
      id: string,
      body: { reason?: string } = {},
      idempotencyKey?: string,
    ): Promise<UserReferralFlag> {
      return request({
        method: 'POST',
        path: `/v1/users/${enc(id)}/referral/flag`,
        body,
        idempotencyKey,
      });
    },
    referral: {
      /**
       * `POST /v1/users/:id/referral/resync` — re-report one user to the referral
       * platform: the sign-up call goes out again now (same customerRef, original
       * sign-up time, stored arrival context) and the answer (code, link, partner)
       * is applied. For a user whose earlier answer is final on the platform's
       * side but has since been fixed (e.g. `enroll_email_taken`). `dryRun`
       * previews it without sending anything.
       */
      resync(id: string, options: { dryRun?: boolean } = {}, idempotencyKey?: string): Promise<UserReferralResync> {
        return request({
          method: 'POST',
          path: `/v1/users/${enc(id)}/referral/resync`,
          idempotencyKey,
          ...(options.dryRun ? { query: { dry_run: true } } : {}),
        });
      },
    },
    /** `body.audit_actor_ids` / `audit_actor_emails`: the people on your side who asked for the deletion, recorded on the audit row. */
    delete(id: string, body?: { audit_actor_ids?: string[]; audit_actor_emails?: string[] }): Promise<DeletedObject> {
      return request({ method: 'DELETE', path: `/v1/users/${enc(id)}`, ...(body ? { body } : {}) });
    },
    resetMfa(id: string): Promise<{ object: 'user'; id: string; mfa_enabled: false }> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/reset_mfa` });
    },
    deleteMfaFactor(
      id: string,
      factorId: string,
    ): Promise<{ object: 'mfa_factor'; id: string; deleted: true }> {
      return request({ method: 'DELETE', path: `/v1/users/${enc(id)}/mfa/${enc(factorId)}` });
    },
    listSessions(id: string): Promise<ListPage<UserSession>> {
      return request({ method: 'GET', path: `/v1/users/${enc(id)}/sessions` });
    },
    /**
     * Revoke every session of the user. `{ revoke_grants: true }` also revokes the
     * user's OAuth grants, so app refresh tokens stop minting access tokens.
     */
    revokeSessions(
      id: string,
      options: { revoke_grants?: boolean } = {},
    ): Promise<{ object: 'user'; id: string; sessions_revoked: number; grants_revoked?: number }> {
      return request({
        method: 'POST',
        path: `/v1/users/${enc(id)}/sessions/revoke`,
        ...(options.revoke_grants !== undefined ? { body: { revoke_grants: options.revoke_grants } } : {}),
      });
    },
    addEmail(id: string, body: { email_address: string }): Promise<EmailAddress> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/email_addresses`, body });
    },
    verifyEmail(id: string, emailId: string): Promise<EmailAddress> {
      return request({
        method: 'POST',
        path: `/v1/users/${enc(id)}/email_addresses/${enc(emailId)}/verify`,
      });
    },
    setPrimaryEmail(id: string, emailId: string): Promise<EmailAddress> {
      return request({
        method: 'POST',
        path: `/v1/users/${enc(id)}/email_addresses/${enc(emailId)}/primary`,
      });
    },
    /** `GET /v1/users/:id/oauth_access_tokens/:provider` — a live provider credential. */
    getOAuthAccessToken(id: string, provider: string): Promise<OAuthAccessToken> {
      return request({
        method: 'GET',
        path: `/v1/users/${enc(id)}/oauth_access_tokens/${enc(provider)}`,
      });
    },
    /**
     * `GET /v1/users/:id/identities` — the base Atlas identity plus one entry per
     * linked external account. Tokens are never included.
     */
    listIdentities(id: string): Promise<ListPage<Identity>> {
      return request({ method: 'GET', path: `/v1/users/${enc(id)}/identities` });
    },
    /**
     * `POST /v1/users/:id/identities` — merge a secondary user INTO this one
     * (Auth0 `post_identities` parity). The secondary is retired by soft-delete;
     * collisions (a provider/email the primary already holds) are reported, never
     * clobbered.
     */
    linkIdentity(
      id: string,
      body: { secondary_user_id: string },
      idempotencyKey?: string,
    ): Promise<ListPage<Identity> & { collisions: Array<{ type: string; detail: string }> }> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/identities`, body, idempotencyKey });
    },
    /**
     * `POST /v1/users/:id/external_accounts/connect` — start an OAuth flow that
     * links a NEW provider identity to THIS user (backend-initiated connect). For
     * an app whose own backend knows the current user (not an Atlas session
     * cookie): call this with the user's id, then redirect the browser to the
     * returned `authorization_url`. The callback links the provider to this user
     * WITHOUT creating a session, returning `__atlas_status=connected`. The
     * `IDENTITY_ALREADY_LINKED` guard refuses an identity owned by another user.
     */
    connectExternalAccount(
      id: string,
      body: { provider: string; redirect_url: string; additional_scopes?: string[] },
      idempotencyKey?: string,
    ): Promise<{
      object: 'external_account_connection';
      provider: string;
      user_id: string;
      attempt_id: string;
      authorization_url: string;
      scopes: string[];
    }> {
      return request({
        method: 'POST',
        path: `/v1/users/${enc(id)}/external_accounts/connect`,
        body,
        idempotencyKey,
      });
    },
    /**
     * `DELETE /v1/users/:id/identities/:identityId` — extract a linked provider
     * identity into a brand-new standalone user. The base identity and a user's
     * sole remaining sign-in identity cannot be unlinked.
     */
    unlinkIdentity(
      id: string,
      identityId: string,
    ): Promise<{ object: 'identity'; id: string; provider: string; unlinked: true; new_user_id: string }> {
      return request({ method: 'DELETE', path: `/v1/users/${enc(id)}/identities/${enc(identityId)}` });
    },
    /** `GET /v1/users/:id/grants` — the OAuth clients this user has authorized. */
    listGrants(id: string): Promise<ListPage<Grant>> {
      return request({ method: 'GET', path: `/v1/users/${enc(id)}/grants` });
    },
    /**
     * `DELETE /v1/users/:id/grants` — revoke every consent grant the user holds,
     * cascading to the associated access/refresh tokens so de-authorized apps
     * stop on their next call.
     */
    revokeAllGrants(
      id: string,
    ): Promise<{ object: 'user'; id: string; grants_revoked: number; tokens_revoked: number }> {
      return request({ method: 'DELETE', path: `/v1/users/${enc(id)}/grants` });
    },
    /**
     * `DELETE /v1/grants/:id` — revoke ONE consent grant (and its live tokens).
     * Grants are instance-scoped, so this is not nested under a user id.
     */
    revokeGrant(
      grantId: string,
    ): Promise<{ object: 'grant'; id: string; deleted: true; tokens_revoked: number }> {
      return request({ method: 'DELETE', path: `/v1/grants/${enc(grantId)}` });
    },
    /**
     * `POST /v1/users/by_emails` — resolve up to 1000 addresses to user ids in
     * one call. Verified, live users only by default; an address ABSENT from
     * `data` has no such user. For rights requests pass `include_unverified`.
     */
    byEmails(body: UsersByEmailsBody): Promise<ListPage<UserEmailMatch>> {
      return request({ method: 'POST', path: '/v1/users/by_emails', body });
    },
    /**
     * `GET /v1/users/:id/resolved` — the flat identity: real primary email,
     * whether it is verified, name, image and linked provider identities.
     */
    resolved(id: string): Promise<ResolvedUser> {
      return request({ method: 'GET', path: `/v1/users/${enc(id)}/resolved` });
    },
    /** `GET /v1/users/:id/state` — portable state: progression, tier, flair, entitlements, directives, roles. */
    state(id: string): Promise<UserState> {
      return request({ method: 'GET', path: `/v1/users/${enc(id)}/state` });
    },
    /**
     * `GET /v1/users/:id/sign_in_history` — successful sign-ins, newest first,
     * cursor-paginated (`limit` 1–100, default 50). Works with `paginate()`:
     * `paginate((p) => atlas.users.signInHistory('user_1', p))`.
     */
    signInHistory(id: string, params: CursorParams = {}): Promise<CursorPage<SignInEvent>> {
      return request({
        method: 'GET',
        path: `/v1/users/${enc(id)}/sign_in_history`,
        query: { ...params },
      });
    },
    /**
     * `GET /v1/users/:id/organization_memberships` — the organizations a user
     * belongs to with role, resolved plan and join time. Cursor-paginated
     * (`limit` default 20, max 100).
     */
    listOrganizationMemberships(
      id: string,
      params: CursorParams = {},
    ): Promise<CursorPage<UserOrganizationMembership>> {
      return request({
        method: 'GET',
        path: `/v1/users/${enc(id)}/organization_memberships`,
        query: { ...params },
      });
    },
    /**
     * `POST /v1/users/:id/password` — set (reset) a user's password. Password
     * history and policy apply unless `skip_password_checks` is set.
     */
    setPassword(id: string, body: SetUserPasswordBody): Promise<User> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/password`, body });
    },
    /**
     * `DELETE /v1/users/:id/password` — remove a user's password. Signs them out of
     * their sessions unless `sign_out_of_other_sessions` is false. Repeating it changes nothing.
     */
    removePassword(id: string, body: { sign_out_of_other_sessions?: boolean } = {}): Promise<User> {
      return request({ method: 'DELETE', path: `/v1/users/${enc(id)}/password`, body });
    },
    /** `DELETE /v1/users/:id/profile_image` — clear the profile image. */
    deleteProfileImage(id: string): Promise<User> {
      return request({ method: 'DELETE', path: `/v1/users/${enc(id)}/profile_image` });
    },
    /** `GET /v1/users/:id/device_keys` — the user's device keys (native biometric sign-in). */
    listDeviceKeys(id: string): Promise<{ object: 'list'; data: DeviceKey[] }> {
      return request({ method: 'GET', path: `/v1/users/${enc(id)}/device_keys` });
    },
    /** `DELETE /v1/users/:id/device_keys/:keyId` — revoke one device key. */
    deleteDeviceKey(id: string, keyId: string): Promise<{ object: 'device_key'; id: string; deleted: true }> {
      return request({ method: 'DELETE', path: `/v1/users/${enc(id)}/device_keys/${enc(keyId)}` });
    },
    /** `DELETE /v1/users/:id/passkeys/:passkeyId` — remove one of the user's passkeys. */
    deletePasskey(
      id: string,
      passkeyId: string,
    ): Promise<{ object: 'passkey'; id: string; deleted: true }> {
      return request({
        method: 'DELETE',
        path: `/v1/users/${enc(id)}/passkeys/${enc(passkeyId)}`,
      });
    },
    /**
     * `POST /v1/users/:id/identities/import` — link a KNOWN provider identity
     * (migration) without an OAuth flow. A `(provider, provider_user_id)` held
     * by another user is a 409. Idempotent on the same user.
     */
    importIdentity(id: string, body: ImportIdentityBody): Promise<Identity> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/identities/import`, body });
    },
    /**
     * `DELETE /v1/users/:id/identities/by-provider/:provider` — hard-remove a
     * provider identity (undo a mis-import). Unlike `unlinkIdentity`, no new
     * user is created. The account's only sign-in identity is refused.
     */
    removeIdentityByProvider(
      id: string,
      provider: string,
    ): Promise<{ object: string; id: string; provider: string; removed: boolean }> {
      return request({
        method: 'DELETE',
        path: `/v1/users/${enc(id)}/identities/by-provider/${enc(provider)}`,
      });
    },
    /**
     * `POST /v1/users/:id/erasure_acks` — your app confirms it purged its copy
     * of the user during a scheduled deletion, optionally contributing a JSON
     * `payload` to the erasure export. Upserts on (user, source).
     */
    acknowledgeErasure(
      id: string,
      body: UserErasureAckBody,
      idempotencyKey?: string,
    ): Promise<UserErasureAck> {
      return request({
        method: 'POST',
        path: `/v1/users/${enc(id)}/erasure_acks`,
        body,
        idempotencyKey,
      });
    },
    /**
     * `GET /v1/users/:id/erasure_export` — Atlas's own data about the user plus
     * every app's contributed payload, in one package.
     */
    erasureExport(id: string): Promise<UserErasureExport> {
      return request({ method: 'GET', path: `/v1/users/${enc(id)}/erasure_export` });
    },
    /**
     * `POST /v1/users/:id/links` — mint an email-verification or password-reset
     * link (and code) for a user WITHOUT sending it, for tools that deliver it
     * themselves. The response is a credential: single-use, `expires_in_seconds`
     * 60 to 86400 (default 3600), audited without the secret.
     */
    createLink(id: string, body: UserLinkBody, idempotencyKey?: string): Promise<UserLink> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/links`, body, idempotencyKey });
    },
    /**
     * Advanced search: a boolean filter tree (and / or / not) over profile
     * columns, traits and metadata, roles, MFA, last country and dates; plus
     * export and saved views.
     */
    search: {
      /** `POST /v1/users/search` */
      query(body: UserSearchBody): Promise<CursorPage<User> & { total_count?: number }> {
        return request({ method: 'POST', path: '/v1/users/search', body });
      },
      /**
       * `GET /v1/users/search/fields` — what a filter can name: the built-in fields plus every
       * metadata path the instance's metadata schema declares (with type, allowed values, required).
       */
      fields(): Promise<{
        object: 'list';
        data: Array<{ field: string; source: 'builtin' | 'schema'; type?: string | string[]; enum?: unknown[]; description?: string; required?: boolean }>;
        has_more: boolean;
      }> {
        return request({ method: 'GET', path: '/v1/users/search/fields' });
      },
      /** `POST /v1/users/search/export` — the matching users (up to 10,000) as CSV or NDJSON text. */
      export(body: UserSearchExportBody): Promise<string> {
        return request({ method: 'POST', path: '/v1/users/search/export', body, raw: true });
      },
      views: {
        list(): Promise<{ object: 'list'; data: UserSearchView[]; has_more: boolean }> {
          return request({ method: 'GET', path: '/v1/users/search/views' });
        },
        create(body: UserSearchViewBody & { name: string }, idempotencyKey?: string): Promise<UserSearchView> {
          return request({ method: 'POST', path: '/v1/users/search/views', body, idempotencyKey });
        },
        update(id: string, body: UserSearchViewBody): Promise<UserSearchView> {
          return request({ method: 'PATCH', path: `/v1/users/search/views/${enc(id)}`, body });
        },
        delete(id: string): Promise<{ object: 'user_search_view'; id: string; deleted: true }> {
          return request({ method: 'DELETE', path: `/v1/users/search/views/${enc(id)}` });
        },
        /** `POST /v1/users/search/views/:id/count` — count the segment's members now; the number is kept on it. */
        count(id: string): Promise<UserSearchView> {
          return request({ method: 'POST', path: `/v1/users/search/views/${enc(id)}/count` });
        },
      },
    },

    /**
     * Required actions: make a user owe a step at their next sign-in (any
     * method). The sign-in holds until the user finishes it, except a `custom`
     * step, which you close with `clear` once they have completed it in your app.
     */
    requiredActions: {
      /** `POST /v1/users/:id/required_actions` — 201 when newly opened, 200 when it already was. */
      request(id: string, body: RequiredActionBody, idempotencyKey?: string): Promise<RequiredAction> {
        return request({ method: 'POST', path: `/v1/users/${enc(id)}/required_actions`, body, idempotencyKey });
      },
      /** `GET /v1/users/:id/required_actions` — what the user owes. */
      list(id: string): Promise<{ object: 'list'; data: RequiredAction[]; has_more: boolean }> {
        return request({ method: 'GET', path: `/v1/users/${enc(id)}/required_actions` });
      },
      /** `DELETE /v1/users/:id/required_actions/:requiredActionId` — withdraw it (or close a `custom` step). */
      clear(id: string, requiredActionId: string, idempotencyKey?: string): Promise<{ object: 'required_action'; id: string; deleted: true }> {
        return request({ method: 'DELETE', path: `/v1/users/${enc(id)}/required_actions/${enc(requiredActionId)}`, idempotencyKey });
      },
      /** `POST /v1/required_actions/bulk` — the same action for an organization's members or a list of user ids (max 5000). */
      bulk(body: RequiredActionBody & ({ organization_id: string } | { user_ids: string[] }), idempotencyKey?: string): Promise<RequiredActionBulkResult> {
        return request({ method: 'POST', path: '/v1/required_actions/bulk', body, idempotencyKey });
      },
    },
    /** Notes an operator keeps on a user (never shown to the user). */
    notes: {
      /** `GET /v1/users/:id/notes` — pinned first, then newest. */
      list(id: string): Promise<{ object: 'list'; data: UserNote[]; has_more: boolean; total_count: number }> {
        return request({ method: 'GET', path: `/v1/users/${enc(id)}/notes` });
      },
      /** `POST /v1/users/:id/notes` */
      create(id: string, body: { body: string; pinned?: boolean }, idempotencyKey?: string): Promise<UserNote> {
        return request({ method: 'POST', path: `/v1/users/${enc(id)}/notes`, body, idempotencyKey });
      },
      /** `PATCH /v1/users/:id/notes/:noteId` */
      update(id: string, noteId: string, body: { body?: string; pinned?: boolean }, idempotencyKey?: string): Promise<UserNote> {
        return request({ method: 'PATCH', path: `/v1/users/${enc(id)}/notes/${enc(noteId)}`, body, idempotencyKey });
      },
      /** `DELETE /v1/users/:id/notes/:noteId` */
      delete(id: string, noteId: string, idempotencyKey?: string): Promise<{ object: 'user_note'; id: string; deleted: true }> {
        return request({ method: 'DELETE', path: `/v1/users/${enc(id)}/notes/${enc(noteId)}`, idempotencyKey });
      },
    },
    /**
     * `GET /v1/users/:id/history` — every recorded profile, metadata and status
     * change, newest first, with values before and after.
     */
    history(id: string, params: { limit?: number; starting_after?: string; action?: string[] } = {}): Promise<UserHistoryPage> {
      const q = new URLSearchParams();
      if (params.limit !== undefined) q.set('limit', String(params.limit));
      if (params.starting_after) q.set('starting_after', params.starting_after);
      if (params.action?.length) q.set('action', params.action.join(','));
      const qs = q.toString();
      return request({ method: 'GET', path: `/v1/users/${enc(id)}/history${qs ? `?${qs}` : ''}` });
    },
    /** Family accounts: a minor's parental-consent state, and their guardians. */
    minorStatus(id: string): Promise<MinorStatus> {
      return request({ method: 'GET', path: `/v1/users/${enc(id)}/minor_status` });
    },
    /** Re-assess a user from their date-of-birth trait (for users created before age gating). */
    assessMinor(id: string): Promise<MinorStatus> {
      return request({ method: 'POST', path: `/v1/users/${enc(id)}/minor_status/assess` });
    },
    guardians: {
      /** `POST /v1/users/:id/guardians` — a pending link with a one-time `consent_url`; `send_email` mails it. */
      request(id: string, body: { email?: string; guardian_user_id?: string; relationship?: string; send_email?: boolean }, idempotencyKey?: string): Promise<GuardianLink & { consent_url: string | null; emailed: boolean }> {
        return request({ method: 'POST', path: `/v1/users/${enc(id)}/guardians`, body, idempotencyKey });
      },
      /** Record consent obtained another way (a signed form, a call). */
      approve(
        id: string,
        linkId: string,
        body: {
          note?: string;
          /** How consent was obtained (default `admin`). Must be in `compliance.minors.consentMethods` and reach `minAssuranceLevel`. */
          method?: 'admin' | 'signed_form' | 'payment_card' | 'video_call' | 'id_document' | 'third_party';
          /** `third_party` only: the weight of the method you used. */
          assurance_level?: 'low' | 'medium' | 'high';
          /** An opaque reference to the evidence you keep. */
          reference?: string;
          /** `id_document` only: the guardian's approved identity verification. */
          verification_id?: string;
        } = {},
      ): Promise<GuardianLink> {
        return request({ method: 'POST', path: `/v1/users/${enc(id)}/guardians/${enc(linkId)}/approve`, body });
      },
      /** Withdraw a guardian link. */
      revoke(id: string, linkId: string): Promise<GuardianLink> {
        return request({ method: 'DELETE', path: `/v1/users/${enc(id)}/guardians/${enc(linkId)}` });
      },
    },
    /** Graceful deletion with a cancellation window (`DELETE /v1/users/:id` stays the immediate path). */
    deletion: {
      /** `POST /v1/users/:id/deletion` — schedule; `grace_seconds` defaults to the instance erasure grace. */
      schedule(
        id: string,
        body: { grace_seconds?: number } = {},
        idempotencyKey?: string,
      ): Promise<User> {
        return request({
          method: 'POST',
          path: `/v1/users/${enc(id)}/deletion`,
          body,
          idempotencyKey,
        });
      },
      /** `POST /v1/users/:id/deletion/cancel` — 409 unless a deletion is still scheduled. */
      cancel(id: string, idempotencyKey?: string): Promise<User> {
        return request({
          method: 'POST',
          path: `/v1/users/${enc(id)}/deletion/cancel`,
          idempotencyKey,
        });
      },
      /** `PATCH /v1/users/:id/deletion` — move a scheduled deletion: exactly one of `effective_at` (ISO 8601) or `grace_seconds` from now. 409 when nothing is scheduled, it is paused or the user is erased. */
      reschedule(
        id: string,
        body: { effective_at: string; grace_seconds?: never } | { grace_seconds: number; effective_at?: never },
        idempotencyKey?: string,
      ): Promise<User> {
        return request({
          method: 'PATCH',
          path: `/v1/users/${enc(id)}/deletion`,
          body,
          idempotencyKey,
        });
      },
      /** `POST /v1/users/:id/deletion/reconfirm` — resume a PAUSED scheduled deletion on its original schedule; sends no mail; 409 unless paused. */
      reconfirm(id: string, idempotencyKey?: string): Promise<User> {
        return request({
          method: 'POST',
          path: `/v1/users/${enc(id)}/deletion/reconfirm`,
          idempotencyKey,
        });
      },
      /** `POST /v1/users/:id/deletion/finalize` — purge once the window has lapsed; 409 if none is due. */
      finalize(
        id: string,
        idempotencyKey?: string,
      ): Promise<{ object: 'user'; id: string; deleted: true }> {
        return request({
          method: 'POST',
          path: `/v1/users/${enc(id)}/deletion/finalize`,
          idempotencyKey,
        });
      },
    },
    /** Cross-property directives: suspension, read-only, forced logout. */
    directives: {
      /** `POST /v1/users/:id/directives` — revokes live sessions where applicable. */
      impose(
        id: string,
        body: ImposeUserDirectiveBody,
        idempotencyKey?: string,
      ): Promise<UserDirective> {
        return request({
          method: 'POST',
          path: `/v1/users/${enc(id)}/directives`,
          body,
          idempotencyKey,
        });
      },
      /** `DELETE /v1/users/:id/directives` — lift the user's directive. */
      lift(id: string): Promise<{ object: 'directive'; user_id: string; lifted: true }> {
        return request({ method: 'DELETE', path: `/v1/users/${enc(id)}/directives` });
      },
    },
    /** Versioned consent records (ToS, privacy, marketing…). Append-only. */
    consents: {
      list(id: string): Promise<{ object: string; data: UserConsent[] }> {
        return request({ method: 'GET', path: `/v1/users/${enc(id)}/consents` });
      },
      /** Record acceptance (default) or `status: 'withdrawn'`. Repeating the current standing returns the existing record. */
      record(
        id: string,
        body: RecordUserConsentBody,
        idempotencyKey?: string,
      ): Promise<UserConsent> {
        return request({
          method: 'POST',
          path: `/v1/users/${enc(id)}/consents`,
          body,
          idempotencyKey,
        });
      },
    },
    /** Push number-matching approval of an arbitrary action ("approve this transfer"). */
    approvalRequests: {
      /**
       * `POST /v1/users/:id/approval_requests` — push the prompt to the user's
       * devices. Display the returned `match_number` yourself; 409 when the user
       * has no push device.
       */
      create(id: string, body: CreateUserApprovalRequestBody): Promise<UserApprovalRequestCreated> {
        return request({ method: 'POST', path: `/v1/users/${enc(id)}/approval_requests`, body });
      },
      /**
       * `GET /v1/users/:id/approval_requests` — everything the user has open: approval requests about them plus (while
       * `status` is pending or omitted) their sign-in "approve in your app" requests, `kind` telling them apart.
       */
      list(id: string, params: { status?: 'pending' | 'approved' | 'denied' | 'expired' | 'cancelled'; limit?: number } = {}): Promise<{
        object: 'list';
        data: Array<Record<string, unknown> & { kind: 'approval_request' | 'sign_in_approval'; id: string; status: string }>;
        has_more: boolean;
      }> {
        const q = new URLSearchParams();
        if (params.status) q.set('status', params.status);
        if (params.limit !== undefined) q.set('limit', String(params.limit));
        const qs = q.toString();
        return request({ method: 'GET', path: `/v1/users/${enc(id)}/approval_requests${qs ? `?${qs}` : ''}` });
      },
      /** `GET /v1/users/:id/approval_requests/:approvalId` — poll its status. */
      get(id: string, approvalId: string): Promise<UserApprovalRequest> {
        return request({
          method: 'GET',
          path: `/v1/users/${enc(id)}/approval_requests/${enc(approvalId)}`,
        });
      },
      /** `POST /v1/users/:id/approval_requests/:approvalId/cancel` — withdraw a pending request (409 once final). */
      cancel(id: string, approvalId: string): Promise<UserApprovalRequest> {
        return request({
          method: 'POST',
          path: `/v1/users/${enc(id)}/approval_requests/${enc(approvalId)}/cancel`,
        });
      },
    },
    /** Security-notification preferences of one end user. */
    notificationPreferences: {
      get(id: string): Promise<UserNotificationPreferences> {
        return request({
          method: 'GET',
          path: `/v1/users/${enc(id)}/notification_preferences`,
        });
      },
      /** `{ preferences: { category: enabled } }`. Security-critical categories cannot be disabled. */
      update(
        id: string,
        body: UpdateUserNotificationPreferencesBody,
      ): Promise<UserNotificationPreferences> {
        return request({
          method: 'PATCH',
          path: `/v1/users/${enc(id)}/notification_preferences`,
          body,
        });
      },
    },
    /** Phone numbers on a user (the SMS counterpart of email addresses). */
    phoneNumbers: {
      /** Starts unverified. */
      add(id: string, body: { phone_number: string }): Promise<UserPhoneNumber> {
        return request({ method: 'POST', path: `/v1/users/${enc(id)}/phone_numbers`, body });
      },
      /** Mark verified. 409 if the number is already verified on another user. */
      verify(id: string, phoneId: string): Promise<UserPhoneNumber> {
        return request({
          method: 'POST',
          path: `/v1/users/${enc(id)}/phone_numbers/${enc(phoneId)}/verify`,
        });
      },
      delete(
        id: string,
        phoneId: string,
      ): Promise<{ object: 'phone_number'; id: string; deleted: true }> {
        return request({
          method: 'DELETE',
          path: `/v1/users/${enc(id)}/phone_numbers/${enc(phoneId)}`,
        });
      },
    },
    /** XP / level progression. */
    progression: {
      /**
       * `POST /v1/users/:id/progression/events` — append an event, idempotent on
       * `idempotency_key` (per calling key). A negative `amount` needs the `*` scope.
       */
      addEvent(id: string, body: UserProgressionEventBody): Promise<UserProgressionEvent> {
        return request({
          method: 'POST',
          path: `/v1/users/${enc(id)}/progression/events`,
          body,
        });
      },
    },
  };
}

export interface UsersByEmailsBody {
  /** Up to 1000 addresses, case-insensitive, deduplicated. */
  email_addresses: string[];
  /** Also match addresses never verified (for rights requests). Default false. */
  include_unverified?: boolean;
  /** Also match soft-deleted users. Default false. */
  include_deleted?: boolean;
}

export interface UserEmailMatch {
  email_address: string;
  user_id: string;
  verified: boolean;
  /** Present (true) only for a soft-deleted user matched via `include_deleted`. */
  deleted?: boolean;
}

export interface ResolvedUser {
  object: string;
  user_id: string;
  /** The real primary email, never a placeholder; null when the user has none. */
  email: string | null;
  email_verified: boolean;
  name: string | null;
  image_url: string | null;
  identities: Array<{ provider: string; provider_user_id: string; email: string | null }>;
}

export interface UserState {
  object: 'user_state';
  attributes: {
    /** Keyed by track name. */
    progression: Record<string, { xp: number; level: number }>;
    /** From `public_metadata.tier`, when set. */
    tier?: unknown;
    /** From `public_metadata.flair`, when set. */
    flair?: unknown;
  };
  entitlements: unknown[];
  directives: unknown[];
  roles: unknown[];
}

export interface SignInEvent {
  object: 'sign_in_event';
  id: string;
  /** password, email_code, oauth, passkey, … */
  method: string;
  /** The social provider, for an oauth sign-in. */
  provider: string | null;
  provider_email: string | null;
  ip: string | null;
  /** The actor id when the sign-in was an impersonation. */
  impersonated_by: string | null;
  created_at: number;
}

export interface UserOrganizationMembership {
  object: 'organization_membership';
  organization_id: string;
  organization_slug: string;
  role: string;
  /**
   * Who manages the role: `scim`, `sso:<connection id>` or `ldap:<connection id>`
   * (the identity provider keeps it in step), `directory_sync`, `manual` (set
   * through the API or dashboard), or null (joined by invitation, or older rows).
   */
  role_source?: string | null;
  plan: string | null;
  joined_at: number;
}

export interface SetUserPasswordBody {
  password: string;
  skip_password_checks?: boolean;
  /** Revoke the user's other sessions. */
  sign_out_of_other_sessions?: boolean;
}

export interface ImportIdentityBody {
  provider: string;
  provider_user_id: string;
  email_address?: string;
  verified?: boolean;
}

export interface UserErasureAckBody {
  /** The acknowledging app/system (its app id or a label). */
  source: string;
  /** Alias of `source`. */
  app_id?: string;
  /** Your data for the erasure export; omit to only confirm the purge. */
  payload?: Record<string, unknown>;
}

export interface UserErasureAck {
  object: 'user_erasure_ack';
  id: string;
  user_id: string;
  source: string;
  created_at: number;
}

export interface UserErasureExport {
  object: 'erasure_export';
  format_version: 1;
  generated_at: number;
  user_id: string;
  /** Atlas's own data about the user (no secrets). */
  atlas: Record<string, unknown>;
  app_contributions: Array<{ source: string; contributed_at: number; payload: unknown }>;
}

export interface ImposeUserDirectiveBody {
  /** ISO 8601 timestamp the suspension lasts until. */
  suspended_until?: string;
  read_only?: boolean;
  forced_logout?: boolean;
  reason?: string;
}

export interface UserDirective {
  object: 'directive';
  user_id: string;
  suspended_until?: string;
  read_only?: true;
  forced_logout?: true;
  reason?: string;
  /** Live sessions revoked by imposing the directive. */
  sessions_revoked: number;
}

export interface RecordUserConsentBody {
  /** e.g. `tos`, `privacy`, `marketing`. */
  policy: string;
  /** The policy version accepted. */
  version: string;
  /** `accepted` (default) or `withdrawn`. */
  status?: 'accepted' | 'withdrawn';
  source?: string;
  metadata?: Record<string, unknown>;
  /** Policy acceptance evidence: the exact version (must be that version of that policy). */
  policy_version_id?: string;
  /** Must equal the version's `content_sha256` when given. */
  content_sha256?: string;
  display?: 'checkbox' | 'scroll' | 'link';
  scrolled_to_end?: boolean;
  view_ms?: number;
  locale?: string;
  /** The record of yours this acceptance is for (an application or order id): look acceptances up by it with `policies.listAcceptances`. Acceptances only. */
  reference_id?: string;
  /** Small context stored with the acceptance (at most 2 KB as JSON). Acceptances only. */
  context?: Record<string, unknown>;
}

export interface UserConsent {
  object: 'consent';
  id: string;
  policy: string;
  version: string;
  status: 'accepted' | 'withdrawn' | (string & {});
  source: string | null;
  metadata?: unknown;
  /** Policy acceptance evidence (null on records made outside a policy flow). */
  policy_version_id?: string | null;
  content_sha256?: string | null;
  display?: 'checkbox' | 'scroll' | 'link' | null;
  scrolled_to_end?: boolean | null;
  view_ms?: number | null;
  locale?: string | null;
  reference_id?: string | null;
  context?: Record<string, unknown>;
  created_at: number;
}

export interface CreateUserApprovalRequestBody {
  /** What is being approved, shown on the device. */
  description: string;
  /** Extra key/value details shown under the description. Strings only. */
  context?: Record<string, string>;
  /** 10 to 604800 seconds. Default 120. */
  ttl_seconds?: number;
  /** Named approvers (N of M); see `client.approvals.create`. */
  approvers?: { user_ids?: string[]; organization_id?: string; role?: string; required?: number };
  require_signature?: boolean;
  /** Only an approval from a device the approver trusted counts. */
  require_trusted_device?: boolean;
  binding?: string;
  reference?: string;
}

export interface UserApprovalRequestCreated {
  object: 'approval_request';
  id: string;
  status: 'pending';
  /** Show this to the user; they confirm the matching number on their device. Null when the request names its own approvers. */
  match_number: string | null;
  expires_at: number;
  digest?: string | null;
}

export interface UserApprovalRequest {
  object: 'approval_request';
  id: string;
  status: 'pending' | 'approved' | 'denied' | 'expired' | 'cancelled';
  description: string;
  context?: Record<string, string>;
  approved_by_device_id: string | null;
  created_at: number;
  expires_at: number;
  resolved_at: number | null;
  /** Present on requests created with approvals v2 fields. */
  receipt?: string | null;
  digest?: string | null;
}

export interface UserNotificationPreference {
  category: string;
  label: string;
  enabled: boolean;
  /** False for security-critical categories, which are always enabled. */
  optional: boolean;
}

export interface UserNotificationPreferences {
  object: 'notification_preferences';
  preferences: UserNotificationPreference[];
}

export interface UpdateUserNotificationPreferencesBody {
  /** Category key → enabled. */
  preferences: Record<string, boolean>;
}

export interface UserPhoneNumber {
  object: 'phone_number';
  id: string;
  phone_number: string;
  verified: boolean;
  created_at: number;
}

export interface UserProgressionEventBody {
  track?: string;
  amount: number;
  reason: string;
  /** Required; a retry with the same key is a no-op. */
  idempotency_key: string;
}

export interface UserProgressionEvent {
  object: 'progression_event';
  track: string;
  xp: number;
  level: number;
  level_changed: boolean;
  delta: number;
}

/** One sign-in identity on a user: the base Atlas anchor, or a linked provider. */
/** A device-bound biometric sign-in key (public metadata only). */
export interface DeviceKey {
  object: 'device_key';
  id: string;
  label: string | null;
  platform: string | null;
  biometric_bound: boolean;
  last_used_at: number | null;
  created_at: number;
}

export interface Identity {
  object: 'identity';
  id: string;
  type: 'atlas' | 'oauth';
  provider: string;
  provider_user_id?: string;
  email?: string | null;
  email_verified?: boolean;
  is_primary: boolean;
  has_password?: boolean;
}

/** An OAuth consent grant — the scopes a user authorized a client for. Never a token. */
export interface Grant {
  object: 'grant';
  id: string;
  type: 'consent';
  client_id: string | null;
  client_name: string | null;
  scopes: string[];
  /** The JSON you set on the grant (see `grants.update`). */
  metadata: Record<string, unknown>;
  granted_at: number;
  updated_at: number;
}

export interface OAuthAccessToken {
  object: 'oauth_access_token';
  provider: string;
  /** The provider access token itself. Field is `token`, not `access_token`. */
  token: string;
  expires_at: number | null;
  scopes: string[];
  refreshed: boolean;
}

export type UserSearchOp = 'eq' | 'ne' | 'in' | 'nin' | 'contains' | 'starts_with' | 'gt' | 'gte' | 'lt' | 'lte' | 'between' | 'exists';

/** A condition `{ field, op, value }` or a group `{ and }` / `{ or }` / `{ not }`. */
export type UserSearchFilter =
  | { field: string; op: UserSearchOp; value?: unknown }
  | { and: UserSearchFilter[] }
  | { or: UserSearchFilter[] }
  | { not: UserSearchFilter };

export interface UserSearchBody {
  filter?: UserSearchFilter;
  /** Free text over id, names, username, emails and phones, ANDed with the filter. */
  query?: string;
  order_by?: string;
  limit?: number;
  starting_after?: string;
  offset?: number;
  include_total_count?: boolean;
  include_deleted?: boolean;
}

export interface UserSearchExportBody extends Omit<UserSearchBody, 'limit' | 'starting_after' | 'offset' | 'include_total_count'> {
  format?: 'csv' | 'ndjson';
  fields?: string[];
}

export interface UserSearchViewBody {
  name?: string;
  /** What the segment is for. */
  description?: string | null;
  filter?: UserSearchFilter;
  order_by?: string | null;
}

export interface UserSearchView {
  object: 'user_search_view';
  id: string;
  name: string;
  description?: string | null;
  /** Members at the last count, and when (`users.search.views.count`). */
  member_count?: number | null;
  counted_at?: number | null;
  filter: UserSearchFilter;
  order_by: string | null;
  created_by: string | null;
  created_at: number;
  updated_at: number;
}

export type RequiredActionName = 'update_password' | 'verify_email' | 'accept_policy' | 'configure_mfa' | 'update_profile' | 'identity_verification' | 'custom' | 'transfer_ownership';

export interface RequiredActionBody {
  action: RequiredActionName;
  /** `custom` only: the https URL the user is sent to. */
  url?: string;
  reason?: string;
}

export interface RequiredAction {
  object: 'required_action';
  id: string;
  user_id: string;
  action: RequiredActionName;
  url: string | null;
  reason: string | null;
  created_by: string | null;
  created_at: number;
}

export interface RequiredActionBulkResult {
  object: 'required_action_bulk_result';
  action: RequiredActionName;
  matched: number;
  created: number;
  already_open: number;
  skipped: number;
}

export interface UserLinkBody {
  type: 'password_reset' | 'email_verification';
  /** One of the user's addresses; default the primary. */
  email_address_id?: string;
  expires_in_seconds?: number;
}

export interface UserLink {
  object: 'user_link';
  type: 'password_reset' | 'email_verification';
  user_id: string;
  email_address_id: string;
  email_address: string;
  /** Present when the instance delivers this proof as a link. */
  url?: string;
  /** Present when the instance delivers this proof as a code. */
  code?: string;
  /** Password reset only: the reset attempt the link and code belong to. */
  attempt_id?: string;
  expires_at: number;
}

export interface UserNote {
  object: 'user_note';
  id: string;
  user_id: string;
  body: string;
  pinned: boolean;
  author: { type: 'api_key' | 'dashboard_user'; id: string | null };
  created_at: number;
  updated_at: number;
}

export interface UserHistoryEntry {
  object: 'user_history_entry';
  id: string;
  user_id: string;
  action: string;
  actor: { type: 'api_key' | 'dashboard_user' | 'user' | 'system'; id: string | null };
  /** Each changed field; a password or private_metadata value carries `redacted: true` and no values. */
  changes: Array<{ field: string; before?: unknown; after?: unknown; redacted?: boolean }>;
  reason: string | null;
  expires_at: number | null;
  created_at: number;
}

export interface UserHistoryPage {
  object: 'list';
  data: UserHistoryEntry[];
  has_more: boolean;
  next_cursor: string | null;
}

export interface GuardianLink {
  object: 'guardian_link';
  id: string;
  child_user_id: string;
  guardian_user_id: string | null;
  guardian_email: string | null;
  relationship: string | null;
  status: 'pending' | 'active' | 'declined' | 'revoked' | 'expired';
  expires_at: number | null;
  consent_method: 'email_link' | 'admin' | 'signed_form' | 'payment_card' | 'video_call' | 'id_document' | 'third_party' | null;
  /** How strongly the consent method establishes the guardian. */
  assurance_level?: 'low' | 'medium' | 'high' | null;
  consent_reference?: string | null;
  verification_id?: string | null;
  consented_at: number | null;
  created_at: number;
}

export interface MinorStatus {
  object: 'minor_status';
  /** not_required for anyone at or above the age of digital consent. */
  status: 'not_required' | 'consent_required' | 'consented' | 'declined';
  birthdate?: string;
  age_at_assessment?: number;
  consent_age?: number;
  jurisdiction?: string | null;
  consented_at?: number | null;
  guardians: GuardianLink[];
}
