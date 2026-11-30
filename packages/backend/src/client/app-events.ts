import { createHmac, timingSafeEqual } from 'node:crypto';
import { enc, type RequestFn } from './request';
import type { ListPage } from './types';
import type {
  ListWebhookDeliveriesParams,
  WebhookBulkResult,
  WebhookDelivery,
  WebhookDeliveryQueued,
  WebhookEndpoint,
  WebhookEndpointWithSecret,
  WebhookTestResult,
  WebhookWindow,
} from './webhooks';

/**
 * Application webhooks: send YOUR app's own events (`call.completed`,
 * `invoice.paid`) to endpoints your customers (organizations) register.
 * Atlas signs them (Standard Webhooks), retries, tracks health, auto-disables
 * a dead endpoint and keeps the delivery log with redeliver and replay.
 *
 * ```ts
 * await atlas.appEvents.types.create({ type: 'call.completed', description: 'A call finished.' });
 * await atlas.appEvents.publish({ organization_id: org.id, type: 'call.completed', data: { call_id }, idempotency_key: call_id });
 * ```
 */

export interface AppEventType {
  object: 'app_event_type';
  id: string;
  type: string;
  description: string | null;
  /** JSON Schema every published `data` must match; null = any object. */
  schema: Record<string, unknown> | null;
  /** Still publishable; hidden from the endpoint picker. */
  deprecated: boolean;
  /** Third-party app types: the scope a user must have granted an app (the first of `required_scopes`). */
  required_scope?: string | null;
  /** Any-of list: delivered where the user's grant holds at least one of these. */
  required_scopes?: string[] | null;
  created_at: number;
  updated_at: number;
}

export interface CreateAppEventTypeBody {
  /** Lowercase dotted name, e.g. `call.completed`. */
  type: string;
  description?: string | null;
  schema?: Record<string, unknown> | null;
  deprecated?: boolean;
}

export type UpdateAppEventTypeBody = Omit<CreateAppEventTypeBody, 'type'>;

export interface PublishAppEventBody {
  /** The organization (your customer) whose endpoints receive the event. */
  organization_id?: string;
  /** Shorthand for `organization_id`. */
  org?: string;
  /** Instead of an organization: publish about this user to the third-party apps whose grant satisfies the type's scope(s), and to the user's own endpoints. */
  user_id?: string;
  /** With `user_id`: deliver only to this OAuth client (its webhook or its subscriptions for that user). */
  client_id?: string;
  type: string;
  data: Record<string, unknown>;
  /** Up to 20 scalar fields (a storefront id) that endpoint `filters.metadata` match. */
  metadata?: Record<string, string | number | boolean>;
  /** A repeat with the same key returns the first event and queues nothing (kept 90 days). */
  idempotency_key?: string;
}

export interface AppEvent {
  object: 'app_event';
  id: string;
  type: string;
  organization_id: string | null;
  user_id?: string | null;
  /** The OAuth client a user event was targeted to. */
  client_id?: string | null;
  metadata?: Record<string, unknown> | null;
  data: Record<string, unknown>;
  idempotency_key: string | null;
  created_at: number;
}

export interface PublishedAppEvent extends AppEvent {
  /** true: an earlier publish with the same key; nothing new was queued. */
  idempotent_replay: boolean;
  /** First publish only: how many endpoints it was queued for, and which. */
  deliveries_queued?: number;
  endpoint_ids?: string[];
}

/** The answer to a broadcast (`organization_id: '*'`): one event per organization that has an active endpoint. */
export interface AppEventBroadcast {
  object: 'app_event_broadcast';
  type: string;
  organizations: number;
  deliveries_queued: number;
  events: Array<{ organization_id: string; event_id: string; created: boolean; deliveries_queued: number }>;
}

export interface AppWebhookEndpointBody {
  url?: string;
  /** Types from your catalog, or `['*']` (the default) for all of them. */
  enabled_events?: string[];
  description?: string | null;
  active?: boolean;
  /** Deliver only events whose metadata passes: `{ metadata: [{ path: 'storefront_id', equals: 'a' }] }`. `null` clears it. */
  filters?: { metadata?: Array<{ path: string; equals?: string | number | boolean | null; in?: Array<string | number | boolean | null>; exists?: boolean }> } | null;
  /** On create: a signing secret you choose (`whsec_` + 32 to 256 characters). */
  secret?: string;
  /** Disable after this many failed attempts in a row (2 to 1000). A user's endpoint defaults to 10. */
  disable_after_failures?: number | null;
}

/** A signature profile: the header(s), scheme and body envelope an app webhook is signed and shaped with. */
export interface WebhookSignatureProfile {
  object: 'webhook_signature_profile';
  id: string;
  name: string;
  event_types: string[] | null;
  signature_header: string;
  scheme: 't_v1_hex' | 'hex_body' | 'sha256_hex_body';
  legacy_header: string | null;
  legacy_scheme: 't_v1_hex' | 'hex_body' | 'sha256_hex_body' | null;
  envelope: WebhookSignatureEnvelope | null;
  keep_standard_headers: boolean;
  standard_headers_until: number | null;
  standard_headers_active: boolean;
  active: boolean;
  created_at: number;
  updated_at: number;
}

export interface WebhookSignatureEnvelope {
  fields?: { id?: string | null; type?: string | null; created?: string | null; data?: string | null };
  created_format?: 'epoch_seconds' | 'epoch_ms' | 'iso8601';
  include?: string[];
  extra?: Record<string, string | number | boolean>;
  metadata_field?: string | null;
}

export interface WebhookSignatureProfileBody {
  name?: string;
  event_types?: string[] | null;
  signature_header?: string;
  scheme?: WebhookSignatureProfile['scheme'];
  legacy_header?: string | null;
  legacy_scheme?: WebhookSignatureProfile['legacy_scheme'];
  envelope?: WebhookSignatureEnvelope | null;
  keep_standard_headers?: boolean;
  /** Epoch milliseconds or an ISO 8601 time: stop sending the Standard Webhooks headers after it. */
  standard_headers_until?: number | string | null;
  active?: boolean;
}

/** A per-user webhook subscription under an OAuth grant. */
export interface CreateWebhookSubscriptionBody {
  /** Required with a secret key; optional with the user's access token (it names that user). */
  user_id?: string;
  url: string;
  enabled_events?: string[];
  filters?: AppWebhookEndpointBody['filters'];
  description?: string | null;
  secret?: string;
  disable_after_failures?: number | null;
}

type Query = Record<string, string | number | undefined>;

const clientHook = (clientId: string) => `/v1/oauth_clients/${enc(clientId)}/webhook`;
const subscriptionHook = (clientId: string, subscriptionId: string) => `/v1/oauth_clients/${enc(clientId)}/webhook_subscriptions/${enc(subscriptionId)}`;

type WebhookDlqAck = { object: 'webhook_dlq_ack'; endpoint_id: string; requested: number; acknowledged: number };
type WebhookDlqRequeue = { object: 'webhook_dlq_requeue'; endpoint_id: string; requested: number; queued: number; skipped: number };

/** The delivery log, redeliver, replay and dead-letter queue of an OAuth client's webhook. */
function clientWebhookLog(request: RequestFn, clientId: string) {
  return {
    deliveries(query: ListWebhookDeliveriesParams = {}): Promise<ListPage<WebhookDelivery>> {
      return request({ method: 'GET', path: `${clientHook(clientId)}/deliveries`, query: query as Query });
    },
    redeliver(deliveryId: string): Promise<WebhookDeliveryQueued> {
      return request({ method: 'POST', path: `${clientHook(clientId)}/deliveries/${enc(deliveryId)}/redeliver` });
    },
    /** A fresh attempt for every event whose latest attempt in the window has `status` (default `failed`). */
    redeliverMany(body: WebhookWindow & { status?: 'failed' | 'success' } = {}): Promise<WebhookBulkResult> {
      return request({ method: 'POST', path: `${clientHook(clientId)}/redeliver`, body });
    },
    replay(body: WebhookWindow & { event_type?: string }): Promise<WebhookBulkResult> {
      return request({ method: 'POST', path: `${clientHook(clientId)}/replay`, body });
    },
    /** The dead-letter queue: deliveries that used every attempt and nobody has acknowledged. */
    dlq(query: { limit?: number; starting_after?: string; event_type?: string } = {}): Promise<ListPage<WebhookDelivery> & { depth: number }> {
      return request({ method: 'GET', path: `${clientHook(clientId)}/dlq`, query });
    },
    ackDlq(deliveryIds: string[]): Promise<WebhookDlqAck> {
      return request({ method: 'POST', path: `${clientHook(clientId)}/dlq/ack`, body: { delivery_ids: deliveryIds } });
    },
    requeueDlq(deliveryIds: string[]): Promise<WebhookDlqRequeue> {
      return request({ method: 'POST', path: `${clientHook(clientId)}/dlq/requeue`, body: { delivery_ids: deliveryIds } });
    },
  };
}

/** The same log for one per-user webhook subscription. */
function subscriptionLog(request: RequestFn, clientId: string, subscriptionId: string) {
  return {
    deliveries(query: ListWebhookDeliveriesParams = {}): Promise<ListPage<WebhookDelivery>> {
      return request({ method: 'GET', path: `${subscriptionHook(clientId, subscriptionId)}/deliveries`, query: query as Query });
    },
    redeliver(deliveryId: string): Promise<WebhookDeliveryQueued> {
      return request({ method: 'POST', path: `${subscriptionHook(clientId, subscriptionId)}/deliveries/${enc(deliveryId)}/redeliver` });
    },
    /** A fresh attempt for every event whose latest attempt in the window has `status` (default `failed`). */
    redeliverMany(body: WebhookWindow & { status?: 'failed' | 'success' } = {}): Promise<WebhookBulkResult> {
      return request({ method: 'POST', path: `${subscriptionHook(clientId, subscriptionId)}/redeliver`, body });
    },
    replay(body: WebhookWindow & { event_type?: string }): Promise<WebhookBulkResult> {
      return request({ method: 'POST', path: `${subscriptionHook(clientId, subscriptionId)}/replay`, body });
    },
    /** The dead-letter queue: deliveries that used every attempt and nobody has acknowledged. */
    dlq(query: { limit?: number; starting_after?: string; event_type?: string } = {}): Promise<ListPage<WebhookDelivery> & { depth: number }> {
      return request({ method: 'GET', path: `${subscriptionHook(clientId, subscriptionId)}/dlq`, query });
    },
    ackDlq(deliveryIds: string[]): Promise<WebhookDlqAck> {
      return request({ method: 'POST', path: `${subscriptionHook(clientId, subscriptionId)}/dlq/ack`, body: { delivery_ids: deliveryIds } });
    },
    requeueDlq(deliveryIds: string[]): Promise<WebhookDlqRequeue> {
      return request({ method: 'POST', path: `${subscriptionHook(clientId, subscriptionId)}/dlq/requeue`, body: { delivery_ids: deliveryIds } });
    },
  };
}

/** Verify a delivery signed under a signature profile the way a receiver does (the key is the endpoint's whole secret string). */
export function verifySignatureProfile(input: {
  scheme: WebhookSignatureProfile['scheme'];
  /** The value of the profile's signature header. */
  header: string;
  /** The raw request body. */
  body: string;
  secret: string;
  /** For `t_v1_hex`: how far the `t=` timestamp may be from now, in seconds. Default 300. */
  toleranceSeconds?: number;
  now?: Date;
}): boolean {
  const parts = input.header.split(',').map((p) => p.trim());
  const mac = (material: string) => createHmac('sha256', input.secret).update(material).digest('hex');
  const same = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
  if (input.scheme === 't_v1_hex') {
    const t = parts.find((p) => p.startsWith('t='))?.slice(2);
    if (!t || !/^\d+$/.test(t)) return false;
    const nowSec = Math.floor((input.now ?? new Date()).getTime() / 1000);
    if (Math.abs(nowSec - Number(t)) > (input.toleranceSeconds ?? 300)) return false;
    const expected = mac(`${t}.${input.body}`);
    return parts.some((p) => p.startsWith('v1=') && same(p.slice(3), expected));
  }
  const expected = mac(input.body);
  return parts.some((p) => same(p, input.scheme === 'sha256_hex_body' ? `sha256=${expected}` : expected));
}

const userHooks = (userId: string) => `/v1/users/${enc(userId)}/app_webhook_endpoints`;

/** A user's own application endpoints: the same operations as `endpoints`, keyed by user id. */
function userEndpointOps(request: RequestFn) {
  return {
    list(userId: string): Promise<ListPage<WebhookEndpoint>> {
      return request({ method: 'GET', path: userHooks(userId) });
    },
    get(userId: string, endpointId: string): Promise<WebhookEndpoint> {
      return request({ method: 'GET', path: `${userHooks(userId)}/${enc(endpointId)}` });
    },
    /** The `whsec_` secret is in this response only (or `revealSecret`). */
    create(userId: string, body: AppWebhookEndpointBody & { url: string }): Promise<WebhookEndpointWithSecret> {
      return request({ method: 'POST', path: userHooks(userId), body });
    },
    update(userId: string, endpointId: string, body: AppWebhookEndpointBody): Promise<WebhookEndpoint> {
      return request({ method: 'PATCH', path: `${userHooks(userId)}/${enc(endpointId)}`, body });
    },
    delete(userId: string, endpointId: string): Promise<{ object: 'webhook_endpoint'; id: string; deleted: true }> {
      return request({ method: 'DELETE', path: `${userHooks(userId)}/${enc(endpointId)}` });
    },
    /** The previous secret keeps signing for 24 hours. */
    rotateSecret(userId: string, endpointId: string): Promise<{ object: 'webhook_secret'; secret: string; overlap_seconds: number; previous_secret_expires_at: number | null }> {
      return request({ method: 'POST', path: `${userHooks(userId)}/${enc(endpointId)}/rotate_secret` });
    },
    revealSecret(userId: string, endpointId: string): Promise<{ object: 'webhook_secret'; secret: string }> {
      return request({ method: 'POST', path: `${userHooks(userId)}/${enc(endpointId)}/reveal_secret` });
    },
    /** `wait: '10s'` attempts it now and returns the result. */
    test(userId: string, endpointId: string, opts: { wait?: string } = {}): Promise<WebhookTestResult | WebhookDeliveryQueued> {
      return request({ method: 'POST', path: `${userHooks(userId)}/${enc(endpointId)}/test`, query: opts });
    },
    deliveries(userId: string, endpointId: string, query: ListWebhookDeliveriesParams = {}): Promise<ListPage<WebhookDelivery>> {
      return request({ method: 'GET', path: `${userHooks(userId)}/${enc(endpointId)}/deliveries`, query: query as Query });
    },
    redeliver(userId: string, endpointId: string, deliveryId: string): Promise<WebhookDeliveryQueued> {
      return request({ method: 'POST', path: `${userHooks(userId)}/${enc(endpointId)}/deliveries/${enc(deliveryId)}/redeliver` });
    },
    /** Re-send what the endpoint missed since `since` (or `'failing_since'`). */
    replay(userId: string, endpointId: string, body: WebhookWindow & { event_type?: string }): Promise<WebhookBulkResult> {
      return request({ method: 'POST', path: `${userHooks(userId)}/${enc(endpointId)}/replay`, body });
    },
  };
}

/** One owner's application endpoints (an organization's or a user's): CRUD, secrets, test, log, redeliver, replay. */
function ownedEndpoints(request: RequestFn, base: (ownerId: string) => string) {
  return {
    list(ownerId: string): Promise<ListPage<WebhookEndpoint>> {
      return request({ method: 'GET', path: base(ownerId) });
    },
    get(ownerId: string, endpointId: string): Promise<WebhookEndpoint> {
      return request({ method: 'GET', path: `${base(ownerId)}/${enc(endpointId)}` });
    },
    /** The `whsec_` secret is in this response only (or `revealSecret`). */
    create(ownerId: string, body: AppWebhookEndpointBody & { url: string }): Promise<WebhookEndpointWithSecret> {
      return request({ method: 'POST', path: base(ownerId), body });
    },
    update(ownerId: string, endpointId: string, body: AppWebhookEndpointBody): Promise<WebhookEndpoint> {
      return request({ method: 'PATCH', path: `${base(ownerId)}/${enc(endpointId)}`, body });
    },
    delete(ownerId: string, endpointId: string): Promise<{ object: 'webhook_endpoint'; id: string; deleted: true }> {
      return request({ method: 'DELETE', path: `${base(ownerId)}/${enc(endpointId)}` });
    },
    /** The previous secret keeps signing for 24 hours. */
    rotateSecret(
      ownerId: string,
      endpointId: string,
    ): Promise<{ object: 'webhook_secret'; secret: string; overlap_seconds: number; previous_secret_expires_at: number | null }> {
      return request({ method: 'POST', path: `${base(ownerId)}/${enc(endpointId)}/rotate_secret` });
    },
    revealSecret(ownerId: string, endpointId: string): Promise<{ object: 'webhook_secret'; secret: string }> {
      return request({ method: 'POST', path: `${base(ownerId)}/${enc(endpointId)}/reveal_secret` });
    },
    /** `wait: '10s'` attempts it now and returns the result. */
    test(ownerId: string, endpointId: string, opts: { wait?: string } = {}): Promise<WebhookTestResult | WebhookDeliveryQueued> {
      return request({ method: 'POST', path: `${base(ownerId)}/${enc(endpointId)}/test`, query: opts });
    },
    deliveries(ownerId: string, endpointId: string, query: ListWebhookDeliveriesParams = {}): Promise<ListPage<WebhookDelivery>> {
      return request({ method: 'GET', path: `${base(ownerId)}/${enc(endpointId)}/deliveries`, query: query as Query });
    },
    redeliver(ownerId: string, endpointId: string, deliveryId: string): Promise<WebhookDeliveryQueued> {
      return request({ method: 'POST', path: `${base(ownerId)}/${enc(endpointId)}/deliveries/${enc(deliveryId)}/redeliver` });
    },
    /** Re-send what the endpoint missed since `since` (or `'failing_since'`). */
    replay(ownerId: string, endpointId: string, body: WebhookWindow & { event_type?: string }): Promise<WebhookBulkResult> {
      return request({ method: 'POST', path: `${base(ownerId)}/${enc(endpointId)}/replay`, body });
    },
  };
}

export function appEventsResource(request: RequestFn) {
  const orgBase = (orgId: string) => `/v1/organizations/${enc(orgId)}/app_webhook_endpoints`;
    return {
    /** Publish one event to one organization's subscribed endpoints. */
    publish(body: PublishAppEventBody): Promise<PublishedAppEvent> {
      return request({ method: 'POST', path: '/v1/app_events', body });
    },
    /**
     * Publish one event to EVERY organization that has an active app webhook endpoint (at most 500): one event
     * per organization, each with its own id. An `idempotency_key` applies per organization, so a retry sends nothing twice.
     */
    broadcast(body: Omit<PublishAppEventBody, 'organization_id' | 'org'>): Promise<AppEventBroadcast> {
      return request({ method: 'POST', path: '/v1/app_events', body: { ...body, organization_id: '*' } });
    },
    /** One organization's published events, newest first. */
    list(query: { organization_id?: string; user_id?: string; type?: string; limit?: number; starting_after?: string }): Promise<ListPage<AppEvent>> {
      return request({ method: 'GET', path: '/v1/app_events', query });
    },
    get(eventId: string): Promise<AppEvent> {
      return request({ method: 'GET', path: `/v1/app_events/${enc(eventId)}` });
    },

    /** Your event catalog. */
    types: {
      list(): Promise<ListPage<AppEventType>> {
        return request({ method: 'GET', path: '/v1/app_event_types' });
      },
      create(body: CreateAppEventTypeBody): Promise<AppEventType> {
        return request({ method: 'POST', path: '/v1/app_event_types', body });
      },
      /** By `aet_` id or by name. */
      get(idOrType: string): Promise<AppEventType> {
        return request({ method: 'GET', path: `/v1/app_event_types/${enc(idOrType)}` });
      },
      update(idOrType: string, body: UpdateAppEventTypeBody): Promise<AppEventType> {
        return request({ method: 'PATCH', path: `/v1/app_event_types/${enc(idOrType)}`, body });
      },
      delete(idOrType: string): Promise<{ object: 'app_event_type'; id: string; type: string; deleted: true }> {
        return request({ method: 'DELETE', path: `/v1/app_event_types/${enc(idOrType)}` });
      },
    },

    /** One organization's endpoints for your events. */
    endpoints: ownedEndpoints(request, orgBase),

    /**
     * A user's OWN endpoints for the events published with `user_id` (the third-party event types): the same
     * operations, keyed by user id. HTTPS only, disabled after 10 failed attempts in a row (a
     * `webhook_endpoint.disabled` event then goes to the user's other endpoints).
     */
    userEndpoints: userEndpointOps(request),

    /** The event types a user's own endpoints (and granted apps) can receive. */
    userEventTypes(userId: string): Promise<ListPage<AppEventType>> {
      return request({ method: 'GET', path: `/v1/users/${enc(userId)}/app_event_types` });
    },

    /** The events published for one user, newest first. */
    listForUser(userId: string, query: { type?: string; limit?: number; starting_after?: string } = {}): Promise<ListPage<AppEvent>> {
      return request({ method: 'GET', path: `/v1/users/${enc(userId)}/app_events`, query });
    },

    /**
     * The delivery log, redeliver, replay and dead-letter queue of an OAuth client's webhook
     * (`oauth_clients:read` / `oauth_clients:write`). The client's own developer reads the same data with
     * the registration token at `/oauth2/register/{client_id}/webhook/...`.
     */
    clientWebhook(clientId: string) {
      return clientWebhookLog(request, clientId);
    },

    /**
     * Per-user webhook subscriptions under an OAuth grant: two users' events for one app reach two URLs, and
     * revoking one user's grant deletes only their subscriptions. To act as one user, create the client with that
     * user's access token as `secretKey` and your instance's frontend API host as `apiUrl`.
     */
    subscriptions: {
      list(clientId: string, query: { user_id?: string } = {}): Promise<ListPage<WebhookEndpoint>> {
        return request({ method: 'GET', path: `/v1/oauth_clients/${enc(clientId)}/webhook_subscriptions`, query });
      },
      /** The `whsec_` secret is in this response only. */
      create(clientId: string, body: CreateWebhookSubscriptionBody): Promise<WebhookEndpointWithSecret> {
        return request({ method: 'POST', path: `/v1/oauth_clients/${enc(clientId)}/webhook_subscriptions`, body });
      },
      get(clientId: string, subscriptionId: string): Promise<WebhookEndpoint> {
        return request({ method: 'GET', path: `/v1/oauth_clients/${enc(clientId)}/webhook_subscriptions/${enc(subscriptionId)}` });
      },
      update(clientId: string, subscriptionId: string, body: Omit<CreateWebhookSubscriptionBody, 'user_id' | 'secret' | 'url'> & { url?: string; active?: boolean }): Promise<WebhookEndpoint> {
        return request({ method: 'PATCH', path: `/v1/oauth_clients/${enc(clientId)}/webhook_subscriptions/${enc(subscriptionId)}`, body });
      },
      delete(clientId: string, subscriptionId: string): Promise<{ object: 'webhook_subscription'; id: string; deleted: true }> {
        return request({ method: 'DELETE', path: `/v1/oauth_clients/${enc(clientId)}/webhook_subscriptions/${enc(subscriptionId)}` });
      },
      rotateSecret(clientId: string, subscriptionId: string, body: { secret?: string } = {}): Promise<{ object: 'webhook_secret'; secret: string; overlap_seconds: number; previous_secret_expires_at: number | null }> {
        return request({ method: 'POST', path: `/v1/oauth_clients/${enc(clientId)}/webhook_subscriptions/${enc(subscriptionId)}/rotate_secret`, body });
      },
      /** Delivery log, redeliver, replay and dead-letter queue of one subscription. */
      log(clientId: string, subscriptionId: string) {
        return subscriptionLog(request, clientId, subscriptionId);
      },
    },

    /** Signature profiles: custom signature header names, scheme and body envelope for app and client webhooks. */
    signatureProfiles: {
      list(): Promise<ListPage<WebhookSignatureProfile>> {
        return request({ method: 'GET', path: '/v1/webhook_signature_profiles' });
      },
      create(body: WebhookSignatureProfileBody & { name: string; signature_header: string }): Promise<WebhookSignatureProfile> {
        return request({ method: 'POST', path: '/v1/webhook_signature_profiles', body });
      },
      /** By `wsp_` id or name. */
      get(idOrName: string): Promise<WebhookSignatureProfile> {
        return request({ method: 'GET', path: `/v1/webhook_signature_profiles/${enc(idOrName)}` });
      },
      update(idOrName: string, body: WebhookSignatureProfileBody): Promise<WebhookSignatureProfile> {
        return request({ method: 'PATCH', path: `/v1/webhook_signature_profiles/${enc(idOrName)}`, body });
      },
      delete(idOrName: string): Promise<{ object: 'webhook_signature_profile'; id: string; deleted: true }> {
        return request({ method: 'DELETE', path: `/v1/webhook_signature_profiles/${enc(idOrName)}` });
      },
      /** One sample delivery under the profile, signed with `secret`: run your verifier on it. */
      preview(idOrName: string, body: { type?: string; data?: Record<string, unknown>; metadata?: Record<string, unknown> } = {}): Promise<{ object: 'webhook_signature_preview'; profile_id: string; secret: string; headers: Record<string, string>; body: string }> {
        return request({ method: 'POST', path: `/v1/webhook_signature_profiles/${enc(idOrName)}/preview`, body });
      },
    },
  };
}
