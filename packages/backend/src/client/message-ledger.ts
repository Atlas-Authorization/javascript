import { enc, type RequestFn } from './request';

/**
 * The message ledger and everything that shapes delivery, over the secret-key Backend API:
 *
 *   client.messages              the ledger: every email, SMS, WhatsApp, voice and push message, with its status timeline
 *   client.suppressions          addresses, numbers and device tokens Atlas will not send to
 *   client.messaging.fallbacks   ordered fallback providers per channel (failover)
 *   client.messaging.countryRoutes, client.messaging.settings
 *   client.messageReceivers      where your providers report delivery (bounce, complaint and status callbacks)
 *
 * Recipients are masked and hashed in the ledger; the address itself is never stored there.
 */

export type MessageLedgerChannel = 'email' | 'sms' | 'whatsapp' | 'voice' | 'push';
export type MessageLedgerStatus = 'queued' | 'sent' | 'delivered' | 'bounced' | 'complained' | 'failed' | 'suppressed' | 'blocked';
export type SuppressionReason = 'hard_bounce' | 'complaint' | 'unsubscribe' | 'invalid' | 'manual';

export interface MessageProviderAttempt {
  provider: string;
  ok: boolean;
  error?: string;
}

export interface Message {
  object: 'message';
  id: string;
  channel: MessageLedgerChannel;
  template: string | null;
  /** `auth` for sign-in mail, `transactional` for mail sent with `messages.send`. */
  category: 'auth' | 'transactional';
  /** The `category` sent with `messages.send` (one of your notification categories), or null. */
  message_category?: string | null;
  /** The tags sent with a transactional message. */
  tags: Record<string, string>;
  /** `jo***@ex***.com`, `+1•••••0123`. */
  recipient_masked: string;
  /** A keyed hash, stable within the instance; search with `list({ recipient })`. */
  recipient_hash: string;
  country: string | null;
  status: MessageLedgerStatus;
  status_detail: string | null;
  /** The transport that took it (`resend`, `ses`, `twilio`, ...). */
  provider: string | null;
  provider_message_id: string | null;
  /** The providers tried, in order; more than one means a fallback took over. */
  attempts: MessageProviderAttempt[];
  timeline: Array<{ status: MessageLedgerStatus; at: number; detail?: string }>;
  created_at: number;
  updated_at: number;
}

export interface MessageList {
  object: 'list';
  data: Message[];
  has_more: boolean;
  next_cursor: string | null;
}

export interface ListMessagesQuery {
  channel?: MessageLedgerChannel;
  status?: MessageLedgerStatus;
  template?: string;
  category?: 'auth' | 'transactional';
  provider?: string;
  /** An address or E.164 number: found by its keyed hash. */
  recipient?: string;
  /** Epoch ms or ISO 8601. */
  since?: number | string;
  until?: number | string;
  /** 1-100, default 25. */
  limit?: number;
  /** A message id: the ones after it (older). */
  starting_after?: string;
}

export interface SendMessageBody {
  /** One address, or up to 10 (each is sent separately). */
  to: string | string[];
  /** A template name or id (see `notifications`); send this or `subject` with `html`/`text`. */
  template?: string;
  /** Variables for the template's `{{placeholders}}`. */
  data?: Record<string, string | number | boolean>;
  subject?: string;
  /** Up to 512 KB, sent as written. */
  html?: string;
  /** Up to 256 KB. */
  text?: string;
  /** Up to 10 labels; keys are 1-40 letters, digits, `_ . : -`, values up to 100 characters. */
  tags?: Record<string, string>;
  /** Where replies go: an address, or `{ email, name }`. */
  reply_to?: string | MessageAddress;
  /** Send as this address; its domain must be your verified sending domain (else 422 `FROM_DOMAIN_NOT_VERIFIED`). */
  from?: string | MessageAddress;
  /** Only `List-Unsubscribe`, `List-Unsubscribe-Post` (`List-Unsubscribe=One-Click`) and `X-Entity-Ref-ID`; any other header is a 400. */
  headers?: Partial<Record<'List-Unsubscribe' | 'List-Unsubscribe-Post' | 'X-Entity-Ref-ID', string>> & Record<string, string>;
  /** An https URL: sets `List-Unsubscribe` and the one-click `List-Unsubscribe-Post`. Not with `unsubscribe`. */
  unsubscribe_url?: string;
  /** Atlas generates a one-click unsubscribe link per recipient, scoped to `category` (required with it). Fills `{{unsubscribe_url}}`. */
  unsubscribe?: boolean;
  /** One of your notification categories. A recipient who opted out of it is not mailed (recorded as `suppressed`). */
  category?: string;
  /** With a template: the language copy to send (`fr`, `pt-BR`). */
  locale?: string;
}

/**
 * A transactional text message, sent only through the SMS provider you configured (for example your own Twilio
 * account and Messaging Service): 422 `SMS_DELIVERY_NOT_CONFIGURED` when there is none. A recipient who texts STOP is
 * suppressed for `category`, and the next send in that category comes back with status `suppressed`.
 */
export interface SendSmsBody {
  channel: 'sms';
  /** One E.164 number, or up to 10 (each is sent separately). */
  to: string | string[];
  /** Up to 1600 characters. */
  text: string;
  /** One of your notification categories: the scope of a recipient's STOP. Without one, a STOP stops every category. */
  category?: string;
  tags?: Record<string, string>;
  /** The same as the idempotency key argument of `send`. */
  idempotency_key?: string;
}

export interface MessageAddress {
  email: string;
  name?: string;
}

export interface MessageLinkBody {
  email: string;
  type: 'unsubscribe' | 'preferences';
  /** Required for `unsubscribe`, not allowed for `preferences`. */
  category?: string;
}

export interface MessageLink {
  object: 'message_link';
  type: 'unsubscribe' | 'preferences';
  url: string;
}

export interface MessageSummary {
  object: 'message_summary';
  since_hours: number;
  total: number;
  by_status: Record<MessageLedgerStatus, number>;
}

export interface Suppression {
  object: 'message_suppression';
  id: string;
  channel: MessageLedgerChannel;
  address: string;
  address_masked: string;
  reason: SuppressionReason;
  /** `api`, `admin`, or the provider that reported it. */
  source: string;
  detail: string | null;
  message_id: string | null;
  /** The message category the entry covers (a STOP texted after a send in that category); null: every category. */
  category: string | null;
  created_at: number;
}

export interface SuppressionList {
  object: 'list';
  data: Suppression[];
  has_more: boolean;
  next_cursor: string | null;
}

export interface ListSuppressionsQuery {
  channel?: MessageLedgerChannel;
  reason?: SuppressionReason;
  /** Look one address up (exact match). */
  address?: string;
  /** Only the entry for this message category. */
  category?: string;
  /** 1-500, default 100. */
  limit?: number;
  starting_after?: string;
}

export interface AddSuppressionsBody {
  /** One address. Send this or `addresses`. */
  address?: string;
  /** Up to 1000. */
  addresses?: string[];
  /** Default `email`. Phone channels take E.164 numbers; `push` a device token. */
  channel?: MessageLedgerChannel;
  /** Default `manual`. */
  reason?: SuppressionReason;
  detail?: string | null;
  /** Suppress only sends in this message category. Omit for every category. */
  category?: string | null;
}

export interface AddedSuppressions extends SuppressionList {
  /** How many were new. */
  created: number;
}

export type MessagingFallbackChannel = 'email' | 'sms' | 'push';

export interface FallbackProvider {
  object: 'messaging_fallback_provider';
  id: string;
  channel: MessagingFallbackChannel;
  position: number;
  transport: string;
  from_address: string | null;
  status: 'active' | 'disabled';
  /** Non-secret settings only. */
  config: Record<string, string>;
  /** Which secret keys are set, never their values. */
  secrets_set: Record<string, boolean>;
  updated_at: number;
}

export interface FallbackProviderList {
  object: 'list';
  data: FallbackProvider[];
  has_more: boolean;
  /** `primary`, then the id of each active fallback. */
  failover_order: string[];
}

export interface FallbackProviderBody {
  /** Any transport the channel accepts, with its own `config` keys (the same as `messaging.setEmail` / `setSms` / `setPush`). */
  transport: string;
  from_address?: string | null;
  config?: Record<string, string | number | boolean>;
  /** Lower is tried first; new providers go last. */
  position?: number;
  status?: 'active' | 'disabled';
}

export interface SmsCountryRoute {
  object: 'sms_country_route';
  id: string;
  channel: string;
  country: string;
  provider_id: string;
  updated_at: number;
}

export interface MessagingSettings {
  object: 'messaging_settings';
  /** Suppress addresses your provider reports as hard bounces, complaints, unsubscribes or invalid numbers. Default true. */
  auto_suppress: boolean;
  /** Try fallback providers when the first one errors. Default true. */
  failover_enabled: boolean;
  /** 7-730, default 90. */
  ledger_retention_days: number;
  /** The reply to a HELP text on your SMS number; null is a short default. */
  sms_help_text: string | null;
  updated_at: number | null;
}

export type MessageReceiverProvider = 'ses' | 'brevo' | 'mailgun' | 'smtp2go' | 'postmark' | 'sendgrid' | 'resend' | 'twilio' | 'vonage' | 'messagebird' | 'plivo';

export interface MessageReceiver {
  object: 'message_receiver';
  provider: MessageReceiverProvider;
  channel: 'email' | 'sms';
  verification: 'signature' | 'signature_or_token' | 'token';
  /** The URL to register on your provider account (with its token, for a key that may see it). */
  url: string;
  /** Twilio: register this as the incoming-message webhook of your number or Messaging Service (STOP, START, HELP). */
  inbound_url?: string;
  token_required: boolean;
  /** For a key with `messaging:write`. Send it as a bearer header, the basic-auth password or `?t=`. */
  token?: string;
  secret_set: boolean;
  secret_help: string | null;
  events: string;
  last_event_at: number | null;
  last_error: string | null;
}

export function messageLedgerResource(request: RequestFn) {
  return {
    /** The ledger, newest first. */
    list(query: ListMessagesQuery = {}): Promise<MessageList> {
      return request({ method: 'GET', path: '/v1/messages', query: query as Record<string, string | number | boolean | undefined> });
    },
    /**
     * Send a transactional email through your own email provider and its failover, or a text message with `channel: 'sms'` through your own SMS provider. One address returns the message
     * (status `suppressed` when the address is on your suppression list: nothing is sent); several return a list.
     * Pass an idempotency key to make a retry safe.
     */
    send<B extends SendMessageBody | SendSmsBody>(body: B, idempotencyKey?: string): Promise<B['to'] extends string[] ? MessageList : Message> {
      return request({ method: 'POST', path: '/v1/messages', body, idempotencyKey });
    },
    /** A link to the hosted unsubscribe or email-preference page for one address, for your own pages and mail. */
    createLink(body: MessageLinkBody, idempotencyKey?: string): Promise<MessageLink> {
      return request({ method: 'POST', path: '/v1/message_links', body, idempotencyKey });
    },
    /** Counts per status over the last `hours` (default 24, up to 720). */
    summary(query: { hours?: number } = {}): Promise<MessageSummary> {
      return request({ method: 'GET', path: '/v1/messages/summary', query });
    },
    /** One message with its full timeline and the providers tried. */
    get(id: string): Promise<Message> {
      return request({ method: 'GET', path: `/v1/messages/${enc(id)}` });
    },
  };
}

export function suppressionsResource(request: RequestFn) {
  return {
    list(query: ListSuppressionsQuery = {}): Promise<SuppressionList> {
      return request({ method: 'GET', path: '/v1/suppressions', query: query as Record<string, string | number | boolean | undefined> });
    },
    /** Add one address or up to 1000. Adding one already there updates its reason. */
    add(body: AddSuppressionsBody): Promise<AddedSuppressions> {
      return request({ method: 'POST', path: '/v1/suppressions', body });
    },
    get(id: string): Promise<Suppression> {
      return request({ method: 'GET', path: `/v1/suppressions/${enc(id)}` });
    },
    /** Take an address off the list; messages to it are sent again. */
    remove(id: string): Promise<{ object: 'message_suppression'; id: string; deleted: true }> {
      return request({ method: 'DELETE', path: `/v1/suppressions/${enc(id)}` });
    },
  };
}

/** Merged into `client.messaging`. */
export function messagingRoutingResource(request: RequestFn) {
  return {
    /** Ordered fallback providers: when your provider errors, the next one is tried. */
    fallbacks: {
      list(channel: MessagingFallbackChannel): Promise<FallbackProviderList> {
        return request({ method: 'GET', path: `/v1/messaging_providers/${enc(channel)}/fallbacks` });
      },
      /** Add one (up to 5 per channel). */
      add(channel: MessagingFallbackChannel, body: FallbackProviderBody): Promise<FallbackProvider> {
        return request({ method: 'POST', path: `/v1/messaging_providers/${enc(channel)}/fallbacks`, body });
      },
      /** Change one; an omitted secret keeps the stored one. */
      update(channel: MessagingFallbackChannel, id: string, body: Partial<FallbackProviderBody>): Promise<FallbackProvider> {
        return request({ method: 'PUT', path: `/v1/messaging_providers/${enc(channel)}/fallbacks/${enc(id)}`, body });
      },
      remove(channel: MessagingFallbackChannel, id: string): Promise<{ object: 'messaging_fallback_provider'; id: string; deleted: true }> {
        return request({ method: 'DELETE', path: `/v1/messaging_providers/${enc(channel)}/fallbacks/${enc(id)}` });
      },
      /** Set the order: `ids` lists every fallback of the channel exactly once. */
      reorder(channel: MessagingFallbackChannel, ids: string[]): Promise<FallbackProviderList> {
        return request({ method: 'PUT', path: `/v1/messaging_providers/${enc(channel)}/fallbacks/order`, body: { ids } });
      },
    },
    /** Per-country SMS routing: numbers in a country go through the named provider first. */
    countryRoutes: {
      list(): Promise<{ object: 'list'; data: SmsCountryRoute[]; has_more: boolean }> {
        return request({ method: 'GET', path: '/v1/messaging/country_routes' });
      },
      /** `providerId` is the id of your SMS provider or one of its fallbacks. */
      put(country: string, providerId: string): Promise<SmsCountryRoute> {
        return request({ method: 'PUT', path: '/v1/messaging/country_routes', body: { country, provider_id: providerId } });
      },
      remove(country: string): Promise<{ object: 'sms_country_route'; country: string; deleted: true }> {
        return request({ method: 'DELETE', path: `/v1/messaging/country_routes/${enc(country)}` });
      },
    },
    settings: {
      get(): Promise<MessagingSettings> {
        return request({ method: 'GET', path: '/v1/messaging/settings' });
      },
      put(body: Partial<Pick<MessagingSettings, 'auto_suppress' | 'failover_enabled' | 'ledger_retention_days' | 'sms_help_text'>>): Promise<MessagingSettings> {
        return request({ method: 'PUT', path: '/v1/messaging/settings', body });
      },
    },
  };
}

export function messageReceiversResource(request: RequestFn) {
  return {
    /** Where each provider should send its status, bounce and complaint callbacks, and how Atlas verifies them. */
    list(): Promise<{ object: 'list'; data: MessageReceiver[]; has_more: boolean }> {
      return request({ method: 'GET', path: '/v1/message_receivers' });
    },
    /** Store the secret Atlas verifies a provider's callbacks with (write-only). */
    setSecret(provider: MessageReceiverProvider, secret: string): Promise<MessageReceiver> {
      return request({ method: 'PUT', path: `/v1/message_receivers/${enc(provider)}`, body: { secret } });
    },
    removeSecret(provider: MessageReceiverProvider): Promise<{ object: 'message_receiver'; provider: string; deleted: true }> {
      return request({ method: 'DELETE', path: `/v1/message_receivers/${enc(provider)}` });
    },
  };
}
