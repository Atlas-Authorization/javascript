import type { RequestFn } from './request';

export interface CreateTicketBody {
  /** Lifetime in seconds; must be positive, clamped to 86400 (24h). */
  ttl_seconds: number;
  /** Arbitrary JSON returned to whoever redeems the ticket. Defaults to `{}`. */
  payload?: unknown;
  /** Default true: the first successful redeem consumes it. */
  single_use?: boolean;
  /** Only a redeemer acting as this user may redeem. */
  bound_user?: string;
  /** Only a redeemer acting for this organization may redeem. */
  bound_org?: string;
}

/** A minted capability ticket. `ticket` (the `tkt_…` secret) is returned only here. */
export interface CapabilityTicket {
  object: 'ticket';
  id: string;
  ticket: string;
  single_use: boolean;
  bound_user: string | null;
  bound_org: string | null;
  created_at: number;
  expires_at: number;
}

export interface RedeemTicketBody {
  /** The `tkt_…` secret. */
  ticket: string;
  /** Who this redemption is on behalf of (matched against `bound_user`). */
  for_user?: string;
  /** The organization it is for (matched against `bound_org`). */
  for_org?: string;
  /**
   * Redeem only when the ticket's `payload.path` equals `path`. A mismatch is a 403 `PAYLOAD_MISMATCH` and the ticket
   * is NOT consumed, so it can still be redeemed where it belongs.
   */
  expect?: { path?: string };
}

export interface PeekTicketBody {
  /** The `tkt_…` secret. */
  ticket: string;
  for_user?: string;
  for_org?: string;
}

/** A look at a ticket that did not consume it. */
export interface TicketPeek<P = unknown> {
  object: 'ticket_peek';
  id: string;
  payload: P;
  single_use: boolean;
  /** Epoch milliseconds. */
  expires_at: number;
  /** Always true: a ticket that cannot be redeemed is an error instead. */
  redeemable: true;
}

export interface TicketRedemption<P = unknown> {
  object: 'ticket_redemption';
  /** The redeemed ticket id. */
  id: string;
  /** The payload the ticket carried, verbatim. */
  payload: P;
  single_use: boolean;
}

export function ticketsResource(request: RequestFn) {
  return {
    /** Mint a one-time capability ticket. */
    create(body: CreateTicketBody, idempotencyKey?: string): Promise<CapabilityTicket> {
      return request({ method: 'POST', path: '/v1/tickets', body, idempotencyKey });
    },
    /**
     * Redeem a ticket server-to-server. Unknown, expired or used tickets are a
     * 404; a binding mismatch, or a payload that is not what `expect` names, is a 403 (the latter does not consume it).
     */
    redeem<P = unknown>(body: RedeemTicketBody): Promise<TicketRedemption<P>> {
      return request({ method: 'POST', path: '/v1/tickets/redeem', body });
    },
    /** Read a ticket's payload without consuming it. Unknown, expired or used tickets are a 404; a binding mismatch a 403. */
    peek<P = unknown>(body: PeekTicketBody): Promise<TicketPeek<P>> {
      return request({ method: 'POST', path: '/v1/tickets/peek', body });
    },
  };
}
