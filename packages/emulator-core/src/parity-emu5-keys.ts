import type { ParityRequest } from './parity';

/**
 * Parity requests for soft user restriction, ticket peek, webhook signature profiles, delegation signing keys and vault data keys.
 * The signing-key requests use the `keys` group: a real instance refuses a public key it already holds, so run them once per instance.
 */
const q = (id: string, method: ParityRequest['method'], path: string, rest: Partial<ParityRequest> = {}): ParityRequest => ({ id, method, path, ...rest });
const SPKI = '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEifqKfsGqVQkn4ubZilwn/LNgOVpp\nzxgGzXvs+qRfZXK8En8a6LbllitjCdb9B9x2jyxWFap5ASI56Bym1APWCw==\n-----END PUBLIC KEY-----\n';

export const emu5KeysParityRequests: ParityRequest[] = [
  q('e5 user', 'POST', '/v1/users', { body: { email_address: 'e5-{{rand}}@example.com' }, capture: { e5u: 'id' } }),
  q('e5 restrict', 'POST', '/v1/users/{{e5u}}/restrict', { body: { reason: 'review', public_reason: 'Under review' }, tolerate: ['restriction.set_by'] }),
  q('e5 unrestrict', 'POST', '/v1/users/{{e5u}}/unrestrict', { tolerate: ['restriction.set_by'] }),
  q('e5 ticket', 'POST', '/v1/tickets', { body: { payload: { path: '/launch' }, ttl_seconds: 300 }, capture: { e5tkt: 'ticket' } }),
  q('e5 ticket peek', 'POST', '/v1/tickets/peek', { body: { ticket: '{{e5tkt}}' } }),
  q('e5 ticket peek mismatch', 'POST', '/v1/tickets/redeem', { body: { ticket: '{{e5tkt}}', expect: { path: '/other' } } }),
  q('e5 profile create', 'POST', '/v1/webhook_signature_profiles', { body: { name: 'e5-{{rand}}', signature_header: 'X-Receiver-Signature' }, capture: { e5wsp: 'id' }, group: 'keys' }),
  q('e5 profile list', 'GET', '/v1/webhook_signature_profiles', { group: 'keys' }),
  q('e5 profile get', 'GET', '/v1/webhook_signature_profiles/{{e5wsp}}', { group: 'keys' }),
  q('e5 profile update', 'PATCH', '/v1/webhook_signature_profiles/{{e5wsp}}', { body: { active: false }, group: 'keys' }),
  q('e5 profile delete', 'DELETE', '/v1/webhook_signature_profiles/{{e5wsp}}', { group: 'keys' }),
  q('e5 dsk create', 'POST', '/v1/delegation_signing_keys', { body: { name: 'e5', public_key: SPKI, audiences: [{ audience: 'https://api.example.com', scopes: ['read'] }] }, capture: { e5dsk: 'id' }, group: 'keys' }),
  q('e5 dsk list', 'GET', '/v1/delegation_signing_keys', { group: 'keys' }),
  q('e5 dsk get', 'GET', '/v1/delegation_signing_keys/{{e5dsk}}', { group: 'keys' }),
  q('e5 dsk revoke', 'POST', '/v1/delegation_signing_keys/{{e5dsk}}/revoke', { body: { reason: 'rotated' }, group: 'keys' }),
  q('e5 data key create', 'POST', '/v1/vault/data_keys', { body: { name: 'e5', key_context: { tenant: 'e5' } }, capture: { e5dk: 'id', e5wk: 'wrapped_key' }, tolerate: ['plaintext_key', 'wrapped_key'], group: 'keys' }),
  q('e5 data key list', 'GET', '/v1/vault/data_keys', { group: 'keys' }),
  q('e5 data key get', 'GET', '/v1/vault/data_keys/{{e5dk}}', { group: 'keys' }),
  q('e5 data key unwrap', 'POST', '/v1/vault/data_keys/unwrap', { body: { wrapped_key: '{{e5wk}}', key_context: { tenant: 'e5' } }, tolerate: ['plaintext_key'], group: 'keys' }),
  q('e5 data key rewrap', 'POST', '/v1/vault/data_keys/{{e5dk}}/rewrap', { body: { key_context: { tenant: 'e5' } }, tolerate: ['wrapped_key'], group: 'keys' }),
  q('e5 data key revoke', 'DELETE', '/v1/vault/data_keys/{{e5dk}}', { group: 'keys' }),
];
