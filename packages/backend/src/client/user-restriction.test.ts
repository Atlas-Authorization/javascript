import { describe, expect, it, vi } from 'vitest';
import { createAtlasClient } from './index';

const SECRET = 'sk_test_placeholder_not_a_real_key';
const API_URL = 'https://api.example.test';

function setup(body: unknown = {}) {
  const calls: Array<{ url: string; method: string; body?: string }> = [];
  const impl = vi.fn(async (url: string | URL, init?: RequestInit) => {
    calls.push({ url: String(url), method: init?.method ?? 'GET', body: init?.body as string | undefined });
    return new Response(JSON.stringify(body), { status: 200 });
  });
  const atlas = createAtlasClient({ secretKey: SECRET, apiUrl: API_URL, fetch: impl as unknown as typeof fetch });
  return { atlas, last: () => calls[calls.length - 1]! };
}

describe('users.restrict / unrestrict', () => {
  it('posts the reasons to the restrict route and lifts with a body-less unrestrict', async () => {
    const { atlas, last } = setup({ id: 'user_1', restricted: true });
    await atlas.users.restrict('user_1', { reason: 'payment_overdue', public_reason: 'Update your card.' });
    expect(last()).toMatchObject({ method: 'POST', url: `${API_URL}/v1/users/user_1/restrict` });
    expect(JSON.parse(last().body!)).toEqual({ reason: 'payment_overdue', public_reason: 'Update your card.' });
    await atlas.users.unrestrict('user_1');
    expect(last()).toMatchObject({ method: 'POST', url: `${API_URL}/v1/users/user_1/unrestrict` });
  });

  it('lists restricted users with the restricted filter', async () => {
    const { atlas, last } = setup({ data: [], has_more: false });
    await atlas.users.list({ restricted: true });
    expect(last().url).toContain('restricted=true');
  });
});
