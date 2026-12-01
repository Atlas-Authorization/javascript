'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  connectOrganizationChildAccounts,
  connectOrganizationConnection,
  listOrganizationChildAccounts,
  listOrganizationConnections,
  revokeOrganizationConnection,
  type AppConnection,
  type ConnectionChildAccount,
} from '@atlasauth/js';
import { navigateTo, useClass, useClasses, useErrorText, useMeClient } from './components-shared';

/** A connection that ends within this many days is shown as expiring. */
const EXPIRING_DAYS = 14;
const DAY = 86_400_000;

/** The providers that let one consent reach several accounts (Pages, organization pages). */
export const CHILD_ACCOUNT_PROVIDERS: readonly string[] = ['facebook_pages', 'linkedin'];

export type OrganizationConnectionState = 'connected' | 'expiring' | 'needs_reauth' | 'not_connected' | 'revoked' | 'error';

/** The state a connection row shows: a connected one whose renewal credential ends within 14 days is `expiring`. */
export function organizationConnectionState(c: Pick<AppConnection, 'status' | 'refresh_expires_at'>, now = Date.now()): OrganizationConnectionState {
  const end = c.refresh_expires_at;
  if (c.status === 'connected' && typeof end === 'number' && end > now && end - now < EXPIRING_DAYS * DAY) return 'expiring';
  return c.status;
}

export interface UseOrganizationConnectionsResult {
  status: 'loading' | 'ready' | 'error';
  connections: AppConnection[];
  error: string | null;
  reload(): Promise<void>;
  /** Start the provider consent for a connection (first connect and reconnect alike) and navigate to it. */
  connect(connection: AppConnection, redirectUrl: string, hostParams?: Record<string, string>): Promise<void>;
  /** Disconnect: revoke at the provider and clear the stored token. */
  disconnect(connection: AppConnection): Promise<void>;
  /** The accounts the connection's grant reaches. */
  listAccounts(connection: AppConnection): Promise<{ label: string; accounts: ConnectionChildAccount[] }>;
  /** One connection per picked account id; reloads the list. */
  connectAccounts(connection: AppConnection, accountIds: string[]): Promise<void>;
}

/** The organization's connections with live status, plus connect, reconnect, disconnect and the pick-your-pages step. Headless half of `<OrganizationConnections/>`. */
export function useOrganizationConnections(options: { organizationId: string }): UseOrganizationConnectionsResult {
  const { organizationId } = options;
  const client = useMeClient();
  const errorText = useErrorText();
  const [status, setStatus] = useState<UseOrganizationConnectionsResult['status']>('loading');
  const [error, setError] = useState<string | null>(null);
  const [connections, setConnections] = useState<AppConnection[]>([]);

  const reload = useCallback(async () => {
    try {
      setConnections(await listOrganizationConnections(client, organizationId));
      setStatus('ready');
      setError(null);
    } catch (err) {
      setStatus('error');
      setError(err instanceof Error ? errorText(err) : String(err));
    }
  }, [client, errorText, organizationId]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const connect = useCallback(
    async (connection: AppConnection, redirectUrl: string, hostParams?: Record<string, string>) => {
      const start = await connectOrganizationConnection(client, organizationId, connection.id, { redirectUrl, ...(hostParams ? { hostParams } : {}) });
      navigateTo(start.authorization_url);
    },
    [client, organizationId],
  );

  const disconnect = useCallback(
    async (connection: AppConnection) => {
      await revokeOrganizationConnection(client, organizationId, connection.id);
      await reload();
    },
    [client, organizationId, reload],
  );

  const listAccounts = useCallback(
    async (connection: AppConnection) => {
      const out = await listOrganizationChildAccounts(client, organizationId, connection.id);
      return { label: out.account_label, accounts: out.data };
    },
    [client, organizationId],
  );

  const connectAccounts = useCallback(
    async (connection: AppConnection, accountIds: string[]) => {
      await connectOrganizationChildAccounts(client, organizationId, connection.id, accountIds);
      await reload();
    },
    [client, organizationId, reload],
  );

  return { status, connections, error, reload, connect, disconnect, listAccounts, connectAccounts };
}

type LabelKey =
  | 'title' | 'empty' | 'connect' | 'reconnect' | 'disconnect' | 'chooseAccounts' | 'saveAccounts' | 'cancel' | 'noAccounts'
  | OrganizationConnectionState;

const DEFAULT_LABELS: Record<LabelKey, string> = {
  title: 'Connected accounts',
  empty: 'No accounts are connected yet.',
  connect: 'Connect',
  reconnect: 'Reconnect',
  disconnect: 'Disconnect',
  chooseAccounts: 'Choose accounts',
  saveAccounts: 'Connect selected',
  cancel: 'Cancel',
  noAccounts: 'This consent reaches no accounts. Reconnect and grant access to the accounts you want to use.',
  connected: 'Connected',
  expiring: 'Expires soon',
  needs_reauth: 'Needs reconnecting',
  not_connected: 'Not connected',
  revoked: 'Disconnected',
  error: 'Error',
};

export interface OrganizationConnectionsProps {
  /** The (active) organization whose connections are shown. The signed-in member needs the organization's profile-manage permission to connect. */
  organizationId: string;
  /** Where the provider returns the browser after consent. Default: the current page. */
  redirectUrl?: string;
  /** Show only these providers' connections. */
  providers?: string[];
  /** Providers whose consent can reach several accounts (a "Choose accounts" step). Default: Facebook Pages and LinkedIn. */
  childAccountProviders?: readonly string[];
  /** Called after an account list or pick changed the connections. */
  onChange?(connections: AppConnection[]): void;
  /** Override the English labels. */
  labels?: Partial<Record<LabelKey, string>>;
}

/**
 * Drop-in connections for an organization: every connection with its status, Connect or Reconnect, Disconnect, and for Pages /
 * organization pages the "Choose accounts" step that makes one connection per picked account. The connections themselves are
 * the ones your backend created for the organization; this component never creates one.
 */
export function OrganizationConnections({ organizationId, redirectUrl, providers, childAccountProviders = CHILD_ACCOUNT_PROVIDERS, onChange, labels }: OrganizationConnectionsProps) {
  const api = useOrganizationConnections({ organizationId });
  const errorText = useErrorText();
  const cardClass = useClass('card', 'atlas-card');
  const cls = useClasses();
  const l = { ...DEFAULT_LABELS, ...labels };
  const [busy, setBusy] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [picking, setPicking] = useState<{ connectionId: string; label: string; accounts: ConnectionChildAccount[]; chosen: string[] } | null>(null);

  useEffect(() => {
    if (api.status === 'ready') onChange?.(api.connections);
    // onChange is the caller's callback: a changed identity must not re-run it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api.status, api.connections]);

  if (api.status === 'loading') return null;

  const run = async (id: string, fn: () => Promise<void>) => {
    setBusy(id);
    setFormError(null);
    try {
      await fn();
    } catch (err) {
      setFormError(err instanceof Error ? errorText(err) : String(err));
    } finally {
      setBusy(null);
    }
  };
  const back = redirectUrl ?? (typeof window !== 'undefined' ? window.location.href : '');
  const shown = providers ? api.connections.filter((c) => providers.includes(c.provider)) : api.connections;
  const button = (key: 'formButtonSecondary' | 'formButtonPrimary') => (key === 'formButtonPrimary' ? cls('formButtonPrimary', 'atlas-button') : cls('formButtonSecondary', 'atlas-button-secondary'));

  return (
    <section className={cardClass} data-atlas="organization-connections">
      <h2 className={cls('sectionTitle', 'atlas-section-title')}>{l.title}</h2>
      {api.error || formError ? <p className={cls('alert', 'atlas-alert')} role="alert">{formError ?? api.error}</p> : null}
      {shown.length === 0 ? <p className={cls('text', 'atlas-text')}>{l.empty}</p> : null}
      <ul data-atlas="organization-connections-list">
        {shown.map((c) => {
          const state = organizationConnectionState(c);
          const canPick = c.kind === 'oauth' && c.status === 'connected' && childAccountProviders.includes(c.provider);
          return (
            <li key={c.id} data-atlas="organization-connection" data-status={state} data-provider={c.provider}>
              <p className={cls('text', 'atlas-text')}>
                <strong>{c.name}</strong> <span data-atlas="organization-connection-status">{l[state]}</span>
              </p>
              {c.kind === 'oauth' ? (
                <button className={button('formButtonSecondary')} type="button" disabled={busy === c.id} onClick={() => void run(c.id, () => api.connect(c, back))}>
                  {c.status === 'connected' || c.status === 'needs_reauth' ? l.reconnect : l.connect}
                </button>
              ) : null}
              {canPick ? (
                <button
                  className={button('formButtonSecondary')}
                  type="button"
                  disabled={busy === c.id}
                  onClick={() =>
                    void run(c.id, async () => {
                      const { label, accounts } = await api.listAccounts(c);
                      setPicking({ connectionId: c.id, label, accounts, chosen: accounts.filter((a) => a.connection_id).map((a) => a.id) });
                    })
                  }
                >
                  {l.chooseAccounts}
                </button>
              ) : null}
              {c.status === 'connected' || c.status === 'needs_reauth' ? (
                <button className={button('formButtonSecondary')} type="button" disabled={busy === c.id} onClick={() => void run(c.id, () => api.disconnect(c))}>
                  {l.disconnect}
                </button>
              ) : null}
              {picking?.connectionId === c.id ? (
                <form
                  data-atlas="organization-connection-accounts"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void run(c.id, async () => {
                      await api.connectAccounts(c, picking.chosen);
                      setPicking(null);
                    });
                  }}
                >
                  {picking.accounts.length === 0 ? <p className={cls('text', 'atlas-text')}>{l.noAccounts}</p> : null}
                  {picking.accounts.map((a) => (
                    <label key={a.id} className={cls('formField', 'atlas-field')}>
                      <input
                        type="checkbox"
                        checked={picking.chosen.includes(a.id)}
                        onChange={(e) => setPicking({ ...picking, chosen: e.target.checked ? [...picking.chosen, a.id] : picking.chosen.filter((x) => x !== a.id) })}
                      />{' '}
                      {a.name}
                    </label>
                  ))}
                  <button className={button('formButtonPrimary')} type="submit" disabled={busy === c.id || picking.chosen.length === 0}>{l.saveAccounts}</button>
                  <button className={button('formButtonSecondary')} type="button" onClick={() => setPicking(null)}>{l.cancel}</button>
                </form>
              ) : null}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
