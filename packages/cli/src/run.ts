import { AtlasApiError } from '@atlasauth/backend';
import { parse, type ParsedArgs } from './args';
import { actions } from './commands/actions';
import { pages } from './commands/pages';
import { apiKeys } from './commands/api-keys';
import { login, logout, whoami } from './commands/auth';
import { keys, token } from './commands/operator';
import { applyCommand, config, planCommand } from './commands/config';
import { init } from './commands/init';
import { upgrade } from './commands/upgrade';
import { golive } from './commands/golive';
import { importUsers } from './commands/import';
import { info } from './commands/info';
import { csp } from './commands/csp';
import { fga } from './commands/fga';
import { dev } from './commands/dev';
import { listen } from './commands/listen';
import { proxy } from './commands/proxy';
import { logs } from './commands/logs';
import { migrate } from './commands/migrate';
import { moveOrigin } from './commands/move-origin';
import { mcp } from './commands/mcp';
import { client, doctor, envCommand, preflight } from './commands/project-commands';
import { orgs } from './commands/orgs';
import { referrals } from './commands/referrals';
import { revocations } from './commands/revocations';
import { sessions } from './commands/sessions';
import { grants } from './commands/grants';
import { connections } from './commands/connections';
import { oauthClients } from './commands/oauth-clients';
import { messages } from './commands/messages';
import { status } from './commands/status';
import { suite } from './commands/suite';
import { types } from './commands/types';
import { users } from './commands/users';
import { webhooks } from './commands/webhooks';
import { changes, mirrorCommand } from './commands/changes';
import { auditCommand } from './commands/audit-chain';
import { preview } from './commands/preview';
import { integrations } from './commands/integrations';
import { hooks, issuers } from './commands/hooks';
import { idAccounts } from './commands/id-accounts';
import { admin } from './commands/admin';
import { partnerPlatforms } from './commands/partner-platforms';
import {
  AGENTS, AUDIT, BILLING, COMPLIANCE, CATALOG, CHAT, CLOUD, PROVISIONING, SAML_IDP, CONNECTION_ACTIONS, CONNECTION_LIMITS, DEVICE_SSO, FEDERATION, PDP, TELEMETRY, TRIGGERS, VC, WORKFLOWS, APP_EVENTS, DIAGNOSTICS, PROVIDER_CHANGES, FLOWS, REFERRAL_REWARDS, POLICIES, REGION, OAUTH_PUBLISHERS, DOMAINS, AGE_ASSURANCE, APPROVAL_DEVICES,
  resourceCommand,
  PCA,
  PCA_REGISTRY,
  PCA_GRANTS,
  PCA_APPROVERS,
  PCA_UNDO,
  SSF,
  STAGING_COPIES,
  PLATFORM_APPS,
  OAUTH_DEVICE,
  ANALYTICS,
  MACHINES,
  WEBHOOK_DLQ,
  ORG_INVITATIONS,
  MESSAGE_LINKS,
  PERMISSIONS,
  MIGRATION_SESSIONS,
  withOps, API_KEYS_MORE, CHANGES_MORE, CONNECTIONS_MORE, GRANTS_MORE, MESSAGES_MORE, ORGS_MORE, SESSIONS_MORE, AUTHZ, ATLAS_ID_APPS, RATE_LIMITS, RISK_SIGNALS, SUPPRESSIONS, WEB_BOT_AUTH, ABUSE_SIGNALS, APPROVAL_REQUESTS, ENTITLEMENTS, FGA_SYNC, IMPERSONATIONS, INSTANCE, LEGAL_HOLDS, MFA_CAMPAIGNS, MACHINE_TRUST_POLICIES, ORG_TEMPLATES, RISK_BASED_MFA, SCIM_TOKENS, SSO_CONNECTIONS, STEP_UP, MESSAGING_PROVIDERS, RESOURCE_ROLE_ASSIGNMENTS, RESOURCE_SERVERS,
} from './commands/resources';
import { ttyOf, type RunContext } from './context';
import { CliError } from './errors';
import { COMMAND_HELP, TOP_HELP } from './help';
import { resetRedaction, scrubText, scrubbingIO, setRevealSecrets } from './redact';
import { setupGuide } from './commands/setup-guide';
import { getVersion } from './version';

/** A command handler: given the context and parsed args, do the work; return an exit code. */
export type Handler = (ctx: RunContext, args: ParsedArgs) => Promise<number>;

/** The command table — the single place every top-level command is registered. */
const COMMANDS: Record<string, Handler> = {
  login,
  logout,
  whoami,
  token,
  keys,
  users,
  orgs: withOps('orgs', ORGS_MORE, orgs),
  'api-keys': withOps('api-keys', API_KEYS_MORE, apiKeys),
  webhooks,
  changes: withOps('changes', CHANGES_MORE, changes),
  mirror: mirrorCommand,
  integrations,
  hooks,
  issuers,
  'partner-platforms': partnerPlatforms,
  'id-accounts': idAccounts,
  admin,
  sessions: withOps('sessions', SESSIONS_MORE, sessions),
  grants: withOps('grants', GRANTS_MORE, grants),
  connections: withOps('connections', CONNECTIONS_MORE, connections),
  messages: withOps('messages', MESSAGES_MORE, messages),
  config,
  plan: planCommand,
  apply: applyCommand,
  suite,
  actions,
  pages,
  init,
  upgrade,
  'setup-guide': setupGuide,
  preflight,
  health: (ctx: RunContext, args: ParsedArgs) => preflight(ctx, args, 'health'),
  doctor,
  golive,
  env: envCommand,
  client,
  referrals,
  status,
  import: importUsers,
  migrate,
  info,
  mcp,
  listen,
  proxy,
  logs,
  dev,
  'move-origin': moveOrigin,
  preview,
  csp,
  types,
  fga,
  workflows: resourceCommand('workflows', WORKFLOWS),
  'app-events': resourceCommand('app-events', APP_EVENTS),
  diagnostics: resourceCommand('diagnostics', DIAGNOSTICS),
  chat: resourceCommand('chat', CHAT),
  cloud: resourceCommand('cloud', CLOUD),
  'saml-idp': resourceCommand('saml-idp', SAML_IDP),
  provisioning: resourceCommand('provisioning', PROVISIONING),
  catalog: resourceCommand('catalog', CATALOG),
  'device-sso': resourceCommand('device-sso', DEVICE_SSO),
  'connection-actions': resourceCommand('connection-actions', CONNECTION_ACTIONS),
  triggers: resourceCommand('triggers', TRIGGERS),
  'connection-limits': resourceCommand('connection-limits', CONNECTION_LIMITS),
  agents: resourceCommand('agents', AGENTS),
  telemetry: resourceCommand('telemetry', TELEMETRY),
  pdp: resourceCommand('pdp', PDP),
  billing: resourceCommand('billing', BILLING),
  compliance: resourceCommand('compliance', COMPLIANCE),
  audit: auditCommand(resourceCommand('audit', AUDIT)),
  federation: resourceCommand('federation', FEDERATION),
  vc: resourceCommand('vc', VC),
  'provider-changes': resourceCommand('provider-changes', PROVIDER_CHANGES),
  flows: resourceCommand('flows', FLOWS),
  'referral-rewards': resourceCommand('referral-rewards', REFERRAL_REWARDS),
  policies: resourceCommand('policies', POLICIES),
  region: resourceCommand('region', REGION),
  'oauth-publishers': resourceCommand('oauth-publishers', OAUTH_PUBLISHERS),
  domains: resourceCommand('domains', DOMAINS),
  'age-assurance': resourceCommand('age-assurance', AGE_ASSURANCE),
  'approval-devices': resourceCommand('approval-devices', APPROVAL_DEVICES),
  pca: resourceCommand('pca', PCA),
  'pca-registry': resourceCommand('pca-registry', PCA_REGISTRY),
  'pca-grants': resourceCommand('pca-grants', PCA_GRANTS),
  'pca-approvers': resourceCommand('pca-approvers', PCA_APPROVERS),
  'pca-undo': resourceCommand('pca-undo', PCA_UNDO),
  ssf: resourceCommand('ssf', SSF),
  'staging-copies': resourceCommand('staging-copies', STAGING_COPIES),
  'platform-apps': resourceCommand('platform-apps', PLATFORM_APPS),
  revocations,
  'oauth-device': resourceCommand('oauth-device', OAUTH_DEVICE),
  analytics: resourceCommand('analytics', ANALYTICS),
  machines: resourceCommand('machines', MACHINES),
  'webhook-dlq': resourceCommand('webhook-dlq', WEBHOOK_DLQ),
  'org-invitations': resourceCommand('org-invitations', ORG_INVITATIONS),
  'message-links': resourceCommand('message-links', MESSAGE_LINKS),
  permissions: resourceCommand('permissions', PERMISSIONS),
  'migration-sessions': resourceCommand('migration-sessions', MIGRATION_SESSIONS),
  'authz': resourceCommand('authz', AUTHZ),
  'atlas-id-apps': resourceCommand('atlas-id-apps', ATLAS_ID_APPS),
  'rate-limits': resourceCommand('rate-limits', RATE_LIMITS),
  'risk-signals': resourceCommand('risk-signals', RISK_SIGNALS),
  'suppressions': resourceCommand('suppressions', SUPPRESSIONS),
  'web-bot-auth': resourceCommand('web-bot-auth', WEB_BOT_AUTH),
  'abuse-signals': resourceCommand('abuse-signals', ABUSE_SIGNALS),
  'approval-requests': resourceCommand('approval-requests', APPROVAL_REQUESTS),
  'entitlements': resourceCommand('entitlements', ENTITLEMENTS),
  'fga-sync': resourceCommand('fga-sync', FGA_SYNC),
  'impersonations': resourceCommand('impersonations', IMPERSONATIONS),
  'instance': resourceCommand('instance', INSTANCE),
  'legal-holds': resourceCommand('legal-holds', LEGAL_HOLDS),
  'mfa-campaigns': resourceCommand('mfa-campaigns', MFA_CAMPAIGNS),
  'machine-trust-policies': resourceCommand('machine-trust-policies', MACHINE_TRUST_POLICIES),
  'org-templates': resourceCommand('org-templates', ORG_TEMPLATES),
  'risk-based-mfa': resourceCommand('risk-based-mfa', RISK_BASED_MFA),
  'scim-tokens': resourceCommand('scim-tokens', SCIM_TOKENS),
  'sso-connections': resourceCommand('sso-connections', SSO_CONNECTIONS),
  'step-up': resourceCommand('step-up', STEP_UP),
  'messaging-providers': resourceCommand('messaging-providers', MESSAGING_PROVIDERS),
  'resource-role-assignments': resourceCommand('resource-role-assignments', RESOURCE_ROLE_ASSIGNMENTS),
  'resource-servers': resourceCommand('resource-servers', RESOURCE_SERVERS),
};

/**
 * The CLI's whole control flow, as a pure function of (argv, context) → exit
 * code. It NEVER calls `process.exit` and NEVER throws: the bin calls it and
 * exits with what it returns, and every test drives this same path with a
 * captured IO. All error reporting funnels through the one try/catch so a user
 * sees a clean message and a non-zero code — never a stack trace.
 */
export async function run(argv: string[], rawCtx: RunContext): Promise<number> {
  resetRedaction();
  const ctx: RunContext = { ...rawCtx, io: scrubbingIO(rawCtx.io) };
  let args: ParsedArgs;
  try {
    args = parse(argv);
  } catch (err) {
    return report(ctx, err);
  }

  // --version wins over everything, like most CLIs.
  if (args.values.version) {
    ctx.io.out(getVersion());
    return 0;
  }

  if (args.values['show-secrets']) {
    if (!ttyOf(ctx).stdout || ctx.env.CI) {
      return report(ctx, new CliError('--show-secrets needs a terminal: it is refused when stdout is not a TTY or CI is set.'));
    }
    setRevealSecrets(true);
  }

  const command = args.positionals[0];

  // Bare `atlas` or `atlas --help`: top-level help on stdout, success.
  if (!command) {
    ctx.io.out(TOP_HELP);
    return 0;
  }

  const handler = COMMANDS[command];
  if (!handler) {
    ctx.io.err(`Unknown command '${command}'.`);
    ctx.io.err("Run 'atlas --help' to see available commands.");
    return 1;
  }

  // `atlas <command> --help`: command-specific help on stdout, success.
  if (args.values.help) {
    ctx.io.out(COMMAND_HELP[command] ?? TOP_HELP);
    return 0;
  }

  try {
    return await handler(ctx, args);
  } catch (err) {
    return report(ctx, err);
  }
}

/**
 * Turn any thrown error into a clean stderr message + exit code. An
 * {@link AtlasApiError} keeps its HTTP status and stable `code` so the user can
 * act on it; a {@link CliError} carries its own code; anything else is an
 * unexpected bug reported as its message (still no stack).
 */
function report(ctx: RunContext, err: unknown): number {
  if (err instanceof AtlasApiError) {
    const code = err.code ? ` [${err.code}]` : '';
    ctx.io.err(`atlas: API error (HTTP ${err.status})${code}: ${scrubText(err.message)}`);
    return 1;
  }
  if (err instanceof CliError) {
    ctx.io.err(`atlas: ${scrubText(err.message)}`);
    return err.exitCode;
  }
  const message = err instanceof Error ? err.message : String(err);
  ctx.io.err(`atlas: ${scrubText(message)}`);
  return 1;
}
