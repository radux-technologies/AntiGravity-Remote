import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from 'node:http';
import type { AddressInfo } from 'node:net';
import { homedir, hostname } from 'node:os';
import { delimiter, dirname, isAbsolute, join, resolve as resolvePath, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import {
  DEFAULT_LOCAL_HUB_VERSION,
  ensureLocalHubRunning,
} from '@ag-remote/local-hub/launcher';
import {
  AgentToolInputSchemas,
  AutoEnrollPermissionModeSchema,
  buildHandoffConversationPrompt,
  connectLocalIpcClient,
  createAg2Conversation,
  DaemonConfigPatchSchema,
  DEFAULT_TRANSPORT_ORDER,
  DesktopBookmarkSyncer,
  GitRemoteNameSchema,
  HeadscaleCreatePreauthKeyRequestSchema,
  HeadscaleExpirePreauthKeyRequestSchema,
  HostPolicyPatchSchema,
  HostReloadOrRestartParamsSchema,
  HostTransportDescriptorSchema,
  HubConfigPatchSchema,
  HubEndpointDescriptorSchema,
  HubMetricsRangeSchema,
  IdentityMatchRuleSchema,
  isLocalIpcTransportError,
  isPreTransmissionIpcError,
  isProcessAlive,
  KnownHostPatchSchema,
  KnownHostTransportSchema,
  listAg2Conversations,
  PermissionModeSchema,
  PruneSwarmRequestSchema,
  RelayDisconnectRequestSchema,
  RemoveRevocationRequestSchema,
  resolveCanonicalConfigDir,
  SessionControlUpdateSchema,
  timingSafeEqualStrings,
  TransportKindSchema,
  UiToolInputSchemas,
  writeFileAtomic,
  type ApprovalActor,
  type AuthHealthWarning,
  type AuthHealthWarningKind,
  type DaemonConfigPatch,
  type DesktopBookmarkMirrorMode,
  type DesktopBookmarkRecord,
  type EventEnvelope,
  type HostCard,
  type HostFreshnessStatus,
  type HostIdentityAndTransportSummary,
  type HostTransportStatus,
  type HubEndpointDescriptor,
  type LocalHubIpcMessages,
  type LocalIpcClient,
  type McpToolSchemas,
  type PendingHeadlessAuth,
  type PermissionMode,
  type RedactedAuthStatus,
  type SessionStreamEntry,
  type SessionStreamEntryType,
  type SwarmDelegationEdge,
  type SwarmLandingStatus,
  type SwarmLocalBoardPost,
  type SwarmLocalChannelSummary,
  type SwarmWorkstreamSnapshot,
  type SwarmWorkstreamThread,
  type SwarmWorkstreamWorker,
  type TransportKind,
} from '@ag-remote/protocol';
import type { FleetStateSnapshot } from '@ag-remote/ui-shared';
import {
  getAg2Health,
  nudgeLocalCoordinator,
  refreshAg2McpServer,
} from './ag2-platform.js';
import { redactSidecarText } from './redact.js';

export { redactSidecarText };

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const BIND_HOST = '127.0.0.1';
const MAX_JSON_BODY_BYTES = 128 * 1024; // 128 KiB
const MAX_SSE_BUFFER_SIZE = 2048;
const DEFAULT_KEEPALIVE_MS = 15_000;
const DEFAULT_POLL_INTERVAL_MS = 1_000;

export const SIDECAR_CSP =
  "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; connect-src 'self'; img-src 'self' data:; frame-ancestors 'self' plugin: vscode-webview: file: http://localhost:* https://localhost:* http://127.0.0.1:* https://127.0.0.1:*";

const BASE_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
};

const FALLBACK_PRELOAD_JS = `(function() {
  var params = new URLSearchParams(window.location.search);
  var token = params.get('token') || '';
  var conversationId = params.get('conversationId') || '';
  if (token && window.history && typeof window.history.replaceState === 'function') {
    params.delete('token');
    var remaining = params.toString();
    var cleanUrl = window.location.pathname + (remaining ? '?' + remaining : '') + window.location.hash;
    try { window.history.replaceState(null, '', cleanUrl); } catch (e) {}
  }
  function isSafeCssVarValue(v) {
    return typeof v === 'string' && v.length > 0 && v.length <= 128 && !/[;{}\\r\\n]/.test(v) && !/(?:url|expression)\\s*\\(/i.test(v) && /^[#a-zA-Z0-9(),.%\\s/+_-]+$/.test(v);
  }
  window.addEventListener('message', function(event) {
    if (window.parent && event.source && event.source !== window.parent) return;
    if (event.data && event.data.type === 'theme-change' && event.data.payload && event.data.payload.cssVariables) {
      var vars = event.data.payload.cssVariables;
      Object.keys(vars).forEach(function(k) {
        if (/^--[a-zA-Z0-9_-]{1,64}$/.test(k) && isSafeCssVarValue(vars[k])) {
          document.documentElement.style.setProperty(k, vars[k]);
        }
      });
    }
  });
  window.sidecar = {
    conversationId: conversationId,
    fetch: function(url, options) {
      var opts = options || {};
      var headers = new Headers(opts.headers || {});
      if (token) headers.set('X-Sidecar-Token', token);
      if (opts.method && opts.method.toUpperCase() !== 'GET' && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
      return fetch(url, Object.assign({}, opts, { headers: headers }));
    },
    getWorkspaceUris: function() { return Promise.resolve([]); },
    onWorkspaceChange: function() { return function() {}; },
    ui: {
      toggleAuxPane: function() { return Promise.resolve(false); },
      toggleConversation: function() { return Promise.resolve(false); },
      closeConversation: function() { return Promise.resolve(false); },
      addArtifactComment: function() { return Promise.resolve(false); },
      replaceArtifactComment: function() { return Promise.resolve(false); },
      removeArtifactComment: function() { return Promise.resolve(false); },
      onArtifactCommentRemoved: function() { return function() {}; },
      setTabTitle: function() {}
    }
  };
})();
`;

const FALLBACK_INDEX_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <meta name="referrer" content="no-referrer" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; connect-src 'self'; img-src 'self' data:" />
  <title>Remote Fleet</title>
  <script src="/preload.js"></script>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <div id="root"></div>
  <script src="/app.js"></script>
</body>
</html>
`;

/**
 * Decoupled hub bridge interface implemented by both the production Local IPC
 * client and lightweight unit/integration test doubles.
 */
export interface SidecarHubBridge {
  getOverview(opts?: {
    readonly includeOffline?: boolean;
  }): Promise<FleetStateSnapshot>;
  pollEvents(
    afterEventSeq: Record<string, number>,
    limit?: number,
  ): Promise<McpToolSchemas['app_poll_events']['output']>;
  resolveApproval(
    input: McpToolSchemas['app_resolve_approval']['input'] & {
      readonly actor: 'human_sidecar';
    },
  ): Promise<McpToolSchemas['app_resolve_approval']['output']>;
  cancelTurn(
    input: McpToolSchemas['cancel_remote_turn']['input'],
  ): Promise<McpToolSchemas['cancel_remote_turn']['output']>;
  disposeSession(
    input: McpToolSchemas['dispose_remote_session']['input'],
  ): Promise<McpToolSchemas['dispose_remote_session']['output']>;
  pairHost(
    input: McpToolSchemas['app_pair_host']['input'],
  ): Promise<McpToolSchemas['app_pair_host']['output']>;
  manageLease(
    input: McpToolSchemas['app_manage_lease']['input'],
  ): Promise<McpToolSchemas['app_manage_lease']['output']>;
  readAuditTail(
    input?: McpToolSchemas['app_read_audit_tail']['input'],
  ): Promise<McpToolSchemas['app_read_audit_tail']['output']>;
  /** Strictly read-only Swarm workstreams snapshot (Plan C). */
  getSwarmWorkstreams?(
    input?: McpToolSchemas['app_get_swarm_workstreams']['input'],
  ): Promise<McpToolSchemas['app_get_swarm_workstreams']['output']>;
  /** Federated swarm discovery across broker, local daemon & same-owner peers. */
  discoverSwarms?(
    input?: LocalHubIpcMessages['hub/discoverSwarms']['params'],
  ): Promise<LocalHubIpcMessages['hub/discoverSwarms']['result']>;
  /** Strictly read-only bounded session stream entries (Plan C). */
  getSessionStream?(
    input: McpToolSchemas['app_get_session_stream']['input'],
  ): Promise<McpToolSchemas['app_get_session_stream']['output']>;
  /** Strictly read-only proactive health alerts (Plan C). */
  getHealthAlerts?(
    input?: { readonly hostId?: string | undefined },
  ): Promise<{ readonly alerts: readonly AuthHealthWarning[]; readonly checkedAt: string }>;
  /** Human-authenticated Google OIDC / Broker auth status & actions. */
  getAuthStatus?(
    input?: McpToolSchemas['app_auth_status']['input'],
  ): Promise<McpToolSchemas['app_auth_status']['output']>;
  authAction?(
    input: McpToolSchemas['app_auth_action']['input'],
  ): Promise<McpToolSchemas['app_auth_action']['output']>;
  /** Local machine auto-configuration & dependency setup. */
  getSetupStatus?(
    input?: McpToolSchemas['app_get_setup_status']['input'],
  ): Promise<McpToolSchemas['app_get_setup_status']['output']>;
  planSetup?(
    input: McpToolSchemas['app_plan_setup']['input'],
  ): Promise<McpToolSchemas['app_plan_setup']['output']>;
  applySetup?(
    input: McpToolSchemas['app_apply_setup']['input'],
  ): Promise<McpToolSchemas['app_apply_setup']['output']>;
  getSetupJob?(
    input: McpToolSchemas['app_get_setup_job']['input'],
  ): Promise<McpToolSchemas['app_get_setup_job']['output']>;
  /** GitHub release update checker & auto-updater. */
  getUpdateStatus?(): Promise<McpToolSchemas['app_get_update_status']['output']>;
  checkUpdates?(
    input?: McpToolSchemas['app_check_updates']['input'],
  ): Promise<McpToolSchemas['app_check_updates']['output']>;
  applyUpdate?(
    input?: McpToolSchemas['app_apply_update']['input'],
  ): Promise<McpToolSchemas['app_apply_update']['output']>;
  rollbackUpdate?(
    input?: McpToolSchemas['app_rollback_update']['input'],
  ): Promise<McpToolSchemas['app_rollback_update']['output']>;
  setUpdateConfig?(
    input: McpToolSchemas['app_update_config']['input'],
  ): Promise<McpToolSchemas['app_update_config']['output']>;
  /** Fleet upgrade status & execution (Stage 4.5). */
  runFleetUpgrade?(
    input: LocalHubIpcMessages['hub/runFleetUpgrade']['params'],
  ): Promise<LocalHubIpcMessages['hub/runFleetUpgrade']['result']>;
  getFleetUpgradeStatus?(
    input?: LocalHubIpcMessages['hub/getFleetUpgradeStatus']['params'],
  ): Promise<LocalHubIpcMessages['hub/getFleetUpgradeStatus']['result']>;
  /** Full pairing, discovery, trust, and host lifecycle (Stage 4.5). */
  discoverHosts?(
    input?: LocalHubIpcMessages['hub/discoverHosts']['params'],
  ): Promise<LocalHubIpcMessages['hub/discoverHosts']['result']>;
  pairDiscoveredHost?(
    input: LocalHubIpcMessages['hub/pairDiscoveredHost']['params'],
  ): Promise<LocalHubIpcMessages['hub/pairDiscoveredHost']['result']>;
  enrollHost?(
    input?: LocalHubIpcMessages['hub/enrollHost']['params'],
  ): Promise<LocalHubIpcMessages['hub/enrollHost']['result']>;
  getTurboStepUpStatus?(
    input: LocalHubIpcMessages['hub/getTurboStepUpStatus']['params'],
  ): Promise<LocalHubIpcMessages['hub/getTurboStepUpStatus']['result']>;
  promotePeerTurbo?(
    input: LocalHubIpcMessages['hub/promotePeer']['params'],
  ): Promise<LocalHubIpcMessages['hub/promotePeer']['result']>;
  revokePeer?(
    input: LocalHubIpcMessages['hub/revokePeer']['params'],
  ): Promise<LocalHubIpcMessages['hub/revokePeer']['result']>;
  setTransportOrder?(
    input: LocalHubIpcMessages['hub/setTransportOrder']['params'],
  ): Promise<LocalHubIpcMessages['hub/setTransportOrder']['result']>;
  updateAllowedIdentities?(
    input: LocalHubIpcMessages['hub/updateAllowedIdentities']['params'],
  ): Promise<LocalHubIpcMessages['hub/updateAllowedIdentities']['result']>;
  removeHost?(
    input: LocalHubIpcMessages['hub/removeHost']['params'],
  ): Promise<LocalHubIpcMessages['hub/removeHost']['result']>;
  listHostDrivers?(
    input?: LocalHubIpcMessages['hub/listHostDrivers']['params'],
  ): Promise<LocalHubIpcMessages['hub/listHostDrivers']['result']>;
  getAgentCard?(
    input: LocalHubIpcMessages['hub/getAgentCard']['params'],
  ): Promise<LocalHubIpcMessages['hub/getAgentCard']['result']>;
  /** v8.0.0 Local Hub diagnostics, logs, lifecycle, sync, metrics, remote hub & Headscale. */
  getHubDiagnostics?(): Promise<Record<string, unknown>>;
  getHubLogs?(input?: { readonly lines?: number | undefined }): Promise<Record<string, unknown>>;
  hubLifecycle?(input: {
    readonly action: 'restart' | 'stop';
    readonly confirm: true;
  }): Promise<Record<string, unknown>>;
  hubSyncNow?(input?: {
    readonly force?: boolean | undefined;
    readonly direction?: 'auto' | 'pull' | 'push' | undefined;
  }): Promise<Record<string, unknown>>;
  hubSetSyncEnabled?(input: { readonly enabled: boolean }): Promise<Record<string, unknown>>;
  getRemoteHubStatus?(): Promise<Record<string, unknown>>;
  getHubMetrics?(input?: {
    readonly range?: string | undefined;
    readonly sourceId?: string | undefined;
  }): Promise<Record<string, unknown>>;
  remoteRelayDisconnect?(input: {
    readonly hostId: string;
    readonly connIdHex?: string | undefined;
    readonly reason?: string | undefined;
  }): Promise<Record<string, unknown>>;
  remoteDeregisterHost?(input: { readonly hostId: string }): Promise<Record<string, unknown>>;
  remoteRemoveRevocation?(input: { readonly targetId: string }): Promise<Record<string, unknown>>;
  remotePruneSwarm?(input: { readonly swarmId: string }): Promise<Record<string, unknown>>;
  getHeadscaleOverview?(): Promise<Record<string, unknown>>;
  headscaleNodeAction?(input: {
    readonly nodeId: string;
    readonly action: 'expire' | 'delete';
  }): Promise<Record<string, unknown>>;
  headscaleRouteAction?(input: {
    readonly routeId: string;
    readonly action: 'enable' | 'disable';
  }): Promise<Record<string, unknown>>;
  headscaleCreatePreauthKey?(input: {
    readonly user: string;
    readonly reusable?: boolean | undefined;
    readonly ephemeral?: boolean | undefined;
    readonly expiration?: string | undefined;
    readonly aclTags?: readonly string[] | undefined;
  }): Promise<Record<string, unknown>>;
  headscaleExpirePreauthKey?(input: {
    readonly user: string;
    readonly key: string;
  }): Promise<Record<string, unknown>>;
  /** Hub, Known Host & Sovereign Host Admin Config (Stage 4.5). */
  getHubConfig?(): Promise<LocalHubIpcMessages['hub/getHubConfig']['result']>;
  updateHubConfig?(
    input: LocalHubIpcMessages['hub/updateHubConfig']['params'],
  ): Promise<LocalHubIpcMessages['hub/updateHubConfig']['result']>;
  updateKnownHost?(
    input: LocalHubIpcMessages['hub/updateKnownHost']['params'],
  ): Promise<LocalHubIpcMessages['hub/updateKnownHost']['result']>;
  getHostConfig?(
    input: LocalHubIpcMessages['hub/getHostConfig']['params'],
  ): Promise<LocalHubIpcMessages['hub/getHostConfig']['result']>;
  updateHostPolicy?(
    input: LocalHubIpcMessages['hub/updateHostPolicy']['params'],
  ): Promise<LocalHubIpcMessages['hub/updateHostPolicy']['result']>;
  updateHostDaemonConfig?(
    input: LocalHubIpcMessages['hub/updateHostDaemonConfig']['params'],
  ): Promise<LocalHubIpcMessages['hub/updateHostDaemonConfig']['result']>;
  reloadOrRestartHost?(
    input: LocalHubIpcMessages['hub/reloadOrRestartHost']['params'],
  ): Promise<LocalHubIpcMessages['hub/reloadOrRestartHost']['result']>;
  getHostDiagnostics?(
    input: LocalHubIpcMessages['hub/getHostDiagnostics']['params'],
  ): Promise<LocalHubIpcMessages['hub/getHostDiagnostics']['result']>;
  getHostDaemonLogs?(
    input: LocalHubIpcMessages['hub/getHostDaemonLogs']['params'],
  ): Promise<LocalHubIpcMessages['hub/getHostDaemonLogs']['result']>;
  reconcileHostFirewall?(
    input: LocalHubIpcMessages['hub/reconcileHostFirewall']['params'],
  ): Promise<LocalHubIpcMessages['hub/reconcileHostFirewall']['result']>;
  getMcpRuntimeStatus?(): Promise<LocalHubIpcMessages['hub/getMcpRuntimeStatus']['result']>;
  /** Full Session Cockpit & Human Swarm Board actions (Stage 4.5). */
  createSession?(
    input: LocalHubIpcMessages['hub/createSession']['params'],
  ): Promise<LocalHubIpcMessages['hub/createSession']['result']>;
  sendMessage?(
    input: LocalHubIpcMessages['hub/sendMessage']['params'],
  ): Promise<LocalHubIpcMessages['hub/sendMessage']['result']>;
  getSession?(
    input: LocalHubIpcMessages['hub/getSession']['params'],
  ): Promise<LocalHubIpcMessages['hub/getSession']['result']>;
  updateSessionControl?(
    input: LocalHubIpcMessages['hub/updateSessionControl']['params'],
  ): Promise<LocalHubIpcMessages['hub/updateSessionControl']['result']>;
  getSessionQueue?(
    input: LocalHubIpcMessages['hub/getSessionQueue']['params'],
  ): Promise<LocalHubIpcMessages['hub/getSessionQueue']['result']>;
  cancelQueuedTurn?(
    input: LocalHubIpcMessages['hub/cancelQueuedTurn']['params'],
  ): Promise<LocalHubIpcMessages['hub/cancelQueuedTurn']['result']>;
  getSessionHistory?(
    input: LocalHubIpcMessages['hub/getSessionHistory']['params'],
  ): Promise<LocalHubIpcMessages['hub/getSessionHistory']['result']>;
  exportPatch?(
    input: LocalHubIpcMessages['hub/exportPatch']['params'],
  ): Promise<LocalHubIpcMessages['hub/exportPatch']['result']>;
  pushEphemeralBranch?(
    input: LocalHubIpcMessages['hub/pushEphemeralBranch']['params'],
  ): Promise<LocalHubIpcMessages['hub/pushEphemeralBranch']['result']>;
  fetchArtifact?(
    input: LocalHubIpcMessages['hub/fetchArtifact']['params'],
  ): Promise<LocalHubIpcMessages['hub/fetchArtifact']['result']>;
  /** Optional push subscription for live event streams (used by Named-Pipe push or test doubles). */
  subscribeEvents?(listener: (event: EventEnvelope) => void): () => void;
  /** Returns true when Named-Pipe push subscription is actively established with Local Hub. */
  isPushSubscribed?(): boolean;
  /** Optional current Local Hub connectivity status for honest SSE UI badges. */
  getHubStatus?(): SidecarHubStatus;
  /** Optional subscription invoked when Local Hub connectivity transitions. */
  subscribeHubStatus?(listener: (status: SidecarHubStatus) => void): () => void;
  /** Optional replay lookup for SSE Last-Event-ID. */
  getEventsAfter?(
    lastEventId: string,
  ): Promise<readonly EventEnvelope[]> | readonly EventEnvelope[];
  close?(): Promise<void> | void;
}

export interface ResolvePreloadOptions {
  readonly nodePath?: string | undefined;
  readonly homeDir?: string | undefined;
  readonly allowFallbackStub?: boolean | undefined;
}

/**
 * Resolves Antigravity's `sidecar_sdk/preload.js` at runtime via `NODE_PATH`,
 * falling back to `~/.gemini/antigravity/lib/node_modules/sidecar_sdk/preload.js`
 * (and finally a minimal standalone stub ONLY if enabled for isolated unit tests).
 */
export function resolvePreloadJs(opts: ResolvePreloadOptions = {}): {
  readonly source: string;
  readonly path: string | null;
  readonly isStub: boolean;
} {
  const candidates: string[] = [];
  const rawNodePath = opts.nodePath ?? process.env['NODE_PATH'] ?? '';
  if (rawNodePath) {
    for (const entry of rawNodePath.split(delimiter).map((s) => s.trim()).filter(Boolean)) {
      candidates.push(join(entry, 'sidecar_sdk', 'preload.js'));
    }
  }
  const home = opts.homeDir ?? homedir();
  candidates.push(
    join(home, '.gemini', 'antigravity', 'lib', 'node_modules', 'sidecar_sdk', 'preload.js'),
  );

  for (const candidate of candidates) {
    try {
      if (existsSync(candidate)) {
        return {
          source: readFileSync(candidate, 'utf8'),
          path: candidate,
          isStub: false,
        };
      }
    } catch {
      // keep searching
    }
  }

  if (opts.allowFallbackStub === false) {
    throw new Error('Could not locate sidecar_sdk/preload.js via NODE_PATH or ~/.gemini/antigravity.');
  }
  return {
    source: FALLBACK_PRELOAD_JS,
    path: null,
    isStub: true,
  };
}

export interface SidecarHubStatus {
  readonly connected: boolean;
  readonly detail?: string | undefined;
}

export interface LocalIpcHubBridgeOptions {
  readonly configDir?: string | undefined;
  readonly endpointFile?: string | undefined;
  readonly timeoutMs?: number | undefined;
  /**
   * Automatically verify liveness and spawn the headless Local Hub Daemon via Node.js
   * when missing or stale. Defaults to `true` unless an explicit `endpointFile` is passed.
   */
  readonly autoStartHub?: boolean | undefined;
  readonly hubScriptPath?: string | undefined;
  readonly nodeExecPath?: string | undefined;
  readonly expectedVersion?: string | undefined;
  readonly restartOnVersionMismatch?: boolean | undefined;
  readonly spawnCooldownMs?: number | undefined;
  readonly ensureHubRunning?: typeof ensureLocalHubRunning | undefined;
}

const READ_ONLY_HUB_METHOD_RE =
  /^hub\/(?:get|list|poll|read|discover|check|subscribe|plan)[A-Z]/;

function isReadOnlyHubMethod(method: string): boolean {
  return READ_ONLY_HUB_METHOD_RE.test(method);
}

function isHubUnavailableError(err: unknown): boolean {
  const code =
    typeof (err as { code?: unknown } | null | undefined)?.code === 'string'
      ? ((err as { code: string }).code)
      : undefined;
  if (code === 'HUB_UNAVAILABLE') return true;
  if (isLocalIpcTransportError(err)) return true;
  const msg = (err instanceof Error ? err.message : String(err ?? '')).trim();
  return /Local Hub Daemon endpoint file not found|Local Hub Daemon is not running|Local Hub Daemon is unavailable|Timed out waiting for Local Hub Daemon|Cannot auto-start Local Hub Daemon/i.test(
    msg,
  );
}

function makeHubUnavailableError(message: string): Error & { code: string } {
  const err = new Error(message) as Error & { code: string };
  err.code = 'HUB_UNAVAILABLE';
  return err;
}

function formatHubStatusFrame(status: SidecarHubStatus): string {
  const payload = {
    connected: status.connected,
    detail: status.detail
      ? redactSidecarText(status.detail).slice(0, 200)
      : status.connected
        ? 'Live'
        : 'Hub disconnected — reconnecting...',
  };
  return `event: hub_status\ndata: ${JSON.stringify(payload)}\n\n`;
}

/**
 * Connects lazily to the Headless Local Hub Daemon via `@ag-remote/protocol`'s
 * `connectLocalIpcClient` (`clientKind: 'sidecar_ui'`), automatically checking
 * liveness and spawning/reconnecting the hub daemon via Node.js when enabled.
 */
export function createLocalIpcHubBridge(opts: LocalIpcHubBridgeOptions = {}): SidecarHubBridge {
  const configDir =
    opts.configDir ??
    (opts.endpointFile
      ? dirname(resolvePath(opts.endpointFile))
      : resolveCanonicalConfigDir({ argv: process.argv.slice(2) }).configDir);
  const endpointFile = opts.endpointFile ?? join(configDir, 'hub-endpoint.json');
  const timeoutMs = opts.timeoutMs ?? 15_000;
  const autoStartHub = opts.autoStartHub ?? opts.endpointFile === undefined;
  const spawnCooldownMs = opts.spawnCooldownMs ?? 5_000;
  const ensureHub = opts.ensureHubRunning ?? ensureLocalHubRunning;

  let client: LocalIpcClient | null = null;
  let connecting: Promise<LocalIpcClient> | null = null;
  const eventListeners = new Set<(event: EventEnvelope) => void>();
  const statusListeners = new Set<(status: SidecarHubStatus) => void>();
  let notificationUnsub: (() => void) | null = null;
  let closeUnsub: (() => void) | null = null;
  let lastSeenHubSeq: number | undefined;
  let pushSubscribed = false;
  let closedBridge = false;
  let hubConnected: boolean | null = null;
  let hubDetail: string | undefined;
  let lastAutoStartFailureAt = 0;
  let lastAutoStartError: unknown = null;

  const emitHubStatus = (connected: boolean, detail?: string): void => {
    if (hubConnected === connected && hubDetail === detail) return;
    hubConnected = connected;
    hubDetail = detail;
    const snapshot: SidecarHubStatus = {
      connected,
      ...(detail !== undefined ? { detail } : {}),
    };
    for (const listener of [...statusListeners]) {
      try {
        listener(snapshot);
      } catch {
        // keep status fanout isolated
      }
    }
  };

  const subscribeClientToPush = async (ipc: LocalIpcClient): Promise<void> => {
    if (closedBridge || eventListeners.size === 0) return;
    try {
      const subRes = await ipc.request<{ subscribed: boolean; latestEventId: number }>(
        'hub/subscribeEvents',
        lastSeenHubSeq !== undefined ? { sinceEventId: lastSeenHubSeq } : {},
        timeoutMs,
      );
      pushSubscribed = Boolean(subRes?.subscribed);
      if (lastSeenHubSeq === undefined && typeof subRes?.latestEventId === 'number') {
        lastSeenHubSeq = subRes.latestEventId;
      }
    } catch {
      pushSubscribed = false;
    }
  };

  const resetClient = (): void => {
    notificationUnsub?.();
    notificationUnsub = null;
    closeUnsub?.();
    closeUnsub = null;
    pushSubscribed = false;
    if (client) {
      const prev = client;
      client = null;
      try {
        prev.close();
      } catch {
        // ignore
      }
    }
  };

  const readEndpointDescriptor = (): HubEndpointDescriptor | null => {
    if (!existsSync(endpointFile)) return null;
    try {
      const raw = JSON.parse(readFileSync(endpointFile, 'utf8')) as unknown;
      return HubEndpointDescriptorSchema.parse(raw);
    } catch {
      return null;
    }
  };

  const dialSidecarIpc = (endpointPath: string, bootToken: string): Promise<LocalIpcClient> => {
    const lsAddress = process.env['ANTIGRAVITY_LS_ADDRESS']?.trim() || undefined;
    const csrfToken = process.env['ANTIGRAVITY_CSRF_TOKEN']?.trim() || undefined;
    return connectLocalIpcClient({
      endpointPath,
      bootToken,
      clientKind: 'sidecar_ui',
      clientVersion: DEFAULT_LOCAL_HUB_VERSION,
      ...(lsAddress !== undefined ? { lsAddress } : {}),
      ...(csrfToken !== undefined ? { csrfToken } : {}),
      timeoutMs,
    });
  };

  const resolveDescriptorAndDial = async (): Promise<LocalIpcClient> => {
    if (!autoStartHub) {
      if (!existsSync(endpointFile)) {
        throw makeHubUnavailableError(
          `Local Hub Daemon endpoint file not found (${endpointFile}). Start the Local Hub Daemon first.`,
        );
      }
      const raw = JSON.parse(readFileSync(endpointFile, 'utf8')) as unknown;
      const descriptor = HubEndpointDescriptorSchema.parse(raw);
      if (!isProcessAlive(descriptor.pid)) {
        throw makeHubUnavailableError(
          `Local Hub Daemon is not running (stale PID ${descriptor.pid} for ${descriptor.pipeOrSocket}).`,
        );
      }
      return dialSidecarIpc(descriptor.pipeOrSocket, descriptor.bootToken);
    }

    const ensureDescriptor = async (): Promise<HubEndpointDescriptor> => {
      const existing = readEndpointDescriptor();
      const inCooldown =
        spawnCooldownMs > 0 &&
        lastAutoStartFailureAt > 0 &&
        Date.now() - lastAutoStartFailureAt < spawnCooldownMs;
      if (inCooldown && (!existing || !isProcessAlive(existing.pid))) {
        throw lastAutoStartError instanceof Error
          ? lastAutoStartError
          : makeHubUnavailableError('Local Hub Daemon is unavailable (waiting before respawn retry).');
      }

      try {
        const descriptor = await ensureHub({
          configDir,
          hubScriptPath: opts.hubScriptPath,
          nodeExecPath: opts.nodeExecPath,
          timeoutMs,
          expectedVersion: opts.expectedVersion,
          restartOnVersionMismatch: opts.restartOnVersionMismatch,
        });
        lastAutoStartFailureAt = 0;
        lastAutoStartError = null;
        return descriptor;
      } catch (err) {
        lastAutoStartFailureAt = Date.now();
        lastAutoStartError = err;
        throw err;
      }
    };

    const descriptor = await ensureDescriptor();
    try {
      return await dialSidecarIpc(descriptor.pipeOrSocket, descriptor.bootToken);
    } catch (err) {
      // Only retry ensureDescriptor once if the hub died between ensureHub() succeeding and dial.
      if (isPreTransmissionIpcError(err) && !closedBridge) {
        const nextDescriptor = await ensureDescriptor();
        return dialSidecarIpc(nextDescriptor.pipeOrSocket, nextDescriptor.bootToken);
      }
      throw err;
    }
  };

  const ensureClient = async (): Promise<LocalIpcClient> => {
    if (client && client.isConnected?.() === false) {
      resetClient();
    }
    if (client) return client;
    if (connecting) return connecting;
    if (closedBridge) {
      throw makeHubUnavailableError('Local Hub Daemon bridge is closed.');
    }

    connecting = (async () => {
      let connected: LocalIpcClient;
      try {
        connected = await resolveDescriptorAndDial();
      } catch (err) {
        if (isHubUnavailableError(err)) {
          emitHubStatus(false, 'Hub disconnected — reconnecting...');
        }
        throw err;
      }
      if (closedBridge) {
        try {
          connected.close();
        } catch {
          // ignore
        }
        throw makeHubUnavailableError('Local Hub Daemon bridge is closed.');
      }
      notificationUnsub?.();
      notificationUnsub = connected.onNotification((method, params) => {
        if (method !== 'ipc/event') return;
        const ev = (params as Record<string, unknown>)?.['event'] as EventEnvelope | undefined;
        if (!ev || typeof ev !== 'object' || typeof ev.eventId !== 'string') return;
        if (typeof ev.eventSeq === 'number' && Number.isFinite(ev.eventSeq)) {
          lastSeenHubSeq = Math.max(lastSeenHubSeq ?? 0, ev.eventSeq);
        }
        for (const listener of [...eventListeners]) {
          try {
            listener(ev);
          } catch {
            // keep fanout isolated
          }
        }
      });
      closeUnsub?.();
      closeUnsub =
        connected.onClose?.(() => {
          if (client === connected) {
            resetClient();
            if (!closedBridge) {
              emitHubStatus(false, 'Hub disconnected — reconnecting...');
            }
          }
        }) ?? null;
      client = connected;
      emitHubStatus(true, 'Live');
      if (eventListeners.size > 0) {
        await subscribeClientToPush(connected);
      }
      return connected;
    })().finally(() => {
      connecting = null;
    });

    return connecting;
  };

  const callHub = async <TResult>(
    method: string,
    params: Record<string, unknown> = {},
    callTimeoutMs: number = timeoutMs,
  ): Promise<TResult> => {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      let gotClient = false;
      try {
        const ipc = await ensureClient();
        gotClient = true;
        const result = await ipc.request<TResult>(method, params, callTimeoutMs);
        if (hubConnected !== true) {
          emitHubStatus(true, 'Live');
        }
        return result;
      } catch (err) {
        if (isHubUnavailableError(err)) {
          // Drop stale IPC handle so next request reconnects and re-subscribes cleanly;
          // preserve healthy pipe + push subscription on normal application RPC errors.
          resetClient();
          if (!closedBridge) {
            emitHubStatus(false, 'Hub disconnected — reconnecting...');
          }
          const canRetry =
            gotClient &&
            attempt === 0 &&
            !closedBridge &&
            (isPreTransmissionIpcError(err) || isReadOnlyHubMethod(method));
          if (canRetry) {
            continue;
          }
        }
        throw err;
      }
    }
    throw makeHubUnavailableError('Local Hub Daemon is unavailable.');
  };

  return {
    getOverview(o) {
      return callHub('hub/getOverview', o ? { ...o } : {});
    },
    pollEvents(afterEventSeq, limit) {
      return callHub('hub/pollEvents', {
        afterEventSeq,
        ...(limit !== undefined ? { limit } : {}),
      });
    },
    resolveApproval(input) {
      return callHub('hub/resolveApproval', { ...input, actor: 'human_sidecar' });
    },
    cancelTurn(input) {
      return callHub('hub/cancelTurn', { ...input });
    },
    disposeSession(input) {
      return callHub('hub/disposeSession', { ...input });
    },
    pairHost(input) {
      return callHub('hub/pairHost', { ...input });
    },
    manageLease(input) {
      return callHub('hub/manageLease', { ...input });
    },
    readAuditTail(input) {
      return callHub('hub/readAudit', input ? { ...input } : {});
    },
    getSwarmWorkstreams(input) {
      return callHub('hub/getSwarmWorkstreams', input ? { ...input } : {});
    },
    discoverSwarms(input) {
      return callHub('hub/discoverSwarms', input ?? {}, 30_000);
    },
    getSessionStream(input) {
      return callHub('hub/getSessionStream', { ...input });
    },
    getHealthAlerts(input) {
      return callHub('hub/getHealthAlerts', input ? { ...input } : {});
    },
    getAuthStatus(input) {
      return callHub('hub/getAuthStatus', input ? { ...input } : {});
    },
    authAction(input) {
      if (input.action === 'logout') {
        return callHub('hub/logout', {});
      }
      return callHub('hub/login', {
        action: input.action,
        ...(input.brokerUrl !== undefined ? { brokerUrl: input.brokerUrl } : {}),
        ...(input.flowKind !== undefined ? { flowKind: input.flowKind } : {}),
        ...(input.headless !== undefined ? { headless: input.headless } : {}),
        ...(input.sessionId !== undefined ? { sessionId: input.sessionId } : {}),
      });
    },
    getSetupStatus(input) {
      return callHub('hub/getSetupStatus', input ? { ...input } : {}, 30_000);
    },
    planSetup(input) {
      return callHub('hub/planSetup', { ...input }, 30_000);
    },
    applySetup(input) {
      return callHub('hub/applySetup', { ...input }, 180_000);
    },
    getSetupJob(input) {
      return callHub('hub/getSetupJob', { ...input });
    },
    getUpdateStatus() {
      return callHub('hub/getUpdateStatus', {});
    },
    checkUpdates(input) {
      return callHub('hub/checkUpdates', input ? { ...input } : {}, 30_000);
    },
    applyUpdate(input) {
      return callHub('hub/applyUpdate', input ? { ...input } : {}, 120_000);
    },
    rollbackUpdate(input) {
      return callHub('hub/rollbackUpdate', input ? { ...input } : {}, 60_000);
    },
    setUpdateConfig(input) {
      return callHub('hub/setUpdateConfig', { ...input });
    },
    runFleetUpgrade(input) {
      return callHub('hub/runFleetUpgrade', { ...input, actor: 'human_sidecar' }, 300_000);
    },
    getFleetUpgradeStatus(input) {
      return callHub('hub/getFleetUpgradeStatus', input ? { ...input } : {});
    },
    discoverHosts(input) {
      return callHub('hub/discoverHosts', input ? { ...input } : {}, 30_000);
    },
    pairDiscoveredHost(input) {
      return callHub('hub/pairDiscoveredHost', { ...input }, 30_000);
    },
    enrollHost(input) {
      return callHub('hub/enrollHost', input ? { ...input } : {}, 30_000);
    },
    getTurboStepUpStatus(input) {
      return callHub('hub/getTurboStepUpStatus', { ...input });
    },
    promotePeerTurbo(input) {
      return callHub('hub/promotePeer', { ...input, actor: 'human_sidecar' }, 30_000);
    },
    revokePeer(input) {
      return callHub('hub/revokePeer', { ...input }, 30_000);
    },
    setTransportOrder(input) {
      return callHub('hub/setTransportOrder', { ...input });
    },
    updateAllowedIdentities(input) {
      return callHub('hub/updateAllowedIdentities', { ...input });
    },
    removeHost(input) {
      return callHub('hub/removeHost', { ...input });
    },
    listHostDrivers(input) {
      return callHub('hub/listHostDrivers', input ? { ...input } : {}, 30_000);
    },
    getAgentCard(input) {
      return callHub('hub/getAgentCard', { ...input }, 20_000);
    },
    getHubDiagnostics() {
      return callHub('hub/getDiagnostics', {}, 20_000);
    },
    getHubLogs(input) {
      return callHub('hub/getLogs', input ? { ...input } : {}, 15_000);
    },
    hubLifecycle(input) {
      return callHub(
        input.action === 'restart' ? 'hub/restart' : 'hub/stop',
        { confirm: true },
        15_000,
      );
    },
    hubSyncNow(input) {
      return callHub('hub/syncNow', input ? { ...input } : {}, 30_000);
    },
    hubSetSyncEnabled(input) {
      return callHub('hub/setSyncEnabled', { enabled: input.enabled }, 15_000);
    },
    getRemoteHubStatus() {
      return callHub('hub/getRemoteHubStatus', {}, 20_000);
    },
    getHubMetrics(input) {
      return callHub('hub/getMetrics', input ? { ...input } : {}, 20_000);
    },
    remoteRelayDisconnect(input) {
      return callHub('hub/remoteRelayDisconnect', { ...input }, 20_000);
    },
    remoteDeregisterHost(input) {
      return callHub('hub/remoteDeregisterHost', { hostId: input.hostId }, 20_000);
    },
    remoteRemoveRevocation(input) {
      return callHub('hub/remoteRemoveRevocation', { targetId: input.targetId }, 20_000);
    },
    remotePruneSwarm(input) {
      return callHub('hub/remotePruneSwarm', { swarmId: input.swarmId }, 30_000);
    },
    getHeadscaleOverview() {
      return callHub('hub/getHeadscaleOverview', {}, 20_000);
    },
    headscaleNodeAction(input) {
      return callHub('hub/headscaleNodeAction', { ...input }, 20_000);
    },
    headscaleRouteAction(input) {
      return callHub('hub/headscaleRouteAction', { ...input }, 20_000);
    },
    headscaleCreatePreauthKey(input) {
      return callHub('hub/headscaleCreatePreauthKey', { ...input }, 20_000);
    },
    headscaleExpirePreauthKey(input) {
      return callHub('hub/headscaleExpirePreauthKey', { ...input }, 20_000);
    },
    getHubConfig() {
      return callHub('hub/getHubConfig', {});
    },
    updateHubConfig(input) {
      return callHub('hub/updateHubConfig', { ...input, actor: 'human_sidecar' });
    },
    updateKnownHost(input) {
      return callHub('hub/updateKnownHost', { ...input, actor: 'human_sidecar' });
    },
    getHostConfig(input) {
      return callHub('hub/getHostConfig', { ...input }, 30_000);
    },
    updateHostPolicy(input) {
      return callHub('hub/updateHostPolicy', { ...input, actor: 'human_sidecar' }, 30_000);
    },
    updateHostDaemonConfig(input) {
      return callHub('hub/updateHostDaemonConfig', { ...input, actor: 'human_sidecar' }, 30_000);
    },
    reloadOrRestartHost(input) {
      return callHub('hub/reloadOrRestartHost', { ...input, actor: 'human_sidecar' }, 30_000);
    },
    getHostDiagnostics(input) {
      return callHub('hub/getHostDiagnostics', { ...input }, 50_000);
    },
    getHostDaemonLogs(input) {
      return callHub('hub/getHostDaemonLogs', { ...input }, 30_000);
    },
    reconcileHostFirewall(input) {
      return callHub('hub/reconcileHostFirewall', { ...input }, 95_000);
    },
    getMcpRuntimeStatus() {
      return callHub('hub/getMcpRuntimeStatus', {}, 15_000);
    },
    createSession(input) {
      return callHub('hub/createSession', { ...input, actor: 'human_sidecar' }, 60_000);
    },
    sendMessage(input) {
      return callHub('hub/sendMessage', { ...input, actor: 'human_sidecar' }, 60_000);
    },
    getSession(input) {
      return callHub('hub/getSession', { ...input });
    },
    updateSessionControl(input) {
      return callHub('hub/updateSessionControl', { ...input, actor: 'human_sidecar' }, 30_000);
    },
    getSessionQueue(input) {
      return callHub('hub/getSessionQueue', { ...input });
    },
    cancelQueuedTurn(input) {
      return callHub('hub/cancelQueuedTurn', { ...input, actor: 'human_sidecar' });
    },
    getSessionHistory(input) {
      return callHub('hub/getSessionHistory', { ...input }, 30_000);
    },
    exportPatch(input) {
      return callHub('hub/exportPatch', { ...input }, 30_000);
    },
    pushEphemeralBranch(input) {
      return callHub('hub/pushEphemeralBranch', { ...input }, 60_000);
    },
    fetchArtifact(input) {
      return callHub('hub/fetchArtifact', { ...input }, 30_000);
    },
    subscribeEvents(listener) {
      eventListeners.add(listener);
      if (eventListeners.size === 1) {
        if (client) {
          void subscribeClientToPush(client);
        } else {
          void ensureClient().catch(() => {
            // Hub daemon may not be started yet; next hub call will reconnect & subscribe
          });
        }
      }
      return () => {
        eventListeners.delete(listener);
        if (eventListeners.size === 0 && client && pushSubscribed) {
          pushSubscribed = false;
          void client.request('hub/unsubscribeEvents', {}, 2_000).catch(() => {});
        }
      };
    },
    isPushSubscribed() {
      return pushSubscribed && client !== null && client.isConnected?.() !== false;
    },
    getHubStatus() {
      return {
        connected: hubConnected !== false,
        ...(hubDetail !== undefined ? { detail: hubDetail } : {}),
      };
    },
    subscribeHubStatus(listener) {
      statusListeners.add(listener);
      return () => {
        statusListeners.delete(listener);
      };
    },
    close() {
      closedBridge = true;
      eventListeners.clear();
      statusListeners.clear();
      resetClient();
    },
  };
}

export interface SidecarAg2PlatformHooks {
  readonly getAg2Health?: typeof getAg2Health | undefined;
  readonly refreshAg2McpServer?: typeof refreshAg2McpServer | undefined;
  readonly nudgeLocalCoordinator?: typeof nudgeLocalCoordinator | undefined;
  readonly createAg2Conversation?: typeof createAg2Conversation | undefined;
  readonly listAg2Conversations?: typeof listAg2Conversations | undefined;
}

export interface StandaloneSidecarServerOptions {
  readonly port?: number | undefined;
  readonly uiToken: string;
  readonly bridge: SidecarHubBridge;
  readonly staticDir?: string | undefined;
  readonly configDir?: string | undefined;
  readonly allowNullOrigin?: boolean | undefined;
  readonly keepaliveMs?: number | undefined;
  readonly pollIntervalMs?: number | undefined;
  readonly preloadOptions?: ResolvePreloadOptions | undefined;
  readonly ag2Platform?: SidecarAg2PlatformHooks | undefined;
}

export interface StandaloneSidecarServerHandle {
  readonly server: Server;
  readonly port: number;
  readonly url: string;
  pushEvent(event: EventEnvelope): void;
  close(): Promise<void>;
}

const VALID_TRANSPORTS = new Set<string>([
  'overlay-https',
  'relay-wss-e2ee',
  'https-mtls',
]);

function isTransportKind(value: unknown): value is TransportKind {
  return typeof value === 'string' && VALID_TRANSPORTS.has(value);
}

function redactPendingHeadlessAuth(raw: unknown): PendingHeadlessAuth | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const p = raw as Record<string, unknown>;
  const sessionId = typeof p['sessionId'] === 'string' && p['sessionId'].trim() ? p['sessionId'].trim() : '';
  const verificationUrl =
    typeof p['verificationUrl'] === 'string' && p['verificationUrl'].trim()
      ? p['verificationUrl'].trim()
      : typeof p['authUrl'] === 'string' && p['authUrl'].trim()
        ? p['authUrl'].trim()
        : '';
  const expiresAt = typeof p['expiresAt'] === 'string' && p['expiresAt'].trim() ? p['expiresAt'].trim() : '';
  if (!sessionId || !verificationUrl || !expiresAt) return undefined;
  const flowKind =
    p['flowKind'] === 'desktop_pkce' || p['flowKind'] === 'cli_device' ? p['flowKind'] : undefined;
  return {
    sessionId,
    ...(typeof p['brokerUrl'] === 'string' && p['brokerUrl'] ? { brokerUrl: p['brokerUrl'] } : {}),
    ...(flowKind !== undefined ? { flowKind } : {}),
    ...(typeof p['authUrl'] === 'string' && p['authUrl'] ? { authUrl: p['authUrl'] } : {}),
    verificationUrl,
    ...(typeof p['verificationUrlComplete'] === 'string' && p['verificationUrlComplete']
      ? { verificationUrlComplete: p['verificationUrlComplete'] }
      : {}),
    ...(typeof p['userCode'] === 'string' && p['userCode'] ? { userCode: p['userCode'] } : {}),
    expiresAt,
    ...(typeof p['pollIntervalSec'] === 'number' && Number.isFinite(p['pollIntervalSec'])
      ? { pollIntervalSec: p['pollIntervalSec'] }
      : {}),
  };
}

/**
 * Strictly projects an allowlisted, secret-free auth status for Sidecar UI.
 * NEVER forwards brokerSessionHandle, OAuth tokens, attestation signatures, or private keys.
 */
export function redactSidecarAuthStatus(raw: unknown): RedactedAuthStatus | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const signedIn = obj['signedIn'] === true;
  const identityProvider =
    obj['identityProvider'] === 'google-oidc-broker' ||
    obj['identityProvider'] === 'overlay-whois' ||
    obj['identityProvider'] === 'pinned-key-only'
      ? obj['identityProvider']
      : undefined;
  const pendingHeadlessAuth = redactPendingHeadlessAuth(obj['pendingHeadlessAuth']);

  return {
    signedIn,
    hostId: typeof obj['hostId'] === 'string' ? obj['hostId'] : '',
    ...(typeof obj['email'] === 'string' && obj['email'] ? { email: obj['email'] } : {}),
    ...(typeof obj['sub'] === 'string' && obj['sub'] ? { sub: obj['sub'] } : {}),
    ...(typeof obj['hd'] === 'string' && obj['hd'] ? { hd: obj['hd'] } : {}),
    ...(typeof obj['brokerUrl'] === 'string' && obj['brokerUrl']
      ? { brokerUrl: obj['brokerUrl'] }
      : {}),
    ...(typeof obj['signedInAt'] === 'string' && obj['signedInAt']
      ? { signedInAt: obj['signedInAt'] }
      : {}),
    ...(typeof obj['expiresAt'] === 'string' && obj['expiresAt']
      ? { expiresAt: obj['expiresAt'] }
      : {}),
    ...(identityProvider !== undefined ? { identityProvider } : {}),
    ...(typeof obj['overlayAvailable'] === 'boolean'
      ? { overlayAvailable: obj['overlayAvailable'] }
      : {}),
    ...(typeof obj['overlayIdentity'] === 'string' && obj['overlayIdentity']
      ? { overlayIdentity: obj['overlayIdentity'] }
      : {}),
    ...(typeof obj['overlayNodeStableId'] === 'string' && obj['overlayNodeStableId']
      ? { overlayNodeStableId: obj['overlayNodeStableId'] }
      : {}),
    ...(pendingHeadlessAuth !== undefined ? { pendingHeadlessAuth } : {}),
  };
}

export function sanitizeHostIdentitySummary(
  raw: unknown,
  host?: HostCard,
  trStatus?: HostTransportStatus,
  freshness?: HostFreshnessStatus,
): HostIdentityAndTransportSummary {
  const obj =
    raw && typeof raw === 'object' && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : {};

  const isLocalAttached =
    typeof obj['isLocalAttached'] === 'boolean'
      ? obj['isLocalAttached']
      : typeof freshness?.isLocalAttached === 'boolean'
        ? freshness.isLocalAttached
        : typeof trStatus?.isLocalAttached === 'boolean'
          ? trStatus.isLocalAttached
          : undefined;
  const probeTimedOut =
    typeof obj['probeTimedOut'] === 'boolean'
      ? obj['probeTimedOut']
      : typeof freshness?.probeTimedOut === 'boolean'
        ? freshness.probeTimedOut
        : typeof trStatus?.probeTimedOut === 'boolean'
          ? trStatus.probeTimedOut
          : undefined;
  const lastSeenAt =
    typeof obj['lastSeenAt'] === 'string' && obj['lastSeenAt'].trim()
      ? obj['lastSeenAt'].trim()
      : typeof freshness?.lastSeenAt === 'string' && freshness.lastSeenAt.trim()
        ? freshness.lastSeenAt.trim()
        : typeof trStatus?.lastSeenAt === 'string' && trStatus.lastSeenAt.trim()
          ? trStatus.lastSeenAt.trim()
          : undefined;
  const cardIssuedAt =
    typeof obj['cardIssuedAt'] === 'string' && obj['cardIssuedAt'].trim()
      ? obj['cardIssuedAt'].trim()
      : typeof freshness?.cardIssuedAt === 'string' && freshness.cardIssuedAt.trim()
        ? freshness.cardIssuedAt.trim()
        : typeof trStatus?.cardIssuedAt === 'string' && trStatus.cardIssuedAt.trim()
          ? trStatus.cardIssuedAt.trim()
          : undefined;

  const activeTransport: TransportKind | null = isTransportKind(obj['activeTransport'])
    ? obj['activeTransport']
    : obj['activeTransport'] === null
      ? null
      : probeTimedOut === true || freshness?.connected === false
        ? null
        : (trStatus?.activeKind ?? host?.transports?.[0]?.kind ?? null);

  const rawAvailable = Array.isArray(obj['availableTransports'])
    ? obj['availableTransports'].filter(isTransportKind)
    : trStatus?.availableKinds
      ? [...trStatus.availableKinds]
      : (host?.transports ?? []).map((t) => t.kind);
  const availableTransports = [...new Set(rawAvailable)];

  const rawOrder = Array.isArray(obj['transportOrder'])
    ? obj['transportOrder'].filter(isTransportKind)
    : trStatus?.transportOrder
      ? [...trStatus.transportOrder]
      : [...DEFAULT_TRANSPORT_ORDER];
  const transportOrder = rawOrder.length > 0 ? rawOrder : [...DEFAULT_TRANSPORT_ORDER];

  const identityProvider: 'google-oidc-broker' | 'overlay-whois' | 'pinned-key-only' =
    obj['identityProvider'] === 'google-oidc-broker' ||
    obj['identityProvider'] === 'overlay-whois' ||
    obj['identityProvider'] === 'pinned-key-only'
      ? obj['identityProvider']
      : host?.ownerEmail
        ? 'google-oidc-broker'
        : 'pinned-key-only';

  const ownerEmail =
    typeof obj['ownerEmail'] === 'string' && obj['ownerEmail']
      ? obj['ownerEmail']
      : host?.ownerEmail;
  const ownerHd = typeof obj['ownerHd'] === 'string' && obj['ownerHd'] ? obj['ownerHd'] : undefined;
  const overlayNodeStableId =
    typeof obj['overlayNodeStableId'] === 'string' && obj['overlayNodeStableId']
      ? obj['overlayNodeStableId']
      : undefined;
  const autoEnrolledMode =
    obj['autoEnrolledMode'] === 'bridged' || obj['autoEnrolledMode'] === 'sandbox_auto'
      ? obj['autoEnrolledMode']
      : undefined;
  const stepUpRequiredForTurbo =
    typeof obj['stepUpRequiredForTurbo'] === 'boolean'
      ? obj['stepUpRequiredForTurbo']
      : Boolean(
          host?.turboRequiresStepUp === true &&
            host.maxAllowedMode !== 'turbo' &&
            host.unrestrictedTurbo !== true,
        );
  const relayQuotaExhausted =
    obj['relayQuotaExhausted'] === true || trStatus?.relayQuotaExhausted === true;

  return {
    activeTransport,
    availableTransports,
    transportOrder,
    identityProvider,
    ...(ownerEmail !== undefined ? { ownerEmail } : {}),
    ...(ownerHd !== undefined ? { ownerHd } : {}),
    ...(overlayNodeStableId !== undefined ? { overlayNodeStableId } : {}),
    ...(autoEnrolledMode !== undefined ? { autoEnrolledMode } : {}),
    stepUpRequiredForTurbo,
    ...(relayQuotaExhausted ? { relayQuotaExhausted: true } : {}),
    ...(isLocalAttached !== undefined ? { isLocalAttached } : {}),
    ...(probeTimedOut !== undefined ? { probeTimedOut } : {}),
    ...(lastSeenAt !== undefined ? { lastSeenAt } : {}),
    ...(cardIssuedAt !== undefined ? { cardIssuedAt } : {}),
  };
}

function sanitizeHostFreshnessById(raw: unknown): Record<string, HostFreshnessStatus> | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const out: Record<string, HostFreshnessStatus> = {};
  for (const [hostId, value] of Object.entries(raw as Record<string, unknown>)) {
    if (!hostId || !value || typeof value !== 'object' || Array.isArray(value)) continue;
    const obj = value as Record<string, unknown>;
    if (typeof obj['connected'] !== 'boolean') continue;
    const isLocalAttached =
      typeof obj['isLocalAttached'] === 'boolean' ? obj['isLocalAttached'] : undefined;
    const probeTimedOut =
      typeof obj['probeTimedOut'] === 'boolean' ? obj['probeTimedOut'] : undefined;
    const lastSeenAt =
      typeof obj['lastSeenAt'] === 'string' && obj['lastSeenAt'].trim()
        ? obj['lastSeenAt'].trim()
        : undefined;
    const cardIssuedAt =
      typeof obj['cardIssuedAt'] === 'string' && obj['cardIssuedAt'].trim()
        ? obj['cardIssuedAt'].trim()
        : undefined;
    out[hostId] = {
      connected: obj['connected'],
      ...(isLocalAttached !== undefined ? { isLocalAttached } : {}),
      ...(probeTimedOut !== undefined ? { probeTimedOut } : {}),
      ...(lastSeenAt !== undefined ? { lastSeenAt } : {}),
      ...(cardIssuedAt !== undefined ? { cardIssuedAt } : {}),
    };
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

const VALID_HEALTH_KINDS = new Set<AuthHealthWarningKind>([
  'attestation_expiring',
  'attestation_expired',
  'relay_quota_exhausted',
  'transport_degraded',
  'plugin_update_available',
  'local_host_daemon_stopped',
  'broker_version_mismatch',
  'legacy_peer_missing_owner_identity',
  'low_disk_space',
  'competing_auto_rollout_hubs',
  'hub_sync_conflict',
  'firewall_rule_missing',
]);

const VALID_STREAM_ENTRY_TYPES = new Set<SessionStreamEntryType>([
  'turn.delta',
  'turn.tool_call',
  'turn.diff',
  'turn.started',
  'turn.completed',
  'turn.failed',
  'turn.cancelled',
  'approval.requested',
  'approval.resolved',
]);

const VALID_LANDING_STATUSES = new Set<SwarmLandingStatus>([
  'active',
  'patch_ready',
  'branch_pushed',
  'disposed',
  'failed',
]);

const MAX_SIDECAR_STREAM_ENTRIES = 500;

/**
 * Scrubs accidental credential/token substrings before sending read-only telemetry
 * (alerts, swarm summaries, live stream entries) to the Sidecar browser.
 */
// (Implementation lives in ./redact.ts and is re-exported above.)

export function sanitizeSidecarHealthAlerts(raw: unknown): AuthHealthWarning[] {
  if (!Array.isArray(raw)) return [];
  const out: AuthHealthWarning[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const kind = obj['kind'];
    if (typeof kind !== 'string' || !VALID_HEALTH_KINDS.has(kind as AuthHealthWarningKind)) {
      continue;
    }
    const severity = obj['severity'] === 'error' ? 'error' : 'warn';
    const message =
      typeof obj['message'] === 'string' && obj['message'].trim()
        ? redactSidecarText(obj['message'])
        : kind;
    const hostId = typeof obj['hostId'] === 'string' && obj['hostId'] ? obj['hostId'] : undefined;
    const expiresAt =
      typeof obj['expiresAt'] === 'string' && obj['expiresAt'] ? obj['expiresAt'] : undefined;
    const daysRemaining =
      typeof obj['daysRemaining'] === 'number' && Number.isFinite(obj['daysRemaining'])
        ? obj['daysRemaining']
        : undefined;
    out.push({
      kind: kind as AuthHealthWarningKind,
      severity,
      ...(hostId !== undefined ? { hostId } : {}),
      ...(expiresAt !== undefined ? { expiresAt } : {}),
      ...(daysRemaining !== undefined ? { daysRemaining } : {}),
      message,
    });
  }
  return out;
}

export function sanitizeSidecarStreamEntries(raw: unknown): SessionStreamEntry[] {
  if (!Array.isArray(raw)) return [];
  const out: SessionStreamEntry[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const type = obj['type'];
    const eventSeq = obj['eventSeq'];
    if (
      typeof type !== 'string' ||
      !VALID_STREAM_ENTRY_TYPES.has(type as SessionStreamEntryType) ||
      typeof eventSeq !== 'number' ||
      !Number.isFinite(eventSeq)
    ) {
      continue;
    }
    const timestamp =
      typeof obj['timestamp'] === 'string' && obj['timestamp']
        ? obj['timestamp']
        : '1970-01-01T00:00:00.000Z';
    const channel =
      obj['channel'] === 'thought' || obj['channel'] === 'message' ? obj['channel'] : undefined;
    const cleanSubagentId =
      typeof obj['subagentId'] === 'string' && obj['subagentId'].trim()
        ? redactSidecarText(obj['subagentId'].trim()).slice(0, 128)
        : undefined;
    const cleanSourceAgent =
      obj['sourceAgent'] === 'subagent' || obj['sourceAgent'] === 'primary'
        ? obj['sourceAgent']
        : cleanSubagentId !== undefined
          ? ('subagent' as const)
          : undefined;
    out.push({
      eventSeq,
      timestamp,
      type: type as SessionStreamEntryType,
      ...(typeof obj['turnId'] === 'string' && obj['turnId'] ? { turnId: obj['turnId'] } : {}),
      ...(channel !== undefined ? { channel } : {}),
      ...(typeof obj['text'] === 'string' ? { text: redactSidecarText(obj['text']) } : {}),
      ...(typeof obj['toolName'] === 'string' && obj['toolName']
        ? { toolName: redactSidecarText(obj['toolName']) }
        : {}),
      ...(typeof obj['toolStatus'] === 'string' && obj['toolStatus']
        ? { toolStatus: redactSidecarText(obj['toolStatus']) }
        : {}),
      ...(cleanSourceAgent !== undefined ? { sourceAgent: cleanSourceAgent } : {}),
      ...(cleanSubagentId !== undefined ? { subagentId: cleanSubagentId } : {}),
      ...(typeof obj['summary'] === 'string' ? { summary: redactSidecarText(obj['summary']) } : {}),
      ...(typeof obj['path'] === 'string' && obj['path']
        ? { path: redactSidecarText(obj['path']) }
        : {}),
      ...(typeof obj['diff'] === 'string' ? { diff: redactSidecarText(obj['diff']) } : {}),
    });
  }
  return out.length > MAX_SIDECAR_STREAM_ENTRIES
    ? out.slice(out.length - MAX_SIDECAR_STREAM_ENTRIES)
    : out;
}

function sanitizeSidecarSwarmWorker(raw: unknown): SwarmWorkstreamWorker | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const workerName = typeof obj['workerName'] === 'string' ? obj['workerName'].trim() : '';
  if (!workerName) return null;
  const location = obj['location'] === 'local' ? 'local' : 'remote';
  const rawStatus = obj['status'];
  const status: SwarmWorkstreamWorker['status'] =
    rawStatus === 'working' ||
    rawStatus === 'waiting' ||
    rawStatus === 'needs_input' ||
    rawStatus === 'completed' ||
    rawStatus === 'failed' ||
    rawStatus === 'killed' ||
    rawStatus === 'disposed'
      ? rawStatus
      : 'waiting';
  const rawLanding = obj['landingStatus'];
  const landingStatus: SwarmLandingStatus | undefined =
    typeof rawLanding === 'string' && VALID_LANDING_STATUSES.has(rawLanding as SwarmLandingStatus)
      ? (rawLanding as SwarmLandingStatus)
      : rawLanding === 'working'
        ? 'active'
        : undefined;
  const activeTransport = isTransportKind(obj['activeTransport'])
    ? obj['activeTransport']
    : obj['activeTransport'] === null
      ? null
      : undefined;
  const rawEphemeral = obj['ephemeralBranch'];
  const ephemeralBranch =
    rawEphemeral &&
    typeof rawEphemeral === 'object' &&
    !Array.isArray(rawEphemeral) &&
    typeof (rawEphemeral as Record<string, unknown>)['branchName'] === 'string' &&
    typeof (rawEphemeral as Record<string, unknown>)['commitSha'] === 'string' &&
    typeof (rawEphemeral as Record<string, unknown>)['remoteName'] === 'string'
      ? {
          branchName: redactSidecarText(String((rawEphemeral as Record<string, unknown>)['branchName'])),
          commitSha: String((rawEphemeral as Record<string, unknown>)['commitSha']),
          remoteName: redactSidecarText(String((rawEphemeral as Record<string, unknown>)['remoteName'])),
        }
      : undefined;

  const rawLifecycle = obj['lifecycle'];
  const lifecycle =
    rawLifecycle === 'creating' ||
    rawLifecycle === 'running' ||
    rawLifecycle === 'idle' ||
    rawLifecycle === 'needs_input' ||
    rawLifecycle === 'completed' ||
    rawLifecycle === 'failed' ||
    rawLifecycle === 'cancelled' ||
    rawLifecycle === 'disposed' ||
    rawLifecycle === 'disconnected'
      ? rawLifecycle
      : undefined;
  const rawDriverKind = obj['driverKind'];
  const driverKind =
    rawDriverKind === 'agy-acp' ||
    rawDriverKind === 'a2a-v1.0' ||
    rawDriverKind === 'agy-sdk' ||
    rawDriverKind === 'ahp-v1.1'
      ? rawDriverKind
      : undefined;
  const driverProfile =
    typeof obj['driverProfile'] === 'string' && obj['driverProfile'].trim()
      ? redactSidecarText(obj['driverProfile'].trim()).slice(0, 128)
      : undefined;

  return {
    workerName: redactSidecarText(workerName),
    ...(typeof obj['role'] === 'string' && obj['role']
      ? { role: redactSidecarText(obj['role']) }
      : {}),
    location,
    ...(typeof obj['hostId'] === 'string' && obj['hostId'] ? { hostId: obj['hostId'] } : {}),
    ...(typeof obj['hostDisplayName'] === 'string' && obj['hostDisplayName']
      ? { hostDisplayName: redactSidecarText(obj['hostDisplayName']) }
      : {}),
    ownerLabel:
      typeof obj['ownerLabel'] === 'string' && obj['ownerLabel']
        ? redactSidecarText(obj['ownerLabel'])
        : redactSidecarText(workerName),
    ...(typeof obj['sessionId'] === 'string' && obj['sessionId']
      ? { sessionId: obj['sessionId'] }
      : {}),
    ...(typeof obj['conversationId'] === 'string' && obj['conversationId']
      ? { conversationId: obj['conversationId'] }
      : {}),
    ...(typeof obj['threadId'] === 'string' && obj['threadId']
      ? { threadId: obj['threadId'] }
      : {}),
    status,
    ...(lifecycle !== undefined ? { lifecycle } : {}),
    ...(driverKind !== undefined ? { driverKind } : {}),
    ...(driverProfile !== undefined ? { driverProfile } : {}),
    ...(activeTransport !== undefined ? { activeTransport } : {}),
    pendingApprovals:
      typeof obj['pendingApprovals'] === 'number' && Number.isFinite(obj['pendingApprovals'])
        ? Math.max(0, Math.floor(obj['pendingApprovals']))
        : 0,
    ...(obj['landingMode'] === 'patch' || obj['landingMode'] === 'ephemeral_branch'
      ? { landingMode: obj['landingMode'] }
      : {}),
    ...(landingStatus !== undefined ? { landingStatus } : {}),
    ...(typeof obj['worktreeBranch'] === 'string' && obj['worktreeBranch']
      ? { worktreeBranch: redactSidecarText(obj['worktreeBranch']) }
      : {}),
    ...(ephemeralBranch !== undefined ? { ephemeralBranch } : {}),
    ...(typeof obj['updatedAt'] === 'string' && obj['updatedAt']
      ? { updatedAt: obj['updatedAt'] }
      : {}),
  } as SwarmWorkstreamWorker;
}

export function sanitizeSidecarSwarmWorkstreams(raw: unknown): SwarmWorkstreamSnapshot[] {
  if (!Array.isArray(raw)) return [];
  const out: SwarmWorkstreamSnapshot[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const swarmId = typeof obj['swarmId'] === 'string' ? obj['swarmId'].trim() : '';
    if (!swarmId) continue;
    const source: SwarmWorkstreamSnapshot['source'] =
      obj['source'] === 'correlated' ||
      obj['source'] === 'local_only' ||
      obj['source'] === 'remote_only'
        ? obj['source']
        : 'remote_only';
    const councilMode =
      obj['councilMode'] === 'orchestrate' ||
      obj['councilMode'] === 'council-build' ||
      obj['councilMode'] === 'swarm'
        ? obj['councilMode']
        : undefined;

    const workers = Array.isArray(obj['workers'])
      ? obj['workers']
          .map((w) => sanitizeSidecarSwarmWorker(w))
          .filter((w): w is SwarmWorkstreamWorker => w !== null)
      : [];

    const threads: SwarmWorkstreamThread[] = [];
    if (Array.isArray(obj['threads'])) {
      for (const t of obj['threads']) {
        if (!t || typeof t !== 'object' || Array.isArray(t)) continue;
        const tObj = t as Record<string, unknown>;
        const threadId = typeof tObj['threadId'] === 'string' ? tObj['threadId'].trim() : '';
        if (!threadId) continue;
        const rawTStatus = tObj['status'];
        const tStatus: SwarmWorkstreamThread['status'] =
          rawTStatus === 'queued' ||
          rawTStatus === 'active' ||
          rawTStatus === 'blocked' ||
          rawTStatus === 'review' ||
          rawTStatus === 'done' ||
          rawTStatus === 'failed'
            ? rawTStatus
            : 'active';
        const tWorkers = Array.isArray(tObj['workers'])
          ? tObj['workers']
              .map((w) => sanitizeSidecarSwarmWorker(w))
              .filter((w): w is SwarmWorkstreamWorker => w !== null)
          : [];
        threads.push({
          threadId,
          title:
            typeof tObj['title'] === 'string' && tObj['title']
              ? redactSidecarText(tObj['title'])
              : threadId,
          status: tStatus,
          ...(typeof tObj['note'] === 'string' && tObj['note']
            ? { note: redactSidecarText(tObj['note']) }
            : {}),
          workers: tWorkers,
        });
      }
    }

    out.push({
      swarmId,
      title:
        typeof obj['title'] === 'string' && obj['title']
          ? redactSidecarText(obj['title'])
          : swarmId,
      ...(councilMode !== undefined ? { councilMode } : {}),
      source,
      hostCount:
        typeof obj['hostCount'] === 'number' && Number.isFinite(obj['hostCount'])
          ? Math.max(0, Math.floor(obj['hostCount']))
          : 0,
      activeWorkerCount:
        typeof obj['activeWorkerCount'] === 'number' && Number.isFinite(obj['activeWorkerCount'])
          ? Math.max(0, Math.floor(obj['activeWorkerCount']))
          : 0,
      pendingApprovalCount:
        typeof obj['pendingApprovalCount'] === 'number' &&
        Number.isFinite(obj['pendingApprovalCount'])
          ? Math.max(0, Math.floor(obj['pendingApprovalCount']))
          : 0,
      threads,
      workers,
      ...(() => {
        const rawBoard = obj['distributedBoard'];
        if (!rawBoard || typeof rawBoard !== 'object' || Array.isArray(rawBoard)) return {};
        const bObj = rawBoard as Record<string, unknown>;
        const backend: 'broker' | 'overlay' | null =
          bObj['backend'] === 'broker' || bObj['backend'] === 'overlay' ? bObj['backend'] : null;
        const endpointUrl =
          typeof bObj['endpointUrl'] === 'string' && bObj['endpointUrl'].trim()
            ? redactSidecarText(bObj['endpointUrl'].trim())
            : '';
        if (!backend || !endpointUrl) return {};
        const headSeq =
          typeof bObj['headSeq'] === 'number' && Number.isFinite(bObj['headSeq'])
            ? Math.max(0, Math.floor(bObj['headSeq']))
            : 0;
        const posts = Array.isArray(bObj['posts'])
          ? bObj['posts']
              .filter((p): p is Record<string, unknown> => Boolean(p && typeof p === 'object' && !Array.isArray(p)))
              .slice(-100)
              .map((p) => ({
                seq: typeof p['seq'] === 'number' && Number.isFinite(p['seq']) ? Math.max(1, Math.floor(p['seq'])) : 1,
                clientPostId: typeof p['clientPostId'] === 'string' ? redactSidecarText(p['clientPostId']) : '',
                senderHostId: typeof p['senderHostId'] === 'string' ? p['senderHostId'] : '',
                senderWorker: typeof p['senderWorker'] === 'string' ? redactSidecarText(p['senderWorker']) : 'worker',
                channel: typeof p['channel'] === 'string' && p['channel'] ? redactSidecarText(p['channel']) : 'main',
                wakeTargets: Array.isArray(p['wakeTargets'])
                  ? p['wakeTargets']
                      .filter((t): t is string => typeof t === 'string')
                      .slice(0, 16)
                      .map((t) => redactSidecarText(t))
                  : [],
                text: typeof p['text'] === 'string' ? redactSidecarText(p['text']) : '',
                time: typeof p['time'] === 'string' ? p['time'] : '1970-01-01T00:00:00.000Z',
                createdAt: typeof p['createdAt'] === 'string' ? p['createdAt'] : '1970-01-01T00:00:00.000Z',
                backend,
                ...(p['verifiedActor'] === 'human_cli' ||
                p['verifiedActor'] === 'human_mcp_app' ||
                p['verifiedActor'] === 'human_sidecar' ||
                p['verifiedActor'] === 'mcp_agent'
                  ? { verifiedActor: p['verifiedActor'] }
                  : {}),
              }))
          : [];
        return {
          distributedBoard: {
            backend,
            endpointUrl,
            headSeq,
            posts,
          },
        };
      })(),
      ...(() => {
        if (!Array.isArray(obj['localBoardPosts'])) return {};
        const localBoardPosts: SwarmLocalBoardPost[] = obj['localBoardPosts']
          .filter((p): p is Record<string, unknown> => Boolean(p && typeof p === 'object' && !Array.isArray(p)))
          .slice(-200)
          .map((p) => ({
            seq: typeof p['seq'] === 'number' && Number.isFinite(p['seq']) ? Math.max(1, Math.floor(p['seq'])) : 1,
            agent: typeof p['agent'] === 'string' && p['agent'] ? redactSidecarText(p['agent']) : 'agent',
            text: typeof p['text'] === 'string' ? redactSidecarText(p['text']) : '',
            time: typeof p['time'] === 'string' && p['time'] ? p['time'] : '1970-01-01T00:00:00.000Z',
            ...(typeof p['channel'] === 'string' && p['channel'] ? { channel: redactSidecarText(p['channel']) } : {}),
          }));
        return { localBoardPosts };
      })(),
      ...(() => {
        if (!Array.isArray(obj['localChannels'])) return {};
        const localChannels: SwarmLocalChannelSummary[] = obj['localChannels']
          .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === 'object' && !Array.isArray(c)))
          .slice(0, 64)
          .map((c) => ({
            name: typeof c['name'] === 'string' && c['name'] ? redactSidecarText(c['name']) : 'main',
            ...(typeof c['topic'] === 'string' && c['topic'] ? { topic: redactSidecarText(c['topic']) } : {}),
            ...(typeof c['archived'] === 'boolean' ? { archived: c['archived'] } : {}),
            ...(typeof c['memberCount'] === 'number' && Number.isFinite(c['memberCount'])
              ? { memberCount: Math.max(0, Math.floor(c['memberCount'])) }
              : {}),
          }));
        return { localChannels };
      })(),
      ...(() => {
        if (!Array.isArray(obj['delegationEdges'])) return {};
        const delegationEdges: SwarmDelegationEdge[] = obj['delegationEdges']
          .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object' && !Array.isArray(e)))
          .slice(0, 256)
          .map((e): SwarmDelegationEdge => ({
            ...(typeof e['parentSessionId'] === 'string' && e['parentSessionId']
              ? { parentSessionId: e['parentSessionId'] }
              : {}),
            ...(typeof e['parentHostId'] === 'string' && e['parentHostId']
              ? { parentHostId: e['parentHostId'] }
              : {}),
            childSessionId: typeof e['childSessionId'] === 'string' ? e['childSessionId'] : '',
            childHostId: typeof e['childHostId'] === 'string' ? e['childHostId'] : '',
            hopDepth: typeof e['hopDepth'] === 'number' && Number.isFinite(e['hopDepth']) ? Math.max(0, Math.floor(e['hopDepth'])) : 0,
            effectiveMode: (
              e['effectiveMode'] === 'turbo' || e['effectiveMode'] === 'sandbox_auto'
                ? e['effectiveMode']
                : 'bridged'
            ) as PermissionMode,
          }))
          .filter((e) => Boolean(e.childSessionId && e.childHostId));
        return { delegationEdges };
      })(),
      updatedAt:
        typeof obj['updatedAt'] === 'string' && obj['updatedAt']
          ? obj['updatedAt']
          : '1970-01-01T00:00:00.000Z',
    });
  }
  return out;
}

function isUnsupportedHubMethodError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  const code = (err as { code?: unknown })?.code;
  return (
    code === -32601 ||
    /method not found|unknown method|not implemented|unsupported/i.test(msg)
  );
}

/**
 * Projects a Local Hub overview into a strictly redacted read-only Sidecar snapshot
 * carrying safe `authStatus`, `transportSummaryByHostId`, and `healthAlerts` telemetry without secrets.
 */
export function projectRedactedSidecarSnapshot(overview: FleetStateSnapshot): FleetStateSnapshot {
  const hosts = Array.isArray(overview.hosts) ? overview.hosts : [];
  const transportStatus = overview.transportStatus;
  const rawSummaries =
    overview.transportSummaryByHostId && typeof overview.transportSummaryByHostId === 'object'
      ? overview.transportSummaryByHostId
      : {};

  const rawOverview = overview as unknown as Record<string, unknown>;
  const hostFreshnessById = sanitizeHostFreshnessById(rawOverview['hostFreshnessById']);

  const transportSummaryByHostId: Record<string, HostIdentityAndTransportSummary> = {};
  for (const host of hosts) {
    transportSummaryByHostId[host.hostId] = sanitizeHostIdentitySummary(
      rawSummaries[host.hostId],
      host,
      transportStatus?.[host.hostId],
      hostFreshnessById?.[host.hostId],
    );
  }
  for (const [hostId, summary] of Object.entries(rawSummaries)) {
    if (!transportSummaryByHostId[hostId]) {
      transportSummaryByHostId[hostId] = sanitizeHostIdentitySummary(
        summary,
        undefined,
        transportStatus?.[hostId],
        hostFreshnessById?.[hostId],
      );
    }
  }

  const redactedAuth =
    overview.authStatus !== undefined ? redactSidecarAuthStatus(overview.authStatus) : undefined;
  const healthAlerts = sanitizeSidecarHealthAlerts(overview.healthAlerts);
  const swarmWorkstreams =
    overview.swarmWorkstreams !== undefined
      ? sanitizeSidecarSwarmWorkstreams(overview.swarmWorkstreams)
      : undefined;

  const a2aBindingByHostId =
    rawOverview['a2aBindingByHostId'] &&
    typeof rawOverview['a2aBindingByHostId'] === 'object' &&
    !Array.isArray(rawOverview['a2aBindingByHostId'])
      ? rawOverview['a2aBindingByHostId']
      : undefined;
  const agentCardsByHostId =
    rawOverview['agentCardsByHostId'] &&
    typeof rawOverview['agentCardsByHostId'] === 'object' &&
    !Array.isArray(rawOverview['agentCardsByHostId'])
      ? rawOverview['agentCardsByHostId']
      : undefined;
  const hostStatusById =
    rawOverview['hostStatusById'] &&
    typeof rawOverview['hostStatusById'] === 'object' &&
    !Array.isArray(rawOverview['hostStatusById'])
      ? rawOverview['hostStatusById']
      : undefined;

  return redactPayloadValue({
    ...(overview.localHostId !== undefined ? { localHostId: overview.localHostId } : {}),
    ...(overview.localHostCard !== undefined ? { localHostCard: overview.localHostCard } : {}),
    hosts,
    sessions: Array.isArray(overview.sessions) ? overview.sessions : [],
    pendingApprovals: Array.isArray(overview.pendingApprovals) ? overview.pendingApprovals : [],
    cursors: overview.cursors && typeof overview.cursors === 'object' ? overview.cursors : {},
    ...(transportStatus !== undefined ? { transportStatus } : {}),
    transportSummaryByHostId,
    ...(hostFreshnessById !== undefined ? { hostFreshnessById } : {}),
    ...(hostStatusById !== undefined ? { hostStatusById } : {}),
    ...(a2aBindingByHostId !== undefined ? { a2aBindingByHostId } : {}),
    ...(agentCardsByHostId !== undefined ? { agentCardsByHostId } : {}),
    ...(redactedAuth !== undefined
      ? { authStatus: redactedAuth as unknown as FleetStateSnapshot['authStatus'] }
      : {}),
    healthAlerts,
    ...(swarmWorkstreams !== undefined ? { swarmWorkstreams } : {}),
  }) as FleetStateSnapshot;
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  res.writeHead(status, {
    ...BASE_SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    ...extraHeaders,
  });
  res.end(JSON.stringify(redactPayloadValue(body)));
}

const LOCAL_MACHINE_HOSTNAME = hostname().trim().toLowerCase();
const SINGLE_LABEL_HOST_RE = /^[a-z0-9][a-z0-9_-]{0,127}$/;
const SAFE_HOST_CHARS_RE = /^[a-z0-9][a-z0-9._-]{0,253}$/;
const INTERNAL_DOTTED_HOST_SUFFIXES = [
  '.localhost',
  '.plugin',
  '.antigravity',
  '.sidecar',
  '.local',
] as const;
const EXPLICIT_INTERNAL_HOSTS = new Set<string>([
  '127.0.0.1',
  'localhost',
  '[::1]',
  'antigravity-remote.fleet_board',
  'fleet_board.antigravity-remote',
  ...(LOCAL_MACHINE_HOSTNAME ? [LOCAL_MACHINE_HOSTNAME] : []),
]);

function splitHostAndOptionalPort(normalized: string): { readonly host: string; readonly port?: number } | null {
  if (!normalized || /[\s/@\\?#]/.test(normalized)) return null;
  if (normalized.startsWith('[')) {
    const m = /^(\[::1\])(?::(\d{1,5}))?$/.exec(normalized);
    if (!m) return null;
    if (m[2] !== undefined) {
      const p = Number.parseInt(m[2], 10);
      if (!Number.isInteger(p) || p < 1 || p > 65535) return null;
      return { host: m[1]!, port: p };
    }
    return { host: m[1]! };
  }
  const colonIdx = normalized.lastIndexOf(':');
  if (colonIdx === -1) {
    return { host: normalized };
  }
  if (normalized.indexOf(':') !== colonIdx) return null;
  const host = normalized.slice(0, colonIdx);
  const portStr = normalized.slice(colonIdx + 1);
  if (!host || !/^\d{1,5}$/.test(portStr)) return null;
  const p = Number.parseInt(portStr, 10);
  if (!Number.isInteger(p) || p < 1 || p > 65535) return null;
  return { host, port: p };
}

function isAllowedHostHeader(hostHeader: string | undefined, _port: number): boolean {
  if (!hostHeader) return false;
  const normalized = hostHeader.trim().toLowerCase();
  const parsed = splitHostAndOptionalPort(normalized);
  if (!parsed) return false;
  const { host } = parsed;
  if (host.startsWith('.') || host.endsWith('.')) return false;
  if (EXPLICIT_INTERNAL_HOSTS.has(host)) return true;
  if (SINGLE_LABEL_HOST_RE.test(host)) return true;
  if (
    SAFE_HOST_CHARS_RE.test(host) &&
    INTERNAL_DOTTED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix) && host.length > suffix.length)
  ) {
    return true;
  }
  return false;
}

function classifyOriginHeader(
  originHeader: string | undefined,
  _port: number,
): 'none' | 'same_loopback' | 'null' | 'foreign' {
  if (originHeader === undefined) return 'none';
  const trimmed = originHeader.trim().toLowerCase();
  if (!trimmed) return 'none';
  if (trimmed === 'null') return 'null';
  try {
    const parsed = new URL(trimmed);
    if (
      parsed.protocol === 'plugin:' ||
      parsed.protocol === 'vscode-webview:' ||
      parsed.protocol === 'antigravity:'
    ) {
      return 'same_loopback';
    }
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      const host = parsed.hostname.toLowerCase();
      if (
        host === '127.0.0.1' ||
        host === 'localhost' ||
        host === '::1' ||
        host === '[::1]' ||
        host.endsWith('.localhost')
      ) {
        return 'same_loopback';
      }
    }
  } catch {
    // Reject malformed Origin headers as foreign
  }
  return 'foreign';
}

function getHeaderString(req: IncomingMessage, name: string): string | undefined {
  const val = req.headers[name.toLowerCase()];
  if (typeof val === 'string') return val;
  if (Array.isArray(val) && val.length > 0) return val[0];
  return undefined;
}

function isJsonContentType(contentType: string | undefined): boolean {
  if (!contentType) return false;
  const mime = contentType.split(';')[0]?.trim().toLowerCase() ?? '';
  return mime === 'application/json';
}

function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const fail = (status: number, message: string) => {
      if (settled) return;
      settled = true;
      const err = new Error(message) as Error & { statusCode?: number };
      err.statusCode = status;
      rejectPromise(err);
    };

    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_JSON_BODY_BYTES) {
        fail(413, 'Request body exceeds 128 KiB limit.');
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolvePromise({});
        return;
      }
      try {
        const parsed = JSON.parse(raw) as unknown;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const err = new Error('JSON body must be an object.') as Error & { statusCode?: number };
          err.statusCode = 400;
          rejectPromise(err);
          return;
        }
        resolvePromise(parsed as Record<string, unknown>);
      } catch {
        const err = new Error('Malformed JSON request body.') as Error & { statusCode?: number };
        err.statusCode = 400;
        rejectPromise(err);
      }
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      rejectPromise(err);
    });
  });
}

function parseEventIdCursor(eventId: string): { hostId: string; seq: number } | null {
  const idx = eventId.lastIndexOf(':');
  if (idx <= 0) return null;
  const hostId = eventId.slice(0, idx);
  const seq = Number.parseInt(eventId.slice(idx + 1), 10);
  if (!hostId || !Number.isInteger(seq) || seq < 0) return null;
  return { hostId, seq };
}

const MAX_SSE_CLIENTS = 16;
const MAX_SSE_TICKETS = 32;
const SSE_TICKET_TTL_MS = 30_000;
const SIDECAR_PLUGIN_DIR_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const STRIP_PAYLOAD_KEYS = new Set([
  'githubtoken',
  'boottoken',
  'agentboottoken',
  'boardkeyb64u',
  'brokersessionhandle',
  'accesstoken',
  'refreshtoken',
  'idtoken',
  'clientsecret',
  'privatekey',
  'privatekeypem',
  'apikey',
  'csrftoken',
  'uitoken',
  'pairingtoken',
  'leasetoken',
  'password',
  'passwd',
  'secret',
  'authorization',
  'cookie',
]);

function isSafePluginDir(value: string): boolean {
  return SIDECAR_PLUGIN_DIR_RE.test(value) && value !== '.' && value !== '..' && !value.includes('..');
}

function redactPayloadValue(
  value: unknown,
  depth = 0,
  seen: WeakSet<object> = new WeakSet(),
): unknown {
  if (depth >= 12) return '[REDACTED_DEPTH_LIMIT]';
  if (typeof value === 'string') return redactSidecarText(value);
  if (!value || typeof value !== 'object') return value;
  if (seen.has(value)) return '[REDACTED_CYCLE]';
  seen.add(value);
  if (Array.isArray(value)) return value.map((item) => redactPayloadValue(item, depth + 1, seen));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (STRIP_PAYLOAD_KEYS.has(k.toLowerCase())) continue;
    out[k] = redactPayloadValue(v, depth + 1, seen);
  }
  return out;
}

function redactEventEnvelope(event: EventEnvelope): EventEnvelope {
  if (!event.payload || typeof event.payload !== 'object') return event;
  return {
    ...event,
    payload: redactPayloadValue(event.payload),
  };
}

function formatSseFrame(event: EventEnvelope): string {
  // Sanitize single-line SSE header fields against CR/LF injection and scrub secrets in payloads
  const safeId = event.eventId.replace(/[\r\n]+/g, '');
  const safeType = event.type.replace(/[\r\n]+/g, '');
  const safeEvent = redactEventEnvelope(event);
  return `id: ${safeId}\nevent: ${safeType}\ndata: ${JSON.stringify(safeEvent)}\n\n`;
}

function decodeRouteParam(raw: string): string | null {
  try {
    const val = decodeURIComponent(raw).trim();
    if (!val || /[\r\n\0]/.test(val) || val === '.' || val === '..' || val.includes('/') || val.includes('\\')) {
      return null;
    }
    return val;
  } catch {
    return null;
  }
}

function inferSidecarErrorDetails(err: unknown): {
  readonly status: number;
  readonly message: string;
  readonly code?: string | undefined;
} {
  const message = err instanceof Error ? err.message : 'Internal Server Error';
  const explicitStatus = (err as { statusCode?: unknown })?.statusCode;
  const explicitCode =
    typeof (err as { code?: unknown })?.code === 'string'
      ? ((err as { code: string }).code)
      : undefined;
  const prefixMatch = /^([A-Z][A-Z0-9_]{2,}):/.exec(message);
  const code = explicitCode ?? (prefixMatch ? prefixMatch[1] : undefined);

  if (typeof explicitStatus === 'number' && Number.isInteger(explicitStatus) && explicitStatus >= 400) {
    return { status: explicitStatus, message, ...(code ? { code } : {}) };
  }
  if (
    code === 'LOCAL_ONLY_ESCALATION' ||
    code === 'REMOTE_ADMIN_DISABLED' ||
    code === 'TURBO_ADMIN_REQUIRED' ||
    code === 'SELF_REVOKE_FORBIDDEN' ||
    code === 'CANNOT_ORPHAN_HOST' ||
    code === 'FORBIDDEN' ||
    /\b(?:LOCAL_ONLY_ESCALATION|REMOTE_ADMIN_DISABLED|TURBO_ADMIN_REQUIRED|SELF_REVOKE_FORBIDDEN|CANNOT_ORPHAN_HOST|Forbidden:)\b/i.test(message)
  ) {
    return { status: 403, message, ...(code ? { code } : {}) };
  }
  if (code === 'CONFLICT' || code === 'CONFIG_HASH_MISMATCH' || /expectedConfigHash|CONFIG_HASH_MISMATCH|\bCONFLICT:/i.test(message)) {
    return { status: 409, message, ...(code ? { code } : { code: 'CONFIG_HASH_MISMATCH' }) };
  }
  if (code === 'STEER_UNSUPPORTED' || /\bSTEER_UNSUPPORTED\b/.test(message)) {
    return { status: 400, message, code: 'STEER_UNSUPPORTED' };
  }
  if ((err as { name?: string })?.name === 'ZodError' || /\b(?:confirmHostId|confirmDirectSend|confirmTurbo|Invalid |Validation|requires )\b/i.test(message)) {
    return { status: 400, message, ...(code ? { code } : {}) };
  }
  if (isHubUnavailableError(err)) {
    const clean = message.startsWith('Local Hub Daemon')
      ? message
      : `Local Hub Daemon is unavailable (${message}).`;
    return { status: 503, message: clean, code: 'HUB_UNAVAILABLE' };
  }
  if (/Unknown hostId|Unknown session|not found/i.test(message)) {
    return { status: 404, message, ...(code ? { code } : {}) };
  }
  if (isUnsupportedHubMethodError(err)) {
    return { status: 501, message, ...(code ? { code } : {}) };
  }
  return { status: 500, message, ...(code ? { code } : {}) };
}

function normalizeEtagValue(raw: string): string {
  return raw.trim().replace(/^W\//i, '').replace(/^"(.*)"$/, '$1');
}

function filterDeltaEventsSince(
  events: readonly EventEnvelope[],
  sinceRaw: string,
): EventEnvelope[] {
  const trimmed = sinceRaw.trim();
  if (!trimmed) return [];
  if (/^\d+$/.test(trimmed)) {
    const seq = Number.parseInt(trimmed, 10);
    return events.filter((e) => e.eventSeq > seq).map(redactEventEnvelope);
  }
  const cursorMap: Record<string, number> = {};
  if (trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed) as Record<string, unknown>;
      for (const [k, v] of Object.entries(obj)) {
        if (typeof v === 'number' && Number.isFinite(v) && v >= 0) {
          cursorMap[k] = v;
        }
      }
    } catch {
      return [];
    }
  } else {
    for (const part of trimmed.split(',')) {
      const parsed = parseEventIdCursor(part.trim());
      if (parsed) {
        cursorMap[parsed.hostId] = Math.max(cursorMap[parsed.hostId] ?? 0, parsed.seq);
      }
    }
  }
  if (Object.keys(cursorMap).length === 0) return [];
  return events
    .filter((e) => e.eventSeq > (cursorMap[e.hostId] ?? 0))
    .map(redactEventEnvelope);
}

export async function createStandaloneSidecarServer(
  opts: StandaloneSidecarServerOptions,
): Promise<StandaloneSidecarServerHandle> {
  if (!opts.uiToken || opts.uiToken.trim().length < 8) {
    throw new Error('Sidecar server requires a non-empty uiToken (min 8 characters).');
  }

  const uiToken = opts.uiToken;
  const allowNullOrigin = opts.allowNullOrigin ?? true;
  const keepaliveMs = opts.keepaliveMs ?? DEFAULT_KEEPALIVE_MS;
  const pollIntervalMs = opts.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  const staticDir = opts.staticDir ?? __dirname;
  const sidecarConfigDir =
    opts.configDir ?? join(homedir(), '.gemini', 'config', 'antigravity-remote');
  const bookmarksPath = join(sidecarConfigDir, 'desktop-bookmarks.json');
  const preload = resolvePreloadJs(opts.preloadOptions);

  let cachedMirrorMode: DesktopBookmarkMirrorMode = 'off';
  let cachedMirrorModeAt = 0;
  const resolveMirrorMode = async (): Promise<DesktopBookmarkMirrorMode> => {
    const now = Date.now();
    if (now - cachedMirrorModeAt < 5_000) {
      return cachedMirrorMode;
    }
    cachedMirrorModeAt = now;
    if (!opts.bridge.getHubConfig) {
      cachedMirrorMode = 'off';
      return cachedMirrorMode;
    }
    try {
      const cfg = await opts.bridge.getHubConfig();
      const mode = cfg?.config?.mirrorToDesktopConversations;
      cachedMirrorMode = mode === 'swarms' || mode === 'all' ? mode : 'off';
    } catch {
      cachedMirrorMode = 'off';
    }
    return cachedMirrorMode;
  };

  const loadDesktopBookmarks = (): Record<string, DesktopBookmarkRecord> => {
    if (!existsSync(bookmarksPath)) return {};
    try {
      const raw = JSON.parse(readFileSync(bookmarksPath, 'utf8')) as {
        bookmarks?: Record<string, DesktopBookmarkRecord>;
      };
      if (raw && typeof raw === 'object' && raw.bookmarks && typeof raw.bookmarks === 'object') {
        return raw.bookmarks;
      }
      return {};
    } catch {
      return {};
    }
  };

  const saveDesktopBookmark = (key: string, record: DesktopBookmarkRecord): void => {
    mkdirSync(dirname(bookmarksPath), { recursive: true, mode: 0o700 });
    const next = { ...loadDesktopBookmarks(), [key]: record };
    writeFileAtomic(
      bookmarksPath,
      JSON.stringify({ schemaVersion: 1, bookmarks: next }, null, 2) + '\n',
      { ownerOnly: true },
    );
  };

  const bookmarkSyncer = new DesktopBookmarkSyncer({
    getMode: resolveMirrorMode,
    loadBookmarks: loadDesktopBookmarks,
    saveBookmark: saveDesktopBookmark,
    getLsEnv: () => ({
      lsAddress: process.env['ANTIGRAVITY_LS_ADDRESS'],
      csrfToken: process.env['ANTIGRAVITY_CSRF_TOKEN'],
      projectId: process.env['ANTIGRAVITY_PROJECT_ID'],
    }),
  });

  const handleBookmarkMirrorEvent = (event: EventEnvelope): void => {
    const payload =
      event.payload && typeof event.payload === 'object' && !Array.isArray(event.payload)
        ? (event.payload as Record<string, unknown>)
        : {};
    if (event.type === 'host.config_updated' && payload['scope'] === 'hub') {
      cachedMirrorModeAt = 0;
      return;
    }
    if (event.type === 'swarm.board_post' || event.type === 'swarm.local_updated') {
      const swarmId = typeof payload['swarmId'] === 'string' ? payload['swarmId'].trim() : '';
      if (swarmId) {
        const title = typeof payload['title'] === 'string' ? payload['title'].trim() : undefined;
        void bookmarkSyncer.syncForSwarm({ swarmId, title }).catch(() => {});
      }
      return;
    }
    if (event.type === 'session.created' && event.sessionId) {
      const sess =
        payload['session'] && typeof payload['session'] === 'object' && !Array.isArray(payload['session'])
          ? (payload['session'] as Record<string, unknown>)
          : {};
      const workspaceId =
        typeof sess['workspaceId'] === 'string' ? sess['workspaceId'] : undefined;
      void bookmarkSyncer
        .syncForSession({
          hostId: event.hostId,
          sessionId: event.sessionId,
          workspaceId,
          lifecycle: typeof sess['lifecycle'] === 'string' ? sess['lifecycle'] : undefined,
        })
        .catch(() => {});
    }
  };

  const eventBuffer: EventEnvelope[] = [];
  const sseClients = new Set<ServerResponse>();
  const sseTickets = new Map<string, number>();
  const cursors: Record<string, number> = {};
  let boundPort = opts.port ?? 0;
  let closed = false;

  const pruneSseTickets = (nowMs: number) => {
    for (const [tk, exp] of sseTickets) {
      if (exp <= nowMs) {
        sseTickets.delete(tk);
      }
    }
  };

  const consumeSseTicket = (candidate: string): boolean => {
    if (!candidate || candidate.length < 32) return false;
    const nowMs = Date.now();
    pruneSseTickets(nowMs);
    for (const [tk, exp] of sseTickets) {
      if (timingSafeEqualStrings(candidate, tk)) {
        sseTickets.delete(tk);
        return exp > nowMs;
      }
    }
    return false;
  };

  const pushEvent = (event: EventEnvelope) => {
    if (closed) return;
    cursors[event.hostId] = Math.max(cursors[event.hostId] ?? 0, event.eventSeq);
    if (!eventBuffer.some((e) => e.eventId === event.eventId)) {
      eventBuffer.push(event);
      if (eventBuffer.length > MAX_SSE_BUFFER_SIZE) {
        eventBuffer.splice(0, eventBuffer.length - MAX_SSE_BUFFER_SIZE);
      }
    }
    const frame = formatSseFrame(event);
    for (const client of sseClients) {
      if (!client.writableEnded && !client.destroyed) {
        client.write(frame);
      }
    }
    handleBookmarkMirrorEvent(event);
  };

  let lastHubStatus: SidecarHubStatus | null = null;
  const broadcastHubStatus = (status: SidecarHubStatus) => {
    if (closed) return;
    if (lastHubStatus && lastHubStatus.connected === status.connected && lastHubStatus.detail === status.detail) {
      return;
    }
    lastHubStatus = status;
    const frame = formatHubStatusFrame(status);
    for (const sseClient of sseClients) {
      if (!sseClient.writableEnded && !sseClient.destroyed) {
        sseClient.write(frame);
      }
    }
  };

  const unsubscribeHubStatus = opts.bridge.subscribeHubStatus?.((st) => {
    broadcastHubStatus(st);
  });

  const unsubscribeBridge = opts.bridge.subscribeEvents?.((ev) => {
    pushEvent(ev);
  });

  // Optional hub poll loop: disabled/idle while Named-Pipe push subscription is active;
  // stays active when bridge lacks push or push subscription isn't established.
  let pollInFlight = false;
  let pollTimer: ReturnType<typeof setInterval> | null = null;
  let lastSafetyPollAt = Date.now();
  if (pollIntervalMs > 0) {
    pollTimer = setInterval(() => {
      if (closed || pollInFlight || sseClients.size === 0) return;
      if (opts.bridge.isPushSubscribed?.()) {
        const now = Date.now();
        if (now - lastSafetyPollAt < 30_000) return;
        lastSafetyPollAt = now;
      }
      pollInFlight = true;
      void opts.bridge
        .pollEvents({ ...cursors }, 100)
        .then((res) => {
          if (closed) return;
          if (lastHubStatus?.connected === false) {
            broadcastHubStatus({ connected: true, detail: 'Live' });
          }
          for (const ev of res.events ?? []) {
            pushEvent(ev);
          }
          if (res.cursors) {
            for (const [h, seq] of Object.entries(res.cursors)) {
              cursors[h] = Math.max(cursors[h] ?? 0, seq);
            }
          }
        })
        .catch((err) => {
          // Hub daemon may be restarting; surface disconnected status and retry on next tick
          if (!closed && isHubUnavailableError(err)) {
            broadcastHubStatus({ connected: false, detail: 'Hub disconnected — reconnecting...' });
          }
        })
        .finally(() => {
          pollInFlight = false;
        });
    }, pollIntervalMs);
    pollTimer.unref();
  }

  const readStaticAsset = (
    filename: string,
    fallback: string,
  ): string => {
    const filePath = join(staticDir, filename);
    if (existsSync(filePath)) {
      return readFileSync(filePath, 'utf8');
    }
    return fallback;
  };

  const getReplayEvents = async (lastEventId: string): Promise<EventEnvelope[]> => {
    const seen = new Set<string>();
    const merged: EventEnvelope[] = [];
    const append = (ev: EventEnvelope) => {
      if (seen.has(ev.eventId)) return;
      seen.add(ev.eventId);
      merged.push(ev);
    };

    if (opts.bridge.getEventsAfter) {
      const fromBridge = await opts.bridge.getEventsAfter(lastEventId);
      for (const ev of fromBridge) append(ev);
    }

    const exactIdx = eventBuffer.findIndex((e) => e.eventId === lastEventId);
    if (exactIdx >= 0) {
      for (let i = exactIdx + 1; i < eventBuffer.length; i += 1) {
        append(eventBuffer[i]!);
      }
    } else {
      const parsed = parseEventIdCursor(lastEventId);
      if (parsed) {
        for (const ev of eventBuffer) {
          if (ev.hostId === parsed.hostId && ev.eventSeq > parsed.seq) {
            append(ev);
          }
        }
      }
    }

    return merged;
  };

  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase();
      const url = new URL(req.url ?? '/', `http://${BIND_HOST}:${boundPort || 80}`);
      const pathname = url.pathname;

      // 1. Strict Host header allowlist (blocks DNS rebinding)
      const rawHostHeader = getHeaderString(req, 'host');
      if (!isAllowedHostHeader(rawHostHeader, boundPort)) {
        console.warn(
          '[fleet_board] rejected Host header:',
          redactSidecarText((rawHostHeader ?? '<missing>').slice(0, 128)),
        );
        sendJson(res, 403, { error: 'Forbidden: invalid Host header.' });
        return;
      }

      // 2. Strict Origin header check (NEVER emits wildcard CORS!)
      const originClass = classifyOriginHeader(getHeaderString(req, 'origin'), boundPort);
      if (originClass === 'foreign') {
        sendJson(res, 403, { error: 'Forbidden: cross-origin requests are rejected.' });
        return;
      }

      // 3. Static web UI routes (served with strict CSP)
      if (
        pathname === '/' ||
        pathname === '/preload.js' ||
        pathname === '/app.js' ||
        pathname === '/styles.css'
      ) {
        if (method !== 'GET') {
          sendJson(res, 405, { error: 'Method Not Allowed' });
          return;
        }
        const staticHeaders = {
          ...BASE_SECURITY_HEADERS,
          'Content-Security-Policy': SIDECAR_CSP,
        };
        if (pathname === '/') {
          res.writeHead(200, { ...staticHeaders, 'Content-Type': 'text/html; charset=utf-8' });
          res.end(readStaticAsset('index.html', FALLBACK_INDEX_HTML));
          return;
        }
        if (pathname === '/preload.js') {
          res.writeHead(200, {
            ...staticHeaders,
            'Content-Type': 'application/javascript; charset=utf-8',
          });
          res.end(preload.source);
          return;
        }
        if (pathname === '/app.js') {
          res.writeHead(200, {
            ...staticHeaders,
            'Content-Type': 'application/javascript; charset=utf-8',
          });
          res.end(readStaticAsset('app.js', '/* sidecar frontend bundle not built yet */'));
          return;
        }
        res.writeHead(200, { ...staticHeaders, 'Content-Type': 'text/css; charset=utf-8' });
        res.end(readStaticAsset('styles.css', ''));
        return;
      }

      // 4. API & SSE routes: authenticate with timingSafeEqual
      if (pathname.startsWith('/api/')) {
        const headerToken = getHeaderString(req, 'x-sidecar-token') ?? '';
        const ticketParam = url.searchParams.get('ticket') ?? '';
        const isEventsSse = pathname === '/api/events' && method === 'GET';
        const authenticated =
          (Boolean(headerToken) && timingSafeEqualStrings(headerToken, uiToken)) ||
          (isEventsSse && Boolean(ticketParam) && consumeSseTicket(ticketParam));
        if (!authenticated) {
          sendJson(res, 401, { error: 'Unauthorized: invalid or missing sidecar token.' });
          return;
        }

        // Enforce `Origin: null` policy AFTER token authentication
        if (originClass === 'null' && !allowNullOrigin) {
          sendJson(res, 403, { error: 'Forbidden: null Origin is disabled.' });
          return;
        }

        if (pathname === '/api/events/ticket') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          const nowMs = Date.now();
          pruneSseTickets(nowMs);
          if (sseTickets.size >= MAX_SSE_TICKETS) {
            sendJson(res, 429, { error: 'Too many active SSE tickets; retry shortly.' });
            return;
          }
          const ticket = randomBytes(32).toString('hex');
          const expiresAtMs = nowMs + SSE_TICKET_TTL_MS;
          sseTickets.set(ticket, expiresAtMs);
          sendJson(res, 200, {
            ticket,
            expiresAt: new Date(expiresAtMs).toISOString(),
          });
          return;
        }

        // GET /api/snapshot & GET /api/state (redacted fleet snapshot + SHA-256 ETag + ?since= delta)
        if (pathname === '/api/snapshot' || pathname === '/api/state') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          const includeOffline = url.searchParams.get('includeOffline') !== 'false';
          let overview = await opts.bridge.getOverview({ includeOffline });
          if (overview.healthAlerts === undefined && opts.bridge.getHealthAlerts) {
            try {
              const healthRes = await opts.bridge.getHealthAlerts();
              overview = { ...overview, healthAlerts: healthRes.alerts };
            } catch (err) {
              if (!isUnsupportedHubMethodError(err)) {
                // Non-fatal: still return overview with empty healthAlerts
              }
            }
          }
          const snapshot = projectRedactedSidecarSnapshot(overview);
          const etagHash = createHash('sha256')
            .update(JSON.stringify(snapshot))
            .digest('hex')
            .slice(0, 32);
          const etag = `"${etagHash}"`;

          const sinceParam = url.searchParams.get('since');
          const deltaEvents =
            sinceParam !== null ? filterDeltaEventsSince(eventBuffer, sinceParam) : [];

          const clientEtagRaw =
            getHeaderString(req, 'if-none-match') ?? url.searchParams.get('etag') ?? '';
          if (
            clientEtagRaw &&
            normalizeEtagValue(clientEtagRaw) === etagHash &&
            deltaEvents.length === 0
          ) {
            res.writeHead(304, {
              ...BASE_SECURITY_HEADERS,
              ETag: etag,
            });
            res.end();
            return;
          }

          if (sinceParam !== null) {
            sendJson(
              res,
              200,
              {
                ...snapshot,
                etag,
                events: deltaEvents,
              },
              { ETag: etag },
            );
            return;
          }

          sendJson(res, 200, snapshot, { ETag: etag });
          return;
        }

        // GET /api/swarm (strictly read-only cross-host Swarm Workstreams)
        if (pathname === '/api/swarm') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          const swarmId = url.searchParams.get('swarmId')?.trim() || undefined;
          const includeDisposedParam = url.searchParams.get('includeDisposed');
          const includeDisposed =
            includeDisposedParam === 'true'
              ? true
              : includeDisposedParam === 'false'
                ? false
                : undefined;
          const includePostsParam = url.searchParams.get('includePosts');
          const includePosts =
            includePostsParam === 'true'
              ? true
              : includePostsParam === 'false'
                ? false
                : undefined;
          const limitRaw = url.searchParams.get('limit');
          const parsedLimit = limitRaw !== null ? Number.parseInt(limitRaw, 10) : NaN;
          const limit =
            Number.isInteger(parsedLimit) && parsedLimit >= 1
              ? Math.min(500, parsedLimit)
              : undefined;
          const offsetRaw = url.searchParams.get('offset');
          const parsedOffset = offsetRaw !== null ? Number.parseInt(offsetRaw, 10) : NaN;
          const offset = Number.isInteger(parsedOffset) && parsedOffset >= 0 ? parsedOffset : undefined;

          if (!opts.bridge.getSwarmWorkstreams) {
            sendJson(res, 200, { swarms: [], updatedAt: new Date().toISOString() });
            return;
          }
          try {
            const swarmRes = await opts.bridge.getSwarmWorkstreams({
              ...(swarmId !== undefined ? { swarmId } : {}),
              ...(includeDisposed !== undefined ? { includeDisposed } : {}),
              ...(includePosts !== undefined ? { includePosts } : {}),
              ...(limit !== undefined ? { limit } : {}),
              ...(offset !== undefined ? { offset } : {}),
            });
            sendJson(res, 200, {
              swarms: sanitizeSidecarSwarmWorkstreams(swarmRes.swarms),
              updatedAt:
                typeof swarmRes.updatedAt === 'string' && swarmRes.updatedAt
                  ? swarmRes.updatedAt
                  : new Date().toISOString(),
              ...(typeof swarmRes.totalCount === 'number' ? { totalCount: swarmRes.totalCount } : {}),
              ...(typeof swarmRes.hasMore === 'boolean' ? { hasMore: swarmRes.hasMore } : {}),
            });
          } catch (err) {
            if (isUnsupportedHubMethodError(err)) {
              sendJson(res, 200, { swarms: [], updatedAt: new Date().toISOString() });
              return;
            }
            throw err;
          }
          return;
        }

        // GET /api/sessions/:id/stream (strictly read-only live session stream entries)
        const sessionStreamMatch = /^\/api\/sessions\/([^/]+)\/stream$/.exec(pathname);
        if (sessionStreamMatch) {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          const sessionId = decodeRouteParam(sessionStreamMatch[1]!);
          if (!sessionId) {
            sendJson(res, 400, { error: 'Invalid sessionId.' });
            return;
          }
          const hostId = url.searchParams.get('hostId')?.trim() || undefined;
          const afterRaw = url.searchParams.get('afterEventSeq');
          const afterParsed = afterRaw !== null ? Number.parseInt(afterRaw, 10) : undefined;
          const afterEventSeq =
            afterParsed !== undefined && Number.isInteger(afterParsed) && afterParsed >= 0
              ? afterParsed
              : undefined;
          const limitRaw = url.searchParams.get('limit');
          const limitParsed = limitRaw !== null ? Number.parseInt(limitRaw, 10) : undefined;
          const limit =
            limitParsed !== undefined && Number.isInteger(limitParsed) && limitParsed > 0
              ? Math.min(limitParsed, MAX_SIDECAR_STREAM_ENTRIES)
              : undefined;

          if (!opts.bridge.getSessionStream) {
            sendJson(res, 200, {
              sessionId,
              ...(hostId !== undefined ? { hostId } : {}),
              entries: [],
              lastEventSeq: afterEventSeq ?? 0,
              truncated: false,
            });
            return;
          }
          try {
            const streamRes = await opts.bridge.getSessionStream({
              sessionId,
              ...(hostId !== undefined ? { hostId } : {}),
              ...(afterEventSeq !== undefined ? { afterEventSeq } : {}),
              ...(limit !== undefined ? { limit } : {}),
            });
            const entries = sanitizeSidecarStreamEntries(streamRes.entries);
            sendJson(res, 200, {
              sessionId: streamRes.sessionId || sessionId,
              ...(streamRes.hostId ?? hostId ? { hostId: streamRes.hostId ?? hostId } : {}),
              entries,
              lastEventSeq:
                typeof streamRes.lastEventSeq === 'number' && Number.isFinite(streamRes.lastEventSeq)
                  ? streamRes.lastEventSeq
                  : (entries[entries.length - 1]?.eventSeq ?? afterEventSeq ?? 0),
              truncated: Boolean(streamRes.truncated),
            });
          } catch (err) {
            if (isUnsupportedHubMethodError(err)) {
              sendJson(res, 200, {
                sessionId,
                ...(hostId !== undefined ? { hostId } : {}),
                entries: [],
                lastEventSeq: afterEventSeq ?? 0,
                truncated: false,
              });
              return;
            }
            throw err;
          }
          return;
        }

        // GET /api/audit
        if (pathname === '/api/audit') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          const hostId = url.searchParams.get('hostId') || undefined;
          const limitRaw = url.searchParams.get('limit');
          const limit = limitRaw ? Number.parseInt(limitRaw, 10) : undefined;
          const entries = await opts.bridge.readAuditTail({
            ...(hostId ? { hostId } : {}),
            ...(limit && Number.isInteger(limit) && limit > 0 ? { limit: Math.min(limit, 500) } : {}),
          });
          sendJson(res, 200, entries);
          return;
        }

        // GET /api/events (Live SSE stream with Last-Event-ID replay + 15s keepalive)
        if (pathname === '/api/events') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (sseClients.size >= MAX_SSE_CLIENTS) {
            sendJson(res, 429, { error: 'Too many active SSE streams.' });
            return;
          }

          res.writeHead(200, {
            'Content-Type': 'text/event-stream; charset=utf-8',
            'Cache-Control': 'no-cache, no-transform',
            Connection: 'keep-alive',
            'X-Accel-Buffering': 'no',
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer',
          });
          res.flushHeaders?.();
          res.write('retry: 3000\n: connected\n\n');
          const initialHubStatus = lastHubStatus ?? opts.bridge.getHubStatus?.() ?? null;
          if (initialHubStatus && initialHubStatus.connected === false) {
            res.write(formatHubStatusFrame(initialHubStatus));
          }

          const lastEventId =
            getHeaderString(req, 'last-event-id')?.trim() ||
            url.searchParams.get('lastEventId')?.trim() ||
            '';

          if (lastEventId) {
            const replayed = await getReplayEvents(lastEventId);
            for (const ev of replayed) {
              if (res.writableEnded || res.destroyed) break;
              res.write(formatSseFrame(ev));
            }
          }

          if (res.writableEnded || res.destroyed) return;
          sseClients.add(res);

          const kaTimer = setInterval(() => {
            if (res.writableEnded || res.destroyed) {
              clearInterval(kaTimer);
              sseClients.delete(res);
              return;
            }
            res.write(': keepalive\n\n');
          }, keepaliveMs);
          kaTimer.unref();

          const cleanup = () => {
            clearInterval(kaTimer);
            sseClients.delete(res);
          };
          req.on('close', cleanup);
          res.on('close', cleanup);
          return;
        }

        // POST /api/actions/*
        if (pathname.startsWith('/api/actions/')) {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }

          const body = await readJsonBody(req);

          if (pathname === '/api/actions/resolve-approval') {
            const hostId = typeof body['hostId'] === 'string' ? body['hostId'].trim() : '';
            const sessionId = typeof body['sessionId'] === 'string' ? body['sessionId'].trim() : '';
            const approvalId =
              typeof body['approvalId'] === 'string' ? body['approvalId'].trim() : '';
            const decision = body['decision'];
            if (
              !hostId ||
              !sessionId ||
              !approvalId ||
              (decision !== 'approve' && decision !== 'deny')
            ) {
              sendJson(res, 400, {
                error: 'Invalid resolve-approval payload (hostId, sessionId, approvalId, decision required).',
              });
              return;
            }
            const optionId =
              typeof body['optionId'] === 'string' && body['optionId'].trim()
                ? body['optionId'].trim()
                : undefined;
            const answerText =
              typeof body['answerText'] === 'string' ? body['answerText'] : undefined;
            const reason = typeof body['reason'] === 'string' ? body['reason'] : undefined;

            const result = await opts.bridge.resolveApproval({
              hostId,
              sessionId,
              approvalId,
              decision,
              ...(optionId !== undefined ? { optionId } : {}),
              ...(answerText !== undefined ? { answerText } : {}),
              ...(reason !== undefined ? { reason } : {}),
              actor: 'human_sidecar',
            });
            sendJson(res, 200, result);
            return;
          }

          if (pathname === '/api/actions/cancel-turn') {
            const hostId = typeof body['hostId'] === 'string' ? body['hostId'].trim() : '';
            const sessionId = typeof body['sessionId'] === 'string' ? body['sessionId'].trim() : '';
            if (!hostId || !sessionId) {
              sendJson(res, 400, { error: 'Invalid cancel-turn payload (hostId, sessionId required).' });
              return;
            }
            const reason = typeof body['reason'] === 'string' ? body['reason'] : undefined;
            const result = await opts.bridge.cancelTurn({
              hostId,
              sessionId,
              ...(reason !== undefined ? { reason } : {}),
            });
            sendJson(res, 200, result);
            return;
          }

          if (pathname === '/api/actions/dispose-session') {
            const hostId = typeof body['hostId'] === 'string' ? body['hostId'].trim() : '';
            const sessionId = typeof body['sessionId'] === 'string' ? body['sessionId'].trim() : '';
            if (!hostId || !sessionId) {
              sendJson(res, 400, {
                error: 'Invalid dispose-session payload (hostId, sessionId required).',
              });
              return;
            }
            const removeWorktree =
              typeof body['removeWorktree'] === 'boolean' ? body['removeWorktree'] : undefined;
            const result = await opts.bridge.disposeSession({
              hostId,
              sessionId,
              ...(removeWorktree !== undefined ? { removeWorktree } : {}),
            });
            sendJson(res, 200, result);
            return;
          }

          if (pathname === '/api/actions/pair-host') {
            const pairingToken =
              typeof body['pairingToken'] === 'string' ? body['pairingToken'].trim() : '';
            if (!pairingToken) {
              sendJson(res, 400, { error: 'Invalid pair-host payload (pairingToken required).' });
              return;
            }
            const transportKind = isTransportKind(body['transportKind'])
              ? (body['transportKind'] as TransportKind)
              : undefined;
            if (body['transportKind'] !== undefined && transportKind === undefined) {
              sendJson(res, 400, { error: 'Invalid transportKind for pair-host.' });
              return;
            }
            let fallbackTransports:
              | McpToolSchemas['app_pair_host']['input']['fallbackTransports']
              | undefined;
            if (body['fallbackTransports'] !== undefined) {
              const fbParsed = z.array(KnownHostTransportSchema).safeParse(body['fallbackTransports']);
              if (!fbParsed.success) {
                sendJson(res, 400, { error: `Invalid fallbackTransports: ${fbParsed.error.message}` });
                return;
              }
              fallbackTransports = fbParsed.data;
            }
            const defaultMode =
              body['defaultMode'] === 'bridged' ||
              body['defaultMode'] === 'sandbox_auto' ||
              body['defaultMode'] === 'turbo'
                ? (body['defaultMode'] as PermissionMode)
                : undefined;
            const permanent =
              typeof body['permanent'] === 'boolean' ? body['permanent'] : undefined;
            const unlimited =
              typeof body['unlimited'] === 'boolean' ? body['unlimited'] : undefined;
            const confirmTurbo =
              typeof body['confirmTurbo'] === 'boolean' ? body['confirmTurbo'] : undefined;

            const result = await opts.bridge.pairHost({
              pairingToken,
              ...(transportKind !== undefined ? { transportKind } : {}),
              ...(fallbackTransports !== undefined ? { fallbackTransports } : {}),
              ...(defaultMode !== undefined ? { defaultMode } : {}),
              ...(permanent !== undefined ? { permanent } : {}),
              ...(unlimited !== undefined ? { unlimited } : {}),
              ...(confirmTurbo !== undefined ? { confirmTurbo } : {}),
            });
            sendJson(res, 200, result);
            return;
          }

          if (pathname === '/api/actions/manage-lease') {
            const action = body['action'];
            if (action !== 'list' && action !== 'create' && action !== 'revoke') {
              sendJson(res, 400, {
                error: 'Invalid manage-lease payload (action must be list, create, or revoke).',
              });
              return;
            }
            const hostId =
              typeof body['hostId'] === 'string' && body['hostId'].trim()
                ? body['hostId'].trim()
                : undefined;
            const leaseId =
              typeof body['leaseId'] === 'string' && body['leaseId'].trim()
                ? body['leaseId'].trim()
                : undefined;
            const allowedWorkspaces = Array.isArray(body['allowedWorkspaces'])
              ? body['allowedWorkspaces'].filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
              : undefined;
            const maxMode =
              body['maxMode'] === 'bridged' ||
              body['maxMode'] === 'sandbox_auto' ||
              body['maxMode'] === 'turbo'
                ? (body['maxMode'] as PermissionMode)
                : undefined;
            const ttlSec =
              typeof body['ttlSec'] === 'number' && Number.isInteger(body['ttlSec'])
                ? body['ttlSec']
                : undefined;
            const permanent =
              typeof body['permanent'] === 'boolean' ? body['permanent'] : undefined;
            const unlimited =
              typeof body['unlimited'] === 'boolean' ? body['unlimited'] : undefined;
            const confirmTurbo =
              typeof body['confirmTurbo'] === 'boolean' ? body['confirmTurbo'] : undefined;

            if (action === 'create' && maxMode === 'turbo' && confirmTurbo !== true) {
              sendJson(res, 400, {
                error: 'Interactive confirmation (confirmTurbo: true) is required to mint a turbo lease.',
              });
              return;
            }

            const result = await opts.bridge.manageLease({
              action,
              ...(hostId !== undefined ? { hostId } : {}),
              ...(leaseId !== undefined ? { leaseId } : {}),
              ...(allowedWorkspaces !== undefined ? { allowedWorkspaces } : {}),
              ...(maxMode !== undefined ? { maxMode } : {}),
              ...(ttlSec !== undefined ? { ttlSec } : {}),
              ...(permanent !== undefined ? { permanent } : {}),
              ...(unlimited !== undefined ? { unlimited } : {}),
              ...(confirmTurbo !== undefined ? { confirmTurbo } : {}),
            });
            sendJson(res, 200, result);
            return;
          }

          if (pathname === '/api/actions/discover-hosts') {
            if (!opts.bridge.discoverHosts) {
              sendJson(res, 501, { error: 'Host discovery is not supported by this hub bridge.' });
              return;
            }
            const parsed = UiToolInputSchemas.app_discover_hosts.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid discover-hosts payload: ${parsed.error.message}` });
              return;
            }
            sendJson(res, 200, await opts.bridge.discoverHosts(parsed.data));
            return;
          }

          if (pathname === '/api/actions/pair-discovered') {
            if (!opts.bridge.pairDiscoveredHost) {
              sendJson(res, 501, { error: 'Discovered host pairing is not supported by this hub bridge.' });
              return;
            }
            const parsed = UiToolInputSchemas.app_pair_discovered.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid pair-discovered payload: ${parsed.error.message}` });
              return;
            }
            sendJson(res, 200, await opts.bridge.pairDiscoveredHost(parsed.data));
            return;
          }

          if (pathname === '/api/actions/enroll-host') {
            if (!opts.bridge.enrollHost) {
              sendJson(res, 501, { error: 'Host enrollment is not supported by this hub bridge.' });
              return;
            }
            const enrollSchema = z
              .object({
                brokerUrl: z.string().min(1).max(512).optional(),
                displayName: z.string().min(1).max(128).optional(),
                allowedIdentities: z.array(IdentityMatchRuleSchema).optional(),
                transports: z.array(HostTransportDescriptorSchema).optional(),
                autoEnrollMaxMode: AutoEnrollPermissionModeSchema.optional(),
              })
              .strict();
            const parsed = enrollSchema.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid enroll-host payload: ${parsed.error.message}` });
              return;
            }
            sendJson(res, 200, await opts.bridge.enrollHost(parsed.data));
            return;
          }

          if (pathname === '/api/actions/promote-peer') {
            if (!opts.bridge.promotePeerTurbo) {
              sendJson(res, 501, { error: 'Peer Turbo promotion is not supported by this hub bridge.' });
              return;
            }
            const parsed = UiToolInputSchemas.app_promote_peer_turbo.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid promote-peer payload: ${parsed.error.message}` });
              return;
            }
            if (parsed.data.action === 'confirm') {
              if (parsed.data.confirmTurbo !== true) {
                sendJson(res, 400, {
                  error: 'Interactive confirmation (confirmTurbo: true) is required to promote a peer to Turbo.',
                });
                return;
              }
              if (!parsed.data.sasCode || !parsed.data.sasCode.trim()) {
                sendJson(res, 400, { error: 'sasCode is required to confirm Turbo step-up.' });
                return;
              }
            }
            sendJson(
              res,
              200,
              await opts.bridge.promotePeerTurbo({
                ...parsed.data,
                actor: 'human_sidecar',
              }),
            );
            return;
          }

          if (pathname === '/api/actions/revoke-peer') {
            if (!opts.bridge.revokePeer) {
              sendJson(res, 501, { error: 'Peer revocation is not supported by this hub bridge.' });
              return;
            }
            const parsed = UiToolInputSchemas.app_revoke_peer.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid revoke-peer payload: ${parsed.error.message}` });
              return;
            }
            sendJson(res, 200, await opts.bridge.revokePeer(parsed.data));
            return;
          }

          if (pathname === '/api/actions/set-transport-order') {
            if (!opts.bridge.setTransportOrder) {
              sendJson(res, 501, { error: 'Transport order update is not supported by this hub bridge.' });
              return;
            }
            const schema = z
              .object({
                hostId: z.string().min(1).max(128),
                transportOrder: z.union([z.array(TransportKindSchema).min(1).max(8), z.literal('default')]).optional(),
              })
              .strict();
            const parsed = schema.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid set-transport-order payload: ${parsed.error.message}` });
              return;
            }
            sendJson(res, 200, await opts.bridge.setTransportOrder(parsed.data));
            return;
          }

          if (pathname === '/api/actions/update-allowed-identities') {
            if (!opts.bridge.updateAllowedIdentities) {
              sendJson(res, 501, { error: 'Allowed identity management is not supported by this hub bridge.' });
              return;
            }
            const schema = z
              .object({
                hostId: z.string().min(1).max(128).optional(),
                allowedIdentities: z.array(z.string().min(1).max(320)).max(64).optional(),
                addAllowedIdentity: z.string().min(1).max(320).optional(),
                removeAllowedIdentity: z.string().min(1).max(320).optional(),
              })
              .strict();
            const parsed = schema.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, {
                error: `Invalid update-allowed-identities payload: ${parsed.error.message}`,
              });
              return;
            }
            sendJson(res, 200, await opts.bridge.updateAllowedIdentities(parsed.data));
            return;
          }

          if (pathname === '/api/actions/remove-host') {
            if (!opts.bridge.removeHost) {
              sendJson(res, 501, { error: 'Removing hosts is not supported by this hub bridge.' });
              return;
            }
            const hostId = typeof body['hostId'] === 'string' ? body['hostId'].trim() : '';
            if (!hostId) {
              sendJson(res, 400, { error: 'Invalid remove-host payload (hostId required).' });
              return;
            }
            sendJson(res, 200, await opts.bridge.removeHost({ hostId }));
            return;
          }

          if (pathname === '/api/actions/refresh-host-drivers') {
            if (!opts.bridge.listHostDrivers) {
              sendJson(res, 501, { error: 'Refreshing host drivers is not supported by this hub bridge.' });
              return;
            }
            const schema = z
              .object({
                hostId: z.string().min(1).max(128).optional(),
                refresh: z.boolean().optional(),
              })
              .strict();
            const parsed = schema.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, {
                error: `Invalid refresh-host-drivers payload: ${parsed.error.message}`,
              });
              return;
            }
            sendJson(
              res,
              200,
              await opts.bridge.listHostDrivers({
                ...(parsed.data.hostId !== undefined ? { hostId: parsed.data.hostId } : {}),
                refresh: parsed.data.refresh ?? true,
              }),
            );
            return;
          }

          if (pathname === '/api/actions/discover-swarms') {
            if (!opts.bridge.discoverSwarms) {
              sendJson(res, 501, { error: 'Swarm discovery is not supported by this hub bridge.' });
              return;
            }
            const parsed = UiToolInputSchemas.app_discover_swarms.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, {
                error: `Invalid discover-swarms payload: ${parsed.error.message}`,
              });
              return;
            }
            const resSwarms = await opts.bridge.discoverSwarms(parsed.data);
            sendJson(res, 200, {
              swarms: sanitizeSidecarSwarmWorkstreams(resSwarms.swarms),
              discoveredCount: resSwarms.discoveredCount,
              updatedAt: resSwarms.updatedAt,
            });
            return;
          }

          if (pathname === '/api/actions/handoff-chat') {
            const parsed = UiToolInputSchemas.app_handoff_to_chat.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, {
                error: `Invalid handoff-chat payload: ${parsed.error.message}`,
              });
              return;
            }
            const prompt = buildHandoffConversationPrompt({
              title: parsed.data.title,
              summaryText: parsed.data.summaryText,
              hostId: parsed.data.hostId,
              sessionId: parsed.data.sessionId,
              swarmId: parsed.data.swarmId,
            });
            const createFn = opts.ag2Platform?.createAg2Conversation ?? createAg2Conversation;
            const created = await createFn({
              lsAddress: process.env['ANTIGRAVITY_LS_ADDRESS'],
              csrfToken: process.env['ANTIGRAVITY_CSRF_TOKEN'],
              projectId: process.env['ANTIGRAVITY_PROJECT_ID'],
              title: parsed.data.title,
              tags: parsed.data.tags ?? ['antigravity-remote', 'handoff'],
              promptText: prompt,
            });
            sendJson(res, 200, {
              ok: created.ok,
              ...(created.conversationId !== undefined ? { conversationId: created.conversationId } : {}),
              fallbackToHostSendMessage: !created.ok,
              title: created.title,
              prompt,
            });
            return;
          }

          sendJson(res, 404, { error: 'Unknown action endpoint.' });
          return;
        }

        // GET /api/auth/status & POST /api/auth/action (Human Sidecar Auth)
        if (pathname === '/api/auth/status') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!opts.bridge.getAuthStatus) {
            sendJson(res, 501, { error: 'Auth status is not supported by this hub bridge.' });
            return;
          }
          const refreshOverlay = url.searchParams.get('refreshOverlay') === 'true';
          const statusRes = await opts.bridge.getAuthStatus({ refreshOverlay });
          sendJson(res, 200, redactSidecarAuthStatus(statusRes));
          return;
        }

        if (pathname === '/api/auth/action') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.authAction) {
            sendJson(res, 501, { error: 'Auth actions are not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = UiToolInputSchemas.app_auth_action.safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid auth action payload: ${parsed.error.message}` });
            return;
          }
          const result = await opts.bridge.authAction(parsed.data);
          sendJson(res, 200, {
            ...result,
            authStatus: redactSidecarAuthStatus(result.authStatus),
          });
          return;
        }

        // Setup Engine routes: GET /api/setup/status, POST /api/setup/plan, POST /api/setup/apply, GET /api/setup/jobs/:jobId
        if (pathname === '/api/setup/status') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!opts.bridge.getSetupStatus) {
            sendJson(res, 501, { error: 'Setup diagnostics are not supported by this hub bridge.' });
            return;
          }
          const modesRaw = url.searchParams.get('modes');
          const modesList = modesRaw
            ? modesRaw
                .split(',')
                .map((m) => m.trim())
                .filter(Boolean)
            : undefined;
          const parsed = UiToolInputSchemas.app_get_setup_status.safeParse(
            modesList ? { modes: modesList } : {},
          );
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid setup modes parameter: ${parsed.error.message}` });
            return;
          }
          const result = await opts.bridge.getSetupStatus(parsed.data);
          sendJson(res, 200, result);
          return;
        }

        if (pathname === '/api/setup/plan') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.planSetup) {
            sendJson(res, 501, { error: 'Setup planning is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = UiToolInputSchemas.app_plan_setup.safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid setup plan payload: ${parsed.error.message}` });
            return;
          }
          const result = await opts.bridge.planSetup(parsed.data);
          sendJson(res, 200, result);
          return;
        }

        if (pathname === '/api/setup/apply') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.applySetup) {
            sendJson(res, 501, { error: 'Setup execution is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = UiToolInputSchemas.app_apply_setup.safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid setup apply payload: ${parsed.error.message}` });
            return;
          }
          const planHash = parsed.data.planHash ?? parsed.data.confirmPlanHash ?? '';
          try {
            const result = await opts.bridge.applySetup({
              planHash,
              ...(parsed.data.includeAdminElevation !== undefined
                ? { includeAdminElevation: parsed.data.includeAdminElevation }
                : {}),
              ...(parsed.data.confirmTurbo !== undefined
                ? { confirmTurbo: parsed.data.confirmTurbo }
                : {}),
              ...(parsed.data.options !== undefined ? { options: parsed.data.options } : {}),
            });
            sendJson(res, 200, result);
          } catch (err) {
            const msg = err instanceof Error ? err.message : 'Setup execution failed.';
            const status = /planHash|expired|missing/i.test(msg) ? 400 : 500;
            sendJson(res, status, { error: redactSidecarText(msg) });
          }
          return;
        }

        const setupJobMatch = /^\/api\/setup\/jobs\/([^/]+)$/.exec(pathname);
        if (setupJobMatch) {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!opts.bridge.getSetupJob) {
            sendJson(res, 501, { error: 'Setup jobs are not supported by this hub bridge.' });
            return;
          }
          const jobId = decodeRouteParam(setupJobMatch[1]!);
          if (!jobId) {
            sendJson(res, 400, { error: 'Invalid jobId.' });
            return;
          }
          try {
            const result = await opts.bridge.getSetupJob({ jobId });
            sendJson(res, 200, result);
          } catch (err) {
            const msg = err instanceof Error ? err.message : 'Setup job lookup failed.';
            sendJson(res, /not found/i.test(msg) ? 404 : 500, { error: redactSidecarText(msg) });
          }
          return;
        }

        // Update Engine routes: GET /api/updates/status, POST /api/updates/{check,apply,rollback,config}
        if (pathname === '/api/updates/status') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!opts.bridge.getUpdateStatus) {
            sendJson(res, 501, { error: 'Update status is not supported by this hub bridge.' });
            return;
          }
          const result = await opts.bridge.getUpdateStatus();
          sendJson(res, 200, result);
          return;
        }

        if (pathname === '/api/updates/check') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.checkUpdates) {
            sendJson(res, 501, { error: 'Update checks are not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = UiToolInputSchemas.app_check_updates.safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid update check payload: ${parsed.error.message}` });
            return;
          }
          const result = await opts.bridge.checkUpdates(parsed.data);
          sendJson(res, 200, result);
          return;
        }

        if (pathname === '/api/updates/apply') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.applyUpdate) {
            sendJson(res, 501, { error: 'Update apply is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = UiToolInputSchemas.app_apply_update.safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid update apply payload: ${parsed.error.message}` });
            return;
          }
          const result = await opts.bridge.applyUpdate(parsed.data);
          sendJson(res, 200, result);
          return;
        }

        if (pathname === '/api/updates/rollback') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.rollbackUpdate) {
            sendJson(res, 501, { error: 'Update rollback is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = UiToolInputSchemas.app_rollback_update.safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid update rollback payload: ${parsed.error.message}` });
            return;
          }
          const result = await opts.bridge.rollbackUpdate(parsed.data);
          sendJson(res, 200, result);
          return;
        }

        if (pathname === '/api/updates/config') {
          const formatRedactedUpdateStatus = (raw: McpToolSchemas['app_get_update_status']['output']) => {
            const cfg = raw.config;
            const hasGithubToken = Boolean(cfg?.hasCustomToken);
            const { githubToken: _omitGithubToken, ...safeCfg } = (cfg ?? {}) as unknown as Record<
              string,
              unknown
            >;
            return {
              ...raw,
              hasGithubToken,
              config: {
                ...safeCfg,
                hasGithubToken,
                components: {
                  updatePlugin: Boolean(cfg?.updatePlugin),
                  updateHostDaemon: Boolean(cfg?.updateHostDaemon),
                  updateCli: Boolean(cfg?.updateCli),
                },
              },
            };
          };

          if (method === 'GET') {
            if (!opts.bridge.getUpdateStatus) {
              sendJson(res, 501, { error: 'Update status is not supported by this hub bridge.' });
              return;
            }
            const statusRes = await opts.bridge.getUpdateStatus();
            sendJson(res, 200, formatRedactedUpdateStatus(statusRes));
            return;
          }
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.setUpdateConfig) {
            sendJson(res, 501, { error: 'Update config is not supported by this hub bridge.' });
            return;
          }
          const rawBody = await readJsonBody(req);
          const normalizedBody: Record<string, unknown> = { ...rawBody };
          if (
            rawBody['components'] &&
            typeof rawBody['components'] === 'object' &&
            !Array.isArray(rawBody['components'])
          ) {
            const comps = rawBody['components'] as Record<string, unknown>;
            if (typeof comps['updatePlugin'] === 'boolean') {
              normalizedBody['updatePlugin'] = comps['updatePlugin'];
            } else if (typeof comps['plugin'] === 'boolean') {
              normalizedBody['updatePlugin'] = comps['plugin'];
            }
            if (typeof comps['updateHostDaemon'] === 'boolean') {
              normalizedBody['updateHostDaemon'] = comps['updateHostDaemon'];
            } else if (typeof comps['hostDaemon'] === 'boolean') {
              normalizedBody['updateHostDaemon'] = comps['hostDaemon'];
            }
            if (typeof comps['updateCli'] === 'boolean') {
              normalizedBody['updateCli'] = comps['updateCli'];
            } else if (typeof comps['cli'] === 'boolean') {
              normalizedBody['updateCli'] = comps['cli'];
            }
            delete normalizedBody['components'];
          }
          const parsed = UiToolInputSchemas.app_update_config.safeParse(normalizedBody);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid update config payload: ${parsed.error.message}` });
            return;
          }
          const { channel: _ignoredChannel, ...forwardPatch } = parsed.data;
          const result = await opts.bridge.setUpdateConfig(forwardPatch);
          sendJson(res, 200, formatRedactedUpdateStatus(result));
          return;
        }

        // POST/GET /api/updates/fleet-upgrade & GET /api/updates/fleet-upgrade/:jobId
        if (pathname === '/api/updates/fleet-upgrade' || pathname.startsWith('/api/updates/fleet-upgrade/')) {
          if (pathname === '/api/updates/fleet-upgrade' && method === 'POST') {
            if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
              sendJson(res, 415, {
                error: 'Unsupported Media Type: Content-Type must be application/json.',
              });
              return;
            }
            if (!opts.bridge.runFleetUpgrade) {
              sendJson(res, 501, { error: 'Fleet upgrade is not supported by this hub bridge.' });
              return;
            }
            const body = await readJsonBody(req);
            const schema = z
              .object({
                hostIds: z.array(z.string().min(1).max(128)).max(128).optional(),
                dryRun: z.boolean().optional(),
                skipLocal: z.boolean().optional(),
                expectedVersion: z.string().min(1).max(64).optional(),
                sourceHostPath: z.string().min(1).max(1024).optional(),
                sourceCliPath: z.string().min(1).max(1024).optional(),
                sourceInstallerPath: z.string().min(1).max(1024).optional(),
              })
              .strict();
            const parsed = schema.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid fleet-upgrade payload: ${parsed.error.message}` });
              return;
            }
            const job = await opts.bridge.runFleetUpgrade({
              ...parsed.data,
              actor: 'human_sidecar',
            });
            sendJson(res, 200, redactPayloadValue(job));
            return;
          }
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!opts.bridge.getFleetUpgradeStatus) {
            sendJson(res, 501, { error: 'Fleet upgrade status is not supported by this hub bridge.' });
            return;
          }
          const suffix =
            pathname.startsWith('/api/updates/fleet-upgrade/')
              ? decodeRouteParam(pathname.slice('/api/updates/fleet-upgrade/'.length))
              : undefined;
          if (pathname.startsWith('/api/updates/fleet-upgrade/') && !suffix) {
            sendJson(res, 400, { error: 'Invalid fleet-upgrade jobId.' });
            return;
          }
          const jobId = suffix ?? (url.searchParams.get('jobId')?.trim() || undefined);
          const statusRes = await opts.bridge.getFleetUpgradeStatus(jobId ? { jobId } : {});
          sendJson(res, 200, redactPayloadValue(statusRes));
          return;
        }

        // Hub & Known-Host Config routes: GET/POST /api/config/hub, POST /api/config/known-host
        if (pathname === '/api/config/hub') {
          if (method === 'GET') {
            if (!opts.bridge.getHubConfig) {
              sendJson(res, 501, { error: 'Hub config lookup is not supported by this hub bridge.' });
              return;
            }
            sendJson(res, 200, await opts.bridge.getHubConfig());
            return;
          }
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.updateHubConfig) {
            sendJson(res, 501, { error: 'Hub config updates are not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const rawCandidate =
            body['patch'] && typeof body['patch'] === 'object' && !Array.isArray(body['patch'])
              ? { ...(body['patch'] as Record<string, unknown>) }
              : { ...body };
          const clearedFields: Record<string, null> = {};
          for (const key of ['defaultBrokerUrl', 'autoRolloutHubId'] as const) {
            if (rawCandidate[key] === null || rawCandidate[key] === '') {
              delete rawCandidate[key];
              clearedFields[key] = null;
            }
          }
          const parsed = HubConfigPatchSchema.safeParse(rawCandidate);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid hub config patch: ${parsed.error.message}` });
            return;
          }
          sendJson(
            res,
            200,
            await opts.bridge.updateHubConfig({
              patch: { ...parsed.data, ...clearedFields } as unknown as typeof parsed.data,
              actor: 'human_sidecar',
            }),
          );
          return;
        }

        if (pathname === '/api/config/known-host') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.updateKnownHost) {
            sendJson(res, 501, { error: 'Known-host config updates are not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const hostId = typeof body['hostId'] === 'string' ? body['hostId'].trim() : '';
          if (!hostId) {
            sendJson(res, 400, { error: 'hostId is required for known-host update.' });
            return;
          }
          const patchSource =
            body['patch'] && typeof body['patch'] === 'object' && !Array.isArray(body['patch'])
              ? body['patch']
              : Object.fromEntries(
                  Object.entries(body).filter(([k]) => k !== 'hostId' && k !== 'actor'),
                );
          const parsed = KnownHostPatchSchema.safeParse(patchSource);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid known-host patch: ${parsed.error.message}` });
            return;
          }
          sendJson(
            res,
            200,
            await opts.bridge.updateKnownHost({
              hostId,
              patch: parsed.data,
              actor: 'human_sidecar',
            }),
          );
          return;
        }

        // Sovereign Host Config, Admin, Diagnostics, AgentCard, Firewall & Log Tail routes: /api/hosts/:hostId/*
        const hostRouteMatch = /^\/api\/hosts\/([^/]+)\/(config|policy|daemon-config|reload-or-restart|diagnostics|logs|step-up-status|agent-card|reconcile-firewall)$/.exec(pathname);
        if (hostRouteMatch) {
          const hostId = decodeRouteParam(hostRouteMatch[1]!);
          const subroute = hostRouteMatch[2]!;
          if (!hostId) {
            sendJson(res, 400, { error: 'Invalid hostId parameter.' });
            return;
          }

          if (subroute === 'config') {
            if (method !== 'GET') {
              sendJson(res, 405, { error: 'Method Not Allowed' });
              return;
            }
            if (!opts.bridge.getHostConfig) {
              sendJson(res, 501, { error: 'Host config retrieval is not supported by this hub bridge.' });
              return;
            }
            sendJson(res, 200, await opts.bridge.getHostConfig({ hostId }));
            return;
          }

          if (subroute === 'diagnostics') {
            if (method !== 'GET') {
              sendJson(res, 405, { error: 'Method Not Allowed' });
              return;
            }
            if (!opts.bridge.getHostDiagnostics) {
              sendJson(res, 501, { error: 'Host diagnostics are not supported by this hub bridge.' });
              return;
            }
            sendJson(res, 200, redactPayloadValue(await opts.bridge.getHostDiagnostics({ hostId })));
            return;
          }

          if (subroute === 'logs') {
            if (method !== 'GET') {
              sendJson(res, 405, { error: 'Method Not Allowed' });
              return;
            }
            if (!opts.bridge.getHostDaemonLogs) {
              sendJson(res, 501, { error: 'Host daemon logs are not supported by this hub bridge.' });
              return;
            }
            const limitRaw = url.searchParams.get('limit');
            const parsedLimit = limitRaw ? Number.parseInt(limitRaw, 10) : 100;
            const limit = Number.isInteger(parsedLimit)
              ? Math.max(1, Math.min(200, parsedLimit))
              : 100;
            const resLogs = await opts.bridge.getHostDaemonLogs({ hostId, limit });
            sendJson(res, 200, {
              entries: (resLogs.entries ?? []).map((entry) => ({
                ...entry,
                message: redactSidecarText(entry.message ?? ''),
                ...(entry.source ? { source: redactSidecarText(entry.source) } : {}),
                ...(entry.details
                  ? { details: redactPayloadValue(entry.details) as Record<string, unknown> }
                  : {}),
              })),
            });
            return;
          }

          if (subroute === 'step-up-status') {
            if (method !== 'GET') {
              sendJson(res, 405, { error: 'Method Not Allowed' });
              return;
            }
            if (!opts.bridge.getTurboStepUpStatus) {
              sendJson(res, 501, { error: 'Turbo step-up status is not supported by this hub bridge.' });
              return;
            }
            sendJson(res, 200, await opts.bridge.getTurboStepUpStatus({ hostId }));
            return;
          }

          if (subroute === 'agent-card') {
            if (method !== 'GET') {
              sendJson(res, 405, { error: 'Method Not Allowed' });
              return;
            }
            if (!opts.bridge.getAgentCard) {
              sendJson(res, 501, { error: 'AgentCard retrieval is not supported by this hub bridge.' });
              return;
            }
            const refreshParam = url.searchParams.get('refresh');
            const refresh = refreshParam === 'true' ? true : undefined;
            sendJson(
              res,
              200,
              await opts.bridge.getAgentCard({
                hostId,
                ...(refresh !== undefined ? { refresh } : {}),
              }),
            );
            return;
          }

          // Mutating host admin routes strictly require POST + application/json + actor: 'human_sidecar'
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          const body = await readJsonBody(req);

          if (subroute === 'policy') {
            if (!opts.bridge.updateHostPolicy) {
              sendJson(res, 501, { error: 'Host policy updates are not supported by this hub bridge.' });
              return;
            }
            const schema = z
              .object({
                patch: HostPolicyPatchSchema,
                confirmHostId: z.string().min(1).max(128).optional(),
                expectedConfigHash: z.string().min(8).max(128).optional(),
              })
              .strict();
            const parsed = schema.safeParse({
              patch: body['patch'],
              ...(body['confirmHostId'] !== undefined ? { confirmHostId: body['confirmHostId'] } : {}),
              ...(body['expectedConfigHash'] !== undefined ? { expectedConfigHash: body['expectedConfigHash'] } : {}),
            });
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid host policy patch: ${parsed.error.message}` });
              return;
            }
            sendJson(
              res,
              200,
              await opts.bridge.updateHostPolicy({
                hostId,
                patch: parsed.data.patch,
                actor: 'human_sidecar',
                ...(parsed.data.confirmHostId !== undefined ? { confirmHostId: parsed.data.confirmHostId } : {}),
                ...(parsed.data.expectedConfigHash !== undefined
                  ? { expectedConfigHash: parsed.data.expectedConfigHash }
                  : {}),
              }),
            );
            return;
          }

          if (subroute === 'daemon-config') {
            if (!opts.bridge.updateHostDaemonConfig) {
              sendJson(res, 501, { error: 'Host daemon-config updates are not supported by this hub bridge.' });
              return;
            }
            const schema = z
              .object({
                patch: DaemonConfigPatchSchema,
                confirmHostId: z.string().min(1).max(128).optional(),
                expectedConfigHash: z.string().min(8).max(128).optional(),
              })
              .strict();
            const parsed = schema.safeParse({
              patch: body['patch'],
              ...(body['confirmHostId'] !== undefined ? { confirmHostId: body['confirmHostId'] } : {}),
              ...(body['expectedConfigHash'] !== undefined ? { expectedConfigHash: body['expectedConfigHash'] } : {}),
            });
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid daemon-config patch: ${parsed.error.message}` });
              return;
            }
            sendJson(
              res,
              200,
              await opts.bridge.updateHostDaemonConfig({
                hostId,
                patch: parsed.data.patch as DaemonConfigPatch,
                actor: 'human_sidecar',
                ...(parsed.data.confirmHostId !== undefined ? { confirmHostId: parsed.data.confirmHostId } : {}),
                ...(parsed.data.expectedConfigHash !== undefined
                  ? { expectedConfigHash: parsed.data.expectedConfigHash }
                  : {}),
              }),
            );
            return;
          }

          if (subroute === 'reload-or-restart') {
            if (!opts.bridge.reloadOrRestartHost) {
              sendJson(res, 501, { error: 'Host reload/restart is not supported by this hub bridge.' });
              return;
            }
            const parsed = HostReloadOrRestartParamsSchema.safeParse({
              action: body['action'],
              confirmHostId: body['confirmHostId'],
              actor: 'human_sidecar',
            });
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid reload-or-restart payload: ${parsed.error.message}` });
              return;
            }
            if (parsed.data.confirmHostId !== hostId) {
              sendJson(res, 400, {
                error: `confirmHostId ("${parsed.data.confirmHostId}") must exactly match hostId ("${hostId}").`,
              });
              return;
            }
            sendJson(
              res,
              200,
              await opts.bridge.reloadOrRestartHost({
                hostId,
                action: parsed.data.action,
                confirmHostId: parsed.data.confirmHostId,
                actor: 'human_sidecar',
              }),
            );
            return;
          }

          if (subroute === 'reconcile-firewall') {
            if (!opts.bridge.reconcileHostFirewall) {
              sendJson(res, 501, { error: 'Host firewall reconciliation is not supported by this hub bridge.' });
              return;
            }
            const parsed = UiToolInputSchemas.app_reconcile_host_firewall.safeParse({
              ...body,
              hostId,
            });
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid reconcile-firewall payload: ${parsed.error.message}` });
              return;
            }
            sendJson(res, 200, await opts.bridge.reconcileHostFirewall(parsed.data));
            return;
          }
        }

        // Session Cockpit routes: /api/sessions/create & /api/sessions/:sessionId/*
        if (pathname === '/api/sessions/create') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.createSession) {
            sendJson(res, 501, { error: 'Creating sessions is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const candidate = {
            ...body,
            requestId:
              typeof body['requestId'] === 'string' && body['requestId'].trim()
                ? body['requestId'].trim()
                : randomUUID(),
          };
          const parsed = AgentToolInputSchemas.create_remote_session.safeParse(candidate);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid create-session payload: ${parsed.error.message}` });
            return;
          }
          sendJson(
            res,
            200,
            await opts.bridge.createSession({
              ...parsed.data,
              actor: 'human_sidecar',
            }),
          );
          return;
        }

        const resolveSessionTargetHostId = async (
          sessionId: string,
          explicitHostId: string | undefined,
        ): Promise<string | null> => {
          if (explicitHostId && explicitHostId.trim()) return explicitHostId.trim();
          const overview = await opts.bridge.getOverview({ includeOffline: true });
          const match = overview.sessions.find((s) => s.sessionId === sessionId);
          return match?.hostId ?? null;
        };

        const sessionQueueCancelMatch = /^\/api\/sessions\/([^/]+)\/queue\/([^/]+)\/cancel$/.exec(pathname);
        if (sessionQueueCancelMatch) {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.cancelQueuedTurn) {
            sendJson(res, 501, { error: 'Queue turn cancellation is not supported by this hub bridge.' });
            return;
          }
          const sessionId = decodeRouteParam(sessionQueueCancelMatch[1]!);
          const turnId = decodeRouteParam(sessionQueueCancelMatch[2]!);
          if (!sessionId || !turnId) {
            sendJson(res, 400, { error: 'Invalid sessionId or turnId.' });
            return;
          }
          const body = await readJsonBody(req);
          const hostId = await resolveSessionTargetHostId(
            sessionId,
            typeof body['hostId'] === 'string' ? body['hostId'] : url.searchParams.get('hostId') ?? undefined,
          );
          if (!hostId) {
            sendJson(res, 400, { error: 'hostId is required to cancel a queued turn.' });
            return;
          }
          sendJson(
            res,
            200,
            await opts.bridge.cancelQueuedTurn({
              hostId,
              sessionId,
              turnId,
              actor: 'human_sidecar',
            }),
          );
          return;
        }

        const sessionActionMatch = /^\/api\/sessions\/([^/]+)\/(message|fork|control|queue|history|export-patch|push-ephemeral-branch|artifacts)$/.exec(pathname);
        if (sessionActionMatch) {
          const sessionId = decodeRouteParam(sessionActionMatch[1]!);
          const subroute = sessionActionMatch[2]!;
          if (!sessionId) {
            sendJson(res, 400, { error: 'Invalid sessionId parameter.' });
            return;
          }

          if (subroute === 'queue' || subroute === 'history' || subroute === 'artifacts') {
            if (method !== 'GET') {
              sendJson(res, 405, { error: 'Method Not Allowed' });
              return;
            }
            const hostId = await resolveSessionTargetHostId(
              sessionId,
              url.searchParams.get('hostId') ?? undefined,
            );
            if (!hostId) {
              sendJson(res, 400, { error: `hostId is required for /api/sessions/:sessionId/${subroute}.` });
              return;
            }

            if (subroute === 'queue') {
              if (!opts.bridge.getSessionQueue) {
                sendJson(res, 501, { error: 'Session queue inspection is not supported by this hub bridge.' });
                return;
              }
              const queueRes = await opts.bridge.getSessionQueue({ hostId, sessionId });
              sendJson(res, 200, redactPayloadValue(queueRes));
              return;
            }

            if (subroute === 'history') {
              if (!opts.bridge.getSessionHistory) {
                sendJson(res, 501, { error: 'Session history retrieval is not supported by this hub bridge.' });
                return;
              }
              const beforeSeqRaw = url.searchParams.get('beforeSeq');
              const beforeSeq =
                beforeSeqRaw !== null && /^\d+$/.test(beforeSeqRaw)
                  ? Number.parseInt(beforeSeqRaw, 10)
                  : undefined;
              const limitRaw = url.searchParams.get('limit');
              const limitParsed = limitRaw !== null ? Number.parseInt(limitRaw, 10) : undefined;
              const limit =
                limitParsed !== undefined && Number.isInteger(limitParsed) && limitParsed > 0
                  ? Math.min(limitParsed, 500)
                  : undefined;
              const typesRaw = url.searchParams.get('types');
              const types = typesRaw
                ? typesRaw.split(',').map((t) => t.trim()).filter(Boolean)
                : undefined;

              const hist = await opts.bridge.getSessionHistory({
                hostId,
                sessionId,
                ...(beforeSeq !== undefined ? { beforeSeq } : {}),
                ...(limit !== undefined ? { limit } : {}),
                ...(types && types.length > 0 ? { types } : {}),
              });
              sendJson(res, 200, {
                ...hist,
                events: (hist.events ?? []).map((e) => redactPayloadValue(e)),
              });
              return;
            }

            // GET /api/sessions/:sessionId/artifacts
            if (!opts.bridge.fetchArtifact) {
              sendJson(res, 501, { error: 'Artifact fetching is not supported by this hub bridge.' });
              return;
            }
            const relativePath = url.searchParams.get('relativePath')?.trim() ?? '';
            if (
              !relativePath ||
              isAbsolute(relativePath) ||
              relativePath.startsWith('/') ||
              relativePath.startsWith('\\') ||
              /^[A-Za-z]:/.test(relativePath) ||
              relativePath.includes('..') ||
              /[\r\n\0]/.test(relativePath)
            ) {
              sendJson(res, 400, { error: 'Invalid or missing relativePath query parameter.' });
              return;
            }
            const offsetRaw = url.searchParams.get('offset');
            const lengthRaw = url.searchParams.get('length');
            const offset =
              offsetRaw !== null && /^\d+$/.test(offsetRaw) ? Number.parseInt(offsetRaw, 10) : undefined;
            const length =
              lengthRaw !== null && /^\d+$/.test(lengthRaw) ? Number.parseInt(lengthRaw, 10) : undefined;
            const art = await opts.bridge.fetchArtifact({
              hostId,
              sessionId,
              relativePath,
              ...(offset !== undefined ? { offset } : {}),
              ...(length !== undefined ? { length } : {}),
            });
            sendJson(res, 200, {
              ...art,
              ...(typeof art.content === 'string' && art.encoding !== 'base64'
                ? { content: redactSidecarText(art.content) }
                : {}),
            });
            return;
          }

          // Mutating session routes require POST + application/json + actor: 'human_sidecar'
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          const body = await readJsonBody(req);
          const hostId = await resolveSessionTargetHostId(
            sessionId,
            typeof body['hostId'] === 'string' ? body['hostId'] : undefined,
          );
          if (!hostId) {
            sendJson(res, 400, { error: `hostId is required for /api/sessions/:sessionId/${subroute}.` });
            return;
          }

          if (subroute === 'message') {
            if (!opts.bridge.sendMessage) {
              sendJson(res, 501, { error: 'Sending messages is not supported by this hub bridge.' });
              return;
            }
            const schema = z
              .object({
                hostId: z.string().min(1).max(128).optional(),
                message: z.string().min(1).max(131_072),
                mode: z.enum(['queue', 'steer']).optional(),
                requestId: z.string().min(1).max(128).optional(),
              })
              .strict();
            const parsed = schema.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid session message payload: ${parsed.error.message}` });
              return;
            }
            sendJson(
              res,
              200,
              await opts.bridge.sendMessage({
                hostId,
                sessionId,
                message: parsed.data.message,
                requestId: parsed.data.requestId ?? randomUUID(),
                ...(parsed.data.mode !== undefined ? { mode: parsed.data.mode } : {}),
                actor: 'human_sidecar',
              }),
            );
            return;
          }

          if (subroute === 'fork') {
            if (!opts.bridge.createSession) {
              sendJson(res, 501, { error: 'Session forking is not supported by this hub bridge.' });
              return;
            }
            const forkSchema = AgentToolInputSchemas.create_remote_session.partial({
              requestId: true,
              prompt: true,
            });
            const parsed = forkSchema.safeParse({
              ...body,
              hostId,
              forkFromSessionId: sessionId,
            });
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid session fork payload: ${parsed.error.message}` });
              return;
            }
            const promptText =
              typeof parsed.data.prompt === 'string' && parsed.data.prompt.trim().length > 0
                ? parsed.data.prompt
                : 'Continue from forked parent session.';
            sendJson(
              res,
              200,
              await opts.bridge.createSession({
                ...parsed.data,
                hostId,
                forkFromSessionId: sessionId,
                prompt: promptText,
                requestId: parsed.data.requestId ?? randomUUID(),
                actor: 'human_sidecar',
              }),
            );
            return;
          }

          if (subroute === 'control') {
            if (!opts.bridge.updateSessionControl) {
              sendJson(res, 501, { error: 'Session control updates are not supported by this hub bridge.' });
              return;
            }
            const parsed = SessionControlUpdateSchema.safeParse({
              sessionId,
              ...(body['model'] !== undefined ? { model: body['model'] } : {}),
              ...(body['mode'] !== undefined ? { mode: body['mode'] } : {}),
              actor: 'human_sidecar',
            });
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid session control payload: ${parsed.error.message}` });
              return;
            }
            if (parsed.data.model === undefined && parsed.data.mode === undefined) {
              sendJson(res, 400, { error: 'Session control requires at least model or mode.' });
              return;
            }
            sendJson(
              res,
              200,
              await opts.bridge.updateSessionControl({
                hostId,
                sessionId,
                ...(parsed.data.model !== undefined ? { model: parsed.data.model } : {}),
                ...(parsed.data.mode !== undefined ? { mode: parsed.data.mode } : {}),
                actor: 'human_sidecar',
              }),
            );
            return;
          }

          if (subroute === 'export-patch') {
            if (!opts.bridge.exportPatch) {
              sendJson(res, 501, { error: 'Patch export is not supported by this hub bridge.' });
              return;
            }
            const schema = z
              .object({
                hostId: z.string().min(1).max(128).optional(),
                baseRef: z.string().min(1).max(128).optional(),
                maxBytes: z.number().int().min(0).optional(),
              })
              .strict();
            const parsed = schema.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, { error: `Invalid export-patch payload: ${parsed.error.message}` });
              return;
            }
            const patchRes = await opts.bridge.exportPatch({
              hostId,
              sessionId,
              ...(parsed.data.baseRef !== undefined ? { baseRef: parsed.data.baseRef } : {}),
              ...(parsed.data.maxBytes !== undefined ? { maxBytes: parsed.data.maxBytes } : {}),
            });
            sendJson(res, 200, {
              ...patchRes,
              ...(typeof patchRes.patch === 'string' ? { patch: redactSidecarText(patchRes.patch) } : {}),
            });
            return;
          }

          if (subroute === 'push-ephemeral-branch') {
            if (!opts.bridge.pushEphemeralBranch) {
              sendJson(res, 501, { error: 'Ephemeral branch push is not supported by this hub bridge.' });
              return;
            }
            const schema = z
              .object({
                hostId: z.string().min(1).max(128).optional(),
                remoteName: GitRemoteNameSchema.optional(),
                commitMessage: z.string().min(1).max(512).optional(),
              })
              .strict();
            const parsed = schema.safeParse(body);
            if (!parsed.success) {
              sendJson(res, 400, {
                error: `Invalid push-ephemeral-branch payload: ${parsed.error.message}`,
              });
              return;
            }
            sendJson(
              res,
              200,
              await opts.bridge.pushEphemeralBranch({
                hostId,
                sessionId,
                ...(parsed.data.remoteName !== undefined ? { remoteName: parsed.data.remoteName } : {}),
                ...(parsed.data.commitMessage !== undefined
                  ? { commitMessage: parsed.data.commitMessage }
                  : {}),
              }),
            );
            return;
          }
        }

        // Swarm E2EE Board Post: POST /api/swarm/:swarmId/post
        const swarmPostMatch = /^\/api\/swarm\/([^/]+)\/post$/.exec(pathname);
        if (swarmPostMatch) {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.sendMessage) {
            sendJson(res, 501, { error: 'Swarm board posting is not supported by this hub bridge.' });
            return;
          }
          const swarmId = decodeRouteParam(swarmPostMatch[1]!);
          if (!swarmId || !/^[a-zA-Z0-9._-]{1,128}$/.test(swarmId)) {
            sendJson(res, 400, { error: 'Invalid swarmId.' });
            return;
          }
          const body = await readJsonBody(req);
          const rawMessage =
            typeof body['message'] === 'string'
              ? body['message']
              : typeof body['text'] === 'string'
                ? body['text']
                : '';
          const schema = z
            .object({
              channel: z.string().min(1).max(64).optional(),
              mentions: z.array(z.string().min(1).max(64)).max(16).optional(),
              workerName: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,23}$/).optional(),
              requestId: z.string().min(1).max(128).optional(),
            })
            .strict();
          const parsedMeta = schema.safeParse({
            ...(body['channel'] !== undefined ? { channel: body['channel'] } : {}),
            ...(body['mentions'] !== undefined ? { mentions: body['mentions'] } : {}),
            ...(body['workerName'] !== undefined ? { workerName: body['workerName'] } : {}),
            ...(body['requestId'] !== undefined ? { requestId: body['requestId'] } : {}),
          });
          if (!rawMessage.trim() || !parsedMeta.success) {
            sendJson(res, 400, {
              error: parsedMeta.success
                ? 'Swarm board post message must be non-empty.'
                : `Invalid swarm post payload: ${parsedMeta.error.message}`,
            });
            return;
          }
          const result = await opts.bridge.sendMessage({
            requestId: parsedMeta.data.requestId ?? randomUUID(),
            message: rawMessage.trim(),
            swarmBoard: {
              swarmId,
              ...(parsedMeta.data.channel !== undefined ? { channel: parsedMeta.data.channel } : {}),
              ...(parsedMeta.data.mentions !== undefined ? { mentions: parsedMeta.data.mentions } : {}),
              ...(parsedMeta.data.workerName !== undefined
                ? { workerName: parsedMeta.data.workerName }
                : {}),
            },
            actor: 'human_sidecar',
          });
          sendJson(res, 200, result);
          return;
        }

        // Antigravity 2.0 Platform Integration routes: GET /api/ag2/health, POST /api/ag2/{refresh-mcp,nudge-coordinator}
        if (pathname === '/api/ag2/health') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          const pluginDir = url.searchParams.get('pluginDir')?.trim() || undefined;
          if (pluginDir !== undefined && !isSafePluginDir(pluginDir)) {
            sendJson(res, 400, { error: 'Invalid pluginDir query parameter.' });
            return;
          }
          const wsRaw = url.searchParams.getAll('workspaceUris');
          const workspaceUris = wsRaw.length > 0 ? wsRaw.map((u) => u.trim()).filter(Boolean) : undefined;
          const healthFn = opts.ag2Platform?.getAg2Health ?? getAg2Health;
          sendJson(
            res,
            200,
            await healthFn({
              ...(pluginDir ? { pluginDir } : {}),
              ...(workspaceUris && workspaceUris.length > 0 ? { workspaceUris } : {}),
            }),
          );
          return;
        }

        if (pathname === '/api/ag2/refresh-mcp') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          const body = await readJsonBody(req);
          const serverName = typeof body['serverName'] === 'string' ? body['serverName'].trim() : undefined;
          const pluginDir = typeof body['pluginDir'] === 'string' ? body['pluginDir'].trim() : undefined;
          if (pluginDir !== undefined && pluginDir.length > 0 && !isSafePluginDir(pluginDir)) {
            sendJson(res, 400, { error: 'Invalid pluginDir payload field.' });
            return;
          }
          const refreshFn = opts.ag2Platform?.refreshAg2McpServer ?? refreshAg2McpServer;
          sendJson(
            res,
            200,
            await refreshFn({
              ...(serverName ? { serverName } : {}),
              ...(pluginDir ? { pluginDir } : {}),
            }),
          );
          return;
        }

        if (pathname === '/api/ag2/nudge-coordinator') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          const body = await readJsonBody(req);
          const nudgeFn = opts.ag2Platform?.nudgeLocalCoordinator ?? nudgeLocalCoordinator;
          const result = await nudgeFn({
            conversationId: typeof body['conversationId'] === 'string' ? body['conversationId'] : '',
            message: typeof body['message'] === 'string' ? body['message'] : '',
            ...(typeof body['projectId'] === 'string' ? { projectId: body['projectId'] } : {}),
            ...(typeof body['title'] === 'string' ? { title: body['title'] } : {}),
            ...(typeof body['model'] === 'string' ? { model: body['model'] } : {}),
            confirmDirectSend: body['confirmDirectSend'] === true,
            redactText: redactSidecarText,
          });
          sendJson(res, 200, result);
          return;
        }

        // -------------------------------------------------------------------
        // v8.0.0 Local Hub, Sync, Metrics, Remote Hub & Headscale routes
        // -------------------------------------------------------------------
        if (pathname === '/api/hub/diagnostics') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!opts.bridge.getHubDiagnostics) {
            sendJson(res, 501, { error: 'Hub diagnostics are not supported by this hub bridge.' });
            return;
          }
          sendJson(res, 200, await opts.bridge.getHubDiagnostics());
          return;
        }

        if (pathname === '/api/hub/mcp-runtime') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!opts.bridge.getMcpRuntimeStatus) {
            sendJson(res, 501, { error: 'MCP runtime status is not supported by this hub bridge.' });
            return;
          }
          sendJson(res, 200, await opts.bridge.getMcpRuntimeStatus());
          return;
        }

        if (pathname === '/api/hub/logs') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!opts.bridge.getHubLogs) {
            sendJson(res, 501, { error: 'Hub logs are not supported by this hub bridge.' });
            return;
          }
          const linesRaw = url.searchParams.get('lines');
          const parsedLines = linesRaw !== null ? Number.parseInt(linesRaw, 10) : 200;
          const lines = Number.isInteger(parsedLines)
            ? Math.max(1, Math.min(1000, parsedLines))
            : 200;
          const logRes = await opts.bridge.getHubLogs({ lines });
          const rawLines = Array.isArray(logRes['lines']) ? logRes['lines'] : [];
          sendJson(res, 200, {
            ...logRes,
            ok: true,
            lines: rawLines.map((l) => redactSidecarText(String(l))),
          });
          return;
        }

        if (pathname === '/api/hub/lifecycle') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.hubLifecycle) {
            sendJson(res, 501, { error: 'Hub lifecycle control is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = z
            .object({
              action: z.enum(['restart', 'stop']),
              confirm: z.literal(true),
            })
            .strict()
            .safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid hub lifecycle payload: ${parsed.error.message}` });
            return;
          }
          sendJson(res, 200, await opts.bridge.hubLifecycle(parsed.data));
          return;
        }

        if (pathname === '/api/hub/sync') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.hubSyncNow) {
            sendJson(res, 501, { error: 'Hub sync is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = z
            .object({
              force: z.boolean().optional(),
              direction: z.enum(['auto', 'pull', 'push']).optional(),
            })
            .strict()
            .safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid hub sync payload: ${parsed.error.message}` });
            return;
          }
          sendJson(res, 200, await opts.bridge.hubSyncNow(parsed.data));
          return;
        }

        if (pathname === '/api/hub/sync-enabled') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.hubSetSyncEnabled) {
            sendJson(res, 501, { error: 'Hub sync toggle is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = z.object({ enabled: z.boolean() }).strict().safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid sync-enabled payload: ${parsed.error.message}` });
            return;
          }
          sendJson(res, 200, await opts.bridge.hubSetSyncEnabled(parsed.data));
          return;
        }

        if (pathname === '/api/hub/remote-status') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!opts.bridge.getRemoteHubStatus) {
            sendJson(res, 501, { error: 'Remote hub status is not supported by this hub bridge.' });
            return;
          }
          sendJson(res, 200, await opts.bridge.getRemoteHubStatus());
          return;
        }

        if (pathname === '/api/hub/metrics') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!opts.bridge.getHubMetrics) {
            sendJson(res, 501, { error: 'Hub metrics are not supported by this hub bridge.' });
            return;
          }
          const rawRange = url.searchParams.get('range')?.trim() || '24h';
          const rangeParsed = HubMetricsRangeSchema.safeParse(rawRange);
          if (!rangeParsed.success) {
            sendJson(res, 400, { error: 'Invalid range query parameter (expected 1h|24h|7d|14d).' });
            return;
          }
          const sourceId = url.searchParams.get('sourceId')?.trim() || undefined;
          if (sourceId !== undefined && sourceId.length > 64) {
            sendJson(res, 400, { error: 'Invalid sourceId query parameter.' });
            return;
          }
          sendJson(
            res,
            200,
            await opts.bridge.getHubMetrics({
              range: rangeParsed.data,
              ...(sourceId !== undefined ? { sourceId } : {}),
            }),
          );
          return;
        }

        if (pathname === '/api/hub/remote/disconnect') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.remoteRelayDisconnect) {
            sendJson(res, 501, { error: 'Remote relay disconnect is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = RelayDisconnectRequestSchema.safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid relay disconnect payload: ${parsed.error.message}` });
            return;
          }
          sendJson(res, 200, await opts.bridge.remoteRelayDisconnect(parsed.data));
          return;
        }

        const remoteHostDeleteMatch = /^\/api\/hub\/remote\/hosts\/([^/]+)$/.exec(pathname);
        if (remoteHostDeleteMatch) {
          if (method !== 'DELETE') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!opts.bridge.remoteDeregisterHost) {
            sendJson(res, 501, { error: 'Remote host deregistration is not supported by this hub bridge.' });
            return;
          }
          const hostId = decodeRouteParam(remoteHostDeleteMatch[1]!);
          if (!hostId || !/^[a-zA-Z0-9._-]{1,128}$/.test(hostId)) {
            sendJson(res, 400, { error: 'Invalid hostId parameter.' });
            return;
          }
          sendJson(res, 200, await opts.bridge.remoteDeregisterHost({ hostId }));
          return;
        }

        if (pathname === '/api/hub/remote/revocations/remove') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.remoteRemoveRevocation) {
            sendJson(res, 501, { error: 'Remote revocation removal is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = RemoveRevocationRequestSchema.safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid remove-revocation payload: ${parsed.error.message}` });
            return;
          }
          sendJson(res, 200, await opts.bridge.remoteRemoveRevocation(parsed.data));
          return;
        }

        if (pathname === '/api/hub/remote/swarms/prune') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.remotePruneSwarm) {
            sendJson(res, 501, { error: 'Remote swarm prune is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = PruneSwarmRequestSchema.safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid prune-swarm payload: ${parsed.error.message}` });
            return;
          }
          sendJson(res, 200, await opts.bridge.remotePruneSwarm(parsed.data));
          return;
        }

        if (pathname === '/api/hub/headscale/overview') {
          if (method !== 'GET') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!opts.bridge.getHeadscaleOverview) {
            sendJson(res, 501, { error: 'Headscale overview is not supported by this hub bridge.' });
            return;
          }
          sendJson(res, 200, await opts.bridge.getHeadscaleOverview());
          return;
        }

        const hsNodeMatch = /^\/api\/hub\/headscale\/nodes\/([^/]+)\/(expire|delete)$/.exec(pathname);
        if (hsNodeMatch) {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.headscaleNodeAction) {
            sendJson(res, 501, { error: 'Headscale node actions are not supported by this hub bridge.' });
            return;
          }
          const nodeId = decodeRouteParam(hsNodeMatch[1]!);
          const action = hsNodeMatch[2]! as 'expire' | 'delete';
          if (!nodeId || !/^[0-9]{1,20}$/.test(nodeId)) {
            sendJson(res, 400, { error: 'Invalid Headscale nodeId parameter.' });
            return;
          }
          sendJson(res, 200, await opts.bridge.headscaleNodeAction({ nodeId, action }));
          return;
        }

        const hsRouteMatch = /^\/api\/hub\/headscale\/routes\/([^/]+)\/(enable|disable)$/.exec(pathname);
        if (hsRouteMatch) {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.headscaleRouteAction) {
            sendJson(res, 501, { error: 'Headscale route actions are not supported by this hub bridge.' });
            return;
          }
          const routeId = decodeRouteParam(hsRouteMatch[1]!);
          const action = hsRouteMatch[2]! as 'enable' | 'disable';
          if (!routeId || !/^[0-9]{1,20}$/.test(routeId)) {
            sendJson(res, 400, { error: 'Invalid Headscale routeId parameter.' });
            return;
          }
          sendJson(res, 200, await opts.bridge.headscaleRouteAction({ routeId, action }));
          return;
        }

        if (pathname === '/api/hub/headscale/preauthkeys') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.headscaleCreatePreauthKey) {
            sendJson(res, 501, { error: 'Headscale pre-auth key creation is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = HeadscaleCreatePreauthKeyRequestSchema.safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid pre-auth key payload: ${parsed.error.message}` });
            return;
          }
          // Return newly created one-time key verbatim over authenticated loopback with no-store (never redact `preAuthKey.key`).
          const created = await opts.bridge.headscaleCreatePreauthKey(parsed.data);
          res.writeHead(200, {
            ...BASE_SECURITY_HEADERS,
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
          });
          res.end(JSON.stringify(created));
          return;
        }

        if (pathname === '/api/hub/headscale/preauthkeys/expire') {
          if (method !== 'POST') {
            sendJson(res, 405, { error: 'Method Not Allowed' });
            return;
          }
          if (!isJsonContentType(getHeaderString(req, 'content-type'))) {
            sendJson(res, 415, {
              error: 'Unsupported Media Type: Content-Type must be application/json.',
            });
            return;
          }
          if (!opts.bridge.headscaleExpirePreauthKey) {
            sendJson(res, 501, { error: 'Headscale pre-auth key expiry is not supported by this hub bridge.' });
            return;
          }
          const body = await readJsonBody(req);
          const parsed = HeadscaleExpirePreauthKeyRequestSchema.safeParse(body);
          if (!parsed.success) {
            sendJson(res, 400, { error: `Invalid expire pre-auth key payload: ${parsed.error.message}` });
            return;
          }
          sendJson(res, 200, await opts.bridge.headscaleExpirePreauthKey(parsed.data));
          return;
        }
      }

      sendJson(res, 404, { error: 'Not Found' });
    })().catch((err: unknown) => {
      const details = inferSidecarErrorDetails(err);
      if (!res.headersSent) {
        sendJson(res, details.status, {
          error: redactSidecarText(details.message),
          ...(details.code ? { code: details.code } : {}),
        });
      } else if (!res.writableEnded) {
        res.end();
      }
    });
  });

  await new Promise<void>((resolvePromise, rejectPromise) => {
    server.once('error', rejectPromise);
    server.listen(opts.port ?? 0, BIND_HOST, () => {
      server.removeListener('error', rejectPromise);
      const addr = server.address() as AddressInfo;
      boundPort = addr.port;
      resolvePromise();
    });
  });

  return {
    server,
    port: boundPort,
    url: `http://${BIND_HOST}:${boundPort}`,
    pushEvent,
    async close() {
      if (closed) return;
      closed = true;
      if (pollTimer !== null) clearInterval(pollTimer);
      unsubscribeBridge?.();
      unsubscribeHubStatus?.();
      for (const client of sseClients) {
        try {
          client.end();
        } catch {
          // ignore
        }
      }
      sseClients.clear();
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
      await opts.bridge.close?.();
    },
  };
}

export async function startSidecarFromEnv(): Promise<StandaloneSidecarServerHandle> {
  const portRaw = process.env['ANTIGRAVITY_SIDECAR_WEB_PORT'];
  const uiToken = process.env['ANTIGRAVITY_SIDECAR_UI_TOKEN'];
  const port = portRaw ? Number.parseInt(portRaw, 10) : NaN;
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new Error(
      'Missing or invalid ANTIGRAVITY_SIDECAR_WEB_PORT environment variable.',
    );
  }
  if (!uiToken || uiToken.trim().length < 8) {
    throw new Error(
      'Missing or invalid ANTIGRAVITY_SIDECAR_UI_TOKEN environment variable.',
    );
  }

  const bridge = createLocalIpcHubBridge({
    autoStartHub: true,
    expectedVersion: DEFAULT_LOCAL_HUB_VERSION,
    restartOnVersionMismatch: true,
  });
  const handle = await createStandaloneSidecarServer({
    port,
    uiToken,
    bridge,
    staticDir: __dirname,
    allowNullOrigin: true,
    keepaliveMs: DEFAULT_KEEPALIVE_MS,
    pollIntervalMs: DEFAULT_POLL_INTERVAL_MS,
  });
  console.log(`[fleet_board] listening on ${handle.url} (live SSE + signed actions)`);
  return handle;
}

const isMain = (() => {
  const arg1 = process.argv[1];
  if (!arg1) return false;
  const selfPath = resolvePath(__filename);
  const entryPath = resolvePath(arg1);
  return process.platform === 'win32'
    ? selfPath.toLowerCase() === entryPath.toLowerCase()
    : selfPath === entryPath;
})();

if (isMain) {
  startSidecarFromEnv().catch((err) => {
    console.error('[fleet_board] failed to start:', err instanceof Error ? err.message : err);
    process.exit(1);
  });
}
