import type {
  DaemonConfigPatch,
  DaemonLogEntry,
  DriverKind,
  EphemeralBranchResult,
  EventEnvelope,
  FleetUpgradeJobState,
  HostConfigSnapshot,
  HostDiagnosticsSnapshot,
  HostDriverDescriptor,
  HostPolicyPatch,
  HostTransportDescriptor,
  HubConfig,
  HubConfigPatch,
  IdentityMatchRule,
  IsolationMode,
  KnownHostEntry,
  KnownHostPatch,
  LandingMode,
  McpToolSchemas,
  PermissionMode,
  QueuedTurnSummary,
  RemoteEvent,
  SessionControlResult,
  SwarmSessionContext,
} from '@ag-remote/protocol';
import type { FleetStateSnapshot, UpdateConfigPatch, UpdateStatusSnapshot } from '@ag-remote/ui-shared';

export class SidecarHttpError extends Error {
  readonly status: number;
  readonly code?: string | undefined;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = 'SidecarHttpError';
    this.status = status;
    this.code = code;
  }
}

export interface SnapshotDeltaResponse {
  readonly modified: boolean;
  readonly etag?: string | undefined;
  readonly snapshot?: FleetStateSnapshot | undefined;
  readonly events?: readonly EventEnvelope[] | undefined;
}

export interface Ag2HealthResponse {
  readonly available: boolean;
  readonly pluginFound: boolean;
  readonly dir?: string | undefined;
  readonly name?: string | undefined;
  readonly displayName?: string | undefined;
  readonly version?: string | undefined;
  readonly disabled?: boolean | undefined;
  readonly isGlobal?: boolean | undefined;
  readonly customizationUri?: string | undefined;
  readonly mcpServers: readonly { readonly serverName: string; readonly command: string }[];
  readonly sidecars: readonly { readonly sidecarId: string; readonly displayName: string }[];
  readonly drift: {
    readonly staleFiles: readonly string[];
    readonly workspaceVersion?: string | undefined;
    readonly installedVersion?: string | undefined;
    readonly syncRecommended: boolean;
  };
  readonly reason?: string | undefined;
}

interface SidecarFetchGlobal {
  sidecar?: {
    fetch?: (url: string, options?: RequestInit) => Promise<Response>;
  };
}

export async function sidecarRequestJson<T>(
  url: string,
  token: string,
  init: RequestInit = {},
): Promise<T> {
  const headers = new Headers(init.headers ?? {});
  if (token) headers.set('X-Sidecar-Token', token);
  const method = (init.method ?? 'GET').toUpperCase();
  if (method !== 'GET' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const win = typeof window !== 'undefined' ? (window as unknown as SidecarFetchGlobal) : null;
  const res = win?.sidecar?.fetch
    ? await win.sidecar.fetch(url, { ...init, headers })
    : await fetch(url, { ...init, headers });

  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    let code: string | undefined;
    try {
      const errBody = (await res.json()) as { error?: string; code?: string };
      if (errBody?.error) message = errBody.error;
      if (typeof errBody?.code === 'string') code = errBody.code;
    } catch {
      // ignore non-JSON errors
    }
    throw new SidecarHttpError(message, res.status, code);
  }

  return (await res.json()) as T;
}

export interface SidecarCockpitApi {
  fetchSnapshotDelta(etag?: string, since?: string): Promise<SnapshotDeltaResponse>;
  enrollHost(input?: {
    readonly brokerUrl?: string | undefined;
    readonly displayName?: string | undefined;
    readonly allowedIdentities?: readonly IdentityMatchRule[] | undefined;
    readonly transports?: readonly HostTransportDescriptor[] | undefined;
    readonly autoEnrollMaxMode?: 'bridged' | 'sandbox_auto' | undefined;
  }): Promise<{ registered: boolean; hostId: string; brokerUrl?: string; relayEndpoint?: string }>;
  removeHost(hostId: string): Promise<{ removed: boolean; hostId: string }>;
  refreshHostDrivers(hostId?: string): Promise<{ drivers: readonly HostDriverDescriptor[] }>;
  getHubConfig(): Promise<{ config: HubConfig; configPath?: string }>;
  updateHubConfig(patch: HubConfigPatch): Promise<{ ok: boolean; config: HubConfig; updatedFields: string[]; warnings?: string[] }>;
  updateKnownHost(hostId: string, patch: KnownHostPatch): Promise<{ ok: boolean; host: KnownHostEntry; updatedFields: string[] }>;
  getHostConfig(hostId: string): Promise<HostConfigSnapshot>;
  updateHostPolicy(
    hostId: string,
    patch: HostPolicyPatch,
    opts?: { readonly confirmHostId?: string | undefined; readonly expectedConfigHash?: string | undefined },
  ): Promise<{ policy: HostConfigSnapshot['hostPolicy']; hotReloaded: boolean; restartRequired: boolean; diffSummary: string[]; configHash: string }>;
  updateHostDaemonConfig(
    hostId: string,
    patch: DaemonConfigPatch,
    opts?: { readonly confirmHostId?: string | undefined; readonly expectedConfigHash?: string | undefined },
  ): Promise<{ config: Record<string, unknown>; restartRequired: boolean; diffSummary: string[]; configHash: string }>;
  reloadOrRestartHost(
    hostId: string,
    action: 'reload_policy' | 'refresh_drivers' | 'restart_daemon',
    confirmHostId: string,
  ): Promise<{ ok: boolean; action: string; restarted?: boolean; message?: string }>;
  getHostDiagnostics(hostId: string): Promise<HostDiagnosticsSnapshot>;
  getHostDaemonLogs(hostId: string, limit?: number): Promise<{ entries: DaemonLogEntry[] }>;
  getUpdateConfig(): Promise<UpdateStatusSnapshot & { hasGithubToken?: boolean }>;
  setUpdateConfig(patch: UpdateConfigPatch): Promise<UpdateStatusSnapshot & { hasGithubToken?: boolean }>;
  runFleetUpgrade(opts: {
    readonly hostIds?: readonly string[] | undefined;
    readonly canaryHost?: string | undefined;
    readonly dryRun?: boolean | undefined;
    readonly skipLocal?: boolean | undefined;
  }): Promise<FleetUpgradeJobState>;
  getFleetUpgradeStatus(jobId?: string): Promise<{ job: FleetUpgradeJobState | null; recentJobs?: readonly FleetUpgradeJobState[] }>;
  createSession(input: {
    readonly hostId?: string | undefined;
    readonly prompt: string;
    readonly workspaceId?: string | undefined;
    readonly isolationMode?: IsolationMode | undefined;
    readonly requestedMode?: PermissionMode | undefined;
    readonly driverKind?: DriverKind | undefined;
    readonly driverProfile?: string | undefined;
    readonly model?: string | undefined;
    readonly agentName?: string | undefined;
    readonly landingMode?: LandingMode | undefined;
  }): Promise<McpToolSchemas['create_remote_session']['output']>;
  sendSessionMessage(
    sessionId: string,
    input: { readonly hostId?: string | undefined; readonly message: string; readonly mode?: 'queue' | 'steer' | undefined },
  ): Promise<McpToolSchemas['send_remote_message']['output']>;
  forkSession(
    sessionId: string,
    input: {
      readonly hostId?: string | undefined;
      readonly prompt?: string | undefined;
      readonly requestedMode?: PermissionMode | undefined;
      readonly model?: string | undefined;
      readonly isolationMode?: IsolationMode | undefined;
      readonly driverKind?: DriverKind | undefined;
      readonly driverProfile?: string | undefined;
      readonly swarmContext?: SwarmSessionContext | undefined;
    },
  ): Promise<McpToolSchemas['create_remote_session']['output']>;
  updateSessionControl(
    sessionId: string,
    input: { readonly hostId?: string | undefined; readonly model?: string | undefined; readonly mode?: PermissionMode | undefined },
  ): Promise<SessionControlResult>;
  getSessionQueue(sessionId: string, hostId?: string): Promise<{ sessionId: string; queue: QueuedTurnSummary[] }>;
  cancelQueuedTurn(sessionId: string, turnId: string, hostId?: string): Promise<{ sessionId: string; turnId: string; cancelled: boolean }>;
  getSessionHistory(
    sessionId: string,
    opts?: { readonly hostId?: string | undefined; readonly beforeSeq?: number | undefined; readonly limit?: number | undefined; readonly types?: readonly string[] | undefined },
  ): Promise<{ events: RemoteEvent[]; hasMore: boolean; oldestSeq?: number; newestSeq?: number }>;
  exportPatch(sessionId: string, opts?: { readonly hostId?: string | undefined; readonly baseRef?: string | undefined }): Promise<McpToolSchemas['export_remote_patch']['output']>;
  pushEphemeralBranch(sessionId: string, opts?: { readonly hostId?: string | undefined; readonly remoteName?: string | undefined; readonly commitMessage?: string | undefined }): Promise<EphemeralBranchResult>;
  fetchArtifact(sessionId: string, relativePath: string, opts?: { readonly hostId?: string | undefined; readonly offset?: number | undefined; readonly length?: number | undefined }): Promise<McpToolSchemas['fetch_remote_artifact']['output']>;
  postSwarmBoardMessage(
    swarmId: string,
    input: { readonly message: string; readonly channel?: string | undefined; readonly mentions?: readonly string[] | undefined },
  ): Promise<McpToolSchemas['send_remote_message']['output']>;
  getAg2Health(workspaceUris?: readonly string[]): Promise<Ag2HealthResponse>;
  refreshAg2Mcp(serverName?: string): Promise<{ ok: boolean; serverName: string; refreshedAt: string }>;
  nudgeCoordinator(input: {
    readonly conversationId: string;
    readonly message: string;
    readonly title?: string | undefined;
    readonly model?: string | undefined;
    readonly confirmDirectSend: true;
  }): Promise<{ ok: boolean; conversationId: string; deliveredMessage: string; sentAt: string }>;
}

export function createCockpitApi(token: string): SidecarCockpitApi {
  const get = <T>(url: string) => sidecarRequestJson<T>(url, token, { method: 'GET' });
  const post = <T>(url: string, body: unknown) =>
    sidecarRequestJson<T>(url, token, { method: 'POST', body: JSON.stringify(body ?? {}) });

  return {
    async fetchSnapshotDelta(etag?: string, since?: string): Promise<SnapshotDeltaResponse> {
      const params = new URLSearchParams();
      if (etag) params.set('etag', etag);
      if (since !== undefined) params.set('since', since);
      const qs = params.toString();
      const headers = new Headers();
      if (token) headers.set('X-Sidecar-Token', token);
      if (etag) headers.set('If-None-Match', etag);
      const win = typeof window !== 'undefined' ? (window as unknown as SidecarFetchGlobal) : null;
      const url = `/api/snapshot${qs ? `?${qs}` : ''}`;
      const res = win?.sidecar?.fetch
        ? await win.sidecar.fetch(url, { method: 'GET', headers })
        : await fetch(url, { method: 'GET', headers });
      if (res.status === 304) {
        return { modified: false, etag: res.headers.get('ETag') ?? etag };
      }
      if (!res.ok) {
        throw new SidecarHttpError(`Snapshot fetch failed: HTTP ${res.status}`, res.status);
      }
      const nextEtag = res.headers.get('ETag') ?? undefined;
      const body = (await res.json()) as FleetStateSnapshot & { events?: EventEnvelope[]; etag?: string };
      return {
        modified: true,
        etag: nextEtag ?? body.etag,
        snapshot: body,
        events: Array.isArray(body.events) ? body.events : undefined,
      };
    },
    enrollHost: (input = {}) => post('/api/actions/enroll-host', input),
    removeHost: (hostId) => post('/api/actions/remove-host', { hostId }),
    refreshHostDrivers: (hostId) =>
      post('/api/actions/refresh-host-drivers', { ...(hostId ? { hostId } : {}), refresh: true }),
    getHubConfig: () => get('/api/config/hub'),
    updateHubConfig: (patch) => post('/api/config/hub', { patch }),
    updateKnownHost: (hostId, patch) => post('/api/config/known-host', { hostId, patch }),
    getHostConfig: (hostId) => get(`/api/hosts/${encodeURIComponent(hostId)}/config`),
    updateHostPolicy: (hostId, patch, opts = {}) =>
      post(`/api/hosts/${encodeURIComponent(hostId)}/policy`, { patch, ...opts }),
    updateHostDaemonConfig: (hostId, patch, opts = {}) =>
      post(`/api/hosts/${encodeURIComponent(hostId)}/daemon-config`, { patch, ...opts }),
    reloadOrRestartHost: (hostId, action, confirmHostId) =>
      post(`/api/hosts/${encodeURIComponent(hostId)}/reload-or-restart`, { action, confirmHostId }),
    getHostDiagnostics: (hostId) => get(`/api/hosts/${encodeURIComponent(hostId)}/diagnostics`),
    getHostDaemonLogs: (hostId, limit = 100) =>
      get(`/api/hosts/${encodeURIComponent(hostId)}/logs?limit=${limit}`),
    getUpdateConfig: () => get('/api/updates/config'),
    setUpdateConfig: (patch) => post('/api/updates/config', patch),
    runFleetUpgrade: (opts) => post('/api/updates/fleet-upgrade', opts),
    getFleetUpgradeStatus: (jobId) =>
      get(jobId ? `/api/updates/fleet-upgrade/${encodeURIComponent(jobId)}` : '/api/updates/fleet-upgrade'),
    createSession: (input) => post('/api/sessions/create', input),
    sendSessionMessage: (sessionId, input) =>
      post(`/api/sessions/${encodeURIComponent(sessionId)}/message`, input),
    forkSession: (sessionId, input) =>
      post(`/api/sessions/${encodeURIComponent(sessionId)}/fork`, input),
    updateSessionControl: (sessionId, input) =>
      post(`/api/sessions/${encodeURIComponent(sessionId)}/control`, input),
    getSessionQueue: (sessionId, hostId) => {
      const qs = hostId ? `?hostId=${encodeURIComponent(hostId)}` : '';
      return get(`/api/sessions/${encodeURIComponent(sessionId)}/queue${qs}`);
    },
    cancelQueuedTurn: (sessionId, turnId, hostId) =>
      post(`/api/sessions/${encodeURIComponent(sessionId)}/queue/${encodeURIComponent(turnId)}/cancel`, {
        ...(hostId ? { hostId } : {}),
      }),
    getSessionHistory: (sessionId, opts = {}) => {
      const p = new URLSearchParams();
      if (opts.hostId) p.set('hostId', opts.hostId);
      if (opts.beforeSeq !== undefined) p.set('beforeSeq', String(opts.beforeSeq));
      if (opts.limit !== undefined) p.set('limit', String(opts.limit));
      if (opts.types && opts.types.length > 0) p.set('types', opts.types.join(','));
      const qs = p.toString();
      return get(`/api/sessions/${encodeURIComponent(sessionId)}/history${qs ? `?${qs}` : ''}`);
    },
    exportPatch: (sessionId, opts = {}) =>
      post(`/api/sessions/${encodeURIComponent(sessionId)}/export-patch`, opts),
    pushEphemeralBranch: (sessionId, opts = {}) =>
      post(`/api/sessions/${encodeURIComponent(sessionId)}/push-ephemeral-branch`, opts),
    fetchArtifact: (sessionId, relativePath, opts = {}) => {
      const p = new URLSearchParams({ relativePath });
      if (opts.hostId) p.set('hostId', opts.hostId);
      if (opts.offset !== undefined) p.set('offset', String(opts.offset));
      if (opts.length !== undefined) p.set('length', String(opts.length));
      return get(`/api/sessions/${encodeURIComponent(sessionId)}/artifacts?${p.toString()}`);
    },
    postSwarmBoardMessage: (swarmId, input) =>
      post(`/api/swarm/${encodeURIComponent(swarmId)}/post`, input),
    getAg2Health: (workspaceUris) => {
      const p = new URLSearchParams();
      for (const u of workspaceUris ?? []) p.append('workspaceUris', u);
      const qs = p.toString();
      return get(`/api/ag2/health${qs ? `?${qs}` : ''}`);
    },
    refreshAg2Mcp: (serverName) =>
      post('/api/ag2/refresh-mcp', serverName ? { serverName } : {}),
    nudgeCoordinator: (input) => post('/api/ag2/nudge-coordinator', input),
  };
}
