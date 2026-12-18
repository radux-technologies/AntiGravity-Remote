import type { EventEnvelope } from '@ag-remote/protocol';
import {
  CockpitClientError,
  isCockpitErrorCode,
  type Ag2HealthResponse,
  type CockpitApi,
  type FleetStateSnapshot,
  type SidecarCockpitApi,
  type SnapshotDeltaResponse,
} from '@ag-remote/ui-shared';

export {
  CockpitClientError,
  isCockpitErrorCode,
  type Ag2HealthResponse,
  type CockpitApi,
  type SidecarCockpitApi,
  type SnapshotDeltaResponse,
};

export class SidecarHttpError extends CockpitClientError {
  override readonly status: number;

  constructor(message: string, status: number, code?: string) {
    super(message, status, code);
    this.name = 'SidecarHttpError';
    this.status = status;
  }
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

export function createCockpitApi(token: string): SidecarCockpitApi {
  const get = <T>(url: string) => sidecarRequestJson<T>(url, token, { method: 'GET' });
  const post = <T>(url: string, body: unknown) =>
    sidecarRequestJson<T>(url, token, { method: 'POST', body: JSON.stringify(body ?? {}) });
  const del = <T>(url: string) => sidecarRequestJson<T>(url, token, { method: 'DELETE' });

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
    getAgentCard: (input) => {
      const qs = input.refresh ? '?refresh=true' : '';
      return get(`/api/hosts/${encodeURIComponent(input.hostId)}/agent-card${qs}`);
    },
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
    discoverSwarms: (refresh = true) => post('/api/actions/discover-swarms', { refresh }),
    handoffToChat: (input) => post('/api/actions/handoff-chat', input),
    getHubDiagnostics: () => get('/api/hub/diagnostics'),
    getHubLogs: (opts = {}) => {
      const qs = opts.lines !== undefined ? `?lines=${encodeURIComponent(String(opts.lines))}` : '';
      return get(`/api/hub/logs${qs}`);
    },
    hubLifecycle: (input) => post('/api/hub/lifecycle', input),
    hubSyncNow: (input = {}) => post('/api/hub/sync', input),
    hubSetSyncEnabled: (input) => post('/api/hub/sync-enabled', input),
    getRemoteHubStatus: () => get('/api/hub/remote-status'),
    getHubMetrics: (opts = {}) => {
      const p = new URLSearchParams();
      if (opts.range) p.set('range', opts.range);
      if (opts.sourceId) p.set('sourceId', opts.sourceId);
      const qs = p.toString();
      return get(`/api/hub/metrics${qs ? `?${qs}` : ''}`);
    },
    remoteRelayDisconnect: (input) => post('/api/hub/remote/disconnect', input),
    remoteDeregisterHost: ({ hostId }) =>
      del(`/api/hub/remote/hosts/${encodeURIComponent(hostId)}`),
    remoteRemoveRevocation: (input) => post('/api/hub/remote/revocations/remove', input),
    remotePruneSwarm: (input) => post('/api/hub/remote/swarms/prune', input),
    getHeadscaleOverview: () => get('/api/hub/headscale/overview'),
    headscaleNodeAction: ({ nodeId, action }) =>
      post(`/api/hub/headscale/nodes/${encodeURIComponent(nodeId)}/${encodeURIComponent(action)}`, {}),
    headscaleRouteAction: ({ routeId, action }) =>
      post(`/api/hub/headscale/routes/${encodeURIComponent(routeId)}/${encodeURIComponent(action)}`, {}),
    headscaleCreatePreauthKey: (input) => post('/api/hub/headscale/preauthkeys', input),
    headscaleExpirePreauthKey: (input) => post('/api/hub/headscale/preauthkeys/expire', input),
    reconcileHostFirewall: (input = {}) =>
      post(`/api/hosts/${encodeURIComponent(input.hostId ?? 'local')}/reconcile-firewall`, {
        ...(input.dryRun !== undefined ? { dryRun: input.dryRun } : {}),
        ...(input.includeWireGuard !== undefined
          ? { includeWireGuard: input.includeWireGuard }
          : {}),
      }),
    getMcpRuntimeStatus: () => get('/api/hub/mcp-runtime'),
  };
}
