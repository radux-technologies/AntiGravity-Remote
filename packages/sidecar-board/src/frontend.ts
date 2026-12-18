import type { EventEnvelope, EventType, McpToolSchemas } from '@ag-remote/protocol';
import {
  createFleetBoardApp,
  installSidecarThemeBridge,
  renderHubDashboard,
  type AppApplySetupInput,
  type AppAuthActionInput,
  type AppAuthActionOutput,
  type AppAuthStatusInput,
  type AppAuthStatusOutput,
  type AppDiscoverHostsInput,
  type AppDiscoverHostsOutput,
  type AppGetSetupStatusInput,
  type AppPairDiscoveredInput,
  type AppPairDiscoveredOutput,
  type AppPlanSetupInput,
  type AppPromotePeerTurboInput,
  type AppPromotePeerTurboOutput,
  type AppRevokePeerInput,
  type AppRevokePeerOutput,
  type AppUpdateHostPolicyUiInput,
  type AppUpdateHostPolicyUiOutput,
  type ApplyUpdateInput,
  type ApplyUpdateResult,
  type FleetBoardController,
  type FleetStateSnapshot,
  type FleetTab,
  type RollbackUpdateInput,
  type RollbackUpdateResult,
  type SetupJob,
  type SetupPlan,
  type SetupStatusSnapshot,
  type ThemeMode,
  type UiTransportClient,
  type UpdateConfigPatch,
  type UpdateStatusSnapshot,
} from '@ag-remote/ui-shared';
import {
  getWorkspaceUris,
  isHiddenFrame,
  isRemoteHost,
  onWorkspaceChange,
  setTabTitle,
  subscribeFrameVisibility,
} from './cockpit/ag2-bridge.js';
import { createCockpitApi, sidecarRequestJson } from './cockpit/cockpit-client.js';
import { createCockpitRuntimeStore } from './cockpit/cockpit-store.js';
import { renderFleetCockpitExtension, renderSetupCockpitExtension } from './cockpit/fleet-config.js';
import { renderSessionCockpitExtension } from './cockpit/session-cockpit.js';
import { renderSwarmCockpitExtension } from './cockpit/swarm-cockpit.js';

export interface SidecarDeepLinkParams {
  readonly token: string;
  readonly tab?: FleetTab | undefined;
  readonly hostId?: string | undefined;
  readonly sessionId?: string | undefined;
  readonly theme?: ThemeMode | undefined;
}

const SSE_EVENT_TYPES: readonly EventType[] = [
  'host.status',
  'session.created',
  'session.state',
  'turn.started',
  'turn.delta',
  'turn.tool_call',
  'turn.diff',
  'turn.completed',
  'turn.failed',
  'turn.cancelled',
  'approval.requested',
  'approval.resolved',
  'session.disposed',
  'setup.step_started',
  'setup.log_line',
  'setup.step_completed',
  'setup.completed',
  'update.status',
  'swarm.board_post',
  'swarm.local_updated',
  'upgrade.progress',
  'host.config_updated',
  'session.queue_updated',
];

function isValidTab(value: string | null): value is FleetTab {
  return (
    value === 'fleet' ||
    value === 'hub' ||
    value === 'swarm' ||
    value === 'sessions' ||
    value === 'approvals' ||
    value === 'setup' ||
    value === 'audit'
  );
}

function isValidTheme(value: string | null): value is ThemeMode {
  return value === 'light' || value === 'dark';
}

/**
 * Parses sidecar deep-link query parameters (`?token=`, `?tab=`, `?hostId=`,
 * `?sessionId=`, `?theme=light|dark`) cleanly.
 */
export function parseSidecarQueryParams(search: string): SidecarDeepLinkParams {
  const params = new URLSearchParams(search);
  const token = params.get('token') ?? '';
  const rawTab = params.get('tab');
  const rawHostId = params.get('hostId')?.trim() || undefined;
  const rawSessionId = params.get('sessionId')?.trim() || undefined;
  const rawTheme = params.get('theme')?.trim().toLowerCase() ?? null;

  const tab: FleetTab | undefined = isValidTab(rawTab)
    ? rawTab
    : rawSessionId
      ? 'sessions'
      : undefined;

  return {
    token,
    ...(tab !== undefined ? { tab } : {}),
    ...(rawHostId !== undefined ? { hostId: rawHostId } : {}),
    ...(rawSessionId !== undefined ? { sessionId: rawSessionId } : {}),
    ...(isValidTheme(rawTheme) ? { theme: rawTheme } : {}),
  };
}

const sidecarFetchJson = sidecarRequestJson;

export function createSidecarTransport(token: string): UiTransportClient {
  return {
    surface: 'sidecar',

    getFleetState(opts) {
      const qs = opts?.includeOffline === false ? '?includeOffline=false' : '';
      return sidecarFetchJson<FleetStateSnapshot>(
        `/api/snapshot${qs}`,
        token,
        { method: 'GET' },
      );
    },

    resolveApproval(input) {
      return sidecarFetchJson<McpToolSchemas['app_resolve_approval']['output']>(
        '/api/actions/resolve-approval',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input),
        },
      );
    },

    async cancelOrDispose(input) {
      if (input.action === 'cancel') {
        const res = await sidecarFetchJson<McpToolSchemas['cancel_remote_turn']['output']>(
          '/api/actions/cancel-turn',
          token,
          {
            method: 'POST',
            body: JSON.stringify({ hostId: input.hostId, sessionId: input.sessionId }),
          },
        );
        return { ok: true, status: res.status };
      }
      const res = await sidecarFetchJson<McpToolSchemas['dispose_remote_session']['output']>(
        '/api/actions/dispose-session',
        token,
        {
          method: 'POST',
          body: JSON.stringify({
            hostId: input.hostId,
            sessionId: input.sessionId,
            ...(input.removeWorktree !== undefined ? { removeWorktree: input.removeWorktree } : {}),
          }),
        },
      );
      return { ok: true, status: res.status };
    },

    pairHost(input) {
      return sidecarFetchJson<McpToolSchemas['app_pair_host']['output']>(
        '/api/actions/pair-host',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input),
        },
      );
    },

    manageLease(input) {
      return sidecarFetchJson<McpToolSchemas['app_manage_lease']['output']>(
        '/api/actions/manage-lease',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input),
        },
      );
    },

    readAuditTail(input) {
      const params = new URLSearchParams();
      if (input?.hostId) params.set('hostId', input.hostId);
      if (input?.limit !== undefined) params.set('limit', String(input.limit));
      const qs = params.toString();
      return sidecarFetchJson<McpToolSchemas['app_read_audit_tail']['output']>(
        `/api/audit${qs ? `?${qs}` : ''}`,
        token,
        { method: 'GET' },
      );
    },

    getSwarmWorkstreams(input) {
      const params = new URLSearchParams();
      if (input?.swarmId) params.set('swarmId', input.swarmId);
      if (input?.includeDisposed !== undefined) {
        params.set('includeDisposed', String(input.includeDisposed));
      }
      const qs = params.toString();
      return sidecarFetchJson<McpToolSchemas['app_get_swarm_workstreams']['output']>(
        `/api/swarm${qs ? `?${qs}` : ''}`,
        token,
        { method: 'GET' },
      );
    },

    getSessionStream(sessionIdOrInput, afterEventSeq, opts) {
      const input =
        typeof sessionIdOrInput === 'string'
          ? {
              sessionId: sessionIdOrInput,
              ...(afterEventSeq !== undefined ? { afterEventSeq } : {}),
              ...(opts?.hostId !== undefined ? { hostId: opts.hostId } : {}),
              ...(opts?.limit !== undefined ? { limit: opts.limit } : {}),
            }
          : sessionIdOrInput;
      const params = new URLSearchParams();
      if (input.hostId) params.set('hostId', input.hostId);
      if (input.afterEventSeq !== undefined) {
        params.set('afterEventSeq', String(input.afterEventSeq));
      }
      if (input.limit !== undefined) {
        params.set('limit', String(input.limit));
      }
      const qs = params.toString();
      return sidecarFetchJson<McpToolSchemas['app_get_session_stream']['output']>(
        `/api/sessions/${encodeURIComponent(input.sessionId)}/stream${qs ? `?${qs}` : ''}`,
        token,
        { method: 'GET' },
      );
    },

    getAuthStatus(input?: AppAuthStatusInput) {
      const qs = input?.refreshOverlay ? '?refreshOverlay=true' : '';
      return sidecarFetchJson<AppAuthStatusOutput>(
        `/api/auth/status${qs}`,
        token,
        { method: 'GET' },
      );
    },

    authAction(input: AppAuthActionInput) {
      return sidecarFetchJson<AppAuthActionOutput>(
        '/api/auth/action',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input),
        },
      );
    },

    getSetupStatus(input?: AppGetSetupStatusInput) {
      const params = new URLSearchParams();
      if (input?.modes && input.modes.length > 0) {
        params.set('modes', input.modes.join(','));
      }
      const qs = params.toString();
      return sidecarFetchJson<SetupStatusSnapshot>(
        `/api/setup/status${qs ? `?${qs}` : ''}`,
        token,
        { method: 'GET' },
      );
    },

    planSetup(input: AppPlanSetupInput) {
      return sidecarFetchJson<SetupPlan>(
        '/api/setup/plan',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input),
        },
      );
    },

    applySetup(input: AppApplySetupInput) {
      return sidecarFetchJson<SetupJob>(
        '/api/setup/apply',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input),
        },
      );
    },

    getSetupJob(jobId: string) {
      return sidecarFetchJson<SetupJob>(
        `/api/setup/jobs/${encodeURIComponent(jobId)}`,
        token,
        { method: 'GET' },
      );
    },

    getUpdateStatus() {
      return sidecarFetchJson<UpdateStatusSnapshot>(
        '/api/updates/status',
        token,
        { method: 'GET' },
      );
    },

    checkUpdates(input?: { readonly force?: boolean | undefined }) {
      return sidecarFetchJson<UpdateStatusSnapshot>(
        '/api/updates/check',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input ?? {}),
        },
      );
    },

    applyUpdate(input?: ApplyUpdateInput) {
      return sidecarFetchJson<ApplyUpdateResult>(
        '/api/updates/apply',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input ?? {}),
        },
      );
    },

    rollbackUpdate(input?: RollbackUpdateInput) {
      return sidecarFetchJson<RollbackUpdateResult>(
        '/api/updates/rollback',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input ?? {}),
        },
      );
    },

    setUpdateConfig(patch: UpdateConfigPatch) {
      return sidecarFetchJson<UpdateStatusSnapshot>(
        '/api/updates/config',
        token,
        {
          method: 'POST',
          body: JSON.stringify(patch),
        },
      );
    },

    discoverHosts(input?: AppDiscoverHostsInput) {
      return sidecarFetchJson<AppDiscoverHostsOutput>(
        '/api/actions/discover-hosts',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input ?? {}),
        },
      );
    },

    pairDiscoveredHost(input: AppPairDiscoveredInput) {
      return sidecarFetchJson<AppPairDiscoveredOutput>(
        '/api/actions/pair-discovered',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input),
        },
      );
    },

    promotePeerTurbo(input: AppPromotePeerTurboInput) {
      return sidecarFetchJson<AppPromotePeerTurboOutput>(
        '/api/actions/promote-peer',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input),
        },
      );
    },

    revokePeer(input: AppRevokePeerInput) {
      return sidecarFetchJson<AppRevokePeerOutput>(
        '/api/actions/revoke-peer',
        token,
        {
          method: 'POST',
          body: JSON.stringify(input),
        },
      );
    },

    async updateHostPolicy(input: AppUpdateHostPolicyUiInput) {
      const wantsOrder = input.transportOrder !== undefined;
      const wantsIds =
        input.allowedIdentities !== undefined ||
        input.addAllowedIdentity !== undefined ||
        input.removeAllowedIdentity !== undefined;

      if (wantsOrder && !wantsIds && input.hostId) {
        return sidecarFetchJson<AppUpdateHostPolicyUiOutput>(
          '/api/actions/set-transport-order',
          token,
          {
            method: 'POST',
            body: JSON.stringify({
              hostId: input.hostId,
              transportOrder: input.transportOrder,
            }),
          },
        );
      }

      if (wantsIds && !wantsOrder) {
        return sidecarFetchJson<AppUpdateHostPolicyUiOutput>(
          '/api/actions/update-allowed-identities',
          token,
          {
            method: 'POST',
            body: JSON.stringify({
              ...(input.hostId ? { hostId: input.hostId } : {}),
              ...(input.allowedIdentities !== undefined
                ? { allowedIdentities: input.allowedIdentities }
                : {}),
              ...(input.addAllowedIdentity !== undefined
                ? { addAllowedIdentity: input.addAllowedIdentity }
                : {}),
              ...(input.removeAllowedIdentity !== undefined
                ? { removeAllowedIdentity: input.removeAllowedIdentity }
                : {}),
            }),
          },
        );
      }

      const [idRes, ordRes] = await Promise.all([
        sidecarFetchJson<AppUpdateHostPolicyUiOutput>(
          '/api/actions/update-allowed-identities',
          token,
          {
            method: 'POST',
            body: JSON.stringify({
              ...(input.hostId ? { hostId: input.hostId } : {}),
              ...(input.allowedIdentities !== undefined
                ? { allowedIdentities: input.allowedIdentities }
                : {}),
              ...(input.addAllowedIdentity !== undefined
                ? { addAllowedIdentity: input.addAllowedIdentity }
                : {}),
              ...(input.removeAllowedIdentity !== undefined
                ? { removeAllowedIdentity: input.removeAllowedIdentity }
                : {}),
            }),
          },
        ),
        input.hostId
          ? sidecarFetchJson<AppUpdateHostPolicyUiOutput>(
              '/api/actions/set-transport-order',
              token,
              {
                method: 'POST',
                body: JSON.stringify({
                  hostId: input.hostId,
                  ...(input.transportOrder !== undefined
                    ? { transportOrder: input.transportOrder }
                    : {}),
                }),
              },
            )
          : Promise.resolve({ ok: true } as AppUpdateHostPolicyUiOutput),
      ]);

      return {
        ok: Boolean(idRes.ok && ordRes.ok),
        ...(input.hostId ? { hostId: input.hostId } : {}),
        ...(ordRes.transportOrder ? { transportOrder: ordRes.transportOrder } : {}),
        ...(idRes.allowedIdentities ? { allowedIdentities: idRes.allowedIdentities } : {}),
      };
    },

    async openExternalUrl(url: string) {
      const trimmed = url.trim();
      let parsed: URL;
      try {
        parsed = new URL(trimmed);
      } catch {
        return { ok: false, error: 'Only valid http:// and https:// URLs can be opened.' };
      }
      if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || /[\r\n\0]/.test(trimmed)) {
        return { ok: false, error: 'Only http:// and https:// URLs can be opened.' };
      }
      try {
        if (typeof window !== 'undefined' && typeof window.open === 'function') {
          // Antigravity Sidecar Electron iframes intercept window.open via
          // hubContents.setWindowOpenHandler and open the OS browser while returning null.
          window.open(parsed.toString(), '_blank', 'noopener,noreferrer');
          return { ok: true };
        }
        return { ok: false, error: 'Browser window.open is unavailable.' };
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    },

    getAgentCard(input) {
      const qs = input.refresh ? '?refresh=true' : '';
      return sidecarFetchJson<McpToolSchemas['app_get_agent_card']['output']>(
        `/api/hosts/${encodeURIComponent(input.hostId)}/agent-card${qs}`,
        token,
        { method: 'GET' },
      );
    },
  };
}

export interface MountedSidecarBoard {
  readonly controller: FleetBoardController;
  destroy(): void;
}

export function mountSidecarFrontend(rootElement: HTMLElement): MountedSidecarBoard {
  const doc = rootElement.ownerDocument;
  if (doc?.documentElement) {
    doc.documentElement.dataset['surface'] = 'aux_pane';
  }

  const query = parseSidecarQueryParams(
    typeof window !== 'undefined' ? window.location.search : '',
  );
  if (
    query.token &&
    typeof window !== 'undefined' &&
    window.history &&
    typeof window.history.replaceState === 'function'
  ) {
    try {
      const scrubbedParams = new URLSearchParams(window.location.search);
      if (scrubbedParams.has('token')) {
        scrubbedParams.delete('token');
        const rem = scrubbedParams.toString();
        const cleanUrl = `${window.location.pathname}${rem ? `?${rem}` : ''}${window.location.hash}`;
        window.history.replaceState(null, '', cleanUrl);
      }
    } catch {
      // Ignore history restrictions in synthetic contexts
    }
  }
  const transport = createSidecarTransport(query.token);
  const api = createCockpitApi(query.token);
  const store = createCockpitRuntimeStore();
  let lastBadgedApprovals = -1;

  const controller = createFleetBoardApp(rootElement, transport, {
    ...(query.tab !== undefined ? { initialTab: query.tab } : {}),
    ...(query.hostId !== undefined ? { initialHostId: query.hostId } : {}),
    ...(query.sessionId !== undefined ? { initialSessionId: query.sessionId } : {}),
    capabilities: {
      canSendMessage: false,
      canUpdateModelContext: false,
      canToggleAuxPane: true,
      isGlobalView: false,
    },
    onRenderTabExtension(tab, panel, state, ctx) {
      const n = state.pendingApprovals.length;
      if (n !== lastBadgedApprovals) {
        lastBadgedApprovals = n;
        setTabTitle(n > 0 ? `Remote Fleet · ${n} approval${n === 1 ? '' : 's'}` : null);
      }
      if (tab === 'fleet') {
        panel.appendChild(renderFleetCockpitExtension({ doc, state, api, store, ctx }));
      } else if (tab === 'hub') {
        panel.appendChild(renderHubDashboard(doc, state, api, store, ctx));
      } else if (tab === 'swarm') {
        panel.appendChild(renderSwarmCockpitExtension({ doc, state, api, store, ctx }));
      } else if (tab === 'sessions') {
        panel.appendChild(renderSessionCockpitExtension({ doc, state, api, store, ctx }));
      } else if (tab === 'setup') {
        panel.appendChild(renderSetupCockpitExtension({ doc, state, api, store, ctx }));
      }
    },
  });

  const removeThemeListener = installSidecarThemeBridge(doc?.documentElement ?? null, {
    initialTheme: query.theme ?? null,
    onThemeChange: () => {
      controller.render();
    },
  });

  let destroyed = false;
  let source: EventSource | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let pollFallbackTimer: ReturnType<typeof setInterval> | null = null;
  let hiddenKeepaliveTimer: ReturnType<typeof setInterval> | null = null;
  let reconnectDelayMs = 1000;
  let latestEtag: string | undefined;
  let latestSinceSeq = 0;
  let hubDisconnected = false;
  let refreshInFlight = false;
  let lastRefreshStartedAt = 0;
  let sseHasOpenedOnce = false;

  const isHubUnavailableMessage = (msg: string | null | undefined): boolean =>
    Boolean(
      msg &&
        /HUB_UNAVAILABLE|Local Hub Daemon|IPC socket|IPC connection|IPC error|ENOENT|ECONNREFUSED|ECONNRESET|EPIPE|HTTP 503/i.test(
          msg,
        ),
    );

  const refreshAll = (force = false) => {
    const now = Date.now();
    if (!force && (refreshInFlight || now - lastRefreshStartedAt < 400)) {
      return;
    }
    refreshInFlight = true;
    lastRefreshStartedAt = now;
    void controller
      .refresh()
      .then(() => {
        if (destroyed) return;
        if (isHubUnavailableMessage(controller.state.lastRefreshError)) {
          hubDisconnected = true;
          controller.setConnectionStatus('reconnecting', 'Hub reconnecting...');
          return;
        }
        if (!controller.state.lastRefreshError && hubDisconnected) {
          hubDisconnected = false;
          controller.setConnectionStatus('live', isRemoteHost() ? 'Gateway Sync' : 'Live');
        }
        void controller.refreshLeases();
        void controller.refreshUpdateStatus();
        if (controller.state.activeTab === 'audit' && controller.state.auditEntries.length === 0) {
          void controller.refreshAudit();
        } else if (controller.state.activeTab === 'setup') {
          void controller.refreshSetupStatus();
        } else if (controller.state.activeTab === 'swarm') {
          void controller.refreshSwarmWorkstreams();
        } else if (
          controller.state.activeTab === 'sessions' &&
          controller.state.selectedSessionId
        ) {
          void controller.refreshSessionStream(controller.state.selectedSessionId);
        }
      })
      .finally(() => {
        refreshInFlight = false;
      });
  };

  const applyEventEnvelope = (ev: EventEnvelope) => {
    if (typeof ev.eventSeq === 'number' && ev.eventSeq > latestSinceSeq) {
      latestSinceSeq = ev.eventSeq;
    }
    controller.applyEvent(ev);
    if (ev.type === 'swarm.local_updated' && controller.state.activeTab === 'swarm') {
      void controller.refreshSwarmWorkstreams();
    } else if (ev.type === 'host.config_updated' && store.hostConfigsById[ev.hostId]) {
      void api
        .getHostConfig(ev.hostId)
        .then((cfg) => {
          store.hostConfigsById[ev.hostId] = cfg;
          controller.render();
        })
        .catch(() => {});
    }
  };

  const handleEventPayload = (rawData: string) => {
    if (destroyed) return;
    try {
      const ev = JSON.parse(rawData) as EventEnvelope;
      if (ev && typeof ev.eventId === 'string' && typeof ev.type === 'string') {
        applyEventEnvelope(ev);
      }
    } catch {
      // ignore malformed SSE data
    }
  };

  const runSnapshotDeltaPoll = () => {
    if (destroyed) return;
    void api
      .fetchSnapshotDelta(latestEtag, String(latestSinceSeq))
      .then((delta) => {
        if (destroyed) return;
        if (delta.etag) latestEtag = delta.etag;
        if (delta.modified && delta.snapshot) {
          controller.applySnapshot(delta.snapshot);
        }
        if (delta.events) {
          for (const ev of delta.events) applyEventEnvelope(ev);
        }
        controller.setConnectionStatus('live', isRemoteHost() ? 'Gateway Sync' : 'Live');
      })
      .catch(() => {
        if (!destroyed) controller.setConnectionStatus('reconnecting', 'Retrying sync...');
      });
  };

  const stopPollingFallback = () => {
    if (pollFallbackTimer !== null) {
      clearInterval(pollFallbackTimer);
      pollFallbackTimer = null;
    }
  };

  const startRemotePollingFallback = (intervalMs = 2500) => {
    stopPollingFallback();
    runSnapshotDeltaPoll();
    pollFallbackTimer = setInterval(runSnapshotDeltaPoll, intervalMs);
  };

  const scheduleSseReconnect = () => {
    if (destroyed) return;
    if (reconnectTimer !== null) clearTimeout(reconnectTimer);
    const delay = reconnectDelayMs;
    reconnectDelayMs = Math.min(reconnectDelayMs * 2, 5000);
    reconnectTimer = setTimeout(() => {
      connectSse();
    }, delay);
  };

  let sseConnectSeq = 0;
  let sseErrorCount = 0;

  const connectSse = () => {
    if (destroyed || isHiddenFrame()) return;
    if (isRemoteHost() || typeof EventSource === 'undefined') {
      startRemotePollingFallback(2500);
      return;
    }
    if (source) {
      source.close();
      source = null;
    }

    const seq = ++sseConnectSeq;
    const openWithTicket = async () => {
      let qs = '';
      const hasSidecarFetch =
        typeof (globalThis as { sidecar?: { fetch?: unknown } }).sidecar?.fetch === 'function';
      if ((query.token || hasSidecarFetch) && (hasSidecarFetch || typeof fetch === 'function')) {
        try {
          const ticketRes = await sidecarRequestJson<{ readonly ticket: string }>(
            '/api/events/ticket',
            query.token,
            { method: 'POST', body: '{}' },
          );
          if (!ticketRes?.ticket) {
            throw new Error('Missing SSE ticket in /api/events/ticket response.');
          }
          qs = `?ticket=${encodeURIComponent(ticketRes.ticket)}`;
        } catch {
          if (destroyed || seq !== sseConnectSeq) return;
          startRemotePollingFallback(2500);
          scheduleSseReconnect();
          return;
        }
      }
      if (destroyed || isHiddenFrame() || seq !== sseConnectSeq) return;

      const es = new EventSource(`/api/events${qs}`);
      source = es;

      es.onopen = () => {
        if (destroyed) return;
        sseErrorCount = 0;
        reconnectDelayMs = 1000;
        stopPollingFallback();
        if (hubDisconnected) {
          controller.setConnectionStatus('reconnecting', 'Hub reconnecting...');
        } else {
          controller.setConnectionStatus('live', 'Live');
        }
        // Skip duplicating the initial startup refresh when SSE opens immediately after mount.
        const isInitialOpen = !sseHasOpenedOnce;
        sseHasOpenedOnce = true;
        if (!isInitialOpen || Date.now() - lastRefreshStartedAt > 1500) {
          refreshAll(true);
        }
      };

      es.onmessage = (msg) => {
        if (typeof msg.data === 'string') {
          handleEventPayload(msg.data);
        }
      };

      for (const evType of SSE_EVENT_TYPES) {
        es.addEventListener(evType, (ev) => {
          const msg = ev as MessageEvent<string>;
          if (typeof msg.data === 'string') {
            handleEventPayload(msg.data);
          }
        });
      }
      es.addEventListener('hub_event', (ev) => {
        const msg = ev as MessageEvent<string>;
        if (typeof msg.data === 'string') {
          handleEventPayload(msg.data);
        }
      });
      es.addEventListener('hub_status', (ev) => {
        if (destroyed) return;
        const msg = ev as MessageEvent<string>;
        if (typeof msg.data !== 'string') return;
        try {
          const status = JSON.parse(msg.data) as { connected?: unknown; detail?: unknown };
          const detail = typeof status.detail === 'string' && status.detail.trim() ? status.detail.trim() : undefined;
          if (status.connected === false) {
            hubDisconnected = true;
            controller.setConnectionStatus('reconnecting', detail ?? 'Hub disconnected...');
          } else if (status.connected === true) {
            const wasDown = hubDisconnected;
            hubDisconnected = false;
            controller.setConnectionStatus('live', detail ?? 'Live');
            if (wasDown || controller.state.lastRefreshError) {
              refreshAll();
            }
          }
        } catch {
          // ignore malformed hub_status frame
        }
      });

      es.onerror = () => {
        if (destroyed) return;
        sseErrorCount += 1;
        controller.setConnectionStatus('reconnecting', 'Reconnecting...');
        if (sseErrorCount >= 2) {
          startRemotePollingFallback(2500);
        }
        if (es.readyState === EventSource.CLOSED) {
          es.close();
          scheduleSseReconnect();
        }
      };
    };

    void openWithTicket();
  };

  const syncVisibilityState = (hidden: boolean) => {
    if (destroyed) return;
    if (hidden) {
      if (source) {
        source.close();
        source = null;
      }
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      stopPollingFallback();
      if (hiddenKeepaliveTimer === null) {
        hiddenKeepaliveTimer = setInterval(runSnapshotDeltaPoll, 60_000);
      }
    } else {
      if (hiddenKeepaliveTimer !== null) {
        clearInterval(hiddenKeepaliveTimer);
        hiddenKeepaliveTimer = null;
      }
      refreshAll();
      connectSse();
    }
  };

  const unsubVis = subscribeFrameVisibility(syncVisibilityState);
  void getWorkspaceUris().then((uris) => {
    if (!destroyed) store.workspaceUris = uris;
  });
  const unsubWorkspace = onWorkspaceChange((uris) => {
    if (destroyed) return;
    store.workspaceUris = uris;
    if (controller.state.activeTab === 'setup' || controller.state.activeTab === 'hub') {
      void api
        .getAg2Health(uris)
        .then((res) => {
          store.ag2Health = res;
          controller.render();
        })
        .catch(() => {});
    }
  });

  if (isHiddenFrame()) {
    syncVisibilityState(true);
  } else {
    refreshAll();
    connectSse();
  }

  return {
    controller,
    destroy() {
      destroyed = true;
      unsubVis();
      unsubWorkspace();
      stopPollingFallback();
      if (hiddenKeepaliveTimer !== null) clearInterval(hiddenKeepaliveTimer);
      if (reconnectTimer !== null) clearTimeout(reconnectTimer);
      if (source) source.close();
      setTabTitle(null);
      removeThemeListener();
      controller.destroy();
    },
  };
}

if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  const boot = () => {
    const root = document.getElementById('root');
    if (root) {
      mountSidecarFrontend(root);
    }
  };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot, { once: true });
  } else {
    boot();
  }
}
