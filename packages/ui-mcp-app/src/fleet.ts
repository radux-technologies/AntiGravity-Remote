import {
  App,
  applyDocumentTheme,
  applyHostFonts,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';
import type { McpToolSchemas } from '@ag-remote/protocol';
import {
  applyMcpHostContextTheme,
  CockpitClientError,
  createCockpitRuntimeStore,
  createFleetBoardApp,
  renderFleetCockpitExtension,
  renderHubDashboard,
  renderSessionCockpitExtension,
  renderSetupCockpitExtension,
  renderSwarmCockpitExtension,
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
  type CockpitApi,
  type DisplaySurface,
  type FleetBoardController,
  type FleetBoardRenderContext,
  type FleetOverviewState,
  type FleetStateSnapshot,
  type FleetTab,
  type HostCapabilitiesSummary,
  type RollbackUpdateInput,
  type RollbackUpdateResult,
  type SetupJob,
  type SetupPlan,
  type SetupStatusSnapshot,
  type UiTransportClient,
  type UpdateConfigPatch,
  type UpdateStatusSnapshot,
} from '@ag-remote/ui-shared';

type McpHostContext = NonNullable<ReturnType<App['getHostContext']>>;

export type SchedulerPriority = 'normal' | 'urgent';

interface QueuedTask<T> {
  readonly fn: () => Promise<T>;
  readonly resolve: (value: T) => void;
  readonly reject: (reason?: unknown) => void;
}

/**
 * Concurrency FIFO semaphore reserving extra slots exclusively for urgent
 * human `app_resolve_approval` and emergency `app_revoke_peer` actions
 * (default 6 normal / 12 total, safely within Antigravity's 24 in-flight cap).
 */
export class ToolCallScheduler {
  readonly #maxNormal: number;
  readonly #maxTotal: number;
  #inFlightNormal = 0;
  #inFlightUrgent = 0;
  readonly #normalQueue: Array<QueuedTask<unknown>> = [];
  readonly #urgentQueue: Array<QueuedTask<unknown>> = [];

  constructor(maxNormal = 6, maxTotal = 12) {
    if (maxNormal < 1 || maxTotal < maxNormal) {
      throw new Error('Invalid ToolCallScheduler limits: require 1 <= maxNormal <= maxTotal.');
    }
    this.#maxNormal = maxNormal;
    this.#maxTotal = maxTotal;
  }

  get inFlightTotal(): number {
    return this.#inFlightNormal + this.#inFlightUrgent;
  }

  get inFlightNormal(): number {
    return this.#inFlightNormal;
  }

  get inFlightUrgent(): number {
    return this.#inFlightUrgent;
  }

  get pendingNormal(): number {
    return this.#normalQueue.length;
  }

  get pendingUrgent(): number {
    return this.#urgentQueue.length;
  }

  schedule<T>(fn: () => Promise<T>, priority: SchedulerPriority = 'normal'): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const task: QueuedTask<T> = { fn, resolve, reject };
      if (priority === 'urgent') {
        this.#urgentQueue.push(task as QueuedTask<unknown>);
      } else {
        this.#normalQueue.push(task as QueuedTask<unknown>);
      }
      this.#drain();
    });
  }

  #drain(): void {
    // Urgent tasks can occupy up to maxTotal (including reserved urgent slots)
    while (this.#urgentQueue.length > 0 && this.inFlightTotal < this.#maxTotal) {
      const next = this.#urgentQueue.shift()!;
      this.#runTask(next, 'urgent');
    }

    // Normal tasks are strictly FIFO and capped at maxNormal
    while (
      this.#normalQueue.length > 0 &&
      this.#inFlightNormal < this.#maxNormal &&
      this.inFlightTotal < this.#maxTotal
    ) {
      const next = this.#normalQueue.shift()!;
      this.#runTask(next, 'normal');
    }
  }

  #runTask(task: QueuedTask<unknown>, priority: SchedulerPriority): void {
    if (priority === 'urgent') {
      this.#inFlightUrgent += 1;
    } else {
      this.#inFlightNormal += 1;
    }

    Promise.resolve()
      .then(() => task.fn())
      .then(
        (res) => task.resolve(res),
        (err) => task.reject(err),
      )
      .finally(() => {
        if (priority === 'urgent') {
          this.#inFlightUrgent -= 1;
        } else {
          this.#inFlightNormal -= 1;
        }
        this.#drain();
      });
  }
}

interface CallToolResultLike {
  readonly isError?: boolean | undefined;
  readonly content?: readonly Array<{ readonly type?: string; readonly text?: string }>[number][] | undefined;
  readonly structuredContent?: Record<string, unknown> | undefined;
}

interface OpenFleetStructuredContent
  extends Partial<McpToolSchemas['open_remote_fleet']['output']> {
  readonly focusHostId?: string | null | undefined;
  readonly focusSessionId?: string | null | undefined;
}

function extractToolError(res: CallToolResultLike, toolName: string): string {
  const firstText = res.content?.find(
    (c): c is { readonly type: 'text'; readonly text: string } =>
      c.type === 'text' && typeof c.text === 'string',
  )?.text;
  return firstText || `MCP tool "${toolName}" returned an error.`;
}

function parseToolResult<T>(res: CallToolResultLike, toolName: string): T {
  if (res.isError) {
    throw new Error(extractToolError(res, toolName));
  }
  if (res.structuredContent !== undefined) {
    return res.structuredContent as unknown as T;
  }
  const textBlock = res.content?.find(
    (c): c is { readonly type: 'text'; readonly text: string } =>
      c.type === 'text' && typeof c.text === 'string',
  )?.text;
  if (textBlock) {
    try {
      return JSON.parse(textBlock) as T;
    } catch {
      // fall through
    }
  }
  throw new Error(`MCP tool "${toolName}" returned no structuredContent.`);
}

export function isValidTab(value: unknown): value is FleetTab {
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

/**
 * Merges a partial `ui/notifications/host-context-changed` delta onto the
 * previously accumulated MCP host context so fields omitted from the delta
 * (such as `containerDimensions.maxHeight` during a theme-only change) are
 * never clobbered.
 */
export function mergeMcpHostContext(
  prev: Partial<McpHostContext> | undefined | null,
  next: Partial<McpHostContext> | undefined | null,
): Partial<McpHostContext> {
  if (!prev && !next) return {};
  if (!prev) return { ...next };
  if (!next) return { ...prev };
  const merged: Partial<McpHostContext> = {
    ...prev,
    ...next,
  };
  if (prev.styles || next.styles) {
    merged.styles = {
      ...prev.styles,
      ...next.styles,
      ...(prev.styles?.variables || next.styles?.variables
        ? {
            variables: {
              ...prev.styles?.variables,
              ...next.styles?.variables,
            },
          }
        : {}),
      ...(prev.styles?.css || next.styles?.css
        ? {
            css: {
              ...prev.styles?.css,
              ...next.styles?.css,
            },
          }
        : {}),
    };
  }
  return merged;
}

/**
 * Classifies the host rendering surface (`inline` chat card, `aux_pane`, or
 * full-page `global` sidebar) from MCP host context dimensions & capabilities.
 */
export function detectMcpDisplaySurface(
  ctx: Partial<McpHostContext> | undefined | null,
  caps: Pick<HostCapabilitiesSummary, 'canSendMessage' | 'canUpdateModelContext'>,
): DisplaySurface {
  const dims = ctx?.containerDimensions;
  const maxHeight =
    dims && 'maxHeight' in dims && typeof dims.maxHeight === 'number'
      ? dims.maxHeight
      : undefined;

  // Antigravity reports displayMode: "inline" on all surfaces, so rely on
  // containerDimensions.maxHeight being explicitly bounded to classify inline cards.
  if (maxHeight !== undefined && maxHeight > 0 && maxHeight <= 800) {
    return 'inline';
  }
  if (ctx?.displayMode === 'fullscreen') {
    return 'global';
  }
  if (!caps.canSendMessage && !caps.canUpdateModelContext) {
    return 'global';
  }
  return 'aux_pane';
}

function applySurfaceAttribute(surface: DisplaySurface): void {
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.dataset['surface'] = surface;
  }
}

/**
 * Applies host theme, CSS style variables, and fonts cleanly using the MCP Apps
 * SDK helpers without conflicting double writes. Falls back to computed-style
 * luminance only when `ctx.theme` is absent.
 */
function applyAllHostStyles(ctx: Partial<McpHostContext> | undefined | null): void {
  if (!ctx) return;
  if (ctx.styles?.variables) {
    applyHostStyleVariables(ctx.styles.variables);
  }
  if (ctx.styles?.css?.fonts) {
    applyHostFonts(ctx.styles.css.fonts);
  }
  if (ctx.theme === 'light' || ctx.theme === 'dark') {
    applyDocumentTheme(ctx.theme);
    if (typeof document !== 'undefined' && document.documentElement) {
      document.documentElement.dataset['themeSource'] = 'host';
    }
  } else if (ctx.styles?.variables) {
    applyMcpHostContextTheme(ctx);
  }
}

export interface McpAppTransport extends UiTransportClient {
  pollEvents(
    input: McpToolSchemas['app_poll_events']['input'],
  ): Promise<McpToolSchemas['app_poll_events']['output']>;
}

function readUiSessionNonce(): string | undefined {
  if (typeof document === 'undefined' || typeof document.querySelector !== 'function') {
    return undefined;
  }
  const value = document
    .querySelector('meta[name="ag-ui-nonce"]')
    ?.getAttribute('content')
    ?.trim();
  return value ? value : undefined;
}

type RawToolCaller = <TResult>(
  name: string,
  args: Record<string, unknown>,
  priority?: SchedulerPriority,
) => Promise<TResult>;

function createRawToolCaller(app: App, scheduler: ToolCallScheduler): RawToolCaller {
  return <TResult>(
    name: string,
    args: Record<string, unknown>,
    priority: SchedulerPriority = 'normal',
  ): Promise<TResult> => {
    return scheduler.schedule(async () => {
      const nonce = readUiSessionNonce();
      const reqParams = nonce
        ? {
            name,
            arguments: name.startsWith('app_') ? { ...args, _uiSessionNonce: nonce } : args,
            _meta: { uiSessionNonce: nonce },
          }
        : { name, arguments: args };
      const res = await app.callServerTool(
        reqParams as Parameters<App['callServerTool']>[0],
      );
      return parseToolResult<TResult>(res as unknown as CallToolResultLike, name);
    }, priority);
  };
}

function createMcpCockpitApiFromCaller(
  callRawTool: RawToolCaller,
  transport: UiTransportClient,
): CockpitApi {
  return {
    async fetchSnapshotDelta() {
      const snapshot = await transport.getFleetState({ includeOffline: true });
      return { modified: true, snapshot };
    },
    enrollHost: (input = {}) => callRawTool('app_enroll_host', input as Record<string, unknown>),
    removeHost: (hostId) => callRawTool('app_remove_host', { hostId }),
    refreshHostDrivers: (hostId) =>
      callRawTool('app_list_host_drivers', { ...(hostId ? { hostId } : {}), refresh: true }),
    getHubConfig: () => callRawTool('app_get_hub_config', {}),
    updateHubConfig: (patch) => callRawTool('app_update_hub_config', { patch }),
    updateKnownHost: (hostId, patch) => callRawTool('app_update_known_host', { hostId, patch }),
    getHostConfig: (hostId) => callRawTool('app_get_host_config', { hostId }),
    updateHostPolicy: (hostId, patch, opts = {}) =>
      callRawTool('app_update_host_policy', { hostId, patch, ...opts }),
    updateHostDaemonConfig: (hostId, patch, opts = {}) =>
      callRawTool('app_update_host_daemon_config', { hostId, patch, ...opts }),
    reloadOrRestartHost: (hostId, action, confirmHostId) =>
      callRawTool('app_reload_or_restart_host', { hostId, action, confirmHostId }),
    getHostDiagnostics: (hostId) => callRawTool('app_get_host_diagnostics', { hostId }),
    getHostDaemonLogs: (hostId, limit = 100) =>
      callRawTool('app_get_host_daemon_logs', { hostId, limit }),
    getAgentCard: (input) =>
      callRawTool('app_get_agent_card', {
        hostId: input.hostId,
        ...(input.refresh !== undefined ? { refresh: input.refresh } : {}),
      }),
    async getUpdateConfig() {
      if (!transport.getUpdateStatus) {
        throw new CockpitClientError('Update status is unavailable.', 501);
      }
      const res = await transport.getUpdateStatus();
      return { ...res, hasGithubToken: Boolean(res.config?.hasCustomToken) };
    },
    async setUpdateConfig(patch) {
      if (!transport.setUpdateConfig) {
        throw new CockpitClientError('Update config is unavailable.', 501);
      }
      const res = await transport.setUpdateConfig(patch);
      return { ...res, hasGithubToken: Boolean(res.config?.hasCustomToken) };
    },
    runFleetUpgrade: (opts) => callRawTool('app_run_fleet_upgrade', opts as Record<string, unknown>),
    getFleetUpgradeStatus: (jobId) =>
      callRawTool('app_get_fleet_upgrade_status', jobId ? { jobId } : {}),
    createSession: (input) => callRawTool('app_create_session', input as Record<string, unknown>),
    sendSessionMessage: (sessionId, input) =>
      callRawTool('app_send_session_message', { sessionId, ...input }),
    forkSession: (sessionId, input) =>
      callRawTool('app_create_session', { ...input, forkFromSessionId: sessionId }),
    updateSessionControl: (sessionId, input) =>
      callRawTool('app_update_session_control', { sessionId, ...input }),
    getSessionQueue: (sessionId, hostId) =>
      callRawTool('app_get_session_queue', { sessionId, ...(hostId ? { hostId } : {}) }),
    cancelQueuedTurn: (sessionId, turnId, hostId) =>
      callRawTool('app_cancel_queued_turn', { sessionId, turnId, ...(hostId ? { hostId } : {}) }),
    getSessionHistory: (sessionId, opts = {}) =>
      callRawTool('app_get_session_history', { sessionId, ...opts }),
    exportPatch: (sessionId, opts = {}) =>
      callRawTool('app_export_patch', { sessionId, ...opts }),
    pushEphemeralBranch: (sessionId, opts = {}) =>
      callRawTool('app_push_ephemeral_branch', { sessionId, ...opts }),
    fetchArtifact: (sessionId, relativePath, opts = {}) =>
      callRawTool('app_fetch_artifact', { sessionId, relativePath, ...opts }),
    postSwarmBoardMessage: (swarmId, input) =>
      callRawTool('app_send_session_message', {
        message: input.message,
        swarmBoard: {
          swarmId,
          ...(input.channel !== undefined ? { channel: input.channel } : {}),
          ...(input.mentions !== undefined ? { mentions: input.mentions } : {}),
        },
      }),
    async getAg2Health() {
      return {
        available: false,
        pluginFound: false,
        mcpServers: [],
        sidecars: [],
        drift: { staleFiles: [], syncRecommended: false },
        reason: 'Antigravity runtime bridge is only available inside the Aux Pane Sidecar.',
      };
    },
    async refreshAg2Mcp() {
      throw new CockpitClientError(
        'RefreshMcpServers requires the Aux Pane Sidecar runtime bridge.',
        501,
        'SIDECAR_ONLY',
      );
    },
    async nudgeCoordinator() {
      throw new CockpitClientError(
        'Nudge Coordinator requires the Aux Pane Sidecar runtime bridge.',
        501,
        'SIDECAR_ONLY',
      );
    },
    discoverSwarms: (refresh = true) =>
      callRawTool<McpToolSchemas['app_discover_swarms']['output']>('app_discover_swarms', {
        refresh,
      }),
    async handoffToChat(input) {
      const res = await callRawTool<McpToolSchemas['app_handoff_to_chat']['output']>(
        'app_handoff_to_chat',
        { ...input },
      );
      if (res.fallbackToHostSendMessage && transport.sendChatMessage) {
        const sent = await transport.sendChatMessage(res.prompt);
        return {
          ...res,
          ok: sent.ok,
        };
      }
      return res;
    },
    getHubDiagnostics: () => callRawTool('app_get_hub_diagnostics', {}),
    getHubLogs: (opts = {}) =>
      callRawTool('app_get_hub_logs', opts.lines !== undefined ? { lines: opts.lines } : {}),
    hubLifecycle: (input) => callRawTool('app_hub_lifecycle', { ...input }, 'urgent'),
    hubSyncNow: (input = {}) => callRawTool('app_hub_sync_now', { ...input }),
    hubSetSyncEnabled: (input) => callRawTool('app_hub_set_sync_enabled', { ...input }),
    getRemoteHubStatus: () => callRawTool('app_get_remote_hub_status', {}),
    getHubMetrics: (opts = {}) =>
      callRawTool('app_get_hub_metrics', {
        ...(opts.range !== undefined ? { range: opts.range } : {}),
        ...(opts.sourceId !== undefined ? { sourceId: opts.sourceId } : {}),
      }),
    remoteRelayDisconnect: (input) =>
      callRawTool('app_remote_relay_disconnect', { ...input }, 'urgent'),
    remoteDeregisterHost: (input) =>
      callRawTool('app_remote_deregister_host', { ...input }, 'urgent'),
    remoteRemoveRevocation: (input) =>
      callRawTool('app_remote_remove_revocation', { ...input }),
    remotePruneSwarm: (input) => callRawTool('app_remote_prune_swarm', { ...input }),
    getHeadscaleOverview: () => callRawTool('app_get_headscale_overview', {}),
    headscaleNodeAction: (input) =>
      callRawTool('app_headscale_node_action', { ...input }, 'urgent'),
    headscaleRouteAction: (input) => callRawTool('app_headscale_route_action', { ...input }),
    headscaleCreatePreauthKey: (input) =>
      callRawTool('app_headscale_create_preauth_key', { ...input }),
    headscaleExpirePreauthKey: (input) =>
      callRawTool('app_headscale_expire_preauth_key', { ...input }),
    reconcileHostFirewall: (input = {}) =>
      callRawTool(
        'app_reconcile_host_firewall',
        {
          ...(input.hostId !== undefined ? { hostId: input.hostId } : {}),
          ...(input.dryRun !== undefined ? { dryRun: input.dryRun } : {}),
          ...(input.includeWireGuard !== undefined
            ? { includeWireGuard: input.includeWireGuard }
            : {}),
        },
        'urgent',
      ),
    getMcpRuntimeStatus: () => callRawTool('app_get_mcp_runtime_status', {}),
  };
}

export function createMcpCockpitApi(
  app: App,
  scheduler: ToolCallScheduler = new ToolCallScheduler(6, 12),
  transport: UiTransportClient = createMcpAppTransport(app, scheduler),
): CockpitApi {
  return createMcpCockpitApiFromCaller(createRawToolCaller(app, scheduler), transport);
}

export function createMcpAppTransport(
  app: App,
  scheduler: ToolCallScheduler = new ToolCallScheduler(6, 12),
  callRawTool: RawToolCaller = createRawToolCaller(app, scheduler),
): McpAppTransport {
  const callTool = <K extends keyof McpToolSchemas>(
    name: K,
    args: Record<string, unknown>,
    priority: SchedulerPriority = 'normal',
  ): Promise<McpToolSchemas[K]['output']> => {
    return callRawTool<McpToolSchemas[K]['output']>(String(name), args, priority);
  };

  return {
    surface: 'mcp_app',

    getFleetState(opts) {
      return callRawTool<FleetStateSnapshot>(
        'app_get_fleet_state',
        opts?.includeOffline !== undefined ? { includeOffline: opts.includeOffline } : {},
        'normal',
      );
    },

    pollEvents(input) {
      return callTool(
        'app_poll_events',
        {
          afterEventSeq: input.afterEventSeq,
          ...(input.limit !== undefined ? { limit: input.limit } : {}),
        },
        'normal',
      );
    },

    // Urgent slot 4 reserved for human Allow/Deny clicks and emergency peer revocation!
    resolveApproval(input) {
      return callTool('app_resolve_approval', { ...input }, 'urgent');
    },

    cancelOrDispose(input) {
      return callTool('app_cancel_or_dispose', { ...input }, 'normal');
    },

    pairHost(input) {
      return callTool('app_pair_host', { ...input }, 'normal');
    },

    manageLease(input) {
      return callTool('app_manage_lease', { ...input }, 'normal');
    },

    readAuditTail(input) {
      return callTool(
        'app_read_audit_tail',
        {
          ...(input?.hostId !== undefined ? { hostId: input.hostId } : {}),
          ...(input?.limit !== undefined ? { limit: input.limit } : {}),
        },
        'normal',
      );
    },

    getSwarmWorkstreams(input) {
      return callTool(
        'app_get_swarm_workstreams',
        {
          ...(input?.swarmId !== undefined ? { swarmId: input.swarmId } : {}),
          ...(input?.includeDisposed !== undefined
            ? { includeDisposed: input.includeDisposed }
            : {}),
        },
        'normal',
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
      return callTool(
        'app_get_session_stream',
        {
          sessionId: input.sessionId,
          ...(input.hostId !== undefined ? { hostId: input.hostId } : {}),
          ...(input.afterEventSeq !== undefined ? { afterEventSeq: input.afterEventSeq } : {}),
          ...(input.limit !== undefined ? { limit: input.limit } : {}),
        },
        'normal',
      );
    },

    getAuthStatus(input?: AppAuthStatusInput) {
      return callRawTool<AppAuthStatusOutput>(
        'app_auth_status',
        input ? { ...input } : {},
        'normal',
      );
    },

    authAction(input: AppAuthActionInput) {
      return callRawTool<AppAuthActionOutput>('app_auth_action', { ...input }, 'normal');
    },

    discoverHosts(input?: AppDiscoverHostsInput) {
      return callRawTool<AppDiscoverHostsOutput>(
        'app_discover_hosts',
        input ? { ...input } : {},
        'normal',
      );
    },

    pairDiscoveredHost(input: AppPairDiscoveredInput) {
      return callRawTool<AppPairDiscoveredOutput>(
        'app_pair_discovered',
        { ...input },
        'normal',
      );
    },

    promotePeerTurbo(input: AppPromotePeerTurboInput) {
      return callRawTool<AppPromotePeerTurboOutput>(
        'app_promote_peer_turbo',
        { ...input },
        'normal',
      );
    },

    // Urgent slot 4: emergency per-device kill-switch NEVER queues behind discovery or polling!
    revokePeer(input: AppRevokePeerInput) {
      return callRawTool<AppRevokePeerOutput>('app_revoke_peer', { ...input }, 'urgent');
    },

    updateHostPolicy(input: AppUpdateHostPolicyUiInput) {
      return callRawTool<AppUpdateHostPolicyUiOutput>(
        'app_update_host_policy_ui',
        { ...input },
        'normal',
      );
    },

    getAgentCard(input) {
      return callTool(
        'app_get_agent_card',
        {
          hostId: input.hostId,
          ...(input.refresh !== undefined ? { refresh: input.refresh } : {}),
        },
        'normal',
      );
    },

    getSetupStatus(input?: AppGetSetupStatusInput) {
      return callRawTool<SetupStatusSnapshot>(
        'app_get_setup_status',
        input ? { ...input } : {},
        'normal',
      );
    },

    planSetup(input: AppPlanSetupInput) {
      return callRawTool<SetupPlan>('app_plan_setup', { ...input }, 'normal');
    },

    applySetup(input: AppApplySetupInput) {
      return callRawTool<SetupJob>('app_apply_setup', { ...input }, 'normal');
    },

    getSetupJob(jobId: string) {
      return callRawTool<SetupJob>('app_get_setup_job', { jobId }, 'normal');
    },

    getUpdateStatus() {
      return callRawTool<UpdateStatusSnapshot>('app_get_update_status', {}, 'normal');
    },

    checkUpdates(input?: { readonly force?: boolean | undefined }) {
      return callRawTool<UpdateStatusSnapshot>(
        'app_check_updates',
        input ? { ...input } : {},
        'normal',
      );
    },

    applyUpdate(input?: ApplyUpdateInput) {
      return callRawTool<ApplyUpdateResult>(
        'app_apply_update',
        input ? { ...input } : {},
        'normal',
      );
    },

    rollbackUpdate(input?: RollbackUpdateInput) {
      return callRawTool<RollbackUpdateResult>(
        'app_rollback_update',
        input ? { ...input } : {},
        'normal',
      );
    },

    setUpdateConfig(patch: UpdateConfigPatch) {
      return callRawTool<UpdateStatusSnapshot>('app_update_config', { ...patch }, 'normal');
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
      const caps = app.getHostCapabilities();
      if (!caps?.openLinks) {
        return { ok: false, error: 'Host view does not support openLinks capability.' };
      }
      try {
        const res = await app.openLink({ url: parsed.toString() });
        if (res?.isError) {
          return { ok: false, error: 'Host declined opening the external URL.' };
        }
        return { ok: true };
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    },

    async sendChatMessage(text: string) {
      const caps = app.getHostCapabilities();
      if (!caps?.message) {
        return { ok: false, error: 'Host view does not support sendMessage (global view).' };
      }
      try {
        const res = await app.sendMessage({
          role: 'user',
          content: [{ type: 'text', text }],
        });
        if (res?.isError) {
          return { ok: false, error: 'Host declined sendMessage request.' };
        }
        return { ok: true };
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    },

    async updateModelContext(text: string) {
      const caps = app.getHostCapabilities();
      if (!caps?.updateModelContext) {
        return { ok: false, error: 'Host view does not support updateModelContext (global view).' };
      }
      try {
        await app.updateModelContext({
          content: [{ type: 'text', text }],
        });
        return { ok: true };
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    },
  };
}

export interface MountedMcpFleetApp {
  readonly app: App;
  readonly controller: FleetBoardController;
  readonly scheduler: ToolCallScheduler;
  destroy(): void;
}

export async function mountMcpFleetApp(
  rootElement: HTMLElement,
  opts: { readonly pollIntervalMs?: number } = {},
): Promise<MountedMcpFleetApp> {
  const app = new App({ name: 'Remote Fleet', version: '9.0.1' }, {});
  const scheduler = new ToolCallScheduler(6, 12);
  const rawCaller = createRawToolCaller(app, scheduler);
  const transport = createMcpAppTransport(app, scheduler, rawCaller);
  const cockpitStore = createCockpitRuntimeStore();
  const cockpitApi = createMcpCockpitApiFromCaller(rawCaller, transport);
  const controller = createFleetBoardApp(rootElement, transport, {
    onRenderTabExtension: (
      tab: FleetTab,
      panel: HTMLElement,
      uiState: FleetOverviewState,
      ctx: FleetBoardRenderContext,
    ) => {
      if (typeof document === 'undefined') return;
      if (tab === 'fleet') {
        panel.appendChild(
          renderFleetCockpitExtension({
            doc: document,
            state: uiState,
            api: cockpitApi,
            store: cockpitStore,
            ctx,
          }),
        );
      } else if (tab === 'hub') {
        panel.appendChild(renderHubDashboard(document, uiState, cockpitApi, cockpitStore, ctx));
      } else if (tab === 'swarm') {
        panel.appendChild(
          renderSwarmCockpitExtension({
            doc: document,
            state: uiState,
            api: cockpitApi,
            store: cockpitStore,
            ctx,
          }),
        );
      } else if (tab === 'sessions') {
        panel.appendChild(
          renderSessionCockpitExtension({
            doc: document,
            state: uiState,
            api: cockpitApi,
            store: cockpitStore,
            ctx,
          }),
        );
      } else if (tab === 'setup') {
        panel.appendChild(
          renderSetupCockpitExtension({
            doc: document,
            state: uiState,
            api: cockpitApi,
            store: cockpitStore,
            ctx,
          }),
        );
      }
    },
  });

  let destroyed = false;
  let pollInFlight = false;
  let pollTimer: ReturnType<typeof setInterval> | null = null;
  let initialRefreshDone = false;
  let currentCaps: Pick<HostCapabilitiesSummary, 'canSendMessage' | 'canUpdateModelContext'> = {
    canSendMessage: false,
    canUpdateModelContext: false,
  };
  let accumulatedHostContext: Partial<McpHostContext> = {};

  const syncHostContext = (delta: Partial<McpHostContext> | undefined | null) => {
    const sdkContext = app.getHostContext();
    accumulatedHostContext = mergeMcpHostContext(
      mergeMcpHostContext(accumulatedHostContext, sdkContext),
      delta,
    );
    if (delta) {
      applyAllHostStyles(delta);
    } else if (sdkContext) {
      applyAllHostStyles(sdkContext);
    }
    applySurfaceAttribute(detectMcpDisplaySurface(accumulatedHostContext, currentCaps));
    controller.render();
  };

  let secondaryHydrated = false;
  let retryAttempt = 0;
  let nextRetryAtMs = 0;

  const hydrateSecondaryIfNeeded = () => {
    if (secondaryHydrated || destroyed || !controller.state.initialLoadSucceeded) return;
    secondaryHydrated = true;
    void controller.refreshLeases();
    if (!controller.state.authStatus) {
      void controller.refreshAuth();
    }
    void controller.refreshUpdateStatus();
    if (controller.state.activeTab === 'setup') {
      void controller.refreshSetupStatus();
    } else if (controller.state.activeTab === 'swarm') {
      void controller.refreshSwarmWorkstreams();
    } else if (
      controller.state.activeTab === 'sessions' &&
      controller.state.selectedSessionId
    ) {
      void controller.refreshSessionStream(controller.state.selectedSessionId);
    }
  };

  const ensureInitialRefresh = () => {
    if (initialRefreshDone || destroyed) return;
    initialRefreshDone = true;
    void controller.refresh().then(() => {
      if (!destroyed && controller.state.initialLoadSucceeded && !controller.state.lastRefreshError) {
        retryAttempt = 0;
        nextRetryAtMs = 0;
        hydrateSecondaryIfNeeded();
      }
    });
  };

  // CRITICAL SEP-1865 rule: register ALL notification handlers BEFORE calling app.connect()!
  app.ontoolinput = (params) => {
    const args = params.arguments;
    if (args && typeof args === 'object') {
      const tab = args['tab'];
      const hostId = typeof args['hostId'] === 'string' && args['hostId'].trim()
        ? args['hostId'].trim()
        : undefined;
      const sessionId = typeof args['sessionId'] === 'string' && args['sessionId'].trim()
        ? args['sessionId'].trim()
        : undefined;
      if (isValidTab(tab)) {
        controller.selectTab(tab, { hostId, sessionId });
      } else if (hostId || sessionId) {
        controller.selectTab(sessionId ? 'sessions' : 'fleet', { hostId, sessionId });
      }
    }
  };

  app.ontoolresult = (result) => {
    if (result.isError) {
      controller.showToast('Initial fleet tool returned an error.', 'err');
      ensureInitialRefresh();
      return;
    }
    const sc = result.structuredContent as OpenFleetStructuredContent | undefined;
    const focusHostId =
      typeof sc?.focusHostId === 'string' && sc.focusHostId.trim()
        ? sc.focusHostId.trim()
        : undefined;
    const focusSessionId =
      typeof sc?.focusSessionId === 'string' && sc.focusSessionId.trim()
        ? sc.focusSessionId.trim()
        : undefined;

    if (sc?.initialTab && isValidTab(sc.initialTab)) {
      controller.selectTab(sc.initialTab, {
        hostId: focusHostId,
        sessionId: focusSessionId,
      });
    } else if (focusHostId || focusSessionId) {
      controller.selectTab(focusSessionId ? 'sessions' : 'fleet', {
        hostId: focusHostId,
        sessionId: focusSessionId,
      });
    }
    ensureInitialRefresh();
  };

  app.ontoolcancelled = (params) => {
    controller.setConnectionStatus(
      'disconnected',
      params.reason ? `Cancelled: ${params.reason}` : 'Cancelled',
    );
  };

  app.onhostcontextchanged = (ctx) => {
    syncHostContext(ctx);
  };

  try {
    await app.connect();
  } catch (err) {
    controller.setConnectionStatus(
      'error',
      err instanceof Error ? err.message : 'MCP host connection failed',
    );
    return {
      app,
      controller,
      scheduler,
      destroy() {
        destroyed = true;
        controller.destroy();
      },
    };
  }

  // Gate conversation capabilities cleanly, then apply host context & surface
  const caps = app.getHostCapabilities();
  const canSendMessage = Boolean(caps?.message);
  const canUpdateModelContext = Boolean(caps?.updateModelContext);
  const canToggleAuxPane = false;
  currentCaps = { canSendMessage, canUpdateModelContext };
  controller.setCapabilities({
    canSendMessage,
    canUpdateModelContext,
    canToggleAuxPane,
    isGlobalView: !canSendMessage && !canUpdateModelContext,
  });
  syncHostContext(app.getHostContext());
  controller.setConnectionStatus('live', 'Live');
  ensureInitialRefresh();

  // Gentle delta polling with strict single in-flight guard + automatic recovery if initial refresh failed
  const pollMs = opts.pollIntervalMs ?? 2500;
  const REFRESH_RETRY_BACKOFF_MS = [2500, 5000, 10_000, 15_000];
  let pollTickCount = 0;
  if (pollMs > 0) {
    pollTimer = setInterval(() => {
      if (destroyed || pollInFlight) return;
      if (typeof document !== 'undefined' && document.hidden) return;
      pollTickCount += 1;

      if (!controller.state.initialLoadSucceeded || controller.state.lastRefreshError) {
        const nowMs = Date.now();
        if (nowMs < nextRetryAtMs) return;
        pollInFlight = true;
        const waitMs = REFRESH_RETRY_BACKOFF_MS[Math.min(retryAttempt, REFRESH_RETRY_BACKOFF_MS.length - 1)]!;
        retryAttempt += 1;
        nextRetryAtMs = nowMs + waitMs;
        void controller
          .refresh()
          .then(() => {
            if (destroyed) return;
            if (controller.state.initialLoadSucceeded && !controller.state.lastRefreshError) {
              retryAttempt = 0;
              nextRetryAtMs = 0;
              hydrateSecondaryIfNeeded();
            }
          })
          .finally(() => {
            pollInFlight = false;
          });
        return;
      }

      retryAttempt = 0;
      nextRetryAtMs = 0;
      pollInFlight = true;
      void transport
        .pollEvents({ afterEventSeq: { ...controller.state.cursors }, limit: 100 })
        .then((res) => {
          if (destroyed) return;
          for (const ev of res.events ?? []) {
            controller.applyEvent(ev);
            if (ev.type === 'host.config_updated' && ev.hostId && cockpitStore.hostConfigsById[ev.hostId]) {
              const targetHostId = ev.hostId;
              void cockpitApi
                .getHostConfig(targetHostId)
                .then((cfg) => {
                  if (destroyed) return;
                  cockpitStore.hostConfigsById[targetHostId] = cfg;
                  controller.render();
                })
                .catch(() => {
                  // Ignore transient host config refresh errors during polling
                });
            }
          }
          if (res.cursors) {
            for (const [h, seq] of Object.entries(res.cursors)) {
              controller.state.cursors[h] = Math.max(controller.state.cursors[h] ?? 0, seq);
            }
          }
          if (Array.isArray(res.pendingApprovals)) {
            const nextPending = res.pendingApprovals.filter((a) => a.status === 'pending');
            const prevSig = controller.state.pendingApprovals
              .map((a) => `${a.approvalId}:${a.status}:${a.expiresAt}`)
              .join('|');
            const nextSig = nextPending
              .map((a) => `${a.approvalId}:${a.status}:${a.expiresAt}`)
              .join('|');
            if (prevSig !== nextSig) {
              controller.state.pendingApprovals = nextPending;
              controller.render();
            }
          }
          if (controller.state.activeTab === 'swarm' && pollTickCount % 3 === 0) {
            void controller.refreshSwarmWorkstreams();
          }
        })
        .catch(() => {
          // Transient poll errors will recover on next interval or explicit Refresh
        })
        .finally(() => {
          pollInFlight = false;
        });
    }, pollMs);
  }

  return {
    app,
    controller,
    scheduler,
    destroy() {
      destroyed = true;
      if (pollTimer !== null) clearInterval(pollTimer);
      controller.destroy();
    },
  };
}

// Auto-mount only in browser runtime when #root exists
if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  const boot = () => {
    const root = document.getElementById('root');
    if (root) {
      void mountMcpFleetApp(root);
    }
  };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot, { once: true });
  } else {
    boot();
  }
}
