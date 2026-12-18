import type {
  DaemonLogEntry,
  FleetUpgradeJobState,
  HostConfigSnapshot,
  HostDiagnosticsSnapshot,
  HubConfig,
  HubMetricsRange,
  McpRuntimeStatus,
  QueuedTurnSummary,
  ReconcileFirewallResponse,
  RemoteEvent,
} from '@ag-remote/protocol';
import type { UpdateStatusSnapshot } from '../types.js';
import type {
  Ag2HealthResponse,
  HeadscaleOverviewResponse,
  HubDiagnosticsResponse,
  HubLogsResponse,
  HubMetricsResponse,
  RemoteHubStatusResponse,
} from './cockpit-api.js';

export interface HostPolicyFormDraft {
  configHash: string;
  maxAllowedMode: string;
  defaultDriver: string;
  maxConcurrentSessions: string;
  sessionSharingPolicy: string;
  agentControlPolicy: string;
  allowEphemeralBranchPush: boolean;
}

export interface HostA2aFormDraft {
  configHash: string;
  enabled: boolean;
  jsonRpc: boolean;
  rest: boolean;
  grpc: boolean;
  grpcPort: string;
  confirmHostId: string;
}

export type HubDashboardSection = 'all' | 'local' | 'remote' | 'headscale' | 'analytics';

export interface SessionUiControlsState {
  modelDraft: string;
  modeDraft: 'bridged' | 'sandbox_auto' | 'turbo';
  composerText: string;
  sendMode: 'queue' | 'steer';
  forkFallbackNotice?: { model?: string; mode?: 'bridged' | 'sandbox_auto' | 'turbo'; reason: string } | null;
  queue: readonly QueuedTurnSummary[];
  historyEvents: readonly RemoteEvent[];
  historyHasMore: boolean;
  historyOldestSeq?: number | undefined;
  historyFilter: string;
  patchText?: string | undefined;
  patchStats?: string | undefined;
  ephemeralBranchResult?: { branchName: string; commitSha: string; remoteName: string } | null;
  artifactPathDraft: string;
  artifactContent?: string | undefined;
}

export interface CockpitRuntimeStore {
  workspaceUris: string[];
  workspaceFilter: string;
  hubConfig: HubConfig | null;
  hubConfigLoading: boolean;
  selectedAdminHostId: string | null;
  hostConfigsById: Record<string, HostConfigSnapshot>;
  diagnosticsByHostId: Record<string, HostDiagnosticsSnapshot>;
  logsByHostId: Record<string, readonly DaemonLogEntry[]>;
  adminEscalationCliHintByHostId: Record<string, string>;
  extendedUpdateStatus: (UpdateStatusSnapshot & { hasGithubToken?: boolean }) | null;
  fleetUpgradeJob: FleetUpgradeJobState | null;
  ag2Health: Ag2HealthResponse | null;
  sessionControlsById: Record<string, SessionUiControlsState>;
  swarmFeedFilter: 'unified' | 'local' | 'remote';
  swarmChannelFilter: string;
  swarmComposerSwarmId: string;
  swarmComposerChannel: string;
  swarmComposerText: string;
  swarmSelectedConvId: string;
  policyDraftsByHostId: Record<string, HostPolicyFormDraft>;
  a2aDraftsByHostId: Record<string, HostA2aFormDraft>;
  hubSection: HubDashboardSection;
  hubLoaded: boolean;
  hubDiagnostics: HubDiagnosticsResponse | null;
  hubLogs: HubLogsResponse | null;
  hubLogLines: number;
  remoteHubStatus: RemoteHubStatusResponse | null;
  hubMetrics: HubMetricsResponse | null;
  hubMetricsRange: HubMetricsRange;
  hubMetricsSourceId: string;
  hubKnownMetricSources: string[];
  headscaleOverview: HeadscaleOverviewResponse | null;
  mcpRuntimeStatus: McpRuntimeStatus | null;
  firewallPreviewByHostId: Record<string, ReconcileFirewallResponse>;
  hubErrors: Record<string, string>;
  hubUnrevokeDraft: string;
  hubPruneSwarmDraft: string;
  busy: Record<string, boolean>;
}

export function createCockpitRuntimeStore(): CockpitRuntimeStore {
  return {
    workspaceUris: [],
    workspaceFilter: '',
    hubConfig: null,
    hubConfigLoading: false,
    selectedAdminHostId: null,
    hostConfigsById: {},
    diagnosticsByHostId: {},
    logsByHostId: {},
    adminEscalationCliHintByHostId: {},
    extendedUpdateStatus: null,
    fleetUpgradeJob: null,
    ag2Health: null,
    sessionControlsById: {},
    swarmFeedFilter: 'unified',
    swarmChannelFilter: 'all',
    swarmComposerSwarmId: '',
    swarmComposerChannel: 'main',
    swarmComposerText: '',
    swarmSelectedConvId: '',
    policyDraftsByHostId: {},
    a2aDraftsByHostId: {},
    hubSection: 'all',
    hubLoaded: false,
    hubDiagnostics: null,
    hubLogs: null,
    hubLogLines: 200,
    remoteHubStatus: null,
    hubMetrics: null,
    hubMetricsRange: '24h',
    hubMetricsSourceId: 'all',
    hubKnownMetricSources: [],
    headscaleOverview: null,
    mcpRuntimeStatus: null,
    firewallPreviewByHostId: {},
    hubErrors: {},
    hubUnrevokeDraft: '',
    hubPruneSwarmDraft: '',
    busy: {},
  };
}

export function getOrCreateSessionControls(
  store: CockpitRuntimeStore,
  sessionId: string,
  defaults?: {
    readonly model?: string | undefined;
    readonly mode?: 'bridged' | 'sandbox_auto' | 'turbo' | undefined;
    readonly queue?: readonly QueuedTurnSummary[] | undefined;
  },
): SessionUiControlsState {
  let entry = store.sessionControlsById[sessionId];
  if (!entry) {
    entry = {
      modelDraft: defaults?.model ?? '',
      modeDraft: defaults?.mode ?? 'bridged',
      composerText: '',
      sendMode: 'queue',
      forkFallbackNotice: null,
      queue: defaults?.queue ?? [],
      historyEvents: [],
      historyHasMore: false,
      historyFilter: 'all',
      artifactPathDraft: '',
    };
    store.sessionControlsById[sessionId] = entry;
  } else if (defaults?.queue) {
    entry.queue = defaults.queue;
  }
  return entry;
}
