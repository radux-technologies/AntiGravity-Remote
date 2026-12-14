import type {
  DaemonLogEntry,
  FleetUpgradeJobState,
  HostConfigSnapshot,
  HostDiagnosticsSnapshot,
  HubConfig,
  QueuedTurnSummary,
  RemoteEvent,
} from '@ag-remote/protocol';
import type { UpdateStatusSnapshot } from '@ag-remote/ui-shared';
import type { Ag2HealthResponse } from './cockpit-client.js';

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
