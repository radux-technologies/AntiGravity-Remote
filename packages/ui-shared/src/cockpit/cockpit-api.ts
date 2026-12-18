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
import type { FleetStateSnapshot, UpdateConfigPatch, UpdateStatusSnapshot } from '../types.js';

export class CockpitClientError extends Error {
  readonly status?: number | undefined;
  readonly code?: string | undefined;

  constructor(message: string, status?: number, code?: string) {
    super(message);
    this.name = 'CockpitClientError';
    if (status !== undefined) this.status = status;
    if (code !== undefined) this.code = code;
  }
}

export function isCockpitErrorCode(err: unknown, codes: readonly string[]): boolean {
  if (
    err &&
    typeof err === 'object' &&
    'code' in err &&
    typeof (err as { code?: unknown }).code === 'string'
  ) {
    if (codes.includes((err as { code: string }).code)) return true;
  }
  const msg = err instanceof Error ? err.message : typeof err === 'string' ? err : '';
  if (!msg) return false;
  return codes.some((code) => msg.includes(code));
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

export interface CockpitApi {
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
  getAgentCard?(
    input: McpToolSchemas['app_get_agent_card']['input'],
  ): Promise<McpToolSchemas['app_get_agent_card']['output']>;
  getUpdateConfig(): Promise<UpdateStatusSnapshot & { hasGithubToken?: boolean }>;
  setUpdateConfig(patch: UpdateConfigPatch): Promise<UpdateStatusSnapshot & { hasGithubToken?: boolean }>;
  runFleetUpgrade(opts: {
    readonly hostIds?: readonly string[] | undefined;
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
  discoverSwarms(
    refresh?: boolean,
  ): Promise<McpToolSchemas['app_discover_swarms']['output']>;
  handoffToChat(
    input: McpToolSchemas['app_handoff_to_chat']['input'],
  ): Promise<McpToolSchemas['app_handoff_to_chat']['output']>;
}

export type SidecarCockpitApi = CockpitApi;
