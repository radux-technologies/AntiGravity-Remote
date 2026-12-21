import type {
  A2aProtocolBinding,
  ApprovalRequest,
  AuditLogEntry,
  AuthHealthWarning,
  CapabilityLease,
  DriverKind,
  EventEnvelope,
  FleetUpgradeJobState,
  HostCard,
  HostFreshnessStatus,
  HostIdentityAndTransportSummary,
  HostTransportStatus,
  McpToolSchemas,
  PermissionMode,
  QueuedTurnSummary,
  RemoteSessionState,
  SessionStreamEntry,
  SwarmWorkstreamSnapshot,
  SwarmWorkstreamWorker,
  TransportKind,
} from '@ag-remote/protocol';

export type FleetTab = 'fleet' | 'hub' | 'swarm' | 'sessions' | 'approvals' | 'setup' | 'audit';
export type SurfaceMode = 'mcp_app' | 'sidecar';
export type DisplaySurface = 'inline' | 'aux_pane' | 'global';
export type ConnectionStatus = 'connecting' | 'live' | 'reconnecting' | 'disconnected' | 'error';
export type HostOnlineStatus = 'online' | 'offline' | 'degraded' | 'unknown';
export type SessionFilter = 'all' | 'active' | 'needs_input' | 'ended';
export type SessionScopeFilter =
  | 'all'
  | 'originator'
  | 'local_inbound'
  | 'same_owner_peer'
  | 'history';
export type SwarmFilter = 'all' | 'active' | 'history';
export type SessionStreamFilter = 'all' | 'message' | 'thought' | 'tools' | 'diff';
export type WizardKind =
  | 'none'
  | 'pair'
  | 'lease'
  | 'discover'
  | 'sas_step_up'
  | 'transport_order'
  | 'allowed_identities';

export interface HostCapabilitiesSummary {
  readonly canSendMessage: boolean;
  readonly canUpdateModelContext: boolean;
  readonly canToggleAuxPane?: boolean | undefined;
  readonly isGlobalView: boolean;
}

export interface UiToast {
  readonly text: string;
  readonly kind: 'ok' | 'err' | 'warn';
}

export interface DriverPillMeta {
  readonly kind: DriverKind;
  readonly label: string;
  readonly className: string;
}

export type UiSwarmWorkstreamWorker = SwarmWorkstreamWorker & {
  readonly driverKind?: DriverKind | undefined;
  readonly driverProfile?: string | undefined;
};

export interface RedactedPendingHeadlessAuth {
  readonly sessionId: string;
  readonly brokerUrl?: string | undefined;
  readonly flowKind?: 'desktop_pkce' | 'cli_device' | undefined;
  readonly authUrl?: string | undefined;
  readonly verificationUrl: string;
  readonly verificationUrlComplete?: string | undefined;
  readonly userCode?: string | undefined;
  readonly expiresAt: string;
  readonly pollIntervalSec?: number | undefined;
}

export interface RedactedAuthStatus {
  readonly signedIn: boolean;
  readonly hostId?: string | undefined;
  readonly email?: string | undefined;
  readonly sub?: string | undefined;
  readonly hd?: string | undefined;
  readonly brokerUrl?: string | undefined;
  readonly signedInAt?: string | undefined;
  readonly expiresAt?: string | undefined;
  readonly identityProvider?: 'google-oidc-broker' | 'overlay-whois' | 'pinned-key-only' | undefined;
  readonly overlayAvailable?: boolean | undefined;
  readonly overlayIdentity?: string | undefined;
  readonly overlayNodeStableId?: string | undefined;
  readonly pendingHeadlessAuth?: RedactedPendingHeadlessAuth | undefined;
}

export interface DiscoveredHostSummary {
  readonly hostId: string;
  readonly displayName: string;
  readonly publicKeyPem?: string | undefined;
  readonly ownerEmail?: string | undefined;
  readonly ownerHd?: string | undefined;
  readonly source: 'broker' | 'overlay' | 'both';
  readonly identityProvider?: 'google-oidc-broker' | 'overlay-whois' | 'pinned-key-only' | undefined;
  readonly availableTransports: readonly TransportKind[];
  readonly relayEndpoint?: string | undefined;
  readonly overlayEndpoint?: string | undefined;
  readonly overlayNodeStableId?: string | undefined;
  readonly autoEnrollMaxMode: 'bridged' | 'sandbox_auto';
  readonly alreadyPaired: boolean;
  readonly enrollmentStatus: 'discovered' | 'auto_enrolled' | 'trusted_turbo';
  readonly stepUpRequiredForTurbo: boolean;
  readonly lastSeenAt?: string | undefined;
}

export type FleetStateSnapshot = Omit<
  McpToolSchemas['app_get_fleet_state']['output'],
  'authStatus' | 'transportSummaryByHostId' | 'healthAlerts'
> & {
  readonly authStatus?: RedactedAuthStatus | null | undefined;
  readonly transportSummaryByHostId?: Record<string, HostIdentityAndTransportSummary> | undefined;
  readonly healthAlerts?: readonly AuthHealthWarning[] | undefined;
  readonly swarmWorkstreams?: readonly SwarmWorkstreamSnapshot[] | undefined;
  readonly hostStatusById?: Readonly<Record<string, HostOnlineStatus>> | undefined;
  readonly a2aBindingByHostId?: Readonly<Record<string, A2aProtocolBinding>> | undefined;
  readonly agentCardsByHostId?: Readonly<Record<string, Record<string, unknown>>> | undefined;
};

export type AppGetAgentCardInput = McpToolSchemas['app_get_agent_card']['input'];
export type AppGetAgentCardOutput = McpToolSchemas['app_get_agent_card']['output'];

export interface HostAgentCardState {
  readonly hostId: string;
  readonly agentCard: Record<string, unknown> | null;
  readonly verified: boolean;
  readonly verifiedKid?: string | undefined;
  readonly verificationError?: string | undefined;
  readonly binding?: A2aProtocolBinding | undefined;
  readonly fetchedAt?: string | undefined;
  readonly loading?: boolean | undefined;
  readonly error?: string | undefined;
}

export interface SessionStreamBuffer {
  readonly entries: SessionStreamEntry[];
  lastEventSeq: number;
  loading: boolean;
  truncated: boolean;
  error?: string | undefined;
}

export interface AppAuthStatusInput {
  readonly refreshOverlay?: boolean | undefined;
}

export type AppAuthStatusOutput = RedactedAuthStatus;

export interface AppAuthActionInput {
  readonly action: 'start_login' | 'poll_login' | 'logout';
  readonly brokerUrl?: string | undefined;
  readonly flowKind?: 'desktop_pkce' | 'cli_device' | undefined;
  readonly headless?: boolean | undefined;
  readonly sessionId?: string | undefined;
}

export interface AppAuthActionOutput {
  readonly ok: boolean;
  readonly status: 'signed_in' | 'pending' | 'signed_out';
  readonly authStatus: RedactedAuthStatus;
  readonly authUrl?: string | undefined;
  readonly verificationUrl?: string | undefined;
  readonly verificationUrlComplete?: string | undefined;
  readonly userCode?: string | undefined;
  readonly sessionId?: string | undefined;
  readonly expiresAt?: string | undefined;
  readonly pollIntervalSec?: number | undefined;
}

export interface AppDiscoverHostsInput {
  readonly includePaired?: boolean | undefined;
  readonly brokerUrl?: string | undefined;
  readonly includeOverlay?: boolean | undefined;
  readonly includeBroker?: boolean | undefined;
}

export interface AppDiscoverHostsOutput {
  readonly hosts: readonly DiscoveredHostSummary[];
  readonly brokerUrl?: string | undefined;
  readonly overlayAvailable: boolean;
  readonly warnings?: readonly string[] | undefined;
}

export interface AppPairDiscoveredInput {
  readonly hostId: string;
  readonly maxMode?: 'bridged' | 'sandbox_auto' | undefined;
  readonly ttlSec?: number | undefined;
  readonly permanent?: boolean | undefined;
  readonly brokerUrl?: string | undefined;
}

export interface AppPairDiscoveredOutput {
  readonly paired: boolean;
  readonly hostId: string;
  readonly displayName: string;
  readonly effectiveMaxMode: 'bridged' | 'sandbox_auto';
  readonly stepUpRequiredForTurbo: boolean;
  readonly lease?: CapabilityLease | undefined;
  readonly sasCode?: string | undefined;
}

export interface AppPromotePeerTurboInput {
  readonly action: 'challenge' | 'confirm';
  readonly hostId: string;
  readonly peerHostId?: string | undefined;
  readonly challengeId?: string | undefined;
  readonly sasCode?: string | undefined;
  readonly confirmTurbo?: boolean | undefined;
  readonly ttlSec?: number | undefined;
  readonly permanent?: boolean | undefined;
  readonly unlimited?: boolean | undefined;
  readonly unrestricted?: boolean | undefined;
}

export interface AppPromotePeerTurboOutput {
  readonly status: 'challenge_issued' | 'promoted';
  readonly hostId: string;
  readonly peerHostId: string;
  readonly challengeId?: string | undefined;
  readonly sasDigits?: string | undefined;
  readonly sasCodeDisplay?: string | undefined;
  readonly sasWordsDisplay?: string | undefined;
  readonly sasFormatted?: string | undefined;
  readonly expiresAt?: string | undefined;
  readonly cliFallbackCommand?: string | undefined;
  readonly turboPromotedAt?: string | undefined;
  readonly turboSasFingerprint?: string | undefined;
  readonly lease?: CapabilityLease | undefined;
}

export interface AppRevokePeerInput {
  readonly hostId: string;
  readonly peerHostId?: string | undefined;
  readonly reason?: string | undefined;
  readonly brokerUrl?: string | undefined;
  readonly removeKnownHost?: boolean | undefined;
}

export interface AppRevokePeerOutput {
  readonly revoked: boolean;
  readonly hostId: string;
  readonly revokedAt: string;
  readonly reason?: string | undefined;
  readonly brokerRevoked: boolean;
  readonly disconnectedSockets?: number | undefined;
  readonly revokedLeaseCount: number;
  readonly revokedLeaseIds: readonly string[];
  readonly warnings?: readonly string[] | undefined;
}

export interface AppUpdateHostPolicyUiInput {
  readonly hostId?: string | undefined;
  readonly transportOrder?: readonly TransportKind[] | 'default' | undefined;
  readonly allowedIdentities?: readonly string[] | undefined;
  readonly addAllowedIdentity?: string | undefined;
  readonly removeAllowedIdentity?: string | undefined;
}

export interface AppUpdateHostPolicyUiOutput {
  readonly ok: boolean;
  readonly hostId?: string | undefined;
  readonly transportOrder?: readonly TransportKind[] | undefined;
  readonly allowedIdentities?: readonly string[] | undefined;
  readonly warnings?: readonly string[] | undefined;
}

export type SetupCardMode = 'core' | 'relay' | 'lan_mtls' | 'overlay';
export type SetupMode = SetupCardMode | 'all';
export type SetupCheckStatus = 'pass' | 'warn' | 'fail';
export type SetupCardStatus = 'ready' | 'needs_config' | 'missing_deps' | 'error';

export interface SetupCheckItem {
  readonly id: string;
  readonly label: string;
  readonly status: SetupCheckStatus;
  readonly detail: string;
  readonly fixable: boolean;
  readonly requiresAdmin?: boolean | undefined;
}

export interface SetupModeCard {
  readonly mode: SetupCardMode;
  readonly title: string;
  readonly description: string;
  readonly status: SetupCardStatus;
  readonly ready: boolean;
  readonly summary: string;
  readonly checks: readonly SetupCheckItem[];
  readonly missingPrereqs: readonly string[];
  readonly canAutoConfigure: boolean;
  readonly requiresAdminForFullSetup: boolean;
}

export interface SetupDetectedEndpoints {
  readonly brokerUrl?: string | undefined;
  readonly lanIps: readonly string[];
  readonly httpsPort: number;
  readonly overlayIp?: string | undefined;
  readonly overlayDnsName?: string | undefined;
}

export interface SetupStatusSnapshot {
  readonly checkedAt: string;
  readonly platform: string;
  readonly arch: string;
  readonly hostname: string;
  readonly configDir: string;
  readonly hostId: string;
  readonly isElevated: boolean;
  readonly overallStatus: SetupCardStatus;
  readonly cards: readonly SetupModeCard[];
  readonly detectedEndpoints: SetupDetectedEndpoints;
}

export interface SetupPlanOptions {
  readonly brokerUrl?: string | undefined;
  readonly headscaleUrl?: string | undefined;
  readonly httpsPort?: number | undefined;
  readonly tlsMode?: 'mtls' | 'pinned-pop' | undefined;
  readonly sanDnsNames?: readonly string[] | undefined;
  readonly sanIpAddresses?: readonly string[] | undefined;
  readonly installDeps?: boolean | undefined;
  readonly unrestrictedTurbo?: boolean | undefined;
}

export interface SetupPlanStep {
  readonly stepId: string;
  readonly mode: SetupCardMode;
  readonly title: string;
  readonly description: string;
  readonly scope: 'user' | 'admin';
  readonly alreadySatisfied: boolean;
  readonly commandPreview?: string | undefined;
  readonly filesTouched: readonly string[];
  readonly requiresRestart: boolean;
}

export interface SetupPlan {
  readonly planId: string;
  readonly planHash: string;
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly modes: readonly SetupMode[];
  readonly steps: readonly SetupPlanStep[];
  readonly pendingUserSteps: number;
  readonly pendingAdminSteps: number;
  readonly hasAdminSteps: boolean;
  readonly adminScript?: string | undefined;
  readonly adminScriptShell?: 'pwsh' | 'bash' | undefined;
  readonly warnings: readonly string[];
}

export interface SetupJobStepResult {
  readonly stepId: string;
  readonly mode: SetupCardMode;
  readonly title: string;
  readonly scope: 'user' | 'admin';
  readonly status: 'pending' | 'running' | 'completed' | 'skipped' | 'failed' | 'needs_elevation';
  readonly startedAt?: string | undefined;
  readonly completedAt?: string | undefined;
  readonly message?: string | undefined;
  readonly error?: string | undefined;
}

export interface SetupJobLogEntry {
  readonly seq: number;
  readonly timestamp: string;
  readonly stepId?: string | undefined;
  readonly level: 'info' | 'warn' | 'error';
  readonly message: string;
}

export interface SetupJob {
  readonly jobId: string;
  readonly planId: string;
  readonly planHash: string;
  readonly modes: readonly SetupMode[];
  readonly status: 'queued' | 'running' | 'completed' | 'partial_needs_elevation' | 'failed';
  readonly startedAt: string;
  readonly completedAt?: string | undefined;
  readonly includeAdminElevation: boolean;
  readonly steps: readonly SetupJobStepResult[];
  readonly logs: readonly SetupJobLogEntry[];
  readonly adminScript?: string | undefined;
  readonly adminScriptShell?: 'pwsh' | 'bash' | undefined;
  readonly requiresRestart: boolean;
  readonly error?: string | undefined;
}

export interface AppGetSetupStatusInput {
  readonly modes?: readonly SetupMode[] | undefined;
}

export interface AppPlanSetupInput {
  readonly modes: readonly SetupMode[];
  readonly options?: SetupPlanOptions | undefined;
}

export interface AppApplySetupInput {
  readonly planHash: string;
  readonly includeAdminElevation?: boolean | undefined;
  readonly confirmTurbo?: boolean | undefined;
  readonly options?: SetupPlanOptions | undefined;
}

export type UpdateChannel = 'stable';
export type UpdateChannelInput = UpdateChannel;
export type UpdateAuthSource = 'gh_cli' | 'env_token' | 'config_pat' | 'public' | 'none';
export type UpdateStateKind =
  | 'up_to_date'
  | 'update_available'
  | 'downloading'
  | 'applying'
  | 'applied_reload_required'
  | 'error'
  | 'unknown';

export interface UpdateConfig {
  readonly repo: string;
  readonly channel: UpdateChannel;
  readonly autoCheck: boolean;
  readonly autoApply: boolean;
  readonly checkIntervalMinutes: number;
  readonly autoRolloutFleet?: boolean | undefined;
  readonly autoRefreshMcp?: boolean | undefined;
  readonly autoRestartOnStalePlugin?: boolean | undefined;
  readonly updatePlugin: boolean;
  readonly updateHostDaemon: boolean;
  readonly updateCli: boolean;
  readonly hasCustomToken: boolean;
}

export interface UpdateConfigPatch {
  readonly repo?: string | undefined;
  readonly channel?: UpdateChannelInput | undefined;
  readonly autoCheck?: boolean | undefined;
  readonly autoApply?: boolean | undefined;
  readonly checkIntervalMinutes?: number | undefined;
  readonly autoRolloutFleet?: boolean | undefined;
  readonly autoRefreshMcp?: boolean | undefined;
  readonly autoRestartOnStalePlugin?: boolean | undefined;
  readonly updatePlugin?: boolean | undefined;
  readonly updateHostDaemon?: boolean | undefined;
  readonly updateCli?: boolean | undefined;
  readonly githubToken?: string | null | undefined;
}

export interface ReleaseAssetInfo {
  readonly name: string;
  readonly size: number;
  readonly downloadUrl?: string | undefined;
  readonly contentType?: string | undefined;
}

export interface AvailableReleaseInfo {
  readonly version: string;
  readonly tagName: string;
  readonly name: string;
  readonly prerelease: boolean;
  readonly publishedAt: string;
  readonly htmlUrl: string;
  readonly releaseNotesPreview?: string | undefined;
  readonly assets: readonly ReleaseAssetInfo[];
}

export interface UpdateStatusSnapshot {
  readonly currentVersion: string;
  readonly latestVersion?: string | undefined;
  readonly updateAvailable: boolean;
  readonly state: UpdateStateKind;
  readonly repo: string;
  readonly authSource: UpdateAuthSource;
  readonly lastCheckedAt?: string | undefined;
  readonly nextCheckAt?: string | undefined;
  readonly latestRelease?: AvailableReleaseInfo | undefined;
  readonly config: UpdateConfig;
  readonly rollbackAvailable: boolean;
  readonly rollbackVersion?: string | undefined;
  readonly reloadRequired: boolean;
  readonly reloadMessage?: string | undefined;
  readonly appliedVersion?: string | undefined;
  readonly lastAppliedAt?: string | undefined;
  readonly lastError?: string | undefined;
  readonly fleetUpgradeCommand?: string | undefined;
}

export interface ApplyUpdateInput {
  readonly version?: string | undefined;
  readonly updatePlugin?: boolean | undefined;
  readonly updateHostDaemon?: boolean | undefined;
  readonly updateCli?: boolean | undefined;
  readonly triggerFleetUpgrade?: boolean | undefined;
}

export interface ApplyUpdateResult {
  readonly ok: boolean;
  readonly status: 'applied' | 'scheduled_restart' | 'up_to_date' | 'failed';
  readonly fromVersion: string;
  readonly toVersion: string;
  readonly updatedComponents: readonly ('plugin' | 'host_daemon' | 'cli')[];
  readonly rollbackVersion?: string | undefined;
  readonly reloadRequired: boolean;
  readonly mcpRefreshed: boolean;
  readonly message: string;
  readonly fleetUpgradeCommand?: string | undefined;
  readonly error?: string | undefined;
}

export interface RollbackUpdateInput {
  readonly version?: string | undefined;
}

export interface RollbackUpdateResult {
  readonly ok: boolean;
  readonly restoredVersion: string;
  readonly previousVersion: string;
  readonly reloadRequired: boolean;
  readonly mcpRefreshed: boolean;
  readonly message: string;
  readonly error?: string | undefined;
}

export interface SetupOptionsDraft {
  brokerUrl: string;
  headscaleUrl: string;
  httpsPort: string;
  tlsMode: 'mtls' | 'pinned-pop';
  installDeps: boolean;
  unrestrictedTurbo: boolean;
}

export interface PairWizardDraft {
  pairingToken: string;
  transportKind: '' | TransportKind;
}

export interface LeaseWizardDraft {
  hostId: string;
  allowedWorkspaces: string;
  maxMode: PermissionMode;
  ttlSec: string;
  permanent: boolean;
  unlimited: boolean;
  confirmTurbo: boolean;
}

export interface SasStepUpDraft {
  hostId: string;
  peerHostId: string;
  challengeId: string;
  sasCodeDisplay: string;
  sasWordsDisplay: string;
  inputSas: string;
  expiresAt: string;
  cliFallbackCommand: string;
  permanent: boolean;
  ttlSec: string;
  confirmTurbo: boolean;
}

export interface TransportOrderDraft {
  hostId: string;
  order: TransportKind[];
  allowedIdentities: string[];
  newIdentityInput: string;
}

export interface FleetOverviewState {
  readonly surface: SurfaceMode;
  connected: boolean;
  connectionStatus: ConnectionStatus;
  connectionDetail: string;
  loading: boolean;
  activeTab: FleetTab;
  sessionFilter: SessionFilter;
  sessionScopeFilter: SessionScopeFilter;
  sessionHostFilter: string | null;
  narrowSessionDetailOpen: boolean;
  localHostId: string | null;
  localHostCard: HostCard | null;
  hosts: HostCard[];
  hostStatusById: Record<string, HostOnlineStatus>;
  hostFreshnessById?: Record<string, HostFreshnessStatus> | undefined;
  transportStatusById: Record<string, HostTransportStatus>;
  transportSummaryByHostId: Record<string, HostIdentityAndTransportSummary>;
  authStatus: RedactedAuthStatus | null;
  authBrokerUrlDraft: string;
  authHeadlessDraft: boolean;
  authOptionsExpanded: boolean;
  authError: string | null;
  authPollingActive: boolean;
  discoveredHosts: DiscoveredHostSummary[];
  discoverLeasePreset: '1y' | 'permanent';
  discoverWarnings: string[];
  sessions: RemoteSessionState[];
  pendingApprovals: ApprovalRequest[];
  leases: CapabilityLease[];
  auditEntries: AuditLogEntry[];
  auditTotalCount: number;
  auditHostFilter: string;
  healthAlerts: AuthHealthWarning[];
  swarmWorkstreams: SwarmWorkstreamSnapshot[];
  swarmFilter: SwarmFilter;
  swarmLoading: boolean;
  selectedSwarmId: string | null;
  sessionStreamsById: Record<string, SessionStreamBuffer>;
  streamFollowScroll: boolean;
  streamFilter: SessionStreamFilter;
  expandedToolCalls: Record<string, boolean>;
  expandedDistributedBoards: Record<string, boolean>;
  cursors: Record<string, number>;
  selectedHostId: string | null;
  selectedSessionId: string | null;
  recentEvents: EventEnvelope[];
  capabilities: HostCapabilitiesSummary;
  busyActions: Record<string, boolean>;
  toast: UiToast | null;
  lastUpdatedAt: string | null;
  lastRefreshError: string | null;
  initialLoadSucceeded: boolean;
  wizardOpen: WizardKind;
  pairDraft: PairWizardDraft;
  leaseDraft: LeaseWizardDraft;
  sasDraft: SasStepUpDraft | null;
  transportOrderDraft: TransportOrderDraft | null;
  revokeConfirmHostId: string | null;
  revokeReasonDraft: string;
  approvalReasons: Record<string, string>;
  approvalAnswers: Record<string, string>;
  disposeRemoveWorktree: boolean;
  setupStatus: SetupStatusSnapshot | null;
  setupLoading: boolean;
  setupError: string | null;
  setupOptionsExpanded: boolean;
  setupOptionsDraft: SetupOptionsDraft;
  setupPlan: SetupPlan | null;
  setupPlanAdminScriptExpanded: boolean;
  setupJob: SetupJob | null;
  updateStatus: UpdateStatusSnapshot | null;
  updateLoading: boolean;
  updateError: string | null;
  updateLastResultMessage: string | null;
  updateFleetCommand: string | null;
  fleetUpgradeJob?: FleetUpgradeJobState | null | undefined;
  hostConfigUpdatedAt?: Record<string, string> | undefined;
  sessionQueuesById?: Record<string, readonly QueuedTurnSummary[]> | undefined;
  a2aBindingByHostId?: Record<string, A2aProtocolBinding> | undefined;
  agentCardsByHostId?: Record<string, HostAgentCardState> | undefined;
}

export interface UiTransportClient {
  readonly surface: SurfaceMode;
  getFleetState(opts?: { includeOffline?: boolean }): Promise<FleetStateSnapshot>;
  resolveApproval(
    input: McpToolSchemas['app_resolve_approval']['input'],
  ): Promise<McpToolSchemas['app_resolve_approval']['output']>;
  cancelOrDispose(
    input: McpToolSchemas['app_cancel_or_dispose']['input'],
  ): Promise<McpToolSchemas['app_cancel_or_dispose']['output']>;
  pairHost(
    input: McpToolSchemas['app_pair_host']['input'],
  ): Promise<McpToolSchemas['app_pair_host']['output']>;
  manageLease(
    input: McpToolSchemas['app_manage_lease']['input'],
  ): Promise<McpToolSchemas['app_manage_lease']['output']>;
  readAuditTail(
    input?: McpToolSchemas['app_read_audit_tail']['input'],
  ): Promise<McpToolSchemas['app_read_audit_tail']['output']>;
  /** Shared read-only Swarm & Live Session Stream inspection (available on BOTH MCP App and Sidecar). */
  getSwarmWorkstreams?(
    input?: McpToolSchemas['app_get_swarm_workstreams']['input'],
  ): Promise<McpToolSchemas['app_get_swarm_workstreams']['output']>;
  getSessionStream?(
    sessionIdOrInput: string | McpToolSchemas['app_get_session_stream']['input'],
    afterEventSeq?: number,
    opts?: { readonly hostId?: string | undefined; readonly limit?: number | undefined },
  ): Promise<McpToolSchemas['app_get_session_stream']['output']>;
  /** Opens an external http(s) URL via MCP App SEP-1865 `app.openLink` or Sidecar `window.open`. */
  openExternalUrl?(url: string): Promise<{ ok: boolean; error?: string }>;
  /** Shared interactive Auth methods (available on BOTH MCP App and Sidecar). */
  getAuthStatus?(input?: AppAuthStatusInput): Promise<AppAuthStatusOutput>;
  authAction?(input: AppAuthActionInput): Promise<AppAuthActionOutput>;
  /** Shared Setup & Auto-Configuration methods (available on BOTH MCP App and Sidecar). */
  getSetupStatus?(input?: AppGetSetupStatusInput): Promise<SetupStatusSnapshot>;
  planSetup?(input: AppPlanSetupInput): Promise<SetupPlan>;
  applySetup?(input: AppApplySetupInput): Promise<SetupJob>;
  getSetupJob?(jobId: string): Promise<SetupJob>;
  /** Shared GitHub Release Update Checker & Auto-Update methods (available on BOTH MCP App and Sidecar). */
  getUpdateStatus?(): Promise<UpdateStatusSnapshot>;
  checkUpdates?(input?: { readonly force?: boolean | undefined }): Promise<UpdateStatusSnapshot>;
  applyUpdate?(input?: ApplyUpdateInput): Promise<ApplyUpdateResult>;
  rollbackUpdate?(input?: RollbackUpdateInput): Promise<RollbackUpdateResult>;
  setUpdateConfig?(patch: UpdateConfigPatch): Promise<UpdateStatusSnapshot>;
  /** Shared capability-gated interactive methods (MCP App & Sidecar Cockpit). */
  discoverHosts?(input?: AppDiscoverHostsInput): Promise<AppDiscoverHostsOutput>;
  pairDiscoveredHost?(input: AppPairDiscoveredInput): Promise<AppPairDiscoveredOutput>;
  promotePeerTurbo?(input: AppPromotePeerTurboInput): Promise<AppPromotePeerTurboOutput>;
  revokePeer?(input: AppRevokePeerInput): Promise<AppRevokePeerOutput>;
  updateHostPolicy?(input: AppUpdateHostPolicyUiInput): Promise<AppUpdateHostPolicyUiOutput>;
  /** Optional A2A v1.0 verified AgentCard inspection (available on MCP App). */
  getAgentCard?(input: AppGetAgentCardInput): Promise<AppGetAgentCardOutput>;
  /** MCP Host context tools (MCP App surface only). */
  sendChatMessage?(text: string): Promise<{ ok: boolean; error?: string }>;
  updateModelContext?(text: string): Promise<{ ok: boolean; error?: string }>;
}

export interface FleetBoardRenderContext {
  readonly controller: {
    render(): void;
    refresh(): Promise<void>;
    refreshLeases(): Promise<void>;
    refreshAudit(): Promise<void>;
    refreshAuth(): Promise<void>;
    refreshDiscovered(): Promise<void>;
    refreshSwarmWorkstreams(): Promise<void>;
    refreshSessionStream(sessionId: string, hostId?: string): Promise<void>;
    refreshSetupStatus(): Promise<void>;
    refreshUpdateStatus(): Promise<void>;
    inspectSession(sessionId: string, hostId?: string): void;
    selectTab(
      tab: FleetTab,
      opts?: { readonly hostId?: string | undefined; readonly sessionId?: string | undefined },
    ): void;
    showToast(text: string, kind?: 'ok' | 'err' | 'warn'): void;
  };
}

export interface FleetBoardMountOptions {
  readonly initialTab?: FleetTab | undefined;
  readonly initialHostId?: string | undefined;
  readonly initialSessionId?: string | undefined;
  readonly capabilities?: Partial<HostCapabilitiesSummary> | undefined;
  readonly onRenderTabExtension?:
    | ((
        tab: FleetTab,
        panel: HTMLElement,
        state: FleetOverviewState,
        ctx: FleetBoardRenderContext,
      ) => void)
    | undefined;
}
