import type {
  A2aOAuth2Config,
  A2aProtocolBinding,
  A2aSupportedInterface,
  A2aTargetAuthMode,
  HostCardInboundA2aSummary,
  InboundA2aAuthMode,
  InboundA2aConfig,
  InboundA2aSkillConfig,
} from './a2a-extensions.js';
import type { AhpDriverConfig } from './ahp.js';
import type {
  GoogleOidcBrokerAttestation,
  HostEnrollmentPolicy,
  IdentityAttestation,
  IdentityMatchRule,
  IdentityPrincipal,
  IdentityProviderKind,
  PeerEnrollmentSource,
  TrustedBrokerKey,
} from './identity.js';
import type {
  SwarmBoardBackend,
  SwarmBoardMode,
  SwarmBoardSessionBinding,
  SwarmBoardSummarySnapshot,
  SwarmRegistryEntry,
} from './swarm-board.js';

export type HostPlatform = 'win32' | 'linux' | 'darwin';
export type HostArch = 'x64' | 'arm64';
export type PermissionMode = 'bridged' | 'sandbox_auto' | 'turbo';
export type IsolationMode = 'worktree' | 'folder' | 'none';
export type DriverKind = 'agy-acp' | 'ahp-v1.1' | 'a2a-v1.0' | 'agy-sdk';
export type SelectableDriverKind = 'agy-acp' | 'a2a-v1.0' | 'agy-sdk' | 'ahp-v1.1';
export type AgySdkBackendKind = 'local-compat' | 'litert' | 'gemini-api' | 'vertex';
export const DEFAULT_HOST_DRIVER: DriverKind = 'agy-acp';
export const DEFAULT_ALLOWED_DRIVERS: readonly DriverKind[] = ['agy-acp'];
export type TransportKind = 'overlay-https' | 'relay-wss-e2ee' | 'https-mtls';
export type HttpsTlsMode = 'mtls' | 'system-ca-pop' | 'pinned-pop';
export type LandingMode = 'patch' | 'ephemeral_branch';
export type SwarmCouncilMode = 'orchestrate' | 'council-build' | 'swarm';
export type SessionSharingPolicy = 'owner_full' | 'owner_observe' | 'peer_isolated';
export type DesktopBookmarkMirrorMode = 'off' | 'swarms' | 'all';
export type SessionOwnerScope = 'originator' | 'local_inbound' | 'same_owner_peer';

export interface SwarmSessionContext {
  readonly swarmId: string;
  readonly threadId?: string | undefined;
  readonly workerName: string;
  readonly role?: string | undefined;
  readonly councilMode?: SwarmCouncilMode | undefined;
  readonly distributedBoard?: SwarmBoardMode | undefined;
  readonly overlayBoardHostId?: string | undefined;
  readonly channels?: readonly string[] | undefined;
}

export type AuthHealthWarningKind =
  | 'attestation_expiring'
  | 'attestation_expired'
  | 'relay_quota_exhausted'
  | 'transport_degraded'
  | 'plugin_update_available'
  | 'local_host_daemon_stopped'
  | 'broker_version_mismatch'
  | 'legacy_peer_missing_owner_identity'
  | 'low_disk_space'
  | 'competing_auto_rollout_hubs'
  | 'hub_sync_conflict'
  | 'firewall_rule_missing';

export type HealthAlertCode = AuthHealthWarningKind;

export type RemoteFleetTab = 'fleet' | 'swarm' | 'sessions' | 'approvals' | 'audit' | 'setup' | 'hub';

export interface AuthHealthWarning {
  readonly kind: AuthHealthWarningKind;
  readonly severity: 'warn' | 'error';
  readonly hostId?: string | undefined;
  readonly expiresAt?: string | undefined;
  readonly daysRemaining?: number | undefined;
  readonly message: string;
}

export type SessionStreamEntryType =
  | 'turn.delta'
  | 'turn.tool_call'
  | 'turn.diff'
  | 'turn.started'
  | 'turn.completed'
  | 'turn.failed'
  | 'turn.cancelled'
  | 'approval.requested'
  | 'approval.resolved';

export interface SessionStreamEntry {
  readonly eventSeq: number;
  readonly timestamp: string;
  readonly type: SessionStreamEntryType;
  readonly turnId?: string | undefined;
  readonly channel?: 'thought' | 'message' | undefined;
  readonly text?: string | undefined;
  readonly toolName?: string | undefined;
  readonly toolStatus?: string | undefined;
  readonly sourceAgent?: 'primary' | 'subagent' | undefined;
  readonly subagentId?: string | undefined;
  readonly summary?: string | undefined;
  readonly path?: string | undefined;
  readonly diff?: string | undefined;
}

export interface EphemeralBranchResult {
  readonly branchName: string;
  readonly commitSha: string;
  readonly remoteName: string;
}

export type SwarmLandingStatus =
  | 'active'
  | 'patch_ready'
  | 'branch_pushed'
  | 'disposed'
  | 'failed';

export interface SwarmWorkstreamWorker {
  readonly workerName: string;
  readonly role?: string | undefined;
  readonly location: 'local' | 'remote';
  readonly hostId?: string | undefined;
  readonly hostDisplayName?: string | undefined;
  readonly ownerLabel: string;
  readonly sessionId?: string | undefined;
  readonly conversationId?: string | undefined;
  readonly threadId?: string | undefined;
  readonly status:
    | 'working'
    | 'waiting'
    | 'needs_input'
    | 'completed'
    | 'failed'
    | 'killed'
    | 'disposed';
  readonly lifecycle?: SessionLifecycle | undefined;
  readonly activeTransport?: TransportKind | null | undefined;
  readonly pendingApprovals: number;
  readonly landingMode?: LandingMode | undefined;
  readonly landingStatus?: SwarmLandingStatus | undefined;
  readonly worktreeBranch?: string | undefined;
  readonly ephemeralBranch?: EphemeralBranchResult | undefined;
  readonly updatedAt?: string | undefined;
}

export interface SwarmWorkstreamThread {
  readonly threadId: string;
  readonly title: string;
  readonly status: 'queued' | 'active' | 'blocked' | 'review' | 'done' | 'failed';
  readonly note?: string | undefined;
  readonly workers: readonly SwarmWorkstreamWorker[];
}

export interface SwarmLocalBoardPost {
  readonly seq: number;
  readonly agent: string;
  readonly text: string;
  readonly time: string;
  readonly channel?: string | undefined;
  readonly control?: Record<string, unknown> | undefined;
}

export interface SwarmLocalChannelSummary {
  readonly name: string;
  readonly topic?: string | undefined;
  readonly archived?: boolean | undefined;
  readonly memberCount?: number | undefined;
}

export interface SwarmDelegationEdge {
  readonly parentSessionId?: string | undefined;
  readonly parentHostId?: string | undefined;
  readonly childSessionId: string;
  readonly childHostId: string;
  readonly hopDepth: number;
  readonly effectiveMode: PermissionMode;
}

export interface SwarmWorkstreamSnapshot {
  readonly swarmId: string;
  readonly title: string;
  readonly councilMode?: SwarmCouncilMode | undefined;
  readonly source: 'correlated' | 'local_only' | 'remote_only';
  readonly hostCount: number;
  readonly activeWorkerCount: number;
  readonly pendingApprovalCount: number;
  readonly threads: readonly SwarmWorkstreamThread[];
  readonly workers: readonly SwarmWorkstreamWorker[];
  readonly distributedBoard?: SwarmBoardSummarySnapshot | undefined;
  readonly localBoardPosts?: readonly SwarmLocalBoardPost[] | undefined;
  readonly localChannels?: readonly SwarmLocalChannelSummary[] | undefined;
  readonly delegationEdges?: readonly SwarmDelegationEdge[] | undefined;
  readonly updatedAt: string;
}

export interface RemoteBoardViewerChannel {
  readonly name: string;
  readonly topic?: string | undefined;
  readonly created_by?: string | undefined;
  readonly archived?: boolean | undefined;
}

export interface RemoteBoardViewerMember {
  readonly conversation_id?: string | undefined;
  readonly role?: string | undefined;
  readonly model?: string | undefined;
  readonly applied_model?: string | undefined;
  readonly desired_model?: string | undefined;
  readonly wake_mode?: string | undefined;
  readonly wait_since?: number | undefined;
  readonly last_read_seq?: number | undefined;
  readonly last_nudged_seq?: number | undefined;
  readonly last_park_blocked_seq?: number | undefined;
  readonly killed?: boolean | undefined;
  readonly phase?: string | undefined;
  readonly desired_state?: string | undefined;
  readonly node_id?: string | undefined;
  readonly owner_kind?: 'HUMAN' | 'AGENT' | undefined;
  readonly owner_label?: string | undefined;
  readonly updated_at?: string | undefined;
}

export interface RemoteBoardViewerMessage {
  readonly seq: number;
  readonly agent: string;
  readonly text: string;
  readonly time: string;
  readonly channel?: string | undefined;
}

export interface RemoteBoardViewerDoc {
  readonly version?: number | undefined;
  readonly swarm_id: string;
  readonly title: string;
  readonly head?: number | undefined;
  readonly since: number;
  readonly members: Readonly<Record<string, RemoteBoardViewerMember>>;
  readonly messages: readonly RemoteBoardViewerMessage[];
  readonly channels?: readonly RemoteBoardViewerChannel[] | undefined;
}

export const DEFAULT_TRANSPORT_ORDER: readonly TransportKind[] = [
  'overlay-https',
  'relay-wss-e2ee',
  'https-mtls',
];

export const DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC = 31_536_000; // 365 days (1 year)
export const MAX_FINITE_LEASE_TTL_SEC = 31_536_000; // 365 days (1 year)
export const PERMANENT_TTL_SENTINEL = 0;

export const MAX_DELEGATION_DEPTH = 10;
export const MAX_DELEGATION_HOST_REENTRIES = 2;
export const DELEGATION_ENV_VAR = 'AG_REMOTE_DELEGATION_CHAIN' as const;
export const DELEGATION_TOKEN_PREFIX = 'agdt1.' as const;
export const MAX_DELEGATION_TOKEN_CHARS = 16 * 1024;
export const DEFAULT_RATE_LIMIT_PER_HOUR = 100;
export const DEFAULT_SNAPSHOT_MAX_BYTES = 16 * 1024; // 16 KiB
export const DEFAULT_MAX_MESSAGE_BYTES = 64 * 1024; // 64 KiB
export const DEFAULT_MAX_PATCH_BYTES = 2 * 1024 * 1024; // 2 MiB
export const DEFAULT_MAX_ARTIFACT_CHUNK_BYTES = 256 * 1024; // 256 KiB
export const DEFAULT_MAX_STAGE_BYTES = 1024 * 1024; // 1 MiB

export const PERMISSION_MODE_RANK: Readonly<Record<PermissionMode, 0 | 1 | 2>> = {
  bridged: 0,
  sandbox_auto: 1,
  turbo: 2,
};

export type AgentControlPolicy = 'standard' | 'updates' | 'admin' | 'unrestricted';

export const AGENT_CONTROL_POLICY_RANK: Readonly<Record<AgentControlPolicy, 0 | 1 | 2 | 3>> = {
  standard: 0,
  updates: 1,
  admin: 2,
  unrestricted: 3,
};

export function normalizeAgentControlPolicy(raw: unknown): AgentControlPolicy {
  if (raw === 'updates' || raw === 'admin' || raw === 'unrestricted') {
    return raw;
  }
  return 'standard';
}

export function agentControlPolicyAllows(
  active: AgentControlPolicy | undefined,
  required: AgentControlPolicy,
): boolean {
  return (
    AGENT_CONTROL_POLICY_RANK[normalizeAgentControlPolicy(active)] >=
    AGENT_CONTROL_POLICY_RANK[required]
  );
}

export type ManageFleetAction =
  | 'update_status'
  | 'check_updates'
  | 'apply_update'
  | 'rollback_update'
  | 'update_config'
  | 'run_fleet_upgrade'
  | 'fleet_upgrade_status'
  | 'host_update_status'
  | 'host_update_config'
  | 'host_apply_update'
  | 'get_hub_config'
  | 'update_hub_config'
  | 'get_host_config'
  | 'update_host_policy'
  | 'update_host_daemon_config'
  | 'update_known_host'
  | 'reload_or_restart_host'
  | 'get_host_diagnostics'
  | 'get_host_logs'
  | 'update_transport_order'
  | 'update_session_control'
  | 'get_session_queue'
  | 'cancel_queued_turn'
  | 'discover_swarms'
  | 'discover_hosts'
  | 'auth_status'
  | 'read_audit'
  | 'resolve_approval'
  | 'pair_host'
  | 'pair_discovered'
  | 'remove_host'
  | 'enroll_host'
  | 'manage_lease'
  | 'promote_peer_turbo'
  | 'revoke_peer'
  | 'get_setup_status'
  | 'plan_setup'
  | 'apply_setup'
  | 'get_setup_job';

export const MANAGE_FLEET_ACTION_REQUIRED_POLICY: Readonly<
  Record<ManageFleetAction, Exclude<AgentControlPolicy, 'standard'>>
> = {
  // Tier 1: updates
  update_status: 'updates',
  check_updates: 'updates',
  apply_update: 'updates',
  rollback_update: 'updates',
  update_config: 'updates',
  run_fleet_upgrade: 'updates',
  fleet_upgrade_status: 'updates',
  host_update_status: 'updates',
  host_update_config: 'updates',
  host_apply_update: 'updates',
  // Tier 2: admin
  get_hub_config: 'admin',
  update_hub_config: 'admin',
  get_host_config: 'admin',
  update_host_policy: 'admin',
  update_host_daemon_config: 'admin',
  update_known_host: 'admin',
  reload_or_restart_host: 'admin',
  get_host_diagnostics: 'admin',
  get_host_logs: 'admin',
  update_transport_order: 'admin',
  update_session_control: 'admin',
  get_session_queue: 'admin',
  cancel_queued_turn: 'admin',
  discover_swarms: 'admin',
  discover_hosts: 'admin',
  auth_status: 'admin',
  read_audit: 'admin',
  // Tier 3: unrestricted
  resolve_approval: 'unrestricted',
  pair_host: 'unrestricted',
  pair_discovered: 'unrestricted',
  remove_host: 'unrestricted',
  enroll_host: 'unrestricted',
  manage_lease: 'unrestricted',
  promote_peer_turbo: 'unrestricted',
  revoke_peer: 'unrestricted',
  get_setup_status: 'unrestricted',
  plan_setup: 'unrestricted',
  apply_setup: 'unrestricted',
  get_setup_job: 'unrestricted',
};

export interface WorkspaceExport {
  readonly id: string;
  readonly rootPath: string;
  readonly isGitRepo: boolean;
  readonly defaultBranch?: string | undefined;
  readonly allowedIsolations: readonly IsolationMode[];
  readonly maxAllowedMode: PermissionMode;
  readonly allowTurbo: boolean;
  readonly allowArtifactRead: boolean;
  readonly allowContextStage: boolean;
  readonly allowEphemeralBranchPush?: boolean | undefined;
  readonly allowedPushRemote?: string | undefined;
  readonly allowedDrivers?: readonly DriverKind[] | undefined;
}

export interface HostResources {
  readonly platform: HostPlatform;
  readonly arch: HostArch;
  readonly cpuCount: number;
  readonly memoryBytes: number;
  readonly freeMemoryBytes: number;
  readonly gpuSummary?: string | undefined;
}

export type DriverCapability =
  | 'fork'
  | 'steer'
  | 'cancel'
  | 'diffs'
  | 'subagent_approvals'
  | 'sandbox';

export interface HostDriverProfileDescriptor {
  readonly id: string;
  readonly label: string;
  readonly backend?: string | undefined;
}

export interface HostDriverDescriptor {
  readonly kind: DriverKind;
  readonly version: string;
  readonly available: boolean;
  readonly capabilities: readonly DriverCapability[];
  readonly profiles?: readonly HostDriverProfileDescriptor[] | undefined;
  readonly details?: string | undefined;
}

export interface HostDriversListResult {
  readonly defaultDriver: DriverKind;
  readonly allowedDrivers: readonly DriverKind[];
  readonly drivers: readonly HostDriverDescriptor[];
}

/**
 * Host-local configuration for an allowlisted outbound A2A v1.0 target.
 * Stored strictly in host-local `daemon-config.json` and NEVER sent over remote RPC.
 */
export interface A2aTargetConfig {
  readonly id: string;
  readonly label: string;
  readonly baseUrl: string;
  readonly authEnvVar?: string | undefined;
  readonly authHeader?: string | undefined;
  readonly allowHttpLocalhost?: boolean | undefined;
  readonly timeoutMs?: number | undefined;
  readonly certFingerprintSha256?: string | undefined;
  readonly caPath?: string | undefined;
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly authMode?: A2aTargetAuthMode | undefined;
  readonly oauth2?: A2aOAuth2Config | undefined;
  readonly cardCacheTtlMs?: number | undefined;
  readonly skillId?: string | undefined;
  readonly preferredBindings?: readonly A2aProtocolBinding[] | undefined;
}

/**
 * Host-local configuration for a named `agy-sdk` backend profile
 * (`local-compat` for local compatible HTTP endpoints like Ollama / LM Studio,
 * `litert`, `gemini-api`, or `vertex`).
 * Stored strictly in host-local `daemon-config.json` and NEVER sent over remote RPC.
 */
export interface AgySdkProfileConfig {
  readonly id: string;
  readonly label: string;
  readonly backend: AgySdkBackendKind;
  readonly baseUrl?: string | undefined;
  readonly model?: string | undefined;
  readonly apiKeyEnvVar?: string | undefined;
  readonly projectEnvVar?: string | undefined;
  readonly location?: string | undefined;
  readonly modelPath?: string | undefined;
}

export interface A2aDriverConfig {
  readonly enabled: boolean;
  readonly targets: readonly A2aTargetConfig[];
}

export interface AgySdkDriverConfig {
  readonly enabled: boolean;
  readonly pythonPath?: string | undefined;
  readonly profiles: readonly AgySdkProfileConfig[];
}

export interface HostDriversConfig {
  readonly a2a?: A2aDriverConfig | undefined;
  readonly agySdk?: AgySdkDriverConfig | undefined;
  readonly ahp?: AhpDriverConfig | undefined;
}

export interface HostTransportDescriptor {
  readonly kind: TransportKind;
  readonly endpoint: string;
  readonly certFingerprintSha256?: string | undefined;
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly brokerUrl?: string | undefined;
  readonly overlayNodeStableId?: string | undefined;
  readonly overlayDnsName?: string | undefined;
}

export type DaemonServiceStatus = 'service' | 'foreground' | 'unknown';
export type RemoteAdminStatus = 'disabled' | 'operational' | 'full_escalation';

export interface HostTransportDiagnostic {
  readonly transport: TransportKind;
  readonly healthy: boolean;
  readonly rttMs?: number | undefined;
  readonly lastSuccessAt?: string | undefined;
  readonly lastError?: string | undefined;
  readonly lastErrorAt?: string | undefined;
}

export interface HostCard {
  readonly schemaVersion: 1;
  readonly hostId: string;
  readonly displayName: string;
  readonly publicKeyPem: string;
  readonly encryptionPublicKeyPem?: string | undefined;
  readonly daemonVersion: string;
  readonly resources: HostResources;
  readonly drivers: readonly HostDriverDescriptor[];
  readonly transports: readonly HostTransportDescriptor[];
  readonly workspaces: readonly WorkspaceExport[];
  readonly maxAllowedMode: PermissionMode;
  readonly unrestrictedTurbo?: boolean | undefined;
  readonly allowArbitraryCwd?: boolean | undefined;
  readonly defaultMode?: PermissionMode | undefined;
  readonly enrollmentEnabled?: boolean | undefined;
  readonly ownerEmail?: string | undefined;
  readonly turboRequiresStepUp?: boolean | undefined;
  readonly inboundA2a?: HostCardInboundA2aSummary | undefined;
  readonly activeSessions: number;
  readonly pendingCreations: number;
  readonly cpuPercent?: number | undefined;
  readonly diskTotalBytes?: number | undefined;
  readonly diskFreeBytes?: number | undefined;
  readonly daemonUptimeSec?: number | undefined;
  readonly daemonPid?: number | undefined;
  readonly serviceStatus?: DaemonServiceStatus | undefined;
  readonly remoteAdminStatus?: RemoteAdminStatus | undefined;
  readonly agentControlPolicy?: AgentControlPolicy | undefined;
  readonly updateChannel?: UpdateChannel | undefined;
  readonly autoUpdateEnabled?: boolean | undefined;
  readonly transportDiagnostics?: readonly HostTransportDiagnostic[] | undefined;
  readonly issuedAt: string;
  readonly signature?: string | undefined;
}

export interface DelegationHop {
  readonly hostId: string;
  readonly sessionId: string;
  readonly agentName?: string | undefined;
  readonly depth: number;
  readonly effectiveMode: PermissionMode;
}

export interface SignedDelegationToken {
  readonly schemaVersion: 1;
  readonly hops: readonly DelegationHop[];
  readonly parentEffectiveMode: PermissionMode;
  readonly signerHostId: string;
  readonly signerPublicKeyPem: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly signature: string;
}

export interface RemoteSessionSummary {
  readonly sessionId: string;
  readonly hostId: string;
  readonly driverKind: DriverKind;
  readonly driverProfile?: string | undefined;
  readonly lifecycle: SessionLifecycle;
  readonly effectiveMode: PermissionMode;
  readonly workspaceId?: string | undefined;
  readonly worktreeBranch?: string | undefined;
  readonly swarmContext?: SwarmSessionContext | undefined;
  readonly landingMode?: LandingMode | undefined;
  readonly pendingApprovals: number;
  readonly origin: SessionOrigin;
  readonly delegationDepth: number;
  readonly ownerScope?: SessionOwnerScope | undefined;
  readonly persistedHistory?: boolean | undefined;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface CapabilityLease {
  readonly schemaVersion: 1;
  readonly leaseId: string;
  readonly issuerHostId: string;
  readonly issuerPublicKeyPem: string;
  readonly subjectHostId: string;
  readonly humanAuthorized: boolean;
  readonly parentLeaseHash?: string | undefined;
  readonly allowedWorkspaces: readonly string[];
  readonly allowedIsolations: readonly IsolationMode[];
  readonly maxMode: PermissionMode;
  /** `0` means unlimited delegation depth. */
  readonly maxDepth: number;
  /** `0` means unlimited messages per hour. */
  readonly maxMessagesPerHour: number;
  /** `0` means unlimited artifact/patch/stage byte cap. */
  readonly maxArtifactBytes: number;
  readonly issuedAt: string;
  /** ISO-8601 expiry timestamp, or `null` for a permanent non-expiring lease. */
  readonly expiresAt: string | null;
  readonly signature: string;
}

export interface TrustedPeerPolicy {
  readonly peerHostId: string;
  readonly label: string;
  readonly publicKeyPem: string;
  readonly maxAllowedMode: PermissionMode;
  readonly allowedWorkspaces: readonly string[];
  readonly revoked?: boolean | undefined;
  readonly revokedAt?: string | undefined;
  readonly revokedReason?: string | undefined;
  readonly identityProvider?: IdentityProviderKind | undefined;
  readonly identityIss?: string | undefined;
  readonly identitySub?: string | undefined;
  readonly identityEmail?: string | undefined;
  readonly identityHd?: string | undefined;
  readonly overlayNodeStableId?: string | undefined;
  readonly enrolledVia?: PeerEnrollmentSource | undefined;
  readonly enrolledAt?: string | undefined;
  readonly turboPromotedAt?: string | undefined;
  readonly turboPromotedBy?: string | undefined;
  readonly turboSasFingerprint?: string | undefined;
  readonly sameOwner?: boolean | undefined;
  readonly encryptionPublicKeyPem?: string | undefined;
}

export interface HostPolicy {
  readonly schemaVersion: 1;
  readonly hostId: string;
  readonly maxAllowedMode: PermissionMode;
  readonly allowTurbo: boolean;
  readonly allowUnsandboxedTurbo?: boolean | undefined;
  readonly unrestrictedTurbo?: boolean | undefined;
  readonly allowArbitraryCwd?: boolean | undefined;
  readonly allowEphemeralBranchPush?: boolean | undefined;
  readonly allowedPushRemote?: string | undefined;
  readonly auditEnabled?: boolean | undefined;
  readonly defaultMode?: PermissionMode | undefined;
  readonly defaultDriver?: DriverKind | undefined;
  readonly allowedDrivers?: readonly DriverKind[] | undefined;
  readonly enrollment?: HostEnrollmentPolicy | undefined;
  readonly requirePopOnMtls?: boolean | undefined;
  /** Opt-in flag allowing remote operators to inspect/edit non-security host config (`false` when omitted). */
  readonly allowRemoteAdmin?: boolean | undefined;
  /** Opt-in flag allowing remote operators to raise security ceilings (`false` when omitted). */
  readonly allowRemoteSecurityEscalation?: boolean | undefined;
  /** Controls which fleet control-plane operations agents may invoke (`standard` default). */
  readonly agentControlPolicy?: AgentControlPolicy | undefined;
  /** Controls visibility/control across verified same-owner fleet peers (`owner_full` default). */
  readonly sessionSharingPolicy?: SessionSharingPolicy | undefined;
  /** `0` means unlimited concurrent sessions. */
  readonly maxConcurrentSessions: number;
  /** `0` means unlimited delegation depth. */
  readonly maxDepth: number;
  /** `0` means unlimited messages per hour. */
  readonly rateLimitMessagesPerHour: number;
  readonly approvalTimeoutSec: number;
  /** `0` means unlimited snapshot bytes (no truncation). */
  readonly maxSnapshotBytes: number;
  /** `0` means unlimited patch bytes (no truncation). */
  readonly maxPatchBytes: number;
  /** `0` means unlimited staged context bytes. */
  readonly maxStageBytes: number;
  readonly hardDenyPathGlobs: readonly string[];
  readonly hardDenyCommandRegexes: readonly string[];
  readonly sandboxAutoEscalateRegexes: readonly string[];
  readonly hostAskCommandRegexes?: readonly string[] | undefined;
  readonly workspaces: readonly WorkspaceExport[];
  readonly trustedPeers: readonly TrustedPeerPolicy[];
}

export interface PairingToken {
  readonly schemaVersion: 1;
  readonly hostId: string;
  readonly displayName: string;
  readonly publicKeyPem: string;
  readonly endpoints: readonly HostTransportDescriptor[];
  readonly nonce: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly signature: string;
}

export type ApprovalActor =
  | 'human_mcp_app'
  | 'human_sidecar'
  | 'human_cli'
  | 'mcp_agent'
  | 'policy_timeout'
  | 'a2a_elicitation';

export type HumanApprovalActor = 'human_mcp_app' | 'human_sidecar' | 'human_cli';
export type ControlApprovalActor = HumanApprovalActor | 'mcp_agent';

export interface ApprovalOption {
  readonly optionId: string;
  readonly label: string;
  readonly kind: 'allow_once' | 'reject_once' | 'custom_answer';
}

export interface ApprovalResolutionMeta {
  readonly actor: ApprovalActor;
  readonly signature?: string | undefined;
  readonly resolvedAt: string;
}

export interface ApprovalRequest {
  readonly approvalId: string;
  readonly hostId: string;
  readonly sessionId: string;
  readonly turnId: string;
  readonly kind: 'tool_permission' | 'elicitation';
  readonly sourceAgent: 'primary' | 'subagent';
  readonly toolName?: string | undefined;
  readonly toolSummary: string;
  readonly argumentsPreview: string;
  readonly affectedPaths?: readonly string[] | undefined;
  readonly reasonForEscalation:
    | 'bridged_mode'
    | 'sandbox_auto_escalation'
    | 'host_ask_rule'
    | 'elicitation';
  readonly options: readonly ApprovalOption[];
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly status: 'pending' | 'approved' | 'denied' | 'expired' | 'cancelled';
  readonly resolvedBy?: ApprovalResolutionMeta | undefined;
}

export interface ApprovalDecision {
  readonly schemaVersion: 1;
  readonly approvalId: string;
  readonly hostId: string;
  readonly sessionId: string;
  readonly decision: 'approve' | 'deny';
  readonly optionId?: string | undefined;
  readonly answerText?: string | undefined;
  readonly reason?: string | undefined;
  readonly actor: ControlApprovalActor;
  readonly signerHostId: string;
  readonly signerPublicKeyPem: string;
  readonly decidedAt: string;
  readonly signature: string;
}

export type SessionLifecycle =
  | 'creating'
  | 'idle'
  | 'running'
  | 'needs_input'
  | 'cancelling'
  | 'completed'
  | 'failed'
  | 'disposed';

export interface SessionOrigin {
  readonly conversationId?: string | undefined;
  readonly hostId: string;
  readonly depth: number;
  readonly onComplete: 'notify_origin' | 'silent';
}

export interface SessionSnapshot {
  readonly turnId: string;
  readonly status: 'running' | 'completed' | 'failed' | 'cancelled' | 'needs_input';
  readonly text: string;
  readonly truncated: boolean;
  readonly error?: string | undefined;
  readonly modifiedFiles: readonly string[];
  readonly updatedAt: string;
}

export interface RemoteSessionState {
  readonly sessionId: string;
  readonly driverKind: DriverKind;
  readonly driverProfile?: string | undefined;
  readonly driverSessionId: string;
  readonly hostId: string;
  readonly workspaceId?: string | undefined;
  readonly workspacePath?: string | undefined;
  readonly isolationMode: IsolationMode;
  readonly worktreeBranch?: string | undefined;
  readonly swarmContext?: SwarmSessionContext | undefined;
  readonly landingMode?: LandingMode | undefined;
  readonly ephemeralBranch?: EphemeralBranchResult | undefined;
  readonly effectiveMode: PermissionMode;
  readonly notInherited: readonly string[];
  readonly lifecycle: SessionLifecycle;
  readonly origin: SessionOrigin;
  readonly delegationChain: readonly DelegationHop[];
  readonly lastEventSeq: number;
  readonly activeTurnId?: string | undefined;
  readonly queuedCount: number;
  readonly inputNeeded: readonly ApprovalRequest[];
  readonly latestSnapshot?: SessionSnapshot | undefined;
  readonly model?: string | undefined;
  readonly agentName?: string | undefined;
  readonly supportsSteer?: boolean | undefined;
  readonly supportsFork?: boolean | undefined;
  readonly supportsModelSwitch?: boolean | undefined;
  readonly supportsModeSwitch?: boolean | undefined;
  readonly supportedModes?: readonly PermissionMode[] | undefined;
  readonly queuedTurnCount?: number | undefined;
  readonly initiatedByActor?: ApprovalActor | 'mcp_agent' | 'swarm_worker' | undefined;
  readonly ownerScope?: SessionOwnerScope | undefined;
  readonly persistedHistory?: boolean | undefined;
  /** Host policy snapshot byte ceiling (`0` = unlimited) reported by `session/get`. */
  readonly maxSnapshotBytes?: number | undefined;
  /** Actual snapshot byte cap applied to `latestSnapshot.text` after host, caller, and IPC serialization limits. */
  readonly appliedMaxSnapshotBytes?: number | undefined;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export type EventType =
  | 'host.status'
  | 'session.created'
  | 'session.state'
  | 'turn.started'
  | 'turn.delta'
  | 'turn.tool_call'
  | 'turn.diff'
  | 'turn.completed'
  | 'turn.failed'
  | 'turn.cancelled'
  | 'approval.requested'
  | 'approval.resolved'
  | 'session.disposed'
  | 'swarm.board_post'
  | 'setup.step_started'
  | 'setup.log_line'
  | 'setup.step_completed'
  | 'setup.completed'
  | 'update.status'
  | 'swarm.local_updated'
  | 'upgrade.progress'
  | 'host.config_updated'
  | 'session.queue_updated'
  | 'plugin.updated';

export interface EventEnvelope<TPayload = unknown> {
  readonly eventSeq: number;
  readonly eventId: string;
  readonly hostId: string;
  readonly sessionId?: string | undefined;
  readonly turnId?: string | undefined;
  readonly type: EventType;
  readonly timestamp: string;
  readonly origin?:
    | { readonly hostId: string; readonly conversationId?: string | undefined }
    | undefined;
  readonly delegationChain?: readonly DelegationHop[] | undefined;
  readonly payload: TPayload;
}

export type RemoteEvent<TPayload = unknown> = EventEnvelope<TPayload>;

export interface KnownHostTransport extends HostTransportDescriptor {
  readonly clientCertPath?: string | undefined;
  readonly clientKeyPath?: string | undefined;
  readonly caCertPath?: string | undefined;
  readonly overlayOnly?: boolean | undefined;
}

export interface KnownHostEntry {
  readonly hostId: string;
  readonly displayName: string;
  readonly publicKeyPem: string;
  readonly encryptionPublicKeyPem?: string | undefined;
  readonly transport: KnownHostTransport;
  readonly fallbackTransports?: readonly KnownHostTransport[] | undefined;
  readonly transports?: readonly KnownHostTransport[] | undefined;
  readonly transportOrder?: readonly TransportKind[] | undefined;
  readonly defaultMode?: PermissionMode | undefined;
  readonly identityProvider?: IdentityProviderKind | 'pinned-key-only' | undefined;
  readonly ownerEmail?: string | undefined;
  readonly ownerSub?: string | undefined;
  readonly ownerHd?: string | undefined;
  readonly overlayNodeStableId?: string | undefined;
  readonly enrolledVia?: PeerEnrollmentSource | undefined;
  readonly autoEnrolledMode?: 'bridged' | 'sandbox_auto' | undefined;
  readonly defaultLeasePermanent?: boolean | undefined;
  readonly pairedAt: string;
  readonly lastSeenAt?: string | undefined;
  readonly cachedCard?: HostCard | undefined;
  readonly agentCard?: Record<string, unknown> | undefined;
  readonly a2aBinding?: A2aProtocolBinding | undefined;
  readonly supportedInterfaces?: readonly A2aSupportedInterface[] | undefined;
}

export interface KnownHostsFile {
  readonly schemaVersion: 1 | 2;
  readonly hosts: readonly KnownHostEntry[];
}

export interface LocalAuthSession {
  readonly schemaVersion: 1;
  readonly brokerUrl: string;
  readonly hostId: string;
  readonly principal: IdentityPrincipal;
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly trustedBrokers: readonly TrustedBrokerKey[];
  readonly signedInAt: string;
  readonly expiresAt: string;
  readonly brokerSessionHandle?: string | undefined;
}

export interface RevocationEntry {
  readonly peerHostId?: string | undefined;
  readonly leaseId?: string | undefined;
  readonly overlayNodeStableId?: string | undefined;
  readonly revokedAt: string;
  readonly reason?: string | undefined;
  readonly source: 'local' | 'broker';
}

export interface RevocationListFile {
  readonly schemaVersion: 1;
  readonly updatedAt: string;
  readonly lastSyncedAt?: string | undefined;
  readonly brokerUrl?: string | undefined;
  readonly revocationEpoch?: number | undefined;
  readonly entries: readonly RevocationEntry[];
}

export interface HubEndpointDescriptor {
  readonly schemaVersion: 1;
  readonly pid: number;
  readonly startedAt: string;
  readonly pipeOrSocket: string;
  readonly bootToken: string;
  readonly agentBootToken?: string | undefined;
  readonly version: string;
  readonly hostId: string;
}

export interface AuditLogEntry {
  readonly seq: number;
  readonly timestamp: string;
  readonly hostId: string;
  readonly sessionId?: string | undefined;
  readonly event: string;
  readonly effectiveMode?: PermissionMode | undefined;
  readonly decision?: string | undefined;
  readonly actor?: string | undefined;
  readonly details: Record<string, unknown>;
  readonly prevHash: string;
  readonly entryHash: string;
}

export interface HostTransportStatus {
  readonly activeKind: TransportKind;
  readonly primaryKind: TransportKind;
  readonly fallbackKinds: readonly TransportKind[];
  readonly availableKinds: readonly TransportKind[];
  readonly transportOrder: readonly TransportKind[];
  readonly defaultMode?: PermissionMode | undefined;
  readonly connected: boolean;
  readonly relayQuotaExhausted?: boolean | undefined;
  readonly isLocalAttached?: boolean | undefined;
  readonly probeTimedOut?: boolean | undefined;
  readonly lastSeenAt?: string | undefined;
  readonly cardIssuedAt?: string | undefined;
}

export interface HostIdentityAndTransportSummary {
  readonly activeTransport: TransportKind | null;
  readonly availableTransports: readonly TransportKind[];
  readonly transportOrder: readonly TransportKind[];
  readonly identityProvider: 'google-oidc-broker' | 'overlay-whois' | 'pinned-key-only';
  readonly ownerEmail?: string | undefined;
  readonly ownerHd?: string | undefined;
  readonly overlayNodeStableId?: string | undefined;
  readonly autoEnrolledMode?: 'bridged' | 'sandbox_auto' | undefined;
  readonly stepUpRequiredForTurbo: boolean;
  readonly relayQuotaExhausted?: boolean | undefined;
  readonly isLocalAttached?: boolean | undefined;
  readonly probeTimedOut?: boolean | undefined;
  readonly lastSeenAt?: string | undefined;
  readonly cardIssuedAt?: string | undefined;
}

export interface HostFreshnessStatus {
  readonly connected: boolean;
  readonly isLocalAttached?: boolean | undefined;
  readonly probeTimedOut?: boolean | undefined;
  readonly lastSeenAt?: string | undefined;
  readonly cardIssuedAt?: string | undefined;
}

export type WaitEventType =
  | 'turn.completed'
  | 'turn.failed'
  | 'turn.cancelled'
  | 'approval.requested'
  | 'approval.resolved'
  | 'session.disposed'
  | 'swarm.board_post';

export interface PendingHeadlessAuth {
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
  readonly hostId: string;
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
  readonly pendingHeadlessAuth?: PendingHeadlessAuth | undefined;
}

export interface DiscoveredHostSummary {
  readonly hostId: string;
  readonly displayName: string;
  readonly publicKeyPem?: string | undefined;
  readonly ownerEmail?: string | undefined;
  readonly ownerSub?: string | undefined;
  readonly ownerHd?: string | undefined;
  readonly source: 'broker' | 'overlay' | 'both';
  readonly identityProvider: 'google-oidc-broker' | 'overlay-whois';
  readonly availableTransports: readonly TransportKind[];
  readonly transports?: readonly HostTransportDescriptor[] | undefined;
  readonly relayEndpoint?: string | undefined;
  readonly overlayEndpoint?: string | undefined;
  readonly overlayNodeStableId?: string | undefined;
  readonly overlayDnsName?: string | undefined;
  readonly autoEnrollMaxMode: 'bridged' | 'sandbox_auto';
  readonly alreadyPaired: boolean;
  readonly enrollmentStatus: 'discovered' | 'auto_enrolled' | 'trusted_turbo';
  readonly stepUpRequiredForTurbo: boolean;
  readonly lastSeenAt?: string | undefined;
}

// ---------------------------------------------------------------------------
// In-Plugin Auto-Configuration & Dependency Installation (SetupEngine)
// ---------------------------------------------------------------------------

export type SetupCardMode = 'core' | 'relay' | 'lan_mtls' | 'overlay';
export type SetupMode = SetupCardMode | 'all';
export type SetupCheckStatus = 'pass' | 'warn' | 'fail';
export type SetupCardStatus = 'ready' | 'needs_config' | 'missing_deps' | 'error';
export type SetupStepScope = 'user' | 'admin';
export type SetupStepExecutionStatus =
  | 'pending'
  | 'running'
  | 'completed'
  | 'skipped'
  | 'failed'
  | 'needs_elevation';
export type SetupJobStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'partial_needs_elevation'
  | 'failed';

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
  readonly platform: HostPlatform;
  readonly arch: HostArch;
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
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly sanDnsNames?: readonly string[] | undefined;
  readonly sanIpAddresses?: readonly string[] | undefined;
  readonly installDeps?: boolean | undefined;
  readonly unrestrictedTurbo?: boolean | undefined;
  readonly confirmTurbo?: boolean | undefined;
}

export interface SetupPlanStep {
  readonly stepId: string;
  readonly mode: SetupCardMode;
  readonly title: string;
  readonly description: string;
  readonly scope: SetupStepScope;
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
  readonly modes: readonly SetupCardMode[];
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
  readonly scope: SetupStepScope;
  readonly status: SetupStepExecutionStatus;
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
  readonly modes: readonly SetupCardMode[];
  readonly status: SetupJobStatus;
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

// ---------------------------------------------------------------------------
// In-Plugin GitHub Update Checker & Auto-Updater (UpdateEngine)
// ---------------------------------------------------------------------------

export type UpdateChannel = 'stable';
export type UpdateChannelInput = UpdateChannel;

export function normalizeUpdateChannel(_raw?: unknown): UpdateChannel {
  return 'stable';
}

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
  readonly autoRolloutFleet: boolean;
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
  /** Write-only PAT override (`null` clears stored token); never returned in snapshots. */
  readonly githubToken?: string | null | undefined;
}

export interface ReleaseAssetInfo {
  readonly name: string;
  readonly size: number;
  readonly downloadUrl: string;
  readonly contentType?: string | undefined;
  readonly sha256?: string | undefined;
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

export interface RollbackUpdateResult {
  readonly ok: boolean;
  readonly restoredVersion: string;
  readonly previousVersion: string;
  readonly reloadRequired: boolean;
  readonly mcpRefreshed: boolean;
  readonly message: string;
  readonly error?: string | undefined;
}

export interface McpToolSchemas {
  // 10 Agent-facing tools (visible in App 2.0 and agy CLI)
  list_hosts: {
    input: {
      includeOffline?: boolean | undefined;
      includeLocal?: boolean | undefined;
      platform?: HostPlatform | undefined;
      minMemoryGiB?: number | undefined;
      minCpuCount?: number | undefined;
      includeSessions?: boolean | undefined;
      includeHistory?: boolean | undefined;
      swarmId?: string | undefined;
      sessionLifecycles?: readonly SessionLifecycle[] | undefined;
      includeAgentCard?: boolean | undefined;
    };
    output: {
      hosts: HostCard[];
      transportStatus?: Record<string, HostTransportStatus> | undefined;
      transportSummaryByHostId?: Record<string, HostIdentityAndTransportSummary> | undefined;
      hostFreshnessById?: Record<string, HostFreshnessStatus> | undefined;
      healthAlerts?: readonly AuthHealthWarning[] | undefined;
      sessions?: readonly RemoteSessionSummary[] | undefined;
      agentCardsByHostId?: Readonly<Record<string, Record<string, unknown>>> | undefined;
      a2aBindingByHostId?: Readonly<Record<string, A2aProtocolBinding>> | undefined;
    };
  };
  create_remote_session: {
    input: {
      requestId: string;
      prompt: string;
      hostId?: string | undefined;
      requirements?:
        | {
            platform?: HostPlatform | undefined;
            minMemoryGiB?: number | undefined;
            minCpuCount?: number | undefined;
          }
        | undefined;
      workspaceId?: string | undefined;
      cwd?: string | undefined;
      isolationMode?: IsolationMode | undefined;
      baseBranch?: string | undefined;
      requestedMode?: PermissionMode | undefined;
      agentName?: string | undefined;
      model?: string | undefined;
      driverKind?: SelectableDriverKind | undefined;
      driverProfile?: string | undefined;
      forkFromSessionId?: string | undefined;
      onComplete?: 'notify_origin' | 'silent' | undefined;
      swarmContext?: SwarmSessionContext | undefined;
      landingMode?: LandingMode | undefined;
    };
    output: {
      status: 'started';
      hostId: string;
      sessionId: string;
      effectiveMode: PermissionMode;
      notInherited: string[];
      worktreeBranch?: string | undefined;
      placementReason: string;
      supportsSteer?: boolean | undefined;
    };
  };
  send_remote_message: {
    input: {
      hostId?: string | undefined;
      sessionId?: string | undefined;
      message: string;
      requestId: string;
      mode?: 'queue' | 'steer' | undefined;
      swarmBoard?:
        | {
            swarmId: string;
            channel?: string | undefined;
            mentions?: readonly string[] | undefined;
            workerName?: string | undefined;
          }
        | undefined;
    };
    output: {
      status: 'sent' | 'queued';
      turnId: string;
      queuedCount: number;
      boardSeq?: number | undefined;
      swarmId?: string | undefined;
      backend?: SwarmBoardBackend | undefined;
    };
  };
  get_remote_session: {
    input: {
      hostId: string;
      sessionId: string;
      includePendingApprovals?: boolean | undefined;
      maxSnapshotBytes?: number | undefined;
    };
    output: {
      session: RemoteSessionState;
      untrustedContentNotice: string;
      maxSnapshotBytes?: number | undefined;
      appliedMaxSnapshotBytes?: number | undefined;
    };
  };
  wait_remote_event: {
    input: {
      hostId?: string | undefined;
      sessionIds?: string[] | undefined;
      swarmId?: string | undefined;
      afterEventSeq?: Record<string, number> | undefined;
      afterBoardSeq?: number | undefined;
      eventTypes?: readonly WaitEventType[] | undefined;
      timeoutSec?: number | undefined;
      idleHeartbeatSec?: number | undefined;
    };
    output: {
      events: EventEnvelope[];
      cursors: Record<string, number>;
      pendingApprovals: ApprovalRequest[];
      timedOut?: boolean | undefined;
      heartbeat?: boolean | undefined;
      elapsedSec?: number | undefined;
      idleSec?: number | undefined;
      lastActivityAt?: string | undefined;
      lastToolName?: string | undefined;
      sessionLifecycles?: Record<string, SessionLifecycle> | undefined;
    };
  };
  cancel_remote_turn: {
    input: { hostId: string; sessionId: string; reason?: string | undefined };
    output: { status: 'cancelling' | 'idle'; sessionId: string };
  };
  dispose_remote_session: {
    input: {
      hostId: string;
      sessionId: string;
      removeWorktree?: boolean | undefined;
    };
    output: { status: 'disposed'; worktreeRemoved: boolean };
  };
  export_remote_patch: {
    input: {
      hostId: string;
      sessionId: string;
      baseRef?: string | undefined;
      maxBytes?: number | undefined;
      pushEphemeralBranch?: boolean | undefined;
      remoteName?: string | undefined;
      commitMessage?: string | undefined;
    };
    output: {
      patch: string;
      bytes: number;
      truncated: boolean;
      changedFiles: string[];
      ephemeralBranch?: EphemeralBranchResult | undefined;
    };
  };
  fetch_remote_artifact: {
    input: {
      hostId: string;
      sessionId: string;
      relativePath: string;
      offset?: number | undefined;
      length?: number | undefined;
    };
    output: {
      content: string;
      encoding: 'utf8' | 'base64';
      offset: number;
      bytesRead: number;
      totalBytes: number;
      eof: boolean;
    };
  };
  stage_remote_context: {
    input: {
      hostId: string;
      sessionId: string;
      files: Array<{
        relativePath: string;
        content: string;
        encoding?: 'utf8' | 'base64' | undefined;
      }>;
    };
    output: { stagedPaths: string[]; totalBytes: number };
  };
  // Conditional 11th agent tool (exposed ONLY when agentControlPolicy !== 'standard')
  manage_fleet: {
    input: {
      action: ManageFleetAction;
      hostId?: string | undefined;
      params?: Record<string, unknown> | undefined;
    };
    output: Record<string, unknown>;
  };

  // UI tools (exposed ONLY when MCP client advertises io.modelcontextprotocol/ui)
  open_remote_fleet: {
    input: {
      tab?: RemoteFleetTab | undefined;
      hostId?: string | undefined;
      sessionId?: string | undefined;
    };
    output: {
      hostCount: number;
      activeSessionCount: number;
      pendingApprovalCount: number;
      initialTab: RemoteFleetTab;
    };
  };
  app_get_fleet_state: {
    input: { includeOffline?: boolean | undefined };
    output: {
      localHostId?: string | undefined;
      localHostCard?: HostCard | null | undefined;
      hosts: HostCard[];
      sessions: RemoteSessionState[];
      pendingApprovals: ApprovalRequest[];
      cursors: Record<string, number>;
      transportStatus?: Record<string, HostTransportStatus> | undefined;
      transportSummaryByHostId?: Record<string, HostIdentityAndTransportSummary> | undefined;
      hostFreshnessById?: Record<string, HostFreshnessStatus> | undefined;
      authStatus?: RedactedAuthStatus | null | undefined;
      healthAlerts?: readonly AuthHealthWarning[] | undefined;
    };
  };
  app_poll_events: {
    input: { afterEventSeq: Record<string, number>; limit?: number | undefined };
    output: {
      events: EventEnvelope[];
      cursors: Record<string, number>;
      pendingApprovals: ApprovalRequest[];
    };
  };
  app_resolve_approval: {
    input: {
      hostId: string;
      sessionId: string;
      approvalId: string;
      decision: 'approve' | 'deny';
      optionId?: string | undefined;
      answerText?: string | undefined;
      reason?: string | undefined;
    };
    output: { resolved: boolean; approvalId: string; status: ApprovalRequest['status'] };
  };
  app_cancel_or_dispose: {
    input: {
      hostId: string;
      sessionId: string;
      action: 'cancel' | 'dispose';
      removeWorktree?: boolean | undefined;
    };
    output: { ok: boolean; status: string };
  };
  app_pair_host: {
    input: {
      pairingToken: string;
      transportKind?: TransportKind | undefined;
      fallbackTransports?: readonly KnownHostTransport[] | undefined;
      defaultMode?: PermissionMode | undefined;
      permanent?: boolean | undefined;
      unlimited?: boolean | undefined;
      confirmTurbo?: boolean | undefined;
    };
    output: {
      paired: boolean;
      hostId: string;
      displayName: string;
      lease?: CapabilityLease | undefined;
    };
  };
  app_manage_lease: {
    input: {
      action: 'list' | 'create' | 'revoke';
      hostId?: string | undefined;
      leaseId?: string | undefined;
      allowedWorkspaces?: string[] | undefined;
      maxMode?: PermissionMode | undefined;
      ttlSec?: number | undefined;
      permanent?: boolean | undefined;
      unlimited?: boolean | undefined;
      confirmTurbo?: boolean | undefined;
    };
    output: { leases: CapabilityLease[]; created?: CapabilityLease | undefined; revoked?: boolean | undefined };
  };
  app_read_audit_tail: {
    input: { hostId?: string | undefined; limit?: number | undefined };
    output: { entries: AuditLogEntry[] };
  };
  app_auth_status: {
    input: { refreshOverlay?: boolean | undefined };
    output: RedactedAuthStatus;
  };
  app_auth_action: {
    input: {
      action: 'start_login' | 'poll_login' | 'logout';
      brokerUrl?: string | undefined;
      flowKind?: 'desktop_pkce' | 'cli_device' | undefined;
      headless?: boolean | undefined;
      sessionId?: string | undefined;
    };
    output: {
      ok: boolean;
      status: 'signed_in' | 'pending' | 'signed_out';
      authStatus: RedactedAuthStatus;
      authUrl?: string | undefined;
      verificationUrl?: string | undefined;
      verificationUrlComplete?: string | undefined;
      userCode?: string | undefined;
      sessionId?: string | undefined;
      expiresAt?: string | undefined;
      pollIntervalSec?: number | undefined;
    };
  };
  app_discover_hosts: {
    input: {
      includePaired?: boolean | undefined;
      brokerUrl?: string | undefined;
      includeOverlay?: boolean | undefined;
      includeBroker?: boolean | undefined;
    };
    output: {
      hosts: DiscoveredHostSummary[];
      brokerUrl?: string | undefined;
      overlayAvailable: boolean;
      warnings?: string[] | undefined;
    };
  };
  app_pair_discovered: {
    input: {
      hostId: string;
      maxMode?: 'bridged' | 'sandbox_auto' | undefined;
      ttlSec?: number | undefined;
      permanent?: boolean | undefined;
      brokerUrl?: string | undefined;
      displayName?: string | undefined;
      publicKeyPem?: string | undefined;
      transports?: readonly KnownHostTransport[] | undefined;
      identityProvider?: 'google-oidc-broker' | 'overlay-whois' | undefined;
      ownerEmail?: string | undefined;
      ownerSub?: string | undefined;
      ownerHd?: string | undefined;
      overlayNodeStableId?: string | undefined;
    };
    output: {
      paired: boolean;
      hostId: string;
      displayName: string;
      effectiveMaxMode: 'bridged' | 'sandbox_auto';
      stepUpRequiredForTurbo: boolean;
      lease?: CapabilityLease | undefined;
      sasCode?: string | undefined;
    };
  };
  app_promote_peer_turbo: {
    input: {
      action: 'challenge' | 'confirm';
      hostId: string;
      peerHostId?: string | undefined;
      challengeId?: string | undefined;
      sasCode?: string | undefined;
      confirmTurbo?: boolean | undefined;
      ttlSec?: number | undefined;
      permanent?: boolean | undefined;
      unlimited?: boolean | undefined;
      unrestricted?: boolean | undefined;
    };
    output: {
      status: 'challenge_issued' | 'promoted';
      hostId: string;
      peerHostId: string;
      challengeId?: string | undefined;
      sasDigits?: string | undefined;
      sasCodeDisplay?: string | undefined;
      sasWordsDisplay?: string | undefined;
      sasFormatted?: string | undefined;
      expiresAt?: string | undefined;
      cliFallbackCommand?: string | undefined;
      turboPromotedAt?: string | undefined;
      turboSasFingerprint?: string | undefined;
      lease?: CapabilityLease | undefined;
    };
  };
  app_revoke_peer: {
    input: {
      hostId: string;
      peerHostId?: string | undefined;
      reason?: string | undefined;
      brokerUrl?: string | undefined;
      removeKnownHost?: boolean | undefined;
    };
    output: {
      revoked: boolean;
      hostId: string;
      revokedAt: string;
      reason?: string | undefined;
      brokerRevoked: boolean;
      disconnectedSockets?: number | undefined;
      revokedLeaseCount: number;
      revokedLeaseIds: string[];
      warnings?: string[] | undefined;
    };
  };
  app_update_host_policy_ui: {
    input: {
      hostId?: string | undefined;
      transportOrder?: readonly TransportKind[] | 'default' | undefined;
      allowedIdentities?: readonly string[] | undefined;
      addAllowedIdentity?: string | undefined;
      removeAllowedIdentity?: string | undefined;
    };
    output: {
      ok: boolean;
      hostId?: string | undefined;
      transportOrder?: TransportKind[] | undefined;
      allowedIdentities?: string[] | undefined;
      warnings?: string[] | undefined;
    };
  };
  app_get_swarm_workstreams: {
    input: {
      swarmId?: string | undefined;
      includeDisposed?: boolean | undefined;
      includePosts?: boolean | undefined;
      limit?: number | undefined;
      offset?: number | undefined;
    };
    output: {
      swarms: SwarmWorkstreamSnapshot[];
      updatedAt: string;
      totalCount?: number | undefined;
      hasMore?: boolean | undefined;
    };
  };
  app_get_session_stream: {
    input: {
      hostId?: string | undefined;
      sessionId: string;
      afterEventSeq?: number | undefined;
      limit?: number | undefined;
    };
    output: {
      sessionId: string;
      hostId?: string | undefined;
      entries: SessionStreamEntry[];
      lastEventSeq: number;
      truncated?: boolean | undefined;
    };
  };
  app_get_setup_status: {
    input: {
      modes?: readonly SetupMode[] | undefined;
    };
    output: SetupStatusSnapshot;
  };
  app_plan_setup: {
    input: {
      modes: readonly SetupMode[];
      options?: SetupPlanOptions | undefined;
    };
    output: SetupPlan;
  };
  app_apply_setup: {
    input: {
      planHash: string;
      /** Optional backward-compatible alias for `planHash`. */
      confirmPlanHash?: string | undefined;
      includeAdminElevation?: boolean | undefined;
      options?: SetupPlanOptions | undefined;
    };
    output: SetupJob;
  };
  app_get_setup_job: {
    input: {
      jobId: string;
    };
    output: SetupJob;
  };
  app_get_update_status: {
    input: Record<string, never>;
    output: UpdateStatusSnapshot;
  };
  app_check_updates: {
    input: {
      force?: boolean | undefined;
    };
    output: UpdateStatusSnapshot;
  };
  app_apply_update: {
    input: ApplyUpdateInput;
    output: ApplyUpdateResult;
  };
  app_rollback_update: {
    input: {
      version?: string | undefined;
    };
    output: RollbackUpdateResult;
  };
  app_update_config: {
    input: UpdateConfigPatch;
    output: UpdateStatusSnapshot;
  };
  app_enroll_host: {
    input: {
      brokerUrl?: string | undefined;
      displayName?: string | undefined;
      allowedIdentities?: readonly IdentityMatchRule[] | undefined;
      transports?: readonly HostTransportDescriptor[] | undefined;
      autoEnrollMaxMode?: 'bridged' | 'sandbox_auto' | undefined;
    };
    output: {
      registered: boolean;
      hostId: string;
      brokerUrl?: string | undefined;
      relayEndpoint?: string | undefined;
      lastSeenAt?: string | undefined;
      trustedBrokers?: readonly TrustedBrokerKey[] | undefined;
    };
  };
  app_remove_host: {
    input: { hostId: string };
    output: { removed: boolean; hostId: string };
  };
  app_list_host_drivers: {
    input: { hostId?: string | undefined; refresh?: boolean | undefined };
    output: HostDriversListResult & { readonly hostId?: string | undefined };
  };
  app_get_hub_config: {
    input: Record<string, never>;
    output: { config: HubConfig; configPath?: string | undefined };
  };
  app_update_hub_config: {
    input: { patch: HubConfigPatch };
    output: {
      ok: boolean;
      config: HubConfig;
      updatedFields: string[];
      warnings?: string[] | undefined;
    };
  };
  app_update_known_host: {
    input: { hostId: string; patch: KnownHostPatch };
    output: { ok: boolean; host: KnownHostEntry; updatedFields: string[] };
  };
  app_get_host_config: {
    input: { hostId: string };
    output: HostConfigSnapshot;
  };
  app_update_host_policy: {
    input: {
      hostId: string;
      patch: HostPolicyPatch;
      confirmHostId?: string | undefined;
      expectedConfigHash?: string | undefined;
    };
    output: {
      policy: HostConfigSnapshot['hostPolicy'];
      hotReloaded: boolean;
      restartRequired: boolean;
      diffSummary: string[];
      configHash: string;
    };
  };
  app_update_host_daemon_config: {
    input: {
      hostId: string;
      patch: DaemonConfigPatch;
      confirmHostId?: string | undefined;
      expectedConfigHash?: string | undefined;
    };
    output: {
      config: Record<string, unknown>;
      restartRequired: boolean;
      diffSummary: string[];
      configHash: string;
    };
  };
  app_reload_or_restart_host: {
    input: {
      hostId: string;
      action: 'reload_policy' | 'refresh_drivers' | 'restart_daemon';
      confirmHostId: string;
    };
    output: {
      ok: boolean;
      action: string;
      restarted?: boolean | undefined;
      message?: string | undefined;
    };
  };
  app_get_host_diagnostics: {
    input: { hostId: string };
    output: HostDiagnosticsSnapshot;
  };
  app_get_host_daemon_logs: {
    input: { hostId: string; limit?: number | undefined };
    output: { entries: DaemonLogEntry[] };
  };
  app_run_fleet_upgrade: {
    input: {
      hostIds?: readonly string[] | undefined;
      dryRun?: boolean | undefined;
      skipLocal?: boolean | undefined;
      expectedVersion?: string | undefined;
      sourceHostPath?: string | undefined;
      sourceCliPath?: string | undefined;
      sourceInstallerPath?: string | undefined;
    };
    output: FleetUpgradeJobState;
  };
  app_get_fleet_upgrade_status: {
    input: { jobId?: string | undefined };
    output: {
      job: FleetUpgradeJobState | null;
      recentJobs?: readonly FleetUpgradeJobState[] | undefined;
    };
  };
  app_create_session: {
    input: Omit<McpToolSchemas['create_remote_session']['input'], 'requestId' | 'prompt'> & {
      requestId?: string | undefined;
      prompt?: string | undefined;
    };
    output: McpToolSchemas['create_remote_session']['output'];
  };
  app_send_session_message: {
    input: Omit<McpToolSchemas['send_remote_message']['input'], 'requestId'> & {
      requestId?: string | undefined;
    };
    output: McpToolSchemas['send_remote_message']['output'];
  };
  app_update_session_control: {
    input: {
      hostId?: string | undefined;
      sessionId: string;
      model?: string | undefined;
      mode?: PermissionMode | undefined;
    };
    output: SessionControlResult;
  };
  app_get_session_queue: {
    input: { hostId?: string | undefined; sessionId: string };
    output: { sessionId: string; queue: QueuedTurnSummary[] };
  };
  app_cancel_queued_turn: {
    input: { hostId?: string | undefined; sessionId: string; turnId: string };
    output: { sessionId: string; turnId: string; cancelled: boolean };
  };
  app_get_session_history: {
    input: {
      hostId?: string | undefined;
      sessionId: string;
      beforeSeq?: number | undefined;
      limit?: number | undefined;
      types?: readonly string[] | undefined;
    };
    output: {
      events: RemoteEvent[];
      hasMore: boolean;
      oldestSeq?: number | undefined;
      newestSeq?: number | undefined;
    };
  };
  app_export_patch: {
    input: {
      hostId?: string | undefined;
      sessionId: string;
      baseRef?: string | undefined;
      maxBytes?: number | undefined;
    };
    output: McpToolSchemas['export_remote_patch']['output'];
  };
  app_push_ephemeral_branch: {
    input: {
      hostId?: string | undefined;
      sessionId: string;
      remoteName?: string | undefined;
      commitMessage?: string | undefined;
    };
    output: EphemeralBranchResult;
  };
  app_fetch_artifact: {
    input: {
      hostId?: string | undefined;
      sessionId: string;
      relativePath: string;
      offset?: number | undefined;
      length?: number | undefined;
    };
    output: McpToolSchemas['fetch_remote_artifact']['output'];
  };
  app_discover_swarms: {
    input: {
      refresh?: boolean | undefined;
    };
    output: {
      swarms: SwarmWorkstreamSnapshot[];
      discoveredCount: number;
      updatedAt: string;
    };
  };
  app_get_agent_card: {
    input: {
      hostId: string;
      refresh?: boolean | undefined;
    };
    output: {
      hostId: string;
      agentCard: Record<string, unknown> | null;
      verified: boolean;
      verifiedKid?: string | undefined;
      verificationError?: string | undefined;
      binding?: A2aProtocolBinding | undefined;
      fetchedAt?: string | undefined;
    };
  };
  app_handoff_to_chat: {
    input: {
      title: string;
      summaryText: string;
      tags?: readonly string[] | undefined;
      hostId?: string | undefined;
      sessionId?: string | undefined;
      swarmId?: string | undefined;
    };
    output: {
      ok: boolean;
      conversationId?: string | undefined;
      fallbackToHostSendMessage?: boolean | undefined;
      title: string;
      prompt: string;
    };
  };
  app_reconcile_host_firewall: {
    input: {
      hostId?: string | undefined;
      dryRun?: boolean | undefined;
      includeWireGuard?: boolean | undefined;
    };
    output: ReconcileFirewallResponse & { readonly hostId: string };
  };
  app_get_mcp_runtime_status: {
    input: Record<string, never>;
    output: McpRuntimeStatus;
  };
}

export type FleetSnapshot = McpToolSchemas['app_get_fleet_state']['output'];

// ---------------------------------------------------------------------------
// Stage 4.5 (v2.2.0) Shared Config, Remote Admin, Diagnostics & Control Types
// ---------------------------------------------------------------------------

export interface HubConfig {
  readonly defaultCallerMode?: PermissionMode | undefined;
  readonly defaultMode?: PermissionMode | undefined;
  readonly tlsCertPath?: string | undefined;
  readonly tlsKeyPath?: string | undefined;
  readonly tlsCaPath?: string | undefined;
  readonly defaultTransportOrder?: readonly TransportKind[] | undefined;
  readonly defaultBrokerUrl?: string | undefined;
  readonly agentControlPolicy?: AgentControlPolicy | undefined;
  readonly failbackProbeIntervalMs?: number | undefined;
  readonly allowedIdentitiesByHost?: Readonly<Record<string, readonly string[]>> | undefined;
  readonly mirrorToDesktopConversations?: DesktopBookmarkMirrorMode | undefined;
  readonly syncEnabled?: boolean | undefined;
  readonly autoRolloutHubId?: string | undefined;
  readonly preferredA2aBindings?: readonly A2aProtocolBinding[] | undefined;
  readonly autoRefreshMcp?: boolean | undefined;
  readonly autoRestartOnStalePlugin?: boolean | undefined;
}

export interface HubConfigPatch {
  readonly defaultCallerMode?: PermissionMode | undefined;
  readonly defaultMode?: PermissionMode | undefined;
  readonly tlsCertPath?: string | undefined;
  readonly tlsKeyPath?: string | undefined;
  readonly tlsCaPath?: string | undefined;
  readonly defaultTransportOrder?: readonly TransportKind[] | undefined;
  readonly defaultBrokerUrl?: string | undefined;
  readonly agentControlPolicy?: AgentControlPolicy | undefined;
  readonly failbackProbeIntervalMs?: number | undefined;
  readonly allowedIdentitiesByHost?: Readonly<Record<string, readonly string[]>> | undefined;
  readonly mirrorToDesktopConversations?: DesktopBookmarkMirrorMode | undefined;
  readonly syncEnabled?: boolean | undefined;
  readonly autoRolloutHubId?: string | undefined;
  readonly preferredA2aBindings?: readonly A2aProtocolBinding[] | undefined;
  readonly autoRefreshMcp?: boolean | undefined;
  readonly autoRestartOnStalePlugin?: boolean | undefined;
}

export interface KnownHostPatch {
  readonly displayName?: string | undefined;
  readonly defaultMode?: PermissionMode | undefined;
  readonly fallbackTransports?: readonly KnownHostTransport[] | undefined;
  readonly overlayOnly?: boolean | undefined;
  readonly transportOrder?: readonly TransportKind[] | undefined;
  readonly encryptionPublicKeyPem?: string | undefined;
}

export interface HostEnrollmentPolicyPatch {
  readonly enabled?: boolean | undefined;
  readonly ownerIdentity?: IdentityPrincipal | undefined;
  readonly allowedIdentities?: readonly IdentityMatchRule[] | undefined;
  readonly autoEnrollMaxMode?: 'bridged' | 'sandbox_auto' | undefined;
  readonly trustedBrokers?: readonly TrustedBrokerKey[] | undefined;
  readonly allowOverlayWhois?: boolean | undefined;
}

export interface HostPolicyPatch {
  readonly maxAllowedMode?: PermissionMode | undefined;
  readonly allowTurbo?: boolean | undefined;
  readonly allowUnsandboxedTurbo?: boolean | undefined;
  readonly unrestrictedTurbo?: boolean | undefined;
  readonly allowArbitraryCwd?: boolean | undefined;
  readonly allowEphemeralBranchPush?: boolean | undefined;
  readonly allowedPushRemote?: string | undefined;
  readonly auditEnabled?: boolean | undefined;
  readonly defaultMode?: PermissionMode | undefined;
  readonly defaultDriver?: DriverKind | undefined;
  readonly allowedDrivers?: readonly DriverKind[] | undefined;
  readonly enrollment?: HostEnrollmentPolicyPatch | undefined;
  readonly requirePopOnMtls?: boolean | undefined;
  readonly allowRemoteAdmin?: boolean | undefined;
  readonly allowRemoteSecurityEscalation?: boolean | undefined;
  readonly agentControlPolicy?: AgentControlPolicy | undefined;
  readonly sessionSharingPolicy?: SessionSharingPolicy | undefined;
  readonly maxConcurrentSessions?: number | undefined;
  readonly maxDepth?: number | undefined;
  readonly rateLimitMessagesPerHour?: number | undefined;
  readonly approvalTimeoutSec?: number | undefined;
  readonly maxSnapshotBytes?: number | undefined;
  readonly maxPatchBytes?: number | undefined;
  readonly maxStageBytes?: number | undefined;
  readonly hardDenyPathGlobs?: readonly string[] | undefined;
  readonly hardDenyCommandRegexes?: readonly string[] | undefined;
  readonly sandboxAutoEscalateRegexes?: readonly string[] | undefined;
  readonly hostAskCommandRegexes?: readonly string[] | undefined;
  readonly workspaces?: readonly WorkspaceExport[] | undefined;
  readonly trustedPeers?: readonly TrustedPeerPolicy[] | undefined;
}

export interface HostRelayConfig {
  readonly enabled: boolean;
  readonly brokerUrl: string;
}

export interface HostDaemonConfig {
  readonly httpsHost?: string | undefined;
  readonly httpsPort?: number | undefined;
  readonly httpsAdvertiseHost?: string | undefined;
  readonly grpcEnabled?: boolean | undefined;
  readonly grpcPort?: number | undefined;
  readonly restEnabled?: boolean | undefined;
  readonly taskDbPath?: string | undefined;
  readonly tlsCert?: string | undefined;
  readonly tlsKey?: string | undefined;
  readonly tlsCa?: string | undefined;
  readonly allowedClientCertFingerprints?: readonly string[] | undefined;
  readonly requireLeaseHeader?: boolean | undefined;
  readonly requirePopOnMtls?: boolean | undefined;
  readonly ipcSeed?: string | undefined;
  readonly transports?: readonly HostTransportDescriptor[] | undefined;
  readonly overlayEnabled?: boolean | undefined;
  readonly overlayBindIp?: string | undefined;
  readonly overlayTlsMode?: HttpsTlsMode | undefined;
  readonly overlayWhoisAuth?: boolean | undefined;
  readonly overlayAutoSelfSignedCert?: boolean | undefined;
  readonly overlaySocketPath?: string | undefined;
  readonly autoManageFirewall?: boolean | undefined;
  readonly firewallIncludeWireGuard?: boolean | undefined;
  readonly relay?: HostRelayConfig | undefined;
  readonly drivers?: HostDriversConfig | undefined;
  readonly inboundA2a?: InboundA2aConfig | undefined;
}

export type DaemonConfig = HostDaemonConfig;

export type RedactedDaemonConfig = Omit<HostDaemonConfig, 'tlsKey' | 'ipcSeed'> & {
  readonly hasTlsKey?: boolean | undefined;
  readonly hasIpcSeed?: boolean | undefined;
};

export interface DaemonConfigPatch {
  readonly httpsHost?: string | undefined;
  readonly httpsPort?: number | undefined;
  readonly httpsAdvertiseHost?: string | undefined;
  readonly grpcEnabled?: boolean | undefined;
  readonly grpcPort?: number | undefined;
  readonly restEnabled?: boolean | undefined;
  readonly taskDbPath?: string | undefined;
  readonly tlsCert?: string | undefined;
  readonly tlsCa?: string | undefined;
  readonly allowedClientCertFingerprints?: readonly string[] | undefined;
  readonly requireLeaseHeader?: boolean | undefined;
  readonly requirePopOnMtls?: boolean | undefined;
  readonly transports?: readonly HostTransportDescriptor[] | undefined;
  readonly overlayEnabled?: boolean | undefined;
  readonly overlayBindIp?: string | undefined;
  readonly overlayTlsMode?: HttpsTlsMode | undefined;
  readonly overlayWhoisAuth?: boolean | undefined;
  readonly overlayAutoSelfSignedCert?: boolean | undefined;
  readonly overlaySocketPath?: string | undefined;
  readonly autoManageFirewall?: boolean | undefined;
  readonly firewallIncludeWireGuard?: boolean | undefined;
  readonly relay?:
    | {
        readonly enabled?: boolean | undefined;
        readonly brokerUrl?: string | undefined;
      }
    | undefined;
  readonly drivers?:
    | {
        readonly a2a?:
          | {
              readonly enabled?: boolean | undefined;
              readonly targets?: readonly A2aTargetConfig[] | undefined;
            }
          | undefined;
        readonly agySdk?:
          | {
              readonly enabled?: boolean | undefined;
              readonly pythonPath?: string | undefined;
              readonly profiles?: readonly AgySdkProfileConfig[] | undefined;
            }
          | undefined;
        readonly ahp?: Partial<AhpDriverConfig> | undefined;
      }
    | undefined;
  readonly inboundA2a?:
    | {
        readonly enabled?: boolean | undefined;
        readonly publicAgentCard?: boolean | undefined;
        readonly authModes?: readonly InboundA2aAuthMode[] | undefined;
        readonly bearerTokenEnvVars?: readonly string[] | undefined;
        readonly maxConcurrentTasks?: number | undefined;
        readonly rateLimitPerHour?: number | undefined;
        readonly skills?: readonly InboundA2aSkillConfig[] | undefined;
        readonly grpcEnabled?: boolean | undefined;
        readonly grpcPort?: number | undefined;
        readonly restEnabled?: boolean | undefined;
        readonly taskDbPath?: string | undefined;
        readonly maxStoredTasks?: number | undefined;
        readonly taskRetentionDays?: number | undefined;
      }
    | undefined;
}

export interface HostConfigSnapshot {
  readonly hostId?: string | undefined;
  readonly hostPolicy: HostPolicy;
  readonly daemonConfig: RedactedDaemonConfig;
  readonly remoteAdminStatus: RemoteAdminStatus;
  readonly configHash: string;
  readonly capturedAt?: string | undefined;
}

export interface PeerLocalHubStatus {
  readonly running: boolean;
  readonly pid?: number | undefined;
  readonly version?: string | undefined;
  readonly startedAtMs?: number | undefined;
  readonly uptimeSec?: number | undefined;
  readonly autoRolloutFleet?: boolean | undefined;
  readonly syncEnabled?: boolean | undefined;
  readonly syncRevision?: number | undefined;
}

export interface HostDiagnosticsSnapshot {
  readonly hostId: string;
  readonly displayName: string;
  readonly daemonVersion: string;
  readonly capturedAt: string;
  readonly uptimeSec: number;
  readonly pid: number;
  readonly serviceStatus: DaemonServiceStatus;
  readonly remoteAdminStatus: RemoteAdminStatus;
  readonly platform: HostPlatform;
  readonly arch: HostArch;
  readonly cpuCount: number;
  readonly cpuPercent?: number | undefined;
  readonly memoryBytes: number;
  readonly freeMemoryBytes: number;
  readonly diskTotalBytes?: number | undefined;
  readonly diskFreeBytes?: number | undefined;
  readonly activeSessions: number;
  readonly pendingCreations: number;
  readonly transportDiagnostics: readonly HostTransportDiagnostic[];
  readonly drivers: readonly HostDriverDescriptor[];
  readonly recentErrorCount?: number | undefined;
  readonly overlayStatus?:
    | {
        readonly enabled: boolean;
        readonly connected: boolean;
        readonly nodeStableId?: string | undefined;
        readonly dnsName?: string | undefined;
        readonly error?: string | undefined;
      }
    | undefined;
  readonly relayStatus?:
    | {
        readonly enabled: boolean;
        readonly connected: boolean;
        readonly brokerUrl?: string | undefined;
        readonly lastError?: string | undefined;
      }
    | undefined;
  readonly localHubStatus?: PeerLocalHubStatus | undefined;
  readonly firewallStatus?: FirewallStatus | undefined;
  readonly warnings?: readonly string[] | undefined;
}

export type FirewallServiceKind = 'https' | 'grpc' | 'wireguard';
export type FirewallRuleScope = 'lan' | 'tailnet' | 'global';
export type FirewallBackendKind =
  | 'windows_netsecurity'
  | 'ufw'
  | 'firewalld'
  | 'macos_alf'
  | 'unsupported';
export type FirewallOverallState =
  | 'ok'
  | 'missing'
  | 'elevation_required'
  | 'not_required'
  | 'disabled'
  | 'error';

export interface FirewallRuleStatus {
  readonly name: string;
  readonly service: FirewallServiceKind;
  readonly protocol: 'TCP' | 'UDP';
  readonly port: number;
  readonly scope: FirewallRuleScope;
  readonly present: boolean;
  readonly profiles?: readonly string[] | undefined;
  readonly remoteAddresses?: string | undefined;
}

export interface FirewallStatus {
  readonly platform: HostPlatform;
  readonly backend: FirewallBackendKind;
  readonly status: FirewallOverallState;
  readonly autoManageFirewall: boolean;
  readonly elevated: boolean;
  readonly rules: readonly FirewallRuleStatus[];
  readonly staleRules?: readonly string[] | undefined;
  readonly commandHint?: string | undefined;
  readonly lastReconciledAt?: string | undefined;
  readonly error?: string | undefined;
}

export interface ReconcileFirewallResponse {
  readonly ok: boolean;
  readonly changed: boolean;
  readonly dryRun: boolean;
  readonly addedRules: readonly string[];
  readonly removedRules: readonly string[];
  readonly status: FirewallStatus;
  readonly error?: string | undefined;
}

export interface McpConnectedClientInfo {
  readonly clientId: string;
  readonly kind: LocalIpcClientKind;
  readonly clientVersion?: string | undefined;
  readonly hasLsBridge: boolean;
  readonly connectedAt: string;
}

export interface McpRuntimeStatus {
  readonly currentVersion: string;
  readonly installedPluginVersion?: string | undefined;
  readonly latestVersion?: string | undefined;
  readonly staleClientCount: number;
  readonly reloadRequired: boolean;
  readonly autoRefreshMcp: boolean;
  readonly autoRestartOnStalePlugin: boolean;
  readonly lsBridgeCount: number;
  readonly lastRefreshAt?: string | undefined;
  readonly lastRefreshOk?: boolean | undefined;
  readonly lastRefreshMessage?: string | undefined;
  readonly connectedClients: readonly McpConnectedClientInfo[];
}

export type DaemonLogLevel = 'debug' | 'info' | 'warn' | 'error';

export interface DaemonLogEntry {
  readonly seq?: number | undefined;
  readonly timestamp: string;
  readonly level: DaemonLogLevel;
  readonly source?: string | undefined;
  readonly message: string;
  readonly sessionId?: string | undefined;
  readonly hostId?: string | undefined;
  readonly details?: Record<string, unknown> | undefined;
}

export interface QueuedTurnSummary {
  readonly turnId: string;
  readonly requestId?: string | undefined;
  readonly queuedAt: string;
  readonly promptPreview?: string | undefined;
  readonly position?: number | undefined;
  readonly mode?: 'queue' | 'steer' | undefined;
  readonly actor?: ApprovalActor | 'mcp_agent' | 'swarm_worker' | undefined;
}

export interface SessionControlUpdate {
  readonly sessionId: string;
  readonly model?: string | undefined;
  readonly mode?: PermissionMode | undefined;
  readonly actor?: ApprovalActor | 'mcp_agent' | undefined;
}

export interface SessionControlResult {
  readonly ok: boolean;
  readonly applied?: boolean | undefined;
  readonly sessionId: string;
  readonly model?: string | undefined;
  readonly effectiveMode?: PermissionMode | undefined;
  readonly appliedAt?: string | undefined;
  readonly restartRequired?: boolean | undefined;
  readonly fallbackRecommended?: 'fork' | undefined;
  readonly message?: string | undefined;
}

export type FleetUpgradeRole = 'remote' | 'local';

export type FleetUpgradeHostProgressStatus =
  | 'pending'
  | 'planned'
  | 'staging'
  | 'upgrading'
  | 'probing'
  | 'upgraded'
  | 'rolling_back'
  | 'rolled_back'
  | 'rollback_failed'
  | 'failed'
  | 'skipped';

export interface FleetUpgradeHostProgress {
  readonly orderIndex: number;
  readonly hostId: string;
  readonly displayName: string;
  readonly role: FleetUpgradeRole;
  readonly platform: HostPlatform;
  readonly isLocal: boolean;
  readonly status: FleetUpgradeHostProgressStatus;
  readonly previousVersion?: string | undefined;
  readonly daemonVersion?: string | undefined;
  readonly sha256Verified?: boolean | undefined;
  readonly probeHealthy?: boolean | undefined;
  readonly rollbackAttempted?: boolean | undefined;
  readonly rollbackSucceeded?: boolean | undefined;
  readonly detail?: string | undefined;
  readonly error?: string | undefined;
  readonly updatedAt?: string | undefined;
}

export type FleetUpgradeJobStatus = 'queued' | 'running' | 'completed' | 'aborted' | 'failed';

export interface FleetUpgradeJobState {
  readonly jobId: string;
  readonly status: FleetUpgradeJobStatus;
  readonly dryRun: boolean;
  readonly aborted: boolean;
  readonly abortedAtHostId?: string | undefined;
  readonly startedAt: string;
  readonly finishedAt?: string | undefined;
  readonly targetVersion?: string | undefined;
  readonly currentHostId?: string | undefined;
  readonly hosts: readonly FleetUpgradeHostProgress[];
  readonly logs?: readonly string[] | undefined;
  readonly error?: string | undefined;
}

export type LocalIpcClientKind = 'mcp_agent' | 'mcp_app_ui' | 'sidecar_ui' | 'human_cli';

export interface LocalHubIpcMessages {
  'ipc/hello': {
    params: {
      bootToken: string;
      clientKind: LocalIpcClientKind;
      clientPid: number;
      clientVersion?: string | undefined;
      lsAddress?: string | undefined;
      csrfToken?: string | undefined;
    };
    result: { ok: true; hubHostId: string; hubVersion: string };
  };
  'hub/getOverview': {
    params: { includeOffline?: boolean | undefined };
    result: McpToolSchemas['app_get_fleet_state']['output'];
  };
  'hub/listHosts': {
    params: McpToolSchemas['list_hosts']['input'];
    result: McpToolSchemas['list_hosts']['output'];
  };
  'hub/getHosts': {
    params: McpToolSchemas['list_hosts']['input'];
    result: McpToolSchemas['list_hosts']['output'];
  };
  'hub/createSession': {
    params: McpToolSchemas['create_remote_session']['input'] & {
      callerMode?: PermissionMode | undefined;
      parentEffectiveMode?: PermissionMode | undefined;
      originConversationId?: string | undefined;
      delegationChain?: readonly DelegationHop[] | undefined;
      delegationToken?: string | undefined;
      actor?: ApprovalActor | undefined;
    };
    result: McpToolSchemas['create_remote_session']['output'];
  };
  'hub/sendMessage': {
    params: McpToolSchemas['send_remote_message']['input'] & {
      actor?: ApprovalActor | undefined;
    };
    result: McpToolSchemas['send_remote_message']['output'];
  };
  'hub/getSession': {
    params: McpToolSchemas['get_remote_session']['input'];
    result: McpToolSchemas['get_remote_session']['output'];
  };
  'hub/waitEvent': {
    params: McpToolSchemas['wait_remote_event']['input'];
    result: McpToolSchemas['wait_remote_event']['output'];
  };
  'hub/pollEvents': {
    params: McpToolSchemas['app_poll_events']['input'];
    result: McpToolSchemas['app_poll_events']['output'];
  };
  'hub/cancelTurn': {
    params: McpToolSchemas['cancel_remote_turn']['input'];
    result: McpToolSchemas['cancel_remote_turn']['output'];
  };
  'hub/disposeSession': {
    params: McpToolSchemas['dispose_remote_session']['input'];
    result: McpToolSchemas['dispose_remote_session']['output'];
  };
  'hub/exportPatch': {
    params: McpToolSchemas['export_remote_patch']['input'];
    result: McpToolSchemas['export_remote_patch']['output'];
  };
  'hub/fetchArtifact': {
    params: McpToolSchemas['fetch_remote_artifact']['input'];
    result: McpToolSchemas['fetch_remote_artifact']['output'];
  };
  'hub/stageContext': {
    params: McpToolSchemas['stage_remote_context']['input'];
    result: McpToolSchemas['stage_remote_context']['output'];
  };
  'hub/resolveApproval': {
    params: McpToolSchemas['app_resolve_approval']['input'] & { actor: ControlApprovalActor };
    result: McpToolSchemas['app_resolve_approval']['output'];
  };
  'hub/pairHost': {
    params: McpToolSchemas['app_pair_host']['input'];
    result: McpToolSchemas['app_pair_host']['output'];
  };
  'hub/removeHost': {
    params: { hostId: string };
    result: { removed: boolean; hostId: string };
  };
  'hub/manageLease': {
    params: McpToolSchemas['app_manage_lease']['input'];
    result: McpToolSchemas['app_manage_lease']['output'];
  };
  'hub/readAudit': {
    params: McpToolSchemas['app_read_audit_tail']['input'];
    result: McpToolSchemas['app_read_audit_tail']['output'];
  };
  // Plan 4 Read-only / Diagnostic IPC methods
  'hub/getAuthStatus': {
    params: McpToolSchemas['app_auth_status']['input'];
    result: McpToolSchemas['app_auth_status']['output'];
  };
  'hub/discoverHosts': {
    params: McpToolSchemas['app_discover_hosts']['input'];
    result: McpToolSchemas['app_discover_hosts']['output'];
  };
  'hub/getTurboStepUpStatus': {
    params: { hostId: string };
    result: {
      hostId: string;
      peerHostId: string;
      stepUpRequiredForTurbo: boolean;
      autoEnrolledMode?: 'bridged' | 'sandbox_auto' | undefined;
      staticSasDigits?: string | undefined;
      staticSasFormatted?: string | undefined;
      staticSasWords?: string | undefined;
    };
  };
  // Plan 4 Human-only Privileged IPC methods (blocked for mcp_agent AND sidecar_ui)
  'hub/login': {
    params: {
      action?: 'start_login' | 'poll_login' | undefined;
      brokerUrl?: string | undefined;
      flowKind?: 'desktop_pkce' | 'cli_device' | undefined;
      headless?: boolean | undefined;
      sessionId?: string | undefined;
      loopbackRedirectUri?: string | undefined;
    };
    result: McpToolSchemas['app_auth_action']['output'];
  };
  'hub/logout': {
    params: { revokeRemote?: boolean | undefined };
    result: McpToolSchemas['app_auth_action']['output'];
  };
  'hub/enrollHost': {
    params: {
      brokerUrl?: string | undefined;
      displayName?: string | undefined;
      allowedIdentities?: readonly IdentityMatchRule[] | undefined;
      transports?: readonly HostTransportDescriptor[] | undefined;
      autoEnrollMaxMode?: 'bridged' | 'sandbox_auto' | undefined;
    };
    result: {
      registered: boolean;
      hostId: string;
      brokerUrl?: string | undefined;
      relayEndpoint?: string | undefined;
      lastSeenAt?: string | undefined;
      trustedBrokers?: readonly TrustedBrokerKey[] | undefined;
    };
  };
  'hub/pairDiscoveredHost': {
    params: McpToolSchemas['app_pair_discovered']['input'];
    result: McpToolSchemas['app_pair_discovered']['output'];
  };
  'hub/promotePeer': {
    params: McpToolSchemas['app_promote_peer_turbo']['input'] & {
      actor?: ControlApprovalActor | undefined;
    };
    result: McpToolSchemas['app_promote_peer_turbo']['output'];
  };
  'hub/revokePeer': {
    params: McpToolSchemas['app_revoke_peer']['input'];
    result: McpToolSchemas['app_revoke_peer']['output'];
  };
  'hub/updateAllowedIdentities': {
    params: {
      hostId?: string | undefined;
      allowedIdentities?: readonly string[] | undefined;
      addAllowedIdentity?: string | undefined;
      removeAllowedIdentity?: string | undefined;
    };
    result: {
      ok: boolean;
      hostId?: string | undefined;
      allowedIdentities: string[];
      warnings?: string[] | undefined;
    };
  };
  'hub/setTransportOrder': {
    params: {
      hostId: string;
      transportOrder?: readonly TransportKind[] | 'default' | undefined;
    };
    result: {
      ok: boolean;
      hostId: string;
      transportOrder: TransportKind[];
    };
  };
  // Plan C (v1.3) Swarm workstreams, live session stream, health alerts & sovereign ephemeral branch push
  'hub/getSwarmWorkstreams': {
    params: McpToolSchemas['app_get_swarm_workstreams']['input'];
    result: McpToolSchemas['app_get_swarm_workstreams']['output'];
  };
  'hub/getSessionStream': {
    params: McpToolSchemas['app_get_session_stream']['input'];
    result: McpToolSchemas['app_get_session_stream']['output'];
  };
  'hub/watchSwarmBoard': {
    params: {
      swarmId: string;
      since?: number | undefined;
      rosterOnly?: boolean | undefined;
      db?: string | undefined;
    };
    result: RemoteBoardViewerDoc;
  };
  'hub/getHealthAlerts': {
    params: {
      hostId?: string | undefined;
    };
    result: {
      alerts: AuthHealthWarning[];
      checkedAt: string;
    };
  };
  'hub/pushEphemeralBranch': {
    params: {
      hostId: string;
      sessionId: string;
      remoteName?: string | undefined;
      commitMessage?: string | undefined;
    };
    result: EphemeralBranchResult;
  };
  // Plan D (v2.0) Sovereign Multi-Driver Discovery
  'hub/listHostDrivers': {
    params: {
      hostId?: string | undefined;
      refresh?: boolean | undefined;
    };
    result: HostDriversListResult & {
      readonly hostId?: string | undefined;
    };
  };
  'hub/getAgentCard': {
    params: McpToolSchemas['app_get_agent_card']['input'];
    result: McpToolSchemas['app_get_agent_card']['output'];
  };
  // In-Plugin Auto-Configuration & Dependency Installation (SetupEngine)
  'hub/getSetupStatus': {
    params: McpToolSchemas['app_get_setup_status']['input'];
    result: McpToolSchemas['app_get_setup_status']['output'];
  };
  'hub/planSetup': {
    params: McpToolSchemas['app_plan_setup']['input'];
    result: McpToolSchemas['app_plan_setup']['output'];
  };
  'hub/applySetup': {
    params: McpToolSchemas['app_apply_setup']['input'];
    result: McpToolSchemas['app_apply_setup']['output'];
  };
  'hub/getSetupJob': {
    params: McpToolSchemas['app_get_setup_job']['input'];
    result: McpToolSchemas['app_get_setup_job']['output'];
  };
  // In-Plugin GitHub Update Checker & Auto-Updater (UpdateEngine)
  'hub/getUpdateStatus': {
    params: McpToolSchemas['app_get_update_status']['input'];
    result: McpToolSchemas['app_get_update_status']['output'];
  };
  'hub/checkUpdates': {
    params: McpToolSchemas['app_check_updates']['input'];
    result: McpToolSchemas['app_check_updates']['output'];
  };
  'hub/applyUpdate': {
    params: McpToolSchemas['app_apply_update']['input'];
    result: McpToolSchemas['app_apply_update']['output'];
  };
  'hub/rollbackUpdate': {
    params: McpToolSchemas['app_rollback_update']['input'];
    result: McpToolSchemas['app_rollback_update']['output'];
  };
  'hub/setUpdateConfig': {
    params: McpToolSchemas['app_update_config']['input'];
    result: McpToolSchemas['app_update_config']['output'];
  };
  'hub/getHostUpdateStatus': {
    params: { hostId: string };
    result: UpdateStatusSnapshot;
  };
  'hub/setHostUpdateConfig': {
    params: { hostId: string; patch: UpdateConfigPatch; actor?: ApprovalActor | undefined };
    result: UpdateStatusSnapshot;
  };
  'hub/applyHostUpdate': {
    params: { hostId: string } & ApplyUpdateInput & { actor?: ApprovalActor | undefined };
    result: ApplyUpdateResult;
  };
  // Stage 4.5 (v2.2.0): Event subscriptions, Hub/Host config & policy admin, diagnostics, session controls & fleet upgrade
  'hub/subscribeEvents': {
    params: { sinceEventId?: number | undefined };
    result: { subscribed: boolean; latestEventId: number };
  };
  'hub/unsubscribeEvents': {
    params: Record<string, never>;
    result: { unsubscribed: boolean };
  };
  'hub/getHubConfig': {
    params: Record<string, never>;
    result: { config: HubConfig; configPath?: string | undefined };
  };
  'hub/updateHubConfig': {
    params: { patch: HubConfigPatch; actor?: ApprovalActor | undefined };
    result: {
      ok: boolean;
      config: HubConfig;
      updatedFields: string[];
      warnings?: string[] | undefined;
    };
  };
  'hub/updateKnownHost': {
    params: { hostId: string; patch: KnownHostPatch; actor?: ApprovalActor | undefined };
    result: { ok: boolean; host: KnownHostEntry; updatedFields: string[] };
  };
  'hub/getHostConfig': {
    params: { hostId: string };
    result: HostConfigSnapshot;
  };
  'hub/updateHostPolicy': {
    params: {
      hostId: string;
      patch: HostPolicyPatch;
      actor: ApprovalActor;
      confirmHostId?: string | undefined;
      expectedConfigHash?: string | undefined;
    };
    result: {
      policy: HostPolicy;
      hotReloaded: boolean;
      restartRequired: boolean;
      diffSummary: string[];
      configHash: string;
    };
  };
  'hub/updateHostDaemonConfig': {
    params: {
      hostId: string;
      patch: DaemonConfigPatch;
      actor: ApprovalActor;
      confirmHostId?: string | undefined;
      expectedConfigHash?: string | undefined;
    };
    result: {
      config: Record<string, unknown>;
      restartRequired: boolean;
      diffSummary: string[];
      configHash: string;
    };
  };
  'hub/reloadOrRestartHost': {
    params: {
      hostId: string;
      action: 'reload_policy' | 'refresh_drivers' | 'restart_daemon';
      confirmHostId: string;
      actor: ApprovalActor;
    };
    result: { ok: boolean; action: string; restarted?: boolean | undefined; message?: string | undefined };
  };
  'hub/getHostDiagnostics': {
    params: { hostId: string };
    result: HostDiagnosticsSnapshot;
  };
  'hub/getHostDaemonLogs': {
    params: { hostId: string; limit?: number | undefined };
    result: { entries: DaemonLogEntry[] };
  };
  'hub/updateSessionControl': {
    params: {
      hostId: string;
      sessionId: string;
      model?: string | undefined;
      mode?: PermissionMode | undefined;
      actor?: ApprovalActor | 'mcp_agent' | undefined;
    };
    result: SessionControlResult;
  };
  'hub/getSessionQueue': {
    params: { hostId: string; sessionId: string };
    result: { sessionId: string; queue: QueuedTurnSummary[] };
  };
  'hub/cancelQueuedTurn': {
    params: {
      hostId: string;
      sessionId: string;
      turnId: string;
      actor?: ApprovalActor | undefined;
    };
    result: { sessionId: string; turnId: string; cancelled: boolean };
  };
  'hub/getSessionHistory': {
    params: {
      hostId: string;
      sessionId?: string | undefined;
      beforeSeq?: number | undefined;
      limit?: number | undefined;
      types?: readonly string[] | undefined;
    };
    result: {
      events: RemoteEvent[];
      hasMore: boolean;
      oldestSeq?: number | undefined;
      newestSeq?: number | undefined;
    };
  };
  'hub/runFleetUpgrade': {
    params: {
      hostIds?: readonly string[] | undefined;
      dryRun?: boolean | undefined;
      skipLocal?: boolean | undefined;
      expectedVersion?: string | undefined;
      sourceHostPath?: string | undefined;
      sourceCliPath?: string | undefined;
      sourceInstallerPath?: string | undefined;
      actor?: ApprovalActor | undefined;
    };
    result: FleetUpgradeJobState;
  };
  'hub/getFleetUpgradeStatus': {
    params: { jobId?: string | undefined };
    result: {
      job: FleetUpgradeJobState | null;
      recentJobs?: readonly FleetUpgradeJobState[] | undefined;
    };
  };
  'hub/discoverSwarms': {
    params: { refresh?: boolean | undefined };
    result: {
      swarms: SwarmWorkstreamSnapshot[];
      discoveredCount: number;
      updatedAt: string;
    };
  };
  'hub/reconcileHostFirewall': {
    params: {
      hostId?: string | undefined;
      dryRun?: boolean | undefined;
      includeWireGuard?: boolean | undefined;
    };
    result: ReconcileFirewallResponse & { readonly hostId: string };
  };
  'hub/getMcpRuntimeStatus': {
    params: Record<string, never>;
    result: McpRuntimeStatus;
  };
}

export interface SessionCreateParams {
  requestId: string;
  lease: CapabilityLease;
  callerMode: PermissionMode;
  prompt: string;
  workspaceId?: string | undefined;
  cwd?: string | undefined;
  isolationMode: IsolationMode;
  baseBranch?: string | undefined;
  requestedMode?: PermissionMode | undefined;
  agentName?: string | undefined;
  model?: string | undefined;
  driverKind?: DriverKind | undefined;
  driverProfile?: string | undefined;
  forkFromSessionId?: string | undefined;
  origin: SessionOrigin;
  delegationChain: readonly DelegationHop[];
  swarmContext?: SwarmSessionContext | undefined;
  swarmBoardBinding?: SwarmBoardSessionBinding | undefined;
  landingMode?: LandingMode | undefined;
}

export interface RemoteRpcMethods {
  'host/card': {
    params: Record<string, never>;
    result: HostCard;
  };
  'host/drivers': {
    params: { refresh?: boolean | undefined };
    result: HostDriversListResult;
  };
  'peer/enroll': {
    params: {
      attestation: IdentityAttestation;
      peerLabel?: string | undefined;
    };
    result: {
      enrolled: true;
      peerHostId: string;
      maxAllowedMode: 'bridged' | 'sandbox_auto';
      turboRequiresStepUp: true;
      sasCode: string;
      card: HostCard;
    };
  };
  'host/beginTurboStepUp': {
    params: {
      peerHostId: string;
      requestedTtlSec?: number | undefined;
      permanent?: boolean | undefined;
    };
    result: {
      challengeId: string;
      challengeNonce: string;
      peerHostId: string;
      hostId: string;
      expiresAt: string;
    };
  };
  'host/confirmTurboStepUp': {
    params: {
      challengeId: string;
      peerHostId: string;
      sasDigits: string;
      confirmTurbo: true;
      actor: ControlApprovalActor;
      ttlSec?: number | undefined;
      permanent?: boolean | undefined;
    };
    result: {
      promoted: true;
      peerHostId: string;
      maxAllowedMode: 'turbo';
      turboPromotedAt: string;
      turboSasFingerprint: string;
      card: HostCard;
    };
  };
  'host/revokePeer': {
    params: {
      peerHostId: string;
      reason?: string | undefined;
    };
    result: {
      revoked: true;
      peerHostId: string;
      peerFoundInPolicy: boolean;
    };
  };
  'session/create': {
    params: SessionCreateParams;
    result: {
      session: RemoteSessionState;
      effectiveMode: PermissionMode;
      notInherited: string[];
      worktreeBranch?: string | undefined;
    };
  };
  'session/message': {
    params: {
      requestId: string;
      lease: CapabilityLease;
      sessionId: string;
      message: string;
      mode: 'queue' | 'steer';
    };
    result: { status: 'sent' | 'queued'; turnId: string; queuedCount: number };
  };
  'session/get': {
    params: {
      sessionId: string;
      includePendingApprovals?: boolean | undefined;
      readonly maxSnapshotBytes?: number | undefined;
    };
    result: RemoteSessionState;
  };
  'session/list': {
    params: {
      includeDisposed?: boolean | undefined;
      includeHistory?: boolean | undefined;
    };
    result: { sessions: RemoteSessionState[] };
  };
  'session/cancel': {
    params: { sessionId: string; reason?: string | undefined };
    result: { status: 'cancelling' | 'idle'; sessionId: string };
  };
  'session/dispose': {
    params: { sessionId: string; removeWorktree?: boolean | undefined };
    result: { status: 'disposed'; worktreeRemoved: boolean };
  };
  'session/pushEphemeralBranch': {
    params: {
      sessionId: string;
      remoteName?: string | undefined;
      commitMessage?: string | undefined;
    };
    result: EphemeralBranchResult;
  };
  'approval/resolve': {
    params: { decision: ApprovalDecision };
    result: { resolved: boolean; approvalId: string; status: ApprovalRequest['status'] };
  };
  'artifact/exportPatch': {
    params: { sessionId: string; baseRef?: string | undefined; maxBytes?: number | undefined };
    result: McpToolSchemas['export_remote_patch']['output'];
  };
  'artifact/fetch': {
    params: {
      sessionId: string;
      relativePath: string;
      offset?: number | undefined;
      length?: number | undefined;
    };
    result: McpToolSchemas['fetch_remote_artifact']['output'];
  };
  'artifact/stage': {
    params: {
      sessionId: string;
      files: Array<{
        relativePath: string;
        content: string;
        encoding?: 'utf8' | 'base64' | undefined;
      }>;
    };
    result: McpToolSchemas['stage_remote_context']['output'];
  };
  'events/subscribe': {
    params: { afterEventSeq: number };
    result: { subscribed: true; currentSeq: number; oldestAvailableSeq: number };
  };
  'audit/tail': {
    params: { limit?: number | undefined };
    result: { entries: AuditLogEntry[] };
  };
  // Stage 4.5 (v2.2.0): Host config/admin, diagnostics, session queue & control, event history
  'host/getConfig': {
    params: Record<string, never>;
    result: HostConfigSnapshot;
  };
  'host/updatePolicy': {
    params: {
      patch: HostPolicyPatch;
      actor: ApprovalActor;
      confirmHostId?: string | undefined;
      expectedConfigHash?: string | undefined;
    };
    result: {
      policy: HostPolicy;
      hotReloaded: boolean;
      restartRequired: boolean;
      diffSummary: string[];
      configHash: string;
    };
  };
  'host/updateDaemonConfig': {
    params: {
      patch: DaemonConfigPatch;
      actor: ApprovalActor;
      confirmHostId?: string | undefined;
      expectedConfigHash?: string | undefined;
    };
    result: {
      config: Record<string, unknown>;
      restartRequired: boolean;
      diffSummary: string[];
      configHash: string;
    };
  };
  'host/reloadOrRestart': {
    params: {
      action: 'reload_policy' | 'refresh_drivers' | 'restart_daemon';
      confirmHostId: string;
      actor: ApprovalActor;
    };
    result: { ok: boolean; action: string; restarted?: boolean | undefined; message?: string | undefined };
  };
  'host/diagnostics': {
    params: Record<string, never>;
    result: HostDiagnosticsSnapshot;
  };
  'host/daemonLogTail': {
    params: { limit?: number | undefined };
    result: { entries: DaemonLogEntry[] };
  };
  'session/updateControl': {
    params: {
      sessionId: string;
      model?: string | undefined;
      mode?: PermissionMode | undefined;
      actor?: ApprovalActor | 'mcp_agent' | undefined;
    };
    result: SessionControlResult;
  };
  'session/getTurnQueue': {
    params: { sessionId: string };
    result: { sessionId: string; queue: QueuedTurnSummary[] };
  };
  'session/cancelQueuedTurn': {
    params: {
      sessionId: string;
      turnId: string;
      actor?: ApprovalActor | undefined;
    };
    result: { sessionId: string; turnId: string; cancelled: boolean };
  };
  'events/history': {
    params: {
      sessionId?: string | undefined;
      beforeSeq?: number | undefined;
      limit?: number | undefined;
      types?: readonly string[] | undefined;
    };
    result: {
      events: RemoteEvent[];
      hasMore: boolean;
      oldestSeq?: number | undefined;
      newestSeq?: number | undefined;
    };
  };
  'swarm/list': {
    params: { includeArchived?: boolean | undefined };
    result: { swarms: SwarmRegistryEntry[] };
  };
  'swarm/announce': {
    params: { entry: SwarmRegistryEntry };
    result: { stored: true; entry: SwarmRegistryEntry };
  };
  'host/getUpdateStatus': {
    params: Record<string, never>;
    result: UpdateStatusSnapshot;
  };
  'host/setUpdateConfig': {
    params: { patch: UpdateConfigPatch; actor?: ApprovalActor | undefined };
    result: UpdateStatusSnapshot;
  };
  'host/applyUpdate': {
    params: ApplyUpdateInput & { actor?: ApprovalActor | undefined };
    result: ApplyUpdateResult;
  };
  'host/reconcileFirewall': {
    params: { dryRun?: boolean | undefined; includeWireGuard?: boolean | undefined };
    result: ReconcileFirewallResponse;
  };
}
