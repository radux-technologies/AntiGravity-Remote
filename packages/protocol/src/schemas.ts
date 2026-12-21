import { z } from 'zod';
import { AhpDriverConfigSchema, AhpTargetConfigSchema } from './ahp.js';
import { DEFAULT_MCP_SNAPSHOT_BYTES } from './framing.js';
import {
  SwarmBoardChannelSchema,
  SwarmBoardModeSchema,
  SwarmBoardSummarySnapshotSchema,
} from './swarm-board.js';
import {
  DEFAULT_MAX_MESSAGE_BYTES,
  MAX_FINITE_LEASE_TTL_SEC,
} from './types.js';

export const HostPlatformSchema = z.enum(['win32', 'linux', 'darwin']);
export const HostArchSchema = z.enum(['x64', 'arm64']);
export const PermissionModeSchema = z.enum(['bridged', 'sandbox_auto', 'turbo']);
export const IsolationModeSchema = z.enum(['worktree', 'folder', 'none']);
export const DriverKindSchema = z.enum(['agy-acp', 'ahp-v1.1', 'a2a-v1.0', 'agy-sdk']);
export const SelectableDriverKindSchema = z.enum(['agy-acp', 'a2a-v1.0', 'agy-sdk', 'ahp-v1.1']);
export const AgySdkBackendKindSchema = z.enum(['local-compat', 'litert', 'gemini-api', 'vertex']);
export const DriverProfileIdSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-zA-Z0-9._-]+$/);
export const TransportKindSchema = z.enum([
  'overlay-https',
  'relay-wss-e2ee',
  'https-mtls',
]);
export const HttpsTlsModeSchema = z.enum(['mtls', 'system-ca-pop', 'pinned-pop']);
export const LandingModeSchema = z.enum(['patch', 'ephemeral_branch']);
export const SwarmCouncilModeSchema = z.enum(['orchestrate', 'council-build', 'swarm']);
export const SessionSharingPolicySchema = z.enum(['owner_full', 'owner_observe', 'peer_isolated']);
export const DesktopBookmarkMirrorModeSchema = z.enum(['off', 'swarms', 'all']);
export const SessionOwnerScopeSchema = z.enum(['originator', 'local_inbound', 'same_owner_peer']);
export const AuthHealthWarningKindSchema = z.enum([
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
export const HealthAlertCodeSchema = AuthHealthWarningKindSchema;
export const SessionStreamEntryTypeSchema = z.enum([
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
export const SwarmLandingStatusSchema = z.enum([
  'active',
  'patch_ready',
  'branch_pushed',
  'disposed',
  'failed',
]);
export const GitRemoteNameSchema = z
  .string()
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/)
  .refine((s) => !s.includes('..'), { message: 'Git remote name must not contain ".."' });
export const IdentityProviderKindSchema = z.enum(['google-oidc-broker', 'overlay-whois']);
export const PeerEnrollmentSourceSchema = z.enum([
  'manual_pairing',
  'google_oidc_auto',
  'overlay_whois_auto',
  'manual_promoted',
]);
export const DriverCapabilitySchema = z.enum([
  'fork',
  'steer',
  'cancel',
  'diffs',
  'subagent_approvals',
  'sandbox',
]);
export const SessionLifecycleSchema = z.enum([
  'creating',
  'idle',
  'running',
  'needs_input',
  'cancelling',
  'completed',
  'failed',
  'disposed',
]);
export const EventTypeSchema = z.enum([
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
  'swarm.board_post',
  'setup.step_started',
  'setup.log_line',
  'setup.step_completed',
  'setup.completed',
  'update.status',
  'swarm.local_updated',
  'upgrade.progress',
  'host.config_updated',
  'session.queue_updated',
  'plugin.updated',
]);

export const SetupCardModeSchema = z.enum(['core', 'relay', 'lan_mtls', 'overlay']);
export const SetupModeSchema = z.enum(['core', 'relay', 'lan_mtls', 'overlay', 'all']);
export const AgentControlPolicySchema = z.enum(['standard', 'updates', 'admin', 'unrestricted']);
export const UpdateChannelSchema = z.literal('stable');

export const SetupPlanOptionsSchema = z
  .object({
    brokerUrl: z.string().min(1).max(512).optional(),
    headscaleUrl: z.string().min(1).max(512).optional(),
    httpsPort: z.number().int().min(1).max(65535).optional(),
    tlsMode: HttpsTlsModeSchema.optional(),
    sanDnsNames: z.array(z.string().min(1).max(255)).max(32).optional(),
    sanIpAddresses: z.array(z.string().min(3).max(64)).max(32).optional(),
    installDeps: z.boolean().optional(),
    unrestrictedTurbo: z.boolean().optional(),
    confirmTurbo: z.boolean().optional(),
  })
  .strict();

export const UpdateConfigPatchSchema = z
  .object({
    repo: z
      .string()
      .regex(/^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/)
      .refine((v) => {
        const [owner, name] = v.split('/');
        return owner !== '.' && owner !== '..' && name !== '.' && name !== '..';
      }, 'Repository owner and name must not be "." or ".."')
      .optional(),
    channel: UpdateChannelSchema.optional(),
    autoCheck: z.boolean().optional(),
    autoApply: z.boolean().optional(),
    checkIntervalMinutes: z.number().int().min(5).max(10_080).optional(),
    autoRolloutFleet: z.boolean().optional(),
    autoRefreshMcp: z.boolean().optional(),
    autoRestartOnStalePlugin: z.boolean().optional(),
    updatePlugin: z.boolean().optional(),
    updateHostDaemon: z.boolean().optional(),
    updateCli: z.boolean().optional(),
    githubToken: z.string().min(1).max(512).nullable().optional(),
  })
  .strict();

export const ApplyUpdateInputSchema = z
  .object({
    version: z
      .string()
      .regex(/^v?\d+\.\d+\.\d+(?:-[a-zA-Z0-9._-]+)?$/)
      .optional(),
    updatePlugin: z.boolean().optional(),
    updateHostDaemon: z.boolean().optional(),
    updateCli: z.boolean().optional(),
    triggerFleetUpgrade: z.boolean().optional(),
  })
  .strict();

const NonEmptyId = z.string().min(1).max(128);
const IsoTimestamp = z.string().min(10).max(64);

const FORBIDDEN_SWARM_IDS = new Set([
  '__proto__',
  'constructor',
  'prototype',
  'tostring',
  'valueof',
  'hasownproperty',
  'con',
  'prn',
  'aux',
  'nul',
  'com1',
  'com2',
  'com3',
  'com4',
  'com5',
  'com6',
  'com7',
  'com8',
  'com9',
  'lpt1',
  'lpt2',
  'lpt3',
  'lpt4',
  'lpt5',
  'lpt6',
  'lpt7',
  'lpt8',
  'lpt9',
]);

export const SwarmIdSchema = z
  .string()
  .regex(/^[a-zA-Z0-9._-]{1,64}$/)
  .refine(
    (s) =>
      !s.startsWith('-') &&
      !s.startsWith('.') &&
      !s.endsWith('.') &&
      !s.endsWith('.lock') &&
      !s.includes('..') &&
      !FORBIDDEN_SWARM_IDS.has(s.toLowerCase()) &&
      !FORBIDDEN_SWARM_IDS.has((s.split('.')[0] ?? '').toLowerCase()),
    { message: 'Invalid swarmId segment' },
  );

export const SwarmSessionContextSchema = z
  .object({
    swarmId: SwarmIdSchema,
    threadId: z.string().min(1).max(128).optional(),
    workerName: z
      .string()
      .regex(/^[a-z0-9][a-z0-9_-]{0,23}$/)
      .refine((s) => !s.includes('..') && !s.endsWith('.lock'), {
        message: 'Invalid workerName segment',
      }),
    role: z.string().min(1).max(64).optional(),
    councilMode: SwarmCouncilModeSchema.optional(),
    distributedBoard: SwarmBoardModeSchema.optional(),
    overlayBoardHostId: NonEmptyId.optional(),
    channels: z.array(SwarmBoardChannelSchema).min(1).max(16).optional(),
  })
  .strict();

export const AuthHealthWarningSchema = z
  .object({
    kind: AuthHealthWarningKindSchema,
    severity: z.enum(['warn', 'error']),
    hostId: NonEmptyId.optional(),
    expiresAt: IsoTimestamp.optional(),
    daysRemaining: z.number().optional(),
    message: z.string().min(1).max(1024),
  })
  .strict();

export const SessionStreamEntrySchema = z
  .object({
    eventSeq: z.number().int().nonnegative(),
    timestamp: IsoTimestamp,
    type: SessionStreamEntryTypeSchema,
    turnId: NonEmptyId.optional(),
    channel: z.enum(['thought', 'message']).optional(),
    text: z.string().optional(),
    toolName: z.string().min(1).max(128).optional(),
    toolStatus: z.string().min(1).max(64).optional(),
    sourceAgent: z.enum(['primary', 'subagent']).optional(),
    subagentId: z.string().min(1).max(128).optional(),
    summary: z.string().max(1024).optional(),
    path: z.string().max(4096).optional(),
    diff: z.string().optional(),
  })
  .strict();

export const EphemeralBranchResultSchema = z
  .object({
    branchName: z
      .string()
      .regex(/^swarm\/[a-zA-Z0-9._-]{1,64}\/[a-z0-9][a-z0-9_-]{0,23}$/)
      .refine((s) => !s.includes('..') && !s.endsWith('.lock'), {
        message: 'Invalid ephemeral swarm branch name',
      }),
    commitSha: z.string().regex(/^[a-f0-9]{40,64}$/),
    remoteName: GitRemoteNameSchema,
  })
  .strict();

export const SwarmWorkstreamWorkerSchema = z
  .object({
    workerName: z.string().min(1).max(64),
    role: z.string().min(1).max(64).optional(),
    location: z.enum(['local', 'remote']),
    hostId: NonEmptyId.optional(),
    hostDisplayName: z.string().min(1).max(128).optional(),
    ownerLabel: z.string().min(1).max(256),
    sessionId: NonEmptyId.optional(),
    conversationId: NonEmptyId.optional(),
    threadId: z.string().min(1).max(128).optional(),
    status: z.enum([
      'working',
      'waiting',
      'needs_input',
      'completed',
      'failed',
      'killed',
      'disposed',
    ]),
    lifecycle: SessionLifecycleSchema.optional(),
    activeTransport: TransportKindSchema.nullable().optional(),
    pendingApprovals: z.number().int().nonnegative(),
    landingMode: LandingModeSchema.optional(),
    landingStatus: SwarmLandingStatusSchema.optional(),
    worktreeBranch: z.string().min(1).max(256).optional(),
    ephemeralBranch: EphemeralBranchResultSchema.optional(),
    updatedAt: IsoTimestamp.optional(),
  })
  .strict();

export const SwarmWorkstreamThreadSchema = z
  .object({
    threadId: z.string().min(1).max(128),
    title: z.string().min(1).max(256),
    status: z.enum(['queued', 'active', 'blocked', 'review', 'done', 'failed']),
    note: z.string().max(1024).optional(),
    workers: z.array(SwarmWorkstreamWorkerSchema),
  })
  .strict();

export const SwarmLocalBoardPostSchema = z
  .object({
    seq: z.number().int().nonnegative(),
    agent: z.string().min(1).max(128),
    text: z.string(),
    time: z.string().min(1).max(128),
    channel: z.string().min(1).max(128).optional(),
    control: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

export const SwarmLocalChannelSummarySchema = z
  .object({
    name: z.string().min(1).max(128),
    topic: z.string().max(1024).optional(),
    archived: z.boolean().optional(),
    memberCount: z.number().int().nonnegative().optional(),
  })
  .strict();

export const SwarmDelegationEdgeSchema = z
  .object({
    parentSessionId: NonEmptyId.optional(),
    parentHostId: NonEmptyId.optional(),
    childSessionId: NonEmptyId,
    childHostId: NonEmptyId,
    hopDepth: z.number().int().nonnegative(),
    effectiveMode: PermissionModeSchema,
  })
  .strict();

export const SwarmWorkstreamSnapshotSchema = z
  .object({
    swarmId: z.string().min(1).max(128),
    title: z.string().max(256),
    councilMode: SwarmCouncilModeSchema.optional(),
    source: z.enum(['correlated', 'local_only', 'remote_only']),
    hostCount: z.number().int().nonnegative(),
    activeWorkerCount: z.number().int().nonnegative(),
    pendingApprovalCount: z.number().int().nonnegative(),
    threads: z.array(SwarmWorkstreamThreadSchema),
    workers: z.array(SwarmWorkstreamWorkerSchema),
    distributedBoard: SwarmBoardSummarySnapshotSchema.optional(),
    localBoardPosts: z.array(SwarmLocalBoardPostSchema).optional(),
    localChannels: z.array(SwarmLocalChannelSummarySchema).optional(),
    delegationEdges: z.array(SwarmDelegationEdgeSchema).optional(),
    updatedAt: IsoTimestamp,
  })
  .strict();

export const RemoteBoardViewerChannelSchema = z
  .object({
    name: z.string().min(1).max(128),
    topic: z.string().max(512).optional(),
    created_by: z.string().max(128).optional(),
    archived: z.boolean().optional(),
  })
  .strict();

export const RemoteBoardViewerMemberSchema = z
  .object({
    conversation_id: z.string().max(256).optional(),
    role: z.string().max(64).optional(),
    model: z.string().max(128).optional(),
    applied_model: z.string().max(128).optional(),
    desired_model: z.string().max(128).optional(),
    wake_mode: z.string().max(64).optional(),
    wait_since: z.number().int().nonnegative().optional(),
    last_read_seq: z.number().int().nonnegative().optional(),
    last_nudged_seq: z.number().int().nonnegative().optional(),
    last_park_blocked_seq: z.number().int().nonnegative().optional(),
    killed: z.boolean().optional(),
    phase: z.string().max(64).optional(),
    desired_state: z.string().max(64).optional(),
    node_id: z.string().max(128).optional(),
    owner_kind: z.enum(['HUMAN', 'AGENT']).optional(),
    owner_label: z.string().max(256).optional(),
    updated_at: IsoTimestamp.optional(),
  })
  .strict();

export const RemoteBoardViewerMessageSchema = z
  .object({
    seq: z.number().int().nonnegative(),
    agent: z.string().min(1).max(128),
    text: z.string(),
    time: IsoTimestamp,
    channel: z.string().max(128).optional(),
  })
  .strict();

export const RemoteBoardViewerDocSchema = z
  .object({
    version: z.number().int().positive().optional(),
    swarm_id: z.string().min(1).max(128),
    title: z.string().max(256),
    head: z.number().int().nonnegative().optional(),
    since: z.number().int().nonnegative(),
    members: z.record(z.string(), RemoteBoardViewerMemberSchema),
    messages: z.array(RemoteBoardViewerMessageSchema),
    channels: z.array(RemoteBoardViewerChannelSchema).optional(),
  })
  .strict();

export const WorkspaceExportSchema = z
  .object({
    id: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/),
    rootPath: z.string().min(1).max(4096),
    isGitRepo: z.boolean(),
    defaultBranch: z.string().min(1).max(128).optional(),
    allowedIsolations: z.array(IsolationModeSchema).min(1),
    maxAllowedMode: PermissionModeSchema,
    allowTurbo: z.boolean(),
    allowArtifactRead: z.boolean(),
    allowContextStage: z.boolean(),
    allowEphemeralBranchPush: z.boolean().optional(),
    allowedPushRemote: GitRemoteNameSchema.optional(),
    allowedDrivers: z.array(DriverKindSchema).optional(),
  })
  .strict();

export const HostResourcesSchema = z
  .object({
    platform: HostPlatformSchema,
    arch: HostArchSchema,
    cpuCount: z.number().int().positive(),
    memoryBytes: z.number().int().nonnegative(),
    freeMemoryBytes: z.number().int().nonnegative(),
    gpuSummary: z.string().max(256).optional(),
  })
  .strict();

const EnvVarNameSchema = z.string().min(1).max(128).regex(/^[A-Za-z_][A-Za-z0-9_]*$/);
const CertFingerprintSha256Schema = z
  .string()
  .regex(/^(?:[a-fA-F0-9]{64}|(?:[a-fA-F0-9]{2}:){31}[a-fA-F0-9]{2})$/);

// ---------------------------------------------------------------------------
// A2A v1.0 Protocol & Configuration Schemas (re-exported by a2a-extensions.ts)
// ---------------------------------------------------------------------------

export const A2A_PROTOCOL_VERSION_RE = /^1\.\d+(?:\.\d+)?$/;

export const A2aProtocolBindingSchema = z.enum(['JSONRPC', 'HTTP+JSON', 'GRPC']);
export type A2aProtocolBinding = z.infer<typeof A2aProtocolBindingSchema>;

export const A2aSupportedInterfaceSchema = z
  .object({
    url: z.string().min(1).max(512),
    protocolBinding: A2aProtocolBindingSchema,
    protocolVersion: z.string().regex(A2A_PROTOCOL_VERSION_RE),
    tenant: z.string().min(1).max(128).optional(),
  })
  .strict();
export type A2aSupportedInterface = z.infer<typeof A2aSupportedInterfaceSchema>;

export const A2aTargetAuthModeSchema = z.enum(['header', 'bearer', 'mtls', 'pop', 'oauth2']);
export type A2aTargetAuthMode = z.infer<typeof A2aTargetAuthModeSchema>;

export const A2aOAuth2ConfigSchema = z
  .object({
    tokenUrl: z.string().min(1).max(2048),
    clientIdEnvVar: EnvVarNameSchema,
    clientSecretEnvVar: EnvVarNameSchema,
    scopes: z.array(z.string().min(1).max(256)).max(32).optional(),
    audience: z.string().min(1).max(512).optional(),
    allowHttpLocalhost: z.boolean().optional(),
  })
  .strict();
export type A2aOAuth2Config = z.infer<typeof A2aOAuth2ConfigSchema>;

export const InboundA2aAuthModeSchema = z.enum(['fleet_pop_mtls', 'bearer_token']);
export type InboundA2aAuthMode = z.infer<typeof InboundA2aAuthModeSchema>;

export const InboundA2aSkillConfigSchema = z
  .object({
    id: z.string().regex(/^[a-zA-Z0-9._-]{1,64}$/),
    name: z.string().min(1).max(128),
    description: z.string().max(1024),
    tags: z.array(z.string().min(1).max(64)).max(16).optional(),
    workspaceId: z.string().min(1).max(64),
    driverKind: SelectableDriverKindSchema.optional(),
    driverProfile: DriverProfileIdSchema.optional(),
    isolationMode: z.enum(['worktree', 'folder']).default('worktree'),
    maxAllowedMode: PermissionModeSchema.default('bridged'),
    disposeOnComplete: z.boolean().optional(),
  })
  .strict();
export type InboundA2aSkillConfig = z.infer<typeof InboundA2aSkillConfigSchema>;

export const InboundA2aConfigSchema = z
  .object({
    enabled: z.boolean().default(false),
    publicAgentCard: z.boolean().default(false),
    authModes: z
      .array(InboundA2aAuthModeSchema)
      .min(1)
      .default(['fleet_pop_mtls'])
      .refine((arr) => new Set(arr).size === arr.length, {
        message: 'inboundA2a.authModes must not contain duplicates.',
      }),
    bearerTokenEnvVars: z
      .array(z.string().regex(/^[A-Za-z_][A-Za-z0-9_]{1,63}$/))
      .max(8)
      .optional(),
    maxConcurrentTasks: z.number().int().min(1).max(32).default(4),
    rateLimitPerHour: z.number().int().min(1).max(10_000).default(120),
    skills: z
      .array(InboundA2aSkillConfigSchema)
      .max(32)
      .default([])
      .refine((skills) => new Set(skills.map((s) => s.id)).size === skills.length, {
        message: 'inboundA2a.skills must have unique skill IDs.',
      }),
    grpcEnabled: z.boolean().optional(),
    grpcPort: z.number().int().min(1).max(65535).optional(),
    restEnabled: z.boolean().optional(),
    taskDbPath: z.string().min(1).max(4096).optional(),
    maxStoredTasks: z.number().int().min(10).max(100_000).optional(),
    taskRetentionDays: z.number().int().min(1).max(3650).optional(),
  })
  .strict();
export type InboundA2aConfig = z.infer<typeof InboundA2aConfigSchema>;

/**
 * Strictly sanitized summary advertised on `HostCard` projections — NEVER includes
 * bearer token env var names, secrets, or filesystem paths.
 */
export const HostCardInboundA2aSummarySchema = z
  .object({
    enabled: z.boolean(),
    skillCount: z.number().int().nonnegative(),
    authModes: z.array(InboundA2aAuthModeSchema),
    bindings: z
      .array(A2aProtocolBindingSchema)
      .max(3)
      .refine((arr) => new Set(arr).size === arr.length, {
        message: 'inboundA2a.bindings must not contain duplicates.',
      })
      .optional(),
    grpcPort: z.number().int().min(1).max(65535).optional(),
  })
  .strict();
export type HostCardInboundA2aSummary = z.infer<typeof HostCardInboundA2aSummarySchema>;

export const HostDriverProfileDescriptorSchema = z
  .object({
    id: DriverProfileIdSchema,
    label: z.string().min(1).max(128),
    backend: z.string().min(1).max(64).optional(),
  })
  .strict();

export const HostDriverDescriptorSchema = z
  .object({
    kind: DriverKindSchema,
    version: z.string().min(1).max(64),
    available: z.boolean(),
    capabilities: z.array(DriverCapabilitySchema),
    profiles: z.array(HostDriverProfileDescriptorSchema).optional(),
    details: z.string().max(1024).optional(),
  })
  .strict();

export const HostDriversListResultSchema = z
  .object({
    defaultDriver: DriverKindSchema,
    allowedDrivers: z.array(DriverKindSchema),
    drivers: z.array(HostDriverDescriptorSchema),
  })
  .strict();

export const A2aTargetConfigSchema = z
  .object({
    id: DriverProfileIdSchema,
    label: z.string().min(1).max(128),
    baseUrl: z.string().min(1).max(2048),
    authEnvVar: EnvVarNameSchema.optional(),
    authHeader: z.string().min(1).max(128).optional(),
    allowHttpLocalhost: z.boolean().optional(),
    timeoutMs: z.number().int().min(100).max(600_000).optional(),
    certFingerprintSha256: CertFingerprintSha256Schema.optional(),
    caPath: z.string().min(1).max(1024).optional(),
    tlsMode: HttpsTlsModeSchema.optional(),
    authMode: A2aTargetAuthModeSchema.optional(),
    oauth2: A2aOAuth2ConfigSchema.optional(),
    cardCacheTtlMs: z.number().int().min(0).max(86_400_000).optional(),
    skillId: z.string().regex(/^[a-zA-Z0-9._-]{1,128}$/).optional(),
    preferredBindings: z
      .array(A2aProtocolBindingSchema)
      .min(1)
      .max(3)
      .refine((arr) => new Set(arr).size === arr.length, {
        message: 'preferredBindings must not contain duplicates.',
      })
      .optional(),
  })
  .strict();

export const AgySdkProfileConfigSchema = z
  .object({
    id: DriverProfileIdSchema,
    label: z.string().min(1).max(128),
    backend: AgySdkBackendKindSchema,
    baseUrl: z.string().min(1).max(2048).optional(),
    model: z.string().min(1).max(256).optional(),
    apiKeyEnvVar: EnvVarNameSchema.optional(),
    projectEnvVar: EnvVarNameSchema.optional(),
    location: z.string().min(1).max(128).optional(),
    modelPath: z.string().min(1).max(4096).optional(),
  })
  .strict();

export const A2aDriverConfigSchema = z
  .object({
    enabled: z.boolean(),
    targets: z.array(A2aTargetConfigSchema),
  })
  .strict();

export const AgySdkDriverConfigSchema = z
  .object({
    enabled: z.boolean(),
    pythonPath: z.string().min(1).max(4096).optional(),
    profiles: z.array(AgySdkProfileConfigSchema),
  })
  .strict();

export const HostDriversConfigSchema = z
  .object({
    a2a: A2aDriverConfigSchema.optional(),
    agySdk: AgySdkDriverConfigSchema.optional(),
    ahp: AhpDriverConfigSchema.optional(),
  })
  .strict();

export const HostTransportDescriptorSchema = z
  .object({
    kind: TransportKindSchema,
    endpoint: z.string().min(1).max(512),
    certFingerprintSha256: z.string().regex(/^[a-fA-F0-9]{64}$/).optional(),
    tlsMode: HttpsTlsModeSchema.optional(),
    brokerUrl: z.string().min(1).max(512).optional(),
    overlayNodeStableId: z.string().min(1).max(128).optional(),
    overlayDnsName: z.string().min(1).max(255).optional(),
  })
  .strict();

export const IdentityPrincipalSchema = z
  .object({
    iss: z.string().min(1).max(256),
    sub: z.string().min(1).max(256),
    email: z.string().min(3).max(320).optional(),
    emailVerified: z.boolean().optional(),
    hd: z.string().min(1).max(255).optional(),
  })
  .strict();

export const AutoEnrollPermissionModeSchema = z.enum(['bridged', 'sandbox_auto']);

export const IdentityMatchRuleSchema = z.discriminatedUnion('kind', [
  z
    .object({
      kind: z.literal('sub'),
      iss: z.string().min(1).max(256),
      sub: z.string().min(1).max(256),
      label: z.string().min(1).max(128).optional(),
      maxAutoEnrollMode: AutoEnrollPermissionModeSchema.optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal('email'),
      iss: z.string().min(1).max(256),
      email: z.string().min(3).max(320),
      requireVerified: z.literal(true).optional(),
      label: z.string().min(1).max(128).optional(),
      maxAutoEnrollMode: AutoEnrollPermissionModeSchema.optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal('hd'),
      iss: z.string().min(1).max(256),
      hd: z.string().min(1).max(255),
      label: z.string().min(1).max(128).optional(),
      maxAutoEnrollMode: AutoEnrollPermissionModeSchema.optional(),
    })
    .strict(),
]);

export const TrustedBrokerKeySchema = z
  .object({
    brokerUrl: z.string().min(1).max(512),
    keyId: z.string().min(1).max(128),
    publicKeyPem: z.string().min(32).max(2048),
  })
  .strict();

export const GoogleOidcBrokerAttestationSchema = z
  .object({
    schemaVersion: z.literal(1),
    provider: z.literal('google-oidc-broker'),
    attestationId: NonEmptyId,
    brokerUrl: z.string().min(1).max(512),
    brokerKeyId: z.string().min(1).max(128),
    brokerPublicKeyPem: z.string().min(32).max(2048),
    deviceHostId: z.string().regex(/^[a-f0-9]{16,64}$/),
    devicePublicKeyPem: z.string().min(32).max(2048),
    principal: IdentityPrincipalSchema,
    issuedAt: IsoTimestamp,
    expiresAt: IsoTimestamp,
    revocationEpoch: z.number().int().nonnegative().optional(),
    deviceSignature: z.string().min(16).max(512),
    brokerSignature: z.string().min(16).max(512),
  })
  .strict();

export const OverlayWhoisAttestationSchema = z
  .object({
    schemaVersion: z.literal(1),
    provider: z.literal('overlay-whois'),
    deviceHostId: z.string().regex(/^[a-f0-9]{16,64}$/),
    devicePublicKeyPem: z.string().min(32).max(2048),
    overlayNodeStableId: z.string().min(1).max(128),
    overlayIp: z.string().min(3).max(64),
    principal: IdentityPrincipalSchema,
    verifiedAt: IsoTimestamp,
    verifiedByLocalApi: z.literal(true),
  })
  .strict();

export const IdentityAttestationSchema = z.discriminatedUnion('provider', [
  GoogleOidcBrokerAttestationSchema,
  OverlayWhoisAttestationSchema,
]);

export const HostEnrollmentPolicySchema = z
  .object({
    enabled: z.boolean(),
    ownerIdentity: IdentityPrincipalSchema.optional(),
    allowedIdentities: z.array(IdentityMatchRuleSchema),
    autoEnrollMaxMode: AutoEnrollPermissionModeSchema,
    turboRequiresStepUp: z.literal(true),
    trustedBrokers: z.array(TrustedBrokerKeySchema),
    allowOverlayWhois: z.boolean().optional(),
  })
  .strict();

export const LocalAuthSessionSchema = z
  .object({
    schemaVersion: z.literal(1),
    brokerUrl: z.string().min(1).max(512),
    hostId: z.string().regex(/^[a-f0-9]{16,64}$/),
    principal: IdentityPrincipalSchema,
    attestation: GoogleOidcBrokerAttestationSchema,
    trustedBrokers: z.array(TrustedBrokerKeySchema),
    signedInAt: IsoTimestamp,
    expiresAt: IsoTimestamp,
    brokerSessionHandle: z.string().min(1).max(1024).optional(),
  })
  .strict();

export const RevocationEntrySchema = z
  .object({
    peerHostId: NonEmptyId.optional(),
    leaseId: NonEmptyId.optional(),
    overlayNodeStableId: z.string().min(1).max(128).optional(),
    revokedAt: IsoTimestamp,
    reason: z.string().max(512).optional(),
    source: z.enum(['local', 'broker']),
  })
  .strict();

export const RevocationListFileSchema = z
  .object({
    schemaVersion: z.literal(1),
    updatedAt: IsoTimestamp,
    lastSyncedAt: IsoTimestamp.optional(),
    brokerUrl: z.string().min(1).max(512).optional(),
    revocationEpoch: z.number().int().nonnegative().optional(),
    entries: z.array(RevocationEntrySchema),
  })
  .strict();

export const DaemonServiceStatusSchema = z.enum(['service', 'foreground', 'unknown']);
export const RemoteAdminStatusSchema = z.enum(['disabled', 'operational', 'full_escalation']);

export const HostTransportDiagnosticSchema = z
  .object({
    transport: TransportKindSchema,
    healthy: z.boolean(),
    rttMs: z.number().nonnegative().optional(),
    lastSuccessAt: IsoTimestamp.optional(),
    lastError: z.string().max(1024).optional(),
    lastErrorAt: IsoTimestamp.optional(),
  })
  .strict();

export const HostCardSchema = z
  .object({
    schemaVersion: z.literal(1),
    hostId: z.string().regex(/^[a-f0-9]{16,64}$/),
    displayName: z.string().min(1).max(128),
    publicKeyPem: z.string().min(32).max(2048),
    encryptionPublicKeyPem: z.string().min(32).max(2048).optional(),
    daemonVersion: z.string().min(1).max(64),
    resources: HostResourcesSchema,
    drivers: z.array(HostDriverDescriptorSchema),
    transports: z.array(HostTransportDescriptorSchema),
    workspaces: z.array(WorkspaceExportSchema),
    maxAllowedMode: PermissionModeSchema,
    unrestrictedTurbo: z.boolean().optional(),
    allowArbitraryCwd: z.boolean().optional(),
    defaultMode: PermissionModeSchema.optional(),
    enrollmentEnabled: z.boolean().optional(),
    ownerEmail: z.string().min(3).max(320).optional(),
    turboRequiresStepUp: z.boolean().optional(),
    inboundA2a: HostCardInboundA2aSummarySchema.optional(),
    activeSessions: z.number().int().nonnegative(),
    pendingCreations: z.number().int().nonnegative(),
    cpuPercent: z.number().nonnegative().optional(),
    diskTotalBytes: z.number().int().nonnegative().optional(),
    diskFreeBytes: z.number().int().nonnegative().optional(),
    daemonUptimeSec: z.number().nonnegative().optional(),
    daemonPid: z.number().int().nonnegative().optional(),
    serviceStatus: DaemonServiceStatusSchema.optional(),
    remoteAdminStatus: RemoteAdminStatusSchema.optional(),
    agentControlPolicy: AgentControlPolicySchema.optional(),
    updateChannel: UpdateChannelSchema.optional(),
    autoUpdateEnabled: z.boolean().optional(),
    transportDiagnostics: z.array(HostTransportDiagnosticSchema).optional(),
    issuedAt: IsoTimestamp,
    signature: z.string().min(1).max(512).optional(),
  })
  .strict();

export const DelegationHopSchema = z
  .object({
    hostId: NonEmptyId,
    sessionId: NonEmptyId,
    agentName: z.string().min(1).max(128).optional(),
    depth: z.number().int().min(0),
    effectiveMode: PermissionModeSchema,
  })
  .strict();

export const DelegationChainSchema = z.array(DelegationHopSchema).max(64);

export const SignedDelegationTokenSchema = z
  .object({
    schemaVersion: z.literal(1),
    hops: z.array(DelegationHopSchema).min(1).max(64),
    parentEffectiveMode: PermissionModeSchema,
    signerHostId: NonEmptyId,
    signerPublicKeyPem: z.string().min(32).max(2048),
    issuedAt: IsoTimestamp,
    expiresAt: IsoTimestamp,
    signature: z.string().min(16).max(512),
  })
  .strict();

export const RemoteSessionSummarySchema = z
  .object({
    sessionId: NonEmptyId,
    hostId: NonEmptyId,
    driverKind: DriverKindSchema,
    driverProfile: DriverProfileIdSchema.optional(),
    lifecycle: SessionLifecycleSchema,
    effectiveMode: PermissionModeSchema,
    workspaceId: z.string().min(1).max(64).optional(),
    worktreeBranch: z.string().min(1).max(256).optional(),
    swarmContext: SwarmSessionContextSchema.optional(),
    landingMode: LandingModeSchema.optional(),
    pendingApprovals: z.number().int().nonnegative(),
    origin: z
      .object({
        conversationId: NonEmptyId.optional(),
        hostId: NonEmptyId,
        depth: z.number().int().nonnegative(),
        onComplete: z.enum(['notify_origin', 'silent']),
      })
      .strict(),
    delegationDepth: z.number().int().nonnegative(),
    ownerScope: SessionOwnerScopeSchema.optional(),
    persistedHistory: z.boolean().optional(),
    createdAt: IsoTimestamp,
    updatedAt: IsoTimestamp,
  })
  .strict();

export const CapabilityLeaseSchema = z
  .object({
    schemaVersion: z.literal(1),
    leaseId: NonEmptyId,
    issuerHostId: NonEmptyId,
    issuerPublicKeyPem: z.string().min(32).max(2048),
    subjectHostId: NonEmptyId,
    humanAuthorized: z.boolean(),
    parentLeaseHash: z.string().regex(/^[a-f0-9]{64}$/).optional(),
    allowedWorkspaces: z.array(z.string().min(1).max(64)),
    allowedIsolations: z.array(IsolationModeSchema).min(1),
    maxMode: PermissionModeSchema,
    maxDepth: z.number().int().min(0),
    maxMessagesPerHour: z.number().int().min(0),
    maxArtifactBytes: z.number().int().min(0),
    issuedAt: IsoTimestamp,
    expiresAt: IsoTimestamp.nullable(),
    signature: z.string().min(16).max(512),
  })
  .strict();

export const TrustedPeerPolicySchema = z
  .object({
    peerHostId: NonEmptyId,
    label: z.string().min(1).max(128),
    publicKeyPem: z.string().min(32).max(2048),
    maxAllowedMode: PermissionModeSchema,
    allowedWorkspaces: z.array(z.string().min(1).max(64)),
    revoked: z.boolean().optional(),
    revokedAt: IsoTimestamp.optional(),
    revokedReason: z.string().max(512).optional(),
    identityProvider: IdentityProviderKindSchema.optional(),
    identityIss: z.string().min(1).max(256).optional(),
    identitySub: z.string().min(1).max(256).optional(),
    identityEmail: z.string().min(3).max(320).optional(),
    identityHd: z.string().min(1).max(255).optional(),
    overlayNodeStableId: z.string().min(1).max(128).optional(),
    enrolledVia: PeerEnrollmentSourceSchema.optional(),
    enrolledAt: IsoTimestamp.optional(),
    turboPromotedAt: IsoTimestamp.optional(),
    turboPromotedBy: z.string().min(1).max(128).optional(),
    turboSasFingerprint: z.string().min(8).max(128).optional(),
    sameOwner: z.boolean().optional(),
    encryptionPublicKeyPem: z.string().min(32).max(2048).optional(),
  })
  .strict();

export const HostPolicySchema = z
  .object({
    schemaVersion: z.literal(1),
    hostId: NonEmptyId,
    maxAllowedMode: PermissionModeSchema,
    allowTurbo: z.boolean(),
    allowUnsandboxedTurbo: z.boolean().optional(),
    unrestrictedTurbo: z.boolean().optional(),
    allowArbitraryCwd: z.boolean().optional(),
    allowEphemeralBranchPush: z.boolean().optional(),
    allowedPushRemote: GitRemoteNameSchema.optional(),
    auditEnabled: z.boolean().optional(),
    defaultMode: PermissionModeSchema.optional(),
    defaultDriver: DriverKindSchema.optional(),
    allowedDrivers: z.array(DriverKindSchema).optional(),
    enrollment: HostEnrollmentPolicySchema.optional(),
    requirePopOnMtls: z.boolean().optional(),
    allowRemoteAdmin: z.boolean().default(false),
    allowRemoteSecurityEscalation: z.boolean().default(false),
    agentControlPolicy: AgentControlPolicySchema.optional(),
    sessionSharingPolicy: SessionSharingPolicySchema.optional(),
    maxConcurrentSessions: z.number().int().min(0),
    maxDepth: z.number().int().min(0),
    rateLimitMessagesPerHour: z.number().int().min(0),
    approvalTimeoutSec: z.number().int().min(10).max(86400),
    maxSnapshotBytes: z.number().int().min(0).default(DEFAULT_MCP_SNAPSHOT_BYTES),
    maxPatchBytes: z.number().int().min(0),
    maxStageBytes: z.number().int().min(0),
    hardDenyPathGlobs: z.array(z.string().min(1).max(512)),
    hardDenyCommandRegexes: z.array(z.string().min(1).max(512)),
    sandboxAutoEscalateRegexes: z.array(z.string().min(1).max(512)),
    hostAskCommandRegexes: z.array(z.string().min(1).max(512)).optional(),
    workspaces: z.array(WorkspaceExportSchema),
    trustedPeers: z.array(TrustedPeerPolicySchema),
  })
  .strict();

export const PairingTokenSchema = z
  .object({
    schemaVersion: z.literal(1),
    hostId: z.string().regex(/^[a-f0-9]{16,64}$/),
    displayName: z.string().min(1).max(128),
    publicKeyPem: z.string().min(32).max(2048),
    endpoints: z.array(HostTransportDescriptorSchema).min(1),
    nonce: z.string().min(16).max(128),
    issuedAt: IsoTimestamp,
    expiresAt: IsoTimestamp,
    signature: z.string().min(16).max(512),
  })
  .strict();

export const HumanApprovalActorSchema = z.enum(['human_mcp_app', 'human_sidecar', 'human_cli']);
export const ControlApprovalActorSchema = z.enum([
  'human_mcp_app',
  'human_sidecar',
  'human_cli',
  'mcp_agent',
]);
export const ApprovalActorSchema = z.enum([
  'human_mcp_app',
  'human_sidecar',
  'human_cli',
  'mcp_agent',
  'policy_timeout',
  'a2a_elicitation',
]);

export const ApprovalRequestSchema = z
  .object({
    approvalId: NonEmptyId,
    hostId: NonEmptyId,
    sessionId: NonEmptyId,
    turnId: NonEmptyId,
    kind: z.enum(['tool_permission', 'elicitation']),
    sourceAgent: z.enum(['primary', 'subagent']),
    toolName: z.string().min(1).max(128).optional(),
    toolSummary: z.string().min(1).max(512),
    argumentsPreview: z.string().max(4096),
    affectedPaths: z.array(z.string().max(4096)).optional(),
    reasonForEscalation: z.enum([
      'bridged_mode',
      'sandbox_auto_escalation',
      'host_ask_rule',
      'elicitation',
    ]),
    options: z
      .array(
        z
          .object({
            optionId: NonEmptyId,
            label: z.string().min(1).max(128),
            kind: z.enum(['allow_once', 'reject_once', 'custom_answer']),
          })
          .strict(),
      )
      .min(1),
    createdAt: IsoTimestamp,
    expiresAt: IsoTimestamp,
    status: z.enum(['pending', 'approved', 'denied', 'expired', 'cancelled']),
    resolvedBy: z
      .object({
        actor: ApprovalActorSchema,
        signature: z.string().min(16).max(512).optional(),
        resolvedAt: IsoTimestamp,
      })
      .strict()
      .optional(),
  })
  .strict();

export const SessionSnapshotSchema = z
  .object({
    turnId: NonEmptyId,
    status: z.enum(['running', 'completed', 'failed', 'cancelled', 'needs_input']),
    text: z.string(),
    truncated: z.boolean(),
    error: z.string().optional(),
    modifiedFiles: z.array(z.string().max(4096)),
    updatedAt: IsoTimestamp,
  })
  .strict();

export const RemoteSessionStateSchema = z
  .object({
    sessionId: NonEmptyId,
    driverKind: DriverKindSchema,
    driverProfile: DriverProfileIdSchema.optional(),
    driverSessionId: NonEmptyId,
    hostId: NonEmptyId,
    workspaceId: z.string().min(1).max(64).optional(),
    workspacePath: z.string().min(1).max(4096).optional(),
    isolationMode: IsolationModeSchema,
    worktreeBranch: z.string().min(1).max(256).optional(),
    swarmContext: SwarmSessionContextSchema.optional(),
    landingMode: LandingModeSchema.optional(),
    ephemeralBranch: EphemeralBranchResultSchema.optional(),
    effectiveMode: PermissionModeSchema,
    notInherited: z.array(z.string().max(512)),
    lifecycle: SessionLifecycleSchema,
    origin: z
      .object({
        conversationId: NonEmptyId.optional(),
        hostId: NonEmptyId,
        depth: z.number().int().nonnegative(),
        onComplete: z.enum(['notify_origin', 'silent']),
      })
      .strict(),
    delegationChain: DelegationChainSchema,
    lastEventSeq: z.number().int().nonnegative(),
    activeTurnId: NonEmptyId.optional(),
    queuedCount: z.number().int().nonnegative(),
    inputNeeded: z.array(ApprovalRequestSchema),
    latestSnapshot: SessionSnapshotSchema.optional(),
    model: z.string().min(1).max(128).optional(),
    agentName: z.string().min(1).max(128).optional(),
    supportsSteer: z.boolean().optional(),
    supportsFork: z.boolean().optional(),
    supportsModelSwitch: z.boolean().optional(),
    supportsModeSwitch: z.boolean().optional(),
    supportedModes: z.array(PermissionModeSchema).optional(),
    queuedTurnCount: z.number().int().nonnegative().optional(),
    initiatedByActor: ApprovalActorSchema.or(z.literal('swarm_worker')).optional(),
    ownerScope: SessionOwnerScopeSchema.optional(),
    persistedHistory: z.boolean().optional(),
    maxSnapshotBytes: z.number().int().min(0).max(16 * 1024 * 1024).optional(),
    appliedMaxSnapshotBytes: z.number().int().min(0).max(16 * 1024 * 1024).optional(),
    createdAt: IsoTimestamp,
    updatedAt: IsoTimestamp,
  })
  .strict();

export const ApprovalDecisionSchema = z
  .object({
    schemaVersion: z.literal(1),
    approvalId: NonEmptyId,
    hostId: NonEmptyId,
    sessionId: NonEmptyId,
    decision: z.enum(['approve', 'deny']),
    optionId: NonEmptyId.optional(),
    answerText: z.string().max(4096).optional(),
    reason: z.string().max(512).optional(),
    actor: ControlApprovalActorSchema,
    signerHostId: NonEmptyId,
    signerPublicKeyPem: z.string().min(32).max(2048),
    decidedAt: IsoTimestamp,
    signature: z.string().min(16).max(512),
  })
  .strict();

export const EventEnvelopeSchema = z
  .object({
    eventSeq: z.number().int().nonnegative(),
    eventId: z.string().min(3).max(128),
    hostId: NonEmptyId,
    sessionId: NonEmptyId.optional(),
    turnId: NonEmptyId.optional(),
    type: EventTypeSchema,
    timestamp: IsoTimestamp,
    origin: z
      .object({
        hostId: NonEmptyId,
        conversationId: NonEmptyId.optional(),
      })
      .strict()
      .optional(),
    delegationChain: z.array(DelegationHopSchema).optional(),
    payload: z.unknown(),
  })
  .strict();

export const KnownHostTransportSchema = z
  .object({
    kind: TransportKindSchema,
    endpoint: z.string().min(1).max(512),
    certFingerprintSha256: z.string().regex(/^[a-fA-F0-9]{64}$/).optional(),
    tlsMode: HttpsTlsModeSchema.optional(),
    brokerUrl: z.string().min(1).max(512).optional(),
    overlayNodeStableId: z.string().min(1).max(128).optional(),
    overlayDnsName: z.string().min(1).max(255).optional(),
    clientCertPath: z.string().min(1).max(1024).optional(),
    clientKeyPath: z.string().min(1).max(1024).optional(),
    caCertPath: z.string().min(1).max(1024).optional(),
    overlayOnly: z.boolean().optional(),
  })
  .strict();

export const KnownHostEntrySchema = z
  .object({
    hostId: z.string().regex(/^[a-f0-9]{16,64}$/),
    displayName: z.string().min(1).max(128),
    publicKeyPem: z.string().min(32).max(2048),
    encryptionPublicKeyPem: z.string().min(32).max(2048).optional(),
    transport: KnownHostTransportSchema,
    fallbackTransports: z.array(KnownHostTransportSchema).optional(),
    transports: z.array(KnownHostTransportSchema).optional(),
    transportOrder: z.array(TransportKindSchema).optional(),
    defaultMode: PermissionModeSchema.optional(),
    identityProvider: z.enum(['google-oidc-broker', 'overlay-whois', 'pinned-key-only']).optional(),
    ownerEmail: z.string().min(3).max(320).optional(),
    ownerSub: z.string().min(1).max(256).optional(),
    ownerHd: z.string().min(1).max(255).optional(),
    overlayNodeStableId: z.string().min(1).max(128).optional(),
    enrolledVia: PeerEnrollmentSourceSchema.optional(),
    autoEnrolledMode: AutoEnrollPermissionModeSchema.optional(),
    defaultLeasePermanent: z.boolean().optional(),
    pairedAt: IsoTimestamp,
    lastSeenAt: IsoTimestamp.optional(),
    cachedCard: HostCardSchema.optional(),
    agentCard: z.record(z.string(), z.unknown()).optional(),
    a2aBinding: A2aProtocolBindingSchema.optional(),
    supportedInterfaces: z.array(A2aSupportedInterfaceSchema).max(16).optional(),
  })
  .strict();

export const KnownHostsFileSchema = z
  .object({
    schemaVersion: z.union([z.literal(1), z.literal(2)]),
    hosts: z.array(KnownHostEntrySchema),
  })
  .strict();

export const HubEndpointDescriptorSchema = z
  .object({
    schemaVersion: z.literal(1),
    pid: z.number().int().positive(),
    startedAt: IsoTimestamp,
    pipeOrSocket: z.string().min(1).max(1024),
    bootToken: z.string().min(32).max(256),
    agentBootToken: z.string().min(32).max(256).optional(),
    version: z.string().min(1).max(64),
    hostId: NonEmptyId,
  })
  .strict();

// ---------------------------------------------------------------------------
// 10 Agent MCP Tool Input Schemas
// ---------------------------------------------------------------------------

/**
 * Default actionable event types waited on by `wait_remote_event` when the caller
 * omits `eventTypes`. Excludes high-frequency lifecycle/streaming noise such as
 * `session.created`, `turn.started`, `turn.delta`, and `turn.tool_call`.
 */
export const DEFAULT_WAIT_EVENT_TYPES = [
  'turn.completed',
  'turn.failed',
  'turn.cancelled',
  'approval.requested',
  'approval.resolved',
  'session.disposed',
  'swarm.board_post',
] as const;

export const AgentToolInputSchemas = {
    list_hosts: z
    .object({
      includeOffline: z.boolean().optional(),
      includeLocal: z.boolean().optional(),
      platform: HostPlatformSchema.optional(),
      minMemoryGiB: z.number().nonnegative().optional(),
      minCpuCount: z.number().int().positive().optional(),
      includeSessions: z.boolean().optional(),
      includeHistory: z.boolean().optional(),
      swarmId: SwarmIdSchema.optional(),
      sessionLifecycles: z.array(SessionLifecycleSchema).min(1).max(8).optional(),
      includeAgentCard: z.boolean().optional(),
    })
    .strict(),

  create_remote_session: z
    .object({
      requestId: NonEmptyId,
      prompt: z.string().min(1).max(DEFAULT_MAX_MESSAGE_BYTES),
      hostId: NonEmptyId.optional(),
      requirements: z
        .object({
          platform: HostPlatformSchema.optional(),
          minMemoryGiB: z.number().nonnegative().optional(),
          minCpuCount: z.number().int().positive().optional(),
        })
        .strict()
        .optional(),
      workspaceId: z.string().min(1).max(64).optional(),
      cwd: z.string().min(1).max(4096).optional(),
      isolationMode: IsolationModeSchema.optional(),
      baseBranch: z.string().min(1).max(128).optional(),
      requestedMode: PermissionModeSchema.optional(),
      agentName: z.string().min(1).max(128).optional(),
      model: z.string().min(1).max(128).optional(),
      driverKind: SelectableDriverKindSchema.optional(),
      driverProfile: DriverProfileIdSchema.optional(),
      forkFromSessionId: NonEmptyId.optional(),
      onComplete: z.enum(['notify_origin', 'silent']).optional(),
      swarmContext: SwarmSessionContextSchema.optional(),
      landingMode: LandingModeSchema.optional(),
    })
    .strict(),

  send_remote_message: z
    .object({
      hostId: NonEmptyId.optional(),
      sessionId: NonEmptyId.optional(),
      message: z.string().min(1).max(DEFAULT_MAX_MESSAGE_BYTES),
      requestId: NonEmptyId,
      mode: z.enum(['queue', 'steer']).optional(),
      swarmBoard: z
        .object({
          swarmId: SwarmIdSchema,
          channel: SwarmBoardChannelSchema.optional(),
          mentions: z.array(z.string().min(1).max(64)).max(16).optional(),
          workerName: z
            .string()
            .regex(/^[a-z0-9][a-z0-9_-]{0,23}$/)
            .optional(),
        })
        .strict()
        .optional(),
    })
    .strict()
    .superRefine((val, ctx) => {
      const hasSessionTarget = Boolean(val.hostId && val.sessionId);
      const hasBoardTarget = Boolean(val.swarmBoard);
      if (!hasSessionTarget && !hasBoardTarget) {
        ctx.addIssue({
          code: 'custom',
          message: 'send_remote_message requires either (hostId and sessionId) or swarmBoard.',
        });
      }
      if ((val.hostId && !val.sessionId) || (!val.hostId && val.sessionId)) {
        ctx.addIssue({
          code: 'custom',
          message: 'hostId and sessionId must be supplied together.',
        });
      }
    }),

  get_remote_session: z
    .object({
      hostId: NonEmptyId,
      sessionId: NonEmptyId,
      includePendingApprovals: z.boolean().optional(),
      maxSnapshotBytes: z.number().int().min(0).max(16 * 1024 * 1024).optional(),
    })
    .strict(),

  wait_remote_event: z
    .object({
      hostId: NonEmptyId.optional(),
      sessionIds: z.array(NonEmptyId).max(64).optional(),
      swarmId: SwarmIdSchema.optional(),
      afterEventSeq: z.record(z.string(), z.number().int().nonnegative()).optional(),
      afterBoardSeq: z.number().int().nonnegative().optional(),
      eventTypes: z.array(z.enum(DEFAULT_WAIT_EVENT_TYPES)).min(1).optional(),
      timeoutSec: z.number().int().min(0).max(86400).optional(),
      idleHeartbeatSec: z.number().int().min(10).max(3600).optional(),
    })
    .strict(),

  cancel_remote_turn: z
    .object({
      hostId: NonEmptyId,
      sessionId: NonEmptyId,
      reason: z.string().max(512).optional(),
    })
    .strict(),

  dispose_remote_session: z
    .object({
      hostId: NonEmptyId,
      sessionId: NonEmptyId,
      removeWorktree: z.boolean().optional(),
    })
    .strict(),

  export_remote_patch: z
    .object({
      hostId: NonEmptyId,
      sessionId: NonEmptyId,
      baseRef: z.string().min(1).max(128).optional(),
      maxBytes: z.number().int().min(0).optional(),
      pushEphemeralBranch: z.boolean().optional(),
      remoteName: GitRemoteNameSchema.optional(),
      commitMessage: z.string().min(1).max(512).optional(),
    })
    .strict(),

  fetch_remote_artifact: z
    .object({
      hostId: NonEmptyId,
      sessionId: NonEmptyId,
      relativePath: z.string().min(1).max(4096),
      offset: z.number().int().nonnegative().optional(),
      length: z.number().int().min(0).optional(),
    })
    .strict(),

  stage_remote_context: z
    .object({
      hostId: NonEmptyId,
      sessionId: NonEmptyId,
      files: z
        .array(
          z
            .object({
              relativePath: z.string().min(1).max(4096),
              content: z.string(),
              encoding: z.enum(['utf8', 'base64']).optional(),
            })
            .strict(),
        )
        .min(1)
        .max(64),
    })
    .strict(),
} as const;

// ---------------------------------------------------------------------------
// Stage 4.5 (v2.2.0) Shared Config, Remote Admin & Control Validation Schemas
// ---------------------------------------------------------------------------

export const ManageFleetActionSchema = z.enum([
  'update_status',
  'check_updates',
  'apply_update',
  'rollback_update',
  'update_config',
  'run_fleet_upgrade',
  'fleet_upgrade_status',
  'host_update_status',
  'host_update_config',
  'host_apply_update',
  'get_hub_config',
  'update_hub_config',
  'get_host_config',
  'update_host_policy',
  'update_host_daemon_config',
  'update_known_host',
  'reload_or_restart_host',
  'get_host_diagnostics',
  'get_host_logs',
  'update_transport_order',
  'update_session_control',
  'get_session_queue',
  'cancel_queued_turn',
  'discover_swarms',
  'discover_hosts',
  'auth_status',
  'read_audit',
  'resolve_approval',
  'pair_host',
  'pair_discovered',
  'remove_host',
  'enroll_host',
  'manage_lease',
  'promote_peer_turbo',
  'revoke_peer',
  'get_setup_status',
  'plan_setup',
  'apply_setup',
  'get_setup_job',
]);

export const ManageFleetInputSchema = z
  .object({
    action: ManageFleetActionSchema,
    hostId: NonEmptyId.optional(),
    params: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

export const HubConfigSchema = z
  .object({
    defaultCallerMode: PermissionModeSchema.optional(),
    defaultMode: PermissionModeSchema.optional(),
    tlsCertPath: z.string().min(1).max(1024).optional(),
    tlsKeyPath: z.string().min(1).max(1024).optional(),
    tlsCaPath: z.string().min(1).max(1024).optional(),
    defaultTransportOrder: z.array(TransportKindSchema).min(1).max(8).optional(),
    defaultBrokerUrl: z.string().min(1).max(512).optional(),
    agentControlPolicy: AgentControlPolicySchema.optional(),
    failbackProbeIntervalMs: z.number().int().min(0).optional(),
    allowedIdentitiesByHost: z
      .record(z.string().min(1).max(128), z.array(z.string().min(1).max(320)))
      .optional(),
    mirrorToDesktopConversations: DesktopBookmarkMirrorModeSchema.optional(),
    syncEnabled: z.boolean().optional(),
    autoRolloutHubId: z.string().min(1).max(128).optional(),
    preferredA2aBindings: z.array(A2aProtocolBindingSchema).min(1).max(3).optional(),
    autoRefreshMcp: z.boolean().optional(),
    autoRestartOnStalePlugin: z.boolean().optional(),
  })
  .strict();

export const HubConfigPatchSchema = HubConfigSchema;

export const KnownHostPatchSchema = z
  .object({
    displayName: z.string().min(1).max(128).optional(),
    defaultMode: PermissionModeSchema.optional(),
    fallbackTransports: z.array(KnownHostTransportSchema).optional(),
    overlayOnly: z.boolean().optional(),
    transportOrder: z.array(TransportKindSchema).min(1).max(8).optional(),
    encryptionPublicKeyPem: z.string().min(32).max(2048).optional(),
  })
  .strict();

export const HostEnrollmentPolicyPatchSchema = z
  .object({
    enabled: z.boolean().optional(),
    ownerIdentity: IdentityPrincipalSchema.optional(),
    allowedIdentities: z.array(IdentityMatchRuleSchema).optional(),
    autoEnrollMaxMode: AutoEnrollPermissionModeSchema.optional(),
    trustedBrokers: z.array(TrustedBrokerKeySchema).optional(),
    allowOverlayWhois: z.boolean().optional(),
  })
  .strict();

export const HostPolicyPatchSchema = z
  .object({
    maxAllowedMode: PermissionModeSchema.optional(),
    allowTurbo: z.boolean().optional(),
    allowUnsandboxedTurbo: z.boolean().optional(),
    unrestrictedTurbo: z.boolean().optional(),
    allowArbitraryCwd: z.boolean().optional(),
    allowEphemeralBranchPush: z.boolean().optional(),
    allowedPushRemote: GitRemoteNameSchema.optional(),
    auditEnabled: z.boolean().optional(),
    defaultMode: PermissionModeSchema.optional(),
    defaultDriver: DriverKindSchema.optional(),
    allowedDrivers: z.array(DriverKindSchema).optional(),
    enrollment: HostEnrollmentPolicyPatchSchema.optional(),
    requirePopOnMtls: z.boolean().optional(),
    allowRemoteAdmin: z.boolean().optional(),
    allowRemoteSecurityEscalation: z.boolean().optional(),
    agentControlPolicy: AgentControlPolicySchema.optional(),
    sessionSharingPolicy: SessionSharingPolicySchema.optional(),
    maxConcurrentSessions: z.number().int().min(0).optional(),
    maxDepth: z.number().int().min(0).optional(),
    rateLimitMessagesPerHour: z.number().int().min(0).optional(),
    approvalTimeoutSec: z.number().int().min(10).max(86400).optional(),
    maxSnapshotBytes: z.number().int().min(0).optional(),
    maxPatchBytes: z.number().int().min(0).optional(),
    maxStageBytes: z.number().int().min(0).optional(),
    hardDenyPathGlobs: z.array(z.string().min(1).max(512)).optional(),
    hardDenyCommandRegexes: z.array(z.string().min(1).max(512)).optional(),
    sandboxAutoEscalateRegexes: z.array(z.string().min(1).max(512)).optional(),
    hostAskCommandRegexes: z.array(z.string().min(1).max(512)).optional(),
    workspaces: z.array(WorkspaceExportSchema).optional(),
    trustedPeers: z.array(TrustedPeerPolicySchema).optional(),
  })
  .strict();

export const HostRelayConfigSchema = z
  .object({
    enabled: z.boolean(),
    brokerUrl: z.string().min(1).max(512),
  })
  .strict();

export const DaemonConfigPatchSchema = z
  .object({
    httpsHost: z.string().min(1).max(255).optional(),
    httpsPort: z.number().int().min(1).max(65535).optional(),
    httpsAdvertiseHost: z.string().min(1).max(255).optional(),
    grpcEnabled: z.boolean().optional(),
    grpcPort: z.number().int().min(1).max(65535).optional(),
    restEnabled: z.boolean().optional(),
    taskDbPath: z.string().min(1).max(4096).optional(),
    tlsCert: z.string().min(1).max(1024).optional(),
    tlsCa: z.string().min(1).max(1024).optional(),
    allowedClientCertFingerprints: z.array(z.string().regex(/^[a-fA-F0-9]{64}$/)).optional(),
    requireLeaseHeader: z.boolean().optional(),
    requirePopOnMtls: z.boolean().optional(),
    transports: z.array(HostTransportDescriptorSchema).optional(),
    overlayEnabled: z.boolean().optional(),
    overlayBindIp: z.string().min(3).max(64).optional(),
    overlayTlsMode: HttpsTlsModeSchema.optional(),
    overlayWhoisAuth: z.boolean().optional(),
    overlayAutoSelfSignedCert: z.boolean().optional(),
    overlaySocketPath: z.string().min(1).max(1024).optional(),
    autoManageFirewall: z.boolean().optional(),
    firewallIncludeWireGuard: z.boolean().optional(),
    relay: z
      .object({
        enabled: z.boolean().optional(),
        brokerUrl: z.string().min(1).max(512).optional(),
      })
      .strict()
      .optional(),
    drivers: z
      .object({
        a2a: z
          .object({
            enabled: z.boolean().optional(),
            targets: z.array(A2aTargetConfigSchema).optional(),
          })
          .strict()
          .optional(),
        agySdk: z
          .object({
            enabled: z.boolean().optional(),
            pythonPath: z.string().min(1).max(4096).optional(),
            profiles: z.array(AgySdkProfileConfigSchema).optional(),
          })
          .strict()
          .optional(),
        ahp: z
          .object({
            enabled: z.boolean().optional(),
            targets: z
              .array(AhpTargetConfigSchema)
              .max(32)
              .refine((arr) => new Set(arr.map((t) => t.id)).size === arr.length, {
                message: 'drivers.ahp.targets must have unique target IDs.',
              })
              .optional(),
          })
          .strict()
          .optional(),
      })
      .strict()
      .optional(),
    inboundA2a: z
      .object({
        enabled: z.boolean().optional(),
        publicAgentCard: z.boolean().optional(),
        authModes: z
          .array(InboundA2aAuthModeSchema)
          .min(1)
          .refine((arr) => new Set(arr).size === arr.length, {
            message: 'inboundA2a.authModes must not contain duplicates.',
          })
          .optional(),
        bearerTokenEnvVars: z
          .array(z.string().regex(/^[A-Za-z_][A-Za-z0-9_]{1,63}$/))
          .max(8)
          .optional(),
        maxConcurrentTasks: z.number().int().min(1).max(32).optional(),
        rateLimitPerHour: z.number().int().min(1).max(10_000).optional(),
        skills: z
          .array(InboundA2aSkillConfigSchema)
          .max(32)
          .refine((skills) => new Set(skills.map((s) => s.id)).size === skills.length, {
            message: 'inboundA2a.skills must have unique skill IDs.',
          })
          .optional(),
        grpcEnabled: z.boolean().optional(),
        grpcPort: z.number().int().min(1).max(65535).optional(),
        restEnabled: z.boolean().optional(),
        taskDbPath: z.string().min(1).max(4096).optional(),
        maxStoredTasks: z.number().int().min(10).max(100_000).optional(),
        taskRetentionDays: z.number().int().min(1).max(3650).optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

export const SessionControlUpdateSchema = z
  .object({
    sessionId: NonEmptyId,
    model: z.string().min(1).max(128).optional(),
    mode: PermissionModeSchema.optional(),
    actor: ApprovalActorSchema.or(z.literal('mcp_agent')).optional(),
  })
  .strict();

export const HostPolicyUpdateParamsSchema = z
  .object({
    patch: HostPolicyPatchSchema,
    actor: ApprovalActorSchema,
    confirmHostId: NonEmptyId.optional(),
    expectedConfigHash: z.string().min(8).max(128).optional(),
  })
  .strict();

export const DaemonConfigUpdateParamsSchema = z
  .object({
    patch: DaemonConfigPatchSchema,
    actor: ApprovalActorSchema,
    confirmHostId: NonEmptyId.optional(),
    expectedConfigHash: z.string().min(8).max(128).optional(),
  })
  .strict();

export const HostReloadOrRestartParamsSchema = z
  .object({
    action: z.enum(['reload_policy', 'refresh_drivers', 'restart_daemon']),
    confirmHostId: NonEmptyId,
    actor: ApprovalActorSchema,
  })
  .strict();

export const HostSetUpdateConfigParamsSchema = z
  .object({
    patch: UpdateConfigPatchSchema,
    actor: ApprovalActorSchema.optional(),
  })
  .strict();

export const HostApplyUpdateParamsSchema = ApplyUpdateInputSchema.extend({
  actor: ApprovalActorSchema.optional(),
}).strict();

// ---------------------------------------------------------------------------
// UI MCP Tool Input Schemas (Capability-Gated on io.modelcontextprotocol/ui)
// ---------------------------------------------------------------------------

export const UiToolInputSchemas = {
  open_remote_fleet: z
    .object({
      tab: z.enum(['fleet', 'swarm', 'sessions', 'approvals', 'audit', 'setup', 'hub']).optional(),
      hostId: NonEmptyId.optional(),
      sessionId: NonEmptyId.optional(),
    })
    .strict(),

  app_get_fleet_state: z
    .object({
      includeOffline: z.boolean().optional(),
    })
    .strict(),

  app_poll_events: z
    .object({
      afterEventSeq: z.record(z.string(), z.number().int().nonnegative()),
      limit: z.number().int().min(1).max(500).optional(),
    })
    .strict(),

  app_resolve_approval: z
    .object({
      hostId: NonEmptyId,
      sessionId: NonEmptyId,
      approvalId: NonEmptyId,
      decision: z.enum(['approve', 'deny']),
      optionId: NonEmptyId.optional(),
      answerText: z.string().max(4096).optional(),
      reason: z.string().max(512).optional(),
    })
    .strict(),

  app_cancel_or_dispose: z
    .object({
      hostId: NonEmptyId,
      sessionId: NonEmptyId,
      action: z.enum(['cancel', 'dispose']),
      removeWorktree: z.boolean().optional(),
    })
    .strict(),

  app_pair_host: z
    .object({
      pairingToken: z.string().min(16).max(16384),
      transportKind: TransportKindSchema.optional(),
      fallbackTransports: z.array(KnownHostTransportSchema).optional(),
      defaultMode: PermissionModeSchema.optional(),
      permanent: z.boolean().optional(),
      unlimited: z.boolean().optional(),
      confirmTurbo: z.boolean().optional(),
    })
    .strict(),

  app_manage_lease: z
    .object({
      action: z.enum(['list', 'create', 'revoke']),
      hostId: NonEmptyId.optional(),
      leaseId: NonEmptyId.optional(),
      allowedWorkspaces: z.array(z.string().min(1).max(64)).optional(),
      maxMode: PermissionModeSchema.optional(),
      ttlSec: z.number().int().min(0).max(MAX_FINITE_LEASE_TTL_SEC).optional(),
      permanent: z.boolean().optional(),
      unlimited: z.boolean().optional(),
      confirmTurbo: z.boolean().optional(),
    })
    .strict(),

  app_read_audit_tail: z
    .object({
      hostId: NonEmptyId.optional(),
      limit: z.number().int().min(1).max(500).optional(),
    })
    .strict(),

  app_auth_status: z
    .object({
      refreshOverlay: z.boolean().optional(),
    })
    .strict(),

  app_auth_action: z
    .object({
      action: z.enum(['start_login', 'poll_login', 'logout']),
      brokerUrl: z.string().min(1).max(512).optional(),
      flowKind: z.enum(['desktop_pkce', 'cli_device']).optional(),
      headless: z.boolean().optional(),
      sessionId: NonEmptyId.optional(),
    })
    .strict(),

  app_discover_hosts: z
    .object({
      includePaired: z.boolean().optional(),
      brokerUrl: z.string().min(1).max(512).optional(),
      includeOverlay: z.boolean().optional(),
      includeBroker: z.boolean().optional(),
    })
    .strict(),

  app_pair_discovered: z
    .object({
      hostId: NonEmptyId,
      maxMode: AutoEnrollPermissionModeSchema.optional(),
      ttlSec: z.number().int().min(0).max(MAX_FINITE_LEASE_TTL_SEC).optional(),
      permanent: z.boolean().optional(),
      brokerUrl: z.string().min(1).max(512).optional(),
      displayName: z.string().min(1).max(128).optional(),
      publicKeyPem: z.string().min(32).max(2048).optional(),
      transports: z.array(KnownHostTransportSchema).optional(),
      identityProvider: IdentityProviderKindSchema.optional(),
      ownerEmail: z.string().min(3).max(320).optional(),
      ownerSub: z.string().min(1).max(256).optional(),
      ownerHd: z.string().min(1).max(255).optional(),
      overlayNodeStableId: z.string().min(1).max(128).optional(),
    })
    .strict(),

  app_promote_peer_turbo: z
    .object({
      action: z.enum(['challenge', 'confirm']),
      hostId: NonEmptyId,
      peerHostId: NonEmptyId.optional(),
      challengeId: NonEmptyId.optional(),
      sasCode: z.string().min(4).max(32).optional(),
      confirmTurbo: z.boolean().optional(),
      ttlSec: z.number().int().min(0).max(MAX_FINITE_LEASE_TTL_SEC).optional(),
      permanent: z.boolean().optional(),
      unlimited: z.boolean().optional(),
      unrestricted: z.boolean().optional(),
    })
    .strict(),

  app_revoke_peer: z
    .object({
      hostId: NonEmptyId,
      peerHostId: NonEmptyId.optional(),
      reason: z.string().max(512).optional(),
      brokerUrl: z.string().min(1).max(512).optional(),
      removeKnownHost: z.boolean().optional(),
    })
    .strict(),

  app_update_host_policy_ui: z
    .object({
      hostId: NonEmptyId.optional(),
      transportOrder: z.union([z.array(TransportKindSchema).min(1), z.literal('default')]).optional(),
      allowedIdentities: z.array(z.string().min(1).max(320)).optional(),
      addAllowedIdentity: z.string().min(1).max(320).optional(),
      removeAllowedIdentity: z.string().min(1).max(320).optional(),
    })
    .strict(),

  app_get_swarm_workstreams: z
    .object({
      swarmId: NonEmptyId.optional(),
      includeDisposed: z.boolean().optional(),
      includePosts: z.boolean().optional(),
      limit: z.number().int().min(1).max(500).optional(),
      offset: z.number().int().nonnegative().optional(),
    })
    .strict(),

  app_get_session_stream: z
    .object({
      hostId: NonEmptyId.optional(),
      sessionId: NonEmptyId,
      afterEventSeq: z.number().int().nonnegative().optional(),
      limit: z.number().int().min(1).max(500).optional(),
    })
    .strict(),

  app_get_setup_status: z
    .object({
      modes: z.array(SetupModeSchema).max(5).optional(),
    })
    .strict(),

  app_plan_setup: z
    .object({
      modes: z.array(SetupModeSchema).min(1).max(5),
      options: SetupPlanOptionsSchema.optional(),
    })
    .strict(),

  app_apply_setup: z
    .object({
      planHash: z.string().regex(/^[a-f0-9]{16,128}$/).optional(),
      confirmPlanHash: z.string().regex(/^[a-f0-9]{16,128}$/).optional(),
      includeAdminElevation: z.boolean().optional(),
      confirmTurbo: z.boolean().optional(),
      options: SetupPlanOptionsSchema.optional(),
    })
    .strict()
    .refine((v) => Boolean(v.planHash || v.confirmPlanHash), {
      message: 'planHash is required to confirm and execute a setup plan.',
    }),

  app_get_setup_job: z
    .object({
      jobId: NonEmptyId,
    })
    .strict(),

  app_get_update_status: z.object({}).strict(),

  app_check_updates: z
    .object({
      force: z.boolean().optional(),
    })
    .strict(),

  app_apply_update: ApplyUpdateInputSchema,

  app_rollback_update: z
    .object({
      version: z
        .string()
        .regex(/^v?\d+\.\d+\.\d+(?:-[a-zA-Z0-9._-]+)?$/)
        .optional(),
    })
    .strict(),

  app_update_config: UpdateConfigPatchSchema,

  // Cockpit parity (v3.1.0) human-only UI tools
  app_enroll_host: z
    .object({
      brokerUrl: z.string().min(1).max(512).optional(),
      displayName: z.string().min(1).max(128).optional(),
      allowedIdentities: z.array(IdentityMatchRuleSchema).optional(),
      transports: z.array(HostTransportDescriptorSchema).optional(),
      autoEnrollMaxMode: AutoEnrollPermissionModeSchema.optional(),
    })
    .strict(),

  app_remove_host: z
    .object({
      hostId: NonEmptyId,
    })
    .strict(),

  app_list_host_drivers: z
    .object({
      hostId: NonEmptyId.optional(),
      refresh: z.boolean().optional(),
    })
    .strict(),

  app_get_hub_config: z.object({}).strict(),

  app_update_hub_config: z
    .object({
      patch: HubConfigPatchSchema,
    })
    .strict(),

  app_update_known_host: z
    .object({
      hostId: NonEmptyId,
      patch: KnownHostPatchSchema,
    })
    .strict(),

  app_get_host_config: z
    .object({
      hostId: NonEmptyId,
    })
    .strict(),

  app_update_host_policy: z
    .object({
      hostId: NonEmptyId,
      patch: HostPolicyPatchSchema,
      confirmHostId: NonEmptyId.optional(),
      expectedConfigHash: z.string().min(8).max(128).optional(),
    })
    .strict(),

  app_update_host_daemon_config: z
    .object({
      hostId: NonEmptyId,
      patch: DaemonConfigPatchSchema,
      confirmHostId: NonEmptyId.optional(),
      expectedConfigHash: z.string().min(8).max(128).optional(),
    })
    .strict(),

  app_reload_or_restart_host: z
    .object({
      hostId: NonEmptyId,
      action: z.enum(['reload_policy', 'refresh_drivers', 'restart_daemon']),
      confirmHostId: NonEmptyId,
    })
    .strict()
    .refine((v) => v.confirmHostId === v.hostId, {
      message: 'confirmHostId must exactly match hostId.',
    }),

  app_get_host_diagnostics: z
    .object({
      hostId: NonEmptyId,
    })
    .strict(),

  app_get_host_daemon_logs: z
    .object({
      hostId: NonEmptyId,
      limit: z.number().int().min(1).max(200).optional(),
    })
    .strict(),

  app_run_fleet_upgrade: z
    .object({
      hostIds: z.array(NonEmptyId).max(128).optional(),
      dryRun: z.boolean().optional(),
      skipLocal: z.boolean().optional(),
      expectedVersion: z.string().min(1).max(64).optional(),
      sourceHostPath: z.string().min(1).max(1024).optional(),
      sourceCliPath: z.string().min(1).max(1024).optional(),
      sourceInstallerPath: z.string().min(1).max(1024).optional(),
    })
    .strict(),

  app_get_fleet_upgrade_status: z
    .object({
      jobId: NonEmptyId.optional(),
    })
    .strict(),

  app_create_session: z
    .object({
      ...AgentToolInputSchemas.create_remote_session.shape,
      requestId: NonEmptyId.optional(),
      prompt: z.string().min(1).max(DEFAULT_MAX_MESSAGE_BYTES).optional(),
    })
    .strict()
    .superRefine((val, ctx) => {
      if (!val.forkFromSessionId && (!val.prompt || !val.prompt.trim())) {
        ctx.addIssue({
          code: 'custom',
          message: 'prompt is required unless forkFromSessionId is provided.',
        });
      }
    }),

  app_send_session_message: z
    .object({
      hostId: NonEmptyId.optional(),
      sessionId: NonEmptyId.optional(),
      message: z.string().min(1).max(DEFAULT_MAX_MESSAGE_BYTES),
      requestId: NonEmptyId.optional(),
      mode: z.enum(['queue', 'steer']).optional(),
      swarmBoard: z
        .object({
          swarmId: SwarmIdSchema,
          channel: SwarmBoardChannelSchema.optional(),
          mentions: z.array(z.string().min(1).max(64)).max(16).optional(),
          workerName: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,23}$/).optional(),
        })
        .strict()
        .optional(),
    })
    .strict()
    .superRefine((val, ctx) => {
      if (!val.sessionId && !val.swarmBoard) {
        ctx.addIssue({
          code: 'custom',
          message: 'app_send_session_message requires either sessionId or swarmBoard.',
        });
      }
      if (val.hostId && !val.sessionId && !val.swarmBoard) {
        ctx.addIssue({
          code: 'custom',
          message: 'hostId requires sessionId.',
        });
      }
    }),

  app_update_session_control: z
    .object({
      hostId: NonEmptyId.optional(),
      sessionId: NonEmptyId,
      model: z.string().min(1).max(128).optional(),
      mode: PermissionModeSchema.optional(),
    })
    .strict()
    .refine((v) => v.model !== undefined || v.mode !== undefined, {
      message: 'Session control requires at least model or mode.',
    }),

  app_get_session_queue: z
    .object({
      hostId: NonEmptyId.optional(),
      sessionId: NonEmptyId,
    })
    .strict(),

  app_cancel_queued_turn: z
    .object({
      hostId: NonEmptyId.optional(),
      sessionId: NonEmptyId,
      turnId: NonEmptyId,
    })
    .strict(),

  app_get_session_history: z
    .object({
      hostId: NonEmptyId.optional(),
      sessionId: NonEmptyId,
      beforeSeq: z.number().int().nonnegative().optional(),
      limit: z.number().int().min(1).max(500).optional(),
      types: z.array(z.string().min(1).max(64)).max(32).optional(),
    })
    .strict(),

  app_export_patch: z
    .object({
      hostId: NonEmptyId.optional(),
      sessionId: NonEmptyId,
      baseRef: z.string().min(1).max(128).optional(),
      maxBytes: z.number().int().min(0).optional(),
    })
    .strict(),

  app_push_ephemeral_branch: z
    .object({
      hostId: NonEmptyId.optional(),
      sessionId: NonEmptyId,
      remoteName: GitRemoteNameSchema.optional(),
      commitMessage: z.string().min(1).max(512).optional(),
    })
    .strict(),

  app_fetch_artifact: z
    .object({
      hostId: NonEmptyId.optional(),
      sessionId: NonEmptyId,
      relativePath: z
        .string()
        .min(1)
        .max(1024)
        .refine(
          (p) =>
            !p.startsWith('/') &&
            !p.startsWith('\\') &&
            !/^[A-Za-z]:/.test(p) &&
            !p.includes('..') &&
            !/[\r\n\0]/.test(p),
          { message: 'Invalid relativePath.' },
        ),
      offset: z.number().int().min(0).optional(),
      length: z.number().int().min(1).optional(),
    })
    .strict(),

  app_discover_swarms: z
    .object({
      refresh: z.boolean().optional(),
    })
    .strict(),

  app_get_agent_card: z
    .object({
      hostId: NonEmptyId,
      refresh: z.boolean().optional(),
    })
    .strict(),

  app_handoff_to_chat: z
    .object({
      title: z.string().min(1).max(200),
      summaryText: z.string().min(1).max(16_384),
      tags: z.array(z.string().min(1).max(64)).max(16).optional(),
      hostId: NonEmptyId.optional(),
      sessionId: NonEmptyId.optional(),
      swarmId: SwarmIdSchema.optional(),
    })
    .strict(),

  app_reconcile_host_firewall: z
    .object({
      hostId: NonEmptyId.optional(),
      dryRun: z.boolean().optional(),
      includeWireGuard: z.boolean().optional(),
    })
    .strict(),

  app_get_mcp_runtime_status: z.object({}).strict(),
} as const;

export const FirewallServiceKindSchema = z.enum(['https', 'grpc', 'wireguard']);
export const FirewallRuleScopeSchema = z.enum(['lan', 'tailnet', 'global']);
export const FirewallBackendKindSchema = z.enum([
  'windows_netsecurity',
  'ufw',
  'firewalld',
  'macos_alf',
  'unsupported',
]);
export const FirewallOverallStateSchema = z.enum([
  'ok',
  'missing',
  'elevation_required',
  'not_required',
  'disabled',
  'error',
]);

export const FirewallRuleStatusSchema = z
  .object({
    name: z.string().min(1).max(256),
    service: FirewallServiceKindSchema,
    protocol: z.enum(['TCP', 'UDP']),
    port: z.number().int().min(1).max(65535),
    scope: FirewallRuleScopeSchema,
    present: z.boolean(),
    profiles: z.array(z.string().min(1).max(64)).max(8).optional(),
    remoteAddresses: z.string().max(256).optional(),
  })
  .strict();

export const FirewallStatusSchema = z
  .object({
    platform: HostPlatformSchema,
    backend: FirewallBackendKindSchema,
    status: FirewallOverallStateSchema,
    autoManageFirewall: z.boolean(),
    elevated: z.boolean(),
    rules: z.array(FirewallRuleStatusSchema),
    staleRules: z.array(z.string().min(1).max(256)).optional(),
    commandHint: z.string().max(2048).optional(),
    lastReconciledAt: IsoTimestamp.optional(),
    error: z.string().max(1024).optional(),
  })
  .strict();

export const ReconcileFirewallResponseSchema = z
  .object({
    ok: z.boolean(),
    changed: z.boolean(),
    dryRun: z.boolean(),
    addedRules: z.array(z.string().min(1).max(256)),
    removedRules: z.array(z.string().min(1).max(256)),
    status: FirewallStatusSchema,
    error: z.string().max(1024).optional(),
  })
  .strict();

export const LocalIpcClientKindSchema = z.enum([
  'mcp_agent',
  'mcp_app_ui',
  'sidecar_ui',
  'human_cli',
]);

export const McpConnectedClientInfoSchema = z
  .object({
    clientId: NonEmptyId,
    kind: LocalIpcClientKindSchema,
    clientVersion: z.string().min(1).max(64).optional(),
    hasLsBridge: z.boolean(),
    connectedAt: IsoTimestamp,
  })
  .strict();

export const McpRuntimeStatusSchema = z
  .object({
    currentVersion: z.string().min(1).max(64),
    installedPluginVersion: z.string().min(1).max(64).optional(),
    latestVersion: z.string().min(1).max(64).optional(),
    staleClientCount: z.number().int().nonnegative(),
    reloadRequired: z.boolean(),
    autoRefreshMcp: z.boolean(),
    autoRestartOnStalePlugin: z.boolean(),
    lsBridgeCount: z.number().int().nonnegative(),
    lastRefreshAt: IsoTimestamp.optional(),
    lastRefreshOk: z.boolean().optional(),
    lastRefreshMessage: z.string().max(1024).optional(),
    connectedClients: z.array(McpConnectedClientInfoSchema),
  })
  .strict();
