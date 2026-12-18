import {
  createPrivateKey,
  createPublicKey,
  X509Certificate,
} from 'node:crypto';
import type { ClientRequest, IncomingHttpHeaders, IncomingMessage } from 'node:http';
import https from 'node:https';
import type { TLSSocket } from 'node:tls';
import {
  A2A_PROTOCOL_VERSION,
  A2A_VERSION_HEADER,
  AGENT_CARD_PATH,
  AgentCard,
  generateAgentCardSignature,
  verifyAgentCardSignature,
  type AgentInterface,
  type Message,
  type Part,
} from '@a2a-js/sdk';
import { z } from 'zod';
import { validateRemoteSsrfUrl, type ValidateRemoteSsrfUrlOptions } from './ahp.js';
import { deriveHostId, timingSafeEqualStrings } from './crypto.js';
import { signHttpPopHeaders, type PopHttpMethod } from './pop.js';
import {
  A2A_PROTOCOL_VERSION_RE,
  A2aOAuth2ConfigSchema,
  A2aProtocolBindingSchema,
  A2aSupportedInterfaceSchema,
  A2aTargetAuthModeSchema,
  ApprovalActorSchema,
  ApprovalDecisionSchema,
  ApprovalRequestSchema,
  AgentControlPolicySchema,
  CapabilityLeaseSchema,
  ControlApprovalActorSchema,
  DaemonConfigUpdateParamsSchema,
  DaemonServiceStatusSchema,
  DelegationChainSchema,
  DriverKindSchema,
  DriverProfileIdSchema,
  GitRemoteNameSchema,
  HostApplyUpdateParamsSchema,
  HostCardInboundA2aSummarySchema,
  HostDriverDescriptorSchema,
  HostPolicyUpdateParamsSchema,
  HostReloadOrRestartParamsSchema,
  HostResourcesSchema,
  HostSetUpdateConfigParamsSchema,
  HostTransportDescriptorSchema,
  HostTransportDiagnosticSchema,
  IdentityAttestationSchema,
  InboundA2aAuthModeSchema,
  InboundA2aConfigSchema,
  InboundA2aSkillConfigSchema,
  IsolationModeSchema,
  LandingModeSchema,
  PermissionModeSchema,
  RemoteAdminStatusSchema,
  SessionControlUpdateSchema,
  SwarmSessionContextSchema,
  UpdateChannelSchema,
  WorkspaceExportSchema,
  type A2aOAuth2Config,
  type A2aProtocolBinding,
  type A2aSupportedInterface,
  type A2aTargetAuthMode,
  type HostCardInboundA2aSummary,
  type InboundA2aAuthMode,
  type InboundA2aConfig,
  type InboundA2aSkillConfig,
} from './schemas.js';
import {
  SwarmBoardSessionBindingSchema,
  SwarmRegistryEntrySchema,
} from './swarm-board.js';
import {
  DELEGATION_TOKEN_PREFIX,
  MAX_DELEGATION_TOKEN_CHARS,
  MAX_FINITE_LEASE_TTL_SEC,
  type CapabilityLease,
  type HttpsTlsMode,
} from './types.js';

// ---------------------------------------------------------------------------
// Re-exported A2A v1.0 Config Schemas & SSRF Helper (avoids schemas.ts cycle)
// ---------------------------------------------------------------------------

export {
  A2A_PROTOCOL_VERSION_RE,
  A2aOAuth2ConfigSchema,
  A2aProtocolBindingSchema,
  A2aSupportedInterfaceSchema,
  A2aTargetAuthModeSchema,
  HostCardInboundA2aSummarySchema,
  InboundA2aAuthModeSchema,
  InboundA2aConfigSchema,
  InboundA2aSkillConfigSchema,
  validateRemoteSsrfUrl,
  type A2aOAuth2Config,
  type A2aProtocolBinding,
  type A2aSupportedInterface,
  type A2aTargetAuthMode,
  type HostCardInboundA2aSummary,
  type InboundA2aAuthMode,
  type InboundA2aConfig,
  type InboundA2aSkillConfig,
  type ValidateRemoteSsrfUrlOptions,
};

// ---------------------------------------------------------------------------
// A2A v1.0 Protocol Constants
// ---------------------------------------------------------------------------

export const DEFAULT_A2A_GRPC_PORT = 8444;
export const DEFAULT_MAX_AGENT_CARD_BYTES = 256 * 1024; // 256 KiB
export const DEFAULT_MAX_A2A_JSON_RPC_BYTES = 2 * 1024 * 1024; // 2 MiB
export const DEFAULT_MAX_SSE_EVENT_BYTES = 512 * 1024; // 512 KiB
export const DEFAULT_A2A_CARD_CACHE_TTL_MS = 5 * 60 * 1000; // 5 min
export const DEFAULT_A2A_FETCH_TIMEOUT_MS = 30_000;

export const AG_A2A_EXT = {
  HOST_TELEMETRY: 'https://radux.uk/a2a/ext/host-telemetry/v1',
  WORKSPACE_ISOLATION: 'https://radux.uk/a2a/ext/workspace-isolation/v1',
  SESSION_CONTROL: 'https://radux.uk/a2a/ext/session-control/v1',
  APPROVALS: 'https://radux.uk/a2a/ext/approvals/v1',
  ARTIFACTS: 'https://radux.uk/a2a/ext/artifacts/v1',
  FLEET_ADMIN: 'https://radux.uk/a2a/ext/fleet-admin/v1',
  SWARM: 'https://radux.uk/a2a/ext/swarm/v1',
  DELEGATION: 'https://radux.uk/a2a/ext/delegation/v1',
} as const;

export type AgA2aExtensionUri = (typeof AG_A2A_EXT)[keyof typeof AG_A2A_EXT];

export const AG_A2A_ALL_EXTENSIONS: readonly AgA2aExtensionUri[] = [
  AG_A2A_EXT.HOST_TELEMETRY,
  AG_A2A_EXT.WORKSPACE_ISOLATION,
  AG_A2A_EXT.SESSION_CONTROL,
  AG_A2A_EXT.APPROVALS,
  AG_A2A_EXT.ARTIFACTS,
  AG_A2A_EXT.FLEET_ADMIN,
  AG_A2A_EXT.SWARM,
  AG_A2A_EXT.DELEGATION,
] as const;

export const AG_A2A_ALL_EXTENSIONS_SET: ReadonlySet<string> = new Set<string>(
  AG_A2A_ALL_EXTENSIONS,
);

// ---------------------------------------------------------------------------
// Core A2A v1.0 & AntiGravity Extension Method Tables
// ---------------------------------------------------------------------------

export const AG_A2A_CORE_METHODS = [
  'SendMessage',
  'SendStreamingMessage',
  'GetTask',
  'ListTasks',
  'CancelTask',
  'SubscribeToTask',
  'CreateTaskPushNotificationConfig',
  'GetTaskPushNotificationConfig',
  'DeleteTaskPushNotificationConfig',
  'ListTaskPushNotificationConfigs',
  'GetExtendedAgentCard',
] as const;

export type AgA2aCoreMethod = (typeof AG_A2A_CORE_METHODS)[number];

export const AG_A2A_CORE_METHODS_SET: ReadonlySet<string> = new Set<string>(AG_A2A_CORE_METHODS);

export interface AgA2aMethodDescriptor {
  readonly extensionUri: AgA2aExtensionUri;
  readonly legacyRpcMethod: string;
  readonly restPath: string;
  readonly streaming?: boolean | undefined;
}

export const AG_A2A_METHOD_EXTENSION_MAP = {
  // Session control
  'ag.session/dispose': {
    extensionUri: AG_A2A_EXT.SESSION_CONTROL,
    legacyRpcMethod: 'session/dispose',
    restPath: '/v1/extensions/ag/session/dispose',
  },
  'ag.session/pushEphemeralBranch': {
    extensionUri: AG_A2A_EXT.SESSION_CONTROL,
    legacyRpcMethod: 'session/pushEphemeralBranch',
    restPath: '/v1/extensions/ag/session/pushEphemeralBranch',
  },
  'ag.session/updateControl': {
    extensionUri: AG_A2A_EXT.SESSION_CONTROL,
    legacyRpcMethod: 'session/updateControl',
    restPath: '/v1/extensions/ag/session/updateControl',
  },
  'ag.session/getTurnQueue': {
    extensionUri: AG_A2A_EXT.SESSION_CONTROL,
    legacyRpcMethod: 'session/getTurnQueue',
    restPath: '/v1/extensions/ag/session/getTurnQueue',
  },
  'ag.session/cancelQueuedTurn': {
    extensionUri: AG_A2A_EXT.SESSION_CONTROL,
    legacyRpcMethod: 'session/cancelQueuedTurn',
    restPath: '/v1/extensions/ag/session/cancelQueuedTurn',
  },
  // Approvals
  'ag.approval/resolve': {
    extensionUri: AG_A2A_EXT.APPROVALS,
    legacyRpcMethod: 'approval/resolve',
    restPath: '/v1/extensions/ag/approval/resolve',
  },
  // Artifacts
  'ag.artifact/exportPatch': {
    extensionUri: AG_A2A_EXT.ARTIFACTS,
    legacyRpcMethod: 'artifact/exportPatch',
    restPath: '/v1/extensions/ag/artifact/exportPatch',
  },
  'ag.artifact/fetch': {
    extensionUri: AG_A2A_EXT.ARTIFACTS,
    legacyRpcMethod: 'artifact/fetch',
    restPath: '/v1/extensions/ag/artifact/fetch',
  },
  'ag.artifact/stage': {
    extensionUri: AG_A2A_EXT.ARTIFACTS,
    legacyRpcMethod: 'artifact/stage',
    restPath: '/v1/extensions/ag/artifact/stage',
  },
  // Fleet admin
  'ag.peer/enroll': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'peer/enroll',
    restPath: '/v1/extensions/ag/peer/enroll',
  },
  'ag.host/drivers': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/drivers',
    restPath: '/v1/extensions/ag/host/drivers',
  },
  'ag.host/beginTurboStepUp': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/beginTurboStepUp',
    restPath: '/v1/extensions/ag/host/beginTurboStepUp',
  },
  'ag.host/confirmTurboStepUp': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/confirmTurboStepUp',
    restPath: '/v1/extensions/ag/host/confirmTurboStepUp',
  },
  'ag.host/revokePeer': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/revokePeer',
    restPath: '/v1/extensions/ag/host/revokePeer',
  },
  'ag.host/getConfig': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/getConfig',
    restPath: '/v1/extensions/ag/host/getConfig',
  },
  'ag.host/updatePolicy': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/updatePolicy',
    restPath: '/v1/extensions/ag/host/updatePolicy',
  },
  'ag.host/updateDaemonConfig': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/updateDaemonConfig',
    restPath: '/v1/extensions/ag/host/updateDaemonConfig',
  },
  'ag.host/reloadOrRestart': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/reloadOrRestart',
    restPath: '/v1/extensions/ag/host/reloadOrRestart',
  },
  'ag.host/diagnostics': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/diagnostics',
    restPath: '/v1/extensions/ag/host/diagnostics',
  },
  'ag.host/daemonLogTail': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/daemonLogTail',
    restPath: '/v1/extensions/ag/host/daemonLogTail',
  },
  'ag.host/getUpdateStatus': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/getUpdateStatus',
    restPath: '/v1/extensions/ag/host/getUpdateStatus',
  },
  'ag.host/setUpdateConfig': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/setUpdateConfig',
    restPath: '/v1/extensions/ag/host/setUpdateConfig',
  },
  'ag.host/applyUpdate': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/applyUpdate',
    restPath: '/v1/extensions/ag/host/applyUpdate',
  },
  'ag.host/reconcileFirewall': {
    extensionUri: AG_A2A_EXT.FLEET_ADMIN,
    legacyRpcMethod: 'host/reconcileFirewall',
    restPath: '/v1/extensions/ag/host/reconcileFirewall',
  },
  // Swarm, events & audit
  'ag.swarm/list': {
    extensionUri: AG_A2A_EXT.SWARM,
    legacyRpcMethod: 'swarm/list',
    restPath: '/v1/extensions/ag/swarm/list',
  },
  'ag.swarm/announce': {
    extensionUri: AG_A2A_EXT.SWARM,
    legacyRpcMethod: 'swarm/announce',
    restPath: '/v1/extensions/ag/swarm/announce',
  },
  'ag.events/history': {
    extensionUri: AG_A2A_EXT.SWARM,
    legacyRpcMethod: 'events/history',
    restPath: '/v1/extensions/ag/events/history',
  },
  'ag.events/subscribe': {
    extensionUri: AG_A2A_EXT.SWARM,
    legacyRpcMethod: 'events/subscribe',
    restPath: '/v1/extensions/ag/events/subscribe',
    streaming: true,
  },
  'ag.audit/tail': {
    extensionUri: AG_A2A_EXT.SWARM,
    legacyRpcMethod: 'audit/tail',
    restPath: '/v1/extensions/ag/audit/tail',
  },
} as const satisfies Record<string, AgA2aMethodDescriptor>;

export type AgA2aExtensionMethod = keyof typeof AG_A2A_METHOD_EXTENSION_MAP;

const legacyToAgMap: Record<string, AgA2aExtensionMethod> = Object.create(null) as Record<
  string,
  AgA2aExtensionMethod
>;
const restPathToAgMap: Record<string, AgA2aExtensionMethod> = Object.create(null) as Record<
  string,
  AgA2aExtensionMethod
>;
for (const [agMethod, desc] of Object.entries(AG_A2A_METHOD_EXTENSION_MAP) as Array<
  [AgA2aExtensionMethod, AgA2aMethodDescriptor]
>) {
  legacyToAgMap[desc.legacyRpcMethod] = agMethod;
  restPathToAgMap[desc.restPath] = agMethod;
}

export const LEGACY_TO_AG_A2A_METHOD_MAP: Readonly<Record<string, AgA2aExtensionMethod>> =
  Object.freeze(legacyToAgMap);

export const REST_PATH_TO_AG_A2A_METHOD_MAP: Readonly<Record<string, AgA2aExtensionMethod>> =
  Object.freeze(restPathToAgMap);

export function isA2aCoreMethod(method: string): method is AgA2aCoreMethod {
  return AG_A2A_CORE_METHODS_SET.has(method);
}

export function isAgA2aExtensionMethod(method: string): method is AgA2aExtensionMethod {
  return Object.prototype.hasOwnProperty.call(AG_A2A_METHOD_EXTENSION_MAP, method);
}

export function getA2aMethodExtension(method: string): AgA2aMethodDescriptor | undefined {
  if (!isAgA2aExtensionMethod(method)) return undefined;
  return AG_A2A_METHOD_EXTENSION_MAP[method];
}

// ---------------------------------------------------------------------------
// Strict Zod v4 Extension Metadata & Method Parameter Schemas
// ---------------------------------------------------------------------------

const NonEmptyId = z.string().min(1).max(128);
const IsoTimestamp = z.string().min(10).max(64);
const SafePathSegmentOrRel = z.string().min(1).max(4096);

export const HostTelemetryPoliciesMetadataSchema = z
  .object({
    maxAllowedMode: PermissionModeSchema,
    unrestrictedTurbo: z.boolean().optional(),
    allowArbitraryCwd: z.boolean().optional(),
    defaultMode: PermissionModeSchema.optional(),
    enrollmentEnabled: z.boolean().optional(),
    ownerEmail: z.string().min(3).max(320).optional(),
    turboRequiresStepUp: z.boolean().optional(),
    inboundA2a: HostCardInboundA2aSummarySchema.optional(),
    remoteAdminStatus: RemoteAdminStatusSchema.optional(),
    agentControlPolicy: AgentControlPolicySchema.optional(),
    updateChannel: UpdateChannelSchema.optional(),
    autoUpdateEnabled: z.boolean().optional(),
  })
  .strict();
export type HostTelemetryPoliciesMetadata = z.infer<typeof HostTelemetryPoliciesMetadataSchema>;

export const HostTelemetryLoadMetadataSchema = z
  .object({
    activeSessions: z.number().int().nonnegative(),
    pendingCreations: z.number().int().nonnegative(),
    cpuPercent: z.number().nonnegative().optional(),
    diskTotalBytes: z.number().int().nonnegative().optional(),
    diskFreeBytes: z.number().int().nonnegative().optional(),
    daemonUptimeSec: z.number().nonnegative().optional(),
    daemonPid: z.number().int().nonnegative().optional(),
    serviceStatus: DaemonServiceStatusSchema.optional(),
  })
  .strict();
export type HostTelemetryLoadMetadata = z.infer<typeof HostTelemetryLoadMetadataSchema>;

export const HostTelemetryMetadataSchema = z
  .object({
    hostId: z.string().regex(/^[a-f0-9]{16,64}$/),
    displayName: z.string().min(1).max(128).optional(),
    publicKeyPem: z.string().min(32).max(2048).optional(),
    encryptionPublicKeyPem: z.string().min(32).max(2048).optional(),
    daemonVersion: z.string().min(1).max(64).optional(),
    resources: HostResourcesSchema.optional(),
    workspaces: z.array(WorkspaceExportSchema).optional(),
    drivers: z.array(HostDriverDescriptorSchema).optional(),
    transports: z.array(HostTransportDescriptorSchema).optional(),
    policies: HostTelemetryPoliciesMetadataSchema.optional(),
    load: HostTelemetryLoadMetadataSchema.optional(),
    transportDiagnostics: z.array(HostTransportDiagnosticSchema).optional(),
    issuedAt: IsoTimestamp.optional(),
  })
  .strict();
export type HostTelemetryMetadata = z.infer<typeof HostTelemetryMetadataSchema>;

export const WorkspaceIsolationMetadataSchema = z
  .object({
    workspaceId: z.string().min(1).max(64).optional(),
    cwd: SafePathSegmentOrRel.optional(),
    isolationMode: IsolationModeSchema.optional(),
    baseBranch: z.string().min(1).max(128).optional(),
    forkFromSessionId: NonEmptyId.optional(),
    driverKind: DriverKindSchema.optional(),
    driverProfile: DriverProfileIdSchema.optional(),
    callerMode: PermissionModeSchema.optional(),
    requestedMode: PermissionModeSchema.optional(),
    parentEffectiveMode: PermissionModeSchema.optional(),
    agentName: z.string().min(1).max(128).optional(),
    model: z.string().min(1).max(128).optional(),
    landingMode: LandingModeSchema.optional(),
    origin: z
      .object({
        conversationId: NonEmptyId.optional(),
        hostId: NonEmptyId,
        depth: z.number().int().nonnegative(),
        onComplete: z.enum(['notify_origin', 'silent']),
      })
      .strict()
      .optional(),
    lease: CapabilityLeaseSchema.optional(),
    swarmContext: SwarmSessionContextSchema.optional(),
    swarmBoardBinding: SwarmBoardSessionBindingSchema.optional(),
  })
  .strict();
export type WorkspaceIsolationMetadata = z.infer<typeof WorkspaceIsolationMetadataSchema>;

export const SessionControlMetadataSchema = z
  .object({
    mode: z.enum(['queue', 'steer']).optional(),
    requestId: NonEmptyId.optional(),
    afterEventSeq: z.number().int().nonnegative().optional(),
    skillId: z.string().regex(/^[a-zA-Z0-9._-]{1,128}$/).optional(),
    sessionId: NonEmptyId.optional(),
    turnId: NonEmptyId.optional(),
    reason: z.string().max(512).optional(),
    actor: ApprovalActorSchema.or(z.literal('swarm_worker')).optional(),
    onComplete: z.enum(['notify_origin', 'silent']).optional(),
    includePendingApprovals: z.boolean().optional(),
    includeDisposed: z.boolean().optional(),
    includeHistory: z.boolean().optional(),
    eventSeq: z.number().int().nonnegative().optional(),
    channel: z.enum(['thought', 'message']).optional(),
    effectiveMode: PermissionModeSchema.optional(),
    notInherited: z.array(z.string().max(256)).max(64).optional(),
    worktreeBranch: z.string().min(1).max(256).optional(),
  })
  .strict();
export type SessionControlMetadata = z.infer<typeof SessionControlMetadataSchema>;

export const ApprovalsMetadataSchema = z
  .object({
    substate: z.enum(['tool_permission', 'elicitation']).optional(),
    approvalId: NonEmptyId.optional(),
    sessionId: NonEmptyId.optional(),
    turnId: NonEmptyId.optional(),
    toolName: z.string().min(1).max(128).optional(),
    toolSummary: z.string().min(1).max(512).optional(),
    argumentsPreview: z.string().max(4096).optional(),
    affectedPaths: z.array(z.string().max(4096)).max(256).optional(),
    reasonForEscalation: z
      .enum(['bridged_mode', 'sandbox_auto_escalation', 'host_ask_rule', 'elicitation'])
      .optional(),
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
      .min(1)
      .max(16)
      .optional(),
    expiresAt: IsoTimestamp.optional(),
    pendingApprovals: z.array(ApprovalRequestSchema).max(64).optional(),
    decision: ApprovalDecisionSchema.optional(),
  })
  .strict();
export type ApprovalsMetadata = z.infer<typeof ApprovalsMetadataSchema>;

export const DelegationMetadataSchema = z
  .object({
    delegationChain: DelegationChainSchema.optional(),
    delegationToken: z
      .string()
      .min(DELEGATION_TOKEN_PREFIX.length + 1)
      .max(MAX_DELEGATION_TOKEN_CHARS)
      .refine((s) => s.startsWith(DELEGATION_TOKEN_PREFIX), {
        message: `delegationToken must start with "${DELEGATION_TOKEN_PREFIX}".`,
      })
      .optional(),
  })
  .strict();
export type DelegationMetadata = z.infer<typeof DelegationMetadataSchema>;

export const SwarmMetadataSchema = z
  .object({
    swarmContext: SwarmSessionContextSchema.optional(),
    swarmBoardBinding: SwarmBoardSessionBindingSchema.optional(),
  })
  .strict();
export type SwarmMetadata = z.infer<typeof SwarmMetadataSchema>;

const EmptyParamsSchema = z.object({}).strict();

export const AG_A2A_METHOD_PARAM_SCHEMAS = {
  'ag.session/dispose': z
    .object({
      sessionId: NonEmptyId,
      removeWorktree: z.boolean().optional(),
    })
    .strict(),
  'ag.session/pushEphemeralBranch': z
    .object({
      sessionId: NonEmptyId,
      remoteName: GitRemoteNameSchema.optional(),
      commitMessage: z.string().min(1).max(512).optional(),
    })
    .strict(),
  'ag.session/updateControl': SessionControlUpdateSchema,
  'ag.session/getTurnQueue': z
    .object({
      sessionId: NonEmptyId,
    })
    .strict(),
  'ag.session/cancelQueuedTurn': z
    .object({
      sessionId: NonEmptyId,
      turnId: NonEmptyId,
      actor: ApprovalActorSchema.optional(),
    })
    .strict(),
  'ag.approval/resolve': z
    .object({
      decision: ApprovalDecisionSchema,
    })
    .strict(),
  'ag.artifact/exportPatch': z
    .object({
      sessionId: NonEmptyId,
      baseRef: z.string().min(1).max(128).optional(),
      maxBytes: z.number().int().min(0).optional(),
    })
    .strict(),
  'ag.artifact/fetch': z
    .object({
      sessionId: NonEmptyId,
      relativePath: SafePathSegmentOrRel,
      offset: z.number().int().nonnegative().optional(),
      length: z.number().int().min(0).optional(),
    })
    .strict(),
  'ag.artifact/stage': z
    .object({
      sessionId: NonEmptyId,
      files: z
        .array(
          z
            .object({
              relativePath: SafePathSegmentOrRel,
              content: z.string(),
              encoding: z.enum(['utf8', 'base64']).optional(),
            })
            .strict(),
        )
        .min(1)
        .max(64),
    })
    .strict(),
  'ag.peer/enroll': z
    .object({
      attestation: IdentityAttestationSchema,
      peerLabel: z.string().min(1).max(128).optional(),
    })
    .strict(),
  'ag.host/drivers': z
    .object({
      refresh: z.boolean().optional(),
    })
    .strict(),
  'ag.host/beginTurboStepUp': z
    .object({
      peerHostId: NonEmptyId,
      requestedTtlSec: z.number().int().min(0).max(MAX_FINITE_LEASE_TTL_SEC).optional(),
      permanent: z.boolean().optional(),
    })
    .strict(),
  'ag.host/confirmTurboStepUp': z
    .object({
      challengeId: NonEmptyId,
      peerHostId: NonEmptyId,
      sasDigits: z.string().min(4).max(32),
      confirmTurbo: z.literal(true),
      actor: ControlApprovalActorSchema,
      ttlSec: z.number().int().min(0).max(MAX_FINITE_LEASE_TTL_SEC).optional(),
      permanent: z.boolean().optional(),
    })
    .strict(),
  'ag.host/revokePeer': z
    .object({
      peerHostId: NonEmptyId,
      reason: z.string().max(512).optional(),
    })
    .strict(),
  'ag.host/getConfig': EmptyParamsSchema,
  'ag.host/updatePolicy': HostPolicyUpdateParamsSchema,
  'ag.host/updateDaemonConfig': DaemonConfigUpdateParamsSchema,
  'ag.host/reloadOrRestart': HostReloadOrRestartParamsSchema,
  'ag.host/diagnostics': EmptyParamsSchema,
  'ag.host/daemonLogTail': z
    .object({
      limit: z.number().int().min(1).max(10_000).optional(),
    })
    .strict(),
  'ag.host/getUpdateStatus': EmptyParamsSchema,
  'ag.host/setUpdateConfig': HostSetUpdateConfigParamsSchema,
  'ag.host/applyUpdate': HostApplyUpdateParamsSchema,
  'ag.host/reconcileFirewall': z
    .object({
      dryRun: z.boolean().optional(),
      includeWireGuard: z.boolean().optional(),
    })
    .strict(),
  'ag.swarm/list': z
    .object({
      includeArchived: z.boolean().optional(),
    })
    .strict(),
  'ag.swarm/announce': z
    .object({
      entry: SwarmRegistryEntrySchema,
    })
    .strict(),
  'ag.events/history': z
    .object({
      sessionId: NonEmptyId.optional(),
      beforeSeq: z.number().int().nonnegative().optional(),
      limit: z.number().int().min(1).max(10_000).optional(),
      types: z.array(z.string().min(1).max(64)).max(64).optional(),
    })
    .strict(),
  'ag.events/subscribe': z
    .object({
      afterEventSeq: z.number().int().nonnegative(),
    })
    .strict(),
  'ag.audit/tail': z
    .object({
      limit: z.number().int().min(1).max(10_000).optional(),
    })
    .strict(),
} as const satisfies Record<AgA2aExtensionMethod, z.ZodType>;

// ---------------------------------------------------------------------------
// JWS / JCS AgentCard Serialization, Signing & Verification
// ---------------------------------------------------------------------------

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Serializes a TypeScript `@a2a-js/sdk` `AgentCard` to wire-format ProtoJSON.
 * Always convert before signing, verifying, or returning over HTTP JSON because
 * `@a2a-js/sdk`'s `canonicalizeAgentCard` calls `AgentCard.fromJSON` and
 * `agentCardHandler` calls raw `JSON.stringify`.
 */
export function serializeAgentCardJson(card: AgentCard): Record<string, unknown> {
  const json = AgentCard.toJSON(card);
  if (!isPlainRecord(json)) {
    throw new Error('AgentCard.toJSON did not return a JSON object.');
  }
  return json;
}

/**
 * Parses wire-format ProtoJSON into a TypeScript `@a2a-js/sdk` `AgentCard`.
 */
export function parseAgentCardJson(raw: unknown): AgentCard {
  if (!isPlainRecord(raw)) {
    throw new Error('AgentCard JSON must be a plain object.');
  }
  return AgentCard.fromJSON(raw);
}

function isTsShapedAgentCard(raw: Record<string, unknown>): boolean {
  const schemes = raw['securitySchemes'];
  if (!isPlainRecord(schemes)) return false;
  for (const entry of Object.values(schemes)) {
    if (!isPlainRecord(entry)) continue;
    if (Object.prototype.hasOwnProperty.call(entry, 'scheme')) {
      const inner = entry['scheme'];
      if (inner === undefined || (isPlainRecord(inner) && typeof inner['$case'] === 'string')) {
        return true;
      }
    }
  }
  return false;
}

function extractSelfAssertedPublicKeyPem(protoJson: Record<string, unknown>): string | undefined {
  const caps = protoJson['capabilities'];
  if (!isPlainRecord(caps)) return undefined;
  const exts = caps['extensions'];
  if (!Array.isArray(exts)) return undefined;
  for (const ext of exts) {
    if (!isPlainRecord(ext)) continue;
    if (ext['uri'] !== AG_A2A_EXT.HOST_TELEMETRY) continue;
    const params = ext['params'];
    if (isPlainRecord(params) && typeof params['publicKeyPem'] === 'string') {
      const pem = params['publicKeyPem'].trim();
      if (pem.length >= 32) return pem;
    }
  }
  return undefined;
}

function decodeJwsProtectedHeaderUnsafe(
  protectedB64u: unknown,
): { readonly alg?: string; readonly kid?: string; readonly typ?: string } | null {
  if (typeof protectedB64u !== 'string' || !/^[A-Za-z0-9_-]+$/.test(protectedB64u)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(protectedB64u, 'base64url').toString('utf8')) as unknown;
    if (!isPlainRecord(parsed)) return null;
    return {
      ...(typeof parsed['alg'] === 'string' ? { alg: parsed['alg'] } : {}),
      ...(typeof parsed['kid'] === 'string' ? { kid: parsed['kid'] } : {}),
      ...(typeof parsed['typ'] === 'string' ? { typ: parsed['typ'] } : {}),
    };
  } catch {
    return null;
  }
}

/**
 * Signs an `AgentCard` with RFC 8785 JCS + JWS Flattened `EdDSA` using the host's
 * Ed25519 private key. Serializes to ProtoJSON prior to signing so `securitySchemes`
 * are preserved intact, then returns a TS `AgentCard` with `signatures` attached.
 */
export async function signFleetAgentCard(
  card: AgentCard,
  privateKeyPem: string,
  hostId: string,
): Promise<AgentCard> {
  if (!hostId || hostId.trim().length === 0) {
    throw new Error('hostId must be a non-empty string when signing an AgentCard.');
  }
  const privKey = createPrivateKey(privateKeyPem);
  if (privKey.asymmetricKeyType !== 'ed25519') {
    throw new Error(
      `Expected Ed25519 private key for AgentCard signing (got "${String(privKey.asymmetricKeyType)}").`,
    );
  }
  const protoJson = serializeAgentCardJson(card);
  delete protoJson['signatures'];
  const signer = generateAgentCardSignature(privKey, {
    alg: 'EdDSA',
    kid: hostId,
    typ: 'a2a-agent-card+jwt',
  });
  const signedJson = await signer(protoJson as unknown as AgentCard);
  return AgentCard.fromJSON(signedJson);
}

/**
 * Convenience helper returning the signed `AgentCard` directly in wire-format ProtoJSON
 * suitable for `agentCardHandler` / `GET /.well-known/agent-card.json` / `known-hosts.json`.
 */
export async function signFleetAgentCardJson(
  card: AgentCard,
  privateKeyPem: string,
  hostId: string,
): Promise<Record<string, unknown>> {
  if (!hostId || hostId.trim().length === 0) {
    throw new Error('hostId must be a non-empty string when signing an AgentCard.');
  }
  const privKey = createPrivateKey(privateKeyPem);
  if (privKey.asymmetricKeyType !== 'ed25519') {
    throw new Error(
      `Expected Ed25519 private key for AgentCard signing (got "${String(privKey.asymmetricKeyType)}").`,
    );
  }
  const protoJson = serializeAgentCardJson(card);
  delete protoJson['signatures'];
  const signer = generateAgentCardSignature(privKey, {
    alg: 'EdDSA',
    kid: hostId,
    typ: 'a2a-agent-card+jwt',
  });
  const signedJson = await signer(protoJson as unknown as AgentCard);
  if (!isPlainRecord(signedJson)) {
    throw new Error('Signed AgentCard is not a JSON object.');
  }
  return signedJson;
}

export interface VerifyFleetAgentCardResult {
  readonly valid: boolean;
  readonly reason?: string | undefined;
  readonly kid?: string | undefined;
}

/**
 * Verifies an `AgentCard` (TS `AgentCard` or wire-format ProtoJSON) Ed25519 JWS signature.
 *
 * Callers verifying a pinned host MUST pass `expectedPublicKeyPem` (and `expectedHostId`
 * when known). If `expectedPublicKeyPem` is omitted, this helper falls back to
 * self-asserted `capabilities.extensions[HOST_TELEMETRY].params.publicKeyPem` and requires
 * `kid === deriveHostId(publicKeyPem)`.
 */
export async function verifyFleetAgentCard(
  card: AgentCard | Record<string, unknown>,
  expectedPublicKeyPem?: string,
  expectedHostId?: string,
): Promise<VerifyFleetAgentCardResult> {
  if (!isPlainRecord(card)) {
    return { valid: false, reason: 'AgentCard must be a non-null JSON object.' };
  }

  let protoJson: Record<string, unknown>;
  try {
    protoJson = isTsShapedAgentCard(card) ? serializeAgentCardJson(card as unknown as AgentCard) : { ...card };
  } catch (err) {
    return {
      valid: false,
      reason: `Failed to serialize AgentCard: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const rawSignatures = protoJson['signatures'];
  if (!Array.isArray(rawSignatures) || rawSignatures.length === 0) {
    return { valid: false, reason: 'AgentCard contains no JWS signatures.' };
  }

  const usedSelfAssertedKey = expectedPublicKeyPem === undefined;
  const publicKeyPem = expectedPublicKeyPem ?? extractSelfAssertedPublicKeyPem(protoJson);
  if (!publicKeyPem) {
    return { valid: false, reason: 'Missing expectedPublicKeyPem for AgentCard verification.' };
  }

  let pubKey: ReturnType<typeof createPublicKey>;
  let derivedHostId: string;
  try {
    pubKey = createPublicKey(publicKeyPem);
    if (pubKey.asymmetricKeyType !== 'ed25519') {
      return {
        valid: false,
        reason: `Expected Ed25519 public key for AgentCard verification (got "${String(pubKey.asymmetricKeyType)}").`,
      };
    }
    derivedHostId = deriveHostId(publicKeyPem);
  } catch {
    return { valid: false, reason: 'Invalid Ed25519 publicKeyPem for AgentCard verification.' };
  }

  if (usedSelfAssertedKey && expectedHostId !== undefined && derivedHostId !== expectedHostId) {
    return {
      valid: false,
      reason: 'AgentCard self-asserted publicKeyPem does not match expectedHostId.',
    };
  }

  // Strictly pre-filter to EdDSA signatures (preventing algorithm-confusion downgrade)
  // and matching kid before delegating to the SDK verifier.
  const eligibleSignatures: Array<Record<string, unknown>> = [];
  let sawMismatchedKid = false;
  let sawDisallowedAlgOrTyp = false;
  for (const entry of rawSignatures) {
    if (!isPlainRecord(entry)) continue;
    if (typeof entry['protected'] !== 'string' || typeof entry['signature'] !== 'string') continue;
    const hdr = decodeJwsProtectedHeaderUnsafe(entry['protected']);
    if (!hdr || !hdr.alg || !hdr.kid || !hdr.typ) continue;
    if (hdr.alg !== 'EdDSA' || (hdr.typ !== 'a2a-agent-card+jwt' && hdr.typ !== 'JOSE')) {
      sawDisallowedAlgOrTyp = true;
      continue;
    }
    if (expectedHostId !== undefined && hdr.kid !== expectedHostId) {
      sawMismatchedKid = true;
      continue;
    }
    if (usedSelfAssertedKey && hdr.kid !== derivedHostId) {
      sawMismatchedKid = true;
      continue;
    }
    eligibleSignatures.push(entry);
  }

  if (eligibleSignatures.length === 0) {
    if (sawMismatchedKid) {
      return {
        valid: false,
        reason: `AgentCard signature kid does not match expected hostId "${expectedHostId ?? derivedHostId}".`,
      };
    }
    if (sawDisallowedAlgOrTyp) {
      return {
        valid: false,
        reason: 'AgentCard signature uses unsupported alg or typ (expected EdDSA).',
      };
    }
    return { valid: false, reason: 'AgentCard contains no well-formed EdDSA JWS signatures.' };
  }

  const candidateCard: Record<string, unknown> = {
    ...protoJson,
    signatures: eligibleSignatures,
  };

  let lastCandidateKid: string | undefined;
  const verifier = verifyAgentCardSignature(async (kid) => {
    if (expectedHostId !== undefined && kid !== expectedHostId) {
      throw new Error(`Signature kid "${kid}" does not match expected hostId "${expectedHostId}".`);
    }
    if (usedSelfAssertedKey && kid !== derivedHostId) {
      throw new Error(`Signature kid "${kid}" does not match derived hostId "${derivedHostId}".`);
    }
    lastCandidateKid = kid;
    return pubKey;
  });

  try {
    await verifier(candidateCard as unknown as AgentCard);
    return { valid: true, ...(lastCandidateKid !== undefined ? { kid: lastCandidateKid } : {}) };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : 'AgentCard JWS signature verification failed.',
    };
  }
}

// ---------------------------------------------------------------------------
// SSRF, URL, Same-Origin, Byte-Cap, Secret Scrubbing & Guarded Fetch
// ---------------------------------------------------------------------------

function normalizeHostForCompare(hostname: string): string {
  const lower = hostname.trim().toLowerCase();
  const unbracketed = lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
  return unbracketed.replace(/\.+$/, '');
}

/** Formats a hostname or IPv6 literal safely for interpolation into an HTTP/gRPC URL authority. */
export function formatHostForUrl(rawHost: string): string {
  const trimmed = rawHost.trim();
  if (!trimmed) return 'localhost';
  return trimmed.includes(':') && !trimmed.startsWith('[') ? `[${trimmed}]` : trimmed;
}

export function normalizeCertFingerprintSha256(fingerprint: string): string {
  const normalized = fingerprint.trim().replace(/:/g, '').toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(normalized)) {
    throw new Error('Invalid SHA-256 certificate fingerprint (expected 64 hex characters).');
  }
  return normalized;
}

export interface ValidateRemoteA2aUrlOptions {
  readonly allowInsecureLoopbackHttp?: boolean | undefined;
  readonly allowedHosts?: readonly string[] | undefined;
}

/**
 * Validates an outbound A2A endpoint URL against SSRF and plaintext-transport rules,
 * reusing `validateRemoteSsrfUrl` (blocks non-https unless loopback opt-in, credentials,
 * fragments, `0.0.0.0`, `::`, `169.254.*`, `fe80::/10`, `255.255.255.255`, cloud IMDS
 * FQDNs, and IPv6-embedded IPv4 encodings).
 */
export function validateRemoteA2aUrl(
  rawUrl: string,
  opts: ValidateRemoteA2aUrlOptions = {},
): URL {
  const parsed = validateRemoteSsrfUrl(rawUrl, {
    allowedProtocols: ['https:', 'http:'],
    allowLoopbackPlaintext: opts.allowInsecureLoopbackHttp ?? false,
    plaintextProtocols: ['http:'],
    label: 'A2A target URL',
  });

  const normalizedHost = normalizeHostForCompare(parsed.hostname);
  if (normalizedHost === '255.255.255.255') {
    throw new Error(
      `SSRF protection rejected broadcast A2A target URL host "${parsed.hostname}".`,
    );
  }

  if (opts.allowedHosts && opts.allowedHosts.length > 0) {
    const allowedSet = new Set(opts.allowedHosts.map((h) => normalizeHostForCompare(h)));
    if (!allowedSet.has(normalizedHost)) {
      throw new Error(
        `SSRF protection rejected A2A target URL host "${parsed.hostname}" (not in allowedHosts).`,
      );
    }
  }

  return parsed;
}

export interface AssertSameOriginAgentCardInterfacesOptions {
  readonly allowGrpcSameHost?: boolean | undefined;
  readonly allowInsecureLoopbackHttp?: boolean | undefined;
  readonly preferredBindings?: readonly string[] | undefined;
  readonly ignoreUnselectedCrossHostGrpc?: boolean | undefined;
  readonly onSkippedCrossHostGrpc?: ((url: string) => void) | undefined;
}

export interface FilterSafeAgentCardInterfacesResult<TCard extends AgentCard | Record<string, unknown>> {
  readonly card: TCard;
  readonly skippedCrossHostGrpcUrls: readonly string[];
}

/**
 * Validates all `supportedInterfaces[].url` entries on a remote `AgentCard` against SSRF
 * and same-origin rules, returning a sanitized copy of `card` when `ignoreUnselectedCrossHostGrpc`
 * skips an unselected off-origin `GRPC` interface on a multi-homed host.
 */
export function filterSafeAgentCardInterfaces<TCard extends AgentCard | Record<string, unknown>>(
  baseUrl: URL,
  card: TCard,
  opts: AssertSameOriginAgentCardInterfacesOptions = {},
): FilterSafeAgentCardInterfacesResult<TCard> {
  const allowHttp = opts.allowInsecureLoopbackHttp ?? baseUrl.protocol === 'http:';
  const rawIfaces = isPlainRecord(card)
    ? card['supportedInterfaces']
    : (card as AgentCard).supportedInterfaces;
  if (!Array.isArray(rawIfaces)) {
    return { card, skippedCrossHostGrpcUrls: [] };
  }

  const baseHost = normalizeHostForCompare(baseUrl.hostname);
  const crossHostGrpcEntries: Array<{ readonly index: number; readonly url: string; readonly error: Error }> = [];
  const sameOriginNonGrpcBindings = new Set<string>();
  const sameHostGrpcAvailable: boolean[] = [];

  for (let i = 0; i < rawIfaces.length; i += 1) {
    const item = rawIfaces[i];
    if (!isPlainRecord(item) && (typeof item !== 'object' || item === null)) {
      throw new Error('Invalid AgentCard supportedInterfaces entry.');
    }
    const iface = item as Partial<AgentInterface>;
    if (typeof iface.url !== 'string' || iface.url.trim().length === 0) {
      throw new Error('AgentCard supportedInterfaces entry is missing a valid url.');
    }
    const parsed = validateRemoteA2aUrl(iface.url, { allowInsecureLoopbackHttp: allowHttp });
    const binding =
      typeof iface.protocolBinding === 'string' ? iface.protocolBinding.trim().toUpperCase() : '';
    const version =
      typeof iface.protocolVersion === 'string' ? iface.protocolVersion.trim() : '';
    const isLegacyV0 = version.startsWith('0.');

    if (opts.allowGrpcSameHost && binding === 'GRPC') {
      const ifaceHost = normalizeHostForCompare(parsed.hostname);
      if (parsed.protocol !== baseUrl.protocol || ifaceHost !== baseHost) {
        crossHostGrpcEntries.push({
          index: i,
          url: parsed.origin,
          error: new Error(
            `SSRF protection rejected cross-host AgentCard GRPC interface URL (expected ${baseUrl.protocol}//${baseUrl.hostname}, got "${parsed.origin}").`,
          ),
        });
      } else if (!isLegacyV0) {
        sameHostGrpcAvailable.push(true);
      }
      continue;
    }

    if (parsed.origin !== baseUrl.origin) {
      throw new Error(
        `SSRF protection rejected cross-origin AgentCard interface URL (expected origin "${baseUrl.origin}", got "${parsed.origin}").`,
      );
    }

    if (!isLegacyV0 && binding) {
      sameOriginNonGrpcBindings.add(binding);
    }
  }

  if (crossHostGrpcEntries.length === 0) {
    return { card, skippedCrossHostGrpcUrls: [] };
  }

  const preferredOrder = (opts.preferredBindings ?? [])
    .map((b) => b.trim().toUpperCase())
    .filter((b) => b.length > 0);
  let grpcPreferredAheadOfNonGrpc = false;
  if (preferredOrder.length > 0 && sameHostGrpcAvailable.length === 0) {
    const grpcIdx = preferredOrder.indexOf('GRPC');
    if (grpcIdx !== -1) {
      const earliestNonGrpcIdx = preferredOrder.findIndex(
        (b) => b !== 'GRPC' && sameOriginNonGrpcBindings.has(b),
      );
      grpcPreferredAheadOfNonGrpc = earliestNonGrpcIdx === -1 || grpcIdx < earliestNonGrpcIdx;
    }
  }

  if (
    !opts.ignoreUnselectedCrossHostGrpc ||
    sameOriginNonGrpcBindings.size === 0 ||
    grpcPreferredAheadOfNonGrpc
  ) {
    throw crossHostGrpcEntries[0]!.error;
  }

  const skipIdxSet = new Set(crossHostGrpcEntries.map((e) => e.index));
  const skippedUrls: string[] = [];
  for (const entry of crossHostGrpcEntries) {
    skippedUrls.push(entry.url);
    opts.onSkippedCrossHostGrpc?.(entry.url);
  }
  const filteredIfaces = rawIfaces.filter((_, idx) => !skipIdxSet.has(idx));
  const cloned = { ...(card as Record<string, unknown>), supportedInterfaces: filteredIfaces } as TCard;
  return { card: cloned, skippedCrossHostGrpcUrls: skippedUrls };
}

/**
 * Verifies that every `supportedInterfaces[].url` on a remote `AgentCard` satisfies all
 * SSRF rules AND shares the exact same origin as `baseUrl`. When `allowGrpcSameHost` is
 * `true`, `GRPC` bindings are permitted to use a different port (e.g. `:8444` vs `:8443`)
 * provided the scheme and normalized hostname match `baseUrl` identically.
 */
export function assertSameOriginAgentCardInterfaces(
  baseUrl: URL,
  card: AgentCard | Record<string, unknown>,
  opts: AssertSameOriginAgentCardInterfacesOptions = {},
): void {
  filterSafeAgentCardInterfaces(baseUrl, card, opts);
}

/**
 * Wraps a `ReadableStream<Uint8Array>` to enforce a strict raw **UTF-8 byte** cap:
 * - `'total'`: caps the cumulative byte length of the entire response body.
 * - `'sse-event'`: caps the cumulative raw byte length of each SSE event (resetting on
 *   blank lines across LF, CR, and CRLF boundaries, even when split across chunks), closing
 *   UTF-16 `.length` vs UTF-8 byte-count discrepancies for multi-byte characters.
 */
export function createUtf8ByteCappedStream(
  source: ReadableStream<Uint8Array>,
  maxBytes: number,
  mode: 'total' | 'sse-event',
  label: string,
): ReadableStream<Uint8Array> {
  if (!Number.isInteger(maxBytes) || maxBytes < 1) {
    throw new Error('maxBytes must be a positive integer.');
  }

  const reader = source.getReader();
  let totalBytes = 0;
  let eventBytes = 0;
  let lineBytes = 0;
  let lastWasCr = false;
  let finished = false;

  const fail = (controller: ReadableStreamDefaultController<Uint8Array>): void => {
    finished = true;
    const err = new Error(`${label} exceeds maximum allowed size of ${maxBytes} bytes.`);
    void reader.cancel(err).catch(() => {
      // ignore cancellation errors on already-closed upstream
    });
    controller.error(err);
  };

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (finished) return;
      try {
        const { done, value } = await reader.read();
        if (done) {
          finished = true;
          controller.close();
          return;
        }
        if (!value || value.byteLength === 0) return;

        if (mode === 'total') {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            fail(controller);
            return;
          }
          controller.enqueue(value);
          return;
        }

        // mode === 'sse-event'
        for (let i = 0; i < value.byteLength; i += 1) {
          const byte = value[i]!;
          if (lastWasCr && byte === 0x0a) {
            lastWasCr = false;
            continue;
          }
          lastWasCr = false;
          if (byte === 0x0d || byte === 0x0a) {
            if (byte === 0x0d) {
              lastWasCr = true;
            }
            if (lineBytes === 0) {
              eventBytes = 0;
            } else {
              lineBytes = 0;
            }
          } else {
            lineBytes += 1;
            eventBytes += 1;
            if (eventBytes > maxBytes) {
              fail(controller);
              return;
            }
          }
        }
        controller.enqueue(value);
      } catch (err) {
        finished = true;
        controller.error(err);
      }
    },
    async cancel(reason) {
      finished = true;
      try {
        await reader.cancel(reason);
      } catch {
        // ignore upstream cancellation errors
      }
    },
  });
}

/**
 * Scrubs secret credential values (raw, `Bearer `-prefixed/stripped, and URL-encoded
 * variants) plus generic `Authorization: Bearer ...` substrings from `text`.
 */
export function scrubA2aSecret(text: string, secrets: readonly string[]): string {
  if (!text) return text;
  const expanded = new Set<string>();
  for (const raw of secrets) {
    if (typeof raw !== 'string') continue;
    const trimmed = raw.trim();
    if (trimmed.length < 4) continue;
    expanded.add(trimmed);
    if (/^bearer\s+/i.test(trimmed)) {
      const stripped = trimmed.replace(/^bearer\s+/i, '').trim();
      if (stripped.length >= 4) expanded.add(stripped);
    } else {
      expanded.add(`Bearer ${trimmed}`);
    }
    try {
      const encoded = encodeURIComponent(trimmed);
      if (encoded.length >= 4) expanded.add(encoded);
    } catch {
      // ignore invalid surrogate encoding error
    }
  }
  const ordered = [...expanded].sort((a, b) => b.length - a.length);
  let out = text;
  for (const secret of ordered) {
    if (out.includes(secret)) {
      out = out.split(secret).join('[REDACTED]');
    }
  }
  out = out.replace(/(authorization\s*:\s*bearer\s+)[^\s'",;}\]]+/gi, '$1[REDACTED]');
  return out;
}

function scrubError(err: unknown, secrets: readonly string[]): Error {
  if (err instanceof Error) {
    const scrubbedMsg = scrubA2aSecret(err.message, secrets);
    let wrapped: Error;
    if (err.name === 'AbortError' || err.name === 'TimeoutError') {
      wrapped = new DOMException(scrubbedMsg, err.name);
    } else {
      wrapped = new Error(scrubbedMsg);
      if (err.name) {
        wrapped.name = err.name;
      }
    }
    if (err.cause instanceof Error) {
      (wrapped as { cause?: unknown }).cause = scrubError(err.cause, secrets);
    } else if (typeof err.cause === 'string') {
      (wrapped as { cause?: unknown }).cause = scrubA2aSecret(err.cause, secrets);
    }
    return wrapped;
  }
  return new Error(scrubA2aSecret(String(err), secrets));
}

function toAbortError(reason: unknown, fallbackMessage: string): Error {
  if (reason instanceof Error) return reason;
  if (reason !== undefined) return new Error(String(reason));
  return new DOMException(fallbackMessage, 'AbortError');
}

function createLinkedAbortController(
  callerSignal: AbortSignal | null | undefined,
  timeoutMs: number | undefined,
): {
  readonly controller: AbortController;
  readonly clearTimer: () => void;
  readonly cleanup: () => void;
} {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | null = null;

  const onCallerAbort = () => {
    clearTimer();
    controller.abort(toAbortError(callerSignal?.reason, 'A2A request aborted.'));
  };

  const clearTimer = () => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  };

  const cleanup = () => {
    clearTimer();
    if (callerSignal) {
      callerSignal.removeEventListener('abort', onCallerAbort);
    }
  };

  if (callerSignal?.aborted) {
    controller.abort(toAbortError(callerSignal.reason, 'A2A request aborted.'));
    return { controller, clearTimer, cleanup };
  }

  if (callerSignal) {
    callerSignal.addEventListener('abort', onCallerAbort, { once: true });
  }

  if (timeoutMs !== undefined && Number.isFinite(timeoutMs) && timeoutMs > 0) {
    timer = setTimeout(() => {
      timer = null;
      controller.abort(new DOMException(`A2A request timed out after ${timeoutMs}ms.`, 'TimeoutError'));
    }, timeoutMs);
    timer.unref?.();
  }

  return { controller, clearTimer, cleanup };
}

async function extractRequestBodyBuffer(
  input: Parameters<typeof fetch>[0],
  init: Parameters<typeof fetch>[1],
  method: string,
): Promise<Buffer | undefined> {
  if (method === 'GET' || method === 'HEAD') return undefined;
  const body = init?.body;
  if (body !== undefined && body !== null) {
    if (typeof body === 'string') return Buffer.from(body, 'utf8');
    if (Buffer.isBuffer(body)) return body;
    if (body instanceof Uint8Array) {
      return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
    }
    if (body instanceof ArrayBuffer) return Buffer.from(body);
    if (ArrayBuffer.isView(body)) {
      return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
    }
    if (body instanceof URLSearchParams) return Buffer.from(body.toString(), 'utf8');
    const ab = await new Response(body).arrayBuffer();
    return Buffer.from(ab);
  }
  if (input instanceof Request && input.body !== null) {
    const ab = await input.clone().arrayBuffer();
    return Buffer.from(ab);
  }
  return undefined;
}

function isRedirectStatus(status: number, hasLocation: boolean): boolean {
  if (status === 301 || status === 302 || status === 303 || status === 307 || status === 308) {
    return true;
  }
  return status >= 300 && status < 400 && hasLocation;
}

function incomingHeadersToWebHeaders(raw: IncomingHttpHeaders): Headers {
  const headers = new Headers();
  for (const [key, value] of Object.entries(raw)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const item of value) {
        headers.append(key, item);
      }
    } else {
      headers.set(key, value);
    }
  }
  return headers;
}

function attachPreFlushTlsPinCheck(
  req: ClientRequest,
  expectedFingerprintSha256: string,
  targetLabel: string,
): void {
  req.on('socket', (rawSock) => {
    const sock = rawSock as TLSSocket;
    if (sock.destroyed) return;
    sock.cork();
    let settled = false;

    const verifyAndRelease = () => {
      if (settled) return;
      settled = true;
      if (sock.destroyed) return;

      const peerCert =
        typeof sock.getPeerCertificate === 'function' ? sock.getPeerCertificate(false) : undefined;
      if (!peerCert || !peerCert.raw) {
        sock.destroy(
          new Error(`Remote peer "${targetLabel}" presented no TLS certificate for pin verification.`),
        );
        return;
      }
      const actualFp = new X509Certificate(peerCert.raw).fingerprint256
        .replace(/:/g, '')
        .toLowerCase();
      if (!timingSafeEqualStrings(actualFp, expectedFingerprintSha256)) {
        sock.destroy(
          new Error(
            `TLS certificate fingerprint mismatch for "${targetLabel}": expected ${expectedFingerprintSha256}, got ${actualFp}.`,
          ),
        );
        return;
      }
      sock.uncork();
    };

    if (sock.encrypted && !sock.connecting) {
      verifyAndRelease();
    } else {
      sock.prependOnceListener('secureConnect', verifyAndRelease);
      sock.once('close', () => {
        settled = true;
      });
    }
  });
}

function incomingMessageToReadableStream(
  res: IncomingMessage,
  onDone: () => void,
): ReadableStream<Uint8Array> {
  let closed = false;
  const finish = () => {
    if (closed) return;
    closed = true;
    onDone();
  };

  return new ReadableStream<Uint8Array>({
    start(controller) {
      res.on('data', (chunk: Buffer | string) => {
        if (closed) return;
        const bytes =
          typeof chunk === 'string'
            ? Buffer.from(chunk, 'utf8')
            : new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
        controller.enqueue(bytes);
        if (controller.desiredSize !== null && controller.desiredSize <= 0) {
          res.pause();
        }
      });
      res.once('end', () => {
        if (closed) return;
        finish();
        controller.close();
      });
      res.once('error', (err) => {
        if (closed) return;
        finish();
        controller.error(err);
      });
      res.once('close', () => {
        if (closed) return;
        finish();
        if (res.complete) {
          controller.close();
        } else {
          controller.error(new Error('A2A HTTPS response stream closed prematurely.'));
        }
      });
    },
    pull() {
      if (!closed && res.isPaused()) {
        res.resume();
      }
    },
    cancel() {
      finish();
      if (!res.destroyed) {
        res.destroy();
      }
    },
  });
}

function wrapStreamWithFinalize(
  source: ReadableStream<Uint8Array>,
  onFinalize: () => void,
): ReadableStream<Uint8Array> {
  const reader = source.getReader();
  let finalized = false;
  const finalize = () => {
    if (finalized) return;
    finalized = true;
    onFinalize();
  };
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done, value } = await reader.read();
        if (done) {
          finalize();
          controller.close();
          return;
        }
        controller.enqueue(value);
      } catch (err) {
        finalize();
        controller.error(err);
      }
    },
    async cancel(reason) {
      finalize();
      try {
        await reader.cancel(reason);
      } catch {
        // ignore cancel errors
      }
    },
  });
}

export interface GuardedA2aFetchOptions {
  readonly baseFetch?: typeof fetch | undefined;
  readonly allowInsecureLoopbackHttp?: boolean | undefined;
  readonly allowedHosts?: readonly string[] | undefined;
  readonly allowedOrigin?: string | undefined;
  readonly maxCardBytes?: number | undefined;
  readonly maxRpcBytes?: number | undefined;
  readonly maxSseEventBytes?: number | undefined;
  readonly timeoutMs?: number | undefined;
  readonly secretsToScrub?: readonly string[] | (() => readonly string[]) | undefined;
  readonly extraHeaders?: Readonly<Record<string, string>> | undefined;
  readonly certFingerprintSha256?: string | undefined;
  readonly caPem?: string | Buffer | undefined;
  readonly clientCertPem?: string | Buffer | undefined;
  readonly clientKeyPem?: string | Buffer | undefined;
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly minTlsVersion?: 'TLSv1.2' | 'TLSv1.3' | undefined;
  readonly targetHostId?: string | undefined;
  readonly popIdentity?: { readonly hostId: string; readonly privateKeyPem: string } | undefined;
  readonly lease?: CapabilityLease | undefined;
  readonly authProvider?:
    | (() => Promise<Readonly<Record<string, string>>> | Readonly<Record<string, string>>)
    | undefined;
}

/**
 * Creates a hardened `fetch` implementation for `@a2a-js/sdk` clients (`ClientFactory`,
 * `DefaultAgentCardResolver`, `JsonRpcTransportFactory`, `RestTransportFactory`) and
 * `A2aFleetClient`:
 * - Enforces SSRF URL validation, optional `allowedHosts` / `allowedOrigin`, and strict
 *   no-redirect handling (`redirect: 'error'` plus explicit 3xx rejection).
 * - Enforces raw UTF-8 byte caps (`maxCardBytes` / `maxRpcBytes` / `maxSseEventBytes`)
 *   via `Content-Length` pre-check and streaming `createUtf8ByteCappedStream`.
 * - When `certFingerprintSha256`, `caPem`, `clientCertPem`, `clientKeyPem`, or
 *   `tlsMode` (`'pinned-pop'` | `'mtls'`) is configured on `https:` (without `baseFetch`),
 *   uses `node:https` with `socket.cork()` TLS leaf SHA-256 fingerprint pinning BEFORE
 *   flushing HTTP request bytes, headers, or Ed25519 PoP signatures.
 * - Injects `A2A-Version: 1.0` if absent, optional `X-AG-Lease`, optional `authProvider`
 *   headers, and optional Ed25519 `ag-pop-v1` PoP headers.
 * - Scrubs configured secrets and `Authorization: Bearer ...` tokens from thrown errors.
 */
export function createGuardedA2aFetch(opts: GuardedA2aFetchOptions = {}): typeof fetch {
  const maxCardBytes = opts.maxCardBytes ?? DEFAULT_MAX_AGENT_CARD_BYTES;
  const maxRpcBytes = opts.maxRpcBytes ?? DEFAULT_MAX_A2A_JSON_RPC_BYTES;
  const maxSseEventBytes = opts.maxSseEventBytes ?? DEFAULT_MAX_SSE_EVENT_BYTES;
  const expectedFp = opts.certFingerprintSha256
    ? normalizeCertFingerprintSha256(opts.certFingerprintSha256)
    : undefined;

  if (opts.tlsMode === 'pinned-pop' && !expectedFp) {
    throw new Error('Security refusal: pinned-pop requires a valid 64-hex certFingerprintSha256.');
  }

  const getBaseSecrets = (): string[] => {
    const raw = typeof opts.secretsToScrub === 'function' ? opts.secretsToScrub() : opts.secretsToScrub;
    return raw ? [...raw] : [];
  };

  const guardedFetch = async (
    input: Parameters<typeof fetch>[0],
    init?: Parameters<typeof fetch>[1],
  ): Promise<Response> => {
    const requestSecrets = getBaseSecrets();
    let linked: ReturnType<typeof createLinkedAbortController> | null = null;
    let streamOwnsCleanup = false;

    try {
      const rawUrl =
        typeof input === 'string'
          ? input
          : input instanceof URL
            ? input.toString()
            : input.url;

      const parsedUrl = validateRemoteA2aUrl(rawUrl, {
        allowInsecureLoopbackHttp: opts.allowInsecureLoopbackHttp,
        allowedHosts: opts.allowedHosts,
      });

      if (opts.allowedOrigin !== undefined && parsedUrl.origin !== opts.allowedOrigin) {
        throw new Error(
          `SSRF protection rejected cross-origin A2A request (expected origin "${opts.allowedOrigin}", got "${parsedUrl.origin}").`,
        );
      }

      const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
      const bodyBuf = await extractRequestBodyBuffer(input, init, method);

      const headers = new Headers();
      if (opts.extraHeaders) {
        for (const [k, v] of Object.entries(opts.extraHeaders)) {
          headers.set(k, v);
        }
      }
      if (input instanceof Request) {
        input.headers.forEach((v, k) => headers.set(k, v));
      }
      if (init?.headers) {
        new Headers(init.headers).forEach((v, k) => headers.set(k, v));
      }

      if (opts.authProvider) {
        const dynamicHeaders = await opts.authProvider();
        for (const [k, v] of Object.entries(dynamicHeaders)) {
          headers.set(k, v);
          if (k.toLowerCase() === 'authorization' || k.toLowerCase().includes('token') || k.toLowerCase().includes('key')) {
            requestSecrets.push(v);
          }
        }
      }

      const existingAuth = headers.get('authorization');
      if (existingAuth) requestSecrets.push(existingAuth);

      if (!headers.has(A2A_VERSION_HEADER)) {
        headers.set(A2A_VERSION_HEADER, A2A_PROTOCOL_VERSION);
      }

      if (opts.lease) {
        headers.set('X-AG-Lease', Buffer.from(JSON.stringify(opts.lease), 'utf8').toString('base64url'));
      }

      if (opts.popIdentity) {
        if (method !== 'GET' && method !== 'POST' && method !== 'DELETE') {
          throw new Error(`Ed25519 PoP signing does not support HTTP method "${method}".`);
        }
        const popHeaders = signHttpPopHeaders({
          method: method as PopHttpMethod,
          pathAndQuery: `${parsedUrl.pathname}${parsedUrl.search}`,
          targetHostId: opts.targetHostId ?? parsedUrl.origin,
          peerHostId: opts.popIdentity.hostId,
          privateKeyPem: opts.popIdentity.privateKeyPem,
          ...(bodyBuf !== undefined ? { body: bodyBuf } : {}),
        });
        for (const [k, v] of Object.entries(popHeaders)) {
          headers.set(k, v);
        }
      }

      const callerSignal = init?.signal ?? (input instanceof Request ? input.signal : undefined);
      linked = createLinkedAbortController(callerSignal, opts.timeoutMs);
      if (linked.controller.signal.aborted) {
        throw toAbortError(linked.controller.signal.reason, 'A2A request aborted.');
      }

      const isAgentCard =
        parsedUrl.pathname === `/${AGENT_CARD_PATH}` ||
        parsedUrl.pathname.endsWith(`/${AGENT_CARD_PATH}`);
      const nonSseCap = isAgentCard ? maxCardBytes : maxRpcBytes;
      const nonSseLabel = isAgentCard ? 'A2A AgentCard response' : 'A2A response body';

      const useNodeHttps =
        !opts.baseFetch &&
        parsedUrl.protocol === 'https:' &&
        Boolean(
          expectedFp ||
            opts.caPem ||
            opts.clientCertPem ||
            opts.clientKeyPem ||
            opts.tlsMode === 'pinned-pop' ||
            opts.tlsMode === 'mtls',
        );

      let rawResponse: Response;
      if (useNodeHttps) {
        const activeLinked = linked;
        const headerObj: Record<string, string> = {};
        headers.forEach((v, k) => {
          headerObj[k] = v;
        });
        if (bodyBuf !== undefined && !headers.has('content-length')) {
          headerObj['content-length'] = String(bodyBuf.byteLength);
        }

        const rejectUnauthorized =
          opts.tlsMode === 'pinned-pop'
            ? false
            : opts.tlsMode === 'mtls'
              ? Boolean(opts.caPem) || !expectedFp
              : expectedFp && !opts.caPem && opts.tlsMode !== 'system-ca-pop'
                ? false
                : true;

        const reqOpts: https.RequestOptions = {
          hostname: parsedUrl.hostname.replace(/^\[|\]$/g, ''),
          port: parsedUrl.port ? Number.parseInt(parsedUrl.port, 10) : 443,
          path: `${parsedUrl.pathname}${parsedUrl.search}`,
          method,
          headers: headerObj,
          minVersion: opts.minTlsVersion ?? 'TLSv1.3',
          agent: false,
          rejectUnauthorized,
          ...(opts.caPem !== undefined ? { ca: opts.caPem } : {}),
          ...(opts.clientCertPem !== undefined ? { cert: opts.clientCertPem } : {}),
          ...(opts.clientKeyPem !== undefined ? { key: opts.clientKeyPem } : {}),
        };

        rawResponse = await new Promise<Response>((resolve, reject) => {
          let settled = false;
          const resolveOnce = (resp: Response) => {
            if (settled) return;
            settled = true;
            activeLinked.controller.signal.removeEventListener('abort', onAbortBeforeResponse);
            resolve(resp);
          };
          const rejectOnce = (err: unknown) => {
            if (settled) return;
            settled = true;
            activeLinked.controller.signal.removeEventListener('abort', onAbortBeforeResponse);
            reject(err);
          };

          const req = https.request(reqOpts, (res) => {
            const status = res.statusCode ?? 0;
            const hasLocation = res.headers.location !== undefined;
            if (isRedirectStatus(status, hasLocation)) {
              res.destroy();
              rejectOnce(new Error(`A2A request rejected HTTP redirect (${status}).`));
              return;
            }
            if (status < 200 || status > 599) {
              res.destroy();
              rejectOnce(new Error(`A2A request received unsupported HTTP status (${status}).`));
              return;
            }

            const webHeaders = incomingHeadersToWebHeaders(res.headers);
            const isNullBody = status === 204 || status === 205 || status === 304 || method === 'HEAD';
            if (isNullBody) {
              res.resume();
              resolveOnce(
                new Response(null, {
                  status,
                  statusText: res.statusMessage ?? '',
                  headers: webHeaders,
                }),
              );
              return;
            }

            const onAbortDuringBody = () => {
              if (!res.destroyed) {
                res.destroy(toAbortError(activeLinked.controller.signal.reason, 'A2A request aborted.'));
              }
            };
            activeLinked.controller.signal.addEventListener('abort', onAbortDuringBody, { once: true });

            const bodyStream = incomingMessageToReadableStream(res, () => {
              activeLinked.controller.signal.removeEventListener('abort', onAbortDuringBody);
              activeLinked.cleanup();
            });
            streamOwnsCleanup = true;

            resolveOnce(
              new Response(bodyStream, {
                status,
                statusText: res.statusMessage ?? '',
                headers: webHeaders,
              }),
            );
          });

          if (expectedFp) {
            attachPreFlushTlsPinCheck(req, expectedFp, opts.targetHostId ?? parsedUrl.host);
          }

          const onAbortBeforeResponse = () => {
            const abortErr = toAbortError(activeLinked.controller.signal.reason, 'A2A request aborted.');
            req.destroy(abortErr);
            rejectOnce(abortErr);
          };
          activeLinked.controller.signal.addEventListener('abort', onAbortBeforeResponse, {
            once: true,
          });

          req.on('error', (err) => rejectOnce(err));
          if (bodyBuf !== undefined) {
            req.end(bodyBuf);
          } else {
            req.end();
          }
        });
      } else {
        const fetchFn = opts.baseFetch ?? globalThis.fetch;
        rawResponse = await fetchFn(parsedUrl.toString(), {
          method,
          headers,
          redirect: 'error',
          signal: linked.controller.signal,
          ...(bodyBuf !== undefined ? { body: new Uint8Array(bodyBuf) } : {}),
        });

        if (isRedirectStatus(rawResponse.status, rawResponse.headers.has('location'))) {
          await rawResponse.body?.cancel().catch(() => {
            // ignore cancel error
          });
          throw new Error(`A2A request rejected HTTP redirect (${rawResponse.status}).`);
        }
      }

      const contentType = (rawResponse.headers.get('content-type') ?? '').toLowerCase();
      const isSse = contentType.includes('text/event-stream');

      if (isSse) {
        // Do not let an initial connect/header timeout abort an open long-running SSE stream.
        linked.clearTimer();
        if (!rawResponse.body) {
          return rawResponse;
        }
        const activeLinked = linked;
        const capped = createUtf8ByteCappedStream(
          rawResponse.body,
          maxSseEventBytes,
          'sse-event',
          'A2A SSE event',
        );
        const wrapped = wrapStreamWithFinalize(capped, () => activeLinked.cleanup());
        streamOwnsCleanup = true;
        return new Response(wrapped, {
          status: rawResponse.status,
          statusText: rawResponse.statusText,
          headers: rawResponse.headers,
        });
      }

      const contentLengthHeader = rawResponse.headers.get('content-length');
      if (contentLengthHeader !== null) {
        const parsedLen = Number(contentLengthHeader.trim());
        if (Number.isFinite(parsedLen) && parsedLen > nonSseCap) {
          await rawResponse.body?.cancel().catch(() => {
            // ignore cancel error
          });
          throw new Error(`${nonSseLabel} exceeds maximum allowed size of ${nonSseCap} bytes.`);
        }
      }

      if (!rawResponse.body) {
        return rawResponse;
      }

      const activeLinked = linked;
      const capped = createUtf8ByteCappedStream(rawResponse.body, nonSseCap, 'total', nonSseLabel);
      const wrapped = wrapStreamWithFinalize(capped, () => activeLinked.cleanup());
      streamOwnsCleanup = true;
      return new Response(wrapped, {
        status: rawResponse.status,
        statusText: rawResponse.statusText,
        headers: rawResponse.headers,
      });
    } catch (err) {
      throw scrubError(err, requestSecrets);
    } finally {
      if (linked && !streamOwnsCleanup) {
        linked.cleanup();
      }
    }
  };

  return guardedFetch as typeof fetch;
}

// ---------------------------------------------------------------------------
// OAuth2 Client Credentials Provider (with Expiry Margin & Scrubbing)
// ---------------------------------------------------------------------------

const DEFAULT_OAUTH2_EXPIRY_MARGIN_MS = 30_000;
const DEFAULT_OAUTH2_TTL_SEC = 300;
const MAX_OAUTH2_TOKEN_RESPONSE_BYTES = 64 * 1024;

export function createOAuth2ClientCredentialsProvider(
  cfg: A2aOAuth2Config,
  guardedFetch: typeof fetch,
  env: NodeJS.ProcessEnv = process.env,
): () => Promise<Record<string, string>> {
  let cached: { readonly accessToken: string; readonly expiresAtMs: number } | null = null;
  let inFlight: Promise<string> | null = null;

  const fetchToken = async (): Promise<string> => {
    const clientId = env[cfg.clientIdEnvVar]?.trim() ?? '';
    const clientSecret = env[cfg.clientSecretEnvVar]?.trim() ?? '';
    if (!clientId) {
      throw new Error(`Required OAuth2 client ID env var "${cfg.clientIdEnvVar}" is not set.`);
    }
    if (!clientSecret) {
      throw new Error(
        `Required OAuth2 client secret env var "${cfg.clientSecretEnvVar}" is not set.`,
      );
    }
    if (/[\r\n]/.test(clientId) || /[\r\n]/.test(clientSecret)) {
      throw new Error('OAuth2 client credentials contain invalid newline characters.');
    }

    const secrets = [clientSecret];
    try {
      const tokenUrl = validateRemoteA2aUrl(cfg.tokenUrl, {
        allowInsecureLoopbackHttp: cfg.allowHttpLocalhost ?? false,
      });
      const form = new URLSearchParams();
      form.set('grant_type', 'client_credentials');
      form.set('client_id', clientId);
      form.set('client_secret', clientSecret);
      if (cfg.scopes && cfg.scopes.length > 0) {
        form.set('scope', cfg.scopes.join(' '));
      }
      if (cfg.audience) {
        form.set('audience', cfg.audience);
      }

      const res = await guardedFetch(tokenUrl.toString(), {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          accept: 'application/json',
        },
        body: form.toString(),
      });

      const bodyBytes = new Uint8Array(await res.arrayBuffer());
      if (bodyBytes.byteLength > MAX_OAUTH2_TOKEN_RESPONSE_BYTES) {
        throw new Error(
          `OAuth2 token response exceeds maximum allowed size of ${MAX_OAUTH2_TOKEN_RESPONSE_BYTES} bytes.`,
        );
      }
      const bodyText = new TextDecoder('utf-8').decode(bodyBytes);

      if (!res.ok) {
        throw new Error(
          `OAuth2 token endpoint returned HTTP ${res.status}: ${bodyText.slice(0, 512)}`,
        );
      }

      const parsed = JSON.parse(bodyText) as unknown;
      if (!isPlainRecord(parsed) || typeof parsed['access_token'] !== 'string') {
        throw new Error('OAuth2 token response missing string "access_token".');
      }
      const accessToken = parsed['access_token'].trim();
      if (!accessToken || /[\r\n]/.test(accessToken)) {
        throw new Error('OAuth2 token response returned empty or malformed "access_token".');
      }
      secrets.push(accessToken);

      const rawExpiresIn = parsed['expires_in'];
      const expiresInSec =
        typeof rawExpiresIn === 'number' && Number.isFinite(rawExpiresIn) && rawExpiresIn >= 1
          ? Math.floor(rawExpiresIn)
          : DEFAULT_OAUTH2_TTL_SEC;
      const ttlMs = expiresInSec * 1000;
      const marginMs = Math.min(DEFAULT_OAUTH2_EXPIRY_MARGIN_MS, Math.floor(ttlMs / 2));
      cached = {
        accessToken,
        expiresAtMs: Date.now() + Math.max(1000, ttlMs - marginMs),
      };
      return accessToken;
    } catch (err) {
      throw scrubError(err, secrets);
    }
  };

  return async (): Promise<Record<string, string>> => {
    if (cached && Date.now() < cached.expiresAtMs) {
      return { Authorization: `Bearer ${cached.accessToken}` };
    }
    if (!inFlight) {
      inFlight = fetchToken().finally(() => {
        inFlight = null;
      });
    }
    const token = await inFlight;
    return { Authorization: `Bearer ${token}` };
  };
}

// ---------------------------------------------------------------------------
// Small A2A v1.0 Part / Message Helpers
// ---------------------------------------------------------------------------

export function ensureA2aPartText(text: string): Part {
  return {
    content: { $case: 'text', value: text },
    metadata: undefined,
    filename: '',
    mediaType: 'text/plain',
  };
}

export function extractTextFromA2aParts(parts: readonly Part[] | undefined): string {
  if (!parts || parts.length === 0) return '';
  const chunks: string[] = [];
  for (const part of parts) {
    if (part.content?.$case === 'text' && part.content.value.length > 0) {
      chunks.push(part.content.value);
    }
  }
  return chunks.join('\n').trim();
}

export function extractTextFromA2aMessage(message: Message | undefined): string {
  return extractTextFromA2aParts(message?.parts);
}
