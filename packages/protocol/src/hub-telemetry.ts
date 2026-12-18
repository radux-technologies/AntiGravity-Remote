import { z } from 'zod';
import {
  A2A_PROTOCOL_VERSION_RE,
  A2aSupportedInterfaceSchema,
  AgentControlPolicySchema,
  KnownHostEntrySchema,
  TransportKindSchema,
  UpdateChannelSchema,
} from './schemas.js';

// ---------------------------------------------------------------------------
// Shared Constants (v8.0.0 Hub Telemetry, Sync & Remote Hub)
// ---------------------------------------------------------------------------

export const HUB_SYNC_MAX_CIPHERTEXT_BYTES = 512 * 1024; // 512 KiB
export const HUB_SYNC_MAX_WRAPPED_KEYS = 64;
export const HUB_METRICS_BUCKET_MS = 300_000 as const; // 5 minutes
export const HUB_METRICS_MAX_BUCKETS = 4032; // 14 days * 288 buckets/day

const NonEmptyId = z.string().min(1).max(128);
const IsoTimestamp = z.string().min(10).max(64);
const NonNegInt = z.number().int().nonnegative();
const NonNegNum = z.number().nonnegative();

// ---------------------------------------------------------------------------
// Peer Local Hub Status & Desktop Bookmarks
// ---------------------------------------------------------------------------

export const PeerLocalHubStatusSchema = z
  .object({
    running: z.boolean(),
    pid: z.number().int().positive().optional(),
    version: z.string().min(1).max(64).optional(),
    startedAtMs: NonNegInt.optional(),
    uptimeSec: NonNegNum.optional(),
    autoRolloutFleet: z.boolean().optional(),
    syncEnabled: z.boolean().optional(),
    syncRevision: NonNegInt.optional(),
  })
  .strict();

export const DesktopBookmarkRecordSchema = z
  .object({
    key: z.string().min(1).max(256),
    conversationId: z.string().min(1).max(256),
    title: z.string().min(1).max(200),
    createdAt: IsoTimestamp,
    updatedAt: IsoTimestamp,
  })
  .strict();

// ---------------------------------------------------------------------------
// Relay Internal Status (`GET /internal/status`)
// ---------------------------------------------------------------------------

export const RelayInternalCountersSchema = z
  .object({
    framesRelayed: NonNegInt,
    bytesRelayed: NonNegInt,
    hostConnects: NonNegInt,
    callerConnects: NonNegInt,
    ticketRejects: NonNegInt,
    ticketReplays: NonNegInt,
    authErrors: NonNegInt,
  })
  .strict();
export type RelayInternalCounters = z.infer<typeof RelayInternalCountersSchema>;

export const RelayInternalHostStatusSchema = z
  .object({
    hostId: NonEmptyId,
    connectedAtMs: NonNegInt,
    lastActivityAtMs: NonNegInt,
    callerCount: NonNegInt,
    framesRelayed: NonNegInt,
    bytesRelayed: NonNegInt,
  })
  .strict();
export type RelayInternalHostStatus = z.infer<typeof RelayInternalHostStatusSchema>;

export const RelayInternalStatusSchema = z
  .object({
    ok: z.literal(true),
    service: z.string().min(1).max(128),
    channel: z.string().min(1).max(64),
    version: z.string().min(1).max(64),
    relayOrigin: z.string().min(1).max(512),
    uptimeSec: NonNegNum,
    startedAtMs: NonNegInt,
    memoryRssBytes: NonNegInt,
    heapUsedBytes: NonNegInt,
    maxCallersPerHost: NonNegInt,
    counters: RelayInternalCountersSchema,
    hosts: z.array(RelayInternalHostStatusSchema),
    swarmSocketsByScope: z.record(z.string().min(1).max(128), NonNegInt),
    activeHosts: NonNegInt,
    activeCallers: NonNegInt,
    activeSwarmSockets: NonNegInt,
    timestamp: z.union([IsoTimestamp, NonNegInt]),
  })
  .strict();
export type RelayInternalStatus = z.infer<typeof RelayInternalStatusSchema>;

// ---------------------------------------------------------------------------
// Remote Hub (AuthBroker) Status (`GET /v1/status`)
// ---------------------------------------------------------------------------

export const RemoteHubBrokerInfoSchema = z
  .object({
    service: z.string().min(1).max(128),
    channel: z.string().min(1).max(64),
    version: z.string().min(1).max(64),
    activeKeyId: z.string().min(1).max(128),
    relayOrigin: z.string().min(1).max(512),
    uptimeSec: NonNegNum,
    startedAtMs: NonNegInt,
    memoryRssBytes: NonNegInt,
    allowedEmails: z.array(z.string().max(320)),
    allowedDomains: z.array(z.string().max(255)),
    timestamp: z.union([IsoTimestamp, NonNegInt]),
  })
  .strict();
export type RemoteHubBrokerInfo = z.infer<typeof RemoteHubBrokerInfoSchema>;

export const RemoteHubJwksKeySchema = z
  .object({
    kid: z.string().min(1).max(128),
    kty: z.string().min(1).max(32),
    crv: z.string().min(1).max(32),
    active: z.boolean(),
    status: z.enum(['active', 'retiring']).optional(),
  })
  .strict();
export type RemoteHubJwksKey = z.infer<typeof RemoteHubJwksKeySchema>;

export const RemoteHubCountsSchema = z
  .object({
    registeredHosts: NonNegInt,
    onlineHosts: NonNegInt,
    staleHosts: NonNegInt,
    attestedDevices: NonNegInt,
    swarmRegistry: NonNegInt,
    swarmBoards: NonNegInt,
    revocations: NonNegInt,
    pendingOauthSessions: NonNegInt,
  })
  .strict();
export type RemoteHubCounts = z.infer<typeof RemoteHubCountsSchema>;

export const RemoteHubHostEntrySchema = z
  .object({
    hostId: NonEmptyId,
    label: z.string().max(128).optional(),
    ownerEmail: z.string().max(320).optional(),
    lastSeenAtMs: NonNegInt,
    online: z.boolean(),
    connectedAtMs: NonNegInt.optional(),
    callerCount: NonNegInt.optional(),
    supportedInterfaces: z.array(A2aSupportedInterfaceSchema).max(16).optional(),
    a2aVersion: z.string().regex(A2A_PROTOCOL_VERSION_RE).optional(),
    version: z.string().min(1).max(64).optional(),
  })
  .strict();
export type RemoteHubHostEntry = z.infer<typeof RemoteHubHostEntrySchema>;

export const RemoteHubRelayErrorSchema = z
  .object({
    ok: z.literal(false),
    error: z.string().min(1).max(1024),
  })
  .strict();

export const RemoteHubRelayStatusSchema = z.union([
  RelayInternalStatusSchema,
  RemoteHubRelayErrorSchema,
]);
export type RemoteHubRelayStatus = z.infer<typeof RemoteHubRelayStatusSchema>;

export const RemoteHubStatusSchema = z
  .object({
    ok: z.literal(true),
    broker: RemoteHubBrokerInfoSchema,
    jwksKeys: z.array(RemoteHubJwksKeySchema),
    counts: RemoteHubCountsSchema,
    hosts: z.array(RemoteHubHostEntrySchema),
    relay: RemoteHubRelayStatusSchema,
    headscaleConfigured: z.boolean(),
    headscaleUrl: z.string().min(1).max(512).optional(),
  })
  .strict();
export type RemoteHubStatus = z.infer<typeof RemoteHubStatusSchema>;

// ---------------------------------------------------------------------------
// E2EE Cross-Device Hub State Sync (`GET/PUT /v1/hub-state`)
// ---------------------------------------------------------------------------

/**
 * Opaque E2EE envelope stored on the AuthBroker.
 * Each entry in `wrappedKeys` maps a recipient `hostId` to a base64url-encoded
 * serialized `WrappedSwarmBoardKey` (X25519-HKDF-SHA256-AES-256-GCM wrapped DEK).
 */
export const HubSyncEnvelopeSchema = z
  .object({
    alg: z.string().min(1).max(64),
    ivB64u: z.string().min(12).max(64),
    ciphertextB64u: z.string().min(1).max(Math.ceil((HUB_SYNC_MAX_CIPHERTEXT_BYTES * 4) / 3) + 64),
    wrappedKeys: z
      .record(z.string().min(1).max(128), z.string().min(1).max(2048))
      .refine((rec) => Object.keys(rec).length <= HUB_SYNC_MAX_WRAPPED_KEYS, {
        message: `wrappedKeys may contain at most ${HUB_SYNC_MAX_WRAPPED_KEYS} entries.`,
      }),
    aad: z.string().max(1024).optional(),
  })
  .strict();
export type HubSyncEnvelope = z.infer<typeof HubSyncEnvelopeSchema>;

export const HubStateUpdateConfigSchema = z
  .object({
    channel: UpdateChannelSchema.optional(),
    autoCheck: z.boolean().optional(),
    checkIntervalHours: z.number().min(1).max(720).optional(),
    autoApply: z.boolean().optional(),
    autoRolloutFleet: z.boolean().optional(),
  })
  .loose();
export type HubStateUpdateConfig = z.infer<typeof HubStateUpdateConfigSchema>;

export const HubStateSharedConfigSchema = z
  .object({
    defaultBrokerUrl: z.string().min(1).max(512).optional(),
    defaultTransportOrder: z.array(TransportKindSchema).min(1).max(8).optional(),
    autoRolloutHubId: NonEmptyId.optional(),
    agentControlPolicy: AgentControlPolicySchema.optional(),
    updateConfig: HubStateUpdateConfigSchema.optional(),
  })
  .strict();
export type HubStateSharedConfig = z.infer<typeof HubStateSharedConfigSchema>;

export const HubStatePayloadSchema = z
  .object({
    version: z.literal(1),
    updatedAtMs: NonNegInt,
    updatedByHostId: NonEmptyId,
    knownHosts: z.array(KnownHostEntrySchema),
    desktopBookmarks: z.array(DesktopBookmarkRecordSchema),
    sharedConfig: HubStateSharedConfigSchema,
    tombstones: z.record(z.string().min(1).max(256), NonNegInt),
  })
  .strict();
export type HubStatePayload = z.infer<typeof HubStatePayloadSchema>;

export const HubStateGetResponseSchema = z.discriminatedUnion('exists', [
  z
    .object({
      exists: z.literal(false),
      revision: z.literal(0),
    })
    .strict(),
  z
    .object({
      exists: z.literal(true),
      revision: z.number().int().positive(),
      updatedAtMs: NonNegInt,
      updatedByHostId: NonEmptyId,
      envelope: HubSyncEnvelopeSchema,
    })
    .strict(),
]);
export type HubStateGetResponse = z.infer<typeof HubStateGetResponseSchema>;

export const HubStatePutRequestSchema = z
  .object({
    expectedRevision: NonNegInt,
    updatedByHostId: NonEmptyId,
    envelope: HubSyncEnvelopeSchema,
  })
  .strict();
export type HubStatePutRequest = z.infer<typeof HubStatePutRequestSchema>;

export const HubStatePutResponseSchema = z
  .object({
    ok: z.literal(true),
    revision: z.number().int().positive(),
    updatedAtMs: NonNegInt,
  })
  .strict();
export type HubStatePutResponse = z.infer<typeof HubStatePutResponseSchema>;

export const HubStateConflictResponseSchema = z
  .object({
    ok: z.literal(false),
    error: z.literal('HUB_STATE_CONFLICT'),
    currentRevision: NonNegInt,
    updatedAtMs: NonNegInt,
    updatedByHostId: NonEmptyId,
    envelope: HubSyncEnvelopeSchema,
  })
  .strict();
export type HubStateConflictResponse = z.infer<typeof HubStateConflictResponseSchema>;

// ---------------------------------------------------------------------------
// 5-Minute Time-Series Metrics (`POST/GET /v1/metrics`)
// ---------------------------------------------------------------------------

export const HubMetricsRangeSchema = z.enum(['1h', '24h', '7d', '14d']);
export type HubMetricsRange = z.infer<typeof HubMetricsRangeSchema>;

export const HubMetricsSourceKindSchema = z.enum(['local_hub', 'relay']);
export type HubMetricsSourceKind = z.infer<typeof HubMetricsSourceKindSchema>;

export const HubMetricsValuesSchema = z
  .object({
    ipcRequests: NonNegInt.optional(),
    ipcErrors: NonNegInt.optional(),
    rpcLatencyAvgMs: NonNegNum.optional(),
    rpcLatencyP95Ms: NonNegNum.optional(),
    relayRttAvgMs: NonNegNum.optional(),
    directRttAvgMs: NonNegNum.optional(),
    transportFailovers: NonNegInt.optional(),
    sessionsCreated: NonNegInt.optional(),
    sessionsCompleted: NonNegInt.optional(),
    sessionsFailed: NonNegInt.optional(),
    framesRelayed: NonNegInt.optional(),
    bytesRelayed: NonNegInt.optional(),
    ticketRejects: NonNegInt.optional(),
    activeHosts: NonNegInt.optional(),
    activeCallers: NonNegInt.optional(),
    activeSwarmSockets: NonNegInt.optional(),
    eventCount: NonNegInt.optional(),
    memoryRssBytes: NonNegInt.optional(),
  })
  .strict();
export type HubMetricsValues = z.infer<typeof HubMetricsValuesSchema>;

export const HubMetricsBucketSchema = z
  .object({
    sourceKind: HubMetricsSourceKindSchema,
    sourceId: NonEmptyId,
    bucketStartMs: NonNegInt,
    metrics: HubMetricsValuesSchema,
  })
  .strict();
export type HubMetricsBucket = z.infer<typeof HubMetricsBucketSchema>;

export const HubMetricsPostRequestSchema = z
  .object({
    sourceKind: HubMetricsSourceKindSchema.optional(),
    sourceId: NonEmptyId.optional(),
    bucketStartMs: NonNegInt.optional(),
    metrics: HubMetricsValuesSchema.optional(),
    buckets: z.array(HubMetricsBucketSchema).min(1).max(288).optional(),
  })
  .refine(
    (v) =>
      (v.buckets !== undefined && v.buckets.length > 0) ||
      (v.sourceKind !== undefined &&
        v.sourceId !== undefined &&
        v.bucketStartMs !== undefined &&
        v.metrics !== undefined),
    { message: 'Provide either `buckets` or a single bucket (`sourceKind`, `sourceId`, `bucketStartMs`, `metrics`).' },
  );
export type HubMetricsPostRequest = z.infer<typeof HubMetricsPostRequestSchema>;

export const HubMetricsQueryResponseSchema = z
  .object({
    ok: z.literal(true),
    range: HubMetricsRangeSchema,
    bucketMs: z.literal(HUB_METRICS_BUCKET_MS),
    buckets: z.array(HubMetricsBucketSchema).max(HUB_METRICS_MAX_BUCKETS),
  })
  .strict();
export type HubMetricsQueryResponse = z.infer<typeof HubMetricsQueryResponseSchema>;

// ---------------------------------------------------------------------------
// Headscale Admin Proxy (`GET /v1/headscale/overview` & actions)
// ---------------------------------------------------------------------------

export const HeadscaleUserSchema = z
  .object({
    id: z.union([z.string(), z.number()]).optional(),
    name: z.string(),
    createdAt: z.string().optional(),
    displayName: z.string().optional(),
    email: z.string().optional(),
  })
  .loose();
export type HeadscaleUser = z.infer<typeof HeadscaleUserSchema>;

export const HeadscaleNodeSchema = z
  .object({
    id: z.union([z.string(), z.number()]),
    name: z.string(),
    givenName: z.string().optional(),
    ipAddresses: z.array(z.string()).optional(),
    user: HeadscaleUserSchema.optional(),
    online: z.boolean().optional(),
    lastSeen: z.string().nullable().optional(),
    expiry: z.string().nullable().optional(),
    createdAt: z.string().optional(),
    forcedTags: z.array(z.string()).optional(),
    validTags: z.array(z.string()).optional(),
    approvedRoutes: z.array(z.string()).optional(),
    availableRoutes: z.array(z.string()).optional(),
  })
  .loose();
export type HeadscaleNode = z.infer<typeof HeadscaleNodeSchema>;

export const HeadscaleRouteSchema = z
  .object({
    id: z.union([z.string(), z.number()]),
    prefix: z.string(),
    advertised: z.boolean().optional(),
    enabled: z.boolean().optional(),
    isPrimary: z.boolean().optional(),
    node: HeadscaleNodeSchema.optional(),
  })
  .loose();
export type HeadscaleRoute = z.infer<typeof HeadscaleRouteSchema>;

export const HeadscalePreauthKeySummarySchema = z
  .object({
    id: z.union([z.string(), z.number()]).optional(),
    user: z.union([z.string(), HeadscaleUserSchema]).optional(),
    reusable: z.boolean().optional(),
    ephemeral: z.boolean().optional(),
    used: z.boolean().optional(),
    expiration: z.string().nullable().optional(),
    createdAt: z.string().optional(),
    aclTags: z.array(z.string()).optional(),
    prefix: z.string().optional(),
  })
  .loose();
export type HeadscalePreauthKeySummary = z.infer<typeof HeadscalePreauthKeySummarySchema>;

export const HeadscaleApiKeySummarySchema = z
  .object({
    id: z.union([z.string(), z.number()]).optional(),
    prefix: z.string().optional(),
    expiration: z.string().nullable().optional(),
    createdAt: z.string().optional(),
    lastSeen: z.string().nullable().optional(),
  })
  .loose();
export type HeadscaleApiKeySummary = z.infer<typeof HeadscaleApiKeySummarySchema>;

export const HeadscaleOverviewSchema = z.union([
  z
    .object({
      ok: z.literal(true),
      configured: z.literal(true),
      headscaleUrl: z.string().min(1).max(512),
      healthy: z.boolean(),
      nodes: z.array(HeadscaleNodeSchema),
      users: z.array(HeadscaleUserSchema),
      routes: z.array(HeadscaleRouteSchema),
      preauthKeys: z.array(HeadscalePreauthKeySummarySchema),
      apiKeys: z.array(HeadscaleApiKeySummarySchema),
      policy: z.unknown().optional(),
      error: z.string().optional(),
    })
    .loose(),
  z
    .object({
      ok: z.literal(true),
      configured: z.literal(false),
    })
    .strict(),
]);
export type HeadscaleOverview = z.infer<typeof HeadscaleOverviewSchema>;

export const HeadscaleNodeActionRequestSchema = z
  .object({
    nodeId: z.string().regex(/^[0-9]{1,32}$/),
  })
  .strict();
export type HeadscaleNodeActionRequest = z.infer<typeof HeadscaleNodeActionRequestSchema>;

export const HeadscaleRouteActionRequestSchema = z
  .object({
    routeId: z.string().regex(/^[0-9]{1,32}$/),
    enabled: z.boolean(),
  })
  .strict();
export type HeadscaleRouteActionRequest = z.infer<typeof HeadscaleRouteActionRequestSchema>;

export const HeadscaleCreatePreauthKeyRequestSchema = z
  .object({
    user: z.string().min(1).max(128),
    reusable: z.boolean().optional(),
    ephemeral: z.boolean().optional(),
    expiration: IsoTimestamp.optional(),
    ttlSec: z.number().int().min(60).max(90 * 24 * 3600).optional(),
    aclTags: z.array(z.string().min(1).max(64)).max(16).optional(),
  })
  .strict();
export type HeadscaleCreatePreauthKeyRequest = z.infer<typeof HeadscaleCreatePreauthKeyRequestSchema>;

export const HeadscaleCreatePreauthKeyResponseSchema = z
  .object({
    ok: z.literal(true),
    key: z.string().min(1).max(512),
    preauthKey: HeadscalePreauthKeySummarySchema.optional(),
  })
  .loose();
export type HeadscaleCreatePreauthKeyResponse = z.infer<typeof HeadscaleCreatePreauthKeyResponseSchema>;

export const HeadscaleExpirePreauthKeyRequestSchema = z
  .object({
    user: z.string().min(1).max(128),
    key: z.string().min(1).max(512).optional(),
    prefix: z.string().min(1).max(64).optional(),
  })
  .refine((v) => v.key !== undefined || v.prefix !== undefined, {
    message: 'Either `key` or `prefix` is required.',
  });
export type HeadscaleExpirePreauthKeyRequest = z.infer<typeof HeadscaleExpirePreauthKeyRequestSchema>;

// ---------------------------------------------------------------------------
// Remote Hub Admin Action Payloads
// ---------------------------------------------------------------------------

export const RelayDisconnectRequestSchema = z
  .object({
    hostId: NonEmptyId,
    role: z.enum(['host', 'caller', 'all']).optional(),
    connIdHex: z.string().regex(/^[a-fA-F0-9]{32}$/).optional(),
    revoked: z.boolean().optional(),
  })
  .strict();
export type RelayDisconnectRequest = z.infer<typeof RelayDisconnectRequestSchema>;

export const RemoveRevocationRequestSchema = z
  .object({
    deviceHostId: NonEmptyId,
  })
  .strict();
export type RemoveRevocationRequest = z.infer<typeof RemoveRevocationRequestSchema>;

export const PruneSwarmRequestSchema = z
  .object({
    swarmId: NonEmptyId,
  })
  .strict();
export type PruneSwarmRequest = z.infer<typeof PruneSwarmRequestSchema>;

// ---------------------------------------------------------------------------
// Local Hub Status & Diagnostics
// ---------------------------------------------------------------------------

export const LocalHubSyncStatusSchema = z
  .object({
    enabled: z.boolean(),
    revision: NonNegInt,
    lastSyncedAtMs: NonNegInt.optional(),
    lastError: z.string().max(1024).optional(),
    conflict: z.boolean().optional(),
    brokerUrl: z.string().max(512).optional(),
  })
  .strict();
export type LocalHubSyncStatus = z.infer<typeof LocalHubSyncStatusSchema>;

export const LocalHubInMemoryCountsSchema = z
  .object({
    hosts: NonNegInt,
    sessions: NonNegInt,
    pendingApprovals: NonNegInt,
    swarms: NonNegInt,
    events: NonNegInt.optional(),
  })
  .strict();
export type LocalHubInMemoryCounts = z.infer<typeof LocalHubInMemoryCountsSchema>;

export const LocalHubStatusSchema = z
  .object({
    pid: z.number().int().positive(),
    uptimeSec: NonNegNum,
    startedAtMs: NonNegInt,
    version: z.string().min(1).max(64),
    nodeVersion: z.string().min(1).max(64),
    memoryRssBytes: NonNegInt,
    heapUsedBytes: NonNegInt,
    pipePath: z.string().min(1).max(1024),
    connectedIpcClients: NonNegInt,
    ipcClientsByKind: z.record(z.string().min(1).max(64), NonNegInt),
    sseSubscribers: NonNegInt,
    activeAdapters: NonNegInt,
    inMemoryCounts: LocalHubInMemoryCountsSchema,
    localDaemonAttached: z.boolean(),
    localDaemonError: z.string().max(1024).optional(),
    syncStatus: LocalHubSyncStatusSchema,
    autoRolloutFleet: z.boolean(),
    agentControlPolicy: AgentControlPolicySchema,
  })
  .strict();
export type LocalHubStatus = z.infer<typeof LocalHubStatusSchema>;

export const LocalHubDiagnosticsSchema = LocalHubStatusSchema;
export type LocalHubDiagnostics = LocalHubStatus;
