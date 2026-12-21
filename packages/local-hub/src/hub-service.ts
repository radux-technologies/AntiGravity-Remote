import { createPublicKey, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, statSync, watch, type FSWatcher } from 'node:fs';
import { arch as osArch, cpus as osCpus, freemem as osFreemem, platform as osPlatform, totalmem as osTotalmem } from 'node:os';
import { dirname, join } from 'node:path';
import {
  canonicalJson,
  ControlApprovalActorSchema,
  createAutoEnrolledLease,
  createCapabilityLease,
  DaemonConfigPatchSchema,
  DaemonConfigUpdateParamsSchema,
  decodeDelegationToken,
  decodePairingToken,
  DEFAULT_ALLOWED_DRIVERS,
  DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC,
  DEFAULT_HOST_DRIVER,
  DEFAULT_MAX_NDJSON_LINE_BYTES,
  DEFAULT_MCP_SNAPSHOT_BYTES,
  DEFAULT_TRANSPORT_ORDER,
  DEFAULT_WAIT_EVENT_TYPES,
  deriveHostId,
  deriveIpcEndpointPath,
  deriveSasVerificationCode,
  discoverHosts,
  DriverProfileIdSchema,
  GOOGLE_OIDC_ISSUER,
  GoogleOidcBrokerAttestationSchema,
  HostCardSchema,
  HostDriversListResultSchema,
  HostPolicyPatchSchema,
  HostPolicySchema,
  HostPolicyUpdateParamsSchema,
  HostReloadOrRestartParamsSchema,
  HUB_METRICS_BUCKET_MS,
  HubMetricsRangeSchema,
  HumanApprovalActorSchema,
  isAllowedSwarmBoardEndpointUrl,
  isLoopbackOrigin,
  isProcessAlive,
  LandingModeSchema,
  listBrokerSwarms,
  MAX_DELEGATION_DEPTH,
  MAX_FINITE_LEASE_TTL_SEC,
  normalizeAgentControlPolicy,
  normalizeBrokerOrigin,
  normalizeSasDigits,
  PERMISSION_MODE_RANK,
  pollBrokerAuth,
  publishSwarmRegistryEntry,
  registerHost,
  revokeDevice,
  SelectableDriverKindSchema,
  SessionControlUpdateSchema,
  sha256Hex,
  signApprovalDecision,
  startBrokerAuth,
  SwarmBoardClient,
  SwarmRegistryEntrySchema,
  SwarmSessionContextSchema,
  TransportKindSchema,
  truncateSnapshot,
  UNTRUSTED_REMOTE_NOTICE,
  unwrapSwarmBoardKey,
  validateRemoteSsrfUrl,
  verifyCapabilityLease,
  verifyFleetAgentCard,
  verifyPairingToken,
  verifySignedDelegationToken,
  wrapSwarmBoardKeyForRecipient,
  writeFileAtomic,
  type A2aProtocolBinding,
  type A2aSupportedInterface,
  type ApplyUpdateResult,
  type ApprovalActor,
  type ApprovalRequest,
  type AuditLogEntry,
  type AuthHealthWarning,
  type CapabilityLease,
  type ControlApprovalActor,
  type DaemonConfigPatch,
  type DaemonLogEntry,
  type DelegationHop,
  type DiscoveredHostEntry,
  type DiscoveredHostSummary,
  type DriverKind,
  type Ed25519KeyPair,
  type EphemeralBranchResult,
  type EventEnvelope,
  type EventType,
  type FleetUpgradeHostProgress,
  type FleetUpgradeHostProgressStatus,
  type FleetUpgradeJobState,
  type HostCard,
  type HostConfigSnapshot,
  type HostDiagnosticsSnapshot,
  type HostDriversListResult,
  type HostFreshnessStatus,
  type HostIdentityAndTransportSummary,
  type HostPlatform,
  type HostPolicy,
  type HostPolicyPatch,
  type HostTransportDescriptor,
  type HostTransportDiagnostic,
  type HostTransportStatus,
  type HttpsTlsMode,
  type HeadscaleCreatePreauthKeyRequest,
  type HeadscaleCreatePreauthKeyResponse,
  type HeadscaleExpirePreauthKeyRequest,
  type HeadscaleOverview,
  type HubConfigPatch,
  type HubMetricsBucket,
  type HubMetricsRange,
  type HumanApprovalActor,
  type IdentityAttestation,
  type IdentityMatchRule,
  type KnownHostEntry,
  type KnownHostPatch,
  type KnownHostTransport,
  type LocalAuthSession,
  type LocalHubDiagnostics,
  type LocalHubIpcMessages,
  type McpConnectedClientInfo,
  type McpRuntimeStatus,
  type PeerLocalHubStatus,
  type PendingHeadlessAuth,
  type PermissionMode,
  type ReconcileFirewallResponse,
  type RedactedAuthStatus,
  type RedactedDaemonConfig,
  type RemoteAdminStatus,
  type RemoteBoardViewerDoc,
  type RemoteBoardViewerMessage,
  type RemoteEvent,
  type RemoteHubStatus,
  type RemoteRpcMethods,
  type RemoteSessionState,
  type RemoteSessionSummary,
  type RevokeDeviceResponse,
  type SelectableDriverKind,
  type SessionControlResult,
  type SessionLifecycle,
  type SwarmBoardBackend,
  type SwarmBoardDecryptedPost,
  type SwarmBoardSessionBinding,
  type SwarmBoardSummarySnapshot,
  type SwarmRegistryEntry,
  type SwarmSessionContext,
  type SwarmWorkstreamSnapshot,
  type TransportKind,
  type TrustedPeerPolicy,
  type WrappedSwarmBoardKey,
  type X25519KeyPair,
} from '@ag-remote/protocol';
import {
  buildTransportRpcParams,
  createTransportAdapter,
  discoverOverlayHosts as discoverOverlayHostsTransport,
  type DiscoveredOverlayHost,
  isQuotaExhaustedTransportError,
  probeOverlayAvailability,
  type HostConnectionConfig,
  type TransportAdapter,
  type TransportRequest,
} from '@ag-remote/transport';
import { LocalHubStore, resolveDefaultBrokerUrl, type HubConfig } from './store.js';
import { LocalHostAttachClient } from './local-attach-client.js';
import { HubMetricsCollector } from './hub-metrics.js';
import { HubSyncManager, type HubSyncNowResult } from './hub-sync.js';
import {
  deleteRemoteHost,
  fetchRemoteHubStatus,
  getBrokerMetrics,
  getHeadscaleOverview,
  postBrokerMetrics,
  postHeadscaleCreatePreauthKey,
  postHeadscaleExpirePreauthKey,
  postHeadscaleNodeAction,
  postHeadscaleRouteAction,
  postRemotePruneSwarm,
  postRemoteRelayDisconnect,
  postRemoteRemoveRevocation,
  probeServiceHealth,
} from './remote-hub-client.js';
import {
  buildFleetUpgradeTargetsFromHosts,
  orderFleetUpgradeTargets,
  runFleetUpgrade,
  type FleetUpgradeProbeResult,
  type FleetUpgradeTarget,
} from './fleet-upgrade.js';
import { SetupEngine } from './setup-engine.js';
import { isAutoUpdateDisabledByEnv, UpdateEngine } from './update-engine.js';
import {
  DEFAULT_SESSION_STREAM_MAX_BYTES,
  DEFAULT_SESSION_STREAM_MAX_ENTRIES,
  eventEnvelopeToStreamEntry,
  MAX_SWARM_JSON_BYTES,
  SessionStreamRingBuffer,
  SwarmCorrelator,
} from './swarm-correlator.js';

const MAX_EVENT_RING = 4096;
const MAX_WAIT_EVENT_BATCH = 200;
const MAX_SWARM_REMOTE_MESSAGES = 500;
const SAFE_IPC_SNAPSHOT_BYTES = 2 * 1024 * 1024;
const MAX_HUB_GET_SESSION_SERIALIZED_BYTES = DEFAULT_MAX_NDJSON_LINE_BYTES - 65_536;
const ATTESTATION_EXPIRY_WARN_DAYS = 7;
const MS_PER_DAY = 86_400_000;
const LOCAL_HOST_CARD_TTL_MS = 2_000;
const LOCAL_CARD_INVALIDATING_EVENTS = new Set<EventType>([
  'session.created',
  'session.state',
  'turn.started',
  'turn.completed',
  'turn.failed',
  'turn.cancelled',
  'session.disposed',
]);

function isProbeTimeoutError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const rec = err as {
    code?: unknown;
    name?: unknown;
    isProbeTimeout?: unknown;
    message?: unknown;
  };
  if (
    rec.isProbeTimeout === true ||
    rec.code === 'HOST_PROBE_TIMEOUT' ||
    rec.name === 'AbortError' ||
    rec.name === 'TimeoutError'
  ) {
    return true;
  }
  return typeof rec.message === 'string' && /timed?\s*out|abort/i.test(rec.message);
}

const HOST_CAPACITY_ERROR_RE =
  /\b(?:maxConcurrentSessions|SESSION_LIMIT_REACHED|MAX_CONCURRENT_SESSIONS|HOST_CONCURRENCY_LIMIT)\b|max(?:imum)?\s+concurrent\s+sessions?|concurrent\s+sessions?\s+limit|reached\s+concurrent\s+sessions?/i;

const HOST_CAPACITY_ERROR_CODES = new Set([
  'SESSION_LIMIT_REACHED',
  'MAX_CONCURRENT_SESSIONS',
  'HOST_CONCURRENCY_LIMIT',
]);

function isHostCapacityError(err: unknown): boolean {
  if (err && typeof err === 'object') {
    const code = (err as { code?: unknown }).code;
    if (typeof code === 'string' && HOST_CAPACITY_ERROR_CODES.has(code)) {
      return true;
    }
  }
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return HOST_CAPACITY_ERROR_RE.test(msg);
}

function isTerminalFailedSessionStateEvent(ev: EventEnvelope): boolean {
  if (ev.type !== 'session.state') return false;
  if (!ev.payload || typeof ev.payload !== 'object' || Array.isArray(ev.payload)) {
    return false;
  }
  const rec = ev.payload as Record<string, unknown>;
  if (rec['lifecycle'] === 'failed') return true;
  const nestedSession = rec['session'];
  return (
    Boolean(nestedSession) &&
    typeof nestedSession === 'object' &&
    !Array.isArray(nestedSession) &&
    (nestedSession as Record<string, unknown>)['lifecycle'] === 'failed'
  );
}

function publicKeysMatch(pemA: string, pemB: string): boolean {
  const trimmedA = pemA.trim();
  const trimmedB = pemB.trim();
  if (!trimmedA || !trimmedB) return false;
  if (trimmedA === trimmedB) return true;
  try {
    const derA = Buffer.from(createPublicKey(trimmedA).export({ type: 'spki', format: 'der' }));
    const derB = Buffer.from(createPublicKey(trimmedB).export({ type: 'spki', format: 'der' }));
    return derA.length === derB.length && derA.equals(derB);
  } catch {
    return false;
  }
}

function isLeaseExpired(lease: CapabilityLease, nowMs: number): boolean {
  if (lease.expiresAt === null) return false;
  const expMs = Date.parse(lease.expiresAt);
  return !Number.isFinite(expMs) || expMs <= nowMs;
}

export interface WaitEventProgressInfo {
  readonly elapsedSec: number;
  readonly idleSec: number;
  readonly lastActivityAt?: string | undefined;
  readonly lastToolName?: string | undefined;
}

interface WaitEventOutcome {
  readonly events: EventEnvelope[];
  readonly timedOut: boolean;
  readonly heartbeat: boolean;
  readonly elapsedSec?: number | undefined;
  readonly idleSec?: number | undefined;
  readonly lastActivityAt?: string | undefined;
  readonly lastToolName?: string | undefined;
  readonly sessionLifecycles?: Record<string, SessionLifecycle> | undefined;
}

interface EventWaiter {
  readonly hostId?: string | undefined;
  readonly sessionIds?: ReadonlySet<string> | undefined;
  readonly swarmId?: string | undefined;
  readonly afterBoardSeq?: number | undefined;
  readonly eventTypes?: ReadonlySet<string> | undefined;
  readonly wakeOnFailedSessionState?: boolean | undefined;
  readonly afterEventSeq: Readonly<Record<string, number>>;
  readonly resolve: (outcome: WaitEventOutcome) => void;
  readonly onActivity?: ((ev: EventEnvelope) => void) | undefined;
  readonly timer?: NodeJS.Timeout | undefined;
  cleanup?: (() => void) | undefined;
}

export type TransportFactory = (config: HostConnectionConfig) => TransportAdapter;

export interface LocalHubServiceOptions {
  readonly store?: LocalHubStore | undefined;
  readonly transportFactory?: TransportFactory | undefined;
  readonly hubVersion?: string | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly brainDirs?: readonly string[] | undefined;
  readonly localDisplayName?: string | undefined;
  readonly setupEngine?: SetupEngine | undefined;
  readonly updateEngine?: UpdateEngine | undefined;
  readonly enableAutoUpdateTimer?: boolean | undefined;
  readonly enableSwarmWatch?: boolean | undefined;
  readonly enableBackgroundSync?: boolean | undefined;
  readonly enableMetricsFlush?: boolean | undefined;
  readonly trustedDelegationSignerPublicKeys?: readonly string[] | undefined;
  readonly fleetUpgradeRpc?:
    | ((target: FleetUpgradeTarget, version?: string) => Promise<ApplyUpdateResult>)
    | undefined;
  readonly fleetUpgradeProbe?:
    | ((target: FleetUpgradeTarget) => Promise<FleetUpgradeProbeResult>)
    | undefined;
  readonly hostProbeTimeoutMs?: number | undefined;
  readonly localAttachClientFactory?:
    | ((
        configDir: string,
        onEvent: (ev: EventEnvelope) => void,
        opts?: {
          readonly onGap?: (() => void) | undefined;
          readonly expectedPublicKeyPem?: string | undefined;
        },
      ) => LocalHostAttachClient)
    | undefined;
}

function computeRemoteAdminStatus(policy: HostPolicy): RemoteAdminStatus {
  if (policy.allowRemoteSecurityEscalation) return 'full_escalation';
  if (policy.allowRemoteAdmin) return 'operational';
  return 'disabled';
}

function redactLocalDaemonConfig(raw: Record<string, unknown>): RedactedDaemonConfig {
  const { tlsKey, ipcSeed, ...rest } = raw;
  return {
    ...(rest as Omit<RedactedDaemonConfig, 'hasTlsKey' | 'hasIpcSeed'>),
    ...(typeof tlsKey === 'string' && tlsKey.length > 0 ? { hasTlsKey: true } : {}),
    ...(typeof ipcSeed === 'string' && ipcSeed.length > 0 ? { hasIpcSeed: true } : {}),
  };
}

function computeLocalConfigHash(policy: HostPolicy, redactedDaemonConfig: RedactedDaemonConfig): string {
  return sha256Hex(canonicalJson({ hostPolicy: policy, daemonConfig: redactedDaemonConfig }));
}

function defaultLocalHostPolicy(hostId: string): HostPolicy {
  return HostPolicySchema.parse({
    schemaVersion: 1,
    hostId,
    maxAllowedMode: 'sandbox_auto',
    allowTurbo: false,
    allowRemoteAdmin: false,
    allowRemoteSecurityEscalation: false,
    maxConcurrentSessions: 8,
    maxDepth: 2,
    rateLimitMessagesPerHour: 120,
    approvalTimeoutSec: 300,
    maxSnapshotBytes: 128 * 1024,
    maxPatchBytes: 512 * 1024,
    maxStageBytes: 2 * 1024 * 1024,
    hardDenyPathGlobs: [],
    hardDenyCommandRegexes: [],
    sandboxAutoEscalateRegexes: [],
    workspaces: [],
    trustedPeers: [],
  }) as HostPolicy;
}

function readLocalHostPolicyFile(configDir: string, hostId: string): HostPolicy {
  const p = join(configDir, 'host-policy.json');
  if (!existsSync(p)) return defaultLocalHostPolicy(hostId);
  try {
    return HostPolicySchema.parse(JSON.parse(readFileSync(p, 'utf8'))) as HostPolicy;
  } catch {
    return defaultLocalHostPolicy(hostId);
  }
}

function readLocalDaemonConfigRaw(configDir: string): Record<string, unknown> {
  const p = join(configDir, 'daemon-config.json');
  if (!existsSync(p)) return {};
  try {
    const parsed = JSON.parse(readFileSync(p, 'utf8')) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return Boolean(val) && typeof val === 'object' && !Array.isArray(val);
}

function mergeNestedDaemonConfigPatch(
  base: Record<string, unknown>,
  patch: Record<string, unknown>,
  diffOut: string[],
  prefix = '',
): Record<string, unknown> {
  const next: Record<string, unknown> = { ...base };
  for (const [key, value] of Object.entries(patch)) {
    if (value === undefined) continue;
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    const pathKey = prefix ? `${prefix}.${key}` : key;
    const prev = next[key];
    if (isPlainRecord(value) && isPlainRecord(prev) && (key === 'relay' || key === 'drivers' || key === 'inboundA2a' || key === 'a2a' || key === 'agySdk' || key === 'ahp')) {
      next[key] = mergeNestedDaemonConfigPatch(prev, value, diffOut, pathKey);
    } else {
      if (canonicalJson(prev ?? null) !== canonicalJson(value ?? null)) {
        diffOut.push(pathKey);
      }
      next[key] = value;
    }
  }
  return next;
}

async function tryInvokeLocalHostAttachRpc<M extends keyof RemoteRpcMethods>(
  configDir: string,
  method: M,
  params: RemoteRpcMethods[M]['params'],
  expectedPublicKeyPem?: string,
  timeoutMs?: number,
): Promise<
  | { readonly handled: true; readonly result: RemoteRpcMethods[M]['result'] }
  | { readonly handled: false }
> {
  const client = new LocalHostAttachClient(configDir, () => {}, {
    expectedPublicKeyPem: expectedPublicKeyPem ?? readLocalHostDaemonPublicKeyPem(configDir),
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
  });
  try {
    const connected = await client.connect();
    if (!connected) {
      return { handled: false };
    }
    const result = await client.invoke(method, params, timeoutMs);
    return { handled: true, result };
  } catch (err) {
    if ((err as { code?: unknown } | null)?.code === 'LOCAL_HOST_UNAVAILABLE') {
      return { handled: false };
    }
    throw err;
  } finally {
    client.close();
  }
}

export function parseIdentityRuleSpec(raw: string): IdentityMatchRule {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Identity rule cannot be empty.');
  }
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('hd:')) {
    const hd = trimmed.slice(3).trim().toLowerCase();
    if (!hd || hd.includes(' ') || !hd.includes('.')) {
      throw new Error(`Invalid domain rule "${raw}". Expected "hd:<domain>" (e.g. hd:example.com).`);
    }
    return { kind: 'hd', iss: GOOGLE_OIDC_ISSUER, hd };
  }
  if (lower.startsWith('sub:')) {
    const sub = trimmed.slice(4).trim();
    if (!sub) {
      throw new Error(`Invalid subject rule "${raw}". Expected "sub:<subjectId>".`);
    }
    return { kind: 'sub', iss: GOOGLE_OIDC_ISSUER, sub };
  }
  if (trimmed.includes('@')) {
    const email = trimmed.toLowerCase();
    return { kind: 'email', iss: GOOGLE_OIDC_ISSUER, email, requireVerified: true };
  }
  throw new Error(
    `Invalid allowed identity "${raw}". Expected an email address, "hd:<domain>", or "sub:<id>".`,
  );
}

export function formatIdentityRuleSpec(rule: IdentityMatchRule): string {
  if (rule.kind === 'hd') return `hd:${rule.hd}`;
  if (rule.kind === 'sub') return `sub:${rule.sub}`;
  return rule.email;
}

export interface LocalHubOverlayDiscoveryOptions {
  readonly port?: number | undefined;
  readonly includeAllOnline?: boolean | undefined;
  readonly requiredTag?: string | undefined;
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly probeTimeoutMs?: number | undefined;
  readonly socketPath?: string | undefined;
  readonly cliBinaryPath?: string | undefined;
  readonly bypassCache?: boolean | undefined;
  readonly concurrency?: number | undefined;
  /**
   * When `true`, merges discovered hosts with verified `HostCard`s into `known-hosts.json`
   * (deduplicating by `hostId` and preserving existing transports).
   */
  readonly autoRegister?: boolean | undefined;
  readonly defaultLeasePermanent?: boolean | undefined;
}

function descriptorToKnownTransport(desc: HostTransportDescriptor): KnownHostTransport {
  return {
    kind: desc.kind,
    endpoint: desc.endpoint,
    ...(desc.certFingerprintSha256 !== undefined
      ? { certFingerprintSha256: desc.certFingerprintSha256 }
      : {}),
    ...(desc.tlsMode !== undefined ? { tlsMode: desc.tlsMode } : {}),
    ...(desc.brokerUrl !== undefined ? { brokerUrl: desc.brokerUrl } : {}),
    ...(desc.overlayNodeStableId !== undefined
      ? { overlayNodeStableId: desc.overlayNodeStableId }
      : {}),
    ...(desc.overlayDnsName !== undefined ? { overlayDnsName: desc.overlayDnsName } : {}),
  };
}

function mergeOverlayTransportsFromCard(
  entry: KnownHostEntry,
  card: HostCard,
): KnownHostEntry {
  const advertisedOverlays = card.transports.filter((t) => t.kind === 'overlay-https');
  if (advertisedOverlays.length === 0) {
    return entry;
  }

  const existingList: KnownHostTransport[] =
    entry.transports && entry.transports.length > 0
      ? [...entry.transports]
      : [entry.transport, ...(entry.fallbackTransports ?? [])];

  let changed = false;
  let nextOverlayStableId = entry.overlayNodeStableId;

  for (const overlayDesc of advertisedOverlays) {
    if (overlayDesc.overlayNodeStableId && overlayDesc.overlayNodeStableId !== nextOverlayStableId) {
      nextOverlayStableId = overlayDesc.overlayNodeStableId;
      changed = true;
    }
    const incoming = descriptorToKnownTransport(overlayDesc);
    const existingIdx = existingList.findIndex(
      (t) => t.kind === incoming.kind && t.endpoint === incoming.endpoint,
    );
    if (existingIdx < 0) {
      existingList.push(incoming);
      changed = true;
    } else {
      const prev = existingList[existingIdx]!;
      if (
        prev.certFingerprintSha256 !== incoming.certFingerprintSha256 ||
        prev.tlsMode !== incoming.tlsMode ||
        prev.overlayNodeStableId !== incoming.overlayNodeStableId ||
        prev.overlayDnsName !== incoming.overlayDnsName
      ) {
        existingList[existingIdx] = {
          ...prev,
          ...incoming,
        };
        changed = true;
      }
    }
  }

  if (!changed) {
    return entry;
  }

  const primary = existingList[0] ?? entry.transport;
  const fallbacks = existingList.slice(1);
  return {
    ...entry,
    transport: primary,
    transports: existingList,
    ...(fallbacks.length > 0 ? { fallbackTransports: fallbacks } : {}),
    ...(nextOverlayStableId !== undefined ? { overlayNodeStableId: nextOverlayStableId } : {}),
  };
}

export interface DiscoverBrokerHostsOptions {
  readonly brokerUrl?: string | undefined;
  readonly mergeIntoKnownHosts?: boolean | undefined;
  readonly includeSelf?: boolean | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
}

export interface DiscoverBrokerHostsResult {
  readonly brokerUrl: string;
  readonly discovered: readonly DiscoveredHostEntry[];
  readonly mergedHostIds: readonly string[];
  readonly knownHosts: readonly KnownHostEntry[];
}

export interface RevokeDeviceAtBrokerParams {
  readonly deviceHostId: string;
  readonly reason?: string | undefined;
  readonly brokerUrl?: string | undefined;
  readonly targetHostIds?: readonly string[] | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
}

function sessionKey(hostId: string, sessionId: string): string {
  return `${hostId}:${sessionId}`;
}

function readLocalHostDaemonPublicKeyPem(configDir: string): string | undefined {
  const identityPath = join(configDir, 'host-identity.json');
  if (!existsSync(identityPath)) return undefined;
  try {
    const st = statSync(identityPath);
    if (!st.isFile() || st.size <= 0 || st.size > 16_384) return undefined;
    const parsed = JSON.parse(readFileSync(identityPath, 'utf8')) as { publicKeyPem?: unknown };
    return typeof parsed.publicKeyPem === 'string' && parsed.publicKeyPem.trim().length >= 32
      ? parsed.publicKeyPem.trim()
      : undefined;
  } catch {
    return undefined;
  }
}

interface CachedAgentCardRecord {
  readonly agentCard: Record<string, unknown>;
  readonly binding?: A2aProtocolBinding | undefined;
  readonly fetchedAt: string;
}

function readLocalHostDaemonId(configDir: string): string | undefined {
  const identityPath = join(configDir, 'host-identity.json');
  if (!existsSync(identityPath)) return undefined;
  try {
    const st = statSync(identityPath);
    if (!st.isFile() || st.size <= 0 || st.size > 16_384) return undefined;
    const parsed = JSON.parse(readFileSync(identityPath, 'utf8')) as { hostId?: unknown };
    return typeof parsed.hostId === 'string' && parsed.hostId.trim().length > 0
      ? parsed.hostId.trim()
      : undefined;
  } catch {
    return undefined;
  }
}

function isKnownHostSameOwner(
  entry: KnownHostEntry,
  authSession: LocalAuthSession | undefined,
  card: HostCard | undefined,
): boolean {
  const mySub = authSession?.principal.sub?.trim();
  const peerSub = entry.ownerSub?.trim();
  if (mySub && peerSub) {
    return mySub === peerSub;
  }
  if (entry.enrolledVia === 'google_oidc_auto' || entry.enrolledVia === 'overlay_whois_auto') {
    return true;
  }
  const myEmail = authSession?.principal.email?.trim().toLowerCase();
  const peerEmail = (entry.ownerEmail ?? card?.ownerEmail)?.trim().toLowerCase();
  if (myEmail && peerEmail && myEmail === peerEmail) {
    return true;
  }
  return false;
}

function isUnsupportedHostDriversRpcError(err: unknown): boolean {
  const code = (err as { code?: unknown } | null)?.code;
  if (code === -32601 || code === 'METHOD_NOT_FOUND') return true;
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  return (
    msg.includes('method not found') ||
    msg.includes('unknown method') ||
    msg.includes('unknown rpc') ||
    msg.includes('unexpected mock method') ||
    msg.includes('not implemented') ||
    msg.includes('-32601')
  );
}

function buildFallbackDriversListFromCard(
  hostId: string,
  card: HostCard,
): LocalHubIpcMessages['hub/listHostDrivers']['result'] {
  const availableKinds = card.drivers.filter((d) => d.available).map((d) => d.kind);
  const allowedDrivers: DriverKind[] =
    availableKinds.length > 0 ? availableKinds : [...DEFAULT_ALLOWED_DRIVERS];
  const defaultDriver: DriverKind = allowedDrivers.includes(DEFAULT_HOST_DRIVER)
    ? DEFAULT_HOST_DRIVER
    : (allowedDrivers[0] ?? DEFAULT_HOST_DRIVER);
  return {
    hostId,
    defaultDriver,
    allowedDrivers,
    drivers: [...card.drivers],
  };
}

/**
 * Headless Local Hub Service multiplexing Antigravity 2.0 App, MCP App, Live SSE Sidecar,
 * `agy` CLI, and Human Terminal CLI across all paired remote hosts.
 */
export class LocalHubService {
  readonly store: LocalHubStore;
  readonly identity: Ed25519KeyPair;
  readonly x25519Identity: X25519KeyPair;
  readonly hubVersion: string;
  readonly setupEngine: SetupEngine;
  readonly updateEngine: UpdateEngine;
  readonly metrics: HubMetricsCollector;
  readonly syncManager: HubSyncManager;

  readonly #startedAtMs = Date.now();
  readonly #transportFactory: TransportFactory;
  readonly #fetchImpl?: typeof fetch | undefined;
  readonly #swarmCorrelator: SwarmCorrelator;
  readonly #trustedDelegationSignerPublicKeys: readonly string[];
  #autoUpdateStartupTimer?: NodeJS.Timeout | undefined;
  #autoUpdateIntervalTimer?: NodeJS.Timeout | undefined;
  readonly #adapters = new Map<string, TransportAdapter>();
  readonly #connectInFlight = new Map<string, Promise<HostCard>>();
  readonly #probeConnectInFlight = new Map<string, Promise<HostCard>>();
  readonly #peerOwnershipBackfillAttempted = new Set<string>();
  readonly #eventUnsubs = new Map<string, () => void>();
  readonly #cards = new Map<string, HostCard>();
  readonly #agentCards = new Map<string, CachedAgentCardRecord>();
  readonly #sessions = new Map<string, RemoteSessionState>();
  readonly #sessionStreams = new Map<string, SessionStreamRingBuffer>();
  readonly #swarmRemoteMessages = new Map<string, RemoteBoardViewerMessage[]>();
  readonly #swarmRemoteSeq = new Map<string, number>();
  readonly #swarmBoardClients = new Map<string, SwarmBoardClient>();
  readonly #swarmBoardInFlightCreates = new Map<string, number>();
  readonly #swarmBoardCreatedByCreateSession = new Set<string>();
  readonly #swarmBoardTargets = new Map<
    string,
    {
      readonly backend: SwarmBoardBackend;
      readonly endpointUrl: string;
      readonly targetHostId?: string | undefined;
      readonly certFingerprintSha256?: string | undefined;
      readonly tlsMode?: HttpsTlsMode | undefined;
    }
  >();
  readonly #mirroredLocalSeqBySwarm = new Map<string, number>();
  readonly #emittedBoardPostKeys = new Set<string>();
  readonly #pendingApprovals = new Map<string, ApprovalRequest>();
  readonly #cursors = new Map<string, number>();
  readonly #eventRing: EventEnvelope[] = [];
  readonly #waiters = new Set<EventWaiter>();
  readonly #lastSelectedAt = new Map<string, number>();
  readonly #relayQuotaExhaustedHosts = new Set<string>();
  readonly #degradedTransports = new Map<
    string,
    {
      readonly fromKind: TransportKind;
      readonly toKind: TransportKind;
      readonly reason?: string | undefined;
      readonly updatedAt: string;
    }
  >();
  readonly #lastObservedActiveTransport = new Map<string, TransportKind>();
  readonly #stepUpRequiredHosts = new Set<string>();
  readonly #discoveredCache = new Map<string, DiscoveredHostSummary>();
  readonly #discoveredEncryptionKeys = new Map<string, string>();
  readonly #eventSubscribers = new Set<(seq: number, event: EventEnvelope) => void>();
  readonly #hubEventLog: Array<{ readonly seq: number; readonly event: EventEnvelope }> = [];
  #nextHubEventSeq = 1;
  readonly #transportDiagnostics = new Map<string, Map<TransportKind, HostTransportDiagnostic>>();
  readonly #fleetUpgradeJobs = new Map<string, FleetUpgradeJobState>();
  readonly #fleetUpgradeOrder: string[] = [];
  #activeFleetUpgradeJobId: string | null = null;
  readonly #fleetUpgradeRpc?:
    | ((target: FleetUpgradeTarget, version?: string) => Promise<ApplyUpdateResult>)
    | undefined;
  readonly #fleetUpgradeProbe?:
    | ((target: FleetUpgradeTarget) => Promise<FleetUpgradeProbeResult>)
    | undefined;
  readonly #autoUpdateTimerEnabled: boolean;
  readonly #hostProbeTimeoutMs: number;
  #pendingAuth: {
    readonly sessionId: string;
    readonly brokerUrl: string;
    readonly flowKind: 'desktop_pkce' | 'cli_device';
    readonly authUrl: string;
    readonly verificationUrl: string;
    readonly verificationUrlComplete?: string | undefined;
    readonly userCode?: string | undefined;
    readonly expiresAt: string;
    readonly pollIntervalSec: number;
  } | null = null;
  #leases: CapabilityLease[] = [];
  #localAttachClient: LocalHostAttachClient | null = null;
  #localAttachAdapter: TransportAdapter | null = null;
  #localHostCard: HostCard | null = null;
  #localHostCardFetchedAtMs = 0;
  #localAttachSyncInFlight: Promise<HostCard | null> | null = null;
  #localCardRefreshInFlight: Promise<HostCard | null> | null = null;
  readonly #localAttachClientFactory?: LocalHubServiceOptions['localAttachClientFactory'] | undefined;
  readonly #swarmRegistryEntries = new Map<string, SwarmRegistryEntry>();
  #swarmDiscoveryLastAt = 0;
  readonly #verifiedHumanBoardPosts = new Map<string, HumanApprovalActor>();
  readonly #cachedHostDiagnostics = new Map<string, HostDiagnosticsSnapshot>();
  #localDaemonError: string | undefined;
  #lastBrokerVersion: string | undefined;
  #lastRelayVersion: string | undefined;
  #ipcStatsProvider:
    | (() => {
        readonly pipePath: string;
        readonly connectedIpcClients: number;
        readonly ipcClientsByKind: Record<string, number>;
        readonly sseSubscribers: number;
      })
    | undefined;
  #getConnectedClientsProvider: (() => readonly McpConnectedClientInfo[]) | undefined;
  #getLsTargetsProvider:
    | (() => readonly { readonly lsAddress: string; readonly csrfToken: string }[])
    | undefined;
  #pluginDirWatcher: FSWatcher | null = null;
  #pluginPollTimer?: NodeJS.Timeout | undefined;
  #pluginDebounceTimer?: NodeJS.Timeout | undefined;
  #lastSeenDiskPluginVersion: string | undefined;

  constructor(opts: LocalHubServiceOptions = {}) {
    this.store = opts.store ?? new LocalHubStore();
    this.identity = this.store.loadOrCreateIdentity();
    this.x25519Identity = this.store.loadOrCreateX25519KeyPair();
    this.hubVersion = opts.hubVersion ?? '9.1.0';
    this.#transportFactory = opts.transportFactory ?? createTransportAdapter;
    this.#fetchImpl = opts.fetchImpl;
    this.#trustedDelegationSignerPublicKeys = [...(opts.trustedDelegationSignerPublicKeys ?? [])];
    this.#swarmCorrelator = new SwarmCorrelator({
      brainDirs: opts.brainDirs,
      localHostId: this.identity.hostId,
      localDisplayName: opts.localDisplayName,
      onLocalSwarmChanged:
        opts.enableSwarmWatch !== false
          ? (swarmId) => {
              this.#emitLocalEvent('swarm.local_updated', { swarmId });
            }
          : undefined,
    });
    this.#fleetUpgradeRpc = opts.fleetUpgradeRpc;
    this.#fleetUpgradeProbe = opts.fleetUpgradeProbe;
    this.#autoUpdateTimerEnabled =
      opts.enableAutoUpdateTimer !== false && !isAutoUpdateDisabledByEnv();
    this.#hostProbeTimeoutMs = opts.hostProbeTimeoutMs ?? 8_000;
    this.#localAttachClientFactory = opts.localAttachClientFactory;
    const emitLocal = (type: EventType, payload: Record<string, unknown>) =>
      this.#emitLocalEvent(type, payload);
    this.setupEngine =
      opts.setupEngine ??
      new SetupEngine({
        store: this.store,
        identity: this.identity,
        fetchImpl: this.#fetchImpl,
        emitEvent: emitLocal,
      });
    this.updateEngine =
      opts.updateEngine ??
      new UpdateEngine({
        store: this.store,
        currentVersion: this.hubVersion,
        fetchImpl: this.#fetchImpl,
        emitEvent: emitLocal,
        getLsTargets: () => this.#getLsTargetsProvider?.() ?? [],
        hasStaleMcpClient: (expectedVersion) =>
          (this.#getConnectedClientsProvider?.() ?? []).some(
            (c) =>
              (c.kind === 'mcp_agent' || c.kind === 'mcp_app_ui') &&
              c.clientVersion !== undefined &&
              c.clientVersion !== expectedVersion,
          ),
        onAutoRolloutFleet: async (version) => {
          const hubCfg = this.store.loadHubConfig();
          if (hubCfg.autoRolloutHubId && !this.#isLocalHostId(hubCfg.autoRolloutHubId)) {
            return;
          }
          const remotes = this.store
            .loadKnownHosts()
            .filter((h) => h.hostId !== this.identity.hostId);
          if (remotes.length === 0) return;
          await this.runFleetUpgrade({
            expectedVersion: version,
            skipLocal: true,
            actor: 'human_cli',
          });
        },
      });

    this.metrics = new HubMetricsCollector({
      sourceId: this.identity.hostId,
      flushBucket: async (bucket) => {
        const auth = this.#resolveSignedBrokerAuth();
        if (!auth) throw new Error('unauthenticated');
        await postBrokerMetrics({
          ...auth,
          fetchImpl: this.#fetchImpl,
          bucket: {
            sourceKind: bucket.sourceKind,
            sourceId: bucket.sourceId,
            bucketStartMs: bucket.bucketStartMs,
            metrics: bucket.metrics,
          },
        });
      },
    });

    this.syncManager = new HubSyncManager({
      store: this.store,
      identity: this.identity,
      x25519Identity: this.x25519Identity,
      getSelfHostIds: () => {
        const ids = [this.identity.hostId];
        if (this.#localHostCard?.hostId) ids.push(this.#localHostCard.hostId);
        const diskDaemonId = readLocalHostDaemonId(this.store.configDir);
        if (diskDaemonId) ids.push(diskDaemonId);
        return ids;
      },
      getRecipients: () => this.#collectSameOwnerRecipientKeys(),
      getAuthContext: () => this.#resolveSignedBrokerAuth(),
      getSharedUpdateConfig: () => {
        const cfg = this.updateEngine.getPublicConfig();
        return {
          channel: cfg.channel,
          autoCheck: cfg.autoCheck,
          checkIntervalMinutes: cfg.checkIntervalMinutes,
          autoApply: cfg.autoApply,
          autoRolloutFleet: cfg.autoRolloutFleet,
          autoRefreshMcp: cfg.autoRefreshMcp,
          autoRestartOnStalePlugin: cfg.autoRestartOnStalePlugin,
        };
      },
      applySharedUpdateConfig: (cfg) => {
        this.updateEngine.setConfig({
          ...(cfg.autoCheck !== undefined ? { autoCheck: cfg.autoCheck } : {}),
          ...(cfg.checkIntervalMinutes !== undefined
            ? { checkIntervalMinutes: Math.max(5, Math.min(10_080, Math.floor(cfg.checkIntervalMinutes))) }
            : {}),
          ...(cfg.autoApply !== undefined ? { autoApply: cfg.autoApply } : {}),
          ...(cfg.autoRolloutFleet !== undefined ? { autoRolloutFleet: cfg.autoRolloutFleet } : {}),
          ...(cfg.autoRefreshMcp !== undefined ? { autoRefreshMcp: cfg.autoRefreshMcp } : {}),
          ...(cfg.autoRestartOnStalePlugin !== undefined
            ? { autoRestartOnStalePlugin: cfg.autoRestartOnStalePlugin }
            : {}),
        });
        this.#scheduleAutoUpdateInterval();
      },
      onAppliedRemotePolicy: ({ previousPolicy, nextPolicy, updatedByHostId, revision }) => {
        this.store.appendAudit({
          hostId: this.identity.hostId,
          event: 'hub.sync_applied_policy',
          details: {
            previousPolicy: previousPolicy ?? null,
            nextPolicy,
            updatedByHostId,
            revision,
          },
        });
      },
      onStateApplied: ({ revision }) => {
        this.#emitLocalEvent('host.config_updated', {
          scope: 'hub_sync',
          hostId: this.identity.hostId,
          revision,
        });
      },
      getCanonicalRelayOrigin: (hostId) => {
        const ep = this.#discoveredCache.get(hostId)?.relayEndpoint;
        if (!ep) return undefined;
        try {
          return new URL(ep).origin;
        } catch {
          return undefined;
        }
      },
      fetchImpl: this.#fetchImpl,
    });

    // Hydrate persisted state cleanly across restarts
    this.#leases = this.store.loadLeases();
    for (const host of this.store.loadKnownHosts()) {
      if (host.cachedCard) {
        this.#cards.set(host.hostId, host.cachedCard);
      }
      if (host.agentCard) {
        this.#agentCards.set(host.hostId, {
          agentCard: host.agentCard,
          ...(host.a2aBinding !== undefined ? { binding: host.a2aBinding } : {}),
          fetchedAt: host.lastSeenAt ?? host.pairedAt,
        });
      }
    }
    for (const sess of this.store.loadSessionsCache()) {
      this.#sessions.set(sessionKey(sess.hostId, sess.sessionId), sess);
      for (const apr of sess.inputNeeded) {
        if (apr.status === 'pending') {
          this.#pendingApprovals.set(apr.approvalId, apr);
        }
      }
    }

    // Passive background update check & plugin disk watcher (suppressed in tests)
    if (this.#autoUpdateTimerEnabled) {
      this.#autoUpdateStartupTimer = setTimeout(() => {
        void this.updateEngine.runPassiveAutoUpdateTick();
      }, 15_000);
      this.#autoUpdateStartupTimer.unref();

      this.#scheduleAutoUpdateInterval();
      this.#startPluginBundleWatcher();
    }

    if (opts.enableBackgroundSync !== false && this.#autoUpdateTimerEnabled) {
      this.syncManager.start();
    }
    if (opts.enableMetricsFlush !== false && this.#autoUpdateTimerEnabled) {
      this.metrics.start();
    }
  }

  #scheduleAutoUpdateInterval(): void {
    if (this.#autoUpdateIntervalTimer) {
      clearInterval(this.#autoUpdateIntervalTimer);
      this.#autoUpdateIntervalTimer = undefined;
    }
    if (!this.#autoUpdateTimerEnabled) return;
    const updateCfg = this.updateEngine.getPublicConfig();
    const intervalMs = Math.max(5, updateCfg.checkIntervalMinutes) * 60_000;
    this.#autoUpdateIntervalTimer = setInterval(() => {
      void this.updateEngine.runPassiveAutoUpdateTick();
    }, intervalMs);
    this.#autoUpdateIntervalTimer.unref();
  }

  async stop(): Promise<void> {
    if (this.#autoUpdateStartupTimer) {
      clearTimeout(this.#autoUpdateStartupTimer);
      this.#autoUpdateStartupTimer = undefined;
    }
    if (this.#autoUpdateIntervalTimer) {
      clearInterval(this.#autoUpdateIntervalTimer);
      this.#autoUpdateIntervalTimer = undefined;
    }
    if (this.#pluginDebounceTimer) {
      clearTimeout(this.#pluginDebounceTimer);
      this.#pluginDebounceTimer = undefined;
    }
    if (this.#pluginPollTimer) {
      clearInterval(this.#pluginPollTimer);
      this.#pluginPollTimer = undefined;
    }
    if (this.#pluginDirWatcher) {
      try {
        this.#pluginDirWatcher.close();
      } catch {
        // ignore watcher close failure
      }
      this.#pluginDirWatcher = null;
    }
    this.syncManager.stop();
    this.metrics.stop();
    for (const waiter of this.#waiters) {
      if (waiter.timer) clearTimeout(waiter.timer);
      waiter.cleanup?.();
      waiter.resolve({ events: [], timedOut: false, heartbeat: false });
    }
    this.#waiters.clear();

    for (const unsub of this.#eventUnsubs.values()) {
      unsub();
    }
    this.#eventUnsubs.clear();

    this.#connectInFlight.clear();
    this.#probeConnectInFlight.clear();
    this.#peerOwnershipBackfillAttempted.clear();
    for (const adapter of this.#adapters.values()) {
      await adapter.disconnect();
    }
    this.#adapters.clear();

    for (const boardClient of this.#swarmBoardClients.values()) {
      boardClient.close();
    }
    this.#swarmBoardClients.clear();
    this.#swarmBoardInFlightCreates.clear();
    this.#swarmBoardCreatedByCreateSession.clear();
    this.#swarmBoardTargets.clear();
    if (this.#localAttachClient) {
      this.#localAttachClient.close();
      this.#localAttachClient = null;
    }
    this.#localAttachAdapter = null;
    this.#localHostCard = null;
    this.#localHostCardFetchedAtMs = 0;
    this.#localCardRefreshInFlight = null;
    this.#eventSubscribers.clear();
    this.#swarmCorrelator.close();
  }

  // -------------------------------------------------------------------------
  // Connection & Event Fan-In
  // -------------------------------------------------------------------------

  #loadActiveAuthSession(): LocalAuthSession | undefined {
    const session = this.store.loadAuthSession();
    if (!session) return undefined;
    try {
      if (
        normalizeBrokerOrigin(session.brokerUrl) !==
        normalizeBrokerOrigin(session.attestation.brokerUrl)
      ) {
        return undefined;
      }
    } catch {
      return undefined;
    }
    const expMs = Date.parse(session.attestation.expiresAt);
    if (!Number.isFinite(expMs) || expMs <= Date.now()) {
      return undefined;
    }
    return session;
  }

  #transportToConfig(
    entry: KnownHostEntry,
    transport: KnownHostTransport,
    hubConfig: HubConfig,
    identityAttestation?: IdentityAttestation,
    authSession?: LocalAuthSession,
  ): HostConnectionConfig {
    const inheritMtlsCerts =
      transport.tlsMode === undefined || transport.tlsMode === 'mtls';
    const entryOverlayDns = transport.overlayDnsName;
    const resolvedBrokerUrl: string | undefined =
      transport.brokerUrl ??
      (transport.kind === 'relay-wss-e2ee' ? authSession?.brokerUrl : undefined) ??
      hubConfig.defaultBrokerUrl;

    return {
      hostId: entry.hostId,
      displayName: entry.displayName,
      publicKeyPem: entry.publicKeyPem,
      kind: transport.kind,
      endpoint: transport.endpoint,
      localIdentity: this.identity,
      ...(identityAttestation !== undefined ? { identityAttestation } : {}),
      ...(transport.tlsMode !== undefined ? { tlsMode: transport.tlsMode } : {}),
      ...(resolvedBrokerUrl !== undefined ? { brokerUrl: resolvedBrokerUrl } : {}),
      ...(authSession?.trustedBrokers !== undefined
        ? { trustedBrokers: authSession.trustedBrokers }
        : {}),
      ...(transport.overlayNodeStableId !== undefined
        ? { overlayNodeStableId: transport.overlayNodeStableId }
        : entry.overlayNodeStableId !== undefined
          ? { overlayNodeStableId: entry.overlayNodeStableId }
          : {}),
      ...(entryOverlayDns !== undefined ? { overlayDnsName: entryOverlayDns } : {}),
      ...(transport.overlayOnly !== undefined ? { overlayOnly: transport.overlayOnly } : {}),
      certFingerprintSha256: transport.certFingerprintSha256,
      clientCertPath: inheritMtlsCerts
        ? (transport.clientCertPath ?? hubConfig.tlsCertPath)
        : transport.clientCertPath,
      clientKeyPath: inheritMtlsCerts
        ? (transport.clientKeyPath ?? hubConfig.tlsKeyPath)
        : transport.clientKeyPath,
      caCertPath: inheritMtlsCerts
        ? (transport.caCertPath ?? hubConfig.tlsCaPath)
        : transport.caCertPath,
      defaultCertsDir: this.store.certsDir,
    };
  }

  #entryToConfig(entry: KnownHostEntry): HostConnectionConfig {
    const hubConfig = this.store.loadHubConfig();
    const authSession = this.#loadActiveAuthSession();
    const attestation = authSession?.attestation;
    const allTransports: readonly KnownHostTransport[] =
      entry.transports && entry.transports.length > 0
        ? entry.transports
        : [entry.transport, ...(entry.fallbackTransports ?? [])];
    const primaryTransport = allTransports[0] ?? entry.transport;
    const primary = this.#transportToConfig(entry, primaryTransport, hubConfig, attestation, authSession);
    const remaining = allTransports
      .slice(1)
      .map((fb) => this.#transportToConfig(entry, fb, hubConfig, attestation, authSession));
    const transportOrder =
      entry.transportOrder && entry.transportOrder.length > 0
        ? entry.transportOrder
        : hubConfig.defaultTransportOrder ?? DEFAULT_TRANSPORT_ORDER;

    return {
      ...primary,
      transportOrder,
      ...(hubConfig.failbackProbeIntervalMs !== undefined
        ? { failbackProbeIntervalMs: hubConfig.failbackProbeIntervalMs }
        : {}),
      ...(hubConfig.preferredA2aBindings !== undefined && hubConfig.preferredA2aBindings.length > 0
        ? { preferredBindings: [...hubConfig.preferredA2aBindings] }
        : {}),
      ...(remaining.length > 0
        ? {
            candidateTransports: remaining.map((r) =>
              hubConfig.preferredA2aBindings !== undefined &&
              hubConfig.preferredA2aBindings.length > 0
                ? { ...r, preferredBindings: [...hubConfig.preferredA2aBindings] }
                : r,
            ),
            fallbackTransports: remaining,
          }
        : {}),
      onFailover: (ev) => {
        if (ev.isFailback) {
          this.#degradedTransports.delete(ev.hostId);
          this.#recordTransportOutcome(ev.hostId, ev.toKind, true);
        } else {
          this.recordTransportFailover(ev.hostId, ev.fromKind, ev.toKind, ev.reason);
          this.#recordTransportOutcome(ev.hostId, ev.fromKind, false, undefined, ev.reason);
        }
      },
    };
  }

  #isLocalHostId(hostId: string): boolean {
    if (hostId === this.identity.hostId) return true;
    if (this.#localHostCard && hostId === this.#localHostCard.hostId) return true;
    const daemonId = readLocalHostDaemonId(this.store.configDir);
    return daemonId !== undefined && daemonId === hostId;
  }

  #buildLocalAttachAdapter(card: HostCard): TransportAdapter {
    const primaryKind: TransportKind = card.transports[0]?.kind ?? 'https-mtls';
    return {
      kind: primaryKind,
      hostId: card.hostId,
      isAvailable: () => Boolean(this.#localAttachClient?.isConnected()),
      connect: async (opts?: {
        readonly timeoutMs?: number | undefined;
        readonly signal?: AbortSignal | undefined;
      }) => {
        if (opts?.signal?.aborted) {
          const err = new Error(`Local host probe aborted for host "${card.hostId}".`);
          (err as Error & { code?: string; isProbeTimeout?: boolean }).code = 'HOST_PROBE_TIMEOUT';
          (err as Error & { isProbeTimeout?: boolean }).isProbeTimeout = true;
          throw err;
        }
        const attached = await this.#ensureLocalHostAttached({
          refreshCard: true,
          ...(opts?.timeoutMs !== undefined
            ? { timeoutMs: opts.timeoutMs, throwOnTimeout: true }
            : {}),
        });
        if (!attached || !this.#localAttachClient?.isConnected()) {
          throw new Error(`Local host daemon (${this.identity.hostId}) is not attached.`);
        }
        return attached;
      },
      disconnect: async () => {
        this.#localAttachClient?.close();
        this.#localAttachClient = null;
        this.#localAttachAdapter = null;
        this.#localHostCard = null;
        this.#localHostCardFetchedAtMs = 0;
        this.#localCardRefreshInFlight = null;
      },
      isConnected: () => Boolean(this.#localAttachClient?.isConnected()),
      getLastEventSeq: () => this.#cursors.get(card.hostId) ?? 0,
      getActiveTransportKind: () => primaryKind,
      getActiveTransportKinds: () => card.transports.map((t) => t.kind),
      getVerifiedAgentCard: () => this.#localAttachClient?.getVerifiedAgentCard(),
      getActiveA2aBinding: () => this.#localAttachClient?.getActiveA2aBinding(),
      isUsingA2a: () => this.#localAttachClient?.isUsingA2a() === true,
      invoke: async <TResult = unknown>(req: TransportRequest): Promise<TResult> => {
        if (!this.#localAttachClient || !this.#localAttachClient.isConnected()) {
          const attached = await this.#ensureLocalHostAttached();
          if (!attached || !this.#localAttachClient?.isConnected()) {
            throw new Error(`Local host daemon (${this.identity.hostId}) is not attached.`);
          }
        }
        const mergedParams = buildTransportRpcParams(req, req.requestId);
        return this.#localAttachClient!.invoke(
          req.method as keyof RemoteRpcMethods,
          mergedParams as never,
          req.timeoutMs,
        ) as Promise<TResult>;
      },
      subscribeEvents: async () => () => {},
    };
  }

  async #resyncLocalHostSessions(): Promise<void> {
    const client = this.#localAttachClient;
    if (!client || !client.isConnected()) return;
    try {
      const res = await client.invoke('session/list', {
        includeDisposed: true,
        includeHistory: true,
      });
      for (const s of res.sessions) {
        this.#upsertSession(s);
      }
    } catch {
      try {
        const res = await client.invoke('session/list', { includeDisposed: false });
        for (const s of res.sessions) {
          this.#upsertSession(s);
        }
      } catch {
        // ignore local resync failure
      }
    }
  }

  async #ensureLocalHostAttached(opts?: {
    readonly refreshCard?: boolean | undefined;
    readonly timeoutMs?: number | undefined;
    readonly throwOnTimeout?: boolean | undefined;
  }): Promise<HostCard | null> {
    const deadlineMs =
      opts?.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs)
        ? Math.max(10, Math.floor(opts.timeoutMs))
        : undefined;
    const rpcTimeoutMs = deadlineMs ?? this.#hostProbeTimeoutMs;
    const propagateRefreshFailure =
      opts?.refreshCard === true || opts?.timeoutMs !== undefined || opts?.throwOnTimeout === true;
    const createLocalProbeTimeoutError = (ms: number): Error => {
      const hostLabel = this.#localHostCard?.hostId ?? this.identity.hostId;
      const err = new Error(`Local host probe timed out after ${ms}ms for host "${hostLabel}".`);
      (err as Error & { code?: string; isProbeTimeout?: boolean }).code = 'HOST_PROBE_TIMEOUT';
      (err as Error & { isProbeTimeout?: boolean }).isProbeTimeout = true;
      return err;
    };
    const raceLocalDeadline = async <T>(work: Promise<T>): Promise<T> => {
      if (deadlineMs === undefined) return work;
      let timer: NodeJS.Timeout | undefined;
      try {
        return await Promise.race([
          work,
          new Promise<never>((_resolve, reject) => {
            timer = setTimeout(() => {
              reject(createLocalProbeTimeoutError(deadlineMs));
            }, deadlineMs);
            timer.unref();
          }),
        ]);
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }
    };

    if (this.#localAttachClient?.isConnected() && this.#localHostCard) {
      const ageMs = Date.now() - this.#localHostCardFetchedAtMs;
      const needsRefresh =
        opts?.refreshCard === true ||
        this.#localHostCardFetchedAtMs === 0 ||
        ageMs >= LOCAL_HOST_CARD_TTL_MS;
      if (!needsRefresh) {
        return this.#localHostCard;
      }
      let refreshPromise = this.#localCardRefreshInFlight;
      if (!refreshPromise) {
        const createdRefresh: Promise<HostCard | null> = (async (): Promise<HostCard | null> => {
          try {
            const client = this.#localAttachClient;
            if (!client || !client.isConnected()) {
              this.#localHostCard = null;
              this.#localHostCardFetchedAtMs = 0;
              this.#localAttachAdapter = null;
              return null;
            }
            const freshCard = await client.invoke('host/card', {}, rpcTimeoutMs);
            this.#localHostCard = freshCard;
            this.#localHostCardFetchedAtMs = Date.now();
            this.#cards.set(freshCard.hostId, freshCard);
            this.#localAttachAdapter = this.#buildLocalAttachAdapter(freshCard);
            return freshCard;
          } catch (err) {
            this.#localDaemonError = err instanceof Error ? err.message : String(err);
            if (!this.#localAttachClient?.isConnected()) {
              this.#localHostCard = null;
              this.#localHostCardFetchedAtMs = 0;
              this.#localAttachAdapter = null;
            }
            if (isProbeTimeoutError(err)) {
              throw createLocalProbeTimeoutError(rpcTimeoutMs);
            }
            throw err;
          }
        })().finally(() => {
          if (this.#localCardRefreshInFlight === createdRefresh) {
            this.#localCardRefreshInFlight = null;
          }
        });
        createdRefresh.catch(() => {});
        this.#localCardRefreshInFlight = createdRefresh;
        refreshPromise = createdRefresh;
      }
      try {
        return await raceLocalDeadline(refreshPromise);
      } catch (err) {
        if (isProbeTimeoutError(err)) {
          if (opts?.throwOnTimeout === true || opts?.timeoutMs !== undefined) {
            throw err;
          }
          if (!this.#localAttachClient?.isConnected()) {
            return null;
          }
          return this.#localHostCard;
        }
        if (propagateRefreshFailure) {
          throw err;
        }
        if (!this.#localAttachClient?.isConnected()) {
          return null;
        }
        return this.#localHostCard;
      }
    }

    let syncPromise = this.#localAttachSyncInFlight;
    if (!syncPromise) {
      const createdSync: Promise<HostCard | null> = (async (): Promise<HostCard | null> => {
        try {
          if (!this.#localAttachClient) {
            const localPubKey =
              readLocalHostDaemonPublicKeyPem(this.store.configDir) ?? this.identity.publicKeyPem;
            const attachOpts = {
              onGap: () => {
                void this.#resyncLocalHostSessions();
              },
              expectedPublicKeyPem: localPubKey,
            };
            this.#localAttachClient = this.#localAttachClientFactory
              ? this.#localAttachClientFactory(
                  this.store.configDir,
                  (ev) => this.ingestEvent(ev),
                  attachOpts,
                )
              : new LocalHostAttachClient(
                  this.store.configDir,
                  (ev) => this.ingestEvent(ev),
                  attachOpts,
                );
          }
          const connected = await this.#localAttachClient.connect();
          if (!connected) {
            this.#localHostCard = null;
            this.#localHostCardFetchedAtMs = 0;
            this.#localAttachAdapter = null;
            this.#localDaemonError = 'Co-located HostDaemon pipe unavailable.';
            return null;
          }
          this.#localDaemonError = undefined;
          const card = await this.#localAttachClient.invoke('host/card', {}, rpcTimeoutMs);
          this.#localHostCard = card;
          this.#localHostCardFetchedAtMs = Date.now();
          this.#cards.set(card.hostId, card);
          const localAgentCard = this.#localAttachClient.getVerifiedAgentCard();
          const localBinding = this.#localAttachClient.getActiveA2aBinding();
          if (localAgentCard) {
            this.#agentCards.set(card.hostId, {
              agentCard: localAgentCard,
              ...(localBinding !== undefined ? { binding: localBinding } : {}),
              fetchedAt: new Date().toISOString(),
            });
          }
          this.#localAttachAdapter = this.#buildLocalAttachAdapter(card);
          await this.#resyncLocalHostSessions();
          return card;
        } catch (err) {
          this.#localDaemonError = err instanceof Error ? err.message : String(err);
          if (isProbeTimeoutError(err)) {
            throw createLocalProbeTimeoutError(rpcTimeoutMs);
          }
          return null;
        }
      })().finally(() => {
        if (this.#localAttachSyncInFlight === createdSync) {
          this.#localAttachSyncInFlight = null;
        }
      });
      createdSync.catch(() => {});
      this.#localAttachSyncInFlight = createdSync;
      syncPromise = createdSync;
    }

    try {
      return await raceLocalDeadline(syncPromise);
    } catch (err) {
      if (isProbeTimeoutError(err)) {
        if (opts?.throwOnTimeout === true || opts?.timeoutMs !== undefined) {
          throw err;
        }
        return null;
      }
      if (propagateRefreshFailure) {
        throw err;
      }
      return null;
    }
  }

  #reconcileKnownHostOwnership(
    entry: KnownHostEntry,
    card: HostCard,
  ): { readonly entry: KnownHostEntry; readonly backfilled: boolean } {
    if (entry.ownerSub) {
      return { entry, backfilled: false };
    }
    const authSession = this.#loadActiveAuthSession();
    if (!authSession) {
      return { entry, backfilled: false };
    }
    const localSub = authSession.principal.sub?.trim();
    if (!localSub) {
      return { entry, backfilled: false };
    }
    const localEmail = authSession.principal.email?.trim().toLowerCase();
    const pinnedOverlayNodeId = entry.overlayNodeStableId?.trim();
    const overlayNodePinMatches = (candidateNodeId: string | undefined): boolean => {
      if (!pinnedOverlayNodeId) return true;
      return typeof candidateNodeId === 'string' && candidateNodeId.trim() === pinnedOverlayNodeId;
    };
    const emailConsistentIfBothPresent = (candidateEmail: string | undefined): boolean => {
      const peerEmail = candidateEmail?.trim().toLowerCase();
      if (localEmail && peerEmail) {
        return peerEmail === localEmail;
      }
      return true;
    };

    // Fail-closed cryptographic key-pin verification
    if (!publicKeysMatch(card.publicKeyPem, entry.publicKeyPem)) {
      return { entry, backfilled: false };
    }
    try {
      if (deriveHostId(card.publicKeyPem) !== entry.hostId) {
        return { entry, backfilled: false };
      }
    } catch {
      return { entry, backfilled: false };
    }

    let verifiedProvider: 'google-oidc-broker' | 'overlay-whois' | undefined;
    let verifiedEmail: string | undefined;
    let verifiedHd: string | undefined;
    let verifiedOverlayNodeId: string | undefined;

    // 1. Independently verified broker/overlay discovery cache matching hostId + pinned key + same owner
    const discovered = this.#discoveredCache.get(entry.hostId);
    if (
      discovered &&
      discovered.hostId === entry.hostId &&
      typeof discovered.publicKeyPem === 'string' &&
      publicKeysMatch(discovered.publicKeyPem, entry.publicKeyPem)
    ) {
      const discoveredSub = discovered.ownerSub?.trim();
      if (discovered.identityProvider === 'google-oidc-broker' && discoveredSub === localSub) {
        verifiedProvider = 'google-oidc-broker';
        verifiedEmail = discovered.ownerEmail ?? authSession.principal.email;
        verifiedHd = discovered.ownerHd ?? authSession.principal.hd;
      } else if (discovered.identityProvider === 'overlay-whois') {
        const discoveredNodeId =
          discovered.overlayNodeStableId?.trim() ||
          (discoveredSub?.startsWith('overlay:')
            ? discoveredSub.slice('overlay:'.length).trim()
            : undefined);
        const overlaySubValid =
          discoveredSub === localSub ||
          (typeof discoveredSub === 'string' &&
            discoveredSub.startsWith('overlay:') &&
            discoveredSub.length > 'overlay:'.length &&
            (!discovered.overlayNodeStableId?.trim() ||
              discoveredSub === `overlay:${discovered.overlayNodeStableId.trim()}`));
        const overlayOwnerMatched =
          discoveredSub === localSub ||
          Boolean(localEmail && discovered.ownerEmail?.trim().toLowerCase() === localEmail) ||
          Boolean(pinnedOverlayNodeId && discoveredNodeId === pinnedOverlayNodeId);
        if (
          overlaySubValid &&
          overlayOwnerMatched &&
          overlayNodePinMatches(discoveredNodeId) &&
          emailConsistentIfBothPresent(discovered.ownerEmail)
        ) {
          verifiedProvider = 'overlay-whois';
          verifiedEmail = discovered.ownerEmail ?? authSession.principal.email;
          verifiedHd = discovered.ownerHd ?? authSession.principal.hd;
          verifiedOverlayNodeId = discoveredNodeId;
        }
      }
    }

    // 2. Local host-policy.json trustedPeer already cryptographically verified as sameOwner with pinned key & provider
    if (!verifiedProvider) {
      const localPolicyPath = join(this.store.configDir, 'host-policy.json');
      if (existsSync(localPolicyPath)) {
        try {
          const policy = readLocalHostPolicyFile(this.store.configDir, this.identity.hostId);
          const peer = (policy.trustedPeers ?? []).find((p) => {
            if (
              p.peerHostId !== entry.hostId ||
              p.revoked === true ||
              !publicKeysMatch(p.publicKeyPem, entry.publicKeyPem) ||
              p.sameOwner !== true
            ) {
              return false;
            }
            const peerSub = p.identitySub?.trim();
            if (p.identityProvider === 'google-oidc-broker') {
              return peerSub === localSub;
            }
            if (p.identityProvider === 'overlay-whois') {
              if (!peerSub) return false;
              const isPrefixedOverlaySub =
                peerSub.startsWith('overlay:') && peerSub.length > 'overlay:'.length;
              if (peerSub !== localSub && !isPrefixedOverlaySub) {
                return false;
              }
              const peerNodeId =
                p.overlayNodeStableId?.trim() ||
                (isPrefixedOverlaySub ? peerSub.slice('overlay:'.length).trim() : undefined);
              if (
                p.overlayNodeStableId?.trim() &&
                isPrefixedOverlaySub &&
                peerSub !== `overlay:${p.overlayNodeStableId.trim()}`
              ) {
                return false;
              }
              if (!overlayNodePinMatches(peerNodeId)) {
                return false;
              }
              if (!emailConsistentIfBothPresent(p.identityEmail)) {
                return false;
              }
              return true;
            }
            return false;
          });
          if (peer) {
            verifiedProvider =
              peer.identityProvider === 'overlay-whois' ? 'overlay-whois' : 'google-oidc-broker';
            verifiedEmail = peer.identityEmail ?? authSession.principal.email;
            verifiedHd = peer.identityHd ?? authSession.principal.hd;
            verifiedOverlayNodeId =
              peer.overlayNodeStableId?.trim() ||
              (peer.identitySub?.trim().startsWith('overlay:')
                ? peer.identitySub.trim().slice('overlay:'.length).trim()
                : undefined);
          }
        } catch {
          // ignore unreadable local host policy
        }
      }
    }

    if (!verifiedProvider) {
      return { entry, backfilled: false };
    }

    const nextIdentityProvider =
      entry.identityProvider && entry.identityProvider !== 'pinned-key-only'
        ? entry.identityProvider
        : verifiedProvider;
    const nextOverlayNodeId = entry.overlayNodeStableId ?? verifiedOverlayNodeId;
    const updated: KnownHostEntry = {
      ...entry,
      identityProvider: nextIdentityProvider,
      ownerSub: localSub,
      ...(verifiedEmail !== undefined
        ? { ownerEmail: verifiedEmail }
        : entry.ownerEmail !== undefined
          ? { ownerEmail: entry.ownerEmail }
          : {}),
      ...(verifiedHd !== undefined
        ? { ownerHd: verifiedHd }
        : entry.ownerHd !== undefined
          ? { ownerHd: entry.ownerHd }
          : {}),
      ...(nextOverlayNodeId !== undefined ? { overlayNodeStableId: nextOverlayNodeId } : {}),
    };
    return { entry: updated, backfilled: true };
  }

  async ensureConnected(
    hostId: string,
    opts?: {
      readonly refreshCard?: boolean | undefined;
      readonly probe?: boolean | undefined;
      readonly timeoutMs?: number | undefined;
    },
  ): Promise<{ adapter: TransportAdapter; card: HostCard }> {
    const isProbe = opts?.probe === true || opts?.timeoutMs !== undefined;
    const effectiveTimeoutMs = isProbe
      ? Math.max(10, opts?.timeoutMs ?? this.#hostProbeTimeoutMs)
      : undefined;

    if (this.#isLocalHostId(hostId)) {
      const attachedCard = await this.#ensureLocalHostAttached({
        ...(opts?.refreshCard !== undefined ? { refreshCard: opts.refreshCard } : {}),
        ...(effectiveTimeoutMs !== undefined
          ? { timeoutMs: effectiveTimeoutMs, throwOnTimeout: true }
          : {}),
      });
      if (
        attachedCard &&
        this.#localAttachAdapter &&
        this.#localAttachClient?.isConnected() &&
        (hostId === attachedCard.hostId || hostId === this.identity.hostId)
      ) {
        return { adapter: this.#localAttachAdapter, card: attachedCard };
      }
    }

    const entry = this.store.loadKnownHosts().find((h) => h.hostId === hostId);
    if (!entry) {
      throw new Error(`Unknown hostId "${hostId}". Pair the host first using antigravity-remote pair.`);
    }

    let adapter = this.#adapters.get(hostId);
    if (!adapter) {
      adapter = this.#transportFactory(this.#entryToConfig(entry));
      this.#adapters.set(hostId, adapter);
    }
    const activeAdapter = adapter;

    const createProbeTimeoutError = (deadlineMs: number): Error => {
      const err = new Error(`Host probe timed out after ${deadlineMs}ms for host "${hostId}".`);
      (err as Error & { code?: string; isProbeTimeout?: boolean }).code = 'HOST_PROBE_TIMEOUT';
      (err as Error & { isProbeTimeout?: boolean }).isProbeTimeout = true;
      return err;
    };

    const verifyRefreshedHostCard = (rawCard: unknown): HostCard => {
      const parsed = HostCardSchema.safeParse(rawCard);
      if (!parsed.success) {
        throw new Error(
          `Refreshed host/card validation failed for host "${hostId}": ${parsed.error.message}`,
        );
      }
      const candidate = parsed.data;
      if (candidate.hostId !== hostId) {
        throw new Error(
          `Refreshed host/card hostId mismatch for host "${hostId}": got "${candidate.hostId}".`,
        );
      }
      if (!publicKeysMatch(candidate.publicKeyPem, entry.publicKeyPem)) {
        throw new Error(
          `Refreshed host/card publicKeyPem does not match pinned key for host "${hostId}".`,
        );
      }
      let derivedId: string;
      try {
        derivedId = deriveHostId(candidate.publicKeyPem);
      } catch {
        throw new Error(`Refreshed host/card has invalid publicKeyPem for host "${hostId}".`);
      }
      if (derivedId !== hostId) {
        throw new Error(
          `Refreshed host/card derived hostId mismatch for host "${hostId}": got "${derivedId}".`,
        );
      }
      // Note: `HostCard.signature` is populated exclusively from the enclosing A2A AgentCard's
      // Ed25519 JWS signature (already verified by A2aFleetClient against the pinned key), never
      // via `signCanonicalPayload` over the flattened HostCard.
      return candidate as HostCard;
    };

    const runConnectAttempt = async (
      targetAdapter: TransportAdapter,
      deadlineMs: number | undefined,
      refreshCard: boolean,
    ): Promise<HostCard> => {
      const connectStartedAt = performance.now();
      const hasDeadline = deadlineMs !== undefined;
      const wasAlreadyConnectedAndSubscribed =
        targetAdapter.isConnected() && this.#eventUnsubs.has(hostId);
      const shouldDisconnectOnProbeTimeout = (): boolean =>
        !wasAlreadyConnectedAndSubscribed &&
        !(targetAdapter.isConnected() && this.#eventUnsubs.has(hostId));
      const controller = hasDeadline ? new AbortController() : undefined;
      let timedOut = false;
      let timer: NodeJS.Timeout | undefined;
      let timeoutPromise: Promise<never> | undefined;

      if (hasDeadline) {
        timeoutPromise = new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => {
            timedOut = true;
            const err = createProbeTimeoutError(deadlineMs);
            controller?.abort(err);
            reject(err);
          }, deadlineMs);
          timer.unref();
        });
        timeoutPromise.catch(() => {});
      }

      const disconnectTimedOutAdapter = async (): Promise<void> => {
        const staleUnsub = this.#eventUnsubs.get(hostId);
        if (staleUnsub) {
          this.#eventUnsubs.delete(hostId);
          try {
            staleUnsub();
          } catch {
            // ignore stale unsubscribe cleanup error
          }
        }
        let graceTimer: NodeJS.Timeout | undefined;
        try {
          await Promise.race([
            Promise.resolve(targetAdapter.disconnect()).catch(() => {}),
            new Promise<void>((resolveGrace) => {
              graceTimer = setTimeout(resolveGrace, 50);
              graceTimer.unref();
            }),
          ]);
        } finally {
          if (graceTimer !== undefined) clearTimeout(graceTimer);
        }
      };

      const wrapProbeTimeoutError = (err: unknown): Error => {
        if (err instanceof Error && (err as { code?: unknown }).code === 'HOST_PROBE_TIMEOUT') {
          return err;
        }
        const errMsg = err instanceof Error ? err.message : String(err);
        const wrapped = new Error(
          errMsg || `Host probe timed out after ${deadlineMs}ms for host "${hostId}".`,
        );
        (wrapped as Error & { code?: string; isProbeTimeout?: boolean }).code =
          'HOST_PROBE_TIMEOUT';
        (wrapped as Error & { isProbeTimeout?: boolean }).isProbeTimeout = true;
        return wrapped;
      };

      let card: HostCard;
      let connectRttMs = 0;
      let connectedKind: TransportKind = targetAdapter.kind;
      try {
        try {
          if (wasAlreadyConnectedAndSubscribed && (refreshCard || hasDeadline)) {
            // Live connected + subscribed host: fetch a fresh host/card RPC (bypassing cached relay connect cards)
            // without risking connect()-side abort teardown of the live transport.
            const rawCardInvoke = Promise.resolve().then(() =>
              targetAdapter.invoke<HostCard>({
                method: 'host/card',
                requestId: randomUUID(),
                params: {},
                ...(deadlineMs !== undefined ? { timeoutMs: deadlineMs } : {}),
              }),
            );
            rawCardInvoke.catch(() => {});

            const rawCard = timeoutPromise
              ? await Promise.race([rawCardInvoke, timeoutPromise])
              : await rawCardInvoke;
            card = verifyRefreshedHostCard(rawCard);
          } else {
            const rawConnect = Promise.resolve().then(() =>
              deadlineMs !== undefined && controller !== undefined
                ? targetAdapter.connect({ timeoutMs: deadlineMs, signal: controller.signal })
                : targetAdapter.connect(),
            );
            rawConnect.catch(() => {});

            card = timeoutPromise
              ? await Promise.race([rawConnect, timeoutPromise])
              : await rawConnect;
          }
          connectRttMs = Math.max(0, Math.round(performance.now() - connectStartedAt));
          connectedKind = targetAdapter.getActiveTransportKind?.() ?? targetAdapter.kind;
        } catch (err) {
          const failKind =
            targetAdapter.getActiveTransportKind?.() ?? targetAdapter.kind ?? entry.transport.kind;
          const errMsg = err instanceof Error ? err.message : String(err);
          this.#recordTransportOutcome(hostId, failKind, false, undefined, errMsg);
          if (
            isQuotaExhaustedTransportError(err) ||
            targetAdapter.isRelayQuotaExhausted?.() === true
          ) {
            this.#relayQuotaExhaustedHosts.add(hostId);
          }
          if (timedOut || controller?.signal.aborted) {
            if (shouldDisconnectOnProbeTimeout()) {
              await disconnectTimedOutAdapter();
            }
            throw wrapProbeTimeoutError(err);
          }
          throw err;
        }

        // Keep probe deadline active through event subscription setup
        if (!this.#eventUnsubs.has(hostId)) {
          if (deadlineMs !== undefined && (timedOut || controller?.signal.aborted)) {
            const timeoutErr = createProbeTimeoutError(deadlineMs);
            const failKind =
              targetAdapter.getActiveTransportKind?.() ?? targetAdapter.kind ?? entry.transport.kind;
            this.#recordTransportOutcome(hostId, failKind, false, undefined, timeoutErr.message);
            if (shouldDisconnectOnProbeTimeout()) {
              await disconnectTimedOutAdapter();
            }
            throw timeoutErr;
          }
          const afterSeq = this.#cursors.get(hostId) ?? 0;
          const rawSubscribe = Promise.resolve().then(() =>
            targetAdapter.subscribeEvents(
              afterSeq,
              (ev) => this.ingestEvent(ev),
              () => {
                void this.#resyncHostSessions(hostId);
              },
            ),
          );
          rawSubscribe.catch(() => {});

          let unsub: () => void;
          try {
            unsub = timeoutPromise
              ? await Promise.race([rawSubscribe, timeoutPromise])
              : await rawSubscribe;
          } catch (err) {
            if (timedOut || controller?.signal.aborted) {
              rawSubscribe.then(
                (lateUnsub) => {
                  try {
                    lateUnsub();
                  } catch {
                    // ignore late unsubscribe cleanup error
                  }
                },
                () => {},
              );
              const failKind =
                targetAdapter.getActiveTransportKind?.() ?? targetAdapter.kind ?? entry.transport.kind;
              const errMsg = err instanceof Error ? err.message : String(err);
              this.#recordTransportOutcome(hostId, failKind, false, undefined, errMsg);
              if (shouldDisconnectOnProbeTimeout()) {
                await disconnectTimedOutAdapter();
              }
              throw wrapProbeTimeoutError(err);
            }
            throw err;
          }

          if (this.#eventUnsubs.has(hostId)) {
            try {
              unsub();
            } catch {
              // ignore duplicate subscription cleanup error
            }
          } else {
            this.#eventUnsubs.set(hostId, unsub);
          }
        }
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }

      this.#recordTransportOutcome(hostId, connectedKind, true, connectRttMs);
      if (targetAdapter.isRelayQuotaExhausted?.() === true) {
        this.#relayQuotaExhaustedHosts.add(hostId);
      } else {
        this.#relayQuotaExhaustedHosts.delete(hostId);
      }

      const latestEntry = this.store.loadKnownHosts().find((h) => h.hostId === hostId) ?? entry;
      this.#cards.set(hostId, card);
      this.#trackHostTransportHealth(latestEntry, card, targetAdapter);
      const mergedOverlay = mergeOverlayTransportsFromCard(latestEntry, card);
      const { entry: reconciledEntry, backfilled } = this.#reconcileKnownHostOwnership(
        mergedOverlay,
        card,
      );
      const nowIso = new Date().toISOString();
      const verifiedAgentCard = targetAdapter.getVerifiedAgentCard?.();
      const activeA2aBinding = targetAdapter.getActiveA2aBinding?.();
      if (verifiedAgentCard !== undefined) {
        this.#agentCards.set(hostId, {
          agentCard: verifiedAgentCard,
          ...(activeA2aBinding !== undefined ? { binding: activeA2aBinding } : {}),
          fetchedAt: nowIso,
        });
      }
      this.store.upsertKnownHost({
        ...reconciledEntry,
        displayName: card.displayName,
        ...(card.encryptionPublicKeyPem !== undefined
          ? { encryptionPublicKeyPem: card.encryptionPublicKeyPem }
          : reconciledEntry.encryptionPublicKeyPem !== undefined
            ? { encryptionPublicKeyPem: reconciledEntry.encryptionPublicKeyPem }
            : {}),
        lastSeenAt: nowIso,
        ...(HostCardSchema.safeParse(card).success ? { cachedCard: card } : {}),
        ...(verifiedAgentCard !== undefined
          ? { agentCard: verifiedAgentCard }
          : reconciledEntry.agentCard !== undefined
            ? { agentCard: reconciledEntry.agentCard }
            : {}),
        ...(activeA2aBinding !== undefined
          ? { a2aBinding: activeA2aBinding }
          : reconciledEntry.a2aBinding !== undefined
            ? { a2aBinding: reconciledEntry.a2aBinding }
            : {}),
      });
      if (backfilled) {
        this.store.appendAudit({
          hostId,
          event: 'host.known_host_ownership_backfilled',
          actor: 'system_crypto_reconcile',
          details: {
            identityProvider: reconciledEntry.identityProvider ?? null,
            ownerSub: reconciledEntry.ownerSub ?? null,
            ownerEmail: reconciledEntry.ownerEmail ?? null,
          },
        });
      }

      // One-time best-effort background peer/enroll to backfill legacy peer ownership on remote HostDaemon
      if (card.enrollmentEnabled === true && !this.#isLocalHostId(hostId)) {
        const activeAuth = this.#loadActiveAuthSession();
        if (
          activeAuth?.attestation?.provider === 'google-oidc-broker' &&
          !this.#peerOwnershipBackfillAttempted.has(hostId)
        ) {
          this.#peerOwnershipBackfillAttempted.add(hostId);
          try {
            void Promise.resolve(
              targetAdapter.invoke({
                method: 'peer/enroll',
                requestId: randomUUID(),
                timeoutMs: 5_000,
                params: { attestation: activeAuth.attestation },
              }),
            ).catch(() => {
              this.#peerOwnershipBackfillAttempted.delete(hostId);
            });
          } catch {
            // Never fail ensureConnected on best-effort ownership backfill; allow retry on next reconnect
            this.#peerOwnershipBackfillAttempted.delete(hostId);
          }
        }
      }

      return card;
    };

    const wantsCardRefresh = opts?.refreshCard === true;

    if (effectiveTimeoutMs !== undefined) {
      // If a full-budget ordinary connect is already in flight, reuse it within our probe deadline
      // without aborting or disconnecting the ordinary operation if the probe deadline elapses.
      const existingFullConnect = this.#connectInFlight.get(hostId);
      if (existingFullConnect) {
        let raceTimer: NodeJS.Timeout | undefined;
        try {
          const card = await Promise.race([
            existingFullConnect,
            new Promise<never>((_resolve, reject) => {
              raceTimer = setTimeout(() => {
                reject(createProbeTimeoutError(effectiveTimeoutMs));
              }, effectiveTimeoutMs);
              raceTimer.unref();
            }),
          ]);
          return { adapter: this.#adapters.get(hostId) ?? activeAdapter, card };
        } finally {
          if (raceTimer !== undefined) clearTimeout(raceTimer);
        }
      }

      let probeInFlight = this.#probeConnectInFlight.get(hostId);
      if (!probeInFlight) {
        const probePromise = runConnectAttempt(
          activeAdapter,
          effectiveTimeoutMs,
          wantsCardRefresh,
        ).finally(() => {
          if (this.#probeConnectInFlight.get(hostId) === probePromise) {
            this.#probeConnectInFlight.delete(hostId);
          }
        });
        this.#probeConnectInFlight.set(hostId, probePromise);
        probeInFlight = probePromise;
      }
      const card = await probeInFlight;
      return { adapter: this.#adapters.get(hostId) ?? activeAdapter, card };
    }

    // Ordinary operation (full adapter connection budget — never bounded by short probe timeout)
    let inFlight = this.#connectInFlight.get(hostId);
    if (!inFlight) {
      const inFlightProbe = this.#probeConnectInFlight.get(hostId);
      if (inFlightProbe) {
        try {
          const card = await inFlightProbe;
          return { adapter: this.#adapters.get(hostId) ?? activeAdapter, card };
        } catch (err) {
          if (!isProbeTimeoutError(err)) {
            throw err;
          }
          // Probe timed out / aborted under short deadline; transparently fall through to full-budget connect
        }
      }

      inFlight = this.#connectInFlight.get(hostId);
      if (!inFlight) {
        const fullAdapter = this.#adapters.get(hostId) ?? activeAdapter;
        const connectPromise = runConnectAttempt(fullAdapter, undefined, wantsCardRefresh).finally(
          () => {
            if (this.#connectInFlight.get(hostId) === connectPromise) {
              this.#connectInFlight.delete(hostId);
            }
          },
        );
        this.#connectInFlight.set(hostId, connectPromise);
        inFlight = connectPromise;
      }
    }

    const card = await inFlight;
    return { adapter: this.#adapters.get(hostId) ?? activeAdapter, card };
  }

  async #resyncHostSessions(hostId: string): Promise<void> {
    const adapter = this.#adapters.get(hostId);
    if (!adapter || !adapter.isConnected()) return;
    try {
      let res: { sessions: RemoteSessionState[] };
      try {
        res = await adapter.invoke<{ sessions: RemoteSessionState[] }>({
          method: 'session/list',
          params: { includeDisposed: true, includeHistory: true },
          requestId: randomUUID(),
        });
      } catch {
        res = await adapter.invoke<{ sessions: RemoteSessionState[] }>({
          method: 'session/list',
          params: { includeDisposed: false },
          requestId: randomUUID(),
        });
      }
      for (const s of res.sessions) {
        this.#upsertSession(s);
      }
    } catch {
      // ignore background resync failure
    }
  }

  #upsertSession(sess: RemoteSessionState): void {
    this.#sessions.set(sessionKey(sess.hostId, sess.sessionId), sess);
    for (const apr of sess.inputNeeded) {
      if (apr.status === 'pending') {
        this.#pendingApprovals.set(apr.approvalId, apr);
      } else {
        this.#pendingApprovals.delete(apr.approvalId);
      }
    }
    this.store.saveSessionsCache([...this.#sessions.values()]);
  }

  #emitLocalEvent(type: EventType, payload: Record<string, unknown>): void {
    const nextSeq = (this.#cursors.get(this.identity.hostId) ?? 0) + 1;
    this.ingestEvent({
      eventSeq: nextSeq,
      eventId: randomUUID(),
      hostId: this.identity.hostId,
      type,
      timestamp: new Date().toISOString(),
      payload,
    });
  }

  /**
   * Ingests an EventEnvelope from a remote Host Daemon (or test harness),
   * updates local caches & pending approval queue, and immediately wakes matching `waitEvent` waiters.
   */
  ingestEvent(ev: EventEnvelope): void {
    const prevCursor = this.#cursors.get(ev.hostId) ?? 0;
    if (ev.eventSeq > prevCursor) {
      this.#cursors.set(ev.hostId, ev.eventSeq);
    }

    if (
      this.#localHostCard &&
      ev.hostId === this.#localHostCard.hostId &&
      LOCAL_CARD_INVALIDATING_EVENTS.has(ev.type)
    ) {
      this.#localHostCardFetchedAtMs = 0;
    }

    // Deduplicate remote + local swarm.board_post events strictly once per (swarmId, post.seq)
    if (ev.type === 'swarm.board_post' && ev.hostId !== this.identity.hostId) {
      const p = (ev.payload ?? {}) as Record<string, unknown>;
      const sId = typeof p['swarmId'] === 'string' ? p['swarmId'] : '';
      const postObj =
        p['post'] && typeof p['post'] === 'object' && !Array.isArray(p['post'])
          ? (p['post'] as Record<string, unknown>)
          : null;
      const postSeq = typeof postObj?.['seq'] === 'number' ? postObj['seq'] : 0;
      if (sId && postSeq > 0) {
        const dedupeKey = `${sId}:${postSeq}`;
        if (this.#emittedBoardPostKeys.has(dedupeKey)) {
          return;
        }
        this.#emittedBoardPostKeys.add(dedupeKey);
        if (this.#emittedBoardPostKeys.size > 4096) {
          const oldest = this.#emittedBoardPostKeys.values().next().value;
          if (oldest !== undefined) this.#emittedBoardPostKeys.delete(oldest);
        }
      }
    }

    this.#eventRing.push(ev);
    if (this.#eventRing.length > MAX_EVENT_RING) {
      this.#eventRing.splice(0, this.#eventRing.length - MAX_EVENT_RING);
    }
    this.metrics.recordEvent();
    if (ev.type === 'session.created') {
      this.metrics.recordSessionCreated();
    } else if (ev.type === 'turn.completed') {
      this.metrics.recordSessionCompleted();
    } else if (ev.type === 'turn.failed') {
      this.metrics.recordSessionFailed();
    }

    const payload = (ev.payload ?? {}) as Record<string, unknown>;
    if (ev.sessionId) {
      const sKey = sessionKey(ev.hostId, ev.sessionId);
      if (ev.type === 'session.disposed') {
        this.#sessionStreams.delete(sKey);
      } else {
        const streamEntry = eventEnvelopeToStreamEntry(ev);
        if (streamEntry) {
          let buf = this.#sessionStreams.get(sKey);
          if (!buf) {
            buf = new SessionStreamRingBuffer({
              maxEntries: DEFAULT_SESSION_STREAM_MAX_ENTRIES,
              maxBytes: DEFAULT_SESSION_STREAM_MAX_BYTES,
            });
            this.#sessionStreams.set(sKey, buf);
          }
          buf.push(streamEntry);
        }
      }
      this.#recordSwarmEventMessage(ev, payload);
    }

    if (ev.type === 'approval.requested' && payload['approval']) {
      const apr = payload['approval'] as ApprovalRequest;
      this.#pendingApprovals.set(apr.approvalId, apr);
      if (ev.sessionId) {
        const s = this.#sessions.get(sessionKey(ev.hostId, ev.sessionId));
        if (s) {
          this.#upsertSession({
            ...s,
            lifecycle: 'needs_input',
            lastEventSeq: Math.max(s.lastEventSeq, ev.eventSeq),
            inputNeeded: [...s.inputNeeded.filter((a) => a.approvalId !== apr.approvalId), apr],
            updatedAt: ev.timestamp,
          });
        }
      }
    } else if (ev.type === 'approval.resolved') {
      const approvalObj = payload['approval'] as { approvalId?: string } | undefined;
      const approvalId =
        typeof payload['approvalId'] === 'string'
          ? payload['approvalId']
          : typeof approvalObj?.approvalId === 'string'
            ? approvalObj.approvalId
            : '';
      if (approvalId) {
        this.#pendingApprovals.delete(approvalId);
      }
      if (ev.sessionId) {
        const s = this.#sessions.get(sessionKey(ev.hostId, ev.sessionId));
        if (s) {
          const remaining = s.inputNeeded.filter((a) => a.approvalId !== approvalId);
          this.#upsertSession({
            ...s,
            lifecycle: remaining.length > 0 ? 'needs_input' : 'running',
            lastEventSeq: Math.max(s.lastEventSeq, ev.eventSeq),
            inputNeeded: remaining,
            updatedAt: ev.timestamp,
          });
        }
      }
    } else if (
      (ev.type === 'session.created' || ev.type === 'session.state') &&
      payload['session']
    ) {
      const incoming = payload['session'] as RemoteSessionState;
      const prevCached = this.#sessions.get(sessionKey(incoming.hostId, incoming.sessionId));
      this.#upsertSession(
        incoming.driverProfile === undefined && prevCached?.driverProfile !== undefined
          ? { ...incoming, driverProfile: prevCached.driverProfile }
          : incoming,
      );
    } else if (
      (ev.type === 'turn.completed' ||
        ev.type === 'turn.failed' ||
        ev.type === 'turn.cancelled' ||
        ev.type === 'session.disposed') &&
      ev.sessionId
    ) {
      const s = this.#sessions.get(sessionKey(ev.hostId, ev.sessionId));
      if (s) {
        const nextLifecycle: RemoteSessionState['lifecycle'] =
          ev.type === 'turn.completed'
            ? 'completed'
            : ev.type === 'turn.failed'
              ? 'failed'
              : ev.type === 'session.disposed'
                ? 'disposed'
                : 'idle';
        const payloadSnap = payload['snapshot'] as RemoteSessionState['latestSnapshot'] | undefined;
        const snapText =
          typeof payloadSnap?.text === 'string'
            ? payloadSnap.text
            : typeof payload['text'] === 'string'
              ? payload['text']
              : s.latestSnapshot?.text;
        this.#upsertSession({
          ...s,
          lifecycle: nextLifecycle,
          lastEventSeq: Math.max(s.lastEventSeq, ev.eventSeq),
          ...(payloadSnap
            ? { latestSnapshot: payloadSnap }
            : snapText !== undefined
              ? {
                  latestSnapshot: {
                    turnId: ev.turnId ?? s.activeTurnId ?? 'turn',
                    status:
                      ev.type === 'turn.completed'
                        ? 'completed'
                        : ev.type === 'turn.failed'
                          ? 'failed'
                          : 'cancelled',
                    text: snapText,
                    truncated: Boolean(payload['truncated']),
                    error: typeof payload['error'] === 'string' ? payload['error'] : undefined,
                    modifiedFiles: Array.isArray(payload['modifiedFiles'])
                      ? (payload['modifiedFiles'] as string[])
                      : s.latestSnapshot?.modifiedFiles ?? [],
                    updatedAt: ev.timestamp,
                  },
                }
              : {}),
          updatedAt: ev.timestamp,
        });
      }
    }

    // Wake any matching waiters immediately (and notify active waiters of streaming activity)
    for (const waiter of [...this.#waiters]) {
      if (this.#eventMatchesWaiter(ev, waiter)) {
        this.#waiters.delete(waiter);
        if (waiter.timer) clearTimeout(waiter.timer);
        waiter.cleanup?.();
        waiter.resolve({ events: [ev], timedOut: false, heartbeat: false });
      } else if (
        waiter.onActivity &&
        (ev.type === 'turn.delta' || ev.type === 'turn.tool_call') &&
        this.#eventMatchesWaiterScope(ev, waiter)
      ) {
        waiter.onActivity(ev);
      }
    }

    const hubEventSeq = this.#nextHubEventSeq++;
    this.#hubEventLog.push({ seq: hubEventSeq, event: ev });
    if (this.#hubEventLog.length > MAX_EVENT_RING) {
      this.#hubEventLog.splice(0, this.#hubEventLog.length - MAX_EVENT_RING);
    }
    for (const listener of [...this.#eventSubscribers]) {
      try {
        listener(hubEventSeq, ev);
      } catch {
        // Isolate subscriber exceptions from Hub ingestion.
      }
    }
  }

  getLatestEventSeq(): number {
    return this.#nextHubEventSeq - 1;
  }

  getHubEventsSince(sinceSeq: number): Array<{ readonly seq: number; readonly event: EventEnvelope }> {
    const threshold = Math.max(0, Math.floor(sinceSeq));
    return this.#hubEventLog.filter((entry) => entry.seq > threshold);
  }

  subscribeEvents(listener: (seq: number, event: EventEnvelope) => void): () => void {
    this.#eventSubscribers.add(listener);
    return () => {
      this.#eventSubscribers.delete(listener);
    };
  }

  #eventMatchesWaiterScope(
    ev: EventEnvelope,
    w: Pick<EventWaiter, 'hostId' | 'sessionIds' | 'swarmId'>,
  ): boolean {
    if (w.hostId && ev.hostId !== w.hostId) return false;
    if (w.sessionIds && w.sessionIds.size > 0) {
      if (!ev.sessionId || !w.sessionIds.has(ev.sessionId)) return false;
    }
    if (w.swarmId) {
      const payloadRec =
        ev.payload && typeof ev.payload === 'object' && !Array.isArray(ev.payload)
          ? (ev.payload as Record<string, unknown>)
          : null;
      const payloadSession =
        payloadRec?.['session'] &&
        typeof payloadRec['session'] === 'object' &&
        !Array.isArray(payloadRec['session'])
          ? (payloadRec['session'] as Record<string, unknown>)
          : null;
      const payloadSessionSwarm =
        payloadSession?.['swarmContext'] &&
        typeof payloadSession['swarmContext'] === 'object' &&
        !Array.isArray(payloadSession['swarmContext'])
          ? (payloadSession['swarmContext'] as Record<string, unknown>)['swarmId']
          : undefined;
      const payloadSwarm =
        payloadRec?.['swarmContext'] &&
        typeof payloadRec['swarmContext'] === 'object' &&
        !Array.isArray(payloadRec['swarmContext'])
          ? (payloadRec['swarmContext'] as Record<string, unknown>)['swarmId']
          : (payloadRec?.['swarmId'] ?? payloadSessionSwarm);
      const sessSwarm = ev.sessionId
        ? this.#sessions.get(sessionKey(ev.hostId, ev.sessionId))?.swarmContext?.swarmId
        : undefined;
      if (payloadSwarm !== w.swarmId && sessSwarm !== w.swarmId) {
        return false;
      }
    }
    return true;
  }

  #eventMatchesWaiter(ev: EventEnvelope, w: EventWaiter): boolean {
    if (!this.#eventMatchesWaiterScope(ev, w)) return false;
    if (w.eventTypes && w.eventTypes.size > 0 && !w.eventTypes.has(ev.type)) {
      if (!(w.wakeOnFailedSessionState === true && isTerminalFailedSessionStateEvent(ev))) {
        return false;
      }
    }
    if (w.afterBoardSeq !== undefined && ev.type === 'swarm.board_post') {
      const payloadRec =
        ev.payload && typeof ev.payload === 'object' && !Array.isArray(ev.payload)
          ? (ev.payload as Record<string, unknown>)
          : null;
      const postObj =
        payloadRec?.['post'] && typeof payloadRec['post'] === 'object' && !Array.isArray(payloadRec['post'])
          ? (payloadRec['post'] as Record<string, unknown>)
          : null;
      const postSeq = typeof postObj?.['seq'] === 'number' ? postObj['seq'] : 0;
      if (postSeq <= w.afterBoardSeq) return false;
    }
    const minSeq = w.afterEventSeq[ev.hostId] ?? 0;
    return ev.eventSeq > minSeq;
  }

  getCursorsRecord(): Record<string, number> {
    return Object.fromEntries(this.#cursors.entries());
  }

  recordTransportFailover(
    hostId: string,
    fromKind: TransportKind,
    toKind: TransportKind,
    reason?: string,
  ): void {
    if (fromKind === toKind) return;
    this.#degradedTransports.set(hostId, {
      fromKind,
      toKind,
      ...(reason !== undefined ? { reason } : {}),
      updatedAt: new Date().toISOString(),
    });
    this.#lastObservedActiveTransport.set(hostId, toKind);
  }

  #resolvePreferredTransportKind(
    entry: KnownHostEntry | undefined,
    card: HostCard | undefined,
    adapter: TransportAdapter | undefined,
    hubConfig: HubConfig,
  ): {
    readonly activeKind: TransportKind;
    readonly preferredKind: TransportKind;
    readonly configuredKinds: readonly TransportKind[];
  } {
    const activeKind: TransportKind =
      adapter?.getActiveTransportKind?.() ??
      adapter?.kind ??
      entry?.transport.kind ??
      card?.transports[0]?.kind ??
      'https-mtls';
    const entryTransports =
      entry?.transports && entry.transports.length > 0
        ? entry.transports
        : entry
          ? [entry.transport, ...(entry.fallbackTransports ?? [])]
          : [];
    const configuredKinds: TransportKind[] = [
      ...new Set(
        entryTransports.length > 0
          ? entryTransports.map((t) => t.kind)
          : card && card.transports.length > 0
            ? card.transports.map((t) => t.kind)
            : [activeKind],
      ),
    ];
    const transportOrder =
      adapter?.getTransportOrder?.() ??
      entry?.transportOrder ??
      hubConfig.defaultTransportOrder ??
      DEFAULT_TRANSPORT_ORDER;
    const preferredKind =
      transportOrder.find((k) => configuredKinds.includes(k)) ??
      configuredKinds[0] ??
      activeKind;
    return { activeKind, preferredKind, configuredKinds };
  }

  #recordTransportOutcome(
    hostId: string,
    kind: TransportKind,
    healthy: boolean,
    rttMs?: number,
    errorMessage?: string,
  ): void {
    let byKind = this.#transportDiagnostics.get(hostId);
    if (!byKind) {
      byKind = new Map<TransportKind, HostTransportDiagnostic>();
      this.#transportDiagnostics.set(hostId, byKind);
    }
    const prev = byKind.get(kind);
    const nowIso = new Date().toISOString();
    const trimmedErr = errorMessage ? errorMessage.slice(0, 1024) : undefined;
    if (healthy && rttMs !== undefined) {
      this.metrics.recordTransportRtt(kind, rttMs);
    }
    byKind.set(kind, {
      transport: kind,
      healthy,
      ...(rttMs !== undefined
        ? { rttMs: Math.max(0, Math.round(rttMs)) }
        : prev?.rttMs !== undefined
          ? { rttMs: prev.rttMs }
          : {}),
      ...(healthy
        ? { lastSuccessAt: nowIso }
        : prev?.lastSuccessAt !== undefined
          ? { lastSuccessAt: prev.lastSuccessAt }
          : {}),
      ...(healthy
        ? prev?.lastError !== undefined
          ? { lastError: prev.lastError }
          : {}
        : trimmedErr !== undefined
          ? { lastError: trimmedErr, lastErrorAt: nowIso }
          : prev?.lastError !== undefined
            ? { lastError: prev.lastError, lastErrorAt: prev.lastErrorAt ?? nowIso }
            : {}),
      ...(healthy && prev?.lastErrorAt !== undefined ? { lastErrorAt: prev.lastErrorAt } : {}),
    });
  }

  #getTransportDiagnosticsForHost(
    hostId: string,
    entry?: KnownHostEntry,
    card?: HostCard,
    adapter?: TransportAdapter,
  ): HostTransportDiagnostic[] {
    const byKind = this.#transportDiagnostics.get(hostId);
    const configuredKinds = new Set<TransportKind>();
    if (entry) {
      for (const t of [entry.transport, ...(entry.transports ?? []), ...(entry.fallbackTransports ?? [])]) {
        configuredKinds.add(t.kind);
      }
    }
    if (card) {
      for (const t of card.transports) {
        configuredKinds.add(t.kind);
      }
    }
    if (byKind) {
      for (const kind of byKind.keys()) {
        configuredKinds.add(kind);
      }
    }

    const activeKind = adapter?.isConnected()
      ? (adapter.getActiveTransportKind?.() ?? adapter.kind)
      : undefined;

    const result: HostTransportDiagnostic[] = [];
    for (const kind of configuredKinds) {
      const recorded = byKind?.get(kind);
      if (recorded) {
        result.push({
          ...recorded,
          ...(activeKind === kind ? { healthy: true } : {}),
        });
      } else {
        result.push({
          transport: kind,
          healthy: activeKind === kind,
        });
      }
    }
    return result;
  }

  #trackHostTransportHealth(
    entry: KnownHostEntry | undefined,
    card: HostCard | undefined,
    adapter: TransportAdapter | undefined,
  ): void {
    const hostId = entry?.hostId ?? card?.hostId ?? adapter?.hostId;
    if (!hostId || !adapter) return;
    const hubConfig = this.store.loadHubConfig();
    const { activeKind, preferredKind, configuredKinds } = this.#resolvePreferredTransportKind(
      entry,
      card,
      adapter,
      hubConfig,
    );
    const prevKind = this.#lastObservedActiveTransport.get(hostId);
    this.#lastObservedActiveTransport.set(hostId, activeKind);

    if (adapter.isConnected()) {
      const byKind = this.#transportDiagnostics.get(hostId);
      if (!byKind?.has(activeKind)) {
        this.#recordTransportOutcome(hostId, activeKind, true);
      }
      if (configuredKinds.length > 1 && activeKind !== preferredKind) {
        if (!this.#degradedTransports.has(hostId) || (prevKind && prevKind !== activeKind)) {
          this.metrics.recordTransportFailover();
        }
        const prevDegraded = this.#degradedTransports.get(hostId);
        const prevDiagErr = byKind?.get(preferredKind)?.lastError;
        const genericFallbackReason = `active transport failed over from ${preferredKind} to ${activeKind}`;
        const preservedReason =
          (prevDegraded?.reason && !prevDegraded.reason.startsWith('active transport failed over')
            ? prevDegraded.reason
            : undefined) ??
          (prevDiagErr && !prevDiagErr.startsWith('active transport failed over')
            ? prevDiagErr
            : undefined);
        const reason = preservedReason ?? genericFallbackReason;
        this.#degradedTransports.set(hostId, {
          fromKind: prevKind && prevKind !== activeKind ? prevKind : preferredKind,
          toKind: activeKind,
          reason,
          updatedAt: new Date().toISOString(),
        });
        this.#recordTransportOutcome(hostId, preferredKind, false, undefined, reason);
      } else if (activeKind === preferredKind) {
        this.#degradedTransports.delete(hostId);
      }
    }
  }

  #recordSwarmEventMessage(ev: EventEnvelope, payload: Record<string, unknown>): void {
    if (!ev.sessionId) return;
    const notable = new Set([
      'session.created',
      'turn.completed',
      'turn.failed',
      'turn.cancelled',
      'approval.requested',
      'approval.resolved',
      'session.disposed',
    ]);
    if (!notable.has(ev.type)) return;

    const cachedSess = this.#sessions.get(sessionKey(ev.hostId, ev.sessionId));
    const payloadSess =
      payload['session'] && typeof payload['session'] === 'object'
        ? (payload['session'] as Partial<RemoteSessionState>)
        : undefined;
    const rawCtx =
      payload['swarmContext'] ?? payloadSess?.swarmContext ?? cachedSess?.swarmContext;
    const parsedCtx = SwarmSessionContextSchema.safeParse(rawCtx);
    if (!parsedCtx.success) return;

    const ctx: SwarmSessionContext = parsedCtx.data;
    const seq = (this.#swarmRemoteSeq.get(ctx.swarmId) ?? 0) + 1;
    this.#swarmRemoteSeq.set(ctx.swarmId, seq);

    let text: string;
    if (ev.type === 'session.created') {
      text = `Remote session ${ev.sessionId} started on host ${ev.hostId}.`;
    } else if (ev.type === 'turn.completed') {
      text = `Remote turn completed (${ev.turnId ?? ev.sessionId}).`;
    } else if (ev.type === 'turn.failed') {
      const errMsg = typeof payload['error'] === 'string' ? `: ${payload['error']}` : '';
      text = `Remote turn failed${errMsg}`;
    } else if (ev.type === 'turn.cancelled') {
      text = `Remote turn cancelled (${ev.turnId ?? ev.sessionId}).`;
    } else if (ev.type === 'approval.requested') {
      const apr = payload['approval'] as { toolSummary?: string } | undefined;
      text = `Approval requested: ${apr?.toolSummary ?? 'tool permission'}`;
    } else if (ev.type === 'approval.resolved') {
      const apr = payload['approval'] as { status?: string } | undefined;
      text = `Approval resolved (${apr?.status ?? 'done'}).`;
    } else {
      text = `Remote session ${ev.sessionId} disposed.`;
    }

    const list = this.#swarmRemoteMessages.get(ctx.swarmId) ?? [];
    list.push({
      seq,
      agent: ctx.workerName,
      text,
      time: ev.timestamp,
    });
    if (list.length > MAX_SWARM_REMOTE_MESSAGES) {
      list.splice(0, list.length - MAX_SWARM_REMOTE_MESSAGES);
    }
    this.#swarmRemoteMessages.set(ctx.swarmId, list);
  }

  // -------------------------------------------------------------------------
  // Placement Scorer
  // -------------------------------------------------------------------------

  #countUndisposedTrackedSessions(hostId: string): number {
    let count = 0;
    for (const sess of this.#sessions.values()) {
      if (sess.hostId === hostId && sess.lifecycle !== 'disposed' && sess.persistedHistory !== true) {
        count += 1;
      }
    }
    return count;
  }

  selectHostForSession(
    candidates: readonly HostCard[],
    opts: {
      readonly hostId?: string | undefined;
      readonly requirements?:
        | {
            readonly platform?: HostPlatform | undefined;
            readonly minMemoryGiB?: number | undefined;
            readonly minCpuCount?: number | undefined;
          }
        | undefined;
      readonly workspaceId?: string | undefined;
      readonly cwd?: string | undefined;
      readonly requestedMode?: PermissionMode | undefined;
      readonly driverKind?: SelectableDriverKind | undefined;
      readonly driverProfile?: string | undefined;
      readonly excludeHostIds?: ReadonlySet<string> | undefined;
    },
  ): { readonly card: HostCard; readonly reason: string } {
    if (opts.hostId) {
      const pinned = candidates.find((c) => c.hostId === opts.hostId);
      if (!pinned) {
        throw new Error(`Requested hostId "${opts.hostId}" is not online or not paired.`);
      }
      return { card: pinned, reason: `pinned to hostId ${pinned.hostId}` };
    }

    const filtered = candidates.filter((c) => {
      if (opts.excludeHostIds?.has(c.hostId)) {
        return false;
      }
      if (opts.requirements?.platform && c.resources.platform !== opts.requirements.platform) {
        return false;
      }
      if (
        opts.requirements?.minMemoryGiB !== undefined &&
        c.resources.memoryBytes < opts.requirements.minMemoryGiB * 1024 ** 3
      ) {
        return false;
      }
      if (
        opts.requirements?.minCpuCount !== undefined &&
        c.resources.cpuCount < opts.requirements.minCpuCount
      ) {
        return false;
      }
      if (
        opts.requestedMode &&
        PERMISSION_MODE_RANK[c.maxAllowedMode] < PERMISSION_MODE_RANK[opts.requestedMode]
      ) {
        return false;
      }
      if (opts.cwd && !c.allowArbitraryCwd && !c.unrestrictedTurbo) {
        return false;
      }
      if (
        opts.workspaceId &&
        !c.workspaces.some((w) => w.id === opts.workspaceId) &&
        !(opts.workspaceId === '*' && (c.allowArbitraryCwd || c.unrestrictedTurbo))
      ) {
        return false;
      }
      if (opts.driverKind) {
        if (c.drivers.length === 0) {
          if (opts.driverKind !== DEFAULT_HOST_DRIVER) return false;
        } else {
          const matchedDriver = c.drivers.find(
            (d) => d.kind === opts.driverKind && d.available,
          );
          if (!matchedDriver) return false;
          if (
            opts.driverProfile &&
            matchedDriver.profiles &&
            matchedDriver.profiles.length > 0 &&
            !matchedDriver.profiles.some((p) => p.id === opts.driverProfile)
          ) {
            return false;
          }
        }
      }
      return true;
    });

    if (filtered.length === 0) {
      throw new Error('No online remote host satisfies the requested placement requirements.');
    }

    const effectiveLoad = (c: HostCard): number => {
      const trackedLive = this.#countUndisposedTrackedSessions(c.hostId);
      return Math.max(c.activeSessions, trackedLive) + c.pendingCreations;
    };

    // Strict tie-break order:
    // (1) allowlisted workspace match -> (2) lowest effective load (max(activeSessions, trackedLive) + pendingCreations)
    // -> (3) least-recently-selected round-robin -> (4) hostId
    const sorted = [...filtered].sort((a, b) => {
      const wsA = opts.workspaceId && a.workspaces.some((w) => w.id === opts.workspaceId) ? 0 : 1;
      const wsB = opts.workspaceId && b.workspaces.some((w) => w.id === opts.workspaceId) ? 0 : 1;
      if (wsA !== wsB) return wsA - wsB;

      const loadA = effectiveLoad(a);
      const loadB = effectiveLoad(b);
      if (loadA !== loadB) return loadA - loadB;

      const lruA = this.#lastSelectedAt.get(a.hostId) ?? 0;
      const lruB = this.#lastSelectedAt.get(b.hostId) ?? 0;
      if (lruA !== lruB) return lruA - lruB;

      return a.hostId.localeCompare(b.hostId);
    });

    const chosen = sorted[0]!;
    const chosenLoad = effectiveLoad(chosen);
    this.#lastSelectedAt.set(chosen.hostId, Date.now());
    return {
      card: chosen,
      reason: `auto-placed on ${chosen.displayName} (${chosen.hostId}; load=${chosenLoad})`,
    };
  }

  // -------------------------------------------------------------------------
  // Lease Selection & Human Lease Management
  // -------------------------------------------------------------------------

  #resolveLeaseForSession(
    hostCard: HostCard,
    workspaceId: string | undefined,
    requestedMode: PermissionMode | undefined,
    knownHost?: KnownHostEntry | undefined,
  ): CapabilityLease {
    const now = Date.now();
    // Prune expired finite leases; permanent leases (expiresAt === null) never expire
    this.#leases = this.#leases.filter((l) => !isLeaseExpired(l, now));

    // Search for a matching pre-minted human lease first (mandatory for turbo)
    const matching = this.#leases.find((l) => {
      if (l.subjectHostId !== hostCard.hostId) return false;
      if (!verifyCapabilityLease(l, { expectedSubjectHostId: hostCard.hostId, nowMs: now }).valid) {
        return false;
      }
      if (
        workspaceId &&
        !l.allowedWorkspaces.includes('*') &&
        !l.allowedWorkspaces.includes(workspaceId)
      ) {
        return false;
      }
      if (requestedMode && PERMISSION_MODE_RANK[l.maxMode] < PERMISSION_MODE_RANK[requestedMode]) {
        return false;
      }
      if (requestedMode === 'turbo' && !l.humanAuthorized) return false;
      return true;
    });
    if (matching) return matching;

    if (this.#isLocalHostId(hostCard.hostId)) {
      if (
        requestedMode &&
        PERMISSION_MODE_RANK[hostCard.maxAllowedMode] < PERMISSION_MODE_RANK[requestedMode]
      ) {
        throw new Error(
          `Requested mode "${requestedMode}" exceeds local host maxAllowedMode "${hostCard.maxAllowedMode}".`,
        );
      }
      if (
        requestedMode === 'turbo' &&
        readLocalHostPolicyFile(this.store.configDir, hostCard.hostId).allowTurbo !== true
      ) {
        throw new Error(
          `Turbo mode is disabled on local host "${hostCard.hostId}" (allowTurbo=false).`,
        );
      }
      const localMode: PermissionMode = requestedMode ?? hostCard.defaultMode ?? 'bridged';
      return createCapabilityLease({
        issuerPublicKeyPem: this.identity.publicKeyPem,
        issuerPrivateKeyPem: this.identity.privateKeyPem,
        subjectHostId: hostCard.hostId,
        humanAuthorized: true,
        allowedWorkspaces: workspaceId ? [workspaceId] : ['*'],
        allowedIsolations: ['worktree', 'folder', 'none'],
        maxMode: localMode,
        maxDepth: MAX_DELEGATION_DEPTH,
        ttlSec: 14_400,
      });
    }

    if (requestedMode === 'turbo') {
      const entry =
        knownHost ?? this.store.loadKnownHosts().find((h) => h.hostId === hostCard.hostId);
      const isAutoEnrolled =
        entry?.enrolledVia === 'google_oidc_auto' || entry?.enrolledVia === 'overlay_whois_auto';
      if (isAutoEnrolled) {
        this.#stepUpRequiredHosts.add(hostCard.hostId);
        throw new Error(
          `TURBO_STEP_UP_REQUIRED: auto-enrolled host "${hostCard.hostId}" (capped at "${entry.autoEnrolledMode ?? 'sandbox_auto'}") requires explicit human SAS step-up before using "turbo". Complete SAS verification in the Remote Fleet MCP App or run \`antigravity-remote host promote-peer ${this.identity.hostId} --mode turbo --sas <6-digit-code>\` on the target host.`,
        );
      }
      throw new Error(
        `No valid human-authorized turbo lease found for host "${hostCard.hostId}". Mint one via MCP App Lease Wizard or \`antigravity-remote lease mint ${hostCard.hostId} --mode turbo --confirm-turbo\`.`,
      );
    }

    // Mint an automatic non-turbo session lease scoped to requested workspace(s)
    const mode: 'bridged' | 'sandbox_auto' =
      requestedMode === 'sandbox_auto' ? 'sandbox_auto' : 'bridged';
    const allowArbitrary =
      hostCard.allowArbitraryCwd === true || hostCard.unrestrictedTurbo === true;
    const workspaces = workspaceId
      ? [workspaceId]
      : hostCard.workspaces.length > 0
        ? hostCard.workspaces.map((w) => w.id)
        : allowArbitrary
          ? ['*']
          : [];

    const entry =
      knownHost ?? this.store.loadKnownHosts().find((h) => h.hostId === hostCard.hostId);
    const isAutoEnrolled =
      entry?.enrolledVia === 'google_oidc_auto' || entry?.enrolledVia === 'overlay_whois_auto';

    if (isAutoEnrolled) {
      const autoLease = createAutoEnrolledLease({
        issuerPublicKeyPem: this.identity.publicKeyPem,
        issuerPrivateKeyPem: this.identity.privateKeyPem,
        subjectHostId: hostCard.hostId,
        allowedWorkspaces: workspaces.length > 0 ? workspaces : ['*'],
        allowedIsolations: ['worktree', 'folder', 'none'],
        maxMode: mode,
        maxDepth: MAX_DELEGATION_DEPTH,
        ...(entry.defaultLeasePermanent === true
          ? { permanent: true }
          : { ttlSec: DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC }),
        nowMs: now,
      });
      this.#leases.push(autoLease);
      this.store.saveLeases(this.#leases);
      return autoLease;
    }

    return createCapabilityLease({
      issuerPublicKeyPem: this.identity.publicKeyPem,
      issuerPrivateKeyPem: this.identity.privateKeyPem,
      subjectHostId: hostCard.hostId,
      humanAuthorized: false,
      allowedWorkspaces: workspaces,
      allowedIsolations: ['worktree', 'folder', 'none'],
      maxMode: mode,
      maxDepth: MAX_DELEGATION_DEPTH,
      ttlSec: 14_400,
    });
  }

  // -------------------------------------------------------------------------
  // Track B Overlay Discovery Hook (`discoverOverlayHosts`)
  // -------------------------------------------------------------------------

  async discoverOverlayHosts(
    opts: LocalHubOverlayDiscoveryOptions = {},
  ): Promise<readonly DiscoveredOverlayHost[]> {
    const hubConfig = this.store.loadHubConfig();
    const existingHosts = this.store.loadKnownHosts();
    const knownTargetHostIds = new Map<string, string>();
    for (const h of existingHosts) {
      if (h.overlayNodeStableId) {
        knownTargetHostIds.set(h.overlayNodeStableId, h.hostId);
      }
      for (const t of h.transports ?? [h.transport]) {
        if (t.overlayNodeStableId) knownTargetHostIds.set(t.overlayNodeStableId, h.hostId);
        if (t.overlayDnsName) knownTargetHostIds.set(t.overlayDnsName.toLowerCase(), h.hostId);
      }
    }

    const useHubMtlsCerts = opts.tlsMode === undefined || opts.tlsMode === 'mtls';
    const discovered = await discoverOverlayHostsTransport({
      localIdentity: this.identity,
      defaultCertsDir: this.store.certsDir,
      ...(useHubMtlsCerts && hubConfig.tlsCertPath ? { clientCertPath: hubConfig.tlsCertPath } : {}),
      ...(useHubMtlsCerts && hubConfig.tlsKeyPath ? { clientKeyPath: hubConfig.tlsKeyPath } : {}),
      ...(useHubMtlsCerts && hubConfig.tlsCaPath ? { caCertPath: hubConfig.tlsCaPath } : {}),
      ...(opts.port !== undefined ? { port: opts.port } : {}),
      ...(opts.includeAllOnline !== undefined ? { includeAllOnline: opts.includeAllOnline } : {}),
      ...(opts.requiredTag !== undefined ? { requiredTag: opts.requiredTag } : {}),
      ...(opts.tlsMode !== undefined ? { tlsMode: opts.tlsMode } : {}),
      ...(opts.probeTimeoutMs !== undefined ? { probeTimeoutMs: opts.probeTimeoutMs } : {}),
      ...(opts.socketPath !== undefined ? { socketPath: opts.socketPath } : {}),
      ...(opts.cliBinaryPath !== undefined ? { cliBinaryPath: opts.cliBinaryPath } : {}),
      ...(opts.bypassCache !== undefined ? { bypassCache: opts.bypassCache } : {}),
      ...(opts.concurrency !== undefined ? { concurrency: opts.concurrency } : {}),
      knownTargetHostIds,
    });

    if (opts.autoRegister) {
      const nowIso = new Date().toISOString();
      const nowMs = Date.now();
      for (const item of discovered) {
        if (!item.card) continue;
        const card = item.card;
        const existing = this.store.loadKnownHosts().find((h) => h.hostId === card.hostId);
        const overlayTransport: KnownHostTransport = {
          kind: 'overlay-https',
          endpoint: item.endpoint,
          tlsMode: item.tlsMode,
          ...(item.certFingerprintSha256
            ? { certFingerprintSha256: item.certFingerprintSha256 }
            : {}),
          ...(item.peer.overlayNodeStableId
            ? { overlayNodeStableId: item.peer.overlayNodeStableId }
            : {}),
          ...(item.peer.dnsName ? { overlayDnsName: item.peer.dnsName } : {}),
        };

        const mergedList: KnownHostTransport[] = [overlayTransport];
        const addIfNew = (t: KnownHostTransport) => {
          if (!mergedList.some((x) => x.kind === t.kind && x.endpoint === t.endpoint)) {
            mergedList.push(t);
          }
        };
        for (const desc of card.transports) {
          addIfNew(descriptorToKnownTransport(desc));
        }
        if (existing) {
          for (const prev of existing.transports ?? [
            existing.transport,
            ...(existing.fallbackTransports ?? []),
          ]) {
            addIfNew(prev);
          }
        }

        const primary = mergedList[0] ?? overlayTransport;
        const fallbacks = mergedList.slice(1);
        const autoMode: 'bridged' | 'sandbox_auto' =
          card.maxAllowedMode === 'bridged' ? 'bridged' : 'sandbox_auto';
        const nextEntry: KnownHostEntry = {
          ...(existing ?? {}),
          hostId: card.hostId,
          displayName: card.displayName,
          publicKeyPem: card.publicKeyPem,
          ...(card.encryptionPublicKeyPem !== undefined
            ? { encryptionPublicKeyPem: card.encryptionPublicKeyPem }
            : existing?.encryptionPublicKeyPem !== undefined
              ? { encryptionPublicKeyPem: existing.encryptionPublicKeyPem }
              : {}),
          transport: primary,
          transports: mergedList,
          ...(fallbacks.length > 0 ? { fallbackTransports: fallbacks } : {}),
          identityProvider: existing?.identityProvider ?? 'overlay-whois',
          ...(item.peer.overlayNodeStableId
            ? { overlayNodeStableId: item.peer.overlayNodeStableId }
            : {}),
          enrolledVia: existing?.enrolledVia ?? 'overlay_whois_auto',
          autoEnrolledMode: existing?.autoEnrolledMode ?? autoMode,
          ...(opts.defaultLeasePermanent !== undefined
            ? { defaultLeasePermanent: opts.defaultLeasePermanent }
            : existing?.defaultLeasePermanent !== undefined
              ? { defaultLeasePermanent: existing.defaultLeasePermanent }
              : {}),
          pairedAt: existing?.pairedAt ?? nowIso,
          lastSeenAt: nowIso,
          cachedCard: card,
          ...(item.agentCard !== undefined
            ? { agentCard: item.agentCard }
            : existing?.agentCard !== undefined
              ? { agentCard: existing.agentCard }
              : {}),
          ...(item.a2aBinding !== undefined
            ? { a2aBinding: item.a2aBinding }
            : existing?.a2aBinding !== undefined
              ? { a2aBinding: existing.a2aBinding }
              : {}),
        };
        this.#cards.set(card.hostId, card);
        if (item.agentCard !== undefined) {
          this.#agentCards.set(card.hostId, {
            agentCard: item.agentCard,
            ...(item.a2aBinding !== undefined ? { binding: item.a2aBinding } : {}),
            fetchedAt: nowIso,
          });
        }
        this.store.upsertKnownHost(nextEntry);
        this.syncManager.markLocalChange();

        // Mint a default <= sandbox_auto lease (1-year default or selectable permanent; NEVER turbo)
        const hasValidLease = this.#leases.some(
          (l) =>
            l.subjectHostId === card.hostId &&
            !isLeaseExpired(l, nowMs) &&
            verifyCapabilityLease(l, { expectedSubjectHostId: card.hostId, nowMs }).valid,
        );
        if (!hasValidLease) {
          const workspaces =
            card.workspaces.length > 0 ? card.workspaces.map((w) => w.id) : ['*'];
          const autoLease = createAutoEnrolledLease({
            issuerPublicKeyPem: this.identity.publicKeyPem,
            issuerPrivateKeyPem: this.identity.privateKeyPem,
            subjectHostId: card.hostId,
            allowedWorkspaces: workspaces,
            allowedIsolations: ['worktree', 'folder', 'none'],
            maxMode: autoMode,
            maxDepth: MAX_DELEGATION_DEPTH,
            ...(opts.defaultLeasePermanent === true
              ? { permanent: true }
              : { ttlSec: DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC }),
            nowMs,
          });
          this.#leases.push(autoLease);
          this.store.saveLeases(this.#leases);
        }
      }
    }

    return discovered;
  }

  // -------------------------------------------------------------------------
  // Public Hub Operations (backing LocalHubIpcMessages)
  // -------------------------------------------------------------------------

  async getAgentCard(
    params: LocalHubIpcMessages['hub/getAgentCard']['params'],
  ): Promise<LocalHubIpcMessages['hub/getAgentCard']['result']> {
    const hostId = typeof params.hostId === 'string' ? params.hostId.trim() : '';
    if (!hostId) {
      throw new Error('hostId is required for hub/getAgentCard.');
    }

    const entry = this.store.loadKnownHosts().find((h) => h.hostId === hostId);
    const isLocal = this.#isLocalHostId(hostId);
    if (!entry && !isLocal) {
      throw new Error(`Unknown hostId "${hostId}".`);
    }

    const expectedPubKeyPem =
      entry?.publicKeyPem ??
      (isLocal
        ? (readLocalHostDaemonPublicKeyPem(this.store.configDir) ??
            (hostId === this.identity.hostId ? this.identity.publicKeyPem : undefined))
        : undefined);

    const verifyAndFormat = async (
      agentCard: Record<string, unknown>,
      binding: A2aProtocolBinding | undefined,
      fetchedAt: string | undefined,
    ): Promise<LocalHubIpcMessages['hub/getAgentCard']['result']> => {
      const check = await verifyFleetAgentCard(agentCard, expectedPubKeyPem, hostId);
      return {
        hostId,
        agentCard,
        verified: check.valid,
        ...(check.kid !== undefined ? { verifiedKid: check.kid } : {}),
        ...(!check.valid && check.reason !== undefined ? { verificationError: check.reason } : {}),
        ...(binding !== undefined ? { binding } : {}),
        ...(fetchedAt !== undefined ? { fetchedAt } : {}),
      };
    };

    const persistCard = (
      agentCard: Record<string, unknown>,
      binding: A2aProtocolBinding | undefined,
      fetchedAt: string,
    ): void => {
      this.#agentCards.set(hostId, {
        agentCard,
        ...(binding !== undefined ? { binding } : {}),
        fetchedAt,
      });
      const currentEntry = this.store.loadKnownHosts().find((h) => h.hostId === hostId);
      if (currentEntry) {
        this.store.upsertKnownHost({
          ...currentEntry,
          agentCard,
          ...(binding !== undefined ? { a2aBinding: binding } : {}),
          lastSeenAt: fetchedAt,
        });
      }
    };

    if (params.refresh !== true) {
      const liveAdapter =
        this.#adapters.get(hostId) ?? (isLocal ? (this.#localAttachAdapter ?? undefined) : undefined);
      const cachedMem = this.#agentCards.get(hostId);
      const cachedCard =
        liveAdapter?.getVerifiedAgentCard?.() ?? cachedMem?.agentCard ?? entry?.agentCard;
      if (cachedCard) {
        const binding =
          liveAdapter?.getActiveA2aBinding?.() ?? cachedMem?.binding ?? entry?.a2aBinding;
        const fetchedAt = cachedMem?.fetchedAt ?? entry?.lastSeenAt ?? entry?.pairedAt;
        return verifyAndFormat(cachedCard, binding, fetchedAt);
      }
    }

    const nowIso = new Date().toISOString();
    if (isLocal) {
      try {
        await this.#ensureLocalHostAttached();
        const client = this.#localAttachClient;
        if (client?.isConnected()) {
          const refreshed =
            params.refresh === true || !client.getVerifiedAgentCard()
              ? await client.refreshAgentCard(this.#hostProbeTimeoutMs)
              : {
                  agentCardJson: client.getVerifiedAgentCard(),
                  binding: client.getActiveA2aBinding(),
                };
          if (refreshed.agentCardJson) {
            persistCard(refreshed.agentCardJson, refreshed.binding, nowIso);
            return verifyAndFormat(refreshed.agentCardJson, refreshed.binding, nowIso);
          }
          return {
            hostId,
            agentCard: null,
            verified: false,
            ...(refreshed.binding !== undefined ? { binding: refreshed.binding } : {}),
            verificationError: 'Local host daemon does not advertise an A2A v1.0 AgentCard.',
            fetchedAt: nowIso,
          };
        }
      } catch (err) {
        return {
          hostId,
          agentCard: null,
          verified: false,
          verificationError: err instanceof Error ? err.message : String(err),
          fetchedAt: nowIso,
        };
      }
      if (!entry) {
        return {
          hostId,
          agentCard: null,
          verified: false,
          verificationError: `Local host daemon (${hostId}) is not currently attached.`,
          fetchedAt: nowIso,
        };
      }
    }

    try {
      const { adapter } = await this.ensureConnected(hostId);
      if (params.refresh === true && adapter.isUsingA2a?.() === true) {
        await adapter
          .invoke({
            method: 'host/card',
            params: {},
            requestId: randomUUID(),
            timeoutMs: this.#hostProbeTimeoutMs,
          })
          .catch(() => {});
      }
      const liveCard = adapter.getVerifiedAgentCard?.();
      const binding = adapter.getActiveA2aBinding?.();
      if (liveCard) {
        persistCard(liveCard, binding, nowIso);
        return verifyAndFormat(liveCard, binding, nowIso);
      }
      return {
        hostId,
        agentCard: null,
        verified: false,
        ...(binding !== undefined ? { binding } : {}),
        verificationError: 'Host does not advertise an A2A v1.0 AgentCard.',
        fetchedAt: nowIso,
      };
    } catch (err) {
      return {
        hostId,
        agentCard: null,
        verified: false,
        verificationError: err instanceof Error ? err.message : String(err),
        fetchedAt: nowIso,
      };
    }
  }

  async getHosts(
    params: LocalHubIpcMessages['hub/getHosts']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/getHosts']['result']> {
    return this.listHosts(params);
  }

  async listHosts(
    params: LocalHubIpcMessages['hub/listHosts']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/listHosts']['result']> {
    const known = this.store.loadKnownHosts();

    interface HostProbeMeta {
      readonly liveConnected: boolean;
      readonly probeTimedOut: boolean;
      readonly isLocalAttached: boolean;
      readonly lastSeenAt?: string | undefined;
      readonly cardIssuedAt?: string | undefined;
    }

    const includeOffline = Boolean(params.includeOffline);
    const probeTimeoutMs = Math.max(10, this.#hostProbeTimeoutMs);
    const probeMetaByHostId = new Map<string, HostProbeMeta>();

    const probeResults = await Promise.all(
      known.map(async (entry): Promise<HostCard | null> => {
        const fallbackCard = includeOffline && entry.cachedCard ? entry.cachedCard : null;
        try {
          const { card } = await this.ensureConnected(entry.hostId, {
            refreshCard: true,
            probe: true,
            timeoutMs: probeTimeoutMs,
          });
          const isLocalAttached =
            this.#isLocalHostId(card.hostId) && Boolean(this.#localAttachClient?.isConnected());
          probeMetaByHostId.set(entry.hostId, {
            liveConnected: true,
            probeTimedOut: false,
            isLocalAttached,
            lastSeenAt: new Date().toISOString(),
            cardIssuedAt: card.issuedAt,
          });
          return card;
        } catch (err) {
          const probeTimedOut = isProbeTimeoutError(err);
          const cached = entry.cachedCard ?? this.#cards.get(entry.hostId);
          probeMetaByHostId.set(entry.hostId, {
            liveConnected: false,
            probeTimedOut,
            isLocalAttached: false,
            ...(entry.lastSeenAt !== undefined ? { lastSeenAt: entry.lastSeenAt } : {}),
            ...(cached?.issuedAt !== undefined ? { cardIssuedAt: cached.issuedAt } : {}),
          });
          return fallbackCard;
        }
      }),
    );
    const cards: HostCard[] = probeResults.filter((card): card is HostCard => card !== null);

    if (params.includeLocal === true) {
      const localCard = await this.#ensureLocalHostAttached({
        refreshCard: true,
        timeoutMs: probeTimeoutMs,
        throwOnTimeout: true,
      }).catch((err) => {
        if (this.#localHostCard) {
          const probeTimedOut = isProbeTimeoutError(err);
          const localId = this.#localHostCard.hostId;
          if (includeOffline && !cards.some((c) => c.hostId === localId)) {
            cards.push(this.#localHostCard);
          }
          probeMetaByHostId.set(localId, {
            liveConnected: false,
            probeTimedOut,
            isLocalAttached: false,
            ...(this.#localHostCard.issuedAt !== undefined
              ? { cardIssuedAt: this.#localHostCard.issuedAt }
              : {}),
          });
        }
        return null;
      });
      if (localCard) {
        const isLocalAttached = Boolean(this.#localAttachClient?.isConnected());
        if (!cards.some((c) => c.hostId === localCard.hostId)) {
          cards.push(localCard);
        }
        probeMetaByHostId.set(localCard.hostId, {
          liveConnected: true,
          probeTimedOut: false,
          isLocalAttached,
          lastSeenAt: new Date().toISOString(),
          cardIssuedAt: localCard.issuedAt,
        });
      }
    }

    // Re-read known hosts after probing so Bug #5 ownership backfills & updated lastSeenAt are reflected immediately.
    const refreshedKnown = this.store.loadKnownHosts();
    const entryById = new Map<string, KnownHostEntry>();
    for (const entry of refreshedKnown) {
      entryById.set(entry.hostId, entry);
    }

    const filtered = cards.filter((c) => {
      if (params.platform && c.resources.platform !== params.platform) return false;
      if (
        params.minMemoryGiB !== undefined &&
        c.resources.memoryBytes < params.minMemoryGiB * 1024 ** 3
      ) {
        return false;
      }
      if (params.minCpuCount !== undefined && c.resources.cpuCount < params.minCpuCount) {
        return false;
      }
      return true;
    });

    const hubConfig = this.store.loadHubConfig();
    const nowMs = Date.now();
    const includeAgentCard = params.includeAgentCard === true;
    const transportStatus: Record<string, HostTransportStatus> = {};
    const transportSummaryByHostId: Record<string, HostIdentityAndTransportSummary> = {};
    const hostFreshnessById: Record<string, HostFreshnessStatus> = {};
    const agentCardsByHostId: Record<string, Record<string, unknown>> = {};
    const a2aBindingByHostId: Record<string, A2aProtocolBinding> = {};
    for (const card of filtered) {
      const entry = entryById.get(card.hostId);
      const adapter = this.#adapters.get(card.hostId);
      const probeMeta = probeMetaByHostId.get(card.hostId);
      const isLocalAttached =
        probeMeta?.isLocalAttached ??
        (this.#isLocalHostId(card.hostId) && Boolean(this.#localAttachClient?.isConnected()));
      const connected = probeMeta
        ? probeMeta.liveConnected
        : Boolean(adapter?.isConnected()) || isLocalAttached;
      const probeTimedOut = probeMeta?.probeTimedOut === true;
      const lastSeenAt = connected
        ? (entry?.lastSeenAt ?? probeMeta?.lastSeenAt ?? card.issuedAt)
        : (entry?.lastSeenAt ?? probeMeta?.lastSeenAt);
      const cardIssuedAt = probeMeta?.cardIssuedAt ?? card.issuedAt;

      const activeKind =
        adapter?.getActiveTransportKind?.() ??
        adapter?.kind ??
        entry?.transport.kind ??
        card.transports[0]?.kind ??
        'https-mtls';
      const primaryKind = entry?.transport.kind ?? activeKind;
      const entryTransports =
        entry?.transports && entry.transports.length > 0
          ? entry.transports
          : entry
            ? [entry.transport, ...(entry.fallbackTransports ?? [])]
            : [];
      const fallbackKinds = (entry?.fallbackTransports ?? []).map((fb) => fb.kind);
      const configuredKinds: TransportKind[] = [
        ...new Set(
          entryTransports.length > 0
            ? entryTransports.map((t) => t.kind)
            : card.transports.length > 0
              ? card.transports.map((t) => t.kind)
              : [activeKind],
        ),
      ];
      const availableKinds = adapter?.getActiveTransportKinds?.() ?? configuredKinds;
      const transportOrder =
        adapter?.getTransportOrder?.() ??
        entry?.transportOrder ??
        hubConfig.defaultTransportOrder ??
        DEFAULT_TRANSPORT_ORDER;
      const effectiveDefaultMode = entry?.defaultMode ?? card.defaultMode;
      if (connected && adapter?.isConnected() && activeKind === 'relay-wss-e2ee') {
        this.#relayQuotaExhaustedHosts.delete(card.hostId);
      }
      const relayQuotaExhausted =
        adapter?.isRelayQuotaExhausted?.() === true ||
        this.#relayQuotaExhaustedHosts.has(card.hostId);
      if (adapter && connected) {
        this.#trackHostTransportHealth(entry, card, adapter);
      }

      const freshnessFields = {
        ...(isLocalAttached ? { isLocalAttached: true } : {}),
        ...(probeTimedOut ? { probeTimedOut: true } : {}),
        ...(lastSeenAt !== undefined ? { lastSeenAt } : {}),
        ...(cardIssuedAt !== undefined ? { cardIssuedAt } : {}),
      };

      hostFreshnessById[card.hostId] = {
        connected,
        ...freshnessFields,
      };

      transportStatus[card.hostId] = {
        activeKind,
        primaryKind,
        fallbackKinds,
        availableKinds,
        transportOrder,
        ...(effectiveDefaultMode !== undefined ? { defaultMode: effectiveDefaultMode } : {}),
        connected,
        ...(relayQuotaExhausted ? { relayQuotaExhausted: true } : {}),
        ...freshnessFields,
      };

      const ownerEmail = entry?.ownerEmail ?? card.ownerEmail;
      const overlayNodeStableId =
        entry?.overlayNodeStableId ??
        card.transports.find((t) => t.overlayNodeStableId)?.overlayNodeStableId;
      const stepUpRequiredForTurbo = isLocalAttached
        ? false
        : this.#computeStepUpRequiredForTurbo(card.hostId, entry, nowMs);
      transportSummaryByHostId[card.hostId] = {
        activeTransport: connected ? activeKind : null,
        availableTransports: availableKinds,
        transportOrder,
        identityProvider: entry?.identityProvider ?? 'pinned-key-only',
        ...(ownerEmail !== undefined ? { ownerEmail } : {}),
        ...(entry?.ownerHd !== undefined ? { ownerHd: entry.ownerHd } : {}),
        ...(overlayNodeStableId !== undefined ? { overlayNodeStableId } : {}),
        ...(entry?.autoEnrolledMode !== undefined
          ? { autoEnrolledMode: entry.autoEnrolledMode }
          : {}),
        stepUpRequiredForTurbo,
        ...(relayQuotaExhausted ? { relayQuotaExhausted: true } : {}),
        ...freshnessFields,
      };

      const activeA2aAdapter =
        adapter ?? (isLocalAttached ? (this.#localAttachAdapter ?? undefined) : undefined);
      const cachedA2a = this.#agentCards.get(card.hostId);
      const resolvedBinding =
        activeA2aAdapter?.getActiveA2aBinding?.() ?? cachedA2a?.binding ?? entry?.a2aBinding;
      if (resolvedBinding !== undefined) {
        a2aBindingByHostId[card.hostId] = resolvedBinding;
      }
      if (includeAgentCard) {
        const resolvedAgentCard =
          activeA2aAdapter?.getVerifiedAgentCard?.() ?? cachedA2a?.agentCard ?? entry?.agentCard;
        if (resolvedAgentCard !== undefined) {
          agentCardsByHostId[card.hostId] = resolvedAgentCard;
        }
      }
    }

    if (
      includeOffline &&
      !params.platform &&
      params.minMemoryGiB === undefined &&
      params.minCpuCount === undefined
    ) {
      for (const entry of refreshedKnown) {
        if (Object.prototype.hasOwnProperty.call(hostFreshnessById, entry.hostId)) continue;
        const meta = probeMetaByHostId.get(entry.hostId);
        if (!meta) continue;
        hostFreshnessById[entry.hostId] = {
          connected: meta.liveConnected,
          ...(meta.isLocalAttached ? { isLocalAttached: true } : {}),
          ...(meta.probeTimedOut ? { probeTimedOut: true } : {}),
          ...(meta.lastSeenAt !== undefined ? { lastSeenAt: meta.lastSeenAt } : {}),
          ...(meta.cardIssuedAt !== undefined ? { cardIssuedAt: meta.cardIssuedAt } : {}),
        };
      }
    }

    const healthAlerts = this.computeHealthAlerts();

    let sessions: RemoteSessionSummary[] | undefined;
    if (params.includeSessions === true) {
      const allowedHostIds = new Set(filtered.map((h) => h.hostId));
      const lifecycleSet =
        params.sessionLifecycles && params.sessionLifecycles.length > 0
          ? new Set(params.sessionLifecycles)
          : undefined;
      sessions = [...this.#sessions.values()]
        .filter((s) => {
          if (!allowedHostIds.has(s.hostId)) return false;
          if (!params.includeHistory && s.persistedHistory === true) return false;
          if (params.swarmId && s.swarmContext?.swarmId !== params.swarmId) return false;
          if (lifecycleSet && !lifecycleSet.has(s.lifecycle)) return false;
          return true;
        })
        .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
        .slice(0, params.includeHistory ? 200 : 100)
        .map((s) => ({
          sessionId: s.sessionId,
          hostId: s.hostId,
          driverKind: s.driverKind,
          ...(s.driverProfile !== undefined ? { driverProfile: s.driverProfile } : {}),
          lifecycle: s.lifecycle,
          effectiveMode: s.effectiveMode,
          ...(s.workspaceId !== undefined ? { workspaceId: s.workspaceId } : {}),
          ...(s.worktreeBranch !== undefined ? { worktreeBranch: s.worktreeBranch } : {}),
          ...(s.swarmContext !== undefined ? { swarmContext: s.swarmContext } : {}),
          ...(s.landingMode !== undefined ? { landingMode: s.landingMode } : {}),
          pendingApprovals: (s.inputNeeded ?? []).filter((a) => a.status === 'pending').length,
          origin: s.origin ?? {
            hostId: this.identity.hostId,
            depth: 0,
            onComplete: 'notify_origin' as const,
          },
          delegationDepth: Math.max(s.origin?.depth ?? 0, s.delegationChain?.length ?? 0),
          ...(s.ownerScope !== undefined ? { ownerScope: s.ownerScope } : {}),
          ...(s.persistedHistory !== undefined ? { persistedHistory: s.persistedHistory } : {}),
          createdAt: s.createdAt,
          updatedAt: s.updatedAt,
        }));
    }

    const enrichedHosts: HostCard[] = filtered.map((card) => {
      const entry = entryById.get(card.hostId);
      const isLive = hostFreshnessById[card.hostId]?.connected === true;
      const adapter = isLive ? this.#adapters.get(card.hostId) : undefined;
      const transportDiagnostics = this.#getTransportDiagnosticsForHost(
        card.hostId,
        entry,
        card,
        adapter,
      );
      return transportDiagnostics.length > 0
        ? { ...card, transportDiagnostics }
        : card;
    });

    return {
      hosts: enrichedHosts,
      transportStatus,
      transportSummaryByHostId,
      hostFreshnessById,
      healthAlerts,
      ...(sessions !== undefined ? { sessions } : {}),
      ...(includeAgentCard ? { agentCardsByHostId } : {}),
      ...(Object.keys(a2aBindingByHostId).length > 0 ? { a2aBindingByHostId } : {}),
    };
  }

  // -------------------------------------------------------------------------
  // Proactive Auth/Attestation Expiry & Transport Health Alerts
  // -------------------------------------------------------------------------

  computeHealthAlerts(
    opts: { readonly hostId?: string | undefined; readonly nowMs?: number | undefined } = {},
  ): AuthHealthWarning[] {
    const nowMs = opts.nowMs ?? Date.now();
    const alerts: AuthHealthWarning[] = [];
    const seenAttestationKeys = new Set<string>();

    const checkExpiry = (
      expiresAt: string | undefined,
      sourceLabel: 'local' | 'host_daemon',
      hostId?: string,
    ): void => {
      if (!expiresAt) return;
      const expMs = Date.parse(expiresAt);
      if (!Number.isFinite(expMs)) return;

      const remainingMs = expMs - nowMs;
      if (remainingMs <= 0) {
        const dedupeKey = `attestation_expired|${hostId ?? ''}|${expiresAt}`;
        if (seenAttestationKeys.has(dedupeKey)) return;
        seenAttestationKeys.add(dedupeKey);
        alerts.push({
          kind: 'attestation_expired',
          severity: 'error',
          ...(hostId !== undefined ? { hostId } : {}),
          expiresAt,
          daysRemaining: 0,
          message:
            sourceLabel === 'host_daemon'
              ? `Host daemon broker attestation expired on ${expiresAt}. Re-enroll the host to renew.`
              : `Broker attestation expired on ${expiresAt}. Run 'antigravity-remote login' to renew.`,
        });
      } else if (remainingMs <= ATTESTATION_EXPIRY_WARN_DAYS * MS_PER_DAY) {
        const daysRemaining = Math.max(1, Math.ceil(remainingMs / MS_PER_DAY));
        const dedupeKey = `attestation_expiring|${hostId ?? ''}|${expiresAt}`;
        if (seenAttestationKeys.has(dedupeKey)) return;
        seenAttestationKeys.add(dedupeKey);
        alerts.push({
          kind: 'attestation_expiring',
          severity: 'warn',
          ...(hostId !== undefined ? { hostId } : {}),
          expiresAt,
          daysRemaining,
          message:
            sourceLabel === 'host_daemon'
              ? `Host daemon broker attestation expires in ${daysRemaining}d (${expiresAt}). Re-enroll the host to renew.`
              : `Broker attestation expires in ${daysRemaining}d (${expiresAt}). Run 'antigravity-remote login' to renew.`,
        });
      }
    };

    // 1. Local broker auth-session.json (strictly redacted: expiry & hostId only, ZERO tokens/handles/signatures)
    const authSession = this.store.loadAuthSession();
    if (authSession) {
      const attExpMs = Date.parse(authSession.attestation.expiresAt);
      const sessExpMs = Date.parse(authSession.expiresAt);
      const earliestExpiresAt =
        Number.isFinite(attExpMs) && Number.isFinite(sessExpMs)
          ? attExpMs <= sessExpMs
            ? authSession.attestation.expiresAt
            : authSession.expiresAt
          : Number.isFinite(attExpMs)
            ? authSession.attestation.expiresAt
            : authSession.expiresAt;
      checkExpiry(earliestExpiresAt, 'local', authSession.hostId);
    }

    // 2. Optional local keys/host-attestation.json (bounded read <= 64 KiB, strictly redacted)
    const hostAttestationPath = join(this.store.keysDir, 'host-attestation.json');
    if (existsSync(hostAttestationPath)) {
      try {
        const st = statSync(hostAttestationPath);
        if (st.isFile() && st.size <= MAX_SWARM_JSON_BYTES) {
          const parsed = GoogleOidcBrokerAttestationSchema.safeParse(
            JSON.parse(readFileSync(hostAttestationPath, 'utf8')),
          );
          if (parsed.success) {
            checkExpiry(parsed.data.expiresAt, 'host_daemon', parsed.data.deviceHostId);
          }
        }
      } catch {
        // ignore unreadable/malformed optional host-attestation.json
      }
    }

    // 3. Per-host relay quota exhaustion & degraded/failed-over transport transitions
    const knownHosts = this.store.loadKnownHosts();
    const knownById = new Map(knownHosts.map((h) => [h.hostId, h]));
    const hubConfig = this.store.loadHubConfig();
    const allHostIds = new Set<string>([
      ...knownById.keys(),
      ...this.#adapters.keys(),
      ...this.#relayQuotaExhaustedHosts.keys(),
      ...this.#degradedTransports.keys(),
    ]);

    for (const hostId of allHostIds) {
      const entry = knownById.get(hostId);
      const card = this.#cards.get(hostId) ?? entry?.cachedCard;
      const adapter = this.#adapters.get(hostId);
      const displayName = card?.displayName ?? entry?.displayName ?? hostId;

      const relayQuotaExhausted =
        adapter?.isRelayQuotaExhausted?.() === true ||
        this.#relayQuotaExhaustedHosts.has(hostId);
      if (relayQuotaExhausted) {
        alerts.push({
          kind: 'relay_quota_exhausted',
          severity: 'warn',
          hostId,
          message: `Host ${displayName} (${hostId}) reached relay quota limit; using fallback transport when available.`,
        });
      }

      const trackedDegraded = this.#degradedTransports.get(hostId);
      if (trackedDegraded) {
        alerts.push({
          kind: 'transport_degraded',
          severity: 'warn',
          hostId,
          message: `Host ${displayName} (${hostId}) failed over from ${trackedDegraded.fromKind} to ${trackedDegraded.toKind}.`,
        });
      } else if (adapter?.isConnected()) {
        const { activeKind, preferredKind, configuredKinds } = this.#resolvePreferredTransportKind(
          entry,
          card,
          adapter,
          hubConfig,
        );
        if (configuredKinds.length > 1 && activeKind !== preferredKind) {
          alerts.push({
            kind: 'transport_degraded',
            severity: 'warn',
            hostId,
            message: `Host ${displayName} (${hostId}) is running on fallback transport ${activeKind} instead of ${preferredKind}.`,
          });
        }
      }
    }

    const updateStatus = this.updateEngine.getUpdateStatus();
    if (updateStatus.updateAvailable && updateStatus.latestVersion) {
      alerts.push({
        kind: 'plugin_update_available',
        severity: 'warn',
        message: `AntiGravity Remote v${updateStatus.latestVersion} is available (currently v${updateStatus.currentVersion}).`,
      });
    }

    // 4. Co-located HostDaemon stopped (only when daemon files exist in configDir)
    const hasLocalDaemonFiles =
      existsSync(join(this.store.configDir, 'host-endpoint.json')) ||
      existsSync(join(this.store.configDir, 'host-identity.json')) ||
      existsSync(join(this.store.configDir, 'daemon-config.json'));
    if (hasLocalDaemonFiles && !this.#localAttachClient?.isConnected()) {
      alerts.push({
        kind: 'local_host_daemon_stopped',
        severity: 'warn',
        hostId: this.identity.hostId,
        message: this.#localDaemonError
          ? `Co-located HostDaemon is not attached: ${this.#localDaemonError}`
          : 'Co-located HostDaemon is not running or not attached.',
      });
    }

    // 5. Broker / Relay version mismatch vs Local Hub
    const mismatchedServices: string[] = [];
    if (this.#lastBrokerVersion && this.#lastBrokerVersion !== this.hubVersion) {
      mismatchedServices.push(`AuthBroker v${this.#lastBrokerVersion}`);
    }
    if (this.#lastRelayVersion && this.#lastRelayVersion !== this.hubVersion) {
      mismatchedServices.push(`RelayGateway v${this.#lastRelayVersion}`);
    }
    if (mismatchedServices.length > 0) {
      alerts.push({
        kind: 'broker_version_mismatch',
        severity: 'warn',
        message: `Remote Hub version mismatch: ${mismatchedServices.join(', ')} vs Local Hub v${this.hubVersion}.`,
      });
    }

    // 6. Legacy peers missing owner identity (when signed in or local trustedPeers lack sameOwner & identitySub)
    const legacyAlertedHosts = new Set<string>();
    if (authSession) {
      for (const entry of knownHosts) {
        if (
          !entry.ownerSub &&
          entry.enrolledVia !== 'google_oidc_auto' &&
          entry.enrolledVia !== 'overlay_whois_auto' &&
          (entry as { sameOwner?: unknown }).sameOwner === undefined
        ) {
          legacyAlertedHosts.add(entry.hostId);
          alerts.push({
            kind: 'legacy_peer_missing_owner_identity',
            severity: 'warn',
            hostId: entry.hostId,
            message: `Known host ${entry.displayName} (${entry.hostId}) lacks verified owner identity (ownerSub/sameOwner).`,
          });
        }
      }
    }
    const localPolicyPath = join(this.store.configDir, 'host-policy.json');
    if (existsSync(localPolicyPath)) {
      try {
        const policy = readLocalHostPolicyFile(this.store.configDir, this.identity.hostId);
        for (const peer of policy.trustedPeers ?? []) {
          if (
            peer.sameOwner === undefined &&
            !peer.identitySub &&
            !legacyAlertedHosts.has(peer.peerHostId)
          ) {
            legacyAlertedHosts.add(peer.peerHostId);
            alerts.push({
              kind: 'legacy_peer_missing_owner_identity',
              severity: 'warn',
              hostId: peer.peerHostId,
              message: `Trusted peer ${peer.label || peer.peerHostId} (${peer.peerHostId}) lacks sameOwner and identitySub; re-trust with --same-owner if owned by you.`,
            });
          }
        }
      } catch {
        // ignore unreadable local host policy
      }
    }

    // 7. Low disk space on any host with cached diagnostics (<10% or <25 GB free)
    const LOW_DISK_BYTES = 25 * 1024 * 1024 * 1024;
    for (const [diagHostId, diag] of this.#cachedHostDiagnostics.entries()) {
      if (
        typeof diag.diskTotalBytes === 'number' &&
        diag.diskTotalBytes > 0 &&
        typeof diag.diskFreeBytes === 'number' &&
        diag.diskFreeBytes >= 0
      ) {
        const ratio = diag.diskFreeBytes / diag.diskTotalBytes;
        if (ratio < 0.1 || diag.diskFreeBytes < LOW_DISK_BYTES) {
          const freeGb = (diag.diskFreeBytes / (1024 ** 3)).toFixed(1);
          const pct = Math.round(ratio * 100);
          alerts.push({
            kind: 'low_disk_space',
            severity: 'warn',
            hostId: diagHostId,
            message: `Host ${diag.displayName || diagHostId} is low on disk space (${freeGb} GiB free, ${pct}%).`,
          });
        }
      }
    }

    // 8. Competing auto-rollout hubs without a designated autoRolloutHubId
    const competingHubs = this.#computeCompetingAutoRolloutHubs(hubConfig);
    if (competingHubs.length > 0) {
      alerts.push({
        kind: 'competing_auto_rollout_hubs',
        severity: 'warn',
        message: `Multiple Hubs have autoRolloutFleet enabled without an assigned autoRolloutHubId: ${competingHubs.join(', ')}.`,
      });
    }

    // 8b. Host firewall rules missing or requiring OS elevation
    for (const [diagHostId, diag] of this.#cachedHostDiagnostics.entries()) {
      const fw = diag.firewallStatus;
      if (!fw || (fw.status !== 'missing' && fw.status !== 'elevation_required')) continue;
      const missingDesc = fw.rules
        .filter((r) => !r.present)
        .map((r) => `${r.protocol} ${r.port}`)
        .join(', ');
      const hostLabel = diag.displayName || diagHostId;
      alerts.push({
        kind: 'firewall_rule_missing',
        severity: 'warn',
        hostId: diagHostId,
        message:
          fw.status === 'elevation_required'
            ? `Host ${hostLabel} needs administrator elevation to apply firewall rule(s): ${missingDesc || 'configured ports'}.`
            : `Host ${hostLabel} is missing scoped firewall rule(s): ${missingDesc || 'configured ports'}.`,
      });
    }

    // 9. Hub state sync conflict
    const syncStatus = this.syncManager.getStatus();
    if (syncStatus.conflict === true) {
      alerts.push({
        kind: 'hub_sync_conflict',
        severity: 'error',
        hostId: this.identity.hostId,
        message:
          syncStatus.lastError ??
          `Hub state sync conflict at revision ${syncStatus.revision}. Run Sync Now to reconcile.`,
      });
    }

    if (opts.hostId) {
      return alerts.filter((a) => a.hostId === undefined || a.hostId === opts.hostId);
    }
    return alerts;
  }

  getHealthAlerts(
    params: LocalHubIpcMessages['hub/getHealthAlerts']['params'] = {},
  ): LocalHubIpcMessages['hub/getHealthAlerts']['result'] {
    return {
      alerts: this.computeHealthAlerts({ hostId: params.hostId }),
      checkedAt: new Date().toISOString(),
    };
  }

  // -------------------------------------------------------------------------
  // Swarm Correlation, Live Session Stream & Sovereign Ephemeral Branch Push
  // -------------------------------------------------------------------------

  #collectHostMetadataMaps(): {
    readonly hostDisplayNames: Map<string, string>;
    readonly activeTransports: Map<string, TransportKind | null>;
  } {
    const hostDisplayNames = new Map<string, string>();
    const activeTransports = new Map<string, TransportKind | null>();
    for (const entry of this.store.loadKnownHosts()) {
      hostDisplayNames.set(entry.hostId, entry.cachedCard?.displayName ?? entry.displayName);
      const adapter = this.#adapters.get(entry.hostId);
      if (adapter) {
        activeTransports.set(
          entry.hostId,
          adapter.isConnected() ? (adapter.getActiveTransportKind?.() ?? adapter.kind) : null,
        );
      } else {
        activeTransports.set(entry.hostId, null);
      }
    }
    for (const [hostId, card] of this.#cards.entries()) {
      hostDisplayNames.set(hostId, card.displayName);
    }
    for (const [hostId, adapter] of this.#adapters.entries()) {
      activeTransports.set(
        hostId,
        adapter.isConnected() ? (adapter.getActiveTransportKind?.() ?? adapter.kind) : null,
      );
    }
    return { hostDisplayNames, activeTransports };
  }

  #attachVerifiedActorToPost(
    swarmId: string,
    post: SwarmBoardDecryptedPost,
  ): SwarmBoardDecryptedPost {
    const actor = this.#verifiedHumanBoardPosts.get(
      `${swarmId}\0${post.senderHostId}\0${post.clientPostId}`,
    );
    if (!actor) return post;
    return { ...post, verifiedActor: actor } as SwarmBoardDecryptedPost;
  }

  #collectDistributedBoardSummaries(): Map<string, SwarmBoardSummarySnapshot> {
    const out = new Map<string, SwarmBoardSummarySnapshot>();
    for (const [swarmId, client] of this.#swarmBoardClients.entries()) {
      const posts = client
        .getCachedPosts(0)
        .slice(-100)
        .map((p) => this.#attachVerifiedActorToPost(swarmId, p));
      out.set(swarmId, {
        backend: client.backend,
        endpointUrl: client.endpointUrl,
        headSeq: client.lastSeenSeq,
        posts,
      });
    }
    return out;
  }

  #resolveDistributedBoardTarget(
    swarmContext: SwarmSessionContext | undefined,
    preferredHostCard?: HostCard | undefined,
  ): {
    readonly backend: SwarmBoardBackend;
    readonly endpointUrl: string;
    readonly targetHostId?: string | undefined;
    readonly certFingerprintSha256?: string | undefined;
    readonly tlsMode?: HttpsTlsMode | undefined;
  } | null {
    const mode = swarmContext?.distributedBoard ?? 'auto';
    if (mode === 'off') return null;

    const authSession = this.#loadActiveAuthSession();
    const hubConfig = this.store.loadHubConfig();
    const brokerUrl = authSession?.brokerUrl ?? hubConfig.defaultBrokerUrl;
    const brokerUsable = Boolean(authSession && brokerUrl);

    if (mode === 'broker') {
      if (!brokerUsable || !brokerUrl) {
        throw new Error(
          'distributedBoard="broker" requested, but no active broker auth session is available. Run `antigravity-remote login` or use distributedBoard="overlay".',
        );
      }
      return { backend: 'broker', endpointUrl: normalizeBrokerOrigin(brokerUrl) };
    }

    if (mode === 'auto' && brokerUsable && brokerUrl) {
      return { backend: 'broker', endpointUrl: normalizeBrokerOrigin(brokerUrl) };
    }

    // Overlay Peer-Hosted fallback (or explicit distributedBoard="overlay")
    const knownHosts = this.store.loadKnownHosts();
    const candidateHosts: KnownHostEntry[] = [];
    if (swarmContext?.overlayBoardHostId) {
      const pinned = knownHosts.find((h) => h.hostId === swarmContext.overlayBoardHostId);
      if (!pinned) {
        throw new Error(
          `Requested overlayBoardHostId "${swarmContext.overlayBoardHostId}" is not a known paired host.`,
        );
      }
      // Strictly honor explicit overlayBoardHostId (never silently fall back to a different host)
      candidateHosts.push(pinned);
    } else {
      if (preferredHostCard) {
        const pref = knownHosts.find((h) => h.hostId === preferredHostCard.hostId);
        if (pref && !candidateHosts.some((c) => c.hostId === pref.hostId)) {
          candidateHosts.push(pref);
        }
      }
      for (const kh of knownHosts) {
        if (!candidateHosts.some((c) => c.hostId === kh.hostId)) {
          candidateHosts.push(kh);
        }
      }
    }

    for (const candidate of candidateHosts) {
      const transports =
        candidate.transports && candidate.transports.length > 0
          ? candidate.transports
          : [candidate.transport, ...(candidate.fallbackTransports ?? [])];
      const httpsTr =
        transports.find((t) => t.kind === 'overlay-https') ??
        transports.find((t) => t.kind === 'https-mtls');
      if (httpsTr && httpsTr.endpoint) {
        return {
          backend: 'overlay',
          endpointUrl: httpsTr.endpoint.replace(/\/+$/, ''),
          targetHostId: candidate.hostId,
          ...(httpsTr.certFingerprintSha256 !== undefined
            ? { certFingerprintSha256: httpsTr.certFingerprintSha256 }
            : {}),
          ...(httpsTr.tlsMode !== undefined ? { tlsMode: httpsTr.tlsMode } : {}),
        };
      }
    }

    if (mode === 'overlay') {
      throw new Error(
        'distributedBoard="overlay" requested, but no paired host advertises an overlay-https or https-mtls endpoint.',
      );
    }
    return null;
  }

  async #ensureHubSwarmBoardClient(
    swarmId: string,
    target: {
      readonly backend: SwarmBoardBackend;
      readonly endpointUrl: string;
      readonly targetHostId?: string | undefined;
      readonly certFingerprintSha256?: string | undefined;
      readonly tlsMode?: HttpsTlsMode | undefined;
    },
    opts?: {
      readonly failFastInitialSync?: boolean | undefined;
      readonly skipPublishRegistry?: boolean | undefined;
      readonly title?: string | undefined;
      readonly channels?: readonly string[] | undefined;
      readonly participantHostId?: string | undefined;
    },
  ): Promise<{ readonly client: SwarmBoardClient; readonly boardKeyB64u: string }> {
    const boardKeyB64u = this.store.getOrCreateSwarmBoardKey(swarmId);
    const existing = this.#swarmBoardClients.get(swarmId);
    if (
      existing &&
      existing.backend === target.backend &&
      existing.endpointUrl === target.endpointUrl.replace(/\/+$/, '')
    ) {
      return { client: existing, boardKeyB64u };
    }
    if (existing) {
      existing.close();
      this.#swarmBoardClients.delete(swarmId);
    }

    const authSession = this.#loadActiveAuthSession();
    const hubConfig = this.store.loadHubConfig();
    const knownHosts = this.store.loadKnownHosts();
    const allowedHosts = knownHosts.map((h) => h.hostId);

    const readOptionalPem = (p: string | undefined): Buffer | undefined => {
      if (!p || !existsSync(p)) return undefined;
      try {
        return readFileSync(p);
      } catch {
        return undefined;
      }
    };

    const client = new SwarmBoardClient({
      swarmId,
      backend: target.backend,
      endpointUrl: target.endpointUrl,
      boardKeyB64u,
      identity: this.identity,
      workerName: 'coordinator',
      channels: ['main'],
      subscribeAll: true,
      ...(authSession
        ? {
            attestation: authSession.attestation,
            trustedBrokers: authSession.trustedBrokers,
          }
        : {}),
      allowedHosts,
      ...(target.targetHostId !== undefined ? { targetHostId: target.targetHostId } : {}),
      ...(target.tlsMode !== undefined ? { tlsMode: target.tlsMode } : {}),
      ...(target.certFingerprintSha256 !== undefined
        ? { certFingerprintSha256: target.certFingerprintSha256 }
        : {}),
      ...(target.tlsMode === 'mtls'
        ? {
            clientCert: readOptionalPem(hubConfig.tlsCertPath),
            clientKey: readOptionalPem(hubConfig.tlsKeyPath),
            ca: readOptionalPem(hubConfig.tlsCaPath),
          }
        : {}),
      fetchImpl: this.#fetchImpl,
    });

    client.onPost((post: SwarmBoardDecryptedPost) => {
      this.#emitSwarmBoardPostEvent(swarmId, target.backend, post);
    });

    this.#swarmBoardClients.set(swarmId, client);
    this.#swarmBoardTargets.set(swarmId, target);
    try {
      await client.start({ failFastInitialSync: opts?.failFastInitialSync });
    } catch (err) {
      client.close();
      this.#swarmBoardClients.delete(swarmId);
      this.#swarmBoardTargets.delete(swarmId);
      throw err;
    }
    if (!opts?.skipPublishRegistry) {
      void this.#publishSwarmRegistry(swarmId, boardKeyB64u, target, {
        title: opts?.title,
        channels: opts?.channels,
        participantHostId: opts?.participantHostId,
      }).catch(() => {});
    }
    return { client, boardKeyB64u };
  }

  #collectSameOwnerRecipientKeys(): Array<{
    readonly hostId: string;
    readonly encryptionPublicKeyPem: string;
  }> {
    const out = new Map<string, string>();
    out.set(this.identity.hostId, this.x25519Identity.publicKeyPem);
    if (this.#localHostCard?.encryptionPublicKeyPem) {
      out.set(this.#localHostCard.hostId, this.#localHostCard.encryptionPublicKeyPem);
    } else {
      const localDaemonId = readLocalHostDaemonId(this.store.configDir);
      if (localDaemonId && !out.has(localDaemonId)) {
        out.set(localDaemonId, this.x25519Identity.publicKeyPem);
      }
    }

    const authSession = this.#loadActiveAuthSession();
    for (const entry of this.store.loadKnownHosts()) {
      const card = this.#cards.get(entry.hostId) ?? entry.cachedCard;
      const encPub = entry.encryptionPublicKeyPem ?? card?.encryptionPublicKeyPem;
      if (!encPub) continue;
      if (isKnownHostSameOwner(entry, authSession, card)) {
        out.set(entry.hostId, encPub);
      }
    }
    return [...out.entries()].map(([hostId, encryptionPublicKeyPem]) => ({
      hostId,
      encryptionPublicKeyPem,
    }));
  }

  #mergeSwarmRegistryEntry(incoming: SwarmRegistryEntry): SwarmRegistryEntry {
    const prev = this.#swarmRegistryEntries.get(incoming.swarmId);
    if (!prev) {
      this.#swarmRegistryEntries.set(incoming.swarmId, incoming);
      return incoming;
    }
    const channels = [...new Set([...prev.channels, ...incoming.channels])].slice(0, 16);
    const participantHostIds = [
      ...new Set([...prev.participantHostIds, ...incoming.participantHostIds]),
    ].slice(0, 128);
    const wrappedKeys: Record<string, WrappedSwarmBoardKey> = { ...prev.wrappedKeys };
    for (const [recipientId, wrapped] of Object.entries(incoming.wrappedKeys)) {
      if (Object.keys(wrappedKeys).length >= 64 && !Object.hasOwn(wrappedKeys, recipientId)) {
        continue;
      }
      wrappedKeys[recipientId] = wrapped;
    }
    const headSeq =
      prev.headSeq !== undefined || incoming.headSeq !== undefined
        ? Math.max(prev.headSeq ?? 0, incoming.headSeq ?? 0)
        : undefined;
    const merged: SwarmRegistryEntry = {
      ...prev,
      ...incoming,
      ...((incoming.title ?? prev.title) !== undefined
        ? { title: incoming.title ?? prev.title }
        : {}),
      channels,
      participantHostIds,
      wrappedKeys,
      ...(headSeq !== undefined ? { headSeq } : {}),
      createdAt:
        prev.createdAt.localeCompare(incoming.createdAt) <= 0 ? prev.createdAt : incoming.createdAt,
      updatedAt:
        prev.updatedAt.localeCompare(incoming.updatedAt) >= 0 ? prev.updatedAt : incoming.updatedAt,
    };
    this.#swarmRegistryEntries.set(incoming.swarmId, merged);
    return merged;
  }

  async #publishSwarmRegistry(
    swarmId: string,
    boardKeyB64u: string,
    target: {
      readonly backend: SwarmBoardBackend;
      readonly endpointUrl: string;
      readonly targetHostId?: string | undefined;
      readonly certFingerprintSha256?: string | undefined;
      readonly tlsMode?: HttpsTlsMode | undefined;
    },
    opts?: {
      readonly title?: string | undefined;
      readonly channels?: readonly string[] | undefined;
      readonly participantHostId?: string | undefined;
    },
  ): Promise<void> {
    const prev = this.#swarmRegistryEntries.get(swarmId);
    const nowIso = new Date().toISOString();
    const channels = [
      ...new Set([...(prev?.channels ?? []), ...(opts?.channels ?? []), 'main']),
    ].slice(0, 16);
    const participantHostIds = [
      ...new Set([
        ...(prev?.participantHostIds ?? []),
        this.#localHostCard?.hostId ?? this.identity.hostId,
        ...(opts?.participantHostId ? [opts.participantHostId] : []),
        ...(target.targetHostId ? [target.targetHostId] : []),
      ]),
    ].slice(0, 128);

    const wrappedKeys: Record<string, WrappedSwarmBoardKey> = {
      ...(prev?.wrappedKeys ?? {}),
    };
    for (const recipient of this.#collectSameOwnerRecipientKeys()) {
      if (Object.keys(wrappedKeys).length >= 64 && !Object.hasOwn(wrappedKeys, recipient.hostId)) {
        break;
      }
      try {
        wrappedKeys[recipient.hostId] = wrapSwarmBoardKeyForRecipient({
          boardKeyB64u,
          swarmId,
          recipientHostId: recipient.hostId,
          recipientX25519PublicKeyPem: recipient.encryptionPublicKeyPem,
        });
      } catch {
        // Ignore malformed X25519 key material for an individual peer
      }
    }

    const entry = SwarmRegistryEntrySchema.parse({
      schemaVersion: 1,
      swarmId,
      ...(opts?.title ?? prev?.title ? { title: opts?.title ?? prev?.title } : {}),
      creatorHostId: prev?.creatorHostId ?? this.#localHostCard?.hostId ?? this.identity.hostId,
      backend: target.backend,
      endpointUrl: target.endpointUrl,
      ...(target.targetHostId !== undefined ? { targetHostId: target.targetHostId } : {}),
      ...(target.certFingerprintSha256 !== undefined
        ? { certFingerprintSha256: target.certFingerprintSha256 }
        : {}),
      ...(target.tlsMode !== undefined ? { tlsMode: target.tlsMode } : {}),
      channels,
      participantHostIds,
      wrappedKeys,
      createdAt: prev?.createdAt ?? nowIso,
      updatedAt: nowIso,
    }) as SwarmRegistryEntry;

    const merged = this.#mergeSwarmRegistryEntry(entry);

    const tasks: Array<Promise<unknown>> = [];
    const authSession = this.#loadActiveAuthSession();
    const hubConfig = this.store.loadHubConfig();
    const brokerUrl = authSession?.brokerUrl ?? hubConfig.defaultBrokerUrl;
    if (authSession && brokerUrl) {
      tasks.push(
        publishSwarmRegistryEntry({
          brokerUrl: normalizeBrokerOrigin(brokerUrl),
          identity: this.identity,
          attestation: authSession.attestation,
          entry: merged,
          fetchImpl: this.#fetchImpl,
        }).catch(() => {}),
      );
    }
    if (this.#localAttachClient?.isConnected()) {
      tasks.push(
        this.#localAttachClient.invoke('swarm/announce', { entry: merged }).catch(() => {}),
      );
    }

    const knownById = new Map(this.store.loadKnownHosts().map((k) => [k.hostId, k]));
    for (const [hostId, adapter] of this.#adapters.entries()) {
      if (!adapter.isConnected() || this.#isLocalHostId(hostId)) continue;
      const kh = knownById.get(hostId);
      const card = this.#cards.get(hostId) ?? kh?.cachedCard;
      if (kh && !isKnownHostSameOwner(kh, authSession, card)) continue;
      tasks.push(
        adapter
          .invoke({
            method: 'swarm/announce',
            requestId: randomUUID(),
            params: { entry: merged },
          })
          .catch(() => {}),
      );
    }

    await Promise.allSettled(tasks);
  }

  async discoverSwarms(
    params: LocalHubIpcMessages['hub/discoverSwarms']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/discoverSwarms']['result']> {
    const nowMs = Date.now();
    if (
      params.refresh !== true &&
      nowMs - this.#swarmDiscoveryLastAt < 15_000 &&
      this.#swarmRegistryEntries.size > 0
    ) {
      const workstreams = this.getSwarmWorkstreams({});
      return {
        swarms: workstreams.swarms,
        discoveredCount: this.#swarmRegistryEntries.size,
        updatedAt: workstreams.updatedAt,
      };
    }
    this.#swarmDiscoveryLastAt = nowMs;

    const localCard = await this.#ensureLocalHostAttached().catch(() => null);
    const selfRecipientIds = new Set<string>([this.identity.hostId]);
    if (localCard?.hostId) selfRecipientIds.add(localCard.hostId);
    const diskDaemonId = readLocalHostDaemonId(this.store.configDir);
    if (diskDaemonId) selfRecipientIds.add(diskDaemonId);

    const authSession = this.#loadActiveAuthSession();
    const hubConfig = this.store.loadHubConfig();
    const brokerUrl = authSession?.brokerUrl ?? hubConfig.defaultBrokerUrl;
    const discoveredRaw: unknown[] = [];

    const queryTasks: Array<Promise<void>> = [];
    if (authSession && brokerUrl) {
      queryTasks.push(
        listBrokerSwarms({
          brokerUrl: normalizeBrokerOrigin(brokerUrl),
          identity: this.identity,
          attestation: authSession.attestation,
          fetchImpl: this.#fetchImpl,
        })
          .then((res) => {
            if (!res.unsupported) {
              discoveredRaw.push(...res.swarms);
            }
          })
          .catch(() => {}),
      );
    }

    if (this.#localAttachClient?.isConnected()) {
      queryTasks.push(
        this.#localAttachClient
          .invoke('swarm/list', {})
          .then((res) => {
            if (Array.isArray(res?.swarms)) {
              discoveredRaw.push(...res.swarms);
            }
          })
          .catch(() => {}),
      );
    }

    const probeBudgetMs = Math.min(3_000, Math.max(100, this.#hostProbeTimeoutMs));
    for (const kh of this.store.loadKnownHosts()) {
      if (this.#isLocalHostId(kh.hostId)) continue;
      const card = this.#cards.get(kh.hostId) ?? kh.cachedCard;
      if (!isKnownHostSameOwner(kh, authSession, card)) continue;
      const existingAdapter = this.#adapters.get(kh.hostId);
      if (!existingAdapter?.isConnected() && params.refresh !== true) continue;

      queryTasks.push(
        (async () => {
          let timer: NodeJS.Timeout | undefined;
          try {
            const connPromise = existingAdapter?.isConnected()
              ? Promise.resolve({ adapter: existingAdapter, card: card! })
              : this.ensureConnected(kh.hostId, { probe: true, timeoutMs: probeBudgetMs });
            connPromise.catch(() => {});
            const timeoutPromise = new Promise<null>((resolveTimeout) => {
              timer = setTimeout(() => resolveTimeout(null), probeBudgetMs);
              timer.unref();
            });
            const conn = await Promise.race([connPromise, timeoutPromise]);
            if (!conn) return;
            const res = await conn.adapter.invoke<{ swarms?: unknown[] }>({
              method: 'swarm/list',
              requestId: randomUUID(),
              params: {},
              timeoutMs: probeBudgetMs,
            });
            if (Array.isArray(res?.swarms)) {
              discoveredRaw.push(...res.swarms);
            }
          } catch {
            // Best-effort peer swarm list (ignore old v3.1.0 peers or offline hosts)
          } finally {
            if (timer !== undefined) clearTimeout(timer);
          }
        })(),
      );
    }

    await Promise.allSettled(queryTasks);

    const attachTasks: Array<Promise<void>> = [];
    const existingSwarmKeys = this.store.loadSwarmBoardKeys();
    for (const rawEntry of discoveredRaw) {
      const parsed = SwarmRegistryEntrySchema.safeParse(rawEntry);
      if (!parsed.success) continue;
      const entry = this.#mergeSwarmRegistryEntry(parsed.data as SwarmRegistryEntry);

      let boardKeyB64u = Object.hasOwn(existingSwarmKeys, entry.swarmId)
        ? existingSwarmKeys[entry.swarmId]
        : undefined;
      if (!boardKeyB64u) {
        for (const rid of selfRecipientIds) {
          if (!Object.hasOwn(entry.wrappedKeys, rid)) continue;
          const wrapped = entry.wrappedKeys[rid];
          if (!wrapped) continue;
          try {
            boardKeyB64u = unwrapSwarmBoardKey({
              wrapped,
              swarmId: entry.swarmId,
              recipientHostId: rid,
              recipientX25519PrivateKeyPem: this.x25519Identity.privateKeyPem,
            });
            this.store.setSwarmBoardKey(entry.swarmId, boardKeyB64u);
            existingSwarmKeys[entry.swarmId] = boardKeyB64u;
            break;
          } catch {
            // Continue checking remaining self recipient IDs if any
          }
        }
      }

      if (
        boardKeyB64u &&
        !this.#swarmBoardClients.has(entry.swarmId) &&
        isAllowedSwarmBoardEndpointUrl(entry.endpointUrl)
      ) {
        attachTasks.push(
          this.#ensureHubSwarmBoardClient(
            entry.swarmId,
            {
              backend: entry.backend,
              endpointUrl: entry.endpointUrl,
              ...(entry.targetHostId !== undefined ? { targetHostId: entry.targetHostId } : {}),
              ...(entry.certFingerprintSha256 !== undefined
                ? { certFingerprintSha256: entry.certFingerprintSha256 }
                : {}),
              ...(entry.tlsMode !== undefined ? { tlsMode: entry.tlsMode } : {}),
            },
            {
              failFastInitialSync: true,
              skipPublishRegistry: true,
            },
          )
            .then(() => {})
            .catch(() => {}),
        );
      }
    }

    if (attachTasks.length > 0) {
      await Promise.allSettled(attachTasks);
    }

    const workstreams = this.getSwarmWorkstreams({});
    return {
      swarms: workstreams.swarms,
      discoveredCount: this.#swarmRegistryEntries.size,
      updatedAt: workstreams.updatedAt,
    };
  }

  #emitSwarmBoardPostEvent(
    swarmId: string,
    backend: SwarmBoardBackend,
    post: SwarmBoardDecryptedPost,
  ): void {
    const dedupeKey = `${swarmId}:${post.seq}`;
    if (this.#emittedBoardPostKeys.has(dedupeKey)) return;
    this.#emittedBoardPostKeys.add(dedupeKey);
    if (this.#emittedBoardPostKeys.size > 4096) {
      const first = this.#emittedBoardPostKeys.values().next().value;
      if (first !== undefined) this.#emittedBoardPostKeys.delete(first);
    }
    this.#emitLocalEvent('swarm.board_post', {
      swarmId,
      backend,
      post: this.#attachVerifiedActorToPost(swarmId, post),
    });
  }

  /**
   * Read-only mirror of new local `.system_generated/swarm/board.jsonl` entries upward into the
   * E2EE distributed board (idempotent via `local:<swarmId>:<localSeq>`). Never mutates local files.
   */
  async syncLocalSwarmBoardToDistributed(swarmId: string): Promise<number> {
    const client = this.#swarmBoardClients.get(swarmId);
    if (!client) return 0;
    const local = this.#swarmCorrelator.readLocalSwarm(swarmId);
    if (!local || !local.hasBoardFile || local.boardMessages.length === 0) return 0;

    const lastMirrored = this.#mirroredLocalSeqBySwarm.get(swarmId) ?? 0;
    let mirrored = 0;
    for (const msg of local.boardMessages) {
      if (msg.seq <= lastMirrored) continue;
      try {
        await client.post({
          text: msg.text,
          channel: msg.channel ?? 'main',
          senderWorker: msg.agent,
          clientPostId: `local:${swarmId}:${msg.seq}`,
          localSeq: msg.seq,
        });
        this.#mirroredLocalSeqBySwarm.set(swarmId, msg.seq);
        mirrored += 1;
      } catch {
        break;
      }
    }
    return mirrored;
  }

  getSwarmWorkstreams(
    params: LocalHubIpcMessages['hub/getSwarmWorkstreams']['params'] = {},
  ): LocalHubIpcMessages['hub/getSwarmWorkstreams']['result'] {
    const { hostDisplayNames, activeTransports } = this.#collectHostMetadataMaps();
    const rawSwarms = this.#swarmCorrelator.correlateWorkstreams({
      sessions: [...this.#sessions.values()],
      hostDisplayNames,
      activeTransports,
      distributedBoardsBySwarmId: this.#collectDistributedBoardSummaries(),
      registryEntriesBySwarmId: this.#swarmRegistryEntries,
      swarmId: params.swarmId,
      includeDisposed: params.includeDisposed,
    });
    const totalCount = rawSwarms.length;
    const offset =
      typeof params.offset === 'number' && Number.isFinite(params.offset) && params.offset > 0
        ? Math.floor(params.offset)
        : 0;
    const limit =
      typeof params.limit === 'number' && Number.isFinite(params.limit) && params.limit > 0
        ? Math.min(500, Math.floor(params.limit))
        : undefined;
    const sliced =
      limit !== undefined ? rawSwarms.slice(offset, offset + limit) : rawSwarms.slice(offset);
    const includePosts = params.includePosts !== false;
    const prepared = includePosts
      ? sliced
      : sliced.map((sw) => compactSwarmSnapshot(sw, 0, 0, 0));
    const swarms = fitSwarmWorkstreamsToIpcBudget(prepared);
    const hasMore = offset + sliced.length < totalCount;
    return {
      swarms,
      updatedAt: new Date().toISOString(),
      totalCount,
      hasMore,
    };
  }

  watchSwarmBoard(
    params: LocalHubIpcMessages['hub/watchSwarmBoard']['params'],
  ): RemoteBoardViewerDoc {
    const { hostDisplayNames, activeTransports } = this.#collectHostMetadataMaps();
    return this.#swarmCorrelator.buildRemoteBoardViewerDoc(
      {
        swarmId: params.swarmId,
        since: params.since,
        rosterOnly: params.rosterOnly,
      },
      {
        sessions: [...this.#sessions.values()],
        hostDisplayNames,
        activeTransports,
        remoteMessagesBySwarmId: this.#swarmRemoteMessages,
        distributedBoardsBySwarmId: this.#collectDistributedBoardSummaries(),
      },
    );
  }

  getSessionStream(
    params: LocalHubIpcMessages['hub/getSessionStream']['params'],
  ): LocalHubIpcMessages['hub/getSessionStream']['result'];
  getSessionStream(
    sessionId: string,
    afterEventSeq?: number,
    limit?: number,
    hostId?: string,
  ): LocalHubIpcMessages['hub/getSessionStream']['result'];
  getSessionStream(
    paramsOrSessionId: LocalHubIpcMessages['hub/getSessionStream']['params'] | string,
    afterEventSeqArg?: number,
    limitArg?: number,
    hostIdArg?: string,
  ): LocalHubIpcMessages['hub/getSessionStream']['result'] {
    const params: LocalHubIpcMessages['hub/getSessionStream']['params'] =
      typeof paramsOrSessionId === 'string'
        ? {
            sessionId: paramsOrSessionId,
            ...(afterEventSeqArg !== undefined ? { afterEventSeq: afterEventSeqArg } : {}),
            ...(limitArg !== undefined ? { limit: limitArg } : {}),
            ...(hostIdArg !== undefined ? { hostId: hostIdArg } : {}),
          }
        : paramsOrSessionId;

    const sessionId = params.sessionId;
    let resolvedHostId = params.hostId;
    let ring: SessionStreamRingBuffer | undefined;

    if (resolvedHostId) {
      ring = this.#sessionStreams.get(sessionKey(resolvedHostId, sessionId));
    } else {
      const suffix = `:${sessionId}`;
      for (const [k, buf] of this.#sessionStreams.entries()) {
        if (k.endsWith(suffix)) {
          resolvedHostId = k.slice(0, k.length - suffix.length);
          ring = buf;
          break;
        }
      }
      if (!resolvedHostId) {
        for (const sess of this.#sessions.values()) {
          if (sess.sessionId === sessionId) {
            resolvedHostId = sess.hostId;
            break;
          }
        }
      }
    }

    if (!ring) {
      return {
        sessionId,
        ...(resolvedHostId !== undefined ? { hostId: resolvedHostId } : {}),
        entries: [],
        lastEventSeq: 0,
      };
    }

    const { entries, lastEventSeq, truncated } = ring.read(
      params.afterEventSeq ?? 0,
      params.limit ?? 200,
    );
    return {
      sessionId,
      ...(resolvedHostId !== undefined ? { hostId: resolvedHostId } : {}),
      entries,
      lastEventSeq,
      ...(truncated ? { truncated: true } : {}),
    };
  }

  async pushEphemeralBranch(
    params: LocalHubIpcMessages['hub/pushEphemeralBranch']['params'],
  ): Promise<LocalHubIpcMessages['hub/pushEphemeralBranch']['result']> {
    const { adapter } = await this.ensureConnected(params.hostId);
    const pushed = await adapter.invoke<EphemeralBranchResult>({
      method: 'session/pushEphemeralBranch',
      requestId: randomUUID(),
      params: {
        sessionId: params.sessionId,
        ...(params.remoteName !== undefined ? { remoteName: params.remoteName } : {}),
        ...(params.commitMessage !== undefined ? { commitMessage: params.commitMessage } : {}),
      },
    });

    const existing = this.#sessions.get(sessionKey(params.hostId, params.sessionId));
    if (existing) {
      this.#upsertSession({
        ...existing,
        ephemeralBranch: pushed,
        updatedAt: new Date().toISOString(),
      });
    }

    this.store.appendAudit({
      hostId: params.hostId,
      sessionId: params.sessionId,
      event: 'session.ephemeral_branch_pushed',
      details: {
        branchName: pushed.branchName,
        commitSha: pushed.commitSha,
        remoteName: pushed.remoteName,
      },
    });

    return pushed;
  }

  #hasActiveHumanTurboLease(hostId: string, nowMs = Date.now()): boolean {
    return this.#leases.some(
      (l) =>
        l.subjectHostId === hostId &&
        l.humanAuthorized === true &&
        l.maxMode === 'turbo' &&
        !isLeaseExpired(l, nowMs) &&
        verifyCapabilityLease(l, { expectedSubjectHostId: hostId, nowMs }).valid,
    );
  }

  #computeStepUpRequiredForTurbo(
    hostId: string,
    entry: KnownHostEntry | undefined,
    nowMs = Date.now(),
  ): boolean {
    if (this.#stepUpRequiredHosts.has(hostId)) return true;
    const isAutoEnrolled =
      entry?.enrolledVia === 'google_oidc_auto' || entry?.enrolledVia === 'overlay_whois_auto';
    if (!isAutoEnrolled) return false;
    return !this.#hasActiveHumanTurboLease(hostId, nowMs);
  }

  async getOverview(
    params: LocalHubIpcMessages['hub/getOverview']['params'] = {},
  ): Promise<
    LocalHubIpcMessages['hub/getOverview']['result'] & {
      readonly hostStatusById?: Record<string, 'online' | 'offline'> | undefined;
      readonly a2aBindingByHostId?: Record<string, A2aProtocolBinding> | undefined;
      readonly agentCardsByHostId?: Record<string, Record<string, unknown>> | undefined;
    }
  > {
    const {
      hosts,
      transportStatus,
      transportSummaryByHostId,
      hostFreshnessById,
      healthAlerts,
      a2aBindingByHostId,
      agentCardsByHostId,
    } = await this.listHosts({
      includeOffline: params.includeOffline ?? true,
      includeLocal: true,
      includeAgentCard: true,
    });
    const localHostCard =
      this.#localHostCard &&
      Boolean(this.#localAttachClient?.isConnected()) &&
      hostFreshnessById?.[this.#localHostCard.hostId]?.connected === true
        ? this.#localHostCard
        : null;
    const hostStatusById: Record<string, 'online' | 'offline'> = {};
    for (const host of hosts) {
      const freshness = hostFreshnessById?.[host.hostId];
      const connected =
        freshness !== undefined
          ? freshness.connected === true
          : transportStatus?.[host.hostId]?.connected === true ||
            (this.#isLocalHostId(host.hostId) && Boolean(this.#localAttachClient?.isConnected()));
      hostStatusById[host.hostId] = connected ? 'online' : 'offline';
    }
    if (params.includeOffline ?? true) {
      for (const known of this.store.loadKnownHosts()) {
        if (!Object.prototype.hasOwnProperty.call(hostStatusById, known.hostId)) {
          const freshness = hostFreshnessById?.[known.hostId];
          const connected =
            freshness !== undefined
              ? freshness.connected === true
              : transportStatus?.[known.hostId]?.connected === true ||
                (this.#isLocalHostId(known.hostId) &&
                  Boolean(this.#localAttachClient?.isConnected()));
          hostStatusById[known.hostId] = connected ? 'online' : 'offline';
        }
      }
    }
    const authStatus = await this.getAuthStatus({ refreshOverlay: false });
    return {
      localHostId: localHostCard?.hostId ?? this.identity.hostId,
      localHostCard: localHostCard ?? null,
      hosts,
      sessions: [...this.#sessions.values()],
      pendingApprovals: [...this.#pendingApprovals.values()].filter((a) => a.status === 'pending'),
      cursors: this.getCursorsRecord(),
      ...(transportStatus ? { transportStatus } : {}),
      ...(transportSummaryByHostId ? { transportSummaryByHostId } : {}),
      ...(hostFreshnessById ? { hostFreshnessById } : {}),
      hostStatusById,
      ...(a2aBindingByHostId !== undefined && Object.keys(a2aBindingByHostId).length > 0
        ? { a2aBindingByHostId }
        : {}),
      ...(agentCardsByHostId !== undefined && Object.keys(agentCardsByHostId).length > 0
        ? { agentCardsByHostId }
        : {}),
      authStatus,
      ...(healthAlerts !== undefined ? { healthAlerts } : {}),
    };
  }

  async getFleetState(
    params: LocalHubIpcMessages['hub/getOverview']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/getOverview']['result']> {
    return this.getOverview(params);
  }

  async listHostDrivers(
    params: LocalHubIpcMessages['hub/listHostDrivers']['params'],
  ): Promise<LocalHubIpcMessages['hub/listHostDrivers']['result']>;
  async listHostDrivers(
    hostId: string,
    refresh?: boolean,
  ): Promise<LocalHubIpcMessages['hub/listHostDrivers']['result']>;
  async listHostDrivers(
    paramsOrHostId: LocalHubIpcMessages['hub/listHostDrivers']['params'] | string = {},
    refreshArg?: boolean,
  ): Promise<LocalHubIpcMessages['hub/listHostDrivers']['result']> {
    const params: LocalHubIpcMessages['hub/listHostDrivers']['params'] =
      typeof paramsOrHostId === 'string'
        ? {
            hostId: paramsOrHostId,
            ...(refreshArg !== undefined ? { refresh: refreshArg } : {}),
          }
        : paramsOrHostId;

    let resolvedHostId = params.hostId?.trim();
    if (!resolvedHostId) {
      const known = this.store.loadKnownHosts();
      if (known.length === 1) {
        resolvedHostId = known[0]!.hostId;
      } else {
        throw new Error(
          'hostId is required for hub/listHostDrivers when zero or multiple hosts are paired.',
        );
      }
    }

    const { adapter, card } = await this.ensureConnected(resolvedHostId);
    try {
      const remote = await adapter.invoke<HostDriversListResult>({
        method: 'host/drivers',
        requestId: randomUUID(),
        params: {
          ...(params.refresh !== undefined ? { refresh: params.refresh } : {}),
        },
      });
      const parsed = HostDriversListResultSchema.safeParse(remote);
      const validated = parsed.success ? parsed.data : remote;
      return {
        hostId: resolvedHostId,
        defaultDriver: validated.defaultDriver,
        allowedDrivers: [...validated.allowedDrivers],
        drivers: [...validated.drivers],
      };
    } catch (err) {
      if (isUnsupportedHostDriversRpcError(err)) {
        return buildFallbackDriversListFromCard(resolvedHostId, card);
      }
      throw err;
    }
  }

  #collectTrustedDelegationSignerKeys(): string[] {
    const keys = new Set<string>();
    keys.add(this.identity.publicKeyPem);
    for (const extra of this.#trustedDelegationSignerPublicKeys) {
      if (typeof extra === 'string' && extra.trim().length > 0) {
        keys.add(extra);
      }
    }
    for (const host of this.store.loadKnownHosts()) {
      if (host.publicKeyPem && host.publicKeyPem.trim().length > 0) {
        keys.add(host.publicKeyPem);
      }
    }
    const candidateIdentityPaths = [
      join(this.store.configDir, 'host-identity.json'),
      join(this.store.configDir, 'keys', 'identity.json'),
    ];
    for (const envDir of [
      process.env['ANTIGRAVITY_REMOTE_DATA_DIR']?.trim(),
      process.env['AG_REMOTE_HOST_DATA_DIR']?.trim(),
    ]) {
      if (envDir) {
        candidateIdentityPaths.push(join(envDir, 'host-identity.json'));
        candidateIdentityPaths.push(join(envDir, 'keys', 'identity.json'));
      }
    }
    for (const candidatePath of new Set(candidateIdentityPaths)) {
      if (!existsSync(candidatePath)) continue;
      try {
        const st = statSync(candidatePath);
        if (st.isFile() && st.size > 0 && st.size <= 16_384) {
          const parsed = JSON.parse(readFileSync(candidatePath, 'utf8')) as {
            publicKeyPem?: unknown;
          };
          if (typeof parsed.publicKeyPem === 'string' && parsed.publicKeyPem.trim().length > 0) {
            keys.add(parsed.publicKeyPem);
          }
        }
      } catch {
        // ignore unreadable optional local host-daemon identity file
      }
    }
    return [...keys];
  }

  #hasActiveSessionsForSwarm(swarmId: string): boolean {
    for (const sess of this.#sessions.values()) {
      if (
        sess.swarmContext?.swarmId === swarmId &&
        sess.lifecycle !== 'disposed' &&
        sess.persistedHistory !== true
      ) {
        return true;
      }
    }
    return false;
  }

  async createSession(
    params: Omit<LocalHubIpcMessages['hub/createSession']['params'], 'actor'> & {
      actor?: ApprovalActor | 'mcp_agent' | 'swarm_worker' | undefined;
    },
  ): Promise<LocalHubIpcMessages['hub/createSession']['result']> {
    const driverKind =
      params.driverKind !== undefined
        ? SelectableDriverKindSchema.parse(params.driverKind)
        : undefined;
    const driverProfile =
      params.driverProfile !== undefined
        ? DriverProfileIdSchema.parse(params.driverProfile)
        : undefined;

    const hubConfig = this.store.loadHubConfig();

    // Verify signed delegationToken against trusted local/known Ed25519 signer keys
    let verifiedChain: readonly DelegationHop[] | undefined;
    let verifiedParentMode: PermissionMode | undefined;
    if (params.delegationToken !== undefined && params.delegationToken.trim().length > 0) {
      const decoded = decodeDelegationToken(params.delegationToken);
      const trustedKeys = this.#collectTrustedDelegationSignerKeys();
      const check = verifySignedDelegationToken(decoded, { trustedPublicKeys: trustedKeys });
      if (!check.valid) {
        throw new Error(
          `Security refusal: delegationToken failed trusted signer verification: ${check.reason ?? 'invalid token'}`,
        );
      }
      verifiedChain = decoded.hops;
      verifiedParentMode = decoded.parentEffectiveMode;
    }

    const delegationChain: DelegationHop[] = [
      ...(verifiedChain ?? params.delegationChain ?? []),
    ];
    const effectiveParentMode = verifiedParentMode ?? params.parentEffectiveMode;
    const nextDepth = delegationChain.length + 1;

    const swarmContext =
      params.swarmContext !== undefined
        ? SwarmSessionContextSchema.parse(params.swarmContext)
        : undefined;
    const landingMode =
      params.landingMode !== undefined ? LandingModeSchema.parse(params.landingMode) : undefined;

    const trackedSwarmId = swarmContext?.swarmId;
    if (trackedSwarmId !== undefined) {
      const prevInFlight = this.#swarmBoardInFlightCreates.get(trackedSwarmId) ?? 0;
      if (prevInFlight === 0 && !this.#swarmBoardClients.has(trackedSwarmId)) {
        this.#swarmBoardCreatedByCreateSession.add(trackedSwarmId);
      }
      this.#swarmBoardInFlightCreates.set(trackedSwarmId, prevInFlight + 1);
    }
    let sessionUpserted = false;

    try {
      const isAutoPlacement = !params.hostId;
      const excludeHostIds = new Set<string>();
      let { hosts } = await this.listHosts({
        includeOffline: false,
        includeLocal: Boolean(params.hostId),
      });

      type ResolvedBoardTarget = {
        readonly backend: SwarmBoardBackend;
        readonly endpointUrl: string;
        readonly targetHostId?: string | undefined;
        readonly certFingerprintSha256?: string | undefined;
        readonly tlsMode?: HttpsTlsMode | undefined;
      };
      type CreateSessionAttemptResult = {
        readonly card: HostCard;
        readonly placementReason: string;
        readonly res: {
          session: RemoteSessionState;
          effectiveMode: PermissionMode;
          notInherited: string[];
          worktreeBranch?: string;
        };
        readonly boardInfo?:
          | {
              readonly boardKeyB64u: string;
              readonly boardTarget: ResolvedBoardTarget;
            }
          | undefined;
      };

      let lastCapacityError: unknown;
      let createdAttempt: CreateSessionAttemptResult | undefined;

      while (true) {
        let selection: { readonly card: HostCard; readonly reason: string };
        try {
          selection = this.selectHostForSession(hosts, {
            hostId: params.hostId,
            requirements: params.requirements,
            workspaceId: params.workspaceId,
            cwd: params.cwd,
            requestedMode: params.requestedMode,
            driverKind,
            driverProfile,
            ...(excludeHostIds.size > 0 ? { excludeHostIds } : {}),
          });
        } catch (selectErr) {
          if (lastCapacityError !== undefined) {
            throw lastCapacityError;
          }
          throw selectErr;
        }

        const { card, reason: placementReason } = selection;
        const knownHost = this.store.loadKnownHosts().find((h) => h.hostId === card.hostId);

        const baseCallerMode: PermissionMode =
          params.callerMode ??
          hubConfig.defaultCallerMode ??
          hubConfig.defaultMode ??
          knownHost?.defaultMode ??
          'bridged';
        let callerMode: PermissionMode = baseCallerMode;
        if (
          effectiveParentMode !== undefined &&
          PERMISSION_MODE_RANK[effectiveParentMode] < PERMISSION_MODE_RANK[callerMode]
        ) {
          callerMode = effectiveParentMode;
        }
        for (const hop of delegationChain) {
          if (PERMISSION_MODE_RANK[hop.effectiveMode] < PERMISSION_MODE_RANK[callerMode]) {
            callerMode = hop.effectiveMode;
          }
        }

        let requestedMode: PermissionMode;
        if (params.requestedMode !== undefined) {
          requestedMode = params.requestedMode;
        } else {
          const inheritedMode: PermissionMode =
            knownHost?.defaultMode ??
            card.defaultMode ??
            hubConfig.defaultMode ??
            hubConfig.defaultCallerMode ??
            'bridged';
          // Never auto-escalate an omitted requestedMode above local callerMode
          requestedMode =
            PERMISSION_MODE_RANK[inheritedMode] <= PERMISSION_MODE_RANK[callerMode]
              ? inheritedMode
              : callerMode;
        }

        const allowArbitrary = card.allowArbitraryCwd === true || card.unrestrictedTurbo === true;
        const isolationMode =
          params.isolationMode ?? (!params.workspaceId && allowArbitrary ? 'folder' : 'worktree');

        const lease = this.#resolveLeaseForSession(card, params.workspaceId, requestedMode, knownHost);
        if (lease.maxDepth > 0 && nextDepth > Math.min(MAX_DELEGATION_DEPTH, lease.maxDepth)) {
          throw new Error(
            `Delegation depth ${nextDepth} exceeds hard limit ${Math.min(MAX_DELEGATION_DEPTH, lease.maxDepth)}.`,
          );
        }

        // Stage 2: Resolve & bind distributed E2EE swarm board when swarmContext is active
        let swarmBoardBinding: SwarmBoardSessionBinding | undefined;
        let attemptBoardInfo:
          | {
              readonly boardKeyB64u: string;
              readonly boardTarget: ResolvedBoardTarget;
            }
          | undefined;
        if (swarmContext !== undefined) {
          let boardTarget = this.#resolveDistributedBoardTarget(swarmContext, card);
          if (boardTarget) {
            let boardKeyB64u: string;
            const isAutoMode = (swarmContext.distributedBoard ?? 'auto') === 'auto';
            try {
              ({ boardKeyB64u } = await this.#ensureHubSwarmBoardClient(
                swarmContext.swarmId,
                boardTarget,
                {
                  failFastInitialSync: isAutoMode && boardTarget.backend === 'broker',
                  skipPublishRegistry: true,
                },
              ));
            } catch (err) {
              if (isAutoMode && boardTarget.backend === 'broker') {
                let fallbackTarget: typeof boardTarget | null = null;
                try {
                  fallbackTarget = this.#resolveDistributedBoardTarget(
                    { ...swarmContext, distributedBoard: 'overlay' },
                    card,
                  );
                } catch {
                  fallbackTarget = null;
                }
                if (!fallbackTarget) throw err;
                boardTarget = fallbackTarget;
                ({ boardKeyB64u } = await this.#ensureHubSwarmBoardClient(
                  swarmContext.swarmId,
                  boardTarget,
                  { skipPublishRegistry: true },
                ));
              } else {
                throw err;
              }
            }
            attemptBoardInfo = { boardKeyB64u, boardTarget };
            swarmBoardBinding = {
              swarmId: swarmContext.swarmId,
              backend: boardTarget.backend,
              endpointUrl: boardTarget.endpointUrl,
              ...(boardTarget.targetHostId !== undefined
                ? { targetHostId: boardTarget.targetHostId }
                : {}),
              boardKeyB64u,
              workerName: swarmContext.workerName,
              role: swarmContext.role ?? 'worker',
              channels:
                swarmContext.channels && swarmContext.channels.length > 0
                  ? [...swarmContext.channels]
                  : ['main'],
              autoWakeOnMention: true,
              ...(boardTarget.certFingerprintSha256 !== undefined
                ? { certFingerprintSha256: boardTarget.certFingerprintSha256 }
                : {}),
              ...(boardTarget.tlsMode !== undefined ? { tlsMode: boardTarget.tlsMode } : {}),
            };
          }
        }

        const { adapter } = await this.ensureConnected(card.hostId);

        try {
          const invokeRes = await adapter.invoke<{
            session: RemoteSessionState;
            effectiveMode: PermissionMode;
            notInherited: string[];
            worktreeBranch?: string;
          }>({
            method: 'session/create',
            requestId: params.requestId,
            lease,
            params: {
              callerMode,
              prompt: params.prompt,
              ...(params.workspaceId !== undefined ? { workspaceId: params.workspaceId } : {}),
              ...(params.cwd !== undefined ? { cwd: params.cwd } : {}),
              isolationMode,
              baseBranch: params.baseBranch,
              requestedMode,
              agentName: params.agentName,
              model: params.model,
              ...(driverKind !== undefined ? { driverKind } : {}),
              ...(driverProfile !== undefined ? { driverProfile } : {}),
              forkFromSessionId: params.forkFromSessionId,
              ...(swarmContext !== undefined ? { swarmContext } : {}),
              ...(swarmBoardBinding !== undefined ? { swarmBoardBinding } : {}),
              ...(landingMode !== undefined ? { landingMode } : {}),
              origin: {
                hostId: this.identity.hostId,
                conversationId: params.originConversationId,
                depth: nextDepth,
                onComplete: params.onComplete ?? 'notify_origin',
              },
              delegationChain,
            },
          });
          createdAttempt = {
            card,
            placementReason,
            res: invokeRes,
            ...(attemptBoardInfo !== undefined ? { boardInfo: attemptBoardInfo } : {}),
          };
          break;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (msg.includes('TURBO_STEP_UP_REQUIRED')) {
            this.#stepUpRequiredHosts.add(card.hostId);
          }
          if (isAutoPlacement && isHostCapacityError(err)) {
            excludeHostIds.add(card.hostId);
            lastCapacityError = err;
            if (hosts.some((h) => !excludeHostIds.has(h.hostId))) {
              try {
                const refreshed = await this.listHosts({
                  includeOffline: false,
                  includeLocal: false,
                });
                hosts = refreshed.hosts;
              } catch {
                // keep previously discovered host list minus excluded hosts
              }
            }
            continue;
          }
          throw err;
        }
      }

      if (!createdAttempt) {
        throw (
          lastCapacityError ??
          new Error('No online remote host satisfies the requested placement requirements.')
        );
      }

      const { card, placementReason, res, boardInfo: winningBoardInfo } = createdAttempt;

      if (swarmContext !== undefined && winningBoardInfo !== undefined) {
        void this.syncLocalSwarmBoardToDistributed(swarmContext.swarmId).catch(() => {});
        void this.#publishSwarmRegistry(
          swarmContext.swarmId,
          winningBoardInfo.boardKeyB64u,
          winningBoardInfo.boardTarget,
          {
            participantHostId: card.hostId,
            channels:
              swarmContext.channels && swarmContext.channels.length > 0
                ? swarmContext.channels
                : ['main'],
          },
        ).catch(() => {});
      }

      const initiatedByActor = params.actor ?? 'mcp_agent';
      const hydratedSession: RemoteSessionState = {
        ...res.session,
        initiatedByActor: res.session.initiatedByActor ?? initiatedByActor,
        ...(driverProfile !== undefined && res.session.driverProfile === undefined
          ? { driverProfile }
          : {}),
        ...(swarmContext !== undefined && res.session.swarmContext === undefined
          ? { swarmContext }
          : {}),
        ...(landingMode !== undefined && res.session.landingMode === undefined
          ? { landingMode }
          : {}),
      };
      this.#upsertSession(hydratedSession);
      sessionUpserted = true;
      if (trackedSwarmId !== undefined) {
        this.#swarmBoardCreatedByCreateSession.delete(trackedSwarmId);
      }
      this.store.appendAudit({
        hostId: card.hostId,
        sessionId: res.session.sessionId,
        event: 'session.created',
        effectiveMode: res.effectiveMode,
        actor: initiatedByActor,
        details: {
          workspaceId: params.workspaceId ?? null,
          cwd: params.cwd ?? null,
          isolationMode: res.session.isolationMode,
          driverKind: hydratedSession.driverKind,
          ...(hydratedSession.driverProfile !== undefined
            ? { driverProfile: hydratedSession.driverProfile }
            : {}),
          initiatedByActor,
          notInherited: res.notInherited,
          placementReason,
          ...(swarmContext !== undefined ? { swarmContext } : {}),
          ...(landingMode !== undefined ? { landingMode } : {}),
        },
      });

      return {
        status: 'started',
        hostId: card.hostId,
        sessionId: res.session.sessionId,
        effectiveMode: res.effectiveMode,
        notInherited: res.notInherited,
        worktreeBranch: res.worktreeBranch,
        placementReason,
        supportsSteer: Boolean(hydratedSession.supportsSteer),
      };
    } finally {
      if (trackedSwarmId !== undefined) {
        const remaining = (this.#swarmBoardInFlightCreates.get(trackedSwarmId) ?? 1) - 1;
        if (remaining > 0) {
          this.#swarmBoardInFlightCreates.set(trackedSwarmId, remaining);
        } else {
          this.#swarmBoardInFlightCreates.delete(trackedSwarmId);
          const createdOnlyByCreateSession =
            this.#swarmBoardCreatedByCreateSession.delete(trackedSwarmId);
          if (
            !sessionUpserted &&
            createdOnlyByCreateSession &&
            !this.#hasActiveSessionsForSwarm(trackedSwarmId)
          ) {
            const leakedClient = this.#swarmBoardClients.get(trackedSwarmId);
            if (leakedClient) {
              try {
                leakedClient.close();
              } catch {
                // ignore swarm board cleanup error
              }
              this.#swarmBoardClients.delete(trackedSwarmId);
            }
            this.#swarmBoardTargets.delete(trackedSwarmId);
          }
        }
      }
    }
  }

  async sendMessage(
    params: Omit<LocalHubIpcMessages['hub/sendMessage']['params'], 'actor'> & {
      actor?: ApprovalActor | 'mcp_agent' | 'swarm_worker' | undefined;
    },
  ): Promise<LocalHubIpcMessages['hub/sendMessage']['result']> {
    const verifiedActor = params.actor ?? 'mcp_agent';
    if (params.swarmBoard) {
      const { swarmId, channel, mentions, workerName } = params.swarmBoard;
      let client = this.#swarmBoardClients.get(swarmId);
      if (!client) {
        const target =
          this.#swarmBoardTargets.get(swarmId) ??
          this.#resolveDistributedBoardTarget({
            swarmId,
            workerName: workerName ?? 'coordinator',
            distributedBoard: 'auto',
          });
        if (!target) {
          throw new Error(
            `No distributed swarm board backend available for swarm "${swarmId}". Sign in to the broker or pair an Overlay HTTPS host.`,
          );
        }
        try {
          ({ client } = await this.#ensureHubSwarmBoardClient(swarmId, target, {
            failFastInitialSync: target.backend === 'broker' && !this.#swarmBoardTargets.has(swarmId),
          }));
        } catch (err) {
          if (target.backend === 'broker' && !this.#swarmBoardTargets.has(swarmId)) {
            let fallback: typeof target | null = null;
            try {
              fallback = this.#resolveDistributedBoardTarget({
                swarmId,
                workerName: workerName ?? 'coordinator',
                distributedBoard: 'overlay',
              });
            } catch {
              fallback = null;
            }
            if (!fallback) throw err;
            ({ client } = await this.#ensureHubSwarmBoardClient(swarmId, fallback));
          } else {
            throw err;
          }
        }
      }
      const posted = await client.post({
        text: params.message,
        channel: channel ?? 'main',
        mentions,
        clientPostId: params.requestId,
        senderWorker: workerName ?? 'coordinator',
      });
      if (
        verifiedActor === 'human_cli' ||
        verifiedActor === 'human_mcp_app' ||
        verifiedActor === 'human_sidecar'
      ) {
        this.#verifiedHumanBoardPosts.set(
          `${swarmId}\0${posted.post.senderHostId}\0${posted.post.clientPostId}`,
          verifiedActor,
        );
        if (this.#verifiedHumanBoardPosts.size > 2048) {
          const oldestKey = this.#verifiedHumanBoardPosts.keys().next().value;
          if (oldestKey !== undefined) this.#verifiedHumanBoardPosts.delete(oldestKey);
        }
      }
      this.#emitSwarmBoardPostEvent(swarmId, client.backend, posted.post);
      this.store.appendAudit({
        hostId: this.identity.hostId,
        event: 'swarm.board_message_sent',
        actor: verifiedActor,
        details: {
          swarmId,
          boardSeq: posted.seq,
          backend: client.backend,
          requestId: params.requestId,
        },
      });
      return {
        status: 'sent',
        turnId: posted.clientPostId,
        queuedCount: 0,
        boardSeq: posted.seq,
        swarmId,
        backend: client.backend,
      };
    }

    if (!params.hostId || !params.sessionId) {
      throw new Error('sendMessage requires either (hostId and sessionId) or swarmBoard.');
    }

    const { adapter, card } = await this.ensureConnected(params.hostId);
    const existing = this.#sessions.get(sessionKey(params.hostId, params.sessionId));
    const lease = this.#resolveLeaseForSession(
      card,
      existing?.workspaceId,
      existing?.effectiveMode,
    );
    const startedAt = performance.now();
    const res = await adapter.invoke<{ status: 'sent' | 'queued'; turnId: string; queuedCount: number }>({
      method: 'session/message',
      requestId: params.requestId,
      lease,
      params: {
        sessionId: params.sessionId,
        message: params.message,
        mode: params.mode ?? 'queue',
      },
    });
    const rttMs = Math.max(0, Math.round(performance.now() - startedAt));
    this.#recordTransportOutcome(
      params.hostId,
      adapter.getActiveTransportKind?.() ?? adapter.kind,
      true,
      rttMs,
    );
    this.store.appendAudit({
      hostId: params.hostId,
      sessionId: params.sessionId,
      event: 'session.message_sent',
      actor: verifiedActor,
      details: {
        requestId: params.requestId,
        turnId: res.turnId,
        mode: params.mode ?? 'queue',
        status: res.status,
      },
    });
    return res;
  }

  async getSession(
    params: LocalHubIpcMessages['hub/getSession']['params'],
  ): Promise<LocalHubIpcMessages['hub/getSession']['result']> {
    const requestedMaxSnapshotBytes =
      typeof params.maxSnapshotBytes === 'number' &&
      Number.isFinite(params.maxSnapshotBytes) &&
      params.maxSnapshotBytes >= 0
        ? Math.trunc(params.maxSnapshotBytes)
        : undefined;
    const { adapter, card } = await this.ensureConnected(params.hostId);
    const remote = await adapter.invoke<
      RemoteSessionState & {
        readonly maxSnapshotBytes?: number | undefined;
        readonly appliedMaxSnapshotBytes?: number | undefined;
      }
    >({
      method: 'session/get',
      requestId: randomUUID(),
      params: {
        sessionId: params.sessionId,
        includePendingApprovals: params.includePendingApprovals ?? true,
        ...(requestedMaxSnapshotBytes !== undefined
          ? { maxSnapshotBytes: requestedMaxSnapshotBytes }
          : {}),
      },
    });
    const prevCached = this.#sessions.get(sessionKey(params.hostId, params.sessionId));
    const mergedRemote: RemoteSessionState = {
      ...remote,
      ...(remote.driverProfile === undefined && prevCached?.driverProfile !== undefined
        ? { driverProfile: prevCached.driverProfile }
        : {}),
      ...(remote.initiatedByActor === undefined && prevCached?.initiatedByActor !== undefined
        ? { initiatedByActor: prevCached.initiatedByActor }
        : {}),
    };

    let hostMaxSnapshotBytes: number;
    if (
      typeof remote.maxSnapshotBytes === 'number' &&
      Number.isFinite(remote.maxSnapshotBytes) &&
      remote.maxSnapshotBytes >= 0
    ) {
      // Honor explicit host policy ceiling even when unrestrictedTurbo is enabled (`0` = unlimited).
      hostMaxSnapshotBytes = Math.trunc(remote.maxSnapshotBytes);
    } else if (this.#isLocalHostId(params.hostId)) {
      hostMaxSnapshotBytes = DEFAULT_MCP_SNAPSHOT_BYTES;
      const localPolicyPath = join(this.store.configDir, 'host-policy.json');
      if (existsSync(localPolicyPath)) {
        try {
          const localPolicy = readLocalHostPolicyFile(this.store.configDir, params.hostId);
          if (
            typeof localPolicy.maxSnapshotBytes === 'number' &&
            Number.isFinite(localPolicy.maxSnapshotBytes) &&
            localPolicy.maxSnapshotBytes >= 0
          ) {
            hostMaxSnapshotBytes = Math.trunc(localPolicy.maxSnapshotBytes);
          }
        } catch {
          // ignore unreadable optional local host policy
        }
      } else if (card.unrestrictedTurbo === true) {
        hostMaxSnapshotBytes = 0;
      }
    } else {
      // Backwards-compatible fallback for older v9.0.2 daemons that omit `remote.maxSnapshotBytes`
      hostMaxSnapshotBytes = card.unrestrictedTurbo === true ? 0 : DEFAULT_MCP_SNAPSHOT_BYTES;
    }

    // Bound cached snapshot to host ceiling & SAFE_IPC_SNAPSHOT_BYTES so sessions-cache / getOverview stay IPC-safe
    const cacheCap =
      hostMaxSnapshotBytes > 0
        ? Math.min(hostMaxSnapshotBytes, SAFE_IPC_SNAPSHOT_BYTES)
        : SAFE_IPC_SNAPSHOT_BYTES;
    let cachedSession: RemoteSessionState = mergedRemote;
    if (mergedRemote.latestSnapshot && typeof mergedRemote.latestSnapshot.text === 'string') {
      const cacheTrunc = truncateSnapshot(mergedRemote.latestSnapshot.text, cacheCap);
      if (cacheTrunc.truncated) {
        cachedSession = {
          ...mergedRemote,
          latestSnapshot: {
            ...mergedRemote.latestSnapshot,
            text: cacheTrunc.text,
            truncated: Boolean(mergedRemote.latestSnapshot.truncated) || cacheTrunc.truncated,
          },
        };
      }
    }
    this.#upsertSession(cachedSession);

    const remoteAppliedCap =
      typeof remote.appliedMaxSnapshotBytes === 'number' &&
      Number.isFinite(remote.appliedMaxSnapshotBytes) &&
      remote.appliedMaxSnapshotBytes > 0
        ? Math.trunc(remote.appliedMaxSnapshotBytes)
        : undefined;

    // Bound returned snapshot before returning over Hub NDJSON IPC (4 MiB frame limit)
    const positiveCaps = [
      hostMaxSnapshotBytes,
      requestedMaxSnapshotBytes,
      remoteAppliedCap,
      SAFE_IPC_SNAPSHOT_BYTES,
    ].filter((n): n is number => typeof n === 'number' && Number.isFinite(n) && n > 0);
    let appliedMaxSnapshotBytes = Math.min(...positiveCaps);

    let returnedSession: RemoteSessionState = cachedSession;
    if (cachedSession.latestSnapshot && typeof cachedSession.latestSnapshot.text === 'string') {
      const trunc = truncateSnapshot(cachedSession.latestSnapshot.text, appliedMaxSnapshotBytes);
      if (trunc.truncated) {
        returnedSession = {
          ...cachedSession,
          latestSnapshot: {
            ...cachedSession.latestSnapshot,
            text: trunc.text,
            truncated: Boolean(cachedSession.latestSnapshot.truncated) || trunc.truncated,
          },
        };
      }
    }

    const buildGetSessionResult = (
      sess: RemoteSessionState,
      appliedCap: number,
    ): LocalHubIpcMessages['hub/getSession']['result'] => ({
      session: sess,
      untrustedContentNotice: UNTRUSTED_REMOTE_NOTICE,
      maxSnapshotBytes: hostMaxSnapshotBytes,
      appliedMaxSnapshotBytes: appliedCap,
    });

    returnedSession = {
      ...returnedSession,
      appliedMaxSnapshotBytes,
    };
    let resultObj = buildGetSessionResult(returnedSession, appliedMaxSnapshotBytes);

    // Budget against the COMPLETE serialized JSON response (JSON escaping like `\\` can double byte length!)
    if (
      returnedSession.latestSnapshot &&
      typeof returnedSession.latestSnapshot.text === 'string' &&
      returnedSession.latestSnapshot.text.length > 0 &&
      Buffer.byteLength(JSON.stringify(resultObj), 'utf8') > MAX_HUB_GET_SESSION_SERIALIZED_BYTES
    ) {
      const baseText = returnedSession.latestSnapshot.text;
      const baseUtf8Len = Buffer.byteLength(baseText, 'utf8');
      let lo = 0;
      let hi = Math.min(baseUtf8Len, appliedMaxSnapshotBytes);
      let bestText = '';
      let bestLimit = 0;

      while (lo <= hi) {
        const mid = Math.floor((lo + hi) / 2);
        const candidateText = mid === 0 ? '' : truncateSnapshot(baseText, mid).text;
        const candidateSess: RemoteSessionState = {
          ...returnedSession,
          latestSnapshot: {
            ...returnedSession.latestSnapshot,
            text: candidateText,
            truncated: true,
          },
          appliedMaxSnapshotBytes: mid,
        };
        const candidateRes = buildGetSessionResult(candidateSess, mid);
        if (
          Buffer.byteLength(JSON.stringify(candidateRes), 'utf8') <=
          MAX_HUB_GET_SESSION_SERIALIZED_BYTES
        ) {
          bestText = candidateText;
          bestLimit = mid;
          lo = mid + 1;
        } else {
          hi = mid - 1;
        }
      }

      appliedMaxSnapshotBytes = bestLimit;
      returnedSession = {
        ...returnedSession,
        latestSnapshot: {
          ...returnedSession.latestSnapshot,
          text: bestText,
          truncated: true,
        },
        appliedMaxSnapshotBytes,
      };
      resultObj = buildGetSessionResult(returnedSession, appliedMaxSnapshotBytes);
    }

    return resultObj;
  }

  async waitEvent(
    params: LocalHubIpcMessages['hub/waitEvent']['params'] = {},
    signal?: AbortSignal,
    onProgress?: (info: WaitEventProgressInfo) => void,
  ): Promise<LocalHubIpcMessages['hub/waitEvent']['result']> {
    const afterMap = params.afterEventSeq ?? {};
    const sessionSet =
      params.sessionIds && params.sessionIds.length > 0 ? new Set(params.sessionIds) : undefined;
    const usingDefaultEventTypes = !(params.eventTypes && params.eventTypes.length > 0);
    const typeSet = usingDefaultEventTypes
      ? new Set<string>(DEFAULT_WAIT_EVENT_TYPES)
      : new Set<string>(params.eventTypes);

    const filterPendingApprovals = () =>
      [...this.#pendingApprovals.values()].filter((a) => {
        if (a.status !== 'pending') return false;
        if (params.hostId && a.hostId !== params.hostId) return false;
        if (sessionSet && sessionSet.size > 0 && !sessionSet.has(a.sessionId)) return false;
        return true;
      });

    const collectSessionLifecycles = (): Record<string, SessionLifecycle> => {
      const out: Record<string, SessionLifecycle> = {};
      for (const s of this.#sessions.values()) {
        if (params.hostId && s.hostId !== params.hostId) continue;
        if (sessionSet && !sessionSet.has(s.sessionId)) continue;
        if (params.swarmId && s.swarmContext?.swarmId !== params.swarmId) continue;
        out[s.sessionId] = s.lifecycle;
      }
      return out;
    };

    const inspectWatchedStreamActivity = (): {
      readonly lastActivityAt?: string | undefined;
      readonly lastToolName?: string | undefined;
    } => {
      let latestActivityAt: string | undefined;
      let latestActivityMs = -1;
      let latestToolName: string | undefined;
      let latestToolMs = -1;
      for (const [key, buf] of this.#sessionStreams.entries()) {
        const sepIdx = key.indexOf(':');
        if (sepIdx <= 0 || sepIdx >= key.length - 1) continue;
        const streamHostId = key.slice(0, sepIdx);
        const streamSessionId = key.slice(sepIdx + 1);
        if (params.hostId && streamHostId !== params.hostId) continue;
        if (sessionSet && !sessionSet.has(streamSessionId)) continue;
        if (params.swarmId) {
          const sess = this.#sessions.get(key);
          if (sess?.swarmContext?.swarmId !== params.swarmId) continue;
        }
        const { entries } = buf.read(0, 500);
        for (let i = entries.length - 1; i >= 0; i -= 1) {
          const entry = entries[i]!;
          const tsMs = Date.parse(entry.timestamp);
          const cmpMs = Number.isFinite(tsMs) ? tsMs : entry.eventSeq;
          if (cmpMs > latestActivityMs) {
            latestActivityMs = cmpMs;
            latestActivityAt = entry.timestamp;
          }
          if (entry.toolName && cmpMs > latestToolMs) {
            latestToolMs = cmpMs;
            latestToolName = entry.toolName;
          }
          if (latestActivityAt !== undefined && latestToolName !== undefined && i < entries.length - 1) {
            break;
          }
        }
      }
      return {
        ...(latestActivityAt !== undefined ? { lastActivityAt: latestActivityAt } : {}),
        ...(latestToolName !== undefined ? { lastToolName: latestToolName } : {}),
      };
    };

    if (signal?.aborted) {
      return {
        events: [],
        cursors: this.getCursorsRecord(),
        pendingApprovals: filterPendingApprovals(),
        timedOut: false,
        heartbeat: false,
      };
    }

    const matcher: EventWaiter = {
      hostId: params.hostId,
      sessionIds: sessionSet,
      swarmId: params.swarmId,
      afterBoardSeq: params.afterBoardSeq,
      eventTypes: typeSet,
      wakeOnFailedSessionState: usingDefaultEventTypes,
      afterEventSeq: afterMap,
      resolve: () => {},
    };

    // Fast path: return immediately if matching events are already buffered
    const immediateAll = this.#eventRing.filter((ev) => this.#eventMatchesWaiter(ev, matcher));
    if (immediateAll.length > 0) {
      const immediate = immediateAll.slice(-MAX_WAIT_EVENT_BATCH);
      return {
        events: immediate,
        cursors: this.getCursorsRecord(),
        pendingApprovals: filterPendingApprovals(),
        timedOut: false,
        heartbeat: false,
      };
    }

    const timeoutSec = params.timeoutSec ?? 1800;
    const idleHeartbeatMs =
      typeof params.idleHeartbeatSec === 'number' &&
      Number.isFinite(params.idleHeartbeatSec) &&
      params.idleHeartbeatSec > 0
        ? Math.max(10, Math.round(params.idleHeartbeatSec * 1000))
        : undefined;

    const waitStartedAtMs = Date.now();
    let lastActivityMs = waitStartedAtMs;
    const initialStream = inspectWatchedStreamActivity();
    let lastActivityAt: string | undefined = initialStream.lastActivityAt;
    let lastToolName: string | undefined = initialStream.lastToolName;

    const outcome = await new Promise<WaitEventOutcome>((resolvePromise) => {
      let timer: NodeJS.Timeout | undefined;
      let idleTimer: NodeJS.Timeout | undefined;
      let onAbort: (() => void) | undefined;
      let settled = false;

      const finish = (nextOutcome: WaitEventOutcome): void => {
        if (settled) return;
        settled = true;
        this.#waiters.delete(waiter);
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        waiter.cleanup?.();
        resolvePromise(nextOutcome);
      };

      const scheduleIdleTimer = (): void => {
        if (idleHeartbeatMs === undefined || settled) return;
        if (idleTimer !== undefined) {
          clearTimeout(idleTimer);
          idleTimer = undefined;
        }
        idleTimer = setTimeout(() => {
          idleTimer = undefined;
          if (settled) return;
          const now = Date.now();
          const idleMs = now - lastActivityMs;
          if (idleMs + 5 < idleHeartbeatMs) {
            scheduleIdleTimer();
            return;
          }
          const latestStream = inspectWatchedStreamActivity();
          const resolvedActivityAt = lastActivityAt ?? latestStream.lastActivityAt;
          const resolvedToolName = lastToolName ?? latestStream.lastToolName;
          finish({
            events: [],
            timedOut: false,
            heartbeat: true,
            elapsedSec: Math.max(0, Math.round((now - waitStartedAtMs) / 1000)),
            idleSec: Math.max(0, Math.round(idleMs / 1000)),
            ...(resolvedActivityAt !== undefined ? { lastActivityAt: resolvedActivityAt } : {}),
            ...(resolvedToolName !== undefined ? { lastToolName: resolvedToolName } : {}),
            sessionLifecycles: collectSessionLifecycles(),
          });
        }, Math.max(1, idleHeartbeatMs - Math.max(0, Date.now() - lastActivityMs)));
        idleTimer.unref();
      };

      const waiter: EventWaiter = {
        hostId: params.hostId,
        sessionIds: sessionSet,
        swarmId: params.swarmId,
        afterBoardSeq: params.afterBoardSeq,
        eventTypes: typeSet,
        wakeOnFailedSessionState: usingDefaultEventTypes,
        afterEventSeq: afterMap,
        resolve: finish,
        onActivity: (ev: EventEnvelope) => {
          if (settled) return;
          const now = Date.now();
          lastActivityMs = now;
          lastActivityAt = ev.timestamp || new Date(now).toISOString();
          if (
            ev.type === 'turn.tool_call' &&
            ev.payload &&
            typeof ev.payload === 'object' &&
            !Array.isArray(ev.payload)
          ) {
            const rawTool = (ev.payload as Record<string, unknown>)['toolName'];
            if (typeof rawTool === 'string' && rawTool.trim().length > 0) {
              lastToolName = rawTool.trim();
            }
          }
          if (idleHeartbeatMs !== undefined) {
            scheduleIdleTimer();
          }
          if (onProgress) {
            try {
              onProgress({
                elapsedSec: Math.max(0, Math.floor((now - waitStartedAtMs) / 1000)),
                idleSec: 0,
                ...(lastActivityAt !== undefined ? { lastActivityAt } : {}),
                ...(lastToolName !== undefined ? { lastToolName } : {}),
              });
            } catch {
              // Isolate progress callback exceptions from Hub ingestion.
            }
          }
        },
        ...(timeoutSec > 0
          ? {
              timer: (timer = setTimeout(() => {
                finish({ events: [], timedOut: true, heartbeat: false });
              }, timeoutSec * 1000)),
            }
          : {}),
      };
      if (signal) {
        onAbort = () => {
          finish({ events: [], timedOut: false, heartbeat: false });
        };
        signal.addEventListener('abort', onAbort, { once: true });
      }
      waiter.cleanup = () => {
        if (idleTimer !== undefined) {
          clearTimeout(idleTimer);
          idleTimer = undefined;
        }
        if (signal && onAbort) {
          signal.removeEventListener('abort', onAbort);
          onAbort = undefined;
        }
      };
      if (timer) timer.unref();
      this.#waiters.add(waiter);
      if (idleHeartbeatMs !== undefined) {
        scheduleIdleTimer();
      }
      if (onProgress && (lastActivityAt !== undefined || lastToolName !== undefined)) {
        try {
          onProgress({
            elapsedSec: 0,
            idleSec: 0,
            ...(lastActivityAt !== undefined ? { lastActivityAt } : {}),
            ...(lastToolName !== undefined ? { lastToolName } : {}),
          });
        } catch {
          // ignore initial progress callback failure
        }
      }
    });

    return {
      events: outcome.events,
      cursors: this.getCursorsRecord(),
      pendingApprovals: filterPendingApprovals(),
      timedOut: outcome.timedOut,
      heartbeat: outcome.heartbeat,
      ...(outcome.elapsedSec !== undefined ? { elapsedSec: outcome.elapsedSec } : {}),
      ...(outcome.idleSec !== undefined ? { idleSec: outcome.idleSec } : {}),
      ...(outcome.lastActivityAt !== undefined ? { lastActivityAt: outcome.lastActivityAt } : {}),
      ...(outcome.lastToolName !== undefined ? { lastToolName: outcome.lastToolName } : {}),
      ...(outcome.sessionLifecycles !== undefined
        ? { sessionLifecycles: outcome.sessionLifecycles }
        : {}),
    };
  }

  pollEvents(
    params: LocalHubIpcMessages['hub/pollEvents']['params'],
  ): LocalHubIpcMessages['hub/pollEvents']['result'] {
    const limit = params.limit ?? 200;
    const matched = this.#eventRing.filter((ev) => {
      const after = params.afterEventSeq[ev.hostId] ?? 0;
      return ev.eventSeq > after;
    });
    return {
      events: matched.slice(0, limit),
      cursors: this.getCursorsRecord(),
      pendingApprovals: [...this.#pendingApprovals.values()].filter((a) => a.status === 'pending'),
    };
  }

  async cancelTurn(
    params: LocalHubIpcMessages['hub/cancelTurn']['params'],
  ): Promise<LocalHubIpcMessages['hub/cancelTurn']['result']> {
    const { adapter } = await this.ensureConnected(params.hostId);
    return adapter.invoke({
      method: 'session/cancel',
      requestId: randomUUID(),
      params: { sessionId: params.sessionId, reason: params.reason },
    });
  }

  async disposeSession(
    params: LocalHubIpcMessages['hub/disposeSession']['params'],
  ): Promise<LocalHubIpcMessages['hub/disposeSession']['result']> {
    const { adapter } = await this.ensureConnected(params.hostId);
    const res = await adapter.invoke<{ status: 'disposed'; worktreeRemoved: boolean }>({
      method: 'session/dispose',
      requestId: randomUUID(),
      params: { sessionId: params.sessionId, removeWorktree: params.removeWorktree ?? true },
    });
    const sKey = sessionKey(params.hostId, params.sessionId);
    this.#sessionStreams.delete(sKey);
    const existing = this.#sessions.get(sKey);
    if (existing) {
      this.#upsertSession({
        ...existing,
        lifecycle: 'disposed',
        inputNeeded: [],
        updatedAt: new Date().toISOString(),
      });
    }
    return res;
  }

  async exportPatch(
    params: LocalHubIpcMessages['hub/exportPatch']['params'],
  ): Promise<LocalHubIpcMessages['hub/exportPatch']['result']> {
    const { adapter } = await this.ensureConnected(params.hostId);
    return adapter.invoke({
      method: 'artifact/exportPatch',
      requestId: randomUUID(),
      params: {
        sessionId: params.sessionId,
        baseRef: params.baseRef,
        maxBytes: params.maxBytes,
      },
    });
  }

  async fetchArtifact(
    params: LocalHubIpcMessages['hub/fetchArtifact']['params'],
  ): Promise<LocalHubIpcMessages['hub/fetchArtifact']['result']> {
    const { adapter } = await this.ensureConnected(params.hostId);
    return adapter.invoke({
      method: 'artifact/fetch',
      requestId: randomUUID(),
      params: {
        sessionId: params.sessionId,
        relativePath: params.relativePath,
        offset: params.offset,
        length: params.length,
      },
    });
  }

  async stageContext(
    params: LocalHubIpcMessages['hub/stageContext']['params'],
  ): Promise<LocalHubIpcMessages['hub/stageContext']['result']> {
    const { adapter } = await this.ensureConnected(params.hostId);
    return adapter.invoke({
      method: 'artifact/stage',
      requestId: randomUUID(),
      params: {
        sessionId: params.sessionId,
        files: params.files,
      },
    });
  }

  // -------------------------------------------------------------------------
  // Human-Privileged Operations (NEVER callable by mcp_agent!)
  // -------------------------------------------------------------------------

  async resolveApproval(
    params: LocalHubIpcMessages['hub/resolveApproval']['params'],
  ): Promise<LocalHubIpcMessages['hub/resolveApproval']['result']> {
    const validHumanActors = new Set<HumanApprovalActor>([
      'human_mcp_app',
      'human_sidecar',
      'human_cli',
    ]);
    const hubPolicy = normalizeAgentControlPolicy(this.store.loadHubConfig().agentControlPolicy);
    const actorAllowed =
      validHumanActors.has(params.actor as HumanApprovalActor) ||
      (params.actor === 'mcp_agent' && hubPolicy === 'unrestricted');
    if (!actorAllowed) {
      throw new Error(
        `Forbidden approval actor "${String(params.actor)}": human actor required (or set hub agentControlPolicy="unrestricted").`,
      );
    }

    const decision = signApprovalDecision(
      {
        schemaVersion: 1,
        approvalId: params.approvalId,
        hostId: params.hostId,
        sessionId: params.sessionId,
        decision: params.decision,
        optionId: params.optionId,
        answerText: params.answerText,
        reason: params.reason,
        actor: params.actor,
        signerHostId: this.identity.hostId,
        signerPublicKeyPem: this.identity.publicKeyPem,
        decidedAt: new Date().toISOString(),
      },
      this.identity.privateKeyPem,
    );

    const { adapter } = await this.ensureConnected(params.hostId);
    const res = await adapter.invoke<{
      resolved: boolean;
      approvalId: string;
      status: ApprovalRequest['status'];
    }>({
      method: 'approval/resolve',
      requestId: randomUUID(),
      params: { decision },
    });

    this.#pendingApprovals.delete(params.approvalId);
    this.store.appendAudit({
      hostId: params.hostId,
      sessionId: params.sessionId,
      event: 'approval.resolved',
      decision: params.decision,
      actor: params.actor,
      details: { approvalId: params.approvalId, optionId: params.optionId ?? null },
    });

    return res;
  }

  pairHost(
    params: LocalHubIpcMessages['hub/pairHost']['params'],
  ): LocalHubIpcMessages['hub/pairHost']['result'] {
    const token = decodePairingToken(params.pairingToken);
    const check = verifyPairingToken(token);
    if (!check.valid) {
      throw new Error(`Pairing token verification failed: ${check.reason}`);
    }

    let primaryTransport: KnownHostTransport;
    if (params.transportKind) {
      const matched = token.endpoints.find((e) => e.kind === params.transportKind);
      if (matched) {
        primaryTransport = {
          kind: matched.kind,
          endpoint: matched.endpoint,
          ...(matched.certFingerprintSha256 !== undefined
            ? { certFingerprintSha256: matched.certFingerprintSha256 }
            : {}),
          ...(matched.tlsMode !== undefined ? { tlsMode: matched.tlsMode } : {}),
          ...(matched.brokerUrl !== undefined ? { brokerUrl: matched.brokerUrl } : {}),
          ...(matched.overlayNodeStableId !== undefined
            ? { overlayNodeStableId: matched.overlayNodeStableId }
            : {}),
          ...(matched.overlayDnsName !== undefined
            ? { overlayDnsName: matched.overlayDnsName }
            : {}),
        };
      } else {
        throw new Error(
          `Requested transportKind "${params.transportKind}" is not advertised in the pairing token (available: ${token.endpoints.map((e) => e.kind).join(', ')}).`,
        );
      }
    } else {
      const chosenEndpoint = token.endpoints[0]!;
      primaryTransport = {
        kind: chosenEndpoint.kind,
        endpoint: chosenEndpoint.endpoint,
        ...(chosenEndpoint.certFingerprintSha256 !== undefined
          ? { certFingerprintSha256: chosenEndpoint.certFingerprintSha256 }
          : {}),
        ...(chosenEndpoint.tlsMode !== undefined ? { tlsMode: chosenEndpoint.tlsMode } : {}),
        ...(chosenEndpoint.brokerUrl !== undefined ? { brokerUrl: chosenEndpoint.brokerUrl } : {}),
        ...(chosenEndpoint.overlayNodeStableId !== undefined
          ? { overlayNodeStableId: chosenEndpoint.overlayNodeStableId }
          : {}),
        ...(chosenEndpoint.overlayDnsName !== undefined
          ? { overlayDnsName: chosenEndpoint.overlayDnsName }
          : {}),
      };
    }

    let fallbackTransports: KnownHostTransport[] | undefined;
    if (params.fallbackTransports && params.fallbackTransports.length > 0) {
      fallbackTransports = [...params.fallbackTransports];
    } else {
      const remaining = token.endpoints.filter(
        (e) => !(e.kind === primaryTransport.kind && e.endpoint === primaryTransport.endpoint),
      );
      if (remaining.length > 0) {
        fallbackTransports = remaining.map((ep) => ({
          kind: ep.kind,
          endpoint: ep.endpoint,
          ...(ep.certFingerprintSha256 !== undefined
            ? { certFingerprintSha256: ep.certFingerprintSha256 }
            : {}),
          ...(ep.tlsMode !== undefined ? { tlsMode: ep.tlsMode } : {}),
          ...(ep.brokerUrl !== undefined ? { brokerUrl: ep.brokerUrl } : {}),
          ...(ep.overlayNodeStableId !== undefined
            ? { overlayNodeStableId: ep.overlayNodeStableId }
            : {}),
          ...(ep.overlayDnsName !== undefined ? { overlayDnsName: ep.overlayDnsName } : {}),
        }));
      }
    }

    const entry: KnownHostEntry = {
      hostId: token.hostId,
      displayName: token.displayName,
      publicKeyPem: token.publicKeyPem,
      transport: primaryTransport,
      ...(fallbackTransports && fallbackTransports.length > 0 ? { fallbackTransports } : {}),
      ...(params.defaultMode !== undefined ? { defaultMode: params.defaultMode } : {}),
      pairedAt: new Date().toISOString(),
    };

    // Reset cached adapter if re-pairing an existing host so updated transports apply immediately
    this.#connectInFlight.delete(token.hostId);
    this.#probeConnectInFlight.delete(token.hostId);
    this.#peerOwnershipBackfillAttempted.delete(token.hostId);
    const existingAdapter = this.#adapters.get(token.hostId);
    if (existingAdapter) {
      void existingAdapter.disconnect().catch(() => {});
      this.#adapters.delete(token.hostId);
    }
    const existingUnsub = this.#eventUnsubs.get(token.hostId);
    if (existingUnsub) {
      existingUnsub();
      this.#eventUnsubs.delete(token.hostId);
    }

    this.store.upsertKnownHost(entry);
    this.#agentCards.delete(token.hostId);

    let mintedLease: CapabilityLease | undefined;
    if (params.permanent === true) {
      const leaseMode: PermissionMode = params.defaultMode ?? 'bridged';
      if (leaseMode === 'turbo' && params.confirmTurbo !== true) {
        throw new Error(
          'Minting a permanent turbo lease during pairing requires explicit human confirmation (confirmTurbo=true).',
        );
      }
      const isUnlimited = params.unlimited === true;
      const now = Date.now();
      this.#leases = this.#leases.filter((l) => !isLeaseExpired(l, now));
      mintedLease = createCapabilityLease({
        issuerPublicKeyPem: this.identity.publicKeyPem,
        issuerPrivateKeyPem: this.identity.privateKeyPem,
        subjectHostId: token.hostId,
        humanAuthorized: true,
        allowedWorkspaces: ['*'],
        allowedIsolations: ['worktree', 'folder', 'none'],
        maxMode: leaseMode,
        maxDepth: isUnlimited ? 0 : MAX_DELEGATION_DEPTH,
        maxMessagesPerHour: isUnlimited ? 0 : 100,
        maxArtifactBytes: isUnlimited ? 0 : 2 * 1024 * 1024,
        permanent: true,
        nowMs: now,
      });
      this.#leases.push(mintedLease);
      this.store.saveLeases(this.#leases);
    }

    this.store.appendAudit({
      hostId: token.hostId,
      event: 'host.paired',
      ...(params.defaultMode !== undefined ? { effectiveMode: params.defaultMode } : {}),
      details: {
        displayName: token.displayName,
        transport: entry.transport.kind,
        fallbackTransports: (entry.fallbackTransports ?? []).map((t) => t.kind),
        defaultMode: entry.defaultMode ?? null,
        permanentLeaseId: mintedLease?.leaseId ?? null,
      },
    });

    this.syncManager.markLocalChange();

    return {
      paired: true,
      hostId: token.hostId,
      displayName: token.displayName,
      ...(mintedLease ? { lease: mintedLease } : {}),
    };
  }

  async removeHost(hostId: string): Promise<{ removed: boolean; hostId: string }> {
    const unsub = this.#eventUnsubs.get(hostId);
    if (unsub) {
      unsub();
      this.#eventUnsubs.delete(hostId);
    }
    this.#connectInFlight.delete(hostId);
    this.#probeConnectInFlight.delete(hostId);
    this.#peerOwnershipBackfillAttempted.delete(hostId);
    const adapter = this.#adapters.get(hostId);
    if (adapter) {
      await adapter.disconnect();
      this.#adapters.delete(hostId);
    }
    this.#cards.delete(hostId);
    this.#agentCards.delete(hostId);
    this.#relayQuotaExhaustedHosts.delete(hostId);
    this.#degradedTransports.delete(hostId);
    this.#lastObservedActiveTransport.delete(hostId);
    const removed = this.store.removeKnownHost(hostId);
    if (removed) {
      this.store.appendAudit({ hostId, event: 'host.removed', details: {} });
      this.syncManager.markLocalChange({ tombstoneKey: `host:${hostId}` });
    }
    return { removed, hostId };
  }

  manageLease(
    params: LocalHubIpcMessages['hub/manageLease']['params'],
  ): LocalHubIpcMessages['hub/manageLease']['result'] {
    const now = Date.now();
    this.#leases = this.#leases.filter((l) => !isLeaseExpired(l, now));

    if (params.action === 'list') {
      return {
        leases: params.hostId
          ? this.#leases.filter((l) => l.subjectHostId === params.hostId)
          : [...this.#leases],
      };
    }

    if (params.action === 'revoke') {
      if (!params.leaseId) throw new Error('leaseId is required for action="revoke".');
      const before = this.#leases.length;
      this.#leases = this.#leases.filter((l) => l.leaseId !== params.leaseId);
      const revoked = this.#leases.length < before;
      this.store.saveLeases(this.#leases);
      if (revoked) {
        this.store.appendAudit({
          hostId: params.hostId ?? this.identity.hostId,
          event: 'lease.revoked',
          details: { leaseId: params.leaseId },
        });
      }
      return { leases: [...this.#leases], revoked };
    }

    // action === 'create'
    if (!params.hostId) throw new Error('hostId is required for action="create".');
    const maxMode: PermissionMode = params.maxMode ?? 'bridged';
    if (maxMode === 'turbo' && params.confirmTurbo !== true) {
      throw new Error('Minting a turbo lease requires explicit human confirmation (confirmTurbo=true).');
    }

    const isPermanent = params.permanent === true || params.ttlSec === 0;
    if (!isPermanent && params.ttlSec !== undefined) {
      if (!Number.isInteger(params.ttlSec) || params.ttlSec < 0) {
        throw new Error(`Invalid ttlSec "${String(params.ttlSec)}": expected a non-negative integer.`);
      }
      if (params.ttlSec > MAX_FINITE_LEASE_TTL_SEC) {
        throw new Error(
          `ttlSec ${params.ttlSec} exceeds maximum finite lease TTL (${MAX_FINITE_LEASE_TTL_SEC}s / 1 year). Pass permanent=true for a non-expiring lease.`,
        );
      }
    }
    const isUnlimited = params.unlimited === true;
    const allowedWorkspaces =
      params.allowedWorkspaces && params.allowedWorkspaces.length > 0
        ? params.allowedWorkspaces
        : isUnlimited
          ? ['*']
          : [];

    const defaultTtlSec = maxMode === 'turbo' ? 900 : DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC;
    const created = createCapabilityLease({
      issuerPublicKeyPem: this.identity.publicKeyPem,
      issuerPrivateKeyPem: this.identity.privateKeyPem,
      subjectHostId: params.hostId,
      humanAuthorized: true,
      allowedWorkspaces,
      allowedIsolations: ['worktree', 'folder', 'none'],
      maxMode,
      maxDepth: isUnlimited ? 0 : MAX_DELEGATION_DEPTH,
      maxMessagesPerHour: isUnlimited ? 0 : 100,
      maxArtifactBytes: isUnlimited ? 0 : 2 * 1024 * 1024,
      permanent: isPermanent,
      ttlSec: isPermanent ? 0 : (params.ttlSec ?? defaultTtlSec),
      nowMs: now,
    });

    this.#leases.push(created);
    this.store.saveLeases(this.#leases);
    this.store.appendAudit({
      hostId: params.hostId,
      event: 'lease.created',
      effectiveMode: maxMode,
      details: {
        leaseId: created.leaseId,
        humanAuthorized: created.humanAuthorized,
        allowedWorkspaces: created.allowedWorkspaces,
        expiresAt: created.expiresAt,
        permanent: created.expiresAt === null,
        unlimited: isUnlimited,
      },
    });

    return { leases: [...this.#leases], created };
  }

  async readAudit(
    params: LocalHubIpcMessages['hub/readAudit']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/readAudit']['result']> {
    const limit = params.limit ?? 100;
    if (params.hostId) {
      try {
        const { adapter } = await this.ensureConnected(params.hostId);
        return await adapter.invoke<{ entries: AuditLogEntry[] }>({
          method: 'audit/tail',
          requestId: randomUUID(),
          params: { limit },
        });
      } catch {
        // Fall back to local hub audit filtered by hostId
        const local = this.store.readAuditTail(limit).filter((e) => e.hostId === params.hostId);
        return { entries: local };
      }
    }
    return { entries: this.store.readAuditTail(limit) };
  }

  // -------------------------------------------------------------------------
  // Broker Discovery & Instant Device Revocation (Human-Privileged Hooks)
  // -------------------------------------------------------------------------

  async discoverBrokerHosts(
    opts: DiscoverBrokerHostsOptions = {},
  ): Promise<DiscoverBrokerHostsResult> {
    const authSession = this.#loadActiveAuthSession();
    if (!authSession) {
      throw new Error(
        'Not signed in to a broker (or auth-session.json attestation has expired). Sign in first.',
      );
    }

    const rawBrokerUrl =
      opts.brokerUrl?.trim() ||
      authSession.brokerUrl ||
      resolveDefaultBrokerUrl(this.store.loadHubConfig());
    if (!rawBrokerUrl) {
      throw new Error('No brokerUrl configured for broker host discovery.');
    }
    const brokerOrigin = normalizeBrokerOrigin(rawBrokerUrl);
    if (normalizeBrokerOrigin(authSession.attestation.brokerUrl) !== brokerOrigin) {
      throw new Error(
        `Security refusal: auth-session attestation broker "${authSession.attestation.brokerUrl}" does not match target broker origin "${brokerOrigin}".`,
      );
    }

    const res = await discoverHosts({
      brokerUrl: brokerOrigin,
      identity: this.identity,
      attestation: authSession.attestation,
      fetchImpl: opts.fetchImpl,
      timeoutMs: opts.timeoutMs,
    });

    const mergedHostIds: string[] = [];
    if (opts.mergeIntoKnownHosts !== false) {
      const existingById = new Map(this.store.loadKnownHosts().map((h) => [h.hostId, h]));
      const nowIso = new Date().toISOString();

      for (const item of res.hosts) {
        if (!opts.includeSelf && item.hostId === this.identity.hostId) continue;

        let derivedId: string;
        try {
          derivedId = deriveHostId(item.publicKeyPem);
        } catch {
          continue;
        }
        if (derivedId !== item.hostId) continue;

        let relayEndpointValid = false;
        try {
          validateRemoteSsrfUrl(item.relayEndpoint, {
            allowedProtocols: ['wss:', 'ws:'],
            allowLoopbackPlaintext: isLoopbackOrigin(brokerOrigin),
            plaintextProtocols: ['ws:'],
            label: 'Discovered split-origin relayEndpoint',
          });
          relayEndpointValid = true;
        } catch {
          relayEndpointValid = false;
        }
        if (!relayEndpointValid) continue;

        const existing = existingById.get(item.hostId);
        if (existing && existing.publicKeyPem.trim() !== item.publicKeyPem.trim()) {
          continue;
        }
        const relayDescriptor: KnownHostTransport = {
          kind: 'relay-wss-e2ee',
          endpoint: item.relayEndpoint,
          brokerUrl: brokerOrigin,
        };
        let canonicalRelayOrigin: string | undefined;
        try {
          canonicalRelayOrigin = new URL(item.relayEndpoint).origin;
        } catch {
          canonicalRelayOrigin = undefined;
        }

        const existingNonStaleTransports = (
          existing
            ? existing.transports && existing.transports.length > 0
              ? existing.transports
              : [existing.transport, ...(existing.fallbackTransports ?? [])]
            : []
        ).filter((t) => {
          if (!canonicalRelayOrigin || t.kind !== 'relay-wss-e2ee') return true;
          try {
            return new URL(t.endpoint).origin === canonicalRelayOrigin;
          } catch {
            return false;
          }
        });

        const rawTransports: KnownHostTransport[] = [
          ...existingNonStaleTransports,
          ...item.transports.map((t) => ({
            ...t,
            ...(t.kind === 'relay-wss-e2ee' && !t.brokerUrl ? { brokerUrl: brokerOrigin } : {}),
          })),
          relayDescriptor,
        ];

        const seen = new Set<string>();
        const mergedTransports: KnownHostTransport[] = [];
        for (const t of rawTransports) {
          const key = `${t.kind}\0${t.endpoint}`;
          if (seen.has(key)) continue;
          seen.add(key);
          mergedTransports.push(t);
        }

        const primary = mergedTransports[0] ?? relayDescriptor;
        const fallbacks = mergedTransports.slice(1);

        const nextEntry: KnownHostEntry = {
          ...(existing ?? {}),
          hostId: item.hostId,
          displayName: item.displayName,
          publicKeyPem: existing?.publicKeyPem ?? item.publicKeyPem,
          ...(item.encryptionPublicKeyPem !== undefined
            ? { encryptionPublicKeyPem: item.encryptionPublicKeyPem }
            : existing?.encryptionPublicKeyPem !== undefined
              ? { encryptionPublicKeyPem: existing.encryptionPublicKeyPem }
              : {}),
          transport: primary,
          transports: mergedTransports,
          ...(fallbacks.length > 0 ? { fallbackTransports: fallbacks } : {}),
          identityProvider: existing?.identityProvider ?? 'google-oidc-broker',
          ...(item.ownerEmail !== undefined
            ? { ownerEmail: item.ownerEmail }
            : existing?.ownerEmail !== undefined
              ? { ownerEmail: existing.ownerEmail }
              : {}),
          ownerSub: item.ownerSub,
          enrolledVia: existing?.enrolledVia ?? 'google_oidc_auto',
          autoEnrolledMode: item.autoEnrollMaxMode,
          pairedAt: existing?.pairedAt ?? nowIso,
          lastSeenAt: item.lastSeenAt,
          ...(item.supportedInterfaces !== undefined
            ? { supportedInterfaces: [...item.supportedInterfaces] }
            : existing?.supportedInterfaces !== undefined
              ? { supportedInterfaces: existing.supportedInterfaces }
              : {}),
        };

        const prevAdapter = this.#adapters.get(item.hostId);
        const prevTransportKey = existing
          ? (existing.transports ?? [existing.transport])
              .map((t) => `${t.kind}\0${t.endpoint}`)
              .join('|')
          : '';
        const nextTransportKey = mergedTransports.map((t) => `${t.kind}\0${t.endpoint}`).join('|');
        if (prevAdapter && prevTransportKey !== nextTransportKey) {
          this.#connectInFlight.delete(item.hostId);
          this.#probeConnectInFlight.delete(item.hostId);
          void prevAdapter.disconnect().catch(() => {});
          this.#adapters.delete(item.hostId);
          const unsub = this.#eventUnsubs.get(item.hostId);
          if (unsub) {
            unsub();
            this.#eventUnsubs.delete(item.hostId);
          }
        }

        this.store.upsertKnownHost(nextEntry);
        this.syncManager.markLocalChange();
        mergedHostIds.push(item.hostId);
      }

      this.store.appendAudit({
        hostId: this.identity.hostId,
        event: 'broker.hosts_discovered',
        details: {
          brokerUrl: brokerOrigin,
          discoveredCount: res.hosts.length,
          mergedHostIds,
        },
      });
    }

    return {
      brokerUrl: brokerOrigin,
      discovered: res.hosts,
      mergedHostIds,
      knownHosts: this.store.loadKnownHosts(),
    };
  }

  async revokeDeviceAtBroker(params: RevokeDeviceAtBrokerParams): Promise<RevokeDeviceResponse> {
    const authSession = this.#loadActiveAuthSession();
    if (!authSession) {
      throw new Error(
        'Not signed in to a broker (or auth-session.json attestation has expired). Sign in first.',
      );
    }

    const rawBrokerUrl =
      params.brokerUrl?.trim() ||
      authSession.brokerUrl ||
      this.store.loadHubConfig().defaultBrokerUrl;
    if (!rawBrokerUrl) {
      throw new Error('No brokerUrl configured for broker device revocation.');
    }
    const brokerOrigin = normalizeBrokerOrigin(rawBrokerUrl);
    if (normalizeBrokerOrigin(authSession.attestation.brokerUrl) !== brokerOrigin) {
      throw new Error(
        `Security refusal: auth-session attestation broker "${authSession.attestation.brokerUrl}" does not match target broker origin "${brokerOrigin}".`,
      );
    }

    const res = await revokeDevice({
      brokerUrl: brokerOrigin,
      identity: this.identity,
      attestation: authSession.attestation,
      deviceHostId: params.deviceHostId,
      reason: params.reason,
      targetHostIds: params.targetHostIds,
      fetchImpl: params.fetchImpl,
      timeoutMs: params.timeoutMs,
    });

    // Persist locally in revocations.json
    const currentRev = this.store.loadRevocations();
    const alreadyExists = currentRev.entries.some(
      (e) => e.source === 'broker' && e.peerHostId === params.deviceHostId,
    );
    if (!alreadyExists) {
      this.store.saveRevocations({
        ...currentRev,
        updatedAt: res.revokedAt,
        brokerUrl: brokerOrigin,
        entries: [
          ...currentRev.entries,
          {
            peerHostId: params.deviceHostId,
            revokedAt: res.revokedAt,
            reason: res.reason,
            source: 'broker',
          },
        ],
      });
    }

    // Disconnect any active local adapter talking to the revoked host
    const activeUnsub = this.#eventUnsubs.get(params.deviceHostId);
    if (activeUnsub) {
      activeUnsub();
      this.#eventUnsubs.delete(params.deviceHostId);
    }
    this.#connectInFlight.delete(params.deviceHostId);
    this.#probeConnectInFlight.delete(params.deviceHostId);
    this.#peerOwnershipBackfillAttempted.delete(params.deviceHostId);
    const activeAdapter = this.#adapters.get(params.deviceHostId);
    if (activeAdapter) {
      await activeAdapter.disconnect().catch(() => {});
      this.#adapters.delete(params.deviceHostId);
    }

    this.store.appendAudit({
      hostId: params.deviceHostId,
      event: 'broker.device_revoked',
      decision: 'deny',
      details: {
        brokerUrl: brokerOrigin,
        deviceHostId: params.deviceHostId,
        reason: res.reason,
        disconnectedSockets: res.disconnectedSockets,
      },
    });

    return res;
  }

  // -------------------------------------------------------------------------
  // Plan 4 IPC Operations (Identity, Discovery, SAS Step-Up, Revocation, Policy)
  // -------------------------------------------------------------------------

  #getActivePendingHeadlessAuth(): PendingHeadlessAuth | undefined {
    if (!this.#pendingAuth) return undefined;
    const expMs = Date.parse(this.#pendingAuth.expiresAt);
    if (!Number.isFinite(expMs) || expMs <= Date.now()) {
      this.#pendingAuth = null;
      return undefined;
    }
    return {
      sessionId: this.#pendingAuth.sessionId,
      brokerUrl: this.#pendingAuth.brokerUrl,
      flowKind: this.#pendingAuth.flowKind,
      authUrl: this.#pendingAuth.authUrl,
      verificationUrl: this.#pendingAuth.verificationUrl,
      ...(this.#pendingAuth.verificationUrlComplete !== undefined
        ? { verificationUrlComplete: this.#pendingAuth.verificationUrlComplete }
        : {}),
      ...(this.#pendingAuth.userCode !== undefined
        ? { userCode: this.#pendingAuth.userCode }
        : {}),
      expiresAt: this.#pendingAuth.expiresAt,
      pollIntervalSec: this.#pendingAuth.pollIntervalSec,
    };
  }

  async getAuthStatus(
    params: LocalHubIpcMessages['hub/getAuthStatus']['params'] = {},
  ): Promise<RedactedAuthStatus> {
    const activeSession = this.#loadActiveAuthSession();
    const hubConfig = this.store.loadHubConfig();

    let overlayAvailable = false;
    let overlayIdentity: string | undefined;
    let overlayNodeStableId: string | undefined;
    try {
      const probe = await probeOverlayAvailability({
        bypassCache: params.refreshOverlay === true,
      });
      overlayAvailable = probe.available;
      overlayIdentity = probe.self?.ownerLoginName;
      overlayNodeStableId = probe.self?.overlayNodeStableId;
    } catch {
      overlayAvailable = false;
    }

    const pendingHeadlessAuth = this.#getActivePendingHeadlessAuth();
    const identityProvider: 'google-oidc-broker' | 'overlay-whois' | 'pinned-key-only' =
      activeSession
        ? 'google-oidc-broker'
        : overlayAvailable && overlayIdentity
          ? 'overlay-whois'
          : 'pinned-key-only';

    const brokerUrl = activeSession?.brokerUrl ?? hubConfig.defaultBrokerUrl;
    return {
      signedIn: Boolean(activeSession),
      hostId: this.identity.hostId,
      ...(activeSession?.principal.email !== undefined
        ? { email: activeSession.principal.email }
        : {}),
      ...(activeSession?.principal.sub !== undefined ? { sub: activeSession.principal.sub } : {}),
      ...(activeSession?.principal.hd !== undefined ? { hd: activeSession.principal.hd } : {}),
      ...(brokerUrl !== undefined ? { brokerUrl } : {}),
      ...(activeSession?.signedInAt !== undefined ? { signedInAt: activeSession.signedInAt } : {}),
      ...(activeSession?.expiresAt !== undefined ? { expiresAt: activeSession.expiresAt } : {}),
      identityProvider,
      overlayAvailable,
      ...(overlayIdentity !== undefined ? { overlayIdentity } : {}),
      ...(overlayNodeStableId !== undefined ? { overlayNodeStableId } : {}),
      ...(pendingHeadlessAuth !== undefined ? { pendingHeadlessAuth } : {}),
    };
  }

  async login(
    params: LocalHubIpcMessages['hub/login']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/login']['result']> {
    const action = params.action ?? 'start_login';
    const hubConfig = this.store.loadHubConfig();

    if (action === 'poll_login') {
      const sessionId = params.sessionId?.trim() || this.#pendingAuth?.sessionId;
      const rawBrokerUrl =
        params.brokerUrl?.trim() ||
        this.#pendingAuth?.brokerUrl ||
        resolveDefaultBrokerUrl(hubConfig) ||
        process.env['ANTIGRAVITY_REMOTE_BROKER_URL']?.trim();
      if (!sessionId) {
        throw new Error('No active login sessionId to poll. Start login first.');
      }
      if (!rawBrokerUrl) {
        throw new Error('No brokerUrl configured for login polling.');
      }
      const brokerOrigin = normalizeBrokerOrigin(rawBrokerUrl);
      const pollRes = await pollBrokerAuth({
        brokerUrl: brokerOrigin,
        sessionId,
        identity: this.identity,
        fetchImpl: this.#fetchImpl,
      });

      if (pollRes.status === 'pending') {
        const authStatus = await this.getAuthStatus({ refreshOverlay: false });
        return {
          ok: true,
          status: 'pending',
          authStatus,
          sessionId,
          ...(pollRes.expiresAt !== undefined
            ? { expiresAt: pollRes.expiresAt }
            : this.#pendingAuth?.expiresAt !== undefined
              ? { expiresAt: this.#pendingAuth.expiresAt }
              : {}),
          ...(this.#pendingAuth?.authUrl !== undefined
            ? { authUrl: this.#pendingAuth.authUrl }
            : {}),
          ...(this.#pendingAuth?.verificationUrl !== undefined
            ? { verificationUrl: this.#pendingAuth.verificationUrl }
            : {}),
          ...(this.#pendingAuth?.verificationUrlComplete !== undefined
            ? { verificationUrlComplete: this.#pendingAuth.verificationUrlComplete }
            : {}),
          ...(this.#pendingAuth?.userCode !== undefined
            ? { userCode: this.#pendingAuth.userCode }
            : {}),
          ...(this.#pendingAuth?.pollIntervalSec !== undefined
            ? { pollIntervalSec: this.#pendingAuth.pollIntervalSec }
            : {}),
        };
      }

      const nowIso = new Date().toISOString();
      const session: LocalAuthSession = {
        schemaVersion: 1,
        brokerUrl: brokerOrigin,
        hostId: this.identity.hostId,
        principal: pollRes.attestation.principal,
        attestation: pollRes.attestation,
        trustedBrokers: [...pollRes.trustedBrokers],
        signedInAt: nowIso,
        expiresAt: pollRes.attestation.expiresAt,
      };
      this.store.saveAuthSession(session);
      this.#pendingAuth = null;
      this.#peerOwnershipBackfillAttempted.clear();

      if (hubConfig.defaultBrokerUrl !== brokerOrigin) {
        this.store.saveHubConfig({ ...hubConfig, defaultBrokerUrl: brokerOrigin });
      }

      this.store.appendAudit({
        hostId: this.identity.hostId,
        event: 'auth.signed_in',
        details: {
          brokerUrl: brokerOrigin,
          email: session.principal.email ?? null,
          hd: session.principal.hd ?? null,
          expiresAt: session.expiresAt,
        },
      });

      const authStatus = await this.getAuthStatus({ refreshOverlay: false });
      return {
        ok: true,
        status: 'signed_in',
        authStatus,
        expiresAt: session.expiresAt,
      };
    }

    // action === 'start_login'
    const rawBrokerUrl =
      params.brokerUrl?.trim() ||
      resolveDefaultBrokerUrl(hubConfig) ||
      process.env['ANTIGRAVITY_REMOTE_BROKER_URL']?.trim();
    if (!rawBrokerUrl) {
      throw new Error(
        'Broker URL is required to sign in. Pass brokerUrl (or set defaultBrokerUrl in hub-config.json / ANTIGRAVITY_REMOTE_BROKER_URL).',
      );
    }
    const brokerOrigin = normalizeBrokerOrigin(rawBrokerUrl);
    const flowKind = params.flowKind ?? (params.headless ? 'cli_device' : 'desktop_pkce');
    const startRes = await startBrokerAuth({
      brokerUrl: brokerOrigin,
      flowKind,
      identity: this.identity,
      ...(params.loopbackRedirectUri !== undefined
        ? { loopbackRedirectUri: params.loopbackRedirectUri }
        : {}),
      fetchImpl: this.#fetchImpl,
    });

    const verificationUrl = startRes.verificationUri ?? startRes.authUrl;
    this.#pendingAuth = {
      sessionId: startRes.sessionId,
      brokerUrl: brokerOrigin,
      flowKind: startRes.flowKind,
      authUrl: startRes.authUrl,
      verificationUrl,
      ...(startRes.verificationUriComplete !== undefined
        ? { verificationUrlComplete: startRes.verificationUriComplete }
        : {}),
      ...(startRes.userCode !== undefined ? { userCode: startRes.userCode } : {}),
      expiresAt: startRes.expiresAt,
      pollIntervalSec: startRes.pollIntervalSec,
    };

    if (!hubConfig.defaultBrokerUrl) {
      this.store.saveHubConfig({ ...hubConfig, defaultBrokerUrl: brokerOrigin });
    }

    const authStatus = await this.getAuthStatus({ refreshOverlay: false });
    return {
      ok: true,
      status: 'pending',
      authStatus,
      authUrl: startRes.authUrl,
      verificationUrl,
      ...(startRes.verificationUriComplete !== undefined
        ? { verificationUrlComplete: startRes.verificationUriComplete }
        : {}),
      ...(startRes.userCode !== undefined ? { userCode: startRes.userCode } : {}),
      sessionId: startRes.sessionId,
      expiresAt: startRes.expiresAt,
      pollIntervalSec: startRes.pollIntervalSec,
    };
  }

  async logout(
    _params: LocalHubIpcMessages['hub/logout']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/logout']['result']> {
    const prev = this.store.loadAuthSession();
    this.#pendingAuth = null;
    this.#peerOwnershipBackfillAttempted.clear();
    const cleared = this.store.clearAuthSession();

    // Flush active relay connections that cached broker credentials
    for (const [hostId, adapter] of [...this.#adapters.entries()]) {
      if (adapter.getActiveTransportKind?.() === 'relay-wss-e2ee' || adapter.kind === 'relay-wss-e2ee') {
        const unsub = this.#eventUnsubs.get(hostId);
        if (unsub) {
          unsub();
          this.#eventUnsubs.delete(hostId);
        }
        this.#connectInFlight.delete(hostId);
        this.#probeConnectInFlight.delete(hostId);
        await adapter.disconnect().catch(() => {});
        this.#adapters.delete(hostId);
      }
    }

    this.store.appendAudit({
      hostId: this.identity.hostId,
      event: 'auth.signed_out',
      details: {
        cleared,
        previousBrokerUrl: prev?.brokerUrl ?? null,
        previousEmail: prev?.principal.email ?? null,
      },
    });

    const authStatus = await this.getAuthStatus({ refreshOverlay: false });
    return {
      ok: true,
      status: 'signed_out',
      authStatus,
    };
  }

  async enrollHost(
    params: LocalHubIpcMessages['hub/enrollHost']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/enrollHost']['result']> {
    const authSession = this.#loadActiveAuthSession();
    if (!authSession) {
      throw new Error(
        'Not signed in to a broker (or auth-session.json attestation has expired). Run `antigravity-remote login` first.',
      );
    }
    const rawBrokerUrl =
      params.brokerUrl?.trim() ||
      authSession.brokerUrl ||
      this.store.loadHubConfig().defaultBrokerUrl;
    if (!rawBrokerUrl) {
      throw new Error('No brokerUrl configured for host enrollment.');
    }
    const brokerOrigin = normalizeBrokerOrigin(rawBrokerUrl);
    if (normalizeBrokerOrigin(authSession.attestation.brokerUrl) !== brokerOrigin) {
      throw new Error(
        `Security refusal: auth-session attestation broker "${authSession.attestation.brokerUrl}" does not match target broker origin "${brokerOrigin}".`,
      );
    }
    const autoEnrollMaxMode = params.autoEnrollMaxMode ?? 'sandbox_auto';
    if (autoEnrollMaxMode !== 'bridged' && autoEnrollMaxMode !== 'sandbox_auto') {
      throw new Error('autoEnrollMaxMode must be "bridged" or "sandbox_auto" (NEVER "turbo").');
    }

    const reg = await registerHost({
      brokerUrl: brokerOrigin,
      identity: this.identity,
      attestation: authSession.attestation,
      displayName: params.displayName?.trim() || this.identity.hostId,
      ...(params.allowedIdentities !== undefined
        ? { allowedIdentities: params.allowedIdentities }
        : {}),
      ...(params.transports !== undefined ? { transports: params.transports } : {}),
      autoEnrollMaxMode,
      fetchImpl: this.#fetchImpl,
    });

    this.store.appendAudit({
      hostId: reg.hostId,
      event: 'host.enrolled_broker',
      details: {
        brokerUrl: brokerOrigin,
        relayEndpoint: reg.relayEndpoint,
        autoEnrollMaxMode,
      },
    });

    return {
      registered: reg.registered,
      hostId: reg.hostId,
      brokerUrl: brokerOrigin,
      relayEndpoint: reg.relayEndpoint,
      lastSeenAt: reg.lastSeenAt,
      trustedBrokers: authSession.trustedBrokers,
    };
  }

  async discoverHosts(
    params: LocalHubIpcMessages['hub/discoverHosts']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/discoverHosts']['result']> {
    const warnings: string[] = [];
    const knownById = new Map(this.store.loadKnownHosts().map((h) => [h.hostId, h]));
    const nowMs = Date.now();
    const authSession = this.#loadActiveAuthSession();
    const hubConfig = this.store.loadHubConfig();
    const resolvedBrokerUrl =
      params.brokerUrl?.trim() || authSession?.brokerUrl || hubConfig.defaultBrokerUrl;

    interface MergedBuilder {
      hostId: string;
      displayName: string;
      publicKeyPem?: string | undefined;
      encryptionPublicKeyPem?: string | undefined;
      ownerEmail?: string | undefined;
      ownerSub?: string | undefined;
      ownerHd?: string | undefined;
      fromBroker: boolean;
      fromOverlay: boolean;
      transports: HostTransportDescriptor[];
      relayEndpoint?: string | undefined;
      overlayEndpoint?: string | undefined;
      overlayNodeStableId?: string | undefined;
      overlayDnsName?: string | undefined;
      autoEnrollMaxMode: 'bridged' | 'sandbox_auto';
      supportedInterfaces?: readonly A2aSupportedInterface[] | undefined;
      a2aVersion?: string | undefined;
      version?: string | undefined;
      lastSeenAt?: string | undefined;
    }

    const merged = new Map<string, MergedBuilder>();
    const addTransportUnique = (list: HostTransportDescriptor[], desc: HostTransportDescriptor) => {
      if (!list.some((t) => t.kind === desc.kind && t.endpoint === desc.endpoint)) {
        list.push(desc);
      }
    };

    // 1. Broker discovery (Track A)
    let brokerOriginUsed: string | undefined;
    if (params.includeBroker !== false) {
      if (authSession && resolvedBrokerUrl) {
        try {
          const brokerRes = await this.discoverBrokerHosts({
            brokerUrl: resolvedBrokerUrl,
            mergeIntoKnownHosts: false,
            fetchImpl: this.#fetchImpl,
          });
          brokerOriginUsed = brokerRes.brokerUrl;
          for (const item of brokerRes.discovered) {
            if (item.hostId === this.identity.hostId) continue;
            const transports: HostTransportDescriptor[] = item.transports.map((t) => ({
              ...t,
              ...(t.kind === 'relay-wss-e2ee' && !t.brokerUrl
                ? { brokerUrl: brokerRes.brokerUrl }
                : {}),
            }));
            addTransportUnique(transports, {
              kind: 'relay-wss-e2ee',
              endpoint: item.relayEndpoint,
              brokerUrl: brokerRes.brokerUrl,
            });
            const overlayT = transports.find((t) => t.kind === 'overlay-https');
            merged.set(item.hostId, {
              hostId: item.hostId,
              displayName: item.displayName,
              publicKeyPem: item.publicKeyPem,
              ...(item.encryptionPublicKeyPem !== undefined
                ? { encryptionPublicKeyPem: item.encryptionPublicKeyPem }
                : {}),
              ownerEmail: item.ownerEmail,
              ownerSub: item.ownerSub,
              fromBroker: true,
              fromOverlay: false,
              transports,
              relayEndpoint: item.relayEndpoint,
              overlayEndpoint: overlayT?.endpoint,
              overlayNodeStableId: overlayT?.overlayNodeStableId,
              overlayDnsName: overlayT?.overlayDnsName,
              autoEnrollMaxMode: item.autoEnrollMaxMode,
              ...(item.supportedInterfaces !== undefined
                ? { supportedInterfaces: [...item.supportedInterfaces] }
                : {}),
              ...(item.a2aVersion !== undefined ? { a2aVersion: item.a2aVersion } : {}),
              ...(item.version !== undefined ? { version: item.version } : {}),
              lastSeenAt: item.lastSeenAt,
            });
          }
        } catch (err) {
          warnings.push(
            `Broker discovery unavailable: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      } else if (!authSession) {
        warnings.push('Broker discovery skipped: not signed in to a Google OIDC broker.');
      }
    }

    // 2. Overlay discovery (Track B)
    let overlayAvailable = false;
    if (params.includeOverlay !== false) {
      try {
        const probe = await probeOverlayAvailability({ bypassCache: false });
        overlayAvailable = probe.available;
        if (probe.available) {
          const overlayDiscovered = await this.discoverOverlayHosts({ autoRegister: false });
          for (const item of overlayDiscovered) {
            if (!item.card) continue;
            const card = item.card;
            if (card.hostId === this.identity.hostId) continue;
            const overlayDesc: HostTransportDescriptor = {
              kind: 'overlay-https',
              endpoint: item.endpoint,
              tlsMode: item.tlsMode,
              ...(item.certFingerprintSha256
                ? { certFingerprintSha256: item.certFingerprintSha256 }
                : {}),
              ...(item.peer.overlayNodeStableId
                ? { overlayNodeStableId: item.peer.overlayNodeStableId }
                : {}),
              ...(item.peer.dnsName ? { overlayDnsName: item.peer.dnsName } : {}),
            };
            const existing = merged.get(card.hostId);
            if (existing) {
              existing.fromOverlay = true;
              if (!existing.encryptionPublicKeyPem && card.encryptionPublicKeyPem) {
                existing.encryptionPublicKeyPem = card.encryptionPublicKeyPem;
              }
              existing.overlayEndpoint = item.endpoint;
              existing.overlayNodeStableId =
                item.peer.overlayNodeStableId ?? existing.overlayNodeStableId;
              existing.overlayDnsName = item.peer.dnsName || existing.overlayDnsName;
              addTransportUnique(existing.transports, overlayDesc);
              for (const ct of card.transports) addTransportUnique(existing.transports, ct);
            } else {
              const transports: HostTransportDescriptor[] = [overlayDesc];
              for (const ct of card.transports) addTransportUnique(transports, ct);
              const autoMode: 'bridged' | 'sandbox_auto' =
                card.maxAllowedMode === 'bridged' ? 'bridged' : 'sandbox_auto';
              merged.set(card.hostId, {
                hostId: card.hostId,
                displayName: card.displayName,
                publicKeyPem: card.publicKeyPem,
                ...(card.encryptionPublicKeyPem !== undefined
                  ? { encryptionPublicKeyPem: card.encryptionPublicKeyPem }
                  : {}),
                ownerEmail: card.ownerEmail ?? item.peer.ownerLoginName,
                fromBroker: false,
                fromOverlay: true,
                transports,
                overlayEndpoint: item.endpoint,
                overlayNodeStableId: item.peer.overlayNodeStableId,
                overlayDnsName: item.peer.dnsName || undefined,
                autoEnrollMaxMode: autoMode,
                lastSeenAt: card.issuedAt,
              });
            }
          }
        }
      } catch (err) {
        warnings.push(
          `Overlay discovery unavailable: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    const hosts: DiscoveredHostSummary[] = [];
    for (const item of merged.values()) {
      const known = knownById.get(item.hostId);
      const alreadyPaired = Boolean(known);
      const stepUpRequired = known
        ? this.#computeStepUpRequiredForTurbo(item.hostId, known, nowMs)
        : true;
      const enrollmentStatus: 'discovered' | 'auto_enrolled' | 'trusted_turbo' = !alreadyPaired
        ? 'discovered'
        : stepUpRequired
          ? 'auto_enrolled'
          : 'trusted_turbo';
      const source: 'broker' | 'overlay' | 'both' =
        item.fromBroker && item.fromOverlay
          ? 'both'
          : item.fromOverlay
            ? 'overlay'
            : 'broker';
      const identityProvider: 'google-oidc-broker' | 'overlay-whois' = item.fromBroker
        ? 'google-oidc-broker'
        : 'overlay-whois';
      const availableTransports = [...new Set(item.transports.map((t) => t.kind))];

      const summary: DiscoveredHostSummary = {
        hostId: item.hostId,
        displayName: item.displayName,
        ...(item.publicKeyPem !== undefined ? { publicKeyPem: item.publicKeyPem } : {}),
        ...(item.ownerEmail !== undefined ? { ownerEmail: item.ownerEmail } : {}),
        ...(item.ownerSub !== undefined ? { ownerSub: item.ownerSub } : {}),
        ...(item.ownerHd !== undefined ? { ownerHd: item.ownerHd } : {}),
        source,
        identityProvider,
        availableTransports,
        transports: item.transports,
        ...(item.relayEndpoint !== undefined ? { relayEndpoint: item.relayEndpoint } : {}),
        ...(item.overlayEndpoint !== undefined ? { overlayEndpoint: item.overlayEndpoint } : {}),
        ...(item.overlayNodeStableId !== undefined
          ? { overlayNodeStableId: item.overlayNodeStableId }
          : {}),
        ...(item.overlayDnsName !== undefined ? { overlayDnsName: item.overlayDnsName } : {}),
        autoEnrollMaxMode: item.autoEnrollMaxMode,
        alreadyPaired,
        enrollmentStatus,
        stepUpRequiredForTurbo: stepUpRequired,
        ...(item.supportedInterfaces !== undefined
          ? { supportedInterfaces: [...item.supportedInterfaces] }
          : {}),
        ...(item.a2aVersion !== undefined ? { a2aVersion: item.a2aVersion } : {}),
        ...(item.version !== undefined ? { version: item.version } : {}),
        ...(item.lastSeenAt !== undefined ? { lastSeenAt: item.lastSeenAt } : {}),
      } as DiscoveredHostSummary;
      this.#discoveredCache.set(item.hostId, summary);
      if (item.encryptionPublicKeyPem) {
        this.#discoveredEncryptionKeys.set(item.hostId, item.encryptionPublicKeyPem);
      }

      if (params.includePaired === false && alreadyPaired) continue;
      hosts.push(summary);
    }

    return {
      hosts,
      ...(brokerOriginUsed !== undefined ? { brokerUrl: brokerOriginUsed } : {}),
      overlayAvailable,
      ...(warnings.length > 0 ? { warnings } : {}),
    };
  }

  async pairDiscoveredHost(
    params: LocalHubIpcMessages['hub/pairDiscoveredHost']['params'],
  ): Promise<LocalHubIpcMessages['hub/pairDiscoveredHost']['result']> {
    const requestedMode = params.maxMode ?? 'sandbox_auto';
    if (requestedMode !== 'bridged' && requestedMode !== 'sandbox_auto') {
      throw new Error(
        `Auto-enrollment pairing is structurally capped at "bridged" or "sandbox_auto" (received "${String(requestedMode)}"). Use SAS step-up to promote a peer to "turbo".`,
      );
    }
    const isPermanent = params.permanent === true || params.ttlSec === 0;
    if (!isPermanent && params.ttlSec !== undefined) {
      if (!Number.isInteger(params.ttlSec) || params.ttlSec < 0 || params.ttlSec > MAX_FINITE_LEASE_TTL_SEC) {
        throw new Error(
          `Invalid ttlSec "${String(params.ttlSec)}": expected 0..${MAX_FINITE_LEASE_TTL_SEC}s (1 year max finite TTL, or permanent=true).`,
        );
      }
    }

    let discovered = this.#discoveredCache.get(params.hostId);
    if (!discovered && !params.publicKeyPem) {
      await this.discoverHosts({
        brokerUrl: params.brokerUrl,
        includePaired: true,
      });
      discovered = this.#discoveredCache.get(params.hostId);
    }

    const existing = this.store.loadKnownHosts().find((h) => h.hostId === params.hostId);
    const publicKeyPem = params.publicKeyPem ?? discovered?.publicKeyPem ?? existing?.publicKeyPem;
    if (!publicKeyPem) {
      throw new Error(
        `Discovered host "${params.hostId}" not found or missing publicKeyPem. Run host discovery first.`,
      );
    }
    if (deriveHostId(publicKeyPem) !== params.hostId) {
      throw new Error(
        `Integrity failure: publicKeyPem for discovered host does not match hostId "${params.hostId}".`,
      );
    }
    if (existing && deriveHostId(existing.publicKeyPem) !== deriveHostId(publicKeyPem)) {
      throw new Error(
        `Key mismatch: refusing to overwrite pinned publicKeyPem for known host "${params.hostId}".`,
      );
    }

    const authSession = this.#loadActiveAuthSession();
    const rawBrokerUrl = params.brokerUrl ?? authSession?.brokerUrl ?? this.store.loadHubConfig().defaultBrokerUrl;
    const brokerOrigin = rawBrokerUrl ? normalizeBrokerOrigin(rawBrokerUrl) : undefined;

    const candidateTransports: KnownHostTransport[] = [];
    const addTransport = (t: KnownHostTransport) => {
      if (!candidateTransports.some((x) => x.kind === t.kind && x.endpoint === t.endpoint)) {
        candidateTransports.push(t);
      }
    };
    for (const t of params.transports ?? []) addTransport(t);
    for (const t of discovered?.transports ?? []) {
      addTransport({
        ...descriptorToKnownTransport(t),
        ...(t.kind === 'relay-wss-e2ee' && !t.brokerUrl && brokerOrigin
          ? { brokerUrl: brokerOrigin }
          : {}),
      });
    }
    if (discovered?.overlayEndpoint) {
      addTransport({
        kind: 'overlay-https',
        endpoint: discovered.overlayEndpoint,
        ...(discovered.overlayNodeStableId ? { overlayNodeStableId: discovered.overlayNodeStableId } : {}),
        ...(discovered.overlayDnsName ? { overlayDnsName: discovered.overlayDnsName } : {}),
      });
    }
    if (discovered?.relayEndpoint) {
      addTransport({
        kind: 'relay-wss-e2ee',
        endpoint: discovered.relayEndpoint,
        ...(brokerOrigin ? { brokerUrl: brokerOrigin } : {}),
      });
    }
    if (existing) {
      let discoveredRelayOrigin: string | undefined;
      if (discovered?.relayEndpoint) {
        try {
          discoveredRelayOrigin = new URL(discovered.relayEndpoint).origin;
        } catch {
          discoveredRelayOrigin = undefined;
        }
      }
      for (const t of existing.transports ?? [existing.transport, ...(existing.fallbackTransports ?? [])]) {
        if (discoveredRelayOrigin && t.kind === 'relay-wss-e2ee') {
          try {
            if (new URL(t.endpoint).origin !== discoveredRelayOrigin) continue;
          } catch {
            continue;
          }
        }
        addTransport(t);
      }
    }
    if (candidateTransports.length === 0) {
      throw new Error(
        `No reachable transport descriptors found for discovered host "${params.hostId}".`,
      );
    }

    const effectiveAutoEnrollMode: 'bridged' | 'sandbox_auto' =
      requestedMode === 'bridged' || discovered?.autoEnrollMaxMode === 'bridged'
        ? 'bridged'
        : 'sandbox_auto';
    const identityProvider =
      params.identityProvider ?? discovered?.identityProvider ?? existing?.identityProvider ?? 'google-oidc-broker';
    const enrolledVia =
      existing?.enrolledVia ??
      (identityProvider === 'overlay-whois' ? 'overlay_whois_auto' : 'google_oidc_auto');
    const displayName =
      params.displayName?.trim() || discovered?.displayName || existing?.displayName || params.hostId;
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    const primary = candidateTransports[0]!;
    const fallbacks = candidateTransports.slice(1);
    const nextEntry: KnownHostEntry = {
      ...(existing ?? {}),
      hostId: params.hostId,
      displayName,
      publicKeyPem,
      ...(this.#discoveredEncryptionKeys.get(params.hostId) ?? existing?.encryptionPublicKeyPem
        ? {
            encryptionPublicKeyPem:
              this.#discoveredEncryptionKeys.get(params.hostId) ?? existing?.encryptionPublicKeyPem,
          }
        : {}),
      transport: primary,
      transports: candidateTransports,
      ...(fallbacks.length > 0 ? { fallbackTransports: fallbacks } : {}),
      transportOrder: existing?.transportOrder ?? [...DEFAULT_TRANSPORT_ORDER],
      identityProvider,
      ...(params.ownerEmail ?? discovered?.ownerEmail ?? existing?.ownerEmail
        ? { ownerEmail: params.ownerEmail ?? discovered?.ownerEmail ?? existing?.ownerEmail }
        : {}),
      ...(params.ownerSub ?? discovered?.ownerSub ?? existing?.ownerSub
        ? { ownerSub: params.ownerSub ?? discovered?.ownerSub ?? existing?.ownerSub }
        : {}),
      ...(params.ownerHd ?? discovered?.ownerHd ?? existing?.ownerHd
        ? { ownerHd: params.ownerHd ?? discovered?.ownerHd ?? existing?.ownerHd }
        : {}),
      ...(params.overlayNodeStableId ?? discovered?.overlayNodeStableId ?? existing?.overlayNodeStableId
        ? {
            overlayNodeStableId:
              params.overlayNodeStableId ??
              discovered?.overlayNodeStableId ??
              existing?.overlayNodeStableId,
          }
        : {}),
      enrolledVia,
      autoEnrolledMode: effectiveAutoEnrollMode,
      defaultLeasePermanent: isPermanent,
      pairedAt: existing?.pairedAt ?? nowIso,
      lastSeenAt: discovered?.lastSeenAt ?? nowIso,
      ...((discovered as unknown as { supportedInterfaces?: readonly A2aSupportedInterface[] } | undefined)
        ?.supportedInterfaces !== undefined
        ? {
            supportedInterfaces: [
              ...(
                discovered as unknown as { supportedInterfaces: readonly A2aSupportedInterface[] }
              ).supportedInterfaces,
            ],
          }
        : existing?.supportedInterfaces !== undefined
          ? { supportedInterfaces: existing.supportedInterfaces }
          : {}),
    };

    // Reset stale adapter so new transport set takes effect cleanly
    this.#connectInFlight.delete(params.hostId);
    this.#probeConnectInFlight.delete(params.hostId);
    this.#peerOwnershipBackfillAttempted.delete(params.hostId);
    const prevAdapter = this.#adapters.get(params.hostId);
    if (prevAdapter) {
      void prevAdapter.disconnect().catch(() => {});
      this.#adapters.delete(params.hostId);
    }
    const prevUnsub = this.#eventUnsubs.get(params.hostId);
    if (prevUnsub) {
      prevUnsub();
      this.#eventUnsubs.delete(params.hostId);
    }

    this.store.upsertKnownHost(nextEntry);
    this.syncManager.markLocalChange();

    // Mint 1-year default (or selectable permanent) auto-enrolled lease (capped at <= sandbox_auto)
    this.#leases = this.#leases.filter((l) => !isLeaseExpired(l, nowMs));
    const lease = createAutoEnrolledLease({
      issuerPublicKeyPem: this.identity.publicKeyPem,
      issuerPrivateKeyPem: this.identity.privateKeyPem,
      subjectHostId: params.hostId,
      allowedWorkspaces: ['*'],
      allowedIsolations: ['worktree', 'folder', 'none'],
      maxMode: effectiveAutoEnrollMode,
      maxDepth: MAX_DELEGATION_DEPTH,
      ...(isPermanent
        ? { permanent: true }
        : { ttlSec: params.ttlSec ?? DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC }),
      nowMs,
    });
    this.#leases.push(lease);
    this.store.saveLeases(this.#leases);

    // Best-effort remote peer/enroll handshake if we have an active broker attestation
    let sasCode = deriveSasVerificationCode(
      this.identity.hostId,
      this.identity.publicKeyPem,
      params.hostId,
      publicKeyPem,
    ).formatted;
    if (authSession) {
      try {
        const { adapter } = await this.ensureConnected(params.hostId);
        const enrollRes = await adapter.invoke<{ sasCode?: string }>({
          method: 'peer/enroll',
          requestId: randomUUID(),
          params: {
            attestation: authSession.attestation,
            peerLabel: authSession.principal.email ?? this.identity.hostId,
          },
        });
        if (typeof enrollRes?.sasCode === 'string' && enrollRes.sasCode.trim()) {
          sasCode = enrollRes.sasCode.trim();
        }
      } catch {
        // Non-fatal: remote peer/enroll will complete automatically on first live session connect
      }
    }

    this.store.appendAudit({
      hostId: params.hostId,
      event: 'host.paired_discovered',
      effectiveMode: effectiveAutoEnrollMode,
      details: {
        displayName,
        identityProvider,
        enrolledVia,
        leaseId: lease.leaseId,
        permanent: lease.expiresAt === null,
      },
    });

    return {
      paired: true,
      hostId: params.hostId,
      displayName,
      effectiveMaxMode: effectiveAutoEnrollMode,
      stepUpRequiredForTurbo: true,
      lease,
      sasCode,
    };
  }

  getTurboStepUpStatus(
    params: LocalHubIpcMessages['hub/getTurboStepUpStatus']['params'],
  ): LocalHubIpcMessages['hub/getTurboStepUpStatus']['result'] {
    const entry = this.store.loadKnownHosts().find((h) => h.hostId === params.hostId);
    if (!entry) {
      throw new Error(`Unknown hostId "${params.hostId}".`);
    }
    const sas = deriveSasVerificationCode(
      this.identity.hostId,
      this.identity.publicKeyPem,
      entry.hostId,
      entry.publicKeyPem,
    );
    return {
      hostId: entry.hostId,
      peerHostId: this.identity.hostId,
      stepUpRequiredForTurbo: this.#computeStepUpRequiredForTurbo(entry.hostId, entry),
      ...(entry.autoEnrolledMode !== undefined ? { autoEnrolledMode: entry.autoEnrolledMode } : {}),
      staticSasDigits: sas.digits,
      staticSasFormatted: sas.formatted,
      staticSasWords: sas.wordsDisplay,
    };
  }

  async promotePeer(
    params: LocalHubIpcMessages['hub/promotePeer']['params'],
  ): Promise<LocalHubIpcMessages['hub/promotePeer']['result']> {
    const entry = this.store.loadKnownHosts().find((h) => h.hostId === params.hostId);
    if (!entry) {
      throw new Error(`Unknown hostId "${params.hostId}". Pair the host first.`);
    }
    const peerHostId = params.peerHostId?.trim() || this.identity.hostId;
    const peerPubKeyPem =
      peerHostId === this.identity.hostId
        ? this.identity.publicKeyPem
        : this.store.loadKnownHosts().find((h) => h.hostId === peerHostId)?.publicKeyPem ??
          this.identity.publicKeyPem;

    if (params.action === 'challenge') {
      const { adapter } = await this.ensureConnected(params.hostId);
      const challenge = await adapter.invoke<{
        challengeId: string;
        challengeNonce: string;
        peerHostId: string;
        hostId: string;
        expiresAt: string;
      }>({
        method: 'host/beginTurboStepUp',
        requestId: randomUUID(),
        params: {
          peerHostId,
          ...(params.ttlSec !== undefined ? { requestedTtlSec: params.ttlSec } : {}),
          ...(params.permanent !== undefined ? { permanent: params.permanent } : {}),
        },
      });

      const sas = deriveSasVerificationCode(
        peerHostId,
        peerPubKeyPem,
        entry.hostId,
        entry.publicKeyPem,
        challenge.challengeNonce,
      );
      const cliFallbackCommand = `antigravity-remote host promote-peer ${peerHostId} --mode turbo --sas ${sas.digits} --challenge ${challenge.challengeId}`;

      this.store.appendAudit({
        hostId: params.hostId,
        event: 'peer.turbo_step_up_challenged',
        details: {
          peerHostId,
          challengeId: challenge.challengeId,
          expiresAt: challenge.expiresAt,
        },
      });

      return {
        status: 'challenge_issued',
        hostId: params.hostId,
        peerHostId,
        challengeId: challenge.challengeId,
        sasDigits: sas.digits,
        sasCodeDisplay: sas.formattedDigits,
        sasWordsDisplay: sas.wordsDisplay,
        sasFormatted: sas.formatted,
        expiresAt: challenge.expiresAt,
        cliFallbackCommand,
      };
    }

    // action === 'confirm'
    if (params.confirmTurbo !== true) {
      throw new Error('Confirming turbo step-up requires confirmTurbo=true.');
    }
    const hubPolicy = normalizeAgentControlPolicy(this.store.loadHubConfig().agentControlPolicy);
    let actor: ControlApprovalActor;
    if (params.actor === 'mcp_agent' && hubPolicy === 'unrestricted') {
      actor = ControlApprovalActorSchema.parse(params.actor);
    } else if (params.actor !== undefined) {
      actor = HumanApprovalActorSchema.parse(params.actor);
    } else {
      actor = 'human_mcp_app';
    }
    const challengeId = params.challengeId?.trim();
    const rawSas = params.sasCode?.trim();
    if (!challengeId || !rawSas) {
      throw new Error('Confirming turbo step-up requires challengeId and sasCode.');
    }
    const isPermanent = params.permanent === true || params.ttlSec === 0;
    if (!isPermanent && params.ttlSec !== undefined && (params.ttlSec < 0 || params.ttlSec > MAX_FINITE_LEASE_TTL_SEC)) {
      throw new Error(
        `Invalid ttlSec "${String(params.ttlSec)}": expected 0..${MAX_FINITE_LEASE_TTL_SEC}s.`,
      );
    }

    const { adapter } = await this.ensureConnected(params.hostId);
    const confirmRes = await adapter.invoke<{
      promoted: true;
      peerHostId: string;
      maxAllowedMode: 'turbo';
      turboPromotedAt: string;
      turboSasFingerprint: string;
      card?: HostCard;
    }>({
      method: 'host/confirmTurboStepUp',
      requestId: randomUUID(),
      params: {
        challengeId,
        peerHostId,
        sasDigits: normalizeSasDigits(rawSas),
        confirmTurbo: true,
        actor,
        ...(params.ttlSec !== undefined ? { ttlSec: params.ttlSec } : {}),
        ...(params.permanent !== undefined ? { permanent: params.permanent } : {}),
      },
    });

    this.#stepUpRequiredHosts.delete(params.hostId);
    if (confirmRes.card) {
      this.#cards.set(params.hostId, confirmRes.card);
    }
    this.store.upsertKnownHost({
      ...entry,
      enrolledVia: 'manual_promoted',
      lastSeenAt: new Date().toISOString(),
      ...(confirmRes.card ? { cachedCard: confirmRes.card } : {}),
    });

    const isUnlimited = params.unlimited === true || params.unrestricted === true;
    const leaseRes = this.manageLease({
      action: 'create',
      hostId: params.hostId,
      allowedWorkspaces: ['*'],
      maxMode: 'turbo',
      confirmTurbo: true,
      ...(isPermanent ? { permanent: true } : { ttlSec: params.ttlSec ?? 900 }),
      ...(isUnlimited ? { unlimited: true } : {}),
    });

    this.store.appendAudit({
      hostId: params.hostId,
      event: 'peer.turbo_step_up_confirmed',
      effectiveMode: 'turbo',
      actor,
      details: {
        peerHostId,
        challengeId,
        turboPromotedAt: confirmRes.turboPromotedAt,
        turboSasFingerprint: confirmRes.turboSasFingerprint,
        leaseId: leaseRes.created?.leaseId ?? null,
      },
    });

    return {
      status: 'promoted',
      hostId: params.hostId,
      peerHostId,
      turboPromotedAt: confirmRes.turboPromotedAt,
      turboSasFingerprint: confirmRes.turboSasFingerprint,
      ...(leaseRes.created !== undefined ? { lease: leaseRes.created } : {}),
    };
  }

  async revokePeer(
    params: LocalHubIpcMessages['hub/revokePeer']['params'],
  ): Promise<LocalHubIpcMessages['hub/revokePeer']['result']> {
    const targetId = params.peerHostId?.trim() || params.hostId;
    const reason = params.reason?.trim() || 'revoked by operator';
    const nowIso = new Date().toISOString();
    const warnings: string[] = [];

    // 1. Purge active local leases for the revoked host/peer immediately
    const revokedLeaseIds: string[] = [];
    const remainingLeases: CapabilityLease[] = [];
    for (const l of this.#leases) {
      if (l.subjectHostId === targetId || l.issuerHostId === targetId || l.subjectHostId === params.hostId) {
        revokedLeaseIds.push(l.leaseId);
      } else {
        remainingLeases.push(l);
      }
    }
    this.#leases = remainingLeases;
    if (revokedLeaseIds.length > 0) {
      this.store.saveLeases(this.#leases);
    }

    // 2. Append to local revocations.json
    const currentRev = this.store.loadRevocations();
    const alreadyLogged = currentRev.entries.some(
      (e) => e.source === 'local' && e.peerHostId === targetId,
    );
    if (!alreadyLogged) {
      this.store.saveRevocations({
        ...currentRev,
        updatedAt: nowIso,
        entries: [
          ...currentRev.entries,
          {
            peerHostId: targetId,
            revokedAt: nowIso,
            reason,
            source: 'local',
          },
        ],
      });
    }

    // 3. If local host-policy.json exists in canonical configDir, mark trustedPeer revoked too
    const localPolicyPath = join(this.store.configDir, 'host-policy.json');
    if (existsSync(localPolicyPath)) {
      try {
        const parsedPolicy = HostPolicySchema.parse(
          JSON.parse(readFileSync(localPolicyPath, 'utf8')),
        ) as HostPolicy;
        const idx = parsedPolicy.trustedPeers.findIndex((p) => p.peerHostId === targetId);
        if (idx >= 0) {
          const prev = parsedPolicy.trustedPeers[idx]!;
          const nextPeer: TrustedPeerPolicy = {
            ...prev,
            revoked: true,
            revokedAt: nowIso,
            revokedReason: reason,
          };
          const nextPeers = [...parsedPolicy.trustedPeers];
          nextPeers[idx] = nextPeer;
          writeFileAtomic(
            localPolicyPath,
            JSON.stringify({ ...parsedPolicy, trustedPeers: nextPeers }, null, 2) + '\n',
            { ownerOnly: true },
          );
        }
      } catch (err) {
        warnings.push(
          `Could not update local host-policy.json: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    // 4. Sever active local hub transport adapters for the revoked host/peer
    for (const idToClose of new Set([params.hostId, targetId])) {
      const unsub = this.#eventUnsubs.get(idToClose);
      if (unsub) {
        unsub();
        this.#eventUnsubs.delete(idToClose);
      }
      this.#connectInFlight.delete(idToClose);
      this.#probeConnectInFlight.delete(idToClose);
      this.#peerOwnershipBackfillAttempted.delete(idToClose);
      const adapter = this.#adapters.get(idToClose);
      if (adapter) {
        await adapter.disconnect().catch(() => {});
        this.#adapters.delete(idToClose);
      }
      this.#cards.delete(idToClose);
      this.#stepUpRequiredHosts.delete(idToClose);
      this.#relayQuotaExhaustedHosts.delete(idToClose);
      this.#degradedTransports.delete(idToClose);
      this.#lastObservedActiveTransport.delete(idToClose);
    }

    if (params.removeKnownHost === true) {
      this.store.removeKnownHost(params.hostId);
    }

    // 5. Propagate revocation to GCP AuthBroker/Relay Gateway (triggers immediate WSS kick)
    let brokerRevoked = false;
    let disconnectedSockets: number | undefined;
    const authSession = this.#loadActiveAuthSession();
    if (authSession || params.brokerUrl) {
      try {
        const brokerRes = await this.revokeDeviceAtBroker({
          deviceHostId: targetId,
          reason,
          brokerUrl: params.brokerUrl,
          fetchImpl: this.#fetchImpl,
        });
        brokerRevoked = brokerRes.revoked;
        disconnectedSockets = brokerRes.disconnectedSockets;
      } catch (err) {
        warnings.push(
          `Broker revocation not completed: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    this.store.appendAudit({
      hostId: targetId,
      event: 'peer.revoked',
      decision: 'deny',
      details: {
        hostId: params.hostId,
        targetId,
        reason,
        revokedLeaseIds,
        brokerRevoked,
        disconnectedSockets: disconnectedSockets ?? null,
      },
    });

    return {
      revoked: true,
      hostId: targetId,
      revokedAt: nowIso,
      reason,
      brokerRevoked,
      ...(disconnectedSockets !== undefined ? { disconnectedSockets } : {}),
      revokedLeaseCount: revokedLeaseIds.length,
      revokedLeaseIds,
      ...(warnings.length > 0 ? { warnings } : {}),
    };
  }

  async setTransportOrder(
    params: LocalHubIpcMessages['hub/setTransportOrder']['params'],
  ): Promise<LocalHubIpcMessages['hub/setTransportOrder']['result']> {
    const known = this.store.loadKnownHosts();
    const entry = known.find((h) => h.hostId === params.hostId);
    if (!entry) {
      throw new Error(`Unknown hostId "${params.hostId}". Pair the host first.`);
    }

    let nextOrder: TransportKind[];
    let storedOverride: TransportKind[] | undefined;
    if (
      params.transportOrder === 'default' ||
      params.transportOrder === undefined ||
      params.transportOrder.length === 0
    ) {
      nextOrder = [...DEFAULT_TRANSPORT_ORDER];
      storedOverride = undefined;
    } else {
      const deduped: TransportKind[] = [];
      for (const item of params.transportOrder) {
        const parsed = TransportKindSchema.parse(item);
        if (!deduped.includes(parsed)) deduped.push(parsed);
      }
      if (deduped.length === 0) {
        throw new Error('transportOrder must include at least one valid transport kind or "default".');
      }
      nextOrder = deduped;
      storedOverride = deduped;
    }

    const { transportOrder: _prevOrder, ...rest } = entry;
    const nextEntry: KnownHostEntry = {
      ...rest,
      ...(storedOverride !== undefined ? { transportOrder: storedOverride } : {}),
    };
    this.store.upsertKnownHost(nextEntry);
    this.syncManager.markLocalChange();

    // Disconnect active adapter so updated transport preference order applies on next RPC
    const unsub = this.#eventUnsubs.get(params.hostId);
    if (unsub) {
      unsub();
      this.#eventUnsubs.delete(params.hostId);
    }
    this.#connectInFlight.delete(params.hostId);
    this.#probeConnectInFlight.delete(params.hostId);
    const adapter = this.#adapters.get(params.hostId);
    if (adapter) {
      await adapter.disconnect().catch(() => {});
      this.#adapters.delete(params.hostId);
    }
    this.#degradedTransports.delete(params.hostId);
    this.#lastObservedActiveTransport.delete(params.hostId);

    this.store.appendAudit({
      hostId: params.hostId,
      event: 'host.transport_order_updated',
      details: {
        transportOrder: nextOrder,
        resetToDefault: storedOverride === undefined,
      },
    });

    return {
      ok: true,
      hostId: params.hostId,
      transportOrder: nextOrder,
    };
  }

  updateAllowedIdentities(
    params: LocalHubIpcMessages['hub/updateAllowedIdentities']['params'] = {},
  ): LocalHubIpcMessages['hub/updateAllowedIdentities']['result'] {
    const warnings: string[] = [];
    const targetKey = params.hostId?.trim() || '__default__';
    const localPolicyPath = join(this.store.configDir, 'host-policy.json');

    let localPolicy: HostPolicy | null = null;
    if (existsSync(localPolicyPath)) {
      try {
        const candidate = HostPolicySchema.parse(
          JSON.parse(readFileSync(localPolicyPath, 'utf8')),
        ) as HostPolicy;
        if (!params.hostId || candidate.hostId === params.hostId) {
          localPolicy = candidate;
        }
      } catch (err) {
        warnings.push(
          `Could not read local host-policy.json: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    const hubConfig = this.store.loadHubConfig();
    const currentFromPolicy = localPolicy?.enrollment?.allowedIdentities.map(formatIdentityRuleSpec);
    const currentFromHub = hubConfig.allowedIdentitiesByHost?.[targetKey];
    let currentStrings: string[] = [...(currentFromPolicy ?? currentFromHub ?? [])];

    const hasMutation =
      params.allowedIdentities !== undefined ||
      params.addAllowedIdentity !== undefined ||
      params.removeAllowedIdentity !== undefined;

    if (!hasMutation) {
      return {
        ok: true,
        ...(params.hostId !== undefined ? { hostId: params.hostId } : {}),
        allowedIdentities: currentStrings,
        ...(warnings.length > 0 ? { warnings } : {}),
      };
    }

    let nextRules: IdentityMatchRule[];
    if (params.allowedIdentities !== undefined) {
      nextRules = params.allowedIdentities.map(parseIdentityRuleSpec);
    } else {
      nextRules = currentStrings.map(parseIdentityRuleSpec);
    }

    if (params.addAllowedIdentity !== undefined) {
      const added = parseIdentityRuleSpec(params.addAllowedIdentity);
      const addedStr = formatIdentityRuleSpec(added);
      if (!nextRules.some((r) => formatIdentityRuleSpec(r).toLowerCase() === addedStr.toLowerCase())) {
        nextRules.push(added);
      }
    }

    if (params.removeAllowedIdentity !== undefined) {
      const removeNorm = formatIdentityRuleSpec(
        parseIdentityRuleSpec(params.removeAllowedIdentity),
      ).toLowerCase();
      nextRules = nextRules.filter(
        (r) => formatIdentityRuleSpec(r).toLowerCase() !== removeNorm,
      );
    }

    // Deduplicate rules cleanly
    const seen = new Set<string>();
    const dedupedRules: IdentityMatchRule[] = [];
    for (const rule of nextRules) {
      const key = formatIdentityRuleSpec(rule).toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      dedupedRules.push(rule);
    }
    currentStrings = dedupedRules.map(formatIdentityRuleSpec);

    if (localPolicy) {
      const prevEnrollment = localPolicy.enrollment;
      const nextPolicy: HostPolicy = {
        ...localPolicy,
        enrollment: {
          enabled: prevEnrollment?.enabled ?? false,
          ...(prevEnrollment?.ownerIdentity !== undefined
            ? { ownerIdentity: prevEnrollment.ownerIdentity }
            : {}),
          allowedIdentities: dedupedRules,
          autoEnrollMaxMode: prevEnrollment?.autoEnrollMaxMode ?? 'sandbox_auto',
          turboRequiresStepUp: true,
          trustedBrokers: prevEnrollment?.trustedBrokers ?? [],
          ...(prevEnrollment?.allowOverlayWhois !== undefined
            ? { allowOverlayWhois: prevEnrollment.allowOverlayWhois }
            : {}),
        },
      };
      writeFileAtomic(localPolicyPath, JSON.stringify(nextPolicy, null, 2) + '\n', {
        ownerOnly: true,
      });
    }

    const nextByHost: Record<string, readonly string[]> = {
      ...(hubConfig.allowedIdentitiesByHost ?? {}),
      [targetKey]: currentStrings,
    };
    this.store.saveHubConfig({
      ...hubConfig,
      allowedIdentitiesByHost: nextByHost,
    });

    this.store.appendAudit({
      hostId: params.hostId ?? this.identity.hostId,
      event: 'host.allowed_identities_updated',
      details: {
        targetKey,
        allowedIdentities: currentStrings,
        updatedLocalHostPolicy: Boolean(localPolicy),
      },
    });

    return {
      ok: true,
      ...(params.hostId !== undefined ? { hostId: params.hostId } : {}),
      allowedIdentities: currentStrings,
      ...(warnings.length > 0 ? { warnings } : {}),
    };
  }

  // -------------------------------------------------------------------------
  // In-Plugin Auto-Configuration & Dependency Installation (SetupEngine)
  // -------------------------------------------------------------------------

  async getSetupStatus(
    params: LocalHubIpcMessages['hub/getSetupStatus']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/getSetupStatus']['result']> {
    return this.setupEngine.getSetupStatus({ modes: params.modes });
  }

  async planSetup(
    params: LocalHubIpcMessages['hub/planSetup']['params'],
  ): Promise<LocalHubIpcMessages['hub/planSetup']['result']> {
    return this.setupEngine.planSetup(params);
  }

  async applySetup(
    params: LocalHubIpcMessages['hub/applySetup']['params'],
  ): Promise<LocalHubIpcMessages['hub/applySetup']['result']> {
    return this.setupEngine.applySetup(params);
  }

  getSetupJob(
    params: LocalHubIpcMessages['hub/getSetupJob']['params'],
  ): LocalHubIpcMessages['hub/getSetupJob']['result'] {
    return this.setupEngine.getSetupJob(params.jobId);
  }

  // -------------------------------------------------------------------------
  // In-Plugin GitHub Update Checker & Auto-Updater (UpdateEngine)
  // -------------------------------------------------------------------------

  getUpdateStatus(
    _params: LocalHubIpcMessages['hub/getUpdateStatus']['params'] = {},
  ): LocalHubIpcMessages['hub/getUpdateStatus']['result'] {
    return this.updateEngine.getUpdateStatus();
  }

  async checkUpdates(
    params: LocalHubIpcMessages['hub/checkUpdates']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/checkUpdates']['result']> {
    return this.updateEngine.checkUpdates({ force: params.force });
  }

  async applyUpdate(
    params: LocalHubIpcMessages['hub/applyUpdate']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/applyUpdate']['result']> {
    return this.updateEngine.applyUpdate(params);
  }

  async rollbackUpdate(
    params: LocalHubIpcMessages['hub/rollbackUpdate']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/rollbackUpdate']['result']> {
    return this.updateEngine.rollbackUpdate({ version: params.version });
  }

  setUpdateConfig(
    params: LocalHubIpcMessages['hub/setUpdateConfig']['params'],
  ): LocalHubIpcMessages['hub/setUpdateConfig']['result'] {
    const snap = this.updateEngine.setConfig(params);
    this.#scheduleAutoUpdateInterval();
    this.syncManager.markLocalChange();
    return snap;
  }

  async getHostUpdateStatus(
    params: LocalHubIpcMessages['hub/getHostUpdateStatus']['params'],
  ): Promise<LocalHubIpcMessages['hub/getHostUpdateStatus']['result']> {
    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'host/getUpdateStatus', {});
    if (!rpc.handled) {
      return this.updateEngine.getUpdateStatus();
    }
    return rpc.result;
  }

  async setHostUpdateConfig(
    params: LocalHubIpcMessages['hub/setHostUpdateConfig']['params'],
  ): Promise<LocalHubIpcMessages['hub/setHostUpdateConfig']['result']> {
    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'host/setUpdateConfig', {
      patch: params.patch,
      ...(params.actor !== undefined ? { actor: params.actor } : {}),
    });
    if (!rpc.handled) {
      return this.setUpdateConfig(params.patch);
    }
    return rpc.result;
  }

  async applyHostUpdate(
    params: LocalHubIpcMessages['hub/applyHostUpdate']['params'],
  ): Promise<LocalHubIpcMessages['hub/applyHostUpdate']['result']> {
    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'host/applyUpdate', {
      ...(params.version !== undefined ? { version: params.version } : {}),
      ...(params.updatePlugin !== undefined ? { updatePlugin: params.updatePlugin } : {}),
      ...(params.updateHostDaemon !== undefined ? { updateHostDaemon: params.updateHostDaemon } : {}),
      ...(params.updateCli !== undefined ? { updateCli: params.updateCli } : {}),
      ...(params.actor !== undefined ? { actor: params.actor } : {}),
    });
    if (!rpc.handled) {
      return this.updateEngine.applyUpdate({
        ...(params.version !== undefined ? { version: params.version } : {}),
        ...(params.updatePlugin !== undefined ? { updatePlugin: params.updatePlugin } : {}),
        ...(params.updateHostDaemon !== undefined
          ? { updateHostDaemon: params.updateHostDaemon }
          : {}),
        ...(params.updateCli !== undefined ? { updateCli: params.updateCli } : {}),
      });
    }
    return rpc.result;
  }

  // -------------------------------------------------------------------------
  // Stage 4.5: Hub/Host Config Admin, Diagnostics, Session Control & Fleet Upgrade
  // -------------------------------------------------------------------------

  async #invalidateAdapters(hostIds?: readonly string[]): Promise<void> {
    const targets = hostIds ? [...hostIds] : [...this.#adapters.keys()];
    for (const id of targets) {
      const unsub = this.#eventUnsubs.get(id);
      if (unsub) {
        unsub();
        this.#eventUnsubs.delete(id);
      }
      this.#connectInFlight.delete(id);
      this.#probeConnectInFlight.delete(id);
      const adapter = this.#adapters.get(id);
      if (adapter) {
        await adapter.disconnect().catch(() => {});
        this.#adapters.delete(id);
      }
      this.#degradedTransports.delete(id);
      this.#lastObservedActiveTransport.delete(id);
    }
  }

  async #invokeHostAdminRpc<M extends keyof RemoteRpcMethods>(
    hostId: string,
    method: M,
    params: RemoteRpcMethods[M]['params'],
    opts?: { readonly timeoutMs?: number | undefined },
  ): Promise<
    | { readonly handled: true; readonly result: RemoteRpcMethods[M]['result'] }
    | { readonly handled: false }
  > {
    if (this.#isLocalHostId(hostId)) {
      if (this.#localAttachClient?.isConnected()) {
        const result = await this.#localAttachClient.invoke(method, params, opts?.timeoutMs);
        return { handled: true, result };
      }
      const localAttach = await tryInvokeLocalHostAttachRpc(
        this.store.configDir,
        method,
        params,
        readLocalHostDaemonPublicKeyPem(this.store.configDir) ?? this.identity.publicKeyPem,
        opts?.timeoutMs,
      );
      if (localAttach.handled) {
        return localAttach;
      }
      const selfPaired = this.store.loadKnownHosts().some((h) => h.hostId === hostId);
      if (!selfPaired) {
        return { handled: false };
      }
    }

    const { adapter } = await this.ensureConnected(hostId);
    const activeKind = adapter.getActiveTransportKind?.() ?? adapter.kind;
    const t0 = performance.now();
    try {
      const result = await adapter.invoke<RemoteRpcMethods[M]['result']>({
        method,
        requestId: randomUUID(),
        params: params as Record<string, unknown>,
        ...(opts?.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      });
      this.#recordTransportOutcome(
        hostId,
        activeKind,
        true,
        Math.max(0, Math.round(performance.now() - t0)),
      );
      return { handled: true, result };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.#recordTransportOutcome(hostId, activeKind, false, undefined, msg);
      throw err;
    }
  }

  getHubConfig(
    _params: LocalHubIpcMessages['hub/getHubConfig']['params'] = {},
  ): LocalHubIpcMessages['hub/getHubConfig']['result'] {
    return {
      config: this.store.loadHubConfig(),
      configPath: this.store.hubConfigPath,
    };
  }

  async updateHubConfig(
    params: LocalHubIpcMessages['hub/updateHubConfig']['params'],
  ): Promise<LocalHubIpcMessages['hub/updateHubConfig']['result']> {
    const actor = params.actor ?? 'human_cli';
    const res = this.store.updateHubConfig(params.patch as HubConfigPatch);

    const transportSettingsTouched = res.updatedFields.some((f) =>
      [
        'defaultTransportOrder',
        'defaultBrokerUrl',
        'failbackProbeIntervalMs',
        'tlsCertPath',
        'tlsKeyPath',
        'tlsCaPath',
        'preferredA2aBindings',
      ].includes(f),
    );
    if (transportSettingsTouched) {
      await this.#invalidateAdapters();
    }

    const syncedHubFieldsTouched = res.updatedFields.some((f) =>
      ['defaultBrokerUrl', 'defaultTransportOrder', 'autoRolloutHubId', 'agentControlPolicy'].includes(
        f,
      ),
    );
    if (syncedHubFieldsTouched) {
      const tombstoneKeys: string[] = [];
      const clearTombstoneKeys: string[] = [];
      for (const clearable of ['defaultBrokerUrl', 'autoRolloutHubId'] as const) {
        if (!res.updatedFields.includes(clearable)) continue;
        if (res.config[clearable] === undefined) {
          tombstoneKeys.push(`config:${clearable}`);
        } else {
          clearTombstoneKeys.push(`config:${clearable}`);
        }
      }
      this.syncManager.markLocalChange({
        ...(tombstoneKeys.length > 0 ? { tombstoneKeys } : {}),
        ...(clearTombstoneKeys.length > 0 ? { clearTombstoneKeys } : {}),
        agentControlPolicyChanged: res.updatedFields.includes('agentControlPolicy'),
        byHuman: actor !== 'mcp_agent',
      });
    }

    this.store.appendAudit({
      hostId: this.identity.hostId,
      event: 'hub.config_updated',
      actor,
      details: {
        updatedFields: res.updatedFields,
        warnings: res.warnings,
      },
    });

    this.#emitLocalEvent('host.config_updated', {
      scope: 'hub',
      hostId: this.identity.hostId,
      updatedFields: res.updatedFields,
      actor,
    });

    return {
      ok: true,
      config: res.config,
      updatedFields: res.updatedFields,
      ...(res.warnings.length > 0 ? { warnings: res.warnings } : {}),
    };
  }

  async updateKnownHost(
    params: LocalHubIpcMessages['hub/updateKnownHost']['params'],
  ): Promise<LocalHubIpcMessages['hub/updateKnownHost']['result']> {
    const actor = params.actor ?? 'human_cli';
    const res = this.store.updateKnownHost(params.hostId, params.patch as KnownHostPatch);

    const transportChanged = res.updatedFields.some((f) =>
      ['fallbackTransports', 'overlayOnly', 'transportOrder'].includes(f),
    );
    if (transportChanged) {
      await this.#invalidateAdapters([params.hostId]);
    }
    if (res.updatedFields.includes('displayName')) {
      const card = this.#cards.get(params.hostId);
      if (card) {
        this.#cards.set(params.hostId, { ...card, displayName: res.host.displayName });
      }
    }

    this.store.appendAudit({
      hostId: params.hostId,
      event: 'host.known_host_updated',
      actor,
      details: {
        updatedFields: res.updatedFields,
      },
    });

    this.#emitLocalEvent('host.config_updated', {
      scope: 'known_host',
      hostId: params.hostId,
      updatedFields: res.updatedFields,
      actor,
    });

    if (res.updatedFields.length > 0) {
      this.syncManager.markLocalChange();
    }

    return {
      ok: true,
      host: res.host,
      updatedFields: res.updatedFields,
    };
  }

  async getHostConfig(
    params: LocalHubIpcMessages['hub/getHostConfig']['params'],
  ): Promise<LocalHubIpcMessages['hub/getHostConfig']['result']> {
    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'host/getConfig', {});
    if (rpc.handled) {
      return rpc.result;
    }

    const hostPolicy = readLocalHostPolicyFile(this.store.configDir, this.identity.hostId);
    const daemonConfig = redactLocalDaemonConfig(readLocalDaemonConfigRaw(this.store.configDir));
    return {
      hostId: this.identity.hostId,
      hostPolicy,
      daemonConfig,
      remoteAdminStatus: computeRemoteAdminStatus(hostPolicy),
      configHash: computeLocalConfigHash(hostPolicy, daemonConfig),
      capturedAt: new Date().toISOString(),
    };
  }

  async updateHostPolicy(
    params: LocalHubIpcMessages['hub/updateHostPolicy']['params'],
  ): Promise<LocalHubIpcMessages['hub/updateHostPolicy']['result']> {
    const validatedRpcParams = HostPolicyUpdateParamsSchema.parse({
      patch: params.patch,
      actor: params.actor,
      ...(params.confirmHostId !== undefined ? { confirmHostId: params.confirmHostId } : {}),
      ...(params.expectedConfigHash !== undefined
        ? { expectedConfigHash: params.expectedConfigHash }
        : {}),
    });

    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'host/updatePolicy', {
      patch: validatedRpcParams.patch as HostPolicyPatch,
      actor: validatedRpcParams.actor,
      ...(validatedRpcParams.confirmHostId !== undefined
        ? { confirmHostId: validatedRpcParams.confirmHostId }
        : {}),
      ...(validatedRpcParams.expectedConfigHash !== undefined
        ? { expectedConfigHash: validatedRpcParams.expectedConfigHash }
        : {}),
    });

    let result: LocalHubIpcMessages['hub/updateHostPolicy']['result'];
    if (rpc.handled) {
      result = rpc.result;
    } else {
      const localHostId = this.identity.hostId;
      if (params.hostId !== localHostId) {
        throw new Error(
          `Cannot apply local fallback policy update: target host "${params.hostId}" does not match local host "${localHostId}".`,
        );
      }
      if (
        validatedRpcParams.confirmHostId !== undefined &&
        validatedRpcParams.confirmHostId !== localHostId
      ) {
        throw new Error(
          `confirmHostId "${validatedRpcParams.confirmHostId}" does not match target host "${localHostId}".`,
        );
      }
      const pObj = validatedRpcParams.patch;
      const isCriticalFallback =
        pObj.allowTurbo !== undefined ||
        pObj.allowUnsandboxedTurbo !== undefined ||
        pObj.unrestrictedTurbo !== undefined ||
        pObj.allowArbitraryCwd !== undefined ||
        pObj.allowEphemeralBranchPush !== undefined ||
        pObj.allowRemoteAdmin !== undefined ||
        pObj.allowRemoteSecurityEscalation !== undefined ||
        pObj.sessionSharingPolicy !== undefined ||
        pObj.maxAllowedMode === 'turbo' ||
        pObj.auditEnabled === false ||
        pObj.trustedPeers !== undefined ||
        pObj.workspaces !== undefined ||
        pObj.enrollment !== undefined ||
        pObj.allowedDrivers !== undefined;
      if (isCriticalFallback && validatedRpcParams.confirmHostId !== localHostId) {
        throw new Error(
          `Local fallback host policy update requires confirmHostId="${localHostId}" for Tier-2 or security-sensitive mutations.`,
        );
      }
      const currentPolicy = readLocalHostPolicyFile(this.store.configDir, this.identity.hostId);
      const currentDaemon = redactLocalDaemonConfig(readLocalDaemonConfigRaw(this.store.configDir));
      const currentHash = computeLocalConfigHash(currentPolicy, currentDaemon);
      if (
        validatedRpcParams.expectedConfigHash !== undefined &&
        validatedRpcParams.expectedConfigHash !== currentHash
      ) {
        throw new Error(
          `CONFIG_HASH_MISMATCH: expected ${validatedRpcParams.expectedConfigHash}, current is ${currentHash}.`,
        );
      }

      const diffSummary: string[] = [];
      const mergedEnrollment = validatedRpcParams.patch.enrollment
        ? {
            ...(currentPolicy.enrollment ?? {
              enabled: false,
              allowedIdentities: [],
              autoEnrollMaxMode: 'bridged' as const,
              trustedBrokers: [],
              allowOverlayWhois: false,
            }),
            ...validatedRpcParams.patch.enrollment,
          }
        : currentPolicy.enrollment;
      const nextRaw = {
        ...currentPolicy,
        ...validatedRpcParams.patch,
        schemaVersion: 1 as const,
        hostId: this.identity.hostId,
        ...(mergedEnrollment !== undefined ? { enrollment: mergedEnrollment } : {}),
      };
      const nextPolicy = HostPolicySchema.parse(nextRaw) as HostPolicy;
      for (const key of Object.keys(validatedRpcParams.patch)) {
        if (
          canonicalJson((currentPolicy as unknown as Record<string, unknown>)[key] ?? null) !==
          canonicalJson((nextPolicy as unknown as Record<string, unknown>)[key] ?? null)
        ) {
          diffSummary.push(key);
        }
      }

      const policyPath = join(this.store.configDir, 'host-policy.json');
      mkdirSync(dirname(policyPath), { recursive: true });
      writeFileAtomic(policyPath, JSON.stringify(nextPolicy, null, 2) + '\n', { ownerOnly: true });
      const configHash = computeLocalConfigHash(nextPolicy, currentDaemon);
      result = {
        policy: nextPolicy,
        hotReloaded: false,
        restartRequired: true,
        diffSummary,
        configHash,
      };
    }

    this.store.appendAudit({
      hostId: params.hostId,
      event: 'host.policy_updated',
      actor: validatedRpcParams.actor,
      details: {
        diffSummary: result.diffSummary,
        hotReloaded: result.hotReloaded,
        restartRequired: result.restartRequired,
        configHash: result.configHash,
      },
    });

    this.#emitLocalEvent('host.config_updated', {
      scope: 'host_policy',
      hostId: params.hostId,
      diffSummary: result.diffSummary,
      hotReloaded: result.hotReloaded,
      restartRequired: result.restartRequired,
      actor: validatedRpcParams.actor,
    });

    return result;
  }

  async updateHostDaemonConfig(
    params: LocalHubIpcMessages['hub/updateHostDaemonConfig']['params'],
  ): Promise<LocalHubIpcMessages['hub/updateHostDaemonConfig']['result']> {
    const validatedRpcParams = DaemonConfigUpdateParamsSchema.parse({
      patch: params.patch,
      actor: params.actor,
      ...(params.confirmHostId !== undefined ? { confirmHostId: params.confirmHostId } : {}),
      ...(params.expectedConfigHash !== undefined
        ? { expectedConfigHash: params.expectedConfigHash }
        : {}),
    });

    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'host/updateDaemonConfig', {
      patch: validatedRpcParams.patch as DaemonConfigPatch,
      actor: validatedRpcParams.actor,
      ...(validatedRpcParams.confirmHostId !== undefined
        ? { confirmHostId: validatedRpcParams.confirmHostId }
        : {}),
      ...(validatedRpcParams.expectedConfigHash !== undefined
        ? { expectedConfigHash: validatedRpcParams.expectedConfigHash }
        : {}),
    });

    let result: LocalHubIpcMessages['hub/updateHostDaemonConfig']['result'];
    if (rpc.handled) {
      result = rpc.result;
    } else {
      if (
        validatedRpcParams.confirmHostId !== undefined &&
        validatedRpcParams.confirmHostId !== params.hostId
      ) {
        throw new Error(
          `confirmHostId "${validatedRpcParams.confirmHostId}" does not match target host "${params.hostId}".`,
        );
      }
      const validatedPatch = DaemonConfigPatchSchema.parse(validatedRpcParams.patch);
      const currentRaw = readLocalDaemonConfigRaw(this.store.configDir);
      const currentRedacted = redactLocalDaemonConfig(currentRaw);
      const currentPolicy = readLocalHostPolicyFile(this.store.configDir, this.identity.hostId);
      const currentHash = computeLocalConfigHash(currentPolicy, currentRedacted);
      if (
        validatedRpcParams.expectedConfigHash !== undefined &&
        validatedRpcParams.expectedConfigHash !== currentHash
      ) {
        throw new Error(
          `CONFIG_HASH_MISMATCH: expected ${validatedRpcParams.expectedConfigHash}, current is ${currentHash}.`,
        );
      }

      const diffSummary: string[] = [];
      const nextRaw = mergeNestedDaemonConfigPatch(
        currentRaw,
        validatedPatch as Record<string, unknown>,
        diffSummary,
      );
      const cfgPath = join(this.store.configDir, 'daemon-config.json');
      mkdirSync(dirname(cfgPath), { recursive: true });
      writeFileAtomic(cfgPath, JSON.stringify(nextRaw, null, 2) + '\n', { ownerOnly: true });
      const redacted = redactLocalDaemonConfig(nextRaw);
      const configHash = computeLocalConfigHash(currentPolicy, redacted);
      result = {
        config: redacted as Record<string, unknown>,
        restartRequired: true,
        diffSummary,
        configHash,
      };
    }

    this.store.appendAudit({
      hostId: params.hostId,
      event: 'host.daemon_config_updated',
      actor: validatedRpcParams.actor,
      details: {
        diffSummary: result.diffSummary,
        restartRequired: result.restartRequired,
        configHash: result.configHash,
      },
    });

    this.#emitLocalEvent('host.config_updated', {
      scope: 'daemon_config',
      hostId: params.hostId,
      diffSummary: result.diffSummary,
      restartRequired: result.restartRequired,
      actor: validatedRpcParams.actor,
    });

    return result;
  }

  async reloadOrRestartHost(
    params: LocalHubIpcMessages['hub/reloadOrRestartHost']['params'],
  ): Promise<LocalHubIpcMessages['hub/reloadOrRestartHost']['result']> {
    const validated = HostReloadOrRestartParamsSchema.parse({
      action: params.action,
      confirmHostId: params.confirmHostId,
      actor: params.actor,
    });
    if (validated.confirmHostId !== params.hostId) {
      throw new Error(
        `confirmHostId "${validated.confirmHostId}" does not match target hostId "${params.hostId}".`,
      );
    }

    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'host/reloadOrRestart', validated);
    if (!rpc.handled) {
      throw new Error(
        `Local Host Daemon is not running; cannot execute "${validated.action}". Start the host daemon first.`,
      );
    }

    if (validated.action === 'restart_daemon') {
      await this.#invalidateAdapters([params.hostId]);
    }

    this.store.appendAudit({
      hostId: params.hostId,
      event: 'host.reload_or_restart',
      actor: validated.actor,
      details: {
        action: validated.action,
        ok: rpc.result.ok,
        restarted: rpc.result.restarted ?? false,
      },
    });

    this.#emitLocalEvent('host.config_updated', {
      scope: 'reload_or_restart',
      hostId: params.hostId,
      action: validated.action,
      actor: validated.actor,
    });

    return rpc.result;
  }

  async getHostDiagnostics(
    params: LocalHubIpcMessages['hub/getHostDiagnostics']['params'],
  ): Promise<LocalHubIpcMessages['hub/getHostDiagnostics']['result']> {
    const knownEntry = this.store.loadKnownHosts().find((h) => h.hostId === params.hostId);
    const adapter = this.#adapters.get(params.hostId);
    const hubDiagnostics = this.#getTransportDiagnosticsForHost(
      params.hostId,
      knownEntry,
      this.#cards.get(params.hostId) ?? knownEntry?.cachedCard,
      adapter,
    );

    const mergeTransportDiagnostics = (
      baseList: readonly HostTransportDiagnostic[],
    ): HostTransportDiagnostic[] => {
      const merged = new Map<TransportKind, HostTransportDiagnostic>();
      for (const item of baseList) {
        merged.set(item.transport, item);
      }
      for (const hubItem of hubDiagnostics) {
        const existing = merged.get(hubItem.transport);
        merged.set(
          hubItem.transport,
          existing
            ? {
                ...existing,
                healthy: hubItem.healthy,
                ...(hubItem.rttMs !== undefined ? { rttMs: hubItem.rttMs } : {}),
                ...(hubItem.lastSuccessAt !== undefined
                  ? { lastSuccessAt: hubItem.lastSuccessAt }
                  : {}),
                ...(hubItem.lastError !== undefined ? { lastError: hubItem.lastError } : {}),
                ...(hubItem.lastErrorAt !== undefined ? { lastErrorAt: hubItem.lastErrorAt } : {}),
              }
            : hubItem,
        );
      }
      return [...merged.values()];
    };

    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'host/diagnostics', {}, { timeoutMs: 45_000 });
    if (rpc.handled) {
      const mergedDiag: HostDiagnosticsSnapshot = {
        ...rpc.result,
        transportDiagnostics: mergeTransportDiagnostics(rpc.result.transportDiagnostics),
      };
      this.#cachedHostDiagnostics.set(params.hostId, mergedDiag);
      return mergedDiag;
    }

    const localPolicy = readLocalHostPolicyFile(this.store.configDir, this.identity.hostId);
    const plat: HostPlatform =
      osPlatform() === 'win32' ? 'win32' : osPlatform() === 'darwin' ? 'darwin' : 'linux';
    const rawArch = osArch();
    const arch = rawArch === 'arm64' ? 'arm64' : 'x64';
    return {
      hostId: this.identity.hostId,
      displayName: knownEntry?.displayName ?? this.#swarmCorrelator.localDisplayName,
      daemonVersion: this.hubVersion,
      capturedAt: new Date().toISOString(),
      uptimeSec: 0,
      pid: 0,
      serviceStatus: 'unknown',
      remoteAdminStatus: computeRemoteAdminStatus(localPolicy),
      platform: plat,
      arch,
      cpuCount: osCpus().length,
      memoryBytes: osTotalmem(),
      freeMemoryBytes: osFreemem(),
      activeSessions: 0,
      pendingCreations: 0,
      transportDiagnostics: mergeTransportDiagnostics([]),
      drivers: [],
      warnings: ['Local Host Daemon is not running; returning Hub-side host diagnostics snapshot.'],
    };
  }

  async getHostDaemonLogs(
    params: LocalHubIpcMessages['hub/getHostDaemonLogs']['params'],
  ): Promise<LocalHubIpcMessages['hub/getHostDaemonLogs']['result']> {
    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'host/daemonLogTail', {
      ...(params.limit !== undefined ? { limit: params.limit } : {}),
    });
    if (rpc.handled) {
      return rpc.result;
    }

    const limit = Math.max(1, Math.min(500, params.limit ?? 100));
    const logPath = join(this.store.configDir, 'daemon.log');
    if (!existsSync(logPath)) {
      return { entries: [] };
    }
    const lines = readFileSync(logPath, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    const slice = lines.slice(-limit);
    const entries: DaemonLogEntry[] = slice.map((line, idx) => {
      try {
        const parsed = JSON.parse(line) as Partial<DaemonLogEntry>;
        if (parsed && typeof parsed.message === 'string' && typeof parsed.timestamp === 'string') {
          return {
            seq: parsed.seq ?? idx + 1,
            timestamp: parsed.timestamp,
            level:
              parsed.level === 'debug' ||
              parsed.level === 'info' ||
              parsed.level === 'warn' ||
              parsed.level === 'error'
                ? parsed.level
                : 'info',
            message: parsed.message,
            ...(parsed.source !== undefined ? { source: parsed.source } : {}),
            ...(parsed.sessionId !== undefined ? { sessionId: parsed.sessionId } : {}),
            hostId: parsed.hostId ?? params.hostId,
          };
        }
      } catch {
        // treat plain log line cleanly
      }
      return {
        seq: idx + 1,
        timestamp: new Date().toISOString(),
        level: 'info',
        message: line.slice(0, 2048),
        hostId: params.hostId,
      };
    });
    return { entries };
  }

  async updateSessionControl(
    params: LocalHubIpcMessages['hub/updateSessionControl']['params'],
  ): Promise<LocalHubIpcMessages['hub/updateSessionControl']['result']> {
    const validated = SessionControlUpdateSchema.parse({
      sessionId: params.sessionId,
      ...(params.model !== undefined ? { model: params.model } : {}),
      ...(params.mode !== undefined ? { mode: params.mode } : {}),
      ...(params.actor !== undefined ? { actor: params.actor } : {}),
    });
    const actor = validated.actor ?? 'human_cli';

    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'session/updateControl', {
      sessionId: validated.sessionId,
      ...(validated.model !== undefined ? { model: validated.model } : {}),
      ...(validated.mode !== undefined ? { mode: validated.mode } : {}),
      actor,
    });
    if (!rpc.handled) {
      throw new Error('Local Host Daemon is not running; cannot update active session control.');
    }

    const sKey = sessionKey(params.hostId, validated.sessionId);
    const existing = this.#sessions.get(sKey);
    if (existing && rpc.result.applied !== false) {
      this.#upsertSession({
        ...existing,
        ...(rpc.result.model !== undefined ? { model: rpc.result.model } : {}),
        ...(rpc.result.effectiveMode !== undefined
          ? { effectiveMode: rpc.result.effectiveMode }
          : {}),
        updatedAt: rpc.result.appliedAt ?? new Date().toISOString(),
      });
    }

    this.store.appendAudit({
      hostId: params.hostId,
      sessionId: validated.sessionId,
      event: 'session.control_updated',
      ...(rpc.result.effectiveMode !== undefined
        ? { effectiveMode: rpc.result.effectiveMode }
        : {}),
      actor,
      details: {
        ok: rpc.result.ok,
        applied: rpc.result.applied ?? null,
        model: rpc.result.model ?? null,
        effectiveMode: rpc.result.effectiveMode ?? null,
      },
    });

    this.#emitLocalEvent('session.state', {
      hostId: params.hostId,
      sessionId: validated.sessionId,
      model: rpc.result.model,
      effectiveMode: rpc.result.effectiveMode,
      actor,
    });

    return rpc.result;
  }

  async getSessionQueue(
    params: LocalHubIpcMessages['hub/getSessionQueue']['params'],
  ): Promise<LocalHubIpcMessages['hub/getSessionQueue']['result']> {
    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'session/getTurnQueue', {
      sessionId: params.sessionId,
    });
    if (!rpc.handled) {
      return { sessionId: params.sessionId, queue: [] };
    }
    return rpc.result;
  }

  async cancelQueuedTurn(
    params: LocalHubIpcMessages['hub/cancelQueuedTurn']['params'],
  ): Promise<LocalHubIpcMessages['hub/cancelQueuedTurn']['result']> {
    const actor = params.actor ?? 'human_cli';
    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'session/cancelQueuedTurn', {
      sessionId: params.sessionId,
      turnId: params.turnId,
      actor,
    });
    if (!rpc.handled) {
      throw new Error('Local Host Daemon is not running; cannot cancel queued turn.');
    }

    this.store.appendAudit({
      hostId: params.hostId,
      sessionId: params.sessionId,
      event: 'session.queued_turn_cancelled',
      actor,
      details: {
        turnId: params.turnId,
        cancelled: rpc.result.cancelled,
      },
    });

    this.#emitLocalEvent('session.queue_updated', {
      hostId: params.hostId,
      sessionId: params.sessionId,
      turnId: params.turnId,
      cancelled: rpc.result.cancelled,
      actor,
    });

    return rpc.result;
  }

  async getSessionHistory(
    params: LocalHubIpcMessages['hub/getSessionHistory']['params'],
  ): Promise<LocalHubIpcMessages['hub/getSessionHistory']['result']> {
    const rpc = await this.#invokeHostAdminRpc(params.hostId, 'events/history', {
      ...(params.sessionId !== undefined ? { sessionId: params.sessionId } : {}),
      ...(params.beforeSeq !== undefined ? { beforeSeq: params.beforeSeq } : {}),
      ...(params.limit !== undefined ? { limit: params.limit } : {}),
      ...(params.types !== undefined ? { types: params.types } : {}),
    });
    if (rpc.handled) {
      return rpc.result;
    }

    const typeFilter = params.types && params.types.length > 0 ? new Set(params.types) : null;
    const limit = Math.max(1, Math.min(500, params.limit ?? 100));
    const filtered = this.#eventRing.filter((ev) => {
      if (ev.hostId !== params.hostId) return false;
      if (params.sessionId && ev.sessionId !== params.sessionId) return false;
      if (params.beforeSeq !== undefined && ev.eventSeq >= params.beforeSeq) return false;
      if (typeFilter && !typeFilter.has(ev.type)) return false;
      return true;
    });
    const slice = filtered.slice(-limit);
    return {
      events: slice as RemoteEvent[],
      hasMore: filtered.length > slice.length,
      ...(slice.length > 0 ? { oldestSeq: slice[0]!.eventSeq } : {}),
      ...(slice.length > 0 ? { newestSeq: slice[slice.length - 1]!.eventSeq } : {}),
    };
  }

  async runFleetUpgrade(
    params: LocalHubIpcMessages['hub/runFleetUpgrade']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/runFleetUpgrade']['result']> {
    if (this.#activeFleetUpgradeJobId) {
      const current = this.#fleetUpgradeJobs.get(this.#activeFleetUpgradeJobId);
      if (current && (current.status === 'running' || current.status === 'queued')) {
        throw new Error(`Fleet upgrade job "${current.jobId}" is already running.`);
      }
    }

    const actor = params.actor ?? 'human_cli';
    const localPlatform: HostPlatform =
      osPlatform() === 'win32' ? 'win32' : osPlatform() === 'darwin' ? 'darwin' : 'linux';
    const rawTargets = buildFleetUpgradeTargetsFromHosts({
      knownHosts: this.store.loadKnownHosts(),
      localHostId: this.identity.hostId,
      localDisplayName: this.#swarmCorrelator.localDisplayName,
      localPlatform,
      localVersion: this.hubVersion,
      skipLocal: params.skipLocal,
      filterHostIds: params.hostIds,
    });
    const orderedTargets = orderFleetUpgradeTargets(rawTargets, params.skipLocal ?? false);

    const jobId = randomUUID();
    const startedAt = new Date().toISOString();
    const dryRun = params.dryRun === true;
    const initialStatus: FleetUpgradeHostProgressStatus = dryRun ? 'planned' : 'pending';
    const hostProgress: FleetUpgradeHostProgress[] = orderedTargets.map((t, idx) => ({
      orderIndex: idx,
      hostId: t.hostId,
      displayName: t.displayName,
      role: t.role,
      platform: t.platform,
      isLocal: t.isLocal,
      status: initialStatus,
      ...(t.previousVersion !== undefined ? { previousVersion: t.previousVersion } : {}),
      updatedAt: startedAt,
    }));

    const saveJob = (job: FleetUpgradeJobState): void => {
      this.#fleetUpgradeJobs.set(job.jobId, job);
      if (!this.#fleetUpgradeOrder.includes(job.jobId)) {
        this.#fleetUpgradeOrder.push(job.jobId);
        while (this.#fleetUpgradeOrder.length > 20) {
          const oldest = this.#fleetUpgradeOrder.shift();
          if (oldest && oldest !== this.#activeFleetUpgradeJobId) {
            this.#fleetUpgradeJobs.delete(oldest);
          }
        }
      }
    };

    let currentJob: FleetUpgradeJobState = {
      jobId,
      status: 'running',
      dryRun,
      aborted: false,
      startedAt,
      ...(params.expectedVersion !== undefined ? { targetVersion: params.expectedVersion } : {}),
      ...(orderedTargets[0] ? { currentHostId: orderedTargets[0].hostId } : {}),
      hosts: hostProgress,
      logs: [],
    };
    saveJob(currentJob);
    this.#activeFleetUpgradeJobId = dryRun ? null : jobId;

    this.store.appendAudit({
      hostId: this.identity.hostId,
      event: 'fleet.upgrade_started',
      actor,
      details: {
        jobId,
        dryRun,
        skipLocal: params.skipLocal ?? false,
        targetHostIds: orderedTargets.map((t) => t.hostId),
      },
    });

    const probeHost =
      this.#fleetUpgradeProbe ??
      (async (target: FleetUpgradeTarget): Promise<FleetUpgradeProbeResult> => {
        if (target.isLocal) {
          const rpc = await tryInvokeLocalHostAttachRpc(
            this.store.configDir,
            'host/diagnostics',
            {},
          ).catch(() => ({ handled: false as const }));
          return {
            ok: true,
            daemonVersion: rpc.handled ? rpc.result.daemonVersion : this.hubVersion,
          };
        }
        try {
          await this.#invalidateAdapters([target.hostId]);
          const { card } = await this.ensureConnected(target.hostId);
          return { ok: true, daemonVersion: card.daemonVersion };
        } catch (err) {
          return {
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          };
        }
      });

    const applyRemoteUpdateRpc =
      this.#fleetUpgradeRpc ??
      (async (target: FleetUpgradeTarget, version?: string): Promise<ApplyUpdateResult> => {
        const rpc = await this.#invokeHostAdminRpc(target.hostId, 'host/applyUpdate', {
          ...(version !== undefined ? { version } : {}),
          actor,
        });
        if (!rpc.handled) {
          throw new Error(`Method not found: host/applyUpdate on host "${target.hostId}".`);
        }
        return rpc.result;
      });

    const executeUpgrade = async (): Promise<FleetUpgradeJobState> => {
      try {
        const report = await runFleetUpgrade({
          targets: rawTargets,
          dryRun,
          skipLocal: params.skipLocal,
          expectedVersion: params.expectedVersion,
          sourceHostPath: params.sourceHostPath,
          sourceCliPath: params.sourceCliPath,
          sourceInstallerPath: params.sourceInstallerPath,
          applyRemoteUpdateRpc,
          probeHost,
          onProgress: (ev) => {
            const nextHosts = currentJob.hosts.map((h) =>
              h.hostId === ev.host.hostId
                ? {
                    ...h,
                    status: ev.status,
                    ...(ev.daemonVersion !== undefined ? { daemonVersion: ev.daemonVersion } : {}),
                    ...(ev.sha256Verified !== undefined ? { sha256Verified: ev.sha256Verified } : {}),
                    ...(ev.probeHealthy !== undefined ? { probeHealthy: ev.probeHealthy } : {}),
                    ...(ev.rollbackAttempted !== undefined
                      ? { rollbackAttempted: ev.rollbackAttempted }
                      : {}),
                    ...(ev.rollbackSucceeded !== undefined
                      ? { rollbackSucceeded: ev.rollbackSucceeded }
                      : {}),
                    ...(ev.detail !== undefined ? { detail: ev.detail } : {}),
                    ...(ev.error !== undefined ? { error: ev.error } : {}),
                    updatedAt: ev.timestamp,
                  }
                : h,
            );
            currentJob = {
              ...currentJob,
              currentHostId: ev.host.hostId,
              hosts: nextHosts,
            };
            saveJob(currentJob);
            this.#emitLocalEvent('upgrade.progress', {
              jobId,
              dryRun,
              status: currentJob.status,
              hostId: ev.host.hostId,
              displayName: ev.host.displayName,
              role: ev.host.role,
              orderIndex: ev.orderIndex,
              totalHosts: ev.totalHosts,
              hostStatus: ev.status,
              ...(ev.detail !== undefined ? { detail: ev.detail } : {}),
              ...(ev.error !== undefined ? { error: ev.error } : {}),
              hosts: currentJob.hosts,
            });
          },
        });

        currentJob = {
          ...currentJob,
          status: report.aborted ? 'aborted' : 'completed',
          aborted: report.aborted,
          ...(report.abortedAtHostId !== undefined
            ? { abortedAtHostId: report.abortedAtHostId }
            : {}),
          finishedAt: new Date().toISOString(),
          currentHostId: undefined,
          logs: report.logs,
          hosts: report.results.map((r) => ({
            orderIndex: r.orderIndex,
            hostId: r.hostId,
            displayName: r.displayName,
            role: r.role,
            platform: r.platform,
            isLocal: r.isLocal,
            status: r.status,
            ...(r.previousVersion !== undefined ? { previousVersion: r.previousVersion } : {}),
            ...(r.daemonVersion !== undefined ? { daemonVersion: r.daemonVersion } : {}),
            ...(r.sha256Verified !== undefined ? { sha256Verified: r.sha256Verified } : {}),
            ...(r.probeHealthy !== undefined ? { probeHealthy: r.probeHealthy } : {}),
            ...(r.rollbackAttempted !== undefined
              ? { rollbackAttempted: r.rollbackAttempted }
              : {}),
            ...(r.rollbackSucceeded !== undefined
              ? { rollbackSucceeded: r.rollbackSucceeded }
              : {}),
            ...(r.detail !== undefined ? { detail: r.detail } : {}),
            ...(r.error !== undefined ? { error: r.error } : {}),
            updatedAt: new Date().toISOString(),
          })),
        };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        currentJob = {
          ...currentJob,
          status: 'failed',
          aborted: true,
          finishedAt: new Date().toISOString(),
          currentHostId: undefined,
          error: message,
        };
      } finally {
        if (this.#activeFleetUpgradeJobId === jobId) {
          this.#activeFleetUpgradeJobId = null;
        }
        saveJob(currentJob);
        this.store.appendAudit({
          hostId: this.identity.hostId,
          event: 'fleet.upgrade_finished',
          actor,
          details: {
            jobId,
            status: currentJob.status,
            aborted: currentJob.aborted,
            abortedAtHostId: currentJob.abortedAtHostId ?? null,
          },
        });
        this.#emitLocalEvent('upgrade.progress', {
          jobId,
          dryRun,
          status: currentJob.status,
          aborted: currentJob.aborted,
          ...(currentJob.abortedAtHostId !== undefined
            ? { abortedAtHostId: currentJob.abortedAtHostId }
            : {}),
          finishedAt: currentJob.finishedAt,
          ...(currentJob.error !== undefined ? { error: currentJob.error } : {}),
          hosts: currentJob.hosts,
        });
      }
      return currentJob;
    };

    if (dryRun) {
      return executeUpgrade();
    }

    this.#emitLocalEvent('upgrade.progress', {
      jobId,
      dryRun: false,
      status: currentJob.status,
      hosts: currentJob.hosts,
    });
    void executeUpgrade();
    return currentJob;
  }

  getFleetUpgradeStatus(
    params: LocalHubIpcMessages['hub/getFleetUpgradeStatus']['params'] = {},
  ): LocalHubIpcMessages['hub/getFleetUpgradeStatus']['result'] {
    const recentJobs = [...this.#fleetUpgradeOrder]
      .reverse()
      .map((id) => this.#fleetUpgradeJobs.get(id))
      .filter((j): j is FleetUpgradeJobState => Boolean(j));
    const targetJob = params.jobId
      ? (this.#fleetUpgradeJobs.get(params.jobId) ?? null)
      : (recentJobs[0] ?? null);
    return {
      job: targetJob,
      recentJobs,
    };
  }

  // -------------------------------------------------------------------------
  // v8.0.0 Local Hub Diagnostics, Logs, Sync, Metrics, Remote Hub & Headscale
  // -------------------------------------------------------------------------

  setIpcStatsProvider(
    provider:
      | (() => {
          readonly pipePath: string;
          readonly connectedIpcClients: number;
          readonly ipcClientsByKind: Record<string, number>;
          readonly sseSubscribers: number;
        })
      | undefined,
  ): void {
    this.#ipcStatsProvider = provider;
  }

  setMcpClientProviders(
    providers:
      | {
          readonly getConnectedClients: () => readonly McpConnectedClientInfo[];
          readonly getLsTargets: () => readonly { readonly lsAddress: string; readonly csrfToken: string }[];
        }
      | undefined,
  ): void {
    this.#getConnectedClientsProvider = providers?.getConnectedClients;
    this.#getLsTargetsProvider = providers?.getLsTargets;
  }

  notifyIpcClientsChanged(): void {
    this.updateEngine.clearReloadRequiredIfUpToDate({ emit: true });
  }

  #startPluginBundleWatcher(): void {
    const pluginDir = this.updateEngine.getPluginInstallDir();
    this.#lastSeenDiskPluginVersion = this.hubVersion;

    const checkDiskPlugin = (): void => {
      const installedVersion = this.updateEngine.getInstalledPluginVersion();
      if (!installedVersion) return;
      if (installedVersion === this.#lastSeenDiskPluginVersion) return;
      this.#lastSeenDiskPluginVersion = installedVersion;
      if (installedVersion === this.hubVersion) return;
      this.#emitLocalEvent('plugin.updated', {
        installedVersion,
        runningVersion: this.hubVersion,
      });
      void this.updateEngine.refreshConnectedMcpServers().catch(() => {});
    };

    const scheduleCheck = (): void => {
      if (this.#pluginDebounceTimer) clearTimeout(this.#pluginDebounceTimer);
      this.#pluginDebounceTimer = setTimeout(() => {
        this.#pluginDebounceTimer = undefined;
        checkDiskPlugin();
      }, 2_000);
      this.#pluginDebounceTimer.unref();
    };

    if (existsSync(pluginDir)) {
      try {
        this.#pluginDirWatcher = watch(pluginDir, (_ev, fname) => {
          const name = typeof fname === 'string' ? fname : '';
          if (!name || name === 'plugin.json' || name.endsWith('.mjs')) {
            scheduleCheck();
          }
        });
        this.#pluginDirWatcher.unref?.();
      } catch {
        this.#pluginDirWatcher = null;
      }
    }

    this.#pluginPollTimer = setInterval(() => {
      checkDiskPlugin();
    }, 60_000);
    this.#pluginPollTimer.unref();
  }

  #resolveSignedBrokerAuth(): {
    readonly brokerUrl: string;
    readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
    readonly attestation: LocalAuthSession['attestation'];
  } | undefined {
    const authSession = this.#loadActiveAuthSession();
    if (!authSession) return undefined;
    const rawBroker = authSession.brokerUrl || resolveDefaultBrokerUrl(this.store.loadHubConfig());
    if (!rawBroker) return undefined;
    try {
      const brokerUrl = normalizeBrokerOrigin(rawBroker);
      if (normalizeBrokerOrigin(authSession.attestation.brokerUrl) !== brokerUrl) {
        return undefined;
      }
      return {
        brokerUrl,
        identity: this.identity,
        attestation: authSession.attestation,
      };
    } catch {
      return undefined;
    }
  }

  #requireSignedBrokerAuth(): {
    readonly brokerUrl: string;
    readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
    readonly attestation: LocalAuthSession['attestation'];
  } {
    const auth = this.#resolveSignedBrokerAuth();
    if (!auth) {
      throw new Error(
        'Not signed in to a configured AuthBroker (or attestation expired). Sign in first.',
      );
    }
    return auth;
  }

  #collectPeerHubs(): Array<{
    readonly hostId: string;
    readonly label?: string | undefined;
    readonly localHubStatus: PeerLocalHubStatus;
  }> {
    const knownById = new Map(this.store.loadKnownHosts().map((h) => [h.hostId, h]));
    const peers: Array<{
      readonly hostId: string;
      readonly label?: string | undefined;
      readonly localHubStatus: PeerLocalHubStatus;
    }> = [];
    for (const [hostId, diag] of this.#cachedHostDiagnostics.entries()) {
      if (this.#isLocalHostId(hostId)) continue;
      if (!diag.localHubStatus) continue;
      const label = diag.displayName || knownById.get(hostId)?.displayName;
      peers.push({
        hostId,
        ...(label ? { label } : {}),
        localHubStatus: diag.localHubStatus,
      });
    }
    return peers.sort((a, b) => a.hostId.localeCompare(b.hostId));
  }

  #computeCompetingAutoRolloutHubs(hubConfig: HubConfig = this.store.loadHubConfig()): string[] {
    if (hubConfig.autoRolloutHubId) return [];
    const active: string[] = [];
    if (this.updateEngine.getPublicConfig().autoRolloutFleet) {
      active.push(this.identity.hostId);
    }
    for (const peer of this.#collectPeerHubs()) {
      if (peer.localHubStatus.running && peer.localHubStatus.autoRolloutFleet === true) {
        active.push(peer.hostId);
      }
    }
    return active.length > 1 ? active : [];
  }

  async getHubDiagnostics(): Promise<
    LocalHubDiagnostics & {
      readonly peerHubs: Array<{
        readonly hostId: string;
        readonly label?: string | undefined;
        readonly localHubStatus: PeerLocalHubStatus;
      }>;
      readonly competingAutoRolloutHubs: string[];
    }
  > {
    await this.#ensureLocalHostAttached().catch(() => null);
    // Refresh diagnostics from currently connected remote peers (bounded best-effort).
    const connectedPeerIds = [...this.#adapters.entries()]
      .filter(([hostId, adapter]) => !this.#isLocalHostId(hostId) && adapter.isConnected())
      .map(([hostId]) => hostId);
    if (connectedPeerIds.length > 0) {
      await Promise.allSettled(
        connectedPeerIds.map((hostId) =>
          Promise.race([
            this.getHostDiagnostics({ hostId }),
            new Promise<never>((_, reject) => {
              const t = setTimeout(() => reject(new Error('timeout')), 3_000);
              t.unref();
            }),
          ]),
        ),
      );
    }

    const mem = process.memoryUsage();
    const ipcStats = this.#ipcStatsProvider?.();
    const endpointDesc = this.store.readEndpointDescriptor();
    const pipePath =
      ipcStats?.pipePath ??
      endpointDesc?.pipeOrSocket ??
      deriveIpcEndpointPath('hub', { configDir: this.store.configDir });
    const hubConfig = this.store.loadHubConfig();
    const updateCfg = this.updateEngine.getPublicConfig();
    const localDaemonAttached = Boolean(this.#localAttachClient?.isConnected());
    const knownHosts = this.store.loadKnownHosts();
    const swarmsCount = this.#swarmCorrelator.correlateWorkstreams({
      sessions: [...this.#sessions.values()],
      hostDisplayNames: new Map(),
      activeTransports: new Map(),
      distributedBoardsBySwarmId: new Map(),
      registryEntriesBySwarmId: this.#swarmRegistryEntries,
      includeDisposed: false,
    }).length;
    const peerHubs = this.#collectPeerHubs();
    const competingAutoRolloutHubs = this.#computeCompetingAutoRolloutHubs(hubConfig);

    return {
      pid: process.pid,
      uptimeSec: Math.max(0, Math.floor((Date.now() - this.#startedAtMs) / 1000)),
      startedAtMs: this.#startedAtMs,
      version: this.hubVersion,
      nodeVersion: process.version,
      memoryRssBytes: mem.rss,
      heapUsedBytes: mem.heapUsed,
      pipePath,
      connectedIpcClients: ipcStats?.connectedIpcClients ?? 0,
      ipcClientsByKind: ipcStats?.ipcClientsByKind ?? {},
      sseSubscribers: ipcStats?.sseSubscribers ?? this.#eventSubscribers.size,
      activeAdapters: [...this.#adapters.values()].filter((a) => a.isConnected()).length,
      inMemoryCounts: {
        hosts: Math.max(knownHosts.length, this.#cards.size),
        sessions: this.#sessions.size,
        pendingApprovals: [...this.#pendingApprovals.values()].filter((a) => a.status === 'pending')
          .length,
        swarms: swarmsCount,
        events: this.#eventRing.length,
      },
      localDaemonAttached,
      ...(!localDaemonAttached && this.#localDaemonError !== undefined
        ? { localDaemonError: this.#localDaemonError.slice(0, 1024) }
        : {}),
      syncStatus: this.syncManager.getStatus(),
      autoRolloutFleet: updateCfg.autoRolloutFleet,
      agentControlPolicy: normalizeAgentControlPolicy(hubConfig.agentControlPolicy),
      peerHubs,
      competingAutoRolloutHubs,
    };
  }

  getHubLogs(params: { readonly lines?: number | undefined } = {}): {
    readonly ok: true;
    readonly lines: string[];
    readonly path?: string | undefined;
    readonly truncated?: boolean | undefined;
  } {
    return this.store.readHubLogTail(params.lines ?? 200);
  }

  syncHubNow(
    params: { readonly force?: boolean | undefined; readonly direction?: 'auto' | 'pull' | 'push' | undefined } = {},
  ): Promise<HubSyncNowResult> {
    return this.syncManager.syncNow(params);
  }

  setHubSyncEnabled(params: { readonly enabled: boolean }): {
    readonly ok: true;
    readonly syncEnabled: boolean;
  } {
    const res = this.syncManager.setEnabled(Boolean(params.enabled));
    this.store.appendAudit({
      hostId: this.identity.hostId,
      event: 'hub.sync_enabled_changed',
      details: { syncEnabled: res.syncEnabled },
    });
    return res;
  }

  async getRemoteHubStatus(): Promise<{
    readonly ok: true;
    readonly configured: boolean;
    readonly brokerUrl?: string | undefined;
    readonly brokerRttMs?: number | undefined;
    readonly relayRttMs?: number | undefined;
    readonly status?: RemoteHubStatus | undefined;
    readonly error?: string | undefined;
  }> {
    const hubConfig = this.store.loadHubConfig();
    const authSession = this.#loadActiveAuthSession();
    const rawBroker = authSession?.brokerUrl || resolveDefaultBrokerUrl(hubConfig);
    if (!rawBroker) {
      return { ok: true, configured: false };
    }
    let brokerUrl: string;
    try {
      brokerUrl = normalizeBrokerOrigin(rawBroker);
    } catch (err) {
      return {
        ok: true,
        configured: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }

    const auth = this.#resolveSignedBrokerAuth();
    if (!auth) {
      // Unauthenticated: probe public /health only so RTT & version still show cleanly.
      const probe = await probeServiceHealth(brokerUrl, {
        fetchImpl: this.#fetchImpl,
        timeoutMs: 5_000,
      });
      if (probe.version) this.#lastBrokerVersion = probe.version;
      let relayRttMs: number | undefined;
      if (probe.relayOrigin) {
        const relayProbe = await probeServiceHealth(probe.relayOrigin, {
          fetchImpl: this.#fetchImpl,
          timeoutMs: 5_000,
        });
        relayRttMs = relayProbe.rttMs;
        if (relayProbe.version) this.#lastRelayVersion = relayProbe.version;
      }
      return {
        ok: true,
        configured: true,
        brokerUrl,
        brokerRttMs: probe.rttMs,
        ...(relayRttMs !== undefined ? { relayRttMs } : {}),
        error: 'Not signed in to AuthBroker (or attestation expired).',
      };
    }

    try {
      const { status, rttMs: brokerRttMs } = await fetchRemoteHubStatus({
        ...auth,
        fetchImpl: this.#fetchImpl,
        timeoutMs: 10_000,
      });
      this.#lastBrokerVersion = status.broker.version;
      if (status.relay.ok) {
        this.#lastRelayVersion = status.relay.version;
      }
      let relayRttMs: number | undefined;
      const relayOrigin = status.broker.relayOrigin;
      if (relayOrigin) {
        const relayProbe = await probeServiceHealth(relayOrigin, {
          fetchImpl: this.#fetchImpl,
          timeoutMs: 5_000,
        });
        relayRttMs = relayProbe.rttMs;
        if (relayProbe.version) this.#lastRelayVersion = relayProbe.version;
      }
      return {
        ok: true,
        configured: true,
        brokerUrl,
        brokerRttMs,
        ...(relayRttMs !== undefined ? { relayRttMs } : {}),
        status,
      };
    } catch (err) {
      return {
        ok: true,
        configured: true,
        brokerUrl,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async getHubMetrics(
    params: { readonly range?: string | undefined; readonly sourceId?: string | undefined } = {},
  ): Promise<{
    readonly ok: true;
    readonly range: HubMetricsRange;
    readonly bucketMs: typeof HUB_METRICS_BUCKET_MS;
    readonly buckets: HubMetricsBucket[];
    readonly liveBucket?: HubMetricsBucket | undefined;
    readonly remoteError?: string | undefined;
  }> {
    const parsedRange = HubMetricsRangeSchema.safeParse(params.range ?? '24h');
    const range: HubMetricsRange = parsedRange.success ? parsedRange.data : '24h';
    const sourceId = params.sourceId?.trim() || undefined;

    let remoteBuckets: HubMetricsBucket[] = [];
    let remoteError: string | undefined;
    const auth = this.#resolveSignedBrokerAuth();
    if (auth) {
      try {
        const remote = await getBrokerMetrics({
          ...auth,
          range,
          ...(sourceId !== undefined ? { sourceId } : {}),
          fetchImpl: this.#fetchImpl,
          timeoutMs: 10_000,
        });
        remoteBuckets = remote.buckets;
      } catch (err) {
        remoteError = err instanceof Error ? err.message : String(err);
      }
    }

    const merged = this.metrics.mergeBuckets({ range, sourceId, remoteBuckets });
    return {
      ok: true,
      range,
      bucketMs: HUB_METRICS_BUCKET_MS,
      buckets: merged.buckets,
      ...(merged.liveBucket !== undefined ? { liveBucket: merged.liveBucket } : {}),
      ...(remoteError !== undefined ? { remoteError } : {}),
    };
  }

  async remoteRelayDisconnect(params: {
    readonly hostId: string;
    readonly connIdHex?: string | undefined;
    readonly reason?: string | undefined;
  }): Promise<Record<string, unknown>> {
    const auth = this.#requireSignedBrokerAuth();
    const res = await postRemoteRelayDisconnect({
      ...auth,
      hostId: params.hostId,
      ...(params.connIdHex !== undefined ? { connIdHex: params.connIdHex } : {}),
      ...(params.reason !== undefined ? { reason: params.reason } : {}),
      fetchImpl: this.#fetchImpl,
    });
    this.store.appendAudit({
      hostId: params.hostId,
      event: 'hub.remote_relay_disconnect',
      details: { connIdHex: params.connIdHex ?? null, reason: params.reason ?? null },
    });
    return res;
  }

  async remoteDeregisterHost(params: { readonly hostId: string }): Promise<Record<string, unknown>> {
    const auth = this.#requireSignedBrokerAuth();
    const res = await deleteRemoteHost({
      ...auth,
      hostId: params.hostId,
      fetchImpl: this.#fetchImpl,
    });
    this.store.appendAudit({
      hostId: params.hostId,
      event: 'hub.remote_deregister_host',
      details: {},
    });
    return res;
  }

  async remoteRemoveRevocation(params: {
    readonly targetId: string;
  }): Promise<Record<string, unknown>> {
    const auth = this.#requireSignedBrokerAuth();
    const res = await postRemoteRemoveRevocation({
      ...auth,
      targetId: params.targetId,
      fetchImpl: this.#fetchImpl,
    });
    this.store.appendAudit({
      hostId: params.targetId,
      event: 'hub.remote_remove_revocation',
      details: {},
    });
    return res;
  }

  async remotePruneSwarm(params: { readonly swarmId: string }): Promise<Record<string, unknown>> {
    const auth = this.#requireSignedBrokerAuth();
    const res = await postRemotePruneSwarm({
      ...auth,
      swarmId: params.swarmId,
      fetchImpl: this.#fetchImpl,
    });
    this.store.appendAudit({
      hostId: this.identity.hostId,
      event: 'hub.remote_prune_swarm',
      details: { swarmId: params.swarmId },
    });
    return res;
  }

  async getHeadscaleOverview(): Promise<HeadscaleOverview> {
    const auth = this.#resolveSignedBrokerAuth();
    if (!auth) {
      return {
        ok: false,
        configured: false,
        error: 'Not signed in to a configured AuthBroker (or attestation expired).',
      };
    }
    return getHeadscaleOverview({
      ...auth,
      fetchImpl: this.#fetchImpl,
      timeoutMs: 10_000,
    });
  }

  async headscaleNodeAction(params: {
    readonly nodeId: string;
    readonly action: 'expire' | 'delete';
  }): Promise<Record<string, unknown>> {
    const auth = this.#requireSignedBrokerAuth();
    const res = await postHeadscaleNodeAction({
      ...auth,
      nodeId: params.nodeId,
      action: params.action,
      fetchImpl: this.#fetchImpl,
    });
    this.store.appendAudit({
      hostId: this.identity.hostId,
      event: 'hub.headscale_node_action',
      details: { nodeId: params.nodeId, action: params.action },
    });
    return res;
  }

  async headscaleRouteAction(params: {
    readonly routeId: string;
    readonly action: 'enable' | 'disable';
  }): Promise<Record<string, unknown>> {
    const auth = this.#requireSignedBrokerAuth();
    const res = await postHeadscaleRouteAction({
      ...auth,
      routeId: params.routeId,
      action: params.action,
      fetchImpl: this.#fetchImpl,
    });
    this.store.appendAudit({
      hostId: this.identity.hostId,
      event: 'hub.headscale_route_action',
      details: { routeId: params.routeId, action: params.action },
    });
    return res;
  }

  async headscaleCreatePreauthKey(
    params: HeadscaleCreatePreauthKeyRequest,
  ): Promise<HeadscaleCreatePreauthKeyResponse> {
    const auth = this.#requireSignedBrokerAuth();
    const res = await postHeadscaleCreatePreauthKey({
      ...auth,
      ...params,
      fetchImpl: this.#fetchImpl,
    });
    this.store.appendAudit({
      hostId: this.identity.hostId,
      event: 'hub.headscale_create_preauth_key',
      details: {
        user: params.user,
        reusable: params.reusable === true,
        ephemeral: params.ephemeral === true,
      },
    });
    return res;
  }

  async headscaleExpirePreauthKey(
    params: HeadscaleExpirePreauthKeyRequest,
  ): Promise<Record<string, unknown>> {
    const auth = this.#requireSignedBrokerAuth();
    const res = await postHeadscaleExpirePreauthKey({
      ...auth,
      ...params,
      fetchImpl: this.#fetchImpl,
    });
    this.store.appendAudit({
      hostId: this.identity.hostId,
      event: 'hub.headscale_expire_preauth_key',
      details: { user: params.user },
    });
    return res;
  }

  async reconcileHostFirewall(
    params: LocalHubIpcMessages['hub/reconcileHostFirewall']['params'] = {},
  ): Promise<LocalHubIpcMessages['hub/reconcileHostFirewall']['result']> {
    const targetHostId = params.hostId?.trim() || this.identity.hostId;
    const rpcParams = {
      ...(params.dryRun !== undefined ? { dryRun: params.dryRun } : {}),
      ...(params.includeWireGuard !== undefined
        ? { includeWireGuard: params.includeWireGuard }
        : {}),
    };
    let res: ReconcileFirewallResponse;
    const rpc = await this.#invokeHostAdminRpc(targetHostId, 'host/reconcileFirewall', rpcParams, { timeoutMs: 90_000 });
    if (rpc.handled) {
      res = rpc.result;
      const existingDiag = this.#cachedHostDiagnostics.get(targetHostId);
      if (existingDiag) {
        this.#cachedHostDiagnostics.set(targetHostId, {
          ...existingDiag,
          firewallStatus: res.status,
        });
      }
    } else {
      const plat: HostPlatform =
        osPlatform() === 'win32' ? 'win32' : osPlatform() === 'darwin' ? 'darwin' : 'linux';
      res = {
        ok: false,
        changed: false,
        dryRun: Boolean(params.dryRun),
        addedRules: [],
        removedRules: [],
        status: {
          platform: plat,
          backend: 'unsupported',
          status: 'error',
          autoManageFirewall: false,
          elevated: false,
          rules: [],
          commandHint: 'antigravity-remote host firewall sync',
        },
        error: 'Co-located HostDaemon is not running; run `antigravity-remote host firewall sync` directly.',
      };
    }
    this.store.appendAudit({
      hostId: targetHostId,
      event: 'host.firewall_reconciled',
      details: {
        dryRun: res.dryRun,
        ok: res.ok,
        status: res.status.status,
        addedRules: res.addedRules,
        removedRules: res.removedRules,
      },
    });
    return {
      ...res,
      hostId: targetHostId,
    };
  }

  getMcpRuntimeStatus(): McpRuntimeStatus {
    this.updateEngine.clearReloadRequiredIfUpToDate({ emit: false });
    const updateStatus = this.updateEngine.getUpdateStatus();
    const updateCfg = this.updateEngine.getPublicConfig();
    const installedPluginVersion = this.updateEngine.getInstalledPluginVersion();
    const targetVersion = installedPluginVersion ?? this.hubVersion;
    const connectedClients = [...(this.#getConnectedClientsProvider?.() ?? [])];
    const staleClientCount = connectedClients.filter(
      (c) =>
        (c.kind === 'mcp_agent' || c.kind === 'mcp_app_ui') &&
        c.clientVersion !== undefined &&
        c.clientVersion !== targetVersion,
    ).length;

    const lsOrigins = new Set<string>();
    for (const target of this.#getLsTargetsProvider?.() ?? []) {
      const addr = target.lsAddress.trim();
      if (!addr || !target.csrfToken.trim()) continue;
      try {
        const u = new URL(addr.startsWith('http://') || addr.startsWith('https://') ? addr : `http://${addr}`);
        lsOrigins.add(u.origin);
      } catch {
        // ignore invalid origin
      }
    }
    const lastRefresh = this.updateEngine.getLastRefreshInfo();

    return {
      currentVersion: this.hubVersion,
      ...(installedPluginVersion !== undefined ? { installedPluginVersion } : {}),
      ...(updateStatus.latestVersion !== undefined ? { latestVersion: updateStatus.latestVersion } : {}),
      staleClientCount,
      reloadRequired: updateStatus.reloadRequired,
      autoRefreshMcp: updateCfg.autoRefreshMcp !== false,
      autoRestartOnStalePlugin: updateCfg.autoRestartOnStalePlugin !== false,
      lsBridgeCount: lsOrigins.size,
      ...(lastRefresh.lastRefreshAt !== undefined ? { lastRefreshAt: lastRefresh.lastRefreshAt } : {}),
      ...(lastRefresh.lastRefreshOk !== undefined ? { lastRefreshOk: lastRefresh.lastRefreshOk } : {}),
      ...(lastRefresh.lastRefreshMessage !== undefined
        ? { lastRefreshMessage: lastRefresh.lastRefreshMessage }
        : {}),
      connectedClients,
    };
  }
}

const DEFAULT_SWARM_WORKSTREAMS_IPC_BUDGET_BYTES = 2_500_000;

function trimPostText(text: string, maxChars: number): string {
  return text.length <= maxChars ? text : `${text.slice(0, maxChars)}…`;
}

function compactSwarmSnapshot(
  sw: SwarmWorkstreamSnapshot,
  maxLocalPosts: number,
  maxRemotePosts: number,
  maxTextChars: number,
): SwarmWorkstreamSnapshot {
  let nextLocal = sw.localBoardPosts;
  if (nextLocal) {
    if (maxLocalPosts <= 0) {
      nextLocal = undefined;
    } else {
      nextLocal = nextLocal.slice(-maxLocalPosts).map((p) =>
        p.text.length <= maxTextChars ? p : { ...p, text: trimPostText(p.text, maxTextChars) },
      );
    }
  }
  let nextDist = sw.distributedBoard;
  if (nextDist && nextDist.posts.length > 0) {
    const trimmed =
      maxRemotePosts <= 0
        ? []
        : nextDist.posts.slice(-maxRemotePosts).map((p) =>
            p.text.length <= maxTextChars ? p : { ...p, text: trimPostText(p.text, maxTextChars) },
          );
    nextDist = { ...nextDist, posts: trimmed };
  }
  const { localBoardPosts: _omitLocal, distributedBoard: _omitDist, ...rest } = sw;
  return {
    ...rest,
    ...(nextDist !== undefined ? { distributedBoard: nextDist } : {}),
    ...(nextLocal !== undefined && nextLocal.length > 0 ? { localBoardPosts: nextLocal } : {}),
  };
}

/**
 * Progressively compacts inline board post payloads so `hub/getSwarmWorkstreams` and
 * `hub/discoverSwarms` responses stay comfortably under the 4 MiB NDJSON IPC frame ceiling
 * even on workstations with dozens of historical local Antigravity swarms.
 */
export function fitSwarmWorkstreamsToIpcBudget(
  swarms: readonly SwarmWorkstreamSnapshot[],
  maxBytes: number = DEFAULT_SWARM_WORKSTREAMS_IPC_BUDGET_BYTES,
): SwarmWorkstreamSnapshot[] {
  const list = [...swarms];
  const measure = (items: readonly SwarmWorkstreamSnapshot[]): number =>
    Buffer.byteLength(JSON.stringify(items), 'utf8');

  if (list.length === 0 || measure(list) <= maxBytes) {
    return list;
  }

  // Pass 1: Keep up to 40 recent posts per swarm (matches UI feed window), capping text to 2 KiB
  const pass1 = list.map((sw) => compactSwarmSnapshot(sw, 40, 40, 2000));
  if (measure(pass1) <= maxBytes) return pass1;

  // Pass 2: Keep up to 20 posts on active swarms and 10 on the 15 most recently updated inactive swarms
  const recentInactiveIds = new Set(
    [...list]
      .filter((sw) => sw.activeWorkerCount === 0)
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
      .slice(0, 15)
      .map((sw) => sw.swarmId),
  );
  const pass2 = list.map((sw) => {
    if (sw.activeWorkerCount > 0) return compactSwarmSnapshot(sw, 20, 20, 512);
    if (recentInactiveIds.has(sw.swarmId)) return compactSwarmSnapshot(sw, 10, 10, 512);
    return compactSwarmSnapshot(sw, 0, 0, 256);
  });
  if (measure(pass2) <= maxBytes) return pass2;

  // Pass 3: Keep up to 5 tiny posts on active swarms only; drop inline posts on inactive swarms
  const pass3 = list.map((sw) =>
    sw.activeWorkerCount > 0
      ? compactSwarmSnapshot(sw, 5, 5, 256)
      : compactSwarmSnapshot(sw, 0, 0, 128),
  );
  if (measure(pass3) <= maxBytes) return pass3;

  // Pass 4: Strip all inline posts across swarms
  const pass4 = list.map((sw) => compactSwarmSnapshot(sw, 0, 0, 128));
  if (measure(pass4) <= maxBytes) return pass4;

  // Pass 5: Retain active swarms first, then most recently updated swarms within budget
  const prioritized = [...pass4].sort((a, b) => {
    if ((a.activeWorkerCount > 0) !== (b.activeWorkerCount > 0)) {
      return a.activeWorkerCount > 0 ? -1 : 1;
    }
    return b.updatedAt.localeCompare(a.updatedAt);
  });
  const kept: SwarmWorkstreamSnapshot[] = [];
  let runningBytes = 2; // "[]"
  for (const sw of prioritized) {
    const swBytes = Buffer.byteLength(JSON.stringify(sw), 'utf8') + (kept.length > 0 ? 1 : 0);
    if (runningBytes + swBytes > maxBytes) break;
    kept.push(sw);
    runningBytes += swBytes;
  }
  return kept;
}
