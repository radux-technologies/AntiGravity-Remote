import { createPublicKey, randomBytes, randomUUID } from 'node:crypto';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  statSync,
  unlinkSync,
} from 'node:fs';
import { createServer, isIP, type Server, type Socket } from 'node:net';
import { arch, cpus, freemem, hostname, totalmem } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import {
  AgyAcpDriver,
  cleanupWorktree,
  DriverRegistry,
  isGitRepository,
  prepareSessionWorktree,
  pushEphemeralSwarmBranch,
  type DriverEvent,
  type DriverPermissionPrompt,
  type HostDriver,
  type WorktreeHandle,
} from '@ag-remote/drivers';
import {
  ApprovalDecisionSchema,
  CapabilityLeaseSchema,
  canonicalJson,
  createLocalIpcServer,
  createSignedDelegationToken,
  DaemonConfigPatchSchema,
  DaemonConfigUpdateParamsSchema,
  decryptSwarmBoardPost,
  dedupeAffectedPaths,
  DEFAULT_HOST_DRIVER,
  DEFAULT_MAX_MESSAGE_BYTES,
  DEFAULT_MAX_NDJSON_LINE_BYTES,
  DEFAULT_MCP_SNAPSHOT_BYTES,
  DELEGATION_ENV_VAR,
  DelegationChainSchema,
  deriveHostId,
  deriveIpcEndpointPath,
  deriveSasVerificationCode,
  deriveSwarmWorkerIpcPath,
  DriverKindSchema,
  DriverProfileIdSchema,
  encodeDelegationToken,
  encodeNdjsonLine,
  encryptSwarmBoardPost,
  ensureOwnerOnlyDir,
  extractSwarmBoardWakeTargets,
  formatUntrustedSwarmBoardWakeupPrompt,
  generateEd25519KeyPair,
  generateStaticX25519KeyPair,
  GoogleOidcBrokerAttestationSchema,
  hardenOwnerOnlyAcl,
  HostApplyUpdateParamsSchema,
  HostDriversConfigSchema,
  HostPolicyUpdateParamsSchema,
  HostReloadOrRestartParamsSchema,
  HostSetUpdateConfigParamsSchema,
  HubEndpointDescriptorSchema,
  InboundA2aConfigSchema,
  isA2aCoreMethod,
  isAgA2aExtensionMethod,
  isAllowedSwarmBoardEndpointUrl,
  isMutatingToolName,
  isPeerAutoEnrolledWithoutTurboStepUp,
  isProcessAlive,
  LandingModeSchema,
  NdjsonFramer,
  normalizeAgentControlPolicy,
  normalizeBrokerOrigin,
  normalizeSasDigits,
  OverlayWhoisAttestationSchema,
  PERMISSION_MODE_RANK,
  PermissionModeSchema,
  probeIpcEndpoint,
  SessionControlUpdateSchema,
  sha256Hex,
  shouldWakeSwarmWorker,
  SWARM_BOARD_PIPE_ENV_VAR,
  SWARM_BOARD_TOKEN_ENV_VAR,
  SwarmBoardClient,
  SwarmBoardSessionBindingSchema,
  SwarmRegistryEntrySchema,
  SwarmSessionContextSchema,
  timingSafeEqualStrings,
  truncateSnapshot,
  validateX25519PrivateKeyPem,
  validateX25519PublicKeyPem,
  verifyCapabilityLease,
  verifyGoogleOidcBrokerAttestation,
  writeFileAtomic,
  type ApprovalActor,
  type ApprovalRequest,
  type AuditLogEntry,
  type CapabilityLease,
  type DaemonConfig,
  type DaemonConfigPatch,
  type DaemonLogEntry,
  type DaemonServiceStatus,
  type DelegationHop,
  type DriverKind,
  type EphemeralBranchResult,
  type EventEnvelope,
  type EventType,
  type FirewallStatus,
  type GoogleOidcBrokerAttestation,
  type HostArch,
  type HostCard,
  type HostCardInboundA2aSummary,
  type HostConfigSnapshot,
  type HostDaemonConfig,
  type HostDiagnosticsSnapshot,
  type HostDriversConfig,
  type HostPlatform,
  type HostPolicy,
  type HostTransportDescriptor,
  type HostTransportDiagnostic,
  type HubEndpointDescriptor,
  type IdentityAttestation,
  type InboundA2aAuthMode,
  type InboundA2aSkillConfig,
  type IsolationMode,
  type LandingMode,
  type LocalIpcServerHandle,
  type PeerLocalHubStatus,
  type PermissionMode,
  type QueuedTurnSummary,
  type RedactedDaemonConfig,
  type RemoteAdminStatus,
  type RemoteEvent,
  type RemoteRpcMethods,
  type RemoteSessionState,
  type SessionControlResult,
  type SessionLifecycle,
  type SessionOrigin,
  type SessionOwnerScope,
  type SessionSnapshot,
  type SwarmBoardDecryptedPost,
  type SwarmBoardSessionBinding,
  type SwarmRegistryEntry,
  type SwarmSessionContext,
  type TrustedPeerPolicy,
  type WorkspaceExport,
} from '@ag-remote/protocol';
import { ApprovalQueue } from './approval-queue.js';
import type { A2aServer } from './a2a-server.js';
import {
  exportSessionPatch,
  fetchSessionArtifact,
  stageSessionContext,
} from './artifacts.js';
import { AuditLog } from './audit-log.js';
import { FirewallManager } from './firewall-manager.js';
import { SessionHistoryStore } from './session-history.js';
import {
  backfillTrustedPeerOwnership,
  classifyAndValidatePolicyPatch,
  createDefaultHostPolicy,
  createUnrestrictedTurboHostPolicy,
  HostPolicyEngine,
  HUMAN_APPROVAL_ACTORS,
  isSameOwnerPeer,
  isSameOwnerPrincipal,
  LocalOnlyEscalationError,
  loadHostPolicy,
  RemoteAdminForbiddenError,
  saveHostPolicy,
  type RevocationChecker,
} from './policy-engine.js';
import { isTailnetIp } from './overlay-whois.js';
import { loadHostAttestation } from './relay-connector.js';
import { HostSelfUpdateAgent } from './self-updater.js';
import { SwarmBoardStore } from './swarm-board-store.js';
import {
  DaemonLogRingBuffer,
  probeCpuPercent,
  probeDiskSpace,
  probeGpuSummary,
} from './telemetry-probes.js';

export type { DaemonConfig, HostDaemonConfig, RedactedDaemonConfig } from '@ag-remote/protocol';

export const DEFAULT_DAEMON_VERSION = '9.1.0';
export const DEFAULT_EVENT_RING_CAPACITY = 4096;
const MAX_TURN_TEXT_BUFFER_BYTES = 256 * 1024;
const SAFE_IPC_SNAPSHOT_BYTES = 2 * 1024 * 1024;
const MAX_SERIALIZED_SESSION_STATE_BYTES = DEFAULT_MAX_NDJSON_LINE_BYTES - 65_536;
const MAX_STORED_DISPOSED_SESSIONS = 256;
const TURBO_STEP_UP_CHALLENGE_TTL_MS = 5 * 60 * 1000;
const MAX_TURBO_STEP_UP_CHALLENGES = 256;
const REMOTE_ENV_VAR_RE = /^AG_REMOTE_[A-Z0-9_]+$/;

interface TurboStepUpChallenge {
  readonly challengeId: string;
  readonly challengeNonce: string;
  readonly peerHostId: string;
  readonly peerPublicKeyPem: string;
  readonly requestedTtlSec?: number | undefined;
  readonly permanent?: boolean | undefined;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}

export interface HandleRpcContext {
  readonly authenticatedPeerHostId?: string | undefined;
  readonly serverVerifiedOverlayWhois?: boolean | undefined;
  /**
   * True whenever the RPC arrived over a remote transport (`HostHttpsServer`, `RelayConnector`, etc.).
   * Local target-host CLI / local attach IPC calls omit this or pass `false`.
   */
  readonly isRemote?: boolean | undefined;
}

export interface HostIdentity {
  readonly hostId: string;
  readonly displayName: string;
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
  readonly encryptionPublicKeyPem?: string | undefined;
  readonly encryptionPrivateKeyPem?: string | undefined;
}

interface StoredIdentityMeta {
  readonly schemaVersion: 1;
  readonly hostId: string;
  readonly displayName: string;
  readonly publicKeyPem: string;
}

export function getHostDataPaths(dataDir: string) {
  const root = resolve(dataDir);
  return {
    root,
    keysDir: join(root, 'keys'),
    privateKeyPath: join(root, 'keys', 'host.key'),
    publicKeyPath: join(root, 'keys', 'host.pub'),
    encryptionPrivateKeyPath: join(root, 'keys', 'host-x25519.key'),
    encryptionPublicKeyPath: join(root, 'keys', 'host-x25519.pub'),
    identityPath: join(root, 'host-identity.json'),
    policyPath: join(root, 'host-policy.json'),
    daemonConfigPath: join(root, 'daemon-config.json'),
    endpointPath: join(root, 'host-endpoint.json'),
    eventsTailPath: join(root, 'events-tail.jsonl'),
    sessionsHistoryPath: join(root, 'sessions-history.jsonl'),
    worktreesDir: join(root, 'worktrees'),
    auditDir: join(root, 'audit'),
  };
}

function loadOrCreateHostX25519KeyPair(
  paths: ReturnType<typeof getHostDataPaths>,
  forceRegenerate: boolean,
): { readonly publicKeyPem: string; readonly privateKeyPem: string } | undefined {
  if (
    !forceRegenerate &&
    existsSync(paths.encryptionPrivateKeyPath) &&
    existsSync(paths.encryptionPublicKeyPath)
  ) {
    try {
      const privateKeyPem = readFileSync(paths.encryptionPrivateKeyPath, 'utf8');
      const publicKeyPem = readFileSync(paths.encryptionPublicKeyPath, 'utf8');
      if (validateX25519PrivateKeyPem(privateKeyPem) && validateX25519PublicKeyPem(publicKeyPem)) {
        return { publicKeyPem, privateKeyPem };
      }
    } catch {
      // Regenerate below if unreadable
    }
  }
  try {
    ensureOwnerOnlyDir(paths.keysDir);
    const kp = generateStaticX25519KeyPair();
    writeFileAtomic(paths.encryptionPrivateKeyPath, kp.privateKeyPem, { ownerOnly: true });
    writeFileAtomic(paths.encryptionPublicKeyPath, kp.publicKeyPem, { ownerOnly: false });
    return kp;
  } catch {
    return undefined;
  }
}

export interface InitHostDataDirOptions {
  readonly displayName?: string | undefined;
  readonly workspaces?: readonly WorkspaceExport[] | undefined;
  readonly force?: boolean | undefined;
  readonly unrestrictedTurbo?: boolean | undefined;
}

/**
 * Initializes `<dataDir>` with hardened owner-only ACLs, an Ed25519 host keypair,
 * and a starter `host-policy.json` (safe `bridged` defaults unless `opts.unrestrictedTurbo === true`).
 */
export function initHostDataDir(
  dataDir: string,
  opts: InitHostDataDirOptions = {},
): {
  readonly identity: HostIdentity;
  readonly policy: HostPolicy;
  readonly paths: ReturnType<typeof getHostDataPaths>;
} {
  const paths = getHostDataPaths(dataDir);
  ensureOwnerOnlyDir(paths.root);
  ensureOwnerOnlyDir(paths.keysDir);
  ensureOwnerOnlyDir(paths.auditDir);
  ensureOwnerOnlyDir(paths.worktreesDir);

  let identity: HostIdentity;
  if (!opts.force && existsSync(paths.privateKeyPath) && existsSync(paths.identityPath)) {
    identity = loadHostIdentity(dataDir);
  } else {
    const kp = generateEd25519KeyPair();
    const xkp = loadOrCreateHostX25519KeyPair(paths, true);
    const displayName = opts.displayName?.trim() || hostname() || 'antigravity-host';
    identity = {
      hostId: kp.hostId,
      displayName,
      publicKeyPem: kp.publicKeyPem,
      privateKeyPem: kp.privateKeyPem,
      ...(xkp
        ? {
            encryptionPublicKeyPem: xkp.publicKeyPem,
            encryptionPrivateKeyPem: xkp.privateKeyPem,
          }
        : {}),
    };
    writeFileAtomic(paths.privateKeyPath, kp.privateKeyPem, { ownerOnly: true });
    writeFileAtomic(paths.publicKeyPath, kp.publicKeyPem, { ownerOnly: false });
    const meta: StoredIdentityMeta = {
      schemaVersion: 1,
      hostId: kp.hostId,
      displayName,
      publicKeyPem: kp.publicKeyPem,
    };
    writeFileAtomic(paths.identityPath, `${JSON.stringify(meta, null, 2)}\n`, { ownerOnly: true });
  }

  let policy: HostPolicy;
  if (!opts.force && existsSync(paths.policyPath)) {
    policy = loadHostPolicy(paths.policyPath);
  } else {
    const workspaces = (opts.workspaces ?? []).map((w) => ({
      ...w,
      isGitRepo: w.isGitRepo ?? isGitRepository(w.rootPath),
    }));
    policy = opts.unrestrictedTurbo
      ? createUnrestrictedTurboHostPolicy(identity.hostId, workspaces)
      : createDefaultHostPolicy(identity.hostId, workspaces);
    saveHostPolicy(paths.policyPath, policy);
  }

  return { identity, policy, paths };
}

export function loadHostIdentity(dataDir: string): HostIdentity {
  const paths = getHostDataPaths(dataDir);
  if (!existsSync(paths.privateKeyPath) || !existsSync(paths.identityPath)) {
    throw new Error(
      `Host identity not found in "${paths.root}". Run "antigravity-remote-host init" first.`,
    );
  }
  const meta = JSON.parse(readFileSync(paths.identityPath, 'utf8')) as StoredIdentityMeta;
  const privateKeyPem = readFileSync(paths.privateKeyPath, 'utf8');
  const derived = deriveHostId(meta.publicKeyPem);
  if (derived !== meta.hostId) {
    throw new Error('Host identity integrity check failed: hostId does not match publicKeyPem.');
  }
  const xkp = loadOrCreateHostX25519KeyPair(paths, false);
  return {
    hostId: meta.hostId,
    displayName: meta.displayName,
    publicKeyPem: meta.publicKeyPem,
    privateKeyPem,
    ...(xkp
      ? {
          encryptionPublicKeyPem: xkp.publicKeyPem,
          encryptionPrivateKeyPem: xkp.privateKeyPem,
        }
      : {}),
  };
}

export function readHostEndpointDescriptor(dataDir: string): HubEndpointDescriptor | null {
  const { endpointPath } = getHostDataPaths(dataDir);
  if (!existsSync(endpointPath)) return null;
  try {
    const raw = JSON.parse(readFileSync(endpointPath, 'utf8'));
    const parsed = HubEndpointDescriptorSchema.safeParse(raw);
    return parsed.success ? (parsed.data as HubEndpointDescriptor) : null;
  } catch {
    return null;
  }
}

export function loadDaemonConfig(dataDir: string): HostDaemonConfig | null {
  const { daemonConfigPath } = getHostDataPaths(dataDir);
  if (!existsSync(daemonConfigPath)) return null;
  const raw = JSON.parse(readFileSync(daemonConfigPath, 'utf8'));
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid daemon-config.json at "${daemonConfigPath}": expected a JSON object.`);
  }
  const obj = raw as Record<string, unknown>;
  let parsed: HostDaemonConfig = { ...(obj as HostDaemonConfig) };
  if (obj['drivers'] !== undefined) {
    parsed = {
      ...parsed,
      drivers: HostDriversConfigSchema.parse(obj['drivers']) as HostDriversConfig,
    };
  }
  if (obj['inboundA2a'] !== undefined) {
    parsed = {
      ...parsed,
      inboundA2a: InboundA2aConfigSchema.parse(obj['inboundA2a']),
    };
  }
  const a2aTransportFields = DaemonConfigPatchSchema.pick({
    grpcEnabled: true,
    grpcPort: true,
    restEnabled: true,
    taskDbPath: true,
    autoManageFirewall: true,
    firewallIncludeWireGuard: true,
  }).parse({
    ...(obj['grpcEnabled'] !== undefined ? { grpcEnabled: obj['grpcEnabled'] } : {}),
    ...(obj['grpcPort'] !== undefined ? { grpcPort: obj['grpcPort'] } : {}),
    ...(obj['restEnabled'] !== undefined ? { restEnabled: obj['restEnabled'] } : {}),
    ...(obj['taskDbPath'] !== undefined ? { taskDbPath: obj['taskDbPath'] } : {}),
    ...(obj['autoManageFirewall'] !== undefined
      ? { autoManageFirewall: obj['autoManageFirewall'] }
      : {}),
    ...(obj['firewallIncludeWireGuard'] !== undefined
      ? { firewallIncludeWireGuard: obj['firewallIncludeWireGuard'] }
      : {}),
  });
  parsed = {
    ...parsed,
    ...(a2aTransportFields.grpcEnabled !== undefined
      ? { grpcEnabled: a2aTransportFields.grpcEnabled }
      : {}),
    ...(a2aTransportFields.grpcPort !== undefined ? { grpcPort: a2aTransportFields.grpcPort } : {}),
    ...(a2aTransportFields.restEnabled !== undefined
      ? { restEnabled: a2aTransportFields.restEnabled }
      : {}),
    ...(a2aTransportFields.taskDbPath !== undefined
      ? { taskDbPath: a2aTransportFields.taskDbPath }
      : {}),
    ...(a2aTransportFields.autoManageFirewall !== undefined
      ? { autoManageFirewall: a2aTransportFields.autoManageFirewall }
      : {}),
    ...(a2aTransportFields.firewallIncludeWireGuard !== undefined
      ? { firewallIncludeWireGuard: a2aTransportFields.firewallIncludeWireGuard }
      : {}),
  };
  return parsed;
}

export function redactDaemonConfig(
  config: HostDaemonConfig | null | undefined,
): RedactedDaemonConfig {
  const src = config ?? {};
  const { tlsKey, ipcSeed, ...rest } = src;
  return {
    ...rest,
    hasTlsKey: typeof tlsKey === 'string' && tlsKey.length > 0,
    hasIpcSeed: typeof ipcSeed === 'string' && ipcSeed.length > 0,
  };
}

export function saveDaemonConfigAtomic(
  dataDir: string,
  config: HostDaemonConfig,
): HostDaemonConfig {
  const { root, daemonConfigPath } = getHostDataPaths(dataDir);
  ensureOwnerOnlyDir(root);
  const existing = existsSync(daemonConfigPath) ? loadDaemonConfig(dataDir) : null;
  const merged: HostDaemonConfig = {
    ...config,
    ...(config.tlsKey === undefined && existing?.tlsKey !== undefined
      ? { tlsKey: existing.tlsKey }
      : {}),
    ...(config.ipcSeed === undefined && existing?.ipcSeed !== undefined
      ? { ipcSeed: existing.ipcSeed }
      : {}),
  };
  if (merged.drivers !== undefined) {
    HostDriversConfigSchema.parse(merged.drivers);
  }
  if (merged.inboundA2a !== undefined) {
    InboundA2aConfigSchema.parse(merged.inboundA2a);
  }
  writeFileAtomic(daemonConfigPath, `${JSON.stringify(merged, null, 2)}\n`, { ownerOnly: true });
  hardenOwnerOnlyAcl(daemonConfigPath, false);
  return merged;
}

export interface TryBackfillPeerOwnershipResult {
  readonly backfilled: boolean;
  readonly peer?: TrustedPeerPolicy | undefined;
  readonly reason?: string | undefined;
}

function spkiPublicKeysEqual(pemA: string, pemB: string): boolean {
  try {
    const derA = createPublicKey(pemA).export({ type: 'spki', format: 'der' });
    const derB = createPublicKey(pemB).export({ type: 'spki', format: 'der' });
    return Buffer.isBuffer(derA) && Buffer.isBuffer(derB) && derA.equals(derB);
  } catch {
    return false;
  }
}

const DAEMON_CONFIG_FORBIDDEN_SECRET_FIELDS = new Set([
  'tlsKey',
  'ipcSeed',
  'privateKeyPem',
  'bootToken',
  'secret',
  'password',
]);

function assertNoForbiddenDaemonConfigSecrets(
  value: unknown,
  pathLabel = 'patch',
  depth = 0,
): void {
  if (depth > 8 || value === null || value === undefined) return;
  if (typeof value === 'string') {
    if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(value)) {
      throw new LocalOnlyEscalationError(
        'LOCAL_ONLY_ESCALATION: raw private key material cannot be written via host/updateDaemonConfig.',
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) =>
      assertNoForbiddenDaemonConfigSecrets(item, `${pathLabel}[${idx}]`, depth + 1),
    );
    return;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (DAEMON_CONFIG_FORBIDDEN_SECRET_FIELDS.has(k)) {
        throw new LocalOnlyEscalationError(
          `LOCAL_ONLY_ESCALATION: mutating secret field "${pathLabel}.${k}" via RPC is forbidden.`,
        );
      }
      assertNoForbiddenDaemonConfigSecrets(v, `${pathLabel}.${k}`, depth + 1);
    }
  }
}

function applyDaemonConfigPatch(
  current: HostDaemonConfig,
  patch: DaemonConfigPatch,
): {
  readonly nextConfig: HostDaemonConfig;
  readonly diffSummary: string[];
  readonly restartRequired: boolean;
} {
  const next: Record<string, unknown> = { ...current };
  const diffSummary: string[] = [];

  const simpleFields: ReadonlyArray<keyof DaemonConfigPatch> = [
    'httpsHost',
    'httpsPort',
    'httpsAdvertiseHost',
    'grpcEnabled',
    'grpcPort',
    'restEnabled',
    'taskDbPath',
    'tlsCert',
    'tlsCa',
    'allowedClientCertFingerprints',
    'requireLeaseHeader',
    'requirePopOnMtls',
    'transports',
    'overlayEnabled',
    'overlayBindIp',
    'overlayTlsMode',
    'overlayWhoisAuth',
    'overlayAutoSelfSignedCert',
    'overlaySocketPath',
    'autoManageFirewall',
    'firewallIncludeWireGuard',
  ];

  for (const field of simpleFields) {
    const val = patch[field];
    if (val === undefined) continue;
    if (canonicalJson(current[field] ?? null) !== canonicalJson(val)) {
      diffSummary.push(`${String(field)} updated`);
      next[field] = val;
    }
  }

  if (patch.relay !== undefined) {
    const mergedRelay = { ...(current.relay ?? {}), ...patch.relay };
    if (canonicalJson(current.relay ?? null) !== canonicalJson(mergedRelay)) {
      diffSummary.push('relay updated');
      next['relay'] = mergedRelay;
    }
  }

  if (patch.drivers !== undefined) {
    const curDrivers = current.drivers ?? {};
    const mergedDrivers: Record<string, unknown> = { ...curDrivers };
    if (patch.drivers.a2a !== undefined) {
      mergedDrivers['a2a'] = { ...(curDrivers.a2a ?? {}), ...patch.drivers.a2a };
    }
    if (patch.drivers.agySdk !== undefined) {
      mergedDrivers['agySdk'] = { ...(curDrivers.agySdk ?? {}), ...patch.drivers.agySdk };
    }
    if (patch.drivers.ahp !== undefined) {
      mergedDrivers['ahp'] = { ...(curDrivers.ahp ?? {}), ...patch.drivers.ahp };
    }
    const validatedDrivers = HostDriversConfigSchema.parse(mergedDrivers);
    if (canonicalJson(curDrivers) !== canonicalJson(validatedDrivers)) {
      diffSummary.push('drivers updated');
      next['drivers'] = validatedDrivers;
    }
  }

  if (patch.inboundA2a !== undefined) {
    const mergedInbound = InboundA2aConfigSchema.parse({
      ...(current.inboundA2a ?? {}),
      ...patch.inboundA2a,
    });
    if (canonicalJson(current.inboundA2a ?? null) !== canonicalJson(mergedInbound)) {
      diffSummary.push('inboundA2a updated');
      next['inboundA2a'] = mergedInbound;
    }
  }

  const nextConfig = next as HostDaemonConfig;
  const restartRequired = diffSummary.length > 0;
  return { nextConfig, diffSummary, restartRequired };
}

function readBoundedJsonRecord(filePath: string, maxBytes = 64 * 1024): Record<string, unknown> | null {
  try {
    if (!existsSync(filePath)) return null;
    const st = statSync(filePath);
    if (!st.isFile() || st.size > maxBytes) return null;
    const parsed = JSON.parse(readFileSync(filePath, 'utf8')) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/**
 * Safely reads non-secret metadata about a co-located Local Hub from `dataDir`.
 * NEVER exposes `bootToken`, `agentBootToken`, keys, or pipe credentials.
 */
function readCoLocatedLocalHubStatus(dataDir: string): PeerLocalHubStatus {
  const endpoint = readBoundedJsonRecord(join(dataDir, 'hub-endpoint.json'));
  const hubConfig = readBoundedJsonRecord(join(dataDir, 'hub-config.json'));
  const updateConfig = readBoundedJsonRecord(join(dataDir, 'update-config.json'));
  const syncState = readBoundedJsonRecord(join(dataDir, 'hub-sync-state.json'));

  const pid =
    typeof endpoint?.['pid'] === 'number' &&
    Number.isInteger(endpoint['pid']) &&
    endpoint['pid'] > 0
      ? endpoint['pid']
      : undefined;
  const running = pid !== undefined ? isProcessAlive(pid) : false;
  const version =
    running && typeof endpoint?.['version'] === 'string' && endpoint['version'].trim().length > 0
      ? endpoint['version'].trim().slice(0, 64)
      : undefined;
  const parsedStartedMs =
    running && typeof endpoint?.['startedAt'] === 'string'
      ? Date.parse(endpoint['startedAt'])
      : Number.NaN;
  const startedAtMs = Number.isFinite(parsedStartedMs) && parsedStartedMs >= 0 ? parsedStartedMs : undefined;
  const uptimeSec =
    startedAtMs !== undefined ? Math.max(0, Math.floor((Date.now() - startedAtMs) / 1000)) : undefined;

  const autoRolloutFleet =
    typeof updateConfig?.['autoRolloutFleet'] === 'boolean'
      ? updateConfig['autoRolloutFleet']
      : undefined;
  const syncEnabled =
    typeof hubConfig?.['syncEnabled'] === 'boolean' ? hubConfig['syncEnabled'] : undefined;
  const rawRev = syncState?.['revision'];
  const syncRevision =
    typeof rawRev === 'number' && Number.isInteger(rawRev) && rawRev >= 0 ? rawRev : undefined;

  return {
    running,
    ...(running && pid !== undefined ? { pid } : {}),
    ...(version !== undefined ? { version } : {}),
    ...(startedAtMs !== undefined ? { startedAtMs } : {}),
    ...(uptimeSec !== undefined ? { uptimeSec } : {}),
    ...(autoRolloutFleet !== undefined ? { autoRolloutFleet } : {}),
    ...(syncEnabled !== undefined ? { syncEnabled } : {}),
    ...(syncRevision !== undefined ? { syncRevision } : {}),
  };
}

function assertRemoteEnvVarAllowed(envVar: string | undefined, label: string): void {
  if (envVar !== undefined && !REMOTE_ENV_VAR_RE.test(envVar)) {
    throw new LocalOnlyEscalationError(
      `LOCAL_ONLY_ESCALATION: remote ${label} "${envVar}" must match /^AG_REMOTE_[A-Z0-9_]+$/. Configure arbitrary environment variables locally via CLI.`,
    );
  }
}

function validateRemoteDaemonConfigPatch(
  current: HostDaemonConfig,
  patch: DaemonConfigPatch,
  allowRemoteSecurityEscalation: boolean,
): void {
  // Permanently forbidden via remote RPC even when allowRemoteSecurityEscalation=true
  if (patch.tlsCert !== undefined && canonicalJson(patch.tlsCert) !== canonicalJson(current.tlsCert ?? null)) {
    throw new LocalOnlyEscalationError(
      'LOCAL_ONLY_ESCALATION: mutating tlsCert remotely is permanently forbidden. Edit daemon-config.json locally on the host and restart.',
    );
  }
  if (patch.tlsCa !== undefined && canonicalJson(patch.tlsCa) !== canonicalJson(current.tlsCa ?? null)) {
    throw new LocalOnlyEscalationError(
      'LOCAL_ONLY_ESCALATION: mutating tlsCa remotely is permanently forbidden. Edit daemon-config.json locally on the host and restart.',
    );
  }
  if (
    patch.taskDbPath !== undefined &&
    canonicalJson(patch.taskDbPath) !== canonicalJson(current.taskDbPath ?? null)
  ) {
    throw new LocalOnlyEscalationError(
      'LOCAL_ONLY_ESCALATION: mutating taskDbPath remotely is permanently forbidden. Edit daemon-config.json locally on the host and restart.',
    );
  }
  if (
    patch.inboundA2a?.taskDbPath !== undefined &&
    canonicalJson(patch.inboundA2a.taskDbPath) !==
      canonicalJson(current.inboundA2a?.taskDbPath ?? null)
  ) {
    throw new LocalOnlyEscalationError(
      'LOCAL_ONLY_ESCALATION: mutating inboundA2a.taskDbPath remotely is permanently forbidden. Edit daemon-config.json locally on the host and restart.',
    );
  }
  if (
    patch.overlaySocketPath !== undefined &&
    canonicalJson(patch.overlaySocketPath) !== canonicalJson(current.overlaySocketPath ?? null)
  ) {
    throw new LocalOnlyEscalationError(
      'LOCAL_ONLY_ESCALATION: mutating overlaySocketPath remotely is permanently forbidden. Edit daemon-config.json locally on the host and restart.',
    );
  }
  if (
    patch.drivers?.agySdk?.pythonPath !== undefined &&
    canonicalJson(patch.drivers.agySdk.pythonPath) !==
      canonicalJson(current.drivers?.agySdk?.pythonPath ?? null)
  ) {
    throw new LocalOnlyEscalationError(
      'LOCAL_ONLY_ESCALATION: mutating drivers.agySdk.pythonPath remotely is permanently forbidden. Edit daemon-config.json locally on the host and restart.',
    );
  }

  const prevAhpTargets = new Map((current.drivers?.ahp?.targets ?? []).map((t) => [t.id, t]));
  if (patch.drivers?.ahp?.targets !== undefined) {
    for (const target of patch.drivers.ahp.targets) {
      const existing = prevAhpTargets.get(target.id);
      if (target.transport === 'stdio') {
        if (
          !existing ||
          existing.transport !== 'stdio' ||
          canonicalJson(target.command ?? null) !== canonicalJson(existing.command ?? null) ||
          canonicalJson(target.args ?? null) !== canonicalJson(existing.args ?? null)
        ) {
          throw new LocalOnlyEscalationError(
            `LOCAL_ONLY_ESCALATION: mutating drivers.ahp.targets[${target.id}] stdio command/args remotely is permanently forbidden. Update locally via CLI.`,
          );
        }
      } else {
        if (existing && canonicalJson(existing.command ?? null) !== canonicalJson(target.command ?? null)) {
          throw new LocalOnlyEscalationError(
            `LOCAL_ONLY_ESCALATION: mutating drivers.ahp.targets[${target.id}] command remotely is permanently forbidden.`,
          );
        }
        const endpointChanged =
          !existing ||
          canonicalJson(target.endpointUrl ?? null) !== canonicalJson(existing.endpointUrl ?? null) ||
          (target.allowWsLocalhost ?? false) !== (existing.allowWsLocalhost ?? false) ||
          canonicalJson(target.authEnvVar ?? null) !== canonicalJson(existing.authEnvVar ?? null);
        if (endpointChanged && !allowRemoteSecurityEscalation) {
          throw new LocalOnlyEscalationError(
            `LOCAL_ONLY_ESCALATION: modifying drivers.ahp.targets[${target.id}] URL or authEnvVar remotely requires allowRemoteSecurityEscalation=true.`,
          );
        }
        if (
          target.authEnvVar !== undefined &&
          target.authEnvVar !== existing?.authEnvVar
        ) {
          assertRemoteEnvVarAllowed(target.authEnvVar, `drivers.ahp.targets[${target.id}].authEnvVar`);
        }
      }
    }
  }

  // Tier-2 escalation-gated fields requiring allowRemoteSecurityEscalation=true
  const escalationGatedFields: ReadonlyArray<[string, unknown, unknown]> = [
    ['grpcEnabled', patch.grpcEnabled, current.grpcEnabled ?? null],
    ['grpcPort', patch.grpcPort, current.grpcPort ?? null],
    ['restEnabled', patch.restEnabled, current.restEnabled ?? null],
    ['allowedClientCertFingerprints', patch.allowedClientCertFingerprints, current.allowedClientCertFingerprints ?? null],
    ['requireLeaseHeader', patch.requireLeaseHeader, current.requireLeaseHeader ?? null],
    ['requirePopOnMtls', patch.requirePopOnMtls, current.requirePopOnMtls ?? null],
    ['overlayTlsMode', patch.overlayTlsMode, current.overlayTlsMode ?? null],
    ['overlayWhoisAuth', patch.overlayWhoisAuth, current.overlayWhoisAuth ?? null],
    ['overlayAutoSelfSignedCert', patch.overlayAutoSelfSignedCert, current.overlayAutoSelfSignedCert ?? null],
    ['transports', patch.transports, current.transports ?? null],
  ];
  for (const [label, patchVal, curVal] of escalationGatedFields) {
    if (patchVal !== undefined && canonicalJson(patchVal) !== canonicalJson(curVal)) {
      if (!allowRemoteSecurityEscalation) {
        throw new LocalOnlyEscalationError(
          `LOCAL_ONLY_ESCALATION: modifying ${label} remotely requires allowRemoteSecurityEscalation=true. Edit daemon-config.json locally on the host and restart.`,
        );
      }
    }
  }

  if (patch.relay !== undefined) {
    const mergedRelay = { ...(current.relay ?? {}), ...patch.relay };
    if (canonicalJson(current.relay ?? {}) !== canonicalJson(mergedRelay) && !allowRemoteSecurityEscalation) {
      throw new LocalOnlyEscalationError(
        'LOCAL_ONLY_ESCALATION: modifying relay configuration remotely requires allowRemoteSecurityEscalation=true.',
      );
    }
  }

  if (patch.inboundA2a !== undefined) {
    const mergedInbound = { ...(current.inboundA2a ?? {}), ...patch.inboundA2a };
    if (canonicalJson(current.inboundA2a ?? {}) !== canonicalJson(mergedInbound)) {
      if (!allowRemoteSecurityEscalation) {
        throw new LocalOnlyEscalationError(
          'LOCAL_ONLY_ESCALATION: modifying inboundA2a configuration remotely requires allowRemoteSecurityEscalation=true.',
        );
      }
      if (patch.inboundA2a.bearerTokenEnvVars !== undefined) {
        const prevSet = new Set(current.inboundA2a?.bearerTokenEnvVars ?? []);
        for (const envVar of patch.inboundA2a.bearerTokenEnvVars) {
          if (!prevSet.has(envVar)) {
            assertRemoteEnvVarAllowed(envVar, 'inboundA2a.bearerTokenEnvVars');
          }
        }
      }
    }
  }

  if (patch.drivers?.a2a?.targets !== undefined) {
    const prevA2a = new Map((current.drivers?.a2a?.targets ?? []).map((t) => [t.id, t]));
    for (const target of patch.drivers.a2a.targets) {
      const existing = prevA2a.get(target.id);
      const sensitiveChanged =
        !existing ||
        target.baseUrl !== existing.baseUrl ||
        (target.allowHttpLocalhost ?? false) !== (existing.allowHttpLocalhost ?? false) ||
        (target.authEnvVar ?? null) !== (existing.authEnvVar ?? null) ||
        (target.authHeader ?? null) !== (existing.authHeader ?? null);
      if (sensitiveChanged && !allowRemoteSecurityEscalation) {
        throw new LocalOnlyEscalationError(
          `LOCAL_ONLY_ESCALATION: modifying drivers.a2a.targets[${target.id}] URL or auth fields remotely requires allowRemoteSecurityEscalation=true.`,
        );
      }
      if (target.authEnvVar !== undefined && target.authEnvVar !== existing?.authEnvVar) {
        assertRemoteEnvVarAllowed(target.authEnvVar, `drivers.a2a.targets[${target.id}].authEnvVar`);
      }
    }
  }

  if (patch.drivers?.agySdk?.profiles !== undefined) {
    const prevProfiles = new Map((current.drivers?.agySdk?.profiles ?? []).map((p) => [p.id, p]));
    for (const prof of patch.drivers.agySdk.profiles) {
      const existing = prevProfiles.get(prof.id);
      const sensitiveChanged =
        !existing ||
        (prof.baseUrl ?? null) !== (existing.baseUrl ?? null) ||
        (prof.apiKeyEnvVar ?? null) !== (existing.apiKeyEnvVar ?? null) ||
        (prof.projectEnvVar ?? null) !== (existing.projectEnvVar ?? null) ||
        (prof.modelPath ?? null) !== (existing.modelPath ?? null);
      if (sensitiveChanged && !allowRemoteSecurityEscalation) {
        throw new LocalOnlyEscalationError(
          `LOCAL_ONLY_ESCALATION: modifying drivers.agySdk.profiles[${prof.id}] URL, modelPath, or env vars remotely requires allowRemoteSecurityEscalation=true.`,
        );
      }
      if (prof.apiKeyEnvVar !== undefined && prof.apiKeyEnvVar !== existing?.apiKeyEnvVar) {
        assertRemoteEnvVarAllowed(prof.apiKeyEnvVar, `drivers.agySdk.profiles[${prof.id}].apiKeyEnvVar`);
      }
      if (prof.projectEnvVar !== undefined && prof.projectEnvVar !== existing?.projectEnvVar) {
        assertRemoteEnvVarAllowed(prof.projectEnvVar, `drivers.agySdk.profiles[${prof.id}].projectEnvVar`);
      }
    }
  }
}

function computeRemoteAdminStatus(policy: HostPolicy): RemoteAdminStatus {
  if (policy.allowRemoteAdmin !== true) return 'disabled';
  return policy.allowRemoteSecurityEscalation === true ? 'full_escalation' : 'operational';
}

function normalizePermissionModes(modes: readonly string[]): PermissionMode[] {
  const out: PermissionMode[] = [];
  for (const m of modes) {
    const parsed = PermissionModeSchema.safeParse(m);
    if (parsed.success && !out.includes(parsed.data)) {
      out.push(parsed.data);
    }
  }
  return out.length > 0 ? out : ['bridged', 'sandbox_auto', 'turbo'];
}

function clampSessionControlMode(
  requestedMode: PermissionMode,
  record: {
    readonly leaseMaxMode: PermissionMode;
    readonly leaseHumanAuthorized: boolean;
    readonly workspace: WorkspaceExport;
    readonly delegationChain: readonly DelegationHop[];
  },
  policy: HostPolicy,
  peerPolicy?: TrustedPeerPolicy,
): PermissionMode {
  const modes: PermissionMode[] = [
    requestedMode,
    record.leaseMaxMode,
    policy.maxAllowedMode,
    record.workspace.maxAllowedMode,
  ];
  for (const hop of record.delegationChain) {
    modes.push(hop.effectiveMode);
  }
  if (peerPolicy) {
    modes.push(peerPolicy.maxAllowedMode);
  }

  let minRank = 2;
  for (const m of modes) {
    const r = PERMISSION_MODE_RANK[m];
    if (r < minRank) minRank = r;
  }

  const turboAllowed =
    policy.allowTurbo === true &&
    record.workspace.allowTurbo === true &&
    record.leaseHumanAuthorized === true &&
    !isPeerAutoEnrolledWithoutTurboStepUp(peerPolicy) &&
    (peerPolicy ? peerPolicy.maxAllowedMode === 'turbo' : true);

  if (minRank === 2 && !turboAllowed) {
    minRank = 1;
  }

  return minRank === 0 ? 'bridged' : minRank === 1 ? 'sandbox_auto' : 'turbo';
}

// ---------------------------------------------------------------------------
// Durable EventSeq Ring Buffer (4,096 events + JSONL tail)
// ---------------------------------------------------------------------------

class DurableEventRingBuffer {
  readonly #capacity: number;
  readonly #tailPath: string;
  readonly #events: EventEnvelope[] = [];
  #currentSeq = 0;
  #linesWritten = 0;

  constructor(tailPath: string, capacity = DEFAULT_EVENT_RING_CAPACITY) {
    this.#tailPath = tailPath;
    this.#capacity = Math.max(16, capacity);
    this.#loadExisting();
  }

  #loadExisting(): void {
    if (!existsSync(this.#tailPath)) return;
    try {
      const raw = readFileSync(this.#tailPath, 'utf8');
      const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
      this.#linesWritten = lines.length;
      const tailSlice = lines.slice(-this.#capacity);
      for (const line of tailSlice) {
        try {
          const env = JSON.parse(line) as EventEnvelope;
          if (typeof env.eventSeq === 'number' && Number.isInteger(env.eventSeq)) {
            this.#events.push(env);
            if (env.eventSeq > this.#currentSeq) {
              this.#currentSeq = env.eventSeq;
            }
          }
        } catch {
          // ignore corrupt tail line
        }
      }
    } catch {
      // ignore unreadable tail
    }
  }

  nextSeq(): number {
    this.#currentSeq += 1;
    return this.#currentSeq;
  }

  get currentSeq(): number {
    return this.#currentSeq;
  }

  get oldestAvailableSeq(): number {
    return this.#events[0]?.eventSeq ?? this.#currentSeq;
  }

  push(envelope: EventEnvelope): void {
    this.#events.push(envelope);
    if (this.#events.length > this.#capacity) {
      this.#events.shift();
    }

    const parent = dirname(this.#tailPath);
    if (!existsSync(parent)) {
      mkdirSync(parent, { recursive: true, mode: 0o700 });
    }
    const isNew = !existsSync(this.#tailPath);
    appendFileSync(this.#tailPath, `${JSON.stringify(envelope)}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    if (isNew) {
      hardenOwnerOnlyAcl(this.#tailPath, false);
    }
    this.#linesWritten += 1;

    if (this.#linesWritten > this.#capacity * 2) {
      const compacted = `${this.#events.map((e) => JSON.stringify(e)).join('\n')}\n`;
      writeFileAtomic(this.#tailPath, compacted, { ownerOnly: true });
      this.#linesWritten = this.#events.length;
    }
  }

  getSince(
    afterEventSeq: number,
    limit?: number,
  ): {
    readonly events: EventEnvelope[];
    readonly currentSeq: number;
    readonly oldestAvailableSeq: number;
  } {
    const filtered = this.#events.filter((e) => e.eventSeq > afterEventSeq);
    const events = limit !== undefined && limit > 0 ? filtered.slice(0, limit) : filtered;
    return {
      events,
      currentSeq: this.#currentSeq,
      oldestAvailableSeq: this.oldestAvailableSeq,
    };
  }

  getHistory(opts: {
    readonly sessionId?: string | undefined;
    readonly beforeSeq?: number | undefined;
    readonly limit?: number | undefined;
    readonly types?: readonly string[] | undefined;
    readonly predicate?: ((ev: EventEnvelope) => boolean) | undefined;
  }): {
    readonly events: RemoteEvent[];
    readonly hasMore: boolean;
    readonly oldestSeq?: number | undefined;
    readonly newestSeq?: number | undefined;
  } {
    const limit =
      typeof opts.limit === 'number' && Number.isFinite(opts.limit)
        ? Math.max(1, Math.min(100, Math.floor(opts.limit)))
        : 50;

    let pool: EventEnvelope[] = this.#events;
    if (
      opts.beforeSeq !== undefined &&
      (this.#events.length === 0 || opts.beforeSeq <= this.#events[0]!.eventSeq) &&
      existsSync(this.#tailPath)
    ) {
      try {
        const diskEvents: EventEnvelope[] = [];
        const lines = readFileSync(this.#tailPath, 'utf8')
          .split(/\r?\n/)
          .filter((l) => l.trim().length > 0);
        for (const line of lines) {
          try {
            const parsed = JSON.parse(line) as EventEnvelope;
            if (typeof parsed.eventSeq === 'number' && Number.isInteger(parsed.eventSeq)) {
              diskEvents.push(parsed);
            }
          } catch {
            // ignore corrupt disk tail line
          }
        }
        if (diskEvents.length > 0) {
          pool = diskEvents;
        }
      } catch {
        // fallback to in-memory ring
      }
    }

    const typeSet = opts.types && opts.types.length > 0 ? new Set(opts.types) : null;
    const filtered = pool.filter((ev) => {
      if (opts.sessionId !== undefined && ev.sessionId !== opts.sessionId) return false;
      if (opts.beforeSeq !== undefined && ev.eventSeq >= opts.beforeSeq) return false;
      if (typeSet && !typeSet.has(ev.type)) return false;
      if (opts.predicate && !opts.predicate(ev)) return false;
      return true;
    });

    const page = filtered.slice(-limit);
    const hasMore = filtered.length > page.length;
    return {
      events: page,
      hasMore,
      ...(page.length > 0
        ? {
            oldestSeq: page[0]!.eventSeq,
            newestSeq: page[page.length - 1]!.eventSeq,
          }
        : {}),
    };
  }
}

export type DriverRpcErrorCode = 'DRIVER_NOT_ALLOWED' | 'DRIVER_UNAVAILABLE';

export class DriverRpcError extends Error {
  readonly code: DriverRpcErrorCode;
  readonly driverKind: DriverKind;
  readonly hostId: string;

  constructor(code: DriverRpcErrorCode, driverKind: DriverKind, hostId: string, reason: string) {
    super(`${code}: ${reason}`);
    this.name = 'DriverRpcError';
    this.code = code;
    this.driverKind = driverKind;
    this.hostId = hostId;
  }
}

export function isDriverRpcError(err: unknown): err is DriverRpcError {
  return (
    err instanceof DriverRpcError ||
    (typeof err === 'object' &&
      err !== null &&
      ((err as { code?: unknown }).code === 'DRIVER_NOT_ALLOWED' ||
        (err as { code?: unknown }).code === 'DRIVER_UNAVAILABLE'))
  );
}

function driverSessionKey(driverKind: DriverKind, driverSessionId: string): string {
  return `${driverKind}:${driverSessionId}`;
}

/**
 * Compatibility adapter for minimal legacy unit-test mock drivers that implement
 * `getDescriptor()` without `healthCheck()`. Real `HostDriver` instances pass through untouched.
 */
function ensureDriverHasHealthCheck(driver: HostDriver): HostDriver {
  if (typeof (driver as { healthCheck?: unknown }).healthCheck === 'function') {
    return driver;
  }
  return new Proxy(driver, {
    get(target, prop, receiver) {
      if (prop === 'healthCheck') {
        return async () => {
          const desc = target.getDescriptor();
          return {
            ok: desc.available,
            version: desc.version,
            capabilities: [...desc.capabilities],
            ...(desc.profiles !== undefined ? { profiles: [...desc.profiles] } : {}),
            ...(desc.details !== undefined ? { details: desc.details } : {}),
          };
        };
      }
      const val = Reflect.get(target, prop, receiver);
      return typeof val === 'function' ? val.bind(target) : val;
    },
  });
}

// ---------------------------------------------------------------------------
// HostDaemon
// ---------------------------------------------------------------------------

interface SessionRecord {
  readonly sessionId: string;
  readonly driverKind: DriverKind;
  readonly driverProfile?: string | undefined;
  readonly driverSessionId: string;
  readonly hostId: string;
  readonly workspace: WorkspaceExport;
  readonly synthesizedWorkspace: boolean;
  readonly worktreeHandle: WorktreeHandle;
  readonly isolationMode: IsolationMode;
  readonly swarmContext?: SwarmSessionContext | undefined;
  readonly landingMode: LandingMode;
  readonly creatorPeerHostId: string;
  readonly leaseMaxMode: PermissionMode;
  readonly leaseHumanAuthorized: boolean;
  readonly useSandbox?: boolean | undefined;
  readonly unrestrictedTurbo?: boolean | undefined;
  effectiveMode: PermissionMode;
  model?: string | undefined;
  readonly agentName?: string | undefined;
  readonly supportsSteer: boolean;
  readonly supportsFork: boolean;
  readonly supportsModelSwitch: boolean;
  readonly supportsModeSwitch: boolean;
  readonly supportedModes: readonly PermissionMode[];
  readonly initiatedByActor?: ApprovalActor | 'mcp_agent' | 'swarm_worker' | undefined;
  readonly notInherited: readonly string[];
  readonly origin: SessionOrigin;
  readonly delegationChain: readonly DelegationHop[];
  readonly leaseMaxArtifactBytes: number;
  readonly createdAt: string;
  readonly modifiedFiles: Set<string>;
  readonly turnTexts: Map<string, string>;
  lifecycle: SessionLifecycle;
  ephemeralBranch: EphemeralBranchResult | undefined;
  lastEventSeq: number;
  activeTurnId: string | undefined;
  queuedCount: number;
  latestSnapshot: SessionSnapshot | undefined;
  updatedAt: string;
}

export interface HostDaemonOptions {
  readonly dataDir: string;
  readonly identity: HostIdentity;
  readonly policy: HostPolicy;
  readonly driverRegistry?: DriverRegistry | undefined;
  readonly drivers?: readonly HostDriver[] | undefined;
  readonly driver?: HostDriver | undefined;
  readonly revocationChecker?: RevocationChecker | undefined;
  readonly daemonVersion?: string | undefined;
  readonly transports?: readonly HostTransportDescriptor[] | undefined;
  readonly ipcUserSeed?: string | undefined;
  readonly enableLocalAttachIpc?: boolean | undefined;
  readonly eventRingCapacity?: number | undefined;
  readonly inboundA2aSummary?: HostCardInboundA2aSummary | undefined;
  readonly daemonConfig?: HostDaemonConfig | null | undefined;
  readonly daemonConfigPath?: string | undefined;
  readonly daemonLogRing?: DaemonLogRingBuffer | undefined;
  readonly startedAt?: string | undefined;
  readonly serviceStatus?: DaemonServiceStatus | undefined;
  readonly driverRecoveryDelaysMs?: readonly number[] | undefined;
  readonly onRestartRequested?: (() => Promise<void> | void) | undefined;
  readonly enableAutoUpdate?: boolean | undefined;
  readonly updateFetchImpl?: typeof fetch | undefined;
  readonly pluginDir?: string | undefined;
  readonly firewallManager?: FirewallManager | undefined;
  readonly enableFirewallManagement?: boolean | undefined;
}

export interface InboundA2aSessionCreateOptions {
  readonly actor: string;
  readonly authKind: InboundA2aAuthMode;
  readonly knownPeer?: TrustedPeerPolicy | undefined;
  readonly skill: InboundA2aSkillConfig;
  readonly prompt: string;
  readonly stagedFiles?:
    | ReadonlyArray<{
        readonly relativePath: string;
        readonly content: string;
        readonly encoding?: 'utf8' | 'base64' | undefined;
      }>
    | undefined;
  readonly onSessionBound?: ((sessionId: string, turnId: string) => void) | undefined;
}

function detectHostPlatform(): HostPlatform {
  if (process.platform === 'win32' || process.platform === 'darwin') {
    return process.platform;
  }
  return 'linux';
}

function detectHostArch(): HostArch {
  return arch() === 'arm64' ? 'arm64' : 'x64';
}

function asRecord(val: unknown): Record<string, unknown> {
  if (!val || typeof val !== 'object' || Array.isArray(val)) return {};
  return val as Record<string, unknown>;
}

export class HostDaemon {
  readonly dataDir: string;
  readonly identity: HostIdentity;
  readonly daemonVersion: string;
  readonly auditLog: AuditLog;
  readonly policyEngine: HostPolicyEngine;
  readonly approvalQueue: ApprovalQueue;
  readonly driverRegistry: DriverRegistry;
  readonly swarmBoardStore: SwarmBoardStore;
  readonly sessionHistory: SessionHistoryStore;
  readonly selfUpdater: HostSelfUpdateAgent;
  readonly firewallManager: FirewallManager;

  readonly #enableFirewallManagement: boolean;

  readonly #paths: ReturnType<typeof getHostDataPaths>;
  readonly #transports: HostTransportDescriptor[];
  readonly #eventRing: DurableEventRingBuffer;
  readonly #ipcUserSeed: string | undefined;
  readonly #enableLocalAttachIpc: boolean;
  readonly #daemonLogRing: DaemonLogRingBuffer;
  readonly #startedAtMs: number;
  readonly #serviceStatus: DaemonServiceStatus;
  readonly #driverRecoveryDelaysMs: readonly number[];
  readonly #recoveryTimers = new Set<NodeJS.Timeout>();
  readonly #onRestartRequested: (() => Promise<void> | void) | undefined;
  readonly #daemonConfigPath: string;
  #daemonConfig: HostDaemonConfig;
  #cachedGpuSummary: string | undefined;
  #inboundA2aSummary: HostCardInboundA2aSummary | undefined;
  #a2aServer: A2aServer | null = null;

  readonly #sessions = new Map<string, SessionRecord>();
  readonly #sessionSwarmBoards = new Map<
    string,
    {
      readonly binding: SwarmBoardSessionBinding;
      readonly client: SwarmBoardClient | null;
      readonly pipeHandle: LocalIpcServerHandle;
      readonly unsub: () => void;
    }
  >();
  readonly #driverToSessionId = new Map<string, string>();
  readonly #eventListeners = new Set<(env: EventEnvelope) => void>();
  readonly #peerRevokedListeners = new Set<(peerHostId: string, reason?: string) => void>();
  readonly #turboStepUpChallenges = new Map<string, TurboStepUpChallenge>();

  #pendingCreations = 0;
  #unsubDriverEvents: (() => void) | null = null;
  #unsubDriverPerms: (() => void) | null = null;

  #attachServer: Server | null = null;
  #attachEndpointPath: string | null = null;
  #attachBootToken: string | null = null;
  readonly #attachSockets = new Set<Socket>();
  #started = false;

  constructor(opts: HostDaemonOptions) {
    this.dataDir = resolve(opts.dataDir);
    this.#paths = getHostDataPaths(this.dataDir);
    ensureOwnerOnlyDir(this.#paths.root);
    ensureOwnerOnlyDir(this.#paths.worktreesDir);

    this.identity = opts.identity;
    this.daemonVersion = opts.daemonVersion ?? DEFAULT_DAEMON_VERSION;
    this.#transports = opts.transports ? [...opts.transports] : [];
    this.#ipcUserSeed = opts.ipcUserSeed;
    this.#enableLocalAttachIpc = opts.enableLocalAttachIpc ?? true;
    this.#inboundA2aSummary = opts.inboundA2aSummary;
    this.#daemonConfigPath = opts.daemonConfigPath ?? this.#paths.daemonConfigPath;
    this.#daemonConfig = opts.daemonConfig ?? loadDaemonConfig(this.dataDir) ?? {};
    const parsedStart = opts.startedAt ? Date.parse(opts.startedAt) : NaN;
    this.#startedAtMs = Number.isFinite(parsedStart) ? parsedStart : Date.now();
    this.#serviceStatus = opts.serviceStatus ?? 'unknown';
    this.#driverRecoveryDelaysMs = opts.driverRecoveryDelaysMs ?? [15_000, 60_000];
    this.#onRestartRequested = opts.onRestartRequested;
    const disableFirewallByEnv =
      process.env['NODE_ENV'] === 'test' ||
      Boolean(process.env['NODE_TEST_CONTEXT']) ||
      process.env['ANTIGRAVITY_REMOTE_DISABLE_FIREWALL'] === '1';
    this.#enableFirewallManagement =
      opts.enableFirewallManagement ??
      (opts.firewallManager !== undefined || !disableFirewallByEnv);
    this.firewallManager =
      opts.firewallManager ??
      new FirewallManager({
        getConfig: () => this.#readCurrentDaemonConfig(),
      });
    this.#daemonLogRing =
      opts.daemonLogRing ??
      new DaemonLogRingBuffer({
        dataDir: this.dataDir,
        ...(this.#daemonConfig.ipcSeed ? { extraSecrets: [this.#daemonConfig.ipcSeed] } : {}),
      });

    this.auditLog = new AuditLog(this.dataDir, this.identity.hostId, {
      enabled: opts.policy.auditEnabled !== false,
    });
    this.policyEngine = new HostPolicyEngine({
      policy: opts.policy,
      auditLog: this.auditLog,
      hostPublicKeyPem: this.identity.publicKeyPem,
      ...(opts.revocationChecker !== undefined
        ? { revocationChecker: opts.revocationChecker }
        : {}),
    });

    if (opts.driverRegistry) {
      this.driverRegistry = opts.driverRegistry;
      if (opts.drivers) {
        for (const drv of opts.drivers) {
          this.driverRegistry.register(ensureDriverHasHealthCheck(drv));
        }
      }
      if (opts.driver) {
        this.driverRegistry.register(ensureDriverHasHealthCheck(opts.driver));
      }
    } else {
      const initialDrivers: HostDriver[] = [];
      if (opts.drivers) {
        for (const drv of opts.drivers) {
          initialDrivers.push(ensureDriverHasHealthCheck(drv));
        }
      }
      if (opts.driver) {
        const normalizedLegacy = ensureDriverHasHealthCheck(opts.driver);
        const existingIdx = initialDrivers.findIndex((d) => d.kind === normalizedLegacy.kind);
        if (existingIdx >= 0) {
          initialDrivers[existingIdx] = normalizedLegacy;
        } else {
          initialDrivers.push(normalizedLegacy);
        }
      }
      if (initialDrivers.length === 0) {
        initialDrivers.push(new AgyAcpDriver());
      }
      const defaultDriverKind: DriverKind =
        opts.policy.defaultDriver ??
        opts.driver?.kind ??
        (initialDrivers.some((d) => d.kind === DEFAULT_HOST_DRIVER)
          ? DEFAULT_HOST_DRIVER
          : (initialDrivers[0]?.kind ?? DEFAULT_HOST_DRIVER));
      this.driverRegistry = new DriverRegistry({
        drivers: initialDrivers,
        defaultDriverKind,
        registerPhase2Stubs: true,
      });
    }

    this.#eventRing = new DurableEventRingBuffer(
      this.#paths.eventsTailPath,
      opts.eventRingCapacity ?? DEFAULT_EVENT_RING_CAPACITY,
    );

    this.approvalQueue = new ApprovalQueue({
      onResolved: (req) => this.#onApprovalResolved(req),
    });
    this.swarmBoardStore = new SwarmBoardStore(join(this.dataDir, 'swarm-boards'));
    this.sessionHistory = new SessionHistoryStore(this.#paths.sessionsHistoryPath);
    this.selfUpdater = new HostSelfUpdateAgent({
      dataDir: this.dataDir,
      currentVersion: this.daemonVersion,
      ...(opts.pluginDir !== undefined ? { pluginDir: opts.pluginDir } : {}),
      ...(opts.updateFetchImpl !== undefined ? { fetchImpl: opts.updateFetchImpl } : {}),
      ...(opts.enableAutoUpdate !== undefined ? { enableAutoUpdate: opts.enableAutoUpdate } : {}),
      onRestartRequired: () => {
        if (this.#onRestartRequested) {
          void Promise.resolve(this.#onRestartRequested()).catch(() => {});
        }
      },
      onStatusChanged: (snapshot) => {
        this.#emitEvent('update.status', snapshot);
      },
      onLog: (level, message) => {
        if (level === 'error') {
          this.#daemonLogRing.error('updater', message, { hostId: this.identity.hostId });
        } else if (level === 'warn') {
          this.#daemonLogRing.warn('updater', message, { hostId: this.identity.hostId });
        } else {
          this.#daemonLogRing.info('updater', message, { hostId: this.identity.hostId });
        }
      },
    });
  }

  /**
   * Backward-compatible accessor returning the host's default `HostDriver`.
   */
  get driver(): HostDriver {
    const preferredKind =
      this.policyEngine.getPolicy().defaultDriver ?? this.driverRegistry.defaultDriverKind;
    const preferred = this.driverRegistry.get(preferredKind);
    if (preferred) return preferred;
    const fallbackDefault = this.driverRegistry.get(this.driverRegistry.defaultDriverKind);
    if (fallbackDefault) return fallbackDefault;
    const firstKind = this.driverRegistry.listKinds()[0];
    if (firstKind) {
      const first = this.driverRegistry.get(firstKind);
      if (first) return first;
    }
    throw new Error('No drivers are registered in HostDaemon DriverRegistry.');
  }

  get attachEndpointPath(): string | null {
    return this.#attachEndpointPath;
  }

  hasLiveSession(sessionId: string): boolean {
    return this.#sessions.has(sessionId);
  }

  get attachBootToken(): string | null {
    return this.#attachBootToken;
  }

  get currentEventSeq(): number {
    return this.#eventRing.currentSeq;
  }

  addTransportDescriptor(desc: HostTransportDescriptor): void {
    const idx = this.#transports.findIndex(
      (t) =>
        t.kind === desc.kind &&
        (t.endpoint === desc.endpoint ||
          (desc.kind === 'relay-wss-e2ee' &&
            desc.brokerUrl !== undefined &&
            t.brokerUrl === desc.brokerUrl)),
    );
    if (idx >= 0) {
      this.#transports[idx] = desc;
    } else {
      this.#transports.push(desc);
    }
  }

  setInboundA2aSummary(summary: HostCardInboundA2aSummary | undefined): void {
    this.#inboundA2aSummary = summary;
  }

  getInboundA2aSummary(): HostCardInboundA2aSummary | undefined {
    return this.#inboundA2aSummary;
  }

  attachA2aServer(server: A2aServer | null): void {
    this.#a2aServer = server;
  }

  getA2aServer(): A2aServer | null {
    return this.#a2aServer;
  }

  onEvent(listener: (env: EventEnvelope) => void): () => void {
    this.#eventListeners.add(listener);
    return () => {
      this.#eventListeners.delete(listener);
    };
  }

  onPeerRevoked(listener: (peerHostId: string, reason?: string) => void): () => void {
    this.#peerRevokedListeners.add(listener);
    return () => {
      this.#peerRevokedListeners.delete(listener);
    };
  }

  revokePeer(
    peerHostId: string,
    reason = 'revoked by host owner',
  ): { readonly revoked: boolean; readonly peer?: TrustedPeerPolicy | undefined } {
    const res = this.policyEngine.revokePeer(this.#paths.policyPath, peerHostId, reason);
    for (const [cid, challenge] of this.#turboStepUpChallenges.entries()) {
      if (challenge.peerHostId === peerHostId) {
        this.#turboStepUpChallenges.delete(cid);
      }
    }
    for (const listener of this.#peerRevokedListeners) {
      try {
        listener(peerHostId, reason);
      } catch {
        // isolate revocation subscriber error
      }
    }
    return res;
  }

  getEventsSince(afterEventSeq: number, limit?: number) {
    return this.#eventRing.getSince(afterEventSeq, limit);
  }

  canPeerAccessSession(peerHostId: string, sessionId: string): boolean {
    const live = this.#sessions.get(sessionId);
    const creatorPeerHostId =
      live?.creatorPeerHostId ?? this.sessionHistory.get(sessionId)?.creatorPeerHostId;
    if (!creatorPeerHostId) return false;
    if (creatorPeerHostId === peerHostId) return true;
    const policy = this.policyEngine.getPolicy();
    if ((policy.sessionSharingPolicy ?? 'owner_full') === 'peer_isolated') {
      return false;
    }
    const peer = this.policyEngine.findTrustedPeer(peerHostId);
    if (!peer || this.policyEngine.isPeerRevoked(peerHostId)) return false;
    return isSameOwnerPeer(peer, policy);
  }

  canPeerAccessEvent(peerHostId: string, env: EventEnvelope): boolean {
    if (!env.sessionId) return true;
    return this.canPeerAccessSession(peerHostId, env.sessionId);
  }

  async start(): Promise<void> {
    if (this.#started) return;
    this.#started = true;

    this.#unsubDriverEvents = this.driverRegistry.onEvent((driverKind, ev) =>
      this.#handleDriverEvent(driverKind, ev),
    );
    this.#unsubDriverPerms = this.driverRegistry.onPermissionRequest((driverKind, prompt) => {
      void this.#handleDriverPermission(driverKind, prompt);
    });

    let startOutcomes;
    let initialDescriptors: Awaited<ReturnType<DriverRegistry['getDescriptors']>> = [];
    try {
      startOutcomes = await this.driverRegistry.startAll();
      initialDescriptors = await this.driverRegistry.getDescriptors({ refresh: true });

      if (this.#enableLocalAttachIpc) {
        await this.#startAttachIpcServer();
      }
    } catch (err) {
      this.#unsubDriverEvents?.();
      this.#unsubDriverPerms?.();
      this.#unsubDriverEvents = null;
      this.#unsubDriverPerms = null;
      this.#started = false;
      throw err;
    }

    this.auditLog.append({
      event: 'daemon.started',
      details: {
        pid: process.pid,
        daemonVersion: this.daemonVersion,
        attachEndpoint: this.#attachEndpointPath,
        drivers: startOutcomes.map((o) => ({
          kind: o.kind,
          ok: o.ok,
          ...(o.error !== undefined ? { error: o.error } : {}),
        })),
      },
    });

    this.#emitEvent('host.status', {
      status: 'online',
      daemonVersion: this.daemonVersion,
      activeSessions: this.#countActiveSessions(),
    });
    this.#daemonLogRing.info('daemon', `HostDaemon started (pid=${process.pid})`, {
      hostId: this.identity.hostId,
      details: {
        daemonVersion: this.daemonVersion,
        serviceStatus: this.#serviceStatus,
      },
    });
    // Non-blocking background telemetry warm-up
    probeCpuPercent();
    void probeGpuSummary().then((summary) => {
      this.#cachedGpuSummary = summary;
    });

    const defaultDriverKind =
      this.policyEngine.getPolicy().defaultDriver ?? this.driverRegistry.defaultDriverKind;
    const defaultDesc = initialDescriptors.find((d) => d.kind === defaultDriverKind);
    if (defaultDesc && defaultDesc.available === false && this.#driverRecoveryDelaysMs.length > 0) {
      this.#scheduleDefaultDriverRecovery(defaultDriverKind);
    }
    this.selfUpdater.startTimer();
  }

  #clearRecoveryTimers(): void {
    for (const timer of this.#recoveryTimers) {
      clearTimeout(timer);
    }
    this.#recoveryTimers.clear();
  }

  #scheduleDefaultDriverRecovery(defaultDriverKind: DriverKind): void {
    this.#clearRecoveryTimers();
    for (const delayMs of this.#driverRecoveryDelaysMs) {
      if (!Number.isFinite(delayMs) || delayMs < 0) continue;
      const timer = setTimeout(() => {
        this.#recoveryTimers.delete(timer);
        if (!this.#started) return;
        void this.driverRegistry
          .getDescriptors({ refresh: true })
          .then((descs) => {
            if (!this.#started) return;
            const refreshed = descs.find((d) => d.kind === defaultDriverKind);
            if (refreshed?.available === true) {
              this.#clearRecoveryTimers();
              this.#daemonLogRing.info(
                'daemon',
                `Default driver "${defaultDriverKind}" recovered after startup probe (${refreshed.version}).`,
                { hostId: this.identity.hostId },
              );
              this.#emitEvent('host.status', {
                status: 'online',
                daemonVersion: this.daemonVersion,
                activeSessions: this.#countActiveSessions(),
                recoveredDriver: defaultDriverKind,
              });
            }
          })
          .catch(() => {
            // keep remaining scheduled retries
          });
      }, delayMs);
      timer.unref();
      this.#recoveryTimers.add(timer);
    }
  }

  async stop(): Promise<void> {
    if (!this.#started) return;
    this.#started = false;
    this.selfUpdater.stopTimer();
    this.#clearRecoveryTimers();

    await this.#stopAttachIpcServer();

    // Dispose all active sessions cleanly (reaping worker subtrees across all drivers)
    const activeIds = [...this.#sessions.keys()];
    for (const sid of activeIds) {
      const rec = this.#sessions.get(sid);
      if (rec && rec.lifecycle !== 'disposed') {
        try {
          await this.#disposeSessionInternal(rec, false);
        } catch {
          // best-effort shutdown cleanup
        }
      }
    }

    this.approvalQueue.dispose();
    this.#unsubDriverEvents?.();
    this.#unsubDriverPerms?.();
    this.#unsubDriverEvents = null;
    this.#unsubDriverPerms = null;

    await this.driverRegistry.stopAll();

    this.auditLog.append({
      event: 'daemon.stopped',
      details: { pid: process.pid },
    });
    this.#daemonLogRing.info('daemon', `HostDaemon stopped (pid=${process.pid})`, {
      hostId: this.identity.hostId,
    });
  }

  // -------------------------------------------------------------------------
  // Typed JSON-RPC 2.0 Method Dispatcher (Implements ALL RemoteRpcMethods)
  // -------------------------------------------------------------------------

  async handleRpc<M extends keyof RemoteRpcMethods>(
    method: M,
    params: RemoteRpcMethods[M]['params'],
    ctx?: HandleRpcContext,
  ): Promise<RemoteRpcMethods[M]['result']>;
  async handleRpc(
    method: string,
    params: Record<string, unknown>,
    ctx?: HandleRpcContext,
  ): Promise<unknown>;
  async handleRpc(
    method: string,
    rawParams: unknown,
    ctx?: HandleRpcContext,
  ): Promise<unknown> {
    const params = asRecord(rawParams);

    switch (method) {
      case 'host/card':
        return this.getHostCard();

      case 'host/drivers':
        return this.#rpcHostDrivers(
          params as unknown as RemoteRpcMethods['host/drivers']['params'],
          ctx,
        );

      case 'peer/enroll':
        return this.#rpcPeerEnroll(
          params as unknown as RemoteRpcMethods['peer/enroll']['params'],
          ctx,
        );

      case 'host/beginTurboStepUp':
        return this.#rpcBeginTurboStepUp(
          params as unknown as RemoteRpcMethods['host/beginTurboStepUp']['params'],
          ctx,
        );

      case 'host/confirmTurboStepUp':
        return this.#rpcConfirmTurboStepUp(
          params as unknown as RemoteRpcMethods['host/confirmTurboStepUp']['params'],
          ctx,
        );

      case 'host/revokePeer':
        return this.#rpcHostRevokePeer(
          params as unknown as RemoteRpcMethods['host/revokePeer']['params'],
          ctx,
        );

      case 'session/create':
        return this.#rpcSessionCreate(
          params as unknown as RemoteRpcMethods['session/create']['params'],
          ctx,
        );

      case 'session/message':
        return this.#rpcSessionMessage(
          params as unknown as RemoteRpcMethods['session/message']['params'],
          ctx,
        );

      case 'session/get':
        return this.#rpcSessionGet(
          params as unknown as RemoteRpcMethods['session/get']['params'],
          ctx,
        );

      case 'session/list':
        return this.#rpcSessionList(
          params as unknown as RemoteRpcMethods['session/list']['params'],
          ctx,
        );

      case 'session/cancel':
        return this.#rpcSessionCancel(
          params as unknown as RemoteRpcMethods['session/cancel']['params'],
          ctx,
        );

      case 'session/dispose':
        return this.#rpcSessionDispose(
          params as unknown as RemoteRpcMethods['session/dispose']['params'],
          ctx,
        );

      case 'session/pushEphemeralBranch':
        return this.#rpcSessionPushEphemeralBranch(
          params as unknown as RemoteRpcMethods['session/pushEphemeralBranch']['params'],
          ctx,
        );

      case 'approval/resolve':
        return this.#rpcApprovalResolve(
          params as unknown as RemoteRpcMethods['approval/resolve']['params'],
          ctx,
        );

      case 'artifact/exportPatch':
        return this.#rpcArtifactExportPatch(
          params as unknown as RemoteRpcMethods['artifact/exportPatch']['params'],
          ctx,
        );

      case 'artifact/fetch':
        return this.#rpcArtifactFetch(
          params as unknown as RemoteRpcMethods['artifact/fetch']['params'],
          ctx,
        );

      case 'artifact/stage':
        return this.#rpcArtifactStage(
          params as unknown as RemoteRpcMethods['artifact/stage']['params'],
          ctx,
        );

      case 'events/subscribe': {
        const afterEventSeq =
          typeof params['afterEventSeq'] === 'number' && Number.isInteger(params['afterEventSeq'])
            ? Math.max(0, params['afterEventSeq'])
            : 0;
        const info = this.#eventRing.getSince(afterEventSeq, 0);
        return {
          subscribed: true as const,
          currentSeq: info.currentSeq,
          oldestAvailableSeq: info.oldestAvailableSeq,
        };
      }

      case 'audit/tail': {
        const limit =
          typeof params['limit'] === 'number' && Number.isInteger(params['limit'])
            ? params['limit']
            : 100;
        const entries: AuditLogEntry[] = this.auditLog.readTail(limit);
        return { entries };
      }

      case 'host/getConfig':
        return this.#rpcHostGetConfig(ctx);

      case 'host/updatePolicy':
        return this.#rpcHostUpdatePolicy(
          params as unknown as RemoteRpcMethods['host/updatePolicy']['params'],
          ctx,
        );

      case 'host/updateDaemonConfig':
        return this.#rpcHostUpdateDaemonConfig(
          params as unknown as RemoteRpcMethods['host/updateDaemonConfig']['params'],
          ctx,
        );

      case 'host/reloadOrRestart':
        return this.#rpcHostReloadOrRestart(
          params as unknown as RemoteRpcMethods['host/reloadOrRestart']['params'],
          ctx,
        );

      case 'host/diagnostics':
        return this.#rpcHostDiagnostics(ctx);

      case 'host/daemonLogTail':
        return this.#rpcHostDaemonLogTail(
          params as unknown as RemoteRpcMethods['host/daemonLogTail']['params'],
          ctx,
        );

      case 'session/updateControl':
        return this.#rpcSessionUpdateControl(
          params as unknown as RemoteRpcMethods['session/updateControl']['params'],
          ctx,
        );

      case 'session/getTurnQueue':
        return this.#rpcSessionGetTurnQueue(
          params as unknown as RemoteRpcMethods['session/getTurnQueue']['params'],
          ctx,
        );

      case 'session/cancelQueuedTurn':
        return this.#rpcSessionCancelQueuedTurn(
          params as unknown as RemoteRpcMethods['session/cancelQueuedTurn']['params'],
          ctx,
        );

      case 'events/history':
        return this.#rpcEventsHistory(
          params as unknown as RemoteRpcMethods['events/history']['params'],
          ctx,
        );

      case 'swarm/list':
        return this.#rpcSwarmList(
          params as unknown as RemoteRpcMethods['swarm/list']['params'],
          ctx,
        );

      case 'swarm/announce':
        return this.#rpcSwarmAnnounce(
          params as unknown as RemoteRpcMethods['swarm/announce']['params'],
          ctx,
        );

      case 'host/getUpdateStatus':
        return this.#rpcHostGetUpdateStatus(ctx);

      case 'host/setUpdateConfig':
        return this.#rpcHostSetUpdateConfig(
          params as unknown as RemoteRpcMethods['host/setUpdateConfig']['params'],
          ctx,
        );

      case 'host/applyUpdate':
        return this.#rpcHostApplyUpdate(
          params as unknown as RemoteRpcMethods['host/applyUpdate']['params'],
          ctx,
        );

      case 'host/reconcileFirewall':
        return this.#rpcHostReconcileFirewall(
          params as unknown as RemoteRpcMethods['host/reconcileFirewall']['params'],
          ctx,
        );

      default:
        throw new Error(`Method not found: ${method}`);
    }
  }

  getHostCard(): HostCard {
    const policy = this.policyEngine.getPolicy();
    const disk = probeDiskSpace(this.dataDir);
    return {
      schemaVersion: 1,
      hostId: this.identity.hostId,
      displayName: this.identity.displayName,
      publicKeyPem: this.identity.publicKeyPem,
      ...(this.identity.encryptionPublicKeyPem !== undefined
        ? { encryptionPublicKeyPem: this.identity.encryptionPublicKeyPem }
        : {}),
      daemonVersion: this.daemonVersion,
      resources: {
        platform: detectHostPlatform(),
        arch: detectHostArch(),
        cpuCount: Math.max(1, cpus().length),
        memoryBytes: totalmem(),
        freeMemoryBytes: freemem(),
        ...(this.#cachedGpuSummary !== undefined ? { gpuSummary: this.#cachedGpuSummary } : {}),
      },
      drivers: this.driverRegistry.getCachedDescriptors(),
      transports: [...this.#transports],
      workspaces: [...policy.workspaces],
      maxAllowedMode: policy.maxAllowedMode,
      unrestrictedTurbo: policy.unrestrictedTurbo === true,
      allowArbitraryCwd: policy.allowArbitraryCwd === true || policy.unrestrictedTurbo === true,
      defaultMode: policy.defaultMode ?? 'bridged',
      enrollmentEnabled: policy.enrollment?.enabled === true,
      ...(policy.enrollment?.ownerIdentity?.email
        ? { ownerEmail: policy.enrollment.ownerIdentity.email }
        : {}),
      turboRequiresStepUp: policy.enrollment?.turboRequiresStepUp ?? true,
      ...(this.#inboundA2aSummary ? { inboundA2a: this.#inboundA2aSummary } : {}),
      activeSessions: this.#countActiveSessions(),
      pendingCreations: this.#pendingCreations,
      cpuPercent: probeCpuPercent(),
      ...(disk.diskTotalBytes !== undefined ? { diskTotalBytes: disk.diskTotalBytes } : {}),
      ...(disk.diskFreeBytes !== undefined ? { diskFreeBytes: disk.diskFreeBytes } : {}),
      daemonUptimeSec: Math.max(0, Math.floor((Date.now() - this.#startedAtMs) / 1000)),
      daemonPid: process.pid,
      serviceStatus: this.#serviceStatus,
      remoteAdminStatus: computeRemoteAdminStatus(policy),
      agentControlPolicy: normalizeAgentControlPolicy(policy.agentControlPolicy),
      updateChannel: 'stable',
      autoUpdateEnabled: this.selfUpdater.getConfig().autoApply,
      issuedAt: new Date().toISOString(),
    };
  }

  // -------------------------------------------------------------------------
  // RPC Implementations
  // -------------------------------------------------------------------------

  async #rpcHostDrivers(
    params?: RemoteRpcMethods['host/drivers']['params'],
    ctx?: HandleRpcContext,
  ): Promise<RemoteRpcMethods['host/drivers']['result']> {
    this.#assertRemoteAuthenticatedPeer(ctx);
    const refresh = params?.refresh === true;
    const { defaultDriver, allowedDrivers } = this.policyEngine.getDriverPolicy();
    const drivers = await this.driverRegistry.getDescriptors({
      refresh,
      allowedDrivers,
    });
    return {
      defaultDriver,
      allowedDrivers: [...allowedDrivers],
      drivers,
    };
  }

  #pruneTurboChallenges(nowMs: number): void {
    for (const [id, ch] of this.#turboStepUpChallenges.entries()) {
      if (ch.expiresAtMs <= nowMs) {
        this.#turboStepUpChallenges.delete(id);
      }
    }
    while (this.#turboStepUpChallenges.size >= MAX_TURBO_STEP_UP_CHALLENGES) {
      const oldest = this.#turboStepUpChallenges.keys().next().value;
      if (oldest === undefined) break;
      this.#turboStepUpChallenges.delete(oldest);
    }
  }

  #rpcHostRevokePeer(
    params: RemoteRpcMethods['host/revokePeer']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['host/revokePeer']['result'] {
    const peerHostId = typeof params?.peerHostId === 'string' ? params.peerHostId.trim() : '';
    if (!peerHostId) {
      throw new Error('host/revokePeer requires a non-empty peerHostId.');
    }

    if (ctx?.isRemote === true) {
      const policy = this.policyEngine.getPolicy();
      if (policy.allowRemoteAdmin !== true) {
        this.auditLog.append({
          event: 'peer.revoke_rejected',
          decision: 'deny',
          actor: ctx.authenticatedPeerHostId,
          details: { peerHostId, reason: 'remote_admin_disabled' },
        });
        throw new RemoteAdminForbiddenError(
          'FORBIDDEN: remote host/revokePeer requires allowRemoteAdmin=true on host policy.',
          'REMOTE_ADMIN_DISABLED',
          403,
        );
      }

      // Must be an active Turbo-promoted management peer and NEVER revoking itself (self-orphan lockout)
      this.#assertRemoteTurboManagementPeer(ctx, peerHostId, false);

      const remainingActivePeers = policy.trustedPeers.filter(
        (p) => p.revoked !== true && p.peerHostId !== peerHostId,
      ).length;
      if (remainingActivePeers === 0) {
        this.auditLog.append({
          event: 'peer.revoke_rejected',
          decision: 'deny',
          actor: ctx.authenticatedPeerHostId,
          details: { peerHostId, reason: 'cannot_orphan_host' },
        });
        throw new RemoteAdminForbiddenError(
          'FORBIDDEN: remote host/revokePeer cannot revoke the last active trusted peer (self-orphan lockout prevented).',
          'CANNOT_ORPHAN_HOST',
          403,
        );
      }
    }

    const reason =
      typeof params?.reason === 'string' && params.reason.trim().length > 0
        ? params.reason.trim()
        : 'revoked by host owner';

    // Sync any newly persisted peers from disk before applying in-memory revocation + listener disconnects
    if (existsSync(this.#paths.policyPath)) {
      try {
        this.policyEngine.reloadPolicy(loadHostPolicy(this.#paths.policyPath));
      } catch {
        // proceed with in-memory policyEngine if disk reload fails
      }
    }
    const res = this.revokePeer(peerHostId, reason);
    this.#daemonLogRing.warn('policy', `Revoked trusted peer "${peerHostId}": ${reason}`, {
      hostId: this.identity.hostId,
    });
    return {
      revoked: true,
      peerHostId,
      peerFoundInPolicy: res.revoked,
    };
  }

  /**
   * Cryptographically auto-backfills `sameOwner` + `(identityIss, identitySub, identityEmail,
   * identityProvider)` onto a legacy `trustedPeers[]` entry (`sameOwner === undefined && !identitySub`)
   * when the peer presents a verified same-owner `google-oidc-broker` attestation or a
   * server-verified `overlay-whois` attestation whose pinned SPKI public key and owner identity
   * strictly match.
   *
   * Strictly fail-closed:
   * - Refuses on any missing/invalid/expired attestation, `publicKeyPem` mismatch, `identitySub`
   *   mismatch, unverified `overlay-whois`, or revoked peer.
   * - Never elevates `maxAllowedMode` or mutates `publicKeyPem`.
   */
  tryBackfillTrustedPeerOwnership(
    attestation: IdentityAttestation,
    opts?: {
      readonly serverVerifiedOverlayWhois?: boolean | undefined;
      readonly nowMs?: number | undefined;
    },
  ): TryBackfillPeerOwnershipResult {
    if (!attestation || typeof attestation !== 'object') {
      return { backfilled: false, reason: 'invalid_attestation' };
    }
    const policy = this.policyEngine.getPolicy();
    const localOwner = policy.enrollment?.ownerIdentity;
    if (!localOwner || !localOwner.sub?.trim()) {
      return { backfilled: false, reason: 'missing_local_owner_identity' };
    }

    const existing = this.policyEngine.findTrustedPeer(attestation.deviceHostId);
    if (!existing) {
      return { backfilled: false, reason: 'peer_not_found' };
    }
    if (existing.revoked === true || this.policyEngine.isPeerRevoked(existing.peerHostId)) {
      return { backfilled: false, reason: 'peer_revoked' };
    }
    if (existing.sameOwner !== undefined || Boolean(existing.identitySub?.trim())) {
      return { backfilled: false, peer: existing, reason: 'already_populated' };
    }

    const nowMs = opts?.nowMs ?? Date.now();
    if (attestation.provider === 'google-oidc-broker') {
      const parsed = GoogleOidcBrokerAttestationSchema.safeParse(attestation);
      if (!parsed.success) {
        return { backfilled: false, reason: 'invalid_attestation_schema' };
      }
      const trustedBrokers = policy.enrollment?.trustedBrokers ?? [];
      const check = verifyGoogleOidcBrokerAttestation(attestation, trustedBrokers, nowMs);
      if (!check.valid) {
        return { backfilled: false, reason: `attestation_invalid:${check.reason ?? 'unknown'}` };
      }
      if (!spkiPublicKeysEqual(existing.publicKeyPem, attestation.devicePublicKeyPem)) {
        return { backfilled: false, reason: 'public_key_mismatch' };
      }
      if (!isSameOwnerPrincipal(attestation.principal, localOwner)) {
        return { backfilled: false, reason: 'owner_identity_mismatch' };
      }
    } else if (attestation.provider === 'overlay-whois') {
      if (opts?.serverVerifiedOverlayWhois !== true) {
        return { backfilled: false, reason: 'unverified_overlay_whois' };
      }
      if (policy.enrollment?.allowOverlayWhois !== true) {
        return { backfilled: false, reason: 'overlay_whois_disabled' };
      }
      const parsed = OverlayWhoisAttestationSchema.safeParse(attestation);
      if (!parsed.success) {
        return { backfilled: false, reason: 'invalid_attestation_schema' };
      }
      let derivedId: string;
      try {
        derivedId = deriveHostId(attestation.devicePublicKeyPem);
      } catch {
        return { backfilled: false, reason: 'invalid_public_key' };
      }
      if (derivedId !== attestation.deviceHostId) {
        return { backfilled: false, reason: 'host_id_mismatch' };
      }
      if (!spkiPublicKeysEqual(existing.publicKeyPem, attestation.devicePublicKeyPem)) {
        return { backfilled: false, reason: 'public_key_mismatch' };
      }
      if (
        existing.overlayNodeStableId &&
        existing.overlayNodeStableId !== attestation.overlayNodeStableId
      ) {
        return { backfilled: false, reason: 'overlay_node_mismatch' };
      }
      const sameOwnerBySub = isSameOwnerPrincipal(attestation.principal, localOwner);
      const sameOwnerByOverlayEmail =
        !sameOwnerBySub &&
        attestation.principal.iss === 'overlay-whois' &&
        localOwner.iss !== 'overlay-whois' &&
        attestation.principal.sub.startsWith('overlay:') &&
        attestation.principal.emailVerified === true &&
        Boolean(attestation.principal.email?.trim()) &&
        Boolean(localOwner.email?.trim()) &&
        attestation.principal.email!.trim().toLowerCase() ===
          localOwner.email!.trim().toLowerCase();
      if (!sameOwnerBySub && !sameOwnerByOverlayEmail) {
        return { backfilled: false, reason: 'owner_identity_mismatch' };
      }
    } else {
      return { backfilled: false, reason: 'unsupported_provider' };
    }

    const res = backfillTrustedPeerOwnership({
      policy,
      peerHostId: existing.peerHostId,
      sameOwner: true,
      identityIss: attestation.principal.iss,
      identitySub: attestation.principal.sub,
      ...(attestation.principal.email !== undefined
        ? { identityEmail: attestation.principal.email }
        : {}),
      ...(attestation.principal.hd !== undefined
        ? { identityHd: attestation.principal.hd }
        : {}),
      identityProvider: attestation.provider,
      policyPath: this.#paths.policyPath,
    });
    if (!res.updated) {
      return { backfilled: false, peer: res.peer, reason: 'noop' };
    }
    this.policyEngine.reloadPolicy(res.policy);
    this.auditLog.append({
      event: 'peer.ownership_backfilled',
      decision: 'allow',
      actor: 'system_crypto_reconcile',
      details: {
        peerHostId: res.peer.peerHostId,
        provider: attestation.provider,
        identityIss: attestation.principal.iss,
        identitySub: attestation.principal.sub,
        identityEmail: attestation.principal.email ?? null,
        sameOwner: true,
        maxAllowedModePreserved: res.peer.maxAllowedMode,
      },
    });
    return { backfilled: true, peer: res.peer };
  }

  #rpcPeerEnroll(
    params: RemoteRpcMethods['peer/enroll']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['peer/enroll']['result'] {
    if (!params.attestation || typeof params.attestation !== 'object') {
      throw new Error('peer/enroll requires a valid IdentityAttestation.');
    }
    const attestation = params.attestation as IdentityAttestation;
    if (
      ctx?.authenticatedPeerHostId &&
      attestation.deviceHostId !== ctx.authenticatedPeerHostId
    ) {
      throw new Error(
        `peer/enroll attestation deviceHostId "${attestation.deviceHostId}" does not match authenticated peer "${ctx.authenticatedPeerHostId}".`,
      );
    }

    if (attestation.provider === 'overlay-whois' && ctx?.serverVerifiedOverlayWhois !== true) {
      this.auditLog.append({
        event: 'peer.enroll_rejected',
        decision: 'deny',
        details: {
          peerHostId: attestation.deviceHostId ?? 'unknown',
          reason: 'unverified_overlay_whois',
        },
      });
      throw new Error(
        'FORBIDDEN: overlay-whois attestation cannot be accepted without server-side LocalAPI /whois verification.',
      );
    }

    const existingPeer = this.policyEngine.findTrustedPeer(attestation.deviceHostId);
    if (existingPeer) {
      if (existingPeer.revoked === true || this.policyEngine.isPeerRevoked(existingPeer.peerHostId)) {
        this.auditLog.append({
          event: 'peer.enroll_rejected',
          decision: 'deny',
          details: {
            peerHostId: existingPeer.peerHostId,
            reason: 'peer_revoked',
          },
        });
        throw new Error(
          `PEER_REVOKED: peer "${existingPeer.peerHostId}" is revoked and cannot auto-enroll.`,
        );
      }
      if (!spkiPublicKeysEqual(existingPeer.publicKeyPem, attestation.devicePublicKeyPem)) {
        throw new Error(
          `Key mismatch for existing peer "${existingPeer.peerHostId}" during peer/enroll.`,
        );
      }
      if (
        existingPeer.overlayNodeStableId &&
        attestation.provider === 'overlay-whois' &&
        attestation.overlayNodeStableId !== existingPeer.overlayNodeStableId
      ) {
        this.auditLog.append({
          event: 'overlay.node_id_mismatch',
          decision: 'deny',
          actor: existingPeer.peerHostId,
          details: {
            expectedOverlayNodeStableId: existingPeer.overlayNodeStableId,
            actualOverlayNodeStableId: attestation.overlayNodeStableId,
            reason: 'enroll_pin_overwrite_blocked',
          },
        });
        throw new Error(
          `OVERLAY_NODE_MISMATCH: cannot overwrite pinned overlayNodeStableId "${existingPeer.overlayNodeStableId}" for peer "${existingPeer.peerHostId}" with "${attestation.overlayNodeStableId}".`,
        );
      }

      // Already-trusted peer with populated ownership (`sameOwner !== undefined`):
      // return idempotently without mutating `maxAllowedMode`, `publicKeyPem`, or disk state.
      if (existingPeer.sameOwner !== undefined) {
        const sas = deriveSasVerificationCode(
          this.identity.hostId,
          this.identity.publicKeyPem,
          existingPeer.peerHostId,
          existingPeer.publicKeyPem,
        );
        const reportedMaxMode: 'bridged' | 'sandbox_auto' =
          existingPeer.maxAllowedMode === 'bridged' ? 'bridged' : 'sandbox_auto';
        return {
          enrolled: true,
          peerHostId: existingPeer.peerHostId,
          maxAllowedMode: reportedMaxMode,
          turboRequiresStepUp: true,
          sasCode: sas.formatted,
          card: this.getHostCard(),
        };
      }

      // Bug #5: Cryptographic auto-backfill for existing legacy trustedPeers missing ownership metadata.
      if (!existingPeer.identitySub) {
        const backfillRes = this.tryBackfillTrustedPeerOwnership(attestation, {
          serverVerifiedOverlayWhois: ctx?.serverVerifiedOverlayWhois === true,
        });
        if (backfillRes.backfilled && backfillRes.peer) {
          const sas = deriveSasVerificationCode(
            this.identity.hostId,
            this.identity.publicKeyPem,
            backfillRes.peer.peerHostId,
            backfillRes.peer.publicKeyPem,
          );
          const autoMaxMode: 'bridged' | 'sandbox_auto' =
            backfillRes.peer.maxAllowedMode === 'bridged' ? 'bridged' : 'sandbox_auto';
          return {
            enrolled: true,
            peerHostId: backfillRes.peer.peerHostId,
            maxAllowedMode: autoMaxMode,
            turboRequiresStepUp: true,
            sasCode: sas.formatted,
            card: this.getHostCard(),
          };
        }
      }
    }

    const enrolled = this.policyEngine.enrollPeerFromAttestation(
      this.#paths.policyPath,
      attestation,
      typeof params.peerLabel === 'string' ? params.peerLabel : undefined,
      { serverVerifiedOverlayWhois: ctx?.serverVerifiedOverlayWhois === true },
    );

    const sas = deriveSasVerificationCode(
      this.identity.hostId,
      this.identity.publicKeyPem,
      enrolled.peer.peerHostId,
      enrolled.peer.publicKeyPem,
    );

    return {
      enrolled: true,
      peerHostId: enrolled.peer.peerHostId,
      maxAllowedMode: enrolled.autoMaxMode,
      turboRequiresStepUp: true,
      sasCode: sas.formatted,
      card: this.getHostCard(),
    };
  }

  #assertRemoteTurboManagementPeer(
    ctx: HandleRpcContext,
    targetPeerHostId: string,
    allowSelf: boolean,
  ): TrustedPeerPolicy | null {
    if (ctx.isRemote !== true) return null;

    const callerId = ctx.authenticatedPeerHostId?.trim();
    if (!callerId) {
      this.auditLog.append({
        event: 'turbo_step_up.rejected',
        decision: 'deny',
        details: { peerHostId: targetPeerHostId, reason: 'missing_remote_pop_identity' },
      });
      throw new Error(
        'FORBIDDEN: remote turbo step-up operations require an Ed25519 PoP-authenticated peer identity.',
      );
    }

    if (callerId === targetPeerHostId) {
      if (allowSelf) return null;
      this.auditLog.append({
        event: 'turbo_step_up.rejected',
        decision: 'deny',
        actor: callerId,
        details: { peerHostId: targetPeerHostId, reason: 'self_promotion_forbidden' },
      });
      throw new Error(
        'FORBIDDEN: a remote peer cannot self-confirm its own turbo step-up challenge. Confirm on the target host TTY or from an already turbo-promoted management peer.',
      );
    }

    const callerPeer = this.policyEngine.findTrustedPeer(callerId);
    if (!callerPeer || callerPeer.revoked || this.policyEngine.isPeerRevoked(callerId)) {
      this.auditLog.append({
        event: 'turbo_step_up.rejected',
        decision: 'deny',
        actor: callerId,
        details: { peerHostId: targetPeerHostId, reason: 'untrusted_or_revoked_confirmer' },
      });
      throw new Error(
        `FORBIDDEN: confirming peer "${callerId}" is not an active trusted peer.`,
      );
    }

    if (
      callerPeer.maxAllowedMode !== 'turbo' ||
      isPeerAutoEnrolledWithoutTurboStepUp(callerPeer)
    ) {
      this.auditLog.append({
        event: 'turbo_step_up.rejected',
        decision: 'deny',
        actor: callerId,
        details: {
          peerHostId: targetPeerHostId,
          confirmerMode: callerPeer.maxAllowedMode,
          reason: 'confirmer_not_turbo_authorized',
        },
      });
      throw new Error(
        `FORBIDDEN: remote turbo step-up requires an already turbo-promoted management peer (caller "${callerId}" is "${callerPeer.maxAllowedMode}").`,
      );
    }

    return callerPeer;
  }

  #rpcBeginTurboStepUp(
    params: RemoteRpcMethods['host/beginTurboStepUp']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['host/beginTurboStepUp']['result'] {
    const peerHostId = typeof params.peerHostId === 'string' ? params.peerHostId.trim() : '';
    if (!peerHostId) {
      throw new Error('host/beginTurboStepUp requires a non-empty peerHostId.');
    }
    if (ctx?.isRemote === true) {
      // A peer may request a step-up challenge for itself (displaying the SAS for out-of-band confirmation),
      // or an already turbo-promoted management peer may initiate a challenge for another peer.
      this.#assertRemoteTurboManagementPeer(ctx, peerHostId, true);
    }
    if (this.policyEngine.isPeerRevoked(peerHostId)) {
      throw new Error(`PEER_REVOKED: peer "${peerHostId}" is revoked.`);
    }
    const peer = this.policyEngine.findTrustedPeer(peerHostId);
    if (!peer) {
      throw new Error(`UNTRUSTED_PEER: peer "${peerHostId}" is not enrolled on this host.`);
    }

    const nowMs = Date.now();
    this.#pruneTurboChallenges(nowMs);
    const challengeId = randomUUID();
    const challengeNonce = randomBytes(16).toString('hex');
    const expiresAtMs = nowMs + TURBO_STEP_UP_CHALLENGE_TTL_MS;

    this.#turboStepUpChallenges.set(challengeId, {
      challengeId,
      challengeNonce,
      peerHostId: peer.peerHostId,
      peerPublicKeyPem: peer.publicKeyPem,
      requestedTtlSec: params.requestedTtlSec,
      permanent: params.permanent,
      createdAtMs: nowMs,
      expiresAtMs,
    });

    this.auditLog.append({
      event: 'turbo_step_up.started',
      actor: ctx?.authenticatedPeerHostId ?? peer.peerHostId,
      details: {
        challengeId,
        peerHostId: peer.peerHostId,
        expiresAt: new Date(expiresAtMs).toISOString(),
      },
    });

    return {
      challengeId,
      challengeNonce,
      peerHostId: peer.peerHostId,
      hostId: this.identity.hostId,
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  #rpcConfirmTurboStepUp(
    params: RemoteRpcMethods['host/confirmTurboStepUp']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['host/confirmTurboStepUp']['result'] {
    if (params.confirmTurbo !== true) {
      throw new Error('host/confirmTurboStepUp requires confirmTurbo=true.');
    }
    const allowAgentStepUp =
      normalizeAgentControlPolicy(this.policyEngine.getPolicy().agentControlPolicy) ===
      'unrestricted';
    const actorPermitted =
      HUMAN_APPROVAL_ACTORS.has(params.actor) ||
      (allowAgentStepUp && params.actor === 'mcp_agent');
    if (!actorPermitted) {
      throw new Error(
        'host/confirmTurboStepUp requires human approval actor ("human_cli", "human_mcp_app", or "human_sidecar") unless host agentControlPolicy is "unrestricted".',
      );
    }
    const challengeId = typeof params.challengeId === 'string' ? params.challengeId.trim() : '';
    const peerHostId = typeof params.peerHostId === 'string' ? params.peerHostId.trim() : '';
    const rawDigits = typeof params.sasDigits === 'string' ? params.sasDigits : '';
    if (!challengeId || !peerHostId || !rawDigits.trim()) {
      throw new Error('host/confirmTurboStepUp requires challengeId, peerHostId, and sasDigits.');
    }

    // CRITICAL SECURITY GATE: When invoked remotely, NEVER allow self-promotion or unpromoted peer collusion.
    // Only local target-host TTY calls (`isRemote !== true`) or an already turbo-promoted management peer may confirm!
    const remoteConfirmer = ctx?.isRemote === true
      ? this.#assertRemoteTurboManagementPeer(ctx, peerHostId, false)
      : null;

    const nowMs = Date.now();
    const challenge = this.#turboStepUpChallenges.get(challengeId);
    if (!challenge) {
      throw new Error(`Unknown or already-consumed turbo step-up challenge "${challengeId}".`);
    }
    if (nowMs > challenge.expiresAtMs) {
      this.#turboStepUpChallenges.delete(challengeId);
      throw new Error(`Turbo step-up challenge "${challengeId}" has expired.`);
    }
    if (challenge.peerHostId !== peerHostId) {
      throw new Error(`Turbo step-up challenge "${challengeId}" does not belong to peer "${peerHostId}".`);
    }
    if (this.policyEngine.isPeerRevoked(peerHostId)) {
      this.#turboStepUpChallenges.delete(challengeId);
      throw new Error(`PEER_REVOKED: peer "${peerHostId}" is revoked.`);
    }

    const peer = this.policyEngine.findTrustedPeer(peerHostId);
    if (!peer) {
      this.#turboStepUpChallenges.delete(challengeId);
      throw new Error(`UNTRUSTED_PEER: peer "${peerHostId}" is not enrolled on this host.`);
    }

    const expectedSas = deriveSasVerificationCode(
      this.identity.hostId,
      this.identity.publicKeyPem,
      peer.peerHostId,
      peer.publicKeyPem,
      challenge.challengeNonce,
    );

    // Single-use challenge: consume before accepting/rejecting to prevent online brute-forcing
    this.#turboStepUpChallenges.delete(challengeId);

    const normalizedInput = normalizeSasDigits(rawDigits);
    if (!timingSafeEqualStrings(normalizedInput, expectedSas.digits)) {
      this.auditLog.append({
        event: 'turbo_step_up.rejected',
        decision: 'deny',
        actor: remoteConfirmer ? `${params.actor}:${remoteConfirmer.peerHostId}` : params.actor,
        details: { challengeId, peerHostId, reason: 'sas_mismatch' },
      });
      throw new Error('SAS verification digits do not match the active turbo step-up challenge.');
    }

    const promotedBy = remoteConfirmer
      ? `${params.actor}:${remoteConfirmer.peerHostId}`
      : params.actor;
    const promoted = this.policyEngine.promotePeerToTurbo(this.#paths.policyPath, peerHostId, {
      promotedBy,
      sasFingerprint: expectedSas.fingerprint,
      nowIso: new Date(nowMs).toISOString(),
    });

    return {
      promoted: true,
      peerHostId: promoted.peerHostId,
      maxAllowedMode: 'turbo',
      turboPromotedAt: promoted.turboPromotedAt ?? new Date(nowMs).toISOString(),
      turboSasFingerprint: expectedSas.fingerprint,
      card: this.getHostCard(),
    };
  }

  async #rpcSessionCreate(
    params: RemoteRpcMethods['session/create']['params'],
    ctx?: HandleRpcContext,
  ): Promise<RemoteRpcMethods['session/create']['result'] & { readonly supportsSteer: boolean }> {
    if (!params.requestId || typeof params.requestId !== 'string') {
      throw new Error('session/create requires a non-empty requestId.');
    }
    if (!params.prompt || typeof params.prompt !== 'string') {
      throw new Error('session/create requires a non-empty prompt.');
    }
    const policy = this.policyEngine.getPolicy();
    if (
      policy.unrestrictedTurbo !== true &&
      Buffer.byteLength(params.prompt, 'utf8') > DEFAULT_MAX_MESSAGE_BYTES
    ) {
      throw new Error(`Prompt exceeds ${DEFAULT_MAX_MESSAGE_BYTES} byte limit.`);
    }
    if (!params.lease) {
      throw new Error('session/create requires a signed CapabilityLease.');
    }

    const isolationMode: IsolationMode =
      params.isolationMode ?? (params.cwd ? 'none' : 'worktree');

    let swarmContext: SwarmSessionContext | undefined;
    if (params.swarmContext !== undefined) {
      const parsedSwarm = SwarmSessionContextSchema.safeParse(params.swarmContext);
      if (!parsedSwarm.success) {
        throw new Error(`Invalid swarmContext: ${parsedSwarm.error.message}`);
      }
      swarmContext = parsedSwarm.data;
    }

    let landingMode: LandingMode = 'patch';
    if (params.landingMode !== undefined) {
      const parsedLanding = LandingModeSchema.safeParse(params.landingMode);
      if (!parsedLanding.success) {
        throw new Error(`Invalid landingMode: ${parsedLanding.error.message}`);
      }
      landingMode = parsedLanding.data;
    }

    let requestedDriverKind: DriverKind | undefined;
    if (params.driverKind !== undefined) {
      const parsedKind = DriverKindSchema.safeParse(params.driverKind);
      if (!parsedKind.success) {
        throw new DriverRpcError(
          'DRIVER_NOT_ALLOWED',
          String(params.driverKind) as DriverKind,
          this.identity.hostId,
          `Unknown or unsupported driverKind "${String(params.driverKind)}".`,
        );
      }
      requestedDriverKind = parsedKind.data;
    }

    let driverProfile: string | undefined;
    if (params.driverProfile !== undefined) {
      const parsedProfile = DriverProfileIdSchema.safeParse(params.driverProfile);
      if (!parsedProfile.success) {
        throw new Error(`Invalid driverProfile: ${parsedProfile.error.message}`);
      }
      driverProfile = parsedProfile.data;
    }

    let validatedIncomingChain: readonly DelegationHop[] = [];
    if (params.delegationChain !== undefined) {
      const parsedChain = DelegationChainSchema.safeParse(params.delegationChain);
      if (!parsedChain.success) {
        throw new Error(`Invalid delegationChain: ${parsedChain.error.message}`);
      }
      validatedIncomingChain = parsedChain.data;
    }

    // Verify peer & lease BEFORE checking idempotency cache so untrusted callers cannot probe cache
    const idempPayload = {
      method: 'session/create',
      prompt: params.prompt,
      workspaceId: params.workspaceId,
      cwd: params.cwd,
      isolationMode,
      baseBranch: params.baseBranch,
      callerMode: params.callerMode,
      requestedMode: params.requestedMode,
      agentName: params.agentName,
      model: params.model,
      driverKind: requestedDriverKind,
      driverProfile,
      forkFromSessionId: params.forkFromSessionId,
      swarmContext,
      landingMode,
    };

    const localSelfPeer = this.#resolveLocalSelfAttachPeer(params.lease.issuerHostId, policy, ctx);
    const callerPeer = this.#assertRemoteAuthenticatedPeer(ctx);
    if (ctx?.authenticatedPeerHostId && params.lease.issuerHostId !== ctx.authenticatedPeerHostId) {
      throw new RemoteAdminForbiddenError(
        `FORBIDDEN: lease issuerHostId "${params.lease.issuerHostId}" does not match authenticated peer "${ctx.authenticatedPeerHostId}".`,
        'LEASE_PEER_MISMATCH',
        403,
      );
    }
    const peer = this.policyEngine.verifyPeerAndLease(params.lease, { localSelfPeer });
    if (callerPeer && peer.peerHostId !== callerPeer.peerHostId) {
      throw new RemoteAdminForbiddenError(
        `FORBIDDEN: lease issuerHostId "${peer.peerHostId}" does not match authenticated peer "${callerPeer.peerHostId}".`,
        'LEASE_PEER_MISMATCH',
        403,
      );
    }
    const idemp = this.policyEngine.checkIdempotency<
      RemoteRpcMethods['session/create']['result'] & { readonly supportsSteer: boolean }
    >(
      peer.peerHostId,
      params.requestId,
      idempPayload,
    );
    if (idemp.status === 'replay') {
      return idemp.cachedResult;
    }

    this.#pendingCreations += 1;
    let worktreeHandle: WorktreeHandle | null = null;
    let preparedSwarmBoard: {
      readonly binding: SwarmBoardSessionBinding;
      readonly client: SwarmBoardClient | null;
      readonly pipeHandle: LocalIpcServerHandle;
      readonly pipePath: string;
      readonly pipeToken: string;
      readonly unsub: () => void;
    } | null = null;
    try {
      const auth = this.policyEngine.authorizeSessionCreate({
        lease: params.lease,
        callerMode: params.callerMode,
        requestedMode: params.requestedMode,
        workspaceId: params.workspaceId,
        cwd: params.cwd,
        isolationMode,
        originDepth: params.origin?.depth ?? 0,
        delegationChain: validatedIncomingChain,
        activeSessionCount: this.#countLiveSessions() + this.#pendingCreations - 1,
        localSelfPeer,
      });

      const driverAuth = this.policyEngine.authorizeDriverSelection(
        requestedDriverKind,
        auth.workspace,
      );
      if (!driverAuth.allowed) {
        this.auditLog.append({
          event: 'session.driver_rejected',
          effectiveMode: auth.effectiveMode,
          decision: 'deny',
          actor: peer.peerHostId,
          details: {
            code: driverAuth.code,
            requestedDriver: requestedDriverKind ?? null,
            resolvedDriver: driverAuth.driverKind,
            driverProfile: driverProfile ?? null,
            workspaceId: auth.workspace.id,
            reason: driverAuth.reason,
          },
        });
        throw new DriverRpcError(
          driverAuth.code,
          driverAuth.driverKind,
          this.identity.hostId,
          driverAuth.reason,
        );
      }

      const selectedDriverKind = driverAuth.driverKind;
      const selectedDriver = this.driverRegistry.get(selectedDriverKind);
      if (!selectedDriver || !this.driverRegistry.hasRealDriver(selectedDriverKind)) {
        const reason = `Driver "${selectedDriverKind}" is not enabled on host "${this.identity.hostId}".`;
        this.auditLog.append({
          event: 'session.driver_rejected',
          effectiveMode: auth.effectiveMode,
          decision: 'deny',
          actor: peer.peerHostId,
          details: {
            code: 'DRIVER_UNAVAILABLE',
            driverKind: selectedDriverKind,
            driverProfile: driverProfile ?? null,
            workspaceId: auth.workspace.id,
            reason,
          },
        });
        throw new DriverRpcError(
          'DRIVER_UNAVAILABLE',
          selectedDriverKind,
          this.identity.hostId,
          reason,
        );
      }

      const descriptors = await this.driverRegistry.getDescriptors();
      const selectedDesc = descriptors.find((d) => d.kind === selectedDriverKind);
      if (!selectedDesc || selectedDesc.available !== true) {
        const reason = selectedDesc?.details
          ? `Driver "${selectedDriverKind}" is currently unavailable: ${selectedDesc.details}`
          : `Driver "${selectedDriverKind}" is currently unavailable on host "${this.identity.hostId}".`;
        this.auditLog.append({
          event: 'session.driver_rejected',
          effectiveMode: auth.effectiveMode,
          decision: 'deny',
          actor: peer.peerHostId,
          details: {
            code: 'DRIVER_UNAVAILABLE',
            driverKind: selectedDriverKind,
            driverProfile: driverProfile ?? null,
            workspaceId: auth.workspace.id,
            reason,
          },
        });
        throw new DriverRpcError(
          'DRIVER_UNAVAILABLE',
          selectedDriverKind,
          this.identity.hostId,
          reason,
        );
      }

      const parentRecord = params.forkFromSessionId
        ? this.#sessions.get(params.forkFromSessionId)
        : undefined;
      if (params.forkFromSessionId) {
        if (!parentRecord) {
          if (ctx?.isRemote === true) {
            throw new Error(
              `Unknown forkFromSessionId "${params.forkFromSessionId}" on host "${this.identity.hostId}".`,
            );
          }
        } else {
          if (parentRecord.creatorPeerHostId !== peer.peerHostId) {
            throw new RemoteAdminForbiddenError(
              `FORBIDDEN: peer "${peer.peerHostId}" cannot fork session "${parentRecord.sessionId}" owned by another peer.`,
              'SESSION_OWNERSHIP_FORBIDDEN',
              403,
            );
          }
          if (parentRecord.workspace.id !== auth.workspace.id) {
            throw new Error(
              `Cannot fork session "${parentRecord.sessionId}" across workspaces ("${parentRecord.workspace.id}" -> "${auth.workspace.id}").`,
            );
          }
          if (parentRecord.driverKind !== selectedDriverKind) {
            throw new Error(
              `Cannot fork session "${parentRecord.sessionId}" across different drivers ("${parentRecord.driverKind}" -> "${selectedDriverKind}").`,
            );
          }
          if (PERMISSION_MODE_RANK[auth.effectiveMode] > PERMISSION_MODE_RANK[parentRecord.effectiveMode]) {
            throw new Error(
              `Cannot fork session "${parentRecord.sessionId}" into higher effectiveMode ("${parentRecord.effectiveMode}" -> "${auth.effectiveMode}").`,
            );
          }
          if (
            (parentRecord.useSandbox === true && auth.useSandbox === false) ||
            (parentRecord.unrestrictedTurbo !== true && auth.unrestrictedTurbo === true)
          ) {
            throw new Error(
              `Cannot fork session "${parentRecord.sessionId}" while disabling sandbox or elevating to unrestrictedTurbo.`,
            );
          }
        }
      }
      const forkFromDriverSessionId = params.forkFromSessionId
        ? parentRecord?.driverSessionId ?? params.forkFromSessionId
        : undefined;

      const sessionId = `sess-${randomUUID()}`;

      // Prepare workspace / Git worktree (FAILS CLOSED if isolationMode==='worktree' on non-Git repo)
      worktreeHandle = prepareSessionWorktree({
        workspace: auth.workspace,
        isolationMode,
        sessionId,
        worktreesBaseDir: this.#paths.worktreesDir,
        baseBranch: params.baseBranch,
      });

      const now = new Date().toISOString();
      const nextDepth = Math.max(
        params.origin?.depth ?? 0,
        validatedIncomingChain.length > 0 ? validatedIncomingChain.length + 1 : 0,
      );
      const delegationChain: DelegationHop[] = [
        ...validatedIncomingChain,
        {
          hostId: this.identity.hostId,
          sessionId,
          ...(params.agentName !== undefined ? { agentName: params.agentName } : {}),
          depth: nextDepth,
          effectiveMode: auth.effectiveMode,
        },
      ];

      // Sign tamper-evident multi-hop delegation context for child processes (fail closed — never drop chain).
      let childDelegationEnv: Record<string, string>;
      try {
        const delegationToken = createSignedDelegationToken({
          hops: delegationChain,
          parentEffectiveMode: auth.effectiveMode,
          signerPublicKeyPem: this.identity.publicKeyPem,
          signerPrivateKeyPem: this.identity.privateKeyPem,
        });
        childDelegationEnv = {
          [DELEGATION_ENV_VAR]: encodeDelegationToken(delegationToken),
        };
      } catch (tokenErr) {
        const reason = tokenErr instanceof Error ? tokenErr.message : String(tokenErr);
        this.auditLog.append({
          event: 'session.delegation_token_failed',
          sessionId,
          effectiveMode: auth.effectiveMode,
          decision: 'deny',
          actor: peer.peerHostId,
          details: {
            reason,
            delegationDepth: nextDepth,
            chainLength: delegationChain.length,
          },
        });
        throw new Error(`Security refusal: failed to sign child delegation token: ${reason}`);
      }

      // Optional Stage 2 distributed E2EE swarm board binding (NEVER log boardKeyB64u!)
      let swarmBoardBinding: SwarmBoardSessionBinding | undefined;
      if (params.swarmBoardBinding !== undefined) {
        swarmBoardBinding = SwarmBoardSessionBindingSchema.parse(params.swarmBoardBinding);
        preparedSwarmBoard = await this.#attachSessionSwarmBoard(sessionId, swarmBoardBinding);
        childDelegationEnv[SWARM_BOARD_PIPE_ENV_VAR] = preparedSwarmBoard.pipePath;
        childDelegationEnv[SWARM_BOARD_TOKEN_ENV_VAR] = preparedSwarmBoard.pipeToken;
      }

      const created = await selectedDriver.createSession({
        sessionId,
        cwd: worktreeHandle.workingDir,
        isolationMode,
        effectiveMode: auth.effectiveMode,
        sandbox: auth.useSandbox,
        unrestrictedTurbo: auth.unrestrictedTurbo,
        agentName: params.agentName,
        model: params.model,
        ...(driverProfile !== undefined ? { driverProfile } : {}),
        forkFromDriverSessionId,
        env: childDelegationEnv,
      });

      const rawInitiatorActor = (params as { readonly actor?: unknown }).actor;
      const initiatedByActor: SessionRecord['initiatedByActor'] =
        typeof rawInitiatorActor === 'string' &&
        (HUMAN_APPROVAL_ACTORS.has(rawInitiatorActor) ||
          rawInitiatorActor === 'mcp_agent' ||
          rawInitiatorActor === 'swarm_worker')
          ? (rawInitiatorActor as SessionRecord['initiatedByActor'])
          : undefined;

      const record: SessionRecord = {
        sessionId,
        driverKind: selectedDriverKind,
        ...(driverProfile !== undefined ? { driverProfile } : {}),
        driverSessionId: created.driverSessionId,
        hostId: this.identity.hostId,
        workspace: auth.workspace,
        synthesizedWorkspace: auth.synthesizedWorkspace,
        worktreeHandle,
        isolationMode,
        ...(swarmContext !== undefined ? { swarmContext } : {}),
        landingMode,
        creatorPeerHostId: peer.peerHostId,
        leaseMaxMode: params.lease.maxMode,
        leaseHumanAuthorized: params.lease.humanAuthorized,
        useSandbox: auth.useSandbox,
        unrestrictedTurbo: auth.unrestrictedTurbo,
        effectiveMode: auth.effectiveMode,
        ...(params.model !== undefined ? { model: params.model } : {}),
        ...(params.agentName !== undefined ? { agentName: params.agentName } : {}),
        supportsSteer: Boolean(created.supportsSteer),
        supportsFork: created.supportsFork,
        supportsModelSwitch: created.supportsModelSwitch ?? false,
        supportsModeSwitch: created.supportsModeSwitch ?? false,
        supportedModes: normalizePermissionModes(created.supportedModes),
        ...(initiatedByActor !== undefined ? { initiatedByActor } : {}),
        notInherited: auth.notInherited,
        origin: params.origin ?? {
          hostId: peer.peerHostId,
          depth: nextDepth,
          onComplete: 'notify_origin',
        },
        delegationChain,
        leaseMaxArtifactBytes: params.lease.maxArtifactBytes,
        createdAt: now,
        modifiedFiles: new Set(),
        turnTexts: new Map(),
        lifecycle: 'running',
        ephemeralBranch: undefined,
        lastEventSeq: this.#eventRing.currentSeq,
        activeTurnId: undefined,
        queuedCount: 0,
        latestSnapshot: undefined,
        updatedAt: now,
      };

      const compositeDriverKey = driverSessionKey(selectedDriverKind, created.driverSessionId);
      this.#sessions.set(sessionId, record);
      this.#driverToSessionId.set(compositeDriverKey, sessionId);
      this.#recordSessionHistory(record);
      if (preparedSwarmBoard) {
        this.#sessionSwarmBoards.set(sessionId, {
          binding: preparedSwarmBoard.binding,
          client: preparedSwarmBoard.client,
          pipeHandle: preparedSwarmBoard.pipeHandle,
          unsub: preparedSwarmBoard.unsub,
        });
        preparedSwarmBoard = null;
      }

      const createdEnv = this.#emitEvent(
        'session.created',
        {
          session: this.#toPublicSessionState(record, true),
          ...this.#sessionEventContext(record),
          supportedModes: created.supportedModes,
          supportsSteer: Boolean(record.supportsSteer),
          supportsFork: created.supportsFork,
        },
        {
          sessionId,
          origin: record.origin,
          delegationChain: record.delegationChain,
        },
      );
      record.lastEventSeq = createdEnv.eventSeq;

      // Kick off initial turn asynchronously
      const initialTurnId = `turn-${randomUUID()}`;
      record.activeTurnId = initialTurnId;
      record.turnTexts.set(initialTurnId, '');
      try {
        await selectedDriver.sendPrompt({
          driverSessionId: created.driverSessionId,
          turnId: initialTurnId,
          prompt: params.prompt,
          steer: false,
        });
      } catch (sendErr) {
        await this.#detachSessionSwarmBoard(sessionId);
        this.#sessions.delete(sessionId);
        this.#driverToSessionId.delete(compositeDriverKey);
        try {
          await selectedDriver.disposeSession(created.driverSessionId);
        } catch {
          // best-effort worker cleanup on initial sendPrompt failure
        }
        throw sendErr;
      }

      const result: RemoteRpcMethods['session/create']['result'] & {
        readonly supportsSteer: boolean;
      } = {
        session: this.#toPublicSessionState(record, true),
        effectiveMode: auth.effectiveMode,
        notInherited: auth.notInherited,
        supportsSteer: Boolean(record.supportsSteer),
        ...(worktreeHandle.branch !== undefined ? { worktreeBranch: worktreeHandle.branch } : {}),
      };

      this.policyEngine.storeIdempotency(peer.peerHostId, params.requestId, idempPayload, result);
      return result;
    } catch (err) {
      if (preparedSwarmBoard) {
        try {
          preparedSwarmBoard.unsub();
          preparedSwarmBoard.client?.close();
          await preparedSwarmBoard.pipeHandle.close();
        } catch {
          // ignore cleanup failure on creation error
        }
      }
      if (worktreeHandle && worktreeHandle.isManagedWorktree) {
        try {
          cleanupWorktree(worktreeHandle, { removeBranch: true });
        } catch {
          // ignore cleanup failure on creation error
        }
      }
      throw err;
    } finally {
      this.#pendingCreations = Math.max(0, this.#pendingCreations - 1);
    }
  }

  async #rpcSessionMessage(
    params: RemoteRpcMethods['session/message']['params'],
    ctx?: HandleRpcContext,
  ): Promise<RemoteRpcMethods['session/message']['result']> {
    if (!params.requestId || typeof params.requestId !== 'string') {
      throw new Error('session/message requires a non-empty requestId.');
    }
    if (!params.message || typeof params.message !== 'string') {
      throw new Error('session/message requires a non-empty message.');
    }
    const policy = this.policyEngine.getPolicy();
    if (
      policy.unrestrictedTurbo !== true &&
      Buffer.byteLength(params.message, 'utf8') > DEFAULT_MAX_MESSAGE_BYTES
    ) {
      throw new Error(`Message exceeds ${DEFAULT_MAX_MESSAGE_BYTES} byte limit.`);
    }
    if (!params.lease) {
      throw new Error('session/message requires a signed CapabilityLease.');
    }

    const record = this.#requireSession(params.sessionId);
    this.#assertSessionOwnership(record, ctx);
    if (record.lifecycle === 'disposed') {
      throw new Error(`Session "${params.sessionId}" has already been disposed.`);
    }

    if (ctx?.authenticatedPeerHostId && params.lease.issuerHostId !== ctx.authenticatedPeerHostId) {
      throw new RemoteAdminForbiddenError(
        `FORBIDDEN: lease issuerHostId "${params.lease.issuerHostId}" does not match authenticated peer "${ctx.authenticatedPeerHostId}".`,
        'LEASE_PEER_MISMATCH',
        403,
      );
    }

    const localSelfPeer = this.#resolveLocalSelfAttachPeer(params.lease.issuerHostId, policy, ctx);
    const peer = this.policyEngine.verifyPeerAndLease(params.lease, {
      workspaceId: record.workspace.id,
      localSelfPeer,
    });
    if (!localSelfPeer) {
      const sharing = policy.sessionSharingPolicy ?? 'owner_full';
      const callerIsCreator = peer.peerHostId === record.creatorPeerHostId;
      const callerIsAuthorizedSameOwner =
        !callerIsCreator &&
        sharing === 'owner_full' &&
        isSameOwnerPeer(peer, policy) &&
        PERMISSION_MODE_RANK[peer.maxAllowedMode] >= PERMISSION_MODE_RANK[record.effectiveMode] &&
        PERMISSION_MODE_RANK[params.lease.maxMode] >= PERMISSION_MODE_RANK[record.effectiveMode];
      if (!callerIsCreator && !callerIsAuthorizedSameOwner) {
        throw new RemoteAdminForbiddenError(
          `FORBIDDEN: peer "${peer.peerHostId}" does not own session "${record.sessionId}".`,
          'SESSION_OWNERSHIP_FORBIDDEN',
          403,
        );
      }
    }

    const idempPayload = {
      method: 'session/message',
      sessionId: params.sessionId,
      message: params.message,
      mode: params.mode,
    };
    const idemp = this.policyEngine.checkIdempotency<RemoteRpcMethods['session/message']['result']>(
      peer.peerHostId,
      params.requestId,
      idempPayload,
    );
    if (idemp.status === 'replay') {
      return idemp.cachedResult;
    }

    const sessionDriver = this.driverRegistry.get(record.driverKind);
    if (!sessionDriver) {
      throw new DriverRpcError(
        'DRIVER_UNAVAILABLE',
        record.driverKind,
        this.identity.hostId,
        `Driver "${record.driverKind}" for session "${record.sessionId}" is not registered.`,
      );
    }

    if (params.mode === 'steer' && !record.supportsSteer) {
      const steerErr = new Error(
        `STEER_UNSUPPORTED: Session "${record.sessionId}" (driver=${record.driverKind}) does not support mid-turn steer (supportsSteer=false). Re-send with mode="queue" and call cancel_remote_turn to preempt the active turn.`,
      ) as Error & { code?: string };
      steerErr.code = 'STEER_UNSUPPORTED';
      this.auditLog.append({
        sessionId: record.sessionId,
        event: 'session.message_rejected',
        effectiveMode: record.effectiveMode,
        decision: 'deny',
        actor: peer.peerHostId,
        details: {
          requestId: params.requestId,
          requestedMode: params.mode,
          code: 'STEER_UNSUPPORTED',
          driverKind: record.driverKind,
        },
      });
      throw steerErr;
    }

    this.policyEngine.checkRateLimit(record.sessionId, params.lease);

    const turnId = `turn-${randomUUID()}`;
    record.turnTexts.set(turnId, '');

    let res: Awaited<ReturnType<HostDriver['sendPrompt']>>;
    try {
      res = await sessionDriver.sendPrompt({
        driverSessionId: record.driverSessionId,
        turnId,
        prompt: params.message,
        steer: params.mode === 'steer',
        requestId: params.requestId,
        mode: params.mode,
      });
    } catch (sendErr) {
      record.turnTexts.delete(turnId);
      throw sendErr;
    }

    const liveQueue = sessionDriver.getTurnQueue?.(record.driverSessionId);
    record.queuedCount = liveQueue ? liveQueue.length : res.queuedCount;
    if (res.status === 'sent') {
      record.activeTurnId = res.turnId;
      if (record.lifecycle !== 'needs_input') {
        record.lifecycle = 'running';
      }
    } else if (res.status === 'queued') {
      const qEnv = this.#emitEvent(
        'session.queue_updated',
        {
          sessionId: record.sessionId,
          queuedCount: record.queuedCount,
          queue: liveQueue ?? [],
          ...this.#sessionEventContext(record),
        },
        {
          sessionId: record.sessionId,
          turnId: res.turnId,
          origin: record.origin,
          delegationChain: record.delegationChain,
        },
      );
      record.lastEventSeq = qEnv.eventSeq;
    }
    record.updatedAt = new Date().toISOString();

    this.auditLog.append({
      sessionId: record.sessionId,
      event: 'session.message',
      effectiveMode: record.effectiveMode,
      decision: 'allow',
      actor: peer.peerHostId,
      details: {
        requestId: params.requestId,
        requestedMode: params.mode,
        status: res.status,
        turnId: res.turnId,
        queuedCount: res.queuedCount,
      },
    });

    this.policyEngine.storeIdempotency(peer.peerHostId, params.requestId, idempPayload, res);
    return res;
  }

  #rpcSessionGet(
    params: RemoteRpcMethods['session/get']['params'],
    ctx?: HandleRpcContext,
  ): RemoteSessionState {
    const live = this.#sessions.get(params.sessionId);
    if (live) {
      this.#assertSessionOwnership(live, ctx, 'read');
      return this.#boundSessionSnapshotForRpc(
        this.#toPublicSessionState(
          live,
          params.includePendingApprovals !== false,
          this.#computeSessionOwnerScope(live.creatorPeerHostId, ctx),
        ),
        params.maxSnapshotBytes,
      );
    }
    const hist = this.sessionHistory.get(params.sessionId);
    if (!hist) {
      throw new Error(`Unknown sessionId "${params.sessionId}".`);
    }
    this.#assertCreatorPeerOwnership(
      hist.creatorPeerHostId,
      hist.session.effectiveMode,
      params.sessionId,
      ctx,
      'read',
    );
    return this.#boundSessionSnapshotForRpc(
      {
        ...hist.session,
        maxSnapshotBytes: this.#getEffectiveMaxSnapshotBytes(),
        persistedHistory: true,
        ownerScope: this.#computeSessionOwnerScope(hist.creatorPeerHostId, ctx),
      },
      params.maxSnapshotBytes,
    );
  }

  #rpcSessionList(
    params: RemoteRpcMethods['session/list']['params'],
    ctx?: HandleRpcContext,
  ): {
    sessions: RemoteSessionState[];
  } {
    const callerPeer = this.#assertRemoteAuthenticatedPeer(ctx);
    const includeDisposed = params?.includeDisposed === true;
    const includeHistory = params?.includeHistory === true;
    const policy = this.policyEngine.getPolicy();
    const sharing = policy.sessionSharingPolicy ?? 'owner_full';
    const allowSameOwnerRead =
      callerPeer !== null && sharing !== 'peer_isolated' && isSameOwnerPeer(callerPeer, policy);

    const sessions: RemoteSessionState[] = [];
    const seenIds = new Set<string>();

    for (const rec of this.#sessions.values()) {
      if (!includeDisposed && rec.lifecycle === 'disposed') continue;
      if (callerPeer && rec.creatorPeerHostId !== callerPeer.peerHostId && !allowSameOwnerRead) {
        continue;
      }
      seenIds.add(rec.sessionId);
      sessions.push(
        this.#toPublicSessionState(
          rec,
          true,
          this.#computeSessionOwnerScope(rec.creatorPeerHostId, ctx),
        ),
      );
    }

    if (includeHistory) {
      for (const hist of this.sessionHistory.list()) {
        if (seenIds.has(hist.session.sessionId)) continue;
        if (callerPeer && hist.creatorPeerHostId !== callerPeer.peerHostId && !allowSameOwnerRead) {
          continue;
        }
        seenIds.add(hist.session.sessionId);
        sessions.push({
          ...hist.session,
          maxSnapshotBytes: this.#getEffectiveMaxSnapshotBytes(),
          persistedHistory: true,
          ownerScope: this.#computeSessionOwnerScope(hist.creatorPeerHostId, ctx),
        });
      }
    }

    return { sessions };
  }

  async #rpcSessionCancel(
    params: RemoteRpcMethods['session/cancel']['params'],
    ctx?: HandleRpcContext,
  ): Promise<RemoteRpcMethods['session/cancel']['result']> {
    const record = this.#requireSession(params.sessionId);
    this.#assertSessionOwnership(record, ctx);
    if (record.lifecycle === 'disposed') {
      return { status: 'idle', sessionId: record.sessionId };
    }

    const wasActive =
      record.activeTurnId !== undefined ||
      record.lifecycle === 'running' ||
      record.lifecycle === 'needs_input';

    await this.approvalQueue.cancelForSession(record.sessionId, params.reason ?? 'Turn cancelled');

    if (wasActive) {
      record.lifecycle = 'cancelling';
      record.updatedAt = new Date().toISOString();
      const sessionDriver = this.driverRegistry.get(record.driverKind);
      if (sessionDriver) {
        await sessionDriver.cancelTurn(record.driverSessionId, params.reason);
      }
      this.auditLog.append({
        sessionId: record.sessionId,
        event: 'session.cancel',
        effectiveMode: record.effectiveMode,
        details: { driverKind: record.driverKind, reason: params.reason },
      });
      return { status: 'cancelling', sessionId: record.sessionId };
    }

    return { status: 'idle', sessionId: record.sessionId };
  }

  async #rpcSessionDispose(
    params: RemoteRpcMethods['session/dispose']['params'],
    ctx?: HandleRpcContext,
  ): Promise<RemoteRpcMethods['session/dispose']['result']> {
    const record = this.#requireSession(params.sessionId);
    this.#assertSessionOwnership(record, ctx);
    if (record.lifecycle === 'disposed') {
      return { status: 'disposed', worktreeRemoved: false };
    }
    const worktreeRemoved = await this.#disposeSessionInternal(
      record,
      params.removeWorktree !== false,
    );
    return { status: 'disposed', worktreeRemoved };
  }

  #rpcSessionPushEphemeralBranch(
    params: RemoteRpcMethods['session/pushEphemeralBranch']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['session/pushEphemeralBranch']['result'] {
    if (!params.sessionId || typeof params.sessionId !== 'string') {
      throw new Error('session/pushEphemeralBranch requires a non-empty sessionId.');
    }
    const record = this.#requireSession(params.sessionId);
    this.#assertSessionOwnership(record, ctx);
    if (record.lifecycle === 'disposed') {
      throw new Error(`Session "${record.sessionId}" has already been disposed.`);
    }

    const peerHostId = ctx?.authenticatedPeerHostId ?? record.creatorPeerHostId;
    const auth = this.policyEngine.authorizeEphemeralBranchPush({
      sessionId: record.sessionId,
      workspace: record.workspace,
      synthesizedWorkspace: record.synthesizedWorkspace,
      isolationMode: record.isolationMode,
      effectiveMode: record.effectiveMode,
      swarmContext: record.swarmContext,
      requestedRemoteName: params.remoteName,
      actorPeerHostId: peerHostId,
    });

    let pushed: EphemeralBranchResult;
    try {
      pushed = pushEphemeralSwarmBranch(record.worktreeHandle.workingDir, {
        swarmId: record.swarmContext!.swarmId,
        workerName: record.swarmContext!.workerName,
        branchName: auth.branchName,
        remoteName: auth.remoteName,
        commitMessage: params.commitMessage,
      });
    } catch (err) {
      this.auditLog.append({
        sessionId: record.sessionId,
        event: 'session.ephemeral_branch_push_failed',
        effectiveMode: record.effectiveMode,
        decision: 'deny',
        actor: peerHostId,
        details: {
          peerHostId,
          workspaceId: record.workspace.id,
          synthesizedWorkspace: record.synthesizedWorkspace,
          branchName: auth.branchName,
          remoteName: auth.remoteName,
          error: err instanceof Error ? err.message : String(err),
        },
      });
      throw err;
    }

    record.ephemeralBranch = pushed;
    record.updatedAt = new Date().toISOString();

    this.auditLog.append({
      sessionId: record.sessionId,
      event: 'session.ephemeral_branch_pushed',
      effectiveMode: record.effectiveMode,
      decision: 'allow',
      actor: peerHostId,
      details: {
        peerHostId,
        workspaceId: record.workspace.id,
        synthesizedWorkspace: record.synthesizedWorkspace,
        swarmId: record.swarmContext!.swarmId,
        workerName: record.swarmContext!.workerName,
        ...(record.swarmContext?.threadId !== undefined
          ? { threadId: record.swarmContext.threadId }
          : {}),
        branchName: pushed.branchName,
        commitSha: pushed.commitSha,
        remoteName: pushed.remoteName,
      },
    });

    const env = this.#emitEvent(
      'session.state',
      {
        lifecycle: record.lifecycle,
        session: this.#toPublicSessionState(record, true),
        ...this.#sessionEventContext(record),
      },
      {
        sessionId: record.sessionId,
        origin: record.origin,
        delegationChain: record.delegationChain,
      },
    );
    record.lastEventSeq = env.eventSeq;

    return pushed;
  }

  async #rpcApprovalResolve(
    params: RemoteRpcMethods['approval/resolve']['params'],
    ctx?: HandleRpcContext,
  ): Promise<RemoteRpcMethods['approval/resolve']['result']> {
    const parsed = ApprovalDecisionSchema.safeParse(params.decision);
    if (!parsed.success) {
      throw new Error(`Invalid ApprovalDecision: ${parsed.error.message}`);
    }
    const decision = parsed.data;
    const callerPeer = this.#assertRemoteAuthenticatedPeer(ctx);
    if (callerPeer) {
      const existing = this.approvalQueue.get(decision.approvalId);
      const targetSessionId = existing?.sessionId ?? decision.sessionId;
      const record = this.#requireSession(targetSessionId);
      this.#assertSessionOwnership(record, ctx);
    }
    return this.approvalQueue.resolve(decision, (d) =>
      this.policyEngine.verifyHumanApprovalDecision(d),
    );
  }

  #rpcArtifactExportPatch(
    params: RemoteRpcMethods['artifact/exportPatch']['params'],
    ctx?: HandleRpcContext,
  ) {
    const record = this.#requireSession(params.sessionId);
    this.#assertSessionOwnership(record, ctx, 'read');
    const policy = this.policyEngine.getPolicy();
    return exportSessionPatch(
      {
        sessionId: record.sessionId,
        workingDir: record.worktreeHandle.workingDir,
        workspace: record.workspace,
        leaseMaxArtifactBytes: record.leaseMaxArtifactBytes,
        unrestricted: record.effectiveMode === 'turbo' && policy.unrestrictedTurbo === true,
      },
      params,
      policy,
      this.auditLog,
    );
  }

  #rpcArtifactFetch(
    params: RemoteRpcMethods['artifact/fetch']['params'],
    ctx?: HandleRpcContext,
  ) {
    const record = this.#requireSession(params.sessionId);
    this.#assertSessionOwnership(record, ctx, 'read');
    const policy = this.policyEngine.getPolicy();
    return fetchSessionArtifact(
      {
        sessionId: record.sessionId,
        workingDir: record.worktreeHandle.workingDir,
        workspace: record.workspace,
        leaseMaxArtifactBytes: record.leaseMaxArtifactBytes,
        unrestricted: record.effectiveMode === 'turbo' && policy.unrestrictedTurbo === true,
      },
      params,
      policy,
      this.auditLog,
    );
  }

  #rpcArtifactStage(
    params: RemoteRpcMethods['artifact/stage']['params'],
    ctx?: HandleRpcContext,
  ) {
    const record = this.#requireSession(params.sessionId);
    this.#assertSessionOwnership(record, ctx);
    const policy = this.policyEngine.getPolicy();
    return stageSessionContext(
      {
        sessionId: record.sessionId,
        workingDir: record.worktreeHandle.workingDir,
        workspace: record.workspace,
        leaseMaxArtifactBytes: record.leaseMaxArtifactBytes,
        unrestricted: record.effectiveMode === 'turbo' && policy.unrestrictedTurbo === true,
      },
      params,
      policy,
      this.auditLog,
    );
  }

  // -------------------------------------------------------------------------
  // Driver Event & Permission Interception Handlers
  // -------------------------------------------------------------------------

  #handleDriverEvent(driverKind: DriverKind, ev: DriverEvent): void {
    const sessionId = this.#driverToSessionId.get(driverSessionKey(driverKind, ev.driverSessionId));
    if (!sessionId) return;
    const record = this.#sessions.get(sessionId);
    if (!record || record.lifecycle === 'disposed') return;

    const maxSnapBytes = this.#getEffectiveMaxSnapshotBytes();
    const now = ev.timestamp || new Date().toISOString();
    record.updatedAt = now;

    switch (ev.type) {
      case 'turn.started': {
        record.activeTurnId = ev.turnId;
        const liveQueue = this.driverRegistry
          .get(record.driverKind)
          ?.getTurnQueue?.(record.driverSessionId);
        if (liveQueue) {
          record.queuedCount = liveQueue.length;
        } else if (record.queuedCount > 0 && record.turnTexts.has(ev.turnId)) {
          record.queuedCount = Math.max(0, record.queuedCount - 1);
        }
        if (!record.turnTexts.has(ev.turnId)) {
          record.turnTexts.set(ev.turnId, '');
        }
        if (record.lifecycle !== 'needs_input') {
          record.lifecycle = 'running';
        }
        const env = this.#emitEvent(
          'turn.started',
          { turnId: ev.turnId, ...this.#sessionEventContext(record) },
          {
            sessionId: record.sessionId,
            turnId: ev.turnId,
            origin: record.origin,
            delegationChain: record.delegationChain,
          },
        );
        record.lastEventSeq = env.eventSeq;
        break;
      }

      case 'turn.delta': {
        if (ev.channel !== 'thought') {
          const prev = record.turnTexts.get(ev.turnId) ?? '';
          const combined = prev + ev.text;
          const turnCap = maxSnapBytes <= 0 ? 0 : Math.max(MAX_TURN_TEXT_BUFFER_BYTES, maxSnapBytes);
          const bounded =
            turnCap > 0 && Buffer.byteLength(combined, 'utf8') > turnCap
              ? truncateSnapshot(combined, turnCap).text
              : combined;
          record.turnTexts.set(ev.turnId, bounded);
          const snap = truncateSnapshot(bounded, maxSnapBytes);
          record.latestSnapshot = {
            turnId: ev.turnId,
            status: record.lifecycle === 'needs_input' ? 'needs_input' : 'running',
            text: snap.text,
            truncated: snap.truncated,
            modifiedFiles: [...record.modifiedFiles].sort(),
            updatedAt: now,
          };
        }
        const env = this.#emitEvent(
          'turn.delta',
          {
            text: ev.text,
            ...(ev.channel !== undefined ? { channel: ev.channel } : {}),
            ...this.#sessionEventContext(record),
          },
          {
            sessionId: record.sessionId,
            turnId: ev.turnId,
            origin: record.origin,
            delegationChain: record.delegationChain,
          },
        );
        record.lastEventSeq = env.eventSeq;
        break;
      }

      case 'turn.tool_call': {
        const normalizedAffectedPaths =
          ev.affectedPaths !== undefined
            ? dedupeAffectedPaths(ev.affectedPaths, process.platform)
            : undefined;
        if (
          normalizedAffectedPaths &&
          normalizedAffectedPaths.length > 0 &&
          isMutatingToolName(ev.toolName)
        ) {
          this.#addNormalizedModifiedPaths(record, normalizedAffectedPaths);
        }
        const env = this.#emitEvent(
          'turn.tool_call',
          {
            toolCallId: ev.toolCallId,
            toolName: ev.toolName,
            status: ev.status,
            ...(ev.sourceAgent !== undefined ? { sourceAgent: ev.sourceAgent } : {}),
            ...(ev.subagentId !== undefined ? { subagentId: ev.subagentId } : {}),
            ...(ev.summary !== undefined ? { summary: ev.summary } : {}),
            ...(normalizedAffectedPaths !== undefined && normalizedAffectedPaths.length > 0
              ? { affectedPaths: normalizedAffectedPaths }
              : {}),
            ...this.#sessionEventContext(record),
          },
          {
            sessionId: record.sessionId,
            turnId: ev.turnId,
            origin: record.origin,
            delegationChain: record.delegationChain,
          },
        );
        record.lastEventSeq = env.eventSeq;
        break;
      }

      case 'turn.diff': {
        const normalizedDiffPaths = this.#addNormalizedModifiedPaths(record, [ev.path]);
        const reportedPath = normalizedDiffPaths[0] ?? ev.path;
        const env = this.#emitEvent(
          'turn.diff',
          { path: reportedPath, diff: ev.diff, ...this.#sessionEventContext(record) },
          {
            sessionId: record.sessionId,
            turnId: ev.turnId,
            origin: record.origin,
            delegationChain: record.delegationChain,
          },
        );
        record.lastEventSeq = env.eventSeq;
        break;
      }

      case 'turn.completed': {
        this.#addNormalizedModifiedPaths(record, ev.modifiedFiles);
        const finalText = ev.text || record.turnTexts.get(ev.turnId) || '';
        const snap = truncateSnapshot(finalText, maxSnapBytes);
        record.latestSnapshot = {
          turnId: ev.turnId,
          status: 'completed',
          text: snap.text,
          truncated: snap.truncated,
          modifiedFiles: [...record.modifiedFiles].sort(),
          updatedAt: now,
        };
        if (record.activeTurnId === ev.turnId) {
          record.activeTurnId = undefined;
        }
        const hasPendingApprovals = this.approvalQueue.listPending(record.sessionId).length > 0;
        if (!hasPendingApprovals && record.queuedCount === 0) {
          record.lifecycle = 'completed';
        }
        const env = this.#emitEvent(
          'turn.completed',
          {
            snapshot: record.latestSnapshot,
            ...(ev.stopReason !== undefined ? { stopReason: ev.stopReason } : {}),
            ...this.#sessionEventContext(record),
          },
          {
            sessionId: record.sessionId,
            turnId: ev.turnId,
            origin: record.origin,
            delegationChain: record.delegationChain,
          },
        );
        record.lastEventSeq = env.eventSeq;
        this.#recordSessionHistory(record);
        this.auditLog.append({
          sessionId: record.sessionId,
          event: 'turn.completed',
          effectiveMode: record.effectiveMode,
          details: {
            turnId: ev.turnId,
            modifiedFileCount: record.modifiedFiles.size,
            truncated: snap.truncated,
          },
        });
        break;
      }

      case 'turn.failed': {
        const prevText = record.turnTexts.get(ev.turnId) ?? '';
        const snap = truncateSnapshot(prevText, maxSnapBytes);
        record.latestSnapshot = {
          turnId: ev.turnId,
          status: 'failed',
          text: snap.text,
          truncated: snap.truncated,
          error: ev.error,
          modifiedFiles: [...record.modifiedFiles].sort(),
          updatedAt: now,
        };
        if (record.activeTurnId === ev.turnId) {
          record.activeTurnId = undefined;
        }
        record.lifecycle = 'failed';
        const env = this.#emitEvent(
          'turn.failed',
          {
            error: ev.error,
            snapshot: record.latestSnapshot,
            ...this.#sessionEventContext(record),
          },
          {
            sessionId: record.sessionId,
            turnId: ev.turnId,
            origin: record.origin,
            delegationChain: record.delegationChain,
          },
        );
        record.lastEventSeq = env.eventSeq;
        this.#recordSessionHistory(record);
        this.auditLog.append({
          sessionId: record.sessionId,
          event: 'turn.failed',
          effectiveMode: record.effectiveMode,
          details: { turnId: ev.turnId, error: ev.error },
        });
        break;
      }

      case 'turn.cancelled': {
        const prevText = record.turnTexts.get(ev.turnId) ?? '';
        const snap = truncateSnapshot(prevText, maxSnapBytes);
        record.latestSnapshot = {
          turnId: ev.turnId,
          status: 'cancelled',
          text: snap.text,
          truncated: snap.truncated,
          ...(ev.reason !== undefined ? { error: ev.reason } : {}),
          modifiedFiles: [...record.modifiedFiles].sort(),
          updatedAt: now,
        };
        if (record.activeTurnId === ev.turnId || record.activeTurnId === undefined) {
          record.activeTurnId = undefined;
          record.lifecycle = 'idle';
        }
        const env = this.#emitEvent(
          'turn.cancelled',
          {
            ...(ev.reason !== undefined ? { reason: ev.reason } : {}),
            snapshot: record.latestSnapshot,
            ...this.#sessionEventContext(record),
          },
          {
            sessionId: record.sessionId,
            turnId: ev.turnId,
            origin: record.origin,
            delegationChain: record.delegationChain,
          },
        );
        record.lastEventSeq = env.eventSeq;
        this.#recordSessionHistory(record);
        break;
      }

      case 'session.exited': {
        void this.#detachSessionSwarmBoard(record.sessionId);
        void this.approvalQueue.cancelForSession(
          record.sessionId,
          `Driver "${record.driverKind}" worker exited`,
        );
        if (record.lifecycle === 'running' || record.lifecycle === 'needs_input') {
          record.lifecycle = 'failed';
        }
        const env = this.#emitEvent(
          'session.state',
          {
            lifecycle: record.lifecycle,
            exitCode: ev.code,
            signal: ev.signal,
            ...this.#sessionEventContext(record),
          },
          {
            sessionId: record.sessionId,
            origin: record.origin,
            delegationChain: record.delegationChain,
          },
        );
        record.lastEventSeq = env.eventSeq;
        this.#recordSessionHistory(record);
        break;
      }
    }
  }

  async #handleDriverPermission(
    driverKind: DriverKind,
    prompt: DriverPermissionPrompt,
  ): Promise<void> {
    const sessionId = this.#driverToSessionId.get(
      driverSessionKey(driverKind, prompt.driverSessionId),
    );
    const record = sessionId ? this.#sessions.get(sessionId) : undefined;
    const targetDriver = this.driverRegistry.get(record?.driverKind ?? driverKind);

    if (!record || record.lifecycle === 'disposed') {
      if (targetDriver) {
        await targetDriver.respondPermission(prompt.promptId, {
          outcome: 'deny',
          reason: 'Unknown or disposed session.',
        });
      }
      return;
    }

    const evalRes = this.policyEngine.evaluateDriverPermission(
      {
        sessionId: record.sessionId,
        effectiveMode: record.effectiveMode,
        workingDir: record.worktreeHandle.workingDir,
      },
      prompt,
    );

    if (evalRes.action === 'allow') {
      if (targetDriver) {
        await targetDriver.respondPermission(prompt.promptId, {
          outcome: 'allow',
          reason: evalRes.reason,
        });
      }
      return;
    }

    if (evalRes.action === 'deny') {
      if (targetDriver) {
        await targetDriver.respondPermission(prompt.promptId, {
          outcome: 'deny',
          reason: `Denied by host policy (${evalRes.reason}${evalRes.matchedRule ? `: ${evalRes.matchedRule}` : ''})`,
        });
      }
      return;
    }

    // evalRes.action === 'ask_human' -> hold prompt in ApprovalQueue until human-signed resolution or TTL expiry
    const reasonForEscalation: ApprovalRequest['reasonForEscalation'] =
      evalRes.reason === 'elicitation' ||
      evalRes.reason === 'host_ask_rule' ||
      evalRes.reason === 'sandbox_auto_escalation'
        ? evalRes.reason
        : 'bridged_mode';

    const approval = this.approvalQueue.enqueue({
      hostId: this.identity.hostId,
      sessionId: record.sessionId,
      turnId: prompt.turnId,
      kind: prompt.kind,
      sourceAgent: prompt.sourceAgent,
      toolName: prompt.toolName,
      toolSummary: prompt.toolSummary,
      argumentsPreview: prompt.argumentsPreview,
      affectedPaths: prompt.affectedPaths,
      reasonForEscalation,
      options: prompt.options,
      timeoutSec: this.policyEngine.getPolicy().approvalTimeoutSec,
      onDecision: async (resp) => {
        const sessionDriver = this.driverRegistry.get(record.driverKind);
        if (sessionDriver) {
          await sessionDriver.respondPermission(prompt.promptId, resp);
        }
      },
    });

    record.lifecycle = 'needs_input';
    record.updatedAt = new Date().toISOString();

    const env = this.#emitEvent(
      'approval.requested',
      { approval, ...this.#sessionEventContext(record) },
      {
        sessionId: record.sessionId,
        turnId: prompt.turnId,
        origin: record.origin,
        delegationChain: record.delegationChain,
      },
    );
    record.lastEventSeq = env.eventSeq;
  }

  #onApprovalResolved(resolvedReq: ApprovalRequest): void {
    const record = this.#sessions.get(resolvedReq.sessionId);
    this.auditLog.append({
      sessionId: resolvedReq.sessionId,
      event: 'approval.resolved',
      effectiveMode: record?.effectiveMode,
      decision: resolvedReq.status,
      actor: resolvedReq.resolvedBy?.actor,
      details: {
        approvalId: resolvedReq.approvalId,
        turnId: resolvedReq.turnId,
        toolName: resolvedReq.toolName,
        reasonForEscalation: resolvedReq.reasonForEscalation,
      },
    });

    if (record && record.lifecycle === 'needs_input') {
      if (this.approvalQueue.listPending(record.sessionId).length === 0) {
        record.lifecycle = record.activeTurnId ? 'running' : 'idle';
        record.updatedAt = new Date().toISOString();
      }
    }

    const env = this.#emitEvent(
      'approval.resolved',
      { approval: resolvedReq, ...(record ? this.#sessionEventContext(record) : {}) },
      {
        sessionId: resolvedReq.sessionId,
        turnId: resolvedReq.turnId,
        origin: record?.origin,
        delegationChain: record?.delegationChain,
      },
    );
    if (record) {
      record.lastEventSeq = env.eventSeq;
    }
  }

  async #disposeSessionInternal(record: SessionRecord, removeWorktree: boolean): Promise<boolean> {
    await this.#detachSessionSwarmBoard(record.sessionId);
    await this.approvalQueue.cancelForSession(record.sessionId, 'Session disposed');
    const sessionDriver = this.driverRegistry.get(record.driverKind);
    if (sessionDriver) {
      await sessionDriver.disposeSession(record.driverSessionId);
    }

    let worktreeRemoved = false;
    if (removeWorktree && record.worktreeHandle.isManagedWorktree) {
      worktreeRemoved = cleanupWorktree(record.worktreeHandle, { removeBranch: true });
    }

    record.lifecycle = 'disposed';
    record.activeTurnId = undefined;
    record.queuedCount = 0;
    record.turnTexts.clear();
    record.updatedAt = new Date().toISOString();
    this.#driverToSessionId.delete(driverSessionKey(record.driverKind, record.driverSessionId));
    this.#pruneDisposedSessionsIfNeeded();

    const env = this.#emitEvent(
      'session.disposed',
      { sessionId: record.sessionId, worktreeRemoved, ...this.#sessionEventContext(record) },
      {
        sessionId: record.sessionId,
        origin: record.origin,
        delegationChain: record.delegationChain,
      },
    );
    record.lastEventSeq = env.eventSeq;
    this.#recordSessionHistory(record);

    this.auditLog.append({
      sessionId: record.sessionId,
      event: 'session.disposed',
      effectiveMode: record.effectiveMode,
      details: { worktreeRemoved },
    });

    return worktreeRemoved;
  }

  // -------------------------------------------------------------------------
  // Stage 2: Distributed E2EE Swarm Board Wakeup & Single-Swarm Worker IPC
  // -------------------------------------------------------------------------

  async #detachSessionSwarmBoard(sessionId: string): Promise<void> {
    const attached = this.#sessionSwarmBoards.get(sessionId);
    if (!attached) return;
    this.#sessionSwarmBoards.delete(sessionId);
    try {
      attached.unsub();
    } catch {
      // ignore
    }
    try {
      attached.client?.close();
    } catch {
      // ignore
    }
    try {
      await attached.pipeHandle.close();
    } catch {
      // ignore
    }
  }

  async #attachSessionSwarmBoard(
    sessionId: string,
    binding: SwarmBoardSessionBinding,
  ): Promise<{
    readonly binding: SwarmBoardSessionBinding;
    readonly client: SwarmBoardClient | null;
    readonly pipeHandle: LocalIpcServerHandle;
    readonly pipePath: string;
    readonly pipeToken: string;
    readonly unsub: () => void;
  }> {
    const isLocalOverlayHost =
      binding.backend === 'overlay' && binding.targetHostId === this.identity.hostId;

    let client: SwarmBoardClient | null = null;
    const handleIncomingPost = (post: SwarmBoardDecryptedPost) => {
      const record = this.#sessions.get(sessionId);
      if (!record || record.lifecycle === 'disposed' || record.lifecycle === 'failed') return;

      this.#emitEvent(
        'swarm.board_post',
        {
          swarmId: binding.swarmId,
          backend: binding.backend,
          post: {
            seq: post.seq,
            swarmId: binding.swarmId,
            senderHostId: post.senderHostId,
            senderWorker: post.senderWorker,
            channel: post.channel,
            wakeTargets: post.wakeTargets,
            createdAt: post.createdAt,
            textLength: post.text.length,
          },
          ...this.#sessionEventContext(record),
        },
        {
          sessionId: record.sessionId,
          origin: record.origin,
          delegationChain: record.delegationChain,
        },
      );

      if (!shouldWakeSwarmWorker(post, binding)) {
        return;
      }

      const sessionDriver = this.driverRegistry.get(record.driverKind);
      if (!sessionDriver) return;
      const wakeTurnId = `turn-swarm-${randomUUID()}`;
      const promptText = formatUntrustedSwarmBoardWakeupPrompt(post);
      record.turnTexts.set(wakeTurnId, '');
      void sessionDriver
        .sendPrompt({
          driverSessionId: record.driverSessionId,
          turnId: wakeTurnId,
          prompt: promptText,
          steer: false,
        })
        .then((res) => {
          record.queuedCount = res.queuedCount;
          if (res.status === 'sent') {
            record.activeTurnId = wakeTurnId;
            if (record.lifecycle !== 'needs_input') {
              record.lifecycle = 'running';
            }
          }
          record.updatedAt = new Date().toISOString();
          this.auditLog.append({
            sessionId: record.sessionId,
            event: 'swarm.worker_woken',
            effectiveMode: record.effectiveMode,
            decision: 'allow',
            details: {
              swarmId: binding.swarmId,
              boardSeq: post.seq,
              senderHostId: post.senderHostId,
              senderWorker: post.senderWorker,
              channel: post.channel,
              turnId: wakeTurnId,
            },
          });
        })
        .catch(() => {
          // ignore wake dispatch error if session disposed mid-flight
        });
    };

    let unsub: () => void;
    if (isLocalOverlayHost) {
      unsub = this.swarmBoardStore.subscribe(binding.swarmId, (encEntry) => {
        try {
          const dec = decryptSwarmBoardPost(
            binding.boardKeyB64u,
            encEntry,
            binding.swarmId,
            'overlay',
          );
          handleIncomingPost(dec);
        } catch {
          // ignore entries with mismatched key/AAD
        }
      });
    } else {
      let attestation: GoogleOidcBrokerAttestation | undefined;
      if (binding.backend === 'broker') {
        attestation = loadHostAttestation(this.dataDir) ?? undefined;
        if (!attestation) {
          throw new Error(
            'Security refusal: broker swarmBoardBinding requires a valid local host-attestation.json.',
          );
        }
        if (normalizeBrokerOrigin(binding.endpointUrl) !== normalizeBrokerOrigin(attestation.brokerUrl)) {
          throw new Error(
            `Security refusal: broker swarmBoardBinding endpoint "${binding.endpointUrl}" does not match enrolled broker origin "${attestation.brokerUrl}".`,
          );
        }
      } else {
        if (!binding.targetHostId) {
          throw new Error('Security refusal: overlay swarmBoardBinding requires targetHostId.');
        }
        const trustedBoardPeer = this.policyEngine.findTrustedPeer(binding.targetHostId);
        if (!trustedBoardPeer || this.policyEngine.isPeerRevoked(binding.targetHostId)) {
          throw new Error(
            `Security refusal: overlay swarmBoardBinding targetHostId "${binding.targetHostId}" is not an active trusted peer on host "${this.identity.hostId}".`,
          );
        }
        if (!isAllowedSwarmBoardEndpointUrl(binding.endpointUrl)) {
          throw new Error(
            `Security refusal: invalid overlay swarmBoardBinding endpointUrl "${binding.endpointUrl}".`,
          );
        }
        const boardHost = new URL(binding.endpointUrl).hostname.replace(/^\[|\]$/g, '').toLowerCase();
        if (
          isIP(boardHost) !== 0 &&
          !isTailnetIp(boardHost) &&
          boardHost !== '127.0.0.1' &&
          boardHost !== '::1'
        ) {
          throw new Error(
            `Security refusal: overlay swarmBoardBinding endpoint IP "${boardHost}" is outside Tailnet and loopback ranges.`,
          );
        }
        const hasValidPinnedPop =
          binding.tlsMode === 'pinned-pop' &&
          typeof binding.certFingerprintSha256 === 'string' &&
          /^[a-fA-F0-9]{64}$/.test(binding.certFingerprintSha256);
        if (binding.tlsMode !== 'mtls' && !hasValidPinnedPop) {
          throw new Error(
            'Security refusal: overlay swarmBoardBinding requires tlsMode="mtls" or tlsMode="pinned-pop" with a 64-hex certFingerprintSha256.',
          );
        }
      }

      const readOptionalCert = (fileName: string): Buffer | undefined => {
        const p = join(this.dataDir, 'certs', fileName);
        if (!existsSync(p)) return undefined;
        try {
          return readFileSync(p);
        } catch {
          return undefined;
        }
      };

      const policyEnrollment = this.policyEngine.getPolicy().enrollment;
      client = new SwarmBoardClient({
        swarmId: binding.swarmId,
        backend: binding.backend,
        endpointUrl: binding.endpointUrl,
        boardKeyB64u: binding.boardKeyB64u,
        identity: this.identity,
        workerName: binding.workerName,
        channels: binding.channels,
        subscribeAll: false,
        ...(attestation !== undefined ? { attestation } : {}),
        ...(policyEnrollment?.trustedBrokers !== undefined
          ? { trustedBrokers: policyEnrollment.trustedBrokers }
          : {}),
        ...(binding.targetHostId !== undefined ? { targetHostId: binding.targetHostId } : {}),
        ...(binding.tlsMode !== undefined ? { tlsMode: binding.tlsMode } : {}),
        ...(binding.certFingerprintSha256 !== undefined
          ? { certFingerprintSha256: binding.certFingerprintSha256 }
          : {}),
        ...(binding.tlsMode === 'mtls'
          ? {
              clientCert: readOptionalCert('client.crt'),
              clientKey: readOptionalCert('client.key'),
              ca: readOptionalCert('ca.crt'),
            }
          : {}),
      });
      unsub = client.onPost(handleIncomingPost);
      await client.start();
    }

    // Open single-swarm-scoped local worker IPC pipe (strictly bound to swarmId + workerName;
    // unique per session across BOTH Windows named pipes AND POSIX Unix domain sockets!)
    const pipeToken = randomBytes(32).toString('hex');
    const pipePath = deriveSwarmWorkerIpcPath(sessionId, {
      configDir: this.dataDir,
      userSeed: this.#ipcUserSeed,
    });

    let pipeHandle: LocalIpcServerHandle;
    try {
      pipeHandle = await createLocalIpcServer({
        endpointPath: pipePath,
        bootToken: pipeToken,
        hubHostId: this.identity.hostId,
        hubVersion: this.daemonVersion,
        onRequest: async (method, reqParams) => {
          if (method === 'swarm/post') {
            const text = typeof reqParams['text'] === 'string' ? reqParams['text'].trim() : '';
            if (!text) throw new Error('swarm/post requires non-empty text.');
            const channel =
              typeof reqParams['channel'] === 'string' && reqParams['channel'].trim()
                ? reqParams['channel'].trim().toLowerCase()
                : 'main';
            const mentions = Array.isArray(reqParams['mentions'])
              ? reqParams['mentions'].filter((m): m is string => typeof m === 'string')
              : undefined;
            const clientPostId =
              typeof reqParams['clientPostId'] === 'string' && reqParams['clientPostId'].trim()
                ? reqParams['clientPostId'].trim()
                : `worker-${randomUUID()}`;

            if (isLocalOverlayHost) {
              const wakeTargets = extractSwarmBoardWakeTargets(text, mentions);
              const time = new Date().toISOString();
              const { ivB64u, ciphertextB64u } = encryptSwarmBoardPost(
                binding.boardKeyB64u,
                {
                  swarmId: binding.swarmId,
                  clientPostId,
                  senderHostId: this.identity.hostId,
                  senderWorker: binding.workerName,
                  channel,
                  wakeTargets,
                },
                { text, time },
              );
              const { entry, duplicate } = this.swarmBoardStore.appendPost(binding.swarmId, {
                clientPostId,
                senderHostId: this.identity.hostId,
                senderWorker: binding.workerName,
                channel,
                wakeTargets,
                ivB64u,
                ciphertextB64u,
              });
              return {
                seq: entry.seq,
                clientPostId: entry.clientPostId,
                swarmId: binding.swarmId,
                channel: entry.channel,
                wakeTargets: entry.wakeTargets,
                duplicate,
              };
            }

            const posted = await client!.post({
              text,
              channel,
              mentions,
              clientPostId,
              senderWorker: binding.workerName,
            });
            return {
              seq: posted.seq,
              clientPostId: posted.clientPostId,
              swarmId: binding.swarmId,
              channel: posted.post.channel,
              wakeTargets: posted.post.wakeTargets,
              duplicate: posted.duplicate,
            };
          }

          if (method === 'swarm/read') {
            const sinceRaw = typeof reqParams['since'] === 'number' ? reqParams['since'] : 0;
            const since = Number.isFinite(sinceRaw) && sinceRaw > 0 ? Math.floor(sinceRaw) : 0;
            const limitRaw = typeof reqParams['limit'] === 'number' ? reqParams['limit'] : 100;
            const limit = Number.isFinite(limitRaw)
              ? Math.max(1, Math.min(200, Math.floor(limitRaw)))
              : 100;

            if (isLocalOverlayHost) {
              const listed = this.swarmBoardStore.listPosts(binding.swarmId, since, limit);
              const posts: SwarmBoardDecryptedPost[] = [];
              for (const enc of listed.posts) {
                try {
                  posts.push(
                    decryptSwarmBoardPost(binding.boardKeyB64u, enc, binding.swarmId, 'overlay'),
                  );
                } catch {
                  // skip undecryptable entry
                }
              }
              return {
                swarmId: binding.swarmId,
                backend: binding.backend,
                headSeq: listed.headSeq,
                posts,
              };
            }

            await client!.syncSince(since, limit);
            const posts = client!.getCachedPosts(since).slice(0, limit);
            return {
              swarmId: binding.swarmId,
              backend: binding.backend,
              headSeq: client!.lastSeenSeq,
              posts,
            };
          }

          throw new Error(`Forbidden: swarm worker pipe does not expose method "${method}".`);
        },
      });
    } catch (err) {
      unsub();
      client?.close();
      throw err;
    }

    return {
      binding,
      client,
      pipeHandle,
      pipePath,
      pipeToken,
      unsub,
    };
  }

  // -------------------------------------------------------------------------
  // Local Attach Pipe/Socket Server (Used by `LocalHostAttachClient` / Local CLI)
  // -------------------------------------------------------------------------

  async #startAttachIpcServer(): Promise<void> {
    const endpointPath = deriveIpcEndpointPath('host', {
      configDir: this.dataDir,
      userSeed: this.#ipcUserSeed,
    });
    const bootToken = randomBytes(32).toString('hex');
    const isPipe = endpointPath.startsWith('\\\\.\\pipe\\');

    if (!isPipe) {
      const parent = dirname(endpointPath);
      ensureOwnerOnlyDir(parent);
      if (existsSync(endpointPath)) {
        const alive = await probeIpcEndpoint(endpointPath, 500);
        if (alive) {
          throw new Error(`HostDaemon attach IPC endpoint is already active: ${endpointPath}`);
        }
        unlinkSync(endpointPath);
      }
    }

    const server = createServer((socket) => {
      this.#handleAttachConnection(socket, bootToken);
    });

    await new Promise<void>((resolvePromise, rejectPromise) => {
      server.once('error', rejectPromise);
      server.listen(endpointPath, () => {
        server.removeListener('error', rejectPromise);
        server.on('error', () => {
          // Keep post-listen attach pipe errors non-fatal; individual sockets handle cleanup.
        });
        if (!isPipe && existsSync(endpointPath)) {
          try {
            hardenOwnerOnlyAcl(endpointPath, false);
          } catch (err) {
            server.close();
            rejectPromise(err);
            return;
          }
        }
        resolvePromise();
      });
    });

    this.#attachServer = server;
    this.#attachEndpointPath = endpointPath;
    this.#attachBootToken = bootToken;

    const descriptor: HubEndpointDescriptor = {
      schemaVersion: 1,
      pid: process.pid,
      startedAt: new Date().toISOString(),
      pipeOrSocket: endpointPath,
      bootToken,
      version: this.daemonVersion,
      hostId: this.identity.hostId,
    };
    writeFileAtomic(this.#paths.endpointPath, `${JSON.stringify(descriptor, null, 2)}\n`, {
      ownerOnly: true,
    });
  }

  #handleAttachConnection(socket: Socket, expectedBootToken: string): void {
    this.#attachSockets.add(socket);
    const framer = new NdjsonFramer();
    const disconnectController = new AbortController();
    let authenticated = false;
    let unsubEvents: (() => void) | null = null;
    let lastPushedSeq = 0;

    const sendLine = (msg: unknown) => {
      if (socket.destroyed || !socket.writable) return;
      socket.write(encodeNdjsonLine(msg));
    };

    const cleanup = () => {
      this.#attachSockets.delete(socket);
      disconnectController.abort();
      unsubEvents?.();
      unsubEvents = null;
    };

    socket.on('close', cleanup);
    socket.on('error', cleanup);

    socket.on('data', (chunk) => {
      let frames: unknown[];
      try {
        frames = framer.push(chunk);
      } catch (err) {
        sendLine({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: err instanceof Error ? err.message : 'Parse error' },
        });
        socket.end();
        return;
      }

      for (const raw of frames) {
        const msg = asRecord(raw);
        const id =
          typeof msg['id'] === 'string' || typeof msg['id'] === 'number' ? msg['id'] : null;
        const method = typeof msg['method'] === 'string' ? msg['method'] : '';
        const params = asRecord(msg['params']);

        if (!authenticated) {
          if (method !== 'attach/hello' && method !== 'ipc/hello') {
            sendLine({
              jsonrpc: '2.0',
              id,
              error: { code: -32001, message: 'Unauthorized: attach/hello handshake required.' },
            });
            socket.end();
            return;
          }
          const provided = typeof params['bootToken'] === 'string' ? params['bootToken'] : '';
          if (!timingSafeEqualStrings(provided, expectedBootToken)) {
            sendLine({
              jsonrpc: '2.0',
              id,
              error: { code: -32001, message: 'Unauthorized: invalid bootToken.' },
            });
            socket.end();
            return;
          }
          authenticated = true;
          sendLine({
            jsonrpc: '2.0',
            id,
            result: {
              ok: true,
              hostId: this.identity.hostId,
              daemonVersion: this.daemonVersion,
            },
          });
          continue;
        }

        if (method === 'events/subscribe') {
          const afterEventSeq =
            typeof params['afterEventSeq'] === 'number' && Number.isInteger(params['afterEventSeq'])
              ? Math.max(0, params['afterEventSeq'])
              : 0;
          const replay = this.#eventRing.getSince(afterEventSeq);
          sendLine({
            jsonrpc: '2.0',
            id,
            result: {
              subscribed: true,
              currentSeq: replay.currentSeq,
              oldestAvailableSeq: replay.oldestAvailableSeq,
            },
          });

          if (
            afterEventSeq > 0 &&
            replay.oldestAvailableSeq > 0 &&
            afterEventSeq < replay.oldestAvailableSeq - 1
          ) {
            sendLine({
              jsonrpc: '2.0',
              method: 'events/gap',
              params: { oldestAvailableSeq: replay.oldestAvailableSeq },
            });
          }

          lastPushedSeq = afterEventSeq;
          for (const env of replay.events) {
            if (env.eventSeq > lastPushedSeq) {
              lastPushedSeq = env.eventSeq;
              sendLine({ jsonrpc: '2.0', method: 'events/push', params: env });
            }
          }

          unsubEvents?.();
          unsubEvents = this.onEvent((env) => {
            if (env.eventSeq > lastPushedSeq) {
              lastPushedSeq = env.eventSeq;
              sendLine({ jsonrpc: '2.0', method: 'events/push', params: env });
            }
          });
          continue;
        }

        if (isA2aCoreMethod(method) || isAgA2aExtensionMethod(method)) {
          const a2a = this.#a2aServer;
          if (!a2a) {
            if (id !== null) {
              sendLine({
                jsonrpc: '2.0',
                id,
                error: { code: -32601, message: 'A2A server is not attached on this host.' },
              });
            }
            continue;
          }
          const rawHeaders = asRecord(msg['headers']);
          const normalizedHeaders: Record<string, string> = {};
          let extHeader: string | undefined;
          let versionHeader = '1.0';
          let rawLeaseHeader: string | undefined;
          for (const [k, v] of Object.entries(rawHeaders)) {
            if (typeof v !== 'string') continue;
            const lower = k.toLowerCase();
            normalizedHeaders[lower] = v;
            if (lower === 'a2a-extensions') extHeader = v;
            else if (lower === 'a2a-version' && v.trim()) versionHeader = v.trim();
            else if (lower === 'x-ag-lease' && v.trim()) rawLeaseHeader = v.trim();
          }
          let resolvedLease: CapabilityLease | undefined;
          if (msg['lease'] !== undefined) {
            const parsedLease = CapabilityLeaseSchema.safeParse(msg['lease']);
            if (parsedLease.success) resolvedLease = parsedLease.data;
          }
          if (resolvedLease === undefined && rawLeaseHeader !== undefined) {
            try {
              const decoded = JSON.parse(
                Buffer.from(rawLeaseHeader, 'base64url').toString('utf8'),
              ) as unknown;
              const parsedLease = CapabilityLeaseSchema.safeParse(decoded);
              if (parsedLease.success) resolvedLease = parsedLease.data;
            } catch {
              // ignore malformed X-AG-Lease header; downstream handler rejects if required
            }
          }
          const ctx = a2a.createCallContext({
            caller: {
              authKind: 'fleet_pop_mtls',
              actor: 'local-attach',
              isLocalAttach: true,
              ...(resolvedLease !== undefined ? { lease: resolvedLease } : {}),
            },
            requestedVersion: versionHeader,
            ...(extHeader !== undefined ? { requestedExtensions: extHeader } : {}),
            headers: normalizedHeaders,
            abortSignal: disconnectController.signal,
          });
          void a2a
            .handleJsonRpc({ jsonrpc: '2.0', id, method, params }, ctx)
            .then(async (outcome) => {
              if (
                typeof outcome === 'object' &&
                outcome !== null &&
                typeof (outcome as AsyncGenerator<unknown>)[Symbol.asyncIterator] === 'function'
              ) {
                const gen = outcome as AsyncGenerator<unknown>;
                let seq = 0;
                try {
                  for await (const chunk of gen) {
                    if (socket.destroyed || !socket.writable) break;
                    seq += 1;
                    sendLine({ jsonrpc: '2.0', id, stream: { seq, payload: chunk } });
                  }
                  if (id !== null && !socket.destroyed && socket.writable) {
                    sendLine({ jsonrpc: '2.0', id, streamEnd: true });
                  }
                } catch (err) {
                  if (id !== null) {
                    sendLine({
                      jsonrpc: '2.0',
                      id,
                      error: {
                        code: -32000,
                        message: err instanceof Error ? err.message : String(err),
                      },
                    });
                  }
                } finally {
                  await gen.return?.(undefined).catch(() => {});
                }
                return;
              }
              if (id !== null) {
                sendLine(outcome);
              }
            })
            .catch((err) => {
              if (id !== null) {
                sendLine({
                  jsonrpc: '2.0',
                  id,
                  error: {
                    code: -32000,
                    message: err instanceof Error ? err.message : String(err),
                  },
                });
              }
            });
          continue;
        }

        if (id !== null) {
          sendLine({
            jsonrpc: '2.0',
            id,
            error: { code: -32601, message: `Method not found: ${method}` },
          });
        }
      }
    });
  }

  async #stopAttachIpcServer(): Promise<void> {
    const server = this.#attachServer;
    const ep = this.#attachEndpointPath;
    const token = this.#attachBootToken;
    this.#attachServer = null;
    this.#attachEndpointPath = null;
    this.#attachBootToken = null;

    for (const sock of this.#attachSockets) {
      sock.destroy();
    }
    this.#attachSockets.clear();

    if (server) {
      await new Promise<void>((res) => server.close(() => res()));
    }

    if (ep && !ep.startsWith('\\\\.\\pipe\\') && existsSync(ep)) {
      try {
        unlinkSync(ep);
      } catch {
        // ignore
      }
    }

    if (token) {
      const currentDesc = readHostEndpointDescriptor(this.dataDir);
      if (currentDesc && currentDesc.bootToken === token && existsSync(this.#paths.endpointPath)) {
        try {
          unlinkSync(this.#paths.endpointPath);
        } catch {
          // ignore
        }
      }
    }
  }

  // -------------------------------------------------------------------------
  // Helpers
  // -------------------------------------------------------------------------

  #requireSession(sessionId: string): SessionRecord {
    const rec = this.#sessions.get(sessionId);
    if (!rec) {
      throw new Error(`Unknown sessionId "${sessionId}" on host "${this.identity.hostId}".`);
    }
    return rec;
  }

  #addNormalizedModifiedPaths(record: SessionRecord, rawPaths: Iterable<string>): string[] {
    const normalized = dedupeAffectedPaths(rawPaths, process.platform);
    if (normalized.length === 0) return [];
    const merged = dedupeAffectedPaths([...record.modifiedFiles, ...normalized], process.platform);
    record.modifiedFiles.clear();
    for (const p of merged) {
      record.modifiedFiles.add(p);
    }
    return normalized;
  }

  #countLiveSessions(): number {
    let count = 0;
    for (const rec of this.#sessions.values()) {
      if (rec.lifecycle !== 'disposed') count += 1;
    }
    return count;
  }

  #countActiveSessions(): number {
    let count = 0;
    for (const rec of this.#sessions.values()) {
      if (
        rec.lifecycle === 'creating' ||
        rec.lifecycle === 'running' ||
        rec.lifecycle === 'needs_input' ||
        rec.lifecycle === 'cancelling'
      ) {
        count += 1;
      }
    }
    return count;
  }

  #sessionEventContext(rec: SessionRecord): Record<string, unknown> {
    return {
      driverKind: rec.driverKind,
      ...(rec.driverProfile !== undefined ? { driverProfile: rec.driverProfile } : {}),
      ...(rec.swarmContext !== undefined ? { swarmContext: rec.swarmContext } : {}),
      landingMode: rec.landingMode,
      ...(rec.ephemeralBranch !== undefined ? { ephemeralBranch: rec.ephemeralBranch } : {}),
    };
  }

  #getEffectiveMaxSnapshotBytes(): number {
    const policy = this.policyEngine.getPolicy();
    if (typeof policy.maxSnapshotBytes === 'number' && Number.isFinite(policy.maxSnapshotBytes)) {
      return Math.max(0, Math.trunc(policy.maxSnapshotBytes));
    }
    return DEFAULT_MCP_SNAPSHOT_BYTES;
  }

  #boundSessionSnapshotForRpc(
    state: RemoteSessionState,
    requestedMaxSnapshotBytes?: number | undefined,
  ): RemoteSessionState {
    const hostCeiling = this.#getEffectiveMaxSnapshotBytes();
    const requested =
      typeof requestedMaxSnapshotBytes === 'number' && Number.isFinite(requestedMaxSnapshotBytes)
        ? Math.max(0, Math.trunc(requestedMaxSnapshotBytes))
        : undefined;

    let effectiveCap = SAFE_IPC_SNAPSHOT_BYTES;
    if (hostCeiling > 0 && hostCeiling < effectiveCap) {
      effectiveCap = hostCeiling;
    }
    if (requested !== undefined && requested > 0 && requested < effectiveCap) {
      effectiveCap = requested;
    }

    const snap = state.latestSnapshot;
    if (!snap) {
      return {
        ...state,
        appliedMaxSnapshotBytes: effectiveCap,
      };
    }

    const initialTrunc = truncateSnapshot(snap.text, effectiveCap);
    const initialCandidate: RemoteSessionState = {
      ...state,
      appliedMaxSnapshotBytes: effectiveCap,
      latestSnapshot: {
        ...snap,
        text: initialTrunc.text,
        truncated: Boolean(snap.truncated) || initialTrunc.truncated,
      },
    };

    if (
      Buffer.byteLength(JSON.stringify(initialCandidate), 'utf8') <=
      MAX_SERIALIZED_SESSION_STATE_BYTES
    ) {
      return initialCandidate;
    }

    const sourceText = initialTrunc.text;
    let lo = 0;
    let hi = Buffer.byteLength(sourceText, 'utf8');
    let bestCandidate: RemoteSessionState = {
      ...state,
      appliedMaxSnapshotBytes: 0,
      latestSnapshot: {
        ...snap,
        text: '',
        truncated: true,
      },
    };

    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      let trialText = '';
      let trialKeptBytes = 0;
      if (mid > 0) {
        const t = truncateSnapshot(sourceText, mid);
        trialText = t.text;
        trialKeptBytes = t.keptBytes;
      }
      const trialLimit = Math.min(effectiveCap, trialKeptBytes);
      const trialCandidate: RemoteSessionState = {
        ...state,
        appliedMaxSnapshotBytes: trialLimit,
        latestSnapshot: {
          ...snap,
          text: trialText,
          truncated: true,
        },
      };
      if (
        Buffer.byteLength(JSON.stringify(trialCandidate), 'utf8') <=
        MAX_SERIALIZED_SESSION_STATE_BYTES
      ) {
        bestCandidate = trialCandidate;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }

    return bestCandidate;
  }

  #toPublicSessionState(
    rec: SessionRecord,
    includePendingApprovals: boolean,
    ownerScope?: SessionOwnerScope,
  ): RemoteSessionState {
    const driver = this.driverRegistry.get(rec.driverKind);
    const queue = rec.lifecycle === 'disposed' ? undefined : driver?.getTurnQueue?.(rec.driverSessionId);
    const liveQueueCount = queue ? queue.length : rec.queuedCount;
    return {
      sessionId: rec.sessionId,
      driverKind: rec.driverKind,
      ...(rec.driverProfile !== undefined ? { driverProfile: rec.driverProfile } : {}),
      driverSessionId: rec.driverSessionId,
      hostId: rec.hostId,
      workspaceId: rec.workspace.id,
      workspacePath: rec.worktreeHandle.workingDir,
      isolationMode: rec.isolationMode,
      ...(rec.worktreeHandle.branch !== undefined
        ? { worktreeBranch: rec.worktreeHandle.branch }
        : {}),
      ...(rec.swarmContext !== undefined ? { swarmContext: rec.swarmContext } : {}),
      landingMode: rec.landingMode,
      ...(rec.ephemeralBranch !== undefined ? { ephemeralBranch: rec.ephemeralBranch } : {}),
      effectiveMode: rec.effectiveMode,
      notInherited: [...rec.notInherited],
      lifecycle: rec.lifecycle,
      origin: rec.origin,
      delegationChain: [...rec.delegationChain],
      lastEventSeq: rec.lastEventSeq,
      ...(rec.activeTurnId !== undefined ? { activeTurnId: rec.activeTurnId } : {}),
      queuedCount: liveQueueCount,
      inputNeeded: includePendingApprovals
        ? this.approvalQueue.listPending(rec.sessionId)
        : [],
      ...(rec.latestSnapshot !== undefined ? { latestSnapshot: rec.latestSnapshot } : {}),
      ...(rec.model !== undefined ? { model: rec.model } : {}),
      ...(rec.agentName !== undefined ? { agentName: rec.agentName } : {}),
      supportsSteer: Boolean(rec.supportsSteer),
      supportsFork: rec.supportsFork,
      supportsModelSwitch: rec.supportsModelSwitch,
      supportsModeSwitch: rec.supportsModeSwitch,
      supportedModes: [...rec.supportedModes],
      queuedTurnCount: liveQueueCount,
      maxSnapshotBytes: this.#getEffectiveMaxSnapshotBytes(),
      ...(rec.initiatedByActor !== undefined ? { initiatedByActor: rec.initiatedByActor } : {}),
      ...(ownerScope !== undefined ? { ownerScope } : {}),
      createdAt: rec.createdAt,
      updatedAt: rec.updatedAt,
    };
  }

  #recordSessionHistory(rec: SessionRecord): void {
    try {
      this.sessionHistory.record(rec.creatorPeerHostId, this.#toPublicSessionState(rec, false));
    } catch {
      // Best-effort durable history persistence should not interrupt active execution
    }
  }

  #computeSessionOwnerScope(
    creatorPeerHostId: string,
    ctx?: HandleRpcContext,
  ): SessionOwnerScope {
    if (ctx?.isRemote !== true) return 'local_inbound';
    const callerId = ctx.authenticatedPeerHostId?.trim();
    if (callerId && callerId === creatorPeerHostId) return 'originator';
    return 'same_owner_peer';
  }

  #resolveLocalSelfAttachPeer(
    issuerHostId: string,
    policy: HostPolicy,
    ctx?: HandleRpcContext,
  ): TrustedPeerPolicy | undefined {
    if (ctx?.isRemote === true) return undefined;
    if (issuerHostId === this.identity.hostId) {
      return {
        peerHostId: this.identity.hostId,
        label: this.identity.displayName,
        publicKeyPem: this.identity.publicKeyPem,
        maxAllowedMode: policy.maxAllowedMode,
        allowedWorkspaces: ['*'],
        sameOwner: true,
      };
    }
    const localHubIdentityPath = join(this.dataDir, 'keys', 'local-identity.json');
    if (existsSync(localHubIdentityPath)) {
      try {
        const parsed = JSON.parse(readFileSync(localHubIdentityPath, 'utf8')) as {
          hostId?: unknown;
          publicKeyPem?: unknown;
        };
        if (
          parsed.hostId === issuerHostId &&
          typeof parsed.publicKeyPem === 'string' &&
          deriveHostId(parsed.publicKeyPem) === issuerHostId
        ) {
          return {
            peerHostId: issuerHostId,
            label: `${this.identity.displayName} (Local Hub)`,
            publicKeyPem: parsed.publicKeyPem,
            maxAllowedMode: policy.maxAllowedMode,
            allowedWorkspaces: ['*'],
            sameOwner: true,
          };
        }
      } catch {
        // ignore unreadable local hub identity
      }
    }
    return undefined;
  }

  #assertCreatorPeerOwnership(
    creatorPeerHostId: string,
    sessionEffectiveMode: PermissionMode,
    sessionId: string,
    ctx: HandleRpcContext | undefined,
    access: 'read' | 'mutate' = 'mutate',
  ): void {
    if (ctx?.isRemote !== true) return;
    const callerPeer = this.#assertRemoteAuthenticatedPeer(ctx);
    if (!callerPeer || creatorPeerHostId === callerPeer.peerHostId) return;

    const policy = this.policyEngine.getPolicy();
    const sharing = policy.sessionSharingPolicy ?? 'owner_full';
    if (sharing === 'peer_isolated' || !isSameOwnerPeer(callerPeer, policy)) {
      throw new RemoteAdminForbiddenError(
        `FORBIDDEN: peer "${callerPeer.peerHostId}" does not own session "${sessionId}".`,
        'SESSION_OWNERSHIP_FORBIDDEN',
        403,
      );
    }

    if (access === 'read') return;

    if (
      sharing !== 'owner_full' ||
      PERMISSION_MODE_RANK[callerPeer.maxAllowedMode] < PERMISSION_MODE_RANK[sessionEffectiveMode]
    ) {
      throw new RemoteAdminForbiddenError(
        `FORBIDDEN: peer "${callerPeer.peerHostId}" does not have mutation permission for session "${sessionId}" under sessionSharingPolicy="${sharing}".`,
        'SESSION_OWNERSHIP_FORBIDDEN',
        403,
      );
    }
  }

  #assertSameOwnerOrLocalForSwarmRegistry(ctx?: HandleRpcContext): void {
    if (ctx?.isRemote !== true) return;
    const callerPeer = this.#assertRemoteAuthenticatedPeer(ctx);
    if (!callerPeer || !isSameOwnerPeer(callerPeer, this.policyEngine.getPolicy())) {
      throw new RemoteAdminForbiddenError(
        `FORBIDDEN: peer "${callerPeer?.peerHostId ?? 'unknown'}" is not authorized to access same-owner swarm registry.`,
        'SWARM_REGISTRY_FORBIDDEN',
        403,
      );
    }
  }

  #rpcSwarmList(
    _params: RemoteRpcMethods['swarm/list']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['swarm/list']['result'] {
    this.#assertSameOwnerOrLocalForSwarmRegistry(ctx);
    return {
      swarms: this.swarmBoardStore.listRegistryEntries(),
    };
  }

  #rpcSwarmAnnounce(
    params: RemoteRpcMethods['swarm/announce']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['swarm/announce']['result'] {
    this.#assertSameOwnerOrLocalForSwarmRegistry(ctx);
    const parsed = SwarmRegistryEntrySchema.parse(params?.entry) as SwarmRegistryEntry;
    const stored = this.swarmBoardStore.upsertRegistryEntry(parsed);
    return {
      stored: true,
      entry: stored,
    };
  }

  // -------------------------------------------------------------------------
  // Stage 4.5 Sovereign Remote Admin, Telemetry, Session Control & History RPCs
  // -------------------------------------------------------------------------

  #pruneDisposedSessionsIfNeeded(): void {
    const disposedIds: string[] = [];
    for (const [id, rec] of this.#sessions.entries()) {
      if (rec.lifecycle === 'disposed') {
        disposedIds.push(id);
      }
    }
    const overflow = disposedIds.length - MAX_STORED_DISPOSED_SESSIONS;
    for (let i = 0; i < overflow; i += 1) {
      this.#sessions.delete(disposedIds[i]!);
    }
  }

  #assertSessionOwnership(
    rec: SessionRecord,
    ctx?: HandleRpcContext,
    access: 'read' | 'mutate' = 'mutate',
  ): void {
    this.#assertCreatorPeerOwnership(
      rec.creatorPeerHostId,
      rec.effectiveMode,
      rec.sessionId,
      ctx,
      access,
    );
  }

  #assertRemoteAuthenticatedPeer(ctx?: HandleRpcContext): TrustedPeerPolicy | null {
    if (ctx?.isRemote !== true) return null;
    const callerId = ctx.authenticatedPeerHostId?.trim();
    if (!callerId) {
      throw new RemoteAdminForbiddenError(
        'FORBIDDEN: remote call lacks an authenticated peer identity.',
        'UNAUTHENTICATED_PEER',
        403,
      );
    }
    const peer = this.policyEngine.findTrustedPeer(callerId);
    if (!peer || peer.revoked || this.policyEngine.isPeerRevoked(callerId)) {
      throw new RemoteAdminForbiddenError(
        `FORBIDDEN: peer "${callerId}" is untrusted or revoked.`,
        'UNTRUSTED_OR_REVOKED_PEER',
        403,
      );
    }
    return peer;
  }

  #assertRemoteTurboAdminGate(
    ctx?: HandleRpcContext,
    opts?: { readonly requireRemoteAdminEnabled?: boolean | undefined },
  ): TrustedPeerPolicy | null {
    if (ctx?.isRemote !== true) return null;
    const policy = this.policyEngine.getPolicy();
    if (opts?.requireRemoteAdminEnabled !== false && policy.allowRemoteAdmin !== true) {
      throw new RemoteAdminForbiddenError(
        `FORBIDDEN: remote administration is disabled on host "${this.identity.hostId}". Edit host-policy.json locally on the host and restart/reload.`,
        'REMOTE_ADMIN_DISABLED',
        403,
      );
    }
    const peer = this.#assertRemoteAuthenticatedPeer(ctx)!;
    if (peer.maxAllowedMode !== 'turbo' || isPeerAutoEnrolledWithoutTurboStepUp(peer)) {
      throw new RemoteAdminForbiddenError(
        `FORBIDDEN: remote host configuration/restart requires a Turbo-promoted peer (caller "${peer.peerHostId}" is "${peer.maxAllowedMode}").`,
        'TURBO_ADMIN_REQUIRED',
        403,
      );
    }
    return peer;
  }

  #readCurrentDaemonConfig(): HostDaemonConfig {
    if (this.#daemonConfigPath && existsSync(this.#daemonConfigPath)) {
      try {
        const raw = JSON.parse(readFileSync(this.#daemonConfigPath, 'utf8'));
        if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
          this.#daemonConfig = raw as HostDaemonConfig;
        }
      } catch {
        // fallback to in-memory snapshot
      }
    }
    return this.#daemonConfig;
  }

  #computeUnifiedConfigHash(policy: HostPolicy, daemonConfig: HostDaemonConfig): string {
    return sha256Hex(
      canonicalJson({
        hostPolicy: policy,
        daemonConfig: redactDaemonConfig(daemonConfig),
      }),
    );
  }

  #rpcHostGetConfig(ctx?: HandleRpcContext): HostConfigSnapshot {
    this.#assertRemoteAuthenticatedPeer(ctx);
    const hostPolicy = this.policyEngine.getPolicy();
    const daemonConfig = redactDaemonConfig(this.#readCurrentDaemonConfig());
    const configHash = sha256Hex(canonicalJson({ hostPolicy, daemonConfig }));
    return {
      hostId: this.identity.hostId,
      hostPolicy,
      daemonConfig,
      remoteAdminStatus: computeRemoteAdminStatus(hostPolicy),
      configHash,
      capturedAt: new Date().toISOString(),
    };
  }

  #stripTransportEnvelopeKeys<T>(raw: T): T {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return raw;
    const { requestId: _requestId, lease: _lease, ...rest } = raw as Record<string, unknown>;
    return rest as T;
  }

  #rpcHostUpdatePolicy(
    rawParams: RemoteRpcMethods['host/updatePolicy']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['host/updatePolicy']['result'] {
    const isRemote = ctx?.isRemote === true;
    const callerPeer = this.#assertRemoteTurboAdminGate(ctx, { requireRemoteAdminEnabled: false });
    const parsed = HostPolicyUpdateParamsSchema.parse(this.#stripTransportEnvelopeKeys(rawParams));

    const currentPolicy = this.policyEngine.getPolicy();
    const currentDaemonCfg = this.#readCurrentDaemonConfig();
    const currentHash = this.#computeUnifiedConfigHash(currentPolicy, currentDaemonCfg);

    if (
      parsed.expectedConfigHash !== undefined &&
      !timingSafeEqualStrings(parsed.expectedConfigHash, currentHash)
    ) {
      throw new Error(
        `CONFLICT: expectedConfigHash "${parsed.expectedConfigHash}" does not match current host config hash "${currentHash}".`,
      );
    }

    if (parsed.confirmHostId !== undefined && parsed.confirmHostId !== this.identity.hostId) {
      throw new Error(
        `confirmHostId "${parsed.confirmHostId}" does not match target host "${this.identity.hostId}".`,
      );
    }

    const preCheck = classifyAndValidatePolicyPatch(
      currentPolicy,
      parsed.patch,
      isRemote,
      { callerPeerHostId: callerPeer?.peerHostId },
    );
    if (isRemote && preCheck.tier === 'tier1' && currentPolicy.allowRemoteAdmin !== true) {
      throw new RemoteAdminForbiddenError(
        `FORBIDDEN: remote administration is disabled on host "${this.identity.hostId}". Edit host-policy.json locally on the host and restart/reload.`,
        'REMOTE_ADMIN_DISABLED',
        403,
      );
    }

    const isCritical =
      preCheck.tier === 'tier2' || preCheck.changedFields.includes('trustedPeers');
    if (isCritical && parsed.confirmHostId !== this.identity.hostId) {
      throw new Error(
        `host/updatePolicy requires confirmHostId="${this.identity.hostId}" for Tier-2 or trustedPeers policy mutations.`,
      );
    }

    const actorLabel = callerPeer ? `${parsed.actor}:${callerPeer.peerHostId}` : parsed.actor;
    const applied = this.policyEngine.updatePolicy(
      this.#paths.policyPath,
      parsed.patch,
      isRemote,
      {
        callerPeerHostId: callerPeer?.peerHostId,
        actor: actorLabel,
      },
    );

    if (applied.changedFields.includes('trustedPeers')) {
      const prevPeersById = new Map(
        currentPolicy.trustedPeers.map((p) => [p.peerHostId, p]),
      );
      for (const nextPeer of applied.policy.trustedPeers) {
        const prevPeer = prevPeersById.get(nextPeer.peerHostId);
        if (prevPeer && prevPeer.sameOwner === undefined && nextPeer.sameOwner === true) {
          this.auditLog.append({
            event: 'peer.ownership_backfilled',
            decision: 'allow',
            actor: actorLabel,
            details: {
              peerHostId: nextPeer.peerHostId,
              identityIss: nextPeer.identityIss ?? null,
              identitySub: nextPeer.identitySub ?? null,
              identityEmail: nextPeer.identityEmail ?? null,
              identityProvider: nextPeer.identityProvider ?? null,
              sameOwner: true,
              maxAllowedModePreserved: nextPeer.maxAllowedMode,
            },
          });
        }
      }
    }

    const nextHash = this.#computeUnifiedConfigHash(applied.policy, currentDaemonCfg);
    this.#daemonLogRing.info(
      'policy',
      `Updated host policy (${applied.tier}): ${applied.diffSummary.join(', ') || 'no-op'}`,
      { hostId: this.identity.hostId },
    );

    if (applied.diffSummary.length > 0) {
      this.#emitEvent('host.config_updated', {
        hostId: this.identity.hostId,
        kind: 'policy',
        tier: applied.tier,
        diffSummary: applied.diffSummary,
        configHash: nextHash,
        updatedAt: new Date().toISOString(),
      });
    }

    return {
      policy: applied.policy,
      hotReloaded: true,
      restartRequired: false,
      diffSummary: applied.diffSummary,
      configHash: nextHash,
    };
  }

  #rpcHostUpdateDaemonConfig(
    rawParams: RemoteRpcMethods['host/updateDaemonConfig']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['host/updateDaemonConfig']['result'] {
    const isRemote = ctx?.isRemote === true;
    const callerPeer = this.#assertRemoteTurboAdminGate(ctx);

    const rawRecord = asRecord(rawParams);
    assertNoForbiddenDaemonConfigSecrets(rawRecord['patch'], 'patch');

    const parsed = DaemonConfigUpdateParamsSchema.parse(this.#stripTransportEnvelopeKeys(rawParams));
    if (parsed.confirmHostId !== undefined && parsed.confirmHostId !== this.identity.hostId) {
      throw new Error(
        `confirmHostId "${parsed.confirmHostId}" does not match target host "${this.identity.hostId}".`,
      );
    }

    const currentPolicy = this.policyEngine.getPolicy();
    const currentDaemonCfg = this.#readCurrentDaemonConfig();
    const currentHash = this.#computeUnifiedConfigHash(currentPolicy, currentDaemonCfg);

    if (
      parsed.expectedConfigHash !== undefined &&
      !timingSafeEqualStrings(parsed.expectedConfigHash, currentHash)
    ) {
      throw new Error(
        `CONFLICT: expectedConfigHash "${parsed.expectedConfigHash}" does not match current host config hash "${currentHash}".`,
      );
    }

    if (isRemote) {
      validateRemoteDaemonConfigPatch(
        currentDaemonCfg,
        parsed.patch as DaemonConfigPatch,
        currentPolicy.allowRemoteSecurityEscalation === true,
      );
    }

    const { nextConfig, diffSummary, restartRequired } = applyDaemonConfigPatch(
      currentDaemonCfg,
      parsed.patch as DaemonConfigPatch,
    );

    const saved =
      diffSummary.length > 0 ? saveDaemonConfigAtomic(this.dataDir, nextConfig) : currentDaemonCfg;
    this.#daemonConfig = saved;
    const redacted = redactDaemonConfig(saved);
    const configHash = this.#computeUnifiedConfigHash(currentPolicy, saved);

    this.auditLog.append({
      event: 'daemon_config.updated',
      decision: 'allow',
      actor: callerPeer ? `${parsed.actor}:${callerPeer.peerHostId}` : parsed.actor,
      details: {
        isRemote,
        diffSummary,
        restartRequired,
      },
    });
    this.#daemonLogRing.info(
      'config',
      `Updated daemon-config.json: ${diffSummary.join(', ') || 'no-op'}`,
      { hostId: this.identity.hostId },
    );

    if (diffSummary.length > 0) {
      this.#emitEvent('host.config_updated', {
        hostId: this.identity.hostId,
        kind: 'daemon_config',
        diffSummary,
        restartRequired,
        configHash,
        updatedAt: new Date().toISOString(),
      });
      const touchesFirewall = diffSummary.some((d) =>
        /^(httpsPort|grpcEnabled|grpcPort|overlayEnabled|autoManageFirewall|firewallIncludeWireGuard)\b/.test(
          d,
        ),
      );
      if (touchesFirewall && this.#enableFirewallManagement && saved.autoManageFirewall !== false) {
        void this.firewallManager.reconcile().catch(() => {});
      }
    }

    return {
      config: redacted as Record<string, unknown>,
      restartRequired,
      diffSummary,
      configHash,
    };
  }

  async #rpcHostReloadOrRestart(
    rawParams: RemoteRpcMethods['host/reloadOrRestart']['params'],
    ctx?: HandleRpcContext,
  ): Promise<RemoteRpcMethods['host/reloadOrRestart']['result']> {
    const callerPeer = this.#assertRemoteTurboAdminGate(ctx);
    const parsed = HostReloadOrRestartParamsSchema.parse(this.#stripTransportEnvelopeKeys(rawParams));
    if (parsed.confirmHostId !== this.identity.hostId) {
      throw new Error(
        `confirmHostId "${parsed.confirmHostId}" does not match host "${this.identity.hostId}".`,
      );
    }

    const actorLabel = callerPeer ? `${parsed.actor}:${callerPeer.peerHostId}` : parsed.actor;

    if (parsed.action === 'reload_policy') {
      if (existsSync(this.#paths.policyPath)) {
        const reloaded = loadHostPolicy(this.#paths.policyPath);
        this.policyEngine.reloadPolicy(reloaded);
      }
      this.auditLog.append({
        event: 'host.reload_policy',
        decision: 'allow',
        actor: actorLabel,
        details: { hostId: this.identity.hostId },
      });
      this.#daemonLogRing.info('daemon', 'Reloaded host-policy.json from disk', {
        hostId: this.identity.hostId,
      });
      return {
        ok: true,
        action: parsed.action,
        restarted: false,
        message: 'Host policy reloaded from disk.',
      };
    }

    if (parsed.action === 'refresh_drivers') {
      await this.driverRegistry.getDescriptors({ refresh: true });
      this.auditLog.append({
        event: 'host.refresh_drivers',
        decision: 'allow',
        actor: actorLabel,
        details: { hostId: this.identity.hostId },
      });
      this.#daemonLogRing.info('drivers', 'Refreshed driver descriptors', {
        hostId: this.identity.hostId,
      });
      return {
        ok: true,
        action: parsed.action,
        restarted: false,
        message: 'Driver registry descriptors refreshed.',
      };
    }

    // restart_daemon: schedule callback after 250ms so the JSON-RPC response flushes cleanly
    this.auditLog.append({
      event: 'host.restart_requested',
      decision: 'allow',
      actor: actorLabel,
      details: { hostId: this.identity.hostId },
    });
    this.#daemonLogRing.warn('daemon', 'Daemon restart requested via host/reloadOrRestart', {
      hostId: this.identity.hostId,
    });
    if (this.#onRestartRequested) {
      const timer = setTimeout(() => {
        void Promise.resolve(this.#onRestartRequested?.()).catch(() => {});
      }, 250);
      timer.unref();
    }
    return {
      ok: true,
      action: parsed.action,
      restarted: true,
      message: 'Daemon restart scheduled (250ms flush window).',
    };
  }

  async #rpcHostDiagnostics(ctx?: HandleRpcContext): Promise<HostDiagnosticsSnapshot> {
    this.#assertRemoteAuthenticatedPeer(ctx);
    const policy = this.policyEngine.getPolicy();
    const daemonConfig = this.#readCurrentDaemonConfig();
    const disk = probeDiskSpace(this.dataDir);
    const drivers = await this.driverRegistry.getDescriptors({
      ...(policy.allowedDrivers !== undefined ? { allowedDrivers: policy.allowedDrivers } : {}),
    });
    const transportDiagnostics: HostTransportDiagnostic[] = this.#transports.map((t) => ({
      transport: t.kind,
      healthy: true,
    }));

    const warnings: string[] = [];
    for (const drv of drivers) {
      if (!drv.available && (policy.allowedDrivers?.includes(drv.kind) ?? drv.kind === 'agy-acp')) {
        warnings.push(`Allowed driver "${drv.kind}" is currently unavailable.`);
      }
    }

    return {
      hostId: this.identity.hostId,
      displayName: this.identity.displayName,
      daemonVersion: this.daemonVersion,
      capturedAt: new Date().toISOString(),
      uptimeSec: Math.max(0, Math.floor((Date.now() - this.#startedAtMs) / 1000)),
      pid: process.pid,
      serviceStatus: this.#serviceStatus,
      remoteAdminStatus: computeRemoteAdminStatus(policy),
      platform: detectHostPlatform(),
      arch: detectHostArch(),
      cpuCount: Math.max(1, cpus().length),
      cpuPercent: probeCpuPercent(),
      memoryBytes: totalmem(),
      freeMemoryBytes: freemem(),
      ...(disk.diskTotalBytes !== undefined ? { diskTotalBytes: disk.diskTotalBytes } : {}),
      ...(disk.diskFreeBytes !== undefined ? { diskFreeBytes: disk.diskFreeBytes } : {}),
      activeSessions: this.#countActiveSessions(),
      pendingCreations: this.#pendingCreations,
      transportDiagnostics,
      drivers,
      recentErrorCount: this.#daemonLogRing.countRecentErrors(),
      ...(daemonConfig.overlayEnabled !== undefined
        ? {
            overlayStatus: {
              enabled: daemonConfig.overlayEnabled === true,
              connected: this.#transports.some((t) => t.kind === 'overlay-https'),
            },
          }
        : {}),
      ...(daemonConfig.relay !== undefined
        ? {
            relayStatus: {
              enabled: daemonConfig.relay.enabled === true,
              connected: this.#transports.some((t) => t.kind === 'relay-wss-e2ee'),
              ...(daemonConfig.relay.brokerUrl ? { brokerUrl: daemonConfig.relay.brokerUrl } : {}),
            },
          }
        : {}),
      localHubStatus: readCoLocatedLocalHubStatus(this.dataDir),
      ...(await (async (): Promise<{ readonly firewallStatus?: FirewallStatus | undefined }> => {
        if (!this.#enableFirewallManagement) {
          const cached = this.firewallManager.getCachedStatus();
          return cached ? { firewallStatus: cached } : {};
        }
        try {
          const firewallStatus = await this.firewallManager.getStatus({
            maxAgeMs: 60_000,
            backgroundRefreshIfStale: true,
          });
          return { firewallStatus };
        } catch {
          const cached = this.firewallManager.getCachedStatus();
          return cached ? { firewallStatus: cached } : {};
        }
      })()),
      ...(warnings.length > 0 ? { warnings } : {}),
    };
  }

  #rpcHostDaemonLogTail(
    params: RemoteRpcMethods['host/daemonLogTail']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['host/daemonLogTail']['result'] {
    this.#assertRemoteAuthenticatedPeer(ctx);
    const limit =
      typeof params?.limit === 'number' && Number.isFinite(params.limit)
        ? Math.max(1, Math.min(200, Math.floor(params.limit)))
        : 100;
    return {
      entries: this.#daemonLogRing.readTail(limit),
    };
  }

  #rpcHostGetUpdateStatus(
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['host/getUpdateStatus']['result'] {
    this.#assertRemoteAuthenticatedPeer(ctx);
    return this.selfUpdater.getUpdateStatus();
  }

  #rpcHostSetUpdateConfig(
    rawParams: RemoteRpcMethods['host/setUpdateConfig']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['host/setUpdateConfig']['result'] {
    const callerPeer = this.#assertRemoteTurboAdminGate(ctx);
    const stripped = this.#stripTransportEnvelopeKeys(rawParams);
    const parsed = HostSetUpdateConfigParamsSchema.parse(stripped);
    const { snapshot: snap, changed } = this.selfUpdater.setConfigWithMeta(parsed.patch);
    if (changed) {
      this.auditLog.append({
        event: 'host.update_config_changed',
        decision: 'allow',
        actor: callerPeer
          ? `${parsed.actor ?? 'human_cli'}:${callerPeer.peerHostId}`
          : (parsed.actor ?? 'human_cli'),
        details: {
          channel: snap.config.channel,
          autoCheck: snap.config.autoCheck,
          autoApply: snap.config.autoApply,
          checkIntervalMinutes: snap.config.checkIntervalMinutes,
        },
      });
    }
    return snap;
  }

  async #rpcHostApplyUpdate(
    rawParams: RemoteRpcMethods['host/applyUpdate']['params'],
    ctx?: HandleRpcContext,
  ): Promise<RemoteRpcMethods['host/applyUpdate']['result']> {
    const callerPeer = this.#assertRemoteTurboAdminGate(ctx);
    const parsed = HostApplyUpdateParamsSchema.parse(this.#stripTransportEnvelopeKeys(rawParams));
    const actorLabel = callerPeer
      ? `${parsed.actor ?? 'human_cli'}:${callerPeer.peerHostId}`
      : (parsed.actor ?? 'human_cli');
    this.auditLog.append({
      event: 'host.apply_update_started',
      decision: 'allow',
      actor: actorLabel,
      details: {
        version: parsed.version ?? 'latest',
        updateHostDaemon: parsed.updateHostDaemon,
        updateCli: parsed.updateCli,
        updatePlugin: parsed.updatePlugin,
      },
    });
    const result = await this.selfUpdater.applyUpdate({
      ...(parsed.version !== undefined ? { version: parsed.version } : {}),
      ...(parsed.updateHostDaemon !== undefined ? { updateHostDaemon: parsed.updateHostDaemon } : {}),
      ...(parsed.updateCli !== undefined ? { updateCli: parsed.updateCli } : {}),
      ...(parsed.updatePlugin !== undefined ? { updatePlugin: parsed.updatePlugin } : {}),
    });
    this.auditLog.append({
      event: result.ok ? 'host.apply_update_completed' : 'host.apply_update_failed',
      decision: result.ok ? 'allow' : 'deny',
      actor: actorLabel,
      details: {
        status: result.status,
        fromVersion: result.fromVersion,
        toVersion: result.toVersion,
        updatedComponents: result.updatedComponents,
        ...(result.error ? { error: result.error } : {}),
      },
    });
    return result;
  }

  async #rpcHostReconcileFirewall(
    rawParams: RemoteRpcMethods['host/reconcileFirewall']['params'],
    ctx?: HandleRpcContext,
  ): Promise<RemoteRpcMethods['host/reconcileFirewall']['result']> {
    const callerPeer = this.#assertRemoteTurboAdminGate(ctx);
    const stripped = this.#stripTransportEnvelopeKeys(rawParams);
    const dryRun = stripped?.dryRun === true;
    const includeWireGuard =
      typeof stripped?.includeWireGuard === 'boolean' ? stripped.includeWireGuard : undefined;
    const res = await this.firewallManager.reconcile({
      dryRun,
      ...(!dryRun ? { force: true } : {}),
      ...(includeWireGuard !== undefined ? { includeWireGuard } : {}),
    });
    this.auditLog.append({
      event: 'host.firewall_reconcile',
      decision: res.ok ? 'allow' : 'deny',
      actor: callerPeer ? `peer:${callerPeer.peerHostId}` : 'human_cli',
      details: {
        dryRun,
        ok: res.ok,
        changed: res.changed,
        status: res.status.status,
        addedRules: res.addedRules,
        removedRules: res.removedRules,
      },
    });
    return res;
  }

  async #rpcSessionUpdateControl(
    rawParams: RemoteRpcMethods['session/updateControl']['params'],
    ctx?: HandleRpcContext,
  ): Promise<SessionControlResult> {
    const callerPeer = this.#assertRemoteAuthenticatedPeer(ctx);
    const parsed = SessionControlUpdateSchema.parse(this.#stripTransportEnvelopeKeys(rawParams));
    const record = this.#requireSession(parsed.sessionId);
    this.#assertSessionOwnership(record, ctx);
    if (record.lifecycle === 'disposed') {
      throw new Error(`Session "${record.sessionId}" has already been disposed.`);
    }

    const driver = this.driverRegistry.get(record.driverKind);
    if (!driver) {
      throw new DriverRpcError(
        'DRIVER_UNAVAILABLE',
        record.driverKind,
        this.identity.hostId,
        `Driver "${record.driverKind}" for session "${record.sessionId}" is not registered.`,
      );
    }

    const policy = this.policyEngine.getPolicy();
    const peerPolicy = callerPeer ?? this.policyEngine.findTrustedPeer(record.creatorPeerHostId);
    const clampedMode =
      parsed.mode !== undefined
        ? clampSessionControlMode(parsed.mode, record, policy, peerPolicy)
        : undefined;

    const driverRes = driver.updateControl
      ? await driver.updateControl(record.driverSessionId, {
          ...(parsed.model !== undefined ? { model: parsed.model } : {}),
          ...(clampedMode !== undefined ? { mode: clampedMode } : {}),
        })
      : {
          applied: false,
          fallbackRecommended: 'fork' as const,
          reason: `Driver "${record.driverKind}" does not support live mid-session control updates.`,
        };

    const nowIso = new Date().toISOString();
    if (!driverRes.applied) {
      this.auditLog.append({
        sessionId: record.sessionId,
        event: 'session.control_unsupported',
        effectiveMode: clampedMode ?? record.effectiveMode,
        decision: 'deny',
        ...(callerPeer ? { actor: callerPeer.peerHostId } : {}),
        details: {
          requestedModel: parsed.model ?? null,
          requestedMode: parsed.mode ?? null,
          clampedMode: clampedMode ?? null,
          reason: driverRes.reason ?? 'unsupported',
        },
      });
      return {
        ok: false,
        applied: false,
        sessionId: record.sessionId,
        ...(parsed.model !== undefined
          ? { model: parsed.model }
          : record.model !== undefined
            ? { model: record.model }
            : {}),
        effectiveMode: clampedMode ?? record.effectiveMode,
        fallbackRecommended: driverRes.fallbackRecommended ?? 'fork',
        ...(driverRes.reason !== undefined ? { message: driverRes.reason } : {}),
      };
    }

    if (driverRes.model !== undefined || parsed.model !== undefined) {
      record.model = driverRes.model ?? parsed.model;
    }
    if (driverRes.mode !== undefined || clampedMode !== undefined) {
      const candidateAppliedMode = driverRes.mode ?? clampedMode!;
      record.effectiveMode = clampSessionControlMode(
        candidateAppliedMode,
        record,
        policy,
        peerPolicy,
      );
    }
    record.updatedAt = nowIso;

    const env = this.#emitEvent(
      'session.state',
      {
        lifecycle: record.lifecycle,
        effectiveMode: record.effectiveMode,
        ...(record.model !== undefined ? { model: record.model } : {}),
        ...this.#sessionEventContext(record),
      },
      {
        sessionId: record.sessionId,
        origin: record.origin,
        delegationChain: record.delegationChain,
      },
    );
    record.lastEventSeq = env.eventSeq;

    this.auditLog.append({
      sessionId: record.sessionId,
      event: 'session.control_updated',
      effectiveMode: record.effectiveMode,
      decision: 'allow',
      ...(callerPeer ? { actor: callerPeer.peerHostId } : {}),
      details: {
        model: record.model ?? null,
        effectiveMode: record.effectiveMode,
      },
    });

    return {
      ok: true,
      applied: true,
      sessionId: record.sessionId,
      ...(record.model !== undefined ? { model: record.model } : {}),
      effectiveMode: record.effectiveMode,
      appliedAt: nowIso,
    };
  }

  #rpcSessionGetTurnQueue(
    params: RemoteRpcMethods['session/getTurnQueue']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['session/getTurnQueue']['result'] {
    this.#assertRemoteAuthenticatedPeer(ctx);
    const sessionId = typeof params?.sessionId === 'string' ? params.sessionId.trim() : '';
    if (!sessionId) {
      throw new Error('session/getTurnQueue requires a non-empty sessionId.');
    }
    const record = this.#requireSession(sessionId);
    this.#assertSessionOwnership(record, ctx, 'read');
    const driver = this.driverRegistry.get(record.driverKind);
    const queue: QueuedTurnSummary[] =
      record.lifecycle === 'disposed' || !driver?.getTurnQueue
        ? []
        : driver.getTurnQueue(record.driverSessionId);
    record.queuedCount = queue.length;
    return {
      sessionId: record.sessionId,
      queue,
    };
  }

  async #rpcSessionCancelQueuedTurn(
    params: RemoteRpcMethods['session/cancelQueuedTurn']['params'],
    ctx?: HandleRpcContext,
  ): Promise<RemoteRpcMethods['session/cancelQueuedTurn']['result']> {
    const callerPeer = this.#assertRemoteAuthenticatedPeer(ctx);
    const sessionId = typeof params?.sessionId === 'string' ? params.sessionId.trim() : '';
    const turnId = typeof params?.turnId === 'string' ? params.turnId.trim() : '';
    if (!sessionId || !turnId) {
      throw new Error('session/cancelQueuedTurn requires non-empty sessionId and turnId.');
    }
    const record = this.#requireSession(sessionId);
    this.#assertSessionOwnership(record, ctx);
    if (record.lifecycle === 'disposed') {
      return { sessionId: record.sessionId, turnId, cancelled: false };
    }

    const driver = this.driverRegistry.get(record.driverKind);
    const cancelRes = driver?.cancelQueuedTurn
      ? await driver.cancelQueuedTurn(record.driverSessionId, turnId)
      : { cancelled: false };

    const remainingQueue = driver?.getTurnQueue?.(record.driverSessionId) ?? [];
    record.queuedCount = remainingQueue.length;
    if (cancelRes.cancelled) {
      record.updatedAt = new Date().toISOString();
      this.auditLog.append({
        sessionId: record.sessionId,
        event: 'session.queued_turn_cancelled',
        effectiveMode: record.effectiveMode,
        decision: 'allow',
        ...(callerPeer ? { actor: callerPeer.peerHostId } : {}),
        details: { turnId, remainingQueued: remainingQueue.length },
      });
      const env = this.#emitEvent(
        'session.queue_updated',
        {
          sessionId: record.sessionId,
          queuedCount: remainingQueue.length,
          queue: remainingQueue,
          cancelledTurnId: turnId,
          ...this.#sessionEventContext(record),
        },
        {
          sessionId: record.sessionId,
          turnId,
          origin: record.origin,
          delegationChain: record.delegationChain,
        },
      );
      record.lastEventSeq = env.eventSeq;
    }

    return {
      sessionId: record.sessionId,
      turnId,
      cancelled: cancelRes.cancelled,
    };
  }

  #rpcEventsHistory(
    params: RemoteRpcMethods['events/history']['params'],
    ctx?: HandleRpcContext,
  ): RemoteRpcMethods['events/history']['result'] {
    const callerPeer = this.#assertRemoteAuthenticatedPeer(ctx);
    const sessionId =
      typeof params?.sessionId === 'string' && params.sessionId.trim().length > 0
        ? params.sessionId.trim()
        : undefined;
    if (callerPeer && sessionId) {
      const rec = this.#sessions.get(sessionId);
      if (rec && rec.creatorPeerHostId !== callerPeer.peerHostId) {
        throw new RemoteAdminForbiddenError(
          `FORBIDDEN: peer "${callerPeer.peerHostId}" does not own session "${sessionId}".`,
          'SESSION_OWNERSHIP_FORBIDDEN',
          403,
        );
      }
    }
    const beforeSeq =
      typeof params?.beforeSeq === 'number' && Number.isFinite(params.beforeSeq)
        ? Math.max(0, Math.floor(params.beforeSeq))
        : undefined;
    const limit =
      typeof params?.limit === 'number' && Number.isFinite(params.limit)
        ? Math.max(1, Math.min(100, Math.floor(params.limit)))
        : 50;
    const types = Array.isArray(params?.types)
      ? params.types.filter((t): t is string => typeof t === 'string')
      : undefined;

    return this.#eventRing.getHistory({
      ...(sessionId !== undefined ? { sessionId } : {}),
      ...(beforeSeq !== undefined ? { beforeSeq } : {}),
      limit,
      ...(types !== undefined ? { types } : {}),
      ...(callerPeer
        ? { predicate: (ev: EventEnvelope) => this.canPeerAccessEvent(callerPeer.peerHostId, ev) }
        : {}),
    });
  }

  // -------------------------------------------------------------------------
  // Stage 3: Opt-In Inbound A2A v1.0 Session Execution Bridge
  // -------------------------------------------------------------------------

  async createInboundA2aSession(opts: InboundA2aSessionCreateOptions): Promise<{
    readonly session: RemoteSessionState;
    readonly turnId: string;
    readonly effectiveMode: PermissionMode;
    readonly notInherited: readonly string[];
  }> {
    const policy = this.policyEngine.getPolicy();
    // Reserve creation slot synchronously BEFORE any await (and honor 0 === unlimited on unrestrictedTurbo hosts)
    if (
      policy.maxConcurrentSessions > 0 &&
      this.#countLiveSessions() + this.#pendingCreations >= policy.maxConcurrentSessions
    ) {
      throw new Error(
        `Host concurrency ceiling reached (${policy.maxConcurrentSessions} active sessions).`,
      );
    }

    this.#pendingCreations += 1;
    let worktreeHandle: WorktreeHandle | null = null;
    try {
      // Inbound A2A NEVER permits arbitrary cwd — strictly allowlisted skill.workspaceId only!
      const workspace = policy.workspaces.find((w) => w.id === opts.skill.workspaceId);
      if (!workspace) {
        throw new Error(
          `Inbound A2A skill "${opts.skill.id}" references unknown workspaceId "${opts.skill.workspaceId}".`,
        );
      }

      const isolationMode: IsolationMode = opts.skill.isolationMode ?? 'worktree';
      if (!workspace.allowedIsolations.includes(isolationMode)) {
        throw new Error(
          `Workspace "${workspace.id}" does not allow isolationMode="${isolationMode}".`,
        );
      }

      // Compute strict multi-way ceiling:
      // min(hostPolicy, workspace, skill, peerOrBearerHardCeiling)
      const ceilings: { label: string; mode: PermissionMode }[] = [
        { label: 'hostPolicy.maxAllowedMode', mode: policy.maxAllowedMode },
        { label: 'workspace.maxAllowedMode', mode: workspace.maxAllowedMode },
        { label: 'skill.maxAllowedMode', mode: opts.skill.maxAllowedMode },
      ];
      if (!policy.allowTurbo || !workspace.allowTurbo) {
        ceilings.push({ label: 'allowTurbo=false', mode: 'sandbox_auto' });
      }

      if (opts.authKind === 'bearer_token') {
        // HARD NON-BYPASSABLE CLAMP: external Bearer callers can NEVER execute in turbo mode!
        ceilings.push({ label: 'a2a_bearer_hard_ceiling', mode: 'sandbox_auto' });
      } else {
        if (!opts.knownPeer) {
          throw new Error('Inbound A2A fleet_pop_mtls requires an authenticated trusted peer.');
        }
        if (this.policyEngine.isPeerRevoked(opts.knownPeer.peerHostId)) {
          throw new Error(`Trusted peer "${opts.knownPeer.peerHostId}" has been revoked.`);
        }
        if (
          !opts.knownPeer.allowedWorkspaces.includes('*') &&
          !opts.knownPeer.allowedWorkspaces.includes(workspace.id)
        ) {
          throw new Error(
            `Trusted peer "${opts.knownPeer.peerHostId}" is not authorized for workspace "${workspace.id}".`,
          );
        }
        ceilings.push({ label: 'trustedPeer.maxAllowedMode', mode: opts.knownPeer.maxAllowedMode });
        if (isPeerAutoEnrolledWithoutTurboStepUp(opts.knownPeer)) {
          ceilings.push({ label: 'turboRequiresStepUp', mode: 'sandbox_auto' });
        }
      }

      let effectiveMode: PermissionMode = 'turbo';
      const notInherited: string[] = [];
      for (const c of ceilings) {
        if (PERMISSION_MODE_RANK[c.mode] < PERMISSION_MODE_RANK[effectiveMode]) {
          effectiveMode = c.mode;
        }
        if (PERMISSION_MODE_RANK[c.mode] < PERMISSION_MODE_RANK[opts.skill.maxAllowedMode]) {
          notInherited.push(`${c.label}=${c.mode}`);
        }
      }

      const requestedDriverKind: DriverKind | undefined = opts.skill.driverKind;
      const driverProfile = opts.skill.driverProfile;
      const driverAuth = this.policyEngine.authorizeDriverSelection(requestedDriverKind, workspace);
      if (!driverAuth.allowed) {
        throw new Error(driverAuth.reason);
      }

      const selectedDriverKind = driverAuth.driverKind;
      const selectedDriver = this.driverRegistry.get(selectedDriverKind);
      if (!selectedDriver || !this.driverRegistry.hasRealDriver(selectedDriverKind)) {
        throw new Error(`Driver "${selectedDriverKind}" is not enabled on host "${this.identity.hostId}".`);
      }
      const descriptors = await this.driverRegistry.getDescriptors();
      const selectedDesc = descriptors.find((d) => d.kind === selectedDriverKind);
      if (!selectedDesc || selectedDesc.available !== true) {
        throw new Error(`Driver "${selectedDriverKind}" is currently unavailable.`);
      }

      const sessionId = `a2a-sess-${randomUUID()}`;
      worktreeHandle = prepareSessionWorktree({
        workspace,
        isolationMode,
        sessionId,
        worktreesBaseDir: this.#paths.worktreesDir,
      });

      const now = new Date().toISOString();
      const delegationChain: DelegationHop[] = [
        {
          hostId: this.identity.hostId,
          sessionId,
          agentName: `a2a:${opts.skill.id}`,
          depth: 1,
          effectiveMode,
        },
      ];
      const delegationToken = createSignedDelegationToken({
        hops: delegationChain,
        parentEffectiveMode: effectiveMode,
        signerPublicKeyPem: this.identity.publicKeyPem,
        signerPrivateKeyPem: this.identity.privateKeyPem,
      });
      const childDelegationEnv: Record<string, string> = {
        [DELEGATION_ENV_VAR]: encodeDelegationToken(delegationToken),
      };

      const allowUnsandboxed =
        effectiveMode === 'turbo' &&
        (policy.allowUnsandboxedTurbo === true || policy.unrestrictedTurbo === true);

      const created = await selectedDriver.createSession({
        sessionId,
        cwd: worktreeHandle.workingDir,
        isolationMode,
        effectiveMode,
        sandbox: !allowUnsandboxed,
        unrestrictedTurbo: false,
        agentName: `a2a:${opts.skill.id}`,
        ...(driverProfile !== undefined ? { driverProfile } : {}),
        env: childDelegationEnv,
      });

      const record: SessionRecord = {
        sessionId,
        driverKind: selectedDriverKind,
        ...(driverProfile !== undefined ? { driverProfile } : {}),
        driverSessionId: created.driverSessionId,
        hostId: this.identity.hostId,
        workspace,
        synthesizedWorkspace: false,
        worktreeHandle,
        isolationMode,
        landingMode: 'patch',
        creatorPeerHostId: opts.knownPeer?.peerHostId ?? opts.actor,
        leaseMaxMode: effectiveMode,
        leaseHumanAuthorized: false,
        useSandbox: !allowUnsandboxed,
        unrestrictedTurbo: false,
        effectiveMode,
        supportsSteer: Boolean(created.supportsSteer),
        supportsFork: created.supportsFork,
        supportsModelSwitch: created.supportsModelSwitch ?? false,
        supportsModeSwitch: created.supportsModeSwitch ?? false,
        supportedModes: normalizePermissionModes(created.supportedModes),
        notInherited,
        origin: {
          hostId: opts.knownPeer?.peerHostId ?? this.identity.hostId,
          depth: 1,
          onComplete: 'notify_origin',
        },
        delegationChain,
        leaseMaxArtifactBytes: 2 * 1024 * 1024,
        createdAt: now,
        modifiedFiles: new Set(),
        turnTexts: new Map(),
        lifecycle: 'running',
        ephemeralBranch: undefined,
        lastEventSeq: this.#eventRing.currentSeq,
        activeTurnId: undefined,
        queuedCount: 0,
        latestSnapshot: undefined,
        updatedAt: now,
      };

      const compositeDriverKey = driverSessionKey(selectedDriverKind, created.driverSessionId);
      if (opts.stagedFiles && opts.stagedFiles.length > 0) {
        try {
          stageSessionContext(
            {
              sessionId,
              workingDir: worktreeHandle.workingDir,
              workspace,
              leaseMaxArtifactBytes: record.leaseMaxArtifactBytes,
              unrestricted: false,
            },
            { files: opts.stagedFiles },
            policy,
            this.auditLog,
          );
        } catch (stageErr) {
          try {
            await selectedDriver.disposeSession(created.driverSessionId);
          } catch {
            // ignore
          }
          throw stageErr;
        }
      }
      this.#sessions.set(sessionId, record);
      this.#driverToSessionId.set(compositeDriverKey, sessionId);
      this.#recordSessionHistory(record);

      const createdEnv = this.#emitEvent(
        'session.created',
        {
          session: this.#toPublicSessionState(record, true),
          ...this.#sessionEventContext(record),
          supportedModes: created.supportedModes,
          supportsSteer: Boolean(record.supportsSteer),
          supportsFork: created.supportsFork,
        },
        {
          sessionId,
          origin: record.origin,
          delegationChain: record.delegationChain,
        },
      );
      record.lastEventSeq = createdEnv.eventSeq;

      const initialTurnId = `turn-${randomUUID()}`;
      record.activeTurnId = initialTurnId;
      record.turnTexts.set(initialTurnId, '');

      // Notify caller BEFORE sendPrompt so fast synchronous/microtask driver events are never missed
      opts.onSessionBound?.(sessionId, initialTurnId);

      try {
        await selectedDriver.sendPrompt({
          driverSessionId: created.driverSessionId,
          turnId: initialTurnId,
          prompt: opts.prompt,
          steer: false,
        });
      } catch (sendErr) {
        this.#sessions.delete(sessionId);
        this.#driverToSessionId.delete(compositeDriverKey);
        try {
          await selectedDriver.disposeSession(created.driverSessionId);
        } catch {
          // ignore
        }
        throw sendErr;
      }

      return {
        session: this.#toPublicSessionState(record, true),
        turnId: initialTurnId,
        effectiveMode,
        notInherited,
      };
    } catch (err) {
      if (worktreeHandle) {
        try {
          cleanupWorktree(worktreeHandle);
        } catch {
          // ignore cleanup failure
        }
      }
      throw err;
    } finally {
      this.#pendingCreations = Math.max(0, this.#pendingCreations - 1);
    }
  }

  stageInboundA2aFiles(
    sessionId: string,
    files: ReadonlyArray<{
      readonly relativePath: string;
      readonly content: string;
      readonly encoding?: 'utf8' | 'base64' | undefined;
    }>,
  ): void {
    const record = this.#sessions.get(sessionId);
    if (!record || record.lifecycle === 'disposed') {
      throw new Error(`Inbound A2A session "${sessionId}" is not active.`);
    }
    stageSessionContext(
      {
        sessionId,
        workingDir: record.worktreeHandle.workingDir,
        workspace: record.workspace,
        leaseMaxArtifactBytes: record.leaseMaxArtifactBytes,
        unrestricted: false,
      },
      { files },
      this.policyEngine.getPolicy(),
      this.auditLog,
    );
  }

  async sendSessionMessageInternal(opts: {
    readonly sessionId: string;
    readonly prompt: string;
    readonly onTurnBound?: ((turnId: string) => void) | undefined;
  }): Promise<{ readonly turnId: string }> {
    const record = this.#sessions.get(opts.sessionId);
    if (!record || record.lifecycle === 'disposed') {
      throw new Error(`Session "${opts.sessionId}" is not active.`);
    }
    const driver = this.driverRegistry.get(record.driverKind);
    if (!driver) {
      throw new Error(`Driver "${record.driverKind}" unavailable.`);
    }
    const turnId = `turn-${randomUUID()}`;
    record.activeTurnId = turnId;
    record.lifecycle = 'running';
    record.turnTexts.set(turnId, '');
    record.updatedAt = new Date().toISOString();
    opts.onTurnBound?.(turnId);
    await driver.sendPrompt({
      driverSessionId: record.driverSessionId,
      turnId,
      prompt: opts.prompt,
      steer: false,
    });
    return { turnId };
  }

  async resolveInboundA2aElicitation(
    sessionId: string,
    answerText: string,
    actor: string,
  ): Promise<{ readonly approvalId: string }> {
    const pending = this.approvalQueue.listPending(sessionId);
    const elicitation = pending.find((p) => p.kind === 'elicitation');
    if (!elicitation) {
      const hasToolPerm = pending.some((p) => p.kind === 'tool_permission');
      if (hasToolPerm) {
        throw new Error(
          'FORBIDDEN: session is waiting on host operator tool_permission approval, which cannot be resolved by an A2A caller.',
        );
      }
      throw new Error(`No pending elicitation found for session "${sessionId}".`);
    }
    await this.approvalQueue.resolveElicitation(elicitation.approvalId, sessionId, answerText);
    this.auditLog.append({
      event: 'a2a.inbound_elicitation_resolved',
      sessionId,
      actor,
      decision: 'allow',
      details: { approvalId: elicitation.approvalId },
    });
    return { approvalId: elicitation.approvalId };
  }

  async cancelInboundA2aTurn(sessionId: string, reason = 'Canceled by A2A caller'): Promise<void> {
    const record = this.#sessions.get(sessionId);
    if (!record || record.lifecycle === 'disposed') return;
    await this.approvalQueue.cancelForSession(sessionId, reason);
    const driver = this.driverRegistry.get(record.driverKind);
    if (driver) {
      try {
        await driver.cancelTurn(record.driverSessionId, reason);
      } catch {
        // best-effort cancel
      }
    }
  }

  async disposeInboundA2aSession(sessionId: string, removeWorktree = true): Promise<void> {
    const record = this.#sessions.get(sessionId);
    if (!record || record.lifecycle === 'disposed') return;
    await this.#disposeSessionInternal(record, removeWorktree);
  }

  #emitEvent<TPayload>(
    type: EventType,
    payload: TPayload,
    meta: {
      readonly sessionId?: string | undefined;
      readonly turnId?: string | undefined;
      readonly origin?: SessionOrigin | undefined;
      readonly delegationChain?: readonly DelegationHop[] | undefined;
    } = {},
  ): EventEnvelope<TPayload> {
    const eventSeq = this.#eventRing.nextSeq();
    const envelope: EventEnvelope<TPayload> = {
      eventSeq,
      eventId: `${this.identity.hostId}:${eventSeq}`,
      hostId: this.identity.hostId,
      ...(meta.sessionId !== undefined ? { sessionId: meta.sessionId } : {}),
      ...(meta.turnId !== undefined ? { turnId: meta.turnId } : {}),
      type,
      timestamp: new Date().toISOString(),
      ...(meta.origin !== undefined
        ? {
            origin: {
              hostId: meta.origin.hostId,
              ...(meta.origin.conversationId !== undefined
                ? { conversationId: meta.origin.conversationId }
                : {}),
            },
          }
        : {}),
      ...(meta.delegationChain !== undefined
        ? { delegationChain: [...meta.delegationChain] }
        : {}),
      payload,
    };

    this.#eventRing.push(envelope);
    for (const listener of this.#eventListeners) {
      try {
        listener(envelope);
      } catch {
        // isolate subscriber error
      }
    }
    return envelope;
  }
}
