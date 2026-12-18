import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  canonicalJson,
  HUB_SYNC_MAX_CIPHERTEXT_BYTES,
  HUB_SYNC_MAX_WRAPPED_KEYS,
  HubStatePayloadSchema,
  HubSyncEnvelopeSchema,
  unwrapSwarmBoardKey,
  WrappedSwarmBoardKeySchema,
  wrapSwarmBoardKeyForRecipient,
  writeFileAtomic,
  type AgentControlPolicy,
  type Ed25519KeyPair,
  type GoogleOidcBrokerAttestation,
  type HubConfig,
  type HubStatePayload,
  type HubStateSharedConfig,
  type HubStateUpdateConfig,
  type HubSyncEnvelope,
  type KnownHostEntry,
  type KnownHostTransport,
  type LocalHubSyncStatus,
  type X25519KeyPair,
} from '@ag-remote/protocol';
import { getBrokerHubState, putBrokerHubState } from './remote-hub-client.js';
import type { DesktopBookmarkRecord, LocalHubStore } from './store.js';

export const HUB_SYNC_STATE_FILENAME = 'hub-sync-state.json';
export const HUB_SYNC_KEY_WRAP_CONTEXT = 'ag-hub-state-sync-v1';
export const HUB_SYNC_ENVELOPE_ALG = 'aes-256-gcm+x25519-hkdf-sha256';
const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const MAX_TOMBSTONES = 1000;
const TOMBSTONE_RETENTION_MS = 90 * 86_400_000;
const DEFAULT_STARTUP_DELAY_MS = 5_000;
const DEFAULT_PERIODIC_INTERVAL_MS = 5 * 60_000;
const DEFAULT_DEBOUNCE_MS = 3_000;

export interface HubSyncRecipientKey {
  readonly hostId: string;
  readonly encryptionPublicKeyPem: string;
}

export interface PersistedHubSyncState {
  readonly schemaVersion: 1;
  readonly revision: number;
  readonly lastSyncedAtMs?: number | undefined;
  readonly lastError?: string | undefined;
  readonly conflict?: boolean | undefined;
  readonly brokerUrl?: string | undefined;
  readonly tombstones?: Readonly<Record<string, number>> | undefined;
  readonly localUpdatedAtMs?: number | undefined;
  readonly dirty?: boolean | undefined;
  readonly localPolicyUpdatedByHuman?: boolean | undefined;
  readonly lastSyncedAgentControlPolicy?: AgentControlPolicy | undefined;
}

export interface HubSyncAuthContext {
  readonly brokerUrl: string;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly attestation: GoogleOidcBrokerAttestation;
}

export type HubSyncOutcomeStatus =
  | 'synced'
  | 'pulled'
  | 'pushed'
  | 'no_change'
  | 'disabled'
  | 'unauthenticated'
  | 'conflict'
  | 'error';

export interface HubSyncNowResult {
  readonly ok: true;
  readonly revision: number;
  readonly updatedAtMs: number;
  readonly status: HubSyncOutcomeStatus;
  readonly conflict?: boolean | undefined;
  readonly error?: string | undefined;
}

function isForbiddenObjectKey(key: string): boolean {
  return !key || key === '__proto__' || key === 'constructor' || key === 'prototype';
}

function buildHubStateAad(updatedByHostId: string): string {
  return canonicalJson({
    v: 1,
    purpose: HUB_SYNC_KEY_WRAP_CONTEXT,
    updatedByHostId,
  });
}

export function encryptHubStatePayload(opts: {
  readonly payload: HubStatePayload;
  readonly recipients: readonly HubSyncRecipientKey[];
}): HubSyncEnvelope {
  const validated = HubStatePayloadSchema.parse(opts.payload);
  const plaintext = Buffer.from(JSON.stringify(validated), 'utf8');
  const dek = randomBytes(32);
  const dekB64u = dek.toString('base64url');
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const aad = buildHubStateAad(validated.updatedByHostId);

  const cipher = createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const combined = Buffer.concat([encrypted, tag]);
  if (combined.byteLength > HUB_SYNC_MAX_CIPHERTEXT_BYTES) {
    throw new Error(
      `Encrypted hub state exceeds ${HUB_SYNC_MAX_CIPHERTEXT_BYTES} byte limit (${combined.byteLength} bytes).`,
    );
  }

  // Plain object required by Firestore (never Object.create(null)).
  const wrappedKeys: Record<string, string> = {};
  for (const recipient of opts.recipients) {
    if (isForbiddenObjectKey(recipient.hostId)) continue;
    if (
      Object.keys(wrappedKeys).length >= HUB_SYNC_MAX_WRAPPED_KEYS &&
      !Object.prototype.hasOwnProperty.call(wrappedKeys, recipient.hostId)
    ) {
      break;
    }
    try {
      const wrapped = wrapSwarmBoardKeyForRecipient({
        boardKeyB64u: dekB64u,
        swarmId: HUB_SYNC_KEY_WRAP_CONTEXT,
        recipientHostId: recipient.hostId,
        recipientX25519PublicKeyPem: recipient.encryptionPublicKeyPem,
      });
      wrappedKeys[recipient.hostId] = Buffer.from(JSON.stringify(wrapped), 'utf8').toString(
        'base64url',
      );
    } catch {
      // Skip individual recipient with malformed X25519 key material.
    }
  }

  if (Object.keys(wrappedKeys).length === 0) {
    throw new Error('Cannot encrypt hub state: no valid X25519 recipient keys available.');
  }

  return HubSyncEnvelopeSchema.parse({
    alg: HUB_SYNC_ENVELOPE_ALG,
    ivB64u: iv.toString('base64url'),
    ciphertextB64u: combined.toString('base64url'),
    wrappedKeys,
    aad,
  });
}

export function decryptHubStatePayload(opts: {
  readonly envelope: HubSyncEnvelope;
  readonly selfHostIds: readonly string[];
  readonly x25519PrivateKeyPem: string;
  readonly expectedUpdatedByHostId?: string | undefined;
}): HubStatePayload {
  const envelope = HubSyncEnvelopeSchema.parse(opts.envelope);
  if (envelope.alg !== HUB_SYNC_ENVELOPE_ALG) {
    throw new Error(`Unsupported hub state envelope algorithm "${envelope.alg}".`);
  }

  let dekB64u: string | null = null;
  for (const hostId of opts.selfHostIds) {
    if (!Object.prototype.hasOwnProperty.call(envelope.wrappedKeys, hostId)) continue;
    const rawWrapped = envelope.wrappedKeys[hostId];
    if (typeof rawWrapped !== 'string' || !rawWrapped) continue;
    try {
      const parsedWrapped = WrappedSwarmBoardKeySchema.parse(
        JSON.parse(Buffer.from(rawWrapped, 'base64url').toString('utf8')),
      );
      dekB64u = unwrapSwarmBoardKey({
        wrapped: parsedWrapped,
        swarmId: HUB_SYNC_KEY_WRAP_CONTEXT,
        recipientHostId: hostId,
        recipientX25519PrivateKeyPem: opts.x25519PrivateKeyPem,
      });
      break;
    } catch {
      // Try next selfHostId candidate.
    }
  }

  if (!dekB64u) {
    throw new Error('Unable to unwrap hub state sync key for this host.');
  }

  const dek = Buffer.from(dekB64u, 'base64url');
  const iv = Buffer.from(envelope.ivB64u, 'base64url');
  const combined = Buffer.from(envelope.ciphertextB64u, 'base64url');
  if (iv.byteLength !== AES_GCM_IV_BYTES || combined.byteLength <= AES_GCM_TAG_BYTES) {
    throw new Error('Malformed hub state ciphertext or IV length.');
  }
  const ciphertext = combined.subarray(0, combined.byteLength - AES_GCM_TAG_BYTES);
  const tag = combined.subarray(combined.byteLength - AES_GCM_TAG_BYTES);
  if (typeof envelope.aad !== 'string' || envelope.aad.length === 0) {
    throw new Error('Hub state envelope is missing required authenticated AAD.');
  }
  const decipher = createDecipheriv('aes-256-gcm', dek, iv);
  decipher.setAAD(Buffer.from(envelope.aad, 'utf8'));
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  const parsed = HubStatePayloadSchema.parse(JSON.parse(plaintext));
  const expectedAad = buildHubStateAad(parsed.updatedByHostId);
  if (envelope.aad !== expectedAad) {
    throw new Error('Hub state envelope AAD does not match payload writer metadata.');
  }
  if (
    opts.expectedUpdatedByHostId !== undefined &&
    parsed.updatedByHostId !== opts.expectedUpdatedByHostId
  ) {
    throw new Error(
      `Hub state payload updatedByHostId "${parsed.updatedByHostId}" does not match expected writer "${opts.expectedUpdatedByHostId}".`,
    );
  }
  return parsed;
}

function parseTimestampMs(iso: string | undefined): number {
  if (!iso) return 0;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) && ms > 0 ? Math.floor(ms) : 0;
}

function pruneTombstones(raw: Readonly<Record<string, number>>, nowMs: number): Record<string, number> {
  const cutoff = nowMs - TOMBSTONE_RETENTION_MS;
  const entries = Object.entries(raw)
    .filter(([k, v]) => !isForbiddenObjectKey(k) && Number.isFinite(v) && v >= cutoff)
    .sort((a, b) => b[1] - a[1])
    .slice(0, MAX_TOMBSTONES);
  const out: Record<string, number> = {};
  for (const [k, v] of entries) out[k] = Math.floor(v);
  return out;
}

function hostEntryTimestampMs(entry: KnownHostEntry): number {
  return Math.max(parseTimestampMs(entry.lastSeenAt), parseTimestampMs(entry.pairedAt));
}

type HubStateKnownHost = HubStatePayload['knownHosts'][number];

function stripLocalTransportFields(t: KnownHostTransport): KnownHostTransport {
  const {
    clientCertPath: _clientCertPath,
    clientKeyPath: _clientKeyPath,
    caCertPath: _caCertPath,
    ...rest
  } = t;
  return rest;
}

function tryUrlOrigin(rawUrl: string): string | undefined {
  try {
    return new URL(rawUrl).origin;
  } catch {
    return undefined;
  }
}

function sanitizeSyncedKnownHost(
  entry: HubStateKnownHost,
  canonicalRelayOrigin?: string,
): HubStateKnownHost {
  const allRaw = [
    entry.transport,
    ...(entry.transports ?? []),
    ...(entry.fallbackTransports ?? []),
  ];
  const hasCanonicalRelay =
    Boolean(canonicalRelayOrigin) &&
    allRaw.some(
      (t) => t.kind === 'relay-wss-e2ee' && tryUrlOrigin(t.endpoint) === canonicalRelayOrigin,
    );

  const seen = new Set<string>();
  const cleanTransports: KnownHostTransport[] = [];
  for (const raw of allRaw) {
    if (
      hasCanonicalRelay &&
      raw.kind === 'relay-wss-e2ee' &&
      tryUrlOrigin(raw.endpoint) !== canonicalRelayOrigin
    ) {
      continue;
    }
    const cleaned = stripLocalTransportFields(raw);
    const key = `${cleaned.kind}\0${cleaned.endpoint}`;
    if (seen.has(key)) continue;
    seen.add(key);
    cleanTransports.push(cleaned);
  }

  const primary = cleanTransports[0] ?? stripLocalTransportFields(entry.transport);
  const fallbacks = cleanTransports.slice(1);
  const {
    fallbackTransports: _dropFallbacks,
    transports: _dropTransports,
    ...rest
  } = entry;
  return {
    ...rest,
    transport: primary,
    ...(entry.transports !== undefined || cleanTransports.length > 0
      ? { transports: cleanTransports }
      : {}),
    ...(fallbacks.length > 0 ? { fallbackTransports: fallbacks } : {}),
  } as HubStateKnownHost;
}

function restoreLocalHostTransports(
  entry: HubStateKnownHost,
  existing: KnownHostEntry | undefined,
): HubStateKnownHost {
  if (!existing) return entry;
  const localPool = [
    existing.transport,
    ...(existing.transports ?? []),
    ...(existing.fallbackTransports ?? []),
  ];
  const restoreOne = (t: KnownHostTransport): KnownHostTransport => {
    const match = localPool.find((x) => x.kind === t.kind && x.endpoint === t.endpoint);
    if (!match) return t;
    return {
      ...t,
      ...(t.clientCertPath === undefined && match.clientCertPath !== undefined
        ? { clientCertPath: match.clientCertPath }
        : {}),
      ...(t.clientKeyPath === undefined && match.clientKeyPath !== undefined
        ? { clientKeyPath: match.clientKeyPath }
        : {}),
      ...(t.caCertPath === undefined && match.caCertPath !== undefined
        ? { caCertPath: match.caCertPath }
        : {}),
    };
  };
  const nextTransports = entry.transports?.map(restoreOne);
  const nextFallbacks = entry.fallbackTransports?.map(restoreOne);
  return {
    ...entry,
    transport: restoreOne(entry.transport),
    ...(nextTransports !== undefined ? { transports: nextTransports } : {}),
    ...(nextFallbacks !== undefined ? { fallbackTransports: nextFallbacks } : {}),
  } as HubStateKnownHost;
}

function stripEphemeralHostFields(
  entry: KnownHostEntry,
  canonicalRelayOrigin?: string,
): HubStateKnownHost {
  // Strip large volatile cached cards & machine-local cert paths before encrypting/comparing.
  const { cachedCard: _cachedCard, agentCard: _agentCard, fallbackTransports, ...rest } = entry;
  return sanitizeSyncedKnownHost(
    {
      ...rest,
      ...(fallbackTransports !== undefined
        ? { fallbackTransports: [...fallbackTransports] }
        : {}),
    } as HubStateKnownHost,
    canonicalRelayOrigin,
  );
}

export function mergeHubStatePayloads(opts: {
  readonly local: HubStatePayload;
  readonly remote: HubStatePayload;
  readonly selfHostId: string;
  readonly nowMs: number;
  readonly preferRemoteSharedConfig?: boolean | undefined;
}): {
  readonly merged: HubStatePayload;
  readonly localChanged: boolean;
  readonly remoteChanged: boolean;
  readonly appliedRemotePolicy?: {
    readonly previousPolicy?: AgentControlPolicy | undefined;
    readonly nextPolicy: AgentControlPolicy;
  } | undefined;
} {
  const { local, remote, selfHostId, nowMs } = opts;

  const tombstonesRaw: Record<string, number> = { ...local.tombstones };
  for (const [k, v] of Object.entries(remote.tombstones)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    tombstonesRaw[k] = Math.max(tombstonesRaw[k] ?? 0, Math.floor(v));
  }
  const tombstones = pruneTombstones(tombstonesRaw, nowMs);

  const localHosts = new Map(local.knownHosts.map((h) => [h.hostId, stripEphemeralHostFields(h)]));
  const remoteHosts = new Map(
    remote.knownHosts.map((h) => [h.hostId, stripEphemeralHostFields(h)]),
  );
  const allHostIds = new Set<string>([...localHosts.keys(), ...remoteHosts.keys()]);
  const mergedHosts: HubStateKnownHost[] = [];
  for (const hostId of [...allHostIds].sort()) {
    const l = localHosts.get(hostId);
    const r = remoteHosts.get(hostId);
    const tomb = tombstones[`host:${hostId}`] ?? 0;
    const lTs = l ? hostEntryTimestampMs(l) : -1;
    const rTs = r ? hostEntryTimestampMs(r) : -1;
    if (tomb > lTs && tomb > rTs) continue;
    if (l && !r) {
      mergedHosts.push(l);
    } else if (r && !l) {
      mergedHosts.push(r);
    } else if (l && r) {
      const winner =
        rTs > lTs ? r : lTs > rTs ? l : remote.updatedAtMs >= local.updatedAtMs ? r : l;
      const loser = winner === r ? l : r;
      mergedHosts.push({
        ...loser,
        ...winner,
        // Preserve encryption key if only one side knows it.
        ...(winner.encryptionPublicKeyPem ?? loser.encryptionPublicKeyPem
          ? {
              encryptionPublicKeyPem:
                winner.encryptionPublicKeyPem ?? loser.encryptionPublicKeyPem,
            }
          : {}),
      });
    }
  }

  const localBookmarks = new Map(local.desktopBookmarks.map((b) => [b.key, b]));
  const remoteBookmarks = new Map(remote.desktopBookmarks.map((b) => [b.key, b]));
  const allBookmarkKeys = new Set<string>([...localBookmarks.keys(), ...remoteBookmarks.keys()]);
  const mergedBookmarks: DesktopBookmarkRecord[] = [];
  for (const key of [...allBookmarkKeys].sort()) {
    const l = localBookmarks.get(key);
    const r = remoteBookmarks.get(key);
    const tomb = tombstones[`bookmark:${key}`] ?? 0;
    const lTs = l ? parseTimestampMs(l.updatedAt || l.createdAt) : -1;
    const rTs = r ? parseTimestampMs(r.updatedAt || r.createdAt) : -1;
    if (tomb > lTs && tomb > rTs) continue;
    if (l && !r) mergedBookmarks.push(l);
    else if (r && !l) mergedBookmarks.push(r);
    else if (l && r) mergedBookmarks.push(rTs >= lTs ? r : l);
  }

  const preferRemote =
    opts.preferRemoteSharedConfig ?? (remote.updatedAtMs > local.updatedAtMs || local.updatedAtMs === 0);
  const pickShared = <T>(lVal: T | undefined, rVal: T | undefined): T | undefined =>
    preferRemote ? (rVal !== undefined ? rVal : lVal) : lVal !== undefined ? lVal : rVal;

  const mergedUpdateConfig: HubStateUpdateConfig | undefined =
    local.sharedConfig.updateConfig || remote.sharedConfig.updateConfig
      ? {
          ...(preferRemote ? local.sharedConfig.updateConfig : remote.sharedConfig.updateConfig),
          ...(preferRemote ? remote.sharedConfig.updateConfig : local.sharedConfig.updateConfig),
        }
      : undefined;

  const pickClearableShared = (
    field: 'defaultBrokerUrl' | 'autoRolloutHubId',
    lVal: string | undefined,
    rVal: string | undefined,
  ): string | undefined => {
    const tombKey = `config:${field}`;
    const tomb = Object.prototype.hasOwnProperty.call(tombstones, tombKey) ? tombstones[tombKey]! : 0;
    const lAlive = lVal !== undefined && (tomb === 0 || local.updatedAtMs > tomb);
    const rAlive = rVal !== undefined && (tomb === 0 || remote.updatedAtMs > tomb);
    if (!lAlive && !rAlive) return undefined;
    if (lAlive && !rAlive) return lVal;
    if (!lAlive && rAlive) return rVal;
    return preferRemote ? rVal : lVal;
  };

  const defaultBrokerUrl = pickClearableShared(
    'defaultBrokerUrl',
    local.sharedConfig.defaultBrokerUrl,
    remote.sharedConfig.defaultBrokerUrl,
  );
  const defaultTransportOrder = pickShared(
    local.sharedConfig.defaultTransportOrder,
    remote.sharedConfig.defaultTransportOrder,
  );
  const autoRolloutHubId = pickClearableShared(
    'autoRolloutHubId',
    local.sharedConfig.autoRolloutHubId,
    remote.sharedConfig.autoRolloutHubId,
  );
  const agentControlPolicy = pickShared(
    local.sharedConfig.agentControlPolicy,
    remote.sharedConfig.agentControlPolicy,
  );

  const sharedConfig: HubStateSharedConfig = {
    ...(defaultBrokerUrl !== undefined ? { defaultBrokerUrl } : {}),
    ...(defaultTransportOrder !== undefined ? { defaultTransportOrder } : {}),
    ...(autoRolloutHubId !== undefined ? { autoRolloutHubId } : {}),
    ...(agentControlPolicy !== undefined ? { agentControlPolicy } : {}),
    ...(mergedUpdateConfig !== undefined ? { updateConfig: mergedUpdateConfig } : {}),
  };

  const appliedRemotePolicy =
    remote.sharedConfig.agentControlPolicy !== undefined &&
    agentControlPolicy === remote.sharedConfig.agentControlPolicy &&
    agentControlPolicy !== local.sharedConfig.agentControlPolicy
      ? {
          previousPolicy: local.sharedConfig.agentControlPolicy,
          nextPolicy: agentControlPolicy,
        }
      : undefined;

  const localComparable = canonicalJson({
    knownHosts: [...localHosts.values()].sort((a, b) => a.hostId.localeCompare(b.hostId)),
    desktopBookmarks: [...localBookmarks.values()].sort((a, b) => a.key.localeCompare(b.key)),
    sharedConfig: local.sharedConfig,
    tombstones: pruneTombstones(local.tombstones, nowMs),
  });
  const remoteComparable = canonicalJson({
    knownHosts: [...remoteHosts.values()].sort((a, b) => a.hostId.localeCompare(b.hostId)),
    desktopBookmarks: [...remoteBookmarks.values()].sort((a, b) => a.key.localeCompare(b.key)),
    sharedConfig: remote.sharedConfig,
    tombstones: pruneTombstones(remote.tombstones, nowMs),
  });
  const mergedComparable = canonicalJson({
    knownHosts: mergedHosts,
    desktopBookmarks: mergedBookmarks,
    sharedConfig,
    tombstones,
  });

  const localChanged = mergedComparable !== localComparable;
  const remoteChanged = mergedComparable !== remoteComparable;
  const updatedAtMs = Math.max(
    local.updatedAtMs,
    remote.updatedAtMs,
    remoteChanged ? nowMs : 0,
  );

  const merged: HubStatePayload = {
    version: 1,
    updatedAtMs,
    updatedByHostId: remoteChanged ? selfHostId : remote.updatedByHostId || selfHostId,
    knownHosts: mergedHosts,
    desktopBookmarks: mergedBookmarks,
    sharedConfig,
    tombstones,
  };

  return {
    merged,
    localChanged,
    remoteChanged,
    ...(appliedRemotePolicy !== undefined ? { appliedRemotePolicy } : {}),
  };
}

export interface HubSyncManagerDeps {
  readonly store: LocalHubStore;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly x25519Identity: X25519KeyPair;
  readonly getSelfHostIds: () => readonly string[];
  readonly getRecipients: () => readonly HubSyncRecipientKey[];
  readonly getAuthContext: () => HubSyncAuthContext | undefined;
  readonly getSharedUpdateConfig: () => HubStateUpdateConfig;
  readonly applySharedUpdateConfig: (cfg: HubStateUpdateConfig) => void;
  readonly onAppliedRemotePolicy: (info: {
    readonly previousPolicy?: AgentControlPolicy | undefined;
    readonly nextPolicy: AgentControlPolicy;
    readonly updatedByHostId: string;
    readonly revision: number;
  }) => void;
  readonly onStateApplied?: ((info: { readonly revision: number }) => void) | undefined;
  readonly getCanonicalRelayOrigin?: ((hostId: string) => string | undefined) | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly nowMs?: (() => number) | undefined;
  readonly startupDelayMs?: number | undefined;
  readonly periodicIntervalMs?: number | undefined;
  readonly debounceMs?: number | undefined;
}

export class HubSyncManager {
  readonly stateFilePath: string;
  readonly #deps: HubSyncManagerDeps;
  readonly #nowMs: () => number;
  readonly #startupDelayMs: number;
  readonly #periodicIntervalMs: number;
  readonly #debounceMs: number;

  #startupTimer: NodeJS.Timeout | undefined;
  #periodicTimer: NodeJS.Timeout | undefined;
  #debounceTimer: NodeJS.Timeout | undefined;
  #inFlight: Promise<HubSyncNowResult> | null = null;
  #stopped = false;
  #applyingRemote = false;

  constructor(deps: HubSyncManagerDeps) {
    this.#deps = deps;
    this.stateFilePath = join(deps.store.configDir, HUB_SYNC_STATE_FILENAME);
    this.#nowMs = deps.nowMs ?? (() => Date.now());
    this.#startupDelayMs = deps.startupDelayMs ?? DEFAULT_STARTUP_DELAY_MS;
    this.#periodicIntervalMs = deps.periodicIntervalMs ?? DEFAULT_PERIODIC_INTERVAL_MS;
    this.#debounceMs = deps.debounceMs ?? DEFAULT_DEBOUNCE_MS;
  }

  start(): void {
    this.#stopped = false;
    if (!this.#startupTimer && this.#startupDelayMs >= 0) {
      this.#startupTimer = setTimeout(() => {
        this.#startupTimer = undefined;
        if (!this.#stopped && this.isEnabled()) {
          void this.syncNow({ direction: 'auto' }).catch(() => {});
        }
      }, this.#startupDelayMs);
      this.#startupTimer.unref();
    }
    if (!this.#periodicTimer && this.#periodicIntervalMs > 0) {
      this.#periodicTimer = setInterval(() => {
        if (!this.#stopped && this.isEnabled()) {
          void this.syncNow({ direction: 'auto' }).catch(() => {});
        }
      }, this.#periodicIntervalMs);
      this.#periodicTimer.unref();
    }
  }

  stop(): void {
    this.#stopped = true;
    if (this.#startupTimer) {
      clearTimeout(this.#startupTimer);
      this.#startupTimer = undefined;
    }
    if (this.#periodicTimer) {
      clearInterval(this.#periodicTimer);
      this.#periodicTimer = undefined;
    }
    if (this.#debounceTimer) {
      clearTimeout(this.#debounceTimer);
      this.#debounceTimer = undefined;
    }
  }

  isEnabled(): boolean {
    const cfg = this.#deps.store.loadHubConfig();
    return cfg.syncEnabled !== false;
  }

  setEnabled(enabled: boolean): { readonly ok: true; readonly syncEnabled: boolean } {
    this.#deps.store.updateHubConfig({ syncEnabled: enabled });
    if (!enabled && this.#debounceTimer) {
      clearTimeout(this.#debounceTimer);
      this.#debounceTimer = undefined;
    }
    return { ok: true, syncEnabled: enabled };
  }

  loadState(): PersistedHubSyncState {
    if (!existsSync(this.stateFilePath)) {
      return { schemaVersion: 1, revision: 0 };
    }
    try {
      const raw = JSON.parse(readFileSync(this.stateFilePath, 'utf8')) as Record<string, unknown>;
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        return { schemaVersion: 1, revision: 0 };
      }
      const rev =
        typeof raw['revision'] === 'number' && Number.isInteger(raw['revision']) && raw['revision'] >= 0
          ? raw['revision']
          : 0;
      const numOrUndef = (v: unknown): number | undefined =>
        typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : undefined;
      const strOrUndef = (v: unknown): string | undefined =>
        typeof v === 'string' && v.length > 0 ? v : undefined;
      const tombstones: Record<string, number> | undefined =
        raw['tombstones'] && typeof raw['tombstones'] === 'object' && !Array.isArray(raw['tombstones'])
          ? (Object.fromEntries(
              Object.entries(raw['tombstones'] as Record<string, unknown>).filter(
                ([k, v]) => k !== '__proto__' && typeof v === 'number' && Number.isFinite(v) && v >= 0,
              ),
            ) as Record<string, number>)
          : undefined;
      const lastPolicy = raw['lastSyncedAgentControlPolicy'];
      const validPolicy: AgentControlPolicy | undefined =
        lastPolicy === 'standard' ||
        lastPolicy === 'updates' ||
        lastPolicy === 'admin' ||
        lastPolicy === 'unrestricted'
          ? lastPolicy
          : undefined;
      return {
        schemaVersion: 1,
        revision: rev,
        ...(numOrUndef(raw['lastSyncedAtMs']) !== undefined
          ? { lastSyncedAtMs: numOrUndef(raw['lastSyncedAtMs']) }
          : {}),
        ...(strOrUndef(raw['lastError']) !== undefined
          ? { lastError: strOrUndef(raw['lastError'])!.slice(0, 1024) }
          : {}),
        ...(raw['conflict'] === true ? { conflict: true } : {}),
        ...(strOrUndef(raw['brokerUrl']) !== undefined ? { brokerUrl: strOrUndef(raw['brokerUrl']) } : {}),
        ...(tombstones !== undefined ? { tombstones } : {}),
        ...(numOrUndef(raw['localUpdatedAtMs']) !== undefined
          ? { localUpdatedAtMs: numOrUndef(raw['localUpdatedAtMs']) }
          : {}),
        ...(raw['dirty'] === true ? { dirty: true } : {}),
        ...(raw['localPolicyUpdatedByHuman'] === true ? { localPolicyUpdatedByHuman: true } : {}),
        ...(validPolicy !== undefined ? { lastSyncedAgentControlPolicy: validPolicy } : {}),
      };
    } catch {
      return { schemaVersion: 1, revision: 0 };
    }
  }

  saveState(state: PersistedHubSyncState): void {
    this.#deps.store.ensureDirs();
    writeFileAtomic(this.stateFilePath, JSON.stringify(state, null, 2) + '\n', { ownerOnly: true });
  }

  getStatus(): LocalHubSyncStatus {
    const state = this.loadState();
    const auth = this.#deps.getAuthContext();
    const cfg = this.#deps.store.loadHubConfig();
    const brokerUrl = state.brokerUrl ?? auth?.brokerUrl ?? cfg.defaultBrokerUrl;
    return {
      enabled: cfg.syncEnabled !== false,
      revision: state.revision,
      ...(state.lastSyncedAtMs !== undefined ? { lastSyncedAtMs: state.lastSyncedAtMs } : {}),
      ...(state.lastError !== undefined ? { lastError: state.lastError } : {}),
      ...(state.conflict === true ? { conflict: true } : {}),
      ...(brokerUrl !== undefined ? { brokerUrl } : {}),
    };
  }

  markLocalChange(
    opts: {
      readonly tombstoneKey?: string | undefined;
      readonly tombstoneKeys?: readonly string[] | undefined;
      readonly clearTombstoneKeys?: readonly string[] | undefined;
      readonly agentControlPolicyChanged?: boolean | undefined;
      readonly byHuman?: boolean | undefined;
      readonly schedule?: boolean | undefined;
    } = {},
  ): void {
    if (this.#applyingRemote) return;
    const prev = this.loadState();
    const tombstones = { ...(prev.tombstones ?? {}) };
    let now = this.#nowMs();
    for (const clearKey of opts.clearTombstoneKeys ?? []) {
      if (isForbiddenObjectKey(clearKey)) continue;
      if (Object.prototype.hasOwnProperty.call(tombstones, clearKey)) {
        const prevTomb = tombstones[clearKey]!;
        if (Number.isFinite(prevTomb) && now <= prevTomb) {
          now = Math.floor(prevTomb) + 1;
        }
        delete tombstones[clearKey];
      }
    }
    const keysToAdd: string[] = [];
    if (opts.tombstoneKey) keysToAdd.push(opts.tombstoneKey);
    if (opts.tombstoneKeys) keysToAdd.push(...opts.tombstoneKeys);
    for (const key of keysToAdd) {
      if (!isForbiddenObjectKey(key)) {
        tombstones[key] = now;
      }
    }
    let localPolicyUpdatedByHuman = prev.localPolicyUpdatedByHuman;
    if (opts.agentControlPolicyChanged) {
      localPolicyUpdatedByHuman = opts.byHuman === true;
    }
    this.saveState({
      ...prev,
      tombstones: pruneTombstones(tombstones, now),
      localUpdatedAtMs: now,
      dirty: true,
      ...(localPolicyUpdatedByHuman !== undefined ? { localPolicyUpdatedByHuman } : {}),
    });

    if (opts.schedule !== false && !this.#stopped && this.isEnabled() && this.#deps.getAuthContext()) {
      if (this.#debounceTimer) clearTimeout(this.#debounceTimer);
      this.#debounceTimer = setTimeout(() => {
        this.#debounceTimer = undefined;
        if (!this.#stopped && this.isEnabled()) {
          void this.syncNow({ direction: 'auto' }).catch(() => {});
        }
      }, this.#debounceMs);
      this.#debounceTimer.unref();
    }
  }

  #buildLocalPayload(state: PersistedHubSyncState, nowMs: number, forPush: boolean): HubStatePayload {
    const cfg = this.#deps.store.loadHubConfig();
    const knownHosts = this.#deps.store
      .loadKnownHosts()
      .map((h) => stripEphemeralHostFields(h, this.#deps.getCanonicalRelayOrigin?.(h.hostId)));
    const desktopBookmarks = Object.values(this.#deps.store.loadDesktopBookmarks());
    const updateConfig = this.#deps.getSharedUpdateConfig();

    // Security guard: only push a modified agentControlPolicy when modified by a human caller.
    let agentControlPolicy = cfg.agentControlPolicy;
    if (
      forPush &&
      agentControlPolicy !== undefined &&
      agentControlPolicy !== state.lastSyncedAgentControlPolicy &&
      state.localPolicyUpdatedByHuman !== true
    ) {
      agentControlPolicy = state.lastSyncedAgentControlPolicy;
    }

    const sharedConfig: HubStateSharedConfig = {
      ...(cfg.defaultBrokerUrl !== undefined ? { defaultBrokerUrl: cfg.defaultBrokerUrl } : {}),
      ...(cfg.defaultTransportOrder !== undefined
        ? { defaultTransportOrder: [...cfg.defaultTransportOrder] }
        : {}),
      ...(cfg.autoRolloutHubId !== undefined ? { autoRolloutHubId: cfg.autoRolloutHubId } : {}),
      ...(agentControlPolicy !== undefined ? { agentControlPolicy } : {}),
      ...(updateConfig && Object.keys(updateConfig).length > 0 ? { updateConfig } : {}),
    };

    return {
      version: 1,
      updatedAtMs: state.localUpdatedAtMs ?? 0,
      updatedByHostId: this.#deps.identity.hostId,
      knownHosts,
      desktopBookmarks,
      sharedConfig,
      tombstones: pruneTombstones(state.tombstones ?? {}, nowMs),
    };
  }

  #applyPayloadLocally(
    payload: HubStatePayload,
    revision: number,
    updatedByHostId: string,
    appliedRemotePolicy?: {
      readonly previousPolicy?: AgentControlPolicy | undefined;
      readonly nextPolicy: AgentControlPolicy;
    },
  ): void {
    this.#applyingRemote = true;
    try {
      // Preserve local cachedCard/agentCard/a2aBinding & local cert paths for known hosts.
      const existingHosts = this.#deps.store.loadKnownHosts();
      const existingHostsById = new Map(existingHosts.map((h) => [h.hostId, h]));
      const nextHosts: KnownHostEntry[] = payload.knownHosts.map((h) => {
        const existing = existingHostsById.get(h.hostId);
        const sanitized = sanitizeSyncedKnownHost(
          h,
          this.#deps.getCanonicalRelayOrigin?.(h.hostId),
        );
        const withCerts = restoreLocalHostTransports(sanitized, existing);
        return {
          ...withCerts,
          ...(existing?.cachedCard !== undefined ? { cachedCard: existing.cachedCard } : {}),
          ...(existing?.agentCard !== undefined ? { agentCard: existing.agentCard } : {}),
          ...(existing?.a2aBinding !== undefined ? { a2aBinding: existing.a2aBinding } : {}),
        };
      });
      const sortHosts = (list: readonly KnownHostEntry[]) =>
        [...list].sort((a, b) => a.hostId.localeCompare(b.hostId));
      const hostsChanged =
        canonicalJson(sortHosts(existingHosts)) !== canonicalJson(sortHosts(nextHosts));
      if (hostsChanged) {
        this.#deps.store.saveKnownHosts(nextHosts);
      }

      // Replace desktop bookmarks cleanly only if changed.
      const currentBookmarks = this.#deps.store.loadDesktopBookmarks();
      const nextBookmarks: Record<string, DesktopBookmarkRecord> = {};
      for (const b of payload.desktopBookmarks) {
        if (b.key === '__proto__' || b.key === 'constructor' || b.key === 'prototype') continue;
        nextBookmarks[b.key] = b;
      }
      const bookmarksChanged = canonicalJson(currentBookmarks) !== canonicalJson(nextBookmarks);
      if (bookmarksChanged) {
        this.#deps.store.ensureDirs();
        writeFileAtomic(
          this.#deps.store.desktopBookmarksPath,
          JSON.stringify({ schemaVersion: 1, bookmarks: nextBookmarks }, null, 2) + '\n',
          { ownerOnly: true },
        );
      }

      // Apply sharedConfig onto hub-config.json while strictly preserving local-only `syncEnabled` and TLS paths.
      const currentCfg = this.#deps.store.loadHubConfig();
      const sc = payload.sharedConfig;
      const nextCfgRec: Record<string, unknown> = {
        ...currentCfg,
        ...(sc.defaultBrokerUrl !== undefined ? { defaultBrokerUrl: sc.defaultBrokerUrl } : {}),
        ...(sc.defaultTransportOrder !== undefined
          ? { defaultTransportOrder: [...sc.defaultTransportOrder] }
          : {}),
        ...(sc.autoRolloutHubId !== undefined ? { autoRolloutHubId: sc.autoRolloutHubId } : {}),
        ...(sc.agentControlPolicy !== undefined
          ? { agentControlPolicy: sc.agentControlPolicy }
          : {}),
        // Explicitly keep local-only syncEnabled untouched!
        ...(currentCfg.syncEnabled !== undefined ? { syncEnabled: currentCfg.syncEnabled } : {}),
      };
      for (const clearable of ['defaultBrokerUrl', 'autoRolloutHubId'] as const) {
        if (
          sc[clearable] === undefined &&
          Object.prototype.hasOwnProperty.call(payload.tombstones, `config:${clearable}`)
        ) {
          delete nextCfgRec[clearable];
        }
      }
      const nextCfg = nextCfgRec as HubConfig;
      const cfgChanged = canonicalJson(currentCfg) !== canonicalJson(nextCfg);
      if (cfgChanged) {
        this.#deps.store.saveHubConfig(nextCfg);
      }

      let updateChanged = false;
      if (sc.updateConfig && Object.keys(sc.updateConfig).length > 0) {
        const currentSharedUpdate = this.#deps.getSharedUpdateConfig() as Record<string, unknown>;
        updateChanged = Object.entries(sc.updateConfig).some(([k, v]) => {
          if (v === undefined) return false;
          const cur = currentSharedUpdate[k];
          if (cur === v) return false;
          if (cur === undefined) return true;
          return canonicalJson(cur) !== canonicalJson(v);
        });
        if (updateChanged) {
          this.#deps.applySharedUpdateConfig(sc.updateConfig);
        }
      }

      if (appliedRemotePolicy) {
        this.#deps.onAppliedRemotePolicy({
          previousPolicy: appliedRemotePolicy.previousPolicy,
          nextPolicy: appliedRemotePolicy.nextPolicy,
          updatedByHostId,
          revision,
        });
      }

      if (hostsChanged || bookmarksChanged || cfgChanged || updateChanged || appliedRemotePolicy) {
        this.#deps.onStateApplied?.({ revision });
      }
    } finally {
      this.#applyingRemote = false;
    }
  }

  async syncNow(
    opts: { readonly force?: boolean | undefined; readonly direction?: 'auto' | 'pull' | 'push' | undefined } = {},
  ): Promise<HubSyncNowResult> {
    if (this.#inFlight) return this.#inFlight;
    const run = this.#executeSync(opts).finally(() => {
      if (this.#inFlight === run) {
        this.#inFlight = null;
      }
    });
    this.#inFlight = run;
    return run;
  }

  async #executeSync(opts: {
    readonly force?: boolean | undefined;
    readonly direction?: 'auto' | 'pull' | 'push' | undefined;
  }): Promise<HubSyncNowResult> {
    const now = this.#nowMs();
    const state = this.loadState();
    const direction = opts.direction ?? 'auto';

    if (!this.isEnabled() && opts.force !== true) {
      return {
        ok: true,
        revision: state.revision,
        updatedAtMs: state.lastSyncedAtMs ?? now,
        status: 'disabled',
      };
    }

    const auth = this.#deps.getAuthContext();
    if (!auth) {
      return {
        ok: true,
        revision: state.revision,
        updatedAtMs: state.lastSyncedAtMs ?? now,
        status: 'unauthenticated',
      };
    }

    const selfHostIds = [...new Set([this.#deps.identity.hostId, ...this.#deps.getSelfHostIds()])];
    const reqBase = {
      brokerUrl: auth.brokerUrl,
      identity: auth.identity,
      attestation: auth.attestation,
      fetchImpl: this.#deps.fetchImpl,
    };

    try {
      const remoteGet = await getBrokerHubState(reqBase);
      let currentRevision = remoteGet.revision;
      let remotePayload: HubStatePayload | null = null;
      let remoteUpdatedBy = this.#deps.identity.hostId;
      let remoteUpdatedAtMs = 0;

      if (remoteGet.exists) {
        const decrypted = decryptHubStatePayload({
          envelope: remoteGet.envelope,
          selfHostIds,
          x25519PrivateKeyPem: this.#deps.x25519Identity.privateKeyPem,
          ...(remoteGet.updatedByHostId ? { expectedUpdatedByHostId: remoteGet.updatedByHostId } : {}),
        });
        remotePayload = {
          ...decrypted,
          knownHosts: decrypted.knownHosts.map((h) =>
            sanitizeSyncedKnownHost(h, this.#deps.getCanonicalRelayOrigin?.(h.hostId)),
          ),
        };
        remoteUpdatedBy = remoteGet.updatedByHostId;
        remoteUpdatedAtMs = remoteGet.updatedAtMs;
      }

      const localForMerge = this.#buildLocalPayload(state, now, direction !== 'pull');
      const localForPush = this.#buildLocalPayload(state, now, true);

      if (direction === 'pull') {
        if (!remotePayload) {
          this.saveState({
            ...state,
            revision: 0,
            lastSyncedAtMs: now,
            lastError: undefined,
            conflict: false,
            brokerUrl: auth.brokerUrl,
          });
          return { ok: true, revision: 0, updatedAtMs: now, status: 'no_change' };
        }
        const mergeRes = mergeHubStatePayloads({
          local: localForMerge,
          remote: remotePayload,
          selfHostId: this.#deps.identity.hostId,
          nowMs: now,
          preferRemoteSharedConfig: true,
        });
        if (mergeRes.localChanged) {
          this.#applyPayloadLocally(
            mergeRes.merged,
            currentRevision,
            remoteUpdatedBy,
            mergeRes.appliedRemotePolicy,
          );
        }
        this.saveState({
          schemaVersion: 1,
          revision: currentRevision,
          lastSyncedAtMs: now,
          brokerUrl: auth.brokerUrl,
          tombstones: mergeRes.merged.tombstones,
          localUpdatedAtMs: Math.max(state.localUpdatedAtMs ?? 0, remoteUpdatedAtMs),
          dirty: false,
          ...(mergeRes.merged.sharedConfig.agentControlPolicy !== undefined
            ? { lastSyncedAgentControlPolicy: mergeRes.merged.sharedConfig.agentControlPolicy }
            : {}),
        });
        return {
          ok: true,
          revision: currentRevision,
          updatedAtMs: remoteUpdatedAtMs || now,
          status: mergeRes.localChanged ? 'pulled' : 'no_change',
        };
      }

      // Compute merged payload for 'auto' or 'push'
      let toPush: HubStatePayload;
      let shouldPush = false;
      let pulledChanges = false;
      let appliedRemotePolicy:
        | { readonly previousPolicy?: AgentControlPolicy | undefined; readonly nextPolicy: AgentControlPolicy }
        | undefined;

      if (!remotePayload) {
        toPush = { ...localForPush, updatedAtMs: Math.max(localForPush.updatedAtMs, now) };
        const hasAnyData =
          toPush.knownHosts.length > 0 ||
          toPush.desktopBookmarks.length > 0 ||
          Object.keys(toPush.sharedConfig).length > 0 ||
          Object.keys(toPush.tombstones).length > 0;
        shouldPush = hasAnyData || opts.force === true || direction === 'push';
      } else {
        const mergeRes = mergeHubStatePayloads({
          local: localForMerge,
          remote: remotePayload,
          selfHostId: this.#deps.identity.hostId,
          nowMs: now,
          preferRemoteSharedConfig:
            direction === 'push'
              ? false
              : remotePayload.updatedAtMs > localForMerge.updatedAtMs || !state.dirty,
        });
        toPush = mergeRes.merged;
        pulledChanges = mergeRes.localChanged;
        appliedRemotePolicy = mergeRes.appliedRemotePolicy;
        shouldPush =
          mergeRes.remoteChanged ||
          opts.force === true ||
          direction === 'push' ||
          (state.dirty === true && currentRevision === state.revision && mergeRes.remoteChanged);
        if (pulledChanges) {
          this.#applyPayloadLocally(toPush, currentRevision, remoteUpdatedBy, appliedRemotePolicy);
        }
      }

      if (!shouldPush) {
        this.saveState({
          schemaVersion: 1,
          revision: currentRevision,
          lastSyncedAtMs: now,
          brokerUrl: auth.brokerUrl,
          tombstones: toPush.tombstones,
          localUpdatedAtMs: Math.max(state.localUpdatedAtMs ?? 0, remoteUpdatedAtMs),
          dirty: false,
          ...(toPush.sharedConfig.agentControlPolicy !== undefined
            ? { lastSyncedAgentControlPolicy: toPush.sharedConfig.agentControlPolicy }
            : {}),
        });
        return {
          ok: true,
          revision: currentRevision,
          updatedAtMs: remoteUpdatedAtMs || now,
          status: pulledChanges ? 'pulled' : 'no_change',
        };
      }

      // Enforce agentControlPolicy push guard on merged payload too.
      const enforcePushGuard = (candidate: HubStatePayload): HubStatePayload => {
        const currentCfgPolicy = candidate.sharedConfig.agentControlPolicy;
        if (
          currentCfgPolicy !== undefined &&
          currentCfgPolicy !== state.lastSyncedAgentControlPolicy &&
          currentCfgPolicy !== remotePayload?.sharedConfig.agentControlPolicy &&
          state.localPolicyUpdatedByHuman !== true
        ) {
          const fallbackPolicy =
            remotePayload?.sharedConfig.agentControlPolicy ?? state.lastSyncedAgentControlPolicy;
          const { agentControlPolicy: _drop, ...restShared } = candidate.sharedConfig;
          return {
            ...candidate,
            sharedConfig: {
              ...restShared,
              ...(fallbackPolicy !== undefined ? { agentControlPolicy: fallbackPolicy } : {}),
            },
          };
        }
        return candidate;
      };

      const recipients = this.#deps.getRecipients();
      let payloadToSend = enforcePushGuard({
        ...toPush,
        updatedAtMs: Math.max(toPush.updatedAtMs, now),
        updatedByHostId: this.#deps.identity.hostId,
      });

      for (let attempt = 0; attempt < 2; attempt += 1) {
        const envelope = encryptHubStatePayload({
          payload: payloadToSend,
          recipients,
        });
        if (!Object.prototype.hasOwnProperty.call(envelope.wrappedKeys, this.#deps.identity.hostId)) {
          throw new Error(
            'Refusing to push hub state envelope: missing wrapped key for local hub hostId.',
          );
        }
        const putRes = await putBrokerHubState({
          ...reqBase,
          expectedRevision: currentRevision,
          updatedByHostId: this.#deps.identity.hostId,
          envelope,
        });

        if (!putRes.conflict) {
          this.saveState({
            schemaVersion: 1,
            revision: putRes.result.revision,
            lastSyncedAtMs: putRes.result.updatedAtMs,
            brokerUrl: auth.brokerUrl,
            tombstones: payloadToSend.tombstones,
            localUpdatedAtMs: putRes.result.updatedAtMs,
            dirty: false,
            ...(payloadToSend.sharedConfig.agentControlPolicy !== undefined
              ? { lastSyncedAgentControlPolicy: payloadToSend.sharedConfig.agentControlPolicy }
              : {}),
          });
          return {
            ok: true,
            revision: putRes.result.revision,
            updatedAtMs: putRes.result.updatedAtMs,
            status: pulledChanges ? 'synced' : 'pushed',
          };
        }

        // 409 HUB_STATE_CONFLICT: merge and retry once when server returns the latest envelope.
        currentRevision = putRes.result.currentRevision;
        if (attempt === 0 && putRes.result.envelope) {
          const latestRemote = decryptHubStatePayload({
            envelope: putRes.result.envelope,
            selfHostIds,
            x25519PrivateKeyPem: this.#deps.x25519Identity.privateKeyPem,
            ...(putRes.result.updatedByHostId
              ? { expectedUpdatedByHostId: putRes.result.updatedByHostId }
              : {}),
          });
          const retryMerge = mergeHubStatePayloads({
            local: payloadToSend,
            remote: latestRemote,
            selfHostId: this.#deps.identity.hostId,
            nowMs: now,
          });
          if (retryMerge.localChanged) {
            this.#applyPayloadLocally(
              retryMerge.merged,
              currentRevision,
              putRes.result.updatedByHostId ?? latestRemote.updatedByHostId,
              retryMerge.appliedRemotePolicy,
            );
          }
          pulledChanges = pulledChanges || retryMerge.localChanged;
          remotePayload = latestRemote;
          payloadToSend = enforcePushGuard({
            ...retryMerge.merged,
            updatedAtMs: Math.max(retryMerge.merged.updatedAtMs, now),
            updatedByHostId: this.#deps.identity.hostId,
          });
          continue;
        }

        const errMsg = `Hub state sync conflict at revision ${currentRevision}.`;
        this.saveState({
          ...state,
          revision: currentRevision,
          lastError: errMsg,
          conflict: true,
          brokerUrl: auth.brokerUrl,
        });
        return {
          ok: true,
          revision: currentRevision,
          updatedAtMs: putRes.result.updatedAtMs ?? now,
          status: 'conflict',
          conflict: true,
          error: errMsg,
        };
      }

      return {
        ok: true,
        revision: currentRevision,
        updatedAtMs: now,
        status: 'conflict',
        conflict: true,
      };
    } catch (err) {
      const msg = (err instanceof Error ? err.message : String(err)).slice(0, 1024);
      this.saveState({
        ...state,
        lastError: msg,
        brokerUrl: auth.brokerUrl,
      });
      return {
        ok: true,
        revision: state.revision,
        updatedAtMs: state.lastSyncedAtMs ?? now,
        status: 'error',
        error: msg,
      };
    }
  }
}
