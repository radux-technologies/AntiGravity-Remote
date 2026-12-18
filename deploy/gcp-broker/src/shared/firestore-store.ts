import { Firestore, Timestamp } from '@google-cloud/firestore';
import {
  DEFAULT_POP_NONCE_TTL_MS,
  HUB_METRICS_MAX_BUCKETS,
  HUB_METRICS_TTL_MS,
  SWARM_BOARD_TTL_MS,
  SWARM_MAX_RETAINED_POSTS,
  SWARM_REGISTRY_MAX_PER_OWNER,
  SWARM_REGISTRY_TTL_MS,
  type A2aSupportedInterface,
  type HostTransportDescriptor,
  type HubMetricsBucketRecord,
  type HubMetricsSourceKind,
  type HubStateEnvelope,
  type IdentityMatchRule,
  type SwarmBoardEncryptedEntry,
  type SwarmBoardMemberRecord,
  type SwarmConnectTicketPayload,
  type SwarmRegistryEntry,
} from './types.js';
import { canonicalizeIssuer, sha256Hex } from './crypto.js';

export interface OAuthSessionRecord {
  readonly sessionId: string;
  readonly flowKind: 'desktop_pkce' | 'cli_device';
  readonly userCode: string | null;
  readonly hostId: string;
  readonly publicKeyPem: string;
  readonly pkceVerifier: string;
  readonly state: string;
  readonly loopbackRedirectUri: string | null;
  readonly csrfTokenSha256: string | null;
  readonly oauthBindSha256: string | null;
  readonly status: 'pending' | 'exchanging' | 'completed' | 'failed' | 'consumed';
  readonly attestationJson: string | null;
  readonly errorMessage: string | null;
  readonly expiresAtMs: number;
}

export interface AttestedDeviceRecord {
  readonly deviceHostId: string;
  readonly ownerIss: string;
  readonly ownerSub: string;
  readonly ownerEmail: string | null;
  readonly publicKeyPem: string;
  readonly lastSeenAtMs: number;
}

export interface HostRecord {
  readonly hostId: string;
  readonly ownerIss: string;
  readonly ownerSub: string;
  readonly ownerEmail: string | null;
  readonly displayName: string;
  readonly publicKeyPem: string;
  readonly encryptionPublicKeyPem: string | null;
  readonly allowedIdentities: readonly IdentityMatchRule[];
  readonly transports: readonly HostTransportDescriptor[];
  readonly supportedInterfaces?: readonly A2aSupportedInterface[] | undefined;
  readonly a2aVersion?: string | undefined;
  readonly version?: string | undefined;
  readonly autoEnrollMaxMode: 'bridged' | 'sandbox_auto';
  readonly lastSeenAtMs: number;
  readonly revoked: boolean;
}

export interface StoredRevocationRecord {
  readonly deviceHostId: string;
  readonly ownerSub: string;
  readonly revokedBySub: string;
  readonly reason: string;
  readonly revokedAtMs: number;
}

export interface SwarmBoardMetaRecord {
  readonly boardScope: string;
  readonly swarmId: string;
  readonly ownerIss: string;
  readonly ownerSub: string;
  readonly creatorHostId: string;
  readonly allowedHosts: readonly string[];
  readonly nextSeq: number;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}

export interface AppendSwarmPostInput {
  readonly boardScope: string;
  readonly ticket: SwarmConnectTicketPayload;
  readonly clientPostId: string;
  readonly senderHostId: string;
  readonly senderWorker: string;
  readonly channel: string;
  readonly wakeTargets: readonly string[];
  readonly ivB64u: string;
  readonly ciphertextB64u: string;
  readonly nowMs: number;
}

export interface AppendSwarmPostResult {
  readonly entry: SwarmBoardEncryptedEntry;
  readonly duplicate: boolean;
}

export interface DeleteSwarmBoardResult {
  readonly deletedBoard: boolean;
  readonly deletedPosts: number;
  readonly deletedMembers: number;
  readonly deletedIdempotency: number;
}

export interface HubStateRecord {
  readonly revision: number;
  readonly updatedAtMs: number;
  readonly updatedByHostId: string;
  readonly envelope: HubStateEnvelope;
}

export interface PutHubStateInput {
  readonly ownerScopeHash: string;
  readonly ownerIss: string;
  readonly ownerSub: string;
  readonly expectedRevision: number;
  readonly updatedByHostId: string;
  readonly envelope: HubStateEnvelope;
  readonly nowMs: number;
}

export type PutHubStateResult =
  | { readonly ok: true; readonly revision: number; readonly updatedAtMs: number }
  | {
      readonly ok: false;
      readonly currentRevision: number;
      readonly updatedAtMs?: number | undefined;
      readonly updatedByHostId?: string | undefined;
      readonly envelope?: HubStateEnvelope | undefined;
    };

export interface UpsertHubMetricsBucketInput {
  readonly ownerScopeHash: string;
  readonly ownerIss: string;
  readonly ownerSub: string;
  readonly sourceKind: HubMetricsSourceKind;
  readonly sourceId: string;
  readonly bucketStartMs: number;
  readonly metrics: Readonly<Record<string, number>>;
  readonly nowMs: number;
}

const MAX_BOARD_MEMBERS = 256;
const MAX_ALLOWED_HOSTS = 128;

export interface BrokerDataStore {
  // PoP nonces
  consumePopNonce(peerHostId: string, nonce: string, nowMs: number, ttlMs?: number): Promise<'ok' | 'replay' | 'capacity'>;

  // OAuth sessions
  countPendingOAuthSessions(hostId: string, nowMs: number): Promise<{ readonly total: number; readonly forHost: number }>;
  createOAuthSession(session: OAuthSessionRecord): Promise<void>;
  getOAuthSession(sessionId: string): Promise<OAuthSessionRecord | null>;
  getOAuthSessionByState(state: string): Promise<OAuthSessionRecord | null>;
  getOAuthSessionByUserCode(userCode: string): Promise<OAuthSessionRecord | null>;
  updateOAuthSessionFields(
    sessionId: string,
    patch: Partial<Omit<OAuthSessionRecord, 'sessionId'>>,
    expectedStatus?: OAuthSessionRecord['status'],
  ): Promise<boolean>;
  claimOAuthSessionForExchange(sessionId: string, nowMs: number): Promise<boolean>;

  // Attested devices
  upsertAttestedDevice(rec: AttestedDeviceRecord): Promise<void>;
  getAttestedDevice(deviceHostId: string): Promise<AttestedDeviceRecord | null>;
  listAttestedDeviceIdsByOwner(ownerIss: string, ownerSub: string): Promise<readonly string[]>;

  // Hosts
  upsertHost(rec: HostRecord): Promise<void>;
  getHost(hostId: string): Promise<HostRecord | null>;
  listActiveHosts(): Promise<readonly HostRecord[]>;
  listOwnerHostIds(ownerSub: string): Promise<readonly string[]>;
  markHostRevoked(hostId: string): Promise<void>;
  clearHostRevoked(hostId: string): Promise<void>;
  deleteHost(hostId: string): Promise<boolean>;

  // Revocations
  upsertRevocation(rec: StoredRevocationRecord): Promise<void>;
  getRevocation(deviceHostId: string): Promise<StoredRevocationRecord | null>;
  listRevocationsByOwnerSince(ownerSub: string, sinceMs: number): Promise<readonly StoredRevocationRecord[]>;
  deleteRevocation(deviceHostId: string): Promise<boolean>;
  countRevocations(): Promise<number>;

  // Swarm scopes
  upsertSwarmScope(ownerSub: string, boardScope: string, nowMs: number): Promise<void>;
  listSwarmScopesByOwner(ownerSub: string): Promise<readonly string[]>;
  deleteSwarmScope(ownerSub: string, boardScope: string): Promise<void>;

  // Swarm registry
  getSwarmRegistryEntry(ownerIss: string, ownerSub: string, swarmId: string, nowMs: number): Promise<SwarmRegistryEntry | null>;
  countActiveSwarmRegistryEntries(ownerIss: string, ownerSub: string, nowMs: number): Promise<number>;
  upsertSwarmRegistryEntry(
    ownerIss: string,
    ownerSub: string,
    entry: SwarmRegistryEntry,
    nowMs: number,
  ): Promise<void>;
  listSwarmRegistryEntries(ownerIss: string, ownerSub: string, nowMs: number): Promise<readonly SwarmRegistryEntry[]>;
  deleteSwarmRegistryEntry(ownerIss: string, ownerSub: string, swarmId: string): Promise<boolean>;

  // Swarm boards (used by Relay / SwarmBoard Gateway & broker prune)
  getSwarmBoardMeta(boardScope: string): Promise<SwarmBoardMetaRecord | null>;
  countActiveSwarmBoardsByOwner(ownerIss: string, ownerSub: string, nowMs: number): Promise<number>;
  deleteSwarmBoard(boardScope: string, maxDocsPerSubcollection?: number): Promise<DeleteSwarmBoardResult>;
  ensureSwarmBoardMeta(ticket: SwarmConnectTicketPayload, nowMs: number): Promise<SwarmBoardMetaRecord>;
  appendSwarmBoardPost(input: AppendSwarmPostInput): Promise<AppendSwarmPostResult>;
  listSwarmBoardPosts(
    boardScope: string,
    sinceSeq: number,
    limit: number,
  ): Promise<{ readonly headSeq: number; readonly posts: readonly SwarmBoardEncryptedEntry[] }>;
  upsertSwarmBoardMember(
    boardScope: string,
    ticket: SwarmConnectTicketPayload,
    member: SwarmBoardMemberRecord,
    nowMs: number,
  ): Promise<string>;
  listSwarmBoardMembers(boardScope: string): Promise<readonly SwarmBoardMemberRecord[]>;
  consumeSwarmWsTicketJti(boardScope: string, jti: string, expSec: number, nowSec: number): Promise<boolean>;

  // E2EE Hub state sync (non-TTL, optimistic concurrency via revision)
  getHubState(ownerScopeHash: string): Promise<HubStateRecord | null>;
  putHubState(input: PutHubStateInput): Promise<PutHubStateResult>;

  // 5-minute TTL hub/relay metrics buckets (14-day retention via Firestore TTL on `expiresAt`)
  upsertHubMetricsBucket(input: UpsertHubMetricsBucketInput): Promise<void>;
  queryHubMetricsBuckets(input: {
    readonly ownerScopeHash: string;
    readonly sinceBucketStartMs: number;
    readonly sourceId?: string | undefined;
    readonly limit?: number | undefined;
  }): Promise<readonly HubMetricsBucketRecord[]>;
}

function ownerRegistryDocId(ownerIss: string, ownerSub: string, swarmId: string): string {
  return sha256Hex(`${ownerIss}\0${ownerSub}\0${swarmId}`);
}

function swarmScopeDocId(ownerSub: string, boardScope: string): string {
  return sha256Hex(`${ownerSub}\0${boardScope}`);
}

function postIdempotencyDocId(senderHostId: string, clientPostId: string): string {
  return sha256Hex(`${senderHostId}\0${clientPostId}`);
}

function hubMetricsDocId(
  ownerScopeHash: string,
  sourceKind: HubMetricsSourceKind,
  sourceId: string,
  bucketStartMs: number,
): string {
  return `${ownerScopeHash}_${sourceKind}_${sourceId}_${bucketStartMs}`;
}

function padSeq(seq: number): string {
  return String(seq).padStart(12, '0');
}

function mergeAllowedHosts(
  existing: readonly string[],
  peerHostId: string,
  extra?: readonly string[] | undefined,
): string[] {
  const merged = new Set<string>(existing.slice(0, MAX_ALLOWED_HOSTS));
  if (merged.size < MAX_ALLOWED_HOSTS) merged.add(peerHostId);
  for (const h of extra ?? []) {
    if (merged.size >= MAX_ALLOWED_HOSTS) break;
    if (/^[a-f0-9]{16}$/.test(h)) merged.add(h);
  }
  return [...merged];
}

// ---------------------------------------------------------------------------
// Production GCP Firestore (Native Mode) Implementation
// ---------------------------------------------------------------------------

export interface FirestoreBrokerStoreOptions {
  readonly projectId?: string | undefined;
  readonly databaseId?: string | undefined;
  readonly firestore?: Firestore | undefined;
}

export class FirestoreBrokerStore implements BrokerDataStore {
  readonly #db: Firestore;

  constructor(opts: FirestoreBrokerStoreOptions = {}) {
    this.#db =
      opts.firestore ??
      new Firestore({
        ...(opts.projectId ? { projectId: opts.projectId } : {}),
        ...(opts.databaseId ? { databaseId: opts.databaseId } : {}),
        ignoreUndefinedProperties: true,
      });
  }

  async consumePopNonce(
    peerHostId: string,
    nonce: string,
    nowMs: number,
    ttlMs: number = DEFAULT_POP_NONCE_TTL_MS,
  ): Promise<'ok' | 'replay' | 'capacity'> {
    const docId = sha256Hex(`${peerHostId}:${nonce}`);
    const ref = this.#db.collection('pop_nonces').doc(docId);
    const expiresAt = Timestamp.fromMillis(nowMs + ttlMs);
    return this.#db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (snap.exists) {
        const exp = snap.get('expiresAt') as Timestamp | undefined;
        if (exp && exp.toMillis() >= nowMs) {
          return 'replay' as const;
        }
      }
      tx.set(ref, { peerHostId, expiresAt });
      return 'ok' as const;
    });
  }

  async countPendingOAuthSessions(
    hostId: string,
    nowMs: number,
  ): Promise<{ readonly total: number; readonly forHost: number }> {
    const nowTs = Timestamp.fromMillis(nowMs);
    const [totalAgg, hostAgg] = await Promise.all([
      this.#db
        .collection('oauth_sessions')
        .where('status', '==', 'pending')
        .where('expiresAt', '>', nowTs)
        .count()
        .get(),
      this.#db
        .collection('oauth_sessions')
        .where('hostId', '==', hostId)
        .where('status', '==', 'pending')
        .where('expiresAt', '>', nowTs)
        .count()
        .get(),
    ]);
    return {
      total: totalAgg.data().count,
      forHost: hostAgg.data().count,
    };
  }

  async createOAuthSession(session: OAuthSessionRecord): Promise<void> {
    await this.#db
      .collection('oauth_sessions')
      .doc(session.sessionId)
      .set({
        ...session,
        expiresAt: Timestamp.fromMillis(session.expiresAtMs),
      });
  }

  #docToOAuthSession(data: FirebaseFirestore.DocumentData | undefined): OAuthSessionRecord | null {
    if (!data) return null;
    return {
      sessionId: String(data['sessionId']),
      flowKind: data['flowKind'] === 'cli_device' ? 'cli_device' : 'desktop_pkce',
      userCode: typeof data['userCode'] === 'string' ? data['userCode'] : null,
      hostId: String(data['hostId']),
      publicKeyPem: String(data['publicKeyPem']),
      pkceVerifier: String(data['pkceVerifier'] ?? ''),
      state: String(data['state']),
      loopbackRedirectUri: typeof data['loopbackRedirectUri'] === 'string' ? data['loopbackRedirectUri'] : null,
      csrfTokenSha256: typeof data['csrfTokenSha256'] === 'string' ? data['csrfTokenSha256'] : null,
      oauthBindSha256: typeof data['oauthBindSha256'] === 'string' ? data['oauthBindSha256'] : null,
      status: data['status'] as OAuthSessionRecord['status'],
      attestationJson: typeof data['attestationJson'] === 'string' ? data['attestationJson'] : null,
      errorMessage: typeof data['errorMessage'] === 'string' ? data['errorMessage'] : null,
      expiresAtMs: Number(data['expiresAtMs']),
    };
  }

  async getOAuthSession(sessionId: string): Promise<OAuthSessionRecord | null> {
    const snap = await this.#db.collection('oauth_sessions').doc(sessionId).get();
    return snap.exists ? this.#docToOAuthSession(snap.data()) : null;
  }

  async getOAuthSessionByState(state: string): Promise<OAuthSessionRecord | null> {
    const q = await this.#db.collection('oauth_sessions').where('state', '==', state).limit(1).get();
    return q.empty ? null : this.#docToOAuthSession(q.docs[0]!.data());
  }

  async getOAuthSessionByUserCode(userCode: string): Promise<OAuthSessionRecord | null> {
    const q = await this.#db
      .collection('oauth_sessions')
      .where('userCode', '==', userCode)
      .where('flowKind', '==', 'cli_device')
      .limit(1)
      .get();
    return q.empty ? null : this.#docToOAuthSession(q.docs[0]!.data());
  }

  async updateOAuthSessionFields(
    sessionId: string,
    patch: Partial<Omit<OAuthSessionRecord, 'sessionId'>>,
    expectedStatus?: OAuthSessionRecord['status'],
  ): Promise<boolean> {
    const ref = this.#db.collection('oauth_sessions').doc(sessionId);
    return this.#db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return false;
      if (expectedStatus !== undefined && snap.get('status') !== expectedStatus) return false;
      const updateData: Record<string, unknown> = { ...patch };
      if (typeof patch.expiresAtMs === 'number') {
        updateData['expiresAt'] = Timestamp.fromMillis(patch.expiresAtMs);
      }
      tx.update(ref, updateData);
      return true;
    });
  }

  async claimOAuthSessionForExchange(sessionId: string, nowMs: number): Promise<boolean> {
    const ref = this.#db.collection('oauth_sessions').doc(sessionId);
    return this.#db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return false;
      if (snap.get('status') !== 'pending') return false;
      if (Number(snap.get('expiresAtMs') ?? 0) <= nowMs) return false;
      tx.update(ref, { status: 'exchanging', oauthBindSha256: null });
      return true;
    });
  }

  async upsertAttestedDevice(rec: AttestedDeviceRecord): Promise<void> {
    await this.#db.collection('attested_devices').doc(rec.deviceHostId).set({ ...rec }, { merge: true });
  }

  async getAttestedDevice(deviceHostId: string): Promise<AttestedDeviceRecord | null> {
    const snap = await this.#db.collection('attested_devices').doc(deviceHostId).get();
    if (!snap.exists) return null;
    const d = snap.data()!;
    return {
      deviceHostId: String(d['deviceHostId']),
      ownerIss: String(d['ownerIss']),
      ownerSub: String(d['ownerSub']),
      ownerEmail: typeof d['ownerEmail'] === 'string' ? d['ownerEmail'] : null,
      publicKeyPem: String(d['publicKeyPem']),
      lastSeenAtMs: Number(d['lastSeenAtMs']),
    };
  }

  async listAttestedDeviceIdsByOwner(ownerIss: string, ownerSub: string): Promise<readonly string[]> {
    const targetIss = canonicalizeIssuer(ownerIss);
    const q = await this.#db
      .collection('attested_devices')
      .where('ownerSub', '==', ownerSub)
      .select('ownerIss')
      .get();
    const out: string[] = [];
    for (const doc of q.docs) {
      const storedIss = doc.get('ownerIss');
      if (typeof storedIss === 'string' && canonicalizeIssuer(storedIss) === targetIss) {
        out.push(doc.id);
      }
    }
    return out;
  }

  async upsertHost(rec: HostRecord): Promise<void> {
    const ref = this.#db.collection('hosts').doc(rec.hostId);
    await this.#db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      const existingEncKey = snap.exists ? (snap.get('encryptionPublicKeyPem') as string | null) : null;
      tx.set(ref, {
        ...rec,
        encryptionPublicKeyPem: rec.encryptionPublicKeyPem ?? existingEncKey ?? null,
        revoked: false,
      });
    });
  }

  #docToHost(d: FirebaseFirestore.DocumentData | undefined): HostRecord | null {
    if (!d) return null;
    return {
      hostId: String(d['hostId']),
      ownerIss: String(d['ownerIss']),
      ownerSub: String(d['ownerSub']),
      ownerEmail: typeof d['ownerEmail'] === 'string' ? d['ownerEmail'] : null,
      displayName: String(d['displayName']),
      publicKeyPem: String(d['publicKeyPem']),
      encryptionPublicKeyPem: typeof d['encryptionPublicKeyPem'] === 'string' ? d['encryptionPublicKeyPem'] : null,
      allowedIdentities: Array.isArray(d['allowedIdentities']) ? (d['allowedIdentities'] as IdentityMatchRule[]) : [],
      transports: Array.isArray(d['transports']) ? (d['transports'] as HostTransportDescriptor[]) : [],
      ...(Array.isArray(d['supportedInterfaces'])
        ? { supportedInterfaces: d['supportedInterfaces'] as A2aSupportedInterface[] }
        : {}),
      ...(typeof d['a2aVersion'] === 'string' ? { a2aVersion: d['a2aVersion'] } : {}),
      ...(typeof d['version'] === 'string' ? { version: d['version'] } : {}),
      autoEnrollMaxMode: d['autoEnrollMaxMode'] === 'bridged' ? 'bridged' : 'sandbox_auto',
      lastSeenAtMs: Number(d['lastSeenAtMs']),
      revoked: d['revoked'] === true,
    };
  }

  async getHost(hostId: string): Promise<HostRecord | null> {
    const snap = await this.#db.collection('hosts').doc(hostId).get();
    return snap.exists ? this.#docToHost(snap.data()) : null;
  }

  async listActiveHosts(): Promise<readonly HostRecord[]> {
    const q = await this.#db.collection('hosts').where('revoked', '==', false).get();
    const out: HostRecord[] = [];
    for (const doc of q.docs) {
      const h = this.#docToHost(doc.data());
      if (h) out.push(h);
    }
    return out.sort((a, b) => b.lastSeenAtMs - a.lastSeenAtMs);
  }

  async listOwnerHostIds(ownerSub: string): Promise<readonly string[]> {
    const q = await this.#db.collection('hosts').where('ownerSub', '==', ownerSub).get();
    return q.docs.map((d) => String(d.get('hostId') ?? d.id));
  }

  async markHostRevoked(hostId: string): Promise<void> {
    const ref = this.#db.collection('hosts').doc(hostId);
    const snap = await ref.get();
    if (snap.exists) {
      await ref.update({ revoked: true });
    }
  }

  async clearHostRevoked(hostId: string): Promise<void> {
    const ref = this.#db.collection('hosts').doc(hostId);
    const snap = await ref.get();
    if (snap.exists && snap.get('revoked') === true) {
      await ref.update({ revoked: false });
    }
  }

  async deleteHost(hostId: string): Promise<boolean> {
    const ref = this.#db.collection('hosts').doc(hostId);
    const snap = await ref.get();
    if (!snap.exists) return false;
    await ref.delete();
    return true;
  }

  async upsertRevocation(rec: StoredRevocationRecord): Promise<void> {
    await this.#db.collection('revocations').doc(rec.deviceHostId).set({ ...rec });
  }

  async getRevocation(deviceHostId: string): Promise<StoredRevocationRecord | null> {
    const snap = await this.#db.collection('revocations').doc(deviceHostId).get();
    if (!snap.exists) return null;
    const d = snap.data()!;
    return {
      deviceHostId: String(d['deviceHostId']),
      ownerSub: String(d['ownerSub']),
      revokedBySub: String(d['revokedBySub']),
      reason: String(d['reason']),
      revokedAtMs: Number(d['revokedAtMs']),
    };
  }

  async listRevocationsByOwnerSince(ownerSub: string, sinceMs: number): Promise<readonly StoredRevocationRecord[]> {
    const q = await this.#db.collection('revocations').where('ownerSub', '==', ownerSub).get();
    const out: StoredRevocationRecord[] = [];
    for (const doc of q.docs) {
      const d = doc.data();
      const revokedAtMs = Number(d['revokedAtMs']);
      if (revokedAtMs > sinceMs) {
        out.push({
          deviceHostId: String(d['deviceHostId']),
          ownerSub: String(d['ownerSub']),
          revokedBySub: String(d['revokedBySub']),
          reason: String(d['reason']),
          revokedAtMs,
        });
      }
    }
    return out.sort((a, b) => a.revokedAtMs - b.revokedAtMs);
  }

  async countRevocations(): Promise<number> {
    const agg = await this.#db.collection('revocations').count().get();
    return agg.data().count;
  }

  async deleteRevocation(deviceHostId: string): Promise<boolean> {
    const ref = this.#db.collection('revocations').doc(deviceHostId);
    const snap = await ref.get();
    if (!snap.exists) return false;
    await ref.delete();
    return true;
  }

  async upsertSwarmScope(ownerSub: string, boardScope: string, nowMs: number): Promise<void> {
    await this.#db
      .collection('swarm_scopes')
      .doc(swarmScopeDocId(ownerSub, boardScope))
      .set({ ownerSub, boardScope, updatedAtMs: nowMs });
  }

  async listSwarmScopesByOwner(ownerSub: string): Promise<readonly string[]> {
    const q = await this.#db.collection('swarm_scopes').where('ownerSub', '==', ownerSub).get();
    return q.docs.map((d) => String(d.get('boardScope')));
  }

  async deleteSwarmScope(ownerSub: string, boardScope: string): Promise<void> {
    await this.#db.collection('swarm_scopes').doc(swarmScopeDocId(ownerSub, boardScope)).delete();
  }

  async getSwarmRegistryEntry(
    ownerIss: string,
    ownerSub: string,
    swarmId: string,
    nowMs: number,
  ): Promise<SwarmRegistryEntry | null> {
    const snap = await this.#db
      .collection('swarm_registry')
      .doc(ownerRegistryDocId(ownerIss, ownerSub, swarmId))
      .get();
    if (!snap.exists) return null;
    const d = snap.data()!;
    if (Number(d['expiresAtMs'] ?? 0) <= nowMs) return null;
    return JSON.parse(String(d['entryJson'])) as SwarmRegistryEntry;
  }

  async countActiveSwarmRegistryEntries(ownerIss: string, ownerSub: string, nowMs: number): Promise<number> {
    const q = await this.#db
      .collection('swarm_registry')
      .where('ownerIss', '==', ownerIss)
      .where('ownerSub', '==', ownerSub)
      .get();
    let active = 0;
    for (const doc of q.docs) {
      if (Number(doc.get('expiresAtMs') ?? 0) > nowMs) active += 1;
    }
    return active;
  }

  async upsertSwarmRegistryEntry(
    ownerIss: string,
    ownerSub: string,
    entry: SwarmRegistryEntry,
    nowMs: number,
  ): Promise<void> {
    const expiresAtMs = nowMs + SWARM_REGISTRY_TTL_MS;
    await this.#db
      .collection('swarm_registry')
      .doc(ownerRegistryDocId(ownerIss, ownerSub, entry.swarmId))
      .set({
        ownerIss,
        ownerSub,
        swarmId: entry.swarmId,
        creatorHostId: entry.creatorHostId,
        backend: entry.backend,
        entryJson: JSON.stringify(entry),
        updatedAtMs: nowMs,
        expiresAtMs,
        expiresAt: Timestamp.fromMillis(expiresAtMs),
      });
  }

  async listSwarmRegistryEntries(
    ownerIss: string,
    ownerSub: string,
    nowMs: number,
  ): Promise<readonly SwarmRegistryEntry[]> {
    const q = await this.#db
      .collection('swarm_registry')
      .where('ownerIss', '==', ownerIss)
      .where('ownerSub', '==', ownerSub)
      .get();
    const items: Array<{ readonly updatedAtMs: number; readonly entry: SwarmRegistryEntry }> = [];
    for (const doc of q.docs) {
      const d = doc.data();
      if (Number(d['expiresAtMs'] ?? 0) <= nowMs) continue;
      try {
        items.push({
          updatedAtMs: Number(d['updatedAtMs'] ?? 0),
          entry: JSON.parse(String(d['entryJson'])) as SwarmRegistryEntry,
        });
      } catch {
        // skip corrupted record
      }
    }
    return items.sort((a, b) => b.updatedAtMs - a.updatedAtMs).map((i) => i.entry);
  }

  async deleteSwarmRegistryEntry(ownerIss: string, ownerSub: string, swarmId: string): Promise<boolean> {
    const ref = this.#db.collection('swarm_registry').doc(ownerRegistryDocId(ownerIss, ownerSub, swarmId));
    const snap = await ref.get();
    if (!snap.exists) return false;
    await ref.delete();
    return true;
  }

  #boardDocRef(boardScope: string) {
    return this.#db.collection('swarm_boards').doc(boardScope);
  }

  async getSwarmBoardMeta(boardScope: string): Promise<SwarmBoardMetaRecord | null> {
    const snap = await this.#boardDocRef(boardScope).get();
    if (!snap.exists) return null;
    const d = snap.data()!;
    return {
      boardScope,
      swarmId: String(d['swarmId']),
      ownerIss: String(d['ownerIss']),
      ownerSub: String(d['ownerSub']),
      creatorHostId: String(d['creatorHostId']),
      allowedHosts: Array.isArray(d['allowedHosts']) ? (d['allowedHosts'] as string[]) : [],
      nextSeq: Number(d['nextSeq'] ?? 1),
      createdAtMs: Number(d['createdAtMs']),
      expiresAtMs: Number(d['expiresAtMs']),
    };
  }

  async countActiveSwarmBoardsByOwner(ownerIss: string, ownerSub: string, nowMs: number): Promise<number> {
    const q = await this.#db
      .collection('swarm_boards')
      .where('ownerIss', '==', ownerIss)
      .where('ownerSub', '==', ownerSub)
      .get();
    let active = 0;
    for (const doc of q.docs) {
      if (Number(doc.get('expiresAtMs') ?? 0) > nowMs) active += 1;
    }
    return active;
  }

  async #deleteSubcollectionBounded(
    parentRef: FirebaseFirestore.DocumentReference,
    subcollectionName: string,
    maxDocs: number,
  ): Promise<number> {
    let deleted = 0;
    while (deleted < maxDocs) {
      const remaining = maxDocs - deleted;
      const batchSize = Math.min(400, remaining);
      const snap = await parentRef.collection(subcollectionName).select().limit(batchSize).get();
      if (snap.empty) break;
      const batch = this.#db.batch();
      for (const doc of snap.docs) batch.delete(doc.ref);
      await batch.commit();
      deleted += snap.size;
      if (snap.size < batchSize) break;
    }
    return deleted;
  }

  async deleteSwarmBoard(boardScope: string, maxDocsPerSubcollection = 2500): Promise<DeleteSwarmBoardResult> {
    const boardRef = this.#boardDocRef(boardScope);
    const snap = await boardRef.get();
    const cap = Math.max(1, Math.min(5000, Math.floor(maxDocsPerSubcollection)));
    const deletedPosts = await this.#deleteSubcollectionBounded(boardRef, 'posts', cap);
    const deletedMembers = await this.#deleteSubcollectionBounded(boardRef, 'members', cap);
    const deletedIdempotency = await this.#deleteSubcollectionBounded(boardRef, 'post_idempotency', cap);
    let deletedBoard = false;
    if (snap.exists) {
      await boardRef.delete();
      deletedBoard = true;
    }
    return { deletedBoard, deletedPosts, deletedMembers, deletedIdempotency };
  }

  async ensureSwarmBoardMeta(ticket: SwarmConnectTicketPayload, nowMs: number): Promise<SwarmBoardMetaRecord> {
    const ref = this.#boardDocRef(ticket.boardScope);
    const expiresAtMs = nowMs + SWARM_BOARD_TTL_MS;
    const expiresAt = Timestamp.fromMillis(expiresAtMs);
    return this.#db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) {
        const meta: SwarmBoardMetaRecord = {
          boardScope: ticket.boardScope,
          swarmId: ticket.swarmId,
          ownerIss: ticket.ownerIss,
          ownerSub: ticket.ownerSub,
          creatorHostId: ticket.peerHostId,
          allowedHosts: mergeAllowedHosts([], ticket.peerHostId, ticket.allowedHosts),
          nextSeq: 1,
          createdAtMs: nowMs,
          expiresAtMs,
        };
        tx.set(ref, { ...meta, expiresAt });
        return meta;
      }
      const d = snap.data()!;
      const mergedAllowed = mergeAllowedHosts(
        Array.isArray(d['allowedHosts']) ? (d['allowedHosts'] as string[]) : [],
        ticket.peerHostId,
        ticket.allowedHosts,
      );
      tx.update(ref, { allowedHosts: mergedAllowed, expiresAtMs, expiresAt });
      return {
        boardScope: ticket.boardScope,
        swarmId: String(d['swarmId']),
        ownerIss: String(d['ownerIss']),
        ownerSub: String(d['ownerSub']),
        creatorHostId: String(d['creatorHostId']),
        allowedHosts: mergedAllowed,
        nextSeq: Number(d['nextSeq'] ?? 1),
        createdAtMs: Number(d['createdAtMs']),
        expiresAtMs,
      };
    });
  }

  async appendSwarmBoardPost(input: AppendSwarmPostInput): Promise<AppendSwarmPostResult> {
    const boardRef = this.#boardDocRef(input.boardScope);
    const idempRef = boardRef
      .collection('post_idempotency')
      .doc(postIdempotencyDocId(input.senderHostId, input.clientPostId));
    const expiresAtMs = input.nowMs + SWARM_BOARD_TTL_MS;
    const expiresAt = Timestamp.fromMillis(expiresAtMs);

    const result = await this.#db.runTransaction(async (tx) => {
      const [boardSnap, idempSnap] = await Promise.all([tx.get(boardRef), tx.get(idempRef)]);
      if (idempSnap.exists) {
        const existingSeq = Number(idempSnap.get('seq'));
        const existingPostSnap = await tx.get(boardRef.collection('posts').doc(padSeq(existingSeq)));
        if (existingPostSnap.exists) {
          const d = existingPostSnap.data()!;
          return {
            duplicate: true,
            entry: {
              seq: Number(d['seq']),
              clientPostId: String(d['clientPostId']),
              senderHostId: String(d['senderHostId']),
              senderWorker: String(d['senderWorker']),
              channel: String(d['channel']),
              wakeTargets: Array.isArray(d['wakeTargets']) ? (d['wakeTargets'] as string[]) : [],
              ivB64u: String(d['ivB64u']),
              ciphertextB64u: String(d['ciphertextB64u']),
              createdAt: String(d['createdAt']),
            },
          };
        }
      }

      let seq = 1;
      if (!boardSnap.exists) {
        tx.set(boardRef, {
          boardScope: input.boardScope,
          swarmId: input.ticket.swarmId,
          ownerIss: input.ticket.ownerIss,
          ownerSub: input.ticket.ownerSub,
          creatorHostId: input.ticket.peerHostId,
          allowedHosts: mergeAllowedHosts([], input.ticket.peerHostId, input.ticket.allowedHosts),
          nextSeq: 2,
          createdAtMs: input.nowMs,
          expiresAtMs,
          expiresAt,
        });
      } else {
        const d = boardSnap.data()!;
        seq = Math.max(1, Number(d['nextSeq'] ?? 1));
        const mergedAllowed = mergeAllowedHosts(
          Array.isArray(d['allowedHosts']) ? (d['allowedHosts'] as string[]) : [],
          input.ticket.peerHostId,
          input.ticket.allowedHosts,
        );
        tx.update(boardRef, {
          nextSeq: seq + 1,
          allowedHosts: mergedAllowed,
          expiresAtMs,
          expiresAt,
        });
      }

      const entry: SwarmBoardEncryptedEntry = {
        seq,
        clientPostId: input.clientPostId,
        senderHostId: input.senderHostId,
        senderWorker: input.senderWorker,
        channel: input.channel,
        wakeTargets: [...input.wakeTargets],
        ivB64u: input.ivB64u,
        ciphertextB64u: input.ciphertextB64u,
        createdAt: new Date(input.nowMs).toISOString(),
      };
      tx.set(boardRef.collection('posts').doc(padSeq(seq)), { ...entry, expiresAt });
      tx.set(idempRef, { seq, expiresAt });
      return { duplicate: false, entry };
    });

    // Enforce rolling 2,000-post ceiling outside the hot transaction
    if (!result.duplicate && result.entry.seq > SWARM_MAX_RETAINED_POSTS) {
      const trimCutoff = result.entry.seq - SWARM_MAX_RETAINED_POSTS;
      const oldDocs = await boardRef.collection('posts').where('seq', '<=', trimCutoff).limit(50).get();
      if (!oldDocs.empty) {
        const batch = this.#db.batch();
        for (const doc of oldDocs.docs) batch.delete(doc.ref);
        await batch.commit();
      }
    }

    return result;
  }

  async listSwarmBoardPosts(
    boardScope: string,
    sinceSeq: number,
    limit: number,
  ): Promise<{ readonly headSeq: number; readonly posts: readonly SwarmBoardEncryptedEntry[] }> {
    const boardRef = this.#boardDocRef(boardScope);
    const [boardSnap, postsSnap] = await Promise.all([
      boardRef.get(),
      boardRef.collection('posts').where('seq', '>', sinceSeq).orderBy('seq', 'asc').limit(limit).get(),
    ]);
    const nextSeq = boardSnap.exists ? Number(boardSnap.get('nextSeq') ?? 1) : 1;
    const posts: SwarmBoardEncryptedEntry[] = postsSnap.docs.map((doc) => {
      const d = doc.data();
      return {
        seq: Number(d['seq']),
        clientPostId: String(d['clientPostId']),
        senderHostId: String(d['senderHostId']),
        senderWorker: String(d['senderWorker']),
        channel: String(d['channel']),
        wakeTargets: Array.isArray(d['wakeTargets']) ? (d['wakeTargets'] as string[]) : [],
        ivB64u: String(d['ivB64u']),
        ciphertextB64u: String(d['ciphertextB64u']),
        createdAt: String(d['createdAt']),
      };
    });
    const maxReturned = posts.length > 0 ? posts[posts.length - 1]!.seq : 0;
    return {
      headSeq: Math.max(nextSeq - 1, maxReturned, 0),
      posts,
    };
  }

  async upsertSwarmBoardMember(
    boardScope: string,
    ticket: SwarmConnectTicketPayload,
    member: SwarmBoardMemberRecord,
    nowMs: number,
  ): Promise<string> {
    await this.ensureSwarmBoardMeta(ticket, nowMs);
    const memberKey = `${member.hostId}:${member.workerName}`;
    const boardRef = this.#boardDocRef(boardScope);
    const expiresAt = Timestamp.fromMillis(nowMs + SWARM_BOARD_TTL_MS);
    await boardRef.collection('members').doc(sha256Hex(memberKey)).set({
      memberKey,
      ...member,
      updatedAtMs: nowMs,
      expiresAt,
    });
    return memberKey;
  }

  async listSwarmBoardMembers(boardScope: string): Promise<readonly SwarmBoardMemberRecord[]> {
    const snap = await this.#boardDocRef(boardScope).collection('members').get();
    const rows = snap.docs
      .map((doc) => {
        const d = doc.data();
        return {
          updatedAtMs: Number(d['updatedAtMs'] ?? 0),
          member: {
            hostId: String(d['hostId']),
            workerName: String(d['workerName']),
            role: String(d['role']),
            phase: String(d['phase']),
            wakeMode: String(d['wakeMode']),
            channels: Array.isArray(d['channels']) ? (d['channels'] as string[]) : ['main'],
            updatedAt: String(d['updatedAt']),
          },
        };
      })
      .sort((a, b) => b.updatedAtMs - a.updatedAtMs)
      .slice(0, MAX_BOARD_MEMBERS);
    return rows.map((r) => r.member);
  }

  async consumeSwarmWsTicketJti(
    boardScope: string,
    jti: string,
    expSec: number,
    nowSec: number,
  ): Promise<boolean> {
    const ref = this.#db.collection('ws_ticket_jtis').doc(sha256Hex(`${boardScope}:${jti}`));
    return this.#db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (snap.exists && Number(snap.get('expSec') ?? 0) > nowSec) {
        return false;
      }
      tx.set(ref, {
        boardScope,
        jti,
        expSec,
        expiresAt: Timestamp.fromMillis(expSec * 1000),
      });
      return true;
    });
  }

  async getHubState(ownerScopeHash: string): Promise<HubStateRecord | null> {
    const snap = await this.#db.collection('hub_state').doc(ownerScopeHash).get();
    if (!snap.exists) return null;
    const d = snap.data()!;
    return {
      revision: Number(d['revision'] ?? 0),
      updatedAtMs: Number(d['updatedAtMs'] ?? 0),
      updatedByHostId: String(d['updatedByHostId'] ?? ''),
      envelope: d['envelope'] as HubStateEnvelope,
    };
  }

  async putHubState(input: PutHubStateInput): Promise<PutHubStateResult> {
    const ref = this.#db.collection('hub_state').doc(input.ownerScopeHash);
    return this.#db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      const currentRevision = snap.exists ? Number(snap.get('revision') ?? 0) : 0;
      if (input.expectedRevision !== currentRevision) {
        if (!snap.exists) {
          return { ok: false as const, currentRevision };
        }
        const d = snap.data()!;
        return {
          ok: false as const,
          currentRevision,
          updatedAtMs: Number(d['updatedAtMs'] ?? 0),
          updatedByHostId: String(d['updatedByHostId'] ?? ''),
          envelope: d['envelope'] as HubStateEnvelope,
        };
      }
      const nextRevision = input.expectedRevision + 1;
      tx.set(ref, {
        ownerIss: input.ownerIss,
        ownerSub: input.ownerSub,
        revision: nextRevision,
        updatedAtMs: input.nowMs,
        updatedByHostId: input.updatedByHostId,
        envelope: input.envelope,
      });
      return { ok: true as const, revision: nextRevision, updatedAtMs: input.nowMs };
    });
  }

  async upsertHubMetricsBucket(input: UpsertHubMetricsBucketInput): Promise<void> {
    const docId = hubMetricsDocId(input.ownerScopeHash, input.sourceKind, input.sourceId, input.bucketStartMs);
    await this.#db
      .collection('hub_metrics')
      .doc(docId)
      .set({
        ownerScopeHash: input.ownerScopeHash,
        ownerIss: input.ownerIss,
        ownerSub: input.ownerSub,
        sourceKind: input.sourceKind,
        sourceId: input.sourceId,
        bucketStartMs: input.bucketStartMs,
        metrics: input.metrics,
        updatedAtMs: input.nowMs,
        expiresAt: Timestamp.fromMillis(input.bucketStartMs + HUB_METRICS_TTL_MS),
      });
  }

  async queryHubMetricsBuckets(input: {
    readonly ownerScopeHash: string;
    readonly sinceBucketStartMs: number;
    readonly sourceId?: string | undefined;
    readonly limit?: number | undefined;
  }): Promise<readonly HubMetricsBucketRecord[]> {
    const limit = Math.max(1, Math.min(HUB_METRICS_MAX_BUCKETS, input.limit ?? HUB_METRICS_MAX_BUCKETS));
    let query: FirebaseFirestore.Query = this.#db
      .collection('hub_metrics')
      .where('ownerScopeHash', '==', input.ownerScopeHash);
    if (input.sourceId) {
      query = query.where('sourceId', '==', input.sourceId);
    }
    const snap = await query
      .where('bucketStartMs', '>=', input.sinceBucketStartMs)
      .orderBy('bucketStartMs', 'asc')
      .limit(limit)
      .get();
    const out: HubMetricsBucketRecord[] = [];
    for (const doc of snap.docs) {
      const d = doc.data();
      out.push({
        sourceKind: d['sourceKind'] === 'relay' ? 'relay' : 'local_hub',
        sourceId: String(d['sourceId']),
        bucketStartMs: Number(d['bucketStartMs']),
        metrics: (d['metrics'] ?? {}) as Record<string, number>,
        updatedAtMs: Number(d['updatedAtMs'] ?? d['bucketStartMs']),
      });
    }
    return out;
  }
}

// ---------------------------------------------------------------------------
// Deterministic In-Memory Implementation (Unit / Integration Tests)
// ---------------------------------------------------------------------------

interface InMemoryBoardState {
  meta: SwarmBoardMetaRecord;
  readonly posts: SwarmBoardEncryptedEntry[];
  readonly idempotency: Map<string, SwarmBoardEncryptedEntry>;
  readonly members: Map<string, { readonly updatedAtMs: number; readonly member: SwarmBoardMemberRecord }>;
}

export class InMemoryBrokerStore implements BrokerDataStore {
  readonly #popNonces = new Map<string, number>();
  readonly #oauthSessions = new Map<string, OAuthSessionRecord>();
  readonly #attestedDevices = new Map<string, AttestedDeviceRecord>();
  readonly #hosts = new Map<string, HostRecord>();
  readonly #revocations = new Map<string, StoredRevocationRecord>();
  readonly #swarmScopes = new Map<string, Set<string>>();
  readonly #swarmRegistry = new Map<string, { readonly entry: SwarmRegistryEntry; readonly updatedAtMs: number; readonly expiresAtMs: number }>();
  readonly #boards = new Map<string, InMemoryBoardState>();
  readonly #wsTicketJtis = new Map<string, number>();
  readonly #hubStates = new Map<string, HubStateRecord>();
  readonly #hubMetrics = new Map<string, HubMetricsBucketRecord & { readonly ownerScopeHash: string }>();

  async consumePopNonce(
    peerHostId: string,
    nonce: string,
    nowMs: number,
    ttlMs: number = DEFAULT_POP_NONCE_TTL_MS,
  ): Promise<'ok' | 'replay' | 'capacity'> {
    if (this.#popNonces.size > 10_000) {
      for (const [k, exp] of this.#popNonces) {
        if (exp <= nowMs) this.#popNonces.delete(k);
      }
    }
    const key = `${peerHostId}:${nonce}`;
    const existing = this.#popNonces.get(key);
    if (existing !== undefined && existing >= nowMs) return 'replay';
    if (this.#popNonces.size >= 10_000) return 'capacity';
    this.#popNonces.set(key, nowMs + ttlMs);
    return 'ok';
  }

  async countPendingOAuthSessions(
    hostId: string,
    nowMs: number,
  ): Promise<{ readonly total: number; readonly forHost: number }> {
    let total = 0;
    let forHost = 0;
    for (const [id, s] of this.#oauthSessions) {
      if (s.expiresAtMs <= nowMs) {
        this.#oauthSessions.delete(id);
        continue;
      }
      if (s.status === 'pending') {
        total += 1;
        if (s.hostId === hostId) forHost += 1;
      }
    }
    return { total, forHost };
  }

  async createOAuthSession(session: OAuthSessionRecord): Promise<void> {
    this.#oauthSessions.set(session.sessionId, { ...session });
  }

  async getOAuthSession(sessionId: string): Promise<OAuthSessionRecord | null> {
    return this.#oauthSessions.get(sessionId) ?? null;
  }

  async getOAuthSessionByState(state: string): Promise<OAuthSessionRecord | null> {
    for (const s of this.#oauthSessions.values()) {
      if (s.state === state) return s;
    }
    return null;
  }

  async getOAuthSessionByUserCode(userCode: string): Promise<OAuthSessionRecord | null> {
    for (const s of this.#oauthSessions.values()) {
      if (s.flowKind === 'cli_device' && s.userCode === userCode) return s;
    }
    return null;
  }

  async updateOAuthSessionFields(
    sessionId: string,
    patch: Partial<Omit<OAuthSessionRecord, 'sessionId'>>,
    expectedStatus?: OAuthSessionRecord['status'],
  ): Promise<boolean> {
    const existing = this.#oauthSessions.get(sessionId);
    if (!existing) return false;
    if (expectedStatus !== undefined && existing.status !== expectedStatus) return false;
    this.#oauthSessions.set(sessionId, { ...existing, ...patch });
    return true;
  }

  async claimOAuthSessionForExchange(sessionId: string, nowMs: number): Promise<boolean> {
    const existing = this.#oauthSessions.get(sessionId);
    if (!existing || existing.status !== 'pending' || existing.expiresAtMs <= nowMs) return false;
    this.#oauthSessions.set(sessionId, { ...existing, status: 'exchanging', oauthBindSha256: null });
    return true;
  }

  async upsertAttestedDevice(rec: AttestedDeviceRecord): Promise<void> {
    this.#attestedDevices.set(rec.deviceHostId, { ...rec });
  }

  async getAttestedDevice(deviceHostId: string): Promise<AttestedDeviceRecord | null> {
    return this.#attestedDevices.get(deviceHostId) ?? null;
  }

  async listAttestedDeviceIdsByOwner(ownerIss: string, ownerSub: string): Promise<readonly string[]> {
    const targetIss = canonicalizeIssuer(ownerIss);
    const out: string[] = [];
    for (const rec of this.#attestedDevices.values()) {
      if (rec.ownerSub === ownerSub && canonicalizeIssuer(rec.ownerIss) === targetIss) {
        out.push(rec.deviceHostId);
      }
    }
    return out;
  }

  async upsertHost(rec: HostRecord): Promise<void> {
    const prev = this.#hosts.get(rec.hostId);
    this.#hosts.set(rec.hostId, {
      ...rec,
      encryptionPublicKeyPem: rec.encryptionPublicKeyPem ?? prev?.encryptionPublicKeyPem ?? null,
      revoked: false,
    });
  }

  async getHost(hostId: string): Promise<HostRecord | null> {
    return this.#hosts.get(hostId) ?? null;
  }

  async listActiveHosts(): Promise<readonly HostRecord[]> {
    return [...this.#hosts.values()]
      .filter((h) => !h.revoked)
      .sort((a, b) => b.lastSeenAtMs - a.lastSeenAtMs);
  }

  async listOwnerHostIds(ownerSub: string): Promise<readonly string[]> {
    return [...this.#hosts.values()].filter((h) => h.ownerSub === ownerSub).map((h) => h.hostId);
  }

  async markHostRevoked(hostId: string): Promise<void> {
    const h = this.#hosts.get(hostId);
    if (h) this.#hosts.set(hostId, { ...h, revoked: true });
  }

  async clearHostRevoked(hostId: string): Promise<void> {
    const h = this.#hosts.get(hostId);
    if (h && h.revoked) this.#hosts.set(hostId, { ...h, revoked: false });
  }

  async deleteHost(hostId: string): Promise<boolean> {
    return this.#hosts.delete(hostId);
  }

  async upsertRevocation(rec: StoredRevocationRecord): Promise<void> {
    this.#revocations.set(rec.deviceHostId, { ...rec });
  }

  async getRevocation(deviceHostId: string): Promise<StoredRevocationRecord | null> {
    return this.#revocations.get(deviceHostId) ?? null;
  }

  async listRevocationsByOwnerSince(ownerSub: string, sinceMs: number): Promise<readonly StoredRevocationRecord[]> {
    return [...this.#revocations.values()]
      .filter((r) => r.ownerSub === ownerSub && r.revokedAtMs > sinceMs)
      .sort((a, b) => a.revokedAtMs - b.revokedAtMs);
  }

  async countRevocations(): Promise<number> {
    return this.#revocations.size;
  }

  async deleteRevocation(deviceHostId: string): Promise<boolean> {
    return this.#revocations.delete(deviceHostId);
  }

  async upsertSwarmScope(ownerSub: string, boardScope: string): Promise<void> {
    let set = this.#swarmScopes.get(ownerSub);
    if (!set) {
      set = new Set();
      this.#swarmScopes.set(ownerSub, set);
    }
    set.add(boardScope);
  }

  async listSwarmScopesByOwner(ownerSub: string): Promise<readonly string[]> {
    return [...(this.#swarmScopes.get(ownerSub) ?? [])];
  }

  async deleteSwarmScope(ownerSub: string, boardScope: string): Promise<void> {
    const set = this.#swarmScopes.get(ownerSub);
    if (set) {
      set.delete(boardScope);
      if (set.size === 0) this.#swarmScopes.delete(ownerSub);
    }
  }

  async getSwarmRegistryEntry(
    ownerIss: string,
    ownerSub: string,
    swarmId: string,
    nowMs: number,
  ): Promise<SwarmRegistryEntry | null> {
    const rec = this.#swarmRegistry.get(ownerRegistryDocId(ownerIss, ownerSub, swarmId));
    if (!rec || rec.expiresAtMs <= nowMs) return null;
    return rec.entry;
  }

  async countActiveSwarmRegistryEntries(ownerIss: string, ownerSub: string, nowMs: number): Promise<number> {
    let count = 0;
    for (const [k, rec] of this.#swarmRegistry) {
      if (rec.expiresAtMs <= nowMs) {
        this.#swarmRegistry.delete(k);
        continue;
      }
      if (k === ownerRegistryDocId(ownerIss, ownerSub, rec.entry.swarmId)) {
        count += 1;
      }
    }
    return Math.min(count, SWARM_REGISTRY_MAX_PER_OWNER);
  }

  async upsertSwarmRegistryEntry(
    ownerIss: string,
    ownerSub: string,
    entry: SwarmRegistryEntry,
    nowMs: number,
  ): Promise<void> {
    this.#swarmRegistry.set(ownerRegistryDocId(ownerIss, ownerSub, entry.swarmId), {
      entry,
      updatedAtMs: nowMs,
      expiresAtMs: nowMs + SWARM_REGISTRY_TTL_MS,
    });
  }

  async listSwarmRegistryEntries(
    ownerIss: string,
    ownerSub: string,
    nowMs: number,
  ): Promise<readonly SwarmRegistryEntry[]> {
    const out: Array<{ readonly updatedAtMs: number; readonly entry: SwarmRegistryEntry }> = [];
    for (const [k, rec] of this.#swarmRegistry) {
      if (rec.expiresAtMs <= nowMs) {
        this.#swarmRegistry.delete(k);
        continue;
      }
      if (k === ownerRegistryDocId(ownerIss, ownerSub, rec.entry.swarmId)) {
        out.push({ updatedAtMs: rec.updatedAtMs, entry: rec.entry });
      }
    }
    return out.sort((a, b) => b.updatedAtMs - a.updatedAtMs).map((i) => i.entry);
  }

  async deleteSwarmRegistryEntry(ownerIss: string, ownerSub: string, swarmId: string): Promise<boolean> {
    return this.#swarmRegistry.delete(ownerRegistryDocId(ownerIss, ownerSub, swarmId));
  }

  async getSwarmBoardMeta(boardScope: string): Promise<SwarmBoardMetaRecord | null> {
    return this.#boards.get(boardScope)?.meta ?? null;
  }

  async countActiveSwarmBoardsByOwner(ownerIss: string, ownerSub: string, nowMs: number): Promise<number> {
    let count = 0;
    for (const board of this.#boards.values()) {
      if (
        board.meta.ownerIss === ownerIss &&
        board.meta.ownerSub === ownerSub &&
        board.meta.expiresAtMs > nowMs
      ) {
        count += 1;
      }
    }
    return count;
  }

  async deleteSwarmBoard(boardScope: string): Promise<DeleteSwarmBoardResult> {
    const board = this.#boards.get(boardScope);
    if (!board) {
      return { deletedBoard: false, deletedPosts: 0, deletedMembers: 0, deletedIdempotency: 0 };
    }
    const deletedPosts = board.posts.length;
    const deletedMembers = board.members.size;
    const deletedIdempotency = board.idempotency.size;
    this.#boards.delete(boardScope);
    return { deletedBoard: true, deletedPosts, deletedMembers, deletedIdempotency };
  }

  async ensureSwarmBoardMeta(ticket: SwarmConnectTicketPayload, nowMs: number): Promise<SwarmBoardMetaRecord> {
    const expiresAtMs = nowMs + SWARM_BOARD_TTL_MS;
    const existing = this.#boards.get(ticket.boardScope);
    if (!existing) {
      const meta: SwarmBoardMetaRecord = {
        boardScope: ticket.boardScope,
        swarmId: ticket.swarmId,
        ownerIss: ticket.ownerIss,
        ownerSub: ticket.ownerSub,
        creatorHostId: ticket.peerHostId,
        allowedHosts: mergeAllowedHosts([], ticket.peerHostId, ticket.allowedHosts),
        nextSeq: 1,
        createdAtMs: nowMs,
        expiresAtMs,
      };
      this.#boards.set(ticket.boardScope, {
        meta,
        posts: [],
        idempotency: new Map(),
        members: new Map(),
      });
      return meta;
    }
    existing.meta = {
      ...existing.meta,
      allowedHosts: mergeAllowedHosts(existing.meta.allowedHosts, ticket.peerHostId, ticket.allowedHosts),
      expiresAtMs,
    };
    return existing.meta;
  }

  async appendSwarmBoardPost(input: AppendSwarmPostInput): Promise<AppendSwarmPostResult> {
    await this.ensureSwarmBoardMeta(input.ticket, input.nowMs);
    const board = this.#boards.get(input.boardScope)!;
    const dedupeKey = `${input.senderHostId}:${input.clientPostId}`;
    const dup = board.idempotency.get(dedupeKey);
    if (dup) {
      return { entry: dup, duplicate: true };
    }
    const seq = board.meta.nextSeq;
    board.meta = { ...board.meta, nextSeq: seq + 1 };
    const entry: SwarmBoardEncryptedEntry = {
      seq,
      clientPostId: input.clientPostId,
      senderHostId: input.senderHostId,
      senderWorker: input.senderWorker,
      channel: input.channel,
      wakeTargets: [...input.wakeTargets],
      ivB64u: input.ivB64u,
      ciphertextB64u: input.ciphertextB64u,
      createdAt: new Date(input.nowMs).toISOString(),
    };
    board.posts.push(entry);
    board.idempotency.set(dedupeKey, entry);
    if (board.posts.length > SWARM_MAX_RETAINED_POSTS) {
      const dropped = board.posts.splice(0, board.posts.length - SWARM_MAX_RETAINED_POSTS);
      for (const d of dropped) {
        board.idempotency.delete(`${d.senderHostId}:${d.clientPostId}`);
      }
    }
    return { entry, duplicate: false };
  }

  async listSwarmBoardPosts(
    boardScope: string,
    sinceSeq: number,
    limit: number,
  ): Promise<{ readonly headSeq: number; readonly posts: readonly SwarmBoardEncryptedEntry[] }> {
    const board = this.#boards.get(boardScope);
    if (!board) return { headSeq: 0, posts: [] };
    const headSeq = board.posts.length > 0 ? board.posts[board.posts.length - 1]!.seq : 0;
    const posts = board.posts.filter((p) => p.seq > sinceSeq).slice(0, limit);
    return { headSeq, posts };
  }

  async upsertSwarmBoardMember(
    boardScope: string,
    ticket: SwarmConnectTicketPayload,
    member: SwarmBoardMemberRecord,
    nowMs: number,
  ): Promise<string> {
    await this.ensureSwarmBoardMeta(ticket, nowMs);
    const board = this.#boards.get(boardScope)!;
    const memberKey = `${member.hostId}:${member.workerName}`;
    board.members.set(memberKey, { updatedAtMs: nowMs, member });
    if (board.members.size > MAX_BOARD_MEMBERS) {
      const oldest = [...board.members.entries()].sort((a, b) => a[1].updatedAtMs - b[1].updatedAtMs)[0];
      if (oldest) board.members.delete(oldest[0]);
    }
    return memberKey;
  }

  async listSwarmBoardMembers(boardScope: string): Promise<readonly SwarmBoardMemberRecord[]> {
    const board = this.#boards.get(boardScope);
    if (!board) return [];
    return [...board.members.values()]
      .sort((a, b) => b.updatedAtMs - a.updatedAtMs)
      .map((r) => r.member);
  }

  async consumeSwarmWsTicketJti(
    boardScope: string,
    jti: string,
    expSec: number,
    nowSec: number,
  ): Promise<boolean> {
    for (const [k, exp] of this.#wsTicketJtis) {
      if (exp <= nowSec) this.#wsTicketJtis.delete(k);
    }
    const key = `${boardScope}:${jti}`;
    const existing = this.#wsTicketJtis.get(key);
    if (existing !== undefined && existing > nowSec) return false;
    this.#wsTicketJtis.set(key, expSec);
    return true;
  }

  async getHubState(ownerScopeHash: string): Promise<HubStateRecord | null> {
    return this.#hubStates.get(ownerScopeHash) ?? null;
  }

  async putHubState(input: PutHubStateInput): Promise<PutHubStateResult> {
    const existing = this.#hubStates.get(input.ownerScopeHash);
    const currentRevision = existing ? existing.revision : 0;
    if (input.expectedRevision !== currentRevision) {
      if (!existing) return { ok: false, currentRevision };
      return {
        ok: false,
        currentRevision,
        updatedAtMs: existing.updatedAtMs,
        updatedByHostId: existing.updatedByHostId,
        envelope: existing.envelope,
      };
    }
    const nextRevision = input.expectedRevision + 1;
    this.#hubStates.set(input.ownerScopeHash, {
      revision: nextRevision,
      updatedAtMs: input.nowMs,
      updatedByHostId: input.updatedByHostId,
      envelope: input.envelope,
    });
    return { ok: true, revision: nextRevision, updatedAtMs: input.nowMs };
  }

  async upsertHubMetricsBucket(input: UpsertHubMetricsBucketInput): Promise<void> {
    const docId = hubMetricsDocId(input.ownerScopeHash, input.sourceKind, input.sourceId, input.bucketStartMs);
    this.#hubMetrics.set(docId, {
      ownerScopeHash: input.ownerScopeHash,
      sourceKind: input.sourceKind,
      sourceId: input.sourceId,
      bucketStartMs: input.bucketStartMs,
      metrics: { ...input.metrics },
      updatedAtMs: input.nowMs,
    });
  }

  async queryHubMetricsBuckets(input: {
    readonly ownerScopeHash: string;
    readonly sinceBucketStartMs: number;
    readonly sourceId?: string | undefined;
    readonly limit?: number | undefined;
  }): Promise<readonly HubMetricsBucketRecord[]> {
    const limit = Math.max(1, Math.min(HUB_METRICS_MAX_BUCKETS, input.limit ?? HUB_METRICS_MAX_BUCKETS));
    const nowMs = Date.now();
    const out: HubMetricsBucketRecord[] = [];
    for (const [key, rec] of this.#hubMetrics.entries()) {
      if (rec.bucketStartMs + HUB_METRICS_TTL_MS <= nowMs) {
        this.#hubMetrics.delete(key);
        continue;
      }
      if (rec.ownerScopeHash !== input.ownerScopeHash) continue;
      if (rec.bucketStartMs < input.sinceBucketStartMs) continue;
      if (input.sourceId && rec.sourceId !== input.sourceId) continue;
      out.push({
        sourceKind: rec.sourceKind,
        sourceId: rec.sourceId,
        bucketStartMs: rec.bucketStartMs,
        metrics: rec.metrics,
        updatedAtMs: rec.updatedAtMs,
      });
    }
    return out
      .sort((a, b) => a.bucketStartMs - b.bucketStartMs || a.sourceId.localeCompare(b.sourceId))
      .slice(0, limit);
  }
}
