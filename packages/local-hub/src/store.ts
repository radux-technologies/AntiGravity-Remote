import { createPrivateKey, createPublicKey } from 'node:crypto';
import {
  appendFileSync,
  closeSync,
  existsSync,
  fstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  unlinkSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  AgentControlPolicySchema,
  canonicalJson,
  decodeSwarmBoardKey,
  DEFAULT_TRANSPORT_ORDER,
  deriveHostId,
  DesktopBookmarkMirrorModeSchema,
  ensureOwnerOnlyDir,
  generateEd25519KeyPair,
  generateStaticX25519KeyPair,
  generateSwarmBoardKey,
  HubConfigPatchSchema,
  HubConfigSchema,
  HubEndpointDescriptorSchema,
  KnownHostEntrySchema,
  KnownHostPatchSchema,
  KnownHostsFileSchema,
  LocalAuthSessionSchema,
  PermissionModeSchema,
  resolveCanonicalConfigDir,
  RevocationListFileSchema,
  sha256Hex,
  SwarmIdSchema,
  TransportKindSchema,
  validateX25519PrivateKeyPem,
  validateX25519PublicKeyPem,
  writeFileAtomic,
  type AgentControlPolicy,
  type AuditLogEntry,
  type CapabilityLease,
  type DesktopBookmarkMirrorMode,
  type Ed25519KeyPair,
  type HubConfig,
  type HubConfigPatch,
  type HubEndpointDescriptor,
  type KnownHostEntry,
  type KnownHostPatch,
  type KnownHostsFile,
  type KnownHostTransport,
  type LocalAuthSession,
  type PermissionMode,
  type RemoteSessionState,
  type RevocationListFile,
  type TransportKind,
  type X25519KeyPair,
} from '@ag-remote/protocol';

export type { HubConfig };

export function resolveDefaultBrokerUrl(hubConfig: HubConfig): string | undefined {
  return hubConfig.defaultBrokerUrl?.trim() || undefined;
}

export interface DesktopBookmarkRecord {
  readonly key: string;
  readonly conversationId: string;
  readonly title: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export function getDefaultConfigDir(): string {
  return resolveCanonicalConfigDir().configDir;
}

export function normalizeKnownHostEntry(entry: KnownHostEntry): KnownHostEntry {
  const rawList: KnownHostTransport[] = [
    entry.transport,
    ...(entry.transports ?? []),
    ...(entry.fallbackTransports ?? []),
  ];
  const seen = new Set<string>();
  const transports: KnownHostTransport[] = [];
  for (const t of rawList) {
    const key = `${t.kind}\0${t.endpoint}`;
    if (seen.has(key)) continue;
    seen.add(key);
    transports.push(t);
  }
  const primary = transports[0] ?? entry.transport;
  const fallbacks = transports.slice(1);
  const { fallbackTransports: _prevFallbacks, ...rest } = entry;
  return {
    ...rest,
    transport: primary,
    transports,
    ...(fallbacks.length > 0 ? { fallbackTransports: fallbacks } : {}),
  };
}

// TODO(v5.1.0-R2): remove ssh-stdio migration helper
const LEGACY_SSH_TRANSPORT_KEYS = [
  'sshAlias',
  'remoteShell',
  'remoteNodePath',
  'remoteHostScript',
] as const;

// TODO(v5.1.0-R2): remove ssh-stdio migration helper
function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// TODO(v5.1.0-R2): remove ssh-stdio migration helper
function isSshStdioDescriptor(value: unknown): boolean {
  return isPlainRecord(value) && value['kind'] === 'ssh-stdio';
}

// TODO(v5.1.0-R2): remove ssh-stdio migration helper
function hasLegacySshKeys(value: unknown): boolean {
  if (!isPlainRecord(value)) return false;
  return LEGACY_SSH_TRANSPORT_KEYS.some((key) => key in value);
}

// TODO(v5.1.0-R2): remove ssh-stdio migration helper
function stripLegacySshKeys(obj: Record<string, unknown>): Record<string, unknown> {
  const next: Record<string, unknown> = { ...obj };
  for (const key of LEGACY_SSH_TRANSPORT_KEYS) {
    delete next[key];
  }
  return next;
}

// TODO(v5.1.0-R2): remove ssh-stdio migration helper
function cachedCardContainsSshStdio(cachedCard: unknown): boolean {
  if (!isPlainRecord(cachedCard)) return false;
  if (
    Array.isArray(cachedCard['transports']) &&
    cachedCard['transports'].some((t) => isSshStdioDescriptor(t))
  ) {
    return true;
  }
  if (
    Array.isArray(cachedCard['transportDiagnostics']) &&
    cachedCard['transportDiagnostics'].some(
      (d) => isPlainRecord(d) && (d['transport'] === 'ssh-stdio' || d['kind'] === 'ssh-stdio'),
    )
  ) {
    return true;
  }
  return false;
}

// TODO(v5.1.0-R2): remove ssh-stdio migration helper
function rawHostNeedsSshRemovalMigration(entry: unknown): boolean {
  if (!isPlainRecord(entry)) return false;
  if (hasLegacySshKeys(entry)) return true;
  if (isSshStdioDescriptor(entry['transport']) || hasLegacySshKeys(entry['transport'])) {
    return true;
  }
  for (const field of ['transports', 'fallbackTransports'] as const) {
    const list = entry[field];
    if (Array.isArray(list) && list.some((t) => isSshStdioDescriptor(t) || hasLegacySshKeys(t))) {
      return true;
    }
  }
  if (
    Array.isArray(entry['transportOrder']) &&
    entry['transportOrder'].some((k) => k === 'ssh-stdio')
  ) {
    return true;
  }
  return cachedCardContainsSshStdio(entry['cachedCard']);
}

// TODO(v5.1.0-R2): remove ssh-stdio migration helper
function sameRawTransport(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (!isPlainRecord(a) || !isPlainRecord(b)) return false;
  return (
    typeof a['kind'] === 'string' &&
    typeof b['kind'] === 'string' &&
    a['kind'] === b['kind'] &&
    typeof a['endpoint'] === 'string' &&
    typeof b['endpoint'] === 'string' &&
    a['endpoint'] === b['endpoint']
  );
}

// TODO(v5.1.0-R2): remove ssh-stdio migration helper
function migrateRawHostEntryForSshRemoval(
  rawEntry: unknown,
): { readonly kept?: unknown; readonly quarantined?: unknown } {
  if (!isPlainRecord(rawEntry)) {
    return { kept: rawEntry };
  }
  const next = stripLegacySshKeys(rawEntry);

  const cleanTransportList = (rawList: unknown): unknown[] | undefined => {
    if (!Array.isArray(rawList)) return undefined;
    const out: unknown[] = [];
    for (const item of rawList) {
      if (isSshStdioDescriptor(item)) continue;
      out.push(isPlainRecord(item) ? stripLegacySshKeys(item) : item);
    }
    return out;
  };

  let cleanedTransports = cleanTransportList(rawEntry['transports']);
  let cleanedFallbacks = cleanTransportList(rawEntry['fallbackTransports']);

  const rawPrimary = rawEntry['transport'];
  if (isSshStdioDescriptor(rawPrimary)) {
    const remaining = [...(cleanedTransports ?? []), ...(cleanedFallbacks ?? [])];
    const promoted = remaining[0];
    if (promoted === undefined) {
      return { quarantined: rawEntry };
    }
    next['transport'] = promoted;
    if (cleanedFallbacks !== undefined) {
      cleanedFallbacks = cleanedFallbacks.filter((t) => !sameRawTransport(t, promoted));
    }
    if (cleanedTransports !== undefined) {
      cleanedTransports = [
        promoted,
        ...cleanedTransports.filter((t) => !sameRawTransport(t, promoted)),
      ];
    }
  } else if (rawPrimary !== undefined) {
    next['transport'] = isPlainRecord(rawPrimary) ? stripLegacySshKeys(rawPrimary) : rawPrimary;
  } else {
    const hadSshInLists =
      (Array.isArray(rawEntry['transports']) &&
        rawEntry['transports'].some((t) => isSshStdioDescriptor(t))) ||
      (Array.isArray(rawEntry['fallbackTransports']) &&
        rawEntry['fallbackTransports'].some((t) => isSshStdioDescriptor(t)));
    const remaining = [...(cleanedTransports ?? []), ...(cleanedFallbacks ?? [])];
    if (hadSshInLists && remaining.length === 0) {
      return { quarantined: rawEntry };
    }
  }

  if (cleanedTransports !== undefined) {
    next['transports'] = cleanedTransports;
  }
  if (cleanedFallbacks !== undefined) {
    if (cleanedFallbacks.length > 0) {
      next['fallbackTransports'] = cleanedFallbacks;
    } else {
      delete next['fallbackTransports'];
    }
  }

  if (Array.isArray(rawEntry['transportOrder'])) {
    const filteredOrder = rawEntry['transportOrder'].filter((k) => k !== 'ssh-stdio');
    next['transportOrder'] =
      filteredOrder.length > 0 ? filteredOrder : [...DEFAULT_TRANSPORT_ORDER];
  }

  if (cachedCardContainsSshStdio(rawEntry['cachedCard'])) {
    delete next['cachedCard'];
  }

  return { kept: next };
}

const MAX_AUDIT_TAIL_READ_BYTES = 512 * 1024;

function readTailLinesFromFile(filePath: string, maxBytes: number): string[] {
  if (!existsSync(filePath)) return [];
  const fd = openSync(filePath, 'r');
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size <= 0) return [];
    const startOffset = st.size > maxBytes ? st.size - maxBytes : 0;
    const toRead = st.size - startOffset;
    const buf = Buffer.allocUnsafe(toRead);
    let total = 0;
    while (total < toRead) {
      const n = readSync(fd, buf, total, toRead - total, startOffset + total);
      if (n <= 0) break;
      total += n;
    }
    const text = buf.subarray(0, total).toString('utf8');
    const lines = text.split(/\r?\n/);
    if (startOffset > 0 && lines.length > 0) {
      lines.shift();
    }
    return lines.map((l) => l.trim()).filter(Boolean);
  } finally {
    closeSync(fd);
  }
}

export class LocalHubStore {
  readonly configDir: string;
  readonly keysDir: string;
  readonly certsDir: string;
  readonly auditDir: string;
  readonly identityPath: string;
  readonly encryptionPrivateKeyPath: string;
  readonly encryptionPublicKeyPath: string;
  readonly authSessionPath: string;
  readonly swarmKeysPath: string;
  readonly desktopBookmarksPath: string;
  readonly revocationsPath: string;
  readonly hubConfigPath: string;
  readonly knownHostsPath: string;
  readonly knownHostsBackupPath: string;
  readonly leasesPath: string;
  readonly sessionsCachePath: string;
  readonly endpointPath: string;
  readonly auditFilePath: string;

  #lastAuditHash = '0'.repeat(64);
  #lastAuditSeq = 0;
  #auditStateSynced = false;

  constructor(configDir: string = getDefaultConfigDir()) {
    this.configDir = resolve(configDir);
    this.keysDir = join(this.configDir, 'keys');
    this.certsDir = join(this.configDir, 'certs');
    this.auditDir = join(this.configDir, 'audit');
    this.identityPath = join(this.keysDir, 'local-identity.json');
    this.encryptionPrivateKeyPath = join(this.keysDir, 'host-x25519.key');
    this.encryptionPublicKeyPath = join(this.keysDir, 'host-x25519.pub');
    this.authSessionPath = join(this.keysDir, 'auth-session.json');
    this.swarmKeysPath = join(this.keysDir, 'swarm-keys.json');
    this.desktopBookmarksPath = join(this.configDir, 'desktop-bookmarks.json');
    this.revocationsPath = join(this.configDir, 'revocations.json');
    this.hubConfigPath = join(this.configDir, 'hub-config.json');
    this.knownHostsPath = join(this.configDir, 'known-hosts.json');
    this.knownHostsBackupPath = join(this.configDir, 'known-hosts.v1.bak.json');
    this.leasesPath = join(this.configDir, 'leases.json');
    this.sessionsCachePath = join(this.configDir, 'sessions-cache.json');
    this.endpointPath = join(this.configDir, 'hub-endpoint.json');
    this.auditFilePath = join(this.auditDir, 'hub.jsonl');
  }

  ensureDirs(): void {
    ensureOwnerOnlyDir(this.configDir);
    ensureOwnerOnlyDir(this.keysDir);
    if (!existsSync(this.auditDir)) {
      mkdirSync(this.auditDir, { recursive: true, mode: 0o700 });
    }
    ensureOwnerOnlyDir(this.auditDir);
  }

  loadOrCreateIdentity(): Ed25519KeyPair {
    this.ensureDirs();
    if (existsSync(this.identityPath)) {
      try {
        const parsed = JSON.parse(readFileSync(this.identityPath, 'utf8')) as Ed25519KeyPair;
        if (parsed.hostId && parsed.publicKeyPem && parsed.privateKeyPem) {
          const derivedPubPem = createPublicKey(createPrivateKey(parsed.privateKeyPem))
            .export({ type: 'spki', format: 'pem' })
            .toString();
          if (
            deriveHostId(derivedPubPem) === parsed.hostId &&
            deriveHostId(parsed.publicKeyPem) === parsed.hostId
          ) {
            return parsed;
          }
        }
      } catch {
        // fall through to host-identity adoption or fresh generation
      }
    }

    // Adopt existing Host Daemon identity in the same configDir so Local Hub & Host Daemon
    // never diverge into two different hostIds on the same machine.
    const hostIdentityMetaPath = join(this.configDir, 'host-identity.json');
    const hostPrivateKeyPath = join(this.keysDir, 'host.key');
    if (existsSync(hostIdentityMetaPath) && existsSync(hostPrivateKeyPath)) {
      try {
        const meta = JSON.parse(readFileSync(hostIdentityMetaPath, 'utf8')) as {
          hostId?: unknown;
          publicKeyPem?: unknown;
        };
        const privateKeyPem = readFileSync(hostPrivateKeyPath, 'utf8');
        if (
          typeof meta.hostId === 'string' &&
          typeof meta.publicKeyPem === 'string' &&
          privateKeyPem.includes('PRIVATE KEY')
        ) {
          const derivedPubPem = createPublicKey(createPrivateKey(privateKeyPem))
            .export({ type: 'spki', format: 'pem' })
            .toString();
          if (
            deriveHostId(derivedPubPem) === meta.hostId &&
            deriveHostId(meta.publicKeyPem) === meta.hostId
          ) {
            const adopted: Ed25519KeyPair = {
              hostId: meta.hostId,
              publicKeyPem: meta.publicKeyPem,
              privateKeyPem,
            };
            writeFileAtomic(this.identityPath, JSON.stringify(adopted, null, 2) + '\n', {
              ownerOnly: true,
            });
            return adopted;
          }
        }
      } catch {
        // ignore corrupt host-identity files and fall back to fresh generation
      }
    }

    const fresh = generateEd25519KeyPair();
    writeFileAtomic(this.identityPath, JSON.stringify(fresh, null, 2) + '\n', { ownerOnly: true });
    return fresh;
  }

  loadOrCreateX25519KeyPair(): X25519KeyPair {
    this.ensureDirs();
    if (existsSync(this.encryptionPrivateKeyPath) && existsSync(this.encryptionPublicKeyPath)) {
      try {
        const privateKeyPem = readFileSync(this.encryptionPrivateKeyPath, 'utf8');
        const publicKeyPem = readFileSync(this.encryptionPublicKeyPath, 'utf8');
        if (validateX25519PrivateKeyPem(privateKeyPem) && validateX25519PublicKeyPem(publicKeyPem)) {
          return { publicKeyPem, privateKeyPem };
        }
      } catch {
        // Regenerate if unreadable/corrupt
      }
    }
    const fresh = generateStaticX25519KeyPair();
    writeFileAtomic(this.encryptionPrivateKeyPath, fresh.privateKeyPem, { ownerOnly: true });
    writeFileAtomic(this.encryptionPublicKeyPath, fresh.publicKeyPem, { ownerOnly: false });
    return fresh;
  }

  loadHubConfig(): HubConfig {
    if (!existsSync(this.hubConfigPath)) return {};
    try {
      const raw = JSON.parse(readFileSync(this.hubConfigPath, 'utf8')) as Record<string, unknown>;
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};

      const parseMode = (v: unknown): PermissionMode | undefined => {
        if (typeof v !== 'string') return undefined;
        const parsed = PermissionModeSchema.safeParse(v);
        return parsed.success ? parsed.data : undefined;
      };
      const parsePath = (v: unknown): string | undefined =>
        typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined;
      const parseTransportOrder = (v: unknown): TransportKind[] | undefined => {
        if (!Array.isArray(v)) return undefined;
        const parsed: TransportKind[] = [];
        for (const item of v) {
          const res = TransportKindSchema.safeParse(item);
          if (res.success && !parsed.includes(res.data)) {
            parsed.push(res.data);
          }
        }
        return parsed.length > 0 ? parsed : undefined;
      };
      const parseFailbackMs = (v: unknown): number | undefined =>
        typeof v === 'number' && Number.isInteger(v) && v >= 0 ? v : undefined;

      const transportOrder = parseTransportOrder(raw['defaultTransportOrder']);
      // Strip legacy brokerUrlsByChannel on read; promote legacy stable URL only when defaultBrokerUrl is absent.
      const legacyBrokerUrls = raw['brokerUrlsByChannel'];
      const legacyStableBrokerUrl =
        legacyBrokerUrls && typeof legacyBrokerUrls === 'object' && !Array.isArray(legacyBrokerUrls)
          ? parsePath((legacyBrokerUrls as Record<string, unknown>)['stable'])
          : undefined;
      const brokerUrl = parsePath(raw['defaultBrokerUrl']) ?? legacyStableBrokerUrl;
      const agentControlParsed = AgentControlPolicySchema.safeParse(raw['agentControlPolicy']);
      const agentControlPolicy: AgentControlPolicy | undefined = agentControlParsed.success
        ? agentControlParsed.data
        : undefined;
      const failbackMs = parseFailbackMs(raw['failbackProbeIntervalMs']);
      const mirrorParsed = DesktopBookmarkMirrorModeSchema.safeParse(
        raw['mirrorToDesktopConversations'],
      );
      const mirrorToDesktopConversations: DesktopBookmarkMirrorMode | undefined = mirrorParsed.success
        ? mirrorParsed.data
        : undefined;
      let allowedIdentitiesByHost: Record<string, string[]> | undefined;
      if (
        raw['allowedIdentitiesByHost'] &&
        typeof raw['allowedIdentitiesByHost'] === 'object' &&
        !Array.isArray(raw['allowedIdentitiesByHost'])
      ) {
        const mapped: Record<string, string[]> = {};
        for (const [k, v] of Object.entries(
          raw['allowedIdentitiesByHost'] as Record<string, unknown>,
        )) {
          if (Array.isArray(v)) {
            mapped[k] = [
              ...new Set(
                v
                  .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
                  .map((item) => item.trim()),
              ),
            ];
          }
        }
        allowedIdentitiesByHost = mapped;
      }

      return {
        ...(parseMode(raw['defaultCallerMode']) !== undefined
          ? { defaultCallerMode: parseMode(raw['defaultCallerMode']) }
          : {}),
        ...(parseMode(raw['defaultMode']) !== undefined
          ? { defaultMode: parseMode(raw['defaultMode']) }
          : {}),
        ...(parsePath(raw['tlsCertPath']) !== undefined
          ? { tlsCertPath: parsePath(raw['tlsCertPath']) }
          : {}),
        ...(parsePath(raw['tlsKeyPath']) !== undefined
          ? { tlsKeyPath: parsePath(raw['tlsKeyPath']) }
          : {}),
        ...(parsePath(raw['tlsCaPath']) !== undefined
          ? { tlsCaPath: parsePath(raw['tlsCaPath']) }
          : {}),
        ...(transportOrder !== undefined ? { defaultTransportOrder: transportOrder } : {}),
        ...(brokerUrl !== undefined ? { defaultBrokerUrl: brokerUrl } : {}),
        ...(agentControlPolicy !== undefined ? { agentControlPolicy } : {}),
        ...(failbackMs !== undefined ? { failbackProbeIntervalMs: failbackMs } : {}),
        ...(allowedIdentitiesByHost !== undefined ? { allowedIdentitiesByHost } : {}),
        ...(mirrorToDesktopConversations !== undefined ? { mirrorToDesktopConversations } : {}),
      };
    } catch {
      return {};
    }
  }

  saveHubConfig(config: HubConfig): void {
    this.ensureDirs();
    writeFileAtomic(this.hubConfigPath, JSON.stringify(config, null, 2) + '\n', { ownerOnly: true });
  }

  updateHubConfig(patch: HubConfigPatch): {
    config: HubConfig;
    updatedFields: string[];
    warnings: string[];
  } {
    const validated = HubConfigPatchSchema.parse(patch);
    const current = this.loadHubConfig();

    const dedupeTransportOrder = (order: readonly TransportKind[]): TransportKind[] => {
      const seen: TransportKind[] = [];
      for (const kind of order) {
        if (!seen.includes(kind)) seen.push(kind);
      }
      return seen;
    };

    const normalizeAllowedIdentities = (
      map: Readonly<Record<string, readonly string[]>>,
    ): Record<string, string[]> => {
      const out: Record<string, string[]> = {};
      for (const [hostKey, ids] of Object.entries(map)) {
        out[hostKey] = [...new Set(ids.map((id) => id.trim()).filter((id) => id.length > 0))];
      }
      return out;
    };

    const merged: Record<string, unknown> = { ...current };
    const updatedFields: string[] = [];

    for (const [key, rawValue] of Object.entries(validated)) {
      if (rawValue === undefined) continue;
      let nextValue: unknown = rawValue;
      if (key === 'defaultTransportOrder' && Array.isArray(rawValue)) {
        nextValue = dedupeTransportOrder(rawValue as readonly TransportKind[]);
      } else if (
        key === 'allowedIdentitiesByHost' &&
        rawValue &&
        typeof rawValue === 'object' &&
        !Array.isArray(rawValue)
      ) {
        nextValue = normalizeAllowedIdentities(
          rawValue as Readonly<Record<string, readonly string[]>>,
        );
      }
      const prevValue = (current as Record<string, unknown>)[key];
      if (canonicalJson(prevValue ?? null) !== canonicalJson(nextValue ?? null)) {
        updatedFields.push(key);
      }
      merged[key] = nextValue;
    }

    const parsedConfig = HubConfigSchema.parse(merged) as HubConfig;
    this.saveHubConfig(parsedConfig);

    const warnings: string[] = [];
    if (Boolean(parsedConfig.tlsCertPath) !== Boolean(parsedConfig.tlsKeyPath)) {
      warnings.push(
        'Both tlsCertPath and tlsKeyPath should be configured together for mTLS client authentication.',
      );
    }
    if (parsedConfig.failbackProbeIntervalMs === 0) {
      warnings.push('failbackProbeIntervalMs is set to 0; automatic transport failback probing is disabled.');
    }

    return { config: parsedConfig, updatedFields, warnings };
  }

  loadAuthSession(): LocalAuthSession | null {
    if (!existsSync(this.authSessionPath)) return null;
    try {
      const parsed = LocalAuthSessionSchema.parse(
        JSON.parse(readFileSync(this.authSessionPath, 'utf8')),
      );
      return parsed as LocalAuthSession;
    } catch {
      return null;
    }
  }

  saveAuthSession(session: LocalAuthSession): void {
    this.ensureDirs();
    const validated = LocalAuthSessionSchema.parse(session);
    writeFileAtomic(this.authSessionPath, JSON.stringify(validated, null, 2) + '\n', {
      ownerOnly: true,
    });
  }

  clearAuthSession(): boolean {
    if (!existsSync(this.authSessionPath)) return false;
    try {
      unlinkSync(this.authSessionPath);
      return true;
    } catch {
      return false;
    }
  }

  loadSwarmBoardKeys(): Record<string, string> {
    const out = Object.create(null) as Record<string, string>;
    if (!existsSync(this.swarmKeysPath)) return out;
    try {
      const parsed = JSON.parse(readFileSync(this.swarmKeysPath, 'utf8')) as {
        keys?: Record<string, unknown>;
      };
      if (parsed && typeof parsed === 'object' && parsed.keys && typeof parsed.keys === 'object') {
        for (const [k, v] of Object.entries(parsed.keys)) {
          if (!SwarmIdSchema.safeParse(k).success) continue;
          if (typeof v !== 'string') continue;
          try {
            decodeSwarmBoardKey(v);
            out[k] = v.trim();
          } catch {
            // skip malformed key entry
          }
        }
      }
      return out;
    } catch {
      return out;
    }
  }

  getOrCreateSwarmBoardKey(swarmId: string): string {
    const validId = SwarmIdSchema.parse(swarmId);
    const keys = this.loadSwarmBoardKeys();
    if (Object.hasOwn(keys, validId)) {
      return keys[validId]!;
    }
    const fresh = generateSwarmBoardKey();
    keys[validId] = fresh;
    this.ensureDirs();
    writeFileAtomic(
      this.swarmKeysPath,
      JSON.stringify({ schemaVersion: 1, keys }, null, 2) + '\n',
      { ownerOnly: true },
    );
    return fresh;
  }

  setSwarmBoardKey(swarmId: string, boardKeyB64u: string): void {
    const validId = SwarmIdSchema.parse(swarmId);
    decodeSwarmBoardKey(boardKeyB64u);
    const keys = this.loadSwarmBoardKeys();
    keys[validId] = boardKeyB64u.trim();
    this.ensureDirs();
    writeFileAtomic(
      this.swarmKeysPath,
      JSON.stringify({ schemaVersion: 1, keys }, null, 2) + '\n',
      { ownerOnly: true },
    );
  }

  loadRevocations(): RevocationListFile {
    if (!existsSync(this.revocationsPath)) {
      return {
        schemaVersion: 1,
        updatedAt: new Date(0).toISOString(),
        entries: [],
      };
    }
    try {
      const parsed = RevocationListFileSchema.parse(
        JSON.parse(readFileSync(this.revocationsPath, 'utf8')),
      );
      return parsed as RevocationListFile;
    } catch {
      return {
        schemaVersion: 1,
        updatedAt: new Date(0).toISOString(),
        entries: [],
      };
    }
  }

  saveRevocations(file: RevocationListFile): void {
    this.ensureDirs();
    const validated = RevocationListFileSchema.parse(file);
    writeFileAtomic(this.revocationsPath, JSON.stringify(validated, null, 2) + '\n', {
      ownerOnly: true,
    });
  }

  loadKnownHosts(): KnownHostEntry[] {
    if (!existsSync(this.knownHostsPath)) return [];
    try {
      const rawText = readFileSync(this.knownHostsPath, 'utf8');
      const rawJson = JSON.parse(rawText) as unknown;

      // TODO(v5.1.0-R2): remove ssh-stdio migration helper
      const rawIsObj = isPlainRecord(rawJson);
      const isV1 = rawIsObj && rawJson['schemaVersion'] === 1;
      const rawHosts = rawIsObj && Array.isArray(rawJson['hosts']) ? rawJson['hosts'] : null;
      const needsSshMigration =
        rawHosts !== null && rawHosts.some((entry) => rawHostNeedsSshRemovalMigration(entry));
      let candidateJson: unknown = rawJson;

      if (needsSshMigration && rawIsObj && rawHosts !== null) {
        this.ensureDirs();
        // Preserve exact v1 backup alongside pre-SSH-removal backup when upgrading a v1 file
        if (isV1 && !existsSync(this.knownHostsBackupPath)) {
          writeFileAtomic(this.knownHostsBackupPath, rawText, { ownerOnly: true });
        }
        const ts = new Date().toISOString().replace(/[:.]/g, '-');
        const knownHostsDir = dirname(this.knownHostsPath);
        const hasPreSshBackup = readdirSync(knownHostsDir).some(
          (name) => name.startsWith('known-hosts.pre-ssh-removal.') && name.endsWith('.bak.json'),
        );
        if (!hasPreSshBackup) {
          writeFileAtomic(
            join(knownHostsDir, `known-hosts.pre-ssh-removal.${ts}.bak.json`),
            rawText,
            { ownerOnly: true },
          );
        }

        const cleanedHosts: unknown[] = [];
        const quarantined: unknown[] = [];
        for (const rawEntry of rawHosts) {
          const outcome = migrateRawHostEntryForSshRemoval(rawEntry);
          if ('quarantined' in outcome) {
            quarantined.push(outcome.quarantined);
            const label =
              isPlainRecord(rawEntry) && typeof rawEntry['displayName'] === 'string'
                ? rawEntry['displayName']
                : 'unknown';
            const id =
              isPlainRecord(rawEntry) && typeof rawEntry['hostId'] === 'string'
                ? rawEntry['hostId']
                : 'unknown';
            console.warn(
              `[local-hub] Quarantined SSH-only known host "${label}" (${id}) during v5.0.0 migration (no non-SSH transport remaining).`,
            );
          } else {
            cleanedHosts.push(outcome.kept);
          }
        }

        if (quarantined.length > 0) {
          writeFileAtomic(
            join(knownHostsDir, `known-hosts.ssh-only-quarantine.${ts}.json`),
            JSON.stringify(
              {
                schemaVersion: 1,
                quarantinedAt: new Date().toISOString(),
                reason: 'ssh-stdio transport removed in v5.0.0',
                hosts: quarantined,
              },
              null,
              2,
            ) + '\n',
            { ownerOnly: true },
          );
        }

        candidateJson = { ...rawJson, hosts: cleanedHosts };
      }

      const wholeParsed = KnownHostsFileSchema.safeParse(candidateJson);
      if (wholeParsed.success) {
        const parsed = wholeParsed.data as KnownHostsFile;
        if (parsed.schemaVersion === 1) {
          this.ensureDirs();
          // 1. Atomic owner-only backup of the exact v1 file (never overwrite an existing backup)
          if (!existsSync(this.knownHostsBackupPath)) {
            writeFileAtomic(this.knownHostsBackupPath, rawText, { ownerOnly: true });
          }
          // 2. Lossless v1 -> v2 transformation preserving all pinned keys, fingerprints, and defaultMode
          const migrated = parsed.hosts.map((entry) => {
            const normalized = normalizeKnownHostEntry(entry);
            return {
              ...normalized,
              transportOrder:
                normalized.transportOrder && normalized.transportOrder.length > 0
                  ? [...normalized.transportOrder]
                  : [...DEFAULT_TRANSPORT_ORDER],
            };
          });
          // 3. Atomic save as schemaVersion: 2
          const doc: KnownHostsFile = { schemaVersion: 2, hosts: migrated };
          writeFileAtomic(this.knownHostsPath, JSON.stringify(doc, null, 2) + '\n', {
            ownerOnly: true,
          });
          return migrated;
        }
        const normalized = parsed.hosts.map((entry) => normalizeKnownHostEntry(entry));
        if (needsSshMigration) {
          const doc: KnownHostsFile = { schemaVersion: 2, hosts: normalized };
          writeFileAtomic(this.knownHostsPath, JSON.stringify(doc, null, 2) + '\n', {
            ownerOnly: true,
          });
        }
        return normalized;
      }

      // Per-entry recovery so one stale/invalid cachedCard never wipes the entire fleet registry
      if (
        isPlainRecord(candidateJson) &&
        Array.isArray((candidateJson as { hosts?: unknown }).hosts)
      ) {
        const recovered: KnownHostEntry[] = [];
        for (const item of (candidateJson as { hosts: unknown[] }).hosts) {
          const itemRes = KnownHostEntrySchema.safeParse(item);
          if (itemRes.success) {
            recovered.push(normalizeKnownHostEntry(itemRes.data as KnownHostEntry));
            continue;
          }
          if (isPlainRecord(item) && 'cachedCard' in item) {
            const { cachedCard: _omit, ...withoutCachedCard } = item;
            const strippedRes = KnownHostEntrySchema.safeParse(withoutCachedCard);
            if (strippedRes.success) {
              recovered.push(normalizeKnownHostEntry(strippedRes.data as KnownHostEntry));
            }
          }
        }
        if (needsSshMigration) {
          const persisted = isV1
            ? recovered.map((entry) => ({
                ...entry,
                transportOrder:
                  entry.transportOrder && entry.transportOrder.length > 0
                    ? [...entry.transportOrder]
                    : [...DEFAULT_TRANSPORT_ORDER],
              }))
            : recovered;
          const doc: KnownHostsFile = { schemaVersion: 2, hosts: persisted };
          writeFileAtomic(this.knownHostsPath, JSON.stringify(doc, null, 2) + '\n', {
            ownerOnly: true,
          });
          return persisted;
        }
        return recovered;
      }
      return [];
    } catch {
      return [];
    }
  }

  saveKnownHosts(hosts: readonly KnownHostEntry[]): void {
    this.ensureDirs();
    // Preserve an exact owner-only backup if upgrading an existing v1 file on disk to v2
    if (existsSync(this.knownHostsPath) && !existsSync(this.knownHostsBackupPath)) {
      try {
        const existingRaw = readFileSync(this.knownHostsPath, 'utf8');
        const existingParsed = JSON.parse(existingRaw) as { schemaVersion?: unknown };
        if (existingParsed && existingParsed.schemaVersion === 1) {
          writeFileAtomic(this.knownHostsBackupPath, existingRaw, { ownerOnly: true });
        }
      } catch {
        // ignore backup probe error on corrupt file
      }
    }
    const normalized = hosts.map((entry) => normalizeKnownHostEntry(entry));
    const doc: KnownHostsFile = { schemaVersion: 2, hosts: normalized };
    writeFileAtomic(this.knownHostsPath, JSON.stringify(doc, null, 2) + '\n', { ownerOnly: true });
  }

  upsertKnownHost(entry: KnownHostEntry): KnownHostEntry[] {
    const existing = this.loadKnownHosts().filter((h) => h.hostId !== entry.hostId);
    const next = [...existing, entry];
    this.saveKnownHosts(next);
    return next;
  }

  removeKnownHost(hostId: string): boolean {
    const existing = this.loadKnownHosts();
    const next = existing.filter((h) => h.hostId !== hostId);
    if (next.length === existing.length) return false;
    this.saveKnownHosts(next);
    return true;
  }

  updateKnownHost(
    hostId: string,
    patch: KnownHostPatch,
  ): { host: KnownHostEntry; updatedFields: string[] } {
    const validated = KnownHostPatchSchema.parse(patch);
    const allHosts = this.loadKnownHosts();
    const index = allHosts.findIndex((h) => h.hostId === hostId);
    if (index < 0) {
      throw new Error(`Unknown hostId: ${hostId}`);
    }
    const existing = allHosts[index]!;
    const updatedFields: string[] = [];

    if (
      validated.displayName !== undefined &&
      validated.displayName !== existing.displayName
    ) {
      updatedFields.push('displayName');
    }
    if (
      validated.defaultMode !== undefined &&
      validated.defaultMode !== existing.defaultMode
    ) {
      updatedFields.push('defaultMode');
    }
    if (
      validated.encryptionPublicKeyPem !== undefined &&
      validated.encryptionPublicKeyPem !== existing.encryptionPublicKeyPem
    ) {
      updatedFields.push('encryptionPublicKeyPem');
    }

    let nextTransportOrder = existing.transportOrder
      ? [...existing.transportOrder]
      : undefined;
    if (validated.transportOrder !== undefined) {
      const deduped: TransportKind[] = [];
      for (const kind of validated.transportOrder) {
        if (!deduped.includes(kind)) deduped.push(kind);
      }
      if (canonicalJson(existing.transportOrder ?? null) !== canonicalJson(deduped)) {
        updatedFields.push('transportOrder');
      }
      nextTransportOrder = deduped;
    }

    const basePrimary: KnownHostTransport = { ...existing.transport };
    const existingFallbacks = (
      existing.fallbackTransports ??
      (existing.transports ? existing.transports.slice(1) : [])
    ).map((t) => ({ ...t }));
    let nextFallbacks: KnownHostTransport[] =
      validated.fallbackTransports !== undefined
        ? validated.fallbackTransports.map((t) => ({ ...t }))
        : existingFallbacks;

    if (
      validated.fallbackTransports !== undefined &&
      canonicalJson(existingFallbacks) !== canonicalJson(nextFallbacks)
    ) {
      updatedFields.push('fallbackTransports');
    }

    const hasHttpsTransport =
      basePrimary.kind === 'https-mtls' || nextFallbacks.some((t) => t.kind === 'https-mtls');

    const applyTransportPatch = (t: KnownHostTransport, isPrimary: boolean): KnownHostTransport => {
      if (
        validated.overlayOnly !== undefined &&
        (t.kind === 'https-mtls' || (!hasHttpsTransport && isPrimary))
      ) {
        return { ...t, overlayOnly: validated.overlayOnly };
      }
      return { ...t };
    };

    const nextPrimary = applyTransportPatch(basePrimary, true);
    nextFallbacks = nextFallbacks.map((t) => applyTransportPatch(t, false));

    if (validated.overlayOnly !== undefined) {
      const prevOverlays = [existing.transport, ...(existing.transports ?? [])]
        .filter((t) => t.kind === 'https-mtls' || !hasHttpsTransport)
        .map((t) => t.overlayOnly);
      if (!prevOverlays.every((v) => v === validated.overlayOnly)) {
        updatedFields.push('overlayOnly');
      }
    }

    const candidate: KnownHostEntry = {
      ...existing,
      displayName: validated.displayName ?? existing.displayName,
      ...(validated.defaultMode !== undefined
        ? { defaultMode: validated.defaultMode }
        : existing.defaultMode !== undefined
          ? { defaultMode: existing.defaultMode }
          : {}),
      ...(validated.encryptionPublicKeyPem !== undefined
        ? { encryptionPublicKeyPem: validated.encryptionPublicKeyPem }
        : {}),
      ...(nextTransportOrder !== undefined ? { transportOrder: nextTransportOrder } : {}),
      transport: nextPrimary,
      transports: [nextPrimary, ...nextFallbacks],
      ...(nextFallbacks.length > 0 ? { fallbackTransports: nextFallbacks } : {}),
    };
    if (nextFallbacks.length === 0) {
      delete (candidate as { fallbackTransports?: unknown }).fallbackTransports;
    }

    const normalized = normalizeKnownHostEntry(candidate);
    const nextHosts = allHosts.map((h, i) => (i === index ? normalized : h));
    KnownHostsFileSchema.parse({ schemaVersion: 2, hosts: nextHosts });
    this.saveKnownHosts(nextHosts);
    return { host: normalized, updatedFields };
  }

  loadLeases(): CapabilityLease[] {
    if (!existsSync(this.leasesPath)) return [];
    try {
      const parsed = JSON.parse(readFileSync(this.leasesPath, 'utf8')) as {
        leases?: CapabilityLease[];
      };
      return Array.isArray(parsed.leases) ? parsed.leases : [];
    } catch {
      return [];
    }
  }

  saveLeases(leases: readonly CapabilityLease[]): void {
    this.ensureDirs();
    writeFileAtomic(
      this.leasesPath,
      JSON.stringify({ schemaVersion: 1, leases: [...leases] }, null, 2) + '\n',
      { ownerOnly: true },
    );
  }

  loadSessionsCache(): RemoteSessionState[] {
    if (!existsSync(this.sessionsCachePath)) return [];
    try {
      const parsed = JSON.parse(readFileSync(this.sessionsCachePath, 'utf8')) as {
        sessions?: RemoteSessionState[];
      };
      return Array.isArray(parsed.sessions) ? parsed.sessions : [];
    } catch {
      return [];
    }
  }

  saveSessionsCache(sessions: readonly RemoteSessionState[]): void {
    this.ensureDirs();
    writeFileAtomic(
      this.sessionsCachePath,
      JSON.stringify({ schemaVersion: 1, sessions: [...sessions] }, null, 2) + '\n',
      { ownerOnly: true },
    );
  }

  readEndpointDescriptor(): HubEndpointDescriptor | null {
    if (!existsSync(this.endpointPath)) return null;
    try {
      const parsed = HubEndpointDescriptorSchema.parse(
        JSON.parse(readFileSync(this.endpointPath, 'utf8')),
      );
      return parsed as HubEndpointDescriptor;
    } catch {
      return null;
    }
  }

  writeEndpointDescriptor(desc: HubEndpointDescriptor): void {
    this.ensureDirs();
    writeFileAtomic(this.endpointPath, JSON.stringify(desc, null, 2) + '\n', { ownerOnly: true });
  }

  removeEndpointDescriptor(): void {
    if (existsSync(this.endpointPath)) {
      try {
        unlinkSync(this.endpointPath);
      } catch {
        // ignore
      }
    }
  }

  loadDesktopBookmarks(): Record<string, DesktopBookmarkRecord> {
    const out = Object.create(null) as Record<string, DesktopBookmarkRecord>;
    if (!existsSync(this.desktopBookmarksPath)) return out;
    try {
      const parsed = JSON.parse(readFileSync(this.desktopBookmarksPath, 'utf8')) as {
        bookmarks?: Record<string, unknown>;
      };
      if (parsed && typeof parsed === 'object' && parsed.bookmarks && typeof parsed.bookmarks === 'object') {
        for (const [key, val] of Object.entries(parsed.bookmarks)) {
          if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
          if (!val || typeof val !== 'object' || Array.isArray(val)) continue;
          const rec = val as Record<string, unknown>;
          if (
            typeof rec['conversationId'] === 'string' &&
            typeof rec['title'] === 'string' &&
            typeof rec['createdAt'] === 'string' &&
            typeof rec['updatedAt'] === 'string'
          ) {
            out[key] = {
              key,
              conversationId: rec['conversationId'],
              title: rec['title'],
              createdAt: rec['createdAt'],
              updatedAt: rec['updatedAt'],
            };
          }
        }
      }
      return out;
    } catch {
      return out;
    }
  }

  saveDesktopBookmark(key: string, record: DesktopBookmarkRecord): void {
    if (!key || key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw new Error('Invalid bookmark key.');
    }
    const existing = this.loadDesktopBookmarks();
    existing[key] = { ...record, key };
    this.ensureDirs();
    writeFileAtomic(
      this.desktopBookmarksPath,
      JSON.stringify({ schemaVersion: 1, bookmarks: existing }, null, 2) + '\n',
      { ownerOnly: true },
    );
  }

  #syncAuditChainState(): void {
    if (this.#auditStateSynced) return;
    this.#auditStateSynced = true;
    const lines = readTailLinesFromFile(this.auditFilePath, MAX_AUDIT_TAIL_READ_BYTES);
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      try {
        const parsed = JSON.parse(lines[i]!) as Partial<AuditLogEntry>;
        if (
          typeof parsed.seq === 'number' &&
          Number.isInteger(parsed.seq) &&
          typeof parsed.entryHash === 'string' &&
          parsed.entryHash.length === 64
        ) {
          this.#lastAuditSeq = parsed.seq;
          this.#lastAuditHash = parsed.entryHash;
          break;
        }
      } catch {
        // Skip corrupt trailing/mid line safely so chain recovery never aborts
        continue;
      }
    }
  }

  appendAudit(entry: {
    readonly hostId: string;
    readonly sessionId?: string | undefined;
    readonly event: string;
    readonly effectiveMode?: AuditLogEntry['effectiveMode'];
    readonly decision?: string | undefined;
    readonly actor?: string | undefined;
    readonly details: Record<string, unknown>;
  }): AuditLogEntry {
    this.ensureDirs();
    this.#syncAuditChainState();
    this.#lastAuditSeq += 1;
    const base = {
      seq: this.#lastAuditSeq,
      timestamp: new Date().toISOString(),
      hostId: entry.hostId,
      ...(entry.sessionId !== undefined ? { sessionId: entry.sessionId } : {}),
      event: entry.event,
      ...(entry.effectiveMode !== undefined ? { effectiveMode: entry.effectiveMode } : {}),
      ...(entry.decision !== undefined ? { decision: entry.decision } : {}),
      ...(entry.actor !== undefined ? { actor: entry.actor } : {}),
      details: entry.details,
      prevHash: this.#lastAuditHash,
    };
    const entryHash = sha256Hex(canonicalJson(base));
    const full: AuditLogEntry = { ...base, entryHash };
    this.#lastAuditHash = entryHash;
    appendFileSync(this.auditFilePath, JSON.stringify(full) + '\n', { encoding: 'utf8', mode: 0o600 });
    return full;
  }

  readAuditTail(limit = 100): AuditLogEntry[] {
    const clampedLimit = Math.max(1, Math.min(2000, Math.floor(limit)));
    const lines = readTailLinesFromFile(this.auditFilePath, MAX_AUDIT_TAIL_READ_BYTES);
    const slice = lines.slice(Math.max(0, lines.length - clampedLimit));
    const out: AuditLogEntry[] = [];
    for (const line of slice) {
      try {
        out.push(JSON.parse(line) as AuditLogEntry);
      } catch {
        // skip malformed line
      }
    }
    return out;
  }
}
