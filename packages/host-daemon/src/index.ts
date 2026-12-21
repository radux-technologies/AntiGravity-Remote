import { spawn } from 'node:child_process';
import {
  createPublicKey,
  randomBytes,
  randomUUID,
  X509Certificate,
} from 'node:crypto';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { createServer as createHttpServer, type Server as HttpServer } from 'node:http';
import { createConnection, type AddressInfo } from 'node:net';
import { hostname } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  A2aV1Driver,
  AgyAcpDriver,
  AgySdkDriver,
  AhpV1Driver,
  DriverRegistry,
  isGitRepository,
  type HostDriver,
} from '@ag-remote/drivers';
import {
  AG_A2A_EXT,
  agentControlPolicyAllows,
  createPairingToken,
  DEFAULT_A2A_GRPC_PORT,
  DEFAULT_ALLOWED_DRIVERS,
  DEFAULT_HOST_DRIVER,
  deriveHostId,
  deriveSasVerificationCode,
  encodeNdjsonLine,
  encodePairingToken,
  ensureOwnerOnlyDir,
  fetchBrokerJwks,
  generateSelfSignedTlsCert,
  GOOGLE_OIDC_ISSUER,
  HostDriversConfigSchema,
  HostPolicySchema,
  HostTelemetryMetadataSchema,
  HttpsTlsModeSchema,
  InboundA2aConfigSchema,
  isProcessAlive,
  jwksToTrustedBrokerKeys,
  KnownHostsFileSchema,
  LocalAuthSessionSchema,
  NdjsonFramer,
  normalizeAgentControlPolicy,
  normalizeBrokerOrigin,
  normalizeSasDigits,
  PermissionModeSchema,
  pollBrokerAuth,
  probeIpcEndpoint,
  registerHost,
  resolveCanonicalConfigDir,
  RevocationListFileSchema,
  revokeDevice,
  serializeAgentCardJson,
  signFleetAgentCardJson,
  startBrokerAuth,
  timingSafeEqualStrings,
  verifyGoogleOidcBrokerAttestation,
  writeFileAtomic,
  type AgentControlPolicy,
  type DriverKind,
  type GoogleOidcBrokerAttestation,
  type HostConfigSnapshot,
  type HostDriversConfig,
  type HostDriversListResult,
  type HostEnrollmentPolicy,
  type HostPolicy,
  type HostTelemetryMetadata,
  type HostTransportDescriptor,
  type HttpsTlsMode,
  type HubEndpointDescriptor,
  type IdentityMatchRule,
  type InboundA2aConfig,
  type KnownHostEntry,
  type LocalAuthSession,
  type PermissionMode,
  type RemoteSessionState,
  type RevocationListFile,
  type TrustedBrokerKey,
  type TrustedPeerPolicy,
  type WorkspaceExport,
} from '@ag-remote/protocol';
import { AuditLog } from './audit-log.js';
import {
  DEFAULT_DAEMON_VERSION,
  getHostDataPaths,
  HostDaemon,
  initHostDataDir,
  loadDaemonConfig,
  loadHostIdentity,
  readHostEndpointDescriptor,
  redactDaemonConfig,
  saveDaemonConfigAtomic,
  type HostDaemonConfig,
} from './daemon.js';
import type { DaemonServiceStatus } from '@ag-remote/protocol';
import {
  computeCertFingerprintSha256,
  createHostHttpsServer,
  type HostHttpsServer,
} from './https-server.js';
import { A2aServer, buildFleetAgentCard } from './a2a-server.js';
import {
  isTailnetIp,
  OverlayWhoisVerifier,
  probeLocalOverlaySelf,
} from './overlay-whois.js';
import {
  backfillTrustedPeerOwnership,
  loadHostPolicy,
  promoteTrustedPeerToTurbo,
  revokeTrustedPeer,
  saveHostPolicy,
  upsertTrustedPeer,
} from './policy-engine.js';
import {
  getHostAttestationPath,
  HostRelayConnector,
  loadHostAttestation,
  saveHostAttestation,
  type HostRelayConfig,
} from './relay-connector.js';
import { spawnDetachedHostRestart } from './self-updater.js';
import { DaemonLogRingBuffer } from './telemetry-probes.js';
import { FirewallManager } from './firewall-manager.js';

export * from './audit-log.js';
export * from './firewall-manager.js';
export * from './policy-engine.js';
export * from './approval-queue.js';
export * from './artifacts.js';
export * from './daemon.js';
export * from './https-server.js';
export * from './session-history.js';
export * from './node-sqlite-dialect.js';
export * from './a2a-executor.js';
export * from './a2a-server.js';
export * from './overlay-whois.js';
export * from './relay-connector.js';
export * from './self-updater.js';
export * from './swarm-board-store.js';
export * from './telemetry-probes.js';

export const PACKAGE_NAME = '@ag-remote/host-daemon' as const;

export const HOST_DAEMON_AGENT_ENV_MARKERS = [
  'ANTIGRAVITY_CONVERSATION_ID',
  'ANTIGRAVITY_LS_ADDRESS',
  'ANTIGRAVITY_CSRF_TOKEN',
] as const;

export const HOST_DAEMON_PRIVILEGED_COMMANDS: ReadonlySet<string> = new Set([
  'enroll',
  'promote-peer',
  'revoke-peer',
  'allow-identity',
  'allow-identity add',
  'allow-identity remove',
  'trust-peer',
  'reconcile-peers',
  'pair-token',
  'init --force',
  'init --unrestricted-turbo',
]);

export const HOST_ENROLLMENT_INDEPENDENCE_BANNER =
  'NOTE: AntiGravity Remote host enrollment is strictly local and independent of Antigravity 2.0 App Remote Control / agy remote-control.';

export class HostDaemonHumanPrivilegeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HostDaemonHumanPrivilegeError';
  }
}

export interface AssertHostDaemonHumanPrivilegeOptions {
  readonly dataDir?: string | undefined;
  readonly agentControlPolicy?: AgentControlPolicy | undefined;
  readonly flagEnabled?: boolean | undefined;
  readonly argv?: readonly string[] | undefined;
  readonly stderr?: { write(chunk: string): unknown } | undefined;
  readonly recordAudit?: boolean | undefined;
}

export function resolveHostDaemonAgentControlPolicy(
  dataDir?: string,
  env: NodeJS.ProcessEnv = process.env,
): AgentControlPolicy {
  const dir = dataDir ? resolve(dataDir) : resolveCanonicalConfigDir(env).configDir;
  const policyPath = join(dir, 'host-policy.json');
  if (existsSync(policyPath)) {
    try {
      const raw = JSON.parse(readFileSync(policyPath, 'utf8')) as {
        agentControlPolicy?: unknown;
      };
      if (raw && typeof raw === 'object' && raw.agentControlPolicy !== undefined) {
        return normalizeAgentControlPolicy(raw.agentControlPolicy);
      }
    } catch {
      // fall through to hub-config.json / fail-closed 'standard'
    }
  }
  const hubCfgPath = join(dir, 'hub-config.json');
  if (existsSync(hubCfgPath)) {
    try {
      const raw = JSON.parse(readFileSync(hubCfgPath, 'utf8')) as {
        agentControlPolicy?: unknown;
      };
      if (raw && typeof raw === 'object' && raw.agentControlPolicy !== undefined) {
        return normalizeAgentControlPolicy(raw.agentControlPolicy);
      }
    } catch {
      // fail-closed 'standard'
    }
  }
  return 'standard';
}

/**
 * Plan 4 Direct-Execution Security Guard — blocks agent shells (`AGENT_ENV_MARKERS` set
 * or non-TTY stdin) from executing privileged host-daemon mutations unless the local
 * host owner explicitly configured `agentControlPolicy: "unrestricted"` in `host-policy.json`.
 */
export function assertHostDaemonHumanPrivilege(
  subcommand: string,
  env: NodeJS.ProcessEnv = process.env,
  isTTY: boolean = Boolean(process.stdin.isTTY),
  opts?: AssertHostDaemonHumanPrivilegeOptions,
): void {
  const normalized = subcommand.trim().toLowerCase().replace(/\s+/g, ' ');
  const isAgentBlockedInit = normalized === 'init';
  const isPrivileged =
    HOST_DAEMON_PRIVILEGED_COMMANDS.has(normalized) ||
    normalized.startsWith('allow-identity add ') ||
    normalized.startsWith('allow-identity remove ') ||
    (normalized.startsWith('init ') &&
      (normalized.includes('--force') || normalized.includes('--unrestricted-turbo')));

  if (!isPrivileged && !isAgentBlockedInit) return;

  const detectedEnv = HOST_DAEMON_AGENT_ENV_MARKERS.filter(
    (key) => typeof env[key] === 'string' && env[key]!.trim().length > 0,
  );
  const blockedByAgentEnv = detectedEnv.length > 0;
  const blockedByTty = isPrivileged && !isTTY;

  if (!blockedByAgentEnv && !blockedByTty) return;

  const activePolicy =
    opts?.agentControlPolicy ??
    (opts?.dataDir ? resolveHostDaemonAgentControlPolicy(opts.dataDir, env) : 'standard');
  if (agentControlPolicyAllows(activePolicy, 'unrestricted')) {
    return;
  }

  if (blockedByAgentEnv) {
    throw new HostDaemonHumanPrivilegeError(
      `Security refusal: host-daemon "${subcommand}" cannot run inside an agent shell (detected ${detectedEnv.join(', ')}). Run directly in your interactive terminal or set agentControlPolicy="unrestricted" on this host.`,
    );
  }
  // Allow clean non-agent fresh-install scripts to invoke bare `init` without a TTY,
  // while strictly requiring an interactive TTY for `--force` / `--unrestricted-turbo` and all other privileged commands.
  throw new HostDaemonHumanPrivilegeError(
    `Security refusal: host-daemon "${subcommand}" requires an interactive human TTY (stdin is not a TTY).`,
  );
}

function parseHostIdentityRuleSpec(raw: string): IdentityMatchRule {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error('Identity rule cannot be empty.');
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('hd:')) {
    const hd = trimmed.slice(3).trim().toLowerCase();
    if (!hd || hd.includes(' ') || !hd.includes('.')) {
      throw new Error(`Invalid domain rule "${raw}". Expected "hd:<domain>".`);
    }
    return { kind: 'hd', iss: GOOGLE_OIDC_ISSUER, hd };
  }
  if (lower.startsWith('sub:')) {
    const sub = trimmed.slice(4).trim();
    if (!sub) throw new Error(`Invalid subject rule "${raw}". Expected "sub:<subjectId>".`);
    return { kind: 'sub', iss: GOOGLE_OIDC_ISSUER, sub };
  }
  if (trimmed.includes('@')) {
    return {
      kind: 'email',
      iss: GOOGLE_OIDC_ISSUER,
      email: trimmed.toLowerCase(),
      requireVerified: true,
    };
  }
  throw new Error(
    `Invalid identity rule "${raw}". Expected an email address, "hd:<domain>", or "sub:<id>".`,
  );
}

function formatHostIdentityRuleSpec(rule: IdentityMatchRule): string {
  if (rule.kind === 'hd') return `hd:${rule.hd}`;
  if (rule.kind === 'sub') return `sub:${rule.sub}`;
  return rule.email;
}

function loadOptionalAuthSession(dataDir: string): LocalAuthSession | null {
  const authPath = join(resolve(dataDir), 'keys', 'auth-session.json');
  if (!existsSync(authPath)) return null;
  try {
    return LocalAuthSessionSchema.parse(JSON.parse(readFileSync(authPath, 'utf8'))) as LocalAuthSession;
  } catch {
    return null;
  }
}

/**
 * Auto-detects non-GUI Linux/Unix environments so `host enroll`
 * switches seamlessly to the `cli_device` code flow without requiring `--headless`.
 */
export function isHeadlessHostEnvironment(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (platform !== 'win32' && platform !== 'darwin') {
    const hasDisplay =
      typeof env['DISPLAY'] === 'string' && env['DISPLAY'].trim().length > 0;
    const hasWayland =
      typeof env['WAYLAND_DISPLAY'] === 'string' && env['WAYLAND_DISPLAY'].trim().length > 0;
    if (!hasDisplay && !hasWayland) return true;
  }
  return false;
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

function tryOpenHostBrowser(rawUrl: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return false;
  }
  const safeUrl = parsed.toString();
  try {
    if (process.platform === 'win32') {
      const child = spawn('rundll32', ['url.dll,FileProtocolHandler', safeUrl], {
        detached: true,
        stdio: 'ignore',
        windowsHide: true,
        shell: false,
      });
      child.unref();
      return true;
    }
    const opener = process.platform === 'darwin' ? 'open' : 'xdg-open';
    const child = spawn(opener, [safeUrl], {
      detached: true,
      stdio: 'ignore',
      shell: false,
    });
    child.unref();
    return true;
  } catch {
    return false;
  }
}

interface HostLoopbackCallbackHandle {
  readonly redirectUri: string;
  readonly waitForCallback: Promise<void>;
  readonly close: () => Promise<void>;
}

async function startHostLoopbackCallbackServer(): Promise<HostLoopbackCallbackHandle> {
  let resolveCallback: (() => void) | null = null;
  const waitForCallback = new Promise<void>((res) => {
    resolveCallback = res;
  });

  const server: HttpServer = createHttpServer((req, res) => {
    const reqUrl = req.url ?? '/';
    if (reqUrl.startsWith('/callback')) {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(
        '<!doctype html><html><body style="font-family:sans-serif;padding:2rem">' +
          '<h2>AntiGravity Remote Host Sign-In Complete</h2>' +
          '<p>You may close this browser tab and return to your terminal.</p></body></html>',
      );
      if (resolveCallback) {
        const done = resolveCallback;
        resolveCallback = null;
        done();
      }
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
  });

  await new Promise<void>((resolvePromise, rejectPromise) => {
    server.once('error', rejectPromise);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', rejectPromise);
      resolvePromise();
    });
  });
  const addr = server.address() as AddressInfo;
  return {
    redirectUri: `http://127.0.0.1:${addr.port}/callback`,
    waitForCallback,
    close: () =>
      new Promise<void>((res) => {
        server.closeAllConnections?.();
        server.close(() => res());
      }),
  };
}

function appendLocalRevocationFile(
  dataDir: string,
  peerHostId: string,
  reason: string,
  nowIso: string,
): void {
  const revPath = join(resolve(dataDir), 'revocations.json');
  let current: RevocationListFile = {
    schemaVersion: 1,
    updatedAt: nowIso,
    entries: [],
  };
  if (existsSync(revPath)) {
    try {
      current = RevocationListFileSchema.parse(
        JSON.parse(readFileSync(revPath, 'utf8')),
      ) as RevocationListFile;
    } catch {
      // start fresh if unreadable
    }
  }
  const exists = current.entries.some(
    (e) => e.source === 'local' && e.peerHostId === peerHostId,
  );
  const next: RevocationListFile = exists
    ? { ...current, updatedAt: nowIso }
    : {
        ...current,
        updatedAt: nowIso,
        entries: [
          ...current.entries,
          {
            peerHostId,
            revokedAt: nowIso,
            reason,
            source: 'local',
          },
        ],
      };
  writeFileAtomic(revPath, `${JSON.stringify(next, null, 2)}\n`, { ownerOnly: true });
}

export function resolveHostDaemonDataDir(
  argv: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): string {
  return resolveCanonicalConfigDir({
    argv,
    env,
    acceptLegacyDataDirAsConfig: true,
  }).configDir;
}

export function getDefaultHostDataDir(): string {
  return resolveCanonicalConfigDir({ acceptLegacyDataDirAsConfig: true }).configDir;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.resolve();
  return new Promise((res) => {
    const onAbort = (): void => {
      clearTimeout(t);
      res();
    };
    const t = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      res();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function queryLocalAttachRpc<T>(
  desc: HubEndpointDescriptor,
  method: string,
  params: Record<string, unknown> = {},
  options: { readonly headers?: Record<string, string> | undefined; readonly timeoutMs?: number | undefined } = {},
): Promise<T> {
  const timeoutMs = options.timeoutMs ?? 5_000;
  const headers = options.headers;
  const socket = createConnection(desc.pipeOrSocket);
  const framer = new NdjsonFramer();
  const helloId = `h-${randomUUID()}`;
  const reqId = `r-${randomUUID()}`;

  return new Promise<T>((resolvePromise, rejectPromise) => {
    const timer = setTimeout(() => {
      socket.destroy();
      rejectPromise(new Error(`Timed out querying local HostDaemon (${method}).`));
    }, timeoutMs);
    timer.unref();

    const fail = (err: Error) => {
      clearTimeout(timer);
      socket.destroy();
      rejectPromise(err);
    };

    socket.once('error', fail);
    socket.once('connect', () => {
      socket.write(
        encodeNdjsonLine({
          jsonrpc: '2.0',
          id: helloId,
          method: 'attach/hello',
          params: { bootToken: desc.bootToken },
        }),
      );
    });

    socket.on('data', (chunk) => {
      let frames: unknown[];
      try {
        frames = framer.push(chunk);
      } catch (err) {
        fail(err instanceof Error ? err : new Error(String(err)));
        return;
      }
      for (const raw of frames) {
        const rec = raw as Record<string, unknown>;
        if (rec['id'] === helloId) {
          if (rec['error']) {
            fail(new Error(String((rec['error'] as Record<string, unknown>)['message'] ?? 'hello error')));
            return;
          }
          socket.write(
            encodeNdjsonLine({
              jsonrpc: '2.0',
              id: reqId,
              method,
              params,
              ...(headers && Object.keys(headers).length > 0 ? { headers } : {}),
            }),
          );
        } else if (rec['id'] === reqId) {
          clearTimeout(timer);
          socket.end();
          if (rec['error']) {
            rejectPromise(
              new Error(String((rec['error'] as Record<string, unknown>)['message'] ?? 'RPC error')),
            );
          } else {
            resolvePromise(rec['result'] as T);
          }
        }
      }
    });
  });
}

async function queryLocalAttachHostTelemetry(
  desc: HubEndpointDescriptor,
): Promise<HostTelemetryMetadata> {
  const rawCard = await queryLocalAttachRpc<unknown>(
    desc,
    'GetExtendedAgentCard',
    { tenant: '' },
    { headers: { 'A2A-Extensions': AG_A2A_EXT.HOST_TELEMETRY } },
  );
  if (!rawCard || typeof rawCard !== 'object' || Array.isArray(rawCard)) {
    throw new Error('GetExtendedAgentCard returned an invalid AgentCard payload.');
  }
  const caps = (rawCard as Record<string, unknown>)['capabilities'];
  const exts =
    caps && typeof caps === 'object' && !Array.isArray(caps)
      ? (caps as Record<string, unknown>)['extensions']
      : undefined;
  if (!Array.isArray(exts)) {
    throw new Error('GetExtendedAgentCard response missing capabilities.extensions.');
  }
  for (const ext of exts) {
    if (!ext || typeof ext !== 'object' || Array.isArray(ext)) continue;
    const rec = ext as Record<string, unknown>;
    if (rec['uri'] !== AG_A2A_EXT.HOST_TELEMETRY) continue;
    const parsed = HostTelemetryMetadataSchema.safeParse(rec['params']);
    if (parsed.success) return parsed.data;
    throw new Error(`Invalid host telemetry extension payload: ${parsed.error.message}`);
  }
  throw new Error('GetExtendedAgentCard response missing host-telemetry extension.');
}

async function queryLocalAttachSessions(
  desc: HubEndpointDescriptor,
): Promise<RemoteSessionState[]> {
  const sessions: RemoteSessionState[] = [];
  let pageToken = '';
  for (let page = 0; page < 50; page += 1) {
    const resp = await queryLocalAttachRpc<{
      tasks?: ReadonlyArray<{ metadata?: Record<string, unknown> }>;
      nextPageToken?: string;
    }>(
      desc,
      'ListTasks',
      { tenant: '', contextId: '', pageToken, pageSize: 100 },
      { headers: { 'A2A-Extensions': AG_A2A_EXT.SESSION_CONTROL } },
    );
    for (const task of resp?.tasks ?? []) {
      const meta = task?.metadata?.[AG_A2A_EXT.SESSION_CONTROL];
      if (!meta || typeof meta !== 'object' || Array.isArray(meta)) continue;
      const rec = meta as Record<string, unknown>;
      const nested = rec['session'];
      if (nested && typeof nested === 'object' && !Array.isArray(nested)) {
        sessions.push(nested as unknown as RemoteSessionState);
      } else if (typeof rec['sessionId'] === 'string') {
        sessions.push(rec as unknown as RemoteSessionState);
      }
    }
    if (!resp?.nextPageToken) break;
    pageToken = resp.nextPageToken;
  }
  return sessions;
}

// ---------------------------------------------------------------------------
// Pure-Node 1-Year Self-Signed ECDSA P-256 TLS Cert Generator (`pinned-pop`)
// ---------------------------------------------------------------------------

export interface GenerateSelfSignedOverlayCertOptions {
  readonly commonName?: string | undefined;
  readonly dnsNames?: readonly string[] | undefined;
  readonly ipAddresses?: readonly string[] | undefined;
  readonly validDays?: number | undefined;
}

export interface GeneratedOverlayCert {
  readonly certPem: string;
  readonly keyPem: string;
  readonly certFingerprintSha256: string;
}

/**
 * Generates a self-signed X.509 v3 ECDSA P-256 TLS 1.3 server certificate (1-year default validity)
 * using pure `node:crypto` via `@ag-remote/protocol` with zero external tooling.
 */
export function generateSelfSignedOverlayCert(
  opts: GenerateSelfSignedOverlayCertOptions = {},
): GeneratedOverlayCert {
  const generated = generateSelfSignedTlsCert({
    commonName: opts.commonName?.trim() || hostname() || 'antigravity-remote-overlay',
    ...(opts.dnsNames !== undefined ? { dnsNames: opts.dnsNames } : {}),
    ...(opts.ipAddresses !== undefined ? { ipAddresses: opts.ipAddresses } : {}),
    ...(opts.validDays !== undefined ? { validDays: opts.validDays } : {}),
  });
  return {
    certPem: generated.certPem,
    keyPem: generated.keyPem,
    certFingerprintSha256: generated.certFingerprintSha256,
  };
}

/**
 * Ensures `<dataDir>/certs/overlay-self.{crt,key}` exists with owner-only ACLs and >= 7 days
 * remaining validity; auto-generates a fresh 1-year ECDSA P-256 self-signed cert when absent or expiring.
 */
export function ensureOverlaySelfSignedCert(
  dataDir: string,
  opts: GenerateSelfSignedOverlayCertOptions = {},
): {
  readonly certPath: string;
  readonly keyPath: string;
  readonly certPem: string;
  readonly keyPem: string;
  readonly certFingerprintSha256: string;
  readonly generated: boolean;
} {
  const certsDir = join(resolve(dataDir), 'certs');
  ensureOwnerOnlyDir(certsDir);
  const certPath = join(certsDir, 'overlay-self.crt');
  const keyPath = join(certsDir, 'overlay-self.key');

  if (existsSync(certPath) && existsSync(keyPath)) {
    try {
      const certPem = readFileSync(certPath, 'utf8');
      const keyPem = readFileSync(keyPath, 'utf8');
      const parsed = new X509Certificate(certPem);
      const validToMs = Date.parse(parsed.validTo);
      const minRemainingMs = 7 * 86_400_000;
      if (Number.isFinite(validToMs) && validToMs - Date.now() > minRemainingMs) {
        return {
          certPath,
          keyPath,
          certPem,
          keyPem,
          certFingerprintSha256: computeCertFingerprintSha256(certPem),
          generated: false,
        };
      }
    } catch {
      // Regenerate corrupt/unreadable self-signed overlay cert cleanly
    }
  }

  const fresh = generateSelfSignedOverlayCert(opts);
  writeFileAtomic(certPath, fresh.certPem, { ownerOnly: true });
  writeFileAtomic(keyPath, fresh.keyPem, { ownerOnly: true });
  return {
    certPath,
    keyPath,
    certPem: fresh.certPem,
    keyPem: fresh.keyPem,
    certFingerprintSha256: fresh.certFingerprintSha256,
    generated: true,
  };
}

// ---------------------------------------------------------------------------
// Daemon Config (<dataDir>/daemon-config.json) & CLI Argument Parser
// ---------------------------------------------------------------------------

export interface BuildHostDriverRegistryOptions {
  readonly dataDir: string;
  readonly daemonConfig?: HostDaemonConfig | null | undefined;
  readonly defaultDriverKind?: DriverKind | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly acpDriver?: HostDriver | undefined;
}

/**
 * Constructs a `DriverRegistry` from host-local `daemon-config.json`:
 * - Always registers `AgyAcpDriver` (`agy-acp`).
 * - When `daemonConfig.drivers.a2a.enabled` is true, instantiates `A2aV1Driver`.
 * - When `daemonConfig.drivers.agySdk.enabled` is true, instantiates `AgySdkDriver`.
 * - When `daemonConfig.drivers.ahp.enabled` is true, instantiates `AhpV1Driver`;
 *   otherwise `DriverRegistry` registers `Phase2StubDriver('ahp-v1.1')` with `available: false`.
 */
export function buildHostDriverRegistry(opts: BuildHostDriverRegistryOptions): DriverRegistry {
  const drivers: HostDriver[] = [opts.acpDriver ?? new AgyAcpDriver()];
  const driversCfg = opts.daemonConfig?.drivers;

  if (driversCfg?.a2a?.enabled) {
    drivers.push(
      new A2aV1Driver({
        targets: driversCfg.a2a.targets,
        ...(opts.env !== undefined ? { env: opts.env } : {}),
      }),
    );
  }

  if (driversCfg?.agySdk?.enabled) {
    drivers.push(
      new AgySdkDriver({
        ...(driversCfg.agySdk.pythonPath !== undefined
          ? { pythonPath: driversCfg.agySdk.pythonPath }
          : {}),
        profiles: driversCfg.agySdk.profiles,
        dataDir: opts.dataDir,
        ...(opts.env !== undefined ? { env: opts.env } : {}),
      }),
    );
  }

  if (driversCfg?.ahp?.enabled) {
    drivers.push(
      new AhpV1Driver({
        targets: driversCfg.ahp.targets,
        ...(opts.env !== undefined ? { env: opts.env } : {}),
      }),
    );
  }

  return new DriverRegistry({
    drivers,
    defaultDriverKind: opts.defaultDriverKind ?? DEFAULT_HOST_DRIVER,
    registerPhase2Stubs: true,
  });
}

function formatHostDriversTable(result: HostDriversListResult): string {
  const headerLines = [
    `Default Driver:  ${result.defaultDriver}`,
    `Allowed Drivers: ${result.allowedDrivers.length > 0 ? result.allowedDrivers.join(', ') : '(none)'}`,
  ];
  if (result.drivers.length === 0) {
    return `${headerLines.join('\n')}\n\nNo drivers registered.`;
  }

  const rows = result.drivers.map((d) => ({
    kind: d.kind,
    status: d.available ? 'available' : 'unavailable',
    version: d.version || '-',
    capabilities: d.capabilities.length > 0 ? d.capabilities.join(', ') : '-',
    profiles:
      d.profiles && d.profiles.length > 0
        ? d.profiles.map((p) => (p.backend ? `${p.id} (${p.backend})` : p.id)).join(', ')
        : '-',
    details: d.details?.trim() || '-',
  }));

  const wKind = Math.max('DRIVER'.length, ...rows.map((r) => r.kind.length));
  const wStatus = Math.max('STATUS'.length, ...rows.map((r) => r.status.length));
  const wVer = Math.max('VERSION'.length, ...rows.map((r) => r.version.length));
  const wCaps = Math.max('CAPABILITIES'.length, ...rows.map((r) => r.capabilities.length));
  const wProfiles = Math.max('PROFILES'.length, ...rows.map((r) => r.profiles.length));

  const tableLines = [
    `${'DRIVER'.padEnd(wKind)}  ${'STATUS'.padEnd(wStatus)}  ${'VERSION'.padEnd(wVer)}  ${'CAPABILITIES'.padEnd(wCaps)}  ${'PROFILES'.padEnd(wProfiles)}  DETAILS`,
    `${'-'.repeat(wKind)}  ${'-'.repeat(wStatus)}  ${'-'.repeat(wVer)}  ${'-'.repeat(wCaps)}  ${'-'.repeat(wProfiles)}  ${'-'.repeat(24)}`,
    ...rows.map(
      (r) =>
        `${r.kind.padEnd(wKind)}  ${r.status.padEnd(wStatus)}  ${r.version.padEnd(wVer)}  ${r.capabilities.padEnd(wCaps)}  ${r.profiles.padEnd(wProfiles)}  ${r.details}`,
    ),
  ];

  return `${headerLines.join('\n')}\n\n${tableLines.join('\n')}`;
}

const BOOLEAN_CLI_FLAGS = new Set([
  'force',
  'json',
  'help',
  'unrestricted-turbo',
  'unrestricted',
  'auto-init',
  'overlay',
  'overlay-enabled',
  'overlay-whois-auth',
  'overlay-auto-self-signed-cert',
  'permanent',
  'headless',
  'no-browser',
  'no-login',
  'no-register',
  'reauth',
  'refresh',
  'grpc-enabled',
  'rest-enabled',
  'same-owner',
  'dry-run',
]);

interface ParsedCliArgs {
  readonly command: string;
  readonly positionals: readonly string[];
  readonly flags: Map<string, string[]>;
  readonly booleans: Set<string>;
}

function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const flags = new Map<string, string[]>();
  const booleans = new Set<string>();
  const positionals: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx > 2) {
        const key = arg.slice(2, eqIdx);
        const val = arg.slice(eqIdx + 1);
        const list = flags.get(key) ?? [];
        list.push(val);
        flags.set(key, list);
      } else {
        const key = arg.slice(2);
        if (BOOLEAN_CLI_FLAGS.has(key)) {
          booleans.add(key);
          continue;
        }
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          const list = flags.get(key) ?? [];
          list.push(next);
          flags.set(key, list);
          i += 1;
        } else {
          booleans.add(key);
        }
      }
    } else {
      positionals.push(arg);
    }
  }

  const command = positionals[0] ?? 'help';
  return { command, positionals, flags, booleans };
}

function getFlag(parsed: ParsedCliArgs, name: string): string | undefined {
  const vals = parsed.flags.get(name);
  return vals && vals.length > 0 ? vals[vals.length - 1] : undefined;
}

function parseWorkspaceFlag(spec: string): WorkspaceExport {
  const eq = spec.indexOf('=');
  if (eq <= 0 || eq === spec.length - 1) {
    throw new Error(`Invalid --workspace value "${spec}". Expected format: <id>=<absolutePath>`);
  }
  const id = spec.slice(0, eq).trim();
  const rootPath = resolve(spec.slice(eq + 1).trim());
  const git = isGitRepository(rootPath);
  return {
    id,
    rootPath,
    isGitRepo: git,
    allowedIsolations: git ? ['worktree', 'folder'] : ['folder'],
    maxAllowedMode: 'bridged',
    allowTurbo: false,
    allowArtifactRead: true,
    allowContextStage: false,
  };
}

export interface RunHostDaemonCliOptions {
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly isTTY?: boolean | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly stdout?: { write(chunk: string): unknown } | undefined;
  readonly stderr?: { write(chunk: string): unknown } | undefined;
  readonly openBrowser?: ((url: string) => boolean) | undefined;
  readonly platform?: NodeJS.Platform | undefined;
}

export async function runHostDaemonCli(
  argv: readonly string[],
  opts: RunHostDaemonCliOptions = {},
): Promise<number> {
  const parsed = parseCliArgs(argv);
  const env = opts.env ?? process.env;
  const isTTY = opts.isTTY ?? Boolean(process.stdin.isTTY);
  const out = opts.stdout ?? process.stdout;
  const errOut = opts.stderr ?? process.stderr;
  const dataDir = resolveHostDaemonDataDir(argv, env);

  if (parsed.command === 'help' || parsed.booleans.has('help')) {
    out.write(
      [
        'Usage: antigravity-remote-host <command> [options]',
        '',
        'Commands:',
        '  init [--data-dir <dir>] [--name <label>] [--workspace <id=path>] [--unrestricted-turbo] [--force] [--json]',
        '  enroll [--data-dir <dir>] [--broker <url>] [--headless] [--no-browser] [--no-login] [--no-register] [--reauth] [--overlay] [--overlay-tls mtls|system-ca-pop|pinned-pop] [--allow-identity <email|hd:...>] [--auto-enroll-mode bridged|sandbox_auto] [--json]',
        '  promote-peer <peerHostId> --mode turbo --sas <code6> [--challenge <id>] [--workspaces <w1,w2|*>] [--unrestricted] [--data-dir <dir>] [--json]',
        '  revoke-peer <peerHostId> [--reason <text>] [--data-dir <dir>] [--json]',
        '  allow-identity <add|remove|list> [<email|hd:domain|sub:id>] [--data-dir <dir>] [--json]',
        '  trust-peer [--data-dir <dir>] [--peer-id <id>] --label <name> --pubkey-file <path> [--mode bridged|sandbox_auto|turbo] [--workspaces *] [--same-owner] [--json]',
        '  reconcile-peers [--peer <hostId>] --same-owner [--dry-run] [--data-dir <dir>] [--json]',
        '  serve [--data-dir <dir>] [--https-host <ip>] [--https-port <port>] [--https-advertise-host <host>] [--grpc-enabled[=true|false]] [--grpc-port <port>] [--rest-enabled[=true|false]] [--tls-cert <pem>] [--tls-key <pem>] [--tls-ca <pem>] [--overlay-enabled] [--overlay-bind-ip <ip>] [--overlay-tls-mode mtls|system-ca-pop|pinned-pop] [--overlay-whois-auth] [--overlay-auto-self-signed-cert]',
        '  pair-token [--data-dir <dir>] [--endpoint <url>] [--ttl <sec>]',
        '  status [--data-dir <dir>] [--json]',
        '  drivers [--data-dir <dir>] [--json]',
        '  a2a-card [--data-dir <dir>] [--origin <https://host:port>] [--json]',
        '',
      ].join('\n'),
    );
    return 0;
  }

  // Enforce human privilege boundary on all trust/enrollment/step-up/revocation/init mutations
  const subArg = (parsed.positionals[1] ?? '').trim().toLowerCase();
  let privilegeKey: string;
  if (
    parsed.command === 'allow-identity' &&
    (subArg === 'add' || subArg === 'remove' || subArg === 'list')
  ) {
    privilegeKey = `allow-identity ${subArg}`;
  } else if (
    parsed.command === 'init' ||
    (parsed.command === 'serve' && parsed.booleans.has('auto-init'))
  ) {
    const initDangerFlags: string[] = [];
    if (parsed.booleans.has('unrestricted-turbo')) initDangerFlags.push('--unrestricted-turbo');
    if (parsed.booleans.has('force')) initDangerFlags.push('--force');
    privilegeKey = initDangerFlags.length > 0 ? `init ${initDangerFlags.join(' ')}` : parsed.command;
  } else {
    privilegeKey = parsed.command;
  }
  assertHostDaemonHumanPrivilege(privilegeKey, env, isTTY, { dataDir });

  if (parsed.command === 'enroll') {
    const paths = getHostDataPaths(dataDir);
    if (!existsSync(paths.identityPath) || !existsSync(paths.policyPath)) {
      throw new Error(
        `Host is not initialized in "${dataDir}". Run "antigravity-remote host init" before "enroll".`,
      );
    }
    const identity = loadHostIdentity(dataDir);
    const currentPolicy = loadHostPolicy(paths.policyPath);
    const existingDaemonCfg = loadDaemonConfig(dataDir) ?? {};
    const existingHostAttestation = loadHostAttestation(dataDir);

    const enableOverlay =
      parsed.booleans.has('overlay') ||
      parsed.booleans.has('overlay-enabled') ||
      getFlag(parsed, 'overlay-tls') !== undefined;
    const rawOverlayTls = getFlag(parsed, 'overlay-tls') ?? getFlag(parsed, 'overlay-tls-mode');
    const overlayTlsMode: HttpsTlsMode | undefined =
      rawOverlayTls !== undefined ? HttpsTlsModeSchema.parse(rawOverlayTls) : undefined;

    const rawAutoMode =
      getFlag(parsed, 'auto-enroll-mode') ?? currentPolicy.enrollment?.autoEnrollMaxMode ?? 'sandbox_auto';
    if (rawAutoMode !== 'bridged' && rawAutoMode !== 'sandbox_auto') {
      throw new Error(
        `Invalid --auto-enroll-mode "${rawAutoMode}": auto-enrollment is structurally capped at "bridged" or "sandbox_auto" (NEVER "turbo").`,
      );
    }

    const allowSpecs = (parsed.flags.get('allow-identity') ?? [])
      .flatMap((v) => v.split(','))
      .map((s) => s.trim())
      .filter(Boolean);
    const mergedRules: IdentityMatchRule[] = [...(currentPolicy.enrollment?.allowedIdentities ?? [])];
    for (const spec of allowSpecs) {
      const rule = parseHostIdentityRuleSpec(spec);
      const formatted = formatHostIdentityRuleSpec(rule).toLowerCase();
      if (!mergedRules.some((r) => formatHostIdentityRuleSpec(r).toLowerCase() === formatted)) {
        mergedRules.push(rule);
      }
    }

    const explicitBroker = getFlag(parsed, 'broker')?.trim();
    // Only borrow brokerUrl (never Local Hub's mismatched attestation) when neither --broker,
    // --overlay, nor daemon-config.json -> relay.brokerUrl was configured.
    const fallbackAuthSession =
      !explicitBroker && !enableOverlay && !existingDaemonCfg.relay?.brokerUrl
        ? loadOptionalAuthSession(dataDir)
        : null;
    const rawBroker =
      explicitBroker ||
      existingDaemonCfg.relay?.brokerUrl ||
      fallbackAuthSession?.brokerUrl;
    const brokerOrigin = rawBroker ? normalizeBrokerOrigin(rawBroker) : undefined;

    const trustedBrokers: TrustedBrokerKey[] = [...(currentPolicy.enrollment?.trustedBrokers ?? [])];
    const mergeBrokers = (keys: readonly TrustedBrokerKey[]) => {
      for (const k of keys) {
        const normalizedUrl = normalizeBrokerOrigin(k.brokerUrl);
        if (
          !trustedBrokers.some(
            (t) => normalizeBrokerOrigin(t.brokerUrl) === normalizedUrl && t.keyId === k.keyId,
          )
        ) {
          trustedBrokers.push({
            brokerUrl: normalizedUrl,
            keyId: k.keyId,
            publicKeyPem: k.publicKeyPem,
          });
        }
      }
    };

    const reauth = parsed.booleans.has('reauth');
    const noLogin = parsed.booleans.has('no-login');
    let hostAttestation: GoogleOidcBrokerAttestation | null = null;
    let attestationSource: 'reused' | 'oauth' | 'none' = 'none';

    if (brokerOrigin && !reauth && existingHostAttestation) {
      const expMs = Date.parse(existingHostAttestation.expiresAt);
      const structuralMatch =
        existingHostAttestation.deviceHostId === identity.hostId &&
        spkiPublicKeysEqual(existingHostAttestation.devicePublicKeyPem, identity.publicKeyPem) &&
        normalizeBrokerOrigin(existingHostAttestation.brokerUrl) === brokerOrigin &&
        Number.isFinite(expMs) &&
        expMs > Date.now();

      if (structuralMatch) {
        const hasBrokerKey = trustedBrokers.some(
          (t) =>
            normalizeBrokerOrigin(t.brokerUrl) === brokerOrigin &&
            t.keyId === existingHostAttestation.brokerKeyId,
        );
        if (!hasBrokerKey) {
          try {
            const jwks = await fetchBrokerJwks(brokerOrigin, { fetchImpl: opts.fetchImpl });
            mergeBrokers(jwksToTrustedBrokerKeys(jwks));
          } catch {
            // Best-effort JWKS lookup before cryptographic verification
          }
        }
        const verifyExisting = verifyGoogleOidcBrokerAttestation(
          existingHostAttestation,
          trustedBrokers,
        );
        if (verifyExisting.valid) {
          hostAttestation = existingHostAttestation;
          attestationSource = 'reused';
        }
      }
    }

    if (brokerOrigin && !hostAttestation && !noLogin) {
      const useDeviceFlow =
        parsed.booleans.has('headless') ||
        parsed.booleans.has('no-browser') ||
        isHeadlessHostEnvironment(env, opts.platform ?? process.platform);
      const flowKind = useDeviceFlow ? 'cli_device' : 'desktop_pkce';
      const promptOut = parsed.booleans.has('json') ? errOut : out;

      let loopback: HostLoopbackCallbackHandle | null = null;
      try {
        if (flowKind === 'desktop_pkce') {
          try {
            loopback = await startHostLoopbackCallbackServer();
          } catch {
            loopback = null;
          }
        }

        const startRes = await startBrokerAuth({
          brokerUrl: brokerOrigin,
          flowKind,
          identity,
          ...(loopback ? { loopbackRedirectUri: loopback.redirectUri } : {}),
          fetchImpl: opts.fetchImpl,
        });

        if (flowKind === 'cli_device' || startRes.userCode) {
          const urlToOpen = startRes.verificationUri ?? startRes.authUrl;
          promptOut.write(
            `\nAuthenticate AntiGravity Remote Host "${identity.displayName}" (${identity.hostId}):\n` +
              `  Open this URL in any browser: ${urlToOpen}\n` +
              (startRes.userCode ? `  Enter code: ${startRes.userCode}\n` : '') +
              (startRes.verificationUriComplete
                ? `  Direct link: ${startRes.verificationUriComplete}\n`
                : '') +
              `  Expires: ${startRes.expiresAt}\n\nWaiting for sign-in...\n`,
          );
        } else {
          const browserOpener = opts.openBrowser ?? tryOpenHostBrowser;
          const opened = browserOpener(startRes.authUrl);
          promptOut.write(
            opened
              ? `Opened browser for Google sign-in for host "${identity.displayName}" (${identity.hostId}).\n` +
                  `If it did not open, visit:\n  ${startRes.authUrl}\nWaiting for sign-in...\n`
              : `Open this URL in any browser: ${startRes.authUrl}\nWaiting for sign-in...\n`,
          );
        }

        const pollIntervalMs = Math.max(
          20,
          Math.round((startRes.pollIntervalSec ?? (flowKind === 'cli_device' ? 3 : 2)) * 1000),
        );
        const parsedExpiresMs = Date.parse(startRes.expiresAt);
        const deadlineMs = Number.isFinite(parsedExpiresMs)
          ? parsedExpiresMs
          : Date.now() + 5 * 60_000;

        let completedAttestation: GoogleOidcBrokerAttestation | null = null;
        let completedTrustedBrokers: readonly TrustedBrokerKey[] = [];
        let callbackConsumed = false;

        while (!completedAttestation) {
          if (Date.now() > deadlineMs) {
            throw new Error('Host enrollment sign-in timed out before completion.');
          }
          if (loopback && !callbackConsumed) {
            const sleepAbort = new AbortController();
            try {
              const outcome = await Promise.race([
                sleep(pollIntervalMs, sleepAbort.signal).then(() => 'timeout' as const),
                loopback.waitForCallback.then(() => 'callback' as const),
              ]);
              if (outcome === 'callback') {
                callbackConsumed = true;
              }
            } finally {
              sleepAbort.abort();
            }
          } else {
            await sleep(pollIntervalMs);
          }

          const pollRes = await pollBrokerAuth({
            brokerUrl: brokerOrigin,
            sessionId: startRes.sessionId,
            identity,
            fetchImpl: opts.fetchImpl,
          });
          if (pollRes.status === 'completed') {
            completedAttestation = pollRes.attestation;
            completedTrustedBrokers = pollRes.trustedBrokers;
            break;
          }
          if (pollRes.expiresAt) {
            const updatedExpMs = Date.parse(pollRes.expiresAt);
            if (Number.isFinite(updatedExpMs) && Date.now() > updatedExpMs) {
              throw new Error('Host enrollment sign-in expired before completion.');
            }
          }
        }

        const verifyCompleted = verifyGoogleOidcBrokerAttestation(
          completedAttestation,
          completedTrustedBrokers,
        );
        if (!verifyCompleted.valid) {
          throw new Error(
            `Broker returned an invalid host attestation: ${verifyCompleted.reason}`,
          );
        }

        saveHostAttestation(dataDir, completedAttestation);
        mergeBrokers(completedTrustedBrokers);
        hostAttestation = completedAttestation;
        attestationSource = 'oauth';
      } finally {
        if (loopback) await loopback.close();
      }
    }

    if (
      brokerOrigin &&
      !trustedBrokers.some((t) => normalizeBrokerOrigin(t.brokerUrl) === brokerOrigin)
    ) {
      try {
        const jwks = await fetchBrokerJwks(brokerOrigin, { fetchImpl: opts.fetchImpl });
        mergeBrokers(jwksToTrustedBrokerKeys(jwks));
      } catch {
        // Broker JWKS fetch is best-effort during offline enrollment configuration
      }
    }

    const ownerIdentity = hostAttestation?.principal ?? currentPolicy.enrollment?.ownerIdentity;
    const nextEnrollment: HostEnrollmentPolicy = {
      enabled: true,
      ...(ownerIdentity !== undefined ? { ownerIdentity } : {}),
      allowedIdentities: mergedRules,
      autoEnrollMaxMode: rawAutoMode,
      turboRequiresStepUp: true,
      trustedBrokers,
      ...(enableOverlay || currentPolicy.enrollment?.allowOverlayWhois
        ? { allowOverlayWhois: true }
        : {}),
    };
    saveHostPolicy(paths.policyPath, {
      ...currentPolicy,
      enrollment: nextEnrollment,
    });

    const hasFleetCa = existsSync(join(paths.root, 'certs', 'ca.crt'));
    const nextDaemonCfg: HostDaemonConfig = {
      ...existingDaemonCfg,
      ...(brokerOrigin !== undefined
        ? {
            relay: {
              ...(existingDaemonCfg.relay ?? {}),
              enabled: true,
              brokerUrl: brokerOrigin,
            },
          }
        : {}),
      ...(enableOverlay
        ? {
            overlayEnabled: true,
            overlayWhoisAuth: true,
            ...(overlayTlsMode !== undefined
              ? { overlayTlsMode }
              : existingDaemonCfg.overlayTlsMode !== undefined
                ? { overlayTlsMode: existingDaemonCfg.overlayTlsMode }
                : { overlayTlsMode: hasFleetCa ? 'mtls' : 'pinned-pop' }),
            ...(!hasFleetCa ? { overlayAutoSelfSignedCert: true } : {}),
          }
        : {}),
    };
    writeFileAtomic(paths.daemonConfigPath, `${JSON.stringify(nextDaemonCfg, null, 2)}\n`, {
      ownerOnly: true,
    });

    let brokerRegistered = false;
    let relayEndpoint: string | undefined;
    let registrationWarning: string | undefined;
    if (brokerOrigin && hostAttestation && !parsed.booleans.has('no-register')) {
      try {
        const reg = await registerHost({
          brokerUrl: brokerOrigin,
          identity,
          attestation: hostAttestation,
          displayName: identity.displayName,
          ...(identity.encryptionPublicKeyPem
            ? { encryptionPublicKeyPem: identity.encryptionPublicKeyPem }
            : {}),
          allowedIdentities: mergedRules,
          transports: nextDaemonCfg.transports,
          autoEnrollMaxMode: rawAutoMode,
          fetchImpl: opts.fetchImpl,
        });
        brokerRegistered = reg.registered;
        relayEndpoint = reg.relayEndpoint;
      } catch (err) {
        registrationWarning = err instanceof Error ? err.message : String(err);
      }
    }

    const hostAttestationPath = hostAttestation ? getHostAttestationPath(dataDir) : null;
    const summary = {
      enrolled: true,
      banner: HOST_ENROLLMENT_INDEPENDENCE_BANNER,
      hostId: identity.hostId,
      displayName: identity.displayName,
      policyPath: paths.policyPath,
      daemonConfigPath: paths.daemonConfigPath,
      hostAttestationPath,
      hostAttested: hostAttestation !== null,
      attestationSource,
      ...(ownerIdentity?.email !== undefined ? { ownerEmail: ownerIdentity.email } : {}),
      brokerUrl: brokerOrigin ?? null,
      brokerRegistered,
      ...(relayEndpoint !== undefined ? { relayEndpoint } : {}),
      overlayEnabled: nextDaemonCfg.overlayEnabled === true,
      overlayTlsMode: nextDaemonCfg.overlayTlsMode ?? null,
      autoEnrollMaxMode: rawAutoMode,
      turboRequiresStepUp: true,
      allowedIdentities: mergedRules.map(formatHostIdentityRuleSpec),
      ...(registrationWarning !== undefined ? { warning: registrationWarning } : {}),
    };

    if (parsed.booleans.has('json')) {
      out.write(`${JSON.stringify(summary, null, 2)}\n`);
    } else {
      out.write(
        `${HOST_ENROLLMENT_INDEPENDENCE_BANNER}\n` +
          `Enrolled AntiGravity Remote Host "${identity.displayName}" (${identity.hostId})\n` +
          `  autoEnrollMaxMode: ${rawAutoMode} (turboRequiresStepUp: true)\n` +
          `  broker:            ${brokerOrigin ?? 'not configured'}${brokerRegistered ? ' (registered)' : ''}\n` +
          `  hostAttestation:   ${
            hostAttestation
              ? `${hostAttestationPath} (${attestationSource}, owner=${hostAttestation.principal.email ?? hostAttestation.principal.sub})`
              : 'not present'
          }\n` +
          `  overlay:           ${nextDaemonCfg.overlayEnabled ? `enabled (${nextDaemonCfg.overlayTlsMode ?? 'auto'})` : 'disabled'}\n` +
          `  allowedIdentities: ${summary.allowedIdentities.length > 0 ? summary.allowedIdentities.join(', ') : '(owner only)'}\n` +
          (registrationWarning ? `  warning:           ${registrationWarning}\n` : ''),
      );
    }
    return 0;
  }

  if (parsed.command === 'promote-peer') {
    const paths = getHostDataPaths(dataDir);
    if (!existsSync(paths.identityPath) || !existsSync(paths.policyPath)) {
      throw new Error(
        `Host is not initialized in "${dataDir}". Run "init" before "promote-peer".`,
      );
    }
    const peerHostId = (parsed.positionals[1] ?? getFlag(parsed, 'peer-id') ?? '').trim();
    if (!peerHostId) {
      throw new Error(
        'Usage: antigravity-remote host promote-peer <peerHostId> --mode turbo --sas <6-digit-code> [--workspaces <w1,w2|*>] [--unrestricted]',
      );
    }
    const rawMode = (getFlag(parsed, 'mode') ?? 'turbo').trim();
    if (rawMode !== 'turbo') {
      throw new Error(`promote-peer only supports --mode turbo (received "${rawMode}").`);
    }
    const rawSas = getFlag(parsed, 'sas')?.trim();
    if (!rawSas) {
      throw new Error(
        'Missing --sas <6-digit-code>. Verify the 6-digit SAS displayed on the requesting device and pass --sas <code6>.',
      );
    }
    const normalizedInputSas = normalizeSasDigits(rawSas);
    const challengeId = getFlag(parsed, 'challenge')?.trim();
    const identity = loadHostIdentity(dataDir);
    const currentPolicy = loadHostPolicy(paths.policyPath);
    const peer = currentPolicy.trustedPeers.find((p) => p.peerHostId === peerHostId);
    if (!peer) {
      throw new Error(`Cannot promote unknown peer "${peerHostId}". Pair or enroll the peer first.`);
    }
    if (peer.revoked) {
      throw new Error(`PEER_REVOKED: cannot promote revoked peer "${peerHostId}".`);
    }

    const rawWorkspaces = parsed.flags.get('workspaces') ?? [];
    const allowedWorkspaces =
      rawWorkspaces.length > 0
        ? [
            ...new Set(
              rawWorkspaces
                .flatMap((v) => v.split(','))
                .map((s) => s.trim())
                .filter(Boolean),
            ),
          ]
        : undefined;

    let promotedAt: string;
    let sasFingerprint: string;
    let sasFormatted: string | undefined;

    if (challengeId) {
      const desc = readHostEndpointDescriptor(dataDir);
      if (!desc || !isProcessAlive(desc.pid)) {
        throw new Error(
          `Cannot confirm interactive challenge "${challengeId}": local HostDaemon is not running.`,
        );
      }
      const rpcRes = await queryLocalAttachRpc<{
        promoted: true;
        peerHostId: string;
        maxAllowedMode: 'turbo';
        turboPromotedAt: string;
        turboSasFingerprint: string;
      }>(
        desc,
        'ag.host/confirmTurboStepUp',
        {
          challengeId,
          peerHostId,
          sasDigits: normalizedInputSas,
          confirmTurbo: true,
          actor: 'human_cli',
        },
        { headers: { 'A2A-Extensions': AG_A2A_EXT.FLEET_ADMIN } },
      );
      promotedAt = rpcRes.turboPromotedAt;
      sasFingerprint = rpcRes.turboSasFingerprint;
    } else {
      const expectedSas = deriveSasVerificationCode(
        identity.hostId,
        identity.publicKeyPem,
        peer.peerHostId,
        peer.publicKeyPem,
      );
      if (!timingSafeEqualStrings(normalizedInputSas, expectedSas.digits)) {
        throw new Error(
          'SAS verification failed: provided 6-digit --sas code does not match the deterministic peer SAS.',
        );
      }
      const promoted = promoteTrustedPeerToTurbo(paths.policyPath, peerHostId, {
        promotedBy: 'human_cli',
        sasFingerprint: expectedSas.fingerprint,
        ...(allowedWorkspaces ? { allowedWorkspaces } : {}),
      });
      promotedAt = promoted.peer.turboPromotedAt ?? new Date().toISOString();
      sasFingerprint = expectedSas.fingerprint;
      sasFormatted = expectedSas.formatted;
    }

    const summary = {
      promoted: true,
      peerHostId,
      maxAllowedMode: 'turbo' as const,
      unrestrictedRequested: parsed.booleans.has('unrestricted'),
      turboPromotedAt: promotedAt,
      turboSasFingerprint: sasFingerprint,
      ...(sasFormatted !== undefined ? { sas: sasFormatted } : {}),
      policyPath: paths.policyPath,
    };

    if (parsed.booleans.has('json')) {
      out.write(`${JSON.stringify(summary, null, 2)}\n`);
    } else {
      out.write(
        `Promoted peer "${peer.label}" (${peerHostId}) to turbo (SAS verified, promotedAt=${promotedAt}).\n`,
      );
    }
    return 0;
  }

  if (parsed.command === 'revoke-peer') {
    const paths = getHostDataPaths(dataDir);
    if (!existsSync(paths.policyPath)) {
      throw new Error(
        `Host policy not found at "${paths.policyPath}". Run "init" before "revoke-peer".`,
      );
    }
    const peerHostId = (parsed.positionals[1] ?? getFlag(parsed, 'peer-id') ?? '').trim();
    if (!peerHostId) {
      throw new Error('Usage: antigravity-remote host revoke-peer <peerHostId> [--reason <text>]');
    }
    const reason = getFlag(parsed, 'reason')?.trim() || 'revoked by host owner';
    const nowIso = new Date().toISOString();

    const revRes = revokeTrustedPeer(paths.policyPath, peerHostId, reason, nowIso);
    appendLocalRevocationFile(dataDir, peerHostId, reason, nowIso);

    // Notify live running local HostDaemon over attach IPC so in-memory policyEngine
    // updates immediately and active LAN/Overlay HTTPS/SSE sockets sever without restart.
    let daemonNotified = false;
    let daemonWarning: string | undefined;
    const desc = readHostEndpointDescriptor(dataDir);
    if (desc && isProcessAlive(desc.pid)) {
      const reachable = await probeIpcEndpoint(desc.pipeOrSocket, 800);
      if (reachable) {
        try {
          await queryLocalAttachRpc<{ revoked: boolean; peerHostId: string }>(
            desc,
            'ag.host/revokePeer',
            { peerHostId, reason },
            { headers: { 'A2A-Extensions': AG_A2A_EXT.FLEET_ADMIN } },
          );
          daemonNotified = true;
        } catch (err) {
          daemonWarning = err instanceof Error ? err.message : String(err);
        }
      }
    }

    let brokerRevoked = false;
    let disconnectedSockets: number | undefined;
    let brokerWarning: string | undefined;
    const hostAttestation = loadHostAttestation(dataDir);
    const daemonCfg = loadDaemonConfig(dataDir);
    const brokerUrl =
      getFlag(parsed, 'broker')?.trim() ||
      hostAttestation?.brokerUrl ||
      daemonCfg?.relay?.brokerUrl;
    if (hostAttestation && brokerUrl && existsSync(paths.identityPath)) {
      try {
        const identity = loadHostIdentity(dataDir);
        if (hostAttestation.deviceHostId === identity.hostId) {
          const brokerRes = await revokeDevice({
            brokerUrl: normalizeBrokerOrigin(brokerUrl),
            identity,
            attestation: hostAttestation,
            deviceHostId: peerHostId,
            reason,
            fetchImpl: opts.fetchImpl,
          });
          brokerRevoked = brokerRes.revoked;
          disconnectedSockets = brokerRes.disconnectedSockets;
        }
      } catch (err) {
        brokerWarning = err instanceof Error ? err.message : String(err);
      }
    }

    const warnings = [daemonWarning, brokerWarning].filter((w): w is string => Boolean(w));
    const summary = {
      revoked: true,
      peerFoundInPolicy: revRes.revoked,
      peerHostId,
      revokedAt: nowIso,
      reason,
      daemonNotified,
      brokerRevoked,
      ...(disconnectedSockets !== undefined ? { disconnectedSockets } : {}),
      ...(warnings.length > 0 ? { warning: warnings.join('; ') } : {}),
      policyPath: paths.policyPath,
    };

    if (parsed.booleans.has('json')) {
      out.write(`${JSON.stringify(summary, null, 2)}\n`);
    } else {
      out.write(
        `Revoked peer ${peerHostId} (policyUpdated=${String(revRes.revoked)}, revocationsFileUpdated=true, daemonNotified=${String(daemonNotified)}, brokerRevoked=${String(brokerRevoked)}).\n` +
          (warnings.length > 0 ? `  warning: ${warnings.join('; ')}\n` : ''),
      );
    }
    return 0;
  }

  if (parsed.command === 'allow-identity') {
    const paths = getHostDataPaths(dataDir);
    if (!existsSync(paths.policyPath)) {
      throw new Error(
        `Host policy not found at "${paths.policyPath}". Run "init" before "allow-identity".`,
      );
    }
    const action = (parsed.positionals[1] ?? 'list').trim().toLowerCase();
    const specArg = parsed.positionals[2]?.trim();
    const currentPolicy = loadHostPolicy(paths.policyPath);
    const existingRules = [...(currentPolicy.enrollment?.allowedIdentities ?? [])];

    if (action === 'list') {
      const items = existingRules.map(formatHostIdentityRuleSpec);
      const outObj = {
        hostId: currentPolicy.hostId,
        ownerIdentity: currentPolicy.enrollment?.ownerIdentity ?? null,
        allowedIdentities: items,
      };
      if (parsed.booleans.has('json')) {
        out.write(`${JSON.stringify(outObj, null, 2)}\n`);
      } else {
        out.write(
          `Allowed identities for host ${currentPolicy.hostId}:\n` +
            `  owner:   ${currentPolicy.enrollment?.ownerIdentity?.email ?? currentPolicy.enrollment?.ownerIdentity?.sub ?? '(none)'}\n` +
            (items.length === 0
              ? '  extra:   (none — single-owner default)\n'
              : items.map((i) => `  - ${i}\n`).join('')),
        );
      }
      return 0;
    }

    if (action !== 'add' && action !== 'remove') {
      throw new Error(
        'Usage: antigravity-remote host allow-identity <add|remove|list> [<email|hd:domain|sub:id>]',
      );
    }
    if (!specArg) {
      throw new Error(
        `Usage: antigravity-remote host allow-identity ${action} <email|hd:domain|sub:id>`,
      );
    }

    const parsedRule = parseHostIdentityRuleSpec(specArg);
    const formattedKey = formatHostIdentityRuleSpec(parsedRule).toLowerCase();
    let nextRules: IdentityMatchRule[];
    if (action === 'add') {
      nextRules = existingRules.some((r) => formatHostIdentityRuleSpec(r).toLowerCase() === formattedKey)
        ? existingRules
        : [...existingRules, parsedRule];
    } else {
      nextRules = existingRules.filter(
        (r) => formatHostIdentityRuleSpec(r).toLowerCase() !== formattedKey,
      );
    }

    const prevEnrollment = currentPolicy.enrollment;
    const nextEnrollment: HostEnrollmentPolicy = {
      enabled: prevEnrollment?.enabled ?? false,
      ...(prevEnrollment?.ownerIdentity !== undefined
        ? { ownerIdentity: prevEnrollment.ownerIdentity }
        : {}),
      allowedIdentities: nextRules,
      autoEnrollMaxMode: prevEnrollment?.autoEnrollMaxMode ?? 'sandbox_auto',
      turboRequiresStepUp: true,
      trustedBrokers: prevEnrollment?.trustedBrokers ?? [],
      ...(prevEnrollment?.allowOverlayWhois !== undefined
        ? { allowOverlayWhois: prevEnrollment.allowOverlayWhois }
        : {}),
    };
    saveHostPolicy(paths.policyPath, {
      ...currentPolicy,
      enrollment: nextEnrollment,
    });

    const summary = {
      action,
      identity: formatHostIdentityRuleSpec(parsedRule),
      allowedIdentities: nextRules.map(formatHostIdentityRuleSpec),
      policyPath: paths.policyPath,
    };
    if (parsed.booleans.has('json')) {
      out.write(`${JSON.stringify(summary, null, 2)}\n`);
    } else {
      out.write(
        `${action === 'add' ? 'Added' : 'Removed'} allowed identity "${summary.identity}" (total=${summary.allowedIdentities.length}).\n`,
      );
    }
    return 0;
  }

  if (parsed.command === 'init') {
    const wsFlags = parsed.flags.get('workspace') ?? [];
    const workspaces = wsFlags.map(parseWorkspaceFlag);
    const unrestrictedTurbo = parsed.booleans.has('unrestricted-turbo');
    const { identity, policy, paths } = initHostDataDir(dataDir, {
      displayName: getFlag(parsed, 'name'),
      workspaces,
      force: parsed.booleans.has('force'),
      unrestrictedTurbo,
    });

    const summary = {
      hostId: identity.hostId,
      displayName: identity.displayName,
      dataDir: paths.root,
      policyPath: paths.policyPath,
      maxAllowedMode: policy.maxAllowedMode,
      allowTurbo: policy.allowTurbo,
      unrestrictedTurbo: policy.unrestrictedTurbo === true,
      allowArbitraryCwd: policy.allowArbitraryCwd === true,
      defaultMode: policy.defaultMode ?? 'bridged',
      workspaces: policy.workspaces.map((w) => ({ id: w.id, rootPath: w.rootPath, isGitRepo: w.isGitRepo })),
    };

    if (parsed.booleans.has('json')) {
      out.write(`${JSON.stringify(summary, null, 2)}\n`);
    } else {
      out.write(
        `Initialized AntiGravity Remote Host\n` +
          `  hostId:            ${summary.hostId}\n` +
          `  displayName:       ${summary.displayName}\n` +
          `  dataDir:           ${summary.dataDir}\n` +
          `  policyPath:        ${summary.policyPath}\n` +
          `  maxAllowedMode:    ${summary.maxAllowedMode} (allowTurbo: ${String(summary.allowTurbo)}, unrestrictedTurbo: ${String(summary.unrestrictedTurbo)})\n`,
      );
    }
    return 0;
  }

  if (parsed.command === 'trust-peer') {
    const paths = getHostDataPaths(dataDir);
    if (!existsSync(paths.policyPath)) {
      throw new Error(
        `Host policy not found at "${paths.policyPath}". Run "init" before "trust-peer".`,
      );
    }

    const pubkeyFile = getFlag(parsed, 'pubkey-file');
    const pubkeyInline = getFlag(parsed, 'pubkey');
    if (!pubkeyFile && !pubkeyInline) {
      throw new Error('trust-peer requires --pubkey-file <path> (or --pubkey <pem>).');
    }
    const publicKeyPem = (
      pubkeyFile ? readFileSync(resolve(pubkeyFile), 'utf8') : pubkeyInline!
    ).trim();
    const derivedPeerId = deriveHostId(publicKeyPem);
    const explicitPeerId = getFlag(parsed, 'peer-id')?.trim();
    if (explicitPeerId && explicitPeerId !== derivedPeerId) {
      throw new Error(
        `--peer-id "${explicitPeerId}" does not match derived hostId "${derivedPeerId}" for the provided public key.`,
      );
    }
    const peerHostId = explicitPeerId || derivedPeerId;
    const label = getFlag(parsed, 'label')?.trim() || peerHostId;

    const currentPolicy = loadHostPolicy(paths.policyPath);
    const rawMode = getFlag(parsed, 'mode') ?? currentPolicy.defaultMode ?? 'bridged';
    const maxAllowedMode: PermissionMode = PermissionModeSchema.parse(rawMode);

    const rawWorkspaces = parsed.flags.get('workspaces') ?? [];
    let allowedWorkspaces: string[];
    if (rawWorkspaces.length > 0) {
      allowedWorkspaces = [
        ...new Set(
          rawWorkspaces
            .flatMap((v) => v.split(','))
            .map((s) => s.trim())
            .filter(Boolean),
        ),
      ];
    } else if (currentPolicy.unrestrictedTurbo || currentPolicy.allowArbitraryCwd) {
      allowedWorkspaces = ['*'];
    } else if (currentPolicy.workspaces.length > 0) {
      allowedWorkspaces = currentPolicy.workspaces.map((w) => w.id);
    } else {
      allowedWorkspaces = ['*'];
    }

    const sameOwner = parsed.booleans.has('same-owner') || getFlag(parsed, 'same-owner')?.toLowerCase() === 'true';
    const peerEntry: TrustedPeerPolicy = {
      peerHostId,
      label,
      publicKeyPem,
      maxAllowedMode,
      allowedWorkspaces,
      revoked: false,
      ...(sameOwner ? { sameOwner: true } : {}),
    };

    const { updated } = upsertTrustedPeer(paths.policyPath, peerEntry);
    const summary = {
      action: updated ? 'updated' : 'added',
      peerHostId,
      label,
      maxAllowedMode,
      allowedWorkspaces,
      policyPath: paths.policyPath,
    };

    if (parsed.booleans.has('json')) {
      out.write(`${JSON.stringify(summary, null, 2)}\n`);
    } else {
      out.write(
        `${updated ? 'Updated' : 'Added'} trusted peer "${label}" (${peerHostId}) [mode=${maxAllowedMode}, workspaces=${allowedWorkspaces.join(',')}]\n`,
      );
    }
    return 0;
  }

  if (parsed.command === 'reconcile-peers') {
    const paths = getHostDataPaths(dataDir);
    if (!existsSync(paths.policyPath)) {
      throw new Error(
        `Host policy not found at "${paths.policyPath}". Run "init" before "reconcile-peers".`,
      );
    }

    const sameOwnerFlag =
      parsed.booleans.has('same-owner') || getFlag(parsed, 'same-owner')?.toLowerCase() === 'true';
    if (!sameOwnerFlag) {
      throw new Error(
        'Usage: antigravity-remote host reconcile-peers [--peer <hostId>] --same-owner [--dry-run] [--json]',
      );
    }
    const dryRun =
      parsed.booleans.has('dry-run') || getFlag(parsed, 'dry-run')?.toLowerCase() === 'true';
    const targetPeerId =
      (getFlag(parsed, 'peer') ?? getFlag(parsed, 'peer-id') ?? parsed.positionals[1] ?? '').trim() ||
      undefined;

    const knownHostsById = new Map<string, KnownHostEntry>();
    const knownHostsPath = join(resolve(dataDir), 'known-hosts.json');
    if (existsSync(knownHostsPath)) {
      try {
        const rawKnown = JSON.parse(readFileSync(knownHostsPath, 'utf8')) as unknown;
        const parsedKnown = KnownHostsFileSchema.safeParse(rawKnown);
        if (parsedKnown.success) {
          for (const h of parsedKnown.data.hosts) {
            knownHostsById.set(h.hostId, h as KnownHostEntry);
          }
        }
      } catch {
        // Ignore unreadable/corrupt known-hosts.json; fail closed below for bulk matches.
      }
    }

    type ReconciledPeerSummary = {
      readonly peerHostId: string;
      readonly label: string;
      readonly sameOwner: true;
      readonly identityIss?: string | undefined;
      readonly identitySub?: string | undefined;
      readonly identityEmail?: string | undefined;
      readonly identityProvider?: TrustedPeerPolicy['identityProvider'] | undefined;
      readonly maxAllowedMode: PermissionMode;
    };

    const computePeerReconciliation = (
      basePolicy: HostPolicy,
    ): {
      readonly workingPolicy: HostPolicy;
      readonly reconciled: ReconciledPeerSummary[];
      readonly skipped: Array<{ readonly peerHostId: string; readonly reason: string }>;
    } => {
      let workingPolicy = basePolicy;
      const localOwner =
        workingPolicy.enrollment?.ownerIdentity ??
        loadOptionalAuthSession(dataDir)?.principal ??
        loadHostAttestation(dataDir)?.principal;
      const localSub = localOwner?.sub?.trim() || '';
      const localEmail = localOwner?.email?.trim().toLowerCase() || '';

      const candidates = targetPeerId
        ? workingPolicy.trustedPeers.filter((p) => p.peerHostId === targetPeerId)
        : [...workingPolicy.trustedPeers];
      if (targetPeerId && candidates.length === 0) {
        throw new Error(`Trusted peer "${targetPeerId}" not found in "${paths.policyPath}".`);
      }

      const nextReconciled: ReconciledPeerSummary[] = [];
      const nextSkipped: Array<{ readonly peerHostId: string; readonly reason: string }> = [];

      for (const peer of candidates) {
        if (peer.revoked === true) {
          nextSkipped.push({ peerHostId: peer.peerHostId, reason: 'revoked' });
          continue;
        }
        if (peer.sameOwner !== undefined || Boolean(peer.identitySub?.trim())) {
          nextSkipped.push({ peerHostId: peer.peerHostId, reason: 'already_populated' });
          continue;
        }

        const known = knownHostsById.get(peer.peerHostId);
        if (known) {
          if (!spkiPublicKeysEqual(peer.publicKeyPem, known.publicKeyPem)) {
            if (targetPeerId) {
              throw new Error(
                `Security refusal: publicKeyPem mismatch between host-policy.json and known-hosts.json for peer "${peer.peerHostId}".`,
              );
            }
            nextSkipped.push({ peerHostId: peer.peerHostId, reason: 'public_key_mismatch' });
            continue;
          }
          const knownSub = known.ownerSub?.trim() || '';
          const knownOwnerEmail = known.ownerEmail?.trim().toLowerCase() || '';
          if (knownSub && localSub && knownSub !== localSub) {
            if (targetPeerId) {
              throw new Error(
                `Security refusal: ownerSub mismatch for peer "${peer.peerHostId}" (known-hosts.json sub does not match local owner).`,
              );
            }
            nextSkipped.push({ peerHostId: peer.peerHostId, reason: 'owner_sub_mismatch' });
            continue;
          }
          if (knownOwnerEmail && localEmail && knownOwnerEmail !== localEmail) {
            if (targetPeerId) {
              throw new Error(
                `Security refusal: ownerEmail mismatch for peer "${peer.peerHostId}" ("${knownOwnerEmail}" !== "${localEmail}").`,
              );
            }
            nextSkipped.push({ peerHostId: peer.peerHostId, reason: 'owner_email_mismatch' });
            continue;
          }
          const hasVerifiedProvenance =
            known.identityProvider === 'google-oidc-broker' ||
            known.identityProvider === 'overlay-whois';
          const hasVerifiedSameOwnerEvidence = Boolean(
            (knownSub && localSub && knownSub === localSub) ||
              (!knownSub && knownOwnerEmail && localEmail && knownOwnerEmail === localEmail),
          );
          if (!targetPeerId && (!hasVerifiedProvenance || !hasVerifiedSameOwnerEvidence)) {
            nextSkipped.push({ peerHostId: peer.peerHostId, reason: 'missing_verified_owner_evidence' });
            continue;
          }
        } else if (!targetPeerId) {
          nextSkipped.push({ peerHostId: peer.peerHostId, reason: 'no_known_host_record' });
          continue;
        }

        const nextIdentityIss = peer.identityIss ?? localOwner?.iss;
        const nextIdentitySub = known?.ownerSub?.trim() || localSub || undefined;
        const nextIdentityEmail =
          known?.ownerEmail?.trim() || localOwner?.email?.trim() || undefined;
        const nextIdentityHd = known?.ownerHd?.trim() || localOwner?.hd?.trim() || undefined;
        const knownAttestedProvider =
          known?.identityProvider === 'google-oidc-broker' || known?.identityProvider === 'overlay-whois'
            ? known.identityProvider
            : undefined;
        const nextIdentityProvider = peer.identityProvider ?? knownAttestedProvider;

        const backfillOpts = {
          policy: workingPolicy,
          peerHostId: peer.peerHostId,
          sameOwner: true as const,
          ...(nextIdentityIss !== undefined ? { identityIss: nextIdentityIss } : {}),
          ...(nextIdentitySub !== undefined ? { identitySub: nextIdentitySub } : {}),
          ...(nextIdentityEmail !== undefined ? { identityEmail: nextIdentityEmail } : {}),
          ...(nextIdentityHd !== undefined ? { identityHd: nextIdentityHd } : {}),
          ...(nextIdentityProvider !== undefined ? { identityProvider: nextIdentityProvider } : {}),
        };

        const res = backfillTrustedPeerOwnership(backfillOpts);
        if (!res.updated) {
          nextSkipped.push({ peerHostId: peer.peerHostId, reason: 'noop' });
          continue;
        }
        workingPolicy = res.policy;
        nextReconciled.push({
          peerHostId: res.peer.peerHostId,
          label: res.peer.label,
          sameOwner: true,
          ...(res.peer.identityIss !== undefined ? { identityIss: res.peer.identityIss } : {}),
          ...(res.peer.identitySub !== undefined ? { identitySub: res.peer.identitySub } : {}),
          ...(res.peer.identityEmail !== undefined ? { identityEmail: res.peer.identityEmail } : {}),
          ...(res.peer.identityProvider !== undefined
            ? { identityProvider: res.peer.identityProvider }
            : {}),
          maxAllowedMode: res.peer.maxAllowedMode,
        });
      }

      return {
        workingPolicy,
        reconciled: nextReconciled,
        skipped: nextSkipped,
      };
    };

    const fetchLiveDaemonConfig = async (
      endpoint: HubEndpointDescriptor,
    ): Promise<{ readonly hostPolicy: HostPolicy; readonly configHash: string }> => {
      const raw = await queryLocalAttachRpc<HostConfigSnapshot>(
        endpoint,
        'ag.host/getConfig',
        {},
        { headers: { 'A2A-Extensions': AG_A2A_EXT.FLEET_ADMIN } },
      );
      if (
        !raw ||
        typeof raw !== 'object' ||
        !raw.hostPolicy ||
        typeof raw.configHash !== 'string' ||
        raw.configHash.trim().length < 8
      ) {
        throw new Error('ag.host/getConfig returned an invalid host config snapshot.');
      }
      return {
        hostPolicy: HostPolicySchema.parse(raw.hostPolicy) as HostPolicy,
        configHash: raw.configHash.trim(),
      };
    };

    const desc = readHostEndpointDescriptor(dataDir);
    const daemonRunning = Boolean(desc && isProcessAlive(desc.pid));

    let reconciled: ReconciledPeerSummary[] = [];
    let skipped: Array<{ readonly peerHostId: string; readonly reason: string }> = [];
    let daemonReloaded = false;

    if (daemonRunning && desc && !dryRun) {
      const reachable = await probeIpcEndpoint(desc.pipeOrSocket, 800);
      if (!reachable) {
        throw new Error(
          `Running HostDaemon (pid=${desc.pid}) local attach IPC "${desc.pipeOrSocket}" is unreachable. Refusing to write host-policy.json or audit log directly while the daemon is alive to avoid forking the audit hash chain. Stop or restart the daemon and retry.`,
        );
      }

      const maxCasAttempts = 3;
      for (let attempt = 1; attempt <= maxCasAttempts; attempt += 1) {
        let liveConfig: { readonly hostPolicy: HostPolicy; readonly configHash: string };
        try {
          liveConfig = await fetchLiveDaemonConfig(desc);
        } catch (err) {
          throw new Error(
            `Failed to read live host config from running HostDaemon (pid=${desc.pid}) via local attach IPC: ${
              err instanceof Error ? err.message : String(err)
            }. Refusing to write host-policy.json or audit log directly while the daemon is alive to preserve audit hash chain integrity.`,
          );
        }

        const plan = computePeerReconciliation(liveConfig.hostPolicy);
        reconciled = plan.reconciled;
        skipped = plan.skipped;
        if (plan.reconciled.length === 0) {
          daemonReloaded = false;
          break;
        }

        try {
          await queryLocalAttachRpc<{ policy: unknown; hotReloaded: boolean }>(
            desc,
            'ag.host/updatePolicy',
            {
              patch: { trustedPeers: plan.workingPolicy.trustedPeers },
              expectedConfigHash: liveConfig.configHash,
              confirmHostId: plan.workingPolicy.hostId,
              actor: 'human_cli',
            },
            { headers: { 'A2A-Extensions': AG_A2A_EXT.FLEET_ADMIN } },
          );
          daemonReloaded = true;
          break;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const isCasConflict = /\bCONFLICT\b|expectedConfigHash/i.test(msg);
          if (isCasConflict && attempt < maxCasAttempts) {
            continue;
          }
          throw new Error(
            `Failed to apply peer reconciliation through running HostDaemon (pid=${desc.pid}) via local attach IPC${
              isCasConflict ? ` after ${attempt} CAS attempt(s)` : ''
            }: ${msg}. Refusing to write audit log directly while the daemon is alive to preserve audit hash chain integrity.`,
          );
        }
      }
    } else if (dryRun) {
      let basePolicy: HostPolicy | null = null;
      if (daemonRunning && desc) {
        try {
          const reachable = await probeIpcEndpoint(desc.pipeOrSocket, 800);
          if (reachable) {
            basePolicy = (await fetchLiveDaemonConfig(desc)).hostPolicy;
          }
        } catch {
          basePolicy = null;
        }
      }
      const plan = computePeerReconciliation(basePolicy ?? loadHostPolicy(paths.policyPath));
      reconciled = plan.reconciled;
      skipped = plan.skipped;
    } else {
      const plan = computePeerReconciliation(loadHostPolicy(paths.policyPath));
      reconciled = plan.reconciled;
      skipped = plan.skipped;
      if (reconciled.length > 0) {
        saveHostPolicy(paths.policyPath, plan.workingPolicy);
        const auditLog = new AuditLog(dataDir, plan.workingPolicy.hostId, {
          enabled: plan.workingPolicy.auditEnabled !== false,
        });
        for (const r of reconciled) {
          auditLog.append({
            event: 'peer.ownership_backfilled',
            decision: 'allow',
            actor: 'human_cli',
            details: {
              peerHostId: r.peerHostId,
              identityIss: r.identityIss ?? null,
              identitySub: r.identitySub ?? null,
              identityEmail: r.identityEmail ?? null,
              identityProvider: r.identityProvider ?? null,
              sameOwner: true,
              maxAllowedModePreserved: r.maxAllowedMode,
            },
          });
        }
      }
    }

    const summary = {
      ok: true as const,
      dryRun,
      policyPath: paths.policyPath,
      reconciled,
      skipped,
      daemonReloaded,
    };

    if (parsed.booleans.has('json')) {
      out.write(`${JSON.stringify(summary, null, 2)}\n`);
    } else {
      out.write(
        `${dryRun ? '[dry-run] Would reconcile' : 'Reconciled'} ${reconciled.length} peer(s) (skipped=${skipped.length}, daemonReloaded=${String(daemonReloaded)})\n`,
      );
      for (const r of reconciled) {
        out.write(
          `  - ${r.label} (${r.peerHostId}) [sameOwner=true, mode=${r.maxAllowedMode}${r.identityEmail ? `, email=${r.identityEmail}` : ''}]\n`,
        );
      }
      for (const s of skipped) {
        out.write(`  * skipped ${s.peerHostId}: ${s.reason}\n`);
      }
    }
    return 0;
  }

  if (parsed.command === 'pair-token') {
    const identity = loadHostIdentity(dataDir);
    const endpoints: HostTransportDescriptor[] = [];
    const httpsEndpoint = getFlag(parsed, 'endpoint');
    if (httpsEndpoint) {
      const certFp = getFlag(parsed, 'cert-fingerprint');
      endpoints.push({
        kind: 'https-mtls',
        endpoint: httpsEndpoint,
        ...(certFp ? { certFingerprintSha256: certFp } : {}),
      });
    }
    const pushSupportedTransport = (transport: unknown): void => {
      if (!transport || typeof transport !== 'object' || Array.isArray(transport)) return;
      const rec = transport as { kind?: unknown; endpoint?: unknown };
      if (
        (rec.kind === 'overlay-https' ||
          rec.kind === 'https-mtls' ||
          rec.kind === 'relay-wss-e2ee') &&
        typeof rec.endpoint === 'string' &&
        rec.endpoint.trim().length > 0
      ) {
        const desc = transport as HostTransportDescriptor;
        if (!endpoints.some((e) => e.kind === desc.kind && e.endpoint === desc.endpoint)) {
          endpoints.push(desc);
        }
      }
    };
    if (endpoints.length === 0) {
      const desc = readHostEndpointDescriptor(dataDir);
      if (desc && isProcessAlive(desc.pid)) {
        const running = await probeIpcEndpoint(desc.pipeOrSocket, 1000);
        if (running) {
          try {
            const telemetry = await queryLocalAttachHostTelemetry(desc);
            for (const transport of telemetry.transports ?? []) {
              pushSupportedTransport(transport);
            }
          } catch {
            // fall through to daemon-config.json
          }
        }
      }
    }
    if (endpoints.length === 0) {
      const daemonConfig = loadDaemonConfig(dataDir);
      for (const transport of daemonConfig?.transports ?? []) {
        pushSupportedTransport(transport);
      }
    }
    if (endpoints.length === 0) {
      throw new Error(
        'No transport endpoints available for pairing token. Start the host daemon, configure transports in daemon-config.json, or pass --endpoint <url>.',
      );
    }

    const ttlRaw = getFlag(parsed, 'ttl');
    const ttlSec = ttlRaw ? Number.parseInt(ttlRaw, 10) : 300;
    const tokenObj = createPairingToken({
      displayName: getFlag(parsed, 'name') ?? identity.displayName,
      publicKeyPem: identity.publicKeyPem,
      privateKeyPem: identity.privateKeyPem,
      endpoints,
      ttlSec,
    });
    const encoded = encodePairingToken(tokenObj);

    if (parsed.booleans.has('json')) {
      out.write(
        `${JSON.stringify({ token: encoded, hostId: tokenObj.hostId, expiresAt: tokenObj.expiresAt }, null, 2)}\n`,
      );
    } else {
      out.write(`${encoded}\n`);
    }
    return 0;
  }

  if (parsed.command === 'status') {
    const desc = readHostEndpointDescriptor(dataDir);
    let running = false;
    let telemetry: HostTelemetryMetadata | undefined;
    let sessions: RemoteSessionState[] = [];

    if (desc && isProcessAlive(desc.pid)) {
      running = await probeIpcEndpoint(desc.pipeOrSocket, 1000);
      if (running) {
        try {
          telemetry = await queryLocalAttachHostTelemetry(desc);
          sessions = await queryLocalAttachSessions(desc);
        } catch {
          // status degrades gracefully if RPC fails
        }
      }
    }

    const report = {
      status: running ? 'running' : 'stopped',
      dataDir,
      ...(desc ? { pid: desc.pid, endpoint: desc.pipeOrSocket, hostId: desc.hostId } : {}),
      ...(telemetry
        ? {
            displayName: telemetry.displayName ?? desc?.hostId ?? '',
            maxAllowedMode: telemetry.policies?.maxAllowedMode ?? 'bridged',
            unrestrictedTurbo: telemetry.policies?.unrestrictedTurbo === true,
            allowArbitraryCwd: telemetry.policies?.allowArbitraryCwd === true,
            defaultMode: telemetry.policies?.defaultMode ?? 'bridged',
            transports: telemetry.transports ?? [],
            activeSessions: telemetry.load?.activeSessions ?? 0,
            workspaces: (telemetry.workspaces ?? []).length,
          }
        : {}),
      sessions: sessions.map((s) => ({
        sessionId: s.sessionId,
        lifecycle: s.lifecycle,
        effectiveMode: s.effectiveMode,
        pendingApprovals: s.inputNeeded.length,
      })),
    };

    if (parsed.booleans.has('json')) {
      out.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      out.write(
        `AntiGravity Remote Host Status: ${report.status}\n` +
          `  dataDir: ${report.dataDir}\n` +
          (desc ? `  pid:     ${desc.pid} (${desc.hostId})\n` : '') +
          (telemetry
            ? `  mode:    ${telemetry.policies?.maxAllowedMode ?? 'bridged'} (unrestrictedTurbo: ${String(telemetry.policies?.unrestrictedTurbo === true)}), activeSessions: ${telemetry.load?.activeSessions ?? 0}\n`
            : ''),
      );
    }
    return running ? 0 : 1;
  }

  if (parsed.command === 'drivers') {
    const paths = getHostDataPaths(dataDir);
    const policy = existsSync(paths.policyPath) ? loadHostPolicy(paths.policyPath) : null;
    const daemonConfig = loadDaemonConfig(dataDir);

    const defaultDriver: DriverKind = policy?.defaultDriver ?? DEFAULT_HOST_DRIVER;
    const allowedDrivers: readonly DriverKind[] =
      policy?.allowedDrivers ?? DEFAULT_ALLOWED_DRIVERS;

    const driverRegistry = buildHostDriverRegistry({
      dataDir,
      daemonConfig,
      defaultDriverKind: defaultDriver,
      env,
    });
    const drivers = await driverRegistry.getDescriptors({ refresh: true });

    const result: HostDriversListResult = {
      defaultDriver,
      allowedDrivers: [...allowedDrivers],
      drivers,
    };

    if (parsed.booleans.has('json')) {
      out.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      out.write(`${formatHostDriversTable(result)}\n`);
    }
    return 0;
  }

  if (parsed.command === 'a2a-card') {
    const paths = getHostDataPaths(dataDir);
    const identity = existsSync(paths.identityPath) ? loadHostIdentity(dataDir) : null;
    const daemonConfig = loadDaemonConfig(dataDir);
    const inboundCfg = daemonConfig?.inboundA2a ?? InboundA2aConfigSchema.parse({});
    const advertiseHost =
      daemonConfig?.httpsAdvertiseHost?.trim() ||
      daemonConfig?.httpsHost?.trim() ||
      hostname() ||
      'localhost';
    const port = daemonConfig?.httpsPort ?? 8443;
    const formattedHost =
      advertiseHost.includes(':') && !advertiseHost.startsWith('[')
        ? `[${advertiseHost}]`
        : advertiseHost;
    const origin = getFlag(parsed, 'origin')?.trim() || `https://${formattedHost}:${port}`;
    const restEnabled = daemonConfig?.restEnabled ?? inboundCfg.restEnabled ?? true;
    const grpcEnabled = daemonConfig?.grpcEnabled ?? inboundCfg.grpcEnabled ?? false;
    const grpcPort = daemonConfig?.grpcPort ?? inboundCfg.grpcPort ?? DEFAULT_A2A_GRPC_PORT;
    const grpcOrigin = grpcEnabled ? `https://${formattedHost}:${grpcPort}` : undefined;
    const card = buildFleetAgentCard({
      hostId: identity?.hostId ?? '0000000000000000',
      displayName: identity?.displayName ?? hostname() ?? 'antigravity-remote-host',
      daemonVersion: DEFAULT_DAEMON_VERSION,
      origin,
      config: inboundCfg,
      restEnabled,
      ...(grpcOrigin !== undefined ? { grpcOrigin } : {}),
    });
    const signedCardJson = identity
      ? await signFleetAgentCardJson(card, identity.privateKeyPem, identity.hostId)
      : serializeAgentCardJson(card);
    const outPayload = {
      enabled: inboundCfg.enabled,
      signed: identity !== null,
      publicAgentCard: inboundCfg.publicAgentCard,
      authModes: inboundCfg.authModes,
      restEnabled,
      grpcEnabled,
      ...(grpcEnabled ? { grpcPort } : {}),
      maxConcurrentTasks: inboundCfg.maxConcurrentTasks,
      rateLimitPerHour: inboundCfg.rateLimitPerHour,
      agentCard: signedCardJson,
    };
    if (parsed.booleans.has('json')) {
      out.write(`${JSON.stringify(outPayload, null, 2)}\n`);
    } else {
      const ifaceLines = card.supportedInterfaces
        .map((iface) => `    - ${iface.protocolBinding} v${iface.protocolVersion}: ${iface.url}\n`)
        .join('');
      out.write(
        `A2A v1.0 AgentCard (external=${inboundCfg.enabled ? 'ENABLED' : 'DISABLED'}, signed=${String(identity !== null)})\n` +
          `  name:         ${card.name}\n` +
          `  publicCard:   ${String(inboundCfg.publicAgentCard)}\n` +
          `  authModes:    ${inboundCfg.authModes.join(', ')}\n` +
          `  interfaces (${card.supportedInterfaces.length}):\n` +
          ifaceLines +
          `  skills (${card.skills.length}):\n` +
          (card.skills.length === 0
            ? '    (none configured)\n'
            : card.skills.map((s) => `    - ${s.id}: ${s.name}\n`).join('')),
      );
    }
    return 0;
  }

  if (parsed.command === 'firewall') {
    const sub = (parsed.positionals[1] ?? 'status').trim().toLowerCase();
    if (sub !== 'status' && sub !== 'sync') {
      throw new Error(
        'Usage: antigravity-remote-host firewall <status|sync> [--dry-run] [--include-wireguard] [--data-dir <dir>] [--json]',
      );
    }
    const daemonConfig = loadDaemonConfig(dataDir) ?? {};
    const dryRun = sub === 'status' || parsed.booleans.has('dry-run');
    const includeWireGuard = parsed.booleans.has('include-wireguard') ? true : undefined;
    const manager = new FirewallManager({
      getConfig: () => daemonConfig,
    });
    const res = await manager.reconcile({
      dryRun,
      ...(sub === 'sync' && !dryRun ? { force: true } : {}),
      ...(includeWireGuard !== undefined ? { includeWireGuard } : {}),
    });
    if (parsed.booleans.has('json')) {
      out.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      const s = res.status;
      out.write(
        `Host Firewall (${s.platform}/${s.backend}): ${s.status} (elevated=${String(s.elevated)}, dryRun=${String(res.dryRun)})\n` +
          `  added:   ${res.addedRules.join(', ') || '(none)'}\n` +
          `  removed: ${res.removedRules.join(', ') || '(none)'}\n` +
          s.rules
            .map(
              (r) =>
                `  - ${r.name}: ${r.present ? 'PRESENT' : 'MISSING'} (${r.protocol} ${r.port}, scope=${r.scope})\n`,
            )
            .join('') +
          (s.commandHint ? `  hint: ${s.commandHint}\n` : '') +
          (res.error ? `  error: ${res.error}\n` : ''),
      );
    }
    return res.ok || dryRun ? 0 : 1;
  }

  if (parsed.command === 'serve') {
    const paths = getHostDataPaths(dataDir);
    if (!existsSync(paths.identityPath) || !existsSync(paths.policyPath)) {
      if (parsed.booleans.has('auto-init')) {
        initHostDataDir(dataDir, {
          unrestrictedTurbo: parsed.booleans.has('unrestricted-turbo'),
        });
      } else {
        throw new Error(
          `Host is not initialized in "${dataDir}". Run "init" first (or pass --auto-init).`,
        );
      }
    }

    const identity = loadHostIdentity(dataDir);
    const policy = loadHostPolicy(paths.policyPath);
    const daemonConfig = loadDaemonConfig(dataDir);
    const ipcSeed = getFlag(parsed, 'ipc-seed') ?? daemonConfig?.ipcSeed;
    const extraLogSecrets: string[] = [];
    if (ipcSeed) extraLogSecrets.push(ipcSeed);
    for (const target of daemonConfig?.drivers?.a2a?.targets ?? []) {
      if (target.authEnvVar && env[target.authEnvVar]) {
        extraLogSecrets.push(env[target.authEnvVar]!);
      }
    }
    for (const profile of daemonConfig?.drivers?.agySdk?.profiles ?? []) {
      if (profile.apiKeyEnvVar && env[profile.apiKeyEnvVar]) {
        extraLogSecrets.push(env[profile.apiKeyEnvVar]!);
      }
    }
    for (const target of daemonConfig?.drivers?.ahp?.targets ?? []) {
      if (target.authEnvVar && env[target.authEnvVar]) {
        extraLogSecrets.push(env[target.authEnvVar]!);
      }
    }
    const daemonLogRing = new DaemonLogRingBuffer({
      dataDir,
      extraSecrets: extraLogSecrets,
    });
    const startedAt = new Date().toISOString();
    const serviceStatus: DaemonServiceStatus =
      parsed.booleans.has('service') || env['ANTIGRAVITY_REMOTE_SERVICE'] === '1'
        ? 'service'
        : 'foreground';
    let triggerRestartShutdown: (() => void) | null = null;

    const initialTransports: HostTransportDescriptor[] = daemonConfig?.transports
      ? [...daemonConfig.transports]
      : [];

    const driverRegistry = buildHostDriverRegistry({
      dataDir,
      daemonConfig,
      defaultDriverKind: policy.defaultDriver ?? DEFAULT_HOST_DRIVER,
      env,
    });

    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driverRegistry,
      transports: initialTransports,
      ipcUserSeed: ipcSeed,
      daemonConfig,
      daemonConfigPath: paths.daemonConfigPath,
      daemonLogRing,
      startedAt,
      serviceStatus,
      onRestartRequested: () => {
        const hostBundlePath = join(paths.root, 'bin', 'antigravity-remote-host.mjs');
        if (existsSync(hostBundlePath)) {
          try {
            spawnDetachedHostRestart({
              dataDir,
              hostScriptPath: hostBundlePath,
              serviceStatus,
            });
          } catch {
            // fall back to process exit so service manager restarts it
          }
        }
        triggerRestartShutdown?.();
      },
    });

    await daemon.start();

    let httpsServer: HostHttpsServer | null = null;
    let standaloneA2aServer: A2aServer | null = null;
    const overlayEnabled =
      parsed.booleans.has('overlay-enabled') || daemonConfig?.overlayEnabled === true;
    const overlayBindIp = getFlag(parsed, 'overlay-bind-ip') ?? daemonConfig?.overlayBindIp;
    const overlayWhoisAuth =
      parsed.booleans.has('overlay-whois-auth') || daemonConfig?.overlayWhoisAuth === true;
    const overlayAutoSelfSignedCert =
      parsed.booleans.has('overlay-auto-self-signed-cert') ||
      daemonConfig?.overlayAutoSelfSignedCert === true;
    const overlaySocketPath =
      getFlag(parsed, 'overlay-socket') ?? daemonConfig?.overlaySocketPath;
    const rawOverlayTlsMode =
      getFlag(parsed, 'overlay-tls-mode') ?? daemonConfig?.overlayTlsMode;
    const explicitOverlayTlsMode: HttpsTlsMode | undefined =
      rawOverlayTlsMode !== undefined ? HttpsTlsModeSchema.parse(rawOverlayTlsMode) : undefined;

    const httpsHost = getFlag(parsed, 'https-host') ?? daemonConfig?.httpsHost;
    const httpsPortRaw = getFlag(parsed, 'https-port');
    const explicitHttpsPort =
      httpsPortRaw !== undefined ? Number.parseInt(httpsPortRaw, 10) : daemonConfig?.httpsPort;
    const httpsPort =
      explicitHttpsPort !== undefined
        ? explicitHttpsPort
        : overlayEnabled
          ? 8443
          : undefined;

    if (httpsPort !== undefined && Number.isInteger(httpsPort) && httpsPort > 0) {
      const bindHost = httpsHost?.trim() || overlayBindIp?.trim() || '0.0.0.0';
      const certPath = getFlag(parsed, 'tls-cert') ?? daemonConfig?.tlsCert;
      const keyPath = getFlag(parsed, 'tls-key') ?? daemonConfig?.tlsKey;
      const defaultCaPath = join(paths.root, 'certs', 'ca.crt');
      const explicitCaPath = getFlag(parsed, 'tls-ca') ?? daemonConfig?.tlsCa;
      const detectedCaPath =
        explicitCaPath ?? (existsSync(defaultCaPath) ? defaultCaPath : undefined);

      // Q3.2 default: 'mtls' when Fleet CA exists, falling back to 'pinned-pop' on new Headscale hosts
      const effectiveTlsMode: HttpsTlsMode =
        explicitOverlayTlsMode ??
        (detectedCaPath !== undefined ? 'mtls' : overlayEnabled ? 'pinned-pop' : 'pinned-pop');

      const overlaySelf = overlayEnabled
        ? await probeLocalOverlaySelf({
            ...(overlaySocketPath ? { socketPath: overlaySocketPath } : {}),
          })
        : null;

      let certBuf: Buffer;
      let keyBuf: Buffer;
      if (certPath && keyPath) {
        certBuf = readFileSync(resolve(certPath));
        keyBuf = readFileSync(resolve(keyPath));
      } else if (
        effectiveTlsMode === 'pinned-pop' &&
        (overlayAutoSelfSignedCert || overlayEnabled)
      ) {
        const selfSigned = ensureOverlaySelfSignedCert(dataDir, {
          commonName: overlaySelf?.dnsName || identity.displayName || hostname(),
          dnsNames: overlaySelf?.dnsName ? [overlaySelf.dnsName] : [],
          ipAddresses: [
            ...(overlayBindIp ? [overlayBindIp] : []),
            ...(overlaySelf?.tailscaleIps ?? []),
          ],
        });
        certBuf = Buffer.from(selfSigned.certPem, 'utf8');
        keyBuf = Buffer.from(selfSigned.keyPem, 'utf8');
      } else {
        await daemon.stop();
        throw new Error(
          'HTTPS server requires --tls-cert and --tls-key (or --overlay-auto-self-signed-cert with tlsMode="pinned-pop").',
        );
      }

      const caBuf =
        effectiveTlsMode === 'mtls' && detectedCaPath
          ? readFileSync(resolve(detectedCaPath))
          : undefined;

      const enableWhois =
        overlayWhoisAuth || (overlayEnabled && policy.enrollment?.allowOverlayWhois === true);
      const whoisVerifier = enableWhois
        ? new OverlayWhoisVerifier({
            ...(overlaySocketPath ? { socketPath: overlaySocketPath } : {}),
            onTaggedDeviceRejected: (ident, claimedPeerId) => {
              daemon.auditLog.append({
                event: 'overlay.whois_tagged_rejected',
                decision: 'deny',
                actor: claimedPeerId,
                details: {
                  overlayNodeStableId: ident.overlayNodeStableId,
                  tags: ident.tags,
                  reason: 'tagged_devices_cannot_auto_enroll',
                },
              });
            },
          })
        : undefined;

      const parseOptionalBoolFlag = (name: string): boolean | undefined => {
        const raw = getFlag(parsed, name);
        if (raw !== undefined) {
          const norm = raw.trim().toLowerCase();
          if (norm === 'true' || norm === '1' || norm === 'yes') return true;
          if (norm === 'false' || norm === '0' || norm === 'no') return false;
          throw new Error(`Invalid --${name} value "${raw}". Expected true or false.`);
        }
        return parsed.booleans.has(name) ? true : undefined;
      };
      const cliGrpcEnabled = parseOptionalBoolFlag('grpc-enabled');
      const cliRestEnabled = parseOptionalBoolFlag('rest-enabled');
      const cliGrpcPortRaw = getFlag(parsed, 'grpc-port');
      let cliGrpcPort: number | undefined;
      if (cliGrpcPortRaw !== undefined) {
        const parsedPort = Number.parseInt(cliGrpcPortRaw.trim(), 10);
        if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
          throw new Error(`Invalid --grpc-port value "${cliGrpcPortRaw}". Expected an integer 1..65535.`);
        }
        cliGrpcPort = parsedPort;
      }

      const grpcEnabled =
        cliGrpcEnabled ?? daemonConfig?.grpcEnabled ?? daemonConfig?.inboundA2a?.grpcEnabled ?? false;
      const grpcPort = cliGrpcPort ?? daemonConfig?.grpcPort ?? daemonConfig?.inboundA2a?.grpcPort;
      const restEnabled =
        cliRestEnabled ?? daemonConfig?.restEnabled ?? daemonConfig?.inboundA2a?.restEnabled;
      const taskDbPath =
        daemonConfig?.taskDbPath ??
        daemonConfig?.inboundA2a?.taskDbPath ??
        join(dataDir, 'a2a-tasks.sqlite');
      const advertiseHostCfg =
        getFlag(parsed, 'https-advertise-host') ?? daemonConfig?.httpsAdvertiseHost;

      httpsServer = createHostHttpsServer({
        daemon,
        host: bindHost,
        port: httpsPort,
        cert: certBuf,
        key: keyBuf,
        tlsMode: effectiveTlsMode,
        ...(caBuf !== undefined ? { ca: caBuf } : {}),
        ...(whoisVerifier !== undefined ? { overlayWhoisVerifier: whoisVerifier } : {}),
        ...(daemonConfig?.allowedClientCertFingerprints !== undefined
          ? { allowedClientCertFingerprints: daemonConfig.allowedClientCertFingerprints }
          : {}),
        ...(daemonConfig?.requireLeaseHeader !== undefined
          ? { requireLeaseHeader: daemonConfig.requireLeaseHeader }
          : {}),
        ...(daemonConfig?.requirePopOnMtls !== undefined
          ? { requirePopOnMtls: daemonConfig.requirePopOnMtls }
          : {}),
        grpcEnabled,
        ...(grpcPort !== undefined ? { grpcPort } : {}),
        ...(restEnabled !== undefined ? { restEnabled } : {}),
        taskDbPath,
        ...(advertiseHostCfg !== undefined ? { httpsAdvertiseHost: advertiseHostCfg } : {}),
        ...(daemonConfig?.inboundA2a !== undefined
          ? { inboundA2a: daemonConfig.inboundA2a, inboundA2aEnv: env }
          : { inboundA2aEnv: env }),
      });
      daemon.attachA2aServer(httpsServer.a2aServer);
      const bound = await httpsServer.start();

      let certFingerprintSha256: string | undefined;
      try {
        certFingerprintSha256 = computeCertFingerprintSha256(certBuf);
      } catch {
        certFingerprintSha256 = undefined;
      }

      const isOverlayOnlyBind = Boolean(overlayBindIp) && !httpsHost && isTailnetIp(bindHost);
      if (!isOverlayOnlyBind) {
        const rawAdvertise =
          getFlag(parsed, 'https-advertise-host') ??
          daemonConfig?.httpsAdvertiseHost ??
          (bound.address === '0.0.0.0' || bound.address === '::' ? hostname() : bound.address);
        const formattedAdvertise =
          rawAdvertise.includes(':') && !rawAdvertise.startsWith('[')
            ? `[${rawAdvertise}]`
            : rawAdvertise;
        daemon.addTransportDescriptor({
          kind: 'https-mtls',
          endpoint: `https://${formattedAdvertise}:${bound.port}`,
          tlsMode: effectiveTlsMode,
          ...(certFingerprintSha256 ? { certFingerprintSha256 } : {}),
        });
      }

      if (overlayEnabled) {
        const overlayHost =
          overlaySelf?.dnsName || overlayBindIp?.trim() || overlaySelf?.tailscaleIps[0];
        if (overlayHost) {
          const formattedOverlay =
            overlayHost.includes(':') && !overlayHost.startsWith('[')
              ? `[${overlayHost}]`
              : overlayHost;
          daemon.addTransportDescriptor({
            kind: 'overlay-https',
            endpoint: `https://${formattedOverlay}:${bound.port}`,
            tlsMode: effectiveTlsMode,
            ...(certFingerprintSha256 ? { certFingerprintSha256 } : {}),
            ...(overlaySelf?.overlayNodeStableId
              ? { overlayNodeStableId: overlaySelf.overlayNodeStableId }
              : {}),
            ...(overlaySelf?.dnsName ? { overlayDnsName: overlaySelf.dnsName } : {}),
          });
        }
      }
    }

    if (!httpsServer) {
      const taskDbPath =
        daemonConfig?.taskDbPath ??
        daemonConfig?.inboundA2a?.taskDbPath ??
        join(dataDir, 'a2a-tasks.sqlite');
      standaloneA2aServer = new A2aServer({
        daemon,
        taskDbPath,
        restEnabled: false,
        grpcEnabled: false,
        ...(daemonConfig?.inboundA2a !== undefined ? { config: daemonConfig.inboundA2a } : {}),
        env,
      });
      await standaloneA2aServer.reconcileOrphanedTasks();
      daemon.attachA2aServer(standaloneA2aServer);
    }

    const activeA2aServer = httpsServer ? httpsServer.a2aServer : standaloneA2aServer;
    let relayConnector: HostRelayConnector | null = null;
    if (daemonConfig?.relay?.enabled === true && daemonConfig.relay.brokerUrl?.trim()) {
      const candidate = new HostRelayConnector({
        daemon,
        enabled: daemonConfig.relay.enabled,
        brokerUrl: daemonConfig.relay.brokerUrl.trim(),
        allowDeferredConnect: true,
        ...(activeA2aServer ? { a2aServer: activeA2aServer } : {}),
      });
      try {
        await candidate.start();
        relayConnector = candidate;
        daemonLogRing.info('relay', 'HostRelayConnector started', { hostId: identity.hostId });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        daemonLogRing.warn('relay', `HostRelayConnector did not start (fail-closed): ${msg}`, {
          hostId: identity.hostId,
        });
        process.stderr.write(
          `[antigravity-remote-host] WARN: HostRelayConnector did not start (fail-closed): ${msg}\n`,
        );
      }
    }

    if (daemonConfig?.autoManageFirewall !== false) {
      const disableFirewallByEnv =
        env['NODE_ENV'] === 'test' ||
        Boolean(env['NODE_TEST_CONTEXT']) ||
        env['ANTIGRAVITY_REMOTE_DISABLE_FIREWALL'] === '1';
      if (!disableFirewallByEnv) {
        void daemon.firewallManager
          .reconcile()
          .then((fwRes) => {
            if (!fwRes.ok) {
              daemonLogRing.warn(
                'firewall',
                `Firewall reconcile incomplete (${fwRes.status.status}): ${fwRes.error ?? fwRes.status.commandHint ?? ''}`,
                { hostId: identity.hostId },
              );
            } else if (fwRes.changed) {
              daemonLogRing.info(
                'firewall',
                `Reconciled firewall rules (+${fwRes.addedRules.length} / -${fwRes.removedRules.length})`,
                { hostId: identity.hostId },
              );
            }
          })
          .catch(() => {});
      }
    }

    await new Promise<void>((resolveShutdown) => {
      let shuttingDown = false;
      const shutdown = () => {
        if (shuttingDown) return;
        shuttingDown = true;
        void (async () => {
          if (relayConnector) await relayConnector.stop();
          daemon.attachA2aServer(null);
          if (standaloneA2aServer) await standaloneA2aServer.close();
          if (httpsServer) await httpsServer.stop();
          await daemon.stop();
          resolveShutdown();
        })();
      };
      triggerRestartShutdown = shutdown;
      process.once('SIGINT', shutdown);
      process.once('SIGTERM', shutdown);
    });
    return 0;
  }

  throw new Error(`Unknown command: "${parsed.command}". Run with --help for usage.`);
}

function isMainEntry(): boolean {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    const selfPath = realpathSync(fileURLToPath(import.meta.url));
    const entryPath = realpathSync(resolve(argv1));
    return process.platform === 'win32'
      ? selfPath.toLowerCase() === entryPath.toLowerCase()
      : selfPath === entryPath;
  } catch {
    return false;
  }
}

if (isMainEntry()) {
  runHostDaemonCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(
        `[antigravity-remote-host] ERROR: ${err instanceof Error ? err.message : String(err)}\n`,
      );
      process.exitCode = 1;
    });
}
