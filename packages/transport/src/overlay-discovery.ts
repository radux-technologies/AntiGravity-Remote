import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest, type RequestOptions as HttpsRequestOptions } from 'node:https';
import { isIP, isIPv4, isIPv6 } from 'node:net';
import { join } from 'node:path';
import type { PeerCertificate } from 'node:tls';
import {
  A2A_PROTOCOL_VERSION,
  A2A_VERSION_HEADER,
  HTTP_EXTENSION_HEADER,
} from '@a2a-js/sdk';
import {
  AG_A2A_EXT,
  signHttpPopHeaders,
  timingSafeEqualStrings,
  verifyFleetAgentCard,
  verifyHostCard,
  type A2aProtocolBinding,
  type Ed25519KeyPair,
  type HostCard,
  type HttpsTlsMode,
} from '@ag-remote/protocol';
import {
  extractHostCardFromAgentCard,
  selectPreferredA2aBinding,
} from './a2a-client-transport.js';

export const WINDOWS_TAILSCALED_PIPE =
  '\\\\.\\pipe\\ProtectedPrefix\\Administrators\\Tailscale\\tailscaled';

export const UNIX_TAILSCALED_SOCKETS = [
  '/var/run/tailscale/tailscaled.sock',
  '/run/tailscale/tailscaled.sock',
] as const;

export const MACOS_TAILSCALE_CLI = '/Applications/Tailscale.app/Contents/MacOS/Tailscale';
export const WINDOWS_TAILSCALE_CLI = 'C:\\Program Files\\Tailscale\\tailscale.exe';

const NEGATIVE_CACHE_TTL_MS = 10_000;
const POSITIVE_CACHE_TTL_MS = 5_000;
const CLI_POSITIVE_CACHE_TTL_MS = 15_000;
const DEFAULT_PROBE_TIMEOUT_MS = 50;
const DEFAULT_CLI_TIMEOUT_MS = 1_500;
const DEFAULT_DISCOVERY_PORT = 8443;
const DEFAULT_DISCOVERY_TIMEOUT_MS = 2_500;
const DEFAULT_DISCOVERY_CONCURRENCY = 8;
const MAX_LOCALAPI_RESPONSE_BYTES = 4 * 1024 * 1024;

export function resolveWindowsTailscaleCliPath(
  cliBinaryPath?: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  if (cliBinaryPath !== undefined && cliBinaryPath.trim().length > 0) {
    return cliBinaryPath;
  }
  const programFiles = env['ProgramFiles'] ?? env['PROGRAMFILES'];
  if (typeof programFiles === 'string' && programFiles.trim().length > 0) {
    const candidate = join(programFiles.trim(), 'Tailscale', 'tailscale.exe');
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return WINDOWS_TAILSCALE_CLI;
}

export function isTailnetIpv4(ip: string): boolean {
  const trimmed = ip.trim();
  if (!isIPv4(trimmed)) return false;
  const parts = trimmed.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => Number.parseInt(p, 10));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  return nums[0] === 100 && nums[1]! >= 64 && nums[1]! <= 127;
}

export function normalizeOverlayIp(rawIp: string): string {
  const ip = rawIp.trim().replace(/^\[|\]$/g, '').toLowerCase();
  return ip.startsWith('::ffff:') ? ip.slice('::ffff:'.length) : ip;
}

export function isTailnetIp(rawIp: string): boolean {
  const normalized = normalizeOverlayIp(rawIp);
  if (!normalized) return false;
  if (isTailnetIpv4(normalized)) return true;
  if (isIPv6(normalized) && normalized.startsWith('fd7a:115c:a1e0:')) {
    return true;
  }
  return false;
}

export interface OverlayPeerInfo {
  readonly overlayNodeStableId: string;
  readonly hostName: string;
  readonly dnsName: string;
  readonly tailscaleIps: readonly string[];
  readonly os: string;
  readonly online: boolean;
  readonly directAddr?: string | undefined;
  readonly derpRelay?: string | undefined;
  readonly tags: readonly string[];
  readonly ownerLoginName?: string | undefined;
  readonly isTagged: boolean;
  readonly keyExpiry?: string | undefined;
}

export type OverlayUnavailableReason =
  | 'socket_absent'
  | 'pipe_access_denied'
  | 'backend_not_running'
  | 'self_offline'
  | 'probe_timeout';

export interface OverlayAvailability {
  readonly available: boolean;
  readonly reason?: OverlayUnavailableReason | undefined;
  readonly probeDurationMs: number;
  readonly backendState?: string | undefined;
  readonly magicDnsSuffix?: string | undefined;
  readonly tailnetName?: string | undefined;
  readonly self?: OverlayPeerInfo | undefined;
  readonly peers: readonly OverlayPeerInfo[];
}

export interface OverlayProbeOptions {
  readonly socketPath?: string | undefined;
  readonly timeoutMs?: number | undefined;
  readonly bypassCache?: boolean | undefined;
  readonly cliBinaryPath?: string | undefined;
}

interface CachedProbeEntry {
  readonly result: OverlayAvailability;
  readonly expiresAtMs: number;
}

const PROBE_CACHE = new Map<string, CachedProbeEntry>();

export function clearOverlayProbeCache(): void {
  PROBE_CACHE.clear();
}

function isWindowsNamedPipe(path: string): boolean {
  return path.startsWith('\\\\.\\pipe\\') || path.startsWith('//./pipe/');
}

function normalizeDnsName(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw.trim().replace(/\.+$/, '').toLowerCase();
}

function parsePeerEntry(
  raw: Record<string, unknown>,
  users: Readonly<Record<string, Record<string, unknown>>>,
): OverlayPeerInfo {
  const stableId =
    typeof raw['StableID'] === 'string' && raw['StableID'].trim().length > 0
      ? raw['StableID'].trim()
      : typeof raw['ID'] === 'string' && raw['ID'].trim().length > 0
        ? raw['ID'].trim()
        : String(raw['ID'] ?? '');

  const hostName = typeof raw['HostName'] === 'string' ? raw['HostName'].trim() : '';
  const dnsName = normalizeDnsName(raw['DNSName']);
  const tailscaleIps = Array.isArray(raw['TailscaleIPs'])
    ? (raw['TailscaleIPs'] as unknown[])
        .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
        .map((v) => v.trim())
    : [];
  const os = typeof raw['OS'] === 'string' ? raw['OS'].trim() : '';
  const online = raw['Online'] === true;
  const directAddr =
    typeof raw['CurAddr'] === 'string' && raw['CurAddr'].trim().length > 0
      ? raw['CurAddr'].trim()
      : undefined;
  const derpRelay =
    typeof raw['Relay'] === 'string' && raw['Relay'].trim().length > 0
      ? raw['Relay'].trim()
      : undefined;
  const tags = Array.isArray(raw['Tags'])
    ? (raw['Tags'] as unknown[])
        .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
        .map((t) => t.trim())
    : [];

  const userIdKey =
    raw['UserID'] !== undefined && raw['UserID'] !== null ? String(raw['UserID']) : '';
  const userObj = userIdKey ? users[userIdKey] : undefined;
  const rawLogin =
    typeof userObj?.['LoginName'] === 'string' ? userObj['LoginName'].trim() : '';
  const isTagged = tags.length > 0 || rawLogin.toLowerCase() === 'tagged-devices';
  const ownerLoginName =
    !isTagged && rawLogin.length > 0 ? rawLogin.toLowerCase() : undefined;

  const rawExpiry =
    typeof raw['KeyExpiry'] === 'string' &&
    raw['KeyExpiry'].trim().length > 0 &&
    !raw['KeyExpiry'].trim().startsWith('0001-01-01')
      ? raw['KeyExpiry'].trim()
      : undefined;

  return {
    overlayNodeStableId: stableId,
    hostName,
    dnsName,
    tailscaleIps,
    os,
    online,
    ...(directAddr !== undefined ? { directAddr } : {}),
    ...(derpRelay !== undefined ? { derpRelay } : {}),
    tags,
    ...(ownerLoginName !== undefined ? { ownerLoginName } : {}),
    isTagged,
    ...(rawExpiry !== undefined ? { keyExpiry: rawExpiry } : {}),
  };
}

function parseStatusPayload(
  rawJson: unknown,
  probeDurationMs: number,
): OverlayAvailability {
  if (!rawJson || typeof rawJson !== 'object' || Array.isArray(rawJson)) {
    return {
      available: false,
      reason: 'backend_not_running',
      probeDurationMs,
      peers: [],
    };
  }

  const status = rawJson as Record<string, unknown>;
  const backendState =
    typeof status['BackendState'] === 'string' ? status['BackendState'].trim() : undefined;
  const currentTailnet =
    status['CurrentTailnet'] &&
    typeof status['CurrentTailnet'] === 'object' &&
    !Array.isArray(status['CurrentTailnet'])
      ? (status['CurrentTailnet'] as Record<string, unknown>)
      : undefined;
  const tailnetName =
    typeof currentTailnet?.['Name'] === 'string' && currentTailnet['Name'].trim().length > 0
      ? currentTailnet['Name'].trim()
      : undefined;
  const magicDnsSuffix =
    normalizeDnsName(status['MagicDNSSuffix'] ?? currentTailnet?.['MagicDNSSuffix']) || undefined;

  const rawUsers =
    status['User'] && typeof status['User'] === 'object' && !Array.isArray(status['User'])
      ? (status['User'] as Record<string, Record<string, unknown>>)
      : {};

  const rawSelf =
    status['Self'] && typeof status['Self'] === 'object' && !Array.isArray(status['Self'])
      ? (status['Self'] as Record<string, unknown>)
      : undefined;
  const self = rawSelf ? parsePeerEntry(rawSelf, rawUsers) : undefined;

  const rawPeers =
    status['Peer'] && typeof status['Peer'] === 'object' && !Array.isArray(status['Peer'])
      ? (status['Peer'] as Record<string, unknown>)
      : {};
  const peers: OverlayPeerInfo[] = [];
  for (const val of Object.values(rawPeers)) {
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      peers.push(parsePeerEntry(val as Record<string, unknown>, rawUsers));
    }
  }

  if (backendState !== 'Running') {
    return {
      available: false,
      reason: 'backend_not_running',
      probeDurationMs,
      ...(backendState !== undefined ? { backendState } : {}),
      ...(magicDnsSuffix !== undefined ? { magicDnsSuffix } : {}),
      ...(tailnetName !== undefined ? { tailnetName } : {}),
      ...(self !== undefined ? { self } : {}),
      peers,
    };
  }

  if (!self || !self.online) {
    return {
      available: false,
      reason: 'self_offline',
      probeDurationMs,
      backendState,
      ...(magicDnsSuffix !== undefined ? { magicDnsSuffix } : {}),
      ...(tailnetName !== undefined ? { tailnetName } : {}),
      ...(self !== undefined ? { self } : {}),
      peers,
    };
  }

  return {
    available: true,
    probeDurationMs,
    backendState,
    ...(magicDnsSuffix !== undefined ? { magicDnsSuffix } : {}),
    ...(tailnetName !== undefined ? { tailnetName } : {}),
    self,
    peers,
  };
}

function mapSocketErrorToReason(err: NodeJS.ErrnoException): OverlayUnavailableReason {
  const code = err.code ?? '';
  if (code === 'EACCES' || code === 'EPERM') {
    return 'pipe_access_denied';
  }
  if (code === 'ETIMEDOUT' || err.message === 'LOCALAPI_PROBE_TIMEOUT') {
    return 'probe_timeout';
  }
  if (code === 'ENOENT' || code === 'ECONNREFUSED' || code === 'ENOTSOCK') {
    return 'socket_absent';
  }
  return 'socket_absent';
}

function queryLocalApiStatusOverSocket(
  socketPath: string,
  timeoutMs: number,
): Promise<{ readonly ok: true; readonly data: unknown } | { readonly ok: false; readonly reason: OverlayUnavailableReason }> {
  return new Promise((resolvePromise) => {
    let settled = false;
    const finish = (
      res:
        | { readonly ok: true; readonly data: unknown }
        | { readonly ok: false; readonly reason: OverlayUnavailableReason },
    ) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise(res);
    };

    const req = httpRequest(
      {
        socketPath,
        path: '/localapi/v0/status',
        method: 'GET',
        headers: {
          Host: 'local-tailscaled.sock',
          Accept: 'application/json',
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on('data', (chunk: Buffer) => {
          totalBytes += chunk.length;
          if (totalBytes > MAX_LOCALAPI_RESPONSE_BYTES) {
            req.destroy();
            finish({ ok: false, reason: 'backend_not_running' });
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if ((res.statusCode ?? 500) !== 200) {
            finish({ ok: false, reason: 'backend_not_running' });
            return;
          }
          try {
            const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            finish({ ok: true, data: parsed });
          } catch {
            finish({ ok: false, reason: 'backend_not_running' });
          }
        });
        res.on('error', (err) => {
          finish({ ok: false, reason: mapSocketErrorToReason(err as NodeJS.ErrnoException) });
        });
      },
    );

    const timer = setTimeout(() => {
      req.destroy(new Error('LOCALAPI_PROBE_TIMEOUT'));
      finish({ ok: false, reason: 'probe_timeout' });
    }, Math.max(5, timeoutMs));
    timer.unref();

    req.on('error', (err) => {
      finish({ ok: false, reason: mapSocketErrorToReason(err as NodeJS.ErrnoException) });
    });
    req.end();
  });
}

export type OverlayCliExecFileFn = (
  file: string,
  args: readonly string[],
  options: {
    readonly timeout: number;
    readonly maxBuffer: number;
    readonly windowsHide: boolean;
    readonly shell: false;
  },
) => Promise<string>;

function defaultOverlayCliExecFile(
  file: string,
  args: readonly string[],
  options: {
    readonly timeout: number;
    readonly maxBuffer: number;
    readonly windowsHide: boolean;
    readonly shell: false;
  },
): Promise<string> {
  return new Promise((resolvePromise, rejectPromise) => {
    execFile(
      file,
      [...args],
      {
        timeout: options.timeout,
        maxBuffer: options.maxBuffer,
        windowsHide: options.windowsHide,
        shell: false,
      },
      (err, stdout) => {
        if (err) {
          rejectPromise(err);
          return;
        }
        resolvePromise(stdout);
      },
    );
  });
}

export async function queryTailscaleCli(
  cliBinaryPath: string,
  timeoutMs: number,
  execFileFn: OverlayCliExecFileFn = defaultOverlayCliExecFile,
): Promise<
  | { readonly ok: true; readonly data: unknown }
  | { readonly ok: false; readonly reason: OverlayUnavailableReason }
> {
  try {
    const stdout = await execFileFn(cliBinaryPath, ['status', '--json'], {
      timeout: Math.max(100, timeoutMs),
      maxBuffer: MAX_LOCALAPI_RESPONSE_BYTES,
      windowsHide: true,
      shell: false,
    });
    try {
      const parsed: unknown = JSON.parse(stdout);
      return { ok: true, data: parsed };
    } catch {
      return { ok: false, reason: 'backend_not_running' };
    }
  } catch (err) {
    const errno = err as NodeJS.ErrnoException & { killed?: boolean };
    if (errno.killed || errno.code === 'ETIMEDOUT') {
      return { ok: false, reason: 'probe_timeout' };
    }
    return { ok: false, reason: 'backend_not_running' };
  }
}

/**
 * Windows LocalAPI probe with `<1-2ms` zero-spawn fast-fail when `tailscaled` pipe is absent (`ENOENT`),
 * falling back to `tailscale.exe status --json` when the named pipe exists but rejects direct HTTP
 * (e.g., HTTP 401 `ERROR_CANNOT_IMPERSONATE` on Windows Tailscale named pipes).
 */
export async function probeWindowsOverlayStatus(opts: {
  readonly pipePath?: string | undefined;
  readonly timeoutMs?: number | undefined;
  readonly cliBinaryPath?: string | undefined;
  readonly cliExists?: ((path: string) => boolean) | undefined;
  readonly cliExecFile?: OverlayCliExecFileFn | undefined;
} = {}): Promise<{
  readonly result: OverlayAvailability;
  readonly usedCliFallback: boolean;
}> {
  const startMs = performance.now();
  const pipePath = opts.pipePath ?? WINDOWS_TAILSCALED_PIPE;
  const socketTimeoutMs = opts.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  const queried = await queryLocalApiStatusOverSocket(pipePath, socketTimeoutMs);

  if (queried.ok) {
    const elapsed = performance.now() - startMs;
    return {
      result: parseStatusPayload(queried.data, elapsed),
      usedCliFallback: false,
    };
  }

  if (queried.reason !== 'socket_absent') {
    const winCliBin = resolveWindowsTailscaleCliPath(opts.cliBinaryPath);
    const checkExists = opts.cliExists ?? existsSync;
    if (checkExists(winCliBin)) {
      const cliTimeoutMs = Math.max(opts.timeoutMs ?? DEFAULT_CLI_TIMEOUT_MS, 2_000);
      const cliQueried = await queryTailscaleCli(winCliBin, cliTimeoutMs, opts.cliExecFile);
      const elapsed = performance.now() - startMs;
      return {
        result: cliQueried.ok
          ? parseStatusPayload(cliQueried.data, elapsed)
          : { available: false, reason: cliQueried.reason, probeDurationMs: elapsed, peers: [] },
        usedCliFallback: true,
      };
    }
  }

  const elapsed = performance.now() - startMs;
  return {
    result: { available: false, reason: queried.reason, probeDurationMs: elapsed, peers: [] },
    usedCliFallback: false,
  };
}

/**
 * Cross-platform `<5ms` fast-fail LocalAPI probe for Tailscale / Headscale `tailscaled`.
 * - Windows: directly queries `\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled`
 *   (returns `ENOENT` in `<1-2ms` with zero subprocess spawn when absent; when the pipe exists
 *   and returns a non-`ENOENT` error such as HTTP 401 impersonation failure, falls back cleanly
 *   to `tailscale.exe status --json`).
 * - Linux: stats `/var/run/tailscale/tailscaled.sock` & `/run/tailscale/tailscaled.sock` (`<0.5ms`).
 * - macOS: checks Unix sockets first, then stat-guarded `/Applications/Tailscale.app/Contents/MacOS/Tailscale`.
 * - Caches negative results for 10s and positive results for 5s (15s on CLI fallback).
 */
export async function probeOverlayAvailability(
  opts: OverlayProbeOptions = {},
): Promise<OverlayAvailability> {
  const cacheKey = `${opts.socketPath ?? '__default__'}\0${opts.cliBinaryPath ?? ''}`;
  const nowMs = Date.now();

  if (!opts.bypassCache) {
    const cached = PROBE_CACHE.get(cacheKey);
    if (cached && cached.expiresAtMs > nowMs) {
      return cached.result;
    }
  }

  const startMs = performance.now();
  const timeoutMs = opts.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  let result: OverlayAvailability;
  let usedCliFallback = false;

  if (opts.socketPath !== undefined) {
    const sock = opts.socketPath;
    if (!isWindowsNamedPipe(sock) && !existsSync(sock)) {
      result = {
        available: false,
        reason: 'socket_absent',
        probeDurationMs: performance.now() - startMs,
        peers: [],
      };
    } else {
      const queried = await queryLocalApiStatusOverSocket(sock, timeoutMs);
      const elapsed = performance.now() - startMs;
      result = queried.ok
        ? parseStatusPayload(queried.data, elapsed)
        : { available: false, reason: queried.reason, probeDurationMs: elapsed, peers: [] };
    }
  } else if (process.platform === 'win32') {
    const winProbe = await probeWindowsOverlayStatus({
      pipePath: WINDOWS_TAILSCALED_PIPE,
      timeoutMs: opts.timeoutMs,
      cliBinaryPath: opts.cliBinaryPath,
    });
    result = winProbe.result;
    usedCliFallback = winProbe.usedCliFallback;
  } else {
    const existingUnixSock = UNIX_TAILSCALED_SOCKETS.find((p) => existsSync(p));
    if (existingUnixSock) {
      const queried = await queryLocalApiStatusOverSocket(existingUnixSock, timeoutMs);
      const elapsed = performance.now() - startMs;
      result = queried.ok
        ? parseStatusPayload(queried.data, elapsed)
        : { available: false, reason: queried.reason, probeDurationMs: elapsed, peers: [] };
    } else if (process.platform === 'darwin' || opts.cliBinaryPath !== undefined) {
      const cliBin = opts.cliBinaryPath ?? MACOS_TAILSCALE_CLI;
      if (!existsSync(cliBin)) {
        result = {
          available: false,
          reason: 'socket_absent',
          probeDurationMs: performance.now() - startMs,
          peers: [],
        };
      } else {
        usedCliFallback = true;
        const queried = await queryTailscaleCli(
          cliBin,
          Math.max(opts.timeoutMs ?? DEFAULT_CLI_TIMEOUT_MS, DEFAULT_CLI_TIMEOUT_MS),
        );
        const elapsed = performance.now() - startMs;
        result = queried.ok
          ? parseStatusPayload(queried.data, elapsed)
          : { available: false, reason: queried.reason, probeDurationMs: elapsed, peers: [] };
      }
    } else {
      result = {
        available: false,
        reason: 'socket_absent',
        probeDurationMs: performance.now() - startMs,
        peers: [],
      };
    }
  }

  const ttlMs = result.available
    ? usedCliFallback
      ? CLI_POSITIVE_CACHE_TTL_MS
      : POSITIVE_CACHE_TTL_MS
    : NEGATIVE_CACHE_TTL_MS;
  PROBE_CACHE.set(cacheKey, { result, expiresAtMs: Date.now() + ttlMs });

  return result;
}

export interface DiscoveredOverlayHost {
  readonly peer: OverlayPeerInfo;
  readonly endpoint: string;
  readonly tlsMode: HttpsTlsMode;
  readonly certFingerprintSha256?: string | undefined;
  readonly card?: HostCard | undefined;
  readonly agentCard?: Record<string, unknown> | undefined;
  readonly a2aBinding?: A2aProtocolBinding | undefined;
  readonly probeError?: string | undefined;
}

export interface DiscoverOverlayHostsOptions {
  readonly port?: number | undefined;
  readonly includeAllOnline?: boolean | undefined;
  readonly requiredTag?: string | undefined;
  readonly localIdentity: Ed25519KeyPair;
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly defaultCertsDir?: string | undefined;
  readonly clientCertPath?: string | undefined;
  readonly clientKeyPath?: string | undefined;
  readonly caCertPath?: string | undefined;
  readonly probeTimeoutMs?: number | undefined;
  readonly socketPath?: string | undefined;
  readonly cliBinaryPath?: string | undefined;
  readonly bypassCache?: boolean | undefined;
  readonly concurrency?: number | undefined;
  readonly knownTargetHostIds?: ReadonlyMap<string, string> | undefined;
}

function resolveOptionalFile(
  explicitPath: string | undefined,
  defaultDir: string | undefined,
  names: readonly string[],
): Buffer | undefined {
  if (explicitPath && existsSync(explicitPath)) {
    return readFileSync(explicitPath);
  }
  if (defaultDir) {
    for (const name of names) {
      const candidate = join(defaultDir, name);
      if (existsSync(candidate)) {
        return readFileSync(candidate);
      }
    }
  }
  return undefined;
}

function certSha256Hex(cert: PeerCertificate | undefined): string | undefined {
  if (!cert) return undefined;
  if (typeof cert.fingerprint256 === 'string' && cert.fingerprint256.length > 0) {
    return cert.fingerprint256.replace(/:/g, '').trim().toLowerCase();
  }
  if (cert.raw && cert.raw.length > 0) {
    return createHash('sha256').update(cert.raw).digest('hex').toLowerCase();
  }
  return undefined;
}

function choosePeerAddress(peer: OverlayPeerInfo): string | null {
  if (peer.dnsName) return peer.dnsName;
  const v4 = peer.tailscaleIps.find((ip) => isIPv4(ip));
  if (v4) return v4;
  return peer.tailscaleIps[0] ?? null;
}

function formatHostForUrl(host: string): string {
  return isIP(host) === 6 && !host.startsWith('[') ? `[${host}]` : host;
}

function verifyOverlayCardFingerprint(
  verifiedCard: HostCard,
  presentedFingerprint: string | undefined,
  tlsMode: HttpsTlsMode,
): string | null {
  // Anti-MITM fingerprint verification: if the Ed25519-signed card advertises TLS
  // cert fingerprints for overlay-https/https-mtls, the live TLS socket cert MUST match one.
  // In pinned-pop mode, fail closed if no valid fingerprint is advertised.
  const advertisedFingerprints = verifiedCard.transports
    .filter(
      (t) =>
        (t.kind === 'overlay-https' || t.kind === 'https-mtls') &&
        typeof t.certFingerprintSha256 === 'string',
    )
    .map((t) => t.certFingerprintSha256!.replace(/:/g, '').trim().toLowerCase())
    .filter((fp) => /^[a-f0-9]{64}$/.test(fp));

  if (tlsMode === 'pinned-pop' && advertisedFingerprints.length === 0) {
    return 'Signed HostCard advertises no valid TLS certificate fingerprint for pinned-pop discovery';
  }

  if (advertisedFingerprints.length > 0) {
    const matched =
      typeof presentedFingerprint === 'string' &&
      /^[a-f0-9]{64}$/.test(presentedFingerprint) &&
      advertisedFingerprints.some((fp) => timingSafeEqualStrings(presentedFingerprint, fp));
    if (!matched) {
      return 'TLS certificate fingerprint does not match signed HostCard';
    }
  }
  return null;
}

function postOverlayDiscoveryJsonRpc(opts: {
  readonly endpoint: string;
  readonly path: string;
  readonly method: string;
  readonly params: Record<string, unknown>;
  readonly extraHeaders?: Readonly<Record<string, string>> | undefined;
  readonly tlsMode: HttpsTlsMode;
  readonly targetHostId: string;
  readonly localIdentity: Ed25519KeyPair;
  readonly clientCert?: Buffer | undefined;
  readonly clientKey?: Buffer | undefined;
  readonly caCert?: Buffer | undefined;
  readonly timeoutMs: number;
}): Promise<{
  readonly statusCode?: number | undefined;
  readonly text?: string | undefined;
  readonly certFingerprintSha256?: string | undefined;
  readonly transportError?: string | undefined;
}> {
  const rpcUrl = new URL(opts.path, opts.endpoint);
  const reqId = randomUUID();
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: reqId,
    method: opts.method,
    params: opts.params,
  });

  const pathAndQuery = `${rpcUrl.pathname}${rpcUrl.search}`;
  const popHeaders = signHttpPopHeaders({
    method: 'POST',
    pathAndQuery,
    targetHostId: opts.targetHostId,
    peerHostId: opts.localIdentity.hostId,
    privateKeyPem: opts.localIdentity.privateKeyPem,
    body,
  });

  const reqOpts: HttpsRequestOptions = {
    protocol: rpcUrl.protocol,
    hostname: rpcUrl.hostname,
    port: rpcUrl.port ? Number(rpcUrl.port) : 443,
    path: pathAndQuery,
    method: 'POST',
    minVersion: 'TLSv1.3',
    ...(opts.tlsMode === 'mtls' && opts.clientCert ? { cert: opts.clientCert } : {}),
    ...(opts.tlsMode === 'mtls' && opts.clientKey ? { key: opts.clientKey } : {}),
    ...(opts.tlsMode === 'mtls' && opts.caCert ? { ca: opts.caCert } : {}),
    ...(opts.tlsMode === 'system-ca-pop' && opts.caCert ? { ca: opts.caCert } : {}),
    ...(opts.tlsMode === 'pinned-pop' ? { agent: false } : {}),
    rejectUnauthorized: opts.tlsMode !== 'pinned-pop',
    headers: {
      'Content-Type': 'application/json',
      'Content-Length': String(Buffer.byteLength(body, 'utf8')),
      'X-Request-Id': reqId,
      ...(opts.extraHeaders ?? {}),
      ...popHeaders,
    },
  };

  return new Promise((resolvePromise) => {
    let settled = false;
    let presentedFingerprint: string | undefined;

    const finish = (res: {
      readonly statusCode?: number | undefined;
      readonly text?: string | undefined;
      readonly certFingerprintSha256?: string | undefined;
      readonly transportError?: string | undefined;
    }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise(res);
    };

    const req = httpsRequest(reqOpts, (res) => {
      const tlsSock = res.socket as import('node:tls').TLSSocket;
      if (typeof tlsSock.getPeerCertificate === 'function') {
        presentedFingerprint = certSha256Hex(tlsSock.getPeerCertificate(false));
      }
      const MAX_DISCOVERY_RESPONSE_BYTES = 512 * 1024;
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let oversized = false;
      res.on('data', (c: Buffer) => {
        if (oversized) return;
        totalBytes += c.byteLength;
        if (totalBytes > MAX_DISCOVERY_RESPONSE_BYTES) {
          oversized = true;
          res.destroy();
          finish({
            ...(presentedFingerprint ? { certFingerprintSha256: presentedFingerprint } : {}),
            transportError: `Discovery response exceeded ${MAX_DISCOVERY_RESPONSE_BYTES} byte limit.`,
          });
          return;
        }
        chunks.push(c);
      });
      res.on('end', () => {
        if (oversized) return;
        finish({
          statusCode: res.statusCode ?? 500,
          text: Buffer.concat(chunks, totalBytes).toString('utf8'),
          ...(presentedFingerprint ? { certFingerprintSha256: presentedFingerprint } : {}),
        });
      });
      res.on('error', (err) => {
        finish({
          ...(presentedFingerprint ? { certFingerprintSha256: presentedFingerprint } : {}),
          transportError: err.message,
        });
      });
    });

    const timer = setTimeout(() => {
      req.destroy(new Error(`Overlay host probe timed out after ${opts.timeoutMs}ms`));
      finish({ transportError: `Probe timed out after ${opts.timeoutMs}ms` });
    }, opts.timeoutMs);
    timer.unref();

    req.on('error', (err) => {
      finish({
        ...(presentedFingerprint ? { certFingerprintSha256: presentedFingerprint } : {}),
        transportError: err.message,
      });
    });

    req.write(body);
    req.end();
  });
}

async function probeSingleOverlayHostCard(opts: {
  readonly endpoint: string;
  readonly tlsMode: HttpsTlsMode;
  readonly targetHostId: string;
  readonly localIdentity: Ed25519KeyPair;
  readonly clientCert?: Buffer | undefined;
  readonly clientKey?: Buffer | undefined;
  readonly caCert?: Buffer | undefined;
  readonly timeoutMs: number;
}): Promise<{
  readonly card?: HostCard | undefined;
  readonly agentCard?: Record<string, unknown> | undefined;
  readonly a2aBinding?: A2aProtocolBinding | undefined;
  readonly certFingerprintSha256?: string | undefined;
  readonly error?: string | undefined;
}> {
  // Phase 1: probe A2A v1.0 GetExtendedAgentCard first; fall back to legacy POST /rpc host/card.
  const a2aResp = await postOverlayDiscoveryJsonRpc({
    ...opts,
    path: '/a2a',
    method: 'GetExtendedAgentCard',
    params: { tenant: '' },
    extraHeaders: {
      [A2A_VERSION_HEADER]: A2A_PROTOCOL_VERSION,
      [HTTP_EXTENSION_HEADER]: AG_A2A_EXT.HOST_TELEMETRY,
    },
  });

  if (a2aResp.transportError) {
    return {
      ...(a2aResp.certFingerprintSha256
        ? { certFingerprintSha256: a2aResp.certFingerprintSha256 }
        : {}),
      error: a2aResp.transportError,
    };
  }

  if ((a2aResp.statusCode ?? 500) < 400 && a2aResp.text) {
    try {
      const parsed = JSON.parse(a2aResp.text) as {
        result?: unknown;
        error?: { code?: number; message?: string };
      };
      if (
        !parsed.error &&
        parsed.result &&
        typeof parsed.result === 'object' &&
        !Array.isArray(parsed.result)
      ) {
        const rawAgentCard = parsed.result as Record<string, unknown>;
        const looksLikeLegacyHostCard =
          rawAgentCard['schemaVersion'] === 1 &&
          typeof rawAgentCard['signature'] === 'string' &&
          !('supportedInterfaces' in rawAgentCard) &&
          !('signatures' in rawAgentCard);
        if (!looksLikeLegacyHostCard) {
          const sigCheck = await verifyFleetAgentCard(
            rawAgentCard,
            undefined,
            opts.targetHostId || undefined,
          );
          if (!sigCheck.valid) {
            // Never return an unverified/MITM-presented TLS cert fingerprint on signature failure.
            return {
              error: `Invalid AgentCard signature: ${sigCheck.reason}`,
            };
          }
          const projected = extractHostCardFromAgentCard(rawAgentCard);
          if (projected) {
            const fpErr = verifyOverlayCardFingerprint(
              projected,
              a2aResp.certFingerprintSha256,
              opts.tlsMode,
            );
            if (fpErr) {
              return { error: fpErr };
            }
            return {
              card: projected,
              agentCard: rawAgentCard,
              a2aBinding: selectPreferredA2aBinding(rawAgentCard),
              ...(a2aResp.certFingerprintSha256
                ? { certFingerprintSha256: a2aResp.certFingerprintSha256 }
                : {}),
            };
          }
        }
      }
    } catch {
      // Fall through to legacy POST /rpc host/card probe
    }
  }

  const reqId = randomUUID();
  const legacyResp = await postOverlayDiscoveryJsonRpc({
    ...opts,
    path: '/rpc',
    method: 'host/card',
    params: { requestId: reqId },
  });
  const presentedFingerprint = legacyResp.certFingerprintSha256;

  if (legacyResp.transportError) {
    return {
      ...(presentedFingerprint ? { certFingerprintSha256: presentedFingerprint } : {}),
      error: legacyResp.transportError,
    };
  }

  const statusCode = legacyResp.statusCode ?? 500;
  const text = legacyResp.text ?? '';
  if (statusCode >= 400) {
    return {
      ...(presentedFingerprint ? { certFingerprintSha256: presentedFingerprint } : {}),
      error: `HTTP ${statusCode}: ${text.slice(0, 200)}`,
    };
  }

  try {
    const parsed = JSON.parse(text) as { result?: HostCard; error?: { message?: string } };
    if (parsed.error) {
      return {
        ...(presentedFingerprint ? { certFingerprintSha256: presentedFingerprint } : {}),
        error: parsed.error.message || 'Remote RPC error',
      };
    }
    if (!parsed.result) {
      return {
        ...(presentedFingerprint ? { certFingerprintSha256: presentedFingerprint } : {}),
        error: 'Missing HostCard result',
      };
    }
    const check = verifyHostCard(parsed.result);
    if (!check.valid) {
      return {
        ...(presentedFingerprint ? { certFingerprintSha256: presentedFingerprint } : {}),
        error: `Invalid HostCard signature: ${check.reason}`,
      };
    }
    const verifiedCard = check.card ?? parsed.result;
    const fpErr = verifyOverlayCardFingerprint(verifiedCard, presentedFingerprint, opts.tlsMode);
    if (fpErr) {
      return { error: fpErr };
    }

    return {
      card: verifiedCard,
      ...(presentedFingerprint ? { certFingerprintSha256: presentedFingerprint } : {}),
    };
  } catch (err) {
    return {
      ...(presentedFingerprint ? { certFingerprintSha256: presentedFingerprint } : {}),
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Discovers candidate `antigravity-remote` hosts on the active Tailnet:
 * filters peers by `requiredTag` (default `'tag:ag-host'`) or matching `ownerLoginName`
 * (or `includeAllOnline`), concurrently probes `POST /rpc host/card` (bounded concurrency = 8,
 * 2500ms timeout) using Ed25519 Request PoP, and verifies each returned `HostCard` signature.
 */
export async function discoverOverlayHosts(
  opts: DiscoverOverlayHostsOptions,
): Promise<readonly DiscoveredOverlayHost[]> {
  const probe = await probeOverlayAvailability({
    socketPath: opts.socketPath,
    cliBinaryPath: opts.cliBinaryPath,
    timeoutMs: Math.min(opts.probeTimeoutMs ?? DEFAULT_DISCOVERY_TIMEOUT_MS, 500),
    bypassCache: opts.bypassCache ?? true,
  });

  if (!probe.available) {
    return [];
  }

  const requiredTag = opts.requiredTag ?? 'tag:ag-host';
  const selfOwner = probe.self?.ownerLoginName?.toLowerCase();
  const candidates = probe.peers.filter((peer) => {
    if (!peer.online) return false;
    if (!choosePeerAddress(peer)) return false;
    if (opts.includeAllOnline) return true;
    if (peer.tags.includes(requiredTag)) return true;
    if (selfOwner && peer.ownerLoginName && peer.ownerLoginName.toLowerCase() === selfOwner) {
      return true;
    }
    return false;
  });

  if (candidates.length === 0) {
    return [];
  }

  const caCertForAutoDetect = resolveOptionalFile(opts.caCertPath, opts.defaultCertsDir, [
    'ca.crt',
    'ca.pem',
  ]);
  const effectiveTlsMode: HttpsTlsMode =
    opts.tlsMode ?? (caCertForAutoDetect ? 'mtls' : 'pinned-pop');
  const clientCert =
    effectiveTlsMode === 'mtls'
      ? resolveOptionalFile(opts.clientCertPath, opts.defaultCertsDir, [
          'host.crt',
          'client.crt',
          'client.pem',
        ])
      : undefined;
  const clientKey =
    effectiveTlsMode === 'mtls'
      ? resolveOptionalFile(opts.clientKeyPath, opts.defaultCertsDir, ['host.key', 'client.key'])
      : undefined;
  const caCert =
    effectiveTlsMode === 'mtls'
      ? caCertForAutoDetect
      : effectiveTlsMode === 'system-ca-pop' && opts.caCertPath && existsSync(opts.caCertPath)
        ? readFileSync(opts.caCertPath)
        : undefined;

  const port = opts.port ?? DEFAULT_DISCOVERY_PORT;
  const timeoutMs = opts.probeTimeoutMs ?? DEFAULT_DISCOVERY_TIMEOUT_MS;
  const concurrency = Math.max(1, opts.concurrency ?? DEFAULT_DISCOVERY_CONCURRENCY);

  const results = new Array<DiscoveredOverlayHost>(candidates.length);
  let cursor = 0;

  const worker = async () => {
    while (true) {
      const idx = cursor;
      cursor += 1;
      if (idx >= candidates.length) return;

      const peer = candidates[idx]!;
      const host = choosePeerAddress(peer)!;
      const endpoint = `https://${formatHostForUrl(host)}:${port}`;
      const knownTargetId =
        opts.knownTargetHostIds?.get(peer.overlayNodeStableId) ??
        opts.knownTargetHostIds?.get(peer.dnsName) ??
        '';

      const probed = await probeSingleOverlayHostCard({
        endpoint,
        tlsMode: effectiveTlsMode,
        targetHostId: knownTargetId,
        localIdentity: opts.localIdentity,
        clientCert,
        clientKey,
        caCert,
        timeoutMs,
      });

      results[idx] = {
        peer,
        endpoint,
        tlsMode: effectiveTlsMode,
        ...(probed.certFingerprintSha256
          ? { certFingerprintSha256: probed.certFingerprintSha256 }
          : {}),
        ...(probed.card ? { card: probed.card } : {}),
        ...(probed.agentCard ? { agentCard: probed.agentCard } : {}),
        ...(probed.a2aBinding ? { a2aBinding: probed.a2aBinding } : {}),
        ...(probed.error ? { probeError: probed.error } : {}),
      };
    }
  };

  const workerCount = Math.min(concurrency, candidates.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}
