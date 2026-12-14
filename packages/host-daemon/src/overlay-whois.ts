import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { isIP, isIPv4, isIPv6 } from 'node:net';
import { join } from 'node:path';
import {
  deriveHostId,
  type OverlayWhoisAttestation,
} from '@ag-remote/protocol';

export const WINDOWS_TAILSCALED_PIPE =
  '\\\\.\\pipe\\ProtectedPrefix\\Administrators\\Tailscale\\tailscaled';

export const UNIX_TAILSCALED_SOCKETS = [
  '/var/run/tailscale/tailscaled.sock',
  '/run/tailscale/tailscaled.sock',
] as const;

export const MACOS_TAILSCALE_CLI = '/Applications/Tailscale.app/Contents/MacOS/Tailscale';
export const WINDOWS_TAILSCALE_CLI = 'C:\\Program Files\\Tailscale\\tailscale.exe';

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

const DEFAULT_WHOIS_TIMEOUT_MS = 1_000;
const DEFAULT_CACHE_TTL_MS = 15_000;
const DEFAULT_MAX_CACHE_ENTRIES = 256;
const MAX_LOCALAPI_WHOIS_BYTES = 1024 * 1024;
const STRICT_WHOIS_ADDR_RE =
  /^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]):\d{1,5}$/;

export function normalizeOverlayRemoteIp(rawIp: string): string {
  const ip = rawIp.trim().replace(/^\[|\]$/g, '').toLowerCase();
  return ip.startsWith('::ffff:') ? ip.slice('::ffff:'.length) : ip;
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

export function isTailnetIp(rawIp: string): boolean {
  const normalized = normalizeOverlayRemoteIp(rawIp);
  if (!normalized) return false;
  if (isTailnetIpv4(normalized)) return true;
  if (isIPv6(normalized) && normalized.startsWith('fd7a:115c:a1e0:')) {
    return true;
  }
  return false;
}

function isLoopbackIp(normalizedIp: string): boolean {
  return normalizedIp === '127.0.0.1' || normalizedIp === '::1';
}

function isWindowsNamedPipe(path: string): boolean {
  return path.startsWith('\\\\.\\pipe\\') || path.startsWith('//./pipe/');
}

/**
 * Formats a kernel-socket `(remoteIp, remotePort)` into the canonical `addr`
 * query parameter expected by `tailscaled` `/localapi/v0/whois?addr=...`:
 * - Unwraps IPv4-mapped IPv6 (`::ffff:100.64.0.5` -> `100.64.0.5:port`)
 * - Brackets pure IPv6 (`fd7a:115c:a1e0::5` -> `[fd7a:115c:a1e0::5]:port`)
 */
export function formatWhoisAddr(remoteIp: string, remotePort: number): string {
  if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) {
    throw new Error(`Invalid remotePort for overlay whois: ${String(remotePort)}`);
  }
  const normalized = normalizeOverlayRemoteIp(remoteIp);
  const family = isIP(normalized);
  if (family === 4) {
    return `${normalized}:${remotePort}`;
  }
  if (family === 6) {
    return `[${normalized}]:${remotePort}`;
  }
  throw new Error(`Invalid remoteIp for overlay whois: "${remoteIp}"`);
}

export interface OverlayWhoisIdentity {
  readonly nodeId: number;
  readonly overlayNodeStableId: string;
  readonly nodeName: string;
  readonly tailnetIp: string;
  readonly machineAuthorized: boolean;
  readonly keyExpiry?: string | undefined;
  readonly isTagged: boolean;
  readonly tags: readonly string[];
  /** Lowercased email when user-owned; ALWAYS undefined when `isTagged === true`. */
  readonly email?: string | undefined;
  /** Email domain (Workspace `hd` candidate); undefined for tagged nodes. */
  readonly domain?: string | undefined;
  readonly userId: number;
  readonly displayName?: string | undefined;
}

export interface OverlayWhoisVerifierOptions {
  readonly socketPath?: string | undefined;
  readonly cliBinaryPath?: string | undefined;
  readonly timeoutMs?: number | undefined;
  readonly expectedTailnetDomain?: string | undefined;
  readonly cacheTtlMs?: number | undefined;
  readonly maxCacheEntries?: number | undefined;
  readonly onTaggedDeviceRejected?:
    | ((identity: OverlayWhoisIdentity, claimedPeerId: string) => void)
    | undefined;
  /**
   * Test-only opt-in permitting loopback (`127.0.0.1` / `::1`) sockets to query a mock LocalAPI.
   * Defaults strictly to `false` (only `100.64.0.0/10` and `fd7a:115c:a1e0::/48` are queried).
   */
  readonly allowLoopbackForTesting?: boolean | undefined;
}

/** Matches Plan 1's canonical `HostHttpsServerOptions.overlayWhoisVerifier` callback signature. */
export type OverlayWhoisVerifyFn = (
  remoteIp: string,
  remotePort: number,
  claimedPeerId: string,
  claimedPubKeyPem: string,
) => Promise<OverlayWhoisAttestation | null>;

interface CachedWhoisEntry {
  readonly identity: OverlayWhoisIdentity;
  readonly expiresAtMs: number;
}

class LocalApiHttpError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number, bodySnippet: string) {
    super(`LocalAPI HTTP ${statusCode}: ${bodySnippet}`);
    this.name = 'LocalApiHttpError';
    this.statusCode = statusCode;
  }
}

export function isWindowsPipeImpersonationOrAuthError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const code = (err as NodeJS.ErrnoException).code;
  if (code === 'ENOENT' || code === 'ECONNREFUSED' || code === 'ENOTSOCK') {
    return false;
  }
  if (code === 'EACCES' || code === 'EPERM') {
    return true;
  }
  if (err instanceof LocalApiHttpError && err.statusCode === 401) {
    return true;
  }
  const msg = err.message;
  return /\bHTTP 401\b/.test(msg) || /impersonate/i.test(msg);
}

function queryLocalApiJsonOverSocket(
  socketPath: string,
  path: string,
  timeoutMs: number,
): Promise<unknown> {
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const finishOk = (val: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise(val);
    };
    const finishErr = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rejectPromise(err);
    };

    const req = httpRequest(
      {
        socketPath,
        path,
        method: 'GET',
        headers: {
          Host: 'local-tailscaled.sock',
          Accept: 'application/json',
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total > MAX_LOCALAPI_WHOIS_BYTES) {
            req.destroy();
            finishErr(new Error('LocalAPI response exceeded size limit.'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          if ((res.statusCode ?? 500) !== 200) {
            finishErr(new LocalApiHttpError(res.statusCode ?? 500, text.slice(0, 256)));
            return;
          }
          try {
            finishOk(JSON.parse(text));
          } catch (err) {
            finishErr(
              new Error(
                `LocalAPI returned invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
              ),
            );
          }
        });
        res.on('error', (err) => finishErr(err));
      },
    );

    const timer = setTimeout(() => {
      const err = new Error(`LocalAPI request timed out after ${timeoutMs}ms`);
      req.destroy(err);
      finishErr(err);
    }, Math.max(20, timeoutMs));
    timer.unref();

    req.on('error', (err) => finishErr(err));
    req.end();
  });
}

export type WhoisCliExecFileFn = (
  file: string,
  args: readonly string[],
  options: {
    readonly timeout: number;
    readonly maxBuffer: number;
    readonly windowsHide: boolean;
    readonly shell: false;
  },
) => Promise<string>;

function defaultWhoisCliExecFile(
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

export async function queryCliWhois(
  cliBinaryPath: string,
  addr: string,
  timeoutMs: number,
  execFileFn: WhoisCliExecFileFn = defaultWhoisCliExecFile,
): Promise<unknown> {
  if (!STRICT_WHOIS_ADDR_RE.test(addr)) {
    throw new Error(`Rejected unsafe whois address for CLI fallback: "${addr}"`);
  }
  const stdout = await execFileFn(cliBinaryPath, ['whois', '--json', addr], {
    timeout: Math.max(100, timeoutMs),
    maxBuffer: MAX_LOCALAPI_WHOIS_BYTES,
    windowsHide: true,
    shell: false,
  });
  try {
    return JSON.parse(stdout);
  } catch (parseErr) {
    throw new Error(
      `Tailscale CLI whois returned invalid JSON: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`,
    );
  }
}

export async function queryCliStatus(
  cliBinaryPath: string,
  timeoutMs: number,
  execFileFn: WhoisCliExecFileFn = defaultWhoisCliExecFile,
): Promise<unknown> {
  const stdout = await execFileFn(cliBinaryPath, ['status', '--json'], {
    timeout: Math.max(100, timeoutMs),
    maxBuffer: MAX_LOCALAPI_WHOIS_BYTES,
    windowsHide: true,
    shell: false,
  });
  try {
    return JSON.parse(stdout);
  } catch (parseErr) {
    throw new Error(
      `Tailscale CLI status returned invalid JSON: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`,
    );
  }
}

/**
 * Queries Windows `tailscaled` named pipe first (fast-fail `ENOENT` in <1ms with zero subprocess spawn).
 * When the pipe exists and returns an impersonation / HTTP 401 auth error (Win32 ERROR_CANNOT_IMPERSONATE),
 * falls back cleanly to `tailscale.exe` CLI when present.
 */
export async function queryWindowsLocalApiWithCliFallback(opts: {
  readonly pipePath: string;
  readonly apiPath: string;
  readonly socketTimeoutMs: number;
  readonly cliBinaryPath?: string | undefined;
  readonly cliFallback: (cliBin: string, cliTimeoutMs: number) => Promise<unknown>;
  readonly cliExists?: ((path: string) => boolean) | undefined;
}): Promise<unknown> {
  try {
    return await queryLocalApiJsonOverSocket(opts.pipePath, opts.apiPath, opts.socketTimeoutMs);
  } catch (err) {
    if (isWindowsPipeImpersonationOrAuthError(err)) {
      const cliBin = resolveWindowsTailscaleCliPath(opts.cliBinaryPath);
      const checkExists = opts.cliExists ?? existsSync;
      if (checkExists(cliBin)) {
        return opts.cliFallback(cliBin, Math.max(2_000, opts.socketTimeoutMs));
      }
    }
    throw err;
  }
}

function parseWhoisResponse(
  rawJson: unknown,
  tailnetIp: string,
  expectedTailnetDomain?: string,
): OverlayWhoisIdentity {
  if (!rawJson || typeof rawJson !== 'object' || Array.isArray(rawJson)) {
    throw new Error('Overlay whois returned non-object response.');
  }
  const root = rawJson as Record<string, unknown>;
  const node =
    root['Node'] && typeof root['Node'] === 'object' && !Array.isArray(root['Node'])
      ? (root['Node'] as Record<string, unknown>)
      : null;
  if (!node) {
    throw new Error('Overlay whois response missing Node record.');
  }

  const stableId =
    typeof node['StableID'] === 'string' && node['StableID'].trim().length > 0
      ? node['StableID'].trim()
      : typeof node['ID'] === 'string' && node['ID'].trim().length > 0
        ? node['ID'].trim()
        : '';
  if (!stableId) {
    throw new Error('Overlay whois Node missing StableID.');
  }

  const nodeId = typeof node['ID'] === 'number' && Number.isFinite(node['ID']) ? node['ID'] : 0;
  const nodeName =
    typeof node['Name'] === 'string'
      ? node['Name'].trim().replace(/\.+$/, '').toLowerCase()
      : typeof node['ComputedName'] === 'string'
        ? node['ComputedName'].trim().replace(/\.+$/, '').toLowerCase()
        : '';

  // Fail closed if node is not authorized in Tailscale / Headscale
  const machineAuthorized = node['MachineAuthorized'] === true;
  if (!machineAuthorized) {
    throw new Error(`Overlay whois rejected: node "${stableId}" is not MachineAuthorized.`);
  }

  // Fail closed if KeyExpiry is set and in the past (ignoring Go zero-time "0001-01-01T00:00:00Z")
  let keyExpiry: string | undefined;
  const rawExpiry = node['KeyExpiry'];
  if (typeof rawExpiry === 'string' && rawExpiry.trim().length > 0) {
    const trimmedExp = rawExpiry.trim();
    if (!trimmedExp.startsWith('0001-01-01')) {
      const expMs = Date.parse(trimmedExp);
      if (!Number.isFinite(expMs)) {
        throw new Error(
          `Overlay whois rejected: node "${stableId}" has unparseable KeyExpiry "${trimmedExp}".`,
        );
      }
      if (expMs <= Date.now()) {
        throw new Error(
          `Overlay whois rejected: node "${stableId}" WireGuard key expired at ${trimmedExp}.`,
        );
      }
      keyExpiry = trimmedExp;
    }
  }

  if (expectedTailnetDomain) {
    const normDomain = expectedTailnetDomain.trim().replace(/^\.+|\.+$/g, '').toLowerCase();
    if (normDomain && nodeName !== normDomain && !nodeName.endsWith(`.${normDomain}`)) {
      throw new Error(
        `Overlay whois rejected: node "${nodeName || stableId}" is outside expected tailnet domain "${normDomain}".`,
      );
    }
  }

  const userProfile =
    root['UserProfile'] &&
    typeof root['UserProfile'] === 'object' &&
    !Array.isArray(root['UserProfile'])
      ? (root['UserProfile'] as Record<string, unknown>)
      : {};

  const tags = Array.isArray(node['Tags'])
    ? (node['Tags'] as unknown[])
        .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
        .map((t) => t.trim())
    : [];

  const rawLogin =
    typeof userProfile['LoginName'] === 'string' ? userProfile['LoginName'].trim() : '';

  // CRITICAL SECURITY INVARIANT:
  // Tagged nodes (`tag:ag-host`, etc.) have synthetic LoginName "tagged-devices" and/or non-empty Node.Tags.
  // NEVER expose an email/domain for tagged nodes so they can NEVER trigger email-based auto-enrollment!
  const isTagged = tags.length > 0 || rawLogin.toLowerCase() === 'tagged-devices';

  let email: string | undefined;
  let domain: string | undefined;
  if (!isTagged && rawLogin.includes('@')) {
    const lowerEmail = rawLogin.toLowerCase();
    const atIdx = lowerEmail.indexOf('@');
    if (atIdx > 0 && atIdx < lowerEmail.length - 1) {
      email = lowerEmail;
      domain = lowerEmail.slice(atIdx + 1);
    }
  }

  const userId =
    typeof userProfile['ID'] === 'number' && Number.isFinite(userProfile['ID'])
      ? userProfile['ID']
      : typeof node['User'] === 'number' && Number.isFinite(node['User'])
        ? node['User']
        : 0;
  const displayName =
    typeof userProfile['DisplayName'] === 'string' && userProfile['DisplayName'].trim().length > 0
      ? userProfile['DisplayName'].trim()
      : undefined;

  return {
    nodeId,
    overlayNodeStableId: stableId,
    nodeName,
    tailnetIp,
    machineAuthorized,
    ...(keyExpiry !== undefined ? { keyExpiry } : {}),
    isTagged,
    tags,
    ...(email !== undefined ? { email } : {}),
    ...(domain !== undefined ? { domain } : {}),
    userId,
    ...(displayName !== undefined ? { displayName } : {}),
  };
}

/**
 * Brokerless Tailscale / Headscale LocalAPI `/localapi/v0/whois` identity verifier.
 *
 * - Queries only kernel-socket `(remoteIp, remotePort)` on Tailnet addresses (`100.64.0.0/10` or `fd7a:115c:a1e0::/48`).
 * - Uses Windows `ProtectedPrefix\Administrators` named pipe (with validated `tailscale.exe` CLI fallback on HTTP 401 pipe-impersonation errors), Unix domain sockets, or validated macOS CLI fallback.
 * - Rejects `!MachineAuthorized` and expired `KeyExpiry` fail-closed.
 * - Fails closed on `"tagged-devices"` / non-empty `Node.Tags` (returns `null` from `verify()`, never email-auto-enrolls).
 * - Uses connection-scoped `WeakMap` + bounded `(ip:port)` LRU cache (max 256, 15s TTL) while NEVER caching revocation.
 */
export class OverlayWhoisVerifier {
  readonly #opts: OverlayWhoisVerifierOptions;
  readonly #timeoutMs: number;
  readonly #cacheTtlMs: number;
  readonly #maxCacheEntries: number;
  readonly #socketCache = new WeakMap<object, CachedWhoisEntry>();
  readonly #addrCache = new Map<string, CachedWhoisEntry>();

  constructor(opts: OverlayWhoisVerifierOptions = {}) {
    this.#opts = opts;
    this.#timeoutMs = opts.timeoutMs ?? DEFAULT_WHOIS_TIMEOUT_MS;
    this.#cacheTtlMs = Math.max(0, opts.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS);
    this.#maxCacheEntries = Math.max(1, opts.maxCacheEntries ?? DEFAULT_MAX_CACHE_ENTRIES);
  }

  clearCache(): void {
    this.#addrCache.clear();
  }

  isEligibleRemoteIp(rawIp: string): boolean {
    const norm = normalizeOverlayRemoteIp(rawIp);
    if (!norm) return false;
    if (isTailnetIp(norm)) return true;
    if (this.#opts.allowLoopbackForTesting === true && isLoopbackIp(norm)) {
      return true;
    }
    return false;
  }

  async #fetchRawWhois(addr: string): Promise<unknown> {
    const path = `/localapi/v0/whois?addr=${encodeURIComponent(addr)}`;

    if (this.#opts.socketPath !== undefined) {
      const sock = this.#opts.socketPath;
      if (!isWindowsNamedPipe(sock) && !existsSync(sock)) {
        throw new Error(`Overlay whois LocalAPI socket not found: ${sock}`);
      }
      return queryLocalApiJsonOverSocket(sock, path, this.#timeoutMs);
    }

    if (process.platform === 'win32') {
      return queryWindowsLocalApiWithCliFallback({
        pipePath: WINDOWS_TAILSCALED_PIPE,
        apiPath: path,
        socketTimeoutMs: this.#timeoutMs,
        cliBinaryPath: this.#opts.cliBinaryPath,
        cliFallback: (cliBin, cliTimeoutMs) => queryCliWhois(cliBin, addr, cliTimeoutMs),
      });
    }

    const unixSock = UNIX_TAILSCALED_SOCKETS.find((p) => existsSync(p));
    if (unixSock) {
      return queryLocalApiJsonOverSocket(unixSock, path, this.#timeoutMs);
    }

    if (process.platform === 'darwin' || this.#opts.cliBinaryPath !== undefined) {
      const cliBin = this.#opts.cliBinaryPath ?? MACOS_TAILSCALE_CLI;
      if (existsSync(cliBin)) {
        return queryCliWhois(cliBin, addr, Math.max(2_000, this.#timeoutMs));
      }
    }

    throw new Error('tailscaled LocalAPI socket/pipe is unavailable for overlay whois.');
  }

  #rememberAddr(addr: string, entry: CachedWhoisEntry): void {
    if (this.#cacheTtlMs <= 0) return;
    if (this.#addrCache.has(addr)) {
      this.#addrCache.delete(addr);
    } else if (this.#addrCache.size >= this.#maxCacheEntries) {
      const oldestKey = this.#addrCache.keys().next().value;
      if (oldestKey !== undefined) {
        this.#addrCache.delete(oldestKey);
      }
    }
    this.#addrCache.set(addr, entry);
  }

  /**
   * Resolves the WireGuard peer identity for an incoming Tailnet TCP/TLS `(remoteIp, remotePort)`.
   * Returns `null` if `remoteIp` is not a Tailnet address (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`).
   * Throws fail-closed if `remoteIp` IS a Tailnet address but LocalAPI whois fails,
   * the node is unauthorized, or its WireGuard node key is expired.
   */
  async resolveRemotePeer(
    remoteIp: string,
    remotePort: number,
    socketKey?: object,
  ): Promise<OverlayWhoisIdentity | null> {
    const normalizedIp = normalizeOverlayRemoteIp(remoteIp);
    if (!this.isEligibleRemoteIp(normalizedIp)) {
      return null;
    }

    const addr = formatWhoisAddr(normalizedIp, remotePort);
    const nowMs = Date.now();

    if (this.#cacheTtlMs > 0) {
      if (socketKey) {
        const sockHit = this.#socketCache.get(socketKey);
        if (sockHit && sockHit.expiresAtMs > nowMs) {
          return sockHit.identity;
        }
      }
      const addrHit = this.#addrCache.get(addr);
      if (addrHit) {
        if (addrHit.expiresAtMs > nowMs) {
          // Promote in LRU map
          this.#addrCache.delete(addr);
          this.#addrCache.set(addr, addrHit);
          if (socketKey) {
            this.#socketCache.set(socketKey, addrHit);
          }
          return addrHit.identity;
        }
        this.#addrCache.delete(addr);
      }
    }

    const rawJson = await this.#fetchRawWhois(addr);
    const identity = parseWhoisResponse(
      rawJson,
      normalizedIp,
      this.#opts.expectedTailnetDomain,
    );

    if (this.#cacheTtlMs > 0) {
      const cached: CachedWhoisEntry = {
        identity,
        expiresAtMs: Date.now() + this.#cacheTtlMs,
      };
      if (socketKey) {
        this.#socketCache.set(socketKey, cached);
      }
      this.#rememberAddr(addr, cached);
    }

    return identity;
  }

  /**
   * Plan 1 `HostHttpsServerOptions.overlayWhoisVerifier` callback implementation
   * (wired via `verifier.verify.bind(verifier)`).
   * Returns a verified `OverlayWhoisAttestation` (`provider: 'overlay-whois'`,
   * `overlayNodeStableId`, `verifiedByLocalApi: true`) for user-owned Tailnet nodes,
   * or `null` for non-Tailnet sockets / `tagged-devices` nodes (fail-closed!).
   */
  async verify(
    remoteIp: string,
    remotePort: number,
    claimedPeerId: string,
    claimedPubKeyPem: string,
    socketKey?: object,
  ): Promise<OverlayWhoisAttestation | null> {
    if (!claimedPeerId || !claimedPubKeyPem) {
      return null;
    }
    let derivedId: string;
    try {
      derivedId = deriveHostId(claimedPubKeyPem);
    } catch {
      return null;
    }
    if (derivedId !== claimedPeerId) {
      return null;
    }

    const identity = await this.resolveRemotePeer(remoteIp, remotePort, socketKey);
    if (!identity) {
      return null;
    }

    // Fail closed on `tagged-devices` or non-empty `Node.Tags` (NEVER email-auto-enroll!)
    if (identity.isTagged || !identity.email) {
      if (identity.isTagged) {
        this.#opts.onTaggedDeviceRejected?.(identity, claimedPeerId);
      }
      return null;
    }

    return {
      schemaVersion: 1,
      provider: 'overlay-whois',
      deviceHostId: claimedPeerId,
      devicePublicKeyPem: claimedPubKeyPem,
      overlayNodeStableId: identity.overlayNodeStableId,
      overlayIp: identity.tailnetIp,
      principal: {
        iss: 'overlay-whois',
        sub: `overlay:${identity.overlayNodeStableId}`,
        email: identity.email,
        emailVerified: true,
        ...(identity.domain !== undefined ? { hd: identity.domain } : {}),
      },
      verifiedAt: new Date().toISOString(),
      verifiedByLocalApi: true,
    };
  }
}

export interface LocalOverlaySelfStatus {
  readonly available: boolean;
  readonly overlayNodeStableId?: string | undefined;
  readonly hostName?: string | undefined;
  readonly dnsName?: string | undefined;
  readonly tailscaleIps: readonly string[];
  readonly magicDnsSuffix?: string | undefined;
}

/**
 * Lightweight LocalAPI `/localapi/v0/status` self-identity probe for `antigravity-remote-host serve`
 * startup so the daemon can automatically advertise its live `overlay-https` descriptor on `HostCard`.
 */
export async function probeLocalOverlaySelf(opts: {
  readonly socketPath?: string | undefined;
  readonly cliBinaryPath?: string | undefined;
  readonly timeoutMs?: number | undefined;
} = {}): Promise<LocalOverlaySelfStatus | null> {
  const timeoutMs = opts.timeoutMs ?? 200;
  let rawJson: unknown;
  try {
    if (opts.socketPath !== undefined) {
      if (!isWindowsNamedPipe(opts.socketPath) && !existsSync(opts.socketPath)) {
        return null;
      }
      rawJson = await queryLocalApiJsonOverSocket(opts.socketPath, '/localapi/v0/status', timeoutMs);
    } else if (process.platform === 'win32') {
      rawJson = await queryWindowsLocalApiWithCliFallback({
        pipePath: WINDOWS_TAILSCALED_PIPE,
        apiPath: '/localapi/v0/status',
        socketTimeoutMs: timeoutMs,
        cliBinaryPath: opts.cliBinaryPath,
        cliFallback: (cliBin, cliTimeoutMs) => queryCliStatus(cliBin, cliTimeoutMs),
      });
    } else {
      const unixSock = UNIX_TAILSCALED_SOCKETS.find((p) => existsSync(p));
      if (unixSock) {
        rawJson = await queryLocalApiJsonOverSocket(unixSock, '/localapi/v0/status', timeoutMs);
      } else if (process.platform === 'darwin' || opts.cliBinaryPath !== undefined) {
        const cliBin = opts.cliBinaryPath ?? MACOS_TAILSCALE_CLI;
        if (!existsSync(cliBin)) return null;
        rawJson = await queryCliStatus(cliBin, Math.max(500, timeoutMs));
      } else {
        return null;
      }
    }
  } catch {
    return null;
  }

  if (!rawJson || typeof rawJson !== 'object' || Array.isArray(rawJson)) {
    return null;
  }
  const root = rawJson as Record<string, unknown>;
  if (root['BackendState'] !== 'Running') {
    return null;
  }
  const self =
    root['Self'] && typeof root['Self'] === 'object' && !Array.isArray(root['Self'])
      ? (root['Self'] as Record<string, unknown>)
      : null;
  if (!self || self['Online'] === false) {
    return null;
  }

  const stableId =
    typeof self['StableID'] === 'string' && self['StableID'].trim().length > 0
      ? self['StableID'].trim()
      : typeof self['ID'] === 'string' && self['ID'].trim().length > 0
        ? self['ID'].trim()
        : undefined;
  const hostName =
    typeof self['HostName'] === 'string' && self['HostName'].trim().length > 0
      ? self['HostName'].trim()
      : undefined;
  const dnsName =
    typeof self['DNSName'] === 'string' && self['DNSName'].trim().length > 0
      ? self['DNSName'].trim().replace(/\.+$/, '').toLowerCase()
      : undefined;
  const tailscaleIps = Array.isArray(self['TailscaleIPs'])
    ? (self['TailscaleIPs'] as unknown[])
        .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
        .map((v) => v.trim())
    : [];
  const magicDnsSuffix =
    typeof root['MagicDNSSuffix'] === 'string' && root['MagicDNSSuffix'].trim().length > 0
      ? root['MagicDNSSuffix'].trim().replace(/\.+$/, '').toLowerCase()
      : undefined;

  return {
    available: true,
    ...(stableId !== undefined ? { overlayNodeStableId: stableId } : {}),
    ...(hostName !== undefined ? { hostName } : {}),
    ...(dnsName !== undefined ? { dnsName } : {}),
    tailscaleIps,
    ...(magicDnsSuffix !== undefined ? { magicDnsSuffix } : {}),
  };
}
