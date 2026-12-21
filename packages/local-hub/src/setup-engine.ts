import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { createConnection, isIPv4 } from 'node:net';
import { arch as osArch, hostname, networkInterfaces } from 'node:os';
import { join, resolve } from 'node:path';
import {
  canonicalJson,
  DEFAULT_A2A_GRPC_PORT,
  DEFAULT_MCP_SNAPSHOT_BYTES,
  ensureOwnerOnlyDir,
  generateFleetCaCert,
  generateSelfSignedTlsCert,
  hardenOwnerOnlyAcl,
  inspectX509Cert,
  isProcessAlive,
  issueCaSignedTlsCert,
  normalizeBrokerOrigin,
  sha256Hex,
  timingSafeEqualStrings,
  writeFileAtomic,
  type Ed25519KeyPair,
  type EventType,
  type HostArch,
  type HostPlatform,
  type HttpsTlsMode,
  type SetupCardMode,
  type SetupCardStatus,
  type SetupCheckItem,
  type SetupJob,
  type SetupJobLogEntry,
  type SetupJobStepResult,
  type SetupMode,
  type SetupModeCard,
  type SetupPlan,
  type SetupPlanOptions,
  type SetupPlanStep,
  type SetupStatusSnapshot,
} from '@ag-remote/protocol';
import { probeOverlayAvailability, type OverlayAvailability } from '@ag-remote/transport';
import { probeServiceHealth } from './remote-hub-client.js';
import type { LocalHubStore } from './store.js';

export interface ExtendedSetupPlanOptions extends SetupPlanOptions {
  readonly enableGrpc?: boolean | undefined;
  readonly grpcPort?: number | undefined;
}

export const ALL_SETUP_CARD_MODES: readonly SetupCardMode[] = [
  'core',
  'relay',
  'lan_mtls',
  'overlay',
];

const PLAN_TTL_MS = 5 * 60_000;
const MAX_STORED_JOBS = 64;
const PROBE_TIMEOUT_MS = 3500;

export interface CommandExecResult {
  readonly ok: boolean;
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly notFound?: boolean | undefined;
}

export type SetupExecFileFn = (
  file: string,
  args: readonly string[],
  opts?: { readonly timeoutMs?: number | undefined; readonly cwd?: string | undefined },
) => Promise<CommandExecResult>;

export type SetupPortProbeFn = (
  host: string,
  port: number,
  timeoutMs?: number,
) => Promise<boolean>;

export type SetupOverlayProbeFn = () => Promise<OverlayAvailability>;

export type SetupEmitEventFn = (
  type: EventType,
  payload: Record<string, unknown>,
) => void;

export interface SetupEngineDeps {
  readonly store: LocalHubStore;
  readonly identity: Ed25519KeyPair;
  readonly platform?: HostPlatform | undefined;
  readonly arch?: HostArch | undefined;
  readonly hostName?: string | undefined;
  readonly homeDir?: string | undefined;
  readonly nodeVersion?: string | undefined;
  readonly nowMs?: (() => number) | undefined;
  readonly execFileImpl?: SetupExecFileFn | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly probePortImpl?: SetupPortProbeFn | undefined;
  readonly probeOverlayImpl?: SetupOverlayProbeFn | undefined;
  readonly detectElevationImpl?: (() => Promise<boolean>) | undefined;
  readonly lanIpsImpl?: (() => readonly string[]) | undefined;
  readonly emitEvent?: SetupEmitEventFn | undefined;
}

interface CachedPlan {
  readonly plan: SetupPlan;
  readonly options: ExtendedSetupPlanOptions;
  readonly expiresAtMs: number;
}

interface DaemonConfigJson {
  httpsHost?: string;
  httpsPort?: number;
  grpcEnabled?: boolean;
  grpcPort?: number;
  inboundA2a?: { grpcEnabled?: boolean; grpcPort?: number; [key: string]: unknown };
  tlsCert?: string;
  tlsKey?: string;
  tlsCa?: string;
  /** Legacy read-compat aliases; SetupEngine writes canonical `tlsCert`/`tlsKey`/`tlsCa`/`overlayTlsMode`. */
  httpsTlsMode?: HttpsTlsMode;
  tlsCertPath?: string;
  tlsKeyPath?: string;
  tlsCaPath?: string;
  overlayEnabled?: boolean;
  overlayTlsMode?: HttpsTlsMode;
  overlayWhoisAuth?: boolean;
  overlayHeadscaleUrl?: string;
  brokerUrl?: string;
  relay?: { enabled?: boolean; brokerUrl?: string };
  [key: string]: unknown;
}

const SECRET_PATTERNS: readonly [RegExp, string][] = [
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]'],
  [/\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,})\b/g, '[REDACTED_GITHUB_TOKEN]'],
  [/\b(tskey-[A-Za-z0-9_-]{12,})\b/g, '[REDACTED_TAILSCALE_KEY]'],
  [/(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, '$1[REDACTED_TOKEN]'],
  [/("?(?:brokerSessionHandle|accessToken|refreshToken|githubToken|privateKeyPem|bootToken|csrfToken)"?\s*[:=]\s*"?)[^"\s,}]+/gi, '$1[REDACTED]'],
];

export function scrubSetupLogText(input: string): string {
  let out = input;
  for (const [re, replacement] of SECRET_PATTERNS) {
    out = out.replace(re, replacement);
  }
  return out.length > 2000 ? `${out.slice(0, 1997)}...` : out;
}

export function expandSetupModes(modes?: readonly SetupMode[]): SetupCardMode[] {
  if (!modes || modes.length === 0) {
    return [...ALL_SETUP_CARD_MODES];
  }
  const set = new Set<SetupCardMode>();
  for (const m of modes) {
    if (m === 'all') {
      for (const card of ALL_SETUP_CARD_MODES) set.add(card);
    } else if (ALL_SETUP_CARD_MODES.includes(m)) {
      set.add(m);
    }
  }
  return ALL_SETUP_CARD_MODES.filter((m) => set.has(m));
}

function defaultExecFile(
  file: string,
  args: readonly string[],
  opts: { readonly timeoutMs?: number | undefined; readonly cwd?: string | undefined } = {},
): Promise<CommandExecResult> {
  return new Promise((resolvePromise) => {
    execFile(
      file,
      [...args],
      {
        shell: false,
        windowsHide: true,
        timeout: opts.timeoutMs ?? PROBE_TIMEOUT_MS,
        maxBuffer: 512 * 1024,
        ...(opts.cwd ? { cwd: opts.cwd } : {}),
      },
      (err, stdout, stderr) => {
        if (!err) {
          resolvePromise({
            ok: true,
            exitCode: 0,
            stdout: String(stdout ?? ''),
            stderr: String(stderr ?? ''),
          });
          return;
        }
        const code = (err as NodeJS.ErrnoException).code;
        const exitCode = typeof (err as { code?: unknown }).code === 'number'
          ? Number((err as { code: number }).code)
          : 1;
        resolvePromise({
          ok: false,
          exitCode,
          stdout: String(stdout ?? ''),
          stderr: String(stderr ?? err.message ?? ''),
          notFound: code === 'ENOENT',
        });
      },
    );
  });
}

function defaultProbePort(host: string, port: number, timeoutMs = 1200): Promise<boolean> {
  return new Promise((resolvePromise) => {
    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      resolvePromise(ok);
    };
    const sock = createConnection({ host, port });
    const timer = setTimeout(() => {
      sock.destroy();
      finish(false);
    }, timeoutMs);
    timer.unref();
    sock.once('connect', () => {
      clearTimeout(timer);
      sock.end();
      finish(true);
    });
    sock.once('error', () => {
      clearTimeout(timer);
      finish(false);
    });
  });
}

function detectLocalLanIps(): string[] {
  const ips: string[] = [];
  const ifaces = networkInterfaces();
  for (const entries of Object.values(ifaces)) {
    for (const addr of entries ?? []) {
      if (addr.internal || addr.family !== 'IPv4') continue;
      if (!isIPv4(addr.address)) continue;
      // Exclude Tailscale CGNAT 100.64.0.0/10 & link-local 169.254.0.0/16 from LAN list
      const parts = addr.address.split('.').map((n) => Number.parseInt(n, 10));
      if (parts[0] === 169 && parts[1] === 254) continue;
      if (parts[0] === 100 && (parts[1] ?? 0) >= 64 && (parts[1] ?? 0) <= 127) continue;
      if (!ips.includes(addr.address)) ips.push(addr.address);
    }
  }
  return ips;
}

function parseNodeMajor(ver: string): number {
  const clean = ver.trim().replace(/^v/i, '');
  const major = Number.parseInt(clean.split('.')[0] ?? '0', 10);
  return Number.isFinite(major) ? major : 0;
}

function normalizePlatform(raw: NodeJS.Platform): HostPlatform {
  if (raw === 'win32' || raw === 'darwin' || raw === 'linux') return raw;
  return 'linux';
}

function normalizeArch(raw: string): HostArch {
  return raw === 'arm64' ? 'arm64' : 'x64';
}

function safeReadJson<T>(filePath: string): T | null {
  if (!existsSync(filePath)) return null;
  try {
    return JSON.parse(readFileSync(filePath, 'utf8')) as T;
  } catch {
    return null;
  }
}

function cardStatusFromChecks(checks: readonly SetupCheckItem[]): SetupCardStatus {
  const hasMissingDepFail = checks.some((c) => c.status === 'fail' && c.requiresAdmin);
  const hasFail = checks.some((c) => c.status === 'fail');
  const hasWarn = checks.some((c) => c.status === 'warn');
  if (hasMissingDepFail) return 'missing_deps';
  if (hasFail) return 'needs_config';
  if (hasWarn) return 'needs_config';
  return 'ready';
}

function sanitizeSafePort(port: number | undefined, fallback: number): number {
  if (typeof port === 'number' && Number.isInteger(port) && port >= 1 && port <= 65535) {
    return port;
  }
  return fallback;
}

function sanitizeSingleQuotedPwsh(val: string): string {
  if (/[\u2018-\u201F\u2013-\u2015\r\n\0]/.test(val)) {
    throw new Error('Unsafe Unicode quote/dash or control character rejected in PowerShell argument.');
  }
  return `'${val.replace(/'/g, "''")}'`;
}

export class SetupEngine {
  readonly #store: LocalHubStore;
  readonly #identity: Ed25519KeyPair;
  readonly #platform: HostPlatform;
  readonly #arch: HostArch;
  readonly #hostname: string;
  readonly #nodeVersion: string;
  readonly #nowMs: () => number;
  readonly #execFile: SetupExecFileFn;
  readonly #fetchImpl: typeof fetch;
  readonly #probePort: SetupPortProbeFn;
  readonly #probeOverlay: SetupOverlayProbeFn;
  readonly #detectElevation: () => Promise<boolean>;
  readonly #lanIps: () => readonly string[];
  readonly #emitEvent?: SetupEmitEventFn | undefined;

  readonly #plans = new Map<string, CachedPlan>();
  readonly #jobs = new Map<string, SetupJob>();

  constructor(deps: SetupEngineDeps) {
    this.#store = deps.store;
    this.#identity = deps.identity;
    this.#platform = deps.platform ?? normalizePlatform(process.platform);
    this.#arch = deps.arch ?? normalizeArch(osArch());
    this.#hostname = deps.hostName ?? (hostname() || 'antigravity-host');
    this.#nodeVersion = deps.nodeVersion ?? process.version;
    this.#nowMs = deps.nowMs ?? (() => Date.now());
    this.#execFile = deps.execFileImpl ?? defaultExecFile;
    this.#fetchImpl = deps.fetchImpl ?? fetch;
    this.#probePort = deps.probePortImpl ?? defaultProbePort;
    this.#probeOverlay = deps.probeOverlayImpl ?? (() => probeOverlayAvailability({ bypassCache: true }));
    this.#lanIps = deps.lanIpsImpl ?? detectLocalLanIps;
    this.#emitEvent = deps.emitEvent;
    this.#detectElevation = deps.detectElevationImpl ?? (() => this.#defaultDetectElevation());
  }

  async #execPowerShell(
    args: readonly string[],
    opts?: { readonly timeoutMs?: number | undefined; readonly cwd?: string | undefined },
  ): Promise<CommandExecResult> {
    const res = await this.#execFile('pwsh', args, opts);
    if (res.notFound) {
      return await this.#execFile('powershell', args, opts);
    }
    return res;
  }

  async #defaultDetectElevation(): Promise<boolean> {
    if (this.#platform === 'win32') {
      const res = await this.#execPowerShell(
        [
          '-NoProfile',
          '-Command',
          '([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)',
        ],
        { timeoutMs: 5000 },
      );
      return res.ok && res.stdout.trim().toLowerCase() === 'true';
    }
    return typeof process.getuid === 'function' ? process.getuid() === 0 : false;
  }

  async #probeFirewallPort(port: number, _ruleNameHint: string): Promise<{ ok: boolean; detail: string }> {
    const safePort = Number.isInteger(port) && port >= 1 && port <= 65535 ? port : 8443;
    if (this.#platform === 'win32') {
      const psScript = `$r = Get-NetFirewallPortFilter -Protocol TCP -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -eq '${safePort}' -or $_.LocalPort -contains '${safePort}' } | Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Direction -eq 'Inbound' -and $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' } | Select-Object -First 1 -ExpandProperty DisplayName; if ($r) { $r }`;
      const res = await this.#execPowerShell(
        ['-NoProfile', '-Command', psScript],
        { timeoutMs: 8000 },
      );
      if (res.ok && res.stdout.trim().length > 0) {
        return { ok: true, detail: `Windows Firewall allows TCP ${safePort} (${res.stdout.trim()}).` };
      }
      return { ok: false, detail: `No enabled Windows Firewall inbound allow rule detected for TCP ${safePort}.` };
    }
    if (this.#platform === 'linux') {
      const ufw = await this.#execFile('ufw', ['status'], { timeoutMs: 2000 });
      if (ufw.ok) {
        if (/Status:\s*inactive/i.test(ufw.stdout)) {
          return { ok: true, detail: 'UFW firewall is inactive (not blocking local ports).' };
        }
        if (new RegExp(`\\b${port}(?:/tcp)?\\b.*ALLOW`, 'i').test(ufw.stdout)) {
          return { ok: true, detail: `UFW allows TCP ${port}.` };
        }
        return { ok: false, detail: `UFW is active without an ALLOW rule for TCP ${port}.` };
      }
      const fwd = await this.#execFile('firewall-cmd', ['--list-ports'], { timeoutMs: 2000 });
      if (fwd.ok) {
        if (fwd.stdout.includes(`${port}/tcp`)) {
          return { ok: true, detail: `firewalld allows TCP ${port}.` };
        }
        return { ok: false, detail: `firewalld is active without ${port}/tcp.` };
      }
      return { ok: true, detail: `No active ufw/firewalld restriction detected for TCP ${port}.` };
    }
    // macOS
    const fw = await this.#execFile(
      '/usr/libexec/ApplicationFirewall/socketfilterfw',
      ['--getglobalstate'],
      { timeoutMs: 2000 },
    );
    if (fw.ok && /disabled/i.test(fw.stdout)) {
      return { ok: true, detail: 'macOS Application Firewall is disabled.' };
    }
    return { ok: true, detail: `macOS firewall detected; ensure incoming TCP ${port} is permitted.` };
  }

  #readDaemonConfig(): DaemonConfigJson {
    const p = join(this.#store.configDir, 'daemon-config.json');
    return safeReadJson<DaemonConfigJson>(p) ?? {};
  }

  #resolveBrokerUrl(override?: string): string | undefined {
    const daemonCfg = this.#readDaemonConfig();
    const hubCfg = this.#store.loadHubConfig();
    const raw =
      override?.trim() ||
      hubCfg.defaultBrokerUrl?.trim() ||
      daemonCfg.brokerUrl?.trim() ||
      daemonCfg.relay?.brokerUrl?.trim() ||
      process.env['ANTIGRAVITY_REMOTE_BROKER_URL']?.trim();
    if (!raw) return undefined;
    try {
      return normalizeBrokerOrigin(raw);
    } catch {
      return raw;
    }
  }

  // -------------------------------------------------------------------------
  // Read-Only Preflight Diagnostics (`getSetupStatus`)
  // -------------------------------------------------------------------------

  async getSetupStatus(opts: { readonly modes?: readonly SetupMode[] | undefined } = {}): Promise<SetupStatusSnapshot> {
    const requestedModes = expandSetupModes(opts.modes);
    const daemonCfg = this.#readDaemonConfig();
    const httpsPort = sanitizeSafePort(daemonCfg.httpsPort, 8443);
    const brokerUrl = this.#resolveBrokerUrl();
    const lanIps = [...this.#lanIps()];

    const [isElevated, overlayProbe] = await Promise.all([
      this.#detectElevation().catch(() => false),
      requestedModes.includes('overlay')
        ? this.#probeOverlay().catch(
            (): OverlayAvailability => ({
              available: false,
              reason: 'probe_timeout',
              probeDurationMs: 0,
              peers: [],
            }),
          )
        : Promise.resolve<OverlayAvailability>({
            available: false,
            probeDurationMs: 0,
            peers: [],
          }),
    ]);

    const cardPromises: Promise<SetupModeCard>[] = requestedModes.map((mode) => {
      switch (mode) {
        case 'core':
          return this.#probeCoreCard(daemonCfg);
        case 'relay':
          return this.#probeRelayCard(brokerUrl, daemonCfg);
        case 'lan_mtls':
          return this.#probeLanMtlsCard(httpsPort, lanIps, daemonCfg);
        case 'overlay':
          return this.#probeOverlayCard(httpsPort, overlayProbe, daemonCfg);
      }
    });

    const cards = await Promise.all(cardPromises);
    let overallStatus: SetupCardStatus = 'ready';
    if (cards.some((c) => c.status === 'error')) overallStatus = 'error';
    else if (cards.some((c) => c.status === 'missing_deps')) overallStatus = 'missing_deps';
    else if (cards.some((c) => c.status === 'needs_config')) overallStatus = 'needs_config';

    return {
      checkedAt: new Date(this.#nowMs()).toISOString(),
      platform: this.#platform,
      arch: this.#arch,
      hostname: this.#hostname,
      configDir: this.#store.configDir,
      hostId: this.#identity.hostId,
      isElevated,
      overallStatus,
      cards,
      detectedEndpoints: {
        ...(brokerUrl ? { brokerUrl } : {}),
        lanIps,
        httpsPort,
        ...(overlayProbe.self?.tailscaleIps[0]
          ? { overlayIp: overlayProbe.self.tailscaleIps[0] }
          : {}),
        ...(overlayProbe.self?.dnsName ? { overlayDnsName: overlayProbe.self.dnsName } : {}),
      },
    };
  }

  async #probeCoreCard(daemonCfg: DaemonConfigJson): Promise<SetupModeCard> {
    const [gitRes, agyRes] = await Promise.all([
      this.#execFile('git', ['--version']),
      this.#execFile('agy', ['--version']),
    ]);

    const checks: SetupCheckItem[] = [];
    const missingPrereqs: string[] = [];

    const nodeMajor = parseNodeMajor(this.#nodeVersion);
    if (nodeMajor >= 26) {
      checks.push({
        id: 'core.node',
        label: 'Node.js Runtime (>= 26)',
        status: 'pass',
        detail: `Node ${this.#nodeVersion} detected.`,
        fixable: false,
      });
    } else {
      checks.push({
        id: 'core.node',
        label: 'Node.js Runtime (>= 26)',
        status: 'fail',
        detail: `Node ${this.#nodeVersion} is below required >= 26.0.0.`,
        fixable: true,
        requiresAdmin: true,
      });
      missingPrereqs.push('Node.js >= 26');
    }

    if (gitRes.ok) {
      checks.push({
        id: 'core.git',
        label: 'Git CLI',
        status: 'pass',
        detail: gitRes.stdout.trim() || 'git detected.',
        fixable: false,
      });
    } else {
      checks.push({
        id: 'core.git',
        label: 'Git CLI',
        status: 'fail',
        detail: 'git binary not found on PATH (required for worktree isolation & patches).',
        fixable: true,
        requiresAdmin: true,
      });
      missingPrereqs.push('Git CLI');
    }

    if (agyRes.ok) {
      checks.push({
        id: 'core.agy',
        label: 'Antigravity CLI (agy)',
        status: 'pass',
        detail: agyRes.stdout.trim() || 'agy CLI detected.',
        fixable: false,
      });
    } else {
      checks.push({
        id: 'core.agy',
        label: 'Antigravity CLI (agy)',
        status: 'warn',
        detail: 'agy CLI not found on PATH (required on worker hosts executing agy-acp sessions).',
        fixable: false,
      });
    }

    const hostIdentityPath = join(this.#store.configDir, 'host-identity.json');
    const hostIdentity = safeReadJson<{ hostId?: string }>(hostIdentityPath);
    if (hostIdentity?.hostId === this.#identity.hostId) {
      checks.push({
        id: 'core.identity',
        label: 'Unified Host & Hub Identity',
        status: 'pass',
        detail: `Host Daemon and Local Hub share hostId ${this.#identity.hostId}.`,
        fixable: false,
      });
    } else if (!hostIdentity) {
      checks.push({
        id: 'core.identity',
        label: 'Unified Host & Hub Identity',
        status: 'warn',
        detail: 'host-identity.json not initialized yet (can be auto-initialized using Local Hub keypair).',
        fixable: true,
      });
    } else {
      checks.push({
        id: 'core.identity',
        label: 'Unified Host & Hub Identity',
        status: 'warn',
        detail: `Host identity (${hostIdentity.hostId}) differs from Local Hub (${this.#identity.hostId}).`,
        fixable: true,
      });
    }

    const policyPath = join(this.#store.configDir, 'host-policy.json');
    const hostEndpoint = safeReadJson<{ pid?: number; version?: string }>(
      join(this.#store.configDir, 'host-endpoint.json'),
    );
    const daemonRunning = Boolean(hostEndpoint?.pid && isProcessAlive(hostEndpoint.pid));
    const hasPolicy = existsSync(policyPath);
    const hasDaemonCfg = Object.keys(daemonCfg).length > 0;
    if (hasPolicy && daemonRunning) {
      checks.push({
        id: 'core.host_daemon',
        label: 'Local Host Daemon & Policy',
        status: 'pass',
        detail: `Host Daemon active (pid=${hostEndpoint?.pid}, version=${hostEndpoint?.version ?? 'unknown'}).`,
        fixable: false,
      });
    } else if (hasPolicy && hasDaemonCfg) {
      checks.push({
        id: 'core.host_daemon',
        label: 'Local Host Daemon & Policy',
        status: 'warn',
        detail: 'Host policy/config initialized, but local Host Daemon process is not currently running.',
        fixable: true,
      });
    } else {
      checks.push({
        id: 'core.host_daemon',
        label: 'Local Host Daemon & Policy',
        status: 'warn',
        detail: 'host-policy.json / daemon-config.json not initialized yet.',
        fixable: true,
      });
    }

    const status = cardStatusFromChecks(checks);
    return {
      mode: 'core',
      title: 'Core Runtime & Daemon',
      description: 'Node.js, Git, agy CLI, unified Ed25519 identity, and local Host Daemon policy.',
      status,
      ready: status === 'ready',
      summary:
        status === 'ready'
          ? 'All core runtime and daemon checks passed.'
          : checks.filter((c) => c.status !== 'pass').map((c) => c.label).join(', ') + ' need attention.',
      checks,
      missingPrereqs,
      canAutoConfigure: checks.some((c) => c.status !== 'pass' && c.fixable),
      requiresAdminForFullSetup: checks.some((c) => c.status !== 'pass' && c.requiresAdmin),
    };
  }

  async #probeRelayCard(
    brokerUrl: string | undefined,
    daemonCfg: DaemonConfigJson,
  ): Promise<SetupModeCard> {
    const checks: SetupCheckItem[] = [];
    const missingPrereqs: string[] = [];

    if (brokerUrl) {
      checks.push({
        id: 'relay.broker_url',
        label: 'Broker Origin Configured',
        status: 'pass',
        detail: `Configured broker: ${brokerUrl}`,
        fixable: false,
      });

      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS);
        timer.unref();
        const [brokerHealth, jwksRes] = await Promise.all([
          probeServiceHealth(brokerUrl, {
            fetchImpl: this.#fetchImpl,
            timeoutMs: PROBE_TIMEOUT_MS,
          }),
          this.#fetchImpl(`${brokerUrl}/.well-known/ag-broker-jwks.json`, { signal: controller.signal }),
        ]).finally(() => clearTimeout(timer));

        let jwksRelayOrigin: string | undefined;
        if (jwksRes.ok) {
          try {
            const jwksJson = (await jwksRes.json()) as { relayOrigin?: unknown };
            if (typeof jwksJson?.relayOrigin === 'string' && jwksJson.relayOrigin.trim()) {
              jwksRelayOrigin = jwksJson.relayOrigin.trim();
            }
          } catch {
            // ignore non-JSON JWKS body when extracting optional relayOrigin
          }
        }

        if (brokerHealth.ok && jwksRes.ok) {
          const metaParts: string[] = [];
          if (brokerHealth.version) metaParts.push(`v${brokerHealth.version}`);
          if (brokerHealth.activeKeyId) metaParts.push(`kid=${brokerHealth.activeKeyId}`);
          const metaSuffix = metaParts.length > 0 ? ` (${metaParts.join(', ')})` : '';
          checks.push({
            id: 'relay.broker_health',
            label: 'Broker Health & JWKS',
            status: 'pass',
            detail: `Broker /health (${brokerHealth.statusCode ?? 200}, ${brokerHealth.rttMs}ms)${metaSuffix} and JWKS (${jwksRes.status}) reachable.`,
            fixable: false,
          });
        } else {
          checks.push({
            id: 'relay.broker_health',
            label: 'Broker Health & JWKS',
            status: 'fail',
            detail: brokerHealth.error
              ? `Broker health check failed: ${brokerHealth.error} (jwks=${jwksRes.status}).`
              : `Broker returned /health=${brokerHealth.statusCode ?? 'err'}, jwks=${jwksRes.status}.`,
            fixable: false,
          });
        }

        const resolvedRelayOrigin = brokerHealth.relayOrigin ?? jwksRelayOrigin;
        if (resolvedRelayOrigin) {
          const relayHealth = await probeServiceHealth(resolvedRelayOrigin, {
            fetchImpl: this.#fetchImpl,
            timeoutMs: PROBE_TIMEOUT_MS,
          });
          if (relayHealth.ok) {
            const relayVer = relayHealth.version ? ` v${relayHealth.version}` : '';
            checks.push({
              id: 'relay.relay_health',
              label: 'Relay Gateway Health',
              status: 'pass',
              detail: `Relay ${resolvedRelayOrigin}${relayVer} reachable (${relayHealth.rttMs}ms).`,
              fixable: false,
            });
          } else {
            checks.push({
              id: 'relay.relay_health',
              label: 'Relay Gateway Health',
              status: 'warn',
              detail: `Relay ${resolvedRelayOrigin} health probe failed: ${relayHealth.error ?? 'unreachable'}.`,
              fixable: false,
            });
          }
        }
      } catch (err) {
        checks.push({
          id: 'relay.broker_health',
          label: 'Broker Health & JWKS',
          status: 'fail',
          detail: `Cannot reach ${brokerUrl}: ${err instanceof Error ? err.message : String(err)}`,
          fixable: false,
        });
      }
    } else {
      checks.push({
        id: 'relay.broker_url',
        label: 'Broker Origin Configured',
        status: 'warn',
        detail: 'No defaultBrokerUrl configured in hub-config.json or daemon-config.json.',
        fixable: true,
      });
      missingPrereqs.push('Broker URL');
    }

    const authSession = this.#store.loadAuthSession();
    const now = this.#nowMs();
    if (authSession && Date.parse(authSession.attestation.expiresAt) > now) {
      const daysLeft = Math.floor((Date.parse(authSession.attestation.expiresAt) - now) / 86_400_000);
      checks.push({
        id: 'relay.auth_session',
        label: 'Google OIDC Sign-In',
        status: daysLeft <= 7 ? 'warn' : 'pass',
        detail: `Signed in as ${authSession.principal.email ?? authSession.principal.sub} (${daysLeft}d remaining).`,
        fixable: false,
      });
    } else {
      checks.push({
        id: 'relay.auth_session',
        label: 'Google OIDC Sign-In',
        status: 'warn',
        detail: 'Not signed in with Google yet. Click "Sign In with Google" above after setting Broker URL.',
        fixable: false,
      });
    }

    const hostAttPath = join(this.#store.keysDir, 'host-attestation.json');
    const hostAtt = safeReadJson<{ expiresAt?: string; deviceHostId?: string }>(hostAttPath);
    if (hostAtt?.expiresAt && Date.parse(hostAtt.expiresAt) > now) {
      checks.push({
        id: 'relay.host_attestation',
        label: 'Host Attestation',
        status: 'pass',
        detail: `Host attestation valid until ${hostAtt.expiresAt}.`,
        fixable: false,
      });
    } else {
      checks.push({
        id: 'relay.host_attestation',
        label: 'Host Attestation',
        status: 'warn',
        detail: 'keys/host-attestation.json missing or expired.',
        fixable: Boolean(authSession && Date.parse(authSession.attestation.expiresAt) > now),
      });
    }

    const policy = safeReadJson<{ enrollment?: { enabled?: boolean } }>(
      join(this.#store.configDir, 'host-policy.json'),
    );
    const relayEnabled = daemonCfg.relay?.enabled === true;
    const enrollmentEnabled = policy?.enrollment?.enabled === true;
    if (relayEnabled && enrollmentEnabled) {
      checks.push({
        id: 'relay.enrollment_policy',
        label: 'Relay & Enrollment Policy',
        status: 'pass',
        detail: 'Relay connector and broker host enrollment are enabled.',
        fixable: false,
      });
    } else {
      checks.push({
        id: 'relay.enrollment_policy',
        label: 'Relay & Enrollment Policy',
        status: 'warn',
        detail: `relay.enabled=${String(relayEnabled)}, enrollment.enabled=${String(enrollmentEnabled)}.`,
        fixable: true,
      });
    }

    const status = cardStatusFromChecks(checks);
    return {
      mode: 'relay',
      title: 'Broker E2EE Relay',
      description: 'Zero-knowledge WebSocket relay & Google OIDC identity broker for anywhere access.',
      status,
      ready: status === 'ready',
      summary:
        status === 'ready'
          ? 'Broker reachable, signed in, and E2EE relay configured.'
          : 'Configure broker origin, sign in with Google, and enable relay enrollment.',
      checks,
      missingPrereqs,
      canAutoConfigure: checks.some((c) => c.status !== 'pass' && c.fixable),
      requiresAdminForFullSetup: false,
    };
  }

  async #probeLanMtlsCard(
    httpsPort: number,
    lanIps: readonly string[],
    daemonCfg: DaemonConfigJson,
  ): Promise<SetupModeCard> {
    const checks: SetupCheckItem[] = [];
    const missingPrereqs: string[] = [];

    const caCertPath = daemonCfg.tlsCa || daemonCfg.tlsCaPath || join(this.#store.certsDir, 'ca.crt');
    const caKeyPath = join(this.#store.certsDir, 'ca.key');
    const hostCertPath = daemonCfg.tlsCert || daemonCfg.tlsCertPath || join(this.#store.certsDir, 'host.crt');
    const hostKeyPath = daemonCfg.tlsKey || daemonCfg.tlsKeyPath || join(this.#store.certsDir, 'host.key');

    let caPem: string | undefined;
    if (existsSync(caCertPath)) {
      try {
        caPem = readFileSync(caCertPath, 'utf8');
        const info = inspectX509Cert(caPem, { nowMs: this.#nowMs() });
        if (!info.expired && info.isCa && info.daysRemaining > 14) {
          checks.push({
            id: 'lan_mtls.ca_cert',
            label: 'Fleet Root CA (ca.crt)',
            status: 'pass',
            detail: `Valid Fleet CA (${info.daysRemaining}d remaining, ${existsSync(caKeyPath) ? 'signing key present' : 'cert only'}).`,
            fixable: false,
          });
        } else {
          checks.push({
            id: 'lan_mtls.ca_cert',
            label: 'Fleet Root CA (ca.crt)',
            status: 'warn',
            detail: `Fleet CA expires in ${info.daysRemaining}d or is not marked CA:TRUE.`,
            fixable: true,
          });
        }
      } catch {
        checks.push({
          id: 'lan_mtls.ca_cert',
          label: 'Fleet Root CA (ca.crt)',
          status: 'fail',
          detail: 'Existing ca.crt is unreadable or corrupted.',
          fixable: true,
        });
      }
    } else {
      checks.push({
        id: 'lan_mtls.ca_cert',
        label: 'Fleet Root CA (ca.crt)',
        status: 'warn',
        detail: 'No Fleet CA found (can be auto-generated with pure Node.js, zero openssl needed).',
        fixable: true,
      });
    }

    if (existsSync(hostCertPath) && existsSync(hostKeyPath)) {
      try {
        const certPem = readFileSync(hostCertPath, 'utf8');
        const info = inspectX509Cert(certPem, { caCertPem: caPem, nowMs: this.#nowMs() });
        const sanMatchesLan =
          lanIps.length === 0 || lanIps.some((ip) => info.ipAddresses.includes(ip));
        if (!info.expired && info.daysRemaining > 14 && (caPem ? info.issuedByCa !== false : true) && sanMatchesLan) {
          checks.push({
            id: 'lan_mtls.host_cert',
            label: 'Host mTLS Certificate',
            status: 'pass',
            detail: `Valid cert (${info.daysRemaining}d left; SANs: ${[...info.dnsNames, ...info.ipAddresses].slice(0, 4).join(', ')}).`,
            fixable: false,
          });
        } else {
          checks.push({
            id: 'lan_mtls.host_cert',
            label: 'Host mTLS Certificate',
            status: 'warn',
            detail: info.expired
              ? 'Host certificate has expired.'
              : info.issuedByCa === false
                ? 'Host certificate is not signed by Fleet CA.'
                : 'Host certificate is missing current LAN IP SANs or expiring soon.',
            fixable: true,
          });
        }
      } catch {
        checks.push({
          id: 'lan_mtls.host_cert',
          label: 'Host mTLS Certificate',
          status: 'fail',
          detail: 'Existing host.crt is unreadable or corrupted.',
          fixable: true,
        });
      }
    } else {
      checks.push({
        id: 'lan_mtls.host_cert',
        label: 'Host mTLS Certificate',
        status: 'warn',
        detail: 'certs/host.crt or certs/host.key missing (auto-generatable via pure Node.js).',
        fixable: true,
      });
    }

    const [listening, fw] = await Promise.all([
      this.#probePort('127.0.0.1', httpsPort),
      this.#probeFirewallPort(httpsPort, 'AntiGravity'),
    ]);

    checks.push({
      id: 'lan_mtls.https_port',
      label: `HTTPS Listener (TCP ${httpsPort})`,
      status: listening ? 'pass' : 'warn',
      detail: listening
        ? `HTTPS daemon listening on TCP ${httpsPort}.`
        : `Nothing listening on 127.0.0.1:${httpsPort} yet.`,
      fixable: true,
    });

    checks.push({
      id: 'lan_mtls.firewall',
      label: `Firewall Rule (TCP ${httpsPort})`,
      status: fw.ok ? 'pass' : 'warn',
      detail: fw.detail,
      fixable: true,
      requiresAdmin: true,
    });
    if (!fw.ok) missingPrereqs.push(`Firewall TCP ${httpsPort}`);

    const grpcEnabled =
      daemonCfg.grpcEnabled === true || daemonCfg.inboundA2a?.grpcEnabled === true;
    if (grpcEnabled) {
      const grpcPort = sanitizeSafePort(
        daemonCfg.grpcPort ?? daemonCfg.inboundA2a?.grpcPort,
        DEFAULT_A2A_GRPC_PORT,
      );
      const [grpcListening, grpcFw] = await Promise.all([
        this.#probePort('127.0.0.1', grpcPort),
        this.#probeFirewallPort(grpcPort, `AntiGravity Remote gRPC (${grpcPort})`),
      ]);
      checks.push({
        id: 'lan_mtls.grpc_port',
        label: `A2A gRPC Listener (TCP ${grpcPort})`,
        status: grpcListening ? 'pass' : 'warn',
        detail: grpcListening
          ? `A2A gRPC service listening on TCP ${grpcPort} (optional; JSON-RPC/REST on TCP ${httpsPort} remains available).`
          : `Nothing listening on 127.0.0.1:${grpcPort} yet (non-blocking; JSON-RPC/REST on TCP ${httpsPort} remains available).`,
        fixable: false,
      });
      checks.push({
        id: 'lan_mtls.grpc_firewall',
        label: `A2A gRPC Firewall Rule (TCP ${grpcPort})`,
        status: grpcFw.ok ? 'pass' : 'warn',
        detail: `${grpcFw.detail} (Non-blocking; optional gRPC binding for core A2A v1.0 calls.)`,
        fixable: true,
        requiresAdmin: true,
      });
    }

    const status = cardStatusFromChecks(checks);
    return {
      mode: 'lan_mtls',
      title: 'LAN Direct mTLS',
      description: 'Low-latency direct HTTPS/mTLS over local LAN with pure-Node Fleet CA certificates.',
      status,
      ready: status === 'ready',
      summary:
        status === 'ready'
          ? `LAN mTLS ready on TCP ${httpsPort}.`
          : 'Generate Fleet CA/host certs, configure HTTPS TLS, and open TCP firewall port.',
      checks,
      missingPrereqs,
      canAutoConfigure: checks.some((c) => c.status !== 'pass' && c.fixable),
      requiresAdminForFullSetup: checks.some((c) => c.status !== 'pass' && c.requiresAdmin),
    };
  }

  async #probeOverlayCard(
    httpsPort: number,
    overlayProbe: OverlayAvailability,
    daemonCfg: DaemonConfigJson,
  ): Promise<SetupModeCard> {
    const [tsBin, fw] = await Promise.all([
      this.#execFile('tailscale', ['--version']),
      this.#probeFirewallPort(httpsPort, 'AntiGravity'),
    ]);

    const checks: SetupCheckItem[] = [];
    const missingPrereqs: string[] = [];

    if (tsBin.ok) {
      checks.push({
        id: 'overlay.binary',
        label: 'Tailscale Binary',
        status: 'pass',
        detail: tsBin.stdout.split(/\r?\n/)[0]?.trim() || 'tailscale detected.',
        fixable: false,
      });
    } else {
      checks.push({
        id: 'overlay.binary',
        label: 'Tailscale Binary',
        status: 'fail',
        detail: 'tailscale CLI not installed on PATH.',
        fixable: true,
        requiresAdmin: true,
      });
      missingPrereqs.push('Tailscale');
    }

    const primaryOverlayIp = overlayProbe.self?.tailscaleIps[0];
    if (overlayProbe.available && primaryOverlayIp) {
      checks.push({
        id: 'overlay.tailnet',
        label: 'Tailnet Connection & Identity',
        status: 'pass',
        detail: `Connected as ${primaryOverlayIp}${overlayProbe.self?.dnsName ? ` (${overlayProbe.self.dnsName})` : ''}${overlayProbe.self?.ownerLoginName ? ` [${overlayProbe.self.ownerLoginName}]` : ''}.`,
        fixable: false,
      });
    } else {
      checks.push({
        id: 'overlay.tailnet',
        label: 'Tailnet Connection & Identity',
        status: 'warn',
        detail: overlayProbe.reason || 'Tailscale daemon not connected to a tailnet / Headscale server.',
        fixable: false,
      });
    }

    const overlayCertPath = join(this.#store.certsDir, 'overlay-self.crt');
    const hostCertPath = join(this.#store.certsDir, 'host.crt');
    const hasOverlayCert = existsSync(overlayCertPath) || existsSync(hostCertPath);
    if (daemonCfg.overlayEnabled === true && hasOverlayCert) {
      checks.push({
        id: 'overlay.daemon_config',
        label: 'Overlay HTTPS & WhoIs Config',
        status: 'pass',
        detail: `overlayEnabled=true, tlsMode=${daemonCfg.overlayTlsMode ?? 'pinned-pop'}, whoisAuth=${String(daemonCfg.overlayWhoisAuth !== false)}.`,
        fixable: false,
      });
    } else {
      checks.push({
        id: 'overlay.daemon_config',
        label: 'Overlay HTTPS & WhoIs Config',
        status: 'warn',
        detail: 'daemon-config.json overlay flags or overlay TLS cert not configured yet.',
        fixable: true,
      });
    }

    checks.push({
      id: 'overlay.firewall',
      label: `Overlay HTTPS Firewall (TCP ${httpsPort})`,
      status: fw.ok ? 'pass' : 'warn',
      detail: fw.detail,
      fixable: true,
      requiresAdmin: true,
    });

    const grpcEnabled =
      daemonCfg.grpcEnabled === true || daemonCfg.inboundA2a?.grpcEnabled === true;
    if (grpcEnabled) {
      const grpcPort = sanitizeSafePort(
        daemonCfg.grpcPort ?? daemonCfg.inboundA2a?.grpcPort,
        DEFAULT_A2A_GRPC_PORT,
      );
      const [grpcListening, grpcFw] = await Promise.all([
        this.#probePort('127.0.0.1', grpcPort),
        this.#probeFirewallPort(grpcPort, `AntiGravity Remote gRPC (${grpcPort})`),
      ]);
      checks.push({
        id: 'overlay.grpc_port',
        label: `Overlay A2A gRPC Listener (TCP ${grpcPort})`,
        status: grpcListening ? 'pass' : 'warn',
        detail: grpcListening
          ? `A2A gRPC service listening on TCP ${grpcPort} (optional; JSON-RPC/REST on TCP ${httpsPort} remains available).`
          : `Nothing listening on 127.0.0.1:${grpcPort} yet (non-blocking; JSON-RPC/REST on TCP ${httpsPort} remains available).`,
        fixable: false,
      });
      checks.push({
        id: 'overlay.grpc_firewall',
        label: `Overlay A2A gRPC Firewall (TCP ${grpcPort})`,
        status: grpcFw.ok ? 'pass' : 'warn',
        detail: `${grpcFw.detail} (Non-blocking; optional gRPC binding for core A2A v1.0 calls.)`,
        fixable: true,
        requiresAdmin: true,
      });
    }

    const status = cardStatusFromChecks(checks);
    return {
      mode: 'overlay',
      title: 'Overlay (Headscale / Tailscale)',
      description: 'Zero-config mesh HTTPS with Tailscale/Headscale LocalAPI WhoIs identity.',
      status,
      ready: status === 'ready',
      summary:
        status === 'ready'
          ? `Overlay ready (${primaryOverlayIp ?? 'connected'}).`
          : 'Install/connect Tailscale or Headscale and enable overlay HTTPS in daemon-config.json.',
      checks,
      missingPrereqs,
      canAutoConfigure: checks.some((c) => c.status !== 'pass' && c.fixable),
      requiresAdminForFullSetup: checks.some((c) => c.status !== 'pass' && c.requiresAdmin),
    };
  }

  // -------------------------------------------------------------------------
  // Deterministic Dry-Run Plan (`planSetup`)
  // -------------------------------------------------------------------------

  async planSetup(input: {
    readonly modes: readonly SetupMode[];
    readonly options?: ExtendedSetupPlanOptions | undefined;
  }): Promise<SetupPlan> {
    this.#pruneExpiredPlans();
    const modes = expandSetupModes(input.modes);
    const options: ExtendedSetupPlanOptions = input.options ?? {};
    const status = await this.getSetupStatus({ modes });
    const cardByMode = new Map(status.cards.map((c) => [c.mode, c]));
    const checkPassed = (mode: SetupCardMode, id: string): boolean =>
      cardByMode.get(mode)?.checks.find((c) => c.id === id)?.status === 'pass';

    const httpsPort = sanitizeSafePort(options.httpsPort, status.detectedEndpoints.httpsPort);
    const planDaemonCfg = this.#readDaemonConfig();
    const grpcEnabled =
      options.enableGrpc === true ||
      planDaemonCfg.grpcEnabled === true ||
      planDaemonCfg.inboundA2a?.grpcEnabled === true;
    const grpcPort = sanitizeSafePort(
      options.grpcPort ?? planDaemonCfg.grpcPort ?? planDaemonCfg.inboundA2a?.grpcPort,
      DEFAULT_A2A_GRPC_PORT,
    );
    const tlsMode: HttpsTlsMode = options.tlsMode ?? 'mtls';
    const brokerUrl = this.#resolveBrokerUrl(options.brokerUrl);

    const steps: SetupPlanStep[] = [];
    const warnings: string[] = [];
    const adminCommands: string[] = [];
    let firewallPortAdded = false;
    let grpcFirewallPortAdded = false;

    const addFirewallRuleCmd = (port: number, ruleName: string): string => {
      if (this.#platform === 'win32') {
        const lanName = `${ruleName} - LAN`;
        const tailnetName = `${ruleName} - Tailnet`;
        return (
          `if (-not (Get-NetFirewallRule -DisplayName ${sanitizeSingleQuotedPwsh(lanName)} -ErrorAction SilentlyContinue)) { ` +
          `New-NetFirewallRule -DisplayName ${sanitizeSingleQuotedPwsh(lanName)} -Group 'AntiGravity-Remote' -Direction Inbound -Action Allow -Protocol TCP -LocalPort ${port} -Profile Private,Domain | Out-Null }; ` +
          `if (-not (Get-NetFirewallRule -DisplayName ${sanitizeSingleQuotedPwsh(tailnetName)} -ErrorAction SilentlyContinue)) { ` +
          `New-NetFirewallRule -DisplayName ${sanitizeSingleQuotedPwsh(tailnetName)} -Group 'AntiGravity-Remote' -Direction Inbound -Action Allow -Protocol TCP -LocalPort ${port} -Profile Public -RemoteAddress '100.64.0.0/10','fd7a:115c:a1e0::/48' | Out-Null }`
        );
      }
      if (this.#platform === 'linux') {
        return `if command -v ufw >/dev/null 2>&1; then ufw allow in proto tcp to any port ${port} comment 'antigravity-remote'; elif command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --permanent --add-port=${port}/tcp && firewall-cmd --reload; fi`;
      }
      return `echo "Ensure macOS Application Firewall allows incoming TCP ${port}"`;
    };

    if (modes.includes('core')) {
      const needNode = !checkPassed('core', 'core.node');
      const needGit = !checkPassed('core', 'core.git');
      if (needNode || needGit) {
        const depsCmd = this.#buildCoreDepsInstallCmd(needNode, needGit);
        steps.push({
          stepId: 'core.install_deps',
          mode: 'core',
          title: 'Install Missing Core Runtime Dependencies',
          description: `Install missing dependencies (${[needNode ? 'Node.js >= 26' : null, needGit ? 'Git' : null].filter(Boolean).join(', ')}).`,
          scope: 'admin',
          alreadySatisfied: false,
          commandPreview: depsCmd,
          filesTouched: [],
          requiresRestart: true,
        });
        adminCommands.push(depsCmd);
      }

      const identityOk = checkPassed('core', 'core.identity');
      const policyExists = existsSync(join(this.#store.configDir, 'host-policy.json'));
      const daemonCfgExists = existsSync(join(this.#store.configDir, 'daemon-config.json'));
      const initSatisfied = identityOk && policyExists && daemonCfgExists;
      steps.push({
        stepId: 'core.init_host_data',
        mode: 'core',
        title: 'Initialize Unified Host Identity & Policy',
        description:
          'Write unified host-identity.json + keys/host.key (matching Local Hub hostId), host-policy.json, and daemon-config.json with owner-only ACLs.',
        scope: 'user',
        alreadySatisfied: initSatisfied,
        filesTouched: [
          join(this.#store.configDir, 'host-identity.json'),
          join(this.#store.keysDir, 'host.key'),
          join(this.#store.configDir, 'host-policy.json'),
          join(this.#store.configDir, 'daemon-config.json'),
        ],
        requiresRestart: false,
      });
    }

    if (modes.includes('relay')) {
      if (!brokerUrl) {
        warnings.push('No brokerUrl provided or configured — pass options.brokerUrl to configure the Broker E2EE Relay.');
      }
      const brokerCfgOk =
        Boolean(brokerUrl) &&
        checkPassed('relay', 'relay.broker_url') &&
        checkPassed('relay', 'relay.enrollment_policy');
      steps.push({
        stepId: 'relay.configure_broker',
        mode: 'relay',
        title: 'Configure Broker Origin & Relay Enrollment',
        description: brokerUrl
          ? `Persist defaultBrokerUrl (${brokerUrl}) in hub-config.json, enable relay in daemon-config.json, and enable enrollment in host-policy.json.`
          : 'Enable relay/enrollment config once brokerUrl is supplied.',
        scope: 'user',
        alreadySatisfied: brokerCfgOk,
        filesTouched: [
          this.#store.hubConfigPath,
          join(this.#store.configDir, 'daemon-config.json'),
          join(this.#store.configDir, 'host-policy.json'),
        ],
        requiresRestart: true,
      });

      const activeAuth = this.#store.loadAuthSession();
      const attOk = checkPassed('relay', 'relay.host_attestation');
      steps.push({
        stepId: 'relay.sync_host_attestation',
        mode: 'relay',
        title: 'Sync Host Attestation & Trusted Broker Keys',
        description: activeAuth
          ? 'Sync active Google OIDC attestation and trusted broker JWKS into host-attestation.json and host-policy.json.'
          : 'Waiting for Google OIDC sign-in before syncing host attestation.',
        scope: 'user',
        alreadySatisfied: attOk || !activeAuth,
        filesTouched: [
          join(this.#store.keysDir, 'host-attestation.json'),
          join(this.#store.configDir, 'host-policy.json'),
        ],
        requiresRestart: true,
      });
    }

    if (modes.includes('lan_mtls')) {
      if (tlsMode === 'mtls') {
        const caOk = checkPassed('lan_mtls', 'lan_mtls.ca_cert');
        steps.push({
          stepId: 'lan_mtls.generate_fleet_ca',
          mode: 'lan_mtls',
          title: 'Generate Pure-Node Fleet Root CA',
          description: 'Generate 10-year ECDSA P-256 Fleet Root CA (certs/ca.crt + certs/ca.key) using pure Node.js (zero openssl dependency).',
          scope: 'user',
          alreadySatisfied: caOk,
          filesTouched: [
            join(this.#store.certsDir, 'ca.crt'),
            join(this.#store.certsDir, 'ca.key'),
          ],
          requiresRestart: false,
        });
      }

      const hostCertOk = checkPassed('lan_mtls', 'lan_mtls.host_cert');
      steps.push({
        stepId: 'lan_mtls.generate_host_cert',
        mode: 'lan_mtls',
        title:
          tlsMode === 'mtls'
            ? 'Issue CA-Signed Host mTLS Certificate'
            : 'Generate Self-Signed Host TLS Certificate',
        description: `Generate ECDSA P-256 TLS certificate with SANs for ${this.#hostname}, localhost, 127.0.0.1${status.detectedEndpoints.lanIps.length ? `, ${status.detectedEndpoints.lanIps.join(', ')}` : ''}.`,
        scope: 'user',
        alreadySatisfied: hostCertOk,
        filesTouched: [
          join(this.#store.certsDir, 'host.crt'),
          join(this.#store.certsDir, 'host.key'),
        ],
        requiresRestart: true,
      });

      const daemonCfg = this.#readDaemonConfig();
      const configuredTlsMode = daemonCfg.overlayTlsMode ?? daemonCfg.httpsTlsMode;
      const tlsConfigured =
        daemonCfg.httpsPort === httpsPort &&
        configuredTlsMode === tlsMode &&
        Boolean(daemonCfg.tlsCert) &&
        Boolean(daemonCfg.tlsKey) &&
        (tlsMode !== 'mtls' || Boolean(daemonCfg.tlsCa));
      steps.push({
        stepId: 'lan_mtls.configure_daemon_tls',
        mode: 'lan_mtls',
        title: 'Configure Host Daemon & Hub HTTPS/mTLS Settings',
        description: `Configure httpsPort=${httpsPort}, overlayTlsMode=${tlsMode}, and TLS cert paths (tlsCert, tlsKey, tlsCa) in daemon-config.json and hub-config.json.`,
        scope: 'user',
        alreadySatisfied: tlsConfigured,
        filesTouched: [
          join(this.#store.configDir, 'daemon-config.json'),
          this.#store.hubConfigPath,
        ],
        requiresRestart: true,
      });

      const fwOk = checkPassed('lan_mtls', 'lan_mtls.firewall');
      const fwCmd = addFirewallRuleCmd(httpsPort, `AntiGravity Remote HTTPS (${httpsPort})`);
      steps.push({
        stepId: 'lan_mtls.open_firewall',
        mode: 'lan_mtls',
        title: `Open Firewall for HTTPS (TCP ${httpsPort})`,
        description: `Allow inbound TCP ${httpsPort} in the OS firewall for LAN direct mTLS connections.`,
        scope: 'admin',
        alreadySatisfied: fwOk,
        commandPreview: fwCmd,
        filesTouched: [],
        requiresRestart: false,
      });
      if (!fwOk) {
        adminCommands.push(fwCmd);
        firewallPortAdded = true;
      }

      if (grpcEnabled) {
        const grpcFwOk = checkPassed('lan_mtls', 'lan_mtls.grpc_firewall');
        const grpcFwCmd = addFirewallRuleCmd(grpcPort, `AntiGravity Remote gRPC (${grpcPort})`);
        steps.push({
          stepId: 'lan_mtls.open_grpc_firewall',
          mode: 'lan_mtls',
          title: `Open Firewall for A2A gRPC (TCP ${grpcPort})`,
          description: `Allow inbound TCP ${grpcPort} in the OS firewall for optional pure lf.a2a.v1.A2AService gRPC calls.`,
          scope: 'admin',
          alreadySatisfied: grpcFwOk,
          commandPreview: grpcFwCmd,
          filesTouched: [],
          requiresRestart: false,
        });
        if (!grpcFwOk) {
          adminCommands.push(grpcFwCmd);
          grpcFirewallPortAdded = true;
        }
      }
    }

    if (modes.includes('overlay')) {
      const tsBinOk = checkPassed('overlay', 'overlay.binary');
      const installTsCmd = this.#buildTailscaleInstallCmd();
      steps.push({
        stepId: 'overlay.install_tailscale',
        mode: 'overlay',
        title: 'Install Tailscale Client',
        description: 'Install Tailscale client binary for Headscale / Tailscale overlay mesh connectivity.',
        scope: 'admin',
        alreadySatisfied: tsBinOk,
        commandPreview: installTsCmd,
        filesTouched: [],
        requiresRestart: false,
      });
      if (!tsBinOk) {
        adminCommands.push(installTsCmd);
      }

      const overlayCfgOk = checkPassed('overlay', 'overlay.daemon_config');
      steps.push({
        stepId: 'overlay.configure_daemon_overlay',
        mode: 'overlay',
        title: 'Enable Overlay HTTPS & WhoIs Auth in Daemon Config',
        description: 'Configure overlayEnabled=true, overlayWhoisAuth=true, and ensure overlay TLS certificate with overlay SANs.',
        scope: 'user',
        alreadySatisfied: overlayCfgOk,
        filesTouched: [
          join(this.#store.configDir, 'daemon-config.json'),
          join(this.#store.certsDir, 'overlay-self.crt'),
          join(this.#store.certsDir, 'overlay-self.key'),
        ],
        requiresRestart: true,
      });

      const overlayFwOk = checkPassed('overlay', 'overlay.firewall') || firewallPortAdded;
      const overlayFwCmd = addFirewallRuleCmd(httpsPort, `AntiGravity Remote HTTPS (${httpsPort})`);
      steps.push({
        stepId: 'overlay.open_firewall',
        mode: 'overlay',
        title: `Open Firewall for Overlay HTTPS (TCP ${httpsPort})`,
        description: `Allow inbound TCP ${httpsPort} for overlay HTTPS transport.`,
        scope: 'admin',
        alreadySatisfied: overlayFwOk,
        commandPreview: overlayFwCmd,
        filesTouched: [],
        requiresRestart: false,
      });
      if (!overlayFwOk) {
        adminCommands.push(overlayFwCmd);
      }

      if (grpcEnabled) {
        const overlayGrpcFwOk = checkPassed('overlay', 'overlay.grpc_firewall') || grpcFirewallPortAdded;
        const overlayGrpcFwCmd = addFirewallRuleCmd(grpcPort, `AntiGravity Remote gRPC (${grpcPort})`);
        steps.push({
          stepId: 'overlay.open_grpc_firewall',
          mode: 'overlay',
          title: `Open Firewall for Overlay A2A gRPC (TCP ${grpcPort})`,
          description: `Allow inbound TCP ${grpcPort} for optional A2A v1.0 gRPC calls over overlay.`,
          scope: 'admin',
          alreadySatisfied: overlayGrpcFwOk,
          commandPreview: overlayGrpcFwCmd,
          filesTouched: [],
          requiresRestart: false,
        });
        if (!overlayGrpcFwOk) {
          adminCommands.push(overlayGrpcFwCmd);
        }
      }
    }

    const pendingUserSteps = steps.filter((s) => s.scope === 'user' && !s.alreadySatisfied).length;
    const pendingAdminSteps = steps.filter((s) => s.scope === 'admin' && !s.alreadySatisfied).length;
    const hasAdminSteps = pendingAdminSteps > 0;
    const adminScriptShell: 'pwsh' | 'bash' = this.#platform === 'win32' ? 'pwsh' : 'bash';
    const adminScript = hasAdminSteps
      ? this.#composeAdminScript(adminScriptShell, adminCommands)
      : undefined;

    const now = this.#nowMs();
    const planId = randomUUID();
    const planHash = sha256Hex(
      canonicalJson({
        modes,
        options,
        steps: steps.map((s) => ({
          stepId: s.stepId,
          scope: s.scope,
          alreadySatisfied: s.alreadySatisfied,
          commandPreview: s.commandPreview ?? null,
          filesTouched: s.filesTouched,
        })),
        adminScript: adminScript ?? null,
      }),
    );

    const plan: SetupPlan = {
      planId,
      planHash,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + PLAN_TTL_MS).toISOString(),
      modes,
      steps,
      pendingUserSteps,
      pendingAdminSteps,
      hasAdminSteps,
      ...(adminScript !== undefined ? { adminScript, adminScriptShell } : {}),
      warnings,
    };

    this.#plans.set(planHash, {
      plan,
      options,
      expiresAtMs: now + PLAN_TTL_MS,
    });

    return plan;
  }

  #buildCoreDepsInstallCmd(needNode: boolean, needGit: boolean): string {
    if (this.#platform === 'win32') {
      const parts: string[] = [];
      if (needNode) parts.push('winget install --id OpenJS.NodeJS -e --accept-source-agreements --accept-package-agreements');
      if (needGit) parts.push('winget install --id Git.Git -e --accept-source-agreements --accept-package-agreements');
      return parts.join('; ');
    }
    if (this.#platform === 'darwin') {
      const pkgs = [needNode ? 'node' : null, needGit ? 'git' : null].filter(Boolean).join(' ');
      return `brew install ${pkgs}`;
    }
    const pkgs = [needNode ? 'nodejs' : null, needGit ? 'git' : null].filter(Boolean).join(' ');
    return `apt-get update && apt-get install -y ${pkgs}`;
  }

  #buildTailscaleInstallCmd(): string {
    if (this.#platform === 'win32') {
      return 'winget install --id Tailscale.Tailscale -e --accept-source-agreements --accept-package-agreements';
    }
    if (this.#platform === 'darwin') {
      return 'brew install --cask tailscale';
    }
    return 'sudo apt-get update && sudo apt-get install -y tailscale  # or follow https://tailscale.com/download/linux';
  }

  #composeAdminScript(shell: 'pwsh' | 'bash', commands: readonly string[]): string {
    if (shell === 'pwsh') {
      return [
        '$ErrorActionPreference = "Stop"',
        '# AntiGravity Remote — Verified Administrator Setup Script',
        ...commands,
      ].join('\n');
    }
    return [
      '#!/usr/bin/env bash',
      'set -euo pipefail',
      '# AntiGravity Remote — Verified Administrator Setup Script',
      ...commands,
    ].join('\n');
  }

  #pruneExpiredPlans(): void {
    const now = this.#nowMs();
    for (const [hash, entry] of this.#plans.entries()) {
      if (entry.expiresAtMs <= now) {
        this.#plans.delete(hash);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Confirmed Execution (`applySetup` & `getSetupJob`)
  // -------------------------------------------------------------------------

  async applySetup(input: {
    readonly planHash?: string | undefined;
    readonly confirmPlanHash?: string | undefined;
    readonly includeAdminElevation?: boolean | undefined;
    readonly confirmTurbo?: boolean | undefined;
    readonly options?: SetupPlanOptions | undefined;
  }): Promise<SetupJob> {
    this.#pruneExpiredPlans();
    const requestedHash = (input.planHash ?? input.confirmPlanHash ?? '').trim();
    if (!requestedHash) {
      throw new Error('Missing planHash confirmation. Generate a setup plan first via planSetup.');
    }
    const cached = this.#plans.get(requestedHash);
    if (!cached || cached.expiresAtMs <= this.#nowMs()) {
      this.#plans.delete(requestedHash);
      throw new Error(
        'Invalid or expired planHash. Generate a fresh setup plan via planSetup before applying.',
      );
    }

    if (input.options !== undefined) {
      if (canonicalJson(input.options) !== canonicalJson(cached.options)) {
        throw new Error(
          'Setup options changed after plan preview; regenerate planHash via planSetup before applying.',
        );
      }
    }

    const plan = cached.plan;
    const options: SetupPlanOptions = cached.options;
    if (
      options.unrestrictedTurbo === true &&
      options.confirmTurbo !== true &&
      input.confirmTurbo !== true
    ) {
      throw new Error(
        'Setup with unrestrictedTurbo=true requires explicit confirmTurbo=true confirmation.',
      );
    }

    // Consume planHash atomically BEFORE running any step so stale/concurrent hashes cannot be replayed
    this.#plans.delete(requestedHash);

    const includeAdminElevation = input.includeAdminElevation === true;
    const jobId = randomUUID();
    const startedAt = new Date(this.#nowMs()).toISOString();

    const stepResults: SetupJobStepResult[] = plan.steps.map((s) => ({
      stepId: s.stepId,
      mode: s.mode,
      title: s.title,
      scope: s.scope,
      status: s.alreadySatisfied ? 'skipped' : 'pending',
      ...(s.alreadySatisfied ? { message: 'Already satisfied.' } : {}),
    }));
    const logs: SetupJobLogEntry[] = [];
    let logSeq = 0;

    const addLog = (level: 'info' | 'warn' | 'error', message: string, stepId?: string) => {
      logSeq += 1;
      const scrubbed = scrubSetupLogText(message);
      const entry: SetupJobLogEntry = {
        seq: logSeq,
        timestamp: new Date(this.#nowMs()).toISOString(),
        ...(stepId ? { stepId } : {}),
        level,
        message: scrubbed,
      };
      logs.push(entry);
      this.#emitEvent?.('setup.log_line', {
        jobId,
        stepId: stepId ?? null,
        level,
        message: scrubbed,
        seq: logSeq,
      });
    };

    const saveJobSnapshot = (status: SetupJob['status'], error?: string): SetupJob => {
      const completed =
        status === 'completed' || status === 'partial_needs_elevation' || status === 'failed';
      const job: SetupJob = {
        jobId,
        planId: plan.planId,
        planHash: plan.planHash,
        modes: plan.modes,
        status,
        startedAt,
        ...(completed ? { completedAt: new Date(this.#nowMs()).toISOString() } : {}),
        includeAdminElevation,
        steps: [...stepResults],
        logs: [...logs],
        ...(plan.adminScript !== undefined
          ? { adminScript: plan.adminScript, adminScriptShell: plan.adminScriptShell }
          : {}),
        requiresRestart: plan.steps.some((s) => !s.alreadySatisfied && s.requiresRestart),
        ...(error ? { error: scrubSetupLogText(error) } : {}),
      };
      this.#jobs.set(jobId, job);
      while (this.#jobs.size > MAX_STORED_JOBS) {
        const oldest = this.#jobs.keys().next().value;
        if (!oldest) break;
        this.#jobs.delete(oldest);
      }
      return job;
    };

    saveJobSnapshot('running');
    addLog('info', `Starting setup job ${jobId} for modes: ${plan.modes.join(', ')}`);

    let anyUserFailed = false;
    let firstError: string | undefined;

    // 1. Execute all unsatisfied user-scoped steps via strictly allowlisted handlers
    for (let i = 0; i < plan.steps.length; i += 1) {
      const step = plan.steps[i]!;
      if (step.alreadySatisfied || step.scope !== 'user') continue;

      const stepStartIso = new Date(this.#nowMs()).toISOString();
      stepResults[i] = { ...stepResults[i]!, status: 'running', startedAt: stepStartIso };
      this.#emitEvent?.('setup.step_started', { jobId, stepId: step.stepId, title: step.title });
      addLog('info', `Executing user step: ${step.title}`, step.stepId);

      try {
        const message = await this.#executeUserStep(step.stepId, options, addLog);
        stepResults[i] = {
          ...stepResults[i]!,
          status: 'completed',
          completedAt: new Date(this.#nowMs()).toISOString(),
          message,
        };
        addLog('info', message, step.stepId);
        this.#emitEvent?.('setup.step_completed', {
          jobId,
          stepId: step.stepId,
          status: 'completed',
          message,
        });
      } catch (err) {
        const errMsg = scrubSetupLogText(err instanceof Error ? err.message : String(err));
        anyUserFailed = true;
        firstError ??= errMsg;
        stepResults[i] = {
          ...stepResults[i]!,
          status: 'failed',
          completedAt: new Date(this.#nowMs()).toISOString(),
          error: errMsg,
        };
        addLog('error', `Step failed: ${errMsg}`, step.stepId);
        this.#emitEvent?.('setup.step_completed', {
          jobId,
          stepId: step.stepId,
          status: 'failed',
          error: errMsg,
        });
      }
      saveJobSnapshot('running');
    }

    // 2. Handle unsatisfied admin-scoped steps via Hybrid Elevation (OS consent prompt or copyable script)
    const pendingAdminIndices = plan.steps
      .map((s, idx) => ({ s, idx }))
      .filter(({ s }) => !s.alreadySatisfied && s.scope === 'admin');

    let needsElevation = false;
    if (pendingAdminIndices.length > 0 && plan.adminScript && plan.adminScriptShell) {
      const isAlreadyElevated = await this.#detectElevation().catch(() => false);
      if (includeAdminElevation) {
        for (const { s, idx } of pendingAdminIndices) {
          stepResults[idx] = {
            ...stepResults[idx]!,
            status: 'running',
            startedAt: new Date(this.#nowMs()).toISOString(),
          };
          this.#emitEvent?.('setup.step_started', { jobId, stepId: s.stepId, title: s.title });
        }
        addLog(
          'info',
          isAlreadyElevated
            ? 'Process is already elevated; executing verified admin setup script.'
            : 'Requesting native OS elevation consent for admin setup steps.',
        );

        const elevRes = await this.#runAdminScriptWithConsent(
          jobId,
          plan.adminScript,
          plan.adminScriptShell,
          isAlreadyElevated,
        );

        const elevMessage = scrubSetupLogText(elevRes.message);
        for (const { s, idx } of pendingAdminIndices) {
          if (elevRes.status === 'completed') {
            stepResults[idx] = {
              ...stepResults[idx]!,
              status: 'completed',
              completedAt: new Date(this.#nowMs()).toISOString(),
              message: elevMessage,
            };
          } else if (elevRes.status === 'needs_elevation') {
            needsElevation = true;
            stepResults[idx] = {
              ...stepResults[idx]!,
              status: 'needs_elevation',
              completedAt: new Date(this.#nowMs()).toISOString(),
              message: elevMessage,
            };
          } else {
            anyUserFailed = true;
            firstError ??= elevMessage;
            stepResults[idx] = {
              ...stepResults[idx]!,
              status: 'failed',
              completedAt: new Date(this.#nowMs()).toISOString(),
              error: elevMessage,
            };
          }
          this.#emitEvent?.('setup.step_completed', {
            jobId,
            stepId: s.stepId,
            status: stepResults[idx]!.status,
          });
        }
        addLog(
          elevRes.status === 'completed' ? 'info' : elevRes.status === 'needs_elevation' ? 'warn' : 'error',
          elevMessage,
        );
      } else {
        needsElevation = true;
        for (const { s, idx } of pendingAdminIndices) {
          stepResults[idx] = {
            ...stepResults[idx]!,
            status: 'needs_elevation',
            completedAt: new Date(this.#nowMs()).toISOString(),
            message: 'Requires administrator/root privileges — run with OS elevation prompt or copy admin script.',
          };
          this.#emitEvent?.('setup.step_completed', {
            jobId,
            stepId: s.stepId,
            status: 'needs_elevation',
          });
        }
        addLog(
          'warn',
          `${pendingAdminIndices.length} admin step(s) require elevation. Use OS Elevation Prompt or run the generated adminScript manually.`,
        );
      }
    }

    // planHash was consumed atomically before executing any step above
    const finalStatus: SetupJob['status'] = anyUserFailed
      ? 'failed'
      : needsElevation
        ? 'partial_needs_elevation'
        : 'completed';

    this.#store.appendAudit({
      hostId: this.#identity.hostId,
      event: 'setup.applied',
      details: {
        jobId,
        planId: plan.planId,
        modes: plan.modes,
        status: finalStatus,
        includeAdminElevation,
      },
    });

    const finalJob = saveJobSnapshot(finalStatus, firstError);
    this.#emitEvent?.('setup.completed', {
      jobId,
      status: finalStatus,
      requiresRestart: finalJob.requiresRestart,
    });
    return finalJob;
  }

  getSetupJob(jobId: string): SetupJob {
    const job = this.#jobs.get(jobId);
    if (!job) {
      throw new Error(`Setup job "${jobId}" not found.`);
    }
    return job;
  }

  async #executeUserStep(
    stepId: string,
    options: ExtendedSetupPlanOptions,
    addLog: (level: 'info' | 'warn' | 'error', msg: string, stepId?: string) => void,
  ): Promise<string> {
    this.#store.ensureDirs();
    const configDir = this.#store.configDir;
    const daemonCfgPath = join(configDir, 'daemon-config.json');
    const policyPath = join(configDir, 'host-policy.json');

    switch (stepId) {
      case 'core.init_host_data': {
        ensureOwnerOnlyDir(this.#store.keysDir);
        const hostIdPath = join(configDir, 'host-identity.json');
        const hostKeyPath = join(this.#store.keysDir, 'host.key');
        const hostPubPath = join(this.#store.keysDir, 'host.pub');
        if (!existsSync(hostIdPath) || !existsSync(hostKeyPath)) {
          writeFileAtomic(hostKeyPath, this.#identity.privateKeyPem, { ownerOnly: true });
          writeFileAtomic(hostPubPath, this.#identity.publicKeyPem, { ownerOnly: false });
          writeFileAtomic(
            hostIdPath,
            JSON.stringify(
              {
                schemaVersion: 1,
                hostId: this.#identity.hostId,
                displayName: this.#hostname,
                publicKeyPem: this.#identity.publicKeyPem,
              },
              null,
              2,
            ) + '\n',
            { ownerOnly: true },
          );
        }

        if (!existsSync(policyPath)) {
          const unrestricted = options.unrestrictedTurbo === true;
          const starterPolicy = {
            schemaVersion: 1,
            hostId: this.#identity.hostId,
            maxAllowedMode: unrestricted ? 'turbo' : 'bridged',
            allowTurbo: unrestricted,
            ...(unrestricted
              ? {
                  allowUnsandboxedTurbo: true,
                  unrestrictedTurbo: true,
                  allowArbitraryCwd: true,
                  defaultMode: 'turbo',
                }
              : {}),
            maxConcurrentSessions: 4,
            maxDepth: 10,
            rateLimitMessagesPerHour: 100,
            approvalTimeoutSec: 300,
            maxSnapshotBytes: DEFAULT_MCP_SNAPSHOT_BYTES,
            maxPatchBytes: 2 * 1024 * 1024,
            maxStageBytes: 1024 * 1024,
            hardDenyPathGlobs: ['**/.env'],
            hardDenyCommandRegexes: ['rm\\s+-rf\\s+/($|\\s)'],
            sandboxAutoEscalateRegexes: ['git\\s+push', 'npm\\s+publish'],
            workspaces: [],
            trustedPeers: [],
          };
          writeFileAtomic(policyPath, JSON.stringify(starterPolicy, null, 2) + '\n', {
            ownerOnly: true,
          });
        }

        if (!existsSync(daemonCfgPath)) {
          const starterDaemonCfg: DaemonConfigJson = {
            httpsHost: '0.0.0.0',
            httpsPort: sanitizeSafePort(options.httpsPort, 8443),
            overlayTlsMode: options.tlsMode ?? 'mtls',
            ...(options.enableGrpc === true
              ? {
                  grpcEnabled: true,
                  grpcPort: sanitizeSafePort(options.grpcPort, DEFAULT_A2A_GRPC_PORT),
                }
              : {}),
          };
          writeFileAtomic(daemonCfgPath, JSON.stringify(starterDaemonCfg, null, 2) + '\n', {
            ownerOnly: true,
          });
        } else if (options.enableGrpc === true || options.grpcPort !== undefined) {
          const existingDaemonCfg = this.#readDaemonConfig();
          if (options.enableGrpc === true) existingDaemonCfg.grpcEnabled = true;
          if (options.grpcPort !== undefined) {
            existingDaemonCfg.grpcPort = sanitizeSafePort(options.grpcPort, DEFAULT_A2A_GRPC_PORT);
          }
          writeFileAtomic(daemonCfgPath, JSON.stringify(existingDaemonCfg, null, 2) + '\n', {
            ownerOnly: true,
          });
        }
        return `Initialized unified host data dir (hostId=${this.#identity.hostId}).`;
      }

      case 'relay.configure_broker': {
        const brokerUrl = this.#resolveBrokerUrl(options.brokerUrl);
        if (!brokerUrl) {
          throw new Error('Broker URL is required to configure relay (pass options.brokerUrl).');
        }
        const normalized = normalizeBrokerOrigin(brokerUrl);
        const hubCfg = this.#store.loadHubConfig();
        this.#store.saveHubConfig({ ...hubCfg, defaultBrokerUrl: normalized });

        const daemonCfg = this.#readDaemonConfig();
        daemonCfg.brokerUrl = normalized;
        daemonCfg.relay = { ...(daemonCfg.relay ?? {}), enabled: true, brokerUrl: normalized };
        writeFileAtomic(daemonCfgPath, JSON.stringify(daemonCfg, null, 2) + '\n', {
          ownerOnly: true,
        });

        const policy = safeReadJson<Record<string, unknown>>(policyPath);
        if (policy) {
          const existingEnrollment = (policy['enrollment'] as Record<string, unknown> | undefined) ?? {};
          policy['enrollment'] = {
            ...existingEnrollment,
            enabled: true,
            allowedIdentities: Array.isArray(existingEnrollment['allowedIdentities'])
              ? existingEnrollment['allowedIdentities']
              : [],
            autoEnrollMaxMode:
              existingEnrollment['autoEnrollMaxMode'] === 'sandbox_auto'
                ? 'sandbox_auto'
                : 'bridged',
            turboRequiresStepUp: true,
            trustedBrokers: Array.isArray(existingEnrollment['trustedBrokers'])
              ? existingEnrollment['trustedBrokers']
              : [],
          };
          writeFileAtomic(policyPath, JSON.stringify(policy, null, 2) + '\n', { ownerOnly: true });
        }
        return `Configured Broker E2EE Relay (${normalized}) in hub-config.json and daemon-config.json.`;
      }

      case 'relay.sync_host_attestation': {
        const authSession = this.#store.loadAuthSession();
        if (!authSession) {
          return 'Skipped host attestation sync (not signed in with Google yet).';
        }
        const hostAttPath = join(this.#store.keysDir, 'host-attestation.json');
        writeFileAtomic(hostAttPath, JSON.stringify(authSession.attestation, null, 2) + '\n', {
          ownerOnly: true,
        });
        const policy = safeReadJson<Record<string, unknown>>(policyPath);
        if (policy) {
          const enrollment = (policy['enrollment'] as Record<string, unknown> | undefined) ?? {
            enabled: true,
            allowedIdentities: [],
            autoEnrollMaxMode: 'bridged',
            turboRequiresStepUp: true,
            trustedBrokers: [],
          };
          const existingBrokers = Array.isArray(enrollment['trustedBrokers'])
            ? (enrollment['trustedBrokers'] as Array<{ keyId?: string }>)
            : [];
          const merged = [...existingBrokers];
          for (const tb of authSession.trustedBrokers) {
            if (!merged.some((m) => m.keyId === tb.keyId)) merged.push(tb);
          }
          enrollment['trustedBrokers'] = merged;
          if (!enrollment['ownerIdentity']) {
            enrollment['ownerIdentity'] = authSession.principal;
          }
          policy['enrollment'] = enrollment;
          writeFileAtomic(policyPath, JSON.stringify(policy, null, 2) + '\n', { ownerOnly: true });
        }
        return `Synced host attestation (expires ${authSession.attestation.expiresAt}) and trusted broker keys.`;
      }

      case 'lan_mtls.generate_fleet_ca': {
        ensureOwnerOnlyDir(this.#store.certsDir);
        const ca = generateFleetCaCert({
          commonName: `AntiGravity Remote Fleet CA (${this.#hostname})`,
          validDays: 3650,
          nowMs: this.#nowMs(),
        });
        writeFileAtomic(join(this.#store.certsDir, 'ca.crt'), ca.certPem, { ownerOnly: false });
        writeFileAtomic(join(this.#store.certsDir, 'ca.key'), ca.keyPem, { ownerOnly: true });
        return `Generated 10-year pure-Node Fleet Root CA (fingerprint=${ca.certFingerprintSha256.slice(0, 16)}...).`;
      }

      case 'lan_mtls.generate_host_cert': {
        ensureOwnerOnlyDir(this.#store.certsDir);
        const tlsMode: HttpsTlsMode = options.tlsMode ?? 'mtls';
        const dnsNames = [this.#hostname, 'localhost', ...(options.sanDnsNames ?? [])];
        const ipAddresses = ['127.0.0.1', ...this.#lanIps(), ...(options.sanIpAddresses ?? [])];
        const caCertPath = join(this.#store.certsDir, 'ca.crt');
        const caKeyPath = join(this.#store.certsDir, 'ca.key');

        let generated;
        if (tlsMode === 'mtls' && existsSync(caCertPath) && existsSync(caKeyPath)) {
          generated = issueCaSignedTlsCert({
            caCertPem: readFileSync(caCertPath, 'utf8'),
            caKeyPem: readFileSync(caKeyPath, 'utf8'),
            commonName: this.#hostname,
            dnsNames,
            ipAddresses,
            validDays: 365,
            serverAuth: true,
            clientAuth: true,
            nowMs: this.#nowMs(),
          });
        } else {
          generated = generateSelfSignedTlsCert({
            commonName: this.#hostname,
            dnsNames,
            ipAddresses,
            validDays: 365,
            includeClientAuth: true,
            nowMs: this.#nowMs(),
          });
        }

        writeFileAtomic(join(this.#store.certsDir, 'host.crt'), generated.certPem, { ownerOnly: false });
        writeFileAtomic(join(this.#store.certsDir, 'host.key'), generated.keyPem, { ownerOnly: true });
        return `Issued host TLS certificate (fingerprint=${generated.certFingerprintSha256.slice(0, 16)}..., validTo=${generated.validTo}).`;
      }

      case 'lan_mtls.configure_daemon_tls': {
        const httpsPort = sanitizeSafePort(options.httpsPort, 8443);
        const tlsMode: HttpsTlsMode = options.tlsMode ?? 'mtls';
        const caCertPath = join(this.#store.certsDir, 'ca.crt');
        const hostCertPath = join(this.#store.certsDir, 'host.crt');
        const hostKeyPath = join(this.#store.certsDir, 'host.key');

        const daemonCfg = this.#readDaemonConfig();
        daemonCfg.httpsHost = daemonCfg.httpsHost || '0.0.0.0';
        daemonCfg.httpsPort = httpsPort;
        if (options.enableGrpc === true) {
          daemonCfg.grpcEnabled = true;
          daemonCfg.grpcPort = sanitizeSafePort(options.grpcPort, DEFAULT_A2A_GRPC_PORT);
        } else if (options.grpcPort !== undefined) {
          daemonCfg.grpcPort = sanitizeSafePort(options.grpcPort, DEFAULT_A2A_GRPC_PORT);
        }
        daemonCfg.overlayTlsMode = tlsMode;
        daemonCfg.tlsCert = hostCertPath;
        daemonCfg.tlsKey = hostKeyPath;
        if (existsSync(caCertPath)) {
          daemonCfg.tlsCa = caCertPath;
        }
        delete daemonCfg.tlsCertPath;
        delete daemonCfg.tlsKeyPath;
        delete daemonCfg.tlsCaPath;
        delete daemonCfg.httpsTlsMode;
        writeFileAtomic(daemonCfgPath, JSON.stringify(daemonCfg, null, 2) + '\n', {
          ownerOnly: true,
        });

        const hubCfg = this.#store.loadHubConfig();
        this.#store.saveHubConfig({
          ...hubCfg,
          tlsCertPath: hostCertPath,
          tlsKeyPath: hostKeyPath,
          ...(existsSync(caCertPath) ? { tlsCaPath: caCertPath } : {}),
        });
        return `Configured HTTPS (${tlsMode}) on port ${httpsPort} in daemon-config.json and hub-config.json.`;
      }

      case 'overlay.configure_daemon_overlay': {
        ensureOwnerOnlyDir(this.#store.certsDir);
        const overlayProbe = await this.#probeOverlay().catch(
          (): OverlayAvailability => ({
            available: false,
            reason: 'backend_not_running',
            probeDurationMs: 0,
            peers: [],
          }),
        );
        const dnsNames = [
          this.#hostname,
          ...(overlayProbe.self?.dnsName ? [overlayProbe.self.dnsName] : []),
          ...(options.sanDnsNames ?? []),
        ];
        const ipAddresses = [
          ...(overlayProbe.self?.tailscaleIps ?? []),
          ...(options.sanIpAddresses ?? []),
        ];
        const overlayCertPath = join(this.#store.certsDir, 'overlay-self.crt');
        const overlayKeyPath = join(this.#store.certsDir, 'overlay-self.key');
        if (!existsSync(overlayCertPath) || !existsSync(overlayKeyPath)) {
          const cert = generateSelfSignedTlsCert({
            commonName: overlayProbe.self?.dnsName || this.#hostname,
            dnsNames,
            ipAddresses,
            validDays: 365,
            nowMs: this.#nowMs(),
          });
          writeFileAtomic(overlayCertPath, cert.certPem, { ownerOnly: false });
          writeFileAtomic(overlayKeyPath, cert.keyPem, { ownerOnly: true });
        }

        const daemonCfg = this.#readDaemonConfig();
        daemonCfg.overlayEnabled = true;
        daemonCfg.overlayTlsMode = options.tlsMode ?? daemonCfg.overlayTlsMode ?? 'pinned-pop';
        daemonCfg.overlayWhoisAuth = true;
        if (options.headscaleUrl?.trim()) {
          daemonCfg.overlayHeadscaleUrl = options.headscaleUrl.trim();
        }
        writeFileAtomic(daemonCfgPath, JSON.stringify(daemonCfg, null, 2) + '\n', {
          ownerOnly: true,
        });
        return `Enabled overlay HTTPS (tlsMode=${daemonCfg.overlayTlsMode}, whoisAuth=true) and ensured overlay certificate.`;
      }

      default:
        throw new Error(`Disallowed or unknown setup stepId: "${stepId}"`);
    }
  }

  async #runAdminScriptWithConsent(
    jobId: string,
    adminScript: string,
    shell: 'pwsh' | 'bash',
    isAlreadyElevated: boolean,
  ): Promise<{ readonly status: 'completed' | 'needs_elevation' | 'failed'; readonly message: string }> {
    const tmpDir = join(this.#store.configDir, 'tmp');
    ensureOwnerOnlyDir(tmpDir);
    const ext = shell === 'pwsh' ? 'ps1' : 'sh';
    const scriptPath = resolve(tmpDir, `setup-admin-${jobId}.${ext}`);
    const scriptBuf = Buffer.from(adminScript + '\n', 'utf8');
    const expectedScriptSha = sha256Hex(scriptBuf);
    writeFileSync(scriptPath, scriptBuf, { flag: 'wx', mode: 0o600 });
    hardenOwnerOnlyAcl(scriptPath, false);

    try {
      const st = lstatSync(scriptPath);
      if (!st.isFile() || st.isSymbolicLink()) {
        throw new Error(`Refusing to execute non-regular or symlinked admin script: ${scriptPath}`);
      }
      const actualSha = sha256Hex(readFileSync(scriptPath));
      if (!timingSafeEqualStrings(actualSha, expectedScriptSha)) {
        throw new Error(`Admin setup script SHA-256 verification failed before execution: ${scriptPath}`);
      }
      if (isAlreadyElevated) {
        const res =
          shell === 'pwsh'
            ? await this.#execPowerShell(['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', scriptPath], {
                timeoutMs: 120_000,
              })
            : await this.#execFile('bash', [scriptPath], { timeoutMs: 120_000 });
        return res.ok
          ? { status: 'completed', message: 'Administrator setup script completed.' }
          : {
              status: 'failed',
              message: scrubSetupLogText(
                `Administrator setup script exited ${res.exitCode}: ${res.stderr || res.stdout}`,
              ),
            };
      }

      if (this.#platform === 'win32') {
        if (scriptPath.includes('"') || /[\r\n\0]/.test(scriptPath)) {
          return {
            status: 'failed',
            message: 'Refusing to elevate admin script path containing unsafe quote or control characters.',
          };
        }
        const quotedScriptPath = sanitizeSingleQuotedPwsh(`"${scriptPath}"`);
        const argList = `'-NoProfile','-ExecutionPolicy','Bypass','-File',${quotedScriptPath}`;
        const buildPsCmd = (exe: 'pwsh' | 'powershell'): string =>
          `$p = Start-Process -FilePath '${exe}' -ArgumentList @(${argList}) -Verb RunAs -PassThru -Wait; exit $p.ExitCode`;
        let res = await this.#execFile('pwsh', ['-NoProfile', '-Command', buildPsCmd('pwsh')], {
          timeoutMs: 180_000,
        });
        if (res.notFound) {
          res = await this.#execFile('powershell', ['-NoProfile', '-Command', buildPsCmd('powershell')], {
            timeoutMs: 180_000,
          });
        }
        if (res.ok) {
          return { status: 'completed', message: 'Elevated PowerShell setup completed via UAC consent.' };
        }
        if (/canceled by the user|cancelled|1223|elevation/i.test(res.stderr + res.stdout)) {
          return {
            status: 'needs_elevation',
            message: 'UAC elevation prompt was declined or unavailable; copy and run the admin script manually.',
          };
        }
        return {
          status: 'failed',
          message: scrubSetupLogText(
            `Elevated setup failed (exit=${res.exitCode}): ${res.stderr || res.stdout}`,
          ),
        };
      }

      if (this.#platform === 'darwin') {
        const cmd = `do shell script "bash " & quoted form of ${JSON.stringify(scriptPath)} with administrator privileges`;
        const res = await this.#execFile('osascript', ['-e', cmd], { timeoutMs: 180_000 });
        if (res.ok) {
          return { status: 'completed', message: 'Elevated macOS setup completed via administrator prompt.' };
        }
        if (/User canceled|-128/i.test(res.stderr)) {
          return {
            status: 'needs_elevation',
            message: 'Administrator prompt declined; copy and run the admin script manually.',
          };
        }
        return { status: 'failed', message: scrubSetupLogText(`macOS elevation failed: ${res.stderr}`) };
      }

      // Linux via PolicyKit (`pkexec`)
      const res = await this.#execFile('pkexec', ['bash', scriptPath], { timeoutMs: 180_000 });
      if (res.ok) {
        return { status: 'completed', message: 'Elevated Linux setup completed via pkexec.' };
      }
      if (res.notFound || res.exitCode === 126 || res.exitCode === 127) {
        return {
          status: 'needs_elevation',
          message: 'Interactive pkexec elevation declined or unavailable; run the admin script manually with sudo.',
        };
      }
      return {
        status: 'failed',
        message: scrubSetupLogText(`Linux elevated setup failed (exit=${res.exitCode}): ${res.stderr}`),
      };
    } finally {
      try {
        if (existsSync(scriptPath)) unlinkSync(scriptPath);
      } catch {
        // ignore temp cleanup failure
      }
    }
  }
}
