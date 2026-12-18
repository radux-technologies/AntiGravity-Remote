import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import {
  DEFAULT_A2A_GRPC_PORT,
  type FirewallBackendKind,
  type FirewallOverallState,
  type FirewallRuleScope,
  type FirewallRuleStatus,
  type FirewallServiceKind,
  type FirewallStatus,
  type HostDaemonConfig,
  type HostPlatform,
  type ReconcileFirewallResponse,
} from '@ag-remote/protocol';

export const FIREWALL_RULE_GROUP = 'AntiGravity-Remote';
export const LEGACY_GRPC_FIREWALL_RULE_NAME = 'AntiGravity-Remote-gRPC-In-TCP';
export const TAILNET_V4_CIDR = '100.64.0.0/10';
export const TAILNET_V4_MASKED = '100.64.0.0/255.192.0.0';
export const TAILNET_V6_CIDR = 'fd7a:115c:a1e0::/48';
export const TAILNET_REMOTE_ADDRESSES = `${TAILNET_V4_CIDR},${TAILNET_V6_CIDR}`;
export const WIREGUARD_UDP_PORT = 41641;

const LAN_RFC1918_CIDRS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'] as const;
const DEFAULT_EXEC_TIMEOUT_MS = 45_000;

export type FirewallExecResult = {
  readonly ok: boolean;
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly notFound?: boolean | undefined;
  readonly accessDenied?: boolean | undefined;
};

export type FirewallExecFileFn = (
  file: string,
  args: readonly string[],
) => Promise<FirewallExecResult>;

export interface DesiredFirewallRule {
  readonly name: string;
  readonly service: FirewallServiceKind;
  readonly protocol: 'TCP' | 'UDP';
  readonly port: number;
  readonly scope: FirewallRuleScope;
  readonly profiles?: readonly string[] | undefined;
  readonly remoteAddresses?: string | undefined;
}

export interface DeriveDesiredRulesOptions {
  readonly platform?: HostPlatform | undefined;
  readonly includeWireGuard?: boolean | undefined;
}

function isValidPort(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 65535;
}

function normalizePlatform(raw: NodeJS.Platform = process.platform): HostPlatform {
  if (raw === 'win32' || raw === 'linux' || raw === 'darwin') return raw;
  return 'linux';
}

function serviceDisplayPrefix(service: FirewallServiceKind): string {
  switch (service) {
    case 'https':
      return 'HTTPS';
    case 'grpc':
      return 'gRPC';
    case 'wireguard':
      return 'WireGuard';
  }
}

/**
 * Computes the deterministic set of OS firewall rules needed by `HostDaemon`.
 * On Windows, each port/protocol splits into:
 * - `-LAN` (`Private,Domain`)
 * - `-Tailnet` (`Public`, restricted to Tailnet CIDRs `100.64.0.0/10,fd7a:115c:a1e0::/48`)
 */
export function deriveDesiredFirewallRules(
  config: Pick<
    HostDaemonConfig,
    'httpsPort' | 'grpcEnabled' | 'grpcPort' | 'overlayEnabled' | 'firewallIncludeWireGuard' | 'inboundA2a'
  > | null | undefined,
  opts: DeriveDesiredRulesOptions = {},
): DesiredFirewallRule[] {
  const platform = opts.platform ?? normalizePlatform();
  const cfg = config ?? {};
  const specs: Array<{
    readonly service: FirewallServiceKind;
    readonly protocol: 'TCP' | 'UDP';
    readonly port: number;
  }> = [];

  const httpsPort = isValidPort(cfg.httpsPort)
    ? cfg.httpsPort
    : cfg.overlayEnabled === true
      ? 8443
      : undefined;
  if (isValidPort(httpsPort)) {
    specs.push({ service: 'https', protocol: 'TCP', port: httpsPort });
  }

  const grpcEnabled = cfg.grpcEnabled ?? cfg.inboundA2a?.grpcEnabled ?? false;
  if (grpcEnabled) {
    const candidateGrpc = cfg.grpcPort ?? cfg.inboundA2a?.grpcPort ?? DEFAULT_A2A_GRPC_PORT;
    if (isValidPort(candidateGrpc)) {
      specs.push({ service: 'grpc', protocol: 'TCP', port: candidateGrpc });
    }
  }

  const includeWg =
    opts.includeWireGuard ??
    cfg.firewallIncludeWireGuard ??
    (cfg.overlayEnabled === true);
  if (includeWg) {
    specs.push({ service: 'wireguard', protocol: 'UDP', port: WIREGUARD_UDP_PORT });
  }

  const out: DesiredFirewallRule[] = [];
  for (const spec of specs) {
    const prefix = serviceDisplayPrefix(spec.service);
    if (platform === 'win32') {
      out.push({
        name: `${FIREWALL_RULE_GROUP}-${prefix}-In-${spec.protocol}-LAN`,
        service: spec.service,
        protocol: spec.protocol,
        port: spec.port,
        scope: 'lan',
        profiles: ['Private', 'Domain'],
      });
      out.push({
        name: `${FIREWALL_RULE_GROUP}-${prefix}-In-${spec.protocol}-Tailnet`,
        service: spec.service,
        protocol: spec.protocol,
        port: spec.port,
        scope: 'tailnet',
        profiles: ['Public'],
        remoteAddresses: TAILNET_REMOTE_ADDRESSES,
      });
    } else {
      out.push({
        name: `${FIREWALL_RULE_GROUP}-${prefix}-In-${spec.protocol}`,
        service: spec.service,
        protocol: spec.protocol,
        port: spec.port,
        scope: 'global',
      });
    }
  }
  return out;
}

function isAccessDeniedText(text: string): boolean {
  return /access is denied|permissiondenied|permission denied|requires elevation|not authorized|authentication is required|must be run as root|operation not permitted/i.test(
    text,
  );
}

function defaultExecFile(file: string, args: readonly string[]): Promise<FirewallExecResult> {
  return new Promise((resolvePromise) => {
    execFile(
      file,
      [...args],
      {
        encoding: 'utf8',
        shell: false,
        windowsHide: true,
        timeout: DEFAULT_EXEC_TIMEOUT_MS,
        maxBuffer: 2 * 1024 * 1024,
      },
      (err, stdout = '', stderr = '') => {
        if (!err) {
          resolvePromise({
            ok: true,
            exitCode: 0,
            stdout: String(stdout),
            stderr: String(stderr),
          });
          return;
        }
        const e = err as NodeJS.ErrnoException & { code?: string | number };
        const notFound = e.code === 'ENOENT';
        const exitCode = typeof e.code === 'number' ? e.code : 1;
        const combined = `${stdout}\n${stderr}\n${err.message}`;
        resolvePromise({
          ok: false,
          exitCode,
          stdout: String(stdout),
          stderr: String(stderr || err.message),
          ...(notFound ? { notFound: true } : {}),
          ...(isAccessDeniedText(combined) ? { accessDenied: true } : {}),
        });
      },
    );
  });
}

function resolveWindowsPsExecutable(): string {
  const pwsh7 = 'C:\\Program Files\\PowerShell\\7\\pwsh.exe';
  return existsSync(pwsh7) ? pwsh7 : 'powershell.exe';
}

interface RawWinFirewallRule {
  readonly Name?: unknown;
  readonly DisplayName?: unknown;
  readonly Enabled?: unknown;
  readonly Action?: unknown;
  readonly Direction?: unknown;
  readonly Profile?: unknown;
  readonly Protocol?: unknown;
  readonly LocalPort?: unknown;
  readonly RemoteAddress?: unknown;
  readonly Group?: unknown;
}

function normalizeWinStringList(val: unknown): string[] {
  if (Array.isArray(val)) {
    return val
      .flatMap((v) => String(v).split(','))
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (typeof val === 'string' && val.trim().length > 0) {
    return val
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [];
}

function matchesWinRule(existing: RawWinFirewallRule, desired: DesiredFirewallRule): boolean {
  const enabled = String(existing.Enabled ?? '').toLowerCase();
  const action = String(existing.Action ?? '').toLowerCase();
  const direction = String(existing.Direction ?? '').toLowerCase();
  const proto = String(existing.Protocol ?? '').toUpperCase();
  const localPort = String(existing.LocalPort ?? '').trim();
  if (
    (enabled !== 'true' && enabled !== '1') ||
    (action !== 'allow' && action !== '2') ||
    (direction !== 'inbound' && direction !== '1') ||
    proto !== desired.protocol ||
    localPort !== String(desired.port)
  ) {
    return false;
  }

  const profileTokens = new Set(
    normalizeWinStringList(existing.Profile).map((p) => p.toLowerCase()),
  );
  for (const reqProf of desired.profiles ?? []) {
    if (!profileTokens.has(reqProf.toLowerCase())) return false;
  }

  if (desired.scope === 'tailnet') {
    const remoteTokens = new Set(
      normalizeWinStringList(existing.RemoteAddress).map((r) => r.toLowerCase()),
    );
    const hasV4 = remoteTokens.has(TAILNET_V4_CIDR) || remoteTokens.has(TAILNET_V4_MASKED);
    const hasV6 = remoteTokens.has(TAILNET_V6_CIDR);
    return hasV4 && hasV6;
  }
  return true;
}

function buildWindowsCommandHint(desired: readonly DesiredFirewallRule[]): string {
  const lines = desired.map((r) => {
    const base = `New-NetFirewallRule -Name '${r.name}' -DisplayName '${r.name}' -Group '${FIREWALL_RULE_GROUP}' -Direction Inbound -Action Allow -Protocol ${r.protocol} -LocalPort ${r.port} -Profile ${(r.profiles ?? []).join(',')}`;
    return r.remoteAddresses ? `${base} -RemoteAddress ${r.remoteAddresses}` : base;
  });
  return `Run elevated PowerShell: antigravity-remote host firewall sync (or ${lines.join('; ')})`;
}

function buildWindowsQueryScript(): string {
  return [
    "$ErrorActionPreference = 'Stop'",
    `if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) { Write-Output '{"available":false,"rules":[]}'; exit 0 }`,
    `$byGroup = @(Get-NetFirewallRule -Group '${FIREWALL_RULE_GROUP}' -ErrorAction SilentlyContinue)`,
    `$legacy = @(Get-NetFirewallRule -DisplayName '${LEGACY_GRPC_FIREWALL_RULE_NAME}' -ErrorAction SilentlyContinue)`,
    '$all = @($byGroup + $legacy | Group-Object -Property InstanceID | ForEach-Object { $_.Group[0] })',
    '$items = @($all | ForEach-Object {',
    '  $pf = $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue',
    '  $af = $_ | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue',
    '  [pscustomobject]@{',
    '    Name = [string]$_.Name',
    '    DisplayName = [string]$_.DisplayName',
    '    Enabled = [string]$_.Enabled',
    '    Action = [string]$_.Action',
    '    Direction = [string]$_.Direction',
    '    Profile = [string]$_.Profile',
    '    Group = [string]$_.Group',
    '    Protocol = [string]$pf.Protocol',
    '    LocalPort = [string]$pf.LocalPort',
    '    RemoteAddress = @($af.RemoteAddress)',
    '  }',
    '})',
    "Write-Output ([pscustomobject]@{ available = $true; rules = $items } | ConvertTo-Json -Depth 4 -Compress)",
  ].join('\n');
}

function isSafeWinRemoveName(rawName: string): boolean {
  return /^(?:[a-zA-Z0-9._-]+|\{[a-zA-Z0-9._-]+\})$/.test(rawName);
}

function buildWindowsReconcileScript(
  toRemove: readonly string[],
  toCreate: readonly DesiredFirewallRule[],
): string {
  const lines: string[] = ["$ErrorActionPreference = 'Stop'"];
  for (const rawName of toRemove) {
    if (!isSafeWinRemoveName(rawName)) continue;
    lines.push(
      `Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq '${rawName}' -or $_.DisplayName -eq '${rawName}' } | Remove-NetFirewallRule -ErrorAction Stop | Out-Null`,
    );
  }
  for (const rule of toCreate) {
    if (!isValidPort(rule.port)) continue;
    if (!/^[a-zA-Z0-9._-]+$/.test(rule.name)) continue;
    const profiles = (rule.profiles ?? ['Private', 'Domain']).join(',');
    const remotePart = rule.remoteAddresses
      ? ` -RemoteAddress ${rule.remoteAddresses
          .split(',')
          .map((s) => `'${s.trim()}'`)
          .join(',')}`
      : '';
    lines.push(
      `New-NetFirewallRule -Name '${rule.name}' -DisplayName '${rule.name}' -Group '${FIREWALL_RULE_GROUP}' -Direction Inbound -Action Allow -Protocol '${rule.protocol}' -LocalPort ${rule.port} -Profile ${profiles}${remotePart} -ErrorAction Stop | Out-Null`,
    );
  }
  lines.push("Write-Output '{\"reconciled\":true}'");
  return lines.join('\n');
}

export interface FirewallManagerOptions {
  readonly platform?: HostPlatform | undefined;
  readonly getConfig: () => HostDaemonConfig | null | undefined;
  readonly execFileImpl?: FirewallExecFileFn | undefined;
  readonly psExecutable?: string | undefined;
  readonly processExecPath?: string | undefined;
  readonly isRoot?: (() => boolean) | undefined;
  readonly now?: (() => number) | undefined;
}

export class FirewallManager {
  readonly #platform: HostPlatform;
  readonly #getConfig: () => HostDaemonConfig | null | undefined;
  readonly #execFile: FirewallExecFileFn;
  readonly #psExe: string;
  readonly #processExecPath: string;
  readonly #isRoot: () => boolean;
  readonly #now: () => number;

  #lastStatus: FirewallStatus | null = null;
  #lastStatusAtMs: number | null = null;
  #inFlightReconcile: Promise<ReconcileFirewallResponse> | null = null;

  constructor(opts: FirewallManagerOptions) {
    this.#platform = opts.platform ?? normalizePlatform();
    this.#getConfig = opts.getConfig;
    this.#execFile = opts.execFileImpl ?? defaultExecFile;
    this.#psExe = opts.psExecutable ?? resolveWindowsPsExecutable();
    this.#processExecPath = opts.processExecPath ?? process.execPath;
    this.#isRoot =
      opts.isRoot ??
      (() => (typeof process.getuid === 'function' ? process.getuid() === 0 : false));
    this.#now = opts.now ?? (() => Date.now());
  }

  getCachedStatus(): FirewallStatus | null {
    return this.#lastStatus;
  }

  async getStatus(opts?: {
    readonly includeWireGuard?: boolean | undefined;
    readonly maxAgeMs?: number | undefined;
    readonly backgroundRefreshIfStale?: boolean | undefined;
  }): Promise<FirewallStatus> {
    const maxAgeMs = opts?.maxAgeMs;
    const hasCached = this.#lastStatus !== null;
    if (
      maxAgeMs !== undefined &&
      hasCached &&
      this.#lastStatusAtMs !== null &&
      this.#now() - this.#lastStatusAtMs <= maxAgeMs
    ) {
      return this.#lastStatus!;
    }
    if (hasCached && opts?.backgroundRefreshIfStale === true) {
      void this.reconcile({
        dryRun: true,
        ...(opts?.includeWireGuard !== undefined ? { includeWireGuard: opts.includeWireGuard } : {}),
      }).catch(() => {});
      return this.#lastStatus!;
    }
    const res = await this.reconcile({
      dryRun: true,
      ...(opts?.includeWireGuard !== undefined ? { includeWireGuard: opts.includeWireGuard } : {}),
    });
    return res.status;
  }

  async reconcile(opts?: {
    readonly dryRun?: boolean | undefined;
    readonly includeWireGuard?: boolean | undefined;
    readonly force?: boolean | undefined;
  }): Promise<ReconcileFirewallResponse> {
    const dryRun = opts?.dryRun === true;
    const isDefaultScope = opts?.includeWireGuard === undefined;
    if (dryRun && isDefaultScope && this.#inFlightReconcile) {
      return this.#inFlightReconcile;
    }

    const run = async (): Promise<ReconcileFirewallResponse> => {
      const cfg = this.#getConfig() ?? {};
      const autoManage = cfg.autoManageFirewall !== false;
      const allowApply = autoManage || opts?.force === true;
      const desired = deriveDesiredFirewallRules(cfg, {
        platform: this.#platform,
        includeWireGuard: opts?.includeWireGuard,
      });

      const recordStatus = (status: FirewallStatus): void => {
        this.#lastStatus = status;
        // Never mark transient query/apply errors as fresh cache entries
        this.#lastStatusAtMs = status.status === 'error' ? null : this.#now();
      };

      if (this.#platform === 'win32') {
        const res = await this.#reconcileWindows(desired, allowApply, dryRun);
        recordStatus(res.status);
        return res;
      }
      if (this.#platform === 'linux') {
        const res = await this.#reconcileLinux(desired, allowApply, dryRun);
        recordStatus(res.status);
        return res;
      }
      if (this.#platform === 'darwin') {
        const res = await this.#reconcileMacos(desired, allowApply, dryRun);
        recordStatus(res.status);
        return res;
      }

      const unsupported: FirewallStatus = {
        platform: this.#platform,
        backend: 'unsupported',
        status: 'not_required',
        autoManageFirewall: autoManage,
        elevated: false,
        rules: [],
      };
      recordStatus(unsupported);
      return {
        ok: true,
        changed: false,
        dryRun,
        addedRules: [],
        removedRules: [],
        status: unsupported,
      };
    };

    if (!isDefaultScope) {
      return run();
    }

    const promise = run().finally(() => {
      if (this.#inFlightReconcile === promise) {
        this.#inFlightReconcile = null;
      }
    });
    this.#inFlightReconcile = promise;
    return promise;
  }

  async #reconcileWindows(
    desired: readonly DesiredFirewallRule[],
    autoManage: boolean,
    dryRun: boolean,
  ): Promise<ReconcileFirewallResponse> {
    const psArgs = (script: string): string[] => [
      '-NoProfile',
      '-NonInteractive',
      '-ExecutionPolicy',
      'Bypass',
      '-Command',
      script,
    ];
    const qRes = await this.#execFile(this.#psExe, psArgs(buildWindowsQueryScript()));
    if (!qRes.ok) {
      const status: FirewallStatus = {
        platform: 'win32',
        backend: 'windows_netsecurity',
        status: qRes.accessDenied ? 'elevation_required' : 'error',
        autoManageFirewall: autoManage,
        elevated: !qRes.accessDenied,
        rules: desired.map((d) => ({ ...d, present: false })),
        commandHint: buildWindowsCommandHint(desired),
        error: qRes.stderr.trim() || `PowerShell exited with ${qRes.exitCode}`,
      };
      return {
        ok: false,
        changed: false,
        dryRun,
        addedRules: [],
        removedRules: [],
        status,
        error: status.error,
      };
    }

    let parsed: { available?: boolean; rules?: RawWinFirewallRule[] } = {};
    try {
      parsed = JSON.parse(qRes.stdout.trim() || '{}') as {
        available?: boolean;
        rules?: RawWinFirewallRule[];
      };
    } catch (err) {
      const errMsg = `Failed to parse NetSecurity firewall inventory: ${err instanceof Error ? err.message : String(err)}`;
      const status: FirewallStatus = {
        platform: 'win32',
        backend: 'windows_netsecurity',
        status: 'error',
        autoManageFirewall: autoManage,
        elevated: false,
        rules: desired.map((d) => ({ ...d, present: false })),
        error: errMsg,
      };
      return {
        ok: false,
        changed: false,
        dryRun,
        addedRules: [],
        removedRules: [],
        status,
        error: errMsg,
      };
    }

    if (parsed.available === false) {
      const status: FirewallStatus = {
        platform: 'win32',
        backend: 'unsupported',
        status: 'not_required',
        autoManageFirewall: autoManage,
        elevated: false,
        rules: [],
      };
      return {
        ok: true,
        changed: false,
        dryRun,
        addedRules: [],
        removedRules: [],
        status,
      };
    }

    const existingRules = Array.isArray(parsed.rules) ? parsed.rules : [];
    const byName = new Map<string, RawWinFirewallRule[]>();
    for (const r of existingRules) {
      const key = String(r.Name || r.DisplayName || '').trim();
      if (!key) continue;
      const bucket = byName.get(key) ?? [];
      bucket.push(r);
      byName.set(key, bucket);
    }

    const desiredByName = new Map(desired.map((d) => [d.name, d]));
    const staleNames: string[] = [];
    for (const key of byName.keys()) {
      const d = desiredByName.get(key);
      if (!d) {
        staleNames.push(key);
        continue;
      }
      const list = byName.get(key)!;
      if (list.length !== 1 || !matchesWinRule(list[0]!, d)) {
        staleNames.push(key);
      }
    }

    const missingOrMismatched: DesiredFirewallRule[] = [];
    const ruleStatuses: FirewallRuleStatus[] = desired.map((d) => {
      const list = byName.get(d.name) ?? [];
      const present = list.length === 1 && matchesWinRule(list[0]!, d);
      if (!present) {
        missingOrMismatched.push(d);
      }
      return {
        name: d.name,
        service: d.service,
        protocol: d.protocol,
        port: d.port,
        scope: d.scope,
        present,
        ...(d.profiles ? { profiles: [...d.profiles] } : {}),
        ...(d.remoteAddresses ? { remoteAddresses: d.remoteAddresses } : {}),
      };
    });

    const removableStaleNames = staleNames.filter(isSafeWinRemoveName);
    const remainingStaleNames = staleNames.filter((n) => !isSafeWinRemoveName(n));

    if (!autoManage && !dryRun && (missingOrMismatched.length > 0 || staleNames.length > 0)) {
      // Disabled auto-management leaves OS rules untouched; report current inventory cleanly.
      const status: FirewallStatus = {
        platform: 'win32',
        backend: 'windows_netsecurity',
        status: missingOrMismatched.length > 0 ? 'disabled' : 'ok',
        autoManageFirewall: false,
        elevated: false,
        rules: ruleStatuses,
        ...(staleNames.length > 0 ? { staleRules: staleNames } : {}),
      };
      return {
        ok: true,
        changed: false,
        dryRun,
        addedRules: [],
        removedRules: [],
        status,
      };
    }

    if (dryRun || (missingOrMismatched.length === 0 && removableStaleNames.length === 0)) {
      const overall: FirewallOverallState =
        missingOrMismatched.length === 0 && staleNames.length === 0
          ? 'ok'
          : !autoManage
            ? 'disabled'
            : 'missing';
      const status: FirewallStatus = {
        platform: 'win32',
        backend: 'windows_netsecurity',
        status: overall,
        autoManageFirewall: autoManage,
        elevated: missingOrMismatched.length === 0 && staleNames.length === 0,
        rules: ruleStatuses,
        ...(staleNames.length > 0 ? { staleRules: staleNames } : {}),
        ...(missingOrMismatched.length > 0 ? { commandHint: buildWindowsCommandHint(missingOrMismatched) } : {}),
      };
      return {
        ok: true,
        changed: false,
        dryRun,
        addedRules: dryRun ? missingOrMismatched.map((d) => d.name) : [],
        removedRules: dryRun ? removableStaleNames : [],
        status,
      };
    }

    const script = buildWindowsReconcileScript(removableStaleNames, missingOrMismatched);
    const applyRes = await this.#execFile(this.#psExe, psArgs(script));
    if (!applyRes.ok) {
      const status: FirewallStatus = {
        platform: 'win32',
        backend: 'windows_netsecurity',
        status: applyRes.accessDenied ? 'elevation_required' : 'error',
        autoManageFirewall: autoManage,
        elevated: !applyRes.accessDenied,
        rules: ruleStatuses,
        ...(staleNames.length > 0 ? { staleRules: staleNames } : {}),
        commandHint: buildWindowsCommandHint(missingOrMismatched),
        error: applyRes.stderr.trim() || `PowerShell exited with ${applyRes.exitCode}`,
      };
      return {
        ok: false,
        changed: false,
        dryRun: false,
        addedRules: [],
        removedRules: [],
        status,
        error: status.error,
      };
    }

    const nowIso = new Date(this.#now()).toISOString();
    const status: FirewallStatus = {
      platform: 'win32',
      backend: 'windows_netsecurity',
      status: remainingStaleNames.length > 0 ? 'missing' : 'ok',
      autoManageFirewall: autoManage,
      elevated: true,
      rules: desired.map((d) => ({
        name: d.name,
        service: d.service,
        protocol: d.protocol,
        port: d.port,
        scope: d.scope,
        present: true,
        ...(d.profiles ? { profiles: [...d.profiles] } : {}),
        ...(d.remoteAddresses ? { remoteAddresses: d.remoteAddresses } : {}),
      })),
      ...(remainingStaleNames.length > 0 ? { staleRules: remainingStaleNames } : {}),
      lastReconciledAt: nowIso,
    };
    return {
      ok: true,
      changed: missingOrMismatched.length > 0 || removableStaleNames.length > 0,
      dryRun: false,
      addedRules: missingOrMismatched.map((d) => d.name),
      removedRules: removableStaleNames,
      status,
    };
  }

  async #reconcileLinux(
    desired: readonly DesiredFirewallRule[],
    autoManage: boolean,
    dryRun: boolean,
  ): Promise<ReconcileFirewallResponse> {
    const elevated = this.#isRoot();
    const ufwCheck = await this.#execFile('ufw', ['status']);
    if (ufwCheck.ok && /Status:\s*active/i.test(ufwCheck.stdout)) {
      return this.#reconcileUfw(desired, autoManage, dryRun, elevated, ufwCheck.stdout);
    }
    if (!ufwCheck.notFound && ufwCheck.accessDenied) {
      return this.#linuxElevationRequired('ufw', desired, autoManage);
    }

    const fwCheck = await this.#execFile('firewall-cmd', ['--state']);
    if (fwCheck.ok && /running/i.test(fwCheck.stdout)) {
      return this.#reconcileFirewalld(desired, autoManage, dryRun, elevated);
    }
    if (!fwCheck.notFound && fwCheck.accessDenied) {
      return this.#linuxElevationRequired('firewalld', desired, autoManage);
    }

    const status: FirewallStatus = {
      platform: 'linux',
      backend: 'unsupported',
      status: 'not_required',
      autoManageFirewall: autoManage,
      elevated,
      rules: desired.map((d) => ({ ...d, present: true })),
    };
    return {
      ok: true,
      changed: false,
      dryRun,
      addedRules: [],
      removedRules: [],
      status,
    };
  }

  #linuxElevationRequired(
    backend: 'ufw' | 'firewalld',
    desired: readonly DesiredFirewallRule[],
    autoManage: boolean,
  ): ReconcileFirewallResponse {
    const commandHint = 'sudo antigravity-remote host firewall sync';
    const status: FirewallStatus = {
      platform: 'linux',
      backend,
      status: 'elevation_required',
      autoManageFirewall: autoManage,
      elevated: false,
      rules: desired.map((d) => ({ ...d, present: false })),
      commandHint,
      error: `Root privilege required to inspect or update ${backend}.`,
    };
    return {
      ok: false,
      changed: false,
      dryRun: false,
      addedRules: [],
      removedRules: [],
      status,
      error: status.error,
    };
  }

  async #reconcileUfw(
    desired: readonly DesiredFirewallRule[],
    autoManage: boolean,
    dryRun: boolean,
    elevated: boolean,
    statusStdout: string,
  ): Promise<ReconcileFirewallResponse> {
    const hasRuleFor = (d: DesiredFirewallRule): boolean => {
      const re = new RegExp(`\\b${d.port}/${d.protocol.toLowerCase()}\\b`, 'i');
      return statusStdout
        .split(/\r?\n/)
        .some((line) => /ALLOW/i.test(line) && re.test(line));
    };

    const missing = desired.filter((d) => !hasRuleFor(d));
    const statuses: FirewallRuleStatus[] = desired.map((d) => ({
      name: d.name,
      service: d.service,
      protocol: d.protocol,
      port: d.port,
      scope: d.scope,
      present: hasRuleFor(d),
    }));

    if (dryRun || missing.length === 0) {
      const status: FirewallStatus = {
        platform: 'linux',
        backend: 'ufw',
        status: missing.length === 0 ? 'ok' : !autoManage ? 'disabled' : 'missing',
        autoManageFirewall: autoManage,
        elevated,
        rules: statuses,
        ...(missing.length > 0 ? { commandHint: 'sudo antigravity-remote host firewall sync' } : {}),
      };
      return {
        ok: true,
        changed: false,
        dryRun,
        addedRules: dryRun ? missing.map((m) => m.name) : [],
        removedRules: [],
        status,
      };
    }

    if (!autoManage) {
      return {
        ok: true,
        changed: false,
        dryRun,
        addedRules: [],
        removedRules: [],
        status: {
          platform: 'linux',
          backend: 'ufw',
          status: 'disabled',
          autoManageFirewall: false,
          elevated,
          rules: statuses,
        },
      };
    }

    if (!elevated) {
      return this.#linuxElevationRequired('ufw', desired, autoManage);
    }

    const added: string[] = [];
    for (const d of missing) {
      const proto = d.protocol.toLowerCase();
      for (const cidr of LAN_RFC1918_CIDRS) {
        const res = await this.#execFile('ufw', [
          'allow',
          'proto',
          proto,
          'from',
          cidr,
          'to',
          'any',
          'port',
          String(d.port),
          'comment',
          'antigravity-remote',
        ]);
        if (!res.ok) {
          return this.#linuxElevationRequired('ufw', desired, autoManage);
        }
      }
      const wgRes = await this.#execFile('ufw', [
        'allow',
        'in',
        'on',
        'tailscale0',
        'proto',
        proto,
        'to',
        'any',
        'port',
        String(d.port),
        'comment',
        'antigravity-remote',
      ]);
      if (!wgRes.ok) {
        return this.#linuxElevationRequired('ufw', desired, autoManage);
      }
      added.push(d.name);
    }

    return {
      ok: true,
      changed: added.length > 0,
      dryRun: false,
      addedRules: added,
      removedRules: [],
      status: {
        platform: 'linux',
        backend: 'ufw',
        status: 'ok',
        autoManageFirewall: autoManage,
        elevated: true,
        rules: desired.map((d) => ({ ...d, present: true })),
        lastReconciledAt: new Date(this.#now()).toISOString(),
      },
    };
  }

  async #reconcileFirewalld(
    desired: readonly DesiredFirewallRule[],
    autoManage: boolean,
    dryRun: boolean,
    elevated: boolean,
  ): Promise<ReconcileFirewallResponse> {
    const listRes = await this.#execFile('firewall-cmd', ['--list-ports']);
    if (!listRes.ok && listRes.accessDenied) {
      return this.#linuxElevationRequired('firewalld', desired, autoManage);
    }
    const existingPorts = new Set(
      listRes.stdout
        .trim()
        .split(/\s+/)
        .map((p) => p.trim().toLowerCase())
        .filter(Boolean),
    );
    const portKey = (d: DesiredFirewallRule): string => `${d.port}/${d.protocol.toLowerCase()}`;
    const desiredKeys = new Set(desired.map(portKey));
    const missing = desired.filter((d) => !existingPorts.has(portKey(d)));
    const statuses: FirewallRuleStatus[] = desired.map((d) => ({
      name: d.name,
      service: d.service,
      protocol: d.protocol,
      port: d.port,
      scope: d.scope,
      present: existingPorts.has(portKey(d)),
    }));

    if (dryRun || missing.length === 0) {
      const status: FirewallStatus = {
        platform: 'linux',
        backend: 'firewalld',
        status: missing.length === 0 ? 'ok' : !autoManage ? 'disabled' : 'missing',
        autoManageFirewall: autoManage,
        elevated,
        rules: statuses,
        ...(missing.length > 0 ? { commandHint: 'sudo antigravity-remote host firewall sync' } : {}),
      };
      return {
        ok: true,
        changed: false,
        dryRun,
        addedRules: dryRun ? missing.map((m) => m.name) : [],
        removedRules: [],
        status,
      };
    }

    if (!autoManage) {
      return {
        ok: true,
        changed: false,
        dryRun,
        addedRules: [],
        removedRules: [],
        status: {
          platform: 'linux',
          backend: 'firewalld',
          status: 'disabled',
          autoManageFirewall: false,
          elevated,
          rules: statuses,
        },
      };
    }

    if (!elevated) {
      return this.#linuxElevationRequired('firewalld', desired, autoManage);
    }

    const added: string[] = [];
    for (const d of missing) {
      const key = portKey(d);
      if (!desiredKeys.has(key)) continue;
      const addRes = await this.#execFile('firewall-cmd', ['--permanent', `--add-port=${key}`]);
      if (!addRes.ok) {
        return this.#linuxElevationRequired('firewalld', desired, autoManage);
      }
      added.push(d.name);
    }
    if (added.length > 0) {
      await this.#execFile('firewall-cmd', ['--reload']);
    }

    return {
      ok: true,
      changed: added.length > 0,
      dryRun: false,
      addedRules: added,
      removedRules: [],
      status: {
        platform: 'linux',
        backend: 'firewalld',
        status: 'ok',
        autoManageFirewall: autoManage,
        elevated: true,
        rules: desired.map((d) => ({ ...d, present: true })),
        lastReconciledAt: new Date(this.#now()).toISOString(),
      },
    };
  }

  async #reconcileMacos(
    desired: readonly DesiredFirewallRule[],
    autoManage: boolean,
    dryRun: boolean,
  ): Promise<ReconcileFirewallResponse> {
    const sf = '/usr/libexec/ApplicationFirewall/socketfilterfw';
    const elevated = this.#isRoot();
    const stateRes = await this.#execFile(sf, ['--getglobalstate']);
    if (stateRes.notFound || !stateRes.ok) {
      const status: FirewallStatus = {
        platform: 'darwin',
        backend: 'macos_alf',
        status: stateRes.accessDenied ? 'elevation_required' : 'not_required',
        autoManageFirewall: autoManage,
        elevated,
        rules: desired.map((d) => ({ ...d, present: true })),
      };
      return { ok: true, changed: false, dryRun, addedRules: [], removedRules: [], status };
    }

    if (/disabled/i.test(stateRes.stdout)) {
      const status: FirewallStatus = {
        platform: 'darwin',
        backend: 'macos_alf',
        status: 'not_required',
        autoManageFirewall: autoManage,
        elevated,
        rules: desired.map((d) => ({ ...d, present: true })),
      };
      return { ok: true, changed: false, dryRun, addedRules: [], removedRules: [], status };
    }

    const listRes = await this.#execFile(sf, ['--listapps']);
    const listed = listRes.ok && listRes.stdout.includes(this.#processExecPath);
    const rules: FirewallRuleStatus[] = desired.map((d) => ({
      name: d.name,
      service: d.service,
      protocol: d.protocol,
      port: d.port,
      scope: d.scope,
      present: listed,
    }));

    const hint = `sudo ${sf} --add '${this.#processExecPath}' --unblockapp '${this.#processExecPath}'`;
    if (dryRun || listed || !autoManage) {
      const overall: FirewallOverallState = listed ? 'ok' : !autoManage ? 'disabled' : 'missing';
      return {
        ok: true,
        changed: false,
        dryRun,
        addedRules: !listed && dryRun ? [this.#processExecPath] : [],
        removedRules: [],
        status: {
          platform: 'darwin',
          backend: 'macos_alf',
          status: overall,
          autoManageFirewall: autoManage,
          elevated,
          rules,
          ...(!listed ? { commandHint: hint } : {}),
        },
      };
    }

    if (!elevated) {
      return {
        ok: false,
        changed: false,
        dryRun: false,
        addedRules: [],
        removedRules: [],
        status: {
          platform: 'darwin',
          backend: 'macos_alf',
          status: 'elevation_required',
          autoManageFirewall: autoManage,
          elevated: false,
          rules,
          commandHint: hint,
          error: 'Root privilege required to unblock Node.js in macOS Application Firewall.',
        },
        error: 'Root privilege required to unblock Node.js in macOS Application Firewall.',
      };
    }

    await this.#execFile(sf, ['--add', this.#processExecPath]);
    const unblockRes = await this.#execFile(sf, ['--unblockapp', this.#processExecPath]);
    if (!unblockRes.ok) {
      return {
        ok: false,
        changed: false,
        dryRun: false,
        addedRules: [],
        removedRules: [],
        status: {
          platform: 'darwin',
          backend: 'macos_alf',
          status: 'error',
          autoManageFirewall: autoManage,
          elevated: true,
          rules,
          commandHint: hint,
          error: unblockRes.stderr.trim() || 'socketfilterfw --unblockapp failed',
        },
        error: unblockRes.stderr.trim() || 'socketfilterfw --unblockapp failed',
      };
    }

    return {
      ok: true,
      changed: true,
      dryRun: false,
      addedRules: [this.#processExecPath],
      removedRules: [],
      status: {
        platform: 'darwin',
        backend: 'macos_alf',
        status: 'ok',
        autoManageFirewall: autoManage,
        elevated: true,
        rules: desired.map((d) => ({ ...d, present: true })),
        lastReconciledAt: new Date(this.#now()).toISOString(),
      },
    };
  }
}
