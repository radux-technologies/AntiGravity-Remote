import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import type {
  ApplyUpdateResult,
  FleetUpgradeHostProgressStatus,
  FleetUpgradeRole,
  HostPlatform,
  KnownHostEntry,
  KnownHostTransport,
} from '@ag-remote/protocol';

const SAFE_SSH_TARGET_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*(?:@[A-Za-z0-9][A-Za-z0-9._:-]*)?$/;
const UNSAFE_UNICODE_CONFUSABLE_RE = /[\u2018-\u201F\u2013-\u2015]/;
const UNSAFE_REMOTE_PATH_RE = /[\0\r\n;|&$`<>(){}\[\]!~"'\\]/;
const POSIX_SAFE_REMOTE_PATH_RE = /^[A-Za-z0-9._/@:-]+$/;
const WIN_SAFE_REMOTE_PATH_RE = /^[A-Za-z0-9._/@:\\ -]+$/;

export interface FleetUpgradeTarget {
  readonly hostId: string;
  readonly displayName: string;
  readonly platform: HostPlatform;
  readonly role: FleetUpgradeRole;
  readonly isLocal: boolean;
  readonly sshTarget?: string | undefined;
  readonly remoteShell?: 'posix' | 'win-cmd' | 'win-pwsh' | undefined;
  readonly remoteNodePath?: string | undefined;
  readonly remoteHostScript?: string | undefined;
  readonly httpsEndpoint?: string | undefined;
  readonly previousVersion?: string | undefined;
}

export interface FleetUpgradeProgressEvent {
  readonly host: FleetUpgradeTarget;
  readonly orderIndex: number;
  readonly totalHosts: number;
  readonly status: FleetUpgradeHostProgressStatus;
  readonly previousVersion?: string | undefined;
  readonly daemonVersion?: string | undefined;
  readonly sha256Verified?: boolean | undefined;
  readonly probeHealthy?: boolean | undefined;
  readonly rollbackAttempted?: boolean | undefined;
  readonly rollbackSucceeded?: boolean | undefined;
  readonly detail?: string | undefined;
  readonly error?: string | undefined;
  readonly timestamp: string;
}

export interface FleetUpgradeHostResult {
  readonly orderIndex: number;
  readonly hostId: string;
  readonly displayName: string;
  readonly platform: HostPlatform;
  readonly role: FleetUpgradeRole;
  readonly isLocal: boolean;
  readonly status: FleetUpgradeHostProgressStatus;
  readonly previousVersion?: string | undefined;
  readonly daemonVersion?: string | undefined;
  readonly sha256Verified?: boolean | undefined;
  readonly probeHealthy?: boolean | undefined;
  readonly rollbackAttempted?: boolean | undefined;
  readonly rollbackSucceeded?: boolean | undefined;
  readonly detail?: string | undefined;
  readonly error?: string | undefined;
}

export interface FleetUpgradeProbeResult {
  readonly ok: boolean;
  readonly daemonVersion?: string | undefined;
  readonly error?: string | undefined;
}

export type FleetUpgradeExecFn = (
  file: string,
  args: readonly string[],
  options?: { timeoutMs?: number },
) => Promise<{ stdout: string; stderr: string; exitCode: number }>;

export interface FleetUpgradeRunOptions {
  readonly targets: readonly FleetUpgradeTarget[];
  readonly canaryHost?: string | undefined;
  readonly dryRun?: boolean | undefined;
  readonly skipLocal?: boolean | undefined;
  readonly expectedVersion?: string | undefined;
  readonly sourceHostPath?: string | undefined;
  readonly sourceCliPath?: string | undefined;
  readonly sourceInstallerPath?: string | undefined;
  readonly localTargetHostPath?: string | undefined;
  readonly probeTimeoutMs?: number | undefined;
  readonly probeHost?: (target: FleetUpgradeTarget) => Promise<FleetUpgradeProbeResult>;
  readonly applyRemoteUpdateRpc?:
    | ((target: FleetUpgradeTarget, version?: string) => Promise<ApplyUpdateResult>)
    | undefined;
  readonly execCommand?: FleetUpgradeExecFn | undefined;
  readonly onProgress?: ((event: FleetUpgradeProgressEvent) => void) | undefined;
}

export interface FleetUpgradeReport {
  readonly ok: boolean;
  readonly dryRun: boolean;
  readonly aborted: boolean;
  readonly abortedAtHostId?: string | undefined;
  readonly targetVersion?: string | undefined;
  readonly results: readonly FleetUpgradeHostResult[];
  readonly logs: readonly string[];
}

export function validateSafeSshTarget(raw: string): string {
  const trimmed = raw.trim();
  if (
    !trimmed ||
    trimmed.startsWith('-') ||
    UNSAFE_UNICODE_CONFUSABLE_RE.test(trimmed) ||
    !SAFE_SSH_TARGET_RE.test(trimmed)
  ) {
    throw new Error(`Unsafe or invalid SSH target rejected: "${raw}"`);
  }
  return trimmed;
}

export function validateSafeRemotePath(raw: string, platform: HostPlatform = 'linux'): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Remote path must not be empty.');
  }
  if (UNSAFE_UNICODE_CONFUSABLE_RE.test(trimmed)) {
    throw new Error(`Unsafe Unicode quote/dash in remote path rejected: "${raw}"`);
  }
  if (platform === 'win32') {
    if (/[\0\r\n;|&$`<>(){}\[\]!~"']/.test(trimmed) || !WIN_SAFE_REMOTE_PATH_RE.test(trimmed)) {
      throw new Error(`Unsafe Windows remote path rejected: "${raw}"`);
    }
    return trimmed;
  }
  if (UNSAFE_REMOTE_PATH_RE.test(trimmed) || !POSIX_SAFE_REMOTE_PATH_RE.test(trimmed)) {
    throw new Error(`Unsafe POSIX remote path rejected: "${raw}"`);
  }
  return trimmed;
}

export function posixSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\"'\"'")}'`;
}

export function pwshSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

function isWindowsRemoteTarget(target: FleetUpgradeTarget): boolean {
  return (
    target.platform === 'win32' ||
    target.remoteShell === 'win-pwsh' ||
    target.remoteShell === 'win-cmd'
  );
}

function resolveDefaultHostScript(target: FleetUpgradeTarget): string {
  if (target.remoteHostScript?.trim()) {
    return validateSafeRemotePath(target.remoteHostScript, target.platform);
  }
  return isWindowsRemoteTarget(target)
    ? '$HOME/.gemini/config/antigravity-remote/bin/antigravity-remote-host.mjs'
    : '~/.gemini/config/antigravity-remote/bin/antigravity-remote-host.mjs';
}

function buildWindowsPwshCommand(script: string): string {
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  return `powershell -NoProfile -NonInteractive -EncodedCommand ${encoded}`;
}

function isMethodNotFoundRpcError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /method not found|unknown method|not implemented|-32601/i.test(msg);
}

function sha256FileHex(filePath: string): string {
  const bytes = readFileSync(filePath);
  return createHash('sha256').update(bytes).digest('hex');
}

function defaultExecCommand(
  file: string,
  args: readonly string[],
  options?: { timeoutMs?: number },
): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  return new Promise((resolvePromise) => {
    execFile(
      file,
      [...args],
      {
        timeout: options?.timeoutMs ?? 60_000,
        maxBuffer: 4 * 1024 * 1024,
        windowsHide: true,
      },
      (err, stdout, stderr) => {
        if (!err) {
          resolvePromise({ stdout: String(stdout ?? ''), stderr: String(stderr ?? ''), exitCode: 0 });
          return;
        }
        const code =
          typeof (err as { code?: unknown }).code === 'number'
            ? ((err as { code: number }).code)
            : 1;
        resolvePromise({
          stdout: String(stdout ?? ''),
          stderr: String(stderr ?? err.message),
          exitCode: code,
        });
      },
    );
  });
}

function inferPlatformFromKnownHost(host: KnownHostEntry): HostPlatform {
  const cached = host.cachedCard?.resources?.platform;
  if (cached === 'linux' || cached === 'darwin' || cached === 'win32') {
    return cached;
  }
  const transports: KnownHostTransport[] = [
    host.transport,
    ...(host.transports ?? []),
    ...(host.fallbackTransports ?? []),
  ];
  const ssh = transports.find((t) => t.kind === 'ssh-stdio');
  if (ssh?.remoteShell === 'win-cmd' || ssh?.remoteShell === 'win-pwsh') {
    return 'win32';
  }
  return 'linux';
}

export function buildFleetUpgradeTargetsFromHosts(opts: {
  readonly knownHosts: readonly KnownHostEntry[];
  readonly localHostId: string;
  readonly localDisplayName?: string | undefined;
  readonly localPlatform?: HostPlatform | undefined;
  readonly localVersion?: string | undefined;
  readonly skipLocal?: boolean | undefined;
  readonly filterHostIds?: readonly string[] | undefined;
}): FleetUpgradeTarget[] {
  const filterSet =
    opts.filterHostIds && opts.filterHostIds.length > 0 ? new Set(opts.filterHostIds) : null;
  const targets: FleetUpgradeTarget[] = [];
  const seen = new Set<string>();

  for (const host of opts.knownHosts) {
    if (host.hostId === opts.localHostId) continue;
    if (filterSet && !filterSet.has(host.hostId)) continue;
    if (seen.has(host.hostId)) continue;
    seen.add(host.hostId);

    const allTransports: KnownHostTransport[] = [
      host.transport,
      ...(host.transports ?? []),
      ...(host.fallbackTransports ?? []),
    ];
    const ssh = allTransports.find((t) => t.kind === 'ssh-stdio');
    const https = allTransports.find((t) => t.kind === 'https-mtls');

    targets.push({
      hostId: host.hostId,
      displayName: host.displayName,
      platform: inferPlatformFromKnownHost(host),
      role: 'remote',
      isLocal: false,
      ...(ssh
        ? {
            sshTarget: ssh.sshAlias ?? ssh.endpoint,
            ...(ssh.remoteShell !== undefined ? { remoteShell: ssh.remoteShell } : {}),
            ...(ssh.remoteNodePath !== undefined ? { remoteNodePath: ssh.remoteNodePath } : {}),
            ...(ssh.remoteHostScript !== undefined
              ? { remoteHostScript: ssh.remoteHostScript }
              : {}),
          }
        : {}),
      ...(https ? { httpsEndpoint: https.endpoint } : {}),
      ...(host.cachedCard?.daemonVersion !== undefined
        ? { previousVersion: host.cachedCard.daemonVersion }
        : {}),
    });
  }

  if (!opts.skipLocal && (!filterSet || filterSet.has(opts.localHostId))) {
    const localPlat: HostPlatform =
      opts.localPlatform ??
      (process.platform === 'win32'
        ? 'win32'
        : process.platform === 'darwin'
          ? 'darwin'
          : 'linux');
    targets.push({
      hostId: opts.localHostId,
      displayName: opts.localDisplayName ?? 'local-hub',
      platform: localPlat,
      role: 'local',
      isLocal: true,
      ...(opts.localVersion !== undefined ? { previousVersion: opts.localVersion } : {}),
    });
  }

  return targets;
}

export function orderFleetUpgradeTargets(
  targets: readonly FleetUpgradeTarget[],
  canaryHost?: string,
  skipLocal = false,
): FleetUpgradeTarget[] {
  const deduped: FleetUpgradeTarget[] = [];
  const seen = new Set<string>();
  for (const t of targets) {
    if (skipLocal && t.isLocal) continue;
    if (seen.has(t.hostId)) continue;
    seen.add(t.hostId);
    deduped.push(t);
  }

  const normalizedCanary = canaryHost?.trim();
  let canaryTarget: FleetUpgradeTarget | undefined;
  if (normalizedCanary) {
    canaryTarget = deduped.find(
      (t) =>
        t.hostId === normalizedCanary ||
        t.displayName === normalizedCanary ||
        (t.sshTarget !== undefined && t.sshTarget === normalizedCanary),
    );
    if (!canaryTarget) {
      throw new Error(`Canary host "${normalizedCanary}" was not found among upgrade targets.`);
    }
  }

  const remotes = deduped
    .filter((t) => !t.isLocal && t.hostId !== canaryTarget?.hostId)
    .sort((a, b) => a.hostId.localeCompare(b.hostId))
    .map((t): FleetUpgradeTarget => ({ ...t, role: 'remote' }));

  const locals = deduped
    .filter((t) => t.isLocal && t.hostId !== canaryTarget?.hostId)
    .map((t): FleetUpgradeTarget => ({ ...t, role: 'local' }));

  const ordered: FleetUpgradeTarget[] = [];
  if (canaryTarget) {
    ordered.push({ ...canaryTarget, role: 'canary' });
  }
  ordered.push(...remotes, ...locals);
  return ordered;
}

function buildRemoteShaCommand(pathExpr: string): string {
  const quoted = posixSingleQuote(pathExpr);
  return (
    `if command -v sha256sum >/dev/null 2>&1; then sha256sum ${quoted} | awk '{print $1}'; ` +
    `elif command -v shasum >/dev/null 2>&1; then shasum -a 256 ${quoted} | awk '{print $1}'; ` +
    `else node -e 'const fs=require("fs"),c=require("crypto");process.stdout.write(c.createHash("sha256").update(fs.readFileSync(process.argv[1])).digest("hex"))' ${quoted}; fi`
  );
}

export async function runFleetUpgrade(opts: FleetUpgradeRunOptions): Promise<FleetUpgradeReport> {
  const ordered = orderFleetUpgradeTargets(opts.targets, opts.canaryHost, opts.skipLocal ?? false);
  const logs: string[] = [];
  const results: FleetUpgradeHostResult[] = [];
  const execFn = opts.execCommand ?? defaultExecCommand;
  const probeTimeoutMs = opts.probeTimeoutMs ?? 15_000;

  const log = (msg: string): void => {
    logs.push(`[${new Date().toISOString()}] ${msg}`);
  };

  const emitProgress = (
    host: FleetUpgradeTarget,
    orderIndex: number,
    status: FleetUpgradeHostProgressStatus,
    extra?: Partial<
      Omit<FleetUpgradeProgressEvent, 'host' | 'orderIndex' | 'totalHosts' | 'status' | 'timestamp'>
    >,
  ): void => {
    opts.onProgress?.({
      host,
      orderIndex,
      totalHosts: ordered.length,
      status,
      previousVersion: host.previousVersion,
      ...extra,
      timestamp: new Date().toISOString(),
    });
  };

  if (ordered.length === 0) {
    log('No eligible upgrade targets matched.');
    return {
      ok: true,
      dryRun: opts.dryRun ?? false,
      aborted: false,
      ...(opts.expectedVersion !== undefined ? { targetVersion: opts.expectedVersion } : {}),
      results,
      logs,
    };
  }

  if (opts.dryRun) {
    for (let i = 0; i < ordered.length; i++) {
      const host = ordered[i]!;
      const detail = host.isLocal
        ? `Dry-run: would upgrade local host ${host.displayName} last.`
        : `Dry-run: would upgrade ${host.role} host ${host.displayName} (${host.sshTarget ?? 'unconfigured ssh'}).`;
      log(detail);
      emitProgress(host, i, 'planned', { detail });
      results.push({
        orderIndex: i,
        hostId: host.hostId,
        displayName: host.displayName,
        platform: host.platform,
        role: host.role,
        isLocal: host.isLocal,
        status: 'planned',
        previousVersion: host.previousVersion,
        detail,
      });
    }
    return {
      ok: true,
      dryRun: true,
      aborted: false,
      ...(opts.expectedVersion !== undefined ? { targetVersion: opts.expectedVersion } : {}),
      results,
      logs,
    };
  }

  const resolvedSourceHost = opts.sourceHostPath ? resolve(opts.sourceHostPath) : undefined;
  let localBundleSha256: string | undefined;
  if (resolvedSourceHost && existsSync(resolvedSourceHost)) {
    localBundleSha256 = sha256FileHex(resolvedSourceHost);
  }

  let aborted = false;
  let abortedAtHostId: string | undefined;

  for (let i = 0; i < ordered.length; i++) {
    const host = ordered[i]!;
    if (aborted) {
      const detail = `Skipped because rollout aborted at host ${abortedAtHostId}.`;
      log(`SKIP ${host.displayName} (${host.hostId}): ${detail}`);
      emitProgress(host, i, 'skipped', { detail });
      results.push({
        orderIndex: i,
        hostId: host.hostId,
        displayName: host.displayName,
        platform: host.platform,
        role: host.role,
        isLocal: host.isLocal,
        status: 'skipped',
        previousVersion: host.previousVersion,
        detail,
      });
      continue;
    }

    if (host.isLocal) {
      let stagedShaVerified = false;
      try {
        emitProgress(host, i, 'staging', { detail: 'Preparing local hub/host upgrade.' });
        if (resolvedSourceHost) {
          if (!existsSync(resolvedSourceHost)) {
            throw new Error(`Local upgrade source bundle not found: ${resolvedSourceHost}`);
          }
          if (opts.localTargetHostPath) {
            const targetPath = resolve(opts.localTargetHostPath);
            mkdirSync(dirname(targetPath), { recursive: true });
            copyFileSync(resolvedSourceHost, targetPath);
            stagedShaVerified = sha256FileHex(targetPath) === localBundleSha256;
            if (!stagedShaVerified) {
              throw new Error('Local bundle SHA-256 verification failed after copy.');
            }
          } else {
            stagedShaVerified = true;
          }
        }

        emitProgress(host, i, 'probing', {
          sha256Verified: stagedShaVerified || undefined,
          detail: 'Probing local host health.',
        });
        const probe = opts.probeHost
          ? await opts.probeHost(host)
          : { ok: true, daemonVersion: opts.expectedVersion };
        if (!probe.ok) {
          throw new Error(probe.error ?? 'Local host health probe failed.');
        }
        if (
          opts.expectedVersion &&
          probe.daemonVersion &&
          probe.daemonVersion !== opts.expectedVersion
        ) {
          throw new Error(
            `Expected local version ${opts.expectedVersion} but probe reported ${probe.daemonVersion}.`,
          );
        }

        log(`UPGRADED local ${host.displayName} (${host.hostId})`);
        emitProgress(host, i, 'upgraded', {
          daemonVersion: probe.daemonVersion,
          sha256Verified: stagedShaVerified || undefined,
          probeHealthy: true,
        });
        results.push({
          orderIndex: i,
          hostId: host.hostId,
          displayName: host.displayName,
          platform: host.platform,
          role: host.role,
          isLocal: true,
          status: 'upgraded',
          previousVersion: host.previousVersion,
          daemonVersion: probe.daemonVersion,
          ...(stagedShaVerified ? { sha256Verified: true } : {}),
          probeHealthy: true,
        });
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        aborted = true;
        abortedAtHostId = host.hostId;
        log(`FAIL local ${host.displayName}: ${message}`);
        emitProgress(host, i, 'failed', {
          sha256Verified: stagedShaVerified || undefined,
          probeHealthy: false,
          error: message,
        });
        results.push({
          orderIndex: i,
          hostId: host.hostId,
          displayName: host.displayName,
          platform: host.platform,
          role: host.role,
          isLocal: true,
          status: 'failed',
          previousVersion: host.previousVersion,
          ...(stagedShaVerified ? { sha256Verified: true } : {}),
          probeHealthy: false,
          error: message,
        });
      }
      continue;
    }

    // Remote host rollout (Native RPC `host/applyUpdate` first; SSH/SCP fallback for pre-v3.3.0 hosts)
    let sha256Verified = false;
    let swappedOnRemote = false;
    let handledViaRpc = false;
    try {
      if (opts.applyRemoteUpdateRpc) {
        emitProgress(host, i, 'upgrading', {
          detail: `Requesting native host/applyUpdate RPC on ${host.displayName}.`,
        });
        try {
          const rpcRes = await opts.applyRemoteUpdateRpc(host, opts.expectedVersion);
          if (!rpcRes.ok) {
            throw new Error(rpcRes.error ?? rpcRes.message ?? `Remote host/applyUpdate failed on ${host.displayName}.`);
          }
          handledViaRpc = true;
          sha256Verified = true;
          if (rpcRes.status === 'scheduled_restart') {
            await new Promise((r) => setTimeout(r, Math.min(1500, Math.max(100, probeTimeoutMs / 5))));
          }
        } catch (rpcErr) {
          if (!isMethodNotFoundRpcError(rpcErr) || !host.sshTarget || !resolvedSourceHost) {
            throw rpcErr;
          }
          log(`RPC host/applyUpdate unavailable on ${host.displayName} (legacy daemon); falling back to SSH/SCP.`);
        }
      }

      if (!handledViaRpc) {
        emitProgress(host, i, 'staging', { detail: `Staging upgrade bundle on ${host.displayName}.` });
        if (!host.sshTarget) {
          throw new Error(`Host "${host.displayName}" (${host.hostId}) has no SSH target configured.`);
        }
        const sshTarget = validateSafeSshTarget(host.sshTarget);
        if (!resolvedSourceHost || !existsSync(resolvedSourceHost)) {
          throw new Error(
            resolvedSourceHost
              ? `Host upgrade bundle does not exist: ${resolvedSourceHost}`
              : 'sourceHostPath is required to execute a non-dry-run remote fleet upgrade.',
          );
        }
        const expectedSha = localBundleSha256 ?? sha256FileHex(resolvedSourceHost);
        const remoteTarget = resolveDefaultHostScript(host);
        const remoteStage = `${remoteTarget}.staging.mjs`;
        const remoteBackup = `${remoteTarget}.prev.mjs`;
        const winRemote = isWindowsRemoteTarget(host);

        if (winRemote) {
          const psPrep = buildWindowsPwshCommand(
            `$t = ${pwshSingleQuote(remoteTarget)}; $d = Split-Path -Parent $t; if ($d) { New-Item -ItemType Directory -Force -Path $d | Out-Null }`,
          );
          const mkdirRes = await execFn('ssh', [
            '-o',
            'BatchMode=yes',
            '-o',
            'ClearAllForwardings=yes',
            '-o',
            'ForwardAgent=no',
            '--',
            sshTarget,
            psPrep,
          ], { timeoutMs: probeTimeoutMs });
          if (mkdirRes.exitCode !== 0) {
            throw new Error(`Failed preparing Windows remote directory: ${mkdirRes.stderr || mkdirRes.stdout}`);
          }

          const scpRes = await execFn(
            'scp',
            ['-o', 'BatchMode=yes', '--', resolvedSourceHost, `${sshTarget}:${remoteStage}`],
            { timeoutMs: Math.max(probeTimeoutMs, 60_000) },
          );
          if (scpRes.exitCode !== 0) {
            throw new Error(`SCP staging transfer failed: ${scpRes.stderr || scpRes.stdout}`);
          }

          const psSha = buildWindowsPwshCommand(
            `(Get-FileHash -Algorithm SHA256 -LiteralPath ${pwshSingleQuote(remoteStage)}).Hash.ToLowerInvariant()`,
          );
          const shaRes = await execFn('ssh', [
            '-o',
            'BatchMode=yes',
            '-o',
            'ClearAllForwardings=yes',
            '-o',
            'ForwardAgent=no',
            '--',
            sshTarget,
            psSha,
          ], { timeoutMs: probeTimeoutMs });
          const actualSha = shaRes.stdout.trim().toLowerCase().split(/\s+/)[0] ?? '';
          if (shaRes.exitCode !== 0 || actualSha !== expectedSha.toLowerCase()) {
            throw new Error(
              `Remote SHA-256 mismatch for ${host.displayName}: expected ${expectedSha}, got ${actualSha || '<empty>'}.`,
            );
          }
          sha256Verified = true;

          emitProgress(host, i, 'upgrading', {
            sha256Verified: true,
            detail: `Applying verified bundle and restarting ${host.displayName} (Windows PowerShell).`,
          });
          const psSwap = buildWindowsPwshCommand(
            `$t = ${pwshSingleQuote(remoteTarget)}; $s = ${pwshSingleQuote(remoteStage)}; $b = ${pwshSingleQuote(remoteBackup)}; if (Test-Path -LiteralPath $t) { Copy-Item -Force -LiteralPath $t -Destination $b }; Move-Item -Force -LiteralPath $s -Destination $t`,
          );
          const swapRes = await execFn('ssh', [
            '-o',
            'BatchMode=yes',
            '-o',
            'ClearAllForwardings=yes',
            '-o',
            'ForwardAgent=no',
            '--',
            sshTarget,
            psSwap,
          ], { timeoutMs: probeTimeoutMs });
          if (swapRes.exitCode !== 0) {
            throw new Error(`Windows remote binary swap failed: ${swapRes.stderr || swapRes.stdout}`);
          }
          swappedOnRemote = true;
        } else {
          const remoteDir = remoteTarget.includes('/')
            ? remoteTarget.slice(0, remoteTarget.lastIndexOf('/')) || '.'
            : '.';

          const mkdirRes = await execFn('ssh', [
            '-o',
            'BatchMode=yes',
            '-o',
            'ClearAllForwardings=yes',
            '-o',
            'ForwardAgent=no',
            '--',
            sshTarget,
            `mkdir -p ${posixSingleQuote(remoteDir)}`,
          ], { timeoutMs: probeTimeoutMs });
          if (mkdirRes.exitCode !== 0) {
            throw new Error(`Failed preparing remote directory: ${mkdirRes.stderr || mkdirRes.stdout}`);
          }

          const scpRes = await execFn('scp', ['-o', 'BatchMode=yes', '--', resolvedSourceHost, `${sshTarget}:${remoteStage}`], {
            timeoutMs: Math.max(probeTimeoutMs, 60_000),
          });
          if (scpRes.exitCode !== 0) {
            throw new Error(`SCP staging transfer failed: ${scpRes.stderr || scpRes.stdout}`);
          }

          const shaRes = await execFn('ssh', [
            '-o',
            'BatchMode=yes',
            '-o',
            'ClearAllForwardings=yes',
            '-o',
            'ForwardAgent=no',
            '--',
            sshTarget,
            buildRemoteShaCommand(remoteStage),
          ], { timeoutMs: probeTimeoutMs });
          const actualSha = shaRes.stdout.trim().toLowerCase().split(/\s+/)[0] ?? '';
          if (shaRes.exitCode !== 0 || actualSha !== expectedSha.toLowerCase()) {
            throw new Error(
              `Remote SHA-256 mismatch for ${host.displayName}: expected ${expectedSha}, got ${actualSha || '<empty>'}.`,
            );
          }
          sha256Verified = true;

          emitProgress(host, i, 'upgrading', {
            sha256Verified: true,
            detail: `Applying verified bundle and restarting ${host.displayName}.`,
          });
          const swapScript = [
            `if [ -f ${posixSingleQuote(remoteTarget)} ]; then cp ${posixSingleQuote(remoteTarget)} ${posixSingleQuote(remoteBackup)}; fi`,
            `mv -f ${posixSingleQuote(remoteStage)} ${posixSingleQuote(remoteTarget)}`,
          ].join(' && ');
          const swapRes = await execFn('ssh', [
            '-o',
            'BatchMode=yes',
            '-o',
            'ClearAllForwardings=yes',
            '-o',
            'ForwardAgent=no',
            '--',
            sshTarget,
            swapScript,
          ], {
            timeoutMs: probeTimeoutMs,
          });
          if (swapRes.exitCode !== 0) {
            throw new Error(`Remote binary swap failed: ${swapRes.stderr || swapRes.stdout}`);
          }
          swappedOnRemote = true;
        }
      }

      emitProgress(host, i, 'probing', {
        sha256Verified: true,
        detail: `Probing upgraded daemon on ${host.displayName}.`,
      });
      const probe = opts.probeHost
        ? await opts.probeHost(host)
        : { ok: true, daemonVersion: opts.expectedVersion };
      if (!probe.ok) {
        throw new Error(probe.error ?? `Post-upgrade probe failed for ${host.displayName}.`);
      }
      if (opts.expectedVersion && probe.daemonVersion && probe.daemonVersion !== opts.expectedVersion) {
        throw new Error(
          `Version mismatch after upgrade on ${host.displayName}: expected ${opts.expectedVersion}, got ${probe.daemonVersion}.`,
        );
      }

      log(`UPGRADED ${host.role} ${host.displayName} (${host.hostId})`);
      emitProgress(host, i, 'upgraded', {
        daemonVersion: probe.daemonVersion,
        sha256Verified: true,
        probeHealthy: true,
      });
      results.push({
        orderIndex: i,
        hostId: host.hostId,
        displayName: host.displayName,
        platform: host.platform,
        role: host.role,
        isLocal: false,
        status: 'upgraded',
        previousVersion: host.previousVersion,
        daemonVersion: probe.daemonVersion,
        sha256Verified: true,
        probeHealthy: true,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      aborted = true;
      abortedAtHostId = host.hostId;

      if (swappedOnRemote && host.sshTarget) {
        emitProgress(host, i, 'rolling_back', {
          sha256Verified,
          probeHealthy: false,
          rollbackAttempted: true,
          error: message,
          detail: `Rolling back ${host.displayName} to previous bundle.`,
        });
        let rollbackOk = false;
        try {
          const sshTarget = validateSafeSshTarget(host.sshTarget);
          const remoteTarget = resolveDefaultHostScript(host);
          const remoteBackup = `${remoteTarget}.prev.mjs`;
          const rbCmd = isWindowsRemoteTarget(host)
            ? buildWindowsPwshCommand(
                `$t = ${pwshSingleQuote(remoteTarget)}; $b = ${pwshSingleQuote(remoteBackup)}; if (Test-Path -LiteralPath $b) { Move-Item -Force -LiteralPath $b -Destination $t }`,
              )
            : `if [ -f ${posixSingleQuote(remoteBackup)} ]; then mv -f ${posixSingleQuote(remoteBackup)} ${posixSingleQuote(remoteTarget)}; fi`;
          const rbRes = await execFn(
            'ssh',
            [
              '-o',
              'BatchMode=yes',
              '-o',
              'ClearAllForwardings=yes',
              '-o',
              'ForwardAgent=no',
              '--',
              sshTarget,
              rbCmd,
            ],
            { timeoutMs: probeTimeoutMs },
          );
          if (rbRes.exitCode === 0) {
            const reProbe = opts.probeHost ? await opts.probeHost(host) : { ok: true };
            rollbackOk = reProbe.ok;
          }
        } catch {
          rollbackOk = false;
        }
        const finalStatus = rollbackOk ? 'rolled_back' : 'rollback_failed';
        log(`${finalStatus.toUpperCase()} ${host.displayName}: ${message}`);
        emitProgress(host, i, finalStatus, {
          sha256Verified,
          probeHealthy: false,
          rollbackAttempted: true,
          rollbackSucceeded: rollbackOk,
          error: message,
        });
        results.push({
          orderIndex: i,
          hostId: host.hostId,
          displayName: host.displayName,
          platform: host.platform,
          role: host.role,
          isLocal: false,
          status: finalStatus,
          previousVersion: host.previousVersion,
          sha256Verified,
          probeHealthy: false,
          rollbackAttempted: true,
          rollbackSucceeded: rollbackOk,
          error: message,
        });
      } else {
        log(`FAIL ${host.displayName}: ${message}`);
        emitProgress(host, i, 'failed', {
          sha256Verified,
          probeHealthy: false,
          error: message,
        });
        results.push({
          orderIndex: i,
          hostId: host.hostId,
          displayName: host.displayName,
          platform: host.platform,
          role: host.role,
          isLocal: false,
          status: 'failed',
          previousVersion: host.previousVersion,
          sha256Verified,
          probeHealthy: false,
          error: message,
        });
      }
    }
  }

  return {
    ok: !aborted,
    dryRun: false,
    aborted,
    ...(abortedAtHostId !== undefined ? { abortedAtHostId } : {}),
    ...(opts.expectedVersion !== undefined ? { targetVersion: opts.expectedVersion } : {}),
    results,
    logs,
  };
}
