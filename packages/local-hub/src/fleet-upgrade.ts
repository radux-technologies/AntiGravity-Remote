import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import type {
  ApplyUpdateResult,
  FleetUpgradeHostProgressStatus,
  FleetUpgradeRole,
  HostPlatform,
  KnownHostEntry,
  KnownHostTransport,
} from '@ag-remote/protocol';

export interface FleetUpgradeTarget {
  readonly hostId: string;
  readonly displayName: string;
  readonly platform: HostPlatform;
  readonly role: FleetUpgradeRole;
  readonly isLocal: boolean;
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

export interface FleetUpgradeRunOptions {
  readonly targets: readonly FleetUpgradeTarget[];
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

function sha256FileHex(filePath: string): string {
  const bytes = readFileSync(filePath);
  return createHash('sha256').update(bytes).digest('hex');
}

function inferPlatformFromKnownHost(host: KnownHostEntry): HostPlatform {
  const cached = host.cachedCard?.resources?.platform;
  if (cached === 'linux' || cached === 'darwin' || cached === 'win32') {
    return cached;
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
    const https =
      allTransports.find((t) => t.kind === 'https-mtls') ??
      allTransports.find((t) => t.kind === 'overlay-https');

    targets.push({
      hostId: host.hostId,
      displayName: host.displayName,
      platform: inferPlatformFromKnownHost(host),
      role: 'remote',
      isLocal: false,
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

  const remotes = deduped
    .filter((t) => !t.isLocal)
    .sort((a, b) => a.hostId.localeCompare(b.hostId))
    .map((t): FleetUpgradeTarget => ({ ...t, role: 'remote' }));

  const locals = deduped
    .filter((t) => t.isLocal)
    .map((t): FleetUpgradeTarget => ({ ...t, role: 'local' }));

  return [...remotes, ...locals];
}

export async function runFleetUpgrade(opts: FleetUpgradeRunOptions): Promise<FleetUpgradeReport> {
  const ordered = orderFleetUpgradeTargets(opts.targets, opts.skipLocal ?? false);
  const logs: string[] = [];
  const results: FleetUpgradeHostResult[] = [];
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
        : `Dry-run: would upgrade ${host.role} host ${host.displayName} via host/applyUpdate RPC${host.httpsEndpoint ? ` (${host.httpsEndpoint})` : ''}.`;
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

    // Remote host rollout strictly via native `host/applyUpdate` RPC over the active transport
    let sha256Verified = false;
    try {
      if (!opts.applyRemoteUpdateRpc) {
        throw new Error(
          `Remote fleet upgrade for "${host.displayName}" (${host.hostId}) requires native host/applyUpdate RPC.`,
        );
      }
      emitProgress(host, i, 'upgrading', {
        detail: `Requesting native host/applyUpdate RPC on ${host.displayName}.`,
      });
      const rpcRes = await opts.applyRemoteUpdateRpc(host, opts.expectedVersion);
      if (!rpcRes.ok) {
        throw new Error(
          rpcRes.error ?? rpcRes.message ?? `Remote host/applyUpdate failed on ${host.displayName}.`,
        );
      }
      sha256Verified = true;
      if (rpcRes.status === 'scheduled_restart') {
        await new Promise((r) => setTimeout(r, Math.min(1500, Math.max(100, probeTimeoutMs / 5))));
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
