import {
  isLocalIpcTransportError,
  type FleetUpgradeHostProgress,
  type FleetUpgradeHostProgressStatus,
  type FleetUpgradeJobState,
  type FleetUpgradeJobStatus,
  type FleetUpgradeRole,
  type LocalHubIpcMessages,
} from '@ag-remote/protocol';

export type {
  FleetUpgradeHostProgress,
  FleetUpgradeHostProgressStatus,
  FleetUpgradeJobState,
  FleetUpgradeJobStatus,
  FleetUpgradeRole,
};

export type FleetUpgradeHostResult = FleetUpgradeHostProgress;

export const REMOVED_FLEET_UPGRADE_FLAGS = [
  'source-host',
  'source-cli',
  'source-installer',
] as const;

const DEFAULT_START_TIMEOUT_MS = 60_000;
const DEFAULT_STATUS_TIMEOUT_MS = 15_000;
const DEFAULT_POLL_INTERVAL_MS = 500;
const DEFAULT_WAIT_TIMEOUT_MS = 15 * 60_000;
const MAX_TRANSIENT_POLL_ERRORS = 3;

export interface FleetUpgradeRpcClient {
  request<TResult = unknown>(
    method: string,
    params?: Record<string, unknown>,
    timeoutMs?: number,
  ): Promise<TResult>;
}

export interface FleetUpgradeReport {
  readonly ok: boolean;
  readonly jobId: string;
  readonly status: FleetUpgradeJobStatus;
  readonly dryRun: boolean;
  readonly aborted: boolean;
  readonly abortedAtHostId?: string | undefined;
  readonly startedAt: string;
  readonly finishedAt?: string | undefined;
  readonly targetVersion?: string | undefined;
  readonly results: readonly FleetUpgradeHostProgress[];
  readonly logs?: readonly string[] | undefined;
  readonly error?: string | undefined;
}

export interface RunFleetUpgradeOptions {
  readonly client: FleetUpgradeRpcClient;
  readonly hostIds?: readonly string[] | undefined;
  readonly version?: string | undefined;
  readonly dryRun?: boolean | undefined;
  readonly skipLocal?: boolean | undefined;
  readonly startTimeoutMs?: number | undefined;
  readonly statusTimeoutMs?: number | undefined;
  readonly pollIntervalMs?: number | undefined;
  readonly timeoutMs?: number | undefined;
  readonly onProgress?: ((job: FleetUpgradeJobState) => void) | undefined;
  readonly sleep?: ((ms: number) => Promise<void>) | undefined;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

export function isTerminalFleetUpgradeStatus(status: FleetUpgradeJobStatus): boolean {
  return status === 'completed' || status === 'aborted' || status === 'failed';
}

/**
 * Rejects legacy local-push flags removed in v5.0.0.
 */
export function assertNoRemovedUpgradeFlags(
  flags: Readonly<Record<string, string | boolean>>,
): void {
  const present = REMOVED_FLEET_UPGRADE_FLAGS.filter(
    (name) => flags[name] !== undefined && flags[name] !== false,
  );
  if (present.length > 0) {
    const formatted = present.map((name) => `--${name}`).join(', ');
    throw new Error(
      `Unsupported flag(s): ${formatted}. Local SSH/SCP push upgrades were removed in v5.0.0; ` +
        'upgrades now install GitHub Releases via Local Hub RPC (use --version <ver> to pin a release).',
    );
  }
}

/**
 * Parses `--hosts <h1,h2|all>` and `--all` into an explicit host ID list,
 * or `undefined` when all paired hosts (plus local, unless `--skip-local`) are targeted.
 */
export function parseHostsUpgradeFilter(
  rawHosts: string | undefined,
  all = false,
): string[] | undefined {
  const trimmed = rawHosts?.trim() ?? '';
  if (all) {
    if (trimmed && trimmed.toLowerCase() !== 'all') {
      throw new Error('Cannot combine --all with a specific --hosts filter.');
    }
    return undefined;
  }
  if (!trimmed || trimmed.toLowerCase() === 'all') {
    return undefined;
  }
  const seen = new Set<string>();
  const hostIds: string[] = [];
  for (const part of trimmed.split(',')) {
    const id = part.trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    hostIds.push(id);
  }
  if (hostIds.length === 0) {
    throw new Error('Invalid --hosts value: expected a comma-separated list of host IDs or "all".');
  }
  return hostIds;
}

export function toFleetUpgradeReport(job: FleetUpgradeJobState): FleetUpgradeReport {
  return {
    ok: job.status === 'completed' && !job.aborted,
    jobId: job.jobId,
    status: job.status,
    dryRun: job.dryRun,
    aborted: job.aborted,
    ...(job.abortedAtHostId !== undefined ? { abortedAtHostId: job.abortedAtHostId } : {}),
    startedAt: job.startedAt,
    ...(job.finishedAt !== undefined ? { finishedAt: job.finishedAt } : {}),
    ...(job.targetVersion !== undefined ? { targetVersion: job.targetVersion } : {}),
    results: job.hosts,
    ...(job.logs !== undefined ? { logs: job.logs } : {}),
    ...(job.error !== undefined ? { error: job.error } : {}),
  };
}

/**
 * Delegates `antigravity-remote hosts upgrade` to Local Hub's `hub/runFleetUpgrade` IPC RPC
 * (GitHub Releases only) and polls `hub/getFleetUpgradeStatus` until the job reaches a terminal state.
 */
export async function runFleetUpgrade(
  options: RunFleetUpgradeOptions,
): Promise<FleetUpgradeReport> {
  const startTimeoutMs = options.startTimeoutMs ?? DEFAULT_START_TIMEOUT_MS;
  const statusTimeoutMs = options.statusTimeoutMs ?? DEFAULT_STATUS_TIMEOUT_MS;
  const pollIntervalMs = Math.max(0, options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS);
  const timeoutMs = options.timeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS;
  const sleep = options.sleep ?? defaultSleep;

  const params: LocalHubIpcMessages['hub/runFleetUpgrade']['params'] = {
    ...(options.hostIds !== undefined && options.hostIds.length > 0
      ? { hostIds: [...options.hostIds] }
      : {}),
    ...(options.version !== undefined ? { expectedVersion: options.version } : {}),
    ...(options.dryRun !== undefined ? { dryRun: options.dryRun } : {}),
    ...(options.skipLocal !== undefined ? { skipLocal: options.skipLocal } : {}),
  };

  let job = await options.client.request<LocalHubIpcMessages['hub/runFleetUpgrade']['result']>(
    'hub/runFleetUpgrade',
    params as Record<string, unknown>,
    startTimeoutMs,
  );
  options.onProgress?.(job);

  if (isTerminalFleetUpgradeStatus(job.status)) {
    return toFleetUpgradeReport(job);
  }

  const deadlineMs = Date.now() + timeoutMs;
  let consecutiveTransportErrors = 0;

  while (!isTerminalFleetUpgradeStatus(job.status)) {
    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) {
      throw new Error(
        `Timed out waiting for fleet upgrade job "${job.jobId}" after ${timeoutMs}ms (last status: ${job.status}).`,
      );
    }
    if (pollIntervalMs > 0) {
      await sleep(Math.min(pollIntervalMs, remainingMs));
    }

    let statusRes: LocalHubIpcMessages['hub/getFleetUpgradeStatus']['result'];
    try {
      statusRes = await options.client.request<
        LocalHubIpcMessages['hub/getFleetUpgradeStatus']['result']
      >('hub/getFleetUpgradeStatus', { jobId: job.jobId }, statusTimeoutMs);
      consecutiveTransportErrors = 0;
    } catch (err) {
      if (isLocalIpcTransportError(err) && consecutiveTransportErrors < MAX_TRANSIENT_POLL_ERRORS) {
        consecutiveTransportErrors += 1;
        continue;
      }
      throw err;
    }

    if (!statusRes.job) {
      throw new Error(
        `Fleet upgrade job "${job.jobId}" is no longer tracked by Local Hub (the Hub may have restarted).`,
      );
    }
    job = statusRes.job;
    options.onProgress?.(job);
  }

  return toFleetUpgradeReport(job);
}
