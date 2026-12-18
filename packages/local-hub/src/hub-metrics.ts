import {
  HUB_METRICS_BUCKET_MS,
  type HubMetricsBucket,
  type HubMetricsRange,
  type HubMetricsValues,
  type TransportKind,
} from '@ag-remote/protocol';

const MAX_LATENCY_SAMPLES = 512;
const DEFAULT_RING_CAPACITY = 24; // 24 * 5m = 2 hours
const DEFAULT_FLUSH_TICK_MS = 60_000;
const MAX_PENDING_BUCKET_AGE_MS = 14 * 86_400_000;

export const METRICS_RANGE_WINDOW_MS: Readonly<Record<HubMetricsRange, number>> = {
  '1h': 3_600_000,
  '24h': 86_400_000,
  '7d': 7 * 86_400_000,
  '14d': 14 * 86_400_000,
};

interface MutableBucketAccumulator {
  bucketStartMs: number;
  ipcRequests: number;
  ipcErrors: number;
  rpcLatencies: number[];
  relayRttSum: number;
  relayRttCount: number;
  directRttSum: number;
  directRttCount: number;
  transportFailovers: number;
  sessionsCreated: number;
  sessionsCompleted: number;
  sessionsFailed: number;
  eventCount: number;
}

function createAccumulator(bucketStartMs: number): MutableBucketAccumulator {
  return {
    bucketStartMs,
    ipcRequests: 0,
    ipcErrors: 0,
    rpcLatencies: [],
    relayRttSum: 0,
    relayRttCount: 0,
    directRttSum: 0,
    directRttCount: 0,
    transportFailovers: 0,
    sessionsCreated: 0,
    sessionsCompleted: 0,
    sessionsFailed: 0,
    eventCount: 0,
  };
}

export function alignBucketStartMs(nowMs: number): number {
  return Math.floor(nowMs / HUB_METRICS_BUCKET_MS) * HUB_METRICS_BUCKET_MS;
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function computeAvgAndP95(samples: readonly number[]): { avg?: number; p95?: number } {
  if (samples.length === 0) return {};
  let sum = 0;
  for (const v of samples) sum += v;
  const sorted = [...samples].sort((a, b) => a - b);
  const p95Idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * 0.95) - 1));
  return {
    avg: round2(sum / samples.length),
    p95: round2(sorted[p95Idx]!),
  };
}

export interface HubMetricsCollectorOptions {
  readonly sourceId: string;
  readonly ringCapacity?: number | undefined;
  readonly flushTickMs?: number | undefined;
  readonly nowMs?: (() => number) | undefined;
  readonly memoryRssFn?: (() => number) | undefined;
  readonly flushBucket?: ((bucket: HubMetricsBucket) => Promise<void>) | undefined;
}

export class HubMetricsCollector {
  readonly sourceId: string;
  readonly #ringCapacity: number;
  readonly #flushTickMs: number;
  readonly #nowMs: () => number;
  readonly #memoryRssFn: () => number;
  readonly #flushBucket?: ((bucket: HubMetricsBucket) => Promise<void>) | undefined;

  #current: MutableBucketAccumulator;
  readonly #ring: HubMetricsBucket[] = [];
  readonly #pendingFlush: HubMetricsBucket[] = [];
  #timer: NodeJS.Timeout | undefined;
  #flushing = false;

  constructor(opts: HubMetricsCollectorOptions) {
    this.sourceId = opts.sourceId.slice(0, 64);
    this.#ringCapacity = Math.max(1, opts.ringCapacity ?? DEFAULT_RING_CAPACITY);
    this.#flushTickMs = Math.max(1_000, opts.flushTickMs ?? DEFAULT_FLUSH_TICK_MS);
    this.#nowMs = opts.nowMs ?? (() => Date.now());
    this.#memoryRssFn = opts.memoryRssFn ?? (() => process.memoryUsage().rss);
    this.#flushBucket = opts.flushBucket;
    this.#current = createAccumulator(alignBucketStartMs(this.#nowMs()));
  }

  start(): void {
    if (this.#timer) return;
    this.#timer = setInterval(() => {
      this.#rolloverIfNeeded(this.#nowMs());
      void this.flushPending();
    }, this.#flushTickMs);
    this.#timer.unref();
  }

  stop(): void {
    if (this.#timer) {
      clearInterval(this.#timer);
      this.#timer = undefined;
    }
  }

  #snapshotAccumulator(acc: MutableBucketAccumulator, updatedAtMs: number): HubMetricsBucket {
    const { avg: rpcLatencyAvgMs, p95: rpcLatencyP95Ms } = computeAvgAndP95(acc.rpcLatencies);
    const rss = Math.max(0, Math.floor(this.#memoryRssFn()));
    const metrics: HubMetricsValues = {
      ipcRequests: acc.ipcRequests,
      ipcErrors: acc.ipcErrors,
      ...(rpcLatencyAvgMs !== undefined ? { rpcLatencyAvgMs } : {}),
      ...(rpcLatencyP95Ms !== undefined ? { rpcLatencyP95Ms } : {}),
      ...(acc.relayRttCount > 0 ? { relayRttAvgMs: round2(acc.relayRttSum / acc.relayRttCount) } : {}),
      ...(acc.directRttCount > 0
        ? { directRttAvgMs: round2(acc.directRttSum / acc.directRttCount) }
        : {}),
      transportFailovers: acc.transportFailovers,
      sessionsCreated: acc.sessionsCreated,
      sessionsCompleted: acc.sessionsCompleted,
      sessionsFailed: acc.sessionsFailed,
      eventCount: acc.eventCount,
      memoryRssBytes: rss,
    };
    return {
      sourceKind: 'local_hub',
      sourceId: this.sourceId,
      bucketStartMs: acc.bucketStartMs,
      metrics,
      updatedAtMs,
    };
  }

  #rolloverIfNeeded(nowMs: number): boolean {
    const targetStart = alignBucketStartMs(nowMs);
    if (targetStart <= this.#current.bucketStartMs) return false;
    const finalized = this.#snapshotAccumulator(
      this.#current,
      this.#current.bucketStartMs + HUB_METRICS_BUCKET_MS,
    );
    this.#ring.push(finalized);
    while (this.#ring.length > this.#ringCapacity) {
      this.#ring.shift();
    }
    this.#pendingFlush.push(finalized);
    while (this.#pendingFlush.length > this.#ringCapacity) {
      this.#pendingFlush.shift();
    }
    this.#current = createAccumulator(targetStart);
    return true;
  }

  recordIpcRequest(latencyMs: number, isError = false): void {
    const now = this.#nowMs();
    this.#rolloverIfNeeded(now);
    this.#current.ipcRequests += 1;
    if (isError) this.#current.ipcErrors += 1;
    if (Number.isFinite(latencyMs) && latencyMs >= 0) {
      if (this.#current.rpcLatencies.length >= MAX_LATENCY_SAMPLES) {
        this.#current.rpcLatencies.shift();
      }
      this.#current.rpcLatencies.push(latencyMs);
    }
  }

  recordTransportRtt(kind: TransportKind, rttMs: number): void {
    if (!Number.isFinite(rttMs) || rttMs < 0) return;
    this.#rolloverIfNeeded(this.#nowMs());
    if (kind === 'relay-wss-e2ee') {
      this.#current.relayRttSum += rttMs;
      this.#current.relayRttCount += 1;
    } else {
      this.#current.directRttSum += rttMs;
      this.#current.directRttCount += 1;
    }
  }

  recordTransportFailover(): void {
    this.#rolloverIfNeeded(this.#nowMs());
    this.#current.transportFailovers += 1;
  }

  recordSessionCreated(): void {
    this.#rolloverIfNeeded(this.#nowMs());
    this.#current.sessionsCreated += 1;
  }

  recordSessionCompleted(): void {
    this.#rolloverIfNeeded(this.#nowMs());
    this.#current.sessionsCompleted += 1;
  }

  recordSessionFailed(): void {
    this.#rolloverIfNeeded(this.#nowMs());
    this.#current.sessionsFailed += 1;
  }

  recordEvent(): void {
    this.#rolloverIfNeeded(this.#nowMs());
    this.#current.eventCount += 1;
  }

  getLiveBucket(nowMs: number = this.#nowMs()): HubMetricsBucket {
    this.#rolloverIfNeeded(nowMs);
    return this.#snapshotAccumulator(this.#current, nowMs);
  }

  getLocalBuckets(sinceMs = 0): HubMetricsBucket[] {
    this.#rolloverIfNeeded(this.#nowMs());
    return this.#ring.filter((b) => b.bucketStartMs >= sinceMs);
  }

  getPendingFlushCount(): number {
    return this.#pendingFlush.length;
  }

  async flushPending(): Promise<number> {
    this.#rolloverIfNeeded(this.#nowMs());
    if (!this.#flushBucket || this.#flushing || this.#pendingFlush.length === 0) {
      return 0;
    }
    this.#flushing = true;
    let flushed = 0;
    const removeBucket = (target: HubMetricsBucket): void => {
      if (this.#pendingFlush[0] === target) {
        this.#pendingFlush.shift();
        return;
      }
      const idx = this.#pendingFlush.indexOf(target);
      if (idx >= 0) {
        this.#pendingFlush.splice(idx, 1);
      }
    };
    try {
      while (this.#pendingFlush.length > 0) {
        const next = this.#pendingFlush[0]!;
        if (this.#nowMs() - next.bucketStartMs > MAX_PENDING_BUCKET_AGE_MS) {
          removeBucket(next);
          continue;
        }
        try {
          await this.#flushBucket(next);
          removeBucket(next);
          flushed += 1;
        } catch (err: unknown) {
          const errObj = err && typeof err === 'object' ? (err as Record<string, unknown>) : null;
          const status =
            typeof errObj?.['status'] === 'number'
              ? errObj['status']
              : typeof errObj?.['statusCode'] === 'number'
                ? errObj['statusCode']
                : undefined;
          // Drop permanently rejected buckets (e.g. HTTP 400 bucket_start_out_of_range) instead of blocking the queue.
          if (status === 400 || status === 413 || status === 422) {
            removeBucket(next);
            continue;
          }
          // Stop draining on transient offline/auth failure; retain bounded queue for retry.
          break;
        }
      }
    } finally {
      this.#flushing = false;
    }
    return flushed;
  }

  mergeBuckets(opts: {
    readonly range: HubMetricsRange;
    readonly sourceId?: string | undefined;
    readonly remoteBuckets?: readonly HubMetricsBucket[] | undefined;
    readonly nowMs?: number | undefined;
  }): { readonly buckets: HubMetricsBucket[]; readonly liveBucket?: HubMetricsBucket | undefined } {
    const now = opts.nowMs ?? this.#nowMs();
    this.#rolloverIfNeeded(now);
    const windowMs = METRICS_RANGE_WINDOW_MS[opts.range] ?? METRICS_RANGE_WINDOW_MS['24h'];
    const sinceMs = alignBucketStartMs(now - windowMs);
    const filterSource = opts.sourceId?.trim() || undefined;

    const byKey = new Map<string, HubMetricsBucket>();
    const add = (bucket: HubMetricsBucket) => {
      if (bucket.bucketStartMs < sinceMs) return;
      if (filterSource && bucket.sourceId !== filterSource) return;
      const key = `${bucket.sourceKind}\0${bucket.sourceId}\0${bucket.bucketStartMs}`;
      const existing = byKey.get(key);
      if (!existing || (bucket.updatedAtMs ?? 0) >= (existing.updatedAtMs ?? 0)) {
        byKey.set(key, bucket);
      }
    };

    for (const b of opts.remoteBuckets ?? []) add(b);
    for (const b of this.#ring) add(b);

    const liveBucket =
      !filterSource || filterSource === this.sourceId ? this.getLiveBucket(now) : undefined;
    if (liveBucket) {
      add(liveBucket);
    }

    const buckets = [...byKey.values()].sort(
      (a, b) => a.bucketStartMs - b.bucketStartMs || a.sourceId.localeCompare(b.sourceId),
    );
    return {
      buckets,
      ...(liveBucket !== undefined ? { liveBucket } : {}),
    };
  }
}
