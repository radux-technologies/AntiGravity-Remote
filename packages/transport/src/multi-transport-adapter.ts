import {
  DEFAULT_TRANSPORT_ORDER,
  type A2aProtocolBinding,
  type EventEnvelope,
  type HostCard,
  type TransportKind,
} from '@ag-remote/protocol';
import {
  createConnectTimeoutError,
  isFastSkipTransportError,
  isQuotaExhaustedTransportError,
  isRemoteRpcError,
  toConnectAbortError,
  type TransportAdapter,
  type TransportConnectOptions,
  type TransportRequest,
} from './adapter.js';

export const DEFAULT_FAILBACK_PROBE_INTERVAL_MS = 60_000;
export const DEFAULT_FAST_SKIP_PROBE_MS = 50;
export const DEFAULT_FAILBACK_HYSTERESIS_COUNT = 2;

export interface TransportFailoverEvent {
  readonly hostId: string;
  readonly fromKind: TransportKind;
  readonly toKind: TransportKind;
  readonly reason: string;
  readonly isFailback?: boolean | undefined;
}

export interface MultiTransportOptions {
  /**
   * Number of consecutive non-fast-skip transport failures/drops before failing over to the next transport.
   * Defaults to `2` for mid-session drops (initial `connect()` and `fastSkip === true` errors fail over immediately).
   */
  readonly retryThreshold?: number | undefined;
  /**
   * Ordered transport priority list. Defaults to `DEFAULT_TRANSPORT_ORDER`
   * (`['overlay-https', 'relay-wss-e2ee', 'https-mtls']`).
   */
  readonly transportOrder?: readonly TransportKind[] | undefined;
  /**
   * When true, preserves the exact order of `adapters` passed to the constructor
   * (used by backward-compatible `FallbackTransportAdapter` and pre-sorted factories).
   */
  readonly preserveOrder?: boolean | undefined;
  /**
   * Periodic background failback probe interval in ms when active on a lower-priority transport.
   * Defaults to `60_000` ms; set `0` to disable background failback probing.
   */
  readonly failbackProbeIntervalMs?: number | undefined;
  /**
   * Consecutive healthy probes required before promoting back to a higher-priority transport.
   * Defaults to `2` (2-probe hysteresis).
   */
  readonly failbackHysteresisCount?: number | undefined;
  /**
   * Hard timeout in ms for `candidate.isAvailable?.()` fast-skip pre-probes.
   * Defaults to `50` ms.
   */
  readonly fastSkipProbeMs?: number | undefined;
  readonly onFailover?: ((event: TransportFailoverEvent) => void) | undefined;
}

interface ManagedSub {
  afterEventSeq: number;
  readonly onEvent: (ev: EventEnvelope) => void;
  readonly onGap?: ((oldestAvailableSeq: number) => void) | undefined;
  activeUnsub: (() => void) | null;
}

function raceWithAbortSignal<T>(
  promise: Promise<T>,
  signal: AbortSignal | undefined,
  fallbackMessage: string,
): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) {
    void promise.catch(() => {
      // swallow late rejection after abort/timeout
    });
    return Promise.reject(toConnectAbortError(signal.reason, fallbackMessage));
  }
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      reject(toConnectAbortError(signal.reason, fallbackMessage));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (err) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

function adapterKind(adapter: TransportAdapter): TransportKind {
  return adapter.getActiveTransportKind ? adapter.getActiveTransportKind() : adapter.kind;
}

function sortAdaptersByOrder(
  adapters: readonly TransportAdapter[],
  order: readonly TransportKind[],
): TransportAdapter[] {
  const rank = new Map<TransportKind, number>();
  order.forEach((k, i) => {
    if (!rank.has(k)) rank.set(k, i);
  });
  return [...adapters]
    .map((adapter, originalIndex) => ({
      adapter,
      originalIndex,
      priority: rank.get(adapterKind(adapter)) ?? order.length + originalIndex,
    }))
    .sort((a, b) => a.priority - b.priority || a.originalIndex - b.originalIndex)
    .map((entry) => entry.adapter);
}

/**
 * Generalized ordered N-transport orchestrator (`overlay-https` -> `relay-wss-e2ee` -> `https-mtls`).
 *
 * - Dual fast-skip:
 *   1. `<5 ms` pre-probe via `candidate.isAvailable?.()` bounded by `fastSkipProbeMs`.
 *   2. Instant connect/invoke fast-skip on any error with `err.fastSkip === true`
 *      (`QuotaExhaustedTransportError` / `BrokerQuotaExhaustedError`, `OverlayUnavailableError`).
 * - Exact lossless `eventSeq` cursor continuity & deduplication across arbitrary transport switches.
 * - Application/policy JSON-RPC errors (`RemoteRpcError`) NEVER trigger failover.
 * - Optional periodic background failback probing with 2-probe hysteresis (`failbackProbeIntervalMs`, `0` disables).
 */
export class MultiTransportAdapter implements TransportAdapter {
  readonly hostId: string;

  readonly #adapters: readonly TransportAdapter[];
  readonly #transportOrder: readonly TransportKind[];
  readonly #retryThreshold: number;
  readonly #failbackProbeIntervalMs: number;
  readonly #failbackHysteresisCount: number;
  readonly #fastSkipProbeMs: number;
  readonly #explicitFastSkipProbeMs: number | undefined;
  readonly #onFailover?: MultiTransportOptions['onFailover'];
  readonly #subs = new Set<ManagedSub>();
  readonly #availabilityCache = new Map<number, boolean>();
  readonly #failbackStreak = new Map<number, number>();

  #activeIndex = 0;
  #connected = false;
  #closed = false;
  #lastEventSeq = 0;
  #lastCard: HostCard | null = null;
  #consecutiveFailures = 0;
  #consecutiveDrops = 0;
  #relayQuotaExhausted = false;
  #failoverInFlight: Promise<HostCard> | null = null;
  #failbackInFlight: Promise<boolean> | null = null;
  #failbackTimer: NodeJS.Timeout | null = null;

  constructor(adapters: readonly TransportAdapter[], opts: MultiTransportOptions = {}) {
    if (adapters.length === 0) {
      throw new Error('MultiTransportAdapter requires at least one transport adapter.');
    }

    const requestedOrder =
      opts.transportOrder && opts.transportOrder.length > 0
        ? [...opts.transportOrder]
        : [...DEFAULT_TRANSPORT_ORDER];

    this.#adapters = opts.preserveOrder
      ? [...adapters]
      : sortAdaptersByOrder(adapters, requestedOrder);

    this.#transportOrder = opts.preserveOrder && !opts.transportOrder
      ? this.#adapters.map((a) => adapterKind(a))
      : requestedOrder;

    this.hostId = this.#adapters[0]!.hostId;
    this.#retryThreshold = Math.max(1, opts.retryThreshold ?? 2);
    this.#failbackProbeIntervalMs = Math.max(
      0,
      opts.failbackProbeIntervalMs ?? DEFAULT_FAILBACK_PROBE_INTERVAL_MS,
    );
    this.#failbackHysteresisCount = Math.max(
      1,
      opts.failbackHysteresisCount ?? DEFAULT_FAILBACK_HYSTERESIS_COUNT,
    );
    this.#fastSkipProbeMs = Math.max(1, opts.fastSkipProbeMs ?? DEFAULT_FAST_SKIP_PROBE_MS);
    this.#explicitFastSkipProbeMs =
      opts.fastSkipProbeMs !== undefined ? Math.max(1, opts.fastSkipProbeMs) : undefined;
    this.#onFailover = opts.onFailover;
  }

  get kind(): TransportKind {
    return this.getActiveTransportKind();
  }

  getActiveTransportKind(): TransportKind {
    const active = this.#adapters[this.#activeIndex]!;
    return adapterKind(active);
  }

  getPrimaryTransportKind(): TransportKind {
    return adapterKind(this.#adapters[0]!);
  }

  getFallbackTransportKinds(): readonly TransportKind[] {
    return this.#adapters.slice(1).map((a) => adapterKind(a));
  }

  getActiveTransportKinds(): readonly TransportKind[] {
    const out: TransportKind[] = [];
    for (let i = 0; i < this.#adapters.length; i += 1) {
      const avail = this.#availabilityCache.get(i);
      if (avail === false) continue;
      const k = adapterKind(this.#adapters[i]!);
      if (!out.includes(k)) out.push(k);
    }
    if (out.length === 0) {
      return this.#adapters.map((a) => adapterKind(a));
    }
    return out;
  }

  getTransportOrder(): readonly TransportKind[] {
    return [...this.#transportOrder];
  }

  getActiveIndex(): number {
    return this.#activeIndex;
  }

  isRelayQuotaExhausted(): boolean {
    if (this.#relayQuotaExhausted) return true;
    return this.#adapters.some((a) => a.isRelayQuotaExhausted?.() === true);
  }

  getVerifiedAgentCard(): Record<string, unknown> | undefined {
    return this.#adapters[this.#activeIndex]?.getVerifiedAgentCard?.();
  }

  getActiveA2aBinding(): A2aProtocolBinding | undefined {
    return this.#adapters[this.#activeIndex]?.getActiveA2aBinding?.();
  }

  isUsingA2a(): boolean {
    return this.#adapters[this.#activeIndex]?.isUsingA2a?.() === true;
  }

  isConnected(): boolean {
    const active = this.#adapters[this.#activeIndex]!;
    return !this.#closed && this.#connected && active.isConnected();
  }

  getLastEventSeq(): number {
    let maxSeq = this.#lastEventSeq;
    for (const adapter of this.#adapters) {
      const seq = adapter.getLastEventSeq();
      if (seq > maxSeq) maxSeq = seq;
    }
    return maxSeq;
  }

  async #probeCandidateAvailable(
    idx: number,
    candidate: TransportAdapter,
    maxBudgetMs?: number,
    signal?: AbortSignal,
  ): Promise<boolean> {
    if (signal?.aborted) {
      return false;
    }
    if (!candidate.isAvailable) {
      this.#availabilityCache.set(idx, true);
      return true;
    }

    const baseProbeTimeoutMs =
      this.#explicitFastSkipProbeMs ??
      (typeof candidate.availabilityProbeTimeoutMs === 'number' &&
      Number.isFinite(candidate.availabilityProbeTimeoutMs) &&
      candidate.availabilityProbeTimeoutMs > 0
        ? Math.max(1, candidate.availabilityProbeTimeoutMs)
        : this.#fastSkipProbeMs);
    const probeTimeoutMs =
      maxBudgetMs !== undefined && Number.isFinite(maxBudgetMs)
        ? Math.max(1, Math.min(baseProbeTimeoutMs, maxBudgetMs))
        : baseProbeTimeoutMs;

    let timer: NodeJS.Timeout | null = null;
    let onAbort: (() => void) | null = null;
    try {
      const probePromise = Promise.resolve(candidate.isAvailable()).then((v) => Boolean(v));
      void probePromise.catch(() => {
        // avoid unhandled rejection if timeout/abort settles first
      });
      const res = await new Promise<boolean>((resolveProbe) => {
        let settled = false;
        const finish = (value: boolean) => {
          if (settled) return;
          settled = true;
          resolveProbe(value);
        };
        timer = setTimeout(() => finish(false), probeTimeoutMs);
        timer.unref();
        if (signal) {
          if (signal.aborted) {
            finish(false);
            return;
          }
          onAbort = () => finish(false);
          signal.addEventListener('abort', onAbort, { once: true });
        }
        probePromise.then(
          (v) => finish(v),
          () => finish(false),
        );
      });
      if (!signal?.aborted) {
        this.#availabilityCache.set(idx, res);
      }
      return res;
    } catch {
      if (!signal?.aborted) {
        this.#availabilityCache.set(idx, false);
      }
      return false;
    } finally {
      if (timer) clearTimeout(timer);
      if (signal && onAbort) {
        signal.removeEventListener('abort', onAbort);
      }
    }
  }

  async connect(opts?: TransportConnectOptions): Promise<HostCard> {
    this.#closed = false;

    const disconnectPreviouslyActive = () => {
      const prev = this.#adapters[this.#activeIndex];
      if (prev && prev.isConnected()) {
        void prev.disconnect().catch(() => {
          // ignore cleanup failure on aborted/timed-out probe
        });
      }
    };

    if (opts?.signal?.aborted) {
      this.#connected = false;
      this.#stopFailbackTimer();
      disconnectPreviouslyActive();
      throw toConnectAbortError(
        opts.signal.reason,
        `Connect to host ${this.hostId} aborted.`,
      );
    }

    const hasTimeout = opts?.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs);
    if (hasTimeout && opts!.timeoutMs! <= 0) {
      this.#connected = false;
      this.#stopFailbackTimer();
      disconnectPreviouslyActive();
      throw createConnectTimeoutError(
        `Connect to host ${this.hostId} timed out after ${opts!.timeoutMs}ms.`,
      );
    }

    const effectiveTimeoutMs = hasTimeout ? Math.max(1, Math.floor(opts!.timeoutMs!)) : undefined;
    const deadlineMs = effectiveTimeoutMs !== undefined ? Date.now() + effectiveTimeoutMs : undefined;
    const remainingMs = (): number | undefined =>
      deadlineMs !== undefined ? Math.max(0, deadlineMs - Date.now()) : undefined;

    const useBudgetControl = effectiveTimeoutMs !== undefined || opts?.signal !== undefined;
    const connectAc = useBudgetControl ? new AbortController() : undefined;
    let timeoutTimer: NodeJS.Timeout | null = null;
    const onCallerAbort = () => {
      this.#connected = false;
      this.#stopFailbackTimer();
      connectAc?.abort(
        toConnectAbortError(
          opts?.signal?.reason,
          `Connect to host ${this.hostId} aborted.`,
        ),
      );
    };

    if (connectAc) {
      if (opts?.signal) {
        opts.signal.addEventListener('abort', onCallerAbort, { once: true });
      }
      if (effectiveTimeoutMs !== undefined) {
        timeoutTimer = setTimeout(() => {
          this.#connected = false;
          this.#stopFailbackTimer();
          connectAc.abort(
            createConnectTimeoutError(
              `Connect to host ${this.hostId} timed out after ${effectiveTimeoutMs}ms.`,
            ),
          );
        }, effectiveTimeoutMs);
        timeoutTimer.unref();
      }
    }

    const startIdx = this.#connected ? this.#activeIndex : 0;
    const errors: string[] = [];

    try {
      for (let offset = 0; offset < this.#adapters.length; offset += 1) {
        if (connectAc?.signal.aborted) {
          this.#connected = false;
          this.#stopFailbackTimer();
          throw toConnectAbortError(
            connectAc.signal.reason,
            `Connect to host ${this.hostId} aborted.`,
          );
        }
        const beforeProbeBudget = remainingMs();
        if (beforeProbeBudget !== undefined && beforeProbeBudget <= 0) {
          this.#connected = false;
          this.#stopFailbackTimer();
          throw createConnectTimeoutError(
            `Connect to host ${this.hostId} timed out after ${effectiveTimeoutMs}ms${errors.length > 0 ? `: ${errors.join(' | ')}` : ''}.`,
          );
        }

        const idx = (startIdx + offset) % this.#adapters.length;
        const candidate = this.#adapters[idx]!;
        const available = await this.#probeCandidateAvailable(
          idx,
          candidate,
          beforeProbeBudget,
          connectAc?.signal,
        );

        if (connectAc?.signal.aborted) {
          this.#connected = false;
          this.#stopFailbackTimer();
          if (idx === this.#activeIndex) {
            void candidate.disconnect().catch(() => {});
          }
          throw toConnectAbortError(
            connectAc.signal.reason,
            `Connect to host ${this.hostId} aborted.`,
          );
        }

        if (!available) {
          if (idx === this.#activeIndex && this.#connected) {
            this.#connected = false;
            this.#stopFailbackTimer();
          }
          errors.push(`${candidate.kind}: unavailable (fast-skip)`);
          continue;
        }

        const candidateBudget = remainingMs();
        if (candidateBudget !== undefined && candidateBudget <= 0) {
          this.#connected = false;
          this.#stopFailbackTimer();
          throw createConnectTimeoutError(
            `Connect to host ${this.hostId} timed out after ${effectiveTimeoutMs}ms${errors.length > 0 ? `: ${errors.join(' | ')}` : ''}.`,
          );
        }

        const candidateOpts: TransportConnectOptions | undefined = connectAc
          ? {
              ...(candidateBudget !== undefined ? { timeoutMs: candidateBudget } : {}),
              signal: connectAc.signal,
            }
          : undefined;

        try {
          const connectPromise = candidateOpts
            ? candidate.connect(candidateOpts)
            : candidate.connect();
          const card = await raceWithAbortSignal(
            connectPromise,
            connectAc?.signal,
            `Connect to host ${this.hostId} aborted.`,
          );

          if (connectAc?.signal.aborted) {
            this.#connected = false;
            this.#stopFailbackTimer();
            void candidate.disconnect().catch(() => {});
            throw toConnectAbortError(
              connectAc.signal.reason,
              `Connect to host ${this.hostId} aborted.`,
            );
          }

          if (candidate.kind === 'relay-wss-e2ee') {
            this.#relayQuotaExhausted = false;
          }
          await this.#activateAdapter(
            idx,
            card,
            offset > 0 ? errors.join('; ') : undefined,
            false,
          );
          return card;
        } catch (err) {
          if (idx === this.#activeIndex) {
            this.#connected = false;
            this.#stopFailbackTimer();
          }
          if (connectAc?.signal.aborted) {
            this.#connected = false;
            this.#stopFailbackTimer();
            void candidate.disconnect().catch(() => {
              // non-blocking cleanup on abort/timeout
            });
            throw toConnectAbortError(
              connectAc.signal.reason,
              `Connect to host ${this.hostId} aborted.`,
            );
          }
          if (isQuotaExhaustedTransportError(err)) {
            this.#relayQuotaExhausted = true;
          }
          if (isFastSkipTransportError(err)) {
            this.#availabilityCache.set(idx, false);
          }
          const msg = err instanceof Error ? err.message : String(err);
          errors.push(`${candidate.kind}: ${msg}`);
          await raceWithAbortSignal(
            candidate.disconnect().catch(() => {
              // ignore cleanup failure on unreachable transport
            }),
            connectAc?.signal,
            `Connect to host ${this.hostId} aborted.`,
          ).catch(() => {
            // ignore abort during disconnect cleanup
          });
        }
      }

      this.#connected = false;
      this.#stopFailbackTimer();
      throw new Error(
        `All transports failed to connect for host ${this.hostId}: ${errors.join(' | ')}`,
      );
    } finally {
      if (timeoutTimer) {
        clearTimeout(timeoutTimer);
      }
      if (opts?.signal) {
        opts.signal.removeEventListener('abort', onCallerAbort);
      }
    }
  }

  async disconnect(): Promise<void> {
    this.#closed = true;
    this.#connected = false;
    this.#stopFailbackTimer();
    this.#failbackStreak.clear();
    this.#clearActiveSubs();
    this.#subs.clear();
    await Promise.allSettled(this.#adapters.map((a) => a.disconnect()));
  }

  async invoke<TResult = unknown>(req: TransportRequest): Promise<TResult> {
    if (this.#closed) {
      throw new Error(`Transport for ${this.hostId} is closed.`);
    }

    if (!this.#connected) {
      await this.connect();
    }

    const attemptedFailovers = new Set<number>();

    while (true) {
      const activeIdx = this.#activeIndex;
      const active = this.#adapters[activeIdx]!;

      try {
        const res = await active.invoke<TResult>(req);
        this.#consecutiveFailures = 0;
        this.#consecutiveDrops = 0;
        return res;
      } catch (err) {
        if (isRemoteRpcError(err)) {
          // Valid JSON-RPC application/policy error from live remote daemon — NEVER fail over.
          throw err;
        }

        if (isQuotaExhaustedTransportError(err)) {
          this.#relayQuotaExhausted = true;
        }

        const fastSkip = isFastSkipTransportError(err);
        if (fastSkip) {
          this.#availabilityCache.set(activeIdx, false);
        } else {
          this.#consecutiveFailures += 1;

          // Retry on the current transport up to retryThreshold - 1 times before failing over
          if (this.#consecutiveFailures < this.#retryThreshold) {
            try {
              if (!active.isConnected()) {
                await active.connect();
              }
              const retryRes = await active.invoke<TResult>(req);
              this.#consecutiveFailures = 0;
              this.#consecutiveDrops = 0;
              return retryRes;
            } catch (retryErr) {
              if (isRemoteRpcError(retryErr)) {
                throw retryErr;
              }
              if (isQuotaExhaustedTransportError(retryErr)) {
                this.#relayQuotaExhausted = true;
              }
              if (isFastSkipTransportError(retryErr)) {
                this.#availabilityCache.set(activeIdx, false);
              } else {
                this.#consecutiveFailures += 1;
              }
            }
          }
        }

        if (this.#adapters.length <= 1 || attemptedFailovers.has(activeIdx)) {
          throw err;
        }
        attemptedFailovers.add(activeIdx);

        const reason = err instanceof Error ? err.message : String(err);
        await this.#failoverToNext(`invoke(${req.method}) failed: ${reason}`, attemptedFailovers);
      }
    }
  }

  async subscribeEvents(
    afterEventSeq: number,
    onEvent: (ev: EventEnvelope) => void,
    onGap?: (oldestAvailableSeq: number) => void,
  ): Promise<() => void> {
    const sub: ManagedSub = {
      afterEventSeq: Math.max(0, afterEventSeq),
      onEvent,
      onGap,
      activeUnsub: null,
    };
    this.#subs.add(sub);

    if (this.#connected && !this.#closed) {
      await this.#attachSubToActive(sub);
    }

    return () => {
      if (sub.activeUnsub) {
        try {
          sub.activeUnsub();
        } catch {
          // ignore
        }
        sub.activeUnsub = null;
      }
      this.#subs.delete(sub);
    };
  }

  /**
   * Notifies the coordinator that a child adapter observed a transport drop.
   * After `retryThreshold` consecutive drops on the active adapter, automatically fails over
   * in the background while preserving all `eventSeq` cursors.
   */
  notifyTransportDrop(adapterIndex: number, reason: string): void {
    if (this.#closed || adapterIndex !== this.#activeIndex || this.#adapters.length <= 1) {
      return;
    }
    this.#consecutiveDrops += 1;
    if (this.#consecutiveDrops < this.#retryThreshold) {
      return;
    }
    void this.#failoverToNext(reason).catch(() => {
      // Subsequent invoke() or connect() will retry failover cleanly
    });
  }

  /**
   * Executes one failback probe cycle against all higher-priority transports (`idx < activeIndex`).
   * Promotes back cleanly once a higher-priority transport passes `failbackHysteresisCount`
   * (default 2) consecutive healthy probes, preserving exact `eventSeq` subscriber cursors.
   */
  async probeHigherPriorityTransportsOnce(): Promise<boolean> {
    if (
      this.#closed ||
      !this.#connected ||
      this.#activeIndex === 0 ||
      this.#failoverInFlight !== null
    ) {
      return false;
    }
    if (this.#failbackInFlight) {
      return this.#failbackInFlight;
    }

    this.#failbackInFlight = (async () => {
      const currentActiveIdx = this.#activeIndex;
      for (let idx = 0; idx < currentActiveIdx; idx += 1) {
        if (this.#closed || !this.#connected || this.#activeIndex !== currentActiveIdx) {
          return false;
        }
        const candidate = this.#adapters[idx]!;
        const available = await this.#probeCandidateAvailable(idx, candidate);
        if (!available) {
          this.#failbackStreak.set(idx, 0);
          continue;
        }

        try {
          const card = await candidate.connect();
          const streak = (this.#failbackStreak.get(idx) ?? 0) + 1;
          this.#failbackStreak.set(idx, streak);

          if (streak >= this.#failbackHysteresisCount) {
            this.#failbackStreak.clear();
            if (candidate.kind === 'relay-wss-e2ee') {
              this.#relayQuotaExhausted = false;
            }
            await this.#activateAdapter(
              idx,
              card,
              `failback after ${streak} consecutive healthy probes`,
              true,
            );
            return true;
          }

          // First healthy probe only — disconnect standby until hysteresis count is met
          await candidate.disconnect().catch(() => {
            // ignore standby cleanup error
          });
          return false;
        } catch (err) {
          this.#failbackStreak.set(idx, 0);
          if (isQuotaExhaustedTransportError(err)) {
            this.#relayQuotaExhausted = true;
          }
          await candidate.disconnect().catch(() => {
            // ignore probe cleanup error
          });
        }
      }
      return false;
    })().finally(() => {
      this.#failbackInFlight = null;
    });

    return this.#failbackInFlight;
  }

  #ensureFailbackTimer(): void {
    if (
      this.#closed ||
      !this.#connected ||
      this.#activeIndex === 0 ||
      this.#failbackProbeIntervalMs <= 0
    ) {
      this.#stopFailbackTimer();
      return;
    }
    if (this.#failbackTimer) return;

    this.#failbackTimer = setInterval(() => {
      void this.probeHigherPriorityTransportsOnce().catch(() => {
        // ignore background probe failure
      });
    }, this.#failbackProbeIntervalMs);
    this.#failbackTimer.unref();
  }

  #stopFailbackTimer(): void {
    if (this.#failbackTimer) {
      clearInterval(this.#failbackTimer);
      this.#failbackTimer = null;
    }
  }

  async #failoverToNext(
    reason: string,
    skipIndices?: ReadonlySet<number>,
  ): Promise<HostCard> {
    if (this.#failoverInFlight) {
      return this.#failoverInFlight;
    }

    this.#failoverInFlight = (async () => {
      const prevIdx = this.#activeIndex;
      const errors: string[] = [];

      // Try every other candidate in priority/circular order before looping back to prevIdx
      for (let step = 1; step <= this.#adapters.length; step += 1) {
        const candidateIdx = (prevIdx + step) % this.#adapters.length;
        if (skipIndices?.has(candidateIdx)) continue;
        const candidate = this.#adapters[candidateIdx]!;

        const available = await this.#probeCandidateAvailable(candidateIdx, candidate);
        if (!available) {
          errors.push(`${candidate.kind}: unavailable (fast-skip)`);
          continue;
        }

        try {
          const card = await candidate.connect();
          if (candidate.kind === 'relay-wss-e2ee') {
            this.#relayQuotaExhausted = false;
          }
          const combinedReason =
            errors.length > 0 ? `${reason}; ${errors.join('; ')}` : reason;
          await this.#activateAdapter(candidateIdx, card, combinedReason, false);
          return card;
        } catch (err) {
          if (isQuotaExhaustedTransportError(err)) {
            this.#relayQuotaExhausted = true;
          }
          if (isFastSkipTransportError(err)) {
            this.#availabilityCache.set(candidateIdx, false);
          }
          const msg = err instanceof Error ? err.message : String(err);
          errors.push(`${candidate.kind}: ${msg}`);
          await candidate.disconnect().catch(() => {
            // ignore
          });
        }
      }

      this.#connected = false;
      this.#stopFailbackTimer();
      throw new Error(
        `Transport failover exhausted all transports for ${this.hostId} (${reason}): ${errors.join(' | ')}`,
      );
    })().finally(() => {
      this.#failoverInFlight = null;
    });

    return this.#failoverInFlight;
  }

  async #activateAdapter(
    nextIdx: number,
    card: HostCard,
    failoverReason?: string,
    isFailback = false,
  ): Promise<void> {
    const prevIdx = this.#activeIndex;
    const switched = prevIdx !== nextIdx;

    if (switched) {
      const prevAdapter = this.#adapters[prevIdx]!;
      const fromKind = adapterKind(prevAdapter);
      this.#clearActiveSubs();
      await prevAdapter.disconnect().catch(() => {
        // ignore cleanup failure
      });
      this.#activeIndex = nextIdx;
      const nextAdapter = this.#adapters[nextIdx]!;
      const toKind = adapterKind(nextAdapter);
      this.#onFailover?.({
        hostId: this.hostId,
        fromKind,
        toKind,
        reason: failoverReason ?? 'transport unavailable',
        ...(isFailback ? { isFailback: true } : {}),
      });
    } else {
      this.#activeIndex = nextIdx;
    }

    this.#connected = true;
    this.#lastCard = card;
    this.#consecutiveFailures = 0;
    this.#consecutiveDrops = 0;
    this.#availabilityCache.set(nextIdx, true);

    // Re-attach all active event subscribers preserving their exact eventSeq cursors
    for (const sub of this.#subs) {
      if (!sub.activeUnsub || switched) {
        await this.#attachSubToActive(sub);
      }
    }

    this.#ensureFailbackTimer();
  }

  #clearActiveSubs(): void {
    for (const sub of this.#subs) {
      if (sub.activeUnsub) {
        try {
          sub.activeUnsub();
        } catch {
          // ignore
        }
        sub.activeUnsub = null;
      }
    }
  }

  async #attachSubToActive(sub: ManagedSub): Promise<void> {
    if (sub.activeUnsub) {
      try {
        sub.activeUnsub();
      } catch {
        // ignore
      }
      sub.activeUnsub = null;
    }
    const active = this.#adapters[this.#activeIndex]!;
    const cursor = sub.afterEventSeq;
    const unsub = await active.subscribeEvents(
      cursor,
      (ev) => {
        if (ev.eventSeq <= sub.afterEventSeq) {
          return;
        }
        sub.afterEventSeq = ev.eventSeq;
        if (ev.eventSeq > this.#lastEventSeq) {
          this.#lastEventSeq = ev.eventSeq;
        }
        sub.onEvent(ev);
      },
      sub.onGap,
    );
    sub.activeUnsub = unsub;
  }

  getCachedCard(): HostCard | null {
    return this.#lastCard;
  }
}
