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

interface ActivationBudget {
  readonly remainingMs?: (() => number | undefined) | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly timeoutLabelMs?: number | undefined;
  readonly attemptGen?: number | undefined;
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

function raceWithDeadlineAndSignal<T>(
  promise: Promise<T>,
  opts: {
    readonly signal?: AbortSignal | undefined;
    readonly timeoutMs?: number | undefined;
    readonly timeoutMessage: string;
    readonly abortFallbackMessage: string;
    readonly onLateResolve?: ((value: T) => void) | undefined;
  },
): Promise<T> {
  const { signal, timeoutMs, timeoutMessage, abortFallbackMessage, onLateResolve } = opts;
  if (!signal && timeoutMs === undefined) {
    return promise;
  }
  const attachLateCleanup = () => {
    void promise.then(
      (value) => {
        try {
          onLateResolve?.(value);
        } catch {
          // ignore late cleanup failure
        }
      },
      () => {
        // swallow late rejection after abort/timeout
      },
    );
  };
  if (signal?.aborted) {
    attachLateCleanup();
    return Promise.reject(toConnectAbortError(signal.reason, abortFallbackMessage));
  }
  if (timeoutMs !== undefined && timeoutMs <= 0) {
    attachLateCleanup();
    return Promise.reject(createConnectTimeoutError(timeoutMessage));
  }

  return new Promise<T>((resolve, reject) => {
    let settled = false;
    let timer: NodeJS.Timeout | null = null;

    const cleanup = () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(toConnectAbortError(signal?.reason, abortFallbackMessage));
    };

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
    if (timeoutMs !== undefined) {
      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(createConnectTimeoutError(timeoutMessage));
      }, timeoutMs);
      timer.unref();
    }

    promise.then(
      (value) => {
        if (settled) {
          try {
            onLateResolve?.(value);
          } catch {
            // ignore late cleanup failure
          }
          return;
        }
        settled = true;
        cleanup();
        resolve(value);
      },
      (err) => {
        if (settled) return;
        settled = true;
        cleanup();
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
  readonly #candidateAttemptGen = new Map<number, number>();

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

  #nextCandidateAttemptGen(idx: number): number {
    const nextGen = (this.#candidateAttemptGen.get(idx) ?? 0) + 1;
    this.#candidateAttemptGen.set(idx, nextGen);
    return nextGen;
  }

  #canDisconnectAbandonedCandidate(idx: number, attemptGen: number | undefined): boolean {
    if (attemptGen !== undefined && this.#candidateAttemptGen.get(idx) !== attemptGen) {
      return false;
    }
    return !(this.#connected && this.#activeIndex === idx);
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
        const remainingCandidates = this.#adapters.length - offset;
        const probeBudget =
          beforeProbeBudget !== undefined && remainingCandidates > 1
            ? Math.max(1, Math.floor(beforeProbeBudget / remainingCandidates))
            : beforeProbeBudget;
        const available = await this.#probeCandidateAvailable(
          idx,
          candidate,
          probeBudget,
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

        const attemptBudgetMs =
          candidateBudget !== undefined
            ? remainingCandidates > 1
              ? Math.max(1, Math.floor(candidateBudget / remainingCandidates))
              : candidateBudget
            : undefined;

        let attemptAc: AbortController | undefined;
        let attemptTimer: NodeJS.Timeout | null = null;
        let onOverallAbortForAttempt: (() => void) | null = null;
        let attemptSignal: AbortSignal | undefined = connectAc?.signal;

        if (connectAc && attemptBudgetMs !== undefined && remainingCandidates > 1) {
          const childAc = new AbortController();
          attemptAc = childAc;
          attemptSignal = childAc.signal;
          if (connectAc.signal.aborted) {
            childAc.abort(connectAc.signal.reason);
          } else {
            onOverallAbortForAttempt = () => {
              childAc.abort(connectAc.signal.reason);
            };
            connectAc.signal.addEventListener('abort', onOverallAbortForAttempt, { once: true });
            attemptTimer = setTimeout(() => {
              childAc.abort(
                createConnectTimeoutError(
                  `Transport ${candidate.kind} connect attempt to host ${this.hostId} timed out after ${attemptBudgetMs}ms.`,
                ),
              );
            }, attemptBudgetMs);
            attemptTimer.unref();
          }
        }

        const cleanupAttemptControls = () => {
          if (attemptTimer) {
            clearTimeout(attemptTimer);
            attemptTimer = null;
          }
          if (connectAc && onOverallAbortForAttempt) {
            connectAc.signal.removeEventListener('abort', onOverallAbortForAttempt);
            onOverallAbortForAttempt = null;
          }
        };

        const candidateOpts: TransportConnectOptions | undefined = attemptSignal
          ? {
              ...(attemptBudgetMs !== undefined ? { timeoutMs: attemptBudgetMs } : {}),
              signal: attemptSignal,
            }
          : undefined;

        let attemptAbandoned = false;
        const attemptGen = this.#nextCandidateAttemptGen(idx);
        try {
          const connectPromise = candidateOpts
            ? candidate.connect(candidateOpts)
            : candidate.connect();
          void connectPromise.then(
            () => {
              if (attemptAbandoned && this.#canDisconnectAbandonedCandidate(idx, attemptGen)) {
                void candidate.disconnect().catch(() => {
                  // ignore late cleanup failure after slice/overall timeout
                });
              }
            },
            () => {
              // swallow late rejection after abort/timeout
            },
          );

          let card: HostCard;
          try {
            card = await raceWithAbortSignal(
              connectPromise,
              attemptSignal,
              `Connect to host ${this.hostId} aborted.`,
            );
          } finally {
            cleanupAttemptControls();
          }

          if (connectAc?.signal.aborted) {
            attemptAbandoned = true;
            if (this.#canDisconnectAbandonedCandidate(idx, attemptGen)) {
              this.#connected = false;
              this.#stopFailbackTimer();
              void candidate.disconnect().catch(() => {});
            }
            throw toConnectAbortError(
              connectAc.signal.reason,
              `Connect to host ${this.hostId} aborted.`,
            );
          }
          if (attemptAc?.signal.aborted) {
            attemptAbandoned = true;
            throw toConnectAbortError(
              attemptAc.signal.reason,
              `Transport ${candidate.kind} connect attempt to host ${this.hostId} timed out.`,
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
            connectAc
              ? {
                  remainingMs,
                  signal: connectAc.signal,
                  attemptGen,
                  ...(effectiveTimeoutMs !== undefined
                    ? { timeoutLabelMs: effectiveTimeoutMs }
                    : {}),
                }
              : { attemptGen },
          );
          return card;
        } catch (err) {
          attemptAbandoned = true;
          cleanupAttemptControls();
          if (idx === this.#activeIndex && this.#candidateAttemptGen.get(idx) === attemptGen) {
            this.#connected = false;
            this.#stopFailbackTimer();
          }
          const remAfterErr = remainingMs();
          const overallTimedOut =
            !connectAc?.signal.aborted && remAfterErr !== undefined && remAfterErr <= 0;
          if (connectAc?.signal.aborted || overallTimedOut) {
            if (this.#canDisconnectAbandonedCandidate(idx, attemptGen)) {
              this.#connected = false;
              this.#stopFailbackTimer();
              void candidate.disconnect().catch(() => {
                // non-blocking cleanup on abort/timeout
              });
            }
            if (connectAc?.signal.aborted) {
              throw toConnectAbortError(
                connectAc.signal.reason,
                `Connect to host ${this.hostId} aborted.`,
              );
            }
            throw createConnectTimeoutError(
              `Connect to host ${this.hostId} timed out after ${effectiveTimeoutMs}ms${errors.length > 0 ? `: ${errors.join(' | ')}` : ''}.`,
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
          const sliceTimedOut = attemptAc?.signal.aborted === true;
          if (this.#canDisconnectAbandonedCandidate(idx, attemptGen)) {
            if (sliceTimedOut) {
              void candidate.disconnect().catch(() => {
                // non-blocking best-effort cleanup on candidate slice timeout
              });
            } else {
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
                this.#nextCandidateAttemptGen(activeIdx);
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

        const failbackGen = this.#nextCandidateAttemptGen(idx);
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
              { attemptGen: failbackGen },
            );
            return true;
          }

          // First healthy probe only — disconnect standby until hysteresis count is met
          if (this.#canDisconnectAbandonedCandidate(idx, failbackGen)) {
            await candidate.disconnect().catch(() => {
              // ignore standby cleanup error
            });
          }
          return false;
        } catch (err) {
          this.#failbackStreak.set(idx, 0);
          if (isQuotaExhaustedTransportError(err)) {
            this.#relayQuotaExhausted = true;
          }
          if (this.#canDisconnectAbandonedCandidate(idx, failbackGen)) {
            await candidate.disconnect().catch(() => {
              // ignore probe cleanup error
            });
          }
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

        const failoverGen = this.#nextCandidateAttemptGen(candidateIdx);
        try {
          const card = await candidate.connect();
          if (candidate.kind === 'relay-wss-e2ee') {
            this.#relayQuotaExhausted = false;
          }
          const combinedReason =
            errors.length > 0 ? `${reason}; ${errors.join('; ')}` : reason;
          await this.#activateAdapter(candidateIdx, card, combinedReason, false, {
            attemptGen: failoverGen,
          });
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
          if (this.#canDisconnectAbandonedCandidate(candidateIdx, failoverGen)) {
            await candidate.disconnect().catch(() => {
              // ignore
            });
          }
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
    activationBudget?: ActivationBudget,
  ): Promise<void> {
    const prevIdx = this.#activeIndex;
    const switched = prevIdx !== nextIdx;
    const nextAdapter = this.#adapters[nextIdx]!;
    const abortFallbackMessage = `Connect to host ${this.hostId} aborted.`;
    const timeoutMessage =
      activationBudget?.timeoutLabelMs !== undefined
        ? `Connect to host ${this.hostId} timed out after ${activationBudget.timeoutLabelMs}ms.`
        : `Connect to host ${this.hostId} timed out.`;

    const assertBudget = () => {
      if (activationBudget?.signal?.aborted) {
        throw toConnectAbortError(activationBudget.signal.reason, abortFallbackMessage);
      }
      if (
        activationBudget?.attemptGen !== undefined &&
        this.#candidateAttemptGen.get(nextIdx) !== activationBudget.attemptGen
      ) {
        throw toConnectAbortError(undefined, abortFallbackMessage);
      }
      const rem = activationBudget?.remainingMs?.();
      if (rem !== undefined && rem <= 0) {
        throw createConnectTimeoutError(timeoutMessage);
      }
    };

    assertBudget();

    // Mark disconnected BEFORE mutating #activeIndex or tearing down the previous transport /
    // subscriptions. If restoring subscriptions throws during failback, isConnected() must NOT
    // remain true with 0 active subscriptions and #canDisconnectAbandonedCandidate must be able
    // to clean up nextAdapter.
    this.#connected = false;
    this.#stopFailbackTimer();

    try {
      if (switched) {
        const prevAdapter = this.#adapters[prevIdx]!;
        this.#clearActiveSubs();
        await raceWithDeadlineAndSignal(
          prevAdapter.disconnect().catch(() => {
            // ignore cleanup failure
          }),
          {
            signal: activationBudget?.signal,
            timeoutMs: activationBudget?.remainingMs?.(),
            timeoutMessage,
            abortFallbackMessage,
          },
        );
        assertBudget();
      }

      this.#activeIndex = nextIdx;

      // Re-attach all active event subscribers preserving their exact eventSeq cursors
      for (const sub of this.#subs) {
        if (!sub.activeUnsub || switched) {
          assertBudget();
          await this.#attachSubToActive(sub, activationBudget);
        }
      }
      assertBudget();
    } catch (err) {
      if (this.#canDisconnectAbandonedCandidate(nextIdx, activationBudget?.attemptGen)) {
        this.#connected = false;
        this.#stopFailbackTimer();
        this.#clearActiveSubs();
        void nextAdapter.disconnect().catch(() => {
          // ignore cleanup failure on aborted/timed-out activation
        });
      }
      throw err;
    }

    this.#connected = true;
    this.#lastCard = card;
    this.#consecutiveFailures = 0;
    this.#consecutiveDrops = 0;
    this.#availabilityCache.set(nextIdx, true);

    if (switched) {
      const prevAdapter = this.#adapters[prevIdx]!;
      const fromKind = adapterKind(prevAdapter);
      const toKind = adapterKind(nextAdapter);
      this.#onFailover?.({
        hostId: this.hostId,
        fromKind,
        toKind,
        reason: failoverReason ?? 'transport unavailable',
        ...(isFailback ? { isFailback: true } : {}),
      });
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

  async #attachSubToActive(
    sub: ManagedSub,
    activationBudget?: ActivationBudget,
  ): Promise<void> {
    if (sub.activeUnsub) {
      try {
        sub.activeUnsub();
      } catch {
        // ignore
      }
      sub.activeUnsub = null;
    }
    const activeIdx = this.#activeIndex;
    const active = this.#adapters[activeIdx]!;
    const cursor = sub.afterEventSeq;
    let stale = false;
    const subPromise = active.subscribeEvents(
      cursor,
      (ev) => {
        if (stale) return;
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

    const abortFallbackMessage = `Connect to host ${this.hostId} aborted.`;
    const timeoutMessage =
      activationBudget?.timeoutLabelMs !== undefined
        ? `Connect to host ${this.hostId} timed out after ${activationBudget.timeoutLabelMs}ms.`
        : `Connect to host ${this.hostId} timed out.`;

    const unsub = await raceWithDeadlineAndSignal(subPromise, {
      signal: activationBudget?.signal,
      timeoutMs: activationBudget?.remainingMs?.(),
      timeoutMessage,
      abortFallbackMessage,
      onLateResolve: (lateUnsub) => {
        stale = true;
        try {
          lateUnsub();
        } catch {
          // ignore late cleanup failure
        }
      },
    });

    const superseded =
      activationBudget?.attemptGen !== undefined &&
      (this.#activeIndex !== activeIdx ||
        this.#candidateAttemptGen.get(activeIdx) !== activationBudget.attemptGen);
    if (this.#closed || !this.#subs.has(sub) || activationBudget?.signal?.aborted || superseded) {
      stale = true;
      try {
        unsub();
      } catch {
        // ignore cleanup failure
      }
      if (activationBudget?.signal?.aborted || superseded) {
        throw toConnectAbortError(activationBudget?.signal?.reason, abortFallbackMessage);
      }
      return;
    }

    sub.activeUnsub = () => {
      stale = true;
      unsub();
    };
  }

  getCachedCard(): HostCard | null {
    return this.#lastCard;
  }
}
