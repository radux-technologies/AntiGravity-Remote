import type { TransportAdapter } from './adapter.js';
import {
  MultiTransportAdapter,
  type MultiTransportOptions,
  type TransportFailoverEvent,
} from './multi-transport-adapter.js';

export interface FallbackTransportOptions {
  /**
   * Number of consecutive transport failures/drops before failing over to the next transport.
   * Defaults to `2` for mid-session drops (initial `connect()` always fails over immediately on error).
   */
  readonly retryThreshold?: number | undefined;
  readonly failbackProbeIntervalMs?: number | undefined;
  readonly fastSkipProbeMs?: number | undefined;
  readonly onFailover?: ((event: TransportFailoverEvent) => void) | undefined;
}

/**
 * Backward-compatible alias/wrapper around `MultiTransportAdapter` preserving
 * the exact caller-supplied `[primary, ...fallbacks]` adapter ordering.
 */
export class FallbackTransportAdapter extends MultiTransportAdapter {
  constructor(adapters: readonly TransportAdapter[], opts: FallbackTransportOptions = {}) {
    const multiOpts: MultiTransportOptions = {
      retryThreshold: opts.retryThreshold,
      preserveOrder: true,
      failbackProbeIntervalMs: opts.failbackProbeIntervalMs,
      fastSkipProbeMs: opts.fastSkipProbeMs,
      onFailover: opts.onFailover,
    };
    super(adapters, multiOpts);
  }
}
