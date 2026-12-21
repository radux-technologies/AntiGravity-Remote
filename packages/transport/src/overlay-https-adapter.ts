import { existsSync } from 'node:fs';
import { isIP } from 'node:net';
import { join } from 'node:path';
import type { A2aProtocolBinding, EventEnvelope, HostCard, HttpsTlsMode } from '@ag-remote/protocol';
import {
  createConnectTimeoutError,
  isRemoteRpcError,
  toConnectAbortError,
  type FastSkipTransportError,
  type HostConnectionConfig,
  type TransportAdapter,
  type TransportConnectOptions,
  type TransportRequest,
} from './adapter.js';
import { HttpsMtlsTransportAdapter } from './https-mtls-adapter.js';
import {
  isTailnetIp,
  normalizeOverlayIp,
  probeOverlayAvailability,
  type OverlayAvailability,
  type OverlayProbeOptions,
} from './overlay-discovery.js';

export interface OverlayHttpsTransportProbeOptions extends OverlayProbeOptions {
  /** Optional probe implementation override (primarily for deterministic unit tests). */
  readonly probeAvailabilityImpl?:
    | ((opts?: OverlayProbeOptions) => Promise<OverlayAvailability>)
    | undefined;
}

export class OverlayUnavailableError extends Error implements FastSkipTransportError {
  readonly fastSkip = true as const;
  readonly reason: string;
  readonly probeMs: number;

  constructor(hostId: string, reason: string, probeMs: number) {
    super(`Overlay unavailable for ${hostId} (${reason}, probed in ${probeMs.toFixed(1)}ms)`);
    this.name = 'OverlayUnavailableError';
    this.reason = reason;
    this.probeMs = probeMs;
  }
}

export function isOverlayUnavailableError(err: unknown): err is OverlayUnavailableError {
  return (
    err instanceof OverlayUnavailableError ||
    (typeof err === 'object' &&
      err !== null &&
      (err as { name?: unknown; fastSkip?: unknown }).name === 'OverlayUnavailableError' &&
      (err as { fastSkip?: unknown }).fastSkip === true)
  );
}

function hasDefaultFleetCa(defaultCertsDir: string | undefined): boolean {
  if (!defaultCertsDir) return false;
  return (
    existsSync(join(defaultCertsDir, 'ca.crt')) || existsSync(join(defaultCertsDir, 'ca.pem'))
  );
}

function resolveDefaultOverlayTlsMode(config: HostConnectionConfig): HttpsTlsMode {
  if (config.tlsMode) {
    return config.tlsMode;
  }
  const hasFleetCa = Boolean(config.caCertPath) || hasDefaultFleetCa(config.defaultCertsDir);
  if (hasFleetCa) {
    return 'mtls';
  }
  if (config.certFingerprintSha256) {
    return 'pinned-pop';
  }
  return 'mtls';
}

type OverlayReadinessResult =
  | { readonly ok: true; readonly probeMs: number }
  | { readonly ok: false; readonly reason: string; readonly probeMs: number };

/**
 * Track B WireGuard Mesh Overlay HTTPS transport (`overlay-https`).
 * - Performs a `<5ms` LocalAPI availability pre-probe before opening any socket so
 *   Global-first Overlay failover skips instantly to `relay-wss-e2ee` when `tailscaled` is absent.
 * - Defaults to `tlsMode: 'mtls'` when Fleet `certs/ca.crt` exists, falling back to
 *   `tlsMode: 'pinned-pop'` (self-signed cert pinned via `certFingerprintSha256` + Ed25519 PoP)
 *   on new Headscale hosts, plus explicit `tlsMode: 'system-ca-pop'` for Tailscale SaaS `tailscale cert`.
 */
export class OverlayHttpsTransportAdapter implements TransportAdapter {
  readonly kind = 'overlay-https' as const;
  readonly hostId: string;

  readonly #config: HostConnectionConfig;
  readonly #probeOpts: OverlayProbeOptions;
  readonly #probeAvailabilityFn: (opts?: OverlayProbeOptions) => Promise<OverlayAvailability>;
  readonly #inner: HttpsMtlsTransportAdapter;
  readonly #targetHost: string;
  readonly #normalizedOverlayDns: string | undefined;

  constructor(config: HostConnectionConfig, probeOpts: OverlayHttpsTransportProbeOptions = {}) {
    const { probeAvailabilityImpl, ...overlayProbeOpts } = probeOpts;
    this.#config = config;
    this.#probeOpts = overlayProbeOpts;
    this.#probeAvailabilityFn = probeAvailabilityImpl ?? probeOverlayAvailability;
    this.hostId = config.hostId;

    const parsed = new URL(config.endpoint);
    if (parsed.protocol !== 'https:') {
      throw new Error(
        `OverlayHttpsTransportAdapter requires https: endpoint (got "${parsed.protocol}").`,
      );
    }
    this.#targetHost = normalizeOverlayIp(parsed.hostname);
    this.#normalizedOverlayDns = config.overlayDnsName
      ? config.overlayDnsName.trim().replace(/\.+$/, '').toLowerCase()
      : undefined;

    const effectiveTlsMode = resolveDefaultOverlayTlsMode(config);
    this.#inner = new HttpsMtlsTransportAdapter({
      ...config,
      tlsMode: effectiveTlsMode,
    });
  }

  get tlsMode(): HttpsTlsMode {
    return this.#inner.tlsMode;
  }

  getActiveTransportKind(): 'overlay-https' {
    return this.kind;
  }

  isConnected(): boolean {
    return this.#inner.isConnected();
  }

  getLastEventSeq(): number {
    return this.#inner.getLastEventSeq();
  }

  getCachedCard(): HostCard | null {
    return this.#inner.getCachedCard();
  }

  getVerifiedAgentCard(): Record<string, unknown> | undefined {
    return this.#inner.getVerifiedAgentCard();
  }

  getActiveA2aBinding(): A2aProtocolBinding | undefined {
    return this.#inner.getActiveA2aBinding();
  }

  isUsingA2a(): boolean {
    return this.#inner.isUsingA2a();
  }

  /**
   * Windows/macOS CLI-fallback LocalAPI probes (`tailscale.exe status --json`) still fast-fail
   * in `<2ms` with zero spawn when `tailscaled` is absent, but need >50ms when the daemon is
   * present and the CLI fallback executes (~100-300ms, bounded internally by 2000ms).
   */
  get availabilityProbeTimeoutMs(): number | undefined {
    if (
      this.#probeOpts.socketPath === undefined &&
      (process.platform === 'win32' ||
        process.platform === 'darwin' ||
        this.#probeOpts.cliBinaryPath !== undefined)
    ) {
      return 2_500;
    }
    return undefined;
  }

  /**
   * Plan 1 `MultiTransportAdapter` pre-probe hook: returns `false` in `<5ms` when `tailscaled`
   * is absent/stopped/offline or the target peer is definitively listed offline in LocalAPI status.
   */
  async isAvailable(): Promise<boolean> {
    const check = await this.#checkOverlayReadiness(false);
    return check.ok;
  }

  async #checkOverlayReadiness(
    forceFreshProbe: boolean,
    maxTimeoutMs?: number,
    signal?: AbortSignal,
  ): Promise<OverlayReadinessResult> {
    const baseProbeTimeoutMs = this.#probeOpts.timeoutMs ?? this.#config.fastSkipProbeMs ?? 50;
    const effectiveProbeTimeoutMs =
      maxTimeoutMs !== undefined && Number.isFinite(maxTimeoutMs) && maxTimeoutMs > 0
        ? Math.max(1, Math.min(baseProbeTimeoutMs, maxTimeoutMs))
        : baseProbeTimeoutMs;

    const probePromise = this.#probeAvailabilityFn({
      ...this.#probeOpts,
      timeoutMs: effectiveProbeTimeoutMs,
      ...(forceFreshProbe ? { bypassCache: true } : {}),
    });

    const probe = await (signal
      ? new Promise<Awaited<typeof probePromise>>((resolve, reject) => {
          if (signal.aborted) {
            void probePromise.catch(() => {});
            reject(
              toConnectAbortError(signal.reason, `Overlay connect aborted for ${this.hostId}.`),
            );
            return;
          }
          let settled = false;
          const onAbort = () => {
            if (settled) return;
            settled = true;
            reject(
              toConnectAbortError(signal.reason, `Overlay connect aborted for ${this.hostId}.`),
            );
          };
          signal.addEventListener('abort', onAbort, { once: true });
          probePromise.then(
            (res) => {
              if (settled) return;
              settled = true;
              signal.removeEventListener('abort', onAbort);
              resolve(res);
            },
            (err) => {
              if (settled) return;
              settled = true;
              signal.removeEventListener('abort', onAbort);
              reject(err);
            },
          );
        })
      : probePromise);

    if (!probe.available) {
      return {
        ok: false,
        reason: probe.reason ?? 'unavailable',
        probeMs: probe.probeDurationMs,
      };
    }

    const matchedPeer = probe.peers.find(
      (p) =>
        (this.#config.overlayNodeStableId !== undefined &&
          p.overlayNodeStableId === this.#config.overlayNodeStableId) ||
        (p.dnsName.length > 0 && p.dnsName === this.#targetHost) ||
        (this.#normalizedOverlayDns !== undefined &&
          p.dnsName.length > 0 &&
          p.dnsName === this.#normalizedOverlayDns) ||
        p.tailscaleIps.some((ip) => normalizeOverlayIp(ip) === this.#targetHost),
    );

    if (matchedPeer && !matchedPeer.online) {
      return {
        ok: false,
        reason: `peer_offline:${matchedPeer.hostName || matchedPeer.overlayNodeStableId}`,
        probeMs: probe.probeDurationMs,
      };
    }

    // Safety guard: reject non-Tailnet raw IP endpoints misconfigured as overlay-https
    if (!matchedPeer && isIP(this.#targetHost) !== 0 && !isTailnetIp(this.#targetHost)) {
      return {
        ok: false,
        reason: `non_tailnet_ip:${this.#targetHost}`,
        probeMs: probe.probeDurationMs,
      };
    }

    return { ok: true, probeMs: probe.probeDurationMs };
  }

  async connect(opts?: TransportConnectOptions): Promise<HostCard> {
    if (opts?.signal?.aborted) {
      if (this.#inner.isConnected()) {
        await this.#inner.disconnect().catch(() => {});
      }
      throw toConnectAbortError(opts.signal.reason, `Overlay connect aborted for ${this.hostId}.`);
    }

    const hasTimeout = opts?.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs);
    if (hasTimeout && opts!.timeoutMs! <= 0) {
      if (this.#inner.isConnected()) {
        await this.#inner.disconnect().catch(() => {});
      }
      throw createConnectTimeoutError(
        `Overlay connect timed out after ${opts!.timeoutMs}ms for ${this.hostId}.`,
      );
    }

    const signal = opts?.signal;
    const effectiveTimeoutMs = hasTimeout ? Math.max(1, Math.floor(opts!.timeoutMs!)) : undefined;
    const deadlineMs = effectiveTimeoutMs !== undefined ? Date.now() + effectiveTimeoutMs : undefined;
    const probeCapMs = deadlineMs !== undefined ? Math.max(1, deadlineMs - Date.now()) : undefined;

    let check: OverlayReadinessResult;
    try {
      const readinessPromise = this.#checkOverlayReadiness(false, probeCapMs, signal);
      if (probeCapMs !== undefined || signal !== undefined) {
        let timer: NodeJS.Timeout | null = null;
        let onAbort: (() => void) | null = null;
        try {
          check = await new Promise<OverlayReadinessResult>((resolve, reject) => {
            let settled = false;
            const settleResolve = (val: OverlayReadinessResult) => {
              if (settled) return;
              settled = true;
              resolve(val);
            };
            const settleReject = (err: unknown) => {
              if (settled) return;
              settled = true;
              reject(err);
            };

            if (signal) {
              const activeSignal = signal;
              if (activeSignal.aborted) {
                settleReject(
                  toConnectAbortError(
                    activeSignal.reason,
                    `Overlay connect aborted for ${this.hostId}.`,
                  ),
                );
                return;
              }
              onAbort = () => {
                settleReject(
                  toConnectAbortError(
                    activeSignal.reason,
                    `Overlay connect aborted for ${this.hostId}.`,
                  ),
                );
              };
              activeSignal.addEventListener('abort', onAbort, { once: true });
            }

            if (probeCapMs !== undefined) {
              timer = setTimeout(() => {
                settleReject(
                  createConnectTimeoutError(
                    `Overlay connect timed out after ${effectiveTimeoutMs}ms for ${this.hostId}.`,
                  ),
                );
              }, probeCapMs);
              timer.unref();
            }

            readinessPromise.then(settleResolve, settleReject);
          });
        } finally {
          if (timer) clearTimeout(timer);
          if (signal && onAbort) {
            signal.removeEventListener('abort', onAbort);
          }
          void readinessPromise.catch(() => {
            // swallow late rejection after deadline/abort
          });
        }
      } else {
        check = await readinessPromise;
      }
    } catch (err) {
      if (this.#inner.isConnected()) {
        await this.#inner.disconnect().catch(() => {});
      }
      throw err;
    }

    if (opts?.signal?.aborted) {
      if (this.#inner.isConnected()) {
        await this.#inner.disconnect().catch(() => {});
      }
      throw toConnectAbortError(opts.signal.reason, `Overlay connect aborted for ${this.hostId}.`);
    }
    if (!check.ok) {
      if (this.#inner.isConnected()) {
        await this.#inner.disconnect().catch(() => {});
      }
      throw new OverlayUnavailableError(this.hostId, check.reason, check.probeMs);
    }

    if (deadlineMs !== undefined) {
      const remainingMs = deadlineMs - Date.now();
      if (remainingMs <= 0) {
        if (this.#inner.isConnected()) {
          await this.#inner.disconnect().catch(() => {});
        }
        throw createConnectTimeoutError(
          `Overlay connect timed out after ${opts!.timeoutMs}ms for ${this.hostId}.`,
        );
      }
      return this.#inner.connect({
        timeoutMs: remainingMs,
        ...(opts?.signal !== undefined ? { signal: opts.signal } : {}),
      });
    }

    return opts ? this.#inner.connect(opts) : this.#inner.connect();
  }

  disconnect(): Promise<void> {
    return this.#inner.disconnect();
  }

  async invoke<TResult = unknown>(req: TransportRequest): Promise<TResult> {
    try {
      return await this.#inner.invoke<TResult>(req);
    } catch (err) {
      if (isRemoteRpcError(err)) {
        throw err;
      }
      // If a mid-session network/socket error occurs because tailscaled dropped offline,
      // surface a fastSkip OverlayUnavailableError so MultiTransportAdapter switches immediately.
      const check = await this.#checkOverlayReadiness(true);
      if (!check.ok) {
        throw new OverlayUnavailableError(this.hostId, check.reason, check.probeMs);
      }
      throw err;
    }
  }

  subscribeEvents(
    afterEventSeq: number,
    onEvent: (ev: EventEnvelope) => void,
    onGap?: (oldestAvailableSeq: number) => void,
  ): Promise<() => void> {
    return this.#inner.subscribeEvents(afterEventSeq, onEvent, onGap);
  }
}
