import {
  DEFAULT_TRANSPORT_ORDER,
  type EventEnvelope,
  type HostCard,
  type TransportKind,
} from '@ag-remote/protocol';
import type {
  FastSkipTransportError,
  HostConnectionConfig,
  TransportAdapter,
  TransportRequest,
} from './adapter.js';
import { HttpsMtlsTransportAdapter } from './https-mtls-adapter.js';
import { MultiTransportAdapter } from './multi-transport-adapter.js';
import { OverlayHttpsTransportAdapter } from './overlay-https-adapter.js';
import { RelayWssTransportAdapter } from './relay-wss-adapter.js';
import { SshStdioTransportAdapter } from './ssh-stdio-adapter.js';

export * from './adapter.js';
export * from './ssh-stdio-adapter.js';
export * from './https-mtls-adapter.js';
export * from './overlay-discovery.js';
export * from './overlay-https-adapter.js';
export * from './relay-wss-adapter.js';
export * from './multi-transport-adapter.js';
export * from './fallback-adapter.js';

export type SingleTransportFactory = (config: HostConnectionConfig) => TransportAdapter;

class TransportUnavailableError extends Error implements FastSkipTransportError {
  readonly fastSkip = true as const;
  readonly transportKind: TransportKind;

  constructor(kind: TransportKind, message?: string) {
    super(message ?? `Transport adapter "${kind}" is not registered or unavailable.`);
    this.name = 'TransportUnavailableError';
    this.transportKind = kind;
  }
}

/**
 * Lightweight fast-skip placeholder for transport kinds whose pluggable adapter
 * has not yet been registered (e.g. `overlay-https` or `relay-wss-e2ee` before
 * Plans 2/3 register their factories).
 */
export class UnavailableTransportAdapter implements TransportAdapter {
  readonly kind: TransportKind;
  readonly hostId: string;
  readonly #reason: string;

  constructor(config: Pick<HostConnectionConfig, 'kind' | 'hostId'>, reason?: string) {
    this.kind = config.kind;
    this.hostId = config.hostId;
    this.#reason =
      reason ?? `Transport "${config.kind}" is not registered in this runtime.`;
  }

  isAvailable(): boolean {
    return false;
  }

  isConnected(): boolean {
    return false;
  }

  getLastEventSeq(): number {
    return 0;
  }

  getActiveTransportKind(): TransportKind {
    return this.kind;
  }

  async connect(): Promise<HostCard> {
    throw new TransportUnavailableError(this.kind, this.#reason);
  }

  async disconnect(): Promise<void> {
    // no-op
  }

  async invoke<TResult = unknown>(_req: TransportRequest): Promise<TResult> {
    throw new TransportUnavailableError(this.kind, this.#reason);
  }

  async subscribeEvents(
    _afterEventSeq: number,
    _onEvent: (ev: EventEnvelope) => void,
    _onGap?: (oldestAvailableSeq: number) => void,
  ): Promise<() => void> {
    throw new TransportUnavailableError(this.kind, this.#reason);
  }
}

const TRANSPORT_FACTORY_REGISTRY = new Map<TransportKind, SingleTransportFactory>([
  ['https-mtls', (config) => new HttpsMtlsTransportAdapter(config)],
  ['ssh-stdio', (config) => new SshStdioTransportAdapter(config)],
]);

export function registerTransportAdapterFactory(
  kind: TransportKind,
  factory: SingleTransportFactory,
): void {
  TRANSPORT_FACTORY_REGISTRY.set(kind, factory);
}

registerTransportAdapterFactory('overlay-https', (config) => new OverlayHttpsTransportAdapter(config));
registerTransportAdapterFactory('relay-wss-e2ee', (config) => new RelayWssTransportAdapter(config));

export function unregisterTransportAdapterFactory(kind: TransportKind): boolean {
  return TRANSPORT_FACTORY_REGISTRY.delete(kind);
}

export function getRegisteredTransportKinds(): readonly TransportKind[] {
  return [...TRANSPORT_FACTORY_REGISTRY.keys()];
}

export function createSingleTransportAdapter(config: HostConnectionConfig): TransportAdapter {
  const factory = TRANSPORT_FACTORY_REGISTRY.get(config.kind);
  if (!factory) {
    return new UnavailableTransportAdapter(config);
  }
  return factory(config);
}

function orderConfigsByTransportOrder(
  configs: readonly HostConnectionConfig[],
  order: readonly TransportKind[],
): HostConnectionConfig[] {
  const rank = new Map<TransportKind, number>();
  order.forEach((k, i) => {
    if (!rank.has(k)) rank.set(k, i);
  });
  return [...configs]
    .map((cfg, originalIndex) => ({
      cfg,
      originalIndex,
      priority: rank.get(cfg.kind) ?? order.length + originalIndex,
    }))
    .sort((a, b) => a.priority - b.priority || a.originalIndex - b.originalIndex)
    .map((entry) => entry.cfg);
}

function normalizeCandidateConfigs(config: HostConnectionConfig): HostConnectionConfig[] {
  const raw: HostConnectionConfig[] = [
    config,
    ...(config.candidateTransports ?? []),
    ...(config.fallbackTransports ?? []),
  ];
  const seen = new Set<string>();
  const out: HostConnectionConfig[] = [];
  for (const item of raw) {
    const key = `${item.kind}\0${item.endpoint}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      ...item,
      hostId: item.hostId || config.hostId,
      displayName: item.displayName ?? config.displayName,
      publicKeyPem: item.publicKeyPem || config.publicKeyPem,
      localIdentity: item.localIdentity ?? config.localIdentity,
      identityAttestation: item.identityAttestation ?? config.identityAttestation,
      brokerUrl: item.brokerUrl ?? config.brokerUrl,
      defaultCertsDir: item.defaultCertsDir ?? config.defaultCertsDir,
      connectTimeoutMs: item.connectTimeoutMs ?? config.connectTimeoutMs,
      fastSkipProbeMs: item.fastSkipProbeMs ?? config.fastSkipProbeMs,
      candidateTransports: undefined,
      fallbackTransports: undefined,
    });
  }
  return out;
}

export function createTransportAdapter(config: HostConnectionConfig): TransportAdapter {
  const candidates = normalizeCandidateConfigs(config);
  if (candidates.length <= 1) {
    return createSingleTransportAdapter(candidates[0] ?? config);
  }

  const order =
    config.transportOrder && config.transportOrder.length > 0
      ? config.transportOrder
      : DEFAULT_TRANSPORT_ORDER;
  const orderedConfigs = orderConfigsByTransportOrder(candidates, order);

  let wrapper: MultiTransportAdapter | null = null;
  const adapters = orderedConfigs.map((cfg, idx) =>
    createSingleTransportAdapter({
      ...cfg,
      onTransportDrop: (reason) => {
        cfg.onTransportDrop?.(reason);
        wrapper?.notifyTransportDrop(idx, reason);
      },
    }),
  );

  wrapper = new MultiTransportAdapter(adapters, {
    retryThreshold: config.failoverThreshold,
    transportOrder: order,
    preserveOrder: true,
    failbackProbeIntervalMs: config.failbackProbeIntervalMs,
    fastSkipProbeMs: config.fastSkipProbeMs,
  });
  return wrapper;
}
