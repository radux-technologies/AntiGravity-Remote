import {
  DEFAULT_HOST_DRIVER,
  type DriverKind,
  type HostDriverDescriptor,
} from '@ag-remote/protocol';
import type {
  DriverEvent,
  DriverPermissionPrompt,
  HostDriver,
} from './host-driver.js';
import {
  DisabledDriverPlaceholder,
  getDisabledDriverDescriptor,
  type Phase2DriverKind,
} from './disabled-driver-placeholder.js';

export const DEFAULT_DRIVER_HEALTH_CACHE_TTL_MS = 30_000;

const CANONICAL_DRIVER_ORDER: readonly DriverKind[] = [
  'agy-acp',
  'a2a-v1.0',
  'agy-sdk',
  'ahp-v1.1',
];

const AUTO_STUB_KINDS: readonly Phase2DriverKind[] = ['ahp-v1.1', 'agy-sdk'];

const UNREGISTERED_DESCRIPTOR_KINDS: readonly Phase2DriverKind[] = ['a2a-v1.0'];

const MAX_DESCRIPTOR_VERSION_CHARS = 64;
const MAX_DESCRIPTOR_DETAILS_CHARS = 1024;

export type RegistryEventHandler = (driverKind: DriverKind, event: DriverEvent) => void;
export type RegistryPermissionHandler = (
  driverKind: DriverKind,
  prompt: DriverPermissionPrompt,
) => void;

export interface DriverRegistryOptions {
  /** Initial drivers to register immediately. */
  readonly drivers?: readonly HostDriver[] | undefined;
  /**
   * Primary/default driver kind for this host. Defaults to `'agy-acp'`.
   * Non-default drivers always have startup errors isolated in `startAll()`.
   */
  readonly defaultDriverKind?: DriverKind | undefined;
  /**
   * Whether `startAll()` should propagate startup errors from `defaultDriverKind`.
   * Defaults to `true`; non-default drivers are always isolated.
   */
  readonly failFastOnDefault?: boolean | undefined;
  /** Default cache TTL (ms) for `getDescriptors()`. Defaults to 30_000 (30s). */
  readonly healthCacheTtlMs?: number | undefined;
  /**
   * Automatically register `DisabledDriverPlaceholder` entries for unregistered
   * `'ahp-v1.1'` / `'agy-sdk'` kinds and emit an honest disabled descriptor for
   * unregistered `'a2a-v1.0'` without registering a stub driver. Defaults to `true`.
   */
  readonly registerPhase2Stubs?: boolean | undefined;
}

export interface DriverGetDescriptorsOptions {
  readonly refresh?: boolean | undefined;
  readonly ttlMs?: number | undefined;
  readonly allowedDrivers?: readonly DriverKind[] | undefined;
}

export interface DriverStartOutcome {
  readonly kind: DriverKind;
  readonly ok: boolean;
  readonly error?: string | undefined;
}

interface CachedDescriptorEntry {
  readonly descriptor: HostDriverDescriptor;
  readonly checkedAtMs: number;
}

function clampString(value: string, maxChars: number): string {
  if (value.length <= maxChars) return value;
  return `${value.slice(0, Math.max(0, maxChars - 3))}...`;
}

function sortDriverKinds(kinds: Iterable<DriverKind>): DriverKind[] {
  const unique = [...new Set(kinds)];
  return unique.sort((a, b) => {
    const ai = CANONICAL_DRIVER_ORDER.indexOf(a);
    const bi = CANONICAL_DRIVER_ORDER.indexOf(b);
    if (ai >= 0 && bi >= 0) return ai - bi;
    if (ai >= 0) return -1;
    if (bi >= 0) return 1;
    return a.localeCompare(b);
  });
}

/**
 * Sovereign multi-driver registry managing concurrent `HostDriver` instances
 * keyed by `DriverKind` with startup failure isolation, cached health descriptors,
 * and unified event/permission multiplexing.
 */
export class DriverRegistry {
  readonly #drivers = new Map<DriverKind, HostDriver>();
  readonly #stubKinds = new Set<DriverKind>();
  readonly #startedDrivers = new Set<DriverKind>();
  readonly #startErrors = new Map<DriverKind, string>();
  readonly #descriptorCache = new Map<DriverKind, CachedDescriptorEntry>();
  readonly #driverUnsubs = new Map<
    DriverKind,
    { readonly unsubEvent: () => void; readonly unsubPerm: () => void }
  >();
  readonly #eventListeners = new Set<RegistryEventHandler>();
  readonly #permissionListeners = new Set<RegistryPermissionHandler>();

  readonly #defaultDriverKind: DriverKind;
  readonly #failFastOnDefault: boolean;
  readonly #healthCacheTtlMs: number;
  readonly #includeDisabledDescriptors: boolean;

  constructor(opts: DriverRegistryOptions = {}) {
    this.#defaultDriverKind = opts.defaultDriverKind ?? DEFAULT_HOST_DRIVER;
    this.#failFastOnDefault = opts.failFastOnDefault ?? true;
    this.#healthCacheTtlMs = opts.healthCacheTtlMs ?? DEFAULT_DRIVER_HEALTH_CACHE_TTL_MS;
    this.#includeDisabledDescriptors = opts.registerPhase2Stubs !== false;

    if (opts.drivers) {
      for (const driver of opts.drivers) {
        this.register(driver);
      }
    }

    if (this.#includeDisabledDescriptors) {
      for (const stubKind of AUTO_STUB_KINDS) {
        if (!this.#drivers.has(stubKind)) {
          this.#registerInternal(new DisabledDriverPlaceholder(stubKind), true);
        }
      }
    }
  }

  get defaultDriverKind(): DriverKind {
    return this.#defaultDriverKind;
  }

  register(driver: HostDriver): this {
    this.#registerInternal(driver, driver instanceof DisabledDriverPlaceholder);
    return this;
  }

  #registerInternal(driver: HostDriver, isStub: boolean): void {
    const kind = driver.kind;
    const prevUnsubs = this.#driverUnsubs.get(kind);
    if (prevUnsubs) {
      try {
        prevUnsubs.unsubEvent();
      } catch {
        // ignore listener cleanup error
      }
      try {
        prevUnsubs.unsubPerm();
      } catch {
        // ignore listener cleanup error
      }
      this.#driverUnsubs.delete(kind);
    }

    this.#drivers.set(kind, driver);
    this.#startedDrivers.delete(kind);
    this.#startErrors.delete(kind);
    this.#descriptorCache.delete(kind);

    if (isStub) {
      this.#stubKinds.add(kind);
    } else {
      this.#stubKinds.delete(kind);
    }

    const unsubEvent = driver.onEvent((event) => {
      if (this.#drivers.get(kind) !== driver) return;
      for (const listener of this.#eventListeners) {
        try {
          listener(kind, event);
        } catch {
          // isolate individual subscriber errors
        }
      }
    });

    const unsubPerm = driver.onPermissionRequest((prompt) => {
      if (this.#drivers.get(kind) !== driver) return;
      for (const listener of this.#permissionListeners) {
        try {
          listener(kind, prompt);
        } catch {
          // isolate individual subscriber errors
        }
      }
    });

    this.#driverUnsubs.set(kind, { unsubEvent, unsubPerm });
  }

  get(kind: DriverKind): HostDriver | undefined {
    return this.#drivers.get(kind);
  }

  has(kind: DriverKind): boolean {
    return this.#drivers.has(kind);
  }

  hasRealDriver(kind: DriverKind): boolean {
    return this.#drivers.has(kind) && !this.#stubKinds.has(kind);
  }

  listKinds(): DriverKind[] {
    return sortDriverKinds(this.#drivers.keys());
  }

  invalidateHealthCache(kind?: DriverKind): void {
    if (kind !== undefined) {
      this.#descriptorCache.delete(kind);
    } else {
      this.#descriptorCache.clear();
    }
  }

  /**
   * Starts all registered drivers, starting `defaultDriverKind` first.
   * Individual non-default driver startup failures are isolated and recorded
   * so an unhealthy optional driver never crashes `HostDaemon`.
   */
  async startAll(): Promise<DriverStartOutcome[]> {
    const orderedKinds = this.listKinds();
    // Ensure defaultDriverKind starts first so fail-fast never leaks started optional drivers
    const startOrder = orderedKinds.includes(this.#defaultDriverKind)
      ? [this.#defaultDriverKind, ...orderedKinds.filter((k) => k !== this.#defaultDriverKind)]
      : orderedKinds;

    const outcomes: DriverStartOutcome[] = [];

    for (const kind of startOrder) {
      const driver = this.#drivers.get(kind);
      if (!driver) continue;
      if (this.#startedDrivers.has(kind)) {
        outcomes.push({ kind, ok: true });
        continue;
      }

      try {
        await driver.start();
        this.#startedDrivers.add(kind);
        this.#startErrors.delete(kind);
        this.#descriptorCache.delete(kind);
        outcomes.push({ kind, ok: true });
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        this.#startErrors.set(kind, message);
        const base = driver.getDescriptor();
        this.#descriptorCache.set(kind, {
          descriptor: {
            kind: base.kind,
            version: clampString(base.version || '0.0.0', MAX_DESCRIPTOR_VERSION_CHARS),
            available: false,
            capabilities: [...base.capabilities],
            ...(base.profiles !== undefined ? { profiles: [...base.profiles] } : {}),
            details: clampString(`Startup failed: ${message}`, MAX_DESCRIPTOR_DETAILS_CHARS),
          },
          checkedAtMs: Date.now(),
        });

        if (kind === this.#defaultDriverKind && this.#failFastOnDefault) {
          throw err;
        }
        outcomes.push({ kind, ok: false, error: message });
      }
    }

    return outcomes;
  }

  /**
   * Stops all registered drivers best-effort, isolating individual shutdown errors.
   */
  async stopAll(): Promise<void> {
    const kinds = this.listKinds();
    for (const kind of kinds) {
      const driver = this.#drivers.get(kind);
      if (!driver) continue;
      try {
        await driver.stop();
      } catch {
        // isolate individual driver shutdown failures
      }
    }
    this.#startedDrivers.clear();
    this.#startErrors.clear();
    this.#descriptorCache.clear();
  }

  /**
   * Returns accurate live/cached `HostDriverDescriptor[]` across all registered drivers.
   * Uses a 30s default TTL cache unless `opts.refresh === true` or TTL has expired.
   */
  async getDescriptors(opts: DriverGetDescriptorsOptions = {}): Promise<HostDriverDescriptor[]> {
    const ttlMs = opts.ttlMs ?? this.#healthCacheTtlMs;
    const refresh = opts.refresh === true;
    const now = Date.now();
    const kinds = this.#includeDisabledDescriptors
      ? sortDriverKinds([...this.#drivers.keys(), ...UNREGISTERED_DESCRIPTOR_KINDS])
      : this.listKinds();

    return Promise.all(
      kinds.map(async (kind): Promise<HostDriverDescriptor> => {
        const driver = this.#drivers.get(kind);
        if (!driver) {
          const disabledKind = kind as Phase2DriverKind;
          if (
            opts.allowedDrivers !== undefined &&
            opts.allowedDrivers.length > 0 &&
            !opts.allowedDrivers.includes(kind)
          ) {
            return getDisabledDriverDescriptor(
              disabledKind,
              'Disabled by host policy allowedDrivers.',
            );
          }
          return getDisabledDriverDescriptor(disabledKind);
        }
        const cached = this.#descriptorCache.get(kind);
        if (!refresh && cached && ttlMs > 0 && now - cached.checkedAtMs < ttlMs) {
          return cached.descriptor;
        }

        const startErr = this.#startErrors.get(kind);
        const base = driver.getDescriptor();

        if (
          opts.allowedDrivers !== undefined &&
          opts.allowedDrivers.length > 0 &&
          !opts.allowedDrivers.includes(kind)
        ) {
          return {
            kind: driver.kind,
            version: clampString(base.version || '0.0.0', MAX_DESCRIPTOR_VERSION_CHARS),
            available: false,
            capabilities: [...base.capabilities],
            ...(base.profiles !== undefined ? { profiles: [...base.profiles] } : {}),
            details: 'Disabled by host policy allowedDrivers.',
          };
        }

        try {
          const health = await driver.healthCheck();
          const profiles = health.profiles ?? base.profiles;
          const rawDetails =
            startErr !== undefined
              ? `Startup failed: ${startErr}`
              : (health.details ?? base.details);
          const details =
            rawDetails !== undefined && rawDetails.length > 0
              ? clampString(rawDetails, MAX_DESCRIPTOR_DETAILS_CHARS)
              : undefined;
          const version = clampString(
            (health.version || base.version || '0.0.0').trim() || '0.0.0',
            MAX_DESCRIPTOR_VERSION_CHARS,
          );

          const descriptor: HostDriverDescriptor = {
            kind: driver.kind,
            version,
            available: startErr === undefined && health.ok === true,
            capabilities: [...health.capabilities],
            ...(profiles !== undefined ? { profiles: [...profiles] } : {}),
            ...(details !== undefined ? { details } : {}),
          };

          this.#descriptorCache.set(kind, {
            descriptor,
            checkedAtMs: Date.now(),
          });
          return descriptor;
        } catch (err) {
          const errMsg = err instanceof Error ? err.message : String(err);
          const detailText =
            startErr !== undefined ? `Startup failed: ${startErr}` : `Health check failed: ${errMsg}`;
          const descriptor: HostDriverDescriptor = {
            kind: driver.kind,
            version: clampString(base.version || '0.0.0', MAX_DESCRIPTOR_VERSION_CHARS),
            available: false,
            capabilities: [...base.capabilities],
            ...(base.profiles !== undefined ? { profiles: [...base.profiles] } : {}),
            details: clampString(detailText, MAX_DESCRIPTOR_DETAILS_CHARS),
          };
          this.#descriptorCache.set(kind, {
            descriptor,
            checkedAtMs: Date.now(),
          });
          return descriptor;
        }
      }),
    );
  }

  /**
   * Synchronous snapshot of the latest cached health descriptors (falling back to
   * each driver's `getDescriptor()` if not yet health-checked). Useful for synchronous
   * `HostCard` signing while `getDescriptors()` refreshes health asynchronously.
   */
  getCachedDescriptors(): HostDriverDescriptor[] {
    const kinds = this.#includeDisabledDescriptors
      ? sortDriverKinds([...this.#drivers.keys(), ...UNREGISTERED_DESCRIPTOR_KINDS])
      : this.listKinds();
    return kinds.map((kind) => {
      const driver = this.#drivers.get(kind);
      if (!driver) {
        return getDisabledDriverDescriptor(kind as Phase2DriverKind);
      }
      const cached = this.#descriptorCache.get(kind);
      if (cached) return cached.descriptor;
      const raw = driver.getDescriptor();
      // Project strictly to HostDriverDescriptor keys so HostCardSchema (.strict()) stays valid.
      const base: HostDriverDescriptor = {
        kind: raw.kind,
        version: raw.version,
        available: raw.available,
        capabilities: [...raw.capabilities],
        ...(raw.profiles !== undefined ? { profiles: [...raw.profiles] } : {}),
        ...(raw.details !== undefined ? { details: raw.details } : {}),
      };
      const startErr = this.#startErrors.get(kind);
      if (startErr !== undefined) {
        return {
          ...base,
          available: false,
          details: clampString(`Startup failed: ${startErr}`, MAX_DESCRIPTOR_DETAILS_CHARS),
        };
      }
      return base;
    });
  }

  onEvent(handler: RegistryEventHandler): () => void {
    this.#eventListeners.add(handler);
    return () => {
      this.#eventListeners.delete(handler);
    };
  }

  onPermissionRequest(handler: RegistryPermissionHandler): () => void {
    this.#permissionListeners.add(handler);
    return () => {
      this.#permissionListeners.delete(handler);
    };
  }
}
