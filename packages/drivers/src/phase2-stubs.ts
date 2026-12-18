import type { DriverCapability, HostDriverDescriptor } from '@ag-remote/protocol';
import { A2A_DRIVER_VERSION } from './a2a-v1-driver.js';
import type {
  DriverCreateSessionOpts,
  DriverCreateSessionResult,
  DriverEvent,
  DriverHealth,
  DriverPermissionPrompt,
  DriverPermissionResponse,
  DriverResumeSessionOpts,
  DriverSendPromptOpts,
  DriverSendPromptResult,
  HostDriver,
} from './host-driver.js';

export type Phase2DriverKind = 'ahp-v1.1' | 'a2a-v1.0' | 'agy-sdk';
export type DisabledDriverKind = Phase2DriverKind;

/**
 * Version reported by disabled-driver placeholders, kept in lockstep with
 * `A2A_DRIVER_VERSION` so version parity stays consistent across releases.
 */
export const DISABLED_DRIVER_VERSION: string = A2A_DRIVER_VERSION;

export interface Phase2DriverSpec {
  readonly kind: Phase2DriverKind;
  readonly displayName: string;
  readonly targetProtocol: string;
  readonly configKey: string;
  readonly disabledDetails: string;
  readonly plannedCapabilities: readonly DriverCapability[];
  readonly notes: string;
}

export const PHASE2_DRIVER_SPECS: Readonly<Record<Phase2DriverKind, Phase2DriverSpec>> = {
  'ahp-v1.1': {
    kind: 'ahp-v1.1',
    displayName: 'VS Code Agent Host Protocol v1.1',
    targetProtocol: 'VS Code AHP v1.1.0',
    configKey: 'drivers.ahp.enabled',
    disabledDetails: 'Disabled in daemon-config.json (set drivers.ahp.enabled = true to enable).',
    plannedCapabilities: ['fork', 'cancel', 'diffs', 'subagent_approvals'],
    notes: 'VS Code Agent Host Protocol v1.1.0 driver (disabled by default in daemon-config.json).',
  },
  'a2a-v1.0': {
    kind: 'a2a-v1.0',
    displayName: 'Agent2Agent Protocol v1.0',
    targetProtocol: 'A2A v1.0 (JSON-RPC / HTTP+JSON / gRPC)',
    configKey: 'drivers.a2a.enabled',
    disabledDetails: 'Disabled in daemon-config.json (set drivers.a2a.enabled = true to enable).',
    plannedCapabilities: ['cancel', 'diffs'],
    notes: 'Outbound A2A v1.0 driver (disabled by default in daemon-config.json).',
  },
  'agy-sdk': {
    kind: 'agy-sdk',
    displayName: 'Antigravity Python SDK Worker',
    targetProtocol: 'Antigravity SDK Bridge',
    configKey: 'drivers.agySdk.enabled',
    disabledDetails: 'Disabled in daemon-config.json (set drivers.agySdk.enabled = true to enable).',
    plannedCapabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
    notes: 'Antigravity Python SDK-hosted worker driver (disabled by default in daemon-config.json).',
  },
};

export function getDisabledDriverDescriptor(
  kind: Phase2DriverKind,
  detailsOverride?: string,
  version: string = DISABLED_DRIVER_VERSION,
): HostDriverDescriptor {
  const spec = PHASE2_DRIVER_SPECS[kind];
  return {
    kind: spec.kind,
    version,
    available: false,
    capabilities: [...spec.plannedCapabilities],
    details: detailsOverride ?? spec.disabledDetails,
  };
}

export const PHASE2_DRIVER_DESCRIPTORS: readonly HostDriverDescriptor[] = (
  Object.keys(PHASE2_DRIVER_SPECS) as Phase2DriverKind[]
).map((kind) => getDisabledDriverDescriptor(kind));

/**
 * Honest `HostDriver` placeholder for implemented optional drivers that are currently
 * disabled in `daemon-config.json`.
 */
export class DisabledDriverPlaceholder implements HostDriver {
  readonly kind: Phase2DriverKind;
  readonly #spec: Phase2DriverSpec;
  readonly #version: string;

  constructor(kind: Phase2DriverKind, version: string = DISABLED_DRIVER_VERSION) {
    this.kind = kind;
    this.#spec = PHASE2_DRIVER_SPECS[kind];
    this.#version = version;
  }

  async start(): Promise<void> {
    // No-op for disabled driver placeholder
  }

  async stop(): Promise<void> {
    // No-op for disabled driver placeholder
  }

  async healthCheck(): Promise<DriverHealth> {
    return {
      ok: false,
      version: this.#version,
      capabilities: [...this.#spec.plannedCapabilities],
      details: this.#spec.disabledDetails,
    };
  }

  getDescriptor(): HostDriverDescriptor {
    return {
      kind: this.kind,
      version: this.#version,
      available: false,
      capabilities: [...this.#spec.plannedCapabilities],
      details: this.#spec.disabledDetails,
    };
  }

  getTurnQueue(_driverSessionId: string): [] {
    return [];
  }

  async cancelQueuedTurn(
    _driverSessionId: string,
    _turnId: string,
  ): Promise<{ cancelled: boolean }> {
    return { cancelled: false };
  }

  async updateControl(): Promise<{
    applied: boolean;
    fallbackRecommended: 'fork';
    reason: string;
  }> {
    return {
      applied: false,
      fallbackRecommended: 'fork',
      reason: `Driver "${this.kind}" (${this.#spec.displayName}) is disabled. ${this.#spec.disabledDetails}`,
    };
  }

  async createSession(_opts: DriverCreateSessionOpts): Promise<DriverCreateSessionResult> {
    throw new Error(
      `Driver "${this.kind}" (${this.#spec.displayName}) is disabled. ${this.#spec.disabledDetails}`,
    );
  }

  async resumeSession(
    _driverSessionId: string,
    _opts: DriverResumeSessionOpts,
  ): Promise<DriverCreateSessionResult> {
    throw new Error(
      `Driver "${this.kind}" (${this.#spec.displayName}) is disabled. ${this.#spec.disabledDetails}`,
    );
  }

  async sendPrompt(_opts: DriverSendPromptOpts): Promise<DriverSendPromptResult> {
    throw new Error(
      `Driver "${this.kind}" (${this.#spec.displayName}) is disabled. ${this.#spec.disabledDetails}`,
    );
  }

  async cancelTurn(_driverSessionId: string, _reason?: string): Promise<void> {
    throw new Error(
      `Driver "${this.kind}" (${this.#spec.displayName}) is disabled. ${this.#spec.disabledDetails}`,
    );
  }

  async disposeSession(_driverSessionId: string): Promise<void> {
    // Safe no-op
  }

  async respondPermission(
    _promptId: string,
    _response: DriverPermissionResponse,
  ): Promise<void> {
    throw new Error(
      `Driver "${this.kind}" (${this.#spec.displayName}) is disabled. ${this.#spec.disabledDetails}`,
    );
  }

  onEvent(_handler: (event: DriverEvent) => void): () => void {
    return () => {};
  }

  onPermissionRequest(_handler: (prompt: DriverPermissionPrompt) => void): () => void {
    return () => {};
  }
}

/** Backwards-compatible alias for `DisabledDriverPlaceholder`. */
export { DisabledDriverPlaceholder as Phase2StubDriver };

export function createDisabledDriverPlaceholder(
  kind: Phase2DriverKind,
  version?: string,
): HostDriver {
  return new DisabledDriverPlaceholder(kind, version);
}

export function createPhase2StubDriver(kind: Phase2DriverKind): HostDriver {
  return new DisabledDriverPlaceholder(kind);
}
