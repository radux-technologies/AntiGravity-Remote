import type { DriverCapability, HostDriverDescriptor } from '@ag-remote/protocol';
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

export interface Phase2DriverSpec {
  readonly kind: Phase2DriverKind;
  readonly displayName: string;
  readonly targetProtocol: string;
  readonly plannedCapabilities: readonly DriverCapability[];
  readonly notes: string;
}

export const PHASE2_DRIVER_SPECS: Readonly<Record<Phase2DriverKind, Phase2DriverSpec>> = {
  'ahp-v1.1': {
    kind: 'ahp-v1.1',
    displayName: 'VS Code Agent Host Protocol v1.1',
    targetProtocol: 'VS Code AHP v1.1.0',
    plannedCapabilities: ['fork', 'cancel', 'diffs', 'subagent_approvals'],
    notes: 'Phase-2 drop-in adapter for VS Code Agent Host Protocol v1.1.0.',
  },
  'a2a-v1.0': {
    kind: 'a2a-v1.0',
    displayName: 'Agent2Agent Protocol v1.0',
    targetProtocol: 'A2A v1.0 JSON-RPC/SSE',
    plannedCapabilities: ['cancel', 'diffs'],
    notes: 'Phase-2 drop-in adapter for A2A v1.0 remote agent servers.',
  },
  'agy-sdk': {
    kind: 'agy-sdk',
    displayName: 'Antigravity Python SDK Worker',
    targetProtocol: 'Antigravity SDK Bridge',
    plannedCapabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
    notes: 'Phase-2 drop-in adapter for Antigravity Python SDK-hosted workers.',
  },
};

export const PHASE2_DRIVER_DESCRIPTORS: readonly HostDriverDescriptor[] = (
  Object.values(PHASE2_DRIVER_SPECS) as Phase2DriverSpec[]
).map((spec) => ({
  kind: spec.kind,
  version: '0.0.0-phase2-stub',
  available: false,
  capabilities: spec.plannedCapabilities,
}));

export class Phase2StubDriver implements HostDriver {
  readonly kind: Phase2DriverKind;
  readonly #spec: Phase2DriverSpec;

  constructor(kind: Phase2DriverKind) {
    this.kind = kind;
    this.#spec = PHASE2_DRIVER_SPECS[kind];
  }

  async start(): Promise<void> {
    // No-op for unavailable Phase-2 stub
  }

  async stop(): Promise<void> {
    // No-op for unavailable Phase-2 stub
  }

  async healthCheck(): Promise<DriverHealth> {
    return {
      ok: false,
      version: '0.0.0-phase2-stub',
      capabilities: this.#spec.plannedCapabilities,
      details: `${this.#spec.displayName} is reserved for Phase 2 (${this.#spec.targetProtocol}).`,
    };
  }

  getDescriptor(): HostDriverDescriptor {
    return {
      kind: this.kind,
      version: '0.0.0-phase2-stub',
      available: false,
      capabilities: this.#spec.plannedCapabilities,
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
      reason: `Driver "${this.kind}" (${this.#spec.displayName}) is a Phase-2 stub and does not support live control updates.`,
    };
  }

  async createSession(_opts: DriverCreateSessionOpts): Promise<DriverCreateSessionResult> {
    throw new Error(
      `Driver "${this.kind}" (${this.#spec.displayName}) is a Phase-2 stub and not yet enabled.`,
    );
  }

  async resumeSession(
    _driverSessionId: string,
    _opts: DriverResumeSessionOpts,
  ): Promise<DriverCreateSessionResult> {
    throw new Error(
      `Driver "${this.kind}" (${this.#spec.displayName}) is a Phase-2 stub and not yet enabled.`,
    );
  }

  async sendPrompt(_opts: DriverSendPromptOpts): Promise<DriverSendPromptResult> {
    throw new Error(
      `Driver "${this.kind}" (${this.#spec.displayName}) is a Phase-2 stub and not yet enabled.`,
    );
  }

  async cancelTurn(_driverSessionId: string, _reason?: string): Promise<void> {
    throw new Error(
      `Driver "${this.kind}" (${this.#spec.displayName}) is a Phase-2 stub and not yet enabled.`,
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
      `Driver "${this.kind}" (${this.#spec.displayName}) is a Phase-2 stub and not yet enabled.`,
    );
  }

  onEvent(_handler: (event: DriverEvent) => void): () => void {
    return () => {};
  }

  onPermissionRequest(_handler: (prompt: DriverPermissionPrompt) => void): () => void {
    return () => {};
  }
}

export function createPhase2StubDriver(kind: Phase2DriverKind): HostDriver {
  return new Phase2StubDriver(kind);
}
