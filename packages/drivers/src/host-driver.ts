import { randomUUID } from 'node:crypto';
import type {
  ApprovalActor,
  DriverCapability,
  DriverKind,
  HostDriverDescriptor,
  HostDriverProfileDescriptor,
  IsolationMode,
  PermissionMode,
  QueuedTurnSummary,
} from '@ag-remote/protocol';

export interface DriverDescriptor extends HostDriverDescriptor {
  readonly supportsModelSwitch?: boolean | undefined;
  readonly supportsModeSwitch?: boolean | undefined;
}

export interface DriverControlPatch {
  readonly model?: string | undefined;
  readonly mode?: PermissionMode | undefined;
}

export interface DriverUpdateControlResult {
  readonly applied: boolean;
  readonly model?: string | undefined;
  readonly mode?: PermissionMode | undefined;
  readonly fallbackRecommended?: 'fork' | undefined;
  readonly reason?: string | undefined;
}

export const MAX_QUEUED_PROMPT_PREVIEW_CHARS = 160;

export type DriverPromptAttachment =
  | {
      readonly kind: 'text';
      readonly text: string;
      readonly mediaType?: string | undefined;
      readonly filename?: string | undefined;
      readonly metadata?: Readonly<Record<string, unknown>> | undefined;
    }
  | {
      readonly kind: 'raw';
      readonly raw: Uint8Array | string;
      readonly encoding?: 'base64' | 'utf8' | undefined;
      readonly mediaType?: string | undefined;
      readonly filename?: string | undefined;
      readonly metadata?: Readonly<Record<string, unknown>> | undefined;
    }
  | {
      readonly kind: 'url';
      readonly url: string;
      readonly mediaType?: string | undefined;
      readonly filename?: string | undefined;
      readonly metadata?: Readonly<Record<string, unknown>> | undefined;
    }
  | {
      readonly kind: 'data';
      readonly data: unknown;
      readonly mediaType?: string | undefined;
      readonly filename?: string | undefined;
      readonly metadata?: Readonly<Record<string, unknown>> | undefined;
    };

export interface QueuedTurnRecord {
  readonly turnId: string;
  readonly prompt: string;
  readonly queuedAt: string;
  readonly promptPreview: string;
  readonly mode: 'queue' | 'steer';
  readonly requestId?: string | undefined;
  readonly actor?: ApprovalActor | 'mcp_agent' | 'swarm_worker' | undefined;
  readonly attachments?: readonly DriverPromptAttachment[] | undefined;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
  readonly resolveCancelled?: (() => void) | undefined;
}

/**
 * Normalizes whitespace and clamps a prompt into a bounded preview string for turn queues.
 */
export function buildQueuedPromptPreview(prompt: string): string {
  const collapsed = prompt.replace(/\s+/g, ' ').trim();
  if (collapsed.length <= MAX_QUEUED_PROMPT_PREVIEW_CHARS) {
    return collapsed;
  }
  return `${collapsed.slice(0, MAX_QUEUED_PROMPT_PREVIEW_CHARS - 1)}…`;
}

/**
 * Creates a normalized queued-turn record with stable turnId, timestamp, preview, and mode.
 */
export function createQueuedTurnRecord(
  opts: DriverSendPromptOpts,
  resolveCancelled?: () => void,
): QueuedTurnRecord {
  const turnId = opts.turnId && opts.turnId.trim().length > 0 ? opts.turnId : randomUUID();
  const mode: 'queue' | 'steer' = opts.mode ?? (opts.steer === true ? 'steer' : 'queue');
  return {
    turnId,
    prompt: opts.prompt,
    queuedAt: new Date().toISOString(),
    promptPreview: buildQueuedPromptPreview(opts.prompt),
    mode,
    ...(opts.requestId !== undefined ? { requestId: opts.requestId } : {}),
    ...(opts.actor !== undefined ? { actor: opts.actor } : {}),
    ...(opts.attachments !== undefined ? { attachments: [...opts.attachments] } : {}),
    ...(opts.metadata !== undefined ? { metadata: { ...opts.metadata } } : {}),
    ...(resolveCancelled !== undefined ? { resolveCancelled } : {}),
  };
}

/**
 * Projects an ordered internal promptQueue into `QueuedTurnSummary[]` with `position: 0..n-1`.
 */
export function summarizeTurnQueue(queue: readonly QueuedTurnRecord[]): QueuedTurnSummary[] {
  return queue.map((item, position) => ({
    turnId: item.turnId,
    ...(item.requestId !== undefined ? { requestId: item.requestId } : {}),
    queuedAt: item.queuedAt,
    promptPreview: item.promptPreview,
    position,
    mode: item.mode,
    ...(item.actor !== undefined ? { actor: item.actor } : {}),
  }));
}

/**
 * Removes a queued turn by `turnId`, invoking any cancel callback so callers never hang.
 */
export function cancelQueuedTurnInQueue(
  queue: QueuedTurnRecord[],
  turnId: string,
): QueuedTurnRecord | undefined {
  const idx = queue.findIndex((item) => item.turnId === turnId);
  if (idx < 0) return undefined;
  const [removed] = queue.splice(idx, 1);
  removed?.resolveCancelled?.();
  return removed;
}

/**
 * Flushes all queued entries on turn-cancel/dispose, invoking cancel callbacks cleanly.
 */
export function clearTurnQueueCleanly(queue: QueuedTurnRecord[]): QueuedTurnRecord[] {
  const dropped = queue.splice(0);
  for (const item of dropped) {
    item.resolveCancelled?.();
  }
  return dropped;
}

export interface DriverCreateSessionOpts {
  readonly sessionId: string;
  readonly cwd: string;
  readonly isolationMode: IsolationMode;
  readonly effectiveMode: PermissionMode;
  /**
   * Keeps `agy acp --sandbox` enabled unless explicitly set to `false`.
   * HostDaemon ONLY sets `sandbox: false` when `effectiveMode === 'turbo'`
   * AND remote `host-policy.json` explicitly sets `allowUnsandboxedTurbo: true` or `unrestrictedTurbo: true`.
   */
  readonly sandbox: boolean;
  /**
   * Full Unrestricted Turbo opt-in (default `false`).
   * HostDaemon ONLY sets `unrestrictedTurbo: true` alongside `sandbox: false` when
   * `effectiveMode === 'turbo'` AND remote `host-policy.json` sets `unrestrictedTurbo: true`.
   */
  readonly unrestrictedTurbo?: boolean | undefined;
  readonly agentName?: string | undefined;
  readonly model?: string | undefined;
  readonly driverProfile?: string | undefined;
  readonly skillId?: string | undefined;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
  readonly forkFromDriverSessionId?: string | undefined;
  readonly additionalDirs?: readonly string[] | undefined;
  readonly env?: Readonly<Record<string, string>> | undefined;
}

export interface DriverCreateSessionResult {
  readonly driverSessionId: string;
  readonly supportedModes: readonly string[];
  readonly supportsSteer: boolean;
  readonly supportsFork: boolean;
  readonly supportsModelSwitch?: boolean | undefined;
  readonly supportsModeSwitch?: boolean | undefined;
  readonly workerPid?: number | undefined;
}

export interface DriverResumeSessionOpts {
  readonly cwd: string;
  readonly sandbox?: boolean | undefined;
  readonly unrestrictedTurbo?: boolean | undefined;
}

export interface DriverSendPromptOpts {
  readonly driverSessionId: string;
  readonly turnId: string;
  readonly prompt: string;
  readonly steer?: boolean | undefined;
  readonly requestId?: string | undefined;
  readonly mode?: 'queue' | 'steer' | undefined;
  readonly actor?: ApprovalActor | 'mcp_agent' | 'swarm_worker' | undefined;
  readonly attachments?: readonly DriverPromptAttachment[] | undefined;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
}

export interface DriverSendPromptResult {
  readonly status: 'sent' | 'queued';
  readonly turnId: string;
  readonly queuedCount: number;
  readonly cancelled?: boolean | undefined;
}

export interface DriverPermissionOption {
  readonly optionId: string;
  readonly label: string;
  readonly kind: 'allow_once' | 'reject_once' | 'custom_answer';
}

export interface DriverPermissionPrompt {
  readonly promptId: string;
  readonly driverSessionId: string;
  readonly turnId: string;
  readonly kind: 'tool_permission' | 'elicitation';
  readonly sourceAgent: 'primary' | 'subagent';
  readonly toolName: string;
  readonly toolSummary: string;
  readonly argumentsPreview: string;
  readonly commandLine?: string | undefined;
  readonly affectedPaths?: readonly string[] | undefined;
  readonly options: readonly DriverPermissionOption[];
}

export interface DriverPermissionResponse {
  readonly outcome: 'allow' | 'deny' | 'cancelled';
  readonly optionId?: string | undefined;
  readonly answerText?: string | undefined;
  readonly reason?: string | undefined;
}

export type DriverEvent =
  | {
      readonly type: 'turn.started';
      readonly driverSessionId: string;
      readonly turnId: string;
      readonly timestamp: string;
    }
  | {
      readonly type: 'turn.delta';
      readonly driverSessionId: string;
      readonly turnId: string;
      readonly text: string;
      readonly channel?: 'thought' | 'message' | undefined;
      readonly timestamp: string;
    }
  | {
      readonly type: 'turn.tool_call';
      readonly driverSessionId: string;
      readonly turnId: string;
      readonly toolCallId: string;
      readonly toolName: string;
      readonly status: 'started' | 'in_progress' | 'completed' | 'failed';
      readonly sourceAgent?: 'primary' | 'subagent' | undefined;
      readonly subagentId?: string | undefined;
      readonly summary?: string | undefined;
      readonly affectedPaths?: readonly string[] | undefined;
      readonly timestamp: string;
    }
  | {
      readonly type: 'turn.diff';
      readonly driverSessionId: string;
      readonly turnId: string;
      readonly path: string;
      readonly diff: string;
      readonly timestamp: string;
    }
  | {
      readonly type: 'turn.completed';
      readonly driverSessionId: string;
      readonly turnId: string;
      readonly text: string;
      readonly stopReason?: string | undefined;
      readonly modifiedFiles: readonly string[];
      readonly timestamp: string;
    }
  | {
      readonly type: 'turn.failed';
      readonly driverSessionId: string;
      readonly turnId: string;
      readonly error: string;
      readonly timestamp: string;
    }
  | {
      readonly type: 'turn.cancelled';
      readonly driverSessionId: string;
      readonly turnId: string;
      readonly reason?: string | undefined;
      readonly timestamp: string;
    }
  | {
      readonly type: 'session.exited';
      readonly driverSessionId: string;
      readonly code: number | null;
      readonly signal: NodeJS.Signals | null;
      readonly timestamp: string;
    };

export interface DriverHealth {
  readonly ok: boolean;
  readonly version: string;
  readonly capabilities: readonly DriverCapability[];
  readonly profiles?: readonly HostDriverProfileDescriptor[] | undefined;
  readonly details?: string | undefined;
}

export interface HostDriver {
  readonly kind: DriverKind;
  start(): Promise<void>;
  stop(): Promise<void>;
  healthCheck(): Promise<DriverHealth>;
  getDescriptor(): DriverDescriptor;
  createSession(opts: DriverCreateSessionOpts): Promise<DriverCreateSessionResult>;
  resumeSession(
    driverSessionId: string,
    opts: DriverResumeSessionOpts,
  ): Promise<DriverCreateSessionResult>;
  sendPrompt(opts: DriverSendPromptOpts): Promise<DriverSendPromptResult>;
  cancelTurn(driverSessionId: string, reason?: string): Promise<void>;
  disposeSession(driverSessionId: string): Promise<void>;
  respondPermission(promptId: string, response: DriverPermissionResponse): Promise<void>;
  getTurnQueue?(driverSessionId: string): QueuedTurnSummary[];
  cancelQueuedTurn?(
    driverSessionId: string,
    turnId: string,
  ): Promise<{ cancelled: boolean }>;
  updateControl?(
    driverSessionId: string,
    patch: DriverControlPatch,
  ): Promise<DriverUpdateControlResult>;
  onEvent(handler: (event: DriverEvent) => void): () => void;
  onPermissionRequest(handler: (prompt: DriverPermissionPrompt) => void): () => void;
}
