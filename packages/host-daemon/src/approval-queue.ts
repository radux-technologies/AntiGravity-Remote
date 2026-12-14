import { randomUUID } from 'node:crypto';
import type { DriverPermissionResponse } from '@ag-remote/drivers';
import type {
  ApprovalDecision,
  ApprovalOption,
  ApprovalRequest,
} from '@ag-remote/protocol';

export interface EnqueueApprovalInput {
  readonly approvalId?: string | undefined;
  readonly hostId: string;
  readonly sessionId: string;
  readonly turnId: string;
  readonly kind: 'tool_permission' | 'elicitation';
  readonly sourceAgent: 'primary' | 'subagent';
  readonly toolName?: string | undefined;
  readonly toolSummary: string;
  readonly argumentsPreview: string;
  readonly affectedPaths?: readonly string[] | undefined;
  readonly reasonForEscalation: ApprovalRequest['reasonForEscalation'];
  readonly options: readonly ApprovalOption[];
  readonly timeoutSec: number;
  readonly onDecision: (response: DriverPermissionResponse) => Promise<void> | void;
}

interface PendingApprovalRecord {
  request: ApprovalRequest;
  readonly timer: NodeJS.Timeout;
  readonly onDecision: (response: DriverPermissionResponse) => Promise<void> | void;
}

export interface ApprovalQueueCallbacks {
  readonly onResolved?: ((request: ApprovalRequest) => void) | undefined;
}

export class ApprovalQueue {
  readonly #pending = new Map<string, PendingApprovalRecord>();
  readonly #history = new Map<string, ApprovalRequest>();
  readonly #onResolved: ((request: ApprovalRequest) => void) | undefined;

  constructor(callbacks: ApprovalQueueCallbacks = {}) {
    this.#onResolved = callbacks.onResolved;
  }

  enqueue(input: EnqueueApprovalInput): ApprovalRequest {
    const approvalId = input.approvalId ?? randomUUID();
    const nowMs = Date.now();
    const timeoutMs = Math.max(1000, input.timeoutSec * 1000);

    const request: ApprovalRequest = {
      approvalId,
      hostId: input.hostId,
      sessionId: input.sessionId,
      turnId: input.turnId,
      kind: input.kind,
      sourceAgent: input.sourceAgent,
      ...(input.toolName !== undefined ? { toolName: input.toolName } : {}),
      toolSummary: input.toolSummary,
      argumentsPreview: input.argumentsPreview,
      ...(input.affectedPaths !== undefined ? { affectedPaths: [...input.affectedPaths] } : {}),
      reasonForEscalation: input.reasonForEscalation,
      options: [...input.options],
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + timeoutMs).toISOString(),
      status: 'pending',
    };

    const timer = setTimeout(() => {
      void this.#expire(approvalId);
    }, timeoutMs);
    timer.unref();

    this.#pending.set(approvalId, {
      request,
      timer,
      onDecision: input.onDecision,
    });

    return request;
  }

  async resolve(
    decision: ApprovalDecision,
    verifyDecision: (d: ApprovalDecision) => void,
  ): Promise<{ resolved: boolean; approvalId: string; status: ApprovalRequest['status'] }> {
    // Always verify human actor & Ed25519 signature BEFORE inspecting queue state
    verifyDecision(decision);

    const entry = this.#pending.get(decision.approvalId);
    if (!entry) {
      const prior = this.#history.get(decision.approvalId);
      if (prior) {
        return {
          resolved: false,
          approvalId: decision.approvalId,
          status: prior.status,
        };
      }
      throw new Error(`Unknown approvalId "${decision.approvalId}".`);
    }

    if (entry.request.sessionId !== decision.sessionId) {
      throw new Error(
        `ApprovalDecision sessionId "${decision.sessionId}" does not match pending approval session "${entry.request.sessionId}".`,
      );
    }

    clearTimeout(entry.timer);
    this.#pending.delete(decision.approvalId);

    const nextStatus: ApprovalRequest['status'] =
      decision.decision === 'approve' ? 'approved' : 'denied';
    const resolvedRequest: ApprovalRequest = {
      ...entry.request,
      status: nextStatus,
      resolvedBy: {
        actor: decision.actor,
        signature: decision.signature,
        resolvedAt: new Date().toISOString(),
      },
    };
    this.#recordHistory(resolvedRequest);

    await entry.onDecision({
      outcome: decision.decision === 'approve' ? 'allow' : 'deny',
      ...(decision.optionId !== undefined ? { optionId: decision.optionId } : {}),
      ...(decision.answerText !== undefined ? { answerText: decision.answerText } : {}),
      ...(decision.reason !== undefined ? { reason: decision.reason } : {}),
    });

    this.#onResolved?.(resolvedRequest);
    return {
      resolved: true,
      approvalId: decision.approvalId,
      status: nextStatus,
    };
  }

  /**
   * Resolves ONLY a pending agent `elicitation` prompt (e.g., Inbound A2A `input-required`
   * follow-up answer). Strictly refuses `tool_permission` approvals fail-closed so external
   * callers can NEVER bypass operator tool permission enforcement.
   */
  async resolveElicitation(
    approvalId: string,
    sessionId: string,
    answerText: string,
  ): Promise<{ resolved: boolean; approvalId: string; status: ApprovalRequest['status'] }> {
    const entry = this.#pending.get(approvalId);
    if (!entry) {
      const prior = this.#history.get(approvalId);
      if (prior) {
        return { resolved: false, approvalId, status: prior.status };
      }
      throw new Error(`Unknown elicitation approvalId "${approvalId}".`);
    }

    if (entry.request.sessionId !== sessionId) {
      throw new Error(
        `Elicitation sessionId "${sessionId}" does not match pending approval session "${entry.request.sessionId}".`,
      );
    }

    if (entry.request.kind !== 'elicitation') {
      throw new Error(
        `FORBIDDEN: approval "${approvalId}" has kind "${entry.request.kind}"; only agent elicitations can be answered via A2A input-required.`,
      );
    }

    clearTimeout(entry.timer);
    this.#pending.delete(approvalId);

    const resolvedRequest: ApprovalRequest = {
      ...entry.request,
      status: 'approved',
      resolvedBy: {
        actor: 'a2a_elicitation',
        resolvedAt: new Date().toISOString(),
      },
    };
    this.#recordHistory(resolvedRequest);

    await entry.onDecision({
      outcome: 'allow',
      answerText,
    });

    this.#onResolved?.(resolvedRequest);
    return {
      resolved: true,
      approvalId,
      status: 'approved',
    };
  }

  async cancelForSession(sessionId: string, reason = 'Session cancelled or disposed'): Promise<number> {
    let count = 0;
    const toCancel: PendingApprovalRecord[] = [];
    for (const [id, entry] of this.#pending.entries()) {
      if (entry.request.sessionId === sessionId) {
        clearTimeout(entry.timer);
        this.#pending.delete(id);
        toCancel.push(entry);
      }
    }

    for (const entry of toCancel) {
      const cancelledReq: ApprovalRequest = {
        ...entry.request,
        status: 'cancelled',
        resolvedBy: {
          actor: 'policy_timeout',
          resolvedAt: new Date().toISOString(),
        },
      };
      this.#recordHistory(cancelledReq);
      try {
        await entry.onDecision({ outcome: 'cancelled', reason });
      } catch {
        // best-effort cancel notification to driver
      }
      this.#onResolved?.(cancelledReq);
      count += 1;
    }

    return count;
  }

  listPending(sessionId?: string): ApprovalRequest[] {
    const out: ApprovalRequest[] = [];
    for (const entry of this.#pending.values()) {
      if (!sessionId || entry.request.sessionId === sessionId) {
        out.push(entry.request);
      }
    }
    return out;
  }

  get(approvalId: string): ApprovalRequest | undefined {
    return this.#pending.get(approvalId)?.request ?? this.#history.get(approvalId);
  }

  dispose(): void {
    for (const entry of this.#pending.values()) {
      clearTimeout(entry.timer);
    }
    this.#pending.clear();
  }

  async #expire(approvalId: string): Promise<void> {
    const entry = this.#pending.get(approvalId);
    if (!entry) return;
    this.#pending.delete(approvalId);

    const expiredReq: ApprovalRequest = {
      ...entry.request,
      status: 'expired',
      resolvedBy: {
        actor: 'policy_timeout',
        resolvedAt: new Date().toISOString(),
      },
    };
    this.#recordHistory(expiredReq);

    try {
      await entry.onDecision({
        outcome: 'deny',
        reason: 'Approval request expired (policy_timeout).',
      });
    } catch {
      // ignore driver error if process exited
    }

    this.#onResolved?.(expiredReq);
  }

  #recordHistory(req: ApprovalRequest): void {
    this.#history.set(req.approvalId, req);
    while (this.#history.size > 1024) {
      const oldest = this.#history.keys().next().value;
      if (oldest === undefined) break;
      this.#history.delete(oldest);
    }
  }
}
