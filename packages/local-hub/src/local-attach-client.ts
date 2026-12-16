import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { createConnection, type Socket } from 'node:net';
import { join } from 'node:path';
import {
  deriveIpcEndpointPath,
  encodeNdjsonLine,
  HubEndpointDescriptorSchema,
  isProcessAlive,
  NdjsonFramer,
  type EventEnvelope,
  type RemoteRpcMethods,
} from '@ag-remote/protocol';

interface PendingRpc {
  readonly timer: NodeJS.Timeout;
  readonly resolve: (val: unknown) => void;
  readonly reject: (err: Error) => void;
}

export class LocalHostAttachClient {
  readonly #configDir: string;
  readonly #onEvent: (ev: EventEnvelope) => void;
  readonly #onGap?: (() => void) | undefined;
  readonly #defaultTimeoutMs: number;

  #socket: Socket | null = null;
  #connected = false;
  #hostId: string | undefined;
  #lastEventSeq = 0;
  #connectPromise: Promise<boolean> | null = null;
  #pending = new Map<string, PendingRpc>();
  #closed = false;

  constructor(
    configDir: string,
    onEvent: (ev: EventEnvelope) => void,
    opts?: {
      readonly onGap?: (() => void) | undefined;
      readonly timeoutMs?: number | undefined;
    },
  ) {
    this.#configDir = configDir;
    this.#onEvent = onEvent;
    this.#onGap = opts?.onGap;
    this.#defaultTimeoutMs = opts?.timeoutMs ?? 15_000;
  }

  isConnected(): boolean {
    return this.#connected && this.#socket !== null && !this.#socket.destroyed;
  }

  getHostId(): string | undefined {
    return this.#hostId;
  }

  async connect(): Promise<boolean> {
    if (this.#closed) return false;
    if (this.isConnected()) return true;
    if (this.#connectPromise) return this.#connectPromise;

    this.#connectPromise = this.#doConnect().finally(() => {
      this.#connectPromise = null;
    });
    return this.#connectPromise;
  }

  async #doConnect(): Promise<boolean> {
    const descPath = join(this.#configDir, 'host-endpoint.json');
    if (!existsSync(descPath)) return false;

    let rawJson: unknown;
    try {
      rawJson = JSON.parse(readFileSync(descPath, 'utf8'));
    } catch {
      return false;
    }

    const parsed = HubEndpointDescriptorSchema.safeParse(rawJson);
    if (!parsed.success) return false;
    const desc = parsed.data;
    if (!isProcessAlive(desc.pid)) return false;

    const endpoint = desc.pipeOrSocket || deriveIpcEndpointPath('host', { configDir: this.#configDir });

    return new Promise<boolean>((resolvePromise) => {
      let settled = false;
      let authenticated = false;
      const framer = new NdjsonFramer();
      const socket = createConnection(endpoint);
      const helloId = randomUUID();
      const subId = randomUUID();

      const cleanupPending = (reason: string) => {
        for (const [id, entry] of this.#pending.entries()) {
          clearTimeout(entry.timer);
          this.#pending.delete(id);
          entry.reject(new Error(reason));
        }
      };

      const finishFail = () => {
        if (settled) return;
        settled = true;
        clearTimeout(handshakeTimer);
        this.#connected = false;
        if (this.#socket === socket) this.#socket = null;
        try {
          socket.destroy();
        } catch {
          // ignore cleanup
        }
        resolvePromise(false);
      };

      const handshakeTimer = setTimeout(finishFail, Math.min(5_000, this.#defaultTimeoutMs));
      handshakeTimer.unref();

      socket.on('error', () => {
        this.#connected = false;
        if (this.#socket === socket) this.#socket = null;
        if (!settled) {
          finishFail();
        } else {
          cleanupPending('Local Host attach socket error.');
        }
      });

      socket.on('close', () => {
        this.#connected = false;
        if (this.#socket === socket) this.#socket = null;
        if (!settled) {
          finishFail();
        } else {
          cleanupPending('Local Host attach socket closed.');
        }
      });

      socket.on('connect', () => {
        socket.write(
          encodeNdjsonLine({
            jsonrpc: '2.0',
            id: helloId,
            method: 'attach/hello',
            params: { bootToken: desc.bootToken },
          }),
        );
      });

      socket.on('data', (chunk) => {
        let frames: unknown[];
        try {
          frames = framer.push(chunk);
        } catch {
          finishFail();
          return;
        }

        for (const raw of frames) {
          if (!raw || typeof raw !== 'object') continue;
          const msg = raw as Record<string, unknown>;
          const id = typeof msg['id'] === 'string' ? msg['id'] : undefined;
          const method = typeof msg['method'] === 'string' ? msg['method'] : undefined;

          if (!authenticated) {
            if (id !== helloId) continue;
            if (msg['error']) {
              finishFail();
              return;
            }
            const resObj = (msg['result'] ?? {}) as { hostId?: string };
            this.#hostId = typeof resObj.hostId === 'string' ? resObj.hostId : desc.hostId;
            authenticated = true;
            this.#socket = socket;
            socket.write(
              encodeNdjsonLine({
                jsonrpc: '2.0',
                id: subId,
                method: 'events/subscribe',
                params: { afterEventSeq: this.#lastEventSeq },
              }),
            );
            continue;
          }

          if (!settled && id === subId) {
            settled = true;
            clearTimeout(handshakeTimer);
            this.#connected = true;
            resolvePromise(true);
            continue;
          }

          if (method === 'events/push' && msg['params'] && typeof msg['params'] === 'object') {
            const ev = msg['params'] as EventEnvelope;
            if (typeof ev.eventSeq === 'number' && ev.eventSeq > this.#lastEventSeq) {
              this.#lastEventSeq = ev.eventSeq;
            }
            try {
              this.#onEvent(ev);
            } catch {
              // Isolate event subscriber errors from socket reader
            }
            continue;
          }

          if (method === 'events/gap') {
            try {
              this.#onGap?.();
            } catch {
              // ignore
            }
            continue;
          }

          if (id && this.#pending.has(id)) {
            const pending = this.#pending.get(id)!;
            this.#pending.delete(id);
            clearTimeout(pending.timer);
            const errObj = msg['error'] as { code?: unknown; message?: unknown } | undefined;
            if (errObj) {
              const err = new Error(
                typeof errObj.message === 'string'
                  ? errObj.message
                  : `Local Host attach RPC failed.`,
              );
              if (errObj.code !== undefined) {
                (err as { code?: unknown }).code = errObj.code;
              }
              pending.reject(err);
            } else {
              pending.resolve(msg['result']);
            }
          }
        }
      });
    });
  }

  async invoke<M extends keyof RemoteRpcMethods>(
    method: M,
    params: RemoteRpcMethods[M]['params'],
    timeoutMs: number = this.#defaultTimeoutMs,
  ): Promise<RemoteRpcMethods[M]['result']> {
    const ok = await this.connect();
    if (!ok || !this.#socket || this.#socket.destroyed) {
      const err = new Error('Local Host Daemon attach pipe is not available.');
      (err as { code?: string }).code = 'LOCAL_HOST_UNAVAILABLE';
      throw err;
    }

    const reqId = randomUUID();
    return new Promise<RemoteRpcMethods[M]['result']>((resolvePromise, rejectPromise) => {
      const timer = setTimeout(() => {
        if (this.#pending.delete(reqId)) {
          rejectPromise(new Error(`Local Host attach RPC "${String(method)}" timed out.`));
        }
      }, timeoutMs);
      timer.unref();

      this.#pending.set(reqId, {
        timer,
        resolve: resolvePromise as (val: unknown) => void,
        reject: rejectPromise,
      });

      this.#socket!.write(
        encodeNdjsonLine({
          jsonrpc: '2.0',
          id: reqId,
          method,
          params,
        }),
      );
    });
  }

  close(): void {
    this.#closed = true;
    this.#connected = false;
    for (const [id, entry] of this.#pending.entries()) {
      clearTimeout(entry.timer);
      this.#pending.delete(id);
      entry.reject(new Error('Local Host attach client closed.'));
    }
    if (this.#socket) {
      try {
        this.#socket.end();
        this.#socket.destroy();
      } catch {
        // ignore
      }
      this.#socket = null;
    }
  }
}
