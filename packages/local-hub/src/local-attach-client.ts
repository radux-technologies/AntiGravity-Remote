import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { createConnection, type Socket } from 'node:net';
import { join } from 'node:path';
import { UnsupportedOperationError } from '@a2a-js/sdk/errors';
import {
  deriveIpcEndpointPath,
  encodeNdjsonLine,
  HubEndpointDescriptorSchema,
  isProcessAlive,
  NdjsonFramer,
  type A2aProtocolBinding,
  type EventEnvelope,
  type RemoteRpcMethods,
} from '@ag-remote/protocol';
import {
  A2aFleetClient,
  RelayJsonRpcA2aTransport,
  RemoteRpcError,
  isA2aUnsupportedError,
  isAgentCardVerificationError,
  toRemoteRpcError,
  type RelayA2aChannel,
  type RelayA2aRequestOptions,
} from '@ag-remote/transport';

interface PendingRpc {
  readonly timer: NodeJS.Timeout;
  readonly resolve: (val: unknown) => void;
  readonly reject: (err: Error) => void;
  readonly cleanupAbort?: (() => void) | undefined;
}

export class LocalHostAttachClient implements RelayA2aChannel {
  readonly #configDir: string;
  readonly #onEvent: (ev: EventEnvelope) => void;
  readonly #onGap?: (() => void) | undefined;
  readonly #defaultTimeoutMs: number;
  readonly #expectedPublicKeyPem?: string | undefined;
  readonly #probeA2aOnConnect: boolean;

  #socket: Socket | null = null;
  #connected = false;
  #hostId: string | undefined;
  #lastEventSeq = 0;
  #connectPromise: Promise<boolean> | null = null;
  #pending = new Map<string, PendingRpc>();
  #closed = false;
  #useA2a = false;
  #a2aClient: A2aFleetClient | null = null;
  #agentCardJson: Record<string, unknown> | undefined = undefined;
  #activeA2aBinding: A2aProtocolBinding | undefined = undefined;

  constructor(
    configDir: string,
    onEvent: (ev: EventEnvelope) => void,
    opts?: {
      readonly onGap?: (() => void) | undefined;
      readonly timeoutMs?: number | undefined;
      readonly expectedPublicKeyPem?: string | undefined;
      readonly probeA2aOnConnect?: boolean | undefined;
    },
  ) {
    this.#configDir = configDir;
    this.#onEvent = onEvent;
    this.#onGap = opts?.onGap;
    this.#defaultTimeoutMs = opts?.timeoutMs ?? 15_000;
    this.#expectedPublicKeyPem = opts?.expectedPublicKeyPem;
    this.#probeA2aOnConnect = opts?.probeA2aOnConnect ?? true;
  }

  isConnected(): boolean {
    return this.#connected && this.#socket !== null && !this.#socket.destroyed;
  }

  getHostId(): string | undefined {
    return this.#hostId;
  }

  isUsingA2a(): boolean {
    return this.#useA2a;
  }

  getVerifiedAgentCard(): Record<string, unknown> | undefined {
    return this.#agentCardJson;
  }

  getActiveA2aBinding(): A2aProtocolBinding | undefined {
    return this.#activeA2aBinding;
  }

  #resetA2aState(): void {
    this.#useA2a = false;
    this.#a2aClient = null;
    this.#agentCardJson = undefined;
    this.#activeA2aBinding = undefined;
  }

  async connect(): Promise<boolean> {
    if (this.#closed) return false;
    if (this.isConnected()) return true;
    if (this.#connectPromise) return this.#connectPromise;

    this.#connectPromise = (async () => {
      const ok = await this.#doConnect();
      if (!ok) return false;
      if (this.#probeA2aOnConnect) {
        const probeOk = await this.#probeA2aAfterConnect();
        if (!probeOk) {
          this.close();
          this.#closed = false;
          return false;
        }
      }
      return true;
    })().finally(() => {
      this.#connectPromise = null;
    });
    return this.#connectPromise;
  }

  #createA2aClient(): A2aFleetClient {
    const channel: RelayA2aChannel = {
      sendA2aRequest: <T = unknown>(
        method: string,
        params: Record<string, unknown>,
        opts: RelayA2aRequestOptions = {},
      ) => this.#sendRawRpc<T>(method, params, opts),
      streamA2aRequest: (
        method: string,
        params: Record<string, unknown>,
        opts: RelayA2aRequestOptions = {},
      ) => this.streamA2aRequest(method, params, opts),
    };
    const relayTransport = new RelayJsonRpcA2aTransport(channel);
    return new A2aFleetClient({
      targetHostId: this.#hostId ?? '',
      ...(this.#expectedPublicKeyPem ? { expectedPublicKeyPem: this.#expectedPublicKeyPem } : {}),
      relayTransport,
    });
  }

  async #probeA2aAfterConnect(): Promise<boolean> {
    if (!this.isConnected()) return false;
    const client = this.#createA2aClient();
    const probeTimeoutMs = Math.min(this.#defaultTimeoutMs, 1_500);
    try {
      const res = await client.connectAndVerifyCard({
        ...(this.#expectedPublicKeyPem ? { expectedPublicKeyPem: this.#expectedPublicKeyPem } : {}),
        ...(this.#hostId ? { expectedHostId: this.#hostId } : {}),
        timeoutMs: probeTimeoutMs,
        skipSameOriginCheck: true,
      });
      this.#a2aClient = client;
      this.#useA2a = true;
      this.#agentCardJson = res.agentCardJson;
      this.#activeA2aBinding = 'JSONRPC';
      return true;
    } catch (err) {
      this.#resetA2aState();
      if (isAgentCardVerificationError(err)) {
        return false;
      }
      // Phase 1 fallback: older v5.1.0 local daemon does not implement GetExtendedAgentCard over attach IPC.
      return this.isConnected();
    }
  }

  async refreshAgentCard(timeoutMs: number = this.#defaultTimeoutMs): Promise<{
    readonly agentCardJson: Record<string, unknown> | undefined;
    readonly binding: A2aProtocolBinding | undefined;
  }> {
    const ok = await this.connect();
    if (!ok) {
      return { agentCardJson: undefined, binding: undefined };
    }
    const client = this.#a2aClient ?? this.#createA2aClient();
    try {
      const res = await client.connectAndVerifyCard({
        ...(this.#expectedPublicKeyPem ? { expectedPublicKeyPem: this.#expectedPublicKeyPem } : {}),
        ...(this.#hostId ? { expectedHostId: this.#hostId } : {}),
        timeoutMs,
        skipSameOriginCheck: true,
      });
      this.#a2aClient = client;
      this.#useA2a = true;
      this.#agentCardJson = res.agentCardJson;
      this.#activeA2aBinding = 'JSONRPC';
      return { agentCardJson: res.agentCardJson, binding: 'JSONRPC' };
    } catch (err) {
      if (isA2aUnsupportedError(err)) {
        this.#resetA2aState();
        return { agentCardJson: undefined, binding: undefined };
      }
      throw err;
    }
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
        this.#resetA2aState();
        for (const [id, entry] of this.#pending.entries()) {
          clearTimeout(entry.timer);
          entry.cleanupAbort?.();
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
            pending.cleanupAbort?.();
            const errObj = msg['error'] as { code?: unknown; message?: unknown } | undefined;
            if (errObj) {
              const errMsg =
                typeof errObj.message === 'string'
                  ? errObj.message
                  : `Local Host attach RPC failed.`;
              const err =
                typeof errObj.code === 'number'
                  ? new RemoteRpcError(errMsg, errObj.code)
                  : new Error(errMsg);
              if (errObj.code !== undefined && typeof errObj.code !== 'number') {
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

  #sendRawRpc<TResult = unknown>(
    method: string,
    params: Record<string, unknown>,
    opts: RelayA2aRequestOptions = {},
  ): Promise<TResult> {
    if (!this.#socket || this.#socket.destroyed) {
      const err = new Error('Local Host Daemon attach pipe is not available.');
      (err as { code?: string }).code = 'LOCAL_HOST_UNAVAILABLE';
      return Promise.reject(err);
    }
    if (opts.signal?.aborted) {
      const reason = opts.signal.reason;
      return Promise.reject(
        reason instanceof Error
          ? reason
          : new DOMException(`Local Host attach RPC "${method}" aborted.`, 'AbortError'),
      );
    }

    const reqId = opts.requestId || randomUUID();
    const timeoutMs = opts.timeoutMs ?? this.#defaultTimeoutMs;
    return new Promise<TResult>((resolvePromise, rejectPromise) => {
      let cleanupAbort: (() => void) | undefined;
      const timer = setTimeout(() => {
        if (this.#pending.delete(reqId)) {
          cleanupAbort?.();
          rejectPromise(new Error(`Local Host attach RPC "${method}" timed out.`));
        }
      }, timeoutMs);
      timer.unref();

      if (opts.signal) {
        const onAbort = () => {
          if (this.#pending.delete(reqId)) {
            clearTimeout(timer);
            const reason = opts.signal?.reason;
            rejectPromise(
              reason instanceof Error
                ? reason
                : new DOMException(`Local Host attach RPC "${method}" aborted.`, 'AbortError'),
            );
          }
        };
        opts.signal.addEventListener('abort', onAbort, { once: true });
        cleanupAbort = () => opts.signal?.removeEventListener('abort', onAbort);
      }

      this.#pending.set(reqId, {
        timer,
        resolve: resolvePromise as (val: unknown) => void,
        reject: rejectPromise,
        cleanupAbort,
      });

      this.#socket!.write(
        encodeNdjsonLine({
          jsonrpc: '2.0',
          id: reqId,
          method,
          params,
          ...(opts.headers !== undefined ? { headers: opts.headers } : {}),
          ...(opts.lease !== undefined ? { lease: opts.lease } : {}),
        }),
      );
    });
  }

  async sendA2aRequest<TResult = unknown>(
    method: string,
    params: Record<string, unknown>,
    opts: RelayA2aRequestOptions = {},
  ): Promise<TResult> {
    const ok = await this.connect();
    if (!ok || !this.#socket || this.#socket.destroyed) {
      const err = new Error('Local Host Daemon attach pipe is not available.');
      (err as { code?: string }).code = 'LOCAL_HOST_UNAVAILABLE';
      throw err;
    }
    return this.#sendRawRpc<TResult>(method, params, opts);
  }

  async *streamA2aRequest(
    _method: string,
    _params: Record<string, unknown>,
    _opts: RelayA2aRequestOptions = {},
  ): AsyncGenerator<unknown, void, undefined> {
    throw new UnsupportedOperationError(
      'Streaming A2A JSON-RPC is not supported over the local host attach pipe; use events/push.',
    );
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

    const paramsRecord = (params ?? {}) as Record<string, unknown>;
    if (this.#useA2a && this.#a2aClient) {
      try {
        const result = (await this.#a2aClient.invokeLegacyMapped(String(method), paramsRecord, {
          timeoutMs,
        })) as RemoteRpcMethods[M]['result'];
        if (method === 'host/card' && this.#a2aClient.verifiedAgentCardJson) {
          this.#agentCardJson = this.#a2aClient.verifiedAgentCardJson;
          this.#activeA2aBinding = 'JSONRPC';
        }
        return result;
      } catch (err) {
        if (isA2aUnsupportedError(err)) {
          return this.#sendRawRpc<RemoteRpcMethods[M]['result']>(String(method), paramsRecord, {
            timeoutMs,
          });
        }
        if (isAgentCardVerificationError(err)) {
          throw err;
        }
        const rpcErr = toRemoteRpcError(err);
        if (rpcErr) throw rpcErr;
        throw err;
      }
    }

    return this.#sendRawRpc<RemoteRpcMethods[M]['result']>(String(method), paramsRecord, {
      timeoutMs,
    });
  }

  close(): void {
    this.#closed = true;
    this.#connected = false;
    this.#resetA2aState();
    for (const [id, entry] of this.#pending.entries()) {
      clearTimeout(entry.timer);
      entry.cleanupAbort?.();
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
