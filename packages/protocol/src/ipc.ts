import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, unlinkSync } from 'node:fs';
import { createConnection, createServer, type Server, type Socket } from 'node:net';
import { homedir, tmpdir, userInfo } from 'node:os';
import { dirname, join } from 'node:path';
import {
  ensureOwnerOnlyDir,
  hardenOwnerOnlyAcl,
  sha256Hex,
  timingSafeEqualStrings,
} from './crypto.js';
import { encodeNdjsonLine, NdjsonFramer } from './framing.js';
import type { LocalIpcClientKind } from './types.js';

const POSIX_SUN_PATH_SAFE_BYTES = 100; // macOS sun_path max is 104 bytes

export interface DeriveIpcPathOptions {
  readonly userSeed?: string | undefined;
  readonly configDir?: string | undefined;
  readonly platform?: NodeJS.Platform | undefined;
  readonly runtimeDir?: string | undefined;
  readonly tmpDir?: string | undefined;
}

export function deriveDefaultUserSeed(): string {
  try {
    const info = userInfo();
    const domain = process.env.USERDOMAIN?.trim() || '';
    return `${domain}\\${info.username}:${homedir()}`;
  } catch {
    return `${process.env.USERNAME || process.env.USER || 'user'}:${homedir()}`;
  }
}

/**
 * Derives the cross-OS local IPC endpoint path:
 * - Windows: `\\.\pipe\antigravity-remote-<kind>-<hash12>`
 * - POSIX: `<configDir>/run/<kind>.sock`, falling back to `<XDG_RUNTIME_DIR|tmpdir>/ag-remote-<hash12>/<kind>.sock`
 *   whenever the path approaches the 104-byte macOS `sun_path` ceiling.
 */
export function deriveIpcEndpointPath(
  kind: 'hub' | 'host',
  opts: DeriveIpcPathOptions = {},
): string {
  const platform = opts.platform ?? process.platform;
  const seed = opts.userSeed ?? `${deriveDefaultUserSeed()}:${opts.configDir ?? ''}`;
  const hash = sha256Hex(seed).slice(0, 12);

  if (platform === 'win32') {
    return `\\\\.\\pipe\\antigravity-remote-${kind}-${hash}`;
  }

  const configDir = opts.configDir ?? join(homedir(), '.gemini', 'config', 'antigravity-remote');
  const preferred = join(configDir, 'run', `${kind}.sock`);
  if (Buffer.byteLength(preferred, 'utf8') < POSIX_SUN_PATH_SAFE_BYTES) {
    return preferred;
  }

  const baseRuntime = opts.runtimeDir || process.env.XDG_RUNTIME_DIR || opts.tmpDir || tmpdir();
  return join(baseRuntime, `ag-remote-${hash}`, `${kind}.sock`);
}

/**
 * Derives a unique per-session IPC endpoint path for a single-swarm-scoped worker pipe.
 * Always embeds a session-unique hash in BOTH Windows named pipes AND POSIX socket filenames
 * so it NEVER collides with `host.sock` or concurrent swarm sessions on Linux/macOS.
 */
export function deriveSwarmWorkerIpcPath(
  sessionId: string,
  opts: DeriveIpcPathOptions = {},
): string {
  const platform = opts.platform ?? process.platform;
  const seed = `${opts.userSeed ?? deriveDefaultUserSeed()}:${opts.configDir ?? ''}:swarm:${sessionId}`;
  const hash = sha256Hex(seed).slice(0, 12);

  if (platform === 'win32') {
    return `\\\\.\\pipe\\antigravity-remote-swarm-${hash}`;
  }

  const configDir = opts.configDir ?? join(homedir(), '.gemini', 'config', 'antigravity-remote');
  const preferred = join(configDir, 'run', `swarm-${hash}.sock`);
  if (Buffer.byteLength(preferred, 'utf8') < POSIX_SUN_PATH_SAFE_BYTES) {
    return preferred;
  }

  const baseRuntime = opts.runtimeDir || process.env.XDG_RUNTIME_DIR || opts.tmpDir || tmpdir();
  return join(baseRuntime, `ag-sw-${hash}`, 's.sock');
}

export function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    // EPERM means the process exists even if we cannot signal it
    return code === 'EPERM';
  }
}

export function probeIpcEndpoint(endpointPath: string, timeoutMs = 1500): Promise<boolean> {
  return new Promise((resolvePromise) => {
    let settled = false;
    const done = (ok: boolean) => {
      if (settled) return;
      settled = true;
      resolvePromise(ok);
    };

    const socket = createConnection(endpointPath);
    const timer = setTimeout(() => {
      socket.destroy();
      done(false);
    }, timeoutMs);
    timer.unref();

    socket.once('connect', () => {
      clearTimeout(timer);
      socket.end();
      done(true);
    });
    socket.once('error', () => {
      clearTimeout(timer);
      done(false);
    });
  });
}

// ---------------------------------------------------------------------------
// Authenticated Local IPC Server & Client (NDJSON + Mandatory ipc/hello bootToken)
// ---------------------------------------------------------------------------

export interface LocalIpcClientContext {
  readonly socketId: string;
  readonly clientKind: LocalIpcClientKind;
  readonly clientPid: number;
  readonly clientVersion?: string | undefined;
  readonly pushNotification: (method: string, params: Record<string, unknown>) => boolean;
  readonly signal?: AbortSignal | undefined;
}

export interface LocalIpcHelloMetadata {
  readonly clientVersion?: string | undefined;
  readonly lsAddress?: string | undefined;
  readonly csrfToken?: string | undefined;
}

export interface LocalIpcRequestMessage {
  readonly jsonrpc: '2.0';
  readonly id: string;
  readonly method: string;
  readonly params?: Record<string, unknown> | undefined;
}

export interface LocalIpcNotificationMessage {
  readonly jsonrpc: '2.0';
  readonly method: string;
  readonly params: Record<string, unknown>;
}

export interface LocalIpcResponseMessage {
  readonly jsonrpc: '2.0';
  readonly id: string;
  readonly result?: unknown;
  readonly error?: { readonly code: number; readonly message: string; readonly data?: unknown } | undefined;
}

export interface LocalIpcServerOptions {
  readonly endpointPath: string;
  readonly bootToken: string;
  readonly roleTokens?: Readonly<Partial<Record<LocalIpcClientKind, string>>> | undefined;
  readonly hubHostId: string;
  readonly hubVersion: string;
  readonly onRequest: (
    method: string,
    params: Record<string, unknown>,
    ctx: LocalIpcClientContext,
  ) => Promise<unknown> | unknown;
  readonly onHello?: ((ctx: LocalIpcClientContext, meta: LocalIpcHelloMetadata) => void) | undefined;
  readonly onSocketClosed?: ((socketId: string) => void) | undefined;
  readonly onError?: ((err: Error) => void) | undefined;
}

export interface LocalIpcServerHandle {
  readonly endpointPath: string;
  readonly server: Server;
  close(): Promise<void>;
}

const VALID_CLIENT_KINDS = new Set<LocalIpcClientKind>([
  'mcp_agent',
  'mcp_app_ui',
  'sidecar_ui',
  'human_cli',
]);

export async function createLocalIpcServer(
  opts: LocalIpcServerOptions,
): Promise<LocalIpcServerHandle> {
  if (!opts.bootToken || opts.bootToken.length < 16) {
    throw new Error('Local IPC server requires a bootToken of at least 16 characters.');
  }

  const isPipe = opts.endpointPath.startsWith('\\\\.\\pipe\\');
  if (!isPipe) {
    const parent = dirname(opts.endpointPath);
    if (!existsSync(parent)) {
      mkdirSync(parent, { recursive: true, mode: 0o700 });
    }
    ensureOwnerOnlyDir(parent);
    if (existsSync(opts.endpointPath)) {
      const alive = await probeIpcEndpoint(opts.endpointPath, 500);
      if (alive) {
        throw new Error(`IPC endpoint is already active: ${opts.endpointPath}`);
      }
      unlinkSync(opts.endpointPath);
    }
  }

  const MAX_IPC_CONNECTIONS = 64;
  const activeSockets = new Set<Socket>();

  const server = createServer((socket) => {
    if (activeSockets.size >= MAX_IPC_CONNECTIONS) {
      socket.destroy();
      return;
    }
    activeSockets.add(socket);
    const authTimer = setTimeout(() => {
      if (!authedCtx && !socket.destroyed) {
        socket.destroy();
      }
    }, 5_000);
    authTimer.unref();
    socket.once('close', () => clearTimeout(authTimer));
    const socketId = randomUUID();
    const framer = new NdjsonFramer();
    const disconnectController = new AbortController();
    let authedCtx: LocalIpcClientContext | null = null;
    let closedNotified = false;

    const sendResponse = (resp: LocalIpcResponseMessage) => {
      if (socket.destroyed || !socket.writable) return;
      // Encode BEFORE socket.write try/catch so oversized/unserializable payloads propagate
      // to the RPC .catch() handler (returning a bounded JSON-RPC error) instead of tearing down
      // an otherwise healthy IPC connection.
      const line = encodeNdjsonLine(resp);
      try {
        socket.write(line);
      } catch {
        if (!socket.destroyed) socket.destroy();
      }
    };

    const pushNotification = (method: string, params: Record<string, unknown>): boolean => {
      if (
        socket.destroyed ||
        !socket.writable ||
        socket.writableEnded ||
        socket.writableLength > 2 * 1024 * 1024
      ) {
        return false;
      }
      try {
        const line = encodeNdjsonLine({
          jsonrpc: '2.0',
          method,
          params,
        } satisfies LocalIpcNotificationMessage);
        socket.write(line);
        return true;
      } catch {
        return false;
      }
    };

    const failAndClose = (id: string, code: number, message: string) => {
      sendResponse({ jsonrpc: '2.0', id, error: { code, message } });
      socket.end();
    };

    socket.on('error', () => {
      // Abrupt client disconnects (e.g. EPIPE/ECONNRESET on Windows named pipes) must never
      // crash the host IPC server via an unhandled 'error' event; 'close' performs cleanup.
      if (!socket.destroyed) {
        socket.destroy();
      }
    });

    socket.on('close', () => {
      activeSockets.delete(socket);
      disconnectController.abort();
      if (!closedNotified) {
        closedNotified = true;
        opts.onSocketClosed?.(socketId);
      }
    });

    socket.on('data', (chunk) => {
      let messages: unknown[];
      try {
        messages = framer.push(chunk);
      } catch (err) {
        failAndClose('0', -32700, err instanceof Error ? err.message : 'Parse error');
        return;
      }

      for (const raw of messages) {
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
          failAndClose('0', -32600, 'Invalid IPC request.');
          return;
        }
        const msg = raw as Partial<LocalIpcRequestMessage>;
        const id = typeof msg.id === 'string' ? msg.id : '0';
        const method = typeof msg.method === 'string' ? msg.method : '';
        const params =
          msg.params && typeof msg.params === 'object' && !Array.isArray(msg.params)
            ? msg.params
            : {};

        if (!authedCtx) {
          if (method !== 'ipc/hello') {
            failAndClose(id, -32001, 'Unauthorized: ipc/hello handshake required first.');
            return;
          }
          const providedToken = typeof params['bootToken'] === 'string' ? params['bootToken'] : '';
          const clientKind = params['clientKind'] as LocalIpcClientKind;
          const clientPid = typeof params['clientPid'] === 'number' ? params['clientPid'] : -1;

          if (!VALID_CLIENT_KINDS.has(clientKind) || !Number.isInteger(clientPid) || clientPid <= 0) {
            failAndClose(id, -32602, 'Invalid ipc/hello client metadata.');
            return;
          }
          const expectedToken =
            opts.roleTokens && Object.prototype.hasOwnProperty.call(opts.roleTokens, clientKind)
              ? opts.roleTokens[clientKind]
              : opts.bootToken;
          if (!expectedToken || !timingSafeEqualStrings(providedToken, expectedToken)) {
            failAndClose(id, -32001, 'Unauthorized: invalid bootToken.');
            return;
          }

          clearTimeout(authTimer);
          const hasControlChars = (val: string): boolean => /[\r\n\0]/.test(val);
          const rawVer =
            typeof params['clientVersion'] === 'string' ? params['clientVersion'].trim() : '';
          const clientVersion =
            rawVer.length > 0 && rawVer.length <= 64 && !hasControlChars(rawVer) ? rawVer : undefined;
          const allowLsBridge =
            clientKind === 'mcp_agent' || clientKind === 'mcp_app_ui' || clientKind === 'sidecar_ui';
          const rawLsAddr =
            allowLsBridge && typeof params['lsAddress'] === 'string'
              ? params['lsAddress'].trim()
              : '';
          const lsAddress =
            rawLsAddr.length > 0 && rawLsAddr.length <= 256 && !hasControlChars(rawLsAddr)
              ? rawLsAddr
              : undefined;
          const rawCsrf =
            allowLsBridge && typeof params['csrfToken'] === 'string'
              ? params['csrfToken'].trim()
              : '';
          const csrfToken =
            rawCsrf.length > 0 && rawCsrf.length <= 512 && !hasControlChars(rawCsrf)
              ? rawCsrf
              : undefined;

          authedCtx = {
            socketId,
            clientKind,
            clientPid,
            ...(clientVersion !== undefined ? { clientVersion } : {}),
            pushNotification,
            signal: disconnectController.signal,
          };
          try {
            opts.onHello?.(authedCtx, {
              ...(clientVersion !== undefined ? { clientVersion } : {}),
              ...(lsAddress !== undefined ? { lsAddress } : {}),
              ...(csrfToken !== undefined ? { csrfToken } : {}),
            });
          } catch {
            // Do not break handshake if onHello listener fails
          }
          sendResponse({
            jsonrpc: '2.0',
            id,
            result: {
              ok: true,
              hubHostId: opts.hubHostId,
              hubVersion: opts.hubVersion,
            },
          });
          continue;
        }

        const ctx = authedCtx;
        void Promise.resolve()
          .then(() => opts.onRequest(method, params, ctx))
          .then((result) => {
            sendResponse({ jsonrpc: '2.0', id, result });
          })
          .catch((err) => {
            const rawMsg = err instanceof Error ? err.message : String(err);
            const message = rawMsg.length > 4096 ? `${rawMsg.slice(0, 4096)}...` : rawMsg;
            try {
              sendResponse({ jsonrpc: '2.0', id, error: { code: -32000, message } });
            } catch {
              if (!socket.destroyed) socket.destroy();
            }
          });
      }
    });
  });

  const onServerError = (err: Error) => {
    opts.onError?.(err);
  };

  await new Promise<void>((resolvePromise, rejectPromise) => {
    server.once('error', rejectPromise);
    server.listen(opts.endpointPath, () => {
      server.removeListener('error', rejectPromise);
      server.on('error', onServerError);
      if (!isPipe && existsSync(opts.endpointPath)) {
        try {
          hardenOwnerOnlyAcl(opts.endpointPath, false);
        } catch (err) {
          server.removeListener('error', onServerError);
          server.close();
          rejectPromise(err);
          return;
        }
      }
      resolvePromise();
    });
  });

  return {
    endpointPath: opts.endpointPath,
    server,
    async close() {
      server.removeListener('error', onServerError);
      for (const s of activeSockets) {
        s.destroy();
      }
      await new Promise<void>((res) => server.close(() => res()));
      if (!isPipe && existsSync(opts.endpointPath)) {
        try {
          unlinkSync(opts.endpointPath);
        } catch {
          // ignore
        }
      }
    },
  };
}

export interface LocalIpcClientOptions {
  readonly endpointPath: string;
  readonly bootToken: string;
  readonly clientKind: LocalIpcClientKind;
  readonly clientVersion?: string | undefined;
  readonly lsAddress?: string | undefined;
  readonly csrfToken?: string | undefined;
  readonly timeoutMs?: number;
}

const IPC_TRANSPORT_ERROR_CODES = new Set([
  'EPIPE',
  'ECONNRESET',
  'ECONNREFUSED',
  'ERR_STREAM_WRITE_AFTER_END',
  'ERR_STREAM_DESTROYED',
]);

const IPC_PRE_TRANSMISSION_ERROR_CODES = new Set(['ECONNREFUSED']);

function isConnectEnoent(err: unknown, msg: string): boolean {
  const errno = err as NodeJS.ErrnoException | null | undefined;
  if (errno?.code === 'ENOENT') {
    if (errno.syscall === 'connect') return true;
    // Exclude filesystem errors like "ENOENT: no such file or directory"
    return /^connect ENOENT\b/i.test(msg);
  }
  return /^connect ENOENT\b/i.test(msg);
}

export function isLocalIpcTransportError(err: unknown): boolean {
  const code =
    typeof (err as NodeJS.ErrnoException | null | undefined)?.code === 'string'
      ? (err as NodeJS.ErrnoException).code
      : undefined;
  const msg = (err instanceof Error ? err.message : String(err ?? '')).trim();
  if (code && IPC_TRANSPORT_ERROR_CODES.has(code)) return true;
  if (isConnectEnoent(err, msg)) return true;
  return /^(?:IPC socket is closed\.|IPC connection closed\.|IPC error:|IPC framing error|IPC request .+ timed out|Timed out connecting to local IPC endpoint|Local IPC|read E|write E|connect E|EPIPE|ECONNRESET|ECONNREFUSED)/i.test(
    msg,
  );
}

/**
 * Returns true when an IPC error guarantees the request was never transmitted over
 * the underlying pipe/socket (safe to retry even for mutating RPCs after reconnect).
 */
export function isPreTransmissionIpcError(err: unknown): boolean {
  const code =
    typeof (err as NodeJS.ErrnoException | null | undefined)?.code === 'string'
      ? (err as NodeJS.ErrnoException).code
      : undefined;
  const msg = (err instanceof Error ? err.message : String(err ?? '')).trim();
  if (code && IPC_PRE_TRANSMISSION_ERROR_CODES.has(code)) return true;
  if (isConnectEnoent(err, msg)) return true;
  return /^(?:IPC socket is closed\.|Timed out connecting to local IPC endpoint|connect ECONNREFUSED|ECONNREFUSED)/i.test(
    msg,
  );
}

export interface LocalIpcClient {
  readonly hubHostId: string;
  readonly hubVersion: string;
  request<TResult = unknown>(
    method: string,
    params?: Record<string, unknown>,
    timeoutMs?: number,
  ): Promise<TResult>;
  onNotification(handler: (method: string, params: Record<string, unknown>) => void): () => void;
  onClose?(handler: (reason?: string) => void): () => void;
  isConnected?(): boolean;
  close(): void;
}

export async function connectLocalIpcClient(
  opts: LocalIpcClientOptions,
): Promise<LocalIpcClient> {
  const defaultTimeoutMs = opts.timeoutMs ?? 15_000;
  const socket = createConnection(opts.endpointPath);

  await new Promise<void>((resolvePromise, rejectPromise) => {
    const timer = setTimeout(() => {
      socket.removeListener('connect', onConnect);
      socket.removeListener('error', onConnectError);
      socket.destroy();
      rejectPromise(new Error(`Timed out connecting to local IPC endpoint ${opts.endpointPath}`));
    }, defaultTimeoutMs);
    timer.unref();

    const onConnect = () => {
      clearTimeout(timer);
      socket.removeListener('error', onConnectError);
      resolvePromise();
    };
    const onConnectError = (err: Error) => {
      clearTimeout(timer);
      socket.removeListener('connect', onConnect);
      rejectPromise(err);
    };

    socket.once('connect', onConnect);
    socket.once('error', onConnectError);
  });

  const framer = new NdjsonFramer();
  const pending = new Map<
    string,
    {
      resolve: (val: unknown) => void;
      reject: (err: Error) => void;
      timer: NodeJS.Timeout;
    }
  >();
  const notificationHandlers = new Set<(method: string, params: Record<string, unknown>) => void>();
  const closeHandlers = new Set<(reason?: string) => void>();
  let closed = false;
  let closeReason: string | undefined;

  const failAll = (reason: string) => {
    for (const [id, entry] of pending.entries()) {
      clearTimeout(entry.timer);
      pending.delete(id);
      entry.reject(new Error(reason));
    }
  };

  socket.on('data', (chunk) => {
    let msgs: unknown[];
    try {
      msgs = framer.push(chunk);
    } catch (err) {
      failAll(err instanceof Error ? err.message : 'IPC framing error');
      socket.destroy();
      return;
    }
    for (const raw of msgs) {
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
      const rawObj = raw as Record<string, unknown>;
      if (typeof rawObj['method'] === 'string' && rawObj['id'] === undefined) {
        const method = rawObj['method'];
        const params =
          rawObj['params'] &&
          typeof rawObj['params'] === 'object' &&
          !Array.isArray(rawObj['params'])
            ? (rawObj['params'] as Record<string, unknown>)
            : {};
        for (const handler of [...notificationHandlers]) {
          try {
            handler(method, params);
          } catch {
            // Keep notification callback exceptions isolated from RPC framing.
          }
        }
        continue;
      }
      const resp = raw as LocalIpcResponseMessage;
      if (!resp || typeof resp.id !== 'string') continue;
      const entry = pending.get(resp.id);
      if (!entry) continue;
      clearTimeout(entry.timer);
      pending.delete(resp.id);
      if (resp.error) {
        entry.reject(new Error(resp.error.message));
      } else {
        entry.resolve(resp.result);
      }
    }
  });

  socket.on('close', () => {
    closed = true;
    const reason = closeReason ?? 'IPC connection closed.';
    failAll(reason);
    notificationHandlers.clear();
    for (const handler of [...closeHandlers]) {
      try {
        handler(reason);
      } catch {
        // Keep close callbacks isolated
      }
    }
    closeHandlers.clear();
  });
  socket.on('error', (err) => {
    closeReason = `IPC error: ${err.message}`;
    failAll(closeReason);
  });

  const sendRequest = <TResult = unknown>(
    method: string,
    params: Record<string, unknown> = {},
    timeoutMs = defaultTimeoutMs,
  ): Promise<TResult> => {
    return new Promise<TResult>((resolvePromise, rejectPromise) => {
      if (socket.destroyed || !socket.writable) {
        rejectPromise(new Error('IPC socket is closed.'));
        return;
      }
      const id = randomUUID();
      const timer = setTimeout(() => {
        pending.delete(id);
        rejectPromise(new Error(`IPC request "${method}" timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref();

      pending.set(id, {
        resolve: resolvePromise as (val: unknown) => void,
        reject: rejectPromise,
        timer,
      });

      socket.write(encodeNdjsonLine({ jsonrpc: '2.0', id, method, params }));
    });
  };

  let helloRes: { ok: true; hubHostId: string; hubVersion: string };
  try {
    helloRes = await sendRequest<{ ok: true; hubHostId: string; hubVersion: string }>('ipc/hello', {
      bootToken: opts.bootToken,
      clientKind: opts.clientKind,
      clientPid: process.pid,
      ...(opts.clientVersion !== undefined ? { clientVersion: opts.clientVersion } : {}),
      ...(opts.lsAddress !== undefined ? { lsAddress: opts.lsAddress } : {}),
      ...(opts.csrfToken !== undefined ? { csrfToken: opts.csrfToken } : {}),
    });
  } catch (err) {
    socket.destroy();
    throw err;
  }

  return {
    hubHostId: helloRes.hubHostId,
    hubVersion: helloRes.hubVersion,
    request: sendRequest,
    onNotification(handler) {
      notificationHandlers.add(handler);
      return () => {
        notificationHandlers.delete(handler);
      };
    },
    onClose(handler) {
      if (closed) {
        try {
          handler(closeReason ?? 'IPC connection closed.');
        } catch {
          // ignore
        }
        return () => {};
      }
      closeHandlers.add(handler);
      return () => {
        closeHandlers.delete(handler);
      };
    },
    isConnected() {
      return !closed && !socket.destroyed && socket.writable;
    },
    close() {
      notificationHandlers.clear();
      socket.end();
      socket.destroy();
    },
  };
}
