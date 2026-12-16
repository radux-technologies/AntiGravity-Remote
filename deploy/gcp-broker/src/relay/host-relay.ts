import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';
import { WebSocket, WebSocketServer } from 'ws';
import { generateRandomHex, verifyRelayConnectTicket } from '../shared/crypto.js';
import {
  DEFAULT_MAX_CALLERS_PER_HOST,
  HOST_ID_REGEX,
  RELAY_FRAME_VERSION,
  RELAY_HEADER_BYTES,
  RELAY_MAX_FRAME_BYTES,
  RelayFrameKind,
  WS_CLOSE_HOST_OFFLINE,
  WS_CLOSE_REPLACED,
  WS_CLOSE_REVOKED,
  type RelayControlMessage,
  type RelayRole,
} from '../shared/types.js';
import type { BrokerJwksCache } from './jwks-cache.js';

interface HostConnection {
  readonly ws: WebSocket;
  readonly hostId: string;
  readonly peerHostId: string;
  readonly connectedAtMs: number;
}

interface CallerConnection {
  readonly ws: WebSocket;
  readonly targetHostId: string;
  readonly peerHostId: string;
  readonly connIdHex: string;
  readonly connIdBytes: Buffer;
  readonly connectedAtMs: number;
}

function encodeControlFrame(connIdHex: string, msg: RelayControlMessage): Buffer {
  const payload = Buffer.from(JSON.stringify(msg), 'utf8');
  const frame = Buffer.allocUnsafe(RELAY_HEADER_BYTES + payload.byteLength);
  frame[0] = RELAY_FRAME_VERSION;
  frame[1] = RelayFrameKind.Control;
  Buffer.from(connIdHex, 'hex').copy(frame, 2);
  payload.copy(frame, RELAY_HEADER_BYTES);
  return frame;
}

function isSupportedFrameKind(kind: number): boolean {
  return (
    kind === RelayFrameKind.Handshake ||
    kind === RelayFrameKind.EncryptedData ||
    kind === RelayFrameKind.Control
  );
}

function writeHttpReject(socket: Duplex, status: number, statusText: string, bodyObj: unknown): void {
  const body = JSON.stringify(bodyObj);
  socket.write(
    `HTTP/1.1 ${status} ${statusText}\r\n` +
      'Content-Type: application/json; charset=utf-8\r\n' +
      'Cache-Control: no-store\r\n' +
      `Content-Length: ${Buffer.byteLength(body, 'utf8')}\r\n` +
      'Connection: close\r\n\r\n' +
      body,
  );
  socket.destroy();
}

/**
 * Zero-DB-Write In-Memory E2EE WebSocket Multiplexer for the COS Relay Gateway.
 *
 * Security & Performance Invariants:
 * - Zero Firestore reads or writes anywhere on the binary frame hot path.
 * - Verifies short-lived Ed25519-signed `RelayConnectTicket` with bound `relayOrigin` and one-shot `jti`.
 * - Unconditionally stamps server-assigned 16B `connId` on `caller -> host` binary frames (`bytes[2..17]`).
 * - Rejects caller-sent `Control (0x03)` frames.
 * - Answers text `"ping"` -> `"pong"` in-memory with zero peer wakeups.
 */
export class HostRelayManager {
  readonly #jwksCache: BrokerJwksCache;
  readonly #relayOrigin: string;
  readonly #maxCallersPerHost: number;
  readonly #wss: WebSocketServer;

  readonly #hostsByHostId = new Map<string, HostConnection>();
  readonly #callersByConnId = new Map<string, CallerConnection>();
  readonly #usedTicketJtis = new Map<string, number>();

  constructor(opts: {
    readonly jwksCache: BrokerJwksCache;
    readonly relayOrigin: string;
    readonly maxCallersPerHost?: number | undefined;
  }) {
    this.#jwksCache = opts.jwksCache;
    this.#relayOrigin = opts.relayOrigin;
    this.#maxCallersPerHost = Math.max(1, Math.min(128, opts.maxCallersPerHost ?? DEFAULT_MAX_CALLERS_PER_HOST));
    this.#wss = new WebSocketServer({
      noServer: true,
      maxPayload: RELAY_MAX_FRAME_BYTES + 1024,
    });
  }

  get activeHostCount(): number {
    return this.#hostsByHostId.size;
  }

  get activeCallerCount(): number {
    return this.#callersByConnId.size;
  }

  #consumeTicketJti(jti: string, expSec: number, nowSec: number): boolean {
    if (this.#usedTicketJtis.size > 4096) {
      for (const [k, exp] of this.#usedTicketJtis) {
        if (exp <= nowSec) this.#usedTicketJtis.delete(k);
      }
    }
    const existing = this.#usedTicketJtis.get(jti);
    if (existing !== undefined && existing > nowSec) return false;
    this.#usedTicketJtis.set(jti, expSec);
    return true;
  }

  async handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer, url: URL): Promise<void> {
    if ((req.method ?? 'GET').toUpperCase() !== 'GET') {
      writeHttpReject(socket, 405, 'Method Not Allowed', { error: 'method_not_allowed' });
      return;
    }

    const hostId = url.searchParams.get('hostId')?.trim() ?? '';
    const ticket = url.searchParams.get('ticket')?.trim() ?? '';
    const roleParam = url.searchParams.get('role')?.trim();
    const expectedRole: RelayRole | undefined =
      roleParam === 'host' || roleParam === 'caller' ? roleParam : undefined;

    if (!HOST_ID_REGEX.test(hostId)) {
      writeHttpReject(socket, 400, 'Bad Request', { error: 'invalid_host_id' });
      return;
    }
    if (roleParam && !expectedRole) {
      writeHttpReject(socket, 400, 'Bad Request', { error: 'invalid_role' });
      return;
    }
    if (!ticket) {
      writeHttpReject(socket, 401, 'Unauthorized', { error: 'missing_ticket' });
      return;
    }

    const nowSec = Math.floor(Date.now() / 1000);
    let keys;
    try {
      keys = await this.#jwksCache.getKeys(false);
    } catch {
      writeHttpReject(socket, 503, 'Service Unavailable', { error: 'broker_jwks_unavailable' });
      return;
    }

    let check = verifyRelayConnectTicket({
      ticket,
      brokerKeysByKid: keys,
      expectedTargetHostId: hostId,
      expectedRelayOrigin: this.#relayOrigin,
      expectedRole,
      nowSec,
    });
    if (!check.valid && check.unknownKid) {
      try {
        keys = await this.#jwksCache.getKeys(true);
        check = verifyRelayConnectTicket({
          ticket,
          brokerKeysByKid: keys,
          expectedTargetHostId: hostId,
          expectedRelayOrigin: this.#relayOrigin,
          expectedRole,
          nowSec,
        });
      } catch {
        writeHttpReject(socket, 503, 'Service Unavailable', { error: 'broker_jwks_unavailable' });
        return;
      }
    }

    if (!check.valid) {
      writeHttpReject(socket, 401, 'Unauthorized', { error: 'invalid_ticket', message: check.reason });
      return;
    }
    if (!this.#consumeTicketJti(check.payload.jti, check.payload.exp, nowSec)) {
      writeHttpReject(socket, 401, 'Unauthorized', { error: 'ticket_replayed', message: 'RelayConnectTicket already used.' });
      return;
    }

    const { role, peerHostId } = check.payload;
    if (role === 'caller') {
      let callersForHost = 0;
      for (const c of this.#callersByConnId.values()) {
        if (c.targetHostId === hostId && c.ws.readyState === WebSocket.OPEN) callersForHost += 1;
      }
      if (callersForHost >= this.#maxCallersPerHost) {
        writeHttpReject(socket, 429, 'Too Many Requests', {
          error: 'max_callers_exceeded',
          message: `Maximum concurrent callers (${this.#maxCallersPerHost}) reached for host ${hostId}.`,
        });
        return;
      }
    }

    this.#wss.handleUpgrade(req, socket, head, (ws) => {
      if (role === 'host') {
        this.#attachHostSocket(ws, hostId, peerHostId);
      } else {
        this.#attachCallerSocket(ws, hostId, peerHostId);
      }
    });
  }

  #attachHostSocket(ws: WebSocket, hostId: string, peerHostId: string): void {
    const prev = this.#hostsByHostId.get(hostId);
    if (prev && prev.ws !== ws) {
      try {
        prev.ws.close(WS_CLOSE_REPLACED, 'Replaced by newer host connection');
      } catch {
        // ignore
      }
    }

    const entry: HostConnection = { ws, hostId, peerHostId, connectedAtMs: Date.now() };
    this.#hostsByHostId.set(hostId, entry);

    ws.on('message', (data, isBinary) => {
      if (!isBinary) {
        if (data.toString() === 'ping' && ws.readyState === WebSocket.OPEN) {
          ws.send('pong');
        }
        return;
      }
      const buf = Buffer.isBuffer(data) ? data : Buffer.concat(Array.isArray(data) ? data : [Buffer.from(data)]);
      if (buf.byteLength < RELAY_HEADER_BYTES || buf.byteLength > RELAY_MAX_FRAME_BYTES) {
        ws.close(1009, 'Invalid frame size');
        return;
      }
      if (buf[0] !== RELAY_FRAME_VERSION || !isSupportedFrameKind(buf[1]!)) {
        ws.close(1008, 'Unsupported relay frame version or kind');
        return;
      }
      const connIdHex = buf.subarray(2, RELAY_HEADER_BYTES).toString('hex');
      const caller = this.#callersByConnId.get(connIdHex);
      if (caller && caller.targetHostId === hostId && caller.ws.readyState === WebSocket.OPEN) {
        try {
          caller.ws.send(buf, { binary: true });
        } catch {
          // caller dropped mid-flight; host stays alive
        }
      }
    });

    const cleanup = () => {
      if (this.#hostsByHostId.get(hostId) !== entry) return;
      this.#hostsByHostId.delete(hostId);
      for (const [cid, c] of [...this.#callersByConnId.entries()]) {
        if (c.targetHostId !== hostId) continue;
        this.#callersByConnId.delete(cid);
        if (c.ws.readyState === WebSocket.OPEN) {
          try {
            c.ws.send(
              encodeControlFrame(cid, {
                v: 1,
                type: 'host_offline',
                code: 'host_offline',
                message: 'Host disconnected',
              }),
              { binary: true },
            );
          } catch {
            // ignore
          }
          try {
            c.ws.close(WS_CLOSE_HOST_OFFLINE, 'Host disconnected');
          } catch {
            // ignore
          }
        }
      }
    };

    ws.on('close', cleanup);
    ws.on('error', cleanup);
  }

  #attachCallerSocket(ws: WebSocket, targetHostId: string, peerHostId: string): void {
    const connIdHex = generateRandomHex(16);
    const connIdBytes = Buffer.from(connIdHex, 'hex');
    const entry: CallerConnection = {
      ws,
      targetHostId,
      peerHostId,
      connIdHex,
      connIdBytes,
      connectedAtMs: Date.now(),
    };
    this.#callersByConnId.set(connIdHex, entry);

    ws.on('message', (data, isBinary) => {
      if (!isBinary) {
        if (data.toString() === 'ping' && ws.readyState === WebSocket.OPEN) {
          ws.send('pong');
        }
        return;
      }
      const buf = Buffer.isBuffer(data) ? data : Buffer.concat(Array.isArray(data) ? data : [Buffer.from(data)]);
      if (buf.byteLength < RELAY_HEADER_BYTES || buf.byteLength > RELAY_MAX_FRAME_BYTES) {
        ws.close(1009, 'Invalid frame size');
        return;
      }
      if (buf[0] !== RELAY_FRAME_VERSION || !isSupportedFrameKind(buf[1]!)) {
        ws.close(1008, 'Unsupported relay frame version or kind');
        return;
      }
      if (buf[1] === RelayFrameKind.Control) {
        ws.close(1008, 'Callers may not send control frames');
        return;
      }

      const host = this.#hostsByHostId.get(targetHostId);
      if (!host || host.ws.readyState !== WebSocket.OPEN) {
        try {
          ws.send(
            encodeControlFrame(connIdHex, {
              v: 1,
              type: 'host_offline',
              code: 'host_offline',
              message: 'Target host is offline',
            }),
            { binary: true },
          );
        } catch {
          // ignore
        }
        ws.close(WS_CLOSE_HOST_OFFLINE, 'Host offline');
        return;
      }

      // Anti-spoofing: unconditionally stamp server-assigned 16B connId on bytes 2..17
      const stamped = Buffer.from(buf);
      connIdBytes.copy(stamped, 2);
      try {
        host.ws.send(stamped, { binary: true });
      } catch {
        ws.close(WS_CLOSE_HOST_OFFLINE, 'Host unreachable');
      }
    });

    const cleanup = (code = 1006, reason = '') => {
      if (this.#callersByConnId.get(connIdHex) !== entry) return;
      this.#callersByConnId.delete(connIdHex);
      const host = this.#hostsByHostId.get(targetHostId);
      if (host && host.ws.readyState === WebSocket.OPEN) {
        try {
          host.ws.send(
            encodeControlFrame(connIdHex, {
              v: 1,
              type: 'peer_closed',
              connIdHex,
              peerHostId,
              closeCode: code,
              reason,
            }),
            { binary: true },
          );
        } catch {
          // ignore
        }
      }
    };

    ws.on('close', (code, reasonBuf) => cleanup(code, reasonBuf.toString('utf8')));
    ws.on('error', () => cleanup(1011, 'Socket error'));
  }

  /**
   * Immediately severs all active host AND caller sockets belonging to `deviceHostId` (WS 4003).
   */
  disconnectDevice(deviceHostId: string, reason = 'Device revoked'): number {
    let disconnected = 0;

    // 1. Sever any caller sockets belonging to deviceHostId
    for (const [cid, caller] of [...this.#callersByConnId.entries()]) {
      if (caller.peerHostId !== deviceHostId) continue;
      this.#callersByConnId.delete(cid);
      const host = this.#hostsByHostId.get(caller.targetHostId);
      if (host && host.ws.readyState === WebSocket.OPEN) {
        try {
          host.ws.send(
            encodeControlFrame(cid, {
              v: 1,
              type: 'peer_closed',
              connIdHex: cid,
              peerHostId: caller.peerHostId,
              closeCode: WS_CLOSE_REVOKED,
              reason: 'Device revoked',
            }),
            { binary: true },
          );
        } catch {
          // ignore
        }
      }
      if (caller.ws.readyState === WebSocket.OPEN) {
        try {
          caller.ws.send(
            encodeControlFrame(cid, {
              v: 1,
              type: 'device_revoked',
              code: 'device_revoked',
              deviceHostId,
              reason,
            }),
            { binary: true },
          );
        } catch {
          // ignore
        }
        try {
          caller.ws.close(WS_CLOSE_REVOKED, 'Device revoked');
        } catch {
          // ignore
        }
      }
      disconnected += 1;
    }

    // 2. If the host itself was revoked, sever host socket AND all callers connected to it
    const host = this.#hostsByHostId.get(deviceHostId);
    if (host) {
      this.#hostsByHostId.delete(deviceHostId);
      if (host.ws.readyState === WebSocket.OPEN) {
        try {
          host.ws.send(
            encodeControlFrame('00000000000000000000000000000000', {
              v: 1,
              type: 'device_revoked',
              code: 'device_revoked',
              deviceHostId,
              reason,
            }),
            { binary: true },
          );
        } catch {
          // ignore
        }
        try {
          host.ws.close(WS_CLOSE_REVOKED, 'Device revoked');
        } catch {
          // ignore
        }
      }
      disconnected += 1;

      for (const [cid, caller] of [...this.#callersByConnId.entries()]) {
        if (caller.targetHostId !== deviceHostId) continue;
        this.#callersByConnId.delete(cid);
        if (caller.ws.readyState === WebSocket.OPEN) {
          try {
            caller.ws.send(
              encodeControlFrame(cid, {
                v: 1,
                type: 'host_offline',
                code: 'host_offline',
                message: 'Target host revoked',
              }),
              { binary: true },
            );
          } catch {
            // ignore
          }
          try {
            caller.ws.close(WS_CLOSE_HOST_OFFLINE, 'Host revoked');
          } catch {
            // ignore
          }
        }
        disconnected += 1;
      }
    }

    return disconnected;
  }

  closeAll(): void {
    for (const c of this.#callersByConnId.values()) {
      try {
        c.ws.close(1001, 'Server shutting down');
      } catch {
        // ignore
      }
    }
    for (const h of this.#hostsByHostId.values()) {
      try {
        h.ws.close(1001, 'Server shutting down');
      } catch {
        // ignore
      }
    }
    this.#callersByConnId.clear();
    this.#hostsByHostId.clear();
    this.#wss.close();
  }
}
