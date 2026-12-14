import { DurableObject } from 'cloudflare:workers';
import {
  buildQuotaExceededResponse,
  bytesToHex,
  generateRandomHex,
  hexToBytes,
  importEd25519PublicKeyFromPem,
  isQuotaLikeError,
  utf8Encode,
  verifyRelayConnectTicket,
} from './crypto.js';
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
  WS_CLOSE_TRY_AGAIN_LATER,
  type Env,
  type InternalBrokerKeyEntry,
  type RelayControlMessage,
  type RelayRole,
  type SocketAttachment,
} from './types.js';

const BROKER_KEY_CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes in DO memory only
const WS_READY_STATE_OPEN = 1;

function encodeControlFrame(connIdHex: string, msg: RelayControlMessage): Uint8Array {
  const payload = utf8Encode(JSON.stringify(msg));
  const frame = new Uint8Array(RELAY_HEADER_BYTES + payload.byteLength);
  frame[0] = RELAY_FRAME_VERSION;
  frame[1] = RelayFrameKind.Control;
  frame.set(hexToBytes(connIdHex), 2);
  frame.set(payload, RELAY_HEADER_BYTES);
  return frame;
}

function stampConnId(frame: Uint8Array, connIdHex: string): void {
  const connIdBytes = hexToBytes(connIdHex);
  frame.set(connIdBytes, 2);
}

function readConnIdHex(frame: Uint8Array): string {
  return bytesToHex(frame.subarray(2, RELAY_HEADER_BYTES));
}

function isSupportedFrameKind(kind: number): boolean {
  return (
    kind === RelayFrameKind.Handshake ||
    kind === RelayFrameKind.EncryptedData ||
    kind === RelayFrameKind.Control
  );
}

function parseMaxCallers(raw: string | undefined): number {
  if (!raw) return DEFAULT_MAX_CALLERS_PER_HOST;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 1 || n > 128) return DEFAULT_MAX_CALLERS_PER_HOST;
  return Math.floor(n);
}

/**
 * Hibernating E2EE WebSocket relay Durable Object (keyed by target `hostId`).
 *
 * STRICT FREE-TIER INVARIANT:
 * This class executes ZERO `ctx.storage.sql` and ZERO `ctx.storage.put` writes
 * anywhere in `constructor`, `fetch`, `webSocketMessage`, `webSocketClose`, or
 * `webSocketError`. All per-socket metadata lives in `ws.serializeAttachment()`
 * and Hibernation tags (3 tags max <= 10 limit; <200 B attachment << 16 KiB limit).
 */
export class HostRelayDO extends DurableObject<Env> {
  #brokerKeysByKid: Map<string, CryptoKey> | null = null;
  #brokerKeysFetchedAtMs = 0;
  readonly #usedTicketJtis = new Map<string, number>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // Edge responds "ping" -> "pong" without waking the Durable Object (0 GB-s, 0 DO requests).
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  async #getBrokerKeys(forceRefresh: boolean = false): Promise<ReadonlyMap<string, CryptoKey>> {
    const nowMs = Date.now();
    if (
      !forceRefresh &&
      this.#brokerKeysByKid !== null &&
      nowMs - this.#brokerKeysFetchedAtMs < BROKER_KEY_CACHE_TTL_MS
    ) {
      return this.#brokerKeysByKid;
    }

    const authStub = this.env.AUTH_BROKER.get(this.env.AUTH_BROKER.idFromName('broker-v1'));
    const resp = await authStub.fetch('https://internal/internal/broker-keys', { method: 'GET' });
    if (!resp.ok) {
      throw new Error(`Failed to fetch broker public keys (HTTP ${resp.status}).`);
    }
    const data = (await resp.json()) as { keys?: InternalBrokerKeyEntry[] };
    const map = new Map<string, CryptoKey>();
    for (const entry of data.keys ?? []) {
      const pubKey = await importEd25519PublicKeyFromPem(entry.publicKeyPem);
      map.set(entry.kid, pubKey);
    }
    this.#brokerKeysByKid = map;
    this.#brokerKeysFetchedAtMs = nowMs;
    return map;
  }

  #getActiveHostSocket(exclude?: WebSocket): WebSocket | undefined {
    const hosts = this.ctx.getWebSockets('host');
    for (let i = hosts.length - 1; i >= 0; i--) {
      const sock = hosts[i]!;
      if (sock === exclude) continue;
      if (sock.readyState === WS_READY_STATE_OPEN) {
        return sock;
      }
    }
    return undefined;
  }

  #getActiveCallerSockets(): WebSocket[] {
    return this.ctx.getWebSockets('caller').filter((s) => s.readyState === WS_READY_STATE_OPEN);
  }

  #getActiveCallerByConnId(connIdHex: string): WebSocket | undefined {
    const matches = this.ctx.getWebSockets(`caller:${connIdHex}`);
    for (let i = matches.length - 1; i >= 0; i--) {
      const sock = matches[i]!;
      if (sock.readyState === WS_READY_STATE_OPEN) return sock;
    }
    return undefined;
  }

  #consumeTicketJti(jti: string, expSec: number, nowSec: number): boolean {
    // Prune expired entries opportunistically (pure memory, zero storage I/O)
    if (this.#usedTicketJtis.size > 512) {
      for (const [k, exp] of this.#usedTicketJtis) {
        if (exp <= nowSec) this.#usedTicketJtis.delete(k);
      }
    }
    const existing = this.#usedTicketJtis.get(jti);
    if (existing !== undefined && existing > nowSec) {
      return false;
    }
    this.#usedTicketJtis.set(jti, expSec);
    return true;
  }

  override async fetch(request: Request): Promise<Response> {
    try {
      const url = new URL(request.url);

      // Internal revocation disconnect push from AuthBrokerDO (zero storage writes)
      if (
        url.hostname === 'internal' &&
        url.pathname === '/internal/disconnect' &&
        request.method.toUpperCase() === 'POST'
      ) {
        return await this.#handleInternalDisconnect(request);
      }

      if (url.pathname !== '/v1/relay/ws' || request.method.toUpperCase() !== 'GET') {
        return new Response(JSON.stringify({ error: 'not_found' }), {
          status: 404,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        });
      }

      if ((request.headers.get('upgrade') ?? '').toLowerCase() !== 'websocket') {
        return new Response(JSON.stringify({ error: 'upgrade_required' }), {
          status: 426,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        });
      }

      const hostId = url.searchParams.get('hostId')?.trim() ?? '';
      const ticket = url.searchParams.get('ticket')?.trim() ?? '';
      const roleParam = url.searchParams.get('role')?.trim();
      const expectedRole: RelayRole | undefined =
        roleParam === 'host' || roleParam === 'caller' ? roleParam : undefined;

      if (!HOST_ID_REGEX.test(hostId)) {
        return new Response(JSON.stringify({ error: 'invalid_host_id' }), {
          status: 400,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        });
      }
      if (roleParam && !expectedRole) {
        return new Response(JSON.stringify({ error: 'invalid_role' }), {
          status: 400,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        });
      }
      if (!ticket) {
        return new Response(JSON.stringify({ error: 'missing_ticket' }), {
          status: 401,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        });
      }

      const nowSec = Math.floor(Date.now() / 1000);
      let brokerKeys = await this.#getBrokerKeys(false);
      let verified = await verifyRelayConnectTicket({
        ticket,
        brokerKeysByKid: brokerKeys,
        expectedTargetHostId: hostId,
        expectedRole,
        nowSec,
      });

      // Handle zero-downtime broker key rotation cleanly with a single forced refresh
      if (!verified.valid && verified.reason.startsWith('Unknown broker signing key')) {
        brokerKeys = await this.#getBrokerKeys(true);
        verified = await verifyRelayConnectTicket({
          ticket,
          brokerKeysByKid: brokerKeys,
          expectedTargetHostId: hostId,
          expectedRole,
          nowSec,
        });
      }

      if (!verified.valid) {
        return new Response(
          JSON.stringify({ error: 'invalid_ticket', message: verified.reason }),
          {
            status: 401,
            headers: { 'content-type': 'application/json; charset=utf-8' },
          },
        );
      }

      if (!this.#consumeTicketJti(verified.payload.jti, verified.payload.exp, nowSec)) {
        return new Response(
          JSON.stringify({ error: 'ticket_replayed', message: 'RelayConnectTicket has already been used.' }),
          {
            status: 401,
            headers: { 'content-type': 'application/json; charset=utf-8' },
          },
        );
      }

      const { role, peerHostId } = verified.payload;

      if (role === 'caller') {
        const maxCallers = parseMaxCallers(this.env.MAX_CALLERS_PER_HOST);
        const activeCallers = this.#getActiveCallerSockets();
        if (activeCallers.length >= maxCallers) {
          return buildQuotaExceededResponse({
            status: 429,
            code: 'max_callers_exceeded',
            message: `Maximum concurrent callers (${maxCallers}) reached for host ${hostId}.`,
            resetIso: this.env.QUOTA_RESET_ISO,
          });
        }
      }

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair) as [WebSocket, WebSocket];

      if (role === 'host') {
        // Cleanly replace any stale previous host socket with close code 4001
        const previousHosts = this.ctx.getWebSockets('host');
        for (const stale of previousHosts) {
          try {
            stale.close(WS_CLOSE_REPLACED, 'Replaced by newer host connection');
          } catch {
            // ignore already-closed socket
          }
        }

        const attachment: SocketAttachment = {
          role: 'host',
          connIdHex: '00000000000000000000000000000000',
          peerHostId,
          connectedAt: Date.now(),
        };
        this.ctx.acceptWebSocket(server, ['host', `peer:${peerHostId}`]);
        server.serializeAttachment(attachment);
        return new Response(null, { status: 101, webSocket: client });
      }

      // role === 'caller'
      const connIdHex = generateRandomHex(16);
      const attachment: SocketAttachment = {
        role: 'caller',
        connIdHex,
        peerHostId,
        connectedAt: Date.now(),
      };
      this.ctx.acceptWebSocket(server, ['caller', `caller:${connIdHex}`, `peer:${peerHostId}`]);
      server.serializeAttachment(attachment);

      return new Response(null, { status: 101, webSocket: client });
    } catch (err) {
      if (isQuotaLikeError(err)) {
        return buildQuotaExceededResponse({
          status: 503,
          code: 'relay_quota_exceeded',
          message: 'Host relay quota or capacity temporarily exhausted.',
          resetIso: this.env.QUOTA_RESET_ISO,
        });
      }
      console.error('[HostRelayDO] Unexpected error:', err);
      return new Response(
        JSON.stringify({
          error: 'relay_internal_error',
          message: 'Internal relay error.',
        }),
        {
          status: 500,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        },
      );
    }
  }

  async #handleInternalDisconnect(request: Request): Promise<Response> {
    let body: { deviceHostId?: string; reason?: string };
    try {
      body = (await request.json()) as { deviceHostId?: string; reason?: string };
    } catch {
      return new Response(JSON.stringify({ error: 'invalid_json' }), {
        status: 400,
        headers: { 'content-type': 'application/json; charset=utf-8' },
      });
    }

    const deviceHostId = typeof body?.deviceHostId === 'string' ? body.deviceHostId.trim() : '';
    if (!HOST_ID_REGEX.test(deviceHostId)) {
      return new Response(JSON.stringify({ error: 'invalid_device_host_id' }), {
        status: 400,
        headers: { 'content-type': 'application/json; charset=utf-8' },
      });
    }

    const reason = typeof body.reason === 'string' && body.reason ? body.reason : 'Device revoked';
    const matchingSockets = this.ctx.getWebSockets(`peer:${deviceHostId}`);
    let disconnected = 0;
    let hostRevoked = false;
    const hostWs = this.#getActiveHostSocket();

    for (const sock of matchingSockets) {
      const meta = sock.deserializeAttachment() as SocketAttachment | null;
      if (meta?.role === 'host') {
        hostRevoked = true;
      } else if (meta?.role === 'caller' && hostWs && hostWs !== sock) {
        try {
          hostWs.send(
            encodeControlFrame(meta.connIdHex, {
              v: 1,
              type: 'peer_closed',
              connIdHex: meta.connIdHex,
              peerHostId: meta.peerHostId,
              closeCode: WS_CLOSE_REVOKED,
              reason: 'Device revoked',
            }),
          );
        } catch {
          // ignore send error on closing host
        }
      }

      try {
        const ctrlConnId = meta?.connIdHex ?? '00000000000000000000000000000000';
        sock.send(
          encodeControlFrame(ctrlConnId, {
            v: 1,
            type: 'device_revoked',
            code: 'device_revoked',
            deviceHostId,
            reason,
          }),
        );
      } catch {
        // ignore if socket cannot accept further messages
      }
      try {
        sock.close(WS_CLOSE_REVOKED, 'Device revoked');
        disconnected++;
      } catch {
        // ignore already-closed socket
      }
    }

    // If the host itself was revoked, sever all connected callers as well
    if (hostRevoked) {
      for (const callerSock of this.ctx.getWebSockets('caller')) {
        const callerMeta = callerSock.deserializeAttachment() as SocketAttachment | null;
        if (callerMeta?.peerHostId === deviceHostId) continue; // already closed above
        try {
          callerSock.send(
            encodeControlFrame(callerMeta?.connIdHex ?? '00000000000000000000000000000000', {
              v: 1,
              type: 'host_offline',
              code: 'host_offline',
              message: 'Target host revoked',
            }),
          );
        } catch {
          // ignore
        }
        try {
          callerSock.close(WS_CLOSE_HOST_OFFLINE, 'Host revoked');
          disconnected++;
        } catch {
          // ignore
        }
      }
    }

    return new Response(JSON.stringify({ disconnected }), {
      status: 200,
      headers: { 'content-type': 'application/json; charset=utf-8' },
    });
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    // Text frames (e.g. "ping" handled by edge auto-response) are ignored without storage I/O.
    if (typeof message === 'string') return;

    const bytes = new Uint8Array(message);
    if (bytes.byteLength < RELAY_HEADER_BYTES || bytes.byteLength > RELAY_MAX_FRAME_BYTES) {
      ws.close(1009, 'Invalid frame size');
      return;
    }

    if (bytes[0] !== RELAY_FRAME_VERSION || !isSupportedFrameKind(bytes[1]!)) {
      ws.close(1008, 'Unsupported relay frame version or kind');
      return;
    }

    const meta = ws.deserializeAttachment() as SocketAttachment | null;
    if (!meta) {
      ws.close(1011, 'Missing socket state');
      return;
    }

    if (meta.role === 'caller') {
      if (bytes[1] === RelayFrameKind.Control) {
        ws.close(1008, 'Callers may not send control frames');
        return;
      }
      const hostWs = this.#getActiveHostSocket();
      if (!hostWs) {
        try {
          ws.send(
            encodeControlFrame(meta.connIdHex, {
              v: 1,
              type: 'host_offline',
              code: 'host_offline',
              message: 'Target host is offline',
            }),
          );
        } catch {
          // ignore
        }
        ws.close(WS_CLOSE_HOST_OFFLINE, 'Host offline');
        return;
      }

      // Anti-spoofing: unconditionally overwrite bytes 2..17 with server-assigned connId
      const stamped = new Uint8Array(bytes.byteLength);
      stamped.set(bytes);
      stampConnId(stamped, meta.connIdHex);
      try {
        hostWs.send(stamped);
      } catch (err) {
        if (isQuotaLikeError(err)) {
          ws.close(WS_CLOSE_TRY_AGAIN_LATER, 'Relay quota exhausted');
        } else {
          ws.close(WS_CLOSE_HOST_OFFLINE, 'Host unreachable');
        }
      }
      return;
    }

    // role === 'host' -> route opaque binary frame directly to target caller by connId
    const connIdHex = readConnIdHex(bytes);
    const callerWs = this.#getActiveCallerByConnId(connIdHex);
    if (callerWs) {
      try {
        callerWs.send(bytes);
      } catch {
        // Caller closed mid-flight; host stays alive
      }
    }
  }

  override async webSocketClose(
    ws: WebSocket,
    code: number,
    reason: string,
    _wasClean: boolean,
  ): Promise<void> {
    const meta = ws.deserializeAttachment() as SocketAttachment | null;
    if (meta?.role === 'caller') {
      const hostWs = this.#getActiveHostSocket();
      if (hostWs) {
        try {
          hostWs.send(
            encodeControlFrame(meta.connIdHex, {
              v: 1,
              type: 'peer_closed',
              connIdHex: meta.connIdHex,
              peerHostId: meta.peerHostId,
              closeCode: code,
              reason,
            }),
          );
        } catch {
          // ignore
        }
      }
    } else if (meta?.role === 'host') {
      const remainingHost = this.#getActiveHostSocket(ws);
      if (!remainingHost) {
        for (const callerSock of this.#getActiveCallerSockets()) {
          const callerMeta = callerSock.deserializeAttachment() as SocketAttachment | null;
          try {
            callerSock.send(
              encodeControlFrame(callerMeta?.connIdHex ?? '00000000000000000000000000000000', {
                v: 1,
                type: 'host_offline',
                code: 'host_offline',
                message: 'Host disconnected',
              }),
            );
          } catch {
            // ignore
          }
          try {
            callerSock.close(WS_CLOSE_HOST_OFFLINE, 'Host disconnected');
          } catch {
            // ignore
          }
        }
      }
    }

    try {
      ws.close(code, reason);
    } catch {
      // already closed
    }
  }

  override async webSocketError(ws: WebSocket, _error: unknown): Promise<void> {
    await this.webSocketClose(ws, 1011, 'WebSocket error', false);
  }
}
