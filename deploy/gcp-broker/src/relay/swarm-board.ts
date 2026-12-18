import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';
import { WebSocket, WebSocketServer } from 'ws';
import {
  base64UrlDecode,
  getHeaderValue,
  readBoundedNodeRequestBody,
  truncateWsCloseReason,
  verifySwarmConnectTicket,
} from '../shared/crypto.js';
import type { BrokerDataStore } from '../shared/firestore-store.js';
import {
  HOST_ID_REGEX,
  POP_HEADER_PEER_ID,
  SWARM_CHANNEL_REGEX,
  SWARM_ID_REGEX,
  SWARM_MAX_CIPHERTEXT_BYTES,
  SWARM_MAX_WAKE_TARGETS,
  SWARM_WAKE_TARGET_REGEX,
  WS_CLOSE_REVOKED,
  type SwarmConnectTicketPayload,
} from '../shared/types.js';
import type { BrokerJwksCache } from './jwks-cache.js';

const MAX_REQUEST_BODY_BYTES = 128 * 1024;
const MAX_BOARD_SOCKETS_PER_SCOPE = 64;

interface SwarmSocketEntry {
  readonly ws: WebSocket;
  readonly boardScope: string;
  readonly peerHostId: string;
  readonly workerName: string;
  readonly channels: readonly string[];
  readonly subscribeAll: boolean;
  readonly connectedAtMs: number;
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': String(Buffer.byteLength(text, 'utf8')),
  });
  res.end(text);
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

function extractTicket(req: IncomingMessage, url: URL): string {
  const auth = getHeaderValue(req.headers, 'authorization');
  if (auth && auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  return url.searchParams.get('ticket')?.trim() ?? '';
}

function matchesSocketWake(
  sock: SwarmSocketEntry,
  senderWorker: string,
  wakeTargets: readonly string[],
): boolean {
  if (sock.subscribeAll) return true;
  const selfName = sock.workerName.trim().toLowerCase();
  if (!selfName) return false;
  if (senderWorker.trim().toLowerCase() === selfName) return false;

  const targetSelf = `@${selfName}`;
  const channelTargets = new Set(sock.channels.map((ch) => `@#${ch.trim().toLowerCase()}`));
  for (const t of wakeTargets) {
    const norm = t.trim().toLowerCase();
    if (norm === '@all' || norm === targetSelf || channelTargets.has(norm)) {
      return true;
    }
  }
  return false;
}

/**
 * Zero-Knowledge E2EE Distributed `/swarm` Board handler hosted on the COS Relay Gateway.
 *
 * Persists opaque AES-256-GCM posts/members in Firestore Native (ACID sequence transaction +
 * idempotency + 30-day TTL) and fans out instant in-memory `@mention` WebSocket wakeups!
 */
export class SwarmBoardManager {
  readonly #jwksCache: BrokerJwksCache;
  readonly #store: BrokerDataStore;
  readonly #relayOrigin: string;
  readonly #wss: WebSocketServer;
  readonly #socketsByScope = new Map<string, Set<SwarmSocketEntry>>();
  #ticketRejects = 0;
  #ticketReplays = 0;
  #authErrors = 0;

  constructor(opts: {
    readonly jwksCache: BrokerJwksCache;
    readonly store: BrokerDataStore;
    readonly relayOrigin: string;
  }) {
    this.#jwksCache = opts.jwksCache;
    this.#store = opts.store;
    this.#relayOrigin = opts.relayOrigin;
    this.#wss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 });
  }

  get activeSocketCount(): number {
    let total = 0;
    for (const set of this.#socketsByScope.values()) total += set.size;
    return total;
  }

  getSocketsByScope(): Record<string, number> {
    const out: Record<string, number> = {};
    for (const [scope, set] of this.#socketsByScope.entries()) {
      if (set.size > 0) out[scope] = set.size;
    }
    return out;
  }

  getCounters(): {
    readonly ticketRejects: number;
    readonly ticketReplays: number;
    readonly authErrors: number;
  } {
    return {
      ticketRejects: this.#ticketRejects,
      ticketReplays: this.#ticketReplays,
      authErrors: this.#authErrors,
    };
  }

  #parseSwarmRoute(pathname: string): { readonly swarmId: string; readonly action: 'posts' | 'members' | 'roster' | 'ws' } | { readonly error: string; readonly status: number } | null {
    const match = /^\/v1\/swarm\/([^/]+)\/(posts|members|roster|ws)$/.exec(pathname);
    if (!match) return null;
    let swarmId: string;
    try {
      swarmId = decodeURIComponent(match[1]!);
    } catch {
      return { status: 400, error: 'invalid_swarm_id' };
    }
    if (
      !SWARM_ID_REGEX.test(swarmId) ||
      swarmId.includes('..') ||
      swarmId.endsWith('.') ||
      swarmId.endsWith('.lock')
    ) {
      return { status: 400, error: 'invalid_swarm_id' };
    }
    return { swarmId, action: match[2]! as 'posts' | 'members' | 'roster' | 'ws' };
  }

  async #authenticate(
    req: IncomingMessage,
    url: URL,
    swarmId: string,
    consumeOneShotJti: boolean,
  ): Promise<
    | { readonly ok: true; readonly ticket: SwarmConnectTicketPayload }
    | { readonly ok: false; readonly status: number; readonly body: unknown }
  > {
    const rawTicket = extractTicket(req, url);
    if (!rawTicket) {
      this.#authErrors += 1;
      return {
        ok: false,
        status: 401,
        body: { error: 'missing_ticket', message: 'Valid SwarmConnectTicket is required.' },
      };
    }

    let keys;
    try {
      keys = await this.#jwksCache.getKeys(false);
    } catch {
      this.#authErrors += 1;
      return { ok: false, status: 503, body: { error: 'broker_jwks_unavailable' } };
    }

    let check = verifySwarmConnectTicket({
      ticket: rawTicket,
      brokerKeysByKid: keys,
      expectedSwarmId: swarmId,
      expectedRelayOrigin: this.#relayOrigin,
    });
    if (!check.valid && check.unknownKid) {
      try {
        keys = await this.#jwksCache.getKeys(true);
        check = verifySwarmConnectTicket({
          ticket: rawTicket,
          brokerKeysByKid: keys,
          expectedSwarmId: swarmId,
          expectedRelayOrigin: this.#relayOrigin,
        });
      } catch {
        this.#authErrors += 1;
        return { ok: false, status: 503, body: { error: 'broker_jwks_unavailable' } };
      }
    }
    if (!check.valid) {
      this.#ticketRejects += 1;
      this.#authErrors += 1;
      return { ok: false, status: 401, body: { error: 'invalid_ticket', message: check.reason } };
    }

    const headerPeerId = getHeaderValue(req.headers, POP_HEADER_PEER_ID);
    if (headerPeerId && headerPeerId !== check.payload.peerHostId) {
      this.#authErrors += 1;
      return {
        ok: false,
        status: 403,
        body: { error: 'peer_id_mismatch', message: 'X-AG-Peer-Id does not match SwarmConnectTicket peerHostId.' },
      };
    }

    if (consumeOneShotJti) {
      const nowSec = Math.floor(Date.now() / 1000);
      const fresh = await this.#store.consumeSwarmWsTicketJti(
        check.payload.boardScope,
        check.payload.jti,
        check.payload.exp,
        nowSec,
      );
      if (!fresh) {
        this.#ticketReplays += 1;
        this.#authErrors += 1;
        return {
          ok: false,
          status: 401,
          body: { error: 'ticket_replayed', message: 'Swarm WS ticket already used.' },
        };
      }
    }

    const meta = await this.#store.getSwarmBoardMeta(check.payload.boardScope);
    if (meta) {
      const sameOwner =
        meta.ownerIss === check.payload.ownerIss && meta.ownerSub === check.payload.ownerSub;
      if (!sameOwner && !meta.allowedHosts.includes(check.payload.peerHostId)) {
        return {
          ok: false,
          status: 403,
          body: { error: 'forbidden', message: 'Caller is not authorized for this swarm board.' },
        };
      }
    }

    return { ok: true, ticket: check.payload };
  }

  async handleHttpRequest(req: IncomingMessage, res: ServerResponse, url: URL): Promise<boolean> {
    const parsed = this.#parseSwarmRoute(url.pathname);
    if (!parsed) return false;
    if ('error' in parsed) {
      sendJson(res, parsed.status, { error: parsed.error });
      return true;
    }

    const { swarmId, action } = parsed;
    const method = (req.method ?? 'GET').toUpperCase();
    if (action === 'ws') {
      sendJson(res, 426, { error: 'upgrade_required', message: 'WebSocket upgrade required.' });
      return true;
    }

    const auth = await this.#authenticate(req, url, swarmId, false);
    if (!auth.ok) {
      sendJson(res, auth.status, auth.body);
      return true;
    }

    if (action === 'posts' && method === 'POST') {
      await this.#handlePostEntry(req, res, auth.ticket);
      return true;
    }
    if (action === 'posts' && method === 'GET') {
      await this.#handleListPosts(res, url, swarmId, auth.ticket.boardScope);
      return true;
    }
    if ((action === 'members' || action === 'roster') && method === 'POST') {
      await this.#handleUpsertMember(req, res, auth.ticket);
      return true;
    }
    if ((action === 'members' || action === 'roster') && method === 'GET') {
      const members = await this.#store.listSwarmBoardMembers(auth.ticket.boardScope);
      sendJson(res, 200, { swarmId, members });
      return true;
    }

    sendJson(res, 405, { error: 'method_not_allowed' });
    return true;
  }

  async handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer, url: URL): Promise<boolean> {
    const parsed = this.#parseSwarmRoute(url.pathname);
    if (!parsed) return false;
    if ('error' in parsed) {
      writeHttpReject(socket, parsed.status, 'Bad Request', { error: parsed.error });
      return true;
    }
    if (parsed.action !== 'ws') {
      writeHttpReject(socket, 400, 'Bad Request', { error: 'invalid_ws_route' });
      return true;
    }
    if ((req.method ?? 'GET').toUpperCase() !== 'GET') {
      writeHttpReject(socket, 405, 'Method Not Allowed', { error: 'method_not_allowed' });
      return true;
    }

    const auth = await this.#authenticate(req, url, parsed.swarmId, true);
    if (!auth.ok) {
      writeHttpReject(socket, auth.status, auth.status === 403 ? 'Forbidden' : 'Unauthorized', auth.body);
      return true;
    }

    const scopeSet = this.#socketsByScope.get(auth.ticket.boardScope);
    if (scopeSet && scopeSet.size >= MAX_BOARD_SOCKETS_PER_SCOPE) {
      writeHttpReject(socket, 429, 'Too Many Requests', {
        error: 'too_many_connections',
        message: 'Swarm board concurrent WebSocket limit reached.',
      });
      return true;
    }

    const workerName = (url.searchParams.get('worker')?.trim() || 'observer').slice(0, 64);
    const channelsRaw = url.searchParams.get('channels') ?? 'main';
    const channels = channelsRaw
      .split(',')
      .map((c) => c.trim().toLowerCase())
      .filter((c) => SWARM_CHANNEL_REGEX.test(c))
      .slice(0, 16);
    const subscribeAll = url.searchParams.get('all') === '1' || url.searchParams.get('all') === 'true';

    this.#wss.handleUpgrade(req, socket, head, (ws) => {
      const entry: SwarmSocketEntry = {
        ws,
        boardScope: auth.ticket.boardScope,
        peerHostId: auth.ticket.peerHostId,
        workerName,
        channels: channels.length > 0 ? channels : ['main'],
        subscribeAll,
        connectedAtMs: Date.now(),
      };
      let set = this.#socketsByScope.get(auth.ticket.boardScope);
      if (!set) {
        set = new Set();
        this.#socketsByScope.set(auth.ticket.boardScope, set);
      }
      set.add(entry);

      ws.on('message', (data, isBinary) => {
        if (!isBinary && data.toString() === 'ping' && ws.readyState === WebSocket.OPEN) {
          ws.send('pong');
        }
      });

      const cleanup = () => {
        const currentSet = this.#socketsByScope.get(auth.ticket.boardScope);
        if (currentSet) {
          currentSet.delete(entry);
          if (currentSet.size === 0) this.#socketsByScope.delete(auth.ticket.boardScope);
        }
      };
      ws.on('close', cleanup);
      ws.on('error', cleanup);
    });

    return true;
  }

  async #handlePostEntry(
    req: IncomingMessage,
    res: ServerResponse,
    ticket: SwarmConnectTicketPayload,
  ): Promise<void> {
    const bodyRes = await readBoundedNodeRequestBody(req, MAX_REQUEST_BODY_BYTES);
    if (!bodyRes.ok) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }
    let body: Record<string, unknown>;
    try {
      const parsed = JSON.parse(bodyRes.bytes.toString('utf8')) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        sendJson(res, 400, { error: 'invalid_json' });
        return;
      }
      body = parsed as Record<string, unknown>;
    } catch {
      sendJson(res, 400, { error: 'invalid_json' });
      return;
    }

    const clientPostId = typeof body['clientPostId'] === 'string' ? body['clientPostId'].trim() : '';
    const senderHostId = typeof body['senderHostId'] === 'string' ? body['senderHostId'].trim() : '';
    const senderWorker = typeof body['senderWorker'] === 'string' ? body['senderWorker'].trim() : '';
    const channel = (typeof body['channel'] === 'string' ? body['channel'].trim().toLowerCase() : 'main') || 'main';
    const ivB64u = typeof body['ivB64u'] === 'string' ? body['ivB64u'].trim() : '';
    const ciphertextB64u = typeof body['ciphertextB64u'] === 'string' ? body['ciphertextB64u'].trim() : '';

    if (!clientPostId || clientPostId.length > 128) {
      sendJson(res, 400, { error: 'invalid_client_post_id' });
      return;
    }
    if (!HOST_ID_REGEX.test(senderHostId) || senderHostId !== ticket.peerHostId) {
      sendJson(res, 403, {
        error: 'sender_host_mismatch',
        message: 'senderHostId must match authenticated ticket peerHostId.',
      });
      return;
    }
    if (!senderWorker || senderWorker.length > 64) {
      sendJson(res, 400, { error: 'invalid_sender_worker' });
      return;
    }
    if (!SWARM_CHANNEL_REGEX.test(channel)) {
      sendJson(res, 400, { error: 'invalid_channel' });
      return;
    }
    if (!ivB64u || ivB64u.length > 32) {
      sendJson(res, 400, { error: 'invalid_iv' });
      return;
    }

    let ivBytes: Buffer;
    let ctBytes: Buffer;
    try {
      ivBytes = base64UrlDecode(ivB64u);
      ctBytes = base64UrlDecode(ciphertextB64u);
    } catch {
      sendJson(res, 400, { error: 'invalid_encoding' });
      return;
    }
    if (ivBytes.byteLength !== 12) {
      sendJson(res, 400, { error: 'invalid_iv_length' });
      return;
    }
    if (ctBytes.byteLength <= 16 || ctBytes.byteLength > SWARM_MAX_CIPHERTEXT_BYTES) {
      sendJson(res, 413, { error: 'ciphertext_size_out_of_bounds', maxBytes: SWARM_MAX_CIPHERTEXT_BYTES });
      return;
    }

    const rawTargets = Array.isArray(body['wakeTargets']) ? body['wakeTargets'] : [];
    if (rawTargets.length > SWARM_MAX_WAKE_TARGETS) {
      sendJson(res, 400, { error: 'too_many_wake_targets', maxTargets: SWARM_MAX_WAKE_TARGETS });
      return;
    }
    const wakeTargets: string[] = [];
    for (const t of rawTargets) {
      if (typeof t !== 'string' || !SWARM_WAKE_TARGET_REGEX.test(t.trim().toLowerCase())) {
        sendJson(res, 400, { error: 'invalid_wake_target' });
        return;
      }
      wakeTargets.push(t.trim().toLowerCase());
    }

    const result = await this.#store.appendSwarmBoardPost({
      boardScope: ticket.boardScope,
      ticket,
      clientPostId,
      senderHostId,
      senderWorker,
      channel,
      wakeTargets,
      ivB64u,
      ciphertextB64u,
      nowMs: Date.now(),
    });

    if (result.duplicate) {
      sendJson(res, 200, { entry: result.entry, duplicate: true });
      return;
    }

    // Immediate in-memory WebSocket wakeup fan-out to matching subscribers!
    const sockets = this.#socketsByScope.get(ticket.boardScope);
    if (sockets && sockets.size > 0) {
      const pushFrame = JSON.stringify({ type: 'board_post', swarmId: ticket.swarmId, entry: result.entry });
      for (const sock of sockets) {
        if (sock.ws.readyState !== WebSocket.OPEN) continue;
        if (matchesSocketWake(sock, senderWorker, wakeTargets)) {
          try {
            sock.ws.send(pushFrame);
          } catch {
            // ignore broken socket
          }
        }
      }
    }

    sendJson(res, 201, { entry: result.entry, duplicate: false });
  }

  async #handleListPosts(
    res: ServerResponse,
    url: URL,
    swarmId: string,
    boardScope: string,
  ): Promise<void> {
    const sinceRaw = Number.parseInt(url.searchParams.get('since') ?? '0', 10);
    const since = Number.isFinite(sinceRaw) && sinceRaw > 0 ? sinceRaw : 0;
    const limitRaw = Number.parseInt(url.searchParams.get('limit') ?? '200', 10);
    const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(200, limitRaw)) : 200;

    const { headSeq, posts } = await this.#store.listSwarmBoardPosts(boardScope, since, limit);
    sendJson(res, 200, { swarmId, headSeq, posts });
  }

  async #handleUpsertMember(
    req: IncomingMessage,
    res: ServerResponse,
    ticket: SwarmConnectTicketPayload,
  ): Promise<void> {
    const bodyRes = await readBoundedNodeRequestBody(req, 16 * 1024);
    if (!bodyRes.ok) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }
    let body: Record<string, unknown>;
    try {
      body = JSON.parse(bodyRes.bytes.toString('utf8')) as Record<string, unknown>;
    } catch {
      sendJson(res, 400, { error: 'invalid_json' });
      return;
    }
    const workerName = typeof body['workerName'] === 'string' ? body['workerName'].trim() : '';
    if (!workerName || workerName.length > 64) {
      sendJson(res, 400, { error: 'invalid_worker_name' });
      return;
    }
    const role = (typeof body['role'] === 'string' ? body['role'].trim() : 'worker').slice(0, 64) || 'worker';
    const phase = (typeof body['phase'] === 'string' ? body['phase'].trim() : 'RUNNING').slice(0, 32) || 'RUNNING';
    const wakeMode = (typeof body['wakeMode'] === 'string' ? body['wakeMode'].trim() : 'mentions').slice(0, 32) || 'mentions';
    const channels = Array.isArray(body['channels'])
      ? body['channels']
          .filter((c): c is string => typeof c === 'string' && SWARM_CHANNEL_REGEX.test(c.trim().toLowerCase()))
          .map((c) => c.trim().toLowerCase())
          .slice(0, 16)
      : ['main'];

    const nowMs = Date.now();
    const updatedAt = new Date(nowMs).toISOString();
    const memberKey = await this.#store.upsertSwarmBoardMember(
      ticket.boardScope,
      ticket,
      {
        hostId: ticket.peerHostId,
        workerName,
        role,
        phase,
        wakeMode,
        channels: channels.length > 0 ? channels : ['main'],
        updatedAt,
      },
      nowMs,
    );
    sendJson(res, 200, { ok: true, memberKey, updatedAt });
  }

  disconnectDevice(
    deviceHostId: string,
    opts?: { readonly closeCode?: number | undefined; readonly reason?: string | undefined },
  ): number {
    const closeCode = opts?.closeCode ?? WS_CLOSE_REVOKED;
    const reason = truncateWsCloseReason(opts?.reason ?? 'device_revoked', 123);
    let disconnected = 0;
    for (const [scope, set] of [...this.#socketsByScope.entries()]) {
      for (const sock of [...set]) {
        if (sock.peerHostId !== deviceHostId) continue;
        set.delete(sock);
        try {
          sock.ws.close(closeCode, reason);
        } catch {
          try {
            sock.ws.close(closeCode);
          } catch {
            try {
              sock.ws.terminate();
            } catch {
              // ignore
            }
          }
        }
        disconnected += 1;
      }
      if (set.size === 0) this.#socketsByScope.delete(scope);
    }
    return disconnected;
  }

  closeAll(): void {
    for (const set of this.#socketsByScope.values()) {
      for (const sock of set) {
        try {
          sock.ws.close(1001, 'Server shutting down');
        } catch {
          // ignore
        }
      }
    }
    this.#socketsByScope.clear();
    this.#wss.close();
  }
}
