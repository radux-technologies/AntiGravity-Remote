import { DurableObject } from 'cloudflare:workers';
import {
  base64UrlDecode,
  buildQuotaExceededResponse,
  importEd25519PublicKeyFromPem,
  isQuotaLikeError,
  readBoundedRequestBody,
  verifySwarmConnectTicket,
} from './crypto.js';
import {
  HOST_ID_REGEX,
  POP_HEADER_PEER_ID,
  SWARM_BOARD_TTL_MS,
  SWARM_CHANNEL_REGEX,
  SWARM_ID_REGEX,
  SWARM_MAX_CIPHERTEXT_BYTES,
  SWARM_MAX_RETAINED_POSTS,
  SWARM_MAX_WAKE_TARGETS,
  SWARM_WAKE_TARGET_REGEX,
  WS_CLOSE_REVOKED,
  type Env,
  type InternalBrokerKeyEntry,
  type SwarmBoardSocketAttachment,
  type SwarmConnectTicketPayload,
} from './types.js';

const BROKER_KEY_CACHE_TTL_MS = 5 * 60 * 1000;
const WS_READY_STATE_OPEN = 1;
const MAX_REQUEST_BODY_BYTES = 128 * 1024; // 128 KiB JSON envelope cap (ciphertext <= 64 KiB)
const MAX_BOARD_MEMBERS = 256;
const MAX_WS_JTI_ROWS = 512;
const MAX_BOARD_SOCKETS = 64;
const MAX_ALLOWED_HOSTS = 128;

interface BoardMetaRow {
  swarm_id: string;
  owner_iss: string;
  owner_sub: string;
  creator_host_id: string;
  allowed_hosts_json: string;
  title: string | null;
  created_at: number;
  expires_at: number;
}

interface BoardPostRow {
  seq: number;
  client_post_id: string;
  sender_host_id: string;
  sender_worker: string;
  channel: string;
  wake_targets_json: string;
  iv_b64u: string;
  ciphertext_b64u: string;
  created_at: string;
}

interface BoardMemberRow {
  member_key: string;
  host_id: string;
  worker_name: string;
  role: string;
  phase: string;
  wake_mode: string;
  channels_json: string;
  updated_at: number;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

function extractTicketFromRequest(request: Request, url: URL): string {
  const auth = request.headers.get('authorization')?.trim();
  if (auth && auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  return url.searchParams.get('ticket')?.trim() ?? '';
}

function rowToEntry(row: BoardPostRow): Record<string, unknown> {
  let wakeTargets: string[] = [];
  try {
    const parsed = JSON.parse(row.wake_targets_json);
    if (Array.isArray(parsed)) wakeTargets = parsed.filter((x): x is string => typeof x === 'string');
  } catch {
    wakeTargets = [];
  }
  return {
    seq: Number(row.seq),
    clientPostId: row.client_post_id,
    senderHostId: row.sender_host_id,
    senderWorker: row.sender_worker,
    channel: row.channel,
    wakeTargets,
    ivB64u: row.iv_b64u,
    ciphertextB64u: row.ciphertext_b64u,
    createdAt: row.created_at,
  };
}

function matchesSocketWake(
  att: SwarmBoardSocketAttachment,
  senderWorker: string,
  wakeTargets: readonly string[],
): boolean {
  if (att.subscribeAll) return true;
  const selfName = att.workerName.trim().toLowerCase();
  if (!selfName) return false;
  if (senderWorker.trim().toLowerCase() === selfName) return false;

  const targetSelf = `@${selfName}`;
  const channelTargets = new Set(att.channels.map((ch) => `@#${ch.trim().toLowerCase()}`));
  for (const t of wakeTargets) {
    const norm = t.trim().toLowerCase();
    if (norm === '@all' || norm === targetSelf || channelTargets.has(norm)) {
      return true;
    }
  }
  return false;
}

/**
 * Zero-Knowledge E2EE Distributed `/swarm` Board Durable Object (SQLite-backed + Hibernated WS).
 *
 * Keyed by `env.SWARM_BOARD.idFromName(boardScope)` where `boardScope = sha256(ownerIss\0ownerSub\0swarmId)`.
 * Stores ONLY encrypted AES-256-GCM payloads + routing headers (`senderHostId`, `senderWorker`, `channel`,
 * `wakeTargets`). Automatically purges expired boards via DO alarm after 30 days of inactivity.
 */
export class SwarmBoardDO extends DurableObject<Env> {
  #brokerKeysByKid: Map<string, CryptoKey> | null = null;
  #brokerKeysFetchedAtMs = 0;
  #schemaInitialized = false;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  #ensureSchemaInitialized(): void {
    if (this.#schemaInitialized) return;
    this.#initSchema();
    this.#schemaInitialized = true;
  }

  #initSchema(): void {
    const sql = this.ctx.storage.sql;
    sql.exec(`
      CREATE TABLE IF NOT EXISTS board_meta (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        swarm_id TEXT NOT NULL,
        owner_iss TEXT NOT NULL,
        owner_sub TEXT NOT NULL,
        creator_host_id TEXT NOT NULL,
        allowed_hosts_json TEXT NOT NULL,
        title TEXT,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS board_members (
        member_key TEXT PRIMARY KEY,
        host_id TEXT NOT NULL,
        worker_name TEXT NOT NULL,
        role TEXT NOT NULL,
        phase TEXT NOT NULL,
        wake_mode TEXT NOT NULL,
        channels_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS board_posts (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        client_post_id TEXT NOT NULL,
        sender_host_id TEXT NOT NULL,
        sender_worker TEXT NOT NULL,
        channel TEXT NOT NULL,
        wake_targets_json TEXT NOT NULL,
        iv_b64u TEXT NOT NULL,
        ciphertext_b64u TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(sender_host_id, client_post_id)
      );

      CREATE TABLE IF NOT EXISTS ws_ticket_jtis (
        jti TEXT PRIMARY KEY,
        exp_sec INTEGER NOT NULL
      );
    `);
  }

  async #getBrokerKeys(forceRefresh = false): Promise<ReadonlyMap<string, CryptoKey>> {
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
      throw new Error(`Failed to fetch broker keys (HTTP ${resp.status}).`);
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

  #consumeWsTicketJti(jti: string, expSec: number, nowSec: number): boolean {
    const sql = this.ctx.storage.sql;
    sql.exec('DELETE FROM ws_ticket_jtis WHERE exp_sec <= ?', nowSec);
    const existing = sql
      .exec('SELECT exp_sec FROM ws_ticket_jtis WHERE jti = ?', jti)
      .toArray() as Array<{ exp_sec: number }>;
    if (existing.length > 0 && Number(existing[0]!.exp_sec) > nowSec) {
      return false;
    }
    sql.exec(
      'INSERT OR REPLACE INTO ws_ticket_jtis (jti, exp_sec) VALUES (?, ?)',
      jti,
      expSec,
    );
    const countRows = sql
      .exec('SELECT COUNT(*) AS cnt FROM ws_ticket_jtis')
      .toArray() as Array<{ cnt: number }>;
    if (Number(countRows[0]?.cnt ?? 0) > MAX_WS_JTI_ROWS) {
      sql.exec(
        'DELETE FROM ws_ticket_jtis WHERE jti IN (SELECT jti FROM ws_ticket_jtis ORDER BY exp_sec ASC LIMIT ?)',
        Number(countRows[0]?.cnt ?? 0) - MAX_WS_JTI_ROWS,
      );
    }
    return true;
  }

  async #authenticateTicket(
    request: Request,
    url: URL,
    swarmId: string,
    consumeOneShotJti: boolean,
  ): Promise<
    | { readonly ok: true; readonly ticket: SwarmConnectTicketPayload }
    | { readonly ok: false; readonly response: Response }
  > {
    const rawTicket = extractTicketFromRequest(request, url);
    if (!rawTicket) {
      return {
        ok: false,
        response: jsonResponse({ error: 'missing_ticket', message: 'Valid SwarmConnectTicket is required.' }, 401),
      };
    }

    let keys = await this.#getBrokerKeys(false);
    let check = await verifySwarmConnectTicket({
      ticket: rawTicket,
      brokerKeysByKid: keys,
      expectedSwarmId: swarmId,
    });
    if (!check.valid && check.reason.includes('Unknown broker signing key')) {
      keys = await this.#getBrokerKeys(true);
      check = await verifySwarmConnectTicket({
        ticket: rawTicket,
        brokerKeysByKid: keys,
        expectedSwarmId: swarmId,
      });
    }
    if (!check.valid) {
      return {
        ok: false,
        response: jsonResponse({ error: 'invalid_ticket', message: check.reason }, 401),
      };
    }

    const headerPeerId = request.headers.get(POP_HEADER_PEER_ID)?.trim();
    if (headerPeerId && headerPeerId !== check.payload.peerHostId) {
      return {
        ok: false,
        response: jsonResponse(
          { error: 'peer_id_mismatch', message: 'X-AG-Peer-Id does not match SwarmConnectTicket peerHostId.' },
          403,
        ),
      };
    }

    if (consumeOneShotJti) {
      this.#ensureSchemaInitialized();
      const nowSec = Math.floor(Date.now() / 1000);
      if (!this.#consumeWsTicketJti(check.payload.jti, check.payload.exp, nowSec)) {
        return {
          ok: false,
          response: jsonResponse({ error: 'ticket_replayed', message: 'Swarm WS ticket already used.' }, 401),
        };
      }
    }

    this.#ensureSchemaInitialized();

    const metaRows = this.ctx.storage.sql
      .exec('SELECT * FROM board_meta WHERE id = 1')
      .toArray() as unknown as BoardMetaRow[];
    const meta = metaRows[0];
    if (meta) {
      const sameOwner =
        meta.owner_iss === check.payload.ownerIss && meta.owner_sub === check.payload.ownerSub;
      let allowedHosts: string[] = [];
      try {
        const parsed = JSON.parse(meta.allowed_hosts_json);
        if (Array.isArray(parsed)) allowedHosts = parsed.filter((x): x is string => typeof x === 'string');
      } catch {
        allowedHosts = [];
      }
      if (!sameOwner && !allowedHosts.includes(check.payload.peerHostId)) {
        return {
          ok: false,
          response: jsonResponse(
            { error: 'forbidden', message: 'Caller is not authorized for this swarm board.' },
            403,
          ),
        };
      }
    }

    return { ok: true, ticket: check.payload };
  }

  async #ensureBoardMeta(ticket: SwarmConnectTicketPayload, title?: string): Promise<void> {
    const nowMs = Date.now();
    const expiresAt = nowMs + SWARM_BOARD_TTL_MS;
    const sql = this.ctx.storage.sql;
    const existing = sql
      .exec('SELECT * FROM board_meta WHERE id = 1')
      .toArray() as unknown as BoardMetaRow[];

    if (existing.length === 0) {
      const allowedHosts = new Set<string>([ticket.peerHostId]);
      for (const h of ticket.allowedHosts ?? []) {
        if (allowedHosts.size >= MAX_ALLOWED_HOSTS) break;
        if (HOST_ID_REGEX.test(h)) allowedHosts.add(h);
      }
      sql.exec(
        `INSERT INTO board_meta
         (id, swarm_id, owner_iss, owner_sub, creator_host_id, allowed_hosts_json, title, created_at, expires_at)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ticket.swarmId,
        ticket.ownerIss,
        ticket.ownerSub,
        ticket.peerHostId,
        JSON.stringify([...allowedHosts]),
        title ?? null,
        nowMs,
        expiresAt,
      );
    } else {
      const row = existing[0]!;
      let allowed: string[] = [];
      try {
        const parsed = JSON.parse(row.allowed_hosts_json);
        if (Array.isArray(parsed)) allowed = parsed.filter((x): x is string => typeof x === 'string');
      } catch {
        allowed = [];
      }
      const merged = new Set<string>(allowed.slice(0, MAX_ALLOWED_HOSTS));
      if (merged.size < MAX_ALLOWED_HOSTS) {
        merged.add(ticket.peerHostId);
      }
      for (const h of ticket.allowedHosts ?? []) {
        if (merged.size >= MAX_ALLOWED_HOSTS) break;
        if (HOST_ID_REGEX.test(h)) merged.add(h);
      }
      sql.exec(
        'UPDATE board_meta SET allowed_hosts_json = ?, expires_at = ? WHERE id = 1',
        JSON.stringify([...merged]),
        expiresAt,
      );
    }

    await this.ctx.storage.setAlarm(expiresAt);
  }

  override async alarm(): Promise<void> {
    this.#ensureSchemaInitialized();
    const sql = this.ctx.storage.sql;
    const rows = sql
      .exec('SELECT expires_at FROM board_meta WHERE id = 1')
      .toArray() as Array<{ expires_at: number }>;
    const row = rows[0];
    if (!row) return;

    const nowMs = Date.now();
    if (nowMs < Number(row.expires_at)) {
      await this.ctx.storage.setAlarm(Number(row.expires_at));
      return;
    }

    // Purge expired swarm board completely
    sql.exec('DELETE FROM board_posts');
    sql.exec('DELETE FROM board_members');
    sql.exec('DELETE FROM board_meta');
    sql.exec('DELETE FROM ws_ticket_jtis');
    for (const sock of this.ctx.getWebSockets()) {
      try {
        sock.close(1000, 'board_expired');
      } catch {
        // ignore close failure
      }
    }
  }

  override async fetch(request: Request): Promise<Response> {
    try {
      const url = new URL(request.url);
      const { pathname } = url;
      const method = request.method.toUpperCase();

      // Internal revocation disconnect push
      if (url.hostname === 'internal' && pathname === '/internal/disconnect' && method === 'POST') {
        const body = (await request.json().catch(() => ({}))) as { deviceHostId?: string; reason?: string };
        const deviceHostId = typeof body.deviceHostId === 'string' ? body.deviceHostId : '';
        let disconnected = 0;
        if (HOST_ID_REGEX.test(deviceHostId)) {
          for (const sock of this.ctx.getWebSockets(`host:${deviceHostId}`)) {
            try {
              sock.close(WS_CLOSE_REVOKED, 'device_revoked');
              disconnected += 1;
            } catch {
              // ignore
            }
          }
        }
        return jsonResponse({ disconnected }, 200);
      }

      // Match /v1/swarm/:swarmId/(posts|members|roster|ws)
      const match = /^\/v1\/swarm\/([^/]+)\/(posts|members|roster|ws)$/.exec(pathname);
      if (!match) {
        return jsonResponse({ error: 'not_found', path: pathname }, 404);
      }
      let swarmId: string;
      try {
        swarmId = decodeURIComponent(match[1]!);
      } catch {
        return jsonResponse({ error: 'invalid_swarm_id' }, 400);
      }
      const action = match[2]!;
      if (
        !SWARM_ID_REGEX.test(swarmId) ||
        swarmId.includes('..') ||
        swarmId.endsWith('.') ||
        swarmId.endsWith('.lock')
      ) {
        return jsonResponse({ error: 'invalid_swarm_id' }, 400);
      }

      if (action === 'ws') {
        if (method !== 'GET') {
          return jsonResponse({ error: 'method_not_allowed' }, 405);
        }
        if ((request.headers.get('upgrade') ?? '').toLowerCase() !== 'websocket') {
          return jsonResponse({ error: 'invalid_upgrade' }, 400);
        }
        const auth = await this.#authenticateTicket(request, url, swarmId, true);
        if (!auth.ok) return auth.response;

        if (this.ctx.getWebSockets().length >= MAX_BOARD_SOCKETS) {
          return jsonResponse(
            { error: 'too_many_connections', message: 'Swarm board concurrent WebSocket limit reached.' },
            429,
          );
        }

        const workerName = (url.searchParams.get('worker')?.trim() || 'observer').slice(0, 64);
        const channelsRaw = url.searchParams.get('channels') ?? 'main';
        const channels = channelsRaw
          .split(',')
          .map((c) => c.trim().toLowerCase())
          .filter((c) => SWARM_CHANNEL_REGEX.test(c))
          .slice(0, 16);
        const subscribeAll = url.searchParams.get('all') === '1' || url.searchParams.get('all') === 'true';

        const pair = new WebSocketPair();
        const client = pair[0];
        const server = pair[1];
        const tags = [`host:${auth.ticket.peerHostId}`, `worker:${workerName}`];
        if (subscribeAll) tags.push('all');

        this.ctx.acceptWebSocket(server, tags);
        const attachment: SwarmBoardSocketAttachment = {
          peerHostId: auth.ticket.peerHostId,
          workerName,
          channels: channels.length > 0 ? channels : ['main'],
          subscribeAll,
          connectedAt: Date.now(),
        };
        server.serializeAttachment(attachment);
        return new Response(null, { status: 101, webSocket: client });
      }

      const auth = await this.#authenticateTicket(request, url, swarmId, false);
      if (!auth.ok) return auth.response;

      if (action === 'posts' && method === 'POST') {
        return await this.#handlePostEntry(request, auth.ticket);
      }
      if (action === 'posts' && method === 'GET') {
        return this.#handleListPosts(url, swarmId);
      }
      if ((action === 'members' || action === 'roster') && method === 'POST') {
        return await this.#handleUpsertMember(request, auth.ticket);
      }
      if ((action === 'members' || action === 'roster') && method === 'GET') {
        return this.#handleListRoster(swarmId);
      }

      return jsonResponse({ error: 'method_not_allowed' }, 405);
    } catch (err) {
      if (isQuotaLikeError(err)) {
        return buildQuotaExceededResponse({
          status: 429,
          code: 'swarm_board_quota_exceeded',
          message: 'Cloudflare Workers Free daily quota exceeded on SwarmBoardDO.',
          resetIso: this.env.QUOTA_RESET_ISO,
        });
      }
      console.error('[SwarmBoardDO] Unexpected error:', err);
      return jsonResponse(
        { error: 'internal_error', message: 'Internal swarm board error.' },
        500,
      );
    }
  }

  async #handlePostEntry(request: Request, ticket: SwarmConnectTicketPayload): Promise<Response> {
    const bodyRes = await readBoundedRequestBody(request, MAX_REQUEST_BODY_BYTES);
    if (!bodyRes.ok) {
      return jsonResponse({ error: 'payload_too_large' }, 413);
    }
    const rawBuf = bodyRes.bytes;
    let body: Record<string, unknown>;
    try {
      const parsed = JSON.parse(new TextDecoder().decode(rawBuf));
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return jsonResponse({ error: 'invalid_json' }, 400);
      }
      body = parsed as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: 'invalid_json' }, 400);
    }

    const clientPostId = typeof body['clientPostId'] === 'string' ? body['clientPostId'].trim() : '';
    const senderHostId = typeof body['senderHostId'] === 'string' ? body['senderHostId'].trim() : '';
    const senderWorker = typeof body['senderWorker'] === 'string' ? body['senderWorker'].trim() : '';
    const channel = (typeof body['channel'] === 'string' ? body['channel'].trim().toLowerCase() : 'main') || 'main';
    const ivB64u = typeof body['ivB64u'] === 'string' ? body['ivB64u'].trim() : '';
    const ciphertextB64u = typeof body['ciphertextB64u'] === 'string' ? body['ciphertextB64u'].trim() : '';

    if (!clientPostId || clientPostId.length > 128) {
      return jsonResponse({ error: 'invalid_client_post_id' }, 400);
    }
    if (!HOST_ID_REGEX.test(senderHostId) || senderHostId !== ticket.peerHostId) {
      return jsonResponse(
        { error: 'sender_host_mismatch', message: 'senderHostId must match authenticated ticket peerHostId.' },
        403,
      );
    }
    if (!senderWorker || senderWorker.length > 64) {
      return jsonResponse({ error: 'invalid_sender_worker' }, 400);
    }
    if (!SWARM_CHANNEL_REGEX.test(channel)) {
      return jsonResponse({ error: 'invalid_channel' }, 400);
    }
    if (!ivB64u || ivB64u.length > 32) {
      return jsonResponse({ error: 'invalid_iv' }, 400);
    }
    let ivBytes: Uint8Array;
    let ctBytes: Uint8Array;
    try {
      ivBytes = base64UrlDecode(ivB64u);
      ctBytes = base64UrlDecode(ciphertextB64u);
    } catch {
      return jsonResponse({ error: 'invalid_encoding' }, 400);
    }
    if (ivBytes.byteLength !== 12) {
      return jsonResponse({ error: 'invalid_iv_length' }, 400);
    }
    if (ctBytes.byteLength <= 16 || ctBytes.byteLength > SWARM_MAX_CIPHERTEXT_BYTES) {
      return jsonResponse(
        { error: 'ciphertext_size_out_of_bounds', maxBytes: SWARM_MAX_CIPHERTEXT_BYTES },
        413,
      );
    }

    const rawTargets = Array.isArray(body['wakeTargets']) ? body['wakeTargets'] : [];
    if (rawTargets.length > SWARM_MAX_WAKE_TARGETS) {
      return jsonResponse({ error: 'too_many_wake_targets', maxTargets: SWARM_MAX_WAKE_TARGETS }, 400);
    }
    const wakeTargets: string[] = [];
    for (const t of rawTargets) {
      if (typeof t !== 'string' || !SWARM_WAKE_TARGET_REGEX.test(t.trim().toLowerCase())) {
        return jsonResponse({ error: 'invalid_wake_target' }, 400);
      }
      wakeTargets.push(t.trim().toLowerCase());
    }

    await this.#ensureBoardMeta(ticket);

    const sql = this.ctx.storage.sql;
    // Idempotency check scoped per (sender_host_id, client_post_id)
    const existingRows = sql
      .exec(
        'SELECT * FROM board_posts WHERE sender_host_id = ? AND client_post_id = ?',
        senderHostId,
        clientPostId,
      )
      .toArray() as unknown as BoardPostRow[];
    if (existingRows.length > 0) {
      return jsonResponse({ entry: rowToEntry(existingRows[0]!), duplicate: true }, 200);
    }

    const createdAt = new Date().toISOString();
    sql.exec(
      `INSERT INTO board_posts
       (client_post_id, sender_host_id, sender_worker, channel, wake_targets_json, iv_b64u, ciphertext_b64u, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      clientPostId,
      senderHostId,
      senderWorker,
      channel,
      JSON.stringify(wakeTargets),
      ivB64u,
      ciphertextB64u,
      createdAt,
    );

    const insertedRows = sql
      .exec(
        'SELECT * FROM board_posts WHERE sender_host_id = ? AND client_post_id = ?',
        senderHostId,
        clientPostId,
      )
      .toArray() as unknown as BoardPostRow[];
    const inserted = insertedRows[0]!;
    const entry = rowToEntry(inserted);

    // Maintain rolling 2,000-post ceiling
    const countRows = sql
      .exec('SELECT COUNT(*) AS cnt FROM board_posts')
      .toArray() as Array<{ cnt: number }>;
    const count = Number(countRows[0]?.cnt ?? 0);
    if (count > SWARM_MAX_RETAINED_POSTS) {
      const trimCutoff = Number(inserted.seq) - SWARM_MAX_RETAINED_POSTS;
      if (trimCutoff > 0) {
        sql.exec('DELETE FROM board_posts WHERE seq <= ?', trimCutoff);
      }
    }

    // Fan-out lightweight notification ONLY to matching hibernated WebSockets
    const pushFrame = JSON.stringify({ type: 'board_post', swarmId: ticket.swarmId, entry });
    for (const sock of this.ctx.getWebSockets()) {
      if (sock.readyState !== WS_READY_STATE_OPEN) continue;
      const att = sock.deserializeAttachment() as SwarmBoardSocketAttachment | null;
      if (!att) continue;
      if (matchesSocketWake(att, senderWorker, wakeTargets)) {
        try {
          sock.send(pushFrame);
        } catch {
          // ignore broken socket
        }
      }
    }

    return jsonResponse({ entry, duplicate: false }, 201);
  }

  #handleListPosts(url: URL, swarmId: string): Response {
    const sinceRaw = Number.parseInt(url.searchParams.get('since') ?? '0', 10);
    const since = Number.isFinite(sinceRaw) && sinceRaw > 0 ? sinceRaw : 0;
    const limitRaw = Number.parseInt(url.searchParams.get('limit') ?? '200', 10);
    const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(200, limitRaw)) : 200;

    const sql = this.ctx.storage.sql;
    const headRows = sql
      .exec('SELECT COALESCE(MAX(seq), 0) AS head FROM board_posts')
      .toArray() as Array<{ head: number }>;
    const headSeq = Number(headRows[0]?.head ?? 0);

    const rows = sql
      .exec('SELECT * FROM board_posts WHERE seq > ? ORDER BY seq ASC LIMIT ?', since, limit)
      .toArray() as unknown as BoardPostRow[];

    return jsonResponse({
      swarmId,
      headSeq,
      posts: rows.map(rowToEntry),
    });
  }

  async #handleUpsertMember(request: Request, ticket: SwarmConnectTicketPayload): Promise<Response> {
    const bodyRes = await readBoundedRequestBody(request, 16 * 1024);
    if (!bodyRes.ok) {
      return jsonResponse({ error: 'payload_too_large' }, 413);
    }
    const rawBuf = bodyRes.bytes;
    let body: Record<string, unknown>;
    try {
      body = JSON.parse(new TextDecoder().decode(rawBuf)) as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: 'invalid_json' }, 400);
    }
    const workerName = typeof body['workerName'] === 'string' ? body['workerName'].trim() : '';
    if (!workerName || workerName.length > 64) {
      return jsonResponse({ error: 'invalid_worker_name' }, 400);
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

    await this.#ensureBoardMeta(ticket);

    const nowMs = Date.now();
    const memberKey = `${ticket.peerHostId}:${workerName}`;
    this.ctx.storage.sql.exec(
      `INSERT INTO board_members (member_key, host_id, worker_name, role, phase, wake_mode, channels_json, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(member_key) DO UPDATE SET
         role = excluded.role,
         phase = excluded.phase,
         wake_mode = excluded.wake_mode,
         channels_json = excluded.channels_json,
         updated_at = excluded.updated_at`,
      memberKey,
      ticket.peerHostId,
      workerName,
      role,
      phase,
      wakeMode,
      JSON.stringify(channels.length > 0 ? channels : ['main']),
      nowMs,
    );

    const memberCnt = this.ctx.storage.sql
      .exec('SELECT COUNT(*) AS cnt FROM board_members')
      .toArray() as Array<{ cnt: number }>;
    if (Number(memberCnt[0]?.cnt ?? 0) > MAX_BOARD_MEMBERS) {
      this.ctx.storage.sql.exec(
        'DELETE FROM board_members WHERE member_key IN (SELECT member_key FROM board_members ORDER BY updated_at ASC LIMIT ?)',
        Number(memberCnt[0]?.cnt ?? 0) - MAX_BOARD_MEMBERS,
      );
    }

    return jsonResponse({ ok: true, memberKey, updatedAt: new Date(nowMs).toISOString() }, 200);
  }

  #handleListRoster(swarmId: string): Response {
    const rows = this.ctx.storage.sql
      .exec('SELECT * FROM board_members ORDER BY updated_at DESC')
      .toArray() as unknown as BoardMemberRow[];

    const members = rows.map((r) => {
      let channels: string[] = ['main'];
      try {
        const parsed = JSON.parse(r.channels_json);
        if (Array.isArray(parsed)) channels = parsed.filter((c): c is string => typeof c === 'string');
      } catch {
        channels = ['main'];
      }
      return {
        hostId: r.host_id,
        workerName: r.worker_name,
        role: r.role,
        phase: r.phase,
        wakeMode: r.wake_mode,
        channels,
        updatedAt: new Date(Number(r.updated_at)).toISOString(),
      };
    });

    return jsonResponse({ swarmId, members }, 200);
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message === 'string' && message === 'ping') {
      ws.send('pong');
    }
  }

  override async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    try {
      ws.close(code, reason);
    } catch {
      // already closed
    }
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    try {
      ws.close(1011, 'socket_error');
    } catch {
      // ignore
    }
  }
}
