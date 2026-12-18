import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { getHeaderValue, normalizeOrigin, readBoundedNodeRequestBody, truncateWsCloseReason } from '../shared/crypto.js';
import type { BrokerDataStore } from '../shared/firestore-store.js';
import type { InternalAuthVerifier } from '../shared/gcp-iam-auth.js';
import {
  CONN_ID_HEX_REGEX,
  GCP_BROKER_VERSION,
  HOST_ID_REGEX,
  WS_CLOSE_DISCONNECTED,
  type RelayEnvConfig,
  type RelayInternalStatusResponse,
} from '../shared/types.js';
import { HostRelayManager } from './host-relay.js';
import { BrokerJwksCache } from './jwks-cache.js';
import { SwarmBoardManager } from './swarm-board.js';

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': String(Buffer.byteLength(payload, 'utf8')),
  });
  res.end(payload);
}

export interface RelayGatewayServerOptions {
  readonly config: RelayEnvConfig;
  readonly store: BrokerDataStore;
  readonly internalAuthVerifier: InternalAuthVerifier;
  readonly jwksCache?: BrokerJwksCache | undefined;
}

export interface RelayGatewayServers {
  readonly publicServer: Server;
  readonly internalServer: Server;
  readonly hostRelay: HostRelayManager;
  readonly swarmBoard: SwarmBoardManager;
  readonly close: () => Promise<void>;
}

export function createRelayGatewayServers(opts: RelayGatewayServerOptions): RelayGatewayServers {
  const startedAtMs = Date.now();
  let internalAuthErrors = 0;
  const relayOrigin = normalizeOrigin(opts.config.relayPublicOrigin);
  const jwksCache =
    opts.jwksCache ??
    new BrokerJwksCache({
      brokerPublicOrigin: opts.config.brokerPublicOrigin,
      fetchImpl: opts.config.fetchImpl,
    });

  const hostRelay = new HostRelayManager({
    jwksCache,
    relayOrigin,
    maxCallersPerHost: opts.config.maxCallersPerHost,
  });

  const swarmBoard = new SwarmBoardManager({
    jwksCache,
    store: opts.store,
    relayOrigin,
  });

  // 1. Public server (:8080 behind Caddy Auto-TLS) — never exposes /internal/*
  const publicServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url || '/', relayOrigin);
      const method = (req.method ?? 'GET').toUpperCase();

      if (url.pathname.startsWith('/internal/')) {
        sendJson(res, 404, { error: 'not_found' });
        return;
      }

      if (url.pathname === '/health' && method === 'GET') {
        sendJson(res, 200, {
          ok: true,
          service: 'relay-gateway',
          channel: opts.config.channel,
          version: GCP_BROKER_VERSION,
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (url.pathname === '/v1/relay/ws') {
        sendJson(res, 426, { error: 'upgrade_required', message: 'Expected Upgrade: websocket header.' });
        return;
      }

      const handledSwarm = await swarmBoard.handleHttpRequest(req, res, url);
      if (handledSwarm) return;

      sendJson(res, 404, { error: 'not_found', path: url.pathname });
    } catch (err) {
      console.error('[RelayGateway] Public HTTP error:', err);
      sendJson(res, 500, { error: 'relay_internal_error' });
    }
  });

  publicServer.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url || '/', relayOrigin);
    if (url.pathname === '/v1/relay/ws') {
      void hostRelay.handleUpgrade(req, socket, head, url);
      return;
    }
    void swarmBoard.handleUpgrade(req, socket, head, url).then((handled) => {
      if (!handled) {
        socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
        socket.destroy();
      }
    });
  });

  // 2. Private VPC-only internal server (:8089) — OIDC IAM-verified control & status endpoints
  const internalServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      const method = (req.method ?? 'GET').toUpperCase();

      if (url.pathname === '/health' && method === 'GET') {
        sendJson(res, 200, { ok: true, internal: true });
        return;
      }

      const isStatus = url.pathname === '/internal/status' && method === 'GET';
      const isDisconnect = url.pathname === '/internal/disconnect' && method === 'POST';
      if (!isStatus && !isDisconnect) {
        sendJson(res, 404, { error: 'not_found' });
        return;
      }

      const authHeader = getHeaderValue(req.headers, 'authorization');
      const authCheck = await opts.internalAuthVerifier.verifyAuthorizationHeader(authHeader);
      if (!authCheck.valid) {
        internalAuthErrors += 1;
        sendJson(res, 403, { error: 'unauthorized_internal_caller', message: authCheck.reason });
        return;
      }

      if (isStatus) {
        const nowMs = Date.now();
        const mem = process.memoryUsage();
        const relaySnap = hostRelay.getStatusSnapshot();
        const swarmCounters = swarmBoard.getCounters();
        const payload: RelayInternalStatusResponse = {
          ok: true,
          service: 'relay-gateway',
          channel: opts.config.channel,
          version: GCP_BROKER_VERSION,
          relayOrigin,
          uptimeSec: Math.max(0, Math.floor((nowMs - startedAtMs) / 1000)),
          startedAtMs,
          memoryRssBytes: mem.rss,
          heapUsedBytes: mem.heapUsed,
          maxCallersPerHost: hostRelay.maxCallersPerHost,
          counters: {
            framesRelayed: relaySnap.counters.framesRelayed,
            bytesRelayed: relaySnap.counters.bytesRelayed,
            hostConnects: relaySnap.counters.hostConnects,
            callerConnects: relaySnap.counters.callerConnects,
            ticketRejects: relaySnap.counters.ticketRejects + swarmCounters.ticketRejects,
            ticketReplays: relaySnap.counters.ticketReplays + swarmCounters.ticketReplays,
            authErrors: relaySnap.counters.authErrors + swarmCounters.authErrors + internalAuthErrors,
          },
          hosts: relaySnap.hosts,
          swarmSocketsByScope: swarmBoard.getSocketsByScope(),
          activeHosts: hostRelay.activeHostCount,
          activeCallers: hostRelay.activeCallerCount,
          activeSwarmSockets: swarmBoard.activeSocketCount,
          timestamp: new Date(nowMs).toISOString(),
        };
        sendJson(res, 200, payload);
        return;
      }

      const bodyRes = await readBoundedNodeRequestBody(req, 16 * 1024);
      if (!bodyRes.ok) {
        sendJson(res, 413, { error: 'payload_too_large' });
        return;
      }
      let body: { deviceHostId?: string; connIdHex?: string; reason?: string; revoked?: boolean };
      try {
        body = JSON.parse(bodyRes.bytes.toString('utf8')) as {
          deviceHostId?: string;
          connIdHex?: string;
          reason?: string;
          revoked?: boolean;
        };
      } catch {
        sendJson(res, 400, { error: 'invalid_json' });
        return;
      }
      const deviceHostId = typeof body?.deviceHostId === 'string' ? body.deviceHostId.trim() : '';
      if (!HOST_ID_REGEX.test(deviceHostId)) {
        sendJson(res, 400, { error: 'invalid_device_host_id' });
        return;
      }
      const rawConnId = body.connIdHex;
      let connIdHex: string | undefined;
      if (rawConnId !== undefined) {
        if (typeof rawConnId !== 'string' || !CONN_ID_HEX_REGEX.test(rawConnId.trim().toLowerCase())) {
          sendJson(res, 400, { error: 'invalid_conn_id_hex' });
          return;
        }
        connIdHex = rawConnId.trim().toLowerCase();
      }
      const isRevoked = body.revoked !== false;
      const reason =
        typeof body.reason === 'string' && body.reason.trim()
          ? truncateWsCloseReason(body.reason.trim(), 123)
          : isRevoked
            ? 'Device revoked'
            : 'Disconnected by owner';

      let relayDisconnected = 0;
      let swarmDisconnected = 0;
      if (connIdHex) {
        relayDisconnected = hostRelay.disconnectCallerConnection(deviceHostId, connIdHex, reason);
      } else {
        relayDisconnected = hostRelay.disconnectDevice(deviceHostId, reason, { revoked: isRevoked });
        swarmDisconnected = swarmBoard.disconnectDevice(
          deviceHostId,
          isRevoked ? undefined : { closeCode: WS_CLOSE_DISCONNECTED, reason },
        );
      }
      sendJson(res, 200, {
        disconnected: relayDisconnected + swarmDisconnected,
        relayDisconnected,
        swarmDisconnected,
      });
    } catch (err) {
      console.error('[RelayGateway] Internal RPC error:', err);
      sendJson(res, 500, { error: 'internal_error' });
    }
  });

  const close = async () => {
    hostRelay.closeAll();
    swarmBoard.closeAll();
    publicServer.closeAllConnections?.();
    internalServer.closeAllConnections?.();
    await Promise.all([
      new Promise<void>((resolve) => publicServer.close(() => resolve())),
      new Promise<void>((resolve) => internalServer.close(() => resolve())),
    ]);
  };

  return { publicServer, internalServer, hostRelay, swarmBoard, close };
}
