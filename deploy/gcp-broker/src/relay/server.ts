import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { getHeaderValue, normalizeOrigin, readBoundedNodeRequestBody } from '../shared/crypto.js';
import type { BrokerDataStore } from '../shared/firestore-store.js';
import type { InternalAuthVerifier } from '../shared/gcp-iam-auth.js';
import { GCP_BROKER_VERSION, HOST_ID_REGEX, type RelayEnvConfig } from '../shared/types.js';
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
          service: 'ag-remote-relay',
          channel: opts.config.channel,
          version: GCP_BROKER_VERSION,
          relayOrigin,
          activeHosts: hostRelay.activeHostCount,
          activeCallers: hostRelay.activeCallerCount,
          activeSwarmSockets: swarmBoard.activeSocketCount,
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

  // 2. Private VPC-only internal server (:8089) — OIDC IAM-verified revocation disconnect push
  const internalServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      const method = (req.method ?? 'GET').toUpperCase();

      if (url.pathname === '/health' && method === 'GET') {
        sendJson(res, 200, { ok: true, internal: true });
        return;
      }

      if (url.pathname !== '/internal/disconnect' || method !== 'POST') {
        sendJson(res, 404, { error: 'not_found' });
        return;
      }

      const authHeader = getHeaderValue(req.headers, 'authorization');
      const authCheck = await opts.internalAuthVerifier.verifyAuthorizationHeader(authHeader);
      if (!authCheck.valid) {
        sendJson(res, 403, { error: 'unauthorized_internal_caller', message: authCheck.reason });
        return;
      }

      const bodyRes = await readBoundedNodeRequestBody(req, 16 * 1024);
      if (!bodyRes.ok) {
        sendJson(res, 413, { error: 'payload_too_large' });
        return;
      }
      let body: { deviceHostId?: string; reason?: string };
      try {
        body = JSON.parse(bodyRes.bytes.toString('utf8')) as { deviceHostId?: string; reason?: string };
      } catch {
        sendJson(res, 400, { error: 'invalid_json' });
        return;
      }
      const deviceHostId = typeof body?.deviceHostId === 'string' ? body.deviceHostId.trim() : '';
      if (!HOST_ID_REGEX.test(deviceHostId)) {
        sendJson(res, 400, { error: 'invalid_device_host_id' });
        return;
      }
      const reason = typeof body.reason === 'string' && body.reason ? body.reason : 'Device revoked';

      const relayDisconnected = hostRelay.disconnectDevice(deviceHostId, reason);
      const swarmDisconnected = swarmBoard.disconnectDevice(deviceHostId);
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
