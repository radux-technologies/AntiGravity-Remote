import {
  buildQuotaExceededResponse,
  importEd25519PublicKeyFromPem,
  isQuotaLikeError,
  verifyRelayConnectTicket,
  verifySwarmConnectTicket,
} from './crypto.js';
import {
  HOST_ID_REGEX,
  RELAY_TICKET_PREFIX,
  SWARM_ID_REGEX,
  type Env,
  type InternalBrokerKeyEntry,
} from './types.js';

export { AuthBrokerDO } from './auth-broker-do.js';
export { HostRelayDO } from './host-relay-do.js';
export { SwarmBoardDO } from './swarm-board-do.js';

const AUTH_BROKER_NAME = 'broker-v1';
const EDGE_BROKER_KEY_CACHE_TTL_MS = 5 * 60 * 1000;

let cachedEdgeKeys: Map<string, CryptoKey> | null = null;
let cachedEdgeKeysFetchedAtMs = 0;

async function getEdgeBrokerKeys(
  env: Env,
  forceRefresh: boolean = false,
): Promise<ReadonlyMap<string, CryptoKey>> {
  const nowMs = Date.now();
  if (
    !forceRefresh &&
    cachedEdgeKeys !== null &&
    nowMs - cachedEdgeKeysFetchedAtMs < EDGE_BROKER_KEY_CACHE_TTL_MS
  ) {
    return cachedEdgeKeys;
  }

  const stub = env.AUTH_BROKER.get(env.AUTH_BROKER.idFromName(AUTH_BROKER_NAME));
  const resp = await stub.fetch('https://internal/internal/broker-keys', { method: 'GET' });
  if (!resp.ok) {
    throw new Error(`Failed to fetch internal broker keys (HTTP ${resp.status}).`);
  }
  const data = (await resp.json()) as { keys?: InternalBrokerKeyEntry[] };
  const map = new Map<string, CryptoKey>();
  for (const entry of data.keys ?? []) {
    const pubKey = await importEd25519PublicKeyFromPem(entry.publicKeyPem);
    map.set(entry.kid, pubKey);
  }
  cachedEdgeKeys = map;
  cachedEdgeKeysFetchedAtMs = nowMs;
  return map;
}

function isAuthBrokerPath(pathname: string): boolean {
  if (pathname === '/health' || pathname === '/.well-known/ag-broker-jwks.json') return true;
  if (pathname === '/v1/revocations' || pathname === '/v1/relay/ticket' || pathname === '/v1/swarm/ticket') return true;
  if (pathname.startsWith('/v1/auth/')) return true;
  if (pathname.startsWith('/v1/hosts/')) return true;
  if (pathname.startsWith('/v1/devices/')) return true;
  return false;
}

function jsonError(status: number, error: string, message: string): Response {
  return new Response(JSON.stringify({ error, message }), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

/**
 * Thin front-door Cloudflare Worker (<10 ms CPU Free-Tier safe).
 *
 * Performs zero RSA cryptography or SQLite I/O in the edge isolate and rejects
 * invalid/unauthenticated WebSocket upgrade attempts before waking any Durable Object.
 */
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    // Never expose internal DO endpoints externally
    if (pathname.startsWith('/internal/')) {
      return jsonError(404, 'not_found', 'Not found.');
    }

    // WebSocket relay endpoint: validate Upgrade + hostId + ticket at the front door!
    if (pathname === '/v1/relay/ws') {
      if (request.method.toUpperCase() !== 'GET') {
        return jsonError(405, 'method_not_allowed', 'WebSocket upgrade requires GET.');
      }

      const upgrade = (request.headers.get('upgrade') ?? '').toLowerCase();
      if (upgrade !== 'websocket') {
        return jsonError(400, 'invalid_upgrade', 'Expected Upgrade: websocket header.');
      }

      const hostId = url.searchParams.get('hostId')?.trim() ?? '';
      if (!HOST_ID_REGEX.test(hostId)) {
        return jsonError(
          400,
          'invalid_host_id',
          'Query parameter hostId must be 16 lowercase hex characters.',
        );
      }

      const role = url.searchParams.get('role')?.trim();
      if (role && role !== 'host' && role !== 'caller') {
        return jsonError(400, 'invalid_role', 'Query parameter role must be host or caller.');
      }

      const ticket = url.searchParams.get('ticket')?.trim() ?? '';
      if (!ticket || !ticket.startsWith(RELAY_TICKET_PREFIX)) {
        return jsonError(401, 'missing_ticket', 'Valid RelayConnectTicket is required.');
      }

      try {
        let keys = await getEdgeBrokerKeys(env, false);
        const expectedRole = role === 'host' || role === 'caller' ? role : undefined;
        let check = await verifyRelayConnectTicket({
          ticket,
          brokerKeysByKid: keys,
          expectedTargetHostId: hostId,
          ...(expectedRole ? { expectedRole } : {}),
        });
        if (!check.valid && check.reason.includes('Unknown broker signing key')) {
          keys = await getEdgeBrokerKeys(env, true);
          check = await verifyRelayConnectTicket({
            ticket,
            brokerKeysByKid: keys,
            expectedTargetHostId: hostId,
            ...(expectedRole ? { expectedRole } : {}),
          });
        }
        if (!check.valid) {
          return jsonError(401, 'invalid_ticket', check.reason);
        }

        const stub = env.HOST_RELAY.get(env.HOST_RELAY.idFromName(hostId));
        return await stub.fetch(request);
      } catch (err) {
        if (isQuotaLikeError(err)) {
          return buildQuotaExceededResponse({
            status: 429,
            code: 'relay_quota_exceeded',
            message: 'Cloudflare Workers Free daily quota exceeded on HostRelayDO.',
            resetIso: env.QUOTA_RESET_ISO,
          });
        }
        return buildQuotaExceededResponse({
          status: 503,
          code: 'relay_unavailable',
          message: 'Host relay temporarily unavailable.',
          resetIso: env.QUOTA_RESET_ISO,
        });
      }
    }

    // Distributed E2EE Swarm Board routes: validate ticket structure & swarmId at edge before waking DO
    const swarmMatch = /^\/v1\/swarm\/([^/]+)\/(posts|members|roster|ws)$/.exec(pathname);
    if (swarmMatch) {
      let swarmId: string;
      try {
        swarmId = decodeURIComponent(swarmMatch[1]!);
      } catch {
        return jsonError(400, 'invalid_swarm_id', 'Malformed percent-encoding in swarmId.');
      }
      const action = swarmMatch[2]!;
      if (
        !SWARM_ID_REGEX.test(swarmId) ||
        swarmId.includes('..') ||
        swarmId.endsWith('.') ||
        swarmId.endsWith('.lock')
      ) {
        return jsonError(400, 'invalid_swarm_id', 'Invalid swarmId path parameter.');
      }
      if (action === 'ws') {
        if (request.method.toUpperCase() !== 'GET') {
          return jsonError(405, 'method_not_allowed', 'WebSocket upgrade requires GET.');
        }
        if ((request.headers.get('upgrade') ?? '').toLowerCase() !== 'websocket') {
          return jsonError(400, 'invalid_upgrade', 'Expected Upgrade: websocket header.');
        }
      }
      const authHeader = request.headers.get('authorization')?.trim();
      const rawTicket =
        authHeader && authHeader.toLowerCase().startsWith('bearer ')
          ? authHeader.slice(7).trim()
          : (url.searchParams.get('ticket')?.trim() ?? '');
      if (!rawTicket) {
        return jsonError(401, 'missing_or_invalid_ticket', 'Valid SwarmConnectTicket is required.');
      }
      try {
        let keys = await getEdgeBrokerKeys(env, false);
        let check = await verifySwarmConnectTicket({
          ticket: rawTicket,
          brokerKeysByKid: keys,
          expectedSwarmId: swarmId,
        });
        if (!check.valid && check.reason.includes('Unknown broker signing key')) {
          keys = await getEdgeBrokerKeys(env, true);
          check = await verifySwarmConnectTicket({
            ticket: rawTicket,
            brokerKeysByKid: keys,
            expectedSwarmId: swarmId,
          });
        }
        if (!check.valid) {
          return jsonError(401, 'missing_or_invalid_ticket', check.reason);
        }

        const stub = env.SWARM_BOARD.get(env.SWARM_BOARD.idFromName(check.payload.boardScope));
        return await stub.fetch(request);
      } catch (err) {
        if (isQuotaLikeError(err)) {
          return buildQuotaExceededResponse({
            status: 429,
            code: 'swarm_board_quota_exceeded',
            message: 'Cloudflare Workers Free daily quota exceeded on SwarmBoardDO.',
            resetIso: env.QUOTA_RESET_ISO,
          });
        }
        return buildQuotaExceededResponse({
          status: 503,
          code: 'swarm_board_unavailable',
          message: 'Swarm board temporarily unavailable.',
          resetIso: env.QUOTA_RESET_ISO,
        });
      }
    }

    if (isAuthBrokerPath(pathname)) {
      try {
        const stub = env.AUTH_BROKER.get(env.AUTH_BROKER.idFromName(AUTH_BROKER_NAME));
        return await stub.fetch(request);
      } catch (err) {
        if (isQuotaLikeError(err)) {
          return buildQuotaExceededResponse({
            status: 429,
            code: 'broker_quota_exceeded',
            message: 'Cloudflare Workers Free daily quota exceeded on AuthBrokerDO.',
            resetIso: env.QUOTA_RESET_ISO,
          });
        }
        return buildQuotaExceededResponse({
          status: 503,
          code: 'broker_unavailable',
          message: 'Auth broker temporarily unavailable.',
          resetIso: env.QUOTA_RESET_ISO,
        });
      }
    }

    return jsonError(404, 'not_found', `Unknown route: ${pathname}`);
  },
} satisfies ExportedHandler<Env>;
