import {
  BrokerHttpError,
  DEFAULT_BROKER_TIMEOUT_MS,
  HeadscaleCreatePreauthKeyResponseSchema,
  HeadscaleOverviewSchema,
  HubMetricsPostResponseSchema,
  HubMetricsQueryResponseSchema,
  HubStateConflictResponseSchema,
  HubStateGetResponseSchema,
  HubStatePutResponseSchema,
  isLoopbackOrigin,
  MAX_BROKER_RESPONSE_BYTES,
  normalizeBrokerOrigin,
  normalizeRelayOrigin,
  POP_HEADER_ATTESTATION,
  RemoteHubStatusSchema,
  signHttpPopHeaders,
  type Ed25519KeyPair,
  type GoogleOidcBrokerAttestation,
  type HeadscaleCreatePreauthKeyRequest,
  type HeadscaleCreatePreauthKeyResponse,
  type HeadscaleExpirePreauthKeyRequest,
  type HeadscaleOverview,
  type HubMetricsPostRequest,
  type HubMetricsPostResponse,
  type HubMetricsQueryResponse,
  type HubMetricsRange,
  type HubStateConflictResponse,
  type HubStateGetResponse,
  type HubStatePutResponse,
  type HubSyncEnvelope,
  type PopHttpMethod,
  type PruneSwarmRequest,
  type RelayDisconnectRequest,
  type RemoteHubStatus,
  type RemoveRevocationRequest,
} from '@ag-remote/protocol';

const HEADSCALE_NUMERIC_ID_RE = /^[0-9]{1,20}$/;
const SAFE_HOST_ID_RE = /^[a-zA-Z0-9._-]{1,128}$/;

export interface SignedBrokerAuthOptions {
  readonly brokerUrl: string;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
}

export interface HealthProbeResult {
  readonly ok: boolean;
  readonly statusCode?: number | undefined;
  readonly rttMs: number;
  readonly service?: string | undefined;
  readonly version?: string | undefined;
  readonly activeKeyId?: string | undefined;
  readonly relayOrigin?: string | undefined;
  readonly data?: Record<string, unknown> | undefined;
  readonly error?: string | undefined;
}

async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const fallback = await res.text();
    if (Buffer.byteLength(fallback, 'utf8') > maxBytes) {
      throw new BrokerHttpError(
        res.status,
        `Broker response exceeded ${maxBytes} byte limit.`,
        'response_too_large',
      );
    }
    return fallback;
  }
  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        void reader.cancel().catch(() => {});
        throw new BrokerHttpError(
          res.status,
          `Broker response exceeded ${maxBytes} byte limit.`,
          'response_too_large',
        );
      }
      chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

function parseJsonObject(text: string): Record<string, unknown> | null {
  if (!text.trim()) return null;
  try {
    const parsed = JSON.parse(text) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function buildBrokerError(status: number, bodyText: string): BrokerHttpError {
  const parsed = parseJsonObject(bodyText);
  const code = typeof parsed?.['error'] === 'string' ? parsed['error'] : undefined;
  const message =
    typeof parsed?.['message'] === 'string' && parsed['message'].trim()
      ? parsed['message'].trim()
      : code
        ? `Broker HTTP ${status}: ${code}`
        : `Broker HTTP ${status}: ${bodyText.slice(0, 256)}`;
  return new BrokerHttpError(status, message, code, bodyText);
}

function encodeAttestationHeader(attestation: GoogleOidcBrokerAttestation): string {
  return Buffer.from(JSON.stringify(attestation), 'utf8').toString('base64url');
}

async function signedBrokerRequest(opts: {
  readonly brokerUrl: string;
  readonly method: PopHttpMethod;
  readonly pathAndQuery: string;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly bodyObj?: unknown;
  readonly allowedStatuses?: readonly number[] | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
}): Promise<{ readonly status: number; readonly data: unknown; readonly rttMs: number }> {
  const origin = normalizeBrokerOrigin(opts.brokerUrl);
  const attOrigin = normalizeBrokerOrigin(opts.attestation.brokerUrl);
  if (attOrigin !== origin) {
    throw new Error(
      `Security refusal: attestation broker "${attOrigin}" does not match target broker origin "${origin}".`,
    );
  }
  const reqUrl = new URL(opts.pathAndQuery, origin);
  if (reqUrl.origin !== origin) {
    throw new Error(
      `Security refusal: request path resolved to unexpected origin "${reqUrl.origin}" (expected "${origin}").`,
    );
  }
  const canonicalPathAndQuery = `${reqUrl.pathname}${reqUrl.search}`;
  const bodyStr = opts.bodyObj !== undefined ? JSON.stringify(opts.bodyObj) : undefined;

  const popHeaders = signHttpPopHeaders({
    method: opts.method,
    pathAndQuery: canonicalPathAndQuery,
    targetHostId: origin,
    peerHostId: opts.identity.hostId,
    privateKeyPem: opts.identity.privateKeyPem,
    ...(bodyStr !== undefined ? { body: bodyStr } : {}),
  });

  const headers: Record<string, string> = {
    accept: 'application/json',
    ...(bodyStr !== undefined ? { 'content-type': 'application/json; charset=utf-8' } : {}),
    [POP_HEADER_ATTESTATION]: encodeAttestationHeader(opts.attestation),
    ...popHeaders,
  };

  const doFetch = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_BROKER_TIMEOUT_MS;
  const signal =
    typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(timeoutMs) : undefined;

  const startedAt = performance.now();
  const res = await doFetch(reqUrl.toString(), {
    method: opts.method,
    headers,
    redirect: 'error',
    ...(bodyStr !== undefined ? { body: bodyStr } : {}),
    ...(signal !== undefined ? { signal } : {}),
  });
  const text = await readBoundedText(res, MAX_BROKER_RESPONSE_BYTES);
  const rttMs = Math.max(0, Math.round(performance.now() - startedAt));

  const allowed = res.ok || (opts.allowedStatuses?.includes(res.status) ?? false);
  if (!allowed) {
    throw buildBrokerError(res.status, text);
  }

  let data: unknown = null;
  if (text.trim().length > 0) {
    try {
      data = JSON.parse(text);
    } catch {
      throw new BrokerHttpError(
        res.status,
        `Broker returned malformed JSON (HTTP ${res.status}).`,
        'invalid_json',
        text,
      );
    }
  }
  return { status: res.status, data, rttMs };
}

export async function probeServiceHealth(
  rawOrigin: string,
  opts: {
    readonly allowLoopbackPlaintext?: boolean | undefined;
    readonly fetchImpl?: typeof fetch | undefined;
    readonly timeoutMs?: number | undefined;
  } = {},
): Promise<HealthProbeResult> {
  const startedAt = performance.now();
  let origin: string;
  try {
    origin = normalizeRelayOrigin(rawOrigin, {
      allowLoopbackPlaintext: opts.allowLoopbackPlaintext ?? isLoopbackOrigin(rawOrigin),
    });
  } catch (err) {
    return {
      ok: false,
      rttMs: 0,
      error: err instanceof Error ? err.message : String(err),
    };
  }

  const doFetch = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? 5_000;
  const signal =
    typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(timeoutMs) : undefined;
  try {
    const res = await doFetch(`${origin}/health`, {
      method: 'GET',
      headers: { accept: 'application/json' },
      redirect: 'error',
      ...(signal !== undefined ? { signal } : {}),
    });
    const text = await readBoundedText(res, 64 * 1024);
    const rttMs = Math.max(0, Math.round(performance.now() - startedAt));
    const parsed = parseJsonObject(text);
    const service = typeof parsed?.['service'] === 'string' ? parsed['service'] : undefined;
    const version = typeof parsed?.['version'] === 'string' ? parsed['version'] : undefined;
    const activeKeyId =
      typeof parsed?.['activeKeyId'] === 'string' ? parsed['activeKeyId'] : undefined;
    const relayOrigin =
      typeof parsed?.['relayOrigin'] === 'string' ? parsed['relayOrigin'] : undefined;
    const bodyOk = parsed && 'ok' in parsed ? parsed['ok'] === true : res.ok;
    const ok = res.ok && bodyOk;
    return {
      ok,
      statusCode: res.status,
      rttMs,
      ...(service !== undefined ? { service } : {}),
      ...(version !== undefined ? { version } : {}),
      ...(activeKeyId !== undefined ? { activeKeyId } : {}),
      ...(relayOrigin !== undefined ? { relayOrigin } : {}),
      ...(parsed !== null ? { data: parsed } : {}),
      ...(!ok
        ? {
            error:
              typeof parsed?.['error'] === 'string'
                ? parsed['error']
                : `Health check returned HTTP ${res.status}`,
          }
        : {}),
    };
  } catch (err) {
    return {
      ok: false,
      rttMs: Math.max(0, Math.round(performance.now() - startedAt)),
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function fetchRemoteHubStatus(
  opts: SignedBrokerAuthOptions,
): Promise<{ readonly status: RemoteHubStatus; readonly rttMs: number }> {
  const { data, rttMs } = await signedBrokerRequest({
    ...opts,
    method: 'GET',
    pathAndQuery: '/v1/status',
  });
  return {
    status: RemoteHubStatusSchema.parse(data),
    rttMs,
  };
}

export async function getBrokerHubState(
  opts: SignedBrokerAuthOptions,
): Promise<HubStateGetResponse> {
  const { data } = await signedBrokerRequest({
    ...opts,
    method: 'GET',
    pathAndQuery: '/v1/hub-state',
  });
  return HubStateGetResponseSchema.parse(data);
}

export type PutBrokerHubStateResult =
  | { readonly conflict: false; readonly result: HubStatePutResponse }
  | { readonly conflict: true; readonly result: HubStateConflictResponse };

export async function putBrokerHubState(
  opts: SignedBrokerAuthOptions & {
    readonly expectedRevision: number;
    readonly updatedByHostId: string;
    readonly envelope: HubSyncEnvelope;
  },
): Promise<PutBrokerHubStateResult> {
  const { status, data } = await signedBrokerRequest({
    ...opts,
    method: 'PUT',
    pathAndQuery: '/v1/hub-state',
    bodyObj: {
      expectedRevision: opts.expectedRevision,
      updatedByHostId: opts.updatedByHostId,
      envelope: opts.envelope,
    },
    allowedStatuses: [409],
  });
  if (status === 409) {
    return { conflict: true, result: HubStateConflictResponseSchema.parse(data) };
  }
  return { conflict: false, result: HubStatePutResponseSchema.parse(data) };
}

export async function postBrokerMetrics(
  opts: SignedBrokerAuthOptions & { readonly bucket: HubMetricsPostRequest },
): Promise<HubMetricsPostResponse> {
  const { data } = await signedBrokerRequest({
    ...opts,
    method: 'POST',
    pathAndQuery: '/v1/metrics',
    bodyObj: opts.bucket,
  });
  return HubMetricsPostResponseSchema.parse(data);
}

export async function getBrokerMetrics(
  opts: SignedBrokerAuthOptions & {
    readonly range?: HubMetricsRange | undefined;
    readonly sourceId?: string | undefined;
  },
): Promise<HubMetricsQueryResponse> {
  const qs = new URLSearchParams();
  if (opts.range) qs.set('range', opts.range);
  if (opts.sourceId) qs.set('sourceId', opts.sourceId);
  const query = qs.toString();
  const { data } = await signedBrokerRequest({
    ...opts,
    method: 'GET',
    pathAndQuery: query ? `/v1/metrics?${query}` : '/v1/metrics',
  });
  return HubMetricsQueryResponseSchema.parse(data);
}

function assertSafeHostId(raw: string): string {
  const trimmed = raw.trim();
  if (!SAFE_HOST_ID_RE.test(trimmed) || trimmed === '.' || trimmed === '..') {
    throw new Error(`Invalid hostId "${raw}".`);
  }
  return trimmed;
}

function assertHeadscaleNumericId(raw: string, label: string): string {
  const trimmed = raw.trim();
  if (!HEADSCALE_NUMERIC_ID_RE.test(trimmed)) {
    throw new Error(`Invalid Headscale ${label} "${raw}" (expected 1-20 ASCII digits).`);
  }
  return trimmed;
}

export async function postRemoteRelayDisconnect(
  opts: SignedBrokerAuthOptions & RelayDisconnectRequest,
): Promise<Record<string, unknown>> {
  const hostId = assertSafeHostId(opts.hostId);
  const { data } = await signedBrokerRequest({
    ...opts,
    method: 'POST',
    pathAndQuery: '/v1/relay/disconnect',
    bodyObj: {
      hostId,
      ...(opts.connIdHex !== undefined ? { connIdHex: opts.connIdHex } : {}),
      ...(opts.reason !== undefined ? { reason: opts.reason } : {}),
    },
  });
  return (data && typeof data === 'object' ? data : { ok: true }) as Record<string, unknown>;
}

export async function deleteRemoteHost(
  opts: SignedBrokerAuthOptions & { readonly hostId: string },
): Promise<Record<string, unknown>> {
  const hostId = assertSafeHostId(opts.hostId);
  const { data } = await signedBrokerRequest({
    ...opts,
    method: 'DELETE',
    pathAndQuery: `/v1/hosts/${encodeURIComponent(hostId)}`,
  });
  return (data && typeof data === 'object' ? data : { ok: true, deleted: true, hostId }) as Record<
    string,
    unknown
  >;
}

export async function postRemoteRemoveRevocation(
  opts: SignedBrokerAuthOptions & RemoveRevocationRequest,
): Promise<Record<string, unknown>> {
  const targetId = assertSafeHostId(opts.targetId);
  const { data } = await signedBrokerRequest({
    ...opts,
    method: 'POST',
    pathAndQuery: '/v1/revocations/remove',
    bodyObj: { targetId },
  });
  return (data && typeof data === 'object' ? data : { ok: true, removed: true, targetId }) as Record<
    string,
    unknown
  >;
}

export async function postRemotePruneSwarm(
  opts: SignedBrokerAuthOptions & PruneSwarmRequest,
): Promise<Record<string, unknown>> {
  const swarmId = opts.swarmId.trim();
  if (!swarmId || swarmId.length > 128 || swarmId.includes('..') || swarmId.includes('/')) {
    throw new Error(`Invalid swarmId "${opts.swarmId}".`);
  }
  const { data } = await signedBrokerRequest({
    ...opts,
    method: 'POST',
    pathAndQuery: '/v1/swarms/prune',
    bodyObj: { swarmId },
  });
  return (data && typeof data === 'object' ? data : { ok: true, swarmId }) as Record<
    string,
    unknown
  >;
}

export async function getHeadscaleOverview(
  opts: SignedBrokerAuthOptions,
): Promise<HeadscaleOverview> {
  const { status, data } = await signedBrokerRequest({
    ...opts,
    method: 'GET',
    pathAndQuery: '/v1/headscale/overview',
    allowedStatuses: [503],
  });
  if (status === 503) {
    const rec =
      data && typeof data === 'object' && !Array.isArray(data)
        ? (data as Record<string, unknown>)
        : null;
    const error =
      typeof rec?.['error'] === 'string' && rec['error'].trim()
        ? rec['error'].trim()
        : 'Headscale Admin API is not configured on this AuthBroker.';
    return { ok: false, configured: false, error };
  }
  return HeadscaleOverviewSchema.parse(data);
}

export async function postHeadscaleNodeAction(
  opts: SignedBrokerAuthOptions & {
    readonly nodeId: string;
    readonly action: 'expire' | 'delete';
  },
): Promise<Record<string, unknown>> {
  const nodeId = assertHeadscaleNumericId(opts.nodeId, 'nodeId');
  const isDelete = opts.action === 'delete';
  const { data } = await signedBrokerRequest({
    ...opts,
    method: isDelete ? 'DELETE' : 'POST',
    pathAndQuery: isDelete
      ? `/v1/headscale/nodes/${encodeURIComponent(nodeId)}`
      : `/v1/headscale/nodes/${encodeURIComponent(nodeId)}/expire`,
  });
  return (data && typeof data === 'object' ? data : { ok: true, nodeId }) as Record<
    string,
    unknown
  >;
}

export async function postHeadscaleRouteAction(
  opts: SignedBrokerAuthOptions & {
    readonly routeId: string;
    readonly action: 'enable' | 'disable';
  },
): Promise<Record<string, unknown>> {
  const routeId = assertHeadscaleNumericId(opts.routeId, 'routeId');
  const { data } = await signedBrokerRequest({
    ...opts,
    method: 'POST',
    pathAndQuery: `/v1/headscale/routes/${encodeURIComponent(routeId)}/${opts.action}`,
  });
  return (
    data && typeof data === 'object'
      ? data
      : { ok: true, routeId, enabled: opts.action === 'enable' }
  ) as Record<string, unknown>;
}

export async function postHeadscaleCreatePreauthKey(
  opts: SignedBrokerAuthOptions & HeadscaleCreatePreauthKeyRequest,
): Promise<HeadscaleCreatePreauthKeyResponse> {
  const { data } = await signedBrokerRequest({
    ...opts,
    method: 'POST',
    pathAndQuery: '/v1/headscale/preauthkeys',
    bodyObj: {
      user: opts.user,
      ...(opts.reusable !== undefined ? { reusable: opts.reusable } : {}),
      ...(opts.ephemeral !== undefined ? { ephemeral: opts.ephemeral } : {}),
      ...(opts.expiration !== undefined ? { expiration: opts.expiration } : {}),
      ...(opts.aclTags !== undefined ? { aclTags: [...opts.aclTags] } : {}),
    },
  });
  return HeadscaleCreatePreauthKeyResponseSchema.parse(data);
}

export async function postHeadscaleExpirePreauthKey(
  opts: SignedBrokerAuthOptions & HeadscaleExpirePreauthKeyRequest,
): Promise<Record<string, unknown>> {
  const { data } = await signedBrokerRequest({
    ...opts,
    method: 'POST',
    pathAndQuery: '/v1/headscale/preauthkeys/expire',
    bodyObj: {
      user: opts.user,
      key: opts.key,
    },
  });
  return (data && typeof data === 'object' ? data : { ok: true }) as Record<string, unknown>;
}
