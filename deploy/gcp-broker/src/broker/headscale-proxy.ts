/**
 * Headscale v0.25.1+ Admin API proxy helpers for `AuthBroker`.
 *
 * Verified against upstream `juanfont/headscale@v0.25.1` (`proto/headscale/v1/headscale.proto`,
 * `preauthkey.proto`, and `hscontrol/grpcv1.go`):
 * - `GET  /health`
 * - `GET  /api/v1/node`
 * - `POST /api/v1/node/{node_id}/expire`
 * - `DELETE /api/v1/node/{node_id}`
 * - `GET  /api/v1/user`
 * - `GET  /api/v1/routes` (v0.25.1 still uses `/api/v1/routes`; `approve_routes` came later)
 * - `POST /api/v1/routes/{route_id}/enable`
 * - `POST /api/v1/routes/{route_id}/disable`
 * - `GET  /api/v1/apikey`
 * - `GET  /api/v1/preauthkey?user=<user.name>` (`ListPreAuthKeys` looks up via `GetUserByName`)
 * - `POST /api/v1/preauthkey`
 * - `POST /api/v1/preauthkey/expire`
 * - `GET  /api/v1/policy` (supports both `file` and `database` policy modes in v0.25.1)
 *
 * Security invariants:
 * - `HEADSCALE_URL` must be a valid `https://` URL without embedded credentials, query, or fragment.
 * - Redirects are NEVER followed (`redirect: 'manual'`; 3xx responses are rejected as 502).
 * - Upstream responses are capped at 2 MiB to prevent memory exhaustion on Cloud Run.
 * - Overview responses NEVER leak full API key or pre-auth key secret values.
 */

export const HEADSCALE_NUMERIC_ID_REGEX = /^[0-9]{1,20}$/;
export const HEADSCALE_ACL_TAG_REGEX = /^tag:[a-zA-Z0-9._-]{1,64}$/;
export const HEADSCALE_NOT_CONFIGURED_ERROR = 'Headscale Admin API not configured on AuthBroker.';
export const HEADSCALE_KEY_NOT_MINTED_ERROR = 'Headscale Admin API key has not been minted yet.';
export const DEFAULT_HEADSCALE_SECRET_CACHE_TTL_MS = 5 * 60 * 1000;

const SECRET_VERSION_RESOURCE_REGEX =
  /^projects\/[a-zA-Z0-9._-]+\/secrets\/[a-zA-Z0-9._-]+(?:\/versions\/(?:latest|[0-9]+))?$/;
const GCE_METADATA_TOKEN_URL =
  'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token';

export function normalizeHeadscaleSecretVersionResource(
  raw: string | undefined,
): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim().replace(/^\/+|\/+$/g, '');
  if (!trimmed) return undefined;
  if (!SECRET_VERSION_RESOURCE_REGEX.test(trimmed)) {
    throw new Error('HEADSCALE_API_KEY_SECRET_NAME must be a valid Secret Manager resource path.');
  }
  return trimmed.includes('/versions/') ? trimmed : `${trimmed}/versions/latest`;
}

export type ResolveHeadscaleApiKeyResult =
  | { readonly ok: true; readonly apiKey: string; readonly source: 'static' | 'secret_manager' }
  | {
      readonly ok: false;
      readonly status: number;
      readonly error: string;
      readonly message: string;
      readonly notMinted?: boolean | undefined;
    };

/**
 * Resolves the active Headscale Admin API key from either a static env var or a GCP Secret
 * Manager version path (`HEADSCALE_API_KEY_SECRET_NAME`), caching fetched values in memory
 * for 5 minutes with single-flight deduplication and 401 rotation invalidation support.
 */
export class HeadscaleApiKeyResolver {
  readonly #staticApiKey: string | undefined;
  readonly #secretResource: string | undefined;
  readonly #fetchImpl: typeof fetch;
  readonly #cacheTtlMs: number;
  readonly #now: () => number;

  #cached: { readonly apiKey: string; readonly expiresAtMs: number } | null = null;
  #inflight: Promise<ResolveHeadscaleApiKeyResult> | null = null;

  constructor(opts: {
    readonly staticApiKey?: string | undefined;
    readonly secretName?: string | undefined;
    readonly fetchImpl: typeof fetch;
    readonly cacheTtlMs?: number | undefined;
    readonly now?: (() => number) | undefined;
  }) {
    this.#staticApiKey = opts.staticApiKey?.trim() || undefined;
    this.#secretResource = normalizeHeadscaleSecretVersionResource(opts.secretName);
    this.#fetchImpl = opts.fetchImpl;
    this.#cacheTtlMs = Math.max(0, opts.cacheTtlMs ?? DEFAULT_HEADSCALE_SECRET_CACHE_TTL_MS);
    this.#now = opts.now ?? (() => Date.now());
  }

  get supportsRotationRefresh(): boolean {
    return this.#secretResource !== undefined;
  }

  hasAnySource(): boolean {
    return Boolean(this.#staticApiKey || this.#secretResource);
  }

  invalidateCache(): void {
    this.#cached = null;
  }

  async resolve(opts?: { readonly forceRefresh?: boolean | undefined }): Promise<ResolveHeadscaleApiKeyResult> {
    if (!this.#secretResource) {
      if (this.#staticApiKey) {
        return { ok: true, apiKey: this.#staticApiKey, source: 'static' };
      }
      return {
        ok: false,
        status: 503,
        error: 'headscale_not_configured',
        message: HEADSCALE_NOT_CONFIGURED_ERROR,
      };
    }

    const nowMs = this.#now();
    if (!opts?.forceRefresh && this.#cached && this.#cached.expiresAtMs > nowMs) {
      return { ok: true, apiKey: this.#cached.apiKey, source: 'secret_manager' };
    }

    if (opts?.forceRefresh) {
      this.#cached = null;
    }

    if (this.#inflight && !opts?.forceRefresh) {
      return this.#inflight;
    }

    const run = this.#fetchFromSecretManager();
    this.#inflight = run;
    try {
      return await run;
    } finally {
      if (this.#inflight === run) {
        this.#inflight = null;
      }
    }
  }

  async #fetchFromSecretManager(): Promise<ResolveHeadscaleApiKeyResult> {
    const resource = this.#secretResource!;
    let token = '';
    try {
      const tokRes = await this.#fetchImpl(GCE_METADATA_TOKEN_URL, {
        method: 'GET',
        headers: { 'metadata-flavor': 'Google' },
        signal: AbortSignal.timeout(HEADSCALE_DEFAULT_TIMEOUT_MS),
      });
      if (!tokRes.ok) {
        if (this.#staticApiKey) {
          return { ok: true, apiKey: this.#staticApiKey, source: 'static' };
        }
        return {
          ok: false,
          status: 503,
          error: 'headscale_secret_token_failed',
          message: `Failed to acquire GCP metadata access token (HTTP ${tokRes.status}).`,
        };
      }
      const tokJson = (await tokRes.json()) as { access_token?: unknown };
      token = typeof tokJson?.access_token === 'string' ? tokJson.access_token.trim() : '';
      if (!token) {
        throw new Error('Metadata server returned an empty OAuth access token.');
      }

      const secRes = await this.#fetchImpl(
        `https://secretmanager.googleapis.com/v1/${resource}:access`,
        {
          method: 'GET',
          headers: {
            authorization: `Bearer ${token}`,
            accept: 'application/json',
          },
          signal: AbortSignal.timeout(HEADSCALE_DEFAULT_TIMEOUT_MS),
        },
      );
      const text = await readBoundedResponseText(secRes, 256 * 1024);
      let body: Record<string, unknown> = {};
      if (text.trim()) {
        try {
          body = JSON.parse(text) as Record<string, unknown>;
        } catch {
          body = {};
        }
      }

      const errObj = body['error'] as Record<string, unknown> | undefined;
      const errStatus = typeof errObj?.['status'] === 'string' ? errObj['status'] : '';
      if (secRes.status === 404 || errStatus === 'FAILED_PRECONDITION' || errStatus === 'NOT_FOUND') {
        if (this.#staticApiKey) {
          return { ok: true, apiKey: this.#staticApiKey, source: 'static' };
        }
        return {
          ok: false,
          status: 503,
          notMinted: true,
          error: 'headscale_key_not_minted',
          message: HEADSCALE_KEY_NOT_MINTED_ERROR,
        };
      }

      if (!secRes.ok) {
        if (this.#staticApiKey) {
          return { ok: true, apiKey: this.#staticApiKey, source: 'static' };
        }
        return {
          ok: false,
          status: 503,
          error: 'headscale_secret_fetch_failed',
          message: `Secret Manager :access failed (HTTP ${secRes.status}).`,
        };
      }

      const payload = body['payload'] as Record<string, unknown> | undefined;
      const dataB64 = typeof payload?.['data'] === 'string' ? payload['data'].trim() : '';
      if (!dataB64) {
        if (this.#staticApiKey) {
          return { ok: true, apiKey: this.#staticApiKey, source: 'static' };
        }
        return {
          ok: false,
          status: 503,
          notMinted: true,
          error: 'headscale_key_not_minted',
          message: HEADSCALE_KEY_NOT_MINTED_ERROR,
        };
      }

      const decoded = Buffer.from(dataB64, 'base64').toString('utf8').trim();
      if (!decoded) {
        return {
          ok: false,
          status: 503,
          notMinted: true,
          error: 'headscale_key_not_minted',
          message: HEADSCALE_KEY_NOT_MINTED_ERROR,
        };
      }

      this.#cached = {
        apiKey: decoded,
        expiresAtMs: this.#now() + this.#cacheTtlMs,
      };
      return { ok: true, apiKey: decoded, source: 'secret_manager' };
    } catch (err) {
      if (this.#staticApiKey) {
        return { ok: true, apiKey: this.#staticApiKey, source: 'static' };
      }
      const msg = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        status: 503,
        error: 'headscale_secret_fetch_failed',
        message: scrubSecret(msg, token).slice(0, 256),
      };
    }
  }
}

const HEADSCALE_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const HEADSCALE_DEFAULT_TIMEOUT_MS = 5_000;
const HEADSCALE_MAX_USERS_FOR_PREAUTH = 32;

export function validateHeadscaleUrl(raw: string | undefined): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('HEADSCALE_URL must be a valid https:// URL.');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`HEADSCALE_URL must use https:// (got "${parsed.protocol}").`);
  }
  if (!parsed.hostname || parsed.username || parsed.password) {
    throw new Error('HEADSCALE_URL must include a hostname and omit embedded credentials.');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('HEADSCALE_URL must not include query parameters or fragments.');
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${cleanPath}`;
}

export interface SanitizedHeadscaleApiKey {
  readonly id?: string | undefined;
  readonly prefix?: string | undefined;
  readonly expiration?: string | undefined;
  readonly createdAt?: string | undefined;
  readonly lastSeen?: string | undefined;
}

export interface SanitizedHeadscalePreAuthKey {
  readonly id?: string | undefined;
  readonly user?: string | undefined;
  readonly prefix?: string | undefined;
  readonly reusable: boolean;
  readonly ephemeral: boolean;
  readonly used: boolean;
  readonly expiration?: string | undefined;
  readonly createdAt?: string | undefined;
  readonly aclTags: readonly string[];
}

export interface HeadscalePolicySnapshot {
  readonly policy: string;
  readonly updatedAt?: string | undefined;
}

export interface HeadscaleOverviewResponse {
  readonly ok: true;
  readonly configured: true;
  readonly headscaleUrl: string;
  readonly healthy: boolean;
  readonly nodes: readonly unknown[];
  readonly users: readonly unknown[];
  readonly routes: readonly unknown[];
  readonly preauthKeys: readonly SanitizedHeadscalePreAuthKey[];
  readonly apiKeys: readonly SanitizedHeadscaleApiKey[];
  readonly policy: HeadscalePolicySnapshot | null;
  readonly warnings?: readonly string[] | undefined;
}

export type HeadscaleFetchResult =
  | { readonly ok: true; readonly status: number; readonly data: Record<string, unknown> }
  | {
      readonly ok: false;
      readonly status: number;
      readonly upstreamStatus?: number | undefined;
      readonly error: string;
      readonly message: string;
    };

function scrubSecret(text: string, secret: string): string {
  if (!secret || !text) return text;
  return text.split(secret).join('[REDACTED]');
}

async function readBoundedResponseText(resp: Response, maxBytes: number): Promise<string> {
  const cl = resp.headers.get('content-length');
  if (cl !== null) {
    const parsed = Number(cl);
    if (Number.isFinite(parsed) && parsed > maxBytes) {
      throw new Error('Upstream response exceeded size limit.');
    }
  }
  if (!resp.body) {
    const text = await resp.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new Error('Upstream response exceeded size limit.');
    }
    return text;
  }
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error('Upstream response exceeded size limit.');
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

export async function headscaleRequest(opts: {
  readonly baseUrl: string;
  readonly apiKey: string;
  readonly fetchImpl: typeof fetch;
  readonly pathAndQuery: string;
  readonly method?: 'GET' | 'POST' | 'DELETE' | 'PUT' | undefined;
  readonly body?: unknown | undefined;
  readonly timeoutMs?: number | undefined;
}): Promise<HeadscaleFetchResult> {
  const url = `${opts.baseUrl}${opts.pathAndQuery}`;
  const method = opts.method ?? 'GET';
  const headers: Record<string, string> = {
    authorization: `Bearer ${opts.apiKey}`,
    accept: 'application/json',
  };
  let serializedBody: string | undefined;
  if (opts.body !== undefined) {
    headers['content-type'] = 'application/json; charset=utf-8';
    serializedBody = JSON.stringify(opts.body);
  }

  let resp: Response;
  try {
    resp = await opts.fetchImpl(url, {
      method,
      headers,
      ...(serializedBody !== undefined ? { body: serializedBody } : {}),
      redirect: 'manual',
      signal: AbortSignal.timeout(opts.timeoutMs ?? HEADSCALE_DEFAULT_TIMEOUT_MS),
    });
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      status: 502,
      error: 'headscale_unreachable',
      message: scrubSecret(rawMsg, opts.apiKey).slice(0, 256),
    };
  }

  if (resp.status >= 300 && resp.status < 400) {
    return {
      ok: false,
      status: 502,
      upstreamStatus: resp.status,
      error: 'headscale_redirect_rejected',
      message: `Headscale Admin API returned unexpected redirect (HTTP ${resp.status}).`,
    };
  }

  let text: string;
  try {
    text = await readBoundedResponseText(resp, HEADSCALE_MAX_RESPONSE_BYTES);
  } catch (err) {
    return {
      ok: false,
      status: 502,
      upstreamStatus: resp.status,
      error: 'headscale_response_too_large',
      message: err instanceof Error ? err.message : 'Upstream response error.',
    };
  }

  let parsed: Record<string, unknown> = {};
  if (text.trim()) {
    try {
      const json = JSON.parse(text) as unknown;
      if (json && typeof json === 'object' && !Array.isArray(json)) {
        parsed = json as Record<string, unknown>;
      }
    } catch {
      if (resp.ok) {
        return {
          ok: false,
          status: 502,
          upstreamStatus: resp.status,
          error: 'headscale_invalid_json',
          message: 'Headscale Admin API returned malformed JSON.',
        };
      }
    }
  }

  if (!resp.ok) {
    const rawErr =
      typeof parsed['message'] === 'string'
        ? parsed['message']
        : typeof parsed['error'] === 'string'
          ? parsed['error']
          : text.trim() || `Headscale returned HTTP ${resp.status}.`;
    const mappedStatus = resp.status >= 400 && resp.status < 500 ? resp.status : 502;
    return {
      ok: false,
      status: mappedStatus,
      upstreamStatus: resp.status,
      error: 'headscale_upstream_error',
      message: scrubSecret(rawErr, opts.apiKey).slice(0, 256),
    };
  }

  return { ok: true, status: resp.status, data: parsed };
}

function asOptionalString(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

export function sanitizeHeadscaleApiKey(raw: unknown): SanitizedHeadscaleApiKey | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const id = asOptionalString(r['id']);
  const prefix = asOptionalString(r['prefix']);
  const expiration = asOptionalString(r['expiration']);
  const createdAt = asOptionalString(r['createdAt'] ?? r['created_at']);
  const lastSeen = asOptionalString(r['lastSeen'] ?? r['last_seen']);
  return {
    ...(id !== undefined ? { id } : {}),
    ...(prefix !== undefined ? { prefix } : {}),
    ...(expiration !== undefined ? { expiration } : {}),
    ...(createdAt !== undefined ? { createdAt } : {}),
    ...(lastSeen !== undefined ? { lastSeen } : {}),
  };
}

export function sanitizeHeadscalePreAuthKey(
  raw: unknown,
  fallbackUser?: string,
): SanitizedHeadscalePreAuthKey | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const id = asOptionalString(r['id']);
  const user = asOptionalString(r['user']) ?? fallbackUser;
  const explicitPrefix = asOptionalString(r['prefix']);
  const rawKey = typeof r['key'] === 'string' ? r['key'] : undefined;
  // Never leak full key values; only derive an 8-char prefix when the key is at least 16 chars.
  const prefix =
    explicitPrefix !== undefined
      ? explicitPrefix.slice(0, 12)
      : rawKey && rawKey.length >= 16
        ? rawKey.slice(0, 8)
        : undefined;
  const expiration = asOptionalString(r['expiration']);
  const createdAt = asOptionalString(r['createdAt'] ?? r['created_at']);
  const rawTags = r['aclTags'] ?? r['acl_tags'];
  const aclTags = Array.isArray(rawTags)
    ? rawTags.filter((t): t is string => typeof t === 'string')
    : [];
  return {
    ...(id !== undefined ? { id } : {}),
    ...(user !== undefined ? { user } : {}),
    ...(prefix !== undefined ? { prefix } : {}),
    reusable: r['reusable'] === true,
    ephemeral: r['ephemeral'] === true,
    used: r['used'] === true,
    ...(expiration !== undefined ? { expiration } : {}),
    ...(createdAt !== undefined ? { createdAt } : {}),
    aclTags,
  };
}

/**
 * Redacts embedded `preAuthKey` / `pre_auth_key` secret values on Headscale v0.25.1 `Node`
 * objects (`node.proto:33`, populated via `node.AuthKey.Proto()` with plaintext `key`).
 */
export function sanitizeHeadscaleNode(raw: unknown): unknown {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return raw;
  const out: Record<string, unknown> = { ...(raw as Record<string, unknown>) };
  if ('preAuthKey' in out) {
    if (out['preAuthKey'] === undefined) {
      delete out['preAuthKey'];
    } else {
      out['preAuthKey'] = sanitizeHeadscalePreAuthKey(out['preAuthKey']);
    }
  }
  if ('pre_auth_key' in out) {
    if (out['pre_auth_key'] === undefined) {
      delete out['pre_auth_key'];
    } else {
      out['pre_auth_key'] = sanitizeHeadscalePreAuthKey(out['pre_auth_key']);
    }
  }
  return out;
}

/**
 * Redacts embedded `Node` (and legacy `machine`) pre-auth key secrets on Headscale `Route` objects.
 */
export function sanitizeHeadscaleRoute(raw: unknown): unknown {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return raw;
  const out: Record<string, unknown> = { ...(raw as Record<string, unknown>) };
  if ('node' in out && out['node'] !== null && out['node'] !== undefined) {
    out['node'] = sanitizeHeadscaleNode(out['node']);
  }
  if ('machine' in out && out['machine'] !== null && out['machine'] !== undefined) {
    out['machine'] = sanitizeHeadscaleNode(out['machine']);
  }
  return out;
}

export async function fetchHeadscaleOverview(opts: {
  readonly baseUrl: string;
  readonly apiKey: string;
  readonly fetchImpl: typeof fetch;
  readonly timeoutMs?: number | undefined;
  readonly onUnauthorized?: (() => void) | undefined;
}): Promise<HeadscaleOverviewResponse> {
  const call = async (pathAndQuery: string) => {
    const res = await headscaleRequest({
      baseUrl: opts.baseUrl,
      apiKey: opts.apiKey,
      fetchImpl: opts.fetchImpl,
      pathAndQuery,
      method: 'GET',
      timeoutMs: opts.timeoutMs,
    });
    if (!res.ok && res.upstreamStatus === 401) {
      opts.onUnauthorized?.();
    }
    return res;
  };

  const [healthRes, nodesRes, usersRes, routesRes, apiKeysRes, policyRes] = await Promise.all([
    call('/health'),
    call('/api/v1/node'),
    call('/api/v1/user'),
    call('/api/v1/routes'),
    call('/api/v1/apikey'),
    call('/api/v1/policy'),
  ]);

  const warnings: string[] = [];

  const healthy =
    healthRes.ok &&
    healthRes.data['databaseConnectivity'] !== false &&
    healthRes.data['database_connectivity'] !== false;
  if (!healthRes.ok) warnings.push(`health: ${healthRes.message}`);

  const nodes =
    nodesRes.ok && Array.isArray(nodesRes.data['nodes'])
      ? nodesRes.data['nodes'].map((n) => sanitizeHeadscaleNode(n))
      : [];
  if (!nodesRes.ok) warnings.push(`nodes: ${nodesRes.message}`);

  const users = usersRes.ok && Array.isArray(usersRes.data['users']) ? usersRes.data['users'] : [];
  if (!usersRes.ok) warnings.push(`users: ${usersRes.message}`);

  const routes =
    routesRes.ok && Array.isArray(routesRes.data['routes'])
      ? routesRes.data['routes'].map((r) => sanitizeHeadscaleRoute(r))
      : [];
  if (!routesRes.ok) warnings.push(`routes: ${routesRes.message}`);

  const rawApiKeys = apiKeysRes.ok ? (apiKeysRes.data['apiKeys'] ?? apiKeysRes.data['api_keys']) : [];
  const apiKeys: SanitizedHeadscaleApiKey[] = Array.isArray(rawApiKeys)
    ? rawApiKeys
        .map((k) => sanitizeHeadscaleApiKey(k))
        .filter((k): k is SanitizedHeadscaleApiKey => k !== null)
    : [];
  if (!apiKeysRes.ok) warnings.push(`apiKeys: ${apiKeysRes.message}`);

  let policy: HeadscalePolicySnapshot | null = null;
  if (policyRes.ok && typeof policyRes.data['policy'] === 'string') {
    const updatedAt = asOptionalString(policyRes.data['updatedAt'] ?? policyRes.data['updated_at']);
    policy = {
      policy: policyRes.data['policy'],
      ...(updatedAt !== undefined ? { updatedAt } : {}),
    };
  } else if (!policyRes.ok) {
    warnings.push(`policy: ${policyRes.message}`);
  }

  // Headscale v0.25.1 ListPreAuthKeys requires `?user=<name>` (calls GetUserByName).
  const userNames: string[] = [];
  for (const u of users) {
    if (userNames.length >= HEADSCALE_MAX_USERS_FOR_PREAUTH) break;
    if (u && typeof u === 'object' && !Array.isArray(u)) {
      const name = (u as Record<string, unknown>)['name'];
      if (typeof name === 'string' && name.trim()) {
        userNames.push(name.trim());
      }
    }
  }

  const preauthKeys: SanitizedHeadscalePreAuthKey[] = [];
  if (userNames.length > 0) {
    const preauthResults = await Promise.all(
      userNames.map(async (name) => ({
        name,
        res: await call(`/api/v1/preauthkey?user=${encodeURIComponent(name)}`),
      })),
    );
    for (const { name, res } of preauthResults) {
      if (!res.ok) {
        warnings.push(`preauthKeys(${name}): ${res.message}`);
        continue;
      }
      const rawList = res.data['preAuthKeys'] ?? res.data['pre_auth_keys'];
      if (!Array.isArray(rawList)) continue;
      for (const item of rawList) {
        const sanitized = sanitizeHeadscalePreAuthKey(item, name);
        if (sanitized) preauthKeys.push(sanitized);
      }
    }
  }

  return {
    ok: true,
    configured: true,
    headscaleUrl: opts.baseUrl,
    healthy,
    nodes,
    users,
    routes,
    preauthKeys,
    apiKeys,
    policy,
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}
