import { createPublicKey, type KeyObject } from 'node:crypto';
import { normalizeOrigin } from '../shared/crypto.js';
import type { BrokerJwksResponse } from '../shared/types.js';

const DEFAULT_JWKS_CACHE_TTL_MS = 5 * 60 * 1000;

/**
 * Fetches and caches Ed25519 broker public keys from `GET /.well-known/ag-broker-jwks.json`
 * on the Cloud Run AuthBroker, supporting zero-downtime Cloud KMS `CryptoKeyVersion` rotation.
 */
export class BrokerJwksCache {
  readonly #brokerOrigin: string;
  readonly #fetchImpl: typeof fetch;
  readonly #ttlMs: number;
  #keys: Map<string, KeyObject> | null = null;
  #fetchedAtMs = 0;

  constructor(opts: {
    readonly brokerPublicOrigin: string;
    readonly fetchImpl?: typeof fetch | undefined;
    readonly ttlMs?: number | undefined;
  }) {
    this.#brokerOrigin = normalizeOrigin(opts.brokerPublicOrigin);
    this.#fetchImpl = opts.fetchImpl ?? globalThis.fetch;
    this.#ttlMs = opts.ttlMs ?? DEFAULT_JWKS_CACHE_TTL_MS;
  }

  async getKeys(forceRefresh = false): Promise<ReadonlyMap<string, KeyObject>> {
    const nowMs = Date.now();
    if (!forceRefresh && this.#keys !== null && nowMs - this.#fetchedAtMs < this.#ttlMs) {
      return this.#keys;
    }

    const resp = await this.#fetchImpl(`${this.#brokerOrigin}/.well-known/ag-broker-jwks.json`, {
      method: 'GET',
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(10_000),
    });
    if (!resp.ok) {
      throw new Error(`Failed to fetch AuthBroker JWKS (HTTP ${resp.status}).`);
    }
    const body = (await resp.json()) as BrokerJwksResponse;
    if (!body || body.schemaVersion !== 1 || !Array.isArray(body.keys)) {
      throw new Error('Malformed AuthBroker JWKS response.');
    }

    const map = new Map<string, KeyObject>();
    for (const k of body.keys) {
      if (k.kty === 'OKP' && k.crv === 'Ed25519' && typeof k.kid === 'string' && typeof k.publicKeyPem === 'string') {
        map.set(k.kid, createPublicKey(k.publicKeyPem));
      }
    }
    this.#keys = map;
    this.#fetchedAtMs = nowMs;
    return map;
  }
}
