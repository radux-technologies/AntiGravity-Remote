import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  type KeyObject,
} from 'node:crypto';
import { KeyManagementServiceClient } from '@google-cloud/kms';
import { extractEd25519KeyInfoFromPem } from './crypto.js';
import type { LoadedBrokerPublicKey } from './types.js';

export interface BrokerKeyRingSnapshot {
  readonly active: LoadedBrokerPublicKey;
  readonly all: readonly LoadedBrokerPublicKey[];
  readonly byKid: ReadonlyMap<string, LoadedBrokerPublicKey>;
}

/**
 * Abstraction for Ed25519 Broker signing keys.
 * - Production on GCP: `CloudKmsEd25519Signer` (`EC_SIGN_ED25519` — private keys never leave Cloud KMS).
 * - Tests / Local dev: `LocalEd25519Signer` (in-memory Node Ed25519 keys with multi-version rotation support).
 */
export interface BrokerKeySigner {
  getKeys(forceRefresh?: boolean): Promise<BrokerKeyRingSnapshot>;
  signEd25519(kid: string, messageBytes: Uint8Array): Promise<Uint8Array>;
}

const KMS_KEY_CACHE_TTL_MS = 5 * 60 * 1000;

export interface CloudKmsEd25519SignerOptions {
  /** Full CryptoKey resource name: `projects/<p>/locations/<l>/keyRings/<kr>/cryptoKeys/<ck>` */
  readonly cryptoKeyName: string;
  readonly client?: KeyManagementServiceClient | undefined;
  readonly cacheTtlMs?: number | undefined;
}

export class CloudKmsEd25519Signer implements BrokerKeySigner {
  readonly #cryptoKeyName: string;
  readonly #client: KeyManagementServiceClient;
  readonly #cacheTtlMs: number;
  #cached: { readonly snapshot: BrokerKeyRingSnapshot; readonly fetchedAtMs: number } | null = null;

  constructor(opts: CloudKmsEd25519SignerOptions) {
    if (!opts.cryptoKeyName.trim()) {
      throw new Error('CloudKmsEd25519Signer requires a non-empty cryptoKeyName.');
    }
    this.#cryptoKeyName = opts.cryptoKeyName.trim();
    this.#client = opts.client ?? new KeyManagementServiceClient();
    this.#cacheTtlMs = opts.cacheTtlMs ?? KMS_KEY_CACHE_TTL_MS;
  }

  async getKeys(forceRefresh = false): Promise<BrokerKeyRingSnapshot> {
    const nowMs = Date.now();
    if (!forceRefresh && this.#cached && nowMs - this.#cached.fetchedAtMs < this.#cacheTtlMs) {
      return this.#cached.snapshot;
    }

    const [versions] = await this.#client.listCryptoKeyVersions({
      parent: this.#cryptoKeyName,
      filter: 'state=ENABLED',
    });

    const enabledVersions = versions
      .filter((v) => typeof v.name === 'string' && v.name.length > 0)
      .map((v) => {
        const secs = Number(v.createTime?.seconds ?? 0);
        const nanos = Number(v.createTime?.nanos ?? 0);
        return {
          name: v.name!,
          createdAtMs: Number.isFinite(secs) && secs > 0 ? secs * 1000 + Math.floor(nanos / 1e6) : nowMs,
        };
      })
      .sort((a, b) => b.createdAtMs - a.createdAtMs);

    if (enabledVersions.length === 0) {
      throw new Error(`No ENABLED CryptoKeyVersions found for KMS key "${this.#cryptoKeyName}".`);
    }

    const loaded: LoadedBrokerPublicKey[] = [];
    for (let i = 0; i < enabledVersions.length; i++) {
      const ver = enabledVersions[i]!;
      const [pubResp] = await this.#client.getPublicKey({ name: ver.name });
      const pem = pubResp.pem?.trim();
      if (!pem) {
        throw new Error(`Cloud KMS getPublicKey returned empty PEM for "${ver.name}".`);
      }
      const info = extractEd25519KeyInfoFromPem(pem);
      loaded.push({
        kid: info.kid,
        publicKeyPem: pem,
        publicJwkX: info.publicJwkX,
        status: i === 0 ? 'active' : 'retiring',
        createdAtMs: ver.createdAtMs,
        versionName: ver.name,
      });
    }

    const byKid = new Map<string, LoadedBrokerPublicKey>();
    for (const k of loaded) {
      byKid.set(k.kid, k);
    }
    const snapshot: BrokerKeyRingSnapshot = {
      active: loaded[0]!,
      all: loaded,
      byKid,
    };
    this.#cached = { snapshot, fetchedAtMs: nowMs };
    return snapshot;
  }

  async signEd25519(kid: string, messageBytes: Uint8Array): Promise<Uint8Array> {
    let { byKid } = await this.getKeys(false);
    let key = byKid.get(kid);
    if (!key) {
      ({ byKid } = await this.getKeys(true));
      key = byKid.get(kid);
    }
    if (!key || !key.versionName) {
      throw new Error(`Unknown Cloud KMS Ed25519 broker key "${kid}".`);
    }
    // PureEdDSA (EC_SIGN_ED25519) takes raw `data` — never a pre-hashed digest.
    const [signResp] = await this.#client.asymmetricSign({
      name: key.versionName,
      data: Buffer.from(messageBytes),
    });
    if (!signResp.signature) {
      throw new Error(`Cloud KMS asymmetricSign returned empty signature for "${key.versionName}".`);
    }
    return signResp.signature instanceof Uint8Array
      ? signResp.signature
      : Buffer.from(signResp.signature);
  }
}

interface LocalKeyEntry {
  readonly meta: LoadedBrokerPublicKey;
  readonly privateKey: KeyObject;
}

/**
 * In-memory Ed25519 signer for unit/integration tests and local development without GCP KMS.
 * Supports `rotateKey()` to test zero-downtime Cloud KMS version rotation end-to-end.
 */
export class LocalEd25519Signer implements BrokerKeySigner {
  readonly #keys: LocalKeyEntry[] = [];

  constructor(initialPrivateKeyPem?: string) {
    if (initialPrivateKeyPem?.trim()) {
      this.#addFromPrivatePem(initialPrivateKeyPem.trim());
    } else {
      this.rotateKey();
    }
  }

  #addFromPrivatePem(privateKeyPem: string): LoadedBrokerPublicKey {
    const priv = createPrivateKey(privateKeyPem);
    const pub = createPublicKey(priv);
    const pubPem = pub.export({ type: 'spki', format: 'pem' }).toString();
    const info = extractEd25519KeyInfoFromPem(pubPem);
    const nowMs = Date.now();
    // Mark previous keys retiring
    for (let i = 0; i < this.#keys.length; i++) {
      const prev = this.#keys[i]!;
      this.#keys[i] = {
        meta: { ...prev.meta, status: 'retiring' },
        privateKey: prev.privateKey,
      };
    }
    const meta: LoadedBrokerPublicKey = {
      kid: info.kid,
      publicKeyPem: pubPem,
      publicJwkX: info.publicJwkX,
      status: 'active',
      createdAtMs: nowMs,
    };
    this.#keys.unshift({ meta, privateKey: priv });
    return meta;
  }

  rotateKey(): LoadedBrokerPublicKey {
    const { privateKey } = generateKeyPairSync('ed25519');
    const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    return this.#addFromPrivatePem(privPem);
  }

  async getKeys(): Promise<BrokerKeyRingSnapshot> {
    const all = this.#keys.map((k) => k.meta);
    const byKid = new Map<string, LoadedBrokerPublicKey>();
    for (const k of all) byKid.set(k.kid, k);
    return {
      active: all[0]!,
      all,
      byKid,
    };
  }

  async signEd25519(kid: string, messageBytes: Uint8Array): Promise<Uint8Array> {
    const entry = this.#keys.find((k) => k.meta.kid === kid);
    if (!entry) {
      throw new Error(`Unknown local Ed25519 signing key "${kid}".`);
    }
    return cryptoSign(null, Buffer.from(messageBytes), entry.privateKey);
  }
}
