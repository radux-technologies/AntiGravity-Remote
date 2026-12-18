import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';

import { deriveHostId } from './crypto.js';

export const POP_HEADER_PEER_ID = 'x-ag-peer-id';
export const POP_HEADER_TIMESTAMP = 'x-ag-timestamp';
export const POP_HEADER_NONCE = 'x-ag-nonce';
export const POP_HEADER_SIGNATURE = 'x-ag-signature';
export const POP_HEADER_ATTESTATION = 'x-ag-attestation';
export const DEFAULT_POP_CLOCK_SKEW_MS = 60_000;
export const DEFAULT_POP_NONCE_TTL_MS = 125_000;
export const EMPTY_BODY_SHA256_HEX =
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

export type PopHttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE';

export interface PopCanonicalInput {
  readonly method: PopHttpMethod;
  readonly pathAndQuery: string;
  readonly targetHostId: string;
  readonly peerHostId: string;
  readonly timestampMs: number;
  readonly nonce: string;
  readonly bodySha256Hex: string;
}

export function computePopBodySha256Hex(body?: string | Buffer | Uint8Array | undefined): string {
  if (body === undefined || body.length === 0) {
    return EMPTY_BODY_SHA256_HEX;
  }
  return createHash('sha256').update(body).digest('hex').toLowerCase();
}

export function buildPopCanonicalString(input: PopCanonicalInput): string {
  return [
    'ag-pop-v1',
    input.method.toUpperCase(),
    input.pathAndQuery,
    input.targetHostId,
    input.peerHostId,
    String(input.timestampMs),
    input.nonce,
    input.bodySha256Hex.toLowerCase(),
  ].join('\n');
}

export function signHttpPopHeaders(opts: {
  readonly method: PopHttpMethod;
  readonly pathAndQuery: string;
  readonly targetHostId: string;
  readonly peerHostId: string;
  readonly privateKeyPem: string;
  readonly body?: string | Buffer | undefined;
  readonly nowMs?: number | undefined;
  readonly nonce?: string | undefined;
}): Record<string, string> {
  const timestampMs = opts.nowMs ?? Date.now();
  const nonce = opts.nonce ?? randomBytes(16).toString('hex');
  const bodySha256Hex = computePopBodySha256Hex(opts.body);

  const canonical = buildPopCanonicalString({
    method: opts.method,
    pathAndQuery: opts.pathAndQuery,
    targetHostId: opts.targetHostId,
    peerHostId: opts.peerHostId,
    timestampMs,
    nonce,
    bodySha256Hex,
  });

  const privKey = createPrivateKey(opts.privateKeyPem);
  const sig = cryptoSign(null, Buffer.from(canonical, 'utf8'), privKey).toString('base64url');

  return {
    [POP_HEADER_PEER_ID]: opts.peerHostId,
    [POP_HEADER_TIMESTAMP]: String(timestampMs),
    [POP_HEADER_NONCE]: nonce,
    [POP_HEADER_SIGNATURE]: sig,
  };
}

export interface ParsedPopHeaders {
  readonly peerHostId: string;
  readonly timestampMs: number;
  readonly nonce: string;
  readonly signature: string;
  readonly attestationRaw?: string | undefined;
}

function getHeaderValue(
  headers: Readonly<Record<string, string | readonly string[] | undefined>>,
  name: string,
): string | undefined {
  const lower = name.toLowerCase();
  const direct = headers[lower] ?? headers[name];
  if (typeof direct === 'string') return direct.trim() || undefined;
  if (Array.isArray(direct) && typeof direct[0] === 'string') return direct[0].trim() || undefined;
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      if (typeof v === 'string') return v.trim() || undefined;
      if (Array.isArray(v) && typeof v[0] === 'string') return v[0].trim() || undefined;
    }
  }
  return undefined;
}

export function extractPopHeaders(
  headers: Readonly<Record<string, string | readonly string[] | undefined>>,
): ParsedPopHeaders | null {
  const peerHostId = getHeaderValue(headers, POP_HEADER_PEER_ID);
  const timestampRaw = getHeaderValue(headers, POP_HEADER_TIMESTAMP);
  const nonce = getHeaderValue(headers, POP_HEADER_NONCE);
  const signature = getHeaderValue(headers, POP_HEADER_SIGNATURE);
  const attestationRaw = getHeaderValue(headers, POP_HEADER_ATTESTATION);

  if (!peerHostId && !timestampRaw && !nonce && !signature) {
    return null;
  }

  const timestampMs =
    timestampRaw !== undefined && /^-?\d+$/.test(timestampRaw)
      ? Number.parseInt(timestampRaw, 10)
      : Number.NaN;

  return {
    peerHostId: peerHostId ?? '',
    timestampMs,
    nonce: nonce ?? '',
    signature: signature ?? '',
    ...(attestationRaw !== undefined ? { attestationRaw } : {}),
  };
}

export function verifyPopSignature(
  input: PopCanonicalInput,
  signatureBase64Url: string,
  publicKeyPem: string,
): boolean {
  if (!signatureBase64Url || !publicKeyPem) return false;
  try {
    const canonical = buildPopCanonicalString(input);
    const sig = Buffer.from(signatureBase64Url, 'base64url');
    const pubKey = createPublicKey(publicKeyPem);
    return cryptoVerify(null, Buffer.from(canonical, 'utf8'), pubKey, sig);
  } catch {
    return false;
  }
}

export interface VerifyHttpPopOptions {
  readonly method: PopHttpMethod;
  readonly pathAndQuery: string;
  readonly targetHostId: string;
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
  readonly peerPublicKeyPem: string;
  readonly body?: string | Buffer | undefined;
  readonly bodySha256Hex?: string | undefined;
  readonly nowMs?: number | undefined;
  readonly clockSkewMs?: number | undefined;
  readonly replayCache?: PopNonceReplayCache | undefined;
}

export interface VerifyHttpPopResult {
  readonly valid: boolean;
  readonly reason?: string | undefined;
  readonly peerHostId?: string | undefined;
  readonly timestampMs?: number | undefined;
  readonly nonce?: string | undefined;
}

export function verifyHttpPopHeaders(opts: VerifyHttpPopOptions): VerifyHttpPopResult {
  const parsed = extractPopHeaders(opts.headers);
  if (!parsed) {
    return { valid: false, reason: 'Missing Ed25519 PoP headers.' };
  }
  if (
    !parsed.peerHostId ||
    !parsed.nonce ||
    parsed.nonce.length < 8 ||
    parsed.nonce.length > 128 ||
    !parsed.signature ||
    !Number.isFinite(parsed.timestampMs)
  ) {
    return { valid: false, reason: 'Incomplete or malformed Ed25519 PoP headers.' };
  }

  let derivedHostId: string;
  try {
    derivedHostId = deriveHostId(opts.peerPublicKeyPem);
  } catch {
    return {
      valid: false,
      reason: 'Invalid peer public key.',
      peerHostId: parsed.peerHostId,
      timestampMs: parsed.timestampMs,
      nonce: parsed.nonce,
    };
  }
  if (derivedHostId !== parsed.peerHostId) {
    return {
      valid: false,
      reason: 'PoP peerHostId does not match peer public key.',
      peerHostId: parsed.peerHostId,
      timestampMs: parsed.timestampMs,
      nonce: parsed.nonce,
    };
  }

  const nowMs = opts.nowMs ?? Date.now();
  const skewMs = opts.clockSkewMs ?? DEFAULT_POP_CLOCK_SKEW_MS;
  if (Math.abs(nowMs - parsed.timestampMs) > skewMs) {
    return {
      valid: false,
      reason: `PoP timestamp skew exceeds ${skewMs}ms limit.`,
      peerHostId: parsed.peerHostId,
      timestampMs: parsed.timestampMs,
      nonce: parsed.nonce,
    };
  }

  if (opts.replayCache && opts.replayCache.has(parsed.peerHostId, parsed.nonce, nowMs)) {
    return {
      valid: false,
      reason: 'PoP nonce replay detected.',
      peerHostId: parsed.peerHostId,
      timestampMs: parsed.timestampMs,
      nonce: parsed.nonce,
    };
  }

  const bodySha256Hex = opts.bodySha256Hex ?? computePopBodySha256Hex(opts.body);
  const ok = verifyPopSignature(
    {
      method: opts.method,
      pathAndQuery: opts.pathAndQuery,
      targetHostId: opts.targetHostId,
      peerHostId: parsed.peerHostId,
      timestampMs: parsed.timestampMs,
      nonce: parsed.nonce,
      bodySha256Hex,
    },
    parsed.signature,
    opts.peerPublicKeyPem,
  );

  if (!ok) {
    return {
      valid: false,
      reason: 'Invalid Ed25519 PoP signature.',
      peerHostId: parsed.peerHostId,
      timestampMs: parsed.timestampMs,
      nonce: parsed.nonce,
    };
  }

  if (opts.replayCache && !opts.replayCache.checkAndRemember(parsed.peerHostId, parsed.nonce, nowMs)) {
    return {
      valid: false,
      reason: 'PoP nonce replay detected or replay cache saturated.',
      peerHostId: parsed.peerHostId,
      timestampMs: parsed.timestampMs,
      nonce: parsed.nonce,
    };
  }

  return {
    valid: true,
    peerHostId: parsed.peerHostId,
    timestampMs: parsed.timestampMs,
    nonce: parsed.nonce,
  };
}

export class PopNonceReplayCache {
  readonly #ttlMs: number;
  readonly #maxEntries: number;
  readonly #entries = new Map<string, number>();

  constructor(ttlMs = DEFAULT_POP_NONCE_TTL_MS, maxEntries = 10_000) {
    if (!Number.isFinite(ttlMs) || ttlMs < 1000) {
      throw new Error('PopNonceReplayCache ttlMs must be >= 1000.');
    }
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new Error('PopNonceReplayCache maxEntries must be a positive integer.');
    }
    this.#ttlMs = ttlMs;
    this.#maxEntries = maxEntries;
  }

  get size(): number {
    return this.#entries.size;
  }

  #key(peerHostId: string, nonce: string): string {
    return `${peerHostId}\0${nonce}`;
  }

  #prune(nowMs: number): void {
    for (const [k, exp] of this.#entries.entries()) {
      if (exp <= nowMs) {
        this.#entries.delete(k);
      }
    }
  }

  has(peerHostId: string, nonce: string, nowMs: number = Date.now()): boolean {
    const exp = this.#entries.get(this.#key(peerHostId, nonce));
    return exp !== undefined && exp >= nowMs;
  }

  checkAndRemember(peerHostId: string, nonce: string, nowMs: number = Date.now()): boolean {
    if (!peerHostId || !nonce || nonce.length < 8 || nonce.length > 128) return false;
    const key = this.#key(peerHostId, nonce);
    const existing = this.#entries.get(key);
    if (existing !== undefined && existing >= nowMs) {
      return false;
    }
    this.#prune(nowMs);
    if (this.#entries.size >= this.#maxEntries) {
      return false;
    }
    this.#entries.set(key, nowMs + this.#ttlMs);
    return true;
  }
}
