import {
  DEFAULT_POP_CLOCK_SKEW_MS,
  DEFAULT_POP_NONCE_TTL_MS,
  EMPTY_BODY_SHA256_HEX,
  HOST_ID_REGEX,
  POP_HEADER_NONCE,
  POP_HEADER_PEER_ID,
  POP_HEADER_SIGNATURE,
  POP_HEADER_TIMESTAMP,
  RELAY_TICKET_PREFIX,
  SWARM_ID_REGEX,
  SWARM_TICKET_PREFIX,
  type GoogleJwksKey,
  type GoogleOidcBrokerAttestation,
  type IdentityMatchRule,
  type IdentityPrincipal,
  type RelayConnectTicketPayload,
  type SwarmConnectTicketPayload,
} from './types.js';

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

// Unambiguous uppercase Crockford-style alphabet (excludes 0/O/1/I/L)
const USER_CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

/**
 * Deterministic canonical JSON serialization (sorted object keys recursively).
 * Matches `packages/protocol/src/crypto.ts` byte-for-byte (drops `undefined` object values).
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean' || t === 'string') return JSON.stringify(value);
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('Cannot canonically serialize non-finite number.');
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const parts = value.map((item) => (item === undefined ? 'null' : canonicalJson(item)));
    return `[${parts.join(',')}]`;
  }
  if (t === 'object') {
    const rec = value as Record<string, unknown>;
    const keys = Object.keys(rec)
      .filter((k) => rec[k] !== undefined)
      .sort();
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(rec[k])}`);
    return `{${parts.join(',')}}`;
  }
  throw new Error(`Unsupported value type in canonicalJson: ${t}`);
}

export function utf8Encode(text: string): Uint8Array {
  return TEXT_ENCODER.encode(text);
}

export function utf8Decode(bytes: Uint8Array): string {
  return TEXT_DECODER.decode(bytes);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('Invalid hex string.');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function base64Encode(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function base64Decode(b64: string): Uint8Array {
  const cleaned = b64.replace(/\s+/g, '');
  const binary = atob(cleaned);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  return base64Encode(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlDecode(b64u: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(b64u)) {
    throw new Error('Invalid base64url encoding.');
  }
  const padded = b64u.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64u.length % 4)) % 4);
  return base64Decode(padded);
}

export async function sha256Bytes(data: Uint8Array | string): Promise<Uint8Array> {
  const input = typeof data === 'string' ? utf8Encode(data) : data;
  const digest = await crypto.subtle.digest('SHA-256', input);
  return new Uint8Array(digest);
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  return bytesToHex(await sha256Bytes(data));
}

export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function constantTimeEqualStrings(a: string, b: string): boolean {
  return timingSafeEqualBytes(utf8Encode(a), utf8Encode(b));
}

export async function readBoundedRequestBody(
  request: Request,
  maxBytes: number,
): Promise<{ readonly ok: true; readonly bytes: Uint8Array } | { readonly ok: false; readonly status: 413 }> {
  const cl = request.headers.get('content-length');
  if (cl !== null) {
    const len = Number(cl);
    if (Number.isFinite(len) && len > maxBytes) {
      return { ok: false, status: 413 };
    }
  }
  if (!request.body) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // ignore stream cancel errors
        }
        return { ok: false, status: 413 };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes };
}

export function generateRandomHex(byteLen: number): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

export function generateRandomBase64Url(byteLen: number): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

/**
 * Generates an 8-character human-typeable device code formatted `XXXX-XXXX`
 * using rejection sampling over an unambiguous 31-character alphabet.
 */
export function generateHumanUserCode(): string {
  const alphabetLen = USER_CODE_ALPHABET.length; // 31
  const maxValidByte = Math.floor(256 / alphabetLen) * alphabetLen; // 248
  let chars = '';
  while (chars.length < 8) {
    const buf = new Uint8Array(16);
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && chars.length < 8; i++) {
      const b = buf[i]!;
      if (b < maxValidByte) {
        chars += USER_CODE_ALPHABET[b % alphabetLen]!;
      }
    }
  }
  return `${chars.slice(0, 4)}-${chars.slice(4, 8)}`;
}

export function normalizeUserCode(raw: string): string | null {
  const stripped = raw.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (stripped.length !== 8) return null;
  for (let i = 0; i < stripped.length; i++) {
    if (!USER_CODE_ALPHABET.includes(stripped[i]!)) {
      return null;
    }
  }
  return `${stripped.slice(0, 4)}-${stripped.slice(4, 8)}`;
}

// ---------------------------------------------------------------------------
// PEM / DER / Ed25519 Key Utilities (Pure Web Crypto)
// ---------------------------------------------------------------------------

export function derToPem(der: Uint8Array, label: 'PUBLIC KEY' | 'PRIVATE KEY'): string {
  const b64 = base64Encode(der);
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

export function pemToDer(pem: string, expectedLabel: 'PUBLIC KEY' | 'PRIVATE KEY'): Uint8Array {
  const normalized = pem.trim();
  const beginMarker = `-----BEGIN ${expectedLabel}-----`;
  const endMarker = `-----END ${expectedLabel}-----`;
  if (!normalized.startsWith(beginMarker) || !normalized.endsWith(endMarker)) {
    throw new Error(`Invalid PEM: expected ${expectedLabel} header/footer.`);
  }
  const body = normalized.slice(beginMarker.length, normalized.length - endMarker.length).replace(/\s+/g, '');
  if (!body) {
    throw new Error(`Empty PEM body for ${expectedLabel}.`);
  }
  return base64Decode(body);
}

export interface GeneratedBrokerKey {
  readonly kid: string;
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
  readonly publicKeyPem: string;
  readonly publicJwkX: string;
  readonly privatePkcs8B64: string;
}

export async function generateEd25519BrokerKey(): Promise<GeneratedBrokerKey> {
  const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const spkiBuf = await crypto.subtle.exportKey('spki', pair.publicKey);
  const pkcs8Buf = await crypto.subtle.exportKey('pkcs8', pair.privateKey);
  const pubJwk = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
  if (!pubJwk.x) {
    throw new Error('Failed to export Ed25519 public JWK x coordinate.');
  }
  const spkiBytes = new Uint8Array(spkiBuf as ArrayBuffer);
  const pkcs8Bytes = new Uint8Array(pkcs8Buf as ArrayBuffer);
  const kid = `agbk-${(await sha256Hex(spkiBytes)).slice(0, 16)}`;
  return {
    kid,
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyPem: derToPem(spkiBytes, 'PUBLIC KEY'),
    publicJwkX: pubJwk.x,
    privatePkcs8B64: base64Encode(pkcs8Bytes),
  };
}

export async function importEd25519PublicKeyFromPem(publicKeyPem: string): Promise<CryptoKey> {
  const der = pemToDer(publicKeyPem, 'PUBLIC KEY');
  return crypto.subtle.importKey('spki', der, { name: 'Ed25519' }, true, ['verify']);
}

export async function importEd25519PrivateKeyFromPkcs8(
  pkcs8Input: string,
): Promise<GeneratedBrokerKey> {
  const trimmed = pkcs8Input.trim();
  const der = trimmed.startsWith('-----BEGIN PRIVATE KEY-----')
    ? pemToDer(trimmed, 'PRIVATE KEY')
    : base64Decode(trimmed);
  const privateKey = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign']);
  const privJwk = (await crypto.subtle.exportKey('jwk', privateKey)) as JsonWebKey;
  if (!privJwk.x) {
    throw new Error('Imported Ed25519 PKCS8 private key did not yield public coordinate x.');
  }
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    { kty: 'OKP', crv: 'Ed25519', x: privJwk.x, ext: true },
    { name: 'Ed25519' },
    true,
    ['verify'],
  );
  const spkiBytes = new Uint8Array((await crypto.subtle.exportKey('spki', publicKey)) as ArrayBuffer);
  const kid = `agbk-${(await sha256Hex(spkiBytes)).slice(0, 16)}`;
  return {
    kid,
    publicKey,
    privateKey,
    publicKeyPem: derToPem(spkiBytes, 'PUBLIC KEY'),
    publicJwkX: privJwk.x,
    privatePkcs8B64: base64Encode(der),
  };
}

/**
 * Derives canonical 16-hex hostId matching `packages/protocol/src/crypto.ts`:
 * `sha256Hex(spkiDer(publicKeyPem)).slice(0, 16)`.
 */
export async function deriveHostIdFromPem(publicKeyPem: string): Promise<string> {
  const pubKey = await importEd25519PublicKeyFromPem(publicKeyPem);
  const spkiBytes = new Uint8Array((await crypto.subtle.exportKey('spki', pubKey)) as ArrayBuffer);
  return (await sha256Hex(spkiBytes)).slice(0, 16);
}

export async function signEd25519Bytes(bytes: Uint8Array, privateKey: CryptoKey): Promise<string> {
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, bytes);
  return base64UrlEncode(new Uint8Array(sig));
}

export async function verifyEd25519Bytes(
  bytes: Uint8Array,
  signatureB64u: string,
  publicKey: CryptoKey,
): Promise<boolean> {
  try {
    const sigBytes = base64UrlDecode(signatureB64u);
    if (sigBytes.byteLength !== 64) return false;
    return await crypto.subtle.verify({ name: 'Ed25519' }, publicKey, sigBytes, bytes);
  } catch {
    return false;
  }
}

export async function signCanonicalPayload(
  payload: unknown,
  privateKey: CryptoKey,
): Promise<string> {
  return signEd25519Bytes(utf8Encode(canonicalJson(payload)), privateKey);
}

export async function verifyCanonicalPayload(
  payload: unknown,
  signatureB64u: string,
  publicKey: CryptoKey,
): Promise<boolean> {
  return verifyEd25519Bytes(utf8Encode(canonicalJson(payload)), signatureB64u, publicKey);
}

// ---------------------------------------------------------------------------
// Plan 1 Exact Ed25519 Request Proof-of-Possession (`ag-pop-v1`)
// ---------------------------------------------------------------------------

export interface PopCanonicalInput {
  readonly method: string;
  readonly pathAndQuery: string;
  readonly targetHostId: string;
  readonly peerHostId: string;
  readonly timestampMs: number;
  readonly nonce: string;
  readonly bodySha256Hex: string;
}

/**
 * Exact wire-compatible canonical PoP string matching Plan 1's `packages/protocol/src/pop.ts`.
 */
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

export class PopNonceReplayCache {
  readonly #ttlMs: number;
  readonly #maxEntries: number;
  readonly #seen = new Map<string, number>();

  constructor(ttlMs: number = DEFAULT_POP_NONCE_TTL_MS, maxEntries: number = 10_000) {
    this.#ttlMs = ttlMs;
    this.#maxEntries = maxEntries;
  }

  /**
   * Returns `'ok'` if fresh and recorded, `'replay'` if already seen within TTL,
   * or `'capacity'` if all slots hold unexpired nonces.
   */
  checkAndRememberStatus(
    peerHostId: string,
    nonce: string,
    nowMs: number = Date.now(),
  ): 'ok' | 'replay' | 'capacity' {
    if (this.#seen.size >= this.#maxEntries) {
      this.#prune(nowMs);
    }
    const key = `${peerHostId}:${nonce}`;
    const existing = this.#seen.get(key);
    if (existing !== undefined && existing >= nowMs) {
      return 'replay';
    }
    if (this.#seen.size >= this.#maxEntries) {
      return 'capacity';
    }
    this.#seen.set(key, nowMs + this.#ttlMs);
    return 'ok';
  }

  /**
   * Returns `true` if the `(peerHostId, nonce)` pair is fresh and has been recorded;
   * returns `false` if it was already seen within TTL or cache capacity is full.
   */
  checkAndRemember(peerHostId: string, nonce: string, nowMs: number = Date.now()): boolean {
    return this.checkAndRememberStatus(peerHostId, nonce, nowMs) === 'ok';
  }

  #prune(nowMs: number): void {
    for (const [key, expiresAt] of this.#seen) {
      if (expiresAt <= nowMs) {
        this.#seen.delete(key);
      }
    }
  }
}

export interface VerifyPopResult {
  readonly valid: boolean;
  readonly peerHostId?: string | undefined;
  readonly reason?: string | undefined;
  readonly status?: 401 | 403 | 429 | undefined;
}

export async function verifyHttpPopRequest(opts: {
  readonly request: Request;
  readonly bodyBytes: Uint8Array;
  readonly targetHostId: string;
  readonly expectedPeerHostId: string;
  readonly peerPublicKeyPem: string;
  readonly replayCache: PopNonceReplayCache;
  readonly nowMs?: number | undefined;
  readonly clockSkewMs?: number | undefined;
}): Promise<VerifyPopResult> {
  const peerHostId = opts.request.headers.get(POP_HEADER_PEER_ID)?.trim() ?? '';
  const tsHeader = opts.request.headers.get(POP_HEADER_TIMESTAMP)?.trim() ?? '';
  const nonce = opts.request.headers.get(POP_HEADER_NONCE)?.trim() ?? '';
  const signature = opts.request.headers.get(POP_HEADER_SIGNATURE)?.trim() ?? '';

  if (!peerHostId || !tsHeader || !nonce || !signature) {
    return { valid: false, status: 401, reason: 'Missing required Ed25519 PoP headers.' };
  }
  if (!HOST_ID_REGEX.test(peerHostId)) {
    return { valid: false, status: 401, reason: 'Malformed X-AG-Peer-Id header.' };
  }
  if (peerHostId !== opts.expectedPeerHostId) {
    return {
      valid: false,
      status: 403,
      reason: 'X-AG-Peer-Id does not match authenticated device hostId.',
    };
  }
  if (nonce.length < 8 || nonce.length > 128) {
    return { valid: false, status: 401, reason: 'Invalid X-AG-Nonce header length.' };
  }

  const timestampMs = Number(tsHeader);
  if (!Number.isSafeInteger(timestampMs) || timestampMs <= 0) {
    return { valid: false, status: 401, reason: 'Invalid X-AG-Timestamp header.' };
  }
  const nowMs = opts.nowMs ?? Date.now();
  const skewMs = opts.clockSkewMs ?? DEFAULT_POP_CLOCK_SKEW_MS;
  if (Math.abs(nowMs - timestampMs) > skewMs) {
    return {
      valid: false,
      status: 401,
      reason: `PoP timestamp outside allowed clock skew (+/-${skewMs}ms).`,
    };
  }

  const bodySha256Hex =
    opts.bodyBytes.byteLength === 0 ? EMPTY_BODY_SHA256_HEX : await sha256Hex(opts.bodyBytes);

  const url = new URL(opts.request.url);
  const pathAndQuery = `${url.pathname}${url.search}`;
  const canonical = buildPopCanonicalString({
    method: opts.request.method,
    pathAndQuery,
    targetHostId: opts.targetHostId,
    peerHostId,
    timestampMs,
    nonce,
    bodySha256Hex,
  });

  let pubKey: CryptoKey;
  try {
    pubKey = await importEd25519PublicKeyFromPem(opts.peerPublicKeyPem);
  } catch {
    return { valid: false, status: 401, reason: 'Invalid peer Ed25519 public key PEM.' };
  }

  const sigOk = await verifyEd25519Bytes(utf8Encode(canonical), signature, pubKey);
  if (!sigOk) {
    return { valid: false, status: 403, reason: 'Invalid Ed25519 PoP signature.' };
  }

  // Record nonce only after signature verification so invalid guesses cannot pollute the replay cache.
  const replayStatus = opts.replayCache.checkAndRememberStatus(peerHostId, nonce, nowMs);
  if (replayStatus === 'replay') {
    return { valid: false, status: 401, reason: 'Replayed PoP nonce detected.' };
  }
  if (replayStatus === 'capacity') {
    return { valid: false, status: 429, reason: 'Replay cache capacity temporarily exhausted.' };
  }

  return { valid: true, peerHostId };
}

// ---------------------------------------------------------------------------
// GoogleOidcBrokerAttestation Signing & Verification (Plan 1 Exact Match)
// ---------------------------------------------------------------------------

export function buildBrokerAttestationSigningPayload(
  att: Omit<GoogleOidcBrokerAttestation, 'brokerSignature' | 'deviceSignature'>,
): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    schemaVersion: att.schemaVersion,
    provider: att.provider,
    attestationId: att.attestationId,
    brokerUrl: att.brokerUrl,
    brokerKeyId: att.brokerKeyId,
    brokerPublicKeyPem: att.brokerPublicKeyPem,
    deviceHostId: att.deviceHostId,
    devicePublicKeyPem: att.devicePublicKeyPem,
    principal: att.principal,
    issuedAt: att.issuedAt,
    expiresAt: att.expiresAt,
  };
  if (att.revocationEpoch !== undefined) {
    payload.revocationEpoch = att.revocationEpoch;
  }
  return payload;
}

export function buildDeviceIdentityClaimPayload(att: {
  readonly brokerUrl: string;
  readonly deviceHostId: string;
  readonly expiresAt: string;
  readonly issuedAt: string;
  readonly principal: IdentityPrincipal;
}): Record<string, unknown> {
  return {
    brokerUrl: att.brokerUrl,
    deviceHostId: att.deviceHostId,
    expiresAt: att.expiresAt,
    issuedAt: att.issuedAt,
    principal: att.principal,
  };
}

export async function mintBrokerSignedAttestation(
  unsigned: Omit<GoogleOidcBrokerAttestation, 'brokerSignature' | 'deviceSignature'>,
  brokerPrivateKey: CryptoKey,
): Promise<GoogleOidcBrokerAttestation> {
  const signingPayload = buildBrokerAttestationSigningPayload(unsigned);
  const brokerSignature = await signCanonicalPayload(signingPayload, brokerPrivateKey);
  return {
    ...unsigned,
    deviceSignature: '',
    brokerSignature,
  };
}

export async function verifyPresentedBrokerAttestation(opts: {
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly expectedBrokerUrl: string;
  readonly brokerKeysByKid: ReadonlyMap<string, { readonly publicKey: CryptoKey; readonly publicKeyPem: string }>;
  readonly nowMs?: number | undefined;
}): Promise<{ readonly valid: boolean; readonly reason?: string | undefined }> {
  const att = opts.attestation;
  if (
    !att ||
    typeof att !== 'object' ||
    att.schemaVersion !== 1 ||
    att.provider !== 'google-oidc-broker'
  ) {
    return { valid: false, reason: 'Invalid attestation schema or provider.' };
  }
  if (!HOST_ID_REGEX.test(att.deviceHostId)) {
    return { valid: false, reason: 'Invalid deviceHostId in attestation.' };
  }
  if (normalizeOrigin(att.brokerUrl) !== normalizeOrigin(opts.expectedBrokerUrl)) {
    return { valid: false, reason: 'Attestation brokerUrl does not match this broker.' };
  }
  if (!att.principal || typeof att.principal.iss !== 'string' || typeof att.principal.sub !== 'string' || !att.principal.sub) {
    return { valid: false, reason: 'Attestation missing valid principal (iss, sub).' };
  }

  const nowMs = opts.nowMs ?? Date.now();
  const issuedMs = Date.parse(att.issuedAt);
  const expiresMs = Date.parse(att.expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
    return { valid: false, reason: 'Attestation has invalid issuedAt/expiresAt timestamps.' };
  }
  if (issuedMs - nowMs > DEFAULT_POP_CLOCK_SKEW_MS) {
    return { valid: false, reason: 'Attestation issuedAt is too far in the future.' };
  }
  if (nowMs > expiresMs) {
    return { valid: false, reason: 'Attestation has expired.' };
  }

  // Verify deviceHostId matches devicePublicKeyPem
  let devicePubKey: CryptoKey;
  try {
    const derived = await deriveHostIdFromPem(att.devicePublicKeyPem);
    if (derived !== att.deviceHostId) {
      return { valid: false, reason: 'Attestation deviceHostId does not match devicePublicKeyPem.' };
    }
    devicePubKey = await importEd25519PublicKeyFromPem(att.devicePublicKeyPem);
  } catch {
    return { valid: false, reason: 'Attestation devicePublicKeyPem is invalid.' };
  }

  // Verify brokerKeyId against active/retiring broker keys
  const brokerKey = opts.brokerKeysByKid.get(att.brokerKeyId);
  if (!brokerKey) {
    return { valid: false, reason: `Unknown brokerKeyId "${att.brokerKeyId}".` };
  }
  if (brokerKey.publicKeyPem.trim() !== att.brokerPublicKeyPem.trim()) {
    return { valid: false, reason: 'Attestation brokerPublicKeyPem does not match pinned broker key.' };
  }

  // 1. Verify brokerSignature over attestation minus both signature fields
  const { brokerSignature, deviceSignature, ...unsigned } = att;
  if (!brokerSignature) {
    return { valid: false, reason: 'Missing brokerSignature on attestation.' };
  }
  const brokerSigOk = await verifyCanonicalPayload(
    buildBrokerAttestationSigningPayload(unsigned),
    brokerSignature,
    brokerKey.publicKey,
  );
  if (!brokerSigOk) {
    return { valid: false, reason: 'Invalid brokerSignature on attestation.' };
  }

  // 2. Verify deviceSignature over Plan 1's device claim tuple
  if (!deviceSignature) {
    return { valid: false, reason: 'Missing deviceSignature on attestation.' };
  }
  const deviceSigOk = await verifyCanonicalPayload(
    buildDeviceIdentityClaimPayload({
      brokerUrl: att.brokerUrl,
      deviceHostId: att.deviceHostId,
      expiresAt: att.expiresAt,
      issuedAt: att.issuedAt,
      principal: att.principal,
    }),
    deviceSignature,
    devicePubKey,
  );
  if (!deviceSigOk) {
    return { valid: false, reason: 'Invalid deviceSignature on attestation.' };
  }

  return { valid: true };
}

// ---------------------------------------------------------------------------
// Short-Lived Relay Connect Tickets (`agrt1.<payloadB64u>.<sigB64u>`)
// ---------------------------------------------------------------------------

export async function signRelayConnectTicket(
  payload: RelayConnectTicketPayload,
  brokerPrivateKey: CryptoKey,
): Promise<string> {
  const payloadBytes = utf8Encode(canonicalJson(payload));
  const payloadB64u = base64UrlEncode(payloadBytes);
  const sigB64u = await signEd25519Bytes(payloadBytes, brokerPrivateKey);
  return `${RELAY_TICKET_PREFIX}${payloadB64u}.${sigB64u}`;
}

export async function verifyRelayConnectTicket(opts: {
  readonly ticket: string;
  readonly brokerKeysByKid: ReadonlyMap<string, CryptoKey>;
  readonly expectedTargetHostId: string;
  readonly expectedRole?: 'host' | 'caller' | undefined;
  readonly nowSec?: number | undefined;
}): Promise<
  | { readonly valid: true; readonly payload: RelayConnectTicketPayload }
  | { readonly valid: false; readonly reason: string }
> {
  if (!opts.ticket.startsWith(RELAY_TICKET_PREFIX)) {
    return { valid: false, reason: 'Invalid ticket prefix.' };
  }
  const rest = opts.ticket.slice(RELAY_TICKET_PREFIX.length);
  const dotIdx = rest.indexOf('.');
  if (dotIdx <= 0 || dotIdx !== rest.lastIndexOf('.')) {
    return { valid: false, reason: 'Malformed relay ticket structure.' };
  }
  const payloadB64u = rest.slice(0, dotIdx);
  const sigB64u = rest.slice(dotIdx + 1);
  if (!payloadB64u || !sigB64u) {
    return { valid: false, reason: 'Empty ticket payload or signature.' };
  }

  let payloadBytes: Uint8Array;
  let parsed: RelayConnectTicketPayload;
  try {
    payloadBytes = base64UrlDecode(payloadB64u);
    parsed = JSON.parse(utf8Decode(payloadBytes)) as RelayConnectTicketPayload;
  } catch {
    return { valid: false, reason: 'Failed to decode relay ticket payload.' };
  }

  if (
    !parsed ||
    typeof parsed !== 'object' ||
    parsed.v !== 1 ||
    typeof parsed.jti !== 'string' ||
    !parsed.jti ||
    typeof parsed.kid !== 'string' ||
    !parsed.kid ||
    (parsed.role !== 'host' && parsed.role !== 'caller') ||
    !HOST_ID_REGEX.test(parsed.targetHostId) ||
    !HOST_ID_REGEX.test(parsed.peerHostId) ||
    typeof parsed.iat !== 'number' ||
    typeof parsed.exp !== 'number'
  ) {
    return { valid: false, reason: 'Invalid relay ticket claims.' };
  }

  if (parsed.targetHostId !== opts.expectedTargetHostId) {
    return { valid: false, reason: 'Relay ticket targetHostId mismatch.' };
  }
  if (opts.expectedRole !== undefined && parsed.role !== opts.expectedRole) {
    return { valid: false, reason: 'Relay ticket role mismatch.' };
  }
  if (parsed.role === 'host' && parsed.peerHostId !== parsed.targetHostId) {
    return { valid: false, reason: 'Host relay ticket must bind peerHostId === targetHostId.' };
  }

  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  if (parsed.exp <= nowSec) {
    return { valid: false, reason: 'Relay ticket has expired.' };
  }
  if (parsed.iat > nowSec + 60) {
    return { valid: false, reason: 'Relay ticket iat is in the future.' };
  }

  const pubKey = opts.brokerKeysByKid.get(parsed.kid);
  if (!pubKey) {
    return { valid: false, reason: `Unknown broker signing key "${parsed.kid}".` };
  }

  const sigOk = await verifyEd25519Bytes(payloadBytes, sigB64u, pubKey);
  if (!sigOk) {
    return { valid: false, reason: 'Relay ticket Ed25519 signature invalid.' };
  }

  return { valid: true, payload: parsed };
}

// ---------------------------------------------------------------------------
// Short-Lived Swarm Board Connect Tickets (`agst1.<payloadB64u>.<sigB64u>`)
// ---------------------------------------------------------------------------

export async function deriveSwarmBoardScope(
  ownerIss: string,
  ownerSub: string,
  swarmId: string,
): Promise<string> {
  return sha256Hex(utf8Encode(`${canonicalizeIssuer(ownerIss)}\0${ownerSub}\0${swarmId}`));
}

export async function signSwarmConnectTicket(
  payload: SwarmConnectTicketPayload,
  brokerPrivateKey: CryptoKey,
): Promise<string> {
  const payloadBytes = utf8Encode(canonicalJson(payload));
  const payloadB64u = base64UrlEncode(payloadBytes);
  const sigB64u = await signEd25519Bytes(payloadBytes, brokerPrivateKey);
  return `${SWARM_TICKET_PREFIX}${payloadB64u}.${sigB64u}`;
}

/**
 * Lightweight edge-only helper to extract `boardScope` for Durable Object routing.
 * Cryptographic verification ALWAYS happens inside `SwarmBoardDO` via `verifySwarmConnectTicket`.
 */
export function peekSwarmTicketBoardScope(ticket: string): {
  readonly swarmId: string;
  readonly boardScope: string;
} | null {
  if (!ticket.startsWith(SWARM_TICKET_PREFIX)) return null;
  const rest = ticket.slice(SWARM_TICKET_PREFIX.length);
  const dotIdx = rest.indexOf('.');
  if (dotIdx <= 0 || dotIdx !== rest.lastIndexOf('.')) return null;
  try {
    const parsed = JSON.parse(utf8Decode(base64UrlDecode(rest.slice(0, dotIdx)))) as Partial<SwarmConnectTicketPayload>;
    if (
      typeof parsed.swarmId === 'string' &&
      SWARM_ID_REGEX.test(parsed.swarmId) &&
      typeof parsed.boardScope === 'string' &&
      /^[a-f0-9]{64}$/.test(parsed.boardScope)
    ) {
      return { swarmId: parsed.swarmId, boardScope: parsed.boardScope };
    }
    return null;
  } catch {
    return null;
  }
}

export async function verifySwarmConnectTicket(opts: {
  readonly ticket: string;
  readonly brokerKeysByKid: ReadonlyMap<string, CryptoKey>;
  readonly expectedSwarmId: string;
  readonly nowSec?: number | undefined;
}): Promise<
  | { readonly valid: true; readonly payload: SwarmConnectTicketPayload }
  | { readonly valid: false; readonly reason: string }
> {
  if (!opts.ticket.startsWith(SWARM_TICKET_PREFIX)) {
    return { valid: false, reason: 'Invalid swarm ticket prefix.' };
  }
  const rest = opts.ticket.slice(SWARM_TICKET_PREFIX.length);
  const dotIdx = rest.indexOf('.');
  if (dotIdx <= 0 || dotIdx !== rest.lastIndexOf('.')) {
    return { valid: false, reason: 'Malformed swarm ticket structure.' };
  }
  const payloadB64u = rest.slice(0, dotIdx);
  const sigB64u = rest.slice(dotIdx + 1);
  if (!payloadB64u || !sigB64u) {
    return { valid: false, reason: 'Empty swarm ticket payload or signature.' };
  }

  let payloadBytes: Uint8Array;
  let parsed: SwarmConnectTicketPayload;
  try {
    payloadBytes = base64UrlDecode(payloadB64u);
    parsed = JSON.parse(utf8Decode(payloadBytes)) as SwarmConnectTicketPayload;
  } catch {
    return { valid: false, reason: 'Failed to decode swarm ticket payload.' };
  }

  if (
    !parsed ||
    typeof parsed !== 'object' ||
    parsed.v !== 1 ||
    typeof parsed.jti !== 'string' ||
    !parsed.jti ||
    typeof parsed.kid !== 'string' ||
    !parsed.kid ||
    typeof parsed.swarmId !== 'string' ||
    !SWARM_ID_REGEX.test(parsed.swarmId) ||
    typeof parsed.boardScope !== 'string' ||
    !/^[a-f0-9]{64}$/.test(parsed.boardScope) ||
    typeof parsed.ownerIss !== 'string' ||
    !parsed.ownerIss ||
    typeof parsed.ownerSub !== 'string' ||
    !parsed.ownerSub ||
    !HOST_ID_REGEX.test(parsed.peerHostId) ||
    typeof parsed.iat !== 'number' ||
    typeof parsed.exp !== 'number'
  ) {
    return { valid: false, reason: 'Invalid swarm ticket claims.' };
  }

  if (parsed.swarmId !== opts.expectedSwarmId) {
    return { valid: false, reason: 'Swarm ticket swarmId mismatch.' };
  }

  const expectedScope = await deriveSwarmBoardScope(parsed.ownerIss, parsed.ownerSub, parsed.swarmId);
  if (parsed.boardScope !== expectedScope) {
    return { valid: false, reason: 'Swarm ticket boardScope mismatch.' };
  }

  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  if (parsed.exp <= nowSec) {
    return { valid: false, reason: 'Swarm ticket has expired.' };
  }
  if (parsed.iat > nowSec + 60) {
    return { valid: false, reason: 'Swarm ticket iat is in the future.' };
  }

  const pubKey = opts.brokerKeysByKid.get(parsed.kid);
  if (!pubKey) {
    return { valid: false, reason: `Unknown broker signing key "${parsed.kid}".` };
  }

  const sigOk = await verifyEd25519Bytes(payloadBytes, sigB64u, pubKey);
  if (!sigOk) {
    return { valid: false, reason: 'Swarm ticket Ed25519 signature invalid.' };
  }

  return { valid: true, payload: parsed };
}

// ---------------------------------------------------------------------------
// PKCE S256 & Google OIDC RS256 ID Token Verification (Pure Web Crypto)
// ---------------------------------------------------------------------------

export function generatePkceVerifier(): string {
  return generateRandomBase64Url(32); // 43 base64url chars (RFC 7636)
}

export async function computePkceChallengeS256(verifier: string): Promise<string> {
  const digest = await sha256Bytes(verifier);
  return base64UrlEncode(digest);
}

export interface VerifyGoogleIdTokenResult {
  readonly valid: boolean;
  readonly principal?: IdentityPrincipal | undefined;
  readonly reason?: string | undefined;
  readonly unknownKid?: boolean | undefined;
}

const VALID_GOOGLE_ISSUERS = new Set(['https://accounts.google.com', 'accounts.google.com']);

export async function verifyGoogleIdToken(opts: {
  readonly idToken: string;
  readonly expectedClientId: string;
  readonly jwks: readonly GoogleJwksKey[];
  readonly nowMs?: number | undefined;
}): Promise<VerifyGoogleIdTokenResult> {
  const parts = opts.idToken.split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'Malformed JWT: expected 3 segments.' };
  }
  const [headerB64u, payloadB64u, sigB64u] = parts as [string, string, string];
  if (!headerB64u || !payloadB64u || !sigB64u) {
    return { valid: false, reason: 'Malformed JWT: empty segment.' };
  }

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  let sigBytes: Uint8Array;
  try {
    header = JSON.parse(utf8Decode(base64UrlDecode(headerB64u))) as Record<string, unknown>;
    payload = JSON.parse(utf8Decode(base64UrlDecode(payloadB64u))) as Record<string, unknown>;
    sigBytes = base64UrlDecode(sigB64u);
  } catch {
    return { valid: false, reason: 'Malformed JWT: failed to decode JSON/base64url.' };
  }

  if (header.alg !== 'RS256') {
    return { valid: false, reason: `Unsupported JWT alg "${String(header.alg)}" (expected RS256).` };
  }
  const kid = typeof header.kid === 'string' ? header.kid : '';
  if (!kid) {
    return { valid: false, reason: 'Missing JWT kid header.' };
  }

  const jwk = opts.jwks.find(
    (k) =>
      k.kty === 'RSA' &&
      k.kid === kid &&
      (k.use === undefined || k.use === 'sig') &&
      (k.alg === undefined || k.alg === 'RS256') &&
      typeof k.n === 'string' &&
      typeof k.e === 'string',
  );
  if (!jwk || !jwk.n || !jwk.e) {
    return { valid: false, unknownKid: true, reason: `Google JWKS key "${kid}" not found.` };
  }

  let rsaKey: CryptoKey;
  try {
    rsaKey = await crypto.subtle.importKey(
      'jwk',
      { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
  } catch {
    return { valid: false, reason: 'Failed to import Google RSA JWK.' };
  }

  const signingInput = utf8Encode(`${headerB64u}.${payloadB64u}`);
  const sigValid = await crypto.subtle.verify(
    { name: 'RSASSA-PKCS1-v1_5' },
    rsaKey,
    sigBytes,
    signingInput,
  );
  if (!sigValid) {
    return { valid: false, reason: 'Google id_token RS256 signature verification failed.' };
  }

  const rawIss = typeof payload.iss === 'string' ? payload.iss : '';
  if (!VALID_GOOGLE_ISSUERS.has(rawIss)) {
    return { valid: false, reason: `Invalid Google OIDC issuer "${rawIss}".` };
  }

  // Audience validation (string or array with azp check per OIDC Core 1.0)
  const aud = payload.aud;
  if (typeof aud === 'string') {
    if (aud !== opts.expectedClientId) {
      return { valid: false, reason: 'Google id_token aud does not match GOOGLE_CLIENT_ID.' };
    }
  } else if (Array.isArray(aud)) {
    if (!aud.includes(opts.expectedClientId)) {
      return { valid: false, reason: 'Google id_token aud array does not contain GOOGLE_CLIENT_ID.' };
    }
    if (aud.length > 1 && payload.azp !== opts.expectedClientId) {
      return { valid: false, reason: 'Google id_token azp does not match GOOGLE_CLIENT_ID.' };
    }
  } else {
    return { valid: false, reason: 'Google id_token missing valid aud claim.' };
  }

  const nowSec = Math.floor((opts.nowMs ?? Date.now()) / 1000);
  const exp = typeof payload.exp === 'number' ? payload.exp : NaN;
  const iat = typeof payload.iat === 'number' ? payload.iat : NaN;
  if (!Number.isFinite(exp) || exp <= nowSec) {
    return { valid: false, reason: 'Google id_token has expired.' };
  }
  if (Number.isFinite(iat) && iat > nowSec + 60) {
    return { valid: false, reason: 'Google id_token iat is too far in the future.' };
  }

  if (payload.email_verified !== true) {
    return { valid: false, reason: 'Google account email_verified must be strictly true.' };
  }

  const sub = typeof payload.sub === 'string' ? payload.sub.trim() : '';
  if (!sub) {
    return { valid: false, reason: 'Google id_token missing non-empty sub claim.' };
  }

  const email = typeof payload.email === 'string' && payload.email.trim() ? payload.email.trim() : undefined;
  const hd = typeof payload.hd === 'string' && payload.hd.trim() ? payload.hd.trim() : undefined;

  const principal: IdentityPrincipal = {
    iss: 'https://accounts.google.com',
    sub,
    ...(email !== undefined ? { email } : {}),
    emailVerified: true,
    ...(hd !== undefined ? { hd } : {}),
  };
  return { valid: true, principal };
}

// ---------------------------------------------------------------------------
// Principal Authorization Matching & Quota Helpers
// ---------------------------------------------------------------------------

export function canonicalizeIssuer(iss: string): string {
  const trimmed = iss.trim();
  return trimmed === 'accounts.google.com' ? 'https://accounts.google.com' : trimmed;
}

export function matchPrincipalAgainstHost(
  principal: IdentityPrincipal,
  ownerIss: string,
  ownerSub: string,
  allowedIdentities: readonly IdentityMatchRule[],
): boolean {
  const pIss = canonicalizeIssuer(principal.iss);
  if (pIss === canonicalizeIssuer(ownerIss) && principal.sub === ownerSub) {
    return true;
  }

  for (const rule of allowedIdentities) {
    if (canonicalizeIssuer(rule.iss) !== pIss) continue;
    if (rule.kind === 'sub') {
      if (principal.sub === rule.sub) return true;
    } else if (rule.kind === 'email') {
      if (
        principal.emailVerified === true &&
        typeof principal.email === 'string' &&
        principal.email.toLowerCase() === rule.email.toLowerCase()
      ) {
        return true;
      }
    } else if (rule.kind === 'hd') {
      if (
        principal.emailVerified === true &&
        typeof principal.hd === 'string' &&
        principal.hd.toLowerCase() === rule.hd.toLowerCase()
      ) {
        return true;
      }
    }
  }

  return false;
}

export function normalizeOrigin(urlOrOrigin: string): string {
  return new URL(urlOrOrigin).origin;
}

export function computeNextUtcMidnightIso(nowMs: number = Date.now()): string {
  const d = new Date(nowMs);
  const nextMidnight = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1, 0, 0, 0, 0);
  return new Date(nextMidnight).toISOString();
}

export function buildQuotaExceededResponse(opts: {
  readonly status: 429 | 503;
  readonly code: string;
  readonly message: string;
  readonly resetIso?: string | undefined;
  readonly nowMs?: number | undefined;
}): Response {
  const nowMs = opts.nowMs ?? Date.now();
  const quotaResetAt = opts.resetIso ?? computeNextUtcMidnightIso(nowMs);
  const resetMs = Date.parse(quotaResetAt);
  const retryAfterSec = Number.isFinite(resetMs)
    ? Math.max(1, Math.ceil((resetMs - nowMs) / 1000))
    : 900;

  return new Response(
    JSON.stringify({
      error: 'relay_quota_exhausted',
      code: opts.code,
      message: opts.message,
      quotaResetAt,
      retryAfterSec,
      upgradeHint:
        'Cloudflare Workers Free daily limits reset at 00:00 UTC; upgrading to Workers Paid removes daily ceilings.',
    }),
    {
      status: opts.status,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'x-ag-quota-reset': quotaResetAt,
        'retry-after': String(retryAfterSec),
      },
    },
  );
}

export function isQuotaLikeError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return /quota|limit exceeded|too many requests|overloaded|daily limit|exceeded cpu/i.test(msg);
}

export function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
