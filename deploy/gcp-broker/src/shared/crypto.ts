import {
  createHash,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import {
  A2A_MAX_SUPPORTED_INTERFACES,
  DEFAULT_POP_CLOCK_SKEW_MS,
  EMPTY_BODY_SHA256_HEX,
  HOST_ID_REGEX,
  POP_HEADER_NONCE,
  POP_HEADER_PEER_ID,
  POP_HEADER_SIGNATURE,
  POP_HEADER_TIMESTAMP,
  RELAY_TICKET_PREFIX,
  SWARM_CHANNEL_REGEX,
  SWARM_ID_REGEX,
  SWARM_REGISTRY_MAX_WRAPPED_KEYS,
  SWARM_TICKET_PREFIX,
  type A2aProtocolBinding,
  type A2aSupportedInterface,
  type GoogleJwksKey,
  type GoogleOidcBrokerAttestation,
  type HostTransportDescriptor,
  type IdentityMatchRule,
  type IdentityPrincipal,
  type LoadedBrokerPublicKey,
  type RelayConnectTicketPayload,
  type SwarmConnectTicketPayload,
  type SwarmRegistryEntry,
  type WrappedSwarmBoardKey,
} from './types.js';

const USER_CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const VALID_GOOGLE_ISSUERS = new Set(['https://accounts.google.com', 'accounts.google.com']);
const SHA256_HEX_64_RE = /^[a-fA-F0-9]{64}$/;
const SHA256_FINGERPRINT_RE = /^(?:[a-f0-9]{64}|(?:[a-f0-9]{2}:){31}[a-f0-9]{2})$/i;
const B64U_TOKEN_40_64_RE = /^[A-Za-z0-9_-]{40,64}$/;
const B64U_TOKEN_12_32_RE = /^[A-Za-z0-9_-]{12,32}$/;
const B64U_TOKEN_40_128_RE = /^[A-Za-z0-9_-]{40,128}$/;
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
export const FORBIDDEN_RECORD_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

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

export function sha256Bytes(data: Uint8Array | string): Buffer {
  return createHash('sha256').update(data).digest();
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash('sha256').update(data).digest('hex');
}

export function base64UrlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

export function base64UrlDecode(b64u: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(b64u)) {
    throw new Error('Invalid base64url encoding.');
  }
  return Buffer.from(b64u, 'base64url');
}

export function constantTimeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.byteLength !== bufB.byteLength) return false;
  return timingSafeEqual(bufA, bufB);
}

export function generateRandomHex(byteLen: number): string {
  return randomBytes(byteLen).toString('hex');
}

export function generateRandomBase64Url(byteLen: number): string {
  return randomBytes(byteLen).toString('base64url');
}

export function generateHumanUserCode(): string {
  const alphabetLen = USER_CODE_ALPHABET.length;
  const maxValidByte = Math.floor(256 / alphabetLen) * alphabetLen;
  let chars = '';
  while (chars.length < 8) {
    const buf = randomBytes(16);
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

export function generatePkceVerifier(): string {
  return generateRandomBase64Url(32);
}

export function computePkceChallengeS256(verifier: string): string {
  return base64UrlEncode(sha256Bytes(verifier));
}

export function extractEd25519KeyInfoFromPem(publicKeyPem: string): {
  readonly keyObject: KeyObject;
  readonly spkiDer: Buffer;
  readonly kid: string;
  readonly hostId: string;
  readonly publicJwkX: string;
} {
  const keyObject = createPublicKey(publicKeyPem);
  if (keyObject.asymmetricKeyType !== 'ed25519') {
    throw new Error('Expected Ed25519 public key PEM.');
  }
  const spkiDer = Buffer.from(keyObject.export({ type: 'spki', format: 'der' }));
  if (
    spkiDer.byteLength !== ED25519_SPKI_PREFIX.byteLength + 32 ||
    !spkiDer.subarray(0, ED25519_SPKI_PREFIX.byteLength).equals(ED25519_SPKI_PREFIX)
  ) {
    throw new Error('Unexpected Ed25519 SPKI DER format.');
  }
  const hashHex = sha256Hex(spkiDer);
  const hostId = hashHex.slice(0, 16);
  const kid = `agbk-${hostId}`;
  const publicJwkX = spkiDer.subarray(ED25519_SPKI_PREFIX.byteLength).toString('base64url');
  return { keyObject, spkiDer, kid, hostId, publicJwkX };
}

export function deriveHostIdFromPem(publicKeyPem: string): string {
  return extractEd25519KeyInfoFromPem(publicKeyPem).hostId;
}

export function verifyEd25519Bytes(
  bytes: Uint8Array,
  signatureB64u: string,
  publicKeyPemOrObj: string | KeyObject,
): boolean {
  try {
    const sigBytes = base64UrlDecode(signatureB64u);
    if (sigBytes.byteLength !== 64) return false;
    const keyObj = typeof publicKeyPemOrObj === 'string' ? createPublicKey(publicKeyPemOrObj) : publicKeyPemOrObj;
    return cryptoVerify(null, bytes, keyObj, sigBytes);
  } catch {
    return false;
  }
}

export function verifyCanonicalPayload(
  payload: unknown,
  signatureB64u: string,
  publicKeyPemOrObj: string | KeyObject,
): boolean {
  return verifyEd25519Bytes(Buffer.from(canonicalJson(payload), 'utf8'), signatureB64u, publicKeyPemOrObj);
}

export function canonicalizeIssuer(iss: string): string {
  const trimmed = iss.trim();
  return trimmed === 'accounts.google.com' ? 'https://accounts.google.com' : trimmed;
}

export function normalizeOrigin(urlOrOrigin: string): string {
  const u = new URL(urlOrOrigin.trim());
  if (u.protocol === 'ws:') u.protocol = 'http:';
  else if (u.protocol === 'wss:') u.protocol = 'https:';
  return u.origin;
}

export function toWsOrigin(httpOrigin: string): string {
  const u = new URL(normalizeOrigin(httpOrigin));
  u.protocol = u.protocol === 'https:' ? 'wss:' : 'ws:';
  return u.origin;
}

export function deriveOwnerScopeHash(ownerIss: string, ownerSub: string): string {
  return sha256Hex(`${canonicalizeIssuer(ownerIss)}\n${ownerSub}`);
}

export function deriveSwarmBoardScope(ownerIss: string, ownerSub: string, swarmId: string): string {
  return sha256Hex(`${canonicalizeIssuer(ownerIss)}\0${ownerSub}\0${swarmId}`);
}

export function buildPopCanonicalString(input: {
  readonly method: string;
  readonly pathAndQuery: string;
  readonly targetHostId: string;
  readonly peerHostId: string;
  readonly timestampMs: number;
  readonly nonce: string;
  readonly bodySha256Hex: string;
}): string {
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

export function getHeaderValue(headers: IncomingMessage['headers'], name: string): string {
  const val = headers[name.toLowerCase()];
  if (Array.isArray(val)) return (val[0] ?? '').trim();
  return typeof val === 'string' ? val.trim() : '';
}

export async function verifyHttpPopRequest(opts: {
  readonly method: string;
  readonly pathAndQuery: string;
  readonly headers: IncomingMessage['headers'];
  readonly bodyBytes: Buffer;
  readonly targetHostId: string;
  readonly expectedPeerHostId: string;
  readonly peerPublicKeyPem: string;
  readonly consumeNonce: (peerHostId: string, nonce: string, nowMs: number) => Promise<'ok' | 'replay' | 'capacity'>;
  readonly nowMs?: number | undefined;
  readonly clockSkewMs?: number | undefined;
}): Promise<{
  readonly valid: boolean;
  readonly peerHostId?: string | undefined;
  readonly reason?: string | undefined;
  readonly status?: 401 | 403 | 429 | undefined;
}> {
  const peerHostId = getHeaderValue(opts.headers, POP_HEADER_PEER_ID);
  const tsHeader = getHeaderValue(opts.headers, POP_HEADER_TIMESTAMP);
  const nonce = getHeaderValue(opts.headers, POP_HEADER_NONCE);
  const signature = getHeaderValue(opts.headers, POP_HEADER_SIGNATURE);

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

  const bodySha256Hex = opts.bodyBytes.byteLength === 0 ? EMPTY_BODY_SHA256_HEX : sha256Hex(opts.bodyBytes);
  const canonical = buildPopCanonicalString({
    method: opts.method,
    pathAndQuery: opts.pathAndQuery,
    targetHostId: opts.targetHostId,
    peerHostId,
    timestampMs,
    nonce,
    bodySha256Hex,
  });

  let pubKey: KeyObject;
  try {
    pubKey = createPublicKey(opts.peerPublicKeyPem);
  } catch {
    return { valid: false, status: 401, reason: 'Invalid peer Ed25519 public key PEM.' };
  }

  if (!verifyEd25519Bytes(Buffer.from(canonical, 'utf8'), signature, pubKey)) {
    return { valid: false, status: 403, reason: 'Invalid Ed25519 PoP signature.' };
  }

  const replayStatus = await opts.consumeNonce(peerHostId, nonce, nowMs);
  if (replayStatus === 'replay') {
    return { valid: false, status: 401, reason: 'Replayed PoP nonce detected.' };
  }
  if (replayStatus === 'capacity') {
    return { valid: false, status: 429, reason: 'Replay cache capacity temporarily exhausted.' };
  }

  return { valid: true, peerHostId };
}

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
    payload['revocationEpoch'] = att.revocationEpoch;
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

export function verifyPresentedBrokerAttestation(opts: {
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly expectedBrokerUrl: string;
  readonly brokerKeysByKid: ReadonlyMap<string, LoadedBrokerPublicKey>;
  readonly nowMs?: number | undefined;
}): { readonly valid: boolean; readonly reason?: string | undefined } {
  const att = opts.attestation;
  if (!att || typeof att !== 'object' || att.schemaVersion !== 1 || att.provider !== 'google-oidc-broker') {
    return { valid: false, reason: 'Invalid attestation schema or provider.' };
  }
  if (!HOST_ID_REGEX.test(att.deviceHostId)) {
    return { valid: false, reason: 'Invalid deviceHostId in attestation.' };
  }
  try {
    if (normalizeOrigin(att.brokerUrl) !== normalizeOrigin(opts.expectedBrokerUrl)) {
      return { valid: false, reason: 'Attestation brokerUrl does not match this broker.' };
    }
  } catch {
    return { valid: false, reason: 'Attestation brokerUrl is malformed.' };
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

  let devicePubKey: KeyObject;
  try {
    const info = extractEd25519KeyInfoFromPem(att.devicePublicKeyPem);
    if (info.hostId !== att.deviceHostId) {
      return { valid: false, reason: 'Attestation deviceHostId does not match devicePublicKeyPem.' };
    }
    devicePubKey = info.keyObject;
  } catch {
    return { valid: false, reason: 'Attestation devicePublicKeyPem is invalid.' };
  }

  const brokerKey = opts.brokerKeysByKid.get(att.brokerKeyId);
  if (!brokerKey) {
    return { valid: false, reason: `Unknown brokerKeyId "${att.brokerKeyId}".` };
  }
  if (brokerKey.publicKeyPem.trim() !== att.brokerPublicKeyPem.trim()) {
    return { valid: false, reason: 'Attestation brokerPublicKeyPem does not match pinned broker key.' };
  }

  const { brokerSignature, deviceSignature, ...unsigned } = att;
  if (!brokerSignature) {
    return { valid: false, reason: 'Missing brokerSignature on attestation.' };
  }
  if (!verifyCanonicalPayload(buildBrokerAttestationSigningPayload(unsigned), brokerSignature, brokerKey.publicKeyPem)) {
    return { valid: false, reason: 'Invalid brokerSignature on attestation.' };
  }

  if (!deviceSignature) {
    return { valid: false, reason: 'Missing deviceSignature on attestation.' };
  }
  if (
    !verifyCanonicalPayload(
      buildDeviceIdentityClaimPayload({
        brokerUrl: att.brokerUrl,
        deviceHostId: att.deviceHostId,
        expiresAt: att.expiresAt,
        issuedAt: att.issuedAt,
        principal: att.principal,
      }),
      deviceSignature,
      devicePubKey,
    )
  ) {
    return { valid: false, reason: 'Invalid deviceSignature on attestation.' };
  }

  return { valid: true };
}

export function verifyRelayConnectTicket(opts: {
  readonly ticket: string;
  readonly brokerKeysByKid: ReadonlyMap<string, KeyObject>;
  readonly expectedTargetHostId: string;
  readonly expectedRelayOrigin?: string | undefined;
  readonly expectedRole?: 'host' | 'caller' | undefined;
  readonly nowSec?: number | undefined;
}):
  | { readonly valid: true; readonly payload: RelayConnectTicketPayload }
  | { readonly valid: false; readonly reason: string; readonly unknownKid?: boolean | undefined } {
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

  let payloadBytes: Buffer;
  let parsed: RelayConnectTicketPayload;
  try {
    payloadBytes = base64UrlDecode(payloadB64u);
    parsed = JSON.parse(payloadBytes.toString('utf8')) as RelayConnectTicketPayload;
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
    typeof parsed.relayOrigin !== 'string' ||
    !parsed.relayOrigin ||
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
  if (opts.expectedRelayOrigin !== undefined) {
    try {
      if (normalizeOrigin(parsed.relayOrigin) !== normalizeOrigin(opts.expectedRelayOrigin)) {
        return { valid: false, reason: 'Relay ticket relayOrigin mismatch.' };
      }
    } catch {
      return { valid: false, reason: 'Invalid relayOrigin claim.' };
    }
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
    return { valid: false, unknownKid: true, reason: `Unknown broker signing key "${parsed.kid}".` };
  }

  if (!verifyEd25519Bytes(payloadBytes, sigB64u, pubKey)) {
    return { valid: false, reason: 'Relay ticket Ed25519 signature invalid.' };
  }

  return { valid: true, payload: parsed };
}

export function verifySwarmConnectTicket(opts: {
  readonly ticket: string;
  readonly brokerKeysByKid: ReadonlyMap<string, KeyObject>;
  readonly expectedSwarmId: string;
  readonly expectedRelayOrigin?: string | undefined;
  readonly nowSec?: number | undefined;
}):
  | { readonly valid: true; readonly payload: SwarmConnectTicketPayload }
  | { readonly valid: false; readonly reason: string; readonly unknownKid?: boolean | undefined } {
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

  let payloadBytes: Buffer;
  let parsed: SwarmConnectTicketPayload;
  try {
    payloadBytes = base64UrlDecode(payloadB64u);
    parsed = JSON.parse(payloadBytes.toString('utf8')) as SwarmConnectTicketPayload;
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
    typeof parsed.relayOrigin !== 'string' ||
    !parsed.relayOrigin ||
    typeof parsed.iat !== 'number' ||
    typeof parsed.exp !== 'number'
  ) {
    return { valid: false, reason: 'Invalid swarm ticket claims.' };
  }

  if (parsed.swarmId !== opts.expectedSwarmId) {
    return { valid: false, reason: 'Swarm ticket swarmId mismatch.' };
  }
  const expectedScope = deriveSwarmBoardScope(parsed.ownerIss, parsed.ownerSub, parsed.swarmId);
  if (parsed.boardScope !== expectedScope) {
    return { valid: false, reason: 'Swarm ticket boardScope mismatch.' };
  }
  if (opts.expectedRelayOrigin !== undefined) {
    try {
      if (normalizeOrigin(parsed.relayOrigin) !== normalizeOrigin(opts.expectedRelayOrigin)) {
        return { valid: false, reason: 'Swarm ticket relayOrigin mismatch.' };
      }
    } catch {
      return { valid: false, reason: 'Invalid relayOrigin claim.' };
    }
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
    return { valid: false, unknownKid: true, reason: `Unknown broker signing key "${parsed.kid}".` };
  }

  if (!verifyEd25519Bytes(payloadBytes, sigB64u, pubKey)) {
    return { valid: false, reason: 'Swarm ticket Ed25519 signature invalid.' };
  }

  return { valid: true, payload: parsed };
}

export function verifyGoogleIdToken(opts: {
  readonly idToken: string;
  readonly expectedClientId: string;
  readonly jwks: readonly GoogleJwksKey[];
  readonly nowMs?: number | undefined;
}): {
  readonly valid: boolean;
  readonly principal?: IdentityPrincipal | undefined;
  readonly reason?: string | undefined;
  readonly unknownKid?: boolean | undefined;
} {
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
  let sigBytes: Buffer;
  try {
    header = JSON.parse(base64UrlDecode(headerB64u).toString('utf8')) as Record<string, unknown>;
    payload = JSON.parse(base64UrlDecode(payloadB64u).toString('utf8')) as Record<string, unknown>;
    sigBytes = base64UrlDecode(sigB64u);
  } catch {
    return { valid: false, reason: 'Malformed JWT: failed to decode JSON/base64url.' };
  }

  if (header['alg'] !== 'RS256') {
    return { valid: false, reason: `Unsupported JWT alg "${String(header['alg'])}" (expected RS256).` };
  }
  const kid = typeof header['kid'] === 'string' ? header['kid'] : '';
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

  let rsaKey: KeyObject;
  try {
    rsaKey = createPublicKey({
      key: { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256' },
      format: 'jwk',
    });
  } catch {
    return { valid: false, reason: 'Failed to import Google RSA JWK.' };
  }

  const signingInput = Buffer.from(`${headerB64u}.${payloadB64u}`, 'ascii');
  if (!cryptoVerify('RSA-SHA256', signingInput, rsaKey, sigBytes)) {
    return { valid: false, reason: 'Google id_token RS256 signature verification failed.' };
  }

  const rawIss = typeof payload['iss'] === 'string' ? payload['iss'] : '';
  if (!VALID_GOOGLE_ISSUERS.has(rawIss)) {
    return { valid: false, reason: `Invalid Google OIDC issuer "${rawIss}".` };
  }

  const aud = payload['aud'];
  if (typeof aud === 'string') {
    if (aud !== opts.expectedClientId) {
      return { valid: false, reason: 'Google id_token aud does not match GOOGLE_CLIENT_ID.' };
    }
  } else if (Array.isArray(aud)) {
    if (!aud.includes(opts.expectedClientId)) {
      return { valid: false, reason: 'Google id_token aud array does not contain GOOGLE_CLIENT_ID.' };
    }
    if (aud.length > 1 && payload['azp'] !== opts.expectedClientId) {
      return { valid: false, reason: 'Google id_token azp does not match GOOGLE_CLIENT_ID.' };
    }
  } else {
    return { valid: false, reason: 'Google id_token missing valid aud claim.' };
  }

  const nowSec = Math.floor((opts.nowMs ?? Date.now()) / 1000);
  const exp = typeof payload['exp'] === 'number' ? payload['exp'] : NaN;
  const iat = typeof payload['iat'] === 'number' ? payload['iat'] : NaN;
  if (!Number.isFinite(exp) || exp <= nowSec) {
    return { valid: false, reason: 'Google id_token has expired.' };
  }
  if (Number.isFinite(iat) && iat > nowSec + 60) {
    return { valid: false, reason: 'Google id_token iat is too far in the future.' };
  }
  if (payload['email_verified'] !== true) {
    return { valid: false, reason: 'Google account email_verified must be strictly true.' };
  }

  const sub = typeof payload['sub'] === 'string' ? payload['sub'].trim() : '';
  if (!sub) {
    return { valid: false, reason: 'Google id_token missing non-empty sub claim.' };
  }

  const email =
    typeof payload['email'] === 'string' && payload['email'].trim() ? payload['email'].trim() : undefined;
  const hd = typeof payload['hd'] === 'string' && payload['hd'].trim() ? payload['hd'].trim() : undefined;

  return {
    valid: true,
    principal: {
      iss: 'https://accounts.google.com',
      sub,
      ...(email !== undefined ? { email } : {}),
      emailVerified: true,
      ...(hd !== undefined ? { hd } : {}),
    },
  };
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

export function parseEdgeAllowlistCsv(
  raw: string | undefined,
  opts?: { readonly stripTrailingDots?: boolean | undefined },
): ReadonlySet<string> {
  const entries = new Set<string>();
  if (typeof raw !== 'string') return entries;
  for (const segment of raw.split(',')) {
    let normalized = segment.trim().toLowerCase();
    if (opts?.stripTrailingDots) {
      normalized = normalized.replace(/\.+$/, '');
    }
    if (normalized.length > 0) entries.add(normalized);
  }
  return entries;
}

export function evaluateBrokerEdgeAllowlist(
  principal: IdentityPrincipal,
  cfg: { readonly allowedEmails?: string | undefined; readonly allowedDomains?: string | undefined },
): { readonly allowed: boolean; readonly reason?: string | undefined } {
  const allowedEmails = parseEdgeAllowlistCsv(cfg.allowedEmails);
  const allowedDomains = parseEdgeAllowlistCsv(cfg.allowedDomains, { stripTrailingDots: true });
  if (allowedEmails.size === 0 && allowedDomains.size === 0) {
    return { allowed: true };
  }
  if (principal.emailVerified !== true) {
    return { allowed: false, reason: 'broker_allowlist_unverified_email' };
  }
  const email = typeof principal.email === 'string' ? principal.email.trim().toLowerCase() : '';
  if (email && allowedEmails.has(email)) return { allowed: true };
  const hd = typeof principal.hd === 'string' ? principal.hd.trim().toLowerCase().replace(/\.+$/, '') : '';
  if (hd && allowedDomains.has(hd)) return { allowed: true };
  return { allowed: false, reason: 'broker_allowlist_denied' };
}

export function validateAllowedIdentities(raw: unknown): readonly IdentityMatchRule[] | null {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 64) return null;
  const out: IdentityMatchRule[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') return null;
    const rec = item as Record<string, unknown>;
    if (typeof rec['iss'] !== 'string' || !rec['iss'].trim()) return null;
    const maxAutoEnrollMode =
      rec['maxAutoEnrollMode'] === undefined
        ? undefined
        : rec['maxAutoEnrollMode'] === 'bridged' || rec['maxAutoEnrollMode'] === 'sandbox_auto'
          ? rec['maxAutoEnrollMode']
          : null;
    if (maxAutoEnrollMode === null) return null;
    const label = typeof rec['label'] === 'string' && rec['label'].trim() ? rec['label'].trim() : undefined;

    if (rec['kind'] === 'sub') {
      if (typeof rec['sub'] !== 'string' || !rec['sub'].trim()) return null;
      out.push({
        kind: 'sub',
        iss: canonicalizeIssuer(rec['iss']),
        sub: rec['sub'].trim(),
        ...(label !== undefined ? { label } : {}),
        ...(maxAutoEnrollMode !== undefined ? { maxAutoEnrollMode } : {}),
      });
    } else if (rec['kind'] === 'email') {
      if (typeof rec['email'] !== 'string' || !rec['email'].includes('@')) return null;
      out.push({
        kind: 'email',
        iss: canonicalizeIssuer(rec['iss']),
        email: rec['email'].trim().toLowerCase(),
        requireVerified: true,
        ...(label !== undefined ? { label } : {}),
        ...(maxAutoEnrollMode !== undefined ? { maxAutoEnrollMode } : {}),
      });
    } else if (rec['kind'] === 'hd') {
      if (typeof rec['hd'] !== 'string' || !rec['hd'].trim()) return null;
      out.push({
        kind: 'hd',
        iss: canonicalizeIssuer(rec['iss']),
        hd: rec['hd'].trim().toLowerCase(),
        ...(label !== undefined ? { label } : {}),
        ...(maxAutoEnrollMode !== undefined ? { maxAutoEnrollMode } : {}),
      });
    } else {
      return null;
    }
  }
  return out;
}

export function validateEncryptionPublicKeyPem(raw: unknown): string | undefined | null {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 1024) return null;
  const match = /^-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END PUBLIC KEY-----$/s.exec(trimmed);
  if (!match) return null;
  const der = Buffer.from(match[1]!.replace(/\s+/g, ''), 'base64');
  if (
    der.byteLength !== X25519_SPKI_PREFIX.byteLength + 32 ||
    !der.subarray(0, X25519_SPKI_PREFIX.byteLength).equals(X25519_SPKI_PREFIX)
  ) {
    return null;
  }
  if (der.subarray(X25519_SPKI_PREFIX.byteLength).every((b) => b === 0)) return null;
  return trimmed;
}

function validateWrappedSwarmKey(raw: unknown, expectedRecipientHostId: string): WrappedSwarmBoardKey | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  if (
    rec['version'] !== 1 ||
    typeof rec['recipientHostId'] !== 'string' ||
    rec['recipientHostId'] !== expectedRecipientHostId ||
    typeof rec['ephemeralPubKeyB64u'] !== 'string' ||
    !B64U_TOKEN_40_64_RE.test(rec['ephemeralPubKeyB64u']) ||
    typeof rec['ivB64u'] !== 'string' ||
    !B64U_TOKEN_12_32_RE.test(rec['ivB64u']) ||
    typeof rec['ciphertextB64u'] !== 'string' ||
    !B64U_TOKEN_40_128_RE.test(rec['ciphertextB64u'])
  ) {
    return null;
  }
  return {
    version: 1,
    recipientHostId: rec['recipientHostId'],
    ephemeralPubKeyB64u: rec['ephemeralPubKeyB64u'],
    ivB64u: rec['ivB64u'],
    ciphertextB64u: rec['ciphertextB64u'],
  };
}

export function validateSwarmRegistryEntry(raw: unknown): SwarmRegistryEntry | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  if (rec['schemaVersion'] !== 1) return null;
  if (typeof rec['swarmId'] !== 'string' || !SWARM_ID_REGEX.test(rec['swarmId'].trim())) return null;
  const swarmId = rec['swarmId'].trim();

  if (rec['title'] !== undefined && (typeof rec['title'] !== 'string' || rec['title'].length > 200)) return null;
  if (typeof rec['creatorHostId'] !== 'string' || rec['creatorHostId'].length < 1 || rec['creatorHostId'].length > 128) {
    return null;
  }
  if (rec['backend'] !== 'broker' && rec['backend'] !== 'overlay') return null;

  if (typeof rec['endpointUrl'] !== 'string' || rec['endpointUrl'].length < 1 || rec['endpointUrl'].length > 512) {
    return null;
  }
  try {
    const parsedUrl = new URL(rec['endpointUrl']);
    if (parsedUrl.protocol !== 'https:' || parsedUrl.username || parsedUrl.password) return null;
  } catch {
    return null;
  }

  if (
    rec['targetHostId'] !== undefined &&
    (typeof rec['targetHostId'] !== 'string' || rec['targetHostId'].length < 1 || rec['targetHostId'].length > 128)
  ) {
    return null;
  }
  if (
    rec['certFingerprintSha256'] !== undefined &&
    (typeof rec['certFingerprintSha256'] !== 'string' || !SHA256_FINGERPRINT_RE.test(rec['certFingerprintSha256']))
  ) {
    return null;
  }
  if (
    rec['tlsMode'] !== undefined &&
    rec['tlsMode'] !== 'mtls' &&
    rec['tlsMode'] !== 'system-ca-pop' &&
    rec['tlsMode'] !== 'pinned-pop'
  ) {
    return null;
  }

  if (!Array.isArray(rec['channels']) || rec['channels'].length > 16) return null;
  const channels: string[] = [];
  for (const ch of rec['channels']) {
    if (typeof ch !== 'string' || !SWARM_CHANNEL_REGEX.test(ch)) return null;
    if (!channels.includes(ch)) channels.push(ch);
  }

  if (!Array.isArray(rec['participantHostIds']) || rec['participantHostIds'].length > 128) return null;
  const participantHostIds: string[] = [];
  for (const hostId of rec['participantHostIds']) {
    if (typeof hostId !== 'string' || hostId.length < 1 || hostId.length > 128) return null;
    if (!participantHostIds.includes(hostId)) participantHostIds.push(hostId);
  }

  if (!rec['wrappedKeys'] || typeof rec['wrappedKeys'] !== 'object' || Array.isArray(rec['wrappedKeys'])) return null;
  const wrappedEntries = Object.entries(rec['wrappedKeys'] as Record<string, unknown>);
  if (wrappedEntries.length > SWARM_REGISTRY_MAX_WRAPPED_KEYS) return null;
  const wrappedKeys: Record<string, WrappedSwarmBoardKey> = Object.create(null) as Record<string, WrappedSwarmBoardKey>;
  for (const [key, val] of wrappedEntries) {
    if (FORBIDDEN_RECORD_KEYS.has(key) || key.length < 1 || key.length > 128) return null;
    const validKey = validateWrappedSwarmKey(val, key);
    if (!validKey) return null;
    wrappedKeys[key] = validKey;
  }

  if (
    rec['headSeq'] !== undefined &&
    (typeof rec['headSeq'] !== 'number' || !Number.isInteger(rec['headSeq']) || rec['headSeq'] < 0)
  ) {
    return null;
  }
  if (
    typeof rec['createdAt'] !== 'string' ||
    rec['createdAt'].length < 10 ||
    rec['createdAt'].length > 64 ||
    typeof rec['updatedAt'] !== 'string' ||
    rec['updatedAt'].length < 10 ||
    rec['updatedAt'].length > 64
  ) {
    return null;
  }

  return {
    schemaVersion: 1,
    swarmId,
    ...(rec['title'] !== undefined ? { title: rec['title'] } : {}),
    creatorHostId: rec['creatorHostId'],
    backend: rec['backend'],
    endpointUrl: rec['endpointUrl'],
    ...(rec['targetHostId'] !== undefined ? { targetHostId: rec['targetHostId'] } : {}),
    ...(rec['certFingerprintSha256'] !== undefined ? { certFingerprintSha256: rec['certFingerprintSha256'] } : {}),
    ...(rec['tlsMode'] !== undefined ? { tlsMode: rec['tlsMode'] } : {}),
    channels,
    participantHostIds,
    wrappedKeys,
    ...(rec['headSeq'] !== undefined ? { headSeq: rec['headSeq'] } : {}),
    createdAt: rec['createdAt'],
    updatedAt: rec['updatedAt'],
  };
}

export function validateTransports(raw: unknown): readonly HostTransportDescriptor[] | null {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 16) return null;
  const validKinds = new Set(['overlay-https', 'relay-wss-e2ee', 'https-mtls']);
  const out: HostTransportDescriptor[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') return null;
    const rec = item as Record<string, unknown>;
    if (typeof rec['kind'] !== 'string' || !validKinds.has(rec['kind'])) return null;
    if (typeof rec['endpoint'] !== 'string') return null;
    const endpoint = rec['endpoint'].trim();
    if (!endpoint || endpoint.length > 512) return null;

    if (rec['kind'] === 'https-mtls' || rec['kind'] === 'overlay-https') {
      try {
        const parsed = new URL(endpoint);
        if (parsed.protocol !== 'https:') return null;
      } catch {
        return null;
      }
    } else if (rec['kind'] === 'relay-wss-e2ee') {
      try {
        const parsed = new URL(endpoint);
        const h = parsed.hostname.toLowerCase();
        const isLoopback = h === '127.0.0.1' || h === 'localhost' || h === '[::1]';
        if (parsed.protocol !== 'wss:' && !(parsed.protocol === 'ws:' && isLoopback)) return null;
      } catch {
        return null;
      }
    }

    let certFingerprintSha256: string | undefined;
    if (rec['certFingerprintSha256'] !== undefined) {
      if (typeof rec['certFingerprintSha256'] !== 'string') return null;
      const fp = rec['certFingerprintSha256'].trim();
      if (!SHA256_HEX_64_RE.test(fp)) return null;
      certFingerprintSha256 = fp.toLowerCase();
    }

    out.push({
      kind: rec['kind'] as HostTransportDescriptor['kind'],
      endpoint,
      ...(certFingerprintSha256 !== undefined ? { certFingerprintSha256 } : {}),
      ...(rec['tlsMode'] === 'mtls' || rec['tlsMode'] === 'system-ca-pop' || rec['tlsMode'] === 'pinned-pop'
        ? { tlsMode: rec['tlsMode'] }
        : {}),
      ...(typeof rec['brokerUrl'] === 'string' ? { brokerUrl: rec['brokerUrl'] } : {}),
      ...(typeof rec['overlayNodeStableId'] === 'string'
        ? { overlayNodeStableId: rec['overlayNodeStableId'] }
        : {}),
      ...(typeof rec['overlayDnsName'] === 'string' ? { overlayDnsName: rec['overlayDnsName'] } : {}),
    });
  }
  if (out.length === 0) return null;
  return out;
}

const VALID_A2A_BINDINGS = new Set<A2aProtocolBinding>(['JSONRPC', 'HTTP+JSON', 'GRPC']);
const VALID_A2A_URL_PROTOCOLS = new Set(['https:', 'grpcs:', 'wss:']);
export const A2A_PROTOCOL_VERSION_RE = /^(?:1\.\d+(?:\.\d+)?)$/;
const A2A_HOST_PORT_RE =
  /^(?:([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)|\[([0-9a-fA-F:]+)\]):(\d{1,5})$/;
const A2A_INTERFACE_ALLOWED_KEYS = new Set(['url', 'protocolBinding', 'protocolVersion', 'tenant']);

function isValidA2aInterfaceUrl(raw: string): boolean {
  if (!raw || raw.length > 512 || /[\x00-\x1f\x7f\s]/.test(raw)) return false;
  if (raw.includes('://')) {
    try {
      const parsed = new URL(raw);
      if (!VALID_A2A_URL_PROTOCOLS.has(parsed.protocol)) return false;
      if (!parsed.hostname || parsed.username || parsed.password) return false;
      if (parsed.port) {
        const port = Number(parsed.port);
        if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
      }
      return true;
    } catch {
      return false;
    }
  }
  if (/[/?#@\\]/.test(raw)) return false;
  const match = A2A_HOST_PORT_RE.exec(raw);
  if (!match) return false;
  const hostPart = match[1];
  const ipv6Part = match[2];
  const port = Number(match[3]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  if (hostPart !== undefined) {
    if (hostPart.length > 253) return false;
    if (/^\d+(?:\.\d+)*$/.test(hostPart)) {
      const octets = hostPart.split('.');
      if (octets.length !== 4) return false;
      for (const o of octets) {
        const n = Number(o);
        if (!Number.isInteger(n) || n < 0 || n > 255) return false;
      }
    }
  } else if (ipv6Part !== undefined) {
    if (!ipv6Part.includes(':') || ipv6Part.length > 45) return false;
  } else {
    return false;
  }
  return true;
}

export function validateSupportedInterfaces(
  raw: unknown,
): readonly A2aSupportedInterface[] | undefined | null {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw) || raw.length > A2A_MAX_SUPPORTED_INTERFACES) return null;
  const out: A2aSupportedInterface[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return null;
    const rec = item as Record<string, unknown>;
    for (const key of Object.keys(rec)) {
      if (FORBIDDEN_RECORD_KEYS.has(key) || !A2A_INTERFACE_ALLOWED_KEYS.has(key)) return null;
    }
    if (typeof rec['url'] !== 'string') return null;
    const url = rec['url'].trim();
    if (!isValidA2aInterfaceUrl(url)) return null;

    if (
      typeof rec['protocolBinding'] !== 'string' ||
      !VALID_A2A_BINDINGS.has(rec['protocolBinding'] as A2aProtocolBinding)
    ) {
      return null;
    }
    const protocolBinding = rec['protocolBinding'] as A2aProtocolBinding;

    if (typeof rec['protocolVersion'] !== 'string') return null;
    const protocolVersion = rec['protocolVersion'].trim();
    if (
      !protocolVersion ||
      protocolVersion.length > 32 ||
      !A2A_PROTOCOL_VERSION_RE.test(protocolVersion)
    ) {
      return null;
    }

    let tenant: string | undefined;
    if (rec['tenant'] !== undefined) {
      if (typeof rec['tenant'] !== 'string') return null;
      const trimmedTenant = rec['tenant'].trim();
      if (!trimmedTenant || trimmedTenant.length > 128 || /[\x00-\x1f\x7f\s]/.test(trimmedTenant)) {
        return null;
      }
      tenant = trimmedTenant;
    }

    out.push({
      url,
      protocolBinding,
      protocolVersion,
      ...(tenant !== undefined ? { tenant } : {}),
    });
  }
  return out;
}

export async function readBoundedNodeRequestBody(
  req: IncomingMessage,
  maxBytes: number,
): Promise<{ readonly ok: true; readonly bytes: Buffer } | { readonly ok: false; readonly status: 413 }> {
  const cl = req.headers['content-length'];
  if (typeof cl === 'string') {
    const len = Number(cl);
    if (Number.isFinite(len) && len > maxBytes) {
      return { ok: false, status: 413 };
    }
  }
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let exceeded = false;
    req.on('data', (chunk: Buffer) => {
      if (exceeded) return;
      total += chunk.byteLength;
      if (total > maxBytes) {
        exceeded = true;
        resolve({ ok: false, status: 413 });
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!exceeded) {
        resolve({ ok: true, bytes: Buffer.concat(chunks, total) });
      }
    });
    req.on('error', reject);
  });
}

export function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Clamps a WebSocket close reason to at most `maxBytes` UTF-8 bytes (RFC 6455 §5.5 caps at 123)
 * without splitting multi-byte code points or UTF-16 surrogate pairs.
 */
export function truncateWsCloseReason(reason: string, maxBytes = 123): string {
  if (!reason || maxBytes <= 0) return '';
  if (Buffer.byteLength(reason, 'utf8') <= maxBytes) return reason;
  let bytes = 0;
  let endIdx = 0;
  for (let i = 0; i < reason.length; ) {
    const cp = reason.codePointAt(i)!;
    const charLen = cp > 0xffff ? 2 : 1;
    const byteLen = Buffer.byteLength(reason.slice(i, i + charLen), 'utf8');
    if (bytes + byteLen > maxBytes) break;
    bytes += byteLen;
    i += charLen;
    endIdx = i;
  }
  return reason.slice(0, endIdx);
}
