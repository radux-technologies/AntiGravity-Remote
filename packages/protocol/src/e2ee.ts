import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { deriveHostId } from './crypto.js';
import type { DeviceIdentityAttestation } from './identity.js';
import type { CapabilityLease, EventEnvelope, HostCard } from './types.js';

export const RELAY_FRAME_VERSION = 0x01 as const;
export const RELAY_HEADER_BYTES = 18 as const;
export const RELAY_CONN_ID_BYTES = 16 as const;
export const RELAY_MAX_FRAME_BYTES = 4 * 1024 * 1024 + 4096;
export const RELAY_GCM_COUNTER_BYTES = 8 as const;
export const RELAY_GCM_TAG_BYTES = 16 as const;
export const RELAY_GCM_IV_BYTES = 12 as const;
export const RELAY_MAX_ENCRYPTED_PAYLOAD_BYTES = RELAY_MAX_FRAME_BYTES - RELAY_HEADER_BYTES;

/** Force session re-key strictly before 2^32 frames on either direction. */
export const RELAY_MAX_COUNTER = 0xffff_ffffn;
/** Force session re-key after 24 hours. */
export const RELAY_MAX_SESSION_AGE_MS = 24 * 60 * 60 * 1000;

export const WS_CLOSE_REPLACED = 4001 as const;
export const WS_CLOSE_REVOKED = 4003 as const;
export const WS_CLOSE_HOST_OFFLINE = 4004 as const;
export const WS_CLOSE_TRY_AGAIN_LATER = 1013 as const;

export const ZERO_CONN_ID: Uint8Array = new Uint8Array(RELAY_CONN_ID_BYTES);

export const RelayFrameKind = {
  Handshake: 0x01,
  EncryptedData: 0x02,
  Control: 0x03,
} as const;
export type RelayFrameKind = (typeof RelayFrameKind)[keyof typeof RelayFrameKind];

export const E2eeDirection = {
  ClientToServer: 0x01,
  ServerToClient: 0x02,
} as const;
export type E2eeDirection = (typeof E2eeDirection)[keyof typeof E2eeDirection];

export type E2eeRole = 'caller' | 'host';

// Fixed RFC 8410 ASN.1 SubjectPublicKeyInfo prefix for raw 32-byte X25519 public keys (12 bytes)
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const E2EE_TRANSCRIPT_DOMAIN = Buffer.from('ag-e2ee-v1', 'utf8');
const E2EE_HKDF_INFO = Buffer.from('ag-e2ee-v1-keys', 'utf8');
const SERVER_SIG_SUFFIX = Buffer.from('server', 'utf8');
const CLIENT_SIG_SUFFIX = Buffer.from('client', 'utf8');
const HEX_CONN_ID_RE = /^[a-f0-9]{32}$/i;

export class E2eeProtocolError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'E2eeProtocolError';
    this.code = code;
  }
}

export interface RelayOuterFrame {
  readonly version: 1;
  readonly kind: RelayFrameKind;
  readonly connId: Uint8Array;
  readonly payload: Uint8Array;
}

export interface RelayControlMessage {
  readonly v: 1;
  readonly type:
    | 'host_offline'
    | 'peer_closed'
    | 'device_revoked'
    | 'quota_exceeded'
    | 'handshake_error';
  readonly code?: string | undefined;
  readonly message?: string | undefined;
  readonly connIdHex?: string | undefined;
  readonly peerHostId?: string | undefined;
  readonly deviceHostId?: string | undefined;
  readonly closeCode?: number | undefined;
  readonly reason?: string | undefined;
}

export interface E2eeClientHello {
  readonly v: 1;
  readonly type: 'client_hello';
  readonly callerHostId: string;
  readonly callerPublicKeyPem: string;
  readonly ephPubB64u: string;
  readonly nonceB64u: string;
  readonly attestation?: DeviceIdentityAttestation | undefined;
  readonly peerLabel?: string | undefined;
}

export interface E2eeServerHello {
  readonly v: 1;
  readonly type: 'server_hello';
  readonly hostId: string;
  readonly hostPublicKeyPem: string;
  readonly ephPubB64u: string;
  readonly nonceB64u: string;
  readonly transcriptSigB64u: string;
}

export interface E2eeClientFinish {
  readonly v: 1;
  readonly type: 'client_finish';
  readonly transcriptSigB64u: string;
}

export const MAX_TUNNEL_RPC_HEADERS = 32 as const;
export const MAX_TUNNEL_RPC_HEADER_NAME_BYTES = 128 as const;
export const MAX_TUNNEL_RPC_HEADER_VALUE_BYTES = 4096 as const;
export const MAX_TUNNEL_RPC_ID_CHARS = 128 as const;
export const MAX_TUNNEL_RPC_METHOD_CHARS = 128 as const;
const TUNNEL_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export interface TunnelRpcError {
  readonly code: number;
  readonly message: string;
}

export type TunnelInnerMessage =
  | { readonly t: 'host_card'; readonly card: HostCard }
  | { readonly t: 'client_finish'; readonly finish: E2eeClientFinish }
  | {
      readonly t: 'rpc_req';
      readonly id: string;
      readonly method: string;
      readonly params: Record<string, unknown>;
      readonly lease?: CapabilityLease | undefined;
      readonly headers?: Readonly<Record<string, string>> | undefined;
    }
  | {
      readonly t: 'rpc_res';
      readonly id: string;
      readonly result?: unknown;
      readonly error?: TunnelRpcError | undefined;
    }
  | {
      readonly t: 'rpc_stream_chunk';
      readonly id: string;
      readonly seq: number;
      readonly payload: unknown;
    }
  | {
      readonly t: 'rpc_stream_end';
      readonly id: string;
      readonly error?: TunnelRpcError | undefined;
    }
  | { readonly t: 'ev_sub'; readonly afterEventSeq: number }
  | { readonly t: 'ev'; readonly envelope: EventEnvelope }
  | { readonly t: 'ev_gap'; readonly oldestAvailableSeq: number };

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validateTunnelRpcError(raw: unknown): TunnelRpcError {
  if (!isPlainRecord(raw)) {
    throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'Tunnel RPC error must be an object.');
  }
  if (typeof raw['code'] !== 'number' || !Number.isInteger(raw['code'])) {
    throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'Tunnel RPC error.code must be an integer.');
  }
  if (typeof raw['message'] !== 'string') {
    throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'Tunnel RPC error.message must be a string.');
  }
  return { code: raw['code'], message: raw['message'] };
}

function validateTunnelRpcHeaders(raw: unknown): Readonly<Record<string, string>> {
  if (!isPlainRecord(raw)) {
    throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'rpc_req.headers must be a plain object.');
  }
  const entries = Object.entries(raw);
  if (entries.length > MAX_TUNNEL_RPC_HEADERS) {
    throw new E2eeProtocolError(
      'INVALID_INNER_MESSAGE',
      `rpc_req.headers exceeds maximum of ${MAX_TUNNEL_RPC_HEADERS} entries.`,
    );
  }
  const out: Record<string, string> = {};
  for (const [name, value] of entries) {
    if (
      name.length === 0 ||
      name === '__proto__' ||
      name === 'constructor' ||
      name === 'prototype' ||
      Buffer.byteLength(name, 'utf8') > MAX_TUNNEL_RPC_HEADER_NAME_BYTES ||
      !TUNNEL_HEADER_NAME_RE.test(name)
    ) {
      throw new E2eeProtocolError(
        'INVALID_INNER_MESSAGE',
        `Invalid or oversized rpc_req header name "${name.slice(0, 64)}".`,
      );
    }
    if (
      typeof value !== 'string' ||
      /[\r\n\0]/.test(value) ||
      Buffer.byteLength(value, 'utf8') > MAX_TUNNEL_RPC_HEADER_VALUE_BYTES
    ) {
      throw new E2eeProtocolError(
        'INVALID_INNER_MESSAGE',
        `Invalid or oversized rpc_req header value for "${name}".`,
      );
    }
    out[name] = value;
  }
  return out;
}

/**
 * Validates the structural envelope of a decrypted `TunnelInnerMessage` (including
 * bounded `rpc_req.headers`, `rpc_stream_chunk`, and `rpc_stream_end`).
 * Throws `E2eeProtocolError('INVALID_INNER_MESSAGE', ...)` on malformed frames.
 */
export function validateTunnelInnerMessage(raw: unknown): TunnelInnerMessage {
  if (!isPlainRecord(raw) || typeof raw['t'] !== 'string') {
    throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'Tunnel inner message must be an object with string "t".');
  }
  const t = raw['t'];
  switch (t) {
    case 'host_card': {
      if (!isPlainRecord(raw['card'])) {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'host_card requires an object "card".');
      }
      return { t: 'host_card', card: raw['card'] as unknown as HostCard };
    }
    case 'client_finish': {
      const finish = raw['finish'];
      if (!isPlainRecord(finish) || finish['v'] !== 1 || finish['type'] !== 'client_finish') {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'client_finish requires a valid E2eeClientFinish.');
      }
      return { t: 'client_finish', finish: finish as unknown as E2eeClientFinish };
    }
    case 'rpc_req': {
      const id = raw['id'];
      const method = raw['method'];
      const params = raw['params'];
      if (typeof id !== 'string' || id.length === 0 || id.length > MAX_TUNNEL_RPC_ID_CHARS) {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'rpc_req.id must be a non-empty bounded string.');
      }
      if (typeof method !== 'string' || method.length === 0 || method.length > MAX_TUNNEL_RPC_METHOD_CHARS) {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'rpc_req.method must be a non-empty bounded string.');
      }
      if (!isPlainRecord(params)) {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'rpc_req.params must be a plain object.');
      }
      if (raw['lease'] !== undefined && !isPlainRecord(raw['lease'])) {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'rpc_req.lease must be an object when provided.');
      }
      const headers = raw['headers'] !== undefined ? validateTunnelRpcHeaders(raw['headers']) : undefined;
      return {
        t: 'rpc_req',
        id,
        method,
        params,
        ...(raw['lease'] !== undefined ? { lease: raw['lease'] as unknown as CapabilityLease } : {}),
        ...(headers !== undefined ? { headers } : {}),
      };
    }
    case 'rpc_res': {
      const id = raw['id'];
      if (typeof id !== 'string' || id.length === 0 || id.length > MAX_TUNNEL_RPC_ID_CHARS) {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'rpc_res.id must be a non-empty bounded string.');
      }
      const error = raw['error'] !== undefined ? validateTunnelRpcError(raw['error']) : undefined;
      return {
        t: 'rpc_res',
        id,
        ...(raw['result'] !== undefined ? { result: raw['result'] } : {}),
        ...(error !== undefined ? { error } : {}),
      };
    }
    case 'rpc_stream_chunk': {
      const id = raw['id'];
      const seq = raw['seq'];
      if (typeof id !== 'string' || id.length === 0 || id.length > MAX_TUNNEL_RPC_ID_CHARS) {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'rpc_stream_chunk.id must be a non-empty bounded string.');
      }
      if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 0) {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'rpc_stream_chunk.seq must be a non-negative safe integer.');
      }
      return { t: 'rpc_stream_chunk', id, seq, payload: raw['payload'] };
    }
    case 'rpc_stream_end': {
      const id = raw['id'];
      if (typeof id !== 'string' || id.length === 0 || id.length > MAX_TUNNEL_RPC_ID_CHARS) {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'rpc_stream_end.id must be a non-empty bounded string.');
      }
      const error = raw['error'] !== undefined ? validateTunnelRpcError(raw['error']) : undefined;
      return {
        t: 'rpc_stream_end',
        id,
        ...(error !== undefined ? { error } : {}),
      };
    }
    case 'ev_sub': {
      const afterEventSeq = raw['afterEventSeq'];
      if (typeof afterEventSeq !== 'number' || !Number.isSafeInteger(afterEventSeq) || afterEventSeq < 0) {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'ev_sub.afterEventSeq must be a non-negative safe integer.');
      }
      return { t: 'ev_sub', afterEventSeq };
    }
    case 'ev': {
      if (!isPlainRecord(raw['envelope'])) {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'ev requires an object "envelope".');
      }
      return { t: 'ev', envelope: raw['envelope'] as unknown as EventEnvelope };
    }
    case 'ev_gap': {
      const oldestAvailableSeq = raw['oldestAvailableSeq'];
      if (typeof oldestAvailableSeq !== 'number' || !Number.isSafeInteger(oldestAvailableSeq) || oldestAvailableSeq < 0) {
        throw new E2eeProtocolError('INVALID_INNER_MESSAGE', 'ev_gap.oldestAvailableSeq must be a non-negative safe integer.');
      }
      return { t: 'ev_gap', oldestAvailableSeq };
    }
    default:
      throw new E2eeProtocolError('INVALID_INNER_MESSAGE', `Unsupported tunnel inner message type "${t.slice(0, 64)}".`);
  }
}

// ---------------------------------------------------------------------------
// Relay Binary Outer Framing (18-Byte Fixed Header + Payload)
// ---------------------------------------------------------------------------

export function isSupportedRelayFrameKind(kind: number): kind is RelayFrameKind {
  return (
    kind === RelayFrameKind.Handshake ||
    kind === RelayFrameKind.EncryptedData ||
    kind === RelayFrameKind.Control
  );
}

export function connIdToHex(connId: Uint8Array): string {
  if (connId.byteLength !== RELAY_CONN_ID_BYTES) {
    throw new E2eeProtocolError(
      'INVALID_CONN_ID',
      `Expected ${RELAY_CONN_ID_BYTES}-byte connId, got ${connId.byteLength}.`,
    );
  }
  return Buffer.from(connId.buffer, connId.byteOffset, connId.byteLength).toString('hex');
}

export function hexToConnId(hex: string): Uint8Array {
  const trimmed = hex.trim();
  if (!HEX_CONN_ID_RE.test(trimmed)) {
    throw new E2eeProtocolError(
      'INVALID_CONN_ID',
      `Invalid 32-hex connId string "${trimmed.slice(0, 64)}".`,
    );
  }
  return new Uint8Array(Buffer.from(trimmed, 'hex'));
}

export function encodeRelayFrame(frame: RelayOuterFrame): Uint8Array {
  if (frame.version !== RELAY_FRAME_VERSION) {
    throw new E2eeProtocolError(
      'UNSUPPORTED_VERSION',
      `Unsupported relay frame version: ${String(frame.version)}.`,
    );
  }
  if (!isSupportedRelayFrameKind(frame.kind)) {
    throw new E2eeProtocolError(
      'UNSUPPORTED_KIND',
      `Unsupported relay frame kind: ${String(frame.kind)}.`,
    );
  }
  if (frame.connId.byteLength !== RELAY_CONN_ID_BYTES) {
    throw new E2eeProtocolError(
      'INVALID_CONN_ID',
      `Relay frame connId must be ${RELAY_CONN_ID_BYTES} bytes, got ${frame.connId.byteLength}.`,
    );
  }
  const totalBytes = RELAY_HEADER_BYTES + frame.payload.byteLength;
  if (totalBytes > RELAY_MAX_FRAME_BYTES) {
    throw new E2eeProtocolError(
      'FRAME_TOO_LARGE',
      `Relay frame size ${totalBytes} exceeds maximum ${RELAY_MAX_FRAME_BYTES} bytes.`,
    );
  }

  const out = new Uint8Array(totalBytes);
  out[0] = RELAY_FRAME_VERSION;
  out[1] = frame.kind;
  out.set(frame.connId, 2);
  out.set(frame.payload, RELAY_HEADER_BYTES);
  return out;
}

export function decodeRelayFrame(raw: Uint8Array | ArrayBuffer): RelayOuterFrame {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  if (bytes.byteLength < RELAY_HEADER_BYTES) {
    throw new E2eeProtocolError(
      'FRAME_TOO_SHORT',
      `Relay frame too short: ${bytes.byteLength} bytes (minimum ${RELAY_HEADER_BYTES}).`,
    );
  }
  if (bytes.byteLength > RELAY_MAX_FRAME_BYTES) {
    throw new E2eeProtocolError(
      'FRAME_TOO_LARGE',
      `Relay frame size ${bytes.byteLength} exceeds maximum ${RELAY_MAX_FRAME_BYTES} bytes.`,
    );
  }
  const version = bytes[0]!;
  if (version !== RELAY_FRAME_VERSION) {
    throw new E2eeProtocolError('UNSUPPORTED_VERSION', `Unsupported relay frame version: ${version}.`);
  }
  const kind = bytes[1]!;
  if (!isSupportedRelayFrameKind(kind)) {
    throw new E2eeProtocolError('UNSUPPORTED_KIND', `Unsupported relay frame kind: ${kind}.`);
  }

  return {
    version: RELAY_FRAME_VERSION,
    kind,
    connId: bytes.slice(2, RELAY_HEADER_BYTES),
    payload: bytes.slice(RELAY_HEADER_BYTES),
  };
}

export function encodeHandshakeFrame(
  connId: Uint8Array,
  message: E2eeClientHello | E2eeServerHello,
): Uint8Array {
  const payload = Buffer.from(JSON.stringify(message), 'utf8');
  return encodeRelayFrame({
    version: RELAY_FRAME_VERSION,
    kind: RelayFrameKind.Handshake,
    connId,
    payload,
  });
}

export function decodeHandshakeFrame<T = E2eeClientHello | E2eeServerHello>(
  frame: RelayOuterFrame,
): T {
  if (frame.kind !== RelayFrameKind.Handshake) {
    throw new E2eeProtocolError(
      'UNEXPECTED_FRAME_KIND',
      `Expected Handshake frame (0x01), got 0x${frame.kind.toString(16)}.`,
    );
  }
  try {
    const parsed = JSON.parse(Buffer.from(frame.payload).toString('utf8')) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Handshake payload must be a JSON object.');
    }
    return parsed as T;
  } catch (err) {
    throw new E2eeProtocolError(
      'INVALID_HANDSHAKE_JSON',
      `Failed to parse Handshake JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

export function encodeControlFrame(connId: Uint8Array, msg: RelayControlMessage): Uint8Array {
  const payload = Buffer.from(JSON.stringify(msg), 'utf8');
  return encodeRelayFrame({
    version: RELAY_FRAME_VERSION,
    kind: RelayFrameKind.Control,
    connId,
    payload,
  });
}

export function decodeControlFrame(frame: RelayOuterFrame): RelayControlMessage {
  if (frame.kind !== RelayFrameKind.Control) {
    throw new E2eeProtocolError(
      'UNEXPECTED_FRAME_KIND',
      `Expected Control frame (0x03), got 0x${frame.kind.toString(16)}.`,
    );
  }
  try {
    const parsed = JSON.parse(Buffer.from(frame.payload).toString('utf8')) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Control payload must be a JSON object.');
    }
    const rec = parsed as Partial<RelayControlMessage>;
    if (rec.v !== 1 || typeof rec.type !== 'string') {
      throw new Error('Control message missing valid v=1 or type.');
    }
    return rec as RelayControlMessage;
  } catch (err) {
    throw new E2eeProtocolError(
      'INVALID_CONTROL_JSON',
      `Failed to parse Control JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

// ---------------------------------------------------------------------------
// Pure `node:crypto` X25519 Ephemeral ECDH & Transcript Hashing
// ---------------------------------------------------------------------------

export interface EphemeralX25519KeyPair {
  readonly publicKey: KeyObject;
  readonly privateKey: KeyObject;
  readonly rawPublicKey: Buffer;
  readonly rawPublicKeyB64u: string;
}

export function exportRawX25519PublicKey(publicKey: KeyObject): Buffer {
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  if (
    !Buffer.isBuffer(spkiDer) ||
    spkiDer.byteLength !== X25519_SPKI_PREFIX.byteLength + 32 ||
    !spkiDer.subarray(0, X25519_SPKI_PREFIX.byteLength).equals(X25519_SPKI_PREFIX)
  ) {
    throw new E2eeProtocolError('INVALID_X25519_KEY', 'Unexpected X25519 SPKI DER encoding.');
  }
  return Buffer.from(spkiDer.subarray(X25519_SPKI_PREFIX.byteLength));
}

export function importRawX25519PublicKey(raw32: Uint8Array): KeyObject {
  if (raw32.byteLength !== 32) {
    throw new E2eeProtocolError(
      'INVALID_X25519_KEY',
      `Expected 32-byte raw X25519 public key, got ${raw32.byteLength}.`,
    );
  }
  const der = Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(raw32)]);
  return createPublicKey({ key: der, format: 'der', type: 'spki' });
}

export function generateEphemeralX25519KeyPair(): EphemeralX25519KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  const rawPublicKey = exportRawX25519PublicKey(publicKey);
  return {
    publicKey,
    privateKey,
    rawPublicKey,
    rawPublicKeyB64u: rawPublicKey.toString('base64url'),
  };
}

function isAllZeros(buf: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < buf.byteLength; i += 1) {
    acc |= buf[i]!;
  }
  return acc === 0;
}

export function computeX25519SharedSecret(
  privateKey: KeyObject,
  peerRawPublicKey: Uint8Array,
): Buffer {
  const peerPubKey = importRawX25519PublicKey(peerRawPublicKey);
  const shared = diffieHellman({ privateKey, publicKey: peerPubKey });
  if (shared.byteLength !== 32 || isAllZeros(shared)) {
    throw new E2eeProtocolError(
      'WEAK_ECDH_SECRET',
      'X25519 Diffie-Hellman produced an invalid or all-zero shared secret.',
    );
  }
  return shared;
}

export interface HandshakeTranscriptInput {
  readonly connId: Uint8Array;
  readonly hostId: string;
  readonly callerHostId: string;
  readonly ephCallerRaw: Uint8Array;
  readonly ephHostRaw: Uint8Array;
  readonly nonceC: Uint8Array;
  readonly nonceH: Uint8Array;
}

function u16be(n: number): Buffer {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) {
    throw new E2eeProtocolError('INVALID_TRANSCRIPT', 'Transcript field exceeds uint16 length.');
  }
  const buf = Buffer.allocUnsafe(2);
  buf.writeUInt16BE(n, 0);
  return buf;
}

/**
 * Computes the domain-separated 32-byte SHA-256 handshake transcript hash:
 *   SHA-256("ag-e2ee-v1" || connId(16) || u16be(len) || hostId || u16be(len) || callerHostId
 *           || ephCallerRaw(32) || ephHostRaw(32) || nonceC(32) || nonceH(32))
 */
export function computeHandshakeTranscriptHash(input: HandshakeTranscriptInput): Buffer {
  if (input.connId.byteLength !== RELAY_CONN_ID_BYTES) {
    throw new E2eeProtocolError('INVALID_CONN_ID', 'Transcript connId must be 16 bytes.');
  }
  if (input.ephCallerRaw.byteLength !== 32 || input.ephHostRaw.byteLength !== 32) {
    throw new E2eeProtocolError('INVALID_X25519_KEY', 'Transcript ephemeral keys must be 32 bytes.');
  }
  if (input.nonceC.byteLength !== 32 || input.nonceH.byteLength !== 32) {
    throw new E2eeProtocolError('INVALID_NONCE', 'Transcript nonces must be 32 bytes.');
  }
  if (!input.hostId || !input.callerHostId) {
    throw new E2eeProtocolError('INVALID_TRANSCRIPT', 'Transcript hostId and callerHostId must be non-empty.');
  }

  const hostIdBytes = Buffer.from(input.hostId, 'utf8');
  const callerIdBytes = Buffer.from(input.callerHostId, 'utf8');

  return createHash('sha256')
    .update(E2EE_TRANSCRIPT_DOMAIN)
    .update(input.connId)
    .update(u16be(hostIdBytes.byteLength))
    .update(hostIdBytes)
    .update(u16be(callerIdBytes.byteLength))
    .update(callerIdBytes)
    .update(input.ephCallerRaw)
    .update(input.ephHostRaw)
    .update(input.nonceC)
    .update(input.nonceH)
    .digest();
}

export interface E2eeSessionKeys {
  readonly c2sKey: Buffer;
  readonly s2cKey: Buffer;
  readonly c2sIvBase: Buffer;
  readonly s2cIvBase: Buffer;
}

/**
 * Derives directional AES-256-GCM keys and 12-byte RFC-8446 IV bases via HKDF-SHA256.
 */
export function deriveE2eeSessionKeys(
  sharedSecret: Uint8Array,
  transcriptHash: Uint8Array,
): E2eeSessionKeys {
  if (sharedSecret.byteLength !== 32 || isAllZeros(sharedSecret)) {
    throw new E2eeProtocolError('INVALID_SHARED_SECRET', 'HKDF sharedSecret must be a non-zero 32-byte value.');
  }
  if (transcriptHash.byteLength !== 32) {
    throw new E2eeProtocolError('INVALID_TRANSCRIPT', 'HKDF transcriptHash salt must be 32 bytes.');
  }

  const okm = Buffer.from(hkdfSync('sha256', sharedSecret, transcriptHash, E2EE_HKDF_INFO, 88));
  return {
    c2sKey: Buffer.from(okm.subarray(0, 32)),
    s2cKey: Buffer.from(okm.subarray(32, 64)),
    c2sIvBase: Buffer.from(okm.subarray(64, 76)),
    s2cIvBase: Buffer.from(okm.subarray(76, 88)),
  };
}

function decodeFixedBase64Url(b64u: string, expectedBytes: number, label: string): Buffer {
  if (typeof b64u !== 'string' || !/^[A-Za-z0-9_-]+$/.test(b64u)) {
    throw new E2eeProtocolError('INVALID_BASE64URL', `Invalid base64url encoding for ${label}.`);
  }
  const buf = Buffer.from(b64u, 'base64url');
  if (buf.byteLength !== expectedBytes) {
    throw new E2eeProtocolError(
      'INVALID_FIELD_LENGTH',
      `Expected ${expectedBytes} bytes for ${label}, got ${buf.byteLength}.`,
    );
  }
  return buf;
}

function signTranscriptRole(
  transcriptHash: Buffer,
  roleSuffix: Buffer,
  privateKeyPem: string,
): string {
  const key = createPrivateKey(privateKeyPem);
  const sig = cryptoSign(null, Buffer.concat([transcriptHash, roleSuffix]), key);
  return sig.toString('base64url');
}

function verifyTranscriptRole(
  transcriptHash: Buffer,
  roleSuffix: Buffer,
  signatureB64u: string,
  publicKeyPem: string,
): boolean {
  try {
    if (typeof signatureB64u !== 'string' || !/^[A-Za-z0-9_-]+$/.test(signatureB64u)) {
      return false;
    }
    const sig = Buffer.from(signatureB64u, 'base64url');
    if (sig.byteLength !== 64) return false;
    const key = createPublicKey(publicKeyPem);
    return cryptoVerify(null, Buffer.concat([transcriptHash, roleSuffix]), key, sig);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Authenticated AES-256-GCM Cipher State (RFC-8446 XOR Nonces + Strict AAD)
// ---------------------------------------------------------------------------

export function computeXorNonce(ivBase: Uint8Array, counter: bigint): Buffer {
  if (ivBase.byteLength !== RELAY_GCM_IV_BYTES) {
    throw new E2eeProtocolError('INVALID_IV', `Expected ${RELAY_GCM_IV_BYTES}-byte IV base.`);
  }
  if (counter < 0n || counter > 0xffff_ffff_ffff_ffffn) {
    throw new E2eeProtocolError('INVALID_COUNTER', 'Frame counter out of uint64 range.');
  }
  const nonce = Buffer.from(ivBase);
  const ctrBuf = Buffer.allocUnsafe(8);
  ctrBuf.writeBigUInt64BE(counter, 0);
  for (let i = 0; i < 8; i += 1) {
    nonce[4 + i] = nonce[4 + i]! ^ ctrBuf[i]!;
  }
  return nonce;
}

export function buildE2eeAad(
  direction: E2eeDirection,
  connId: Uint8Array,
  counter: bigint,
): Buffer {
  if (connId.byteLength !== RELAY_CONN_ID_BYTES) {
    throw new E2eeProtocolError('INVALID_CONN_ID', 'AAD connId must be 16 bytes.');
  }
  const aad = Buffer.allocUnsafe(2 + RELAY_CONN_ID_BYTES + RELAY_GCM_COUNTER_BYTES);
  aad[0] = RELAY_FRAME_VERSION;
  aad[1] = direction;
  aad.set(connId, 2);
  aad.writeBigUInt64BE(counter, 2 + RELAY_CONN_ID_BYTES);
  return aad;
}

export interface E2eeCipherStateOptions {
  readonly role: E2eeRole;
  readonly connId: Uint8Array;
  readonly keys: E2eeSessionKeys;
  readonly createdAtMs?: number | undefined;
  readonly maxCounter?: bigint | undefined;
  readonly maxSessionAgeMs?: number | undefined;
}

export class E2eeCipherState {
  readonly role: E2eeRole;
  readonly connId: Uint8Array;
  readonly connIdHex: string;

  readonly #sendKey: Buffer;
  readonly #recvKey: Buffer;
  readonly #sendIvBase: Buffer;
  readonly #recvIvBase: Buffer;
  readonly #sendDir: E2eeDirection;
  readonly #recvDir: E2eeDirection;
  readonly #createdAtMs: number;
  readonly #maxCounter: bigint;
  readonly #maxSessionAgeMs: number;

  #sendCounter = 0n;
  #expectedRecvCounter = 0n;
  #destroyed = false;

  constructor(opts: E2eeCipherStateOptions) {
    if (opts.connId.byteLength !== RELAY_CONN_ID_BYTES) {
      throw new E2eeProtocolError('INVALID_CONN_ID', 'Cipher connId must be 16 bytes.');
    }
    this.role = opts.role;
    this.connId = new Uint8Array(opts.connId);
    this.connIdHex = connIdToHex(this.connId);

    if (opts.role === 'caller') {
      this.#sendKey = Buffer.from(opts.keys.c2sKey);
      this.#recvKey = Buffer.from(opts.keys.s2cKey);
      this.#sendIvBase = Buffer.from(opts.keys.c2sIvBase);
      this.#recvIvBase = Buffer.from(opts.keys.s2cIvBase);
      this.#sendDir = E2eeDirection.ClientToServer;
      this.#recvDir = E2eeDirection.ServerToClient;
    } else {
      this.#sendKey = Buffer.from(opts.keys.s2cKey);
      this.#recvKey = Buffer.from(opts.keys.c2sKey);
      this.#sendIvBase = Buffer.from(opts.keys.s2cIvBase);
      this.#recvIvBase = Buffer.from(opts.keys.c2sIvBase);
      this.#sendDir = E2eeDirection.ServerToClient;
      this.#recvDir = E2eeDirection.ClientToServer;
    }

    this.#createdAtMs = opts.createdAtMs ?? Date.now();
    this.#maxCounter = opts.maxCounter ?? RELAY_MAX_COUNTER;
    this.#maxSessionAgeMs = opts.maxSessionAgeMs ?? RELAY_MAX_SESSION_AGE_MS;
  }

  get sendCounter(): bigint {
    return this.#sendCounter;
  }

  get expectedRecvCounter(): bigint {
    return this.#expectedRecvCounter;
  }

  get createdAtMs(): number {
    return this.#createdAtMs;
  }

  get isDestroyed(): boolean {
    return this.#destroyed;
  }

  needsRekey(nowMs: number = Date.now()): boolean {
    return (
      this.#sendCounter > this.#maxCounter ||
      this.#expectedRecvCounter > this.#maxCounter ||
      nowMs - this.#createdAtMs >= this.#maxSessionAgeMs
    );
  }

  #assertOperational(nowMs: number): void {
    if (this.#destroyed) {
      throw new E2eeProtocolError('CIPHER_DESTROYED', 'E2EE cipher state has been destroyed.');
    }
    if (nowMs - this.#createdAtMs >= this.#maxSessionAgeMs) {
      throw new E2eeProtocolError(
        'REKEY_REQUIRED',
        'E2EE session exceeded maximum lifetime (24h); re-key required.',
      );
    }
  }

  /**
   * Encrypts `plaintext` into `[u64be(counter)(8B) || ciphertext || authTag(16B)]`.
   */
  encrypt(plaintext: Uint8Array | Buffer, nowMs: number = Date.now()): Uint8Array {
    this.#assertOperational(nowMs);
    const counter = this.#sendCounter;
    if (counter > this.#maxCounter) {
      throw new E2eeProtocolError(
        'REKEY_REQUIRED',
        'E2EE send frame counter limit reached; session re-key required.',
      );
    }

    const totalPayloadLen = RELAY_GCM_COUNTER_BYTES + plaintext.byteLength + RELAY_GCM_TAG_BYTES;
    if (totalPayloadLen > RELAY_MAX_ENCRYPTED_PAYLOAD_BYTES) {
      throw new E2eeProtocolError(
        'FRAME_TOO_LARGE',
        `Encrypted payload ${totalPayloadLen} bytes exceeds maximum ${RELAY_MAX_ENCRYPTED_PAYLOAD_BYTES}.`,
      );
    }

    const nonce = computeXorNonce(this.#sendIvBase, counter);
    const aad = buildE2eeAad(this.#sendDir, this.connId, counter);
    const cipher = createCipheriv('aes-256-gcm', this.#sendKey, nonce, {
      authTagLength: RELAY_GCM_TAG_BYTES,
    });
    cipher.setAAD(aad);
    const enc1 = cipher.update(plaintext);
    const enc2 = cipher.final();
    const tag = cipher.getAuthTag();

    const out = Buffer.allocUnsafe(RELAY_GCM_COUNTER_BYTES + enc1.byteLength + enc2.byteLength + RELAY_GCM_TAG_BYTES);
    out.writeBigUInt64BE(counter, 0);
    enc1.copy(out, RELAY_GCM_COUNTER_BYTES);
    enc2.copy(out, RELAY_GCM_COUNTER_BYTES + enc1.byteLength);
    tag.copy(out, RELAY_GCM_COUNTER_BYTES + enc1.byteLength + enc2.byteLength);

    this.#sendCounter = counter + 1n;
    return new Uint8Array(out.buffer, out.byteOffset, out.byteLength);
  }

  /**
   * Encrypts `plaintext` and wraps it in a complete `0x02` outer relay binary frame.
   */
  encryptFrame(plaintext: Uint8Array | Buffer, nowMs: number = Date.now()): Uint8Array {
    const payload = this.encrypt(plaintext, nowMs);
    return encodeRelayFrame({
      version: RELAY_FRAME_VERSION,
      kind: RelayFrameKind.EncryptedData,
      connId: this.connId,
      payload,
    });
  }

  /**
   * Serializes and encrypts a `TunnelInnerMessage` into a complete `0x02` outer relay binary frame.
   */
  encryptJson(msg: TunnelInnerMessage, nowMs: number = Date.now()): Uint8Array {
    return this.encryptFrame(Buffer.from(JSON.stringify(msg), 'utf8'), nowMs);
  }

  /**
   * Decrypts `[u64be(counter)(8B) || ciphertext || authTag(16B)]`, strictly enforcing
   * monotonic counter ordering (no replays, no out-of-order frames) and AES-256-GCM AAD/tag.
   */
  decrypt(encryptedPayload: Uint8Array, nowMs: number = Date.now()): Buffer {
    this.#assertOperational(nowMs);
    if (encryptedPayload.byteLength < RELAY_GCM_COUNTER_BYTES + RELAY_GCM_TAG_BYTES) {
      throw new E2eeProtocolError(
        'CIPHERTEXT_TOO_SHORT',
        `Encrypted E2EE payload too short (${encryptedPayload.byteLength} bytes).`,
      );
    }
    if (encryptedPayload.byteLength > RELAY_MAX_ENCRYPTED_PAYLOAD_BYTES) {
      throw new E2eeProtocolError(
        'FRAME_TOO_LARGE',
        `Encrypted E2EE payload exceeds maximum ${RELAY_MAX_ENCRYPTED_PAYLOAD_BYTES} bytes.`,
      );
    }

    const buf = Buffer.from(
      encryptedPayload.buffer,
      encryptedPayload.byteOffset,
      encryptedPayload.byteLength,
    );
    const counter = buf.readBigUInt64BE(0);
    if (counter > this.#maxCounter) {
      throw new E2eeProtocolError(
        'REKEY_REQUIRED',
        'E2EE receive frame counter limit reached; session re-key required.',
      );
    }
    if (counter < this.#expectedRecvCounter) {
      throw new E2eeProtocolError(
        'REPLAY_DETECTED',
        `Replayed E2EE frame: counter ${counter} < expected ${this.#expectedRecvCounter}.`,
      );
    }
    if (counter > this.#expectedRecvCounter) {
      throw new E2eeProtocolError(
        'OUT_OF_ORDER',
        `Out-of-order E2EE frame: counter ${counter} > expected ${this.#expectedRecvCounter}.`,
      );
    }

    const tagOffset = buf.byteLength - RELAY_GCM_TAG_BYTES;
    const ciphertext = buf.subarray(RELAY_GCM_COUNTER_BYTES, tagOffset);
    const authTag = buf.subarray(tagOffset);

    const nonce = computeXorNonce(this.#recvIvBase, counter);
    const aad = buildE2eeAad(this.#recvDir, this.connId, counter);

    let plaintext: Buffer;
    try {
      const decipher = createDecipheriv('aes-256-gcm', this.#recvKey, nonce, {
        authTagLength: RELAY_GCM_TAG_BYTES,
      });
      decipher.setAAD(aad);
      decipher.setAuthTag(authTag);
      const dec1 = decipher.update(ciphertext);
      const dec2 = decipher.final();
      plaintext = Buffer.concat([dec1, dec2]);
    } catch {
      throw new E2eeProtocolError(
        'AUTH_TAG_FAILED',
        'E2EE AES-256-GCM authentication failed (tampered ciphertext, tag, nonce, or AAD).',
      );
    }

    // Advance receive counter strictly AFTER authentication tag succeeds
    this.#expectedRecvCounter = counter + 1n;
    return plaintext;
  }

  /**
   * Decodes (if raw bytes) and decrypts a `0x02` outer relay frame, verifying `connId` binding.
   */
  decryptFrame(
    outerFrame: RelayOuterFrame | Uint8Array | ArrayBuffer,
    nowMs: number = Date.now(),
  ): Buffer {
    const frame =
      outerFrame instanceof Uint8Array || outerFrame instanceof ArrayBuffer
        ? decodeRelayFrame(outerFrame)
        : outerFrame;
    if (frame.kind !== RelayFrameKind.EncryptedData) {
      throw new E2eeProtocolError(
        'UNEXPECTED_FRAME_KIND',
        `Expected EncryptedData frame (0x02), got 0x${frame.kind.toString(16)}.`,
      );
    }
    if (!timingSafeEqual(frame.connId, this.connId)) {
      throw new E2eeProtocolError(
        'CONN_ID_MISMATCH',
        'Encrypted frame connId does not match E2EE session connId.',
      );
    }
    return this.decrypt(frame.payload, nowMs);
  }

  decryptJson<T = TunnelInnerMessage>(
    outerFrame: RelayOuterFrame | Uint8Array | ArrayBuffer,
    nowMs: number = Date.now(),
  ): T {
    const plain = this.decryptFrame(outerFrame, nowMs);
    try {
      const parsed = JSON.parse(plain.toString('utf8')) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Decrypted inner message must be a JSON object.');
      }
      return parsed as T;
    } catch (err) {
      throw new E2eeProtocolError(
        'INVALID_INNER_JSON',
        `Failed to parse decrypted E2EE JSON: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  destroy(): void {
    if (this.#destroyed) return;
    this.#destroyed = true;
    this.#sendKey.fill(0);
    this.#recvKey.fill(0);
    this.#sendIvBase.fill(0);
    this.#recvIvBase.fill(0);
  }
}

// ---------------------------------------------------------------------------
// 1-RTT Forward-Secret Handshake State Machine Helpers
// ---------------------------------------------------------------------------

export interface CreateClientHelloInput {
  readonly callerHostId: string;
  readonly callerPublicKeyPem: string;
  readonly attestation?: DeviceIdentityAttestation | undefined;
  readonly peerLabel?: string | undefined;
}

export interface ClientHelloState {
  readonly clientHello: E2eeClientHello;
  readonly ephKeyPair: EphemeralX25519KeyPair;
  readonly nonceC: Buffer;
}

export function createClientHello(input: CreateClientHelloInput): ClientHelloState {
  if (deriveHostId(input.callerPublicKeyPem) !== input.callerHostId) {
    throw new E2eeProtocolError(
      'IDENTITY_MISMATCH',
      'callerHostId does not match callerPublicKeyPem.',
    );
  }
  const ephKeyPair = generateEphemeralX25519KeyPair();
  const nonceC = randomBytes(32);
  const clientHello: E2eeClientHello = {
    v: 1,
    type: 'client_hello',
    callerHostId: input.callerHostId,
    callerPublicKeyPem: input.callerPublicKeyPem,
    ephPubB64u: ephKeyPair.rawPublicKeyB64u,
    nonceB64u: nonceC.toString('base64url'),
    ...(input.attestation !== undefined ? { attestation: input.attestation } : {}),
    ...(input.peerLabel !== undefined ? { peerLabel: input.peerLabel } : {}),
  };
  return { clientHello, ephKeyPair, nonceC };
}

export interface AcceptClientHelloInput {
  readonly connId: Uint8Array;
  readonly clientHello: E2eeClientHello;
  readonly hostId: string;
  readonly hostPublicKeyPem: string;
  readonly hostPrivateKeyPem: string;
  readonly nowMs?: number | undefined;
}

export interface HostHandshakeState {
  readonly serverHello: E2eeServerHello;
  readonly cipherState: E2eeCipherState;
  readonly sessionKeys: E2eeSessionKeys;
  readonly transcriptHash: Buffer;
  readonly callerHostId: string;
  readonly callerPublicKeyPem: string;
}

export function acceptClientHelloAndCreateServerHello(
  input: AcceptClientHelloInput,
): HostHandshakeState {
  const ch = input.clientHello;
  if (!ch || ch.v !== 1 || ch.type !== 'client_hello') {
    throw new E2eeProtocolError('INVALID_CLIENT_HELLO', 'Malformed E2eeClientHello.');
  }
  if (typeof ch.callerHostId !== 'string' || typeof ch.callerPublicKeyPem !== 'string') {
    throw new E2eeProtocolError('INVALID_CLIENT_HELLO', 'Missing caller identity fields.');
  }
  let derivedCallerId: string;
  try {
    derivedCallerId = deriveHostId(ch.callerPublicKeyPem);
  } catch {
    throw new E2eeProtocolError('INVALID_CLIENT_HELLO', 'Invalid callerPublicKeyPem.');
  }
  if (derivedCallerId !== ch.callerHostId) {
    throw new E2eeProtocolError(
      'IDENTITY_MISMATCH',
      'ClientHello callerHostId does not match callerPublicKeyPem.',
    );
  }
  if (deriveHostId(input.hostPublicKeyPem) !== input.hostId) {
    throw new E2eeProtocolError('IDENTITY_MISMATCH', 'Host hostId does not match hostPublicKeyPem.');
  }

  const ephCallerRaw = decodeFixedBase64Url(ch.ephPubB64u, 32, 'ClientHello.ephPubB64u');
  const nonceC = decodeFixedBase64Url(ch.nonceB64u, 32, 'ClientHello.nonceB64u');

  const hostEph = generateEphemeralX25519KeyPair();
  const nonceH = randomBytes(32);

  const sharedSecret = computeX25519SharedSecret(hostEph.privateKey, ephCallerRaw);
  const transcriptHash = computeHandshakeTranscriptHash({
    connId: input.connId,
    hostId: input.hostId,
    callerHostId: ch.callerHostId,
    ephCallerRaw,
    ephHostRaw: hostEph.rawPublicKey,
    nonceC,
    nonceH,
  });

  const sessionKeys = deriveE2eeSessionKeys(sharedSecret, transcriptHash);
  sharedSecret.fill(0);

  const transcriptSigB64u = signTranscriptRole(
    transcriptHash,
    SERVER_SIG_SUFFIX,
    input.hostPrivateKeyPem,
  );

  const serverHello: E2eeServerHello = {
    v: 1,
    type: 'server_hello',
    hostId: input.hostId,
    hostPublicKeyPem: input.hostPublicKeyPem,
    ephPubB64u: hostEph.rawPublicKeyB64u,
    nonceB64u: nonceH.toString('base64url'),
    transcriptSigB64u,
  };

  const cipherState = new E2eeCipherState({
    role: 'host',
    connId: input.connId,
    keys: sessionKeys,
    ...(input.nowMs !== undefined ? { createdAtMs: input.nowMs } : {}),
  });

  return {
    serverHello,
    cipherState,
    sessionKeys,
    transcriptHash,
    callerHostId: ch.callerHostId,
    callerPublicKeyPem: ch.callerPublicKeyPem,
  };
}

export interface ProcessServerHelloInput {
  readonly connId: Uint8Array;
  readonly clientHelloState: ClientHelloState;
  readonly serverHello: E2eeServerHello;
  readonly expectedHostId: string;
  readonly expectedHostPublicKeyPem: string;
  readonly callerPrivateKeyPem: string;
  readonly nowMs?: number | undefined;
}

export interface CallerHandshakeResult {
  readonly clientFinish: E2eeClientFinish;
  readonly cipherState: E2eeCipherState;
  readonly sessionKeys: E2eeSessionKeys;
  readonly transcriptHash: Buffer;
}

export function processServerHelloAndCreateClientFinish(
  input: ProcessServerHelloInput,
): CallerHandshakeResult {
  const sh = input.serverHello;
  if (!sh || sh.v !== 1 || sh.type !== 'server_hello') {
    throw new E2eeProtocolError('INVALID_SERVER_HELLO', 'Malformed E2eeServerHello.');
  }

  let pinnedHostId: string;
  try {
    pinnedHostId = deriveHostId(input.expectedHostPublicKeyPem);
  } catch {
    throw new E2eeProtocolError('INVALID_PINNED_KEY', 'Pinned expectedHostPublicKeyPem is invalid.');
  }
  if (pinnedHostId !== input.expectedHostId) {
    throw new E2eeProtocolError(
      'PIN_MISMATCH',
      'Pinned expectedHostPublicKeyPem does not match expectedHostId.',
    );
  }
  if (sh.hostId !== input.expectedHostId) {
    throw new E2eeProtocolError(
      'HOST_ID_MISMATCH',
      `ServerHello hostId "${sh.hostId}" does not match expected "${input.expectedHostId}".`,
    );
  }

  let advertisedHostId: string;
  try {
    advertisedHostId = deriveHostId(sh.hostPublicKeyPem);
  } catch {
    throw new E2eeProtocolError('INVALID_SERVER_HELLO', 'Invalid ServerHello hostPublicKeyPem.');
  }
  if (advertisedHostId !== pinnedHostId) {
    throw new E2eeProtocolError(
      'PIN_MISMATCH',
      'ServerHello hostPublicKeyPem does not match pinned host key.',
    );
  }

  const ephHostRaw = decodeFixedBase64Url(sh.ephPubB64u, 32, 'ServerHello.ephPubB64u');
  const nonceH = decodeFixedBase64Url(sh.nonceB64u, 32, 'ServerHello.nonceB64u');

  const transcriptHash = computeHandshakeTranscriptHash({
    connId: input.connId,
    hostId: input.expectedHostId,
    callerHostId: input.clientHelloState.clientHello.callerHostId,
    ephCallerRaw: input.clientHelloState.ephKeyPair.rawPublicKey,
    ephHostRaw,
    nonceC: input.clientHelloState.nonceC,
    nonceH,
  });

  // Verify ServerHello Ed25519 signature strictly against the PINNED host public key!
  const serverSigOk = verifyTranscriptRole(
    transcriptHash,
    SERVER_SIG_SUFFIX,
    sh.transcriptSigB64u,
    input.expectedHostPublicKeyPem,
  );
  if (!serverSigOk) {
    throw new E2eeProtocolError(
      'INVALID_SERVER_SIGNATURE',
      'ServerHello Ed25519 transcript signature verification failed.',
    );
  }

  const sharedSecret = computeX25519SharedSecret(
    input.clientHelloState.ephKeyPair.privateKey,
    ephHostRaw,
  );
  const sessionKeys = deriveE2eeSessionKeys(sharedSecret, transcriptHash);
  sharedSecret.fill(0);

  const clientFinish: E2eeClientFinish = {
    v: 1,
    type: 'client_finish',
    transcriptSigB64u: signTranscriptRole(
      transcriptHash,
      CLIENT_SIG_SUFFIX,
      input.callerPrivateKeyPem,
    ),
  };

  const cipherState = new E2eeCipherState({
    role: 'caller',
    connId: input.connId,
    keys: sessionKeys,
    ...(input.nowMs !== undefined ? { createdAtMs: input.nowMs } : {}),
  });

  return {
    clientFinish,
    cipherState,
    sessionKeys,
    transcriptHash,
  };
}

export function verifyClientFinish(opts: {
  readonly transcriptHash: Buffer;
  readonly callerPublicKeyPem: string;
  readonly clientFinish: E2eeClientFinish;
}): boolean {
  const cf = opts.clientFinish;
  if (!cf || cf.v !== 1 || cf.type !== 'client_finish') {
    return false;
  }
  return verifyTranscriptRole(
    opts.transcriptHash,
    CLIENT_SIG_SUFFIX,
    cf.transcriptSigB64u,
    opts.callerPublicKeyPem,
  );
}
