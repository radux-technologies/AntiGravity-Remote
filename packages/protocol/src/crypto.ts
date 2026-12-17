import { execFileSync } from 'node:child_process';
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { userInfo } from 'node:os';
import { dirname } from 'node:path';
import {
  CapabilityLeaseSchema,
  HostCardSchema,
  PairingTokenSchema,
  ApprovalDecisionSchema,
  SignedDelegationTokenSchema,
} from './schemas.js';
import {
  DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC,
  DELEGATION_TOKEN_PREFIX,
  MAX_DELEGATION_DEPTH,
  MAX_DELEGATION_TOKEN_CHARS,
  MAX_FINITE_LEASE_TTL_SEC,
  PERMISSION_MODE_RANK,
  type ApprovalDecision,
  type CapabilityLease,
  type DelegationHop,
  type HostCard,
  type HostTransportDescriptor,
  type IsolationMode,
  type PairingToken,
  type PermissionMode,
  type SignedDelegationToken,
} from './types.js';

/**
 * Deterministic canonical JSON serialization (sorted object keys recursively).
 * Drops `undefined` properties in objects to match standard JSON semantics.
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

export function sha256Hex(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

export function timingSafeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export function deriveHostId(publicKeyPem: string): string {
  const pubKey = createPublicKey(publicKeyPem);
  const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
  return sha256Hex(Buffer.from(spkiDer)).slice(0, 16);
}

export interface Ed25519KeyPair {
  readonly hostId: string;
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
}

export interface X25519KeyPair {
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
}

const STATIC_X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

export function generateEd25519KeyPair(): Ed25519KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  return {
    hostId: deriveHostId(publicKeyPem),
    publicKeyPem,
    privateKeyPem,
  };
}

export function generateStaticX25519KeyPair(): X25519KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  return {
    publicKeyPem,
    privateKeyPem,
  };
}

export function validateX25519PublicKeyPem(pem: string): boolean {
  if (typeof pem !== 'string' || pem.trim().length === 0 || pem.length > 2048) {
    return false;
  }
  try {
    const key = createPublicKey(pem);
    if (key.asymmetricKeyType !== 'x25519') return false;
    const spkiDer = Buffer.from(key.export({ type: 'spki', format: 'der' }));
    return (
      spkiDer.byteLength === STATIC_X25519_SPKI_PREFIX.byteLength + 32 &&
      spkiDer.subarray(0, STATIC_X25519_SPKI_PREFIX.byteLength).equals(STATIC_X25519_SPKI_PREFIX)
    );
  } catch {
    return false;
  }
}

export function validateX25519PrivateKeyPem(pem: string): boolean {
  if (typeof pem !== 'string' || pem.trim().length === 0 || pem.length > 4096) {
    return false;
  }
  try {
    const key = createPrivateKey(pem);
    return key.asymmetricKeyType === 'x25519';
  } catch {
    return false;
  }
}

export function signCanonicalPayload(payload: unknown, privateKeyPem: string): string {
  const bytes = Buffer.from(canonicalJson(payload), 'utf8');
  const key = createPrivateKey(privateKeyPem);
  const sig = cryptoSign(null, bytes, key);
  return sig.toString('base64url');
}

export function verifyCanonicalPayload(
  payload: unknown,
  signatureBase64Url: string,
  publicKeyPem: string,
): boolean {
  try {
    const bytes = Buffer.from(canonicalJson(payload), 'utf8');
    const sig = Buffer.from(signatureBase64Url, 'base64url');
    const key = createPublicKey(publicKeyPem);
    return cryptoVerify(null, bytes, key, sig);
  } catch {
    return false;
  }
}

function stripSignature<T extends { signature: string }>(obj: T): Omit<T, 'signature'> {
  const { signature: _sig, ...rest } = obj;
  return rest;
}

// ---------------------------------------------------------------------------
// HostCard Signing & Verification
// ---------------------------------------------------------------------------

export function signHostCard(
  unsignedCard: Omit<HostCard, 'signature'>,
  privateKeyPem: string,
): HostCard {
  const signature = signCanonicalPayload(unsignedCard, privateKeyPem);
  return { ...unsignedCard, signature };
}

// TODO(v5.1.0-R2): remove verify-then-strip ssh-stdio shim
const WARNED_SSH_STDIO_HOST_IDS = new Set<string>();

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function verifyHostCardSignature(
  rawCard: Record<string, unknown>,
  meta: { readonly publicKeyPem: string; readonly hostId: string; readonly signature: string },
  expectedPublicKeyPem?: string,
): { valid: boolean; reason?: string } {
  const pubKey = expectedPublicKeyPem ?? meta.publicKeyPem;
  let derivedCardHostId: string;
  let derivedPubKeyHostId: string;
  try {
    derivedCardHostId = deriveHostId(meta.publicKeyPem);
    derivedPubKeyHostId = expectedPublicKeyPem
      ? deriveHostId(expectedPublicKeyPem)
      : derivedCardHostId;
  } catch {
    return { valid: false, reason: 'HostCard publicKeyPem is invalid.' };
  }
  if (expectedPublicKeyPem && derivedPubKeyHostId !== derivedCardHostId) {
    return { valid: false, reason: 'HostCard publicKeyPem does not match pinned host key.' };
  }
  if (derivedPubKeyHostId !== meta.hostId) {
    return { valid: false, reason: 'HostCard hostId does not match derived public key hash.' };
  }
  const ok = verifyCanonicalPayload(
    stripSignature(rawCard as Record<string, unknown> & { signature: string }),
    meta.signature,
    pubKey,
  );
  return ok ? { valid: true } : { valid: false, reason: 'HostCard Ed25519 signature invalid.' };
}

export function verifyHostCard(
  card: HostCard | unknown,
  expectedPublicKeyPem?: string,
): { valid: boolean; reason?: string; card?: HostCard; strippedSshStdio?: boolean } {
  const parsed = HostCardSchema.safeParse(card);
  if (parsed.success) {
    const sigCheck = verifyHostCardSignature(
      card as Record<string, unknown>,
      parsed.data,
      expectedPublicKeyPem,
    );
    if (!sigCheck.valid) return sigCheck;
    return { valid: true, card: parsed.data as HostCard };
  }

  // TODO(v5.1.0-R2): remove verify-then-strip ssh-stdio shim
  if (!isPlainObject(card)) {
    return { valid: false, reason: `Invalid HostCard schema: ${parsed.error.message}` };
  }

  const sanitized: Record<string, unknown> = { ...card };
  let stripped = false;

  const rawTransports = card['transports'];
  if (Array.isArray(rawTransports)) {
    let strippedTransport = false;
    const filtered = rawTransports.filter((entry) => {
      if (
        isPlainObject(entry) &&
        entry['kind'] === 'ssh-stdio' &&
        typeof entry['endpoint'] === 'string' &&
        entry['endpoint'].length > 0
      ) {
        strippedTransport = true;
        return false;
      }
      return true;
    });
    if (strippedTransport) {
      stripped = true;
      sanitized['transports'] = filtered;
    }
  }

  const rawDiagnostics = card['transportDiagnostics'];
  if (Array.isArray(rawDiagnostics)) {
    let strippedDiag = false;
    const filtered = rawDiagnostics.filter((entry) => {
      if (isPlainObject(entry) && entry['transport'] === 'ssh-stdio') {
        strippedDiag = true;
        return false;
      }
      return true;
    });
    if (strippedDiag) {
      stripped = true;
      sanitized['transportDiagnostics'] = filtered;
    }
  }

  if (!stripped) {
    return { valid: false, reason: `Invalid HostCard schema: ${parsed.error.message}` };
  }

  const sanitizedParsed = HostCardSchema.safeParse(sanitized);
  if (!sanitizedParsed.success) {
    return { valid: false, reason: `Invalid HostCard schema: ${parsed.error.message}` };
  }

  // Verify the Ed25519 signature over the original unmodified raw card before returning stripped data.
  const sigCheck = verifyHostCardSignature(card, sanitizedParsed.data, expectedPublicKeyPem);
  if (!sigCheck.valid) return sigCheck;

  const verifiedCard = sanitizedParsed.data as HostCard;
  if (!WARNED_SSH_STDIO_HOST_IDS.has(verifiedCard.hostId)) {
    WARNED_SSH_STDIO_HOST_IDS.add(verifiedCard.hostId);
    console.warn(
      `[ag-remote/protocol] Stripped deprecated "ssh-stdio" entry from verified HostCard for host ${verifiedCard.hostId} (R1 transitional shim; upgrade peer to v5.0.0+ before v5.1.0).`,
    );
  }
  return { valid: true, card: verifiedCard, strippedSshStdio: true };
}

// ---------------------------------------------------------------------------
// Short-Lived Signed Pairing Tokens (Default 5m TTL)
// ---------------------------------------------------------------------------

export interface CreatePairingTokenInput {
  readonly displayName: string;
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
  readonly endpoints: readonly HostTransportDescriptor[];
  readonly ttlSec?: number;
  readonly nowMs?: number;
}

export function createPairingToken(input: CreatePairingTokenInput): PairingToken {
  const now = input.nowMs ?? Date.now();
  const ttlSec = input.ttlSec ?? 300;
  if (ttlSec <= 0 || ttlSec > 3600) {
    throw new Error('Pairing token TTL must be between 1 and 3600 seconds.');
  }
  const unsigned: Omit<PairingToken, 'signature'> = {
    schemaVersion: 1,
    hostId: deriveHostId(input.publicKeyPem),
    displayName: input.displayName,
    publicKeyPem: input.publicKeyPem,
    endpoints: input.endpoints,
    nonce: randomBytes(16).toString('hex'),
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + ttlSec * 1000).toISOString(),
  };
  const signature = signCanonicalPayload(unsigned, input.privateKeyPem);
  return { ...unsigned, signature };
}

export function encodePairingToken(token: PairingToken): string {
  return `agrp1.${Buffer.from(canonicalJson(token), 'utf8').toString('base64url')}`;
}

export function decodePairingToken(encoded: string): PairingToken {
  const trimmed = encoded.trim();
  if (!trimmed.startsWith('agrp1.')) {
    throw new Error('Invalid pairing token prefix (expected "agrp1.").');
  }
  const raw = Buffer.from(trimmed.slice('agrp1.'.length), 'base64url').toString('utf8');
  const parsed = PairingTokenSchema.parse(JSON.parse(raw));
  return parsed as PairingToken;
}

export function verifyPairingToken(
  token: PairingToken,
  nowMs: number = Date.now(),
): { valid: boolean; reason?: string } {
  const parsed = PairingTokenSchema.safeParse(token);
  if (!parsed.success) {
    return { valid: false, reason: `Invalid PairingToken schema: ${parsed.error.message}` };
  }
  if (deriveHostId(token.publicKeyPem) !== token.hostId) {
    return { valid: false, reason: 'PairingToken hostId does not match publicKeyPem.' };
  }
  const issuedMs = Date.parse(token.issuedAt);
  const expiresMs = Date.parse(token.expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
    return { valid: false, reason: 'PairingToken has invalid timestamps.' };
  }
  if (nowMs > expiresMs) {
    return { valid: false, reason: 'PairingToken has expired.' };
  }
  if (issuedMs - nowMs > 60_000) {
    return { valid: false, reason: 'PairingToken issuedAt is too far in the future.' };
  }
  const ok = verifyCanonicalPayload(stripSignature(token), token.signature, token.publicKeyPem);
  return ok ? { valid: true } : { valid: false, reason: 'PairingToken Ed25519 signature invalid.' };
}

// ---------------------------------------------------------------------------
// Capability Leases: Creation, Hashing, Verification & Attenuation
// ---------------------------------------------------------------------------

export function hashLease(lease: CapabilityLease): string {
  return sha256Hex(canonicalJson(lease));
}

export interface CreateCapabilityLeaseInput {
  readonly issuerPublicKeyPem: string;
  readonly issuerPrivateKeyPem: string;
  readonly subjectHostId: string;
  readonly humanAuthorized: boolean;
  readonly allowedWorkspaces: readonly string[];
  readonly allowedIsolations?: readonly IsolationMode[];
  readonly maxMode: PermissionMode;
  readonly maxDepth?: number;
  readonly maxMessagesPerHour?: number;
  readonly maxArtifactBytes?: number;
  readonly ttlSec?: number;
  readonly permanent?: boolean;
  readonly parentLeaseHash?: string;
  readonly nowMs?: number;
}

export function createCapabilityLease(input: CreateCapabilityLeaseInput): CapabilityLease {
  const now = input.nowMs ?? Date.now();
  const maxDepth = input.maxDepth ?? MAX_DELEGATION_DEPTH;
  if (
    !Number.isInteger(maxDepth) ||
    maxDepth < 0 ||
    (maxDepth > 0 && maxDepth > MAX_DELEGATION_DEPTH)
  ) {
    throw new Error(
      `Lease maxDepth must be 0 (unlimited) or between 1 and ${MAX_DELEGATION_DEPTH}.`,
    );
  }
  const maxMessagesPerHour = input.maxMessagesPerHour ?? 100;
  if (!Number.isInteger(maxMessagesPerHour) || maxMessagesPerHour < 0) {
    throw new Error('Lease maxMessagesPerHour must be a non-negative integer (0 = unlimited).');
  }
  const maxArtifactBytes = input.maxArtifactBytes ?? 2 * 1024 * 1024;
  if (!Number.isInteger(maxArtifactBytes) || maxArtifactBytes < 0) {
    throw new Error('Lease maxArtifactBytes must be a non-negative integer (0 = unlimited).');
  }
  if (input.maxMode === 'turbo' && !input.humanAuthorized) {
    throw new Error('Cannot mint a turbo CapabilityLease without humanAuthorized=true.');
  }

  let expiresAt: string | null;
  if (input.permanent === true || input.ttlSec === 0) {
    expiresAt = null;
  } else {
    const ttlSec = input.ttlSec ?? (input.maxMode === 'turbo' ? 900 : 28_800);
    if (!Number.isFinite(ttlSec) || ttlSec < 0 || ttlSec > MAX_FINITE_LEASE_TTL_SEC) {
      throw new Error(
        `Lease TTL must be 0 (permanent) or between 1 and ${MAX_FINITE_LEASE_TTL_SEC} seconds.`,
      );
    }
    expiresAt = new Date(now + ttlSec * 1000).toISOString();
  }

  const unsigned: Omit<CapabilityLease, 'signature'> = {
    schemaVersion: 1,
    leaseId: randomUUID(),
    issuerHostId: deriveHostId(input.issuerPublicKeyPem),
    issuerPublicKeyPem: input.issuerPublicKeyPem,
    subjectHostId: input.subjectHostId,
    humanAuthorized: input.humanAuthorized,
    ...(input.parentLeaseHash !== undefined ? { parentLeaseHash: input.parentLeaseHash } : {}),
    allowedWorkspaces: [...new Set(input.allowedWorkspaces)],
    allowedIsolations: input.allowedIsolations ?? ['worktree'],
    maxMode: input.maxMode,
    maxDepth,
    maxMessagesPerHour,
    maxArtifactBytes,
    issuedAt: new Date(now).toISOString(),
    expiresAt,
  };

  const signature = signCanonicalPayload(unsigned, input.issuerPrivateKeyPem);
  return { ...unsigned, signature };
}

export interface CreateAutoEnrolledLeaseInput {
  readonly issuerPublicKeyPem: string;
  readonly issuerPrivateKeyPem: string;
  readonly subjectHostId: string;
  readonly allowedWorkspaces: readonly string[];
  readonly allowedIsolations?: readonly IsolationMode[] | undefined;
  /** Structurally capped at `'bridged' | 'sandbox_auto'` — NEVER `'turbo'`. */
  readonly maxMode: 'bridged' | 'sandbox_auto';
  readonly maxDepth?: number | undefined;
  readonly maxMessagesPerHour?: number | undefined;
  readonly maxArtifactBytes?: number | undefined;
  /** Defaults to 1 year (`DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC = 31_536_000` s). */
  readonly ttlSec?: number | undefined;
  readonly permanent?: boolean | undefined;
  readonly nowMs?: number | undefined;
}

/**
 * Mints a capability lease for an auto-enrolled peer (`google_oidc_auto` / `overlay_whois_auto`).
 * Hard-capped at `bridged` or `sandbox_auto` with a 1-year default TTL (or selectable permanent).
 */
export function createAutoEnrolledLease(input: CreateAutoEnrolledLeaseInput): CapabilityLease {
  if (input.maxMode !== 'bridged' && input.maxMode !== 'sandbox_auto') {
    throw new Error(
      `Auto-enrolled leases are structurally capped at "bridged" or "sandbox_auto" (got "${String(input.maxMode)}").`,
    );
  }
  return createCapabilityLease({
    issuerPublicKeyPem: input.issuerPublicKeyPem,
    issuerPrivateKeyPem: input.issuerPrivateKeyPem,
    subjectHostId: input.subjectHostId,
    humanAuthorized: false,
    allowedWorkspaces: input.allowedWorkspaces,
    ...(input.allowedIsolations !== undefined ? { allowedIsolations: input.allowedIsolations } : {}),
    maxMode: input.maxMode,
    ...(input.maxDepth !== undefined ? { maxDepth: input.maxDepth } : {}),
    ...(input.maxMessagesPerHour !== undefined ? { maxMessagesPerHour: input.maxMessagesPerHour } : {}),
    ...(input.maxArtifactBytes !== undefined ? { maxArtifactBytes: input.maxArtifactBytes } : {}),
    ...(input.permanent === true
      ? { permanent: true }
      : { ttlSec: input.ttlSec ?? DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC }),
    ...(input.nowMs !== undefined ? { nowMs: input.nowMs } : {}),
  });
}

export interface VerifyLeaseOptions {
  readonly expectedSubjectHostId?: string;
  readonly expectedIssuerPublicKeyPem?: string;
  readonly nowMs?: number;
}

export function verifyCapabilityLease(
  lease: CapabilityLease,
  opts: VerifyLeaseOptions = {},
): { valid: boolean; reason?: string } {
  const parsed = CapabilityLeaseSchema.safeParse(lease);
  if (!parsed.success) {
    return { valid: false, reason: `Invalid CapabilityLease schema: ${parsed.error.message}` };
  }
  const pubKey = opts.expectedIssuerPublicKeyPem ?? lease.issuerPublicKeyPem;
  if (
    opts.expectedIssuerPublicKeyPem &&
    deriveHostId(opts.expectedIssuerPublicKeyPem) !== deriveHostId(lease.issuerPublicKeyPem)
  ) {
    return { valid: false, reason: 'Lease issuerPublicKeyPem does not match expected trusted peer key.' };
  }
  if (deriveHostId(pubKey) !== lease.issuerHostId) {
    return { valid: false, reason: 'Lease issuerHostId does not match issuerPublicKeyPem.' };
  }
  if (opts.expectedSubjectHostId && lease.subjectHostId !== opts.expectedSubjectHostId) {
    return {
      valid: false,
      reason: `Lease subjectHostId "${lease.subjectHostId}" does not match target "${opts.expectedSubjectHostId}".`,
    };
  }
  if (lease.maxDepth > 0 && lease.maxDepth > MAX_DELEGATION_DEPTH) {
    return { valid: false, reason: `Lease maxDepth exceeds hard limit ${MAX_DELEGATION_DEPTH}.` };
  }
  if (lease.maxMode === 'turbo' && !lease.humanAuthorized) {
    return { valid: false, reason: 'Turbo lease rejected: humanAuthorized must be true.' };
  }
  const now = opts.nowMs ?? Date.now();
  const issuedMs = Date.parse(lease.issuedAt);
  if (!Number.isFinite(issuedMs)) {
    return { valid: false, reason: 'Lease has invalid issuedAt timestamp.' };
  }
  if (issuedMs - now > 60_000) {
    return { valid: false, reason: 'CapabilityLease issuedAt is too far in the future.' };
  }
  if (lease.expiresAt !== null) {
    const expiresMs = Date.parse(lease.expiresAt);
    if (!Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
      return { valid: false, reason: 'Lease has invalid issuedAt/expiresAt timestamps.' };
    }
    if (now > expiresMs) {
      return { valid: false, reason: 'CapabilityLease has expired.' };
    }
  }
  const ok = verifyCanonicalPayload(stripSignature(lease), lease.signature, pubKey);
  return ok ? { valid: true } : { valid: false, reason: 'CapabilityLease Ed25519 signature invalid.' };
}

export interface AttenuateLeaseRequest {
  readonly subjectHostId?: string;
  readonly allowedWorkspaces?: readonly string[];
  readonly allowedIsolations?: readonly IsolationMode[];
  readonly maxMode?: PermissionMode;
  readonly maxDepth?: number;
  readonly maxMessagesPerHour?: number;
  readonly maxArtifactBytes?: number;
  readonly expiresAt?: string | null;
  readonly humanAuthorized?: boolean;
  readonly nowMs?: number;
}

/**
 * Produces a strictly attenuated child CapabilityLease linked via `parentLeaseHash`.
 * Throws immediately if ANY requested scope attempts to widen the parent lease.
 */
export function attenuateCapabilityLease(
  parentLease: CapabilityLease,
  req: AttenuateLeaseRequest,
  attenuatorKeyPair: { readonly publicKeyPem: string; readonly privateKeyPem: string },
): CapabilityLease {
  const now = req.nowMs ?? Date.now();
  const parentCheck = verifyCapabilityLease(parentLease, { nowMs: now });
  if (!parentCheck.valid) {
    throw new Error(`Cannot attenuate invalid parent lease: ${parentCheck.reason}`);
  }

  const nextWorkspaces = req.allowedWorkspaces ?? parentLease.allowedWorkspaces;
  const parentWsSet = new Set(parentLease.allowedWorkspaces);
  if (!parentWsSet.has('*')) {
    for (const ws of nextWorkspaces) {
      if (!parentWsSet.has(ws)) {
        throw new Error(`Attenuation violation: workspace "${ws}" is not allowed by parent lease.`);
      }
    }
  }

  const nextIsolations = req.allowedIsolations ?? parentLease.allowedIsolations;
  const parentIsoSet = new Set(parentLease.allowedIsolations);
  for (const iso of nextIsolations) {
    if (!parentIsoSet.has(iso)) {
      throw new Error(`Attenuation violation: isolation "${iso}" is not allowed by parent lease.`);
    }
  }

  const nextMode = req.maxMode ?? parentLease.maxMode;
  if (PERMISSION_MODE_RANK[nextMode] > PERMISSION_MODE_RANK[parentLease.maxMode]) {
    throw new Error(
      `Attenuation violation: cannot widen maxMode from "${parentLease.maxMode}" to "${nextMode}".`,
    );
  }

  let nextDepth: number;
  if (parentLease.maxDepth === 0) {
    nextDepth = req.maxDepth ?? 0;
    if (
      !Number.isInteger(nextDepth) ||
      nextDepth < 0 ||
      (nextDepth > 0 && nextDepth > MAX_DELEGATION_DEPTH)
    ) {
      throw new Error(
        `Attenuation violation: maxDepth ${nextDepth} must be 0 (unlimited) or between 1 and ${MAX_DELEGATION_DEPTH}.`,
      );
    }
  } else {
    nextDepth = req.maxDepth ?? Math.max(1, parentLease.maxDepth - 1);
    if (nextDepth === 0) {
      throw new Error(
        `Attenuation violation: cannot widen finite maxDepth ${parentLease.maxDepth} to unlimited (0).`,
      );
    }
    if (
      !Number.isInteger(nextDepth) ||
      nextDepth > parentLease.maxDepth ||
      nextDepth > MAX_DELEGATION_DEPTH ||
      nextDepth < 1
    ) {
      throw new Error(
        `Attenuation violation: maxDepth ${nextDepth} exceeds parent maxDepth ${parentLease.maxDepth}.`,
      );
    }
  }

  let nextRate: number;
  if (parentLease.maxMessagesPerHour === 0) {
    nextRate = req.maxMessagesPerHour ?? 0;
    if (!Number.isInteger(nextRate) || nextRate < 0) {
      throw new Error(`Attenuation violation: invalid maxMessagesPerHour ${nextRate}.`);
    }
  } else {
    nextRate = req.maxMessagesPerHour ?? parentLease.maxMessagesPerHour;
    if (nextRate === 0) {
      throw new Error(
        `Attenuation violation: cannot widen finite maxMessagesPerHour ${parentLease.maxMessagesPerHour} to unlimited (0).`,
      );
    }
    if (!Number.isInteger(nextRate) || nextRate > parentLease.maxMessagesPerHour || nextRate < 1) {
      throw new Error(
        `Attenuation violation: maxMessagesPerHour ${nextRate} exceeds parent ${parentLease.maxMessagesPerHour}.`,
      );
    }
  }

  let nextArtifactBytes: number;
  if (parentLease.maxArtifactBytes === 0) {
    nextArtifactBytes = req.maxArtifactBytes ?? 0;
    if (!Number.isInteger(nextArtifactBytes) || nextArtifactBytes < 0) {
      throw new Error(`Attenuation violation: invalid maxArtifactBytes ${nextArtifactBytes}.`);
    }
  } else {
    nextArtifactBytes = req.maxArtifactBytes ?? parentLease.maxArtifactBytes;
    if (nextArtifactBytes === 0) {
      throw new Error(
        `Attenuation violation: cannot widen finite maxArtifactBytes ${parentLease.maxArtifactBytes} to unlimited (0).`,
      );
    }
    if (
      !Number.isInteger(nextArtifactBytes) ||
      nextArtifactBytes > parentLease.maxArtifactBytes ||
      nextArtifactBytes < 1024
    ) {
      throw new Error(
        `Attenuation violation: maxArtifactBytes ${nextArtifactBytes} exceeds parent ${parentLease.maxArtifactBytes}.`,
      );
    }
  }

  let nextExpiresAt: string | null;
  if (parentLease.expiresAt === null) {
    if (req.expiresAt === undefined || req.expiresAt === null) {
      nextExpiresAt = null;
    } else {
      const nextExpMs = Date.parse(req.expiresAt);
      if (!Number.isFinite(nextExpMs) || nextExpMs <= now) {
        throw new Error('Attenuation violation: child expiresAt must be a valid future timestamp.');
      }
      nextExpiresAt = new Date(nextExpMs).toISOString();
    }
  } else {
    if (req.expiresAt === null) {
      throw new Error(
        'Attenuation violation: cannot widen finite parent lease expiresAt to permanent (null).',
      );
    }
    const parentExpMs = Date.parse(parentLease.expiresAt);
    const nextExpMs = req.expiresAt !== undefined ? Date.parse(req.expiresAt) : parentExpMs;
    if (!Number.isFinite(nextExpMs) || nextExpMs > parentExpMs || nextExpMs <= now) {
      throw new Error('Attenuation violation: child expiresAt must be in the future and <= parent expiresAt.');
    }
    nextExpiresAt = new Date(nextExpMs).toISOString();
  }

  if (req.humanAuthorized === true && !parentLease.humanAuthorized) {
    throw new Error('Attenuation violation: cannot set humanAuthorized=true from an unauthorized parent lease.');
  }
  const nextHumanAuth = parentLease.humanAuthorized && (req.humanAuthorized ?? parentLease.humanAuthorized);
  if (nextMode === 'turbo' && !nextHumanAuth) {
    throw new Error('Attenuation violation: turbo mode requires humanAuthorized=true.');
  }

  const unsigned: Omit<CapabilityLease, 'signature'> = {
    schemaVersion: 1,
    leaseId: randomUUID(),
    issuerHostId: deriveHostId(attenuatorKeyPair.publicKeyPem),
    issuerPublicKeyPem: attenuatorKeyPair.publicKeyPem,
    subjectHostId: req.subjectHostId ?? parentLease.subjectHostId,
    humanAuthorized: nextHumanAuth,
    parentLeaseHash: hashLease(parentLease),
    allowedWorkspaces: [...new Set(nextWorkspaces)],
    allowedIsolations: [...new Set(nextIsolations)],
    maxMode: nextMode,
    maxDepth: nextDepth,
    maxMessagesPerHour: nextRate,
    maxArtifactBytes: nextArtifactBytes,
    issuedAt: new Date(now).toISOString(),
    expiresAt: nextExpiresAt,
  };

  const signature = signCanonicalPayload(unsigned, attenuatorKeyPair.privateKeyPem);
  return { ...unsigned, signature };
}

// ---------------------------------------------------------------------------
// Human-Signed Approval Decisions
// ---------------------------------------------------------------------------

export function signApprovalDecision(
  unsigned: Omit<ApprovalDecision, 'signature'>,
  privateKeyPem: string,
): ApprovalDecision {
  const signature = signCanonicalPayload(unsigned, privateKeyPem);
  return { ...unsigned, signature };
}

export function verifyApprovalDecision(
  decision: ApprovalDecision,
  expectedSignerPublicKeyPem?: string,
  opts?: { readonly allowAgentActor?: boolean | undefined },
): { valid: boolean; reason?: string } {
  const parsed = ApprovalDecisionSchema.safeParse(decision);
  if (!parsed.success) {
    return { valid: false, reason: `Invalid ApprovalDecision schema: ${parsed.error.message}` };
  }
  if (decision.actor === 'mcp_agent' && opts?.allowAgentActor !== true) {
    return {
      valid: false,
      reason:
        'ApprovalDecision actor "mcp_agent" is rejected unless host agentControlPolicy is "unrestricted".',
    };
  }
  const pubKey = expectedSignerPublicKeyPem ?? decision.signerPublicKeyPem;
  if (
    expectedSignerPublicKeyPem &&
    deriveHostId(expectedSignerPublicKeyPem) !== deriveHostId(decision.signerPublicKeyPem)
  ) {
    return { valid: false, reason: 'ApprovalDecision signer key does not match trusted peer.' };
  }
  if (deriveHostId(pubKey) !== decision.signerHostId) {
    return { valid: false, reason: 'ApprovalDecision signerHostId mismatch.' };
  }
  const ok = verifyCanonicalPayload(stripSignature(decision), decision.signature, pubKey);
  return ok ? { valid: true } : { valid: false, reason: 'ApprovalDecision Ed25519 signature invalid.' };
}

// ---------------------------------------------------------------------------
// Signed Multi-Hop Delegation Tokens (AG_REMOTE_DELEGATION_CHAIN)
// ---------------------------------------------------------------------------

const ENCODED_DELEGATION_BODY_RE = /^[A-Za-z0-9_-]{16,16384}$/;

export interface CreateSignedDelegationTokenInput {
  readonly hops: readonly DelegationHop[];
  readonly parentEffectiveMode: PermissionMode;
  readonly signerPublicKeyPem: string;
  readonly signerPrivateKeyPem: string;
  readonly ttlSec?: number | undefined;
  readonly nowMs?: number | undefined;
}

const RANK_TO_PERMISSION_MODE: readonly [PermissionMode, PermissionMode, PermissionMode] = [
  'bridged',
  'sandbox_auto',
  'turbo',
];

function minModeAcrossHops(
  baseMode: PermissionMode,
  hops: readonly DelegationHop[],
): PermissionMode {
  let rank: 0 | 1 | 2 = PERMISSION_MODE_RANK[baseMode];
  for (const hop of hops) {
    const hopRank = PERMISSION_MODE_RANK[hop.effectiveMode];
    if (hopRank < rank) rank = hopRank;
  }
  return RANK_TO_PERMISSION_MODE[rank];
}

const MAX_DELEGATION_TOKEN_TTL_SEC = 7 * 86_400;

export function createSignedDelegationToken(
  input: CreateSignedDelegationTokenInput,
): SignedDelegationToken {
  const now = input.nowMs ?? Date.now();
  const ttlSec = input.ttlSec ?? 86_400;
  if (!Number.isFinite(ttlSec) || ttlSec <= 0 || ttlSec > MAX_DELEGATION_TOKEN_TTL_SEC) {
    throw new Error(
      `Delegation token TTL must be between 1 and ${MAX_DELEGATION_TOKEN_TTL_SEC} seconds.`,
    );
  }
  if (input.hops.length === 0) {
    throw new Error('Delegation token must include at least one hop.');
  }
  const signerHostId = deriveHostId(input.signerPublicKeyPem);
  const lastHop = input.hops[input.hops.length - 1]!;
  if (lastHop.hostId !== signerHostId) {
    throw new Error(
      `Delegation token signerHostId "${signerHostId}" must match last hop hostId "${lastHop.hostId}".`,
    );
  }
  const clampedMode = minModeAcrossHops(input.parentEffectiveMode, input.hops);
  const unsigned: Omit<SignedDelegationToken, 'signature'> = {
    schemaVersion: 1,
    hops: input.hops.map((h) => ({ ...h })),
    parentEffectiveMode: clampedMode,
    signerHostId,
    signerPublicKeyPem: input.signerPublicKeyPem,
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + ttlSec * 1000).toISOString(),
  };
  const signature = signCanonicalPayload(unsigned, input.signerPrivateKeyPem);
  return { ...unsigned, signature };
}

export function isWellFormedEncodedDelegationToken(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_DELEGATION_TOKEN_CHARS) return false;
  if (!trimmed.startsWith(DELEGATION_TOKEN_PREFIX)) return false;
  const body = trimmed.slice(DELEGATION_TOKEN_PREFIX.length);
  return ENCODED_DELEGATION_BODY_RE.test(body);
}

export function encodeDelegationToken(token: SignedDelegationToken): string {
  const encoded = `${DELEGATION_TOKEN_PREFIX}${Buffer.from(canonicalJson(token), 'utf8').toString('base64url')}`;
  if (encoded.length > MAX_DELEGATION_TOKEN_CHARS) {
    throw new Error(`Encoded delegation token exceeds ${MAX_DELEGATION_TOKEN_CHARS} character cap.`);
  }
  return encoded;
}

export function decodeDelegationToken(raw: string): SignedDelegationToken {
  if (!isWellFormedEncodedDelegationToken(raw)) {
    throw new Error(`Invalid delegation token format (expected bounded "${DELEGATION_TOKEN_PREFIX}..." base64url).`);
  }
  const body = raw.trim().slice(DELEGATION_TOKEN_PREFIX.length);
  const parsedJson = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  return SignedDelegationTokenSchema.parse(parsedJson) as SignedDelegationToken;
}

export function verifySignedDelegationToken(
  token: SignedDelegationToken,
  opts: {
    readonly expectedSignerHostId?: string | undefined;
    readonly expectedPublicKeyPem?: string | undefined;
    readonly trustedPublicKeys?: readonly string[] | undefined;
    readonly nowMs?: number | undefined;
  } = {},
): { valid: boolean; reason?: string } {
  const parsed = SignedDelegationTokenSchema.safeParse(token);
  if (!parsed.success) {
    return { valid: false, reason: `Invalid SignedDelegationToken schema: ${parsed.error.message}` };
  }
  if (token.hops.length === 0) {
    return { valid: false, reason: 'Delegation token must include at least one hop.' };
  }

  let tokenKeyHostId: string;
  try {
    tokenKeyHostId = deriveHostId(token.signerPublicKeyPem);
  } catch {
    return { valid: false, reason: 'Delegation token signerPublicKeyPem is not a valid Ed25519 key.' };
  }
  if (tokenKeyHostId !== token.signerHostId) {
    return { valid: false, reason: 'Delegation token signerHostId does not match public key.' };
  }

  let verifyPubKeyPem = token.signerPublicKeyPem;
  if (opts.expectedPublicKeyPem !== undefined) {
    let expectedKeyHostId: string;
    try {
      expectedKeyHostId = deriveHostId(opts.expectedPublicKeyPem);
    } catch {
      return { valid: false, reason: 'Expected delegation signer public key is invalid.' };
    }
    if (expectedKeyHostId !== tokenKeyHostId) {
      return { valid: false, reason: 'Delegation token public key does not match expected signer.' };
    }
    verifyPubKeyPem = opts.expectedPublicKeyPem;
  }

  if (opts.trustedPublicKeys !== undefined) {
    let matchedTrustedPem: string | undefined;
    for (const candidatePem of opts.trustedPublicKeys) {
      try {
        if (deriveHostId(candidatePem) === token.signerHostId) {
          matchedTrustedPem = candidatePem;
          break;
        }
      } catch {
        // skip malformed candidate key
      }
    }
    if (!matchedTrustedPem) {
      return {
        valid: false,
        reason: `Delegation token signer "${token.signerHostId}" is not in the trusted signer key set.`,
      };
    }
    verifyPubKeyPem = matchedTrustedPem;
  }

  if (opts.expectedSignerHostId && token.signerHostId !== opts.expectedSignerHostId) {
    return { valid: false, reason: 'Delegation token signerHostId mismatch.' };
  }

  const lastHop = token.hops[token.hops.length - 1]!;
  if (lastHop.hostId !== token.signerHostId) {
    return {
      valid: false,
      reason: `Delegation token last hop hostId "${lastHop.hostId}" does not match signerHostId "${token.signerHostId}".`,
    };
  }

  const nowMs = opts.nowMs ?? Date.now();
  const issuedMs = Date.parse(token.issuedAt);
  const expiresMs = Date.parse(token.expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
    return { valid: false, reason: 'Delegation token has invalid timestamps.' };
  }
  if (expiresMs - issuedMs > MAX_DELEGATION_TOKEN_TTL_SEC * 1000) {
    return {
      valid: false,
      reason: `Delegation token TTL exceeds maximum ${MAX_DELEGATION_TOKEN_TTL_SEC} seconds.`,
    };
  }
  if (nowMs > expiresMs) {
    return { valid: false, reason: 'Delegation token has expired.' };
  }
  if (issuedMs - nowMs > 60_000) {
    return { valid: false, reason: 'Delegation token issuedAt is too far in the future.' };
  }
  const minHopMode = minModeAcrossHops(token.parentEffectiveMode, token.hops);
  if (PERMISSION_MODE_RANK[token.parentEffectiveMode] > PERMISSION_MODE_RANK[minHopMode]) {
    return {
      valid: false,
      reason: `Delegation token parentEffectiveMode "${token.parentEffectiveMode}" exceeds hop ceiling "${minHopMode}".`,
    };
  }
  const ok = verifyCanonicalPayload(stripSignature(token), token.signature, verifyPubKeyPem);
  return ok ? { valid: true } : { valid: false, reason: 'Delegation token Ed25519 signature invalid.' };
}

// ---------------------------------------------------------------------------
// Cross-OS Owner-Only ACL Hardening & Atomic Writes
// ---------------------------------------------------------------------------

let cachedWindowsPrincipal: string | null = null;

export function resolveCurrentWindowsPrincipal(): string {
  if (cachedWindowsPrincipal) return cachedWindowsPrincipal;
  if (process.platform === 'win32') {
    try {
      const out = execFileSync('whoami', ['/user', '/fo', 'csv', '/nh'], {
        encoding: 'utf8',
        windowsHide: true,
        timeout: 5_000,
      }).trim();
      const parts = out.replace(/"/g, '').split(',');
      const sid = parts[1]?.trim();
      if (sid && /^S-1-\d+(-\d+)+$/.test(sid)) {
        cachedWindowsPrincipal = `*${sid}`;
        return cachedWindowsPrincipal;
      }
    } catch {
      // Fall back to environment principal if whoami is unavailable.
    }
  }
  const domain = process.env.USERDOMAIN?.trim();
  const user = process.env.USERNAME?.trim() || userInfo().username;
  cachedWindowsPrincipal = domain ? `${domain}\\${user}` : user;
  return cachedWindowsPrincipal;
}

/**
 * Enforces owner-only permissions:
 * - POSIX: `chmod 0700` (dir) / `0600` (file).
 * - Windows: `icacls <path> /inheritance:r /grant:r <USER>:(F)` via `execFileSync` (never `shell: true`).
 * Fails closed on any error.
 */
export function hardenOwnerOnlyAcl(targetPath: string, isDir: boolean): void {
  if (process.platform === 'win32') {
    const principal = resolveCurrentWindowsPrincipal();
    const grantArg = isDir ? `${principal}:(OI)(CI)(F)` : `${principal}:(F)`;
    execFileSync('icacls', [targetPath, '/inheritance:r', '/grant:r', grantArg], {
      stdio: 'pipe',
      windowsHide: true,
    });
  } else {
    chmodSync(targetPath, isDir ? 0o700 : 0o600);
  }
}

export function ensureOwnerOnlyDir(dirPath: string): void {
  if (!existsSync(dirPath)) {
    mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  }
  hardenOwnerOnlyAcl(dirPath, true);
}

/**
 * Atomically writes a file via temp-file + rename, optionally applying owner-only ACLs.
 */
export function writeFileAtomic(
  targetPath: string,
  content: string | Buffer,
  opts: { readonly ownerOnly?: boolean } = {},
): void {
  const parent = dirname(targetPath);
  if (opts.ownerOnly) {
    ensureOwnerOnlyDir(parent);
  } else if (!existsSync(parent)) {
    mkdirSync(parent, { recursive: true, mode: 0o755 });
  }
  const tmpPath = `${targetPath}.tmp.${process.pid}.${randomBytes(6).toString('hex')}`;
  try {
    writeFileSync(tmpPath, content, {
      flag: 'wx',
      ...(opts.ownerOnly ? { mode: 0o600 } : {}),
    });
    if (opts.ownerOnly) {
      hardenOwnerOnlyAcl(tmpPath, false);
    }
    renameSync(tmpPath, targetPath);
    if (opts.ownerOnly && process.platform === 'win32') {
      hardenOwnerOnlyAcl(targetPath, false);
    }
  } catch (err) {
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // ignore temp cleanup failure
    }
    throw err;
  }
}
