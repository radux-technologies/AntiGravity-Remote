import {
  createHash,
  createPublicKey,
  verify as cryptoVerify,
  type webcrypto,
} from 'node:crypto';
import { deriveHostId, signCanonicalPayload, verifyCanonicalPayload } from './crypto.js';

export type IdentityProviderKind = 'google-oidc-broker' | 'overlay-whois';

export type PeerEnrollmentSource =
  | 'manual_pairing'
  | 'google_oidc_auto'
  | 'overlay_whois_auto'
  | 'manual_promoted';

export interface IdentityPrincipal {
  readonly iss: string;
  readonly sub: string;
  readonly email?: string | undefined;
  readonly emailVerified?: boolean | undefined;
  readonly hd?: string | undefined;
}

export type IdentityMatchRule =
  | {
      readonly kind: 'sub';
      readonly iss: string;
      readonly sub: string;
      readonly label?: string | undefined;
      readonly maxAutoEnrollMode?: 'bridged' | 'sandbox_auto' | undefined;
    }
  | {
      readonly kind: 'email';
      readonly iss: string;
      readonly email: string;
      readonly requireVerified?: true | undefined;
      readonly label?: string | undefined;
      readonly maxAutoEnrollMode?: 'bridged' | 'sandbox_auto' | undefined;
    }
  | {
      readonly kind: 'hd';
      readonly iss: string;
      readonly hd: string;
      readonly label?: string | undefined;
      readonly maxAutoEnrollMode?: 'bridged' | 'sandbox_auto' | undefined;
    };

export interface GoogleOidcBrokerAttestation {
  readonly schemaVersion: 1;
  readonly provider: 'google-oidc-broker';
  readonly attestationId: string;
  readonly brokerUrl: string;
  readonly brokerKeyId: string;
  readonly brokerPublicKeyPem: string;
  readonly deviceHostId: string;
  readonly devicePublicKeyPem: string;
  readonly principal: IdentityPrincipal;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly revocationEpoch?: number | undefined;
  readonly deviceSignature: string;
  readonly brokerSignature: string;
}

export interface OverlayWhoisAttestation {
  readonly schemaVersion: 1;
  readonly provider: 'overlay-whois';
  readonly deviceHostId: string;
  readonly devicePublicKeyPem: string;
  readonly overlayNodeStableId: string;
  readonly overlayIp: string;
  readonly principal: IdentityPrincipal;
  readonly verifiedAt: string;
  readonly verifiedByLocalApi: true;
}

export type IdentityAttestation = GoogleOidcBrokerAttestation | OverlayWhoisAttestation;
/** Alias consumed by Plan 2's Cloudflare Workers Broker & Relay client. */
export type DeviceIdentityAttestation = GoogleOidcBrokerAttestation;

export interface TrustedBrokerKey {
  readonly brokerUrl: string;
  readonly keyId: string;
  readonly publicKeyPem: string;
}
/** Alias consumed by Plan 2's Broker JWKS pinning. */
export type BrokerPublicKey = TrustedBrokerKey;

export interface HostEnrollmentPolicy {
  readonly enabled: boolean;
  readonly ownerIdentity?: IdentityPrincipal | undefined;
  readonly allowedIdentities: readonly IdentityMatchRule[];
  readonly autoEnrollMaxMode: 'bridged' | 'sandbox_auto';
  readonly turboRequiresStepUp: true;
  readonly trustedBrokers: readonly TrustedBrokerKey[];
  readonly allowOverlayWhois?: boolean | undefined;
}

export interface GoogleJwksKey
  extends Omit<webcrypto.JsonWebKey, 'kty' | 'n' | 'e' | 'alg' | 'use'> {
  readonly kid?: string | undefined;
  readonly kty: 'RSA';
  readonly alg?: string | undefined;
  readonly use?: string | undefined;
  readonly n: string;
  readonly e: string;
}

export interface VerifyGoogleIdTokenInput {
  readonly idToken: string;
  readonly expectedAudience: string | readonly string[];
  readonly jwks: readonly GoogleJwksKey[];
  readonly nowMs?: number | undefined;
  readonly clockSkewSec?: number | undefined;
  readonly requireEmailVerified?: boolean | undefined;
}

export const GOOGLE_OIDC_ISSUER = 'https://accounts.google.com' as const;

function isGoogleIssuer(iss: string): boolean {
  return iss === 'https://accounts.google.com' || iss === 'accounts.google.com';
}

export function normalizeIssuer(iss: string): string {
  const trimmed = iss.trim();
  if (isGoogleIssuer(trimmed)) return GOOGLE_OIDC_ISSUER;
  return trimmed;
}

function normalizeBrokerUrl(raw: string): string {
  try {
    const u = new URL(raw.trim());
    const pathname = u.pathname.replace(/\/+$/, '');
    return `${u.protocol.toLowerCase()}//${u.host.toLowerCase()}${pathname}`;
  } catch {
    return raw.trim().replace(/\/+$/, '').toLowerCase();
  }
}

function decodeBase64UrlJson(segment: string, label: string): Record<string, unknown> {
  if (!segment || !/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error(`Invalid base64url encoding in JWT ${label}.`);
  }
  let parsed: unknown;
  try {
    const raw = Buffer.from(segment, 'base64url').toString('utf8');
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Failed to decode JWT ${label}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`JWT ${label} must be a JSON object.`);
  }
  return parsed as Record<string, unknown>;
}

/**
 * Pure `node:crypto` RS256 Google ID token verifier (zero external JWT/JOSE dependencies).
 * Enforces `alg === 'RS256'`, JWKS `kid` selection, `RSA-SHA256` signature check,
 * Google issuer (`https://accounts.google.com` or `accounts.google.com`), `aud`, `exp`, `iat`,
 * and `email_verified === true` whenever `email` is present (unless explicitly opted out).
 */
export function verifyGoogleIdToken(input: VerifyGoogleIdTokenInput): IdentityPrincipal {
  const segments = input.idToken.trim().split('.');
  if (segments.length !== 3) {
    throw new Error('Invalid Google ID token: expected 3 dot-separated JWT segments.');
  }
  const [headerB64, payloadB64, sigB64] = segments as [string, string, string];
  if (!headerB64 || !payloadB64 || !sigB64) {
    throw new Error('Invalid Google ID token: empty JWT segment.');
  }

  const header = decodeBase64UrlJson(headerB64, 'header');
  if (header['alg'] !== 'RS256') {
    throw new Error(`Unsupported JWT alg "${String(header['alg'] ?? '')}": only RS256 is permitted.`);
  }

  const kid = typeof header['kid'] === 'string' && header['kid'].trim().length > 0
    ? header['kid'].trim()
    : undefined;

  const candidateKeys = input.jwks.filter((k) => {
    if (k.kty !== 'RSA' || !k.n || !k.e) return false;
    if (k.use !== undefined && k.use !== 'sig') return false;
    if (k.alg !== undefined && k.alg !== 'RS256') return false;
    if (kid !== undefined) return k.kid === kid;
    return true;
  });

  if (candidateKeys.length === 0) {
    throw new Error(
      kid
        ? `No matching RS256 JWKS key found for kid "${kid}".`
        : 'No usable RS256 JWKS keys provided.',
    );
  }

  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'ascii');
  const sigBytes = Buffer.from(sigB64, 'base64url');
  let verified = false;
  for (const jwk of candidateKeys) {
    try {
      const rsaJwk: webcrypto.JsonWebKey = {
        kty: 'RSA',
        n: jwk.n,
        e: jwk.e,
        ...(jwk.alg !== undefined ? { alg: jwk.alg } : {}),
        ...(jwk.use !== undefined ? { use: jwk.use } : {}),
      };
      const pubKey = createPublicKey({ key: rsaJwk, format: 'jwk' });
      if (cryptoVerify('RSA-SHA256', signingInput, pubKey, sigBytes)) {
        verified = true;
        break;
      }
    } catch {
      // try next candidate if kid was omitted
    }
  }
  if (!verified) {
    throw new Error('Google ID token RS256 signature verification failed.');
  }

  const payload = decodeBase64UrlJson(payloadB64, 'payload');

  const iss = typeof payload['iss'] === 'string' ? payload['iss'] : '';
  if (!isGoogleIssuer(iss)) {
    throw new Error(`Invalid Google ID token issuer: "${iss}".`);
  }

  const sub = typeof payload['sub'] === 'string' ? payload['sub'].trim() : '';
  if (!sub) {
    throw new Error('Google ID token missing required "sub" claim.');
  }

  const expectedAudiences = Array.isArray(input.expectedAudience)
    ? input.expectedAudience
    : [input.expectedAudience];
  const audClaim = payload['aud'];
  let audMatched = false;
  if (typeof audClaim === 'string') {
    audMatched = expectedAudiences.includes(audClaim);
  } else if (Array.isArray(audClaim)) {
    audMatched = audClaim.some((a) => typeof a === 'string' && expectedAudiences.includes(a));
    if (audMatched && audClaim.length > 1) {
      const azp = payload['azp'];
      if (typeof azp !== 'string' || !expectedAudiences.includes(azp)) {
        audMatched = false;
      }
    }
  }
  if (!audMatched) {
    throw new Error('Google ID token audience ("aud") does not match expected client ID.');
  }

  const nowSec = Math.floor((input.nowMs ?? Date.now()) / 1000);
  const skewSec = input.clockSkewSec ?? 60;

  const exp = payload['exp'];
  if (typeof exp !== 'number' || !Number.isFinite(exp)) {
    throw new Error('Google ID token missing numeric "exp" claim.');
  }
  if (nowSec > exp + skewSec) {
    throw new Error('Google ID token has expired.');
  }

  const iat = payload['iat'];
  if (typeof iat !== 'number' || !Number.isFinite(iat)) {
    throw new Error('Google ID token missing numeric "iat" claim.');
  }
  if (iat > nowSec + skewSec) {
    throw new Error('Google ID token "iat" is in the future.');
  }

  const nbf = payload['nbf'];
  if (nbf !== undefined) {
    if (typeof nbf !== 'number' || !Number.isFinite(nbf) || nbf > nowSec + skewSec) {
      throw new Error('Google ID token is not yet valid ("nbf").');
    }
  }

  const email =
    typeof payload['email'] === 'string' && payload['email'].trim().length > 0
      ? payload['email'].trim()
      : undefined;
  const rawEmailVerified = payload['email_verified'];
  const emailVerified =
    rawEmailVerified === true || rawEmailVerified === 'true'
      ? true
      : rawEmailVerified === false || rawEmailVerified === 'false'
        ? false
        : undefined;

  const requireVerified = input.requireEmailVerified !== false;
  if (requireVerified && (email !== undefined || rawEmailVerified !== undefined) && emailVerified !== true) {
    throw new Error('Google ID token rejected: email_verified must be true.');
  }

  const hd =
    typeof payload['hd'] === 'string' && payload['hd'].trim().length > 0
      ? payload['hd'].trim()
      : undefined;

  return {
    iss: GOOGLE_OIDC_ISSUER,
    sub,
    ...(email !== undefined ? { email } : {}),
    ...(emailVerified !== undefined ? { emailVerified } : {}),
    ...(hd !== undefined ? { hd } : {}),
  };
}

// ---------------------------------------------------------------------------
// Google OIDC Broker Attestation Signing & Verification
// ---------------------------------------------------------------------------

export interface DeviceIdentityClaimPayload {
  readonly deviceHostId: string;
  readonly principal: IdentityPrincipal;
  readonly brokerUrl: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
}

export function buildDeviceIdentityClaimPayload(
  claim: DeviceIdentityClaimPayload,
): DeviceIdentityClaimPayload {
  return {
    deviceHostId: claim.deviceHostId,
    principal: claim.principal,
    brokerUrl: claim.brokerUrl,
    issuedAt: claim.issuedAt,
    expiresAt: claim.expiresAt,
  };
}

export function signDeviceIdentityClaim(
  claim: DeviceIdentityClaimPayload,
  devicePrivateKeyPem: string,
): string {
  return signCanonicalPayload(buildDeviceIdentityClaimPayload(claim), devicePrivateKeyPem);
}

export type UnsignedBrokerAttestation = Omit<
  GoogleOidcBrokerAttestation,
  'brokerSignature' | 'deviceSignature'
>;

export function buildBrokerAttestationSigningPayload(
  att: UnsignedBrokerAttestation,
): UnsignedBrokerAttestation {
  return {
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
    ...(att.revocationEpoch !== undefined ? { revocationEpoch: att.revocationEpoch } : {}),
  };
}

export function signBrokerAttestationPayload(
  unsigned: UnsignedBrokerAttestation,
  brokerPrivateKeyPem: string,
): string {
  return signCanonicalPayload(buildBrokerAttestationSigningPayload(unsigned), brokerPrivateKeyPem);
}

export function attachDeviceSignatureToAttestation(
  brokerSigned: Omit<GoogleOidcBrokerAttestation, 'deviceSignature'> & {
    readonly deviceSignature?: string | undefined;
  },
  devicePrivateKeyPem: string,
): GoogleOidcBrokerAttestation {
  const deviceSignature = signDeviceIdentityClaim(
    {
      deviceHostId: brokerSigned.deviceHostId,
      principal: brokerSigned.principal,
      brokerUrl: brokerSigned.brokerUrl,
      issuedAt: brokerSigned.issuedAt,
      expiresAt: brokerSigned.expiresAt,
    },
    devicePrivateKeyPem,
  );
  return {
    ...brokerSigned,
    deviceSignature,
  };
}

export interface CreateGoogleOidcBrokerAttestationInput {
  readonly attestationId: string;
  readonly brokerUrl: string;
  readonly brokerKeyId: string;
  readonly brokerPublicKeyPem: string;
  readonly brokerPrivateKeyPem: string;
  readonly devicePublicKeyPem: string;
  readonly devicePrivateKeyPem: string;
  readonly principal: IdentityPrincipal;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly revocationEpoch?: number | undefined;
}

export function createGoogleOidcBrokerAttestation(
  input: CreateGoogleOidcBrokerAttestationInput,
): GoogleOidcBrokerAttestation {
  const deviceHostId = deriveHostId(input.devicePublicKeyPem);
  const unsigned: UnsignedBrokerAttestation = {
    schemaVersion: 1,
    provider: 'google-oidc-broker',
    attestationId: input.attestationId,
    brokerUrl: input.brokerUrl,
    brokerKeyId: input.brokerKeyId,
    brokerPublicKeyPem: input.brokerPublicKeyPem,
    deviceHostId,
    devicePublicKeyPem: input.devicePublicKeyPem,
    principal: input.principal,
    issuedAt: input.issuedAt,
    expiresAt: input.expiresAt,
    ...(input.revocationEpoch !== undefined ? { revocationEpoch: input.revocationEpoch } : {}),
  };
  const brokerSignature = signBrokerAttestationPayload(unsigned, input.brokerPrivateKeyPem);
  return attachDeviceSignatureToAttestation({ ...unsigned, brokerSignature }, input.devicePrivateKeyPem);
}

export function verifyBrokerAttestationSignatureOnly(
  attestation: Omit<GoogleOidcBrokerAttestation, 'deviceSignature'> & {
    readonly deviceSignature?: string | undefined;
  },
  trustedBrokers: readonly TrustedBrokerKey[],
  nowMs: number = Date.now(),
): { readonly valid: boolean; readonly reason?: string | undefined } {
  if (!attestation || attestation.schemaVersion !== 1 || attestation.provider !== 'google-oidc-broker') {
    return { valid: false, reason: 'Invalid GoogleOidcBrokerAttestation header or provider.' };
  }
  if (
    !attestation.attestationId ||
    !attestation.brokerUrl ||
    !attestation.brokerKeyId ||
    !attestation.brokerPublicKeyPem ||
    !attestation.deviceHostId ||
    !attestation.devicePublicKeyPem ||
    !attestation.brokerSignature ||
    !attestation.principal ||
    typeof attestation.principal.iss !== 'string' ||
    typeof attestation.principal.sub !== 'string' ||
    !attestation.principal.iss ||
    !attestation.principal.sub
  ) {
    return { valid: false, reason: 'GoogleOidcBrokerAttestation is missing required fields.' };
  }

  let derivedDeviceId: string;
  try {
    derivedDeviceId = deriveHostId(attestation.devicePublicKeyPem);
  } catch {
    return { valid: false, reason: 'Invalid devicePublicKeyPem in attestation.' };
  }
  if (derivedDeviceId !== attestation.deviceHostId) {
    return { valid: false, reason: 'Attestation deviceHostId does not match devicePublicKeyPem.' };
  }

  const issuedMs = Date.parse(attestation.issuedAt);
  const expiresMs = Date.parse(attestation.expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
    return { valid: false, reason: 'Attestation has invalid issuedAt/expiresAt timestamps.' };
  }
  if (issuedMs - nowMs > 60_000) {
    return { valid: false, reason: 'Attestation issuedAt is too far in the future.' };
  }
  if (nowMs > expiresMs) {
    return { valid: false, reason: 'Attestation has expired.' };
  }

  const normBrokerUrl = normalizeBrokerUrl(attestation.brokerUrl);
  let attBrokerKeyFingerprint: string;
  try {
    attBrokerKeyFingerprint = deriveHostId(attestation.brokerPublicKeyPem);
  } catch {
    return { valid: false, reason: 'Invalid brokerPublicKeyPem in attestation.' };
  }

  const matchedBroker = trustedBrokers.find((tb) => {
    if (normalizeBrokerUrl(tb.brokerUrl) !== normBrokerUrl) return false;
    if (tb.keyId !== attestation.brokerKeyId) return false;
    try {
      return deriveHostId(tb.publicKeyPem) === attBrokerKeyFingerprint;
    } catch {
      return false;
    }
  });
  if (!matchedBroker) {
    return {
      valid: false,
      reason: `Untrusted broker key "${attestation.brokerKeyId}" for "${attestation.brokerUrl}".`,
    };
  }

  const brokerSigOk = verifyCanonicalPayload(
    buildBrokerAttestationSigningPayload(attestation),
    attestation.brokerSignature,
    matchedBroker.publicKeyPem,
  );
  if (!brokerSigOk) {
    return { valid: false, reason: 'Attestation brokerSignature Ed25519 verification failed.' };
  }

  return { valid: true };
}

export function verifyGoogleOidcBrokerAttestation(
  attestation: GoogleOidcBrokerAttestation,
  trustedBrokers: readonly TrustedBrokerKey[],
  nowMs: number = Date.now(),
): { readonly valid: boolean; readonly reason?: string | undefined } {
  const brokerCheck = verifyBrokerAttestationSignatureOnly(attestation, trustedBrokers, nowMs);
  if (!brokerCheck.valid) {
    return brokerCheck;
  }
  if (!attestation.deviceSignature) {
    return { valid: false, reason: 'GoogleOidcBrokerAttestation is missing required fields.' };
  }

  const deviceSigOk = verifyCanonicalPayload(
    buildDeviceIdentityClaimPayload({
      deviceHostId: attestation.deviceHostId,
      principal: attestation.principal,
      brokerUrl: attestation.brokerUrl,
      issuedAt: attestation.issuedAt,
      expiresAt: attestation.expiresAt,
    }),
    attestation.deviceSignature,
    attestation.devicePublicKeyPem,
  );
  if (!deviceSigOk) {
    return { valid: false, reason: 'Attestation deviceSignature Ed25519 verification failed.' };
  }

  return { valid: true };
}

// ---------------------------------------------------------------------------
// Enrollment Policy Identity Matching (Structural <= sandbox_auto Cap)
// ---------------------------------------------------------------------------

export type IdentityMatchResult =
  | {
      readonly matched: true;
      readonly effectiveAutoEnrollCap: 'bridged' | 'sandbox_auto';
      readonly matchedBy: string;
    }
  | {
      readonly matched: false;
      readonly reason: string;
    };

function clampAutoEnrollMode(mode: string | undefined): 'bridged' | 'sandbox_auto' {
  return mode === 'sandbox_auto' ? 'sandbox_auto' : 'bridged';
}

function minAutoEnrollMode(
  a: 'bridged' | 'sandbox_auto',
  b: 'bridged' | 'sandbox_auto',
): 'bridged' | 'sandbox_auto' {
  return a === 'bridged' || b === 'bridged' ? 'bridged' : 'sandbox_auto';
}

function ruleIssuerMatches(
  ruleIss: string,
  principalIss: string,
  allowOverlayWhois: boolean,
): boolean {
  const normRule = normalizeIssuer(ruleIss);
  const normPrincipal = normalizeIssuer(principalIss);
  if (normRule === normPrincipal) return true;
  if (allowOverlayWhois && normPrincipal === 'overlay-whois' && isGoogleIssuer(normRule)) {
    return true;
  }
  return false;
}

/**
 * Evaluates a verified `IdentityPrincipal` against `HostEnrollmentPolicy`:
 * 1. Checks `enrollmentPolicy.enabled === true` (fail-closed).
 * 2. Evaluates `ownerIdentity` (exact `iss` + `sub`) first.
 * 3. Evaluates `allowedIdentities[]` (`sub`, case-insensitive verified `email`, or case-insensitive verified `hd`).
 * 4. Structurally caps `effectiveAutoEnrollCap` at `'bridged' | 'sandbox_auto'` (NEVER `'turbo'`).
 */
export function matchIdentityAgainstEnrollment(
  principal: IdentityPrincipal,
  enrollmentPolicy: HostEnrollmentPolicy,
): IdentityMatchResult {
  if (!enrollmentPolicy.enabled) {
    return { matched: false, reason: 'Host auto-enrollment is disabled.' };
  }

  const baseCap = clampAutoEnrollMode(enrollmentPolicy.autoEnrollMaxMode);
  const allowOverlay = enrollmentPolicy.allowOverlayWhois === true;
  const normPrincipalIss = normalizeIssuer(principal.iss);

  if (enrollmentPolicy.ownerIdentity) {
    const owner = enrollmentPolicy.ownerIdentity;
    if (
      normalizeIssuer(owner.iss) === normPrincipalIss &&
      owner.sub.length > 0 &&
      principal.sub === owner.sub
    ) {
      return {
        matched: true,
        effectiveAutoEnrollCap: baseCap,
        matchedBy: 'ownerIdentity',
      };
    }
    // For local overlay-whois (where tailscaled exposes email rather than OIDC numeric sub),
    // permit matching ownerIdentity.email only when allowOverlayWhois=true and emailVerified=true.
    if (
      allowOverlay &&
      normPrincipalIss === 'overlay-whois' &&
      owner.email &&
      principal.email &&
      principal.emailVerified === true &&
      principal.email.trim().toLowerCase() === owner.email.trim().toLowerCase()
    ) {
      return {
        matched: true,
        effectiveAutoEnrollCap: baseCap,
        matchedBy: 'ownerIdentity:overlay_email',
      };
    }
  }

  for (const rule of enrollmentPolicy.allowedIdentities) {
    if (rule.kind === 'sub') {
      if (
        normalizeIssuer(rule.iss) === normPrincipalIss &&
        rule.sub.length > 0 &&
        principal.sub === rule.sub
      ) {
        const cap = minAutoEnrollMode(
          baseCap,
          rule.maxAutoEnrollMode ? clampAutoEnrollMode(rule.maxAutoEnrollMode) : baseCap,
        );
        return {
          matched: true,
          effectiveAutoEnrollCap: cap,
          matchedBy: `allowedIdentity:sub:${rule.label ?? rule.sub}`,
        };
      }
      continue;
    }

    if (rule.kind === 'email') {
      if (!ruleIssuerMatches(rule.iss, principal.iss, allowOverlay)) continue;
      if (!principal.email) continue;
      if (principal.emailVerified !== true) continue;
      if (principal.email.trim().toLowerCase() === rule.email.trim().toLowerCase()) {
        const cap = minAutoEnrollMode(
          baseCap,
          rule.maxAutoEnrollMode ? clampAutoEnrollMode(rule.maxAutoEnrollMode) : baseCap,
        );
        return {
          matched: true,
          effectiveAutoEnrollCap: cap,
          matchedBy: `allowedIdentity:email:${rule.email.toLowerCase()}`,
        };
      }
      continue;
    }

    if (rule.kind === 'hd') {
      if (!ruleIssuerMatches(rule.iss, principal.iss, allowOverlay)) continue;
      if (!principal.hd) continue;
      if (principal.emailVerified !== true) continue;
      if (principal.hd.trim().toLowerCase() === rule.hd.trim().toLowerCase()) {
        const cap = minAutoEnrollMode(
          baseCap,
          rule.maxAutoEnrollMode ? clampAutoEnrollMode(rule.maxAutoEnrollMode) : baseCap,
        );
        return {
          matched: true,
          effectiveAutoEnrollCap: cap,
          matchedBy: `allowedIdentity:hd:${rule.hd.toLowerCase()}`,
        };
      }
    }
  }

  return {
    matched: false,
    reason: `Identity (${principal.iss}, ${principal.email ?? principal.sub}) does not match ownerIdentity or any allowedIdentities rule.`,
  };
}

// ---------------------------------------------------------------------------
// Deterministic 6-Digit + 3-Word Short Authentication String (SAS)
// ---------------------------------------------------------------------------

// 256 clean, distinct, easy-to-read English phonetic words (100% neutral / model-agnostic)
const SAS_WORDLIST: readonly string[] = [
  'acorn', 'agate', 'alder', 'amber', 'anchor', 'anise', 'anvil', 'apple',
  'apron', 'arbor', 'arrow', 'aspen', 'atlas', 'attic', 'avian', 'azure',
  'badge', 'baker', 'basil', 'basin', 'bayou', 'beach', 'beech', 'berry',
  'bison', 'blaze', 'bloom', 'bluff', 'board', 'boots', 'bough', 'brass',
  'bread', 'breeze', 'brick', 'brook', 'brush', 'cabin', 'cable', 'cairn',
  'camel', 'canal', 'canoe', 'canyon', 'caper', 'cargo', 'carol', 'cedar',
  'cello', 'chalk', 'charm', 'chest', 'chime', 'cider', 'citrus', 'cliff',
  'cloak', 'clock', 'cloud', 'clover', 'coach', 'coast', 'cobra', 'cocoa',
  'comet', 'coral', 'cornet', 'cotton', 'coupe', 'craft', 'crane', 'creek',
  'crest', 'crisp', 'crown', 'crystal', 'cubic', 'cumin', 'curio', 'cypress',
  'daisy', 'delta', 'denim', 'depot', 'desert', 'diner', 'diver', 'dolmen',
  'donut', 'dowel', 'draft', 'drake', 'drift', 'drum', 'dunes', 'eagle',
  'earth', 'easel', 'ebony', 'eddy', 'egret', 'elder', 'elm', 'ember',
  'enamel', 'epoch', 'equinox', 'ergo', 'fable', 'facet', 'falcon', 'fennel',
  'ferry', 'fiber', 'field', 'finch', 'fjord', 'flame', 'flask', 'flint',
  'flora', 'flute', 'focus', 'folio', 'forge', 'fossil', 'foyer', 'frame',
  'frost', 'fruit', 'gable', 'gale', 'garden', 'garnet', 'gavel', 'gecko',
  'geyser', 'ginger', 'glade', 'glaze', 'gleam', 'glider', 'globe', 'gorge',
  'grain', 'granite', 'grape', 'gravel', 'grove', 'gully', 'harbor', 'harvest',
  'haven', 'hazel', 'hearth', 'heath', 'helix', 'heron', 'hickory', 'hollow',
  'honey', 'horizon', 'hound', 'ibex', 'icicle', 'iguana', 'indigo', 'inlet',
  'iris', 'iron', 'island', 'ivory', 'jacket', 'jade', 'jasper', 'jetty',
  'jigsaw', 'juniper', 'kayak', 'keel', 'kelp', 'kestrel', 'kettle', 'kiln',
  'kite', 'knoll', 'koala', 'lagoon', 'larch', 'largo', 'lariat', 'lark',
  'laser', 'latch', 'laurel', 'lava', 'ledger', 'lemon', 'lemur', 'lichen',
  'lilac', 'linden', 'linen', 'linnet', 'lizard', 'locket', 'locust', 'lodge',
  'lofty', 'lotus', 'lumen', 'lunar', 'lupine', 'lynx', 'magnet', 'magpie',
  'mallow', 'mango', 'manor', 'mantel', 'maple', 'marble', 'margin', 'marina',
  'marmot', 'marsh', 'marten', 'matrix', 'meadow', 'melon', 'mesa', 'meteor',
  'mica', 'milled', 'mimosa', 'mint', 'mirror', 'mitten', 'mocha', 'monarch',
  'mortar', 'mosaic', 'moss', 'motel', 'muffin', 'mullet', 'mural', 'muscat',
  'myrtle', 'nectar', 'needle', 'nettle', 'nickel', 'nimbus', 'noodle', 'nutmeg',
];

export interface SasVerificationCode {
  /** 6 raw digits without separator, e.g. "482917". */
  readonly digits: string;
  /** Hyphenated 6-digit display, e.g. "482-917". */
  readonly formattedDigits: string;
  /** 3 deterministic phonetic words, e.g. ['amber', 'cedar', 'falcon']. */
  readonly words: readonly [string, string, string];
  /** Hyphen-joined words, e.g. "amber-cedar-falcon". */
  readonly wordsDisplay: string;
  /** Canonical combined display string: "482-917 / amber-cedar-falcon". */
  readonly formatted: string;
  /** Full SHA-256 hex digest for audit/policy persistence (`turboSasFingerprint`). */
  readonly fingerprint: string;
}

export function normalizeSasDigits(raw: string): string {
  return raw.replace(/[\s-]/g, '').trim();
}

/**
 * Derives a deterministic, symmetric 6-digit + 3-word Short Authentication String (SAS)
 * over lexicographically sorted `(hostId, spkiDer)` pairs plus optional `challengeNonce`.
 *
 * - Pass `challengeNonce` for interactive 5-minute TTL challenges (`host/beginTurboStepUp`).
 * - Omit `challengeNonce` for offline static CLI verification (`host promote-peer`).
 */
export function deriveSasVerificationCode(
  hostIdA: string,
  pubKeyPemA: string,
  hostIdB: string,
  pubKeyPemB: string,
  challengeNonce?: string | undefined,
): SasVerificationCode {
  const spkiA = createPublicKey(pubKeyPemA).export({ type: 'spki', format: 'der' }).toString('hex');
  const spkiB = createPublicKey(pubKeyPemB).export({ type: 'spki', format: 'der' }).toString('hex');
  const pair = [`${hostIdA}:${spkiA}`, `${hostIdB}:${spkiB}`].sort();

  const preimage = `ag-sas-v1\n${pair[0]}\n${pair[1]}\n${challengeNonce ?? ''}`;
  const digest = createHash('sha256').update(preimage, 'utf8').digest();
  const fingerprint = digest.toString('hex');

  const num = digest.readUInt32BE(0) % 1_000_000;
  const digits = String(num).padStart(6, '0');
  const formattedDigits = `${digits.slice(0, 3)}-${digits.slice(3)}`;

  const w0 = SAS_WORDLIST[digest[4]! % SAS_WORDLIST.length]!;
  const w1 = SAS_WORDLIST[digest[5]! % SAS_WORDLIST.length]!;
  const w2 = SAS_WORDLIST[digest[6]! % SAS_WORDLIST.length]!;
  const words: readonly [string, string, string] = [w0, w1, w2];
  const wordsDisplay = `${w0}-${w1}-${w2}`;

  return {
    digits,
    formattedDigits,
    words,
    wordsDisplay,
    formatted: `${formattedDigits} / ${wordsDisplay}`,
    fingerprint,
  };
}
