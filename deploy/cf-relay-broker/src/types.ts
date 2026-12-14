export const HOST_ID_REGEX = /^[a-f0-9]{16}$/;

export const RELAY_FRAME_VERSION = 0x01 as const;
export const RELAY_HEADER_BYTES = 18;
export const RELAY_MAX_FRAME_BYTES = 4 * 1024 * 1024 + 4096;

export const RelayFrameKind = {
  Handshake: 0x01,
  EncryptedData: 0x02,
  Control: 0x03,
} as const;
export type RelayFrameKindValue = (typeof RelayFrameKind)[keyof typeof RelayFrameKind];

export const POP_HEADER_PEER_ID = 'x-ag-peer-id';
export const POP_HEADER_TIMESTAMP = 'x-ag-timestamp';
export const POP_HEADER_NONCE = 'x-ag-nonce';
export const POP_HEADER_SIGNATURE = 'x-ag-signature';
export const POP_HEADER_ATTESTATION = 'x-ag-attestation';

export const DEFAULT_POP_CLOCK_SKEW_MS = 60_000;
export const DEFAULT_POP_NONCE_TTL_MS = 125_000;
export const EMPTY_BODY_SHA256_HEX =
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

export const DEFAULT_ATTESTATION_TTL_SEC = 2_592_000; // 30 days
export const DEFAULT_RELAY_TICKET_TTL_SEC = 60; // 60 seconds
export const DEFAULT_MAX_CALLERS_PER_HOST = 16;
export const OAUTH_SESSION_TTL_SEC = 600; // 10 minutes
export const MAX_AUTH_BODY_BYTES = 256 * 1024; // 256 KiB

export const GOOGLE_OAUTH_SCOPE = 'openid email profile';
export const DEFAULT_GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
export const DEFAULT_GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
export const DEFAULT_GOOGLE_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';

export const RELAY_TICKET_PREFIX = 'agrt1.';
export const SWARM_TICKET_PREFIX = 'agst1.';
export const SWARM_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
export const SWARM_CHANNEL_REGEX = /^[a-z0-9][a-z0-9._-]{0,47}$/;
export const SWARM_WAKE_TARGET_REGEX = /^@(?:all|#[a-z0-9][a-z0-9._-]{0,47}|[a-z0-9][a-z0-9._-]{0,47})$/;
export const SWARM_MAX_CIPHERTEXT_BYTES = 64 * 1024;
export const SWARM_MAX_RETAINED_POSTS = 2000;
export const SWARM_MAX_WAKE_TARGETS = 16;
export const SWARM_BOARD_TTL_MS = 30 * 86_400_000;

export const WS_CLOSE_REPLACED = 4001;
export const WS_CLOSE_REVOKED = 4003;
export const WS_CLOSE_HOST_OFFLINE = 4004;
export const WS_CLOSE_TRY_AGAIN_LATER = 1013;

export interface Env {
  readonly AUTH_BROKER: DurableObjectNamespace;
  readonly HOST_RELAY: DurableObjectNamespace;
  readonly SWARM_BOARD: DurableObjectNamespace;
  readonly GOOGLE_CLIENT_ID?: string | undefined;
  readonly GOOGLE_CLIENT_SECRET?: string | undefined;
  /** Optional base64-encoded PKCS8 DER (or PEM) Ed25519 broker signing key override. */
  readonly BROKER_SIGNING_KEY_PKCS8?: string | undefined;
  readonly GOOGLE_AUTH_URL?: string | undefined;
  readonly GOOGLE_TOKEN_URL?: string | undefined;
  readonly GOOGLE_JWKS_URL?: string | undefined;
  readonly ATTESTATION_TTL_SEC?: string | undefined;
  readonly RELAY_TICKET_TTL_SEC?: string | undefined;
  readonly MAX_CALLERS_PER_HOST?: string | undefined;
  /** Optional comma-separated list of verified Google emails allowed to complete broker OAuth. */
  readonly ALLOWED_EMAILS?: string | undefined;
  /** Optional comma-separated list of verified Google Workspace `hd` claims allowed to complete broker OAuth. */
  readonly ALLOWED_DOMAINS?: string | undefined;
  /** Optional override for next quota reset timestamp (ISO-8601). */
  readonly QUOTA_RESET_ISO?: string | undefined;
}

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

export type TransportKind = 'overlay-https' | 'relay-wss-e2ee' | 'https-mtls' | 'ssh-stdio';

export interface HostTransportDescriptor {
  readonly kind: TransportKind;
  readonly endpoint: string;
  readonly certFingerprintSha256?: string | undefined;
  readonly tlsMode?: 'mtls' | 'system-ca-pop' | 'pinned-pop' | undefined;
  readonly brokerUrl?: string | undefined;
  readonly overlayNodeStableId?: string | undefined;
  readonly overlayDnsName?: string | undefined;
}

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

export type DeviceIdentityAttestation = GoogleOidcBrokerAttestation;

export interface BrokerPublicJwk {
  readonly kty: 'OKP';
  readonly crv: 'Ed25519';
  readonly alg: 'EdDSA';
  readonly use: 'sig';
  readonly kid: string;
  readonly x: string;
  readonly publicKeyPem: string;
  readonly status: 'active' | 'retiring';
  readonly createdAt: string;
}

export interface BrokerJwksResponse {
  readonly schemaVersion: 1;
  readonly brokerUrl: string;
  readonly keys: readonly BrokerPublicJwk[];
}

export type RelayRole = 'host' | 'caller';

export interface RelayConnectTicketPayload {
  readonly v: 1;
  readonly jti: string;
  readonly kid: string;
  readonly role: RelayRole;
  readonly targetHostId: string;
  readonly peerHostId: string;
  readonly iat: number;
  readonly exp: number;
}

export type AuthFlowKind = 'desktop_pkce' | 'cli_device';

export interface AuthStartRequest {
  readonly flowKind: AuthFlowKind;
  readonly hostId: string;
  readonly publicKeyPem: string;
  readonly loopbackRedirectUri?: string | undefined;
}

export interface AuthStartResponse {
  readonly sessionId: string;
  readonly flowKind: AuthFlowKind;
  readonly authUrl: string;
  readonly verificationUri?: string | undefined;
  readonly verificationUriComplete?: string | undefined;
  readonly userCode?: string | undefined;
  readonly expiresAt: string;
  readonly pollIntervalSec: number;
}

export interface AuthPollRequest {
  readonly sessionId: string;
}

export interface HostRegisterRequest {
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly displayName: string;
  readonly allowedIdentities?: readonly IdentityMatchRule[] | undefined;
  readonly transports?: readonly HostTransportDescriptor[] | undefined;
  readonly autoEnrollMaxMode?: 'bridged' | 'sandbox_auto' | undefined;
}

export interface HostDiscoverRequest {
  readonly attestation: GoogleOidcBrokerAttestation;
}

export interface DiscoveredHostEntry {
  readonly hostId: string;
  readonly displayName: string;
  readonly publicKeyPem: string;
  readonly ownerIss: string;
  readonly ownerSub: string;
  readonly ownerEmail?: string | undefined;
  readonly autoEnrollMaxMode: 'bridged' | 'sandbox_auto';
  readonly transports: readonly HostTransportDescriptor[];
  readonly relayEndpoint: string;
  readonly lastSeenAt: string;
}

export interface RelayTicketRequest {
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly targetHostId: string;
  readonly role: RelayRole;
}

export interface RelayTicketResponse {
  readonly ticket: string;
  readonly wsUrl: string;
  readonly role: RelayRole;
  readonly targetHostId: string;
  readonly peerHostId: string;
  readonly expiresAt: string;
}

export interface SwarmConnectTicketPayload {
  readonly v: 1;
  readonly jti: string;
  readonly kid: string;
  readonly swarmId: string;
  readonly boardScope: string;
  readonly ownerIss: string;
  readonly ownerSub: string;
  readonly peerHostId: string;
  readonly allowedHosts?: readonly string[] | undefined;
  readonly iat: number;
  readonly exp: number;
}

export interface SwarmTicketRequest {
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly swarmId: string;
  readonly allowedHosts?: readonly string[] | undefined;
  readonly workerName?: string | undefined;
}

export interface SwarmTicketResponse {
  readonly ticket: string;
  readonly swarmId: string;
  readonly boardScope: string;
  readonly wsUrl: string;
  readonly postsUrl: string;
  readonly peerHostId: string;
  readonly expiresAt: string;
}

export interface SwarmBoardSocketAttachment {
  readonly peerHostId: string;
  readonly workerName: string;
  readonly channels: readonly string[];
  readonly subscribeAll: boolean;
  readonly connectedAt: number;
}

export interface DeviceRevokeRequest {
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly deviceHostId: string;
  readonly reason?: string | undefined;
  readonly targetHostIds?: readonly string[] | undefined;
}

export interface RevocationRecord {
  readonly deviceHostId: string;
  readonly revokedAt: string;
  readonly reason: string;
}

export interface RevocationsResponse {
  readonly revocations: readonly RevocationRecord[];
  readonly serverTime: string;
}

export interface GoogleJwksKey {
  readonly kid?: string | undefined;
  readonly kty: string;
  readonly alg?: string | undefined;
  readonly use?: string | undefined;
  readonly n?: string | undefined;
  readonly e?: string | undefined;
}

export interface SocketAttachment {
  readonly role: RelayRole;
  readonly connIdHex: string;
  readonly peerHostId: string;
  readonly connectedAt: number;
}

export interface RelayControlMessage {
  readonly v: 1;
  readonly type: 'host_offline' | 'peer_closed' | 'device_revoked' | 'quota_exceeded';
  readonly code?: string | undefined;
  readonly message?: string | undefined;
  readonly connIdHex?: string | undefined;
  readonly peerHostId?: string | undefined;
  readonly deviceHostId?: string | undefined;
  readonly closeCode?: number | undefined;
  readonly reason?: string | undefined;
}

export interface InternalBrokerKeyEntry {
  readonly kid: string;
  readonly publicKeyPem: string;
  readonly status: 'active' | 'retiring';
}
