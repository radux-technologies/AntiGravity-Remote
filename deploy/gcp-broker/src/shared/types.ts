export const GCP_BROKER_VERSION = '9.0.2';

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
export const SWARM_REGISTRY_MAX_BODY_BYTES = 128 * 1024;
export const SWARM_REGISTRY_MAX_WRAPPED_KEYS = 64;
export const SWARM_REGISTRY_MAX_PER_OWNER = 256;
export const SWARM_REGISTRY_TTL_MS = 30 * 86_400_000;

export const WS_CLOSE_REPLACED = 4001;
export const WS_CLOSE_DISCONNECTED = 4002;
export const WS_CLOSE_REVOKED = 4003;
export const WS_CLOSE_HOST_OFFLINE = 4004;
export const WS_CLOSE_TRY_AGAIN_LATER = 1013;

export const CONN_ID_HEX_REGEX = /^[a-f0-9]{32}$/;
export const STALE_HOST_THRESHOLD_MS = 24 * 3_600_000;

export const HUB_STATE_MAX_CIPHERTEXT_BYTES = 512 * 1024; // 512 KiB decoded
export const HUB_STATE_MAX_WRAPPED_KEYS = 64;
export const HUB_STATE_MAX_BODY_BYTES = 1024 * 1024; // 1 MiB JSON envelope

export const HUB_METRICS_BUCKET_MS = 300_000; // 5 minutes
export const HUB_METRICS_TTL_MS = 14 * 86_400_000; // 14 days
export const HUB_METRICS_MAX_BUCKETS = 4032; // 14d * 24h * 12/h
export const HUB_METRICS_MAX_KEYS = 64;
export const HUB_METRICS_SOURCE_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
export const HUB_METRICS_KEY_REGEX = /^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$/;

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

export type TransportKind = 'overlay-https' | 'relay-wss-e2ee' | 'https-mtls';

export const A2A_MAX_SUPPORTED_INTERFACES = 8;
export type A2aProtocolBinding = 'JSONRPC' | 'HTTP+JSON' | 'GRPC';

export interface A2aSupportedInterface {
  readonly url: string;
  readonly protocolBinding: A2aProtocolBinding;
  readonly protocolVersion: string;
  readonly tenant?: string | undefined;
}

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
  readonly relayOrigin: string;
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
  readonly relayOrigin: string;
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
  readonly encryptionPublicKeyPem?: string | undefined;
  readonly allowedIdentities?: readonly IdentityMatchRule[] | undefined;
  readonly transports?: readonly HostTransportDescriptor[] | undefined;
  readonly supportedInterfaces?: readonly A2aSupportedInterface[] | undefined;
  readonly a2aVersion?: string | undefined;
  readonly version?: string | undefined;
  readonly autoEnrollMaxMode?: 'bridged' | 'sandbox_auto' | undefined;
}

export interface DiscoveredHostEntry {
  readonly hostId: string;
  readonly displayName: string;
  readonly publicKeyPem: string;
  readonly encryptionPublicKeyPem?: string | undefined;
  readonly ownerIss: string;
  readonly ownerSub: string;
  readonly ownerEmail?: string | undefined;
  readonly autoEnrollMaxMode: 'bridged' | 'sandbox_auto';
  readonly transports: readonly HostTransportDescriptor[];
  readonly supportedInterfaces?: readonly A2aSupportedInterface[] | undefined;
  readonly a2aVersion?: string | undefined;
  readonly version?: string | undefined;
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
  readonly relayOrigin: string;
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
  readonly relayOrigin: string;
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
  readonly relayOrigin: string;
  readonly swarmId: string;
  readonly boardScope: string;
  readonly wsUrl: string;
  readonly postsUrl: string;
  readonly peerHostId: string;
  readonly expiresAt: string;
}

export interface WrappedSwarmBoardKey {
  readonly version: 1;
  readonly recipientHostId: string;
  readonly ephemeralPubKeyB64u: string;
  readonly ivB64u: string;
  readonly ciphertextB64u: string;
}

export interface SwarmRegistryEntry {
  readonly schemaVersion: 1;
  readonly swarmId: string;
  readonly title?: string | undefined;
  readonly creatorHostId: string;
  readonly backend: 'broker' | 'overlay';
  readonly endpointUrl: string;
  readonly targetHostId?: string | undefined;
  readonly certFingerprintSha256?: string | undefined;
  readonly tlsMode?: 'mtls' | 'system-ca-pop' | 'pinned-pop' | undefined;
  readonly channels: readonly string[];
  readonly participantHostIds: readonly string[];
  readonly wrappedKeys: Readonly<Record<string, WrappedSwarmBoardKey>>;
  readonly headSeq?: number | undefined;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface SwarmRegistryPublishRequest {
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly entry: SwarmRegistryEntry;
}

export interface SwarmRegistryListResponse {
  readonly swarms: readonly SwarmRegistryEntry[];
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

export interface SwarmBoardEncryptedEntry {
  readonly seq: number;
  readonly clientPostId: string;
  readonly senderHostId: string;
  readonly senderWorker: string;
  readonly channel: string;
  readonly wakeTargets: readonly string[];
  readonly ivB64u: string;
  readonly ciphertextB64u: string;
  readonly createdAt: string;
}

export interface SwarmBoardMemberRecord {
  readonly hostId: string;
  readonly workerName: string;
  readonly role: string;
  readonly phase: string;
  readonly wakeMode: string;
  readonly channels: readonly string[];
  readonly updatedAt: string;
}

export interface LoadedBrokerPublicKey {
  readonly kid: string;
  readonly publicKeyPem: string;
  readonly publicJwkX: string;
  readonly status: 'active' | 'retiring';
  readonly createdAtMs: number;
  readonly versionName?: string | undefined;
}

export interface HubStateEnvelope {
  readonly alg: string;
  readonly ivB64u: string;
  readonly ciphertextB64u: string;
  readonly wrappedKeys: Readonly<Record<string, string>>;
  readonly aad?: string | undefined;
}

export type HubMetricsSourceKind = 'local_hub' | 'relay';

export interface HubMetricsBucketRecord {
  readonly sourceKind: HubMetricsSourceKind;
  readonly sourceId: string;
  readonly bucketStartMs: number;
  readonly metrics: Readonly<Record<string, number>>;
  readonly updatedAtMs: number;
}

export interface RelayTelemetryCounters {
  readonly framesRelayed: number;
  readonly bytesRelayed: number;
  readonly hostConnects: number;
  readonly callerConnects: number;
  readonly ticketRejects: number;
  readonly ticketReplays: number;
  readonly authErrors: number;
}

export interface RelayHostTelemetry {
  readonly hostId: string;
  readonly connectedAtMs: number;
  readonly lastActivityAtMs: number;
  readonly callerCount: number;
  readonly framesRelayed: number;
  readonly bytesRelayed: number;
}

export interface RelayInternalStatusResponse {
  readonly ok: true;
  readonly service: 'relay-gateway';
  readonly channel: string;
  readonly version: string;
  readonly relayOrigin: string;
  readonly uptimeSec: number;
  readonly startedAtMs: number;
  readonly memoryRssBytes: number;
  readonly heapUsedBytes: number;
  readonly maxCallersPerHost: number;
  readonly counters: RelayTelemetryCounters;
  readonly hosts: readonly RelayHostTelemetry[];
  readonly swarmSocketsByScope: Readonly<Record<string, number>>;
  readonly activeHosts: number;
  readonly activeCallers: number;
  readonly activeSwarmSockets: number;
  readonly timestamp: string;
}

export interface BrokerEnvConfig {
  readonly channel: string;
  readonly brokerPublicOrigin?: string | undefined;
  readonly relayPublicOrigin: string;
  readonly relayInternalUrl?: string | undefined;
  readonly headscaleUrl?: string | undefined;
  readonly headscaleApiKey?: string | undefined;
  readonly headscaleApiKeySecretName?: string | undefined;
  readonly googleClientId?: string | undefined;
  readonly googleClientSecret?: string | undefined;
  readonly googleAuthUrl?: string | undefined;
  readonly googleTokenUrl?: string | undefined;
  readonly googleJwksUrl?: string | undefined;
  readonly attestationTtlSec?: number | undefined;
  readonly relayTicketTtlSec?: number | undefined;
  readonly allowedEmails?: string | undefined;
  readonly allowedDomains?: string | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
}

export interface RelayEnvConfig {
  readonly channel: string;
  readonly brokerPublicOrigin: string;
  readonly relayPublicOrigin: string;
  readonly maxCallersPerHost?: number | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
}
