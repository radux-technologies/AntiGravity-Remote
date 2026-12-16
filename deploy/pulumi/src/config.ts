import * as pulumi from "@pulumi/pulumi";

export const DEFAULT_GCP_REGION = "europe-west2";
export const DEFAULT_GCP_ZONE = "europe-west2-b";
export const DEFAULT_HEADSCALE_MACHINE_TYPE = "e2-micro";
export const DEFAULT_STABLE_RELAY_MACHINE_TYPE = "e2-small";
export const DEFAULT_CANARY_RELAY_MACHINE_TYPE = "e2-micro";
export const DEFAULT_GCP_DISK_TYPE = "pd-standard";
export const DEFAULT_GCP_DISK_SIZE_GB = 20;
export const DEFAULT_HEADSCALE_VERSION = "0.25.1";
export const DEFAULT_MAGIC_DNS_BASE_DOMAIN = "tailnet.example.internal";
export const DEFAULT_FIRESTORE_LOCATION = "europe-west2";
export const DEFAULT_SHARED_VPC_NAME = "ag-remote-headscale-vpc";
export const DEFAULT_SHARED_SUBNET_NAME = "ag-remote-subnet-euw2";
export const DEFAULT_SHARED_SUBNET_CIDR = "10.240.2.0/24";
export const DEFAULT_ARTIFACT_REPO_ID = "ag-remote-images";
export const DEFAULT_STABLE_RELAY_INTERNAL_IP = "10.240.2.10";
export const DEFAULT_CANARY_RELAY_INTERNAL_IP = "10.240.2.11";
export const DEFAULT_GITHUB_REPOSITORY = "radux-technologies/AntiGravity-Remote";

export type InfraChannel = "stable" | "canary";

const HOSTNAME_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const SEMVER_RE = /^\d+\.\d+\.\d+$/;
const GCP_ID_RE = /^[a-z][a-z0-9-]{1,61}[a-z0-9]$/;
const IMAGE_REF_RE = /^[a-z0-9.-]+\/[a-z0-9._/-]+(?:@sha256:[a-f0-9]{64}|:[a-zA-Z0-9._-]+)$/;

export interface InfraConfig {
  // Channel & Track Selection
  readonly channel: InfraChannel;
  readonly resourceSuffix: string;
  readonly deployHeadscale: boolean;
  readonly shareNetworkWithStable: boolean;

  // GCP Project & Region
  readonly gcpProjectId: string;
  readonly gcpRegion: string;
  readonly gcpZone: string;
  readonly firestoreLocation: string;
  readonly firestoreDatabaseId: string;
  readonly sharedVpcName: string;
  readonly sharedSubnetName: string;
  readonly sharedSubnetCidr: string;
  readonly artifactRepoId: string;
  readonly enableGithubWif: boolean;
  readonly githubRepository: string;

  // Track A Container Images (pinned SHA-256 digests from Artifact Registry)
  readonly brokerImageDigest: string;
  readonly relayImageDigest: string;

  // Track A COS Relay Gateway Sizing
  readonly relayMachineType: string;
  readonly relayReplicas: number;
  readonly relayInternalIp: string;
  readonly maxCallersPerHost: number;

  // Track B Headscale Always Free VM + Litestream WAL Backup
  readonly gcpMachineType: string;
  readonly gcpDiskType: string;
  readonly gcpDiskSizeGb: number;
  readonly headscaleVersion: string;
  readonly headscaleMagicDnsBaseDomain: string;
  readonly enableLitestreamBackup: boolean;
  readonly acmeEmail?: string;

  // Google OIDC + Two-Phase Bootstrap
  readonly enableOidc: boolean;
  readonly googleClientId?: string;
  readonly googleClientSecret?: pulumi.Output<string>;
  readonly allowedEmails: readonly string[];
  readonly allowedDomains: readonly string[];

  // Optional Google Cloud DNS Custom Hostnames (100% @pulumi/gcp)
  readonly gcpDnsZoneName?: string;
  readonly customBrokerDomain?: string;
  readonly customRelayDomain?: string;
  readonly customHeadscaleDomain?: string;
}

function normalizeOptionalString(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function normalizeHostname(raw: string, keyName: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/\.$/, "");
  if (!HOSTNAME_RE.test(cleaned)) {
    throw new Error(
      `Invalid hostname for config key "${keyName}": "${raw}". Expected a valid FQDN (e.g. "relay.example.com").`,
    );
  }
  return cleaned;
}

function normalizeStringList(
  values: readonly string[] | undefined,
  validator: (item: string) => void,
): string[] {
  if (!values) return [];
  const seen = new Set<string>();
  const result: string[] = [];
  for (const raw of values) {
    const cleaned = raw.trim().toLowerCase();
    if (!cleaned) continue;
    validator(cleaned);
    if (!seen.has(cleaned)) {
      seen.add(cleaned);
      result.push(cleaned);
    }
  }
  return result;
}

/**
 * Builds an automatic zero-domain sslip.io FQDN for a GCP static IPv4 address.
 * Examples:
 * - `buildSslipHostname("34.73.10.20", "hs")` -> `"hs-34-73-10-20.sslip.io"`
 * - `buildSslipHostname("34.73.10.21", "relay")` -> `"relay-34-73-10-21.sslip.io"`
 */
export function buildSslipHostname(ipv4: string, prefix: "hs" | "relay" = "hs"): string {
  const trimmed = ipv4.trim();
  if (!IPV4_RE.test(trimmed)) {
    throw new Error(`Expected an IPv4 address for sslip.io hostname derivation, got "${ipv4}".`);
  }
  return `${prefix}-${trimmed.replace(/\./g, "-")}.sslip.io`;
}

export function loadInfraConfig(): InfraConfig {
  const cfg = new pulumi.Config();

  const rawChannel = (cfg.get("channel") ?? "stable").trim().toLowerCase();
  if (rawChannel !== "stable" && rawChannel !== "canary") {
    throw new Error(`Invalid channel "${rawChannel}". Expected "stable" or "canary".`);
  }
  const channel: InfraChannel = rawChannel;
  const resourceSuffix = channel === "canary" ? "-canary" : "";
  const deployHeadscale = cfg.getBoolean("deployHeadscale") ?? channel !== "canary";
  const shareNetworkWithStable = cfg.getBoolean("shareNetworkWithStable") ?? channel === "canary";

  const gcpProjectId = cfg.require("gcpProjectId").trim();
  if (!GCP_ID_RE.test(gcpProjectId)) {
    throw new Error(`Invalid gcpProjectId "${gcpProjectId}". Must be a valid lowercase GCP project ID.`);
  }

  const gcpRegion = (cfg.get("gcpRegion") ?? DEFAULT_GCP_REGION).trim();
  const gcpZone = (cfg.get("gcpZone") ?? DEFAULT_GCP_ZONE).trim();
  if (!gcpZone.startsWith(`${gcpRegion}-`)) {
    throw new Error(
      `gcpZone "${gcpZone}" must belong to gcpRegion "${gcpRegion}" (e.g. "${gcpRegion}-b").`,
    );
  }

  const firestoreLocation = (cfg.get("firestoreLocation") ?? DEFAULT_FIRESTORE_LOCATION).trim();
  const firestoreDatabaseId = (
    cfg.get("firestoreDatabaseId") ?? (channel === "canary" ? "ag-remote-canary" : "(default)")
  ).trim();
  const sharedVpcName = (cfg.get("sharedVpcName") ?? DEFAULT_SHARED_VPC_NAME).trim();
  const sharedSubnetName = (cfg.get("sharedSubnetName") ?? DEFAULT_SHARED_SUBNET_NAME).trim();
  const sharedSubnetCidr = (cfg.get("sharedSubnetCidr") ?? DEFAULT_SHARED_SUBNET_CIDR).trim();
  const artifactRepoId = (cfg.get("artifactRepoId") ?? DEFAULT_ARTIFACT_REPO_ID).trim();
  const enableGithubWif = cfg.getBoolean("enableGithubWif") ?? channel === "stable";
  const githubRepository = (cfg.get("githubRepository") ?? DEFAULT_GITHUB_REPOSITORY).trim();

  const defaultImageBase = `${gcpRegion}-docker.pkg.dev/${gcpProjectId}/${artifactRepoId}`;
  const brokerImageDigest = (
    cfg.get("brokerImageDigest") ?? `${defaultImageBase}/auth-broker:latest`
  ).trim();
  const relayImageDigest = (
    cfg.get("relayImageDigest") ?? `${defaultImageBase}/relay-gateway:latest`
  ).trim();
  if (!IMAGE_REF_RE.test(brokerImageDigest)) {
    throw new Error(`Invalid brokerImageDigest "${brokerImageDigest}".`);
  }
  if (!IMAGE_REF_RE.test(relayImageDigest)) {
    throw new Error(`Invalid relayImageDigest "${relayImageDigest}".`);
  }

  const relayMachineType = (
    cfg.get("relayMachineType") ??
    (channel === "canary" ? DEFAULT_CANARY_RELAY_MACHINE_TYPE : DEFAULT_STABLE_RELAY_MACHINE_TYPE)
  ).trim();
  const relayReplicas = cfg.getNumber("relayReplicas") ?? 1;
  if (!Number.isInteger(relayReplicas) || relayReplicas < 1 || relayReplicas > 3) {
    throw new Error(`relayReplicas must be an integer between 1 and 3 (got ${relayReplicas}).`);
  }
  const relayInternalIp = (
    cfg.get("relayInternalIp") ??
    (channel === "canary" ? DEFAULT_CANARY_RELAY_INTERNAL_IP : DEFAULT_STABLE_RELAY_INTERNAL_IP)
  ).trim();
  if (!IPV4_RE.test(relayInternalIp)) {
    throw new Error(`Invalid relayInternalIp "${relayInternalIp}". Expected private VPC IPv4.`);
  }
  const maxCallersPerHost = cfg.getNumber("maxCallersPerHost") ?? 16;

  const gcpMachineType = (cfg.get("gcpMachineType") ?? DEFAULT_HEADSCALE_MACHINE_TYPE).trim();
  const gcpDiskType = (cfg.get("gcpDiskType") ?? DEFAULT_GCP_DISK_TYPE).trim();
  const gcpDiskSizeGb = cfg.getNumber("gcpDiskSizeGb") ?? DEFAULT_GCP_DISK_SIZE_GB;
  if (!Number.isInteger(gcpDiskSizeGb) || gcpDiskSizeGb < 10 || gcpDiskSizeGb > 200) {
    throw new Error(
      `gcpDiskSizeGb must be an integer between 10 and 200 (default ${DEFAULT_GCP_DISK_SIZE_GB} GB <= 30 GB Always Free).`,
    );
  }

  const headscaleVersion = (cfg.get("headscaleVersion") ?? DEFAULT_HEADSCALE_VERSION).trim();
  if (!SEMVER_RE.test(headscaleVersion)) {
    throw new Error(
      `Invalid headscaleVersion "${headscaleVersion}". Expected semver without leading "v" (e.g. "${DEFAULT_HEADSCALE_VERSION}").`,
    );
  }

  const headscaleMagicDnsBaseDomain = normalizeHostname(
    cfg.get("headscaleMagicDnsBaseDomain") ?? DEFAULT_MAGIC_DNS_BASE_DOMAIN,
    "headscaleMagicDnsBaseDomain",
  );
  const enableLitestreamBackup = cfg.getBoolean("enableLitestreamBackup") ?? true;

  const allowedEmails = normalizeStringList(cfg.getObject<string[]>("allowedEmails") ?? [], (email) => {
    if (!EMAIL_RE.test(email)) {
      throw new Error(`Invalid email entry in allowedEmails: "${email}".`);
    }
  });
  const allowedDomains = normalizeStringList(cfg.getObject<string[]>("allowedDomains") ?? [], (domain) => {
    if (!HOSTNAME_RE.test(domain)) {
      throw new Error(`Invalid domain entry in allowedDomains: "${domain}".`);
    }
  });

  if (allowedEmails.length === 0 && allowedDomains.length === 0) {
    throw new Error(
      "Fail-closed identity allowlist required: set `allowedEmails` (and/or `allowedDomains`) in Pulumi stack config before deploying.",
    );
  }

  const explicitAcmeEmail = normalizeOptionalString(cfg.get("acmeEmail"));
  const acmeEmail = explicitAcmeEmail ?? allowedEmails[0];
  if (acmeEmail && !EMAIL_RE.test(acmeEmail)) {
    throw new Error(`Invalid acmeEmail: "${acmeEmail}".`);
  }

  const googleClientId = normalizeOptionalString(cfg.get("googleClientId"));
  const googleClientSecret = cfg.getSecret("googleClientSecret");
  const explicitEnableOidc = cfg.getBoolean("enableOidc");

  let enableOidc: boolean;
  if (explicitEnableOidc === false) {
    enableOidc = false;
  } else if (explicitEnableOidc === true) {
    if (!googleClientId || !googleClientSecret) {
      throw new Error(
        "enableOidc is true, but googleClientId and/or secret googleClientSecret are missing.",
      );
    }
    enableOidc = true;
  } else if (googleClientId && googleClientSecret) {
    enableOidc = true;
  } else if (!googleClientId && !googleClientSecret) {
    enableOidc = false;
  } else {
    throw new Error(
      "Partial Google OAuth configuration detected: set BOTH `googleClientId` and secret `googleClientSecret`, or unset both for Phase 1 bootstrap.",
    );
  }

  const gcpDnsZoneName = normalizeOptionalString(cfg.get("gcpDnsZoneName"));
  const rawCustomBroker = normalizeOptionalString(cfg.get("customBrokerDomain"));
  const rawCustomRelay = normalizeOptionalString(cfg.get("customRelayDomain"));
  const rawCustomHeadscale = normalizeOptionalString(cfg.get("customHeadscaleDomain"));

  const customBrokerDomain = rawCustomBroker ? normalizeHostname(rawCustomBroker, "customBrokerDomain") : undefined;
  const customRelayDomain = rawCustomRelay ? normalizeHostname(rawCustomRelay, "customRelayDomain") : undefined;
  const customHeadscaleDomain = rawCustomHeadscale
    ? normalizeHostname(rawCustomHeadscale, "customHeadscaleDomain")
    : undefined;

  if ((customBrokerDomain || customRelayDomain || customHeadscaleDomain) && !gcpDnsZoneName) {
    throw new Error(
      "gcpDnsZoneName (Google Cloud DNS Managed Zone name) is required whenever customBrokerDomain, customRelayDomain, or customHeadscaleDomain is configured.",
    );
  }

  if (
    customHeadscaleDomain &&
    (customHeadscaleDomain === headscaleMagicDnsBaseDomain ||
      customHeadscaleDomain.endsWith(`.${headscaleMagicDnsBaseDomain}`))
  ) {
    throw new Error(
      `customHeadscaleDomain "${customHeadscaleDomain}" must not be inside headscaleMagicDnsBaseDomain "${headscaleMagicDnsBaseDomain}".`,
    );
  }

  return {
    channel,
    resourceSuffix,
    deployHeadscale,
    shareNetworkWithStable,
    gcpProjectId,
    gcpRegion,
    gcpZone,
    firestoreLocation,
    firestoreDatabaseId,
    sharedVpcName,
    sharedSubnetName,
    sharedSubnetCidr,
    artifactRepoId,
    enableGithubWif,
    githubRepository,
    brokerImageDigest,
    relayImageDigest,
    relayMachineType,
    relayReplicas,
    relayInternalIp,
    maxCallersPerHost,
    gcpMachineType,
    gcpDiskType,
    gcpDiskSizeGb,
    headscaleVersion,
    headscaleMagicDnsBaseDomain,
    enableLitestreamBackup,
    acmeEmail,
    enableOidc,
    googleClientId,
    googleClientSecret,
    allowedEmails,
    allowedDomains,
    gcpDnsZoneName,
    customBrokerDomain,
    customRelayDomain,
    customHeadscaleDomain,
  };
}
