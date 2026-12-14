import * as pulumi from "@pulumi/pulumi";

export const DEFAULT_GCP_REGION = "us-east1";
export const DEFAULT_GCP_ZONE = "us-east1-b";
export const DEFAULT_GCP_MACHINE_TYPE = "e2-micro";
export const DEFAULT_GCP_DISK_TYPE = "pd-standard";
export const DEFAULT_GCP_DISK_SIZE_GB = 20;
export const DEFAULT_WORKER_NAME = "ag-remote-broker";
export const DEFAULT_HEADSCALE_VERSION = "0.25.1";
export const DEFAULT_MAGIC_DNS_BASE_DOMAIN = "tailnet.example.internal";

const HOSTNAME_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const SEMVER_RE = /^\d+\.\d+\.\d+$/;
const GCP_ID_RE = /^[a-z][a-z0-9-]{1,61}[a-z0-9]$/;
const WORKER_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;

export interface InfraConfig {
  // GCP / Track B (Headscale Always Free e2-micro)
  readonly gcpProjectId: string;
  readonly gcpRegion: string;
  readonly gcpZone: string;
  readonly gcpMachineType: string;
  readonly gcpDiskType: string;
  readonly gcpDiskSizeGb: number;
  readonly headscaleVersion: string;
  readonly headscaleMagicDnsBaseDomain: string;
  readonly acmeEmail?: string;

  // Cloudflare / Track A (Workers OIDC Broker + Hibernating E2EE Relay)
  readonly cloudflareAccountId: string;
  readonly cloudflareApiToken: pulumi.Output<string>;
  readonly workerName: string;
  readonly brokerSigningKeyPkcs8?: pulumi.Output<string>;

  // Google OIDC + Two-Phase Bootstrap
  readonly enableOidc: boolean;
  readonly googleClientId?: string;
  readonly googleClientSecret?: pulumi.Output<string>;
  readonly allowedEmails: readonly string[];
  readonly allowedDomains: readonly string[];

  // Optional Simultaneous Dual-Mode Custom Hostnames
  readonly cloudflareZoneId?: string;
  readonly customRelayDomain?: string;
  readonly customHeadscaleDomain?: string;
}

function normalizeOptionalString(value: string | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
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
  if (!values) {
    return [];
  }
  const seen = new Set<string>();
  const result: string[] = [];
  for (const raw of values) {
    const cleaned = raw.trim().toLowerCase();
    if (!cleaned) {
      continue;
    }
    validator(cleaned);
    if (!seen.has(cleaned)) {
      seen.add(cleaned);
      result.push(cleaned);
    }
  }
  return result;
}

/**
 * Builds the zero-cost automatic sslip.io FQDN for a GCP static IPv4 address.
 * Example: "34.73.10.20" -> "hs-34-73-10-20.sslip.io"
 */
export function buildSslipHostname(ipv4: string): string {
  const trimmed = ipv4.trim();
  if (!IPV4_RE.test(trimmed)) {
    throw new Error(`Expected an IPv4 address for sslip.io hostname derivation, got "${ipv4}".`);
  }
  return `hs-${trimmed.replace(/\./g, "-")}.sslip.io`;
}

export function loadInfraConfig(): InfraConfig {
  const cfg = new pulumi.Config();

  const gcpProjectId = cfg.require("gcpProjectId").trim();
  if (!GCP_ID_RE.test(gcpProjectId)) {
    throw new Error(
      `Invalid gcpProjectId "${gcpProjectId}". Must be a valid lowercase GCP project ID.`,
    );
  }

  const gcpRegion = (cfg.get("gcpRegion") ?? DEFAULT_GCP_REGION).trim();
  const gcpZone = (cfg.get("gcpZone") ?? DEFAULT_GCP_ZONE).trim();
  if (!gcpZone.startsWith(`${gcpRegion}-`)) {
    throw new Error(
      `gcpZone "${gcpZone}" must belong to gcpRegion "${gcpRegion}" (e.g. "${gcpRegion}-b").`,
    );
  }

  const gcpMachineType = (cfg.get("gcpMachineType") ?? DEFAULT_GCP_MACHINE_TYPE).trim();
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

  const cloudflareAccountId = cfg.require("cloudflareAccountId").trim();
  if (!/^[a-f0-9]{32}$/i.test(cloudflareAccountId)) {
    throw new Error(
      `Invalid cloudflareAccountId "${cloudflareAccountId}". Expected a 32-character Cloudflare Account ID hex string.`,
    );
  }
  const cloudflareApiToken = cfg.requireSecret("cloudflareApiToken");

  const workerName = (cfg.get("workerName") ?? DEFAULT_WORKER_NAME).trim().toLowerCase();
  if (!WORKER_NAME_RE.test(workerName)) {
    throw new Error(`Invalid workerName "${workerName}". Expected lowercase Cloudflare Worker slug.`);
  }

  const brokerSigningKeyPkcs8 = cfg.getSecret("brokerSigningKeyPkcs8");

  const rawAllowedEmails = cfg.getObject<string[]>("allowedEmails");
  const allowedEmails = normalizeStringList(
    rawAllowedEmails ?? [],
    (email) => {
      if (!EMAIL_RE.test(email)) {
        throw new Error(`Invalid email entry in allowedEmails: "${email}".`);
      }
    },
  );

  const allowedDomains = normalizeStringList(
    cfg.getObject<string[]>("allowedDomains") ?? [],
    (domain) => {
      if (!HOSTNAME_RE.test(domain)) {
        throw new Error(`Invalid domain entry in allowedDomains: "${domain}".`);
      }
    },
  );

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

  // Two-phase Google OIDC bootstrap handling:
  // - Phase 1: Omit googleClientId & googleClientSecret (or set enableOidc: false)
  //   so Track A (*.workers.dev) and Track B (GCP static IP + sslip.io) can be provisioned
  //   first and emit the exact Google OAuth Authorized Redirect URIs.
  // - Phase 2: Set googleClientId + secret googleClientSecret (and optionally enableOidc: true)
  //   and re-run `pulumi up` to activate OIDC in-place without recreating the VM.
  const googleClientId = normalizeOptionalString(cfg.get("googleClientId"));
  const googleClientSecret = cfg.getSecret("googleClientSecret");
  const explicitEnableOidc = cfg.getBoolean("enableOidc");

  let enableOidc: boolean;
  if (explicitEnableOidc === false) {
    enableOidc = false;
  } else if (explicitEnableOidc === true) {
    if (!googleClientId || !googleClientSecret) {
      throw new Error(
        "enableOidc is true, but googleClientId and/or secret googleClientSecret are missing. " +
          "Set both via `pulumi config set googleClientId ...` and `pulumi config set --secret googleClientSecret ...`, " +
          "or set `enableOidc: false` for Phase 1 bootstrap.",
      );
    }
    enableOidc = true;
  } else {
    if (googleClientId && googleClientSecret) {
      enableOidc = true;
    } else if (!googleClientId && !googleClientSecret) {
      enableOidc = false;
    } else {
      throw new Error(
        "Partial Google OAuth configuration detected: set BOTH `googleClientId` and secret `googleClientSecret`, " +
          "or unset both (or set `enableOidc: false`) for Phase 1 bootstrap.",
      );
    }
  }

  const cloudflareZoneId = normalizeOptionalString(cfg.get("cloudflareZoneId"));
  const rawCustomRelayDomain = normalizeOptionalString(cfg.get("customRelayDomain"));
  const rawCustomHeadscaleDomain = normalizeOptionalString(cfg.get("customHeadscaleDomain"));

  const customRelayDomain = rawCustomRelayDomain
    ? normalizeHostname(rawCustomRelayDomain, "customRelayDomain")
    : undefined;
  const customHeadscaleDomain = rawCustomHeadscaleDomain
    ? normalizeHostname(rawCustomHeadscaleDomain, "customHeadscaleDomain")
    : undefined;

  if ((customRelayDomain || customHeadscaleDomain) && !cloudflareZoneId) {
    throw new Error(
      "cloudflareZoneId is required whenever customRelayDomain or customHeadscaleDomain is configured.",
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
    gcpProjectId,
    gcpRegion,
    gcpZone,
    gcpMachineType,
    gcpDiskType,
    gcpDiskSizeGb,
    headscaleVersion,
    headscaleMagicDnsBaseDomain,
    acmeEmail,
    cloudflareAccountId,
    cloudflareApiToken,
    workerName,
    brokerSigningKeyPkcs8,
    enableOidc,
    googleClientId,
    googleClientSecret,
    allowedEmails,
    allowedDomains,
    cloudflareZoneId,
    customRelayDomain,
    customHeadscaleDomain,
  };
}
