import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";
import { AgRemoteAuthBroker } from "./src/components/auth-broker";
import { AgRemoteDns } from "./src/components/dns";
import { AgRemoteFoundation } from "./src/components/foundation";
import { AgRemoteGithubCi } from "./src/components/github-ci";
import { AgRemoteHeadscale } from "./src/components/headscale";
import { AgRemoteRelayGateway } from "./src/components/relay-gateway";
import { buildSslipHostname, loadInfraConfig } from "./src/config";

const cfg = loadInfraConfig();

// Single pure-GCP provider (preserving exact logical name `ag-remote-gcp-provider` for stable state parity)
const gcpProvider = new gcp.Provider("ag-remote-gcp-provider", {
  project: cfg.gcpProjectId,
  region: cfg.gcpRegion,
  zone: cfg.gcpZone,
});

const providerOpts: pulumi.ComponentResourceOptions = {
  providers: { gcp: gcpProvider },
};

const hasCustomDomains = Boolean(
  cfg.gcpDnsZoneName &&
    (cfg.customBrokerDomain || cfg.customRelayDomain || cfg.customHeadscaleDomain),
);

// 1. Shared GCP Foundation: APIs, VPC/Subnet, Artifact Registry, Service Accounts, Static Relay IPs
const foundation = new AgRemoteFoundation(
  `foundation${cfg.resourceSuffix}`,
  {
    channel: cfg.channel,
    resourceSuffix: cfg.resourceSuffix,
    gcpProjectId: cfg.gcpProjectId,
    gcpRegion: cfg.gcpRegion,
    sharedVpcName: cfg.sharedVpcName,
    sharedSubnetName: cfg.sharedSubnetName,
    sharedSubnetCidr: cfg.sharedSubnetCidr,
    artifactRepoId: cfg.artifactRepoId,
    relayInternalIp: cfg.relayInternalIp,
    enableCloudDnsApi: hasCustomDomains,
  },
  providerOpts,
);

// Deterministic Relay origins known BEFORE Cloud Run starts (zero circular dependency!)
const relaySslipOrigin = foundation.relayExternalIp.address.apply(
  (ip) => `https://${buildSslipHostname(ip, "relay")}`,
);
const plannedRelayPublicOrigin = cfg.customRelayDomain
  ? pulumi.output(`https://${cfg.customRelayDomain}`)
  : relaySslipOrigin;
const plannedRelayInternalUrl = pulumi.interpolate`http://${foundation.relayInternalIp.address}:8089`;

// 2. Track B Overlay Mesh: Self-Hosted Headscale + Embedded DERP + Litestream GCS WAL Backup
//    Instantiated before AuthBroker so `headscale.headscaleUrl` can be passed cleanly into
//    AuthBroker's optional `/v1/headscale/*` Admin API proxy (zero circular dependency).
//    Preserves live Headscale VM in-place on `stable` (set deployHeadscale=false to omit).
const plannedHeadscaleSecretName = cfg.deployHeadscale
  ? `projects/${cfg.gcpProjectId}/secrets/ag-remote-broker-headscale-api-key${cfg.resourceSuffix}`
  : undefined;

let headscale: AgRemoteHeadscale | undefined;
if (cfg.deployHeadscale) {
  headscale = new AgRemoteHeadscale(
    "headscale",
    {
      channel: cfg.channel,
      gcpProjectId: cfg.gcpProjectId,
      gcpRegion: cfg.gcpRegion,
      gcpZone: cfg.gcpZone,
      gcpMachineType: cfg.gcpMachineType,
      gcpDiskType: cfg.gcpDiskType,
      gcpDiskSizeGb: cfg.gcpDiskSizeGb,
      headscaleVersion: cfg.headscaleVersion,
      headscaleMagicDnsBaseDomain: cfg.headscaleMagicDnsBaseDomain,
      allowGrpc: cfg.headscaleAllowGrpc,
      allowMesh: cfg.headscaleAllowMesh,
      enableLitestreamBackup: cfg.enableLitestreamBackup,
      vpcId: foundation.vpcId,
      subnetworkId: foundation.subnetworkId,
      enableOidc: cfg.enableOidc,
      googleClientId: cfg.googleClientId,
      googleClientSecret: cfg.googleClientSecret,
      allowedEmails: cfg.allowedEmails,
      allowedDomains: cfg.allowedDomains,
      customHeadscaleDomain: cfg.customHeadscaleDomain,
      acmeEmail: cfg.acmeEmail,
      headscaleApiKeySecretName: plannedHeadscaleSecretName,
      apiDependencies: foundation.apis,
    },
    providerOpts,
  );
}

// 3. Track A Control Plane: Cloud Run v2 AuthBroker + Firestore Native + Cloud KMS Ed25519
const authBroker = new AgRemoteAuthBroker(
  `auth-broker${cfg.resourceSuffix}`,
  {
    channel: cfg.channel,
    resourceSuffix: cfg.resourceSuffix,
    gcpProjectId: cfg.gcpProjectId,
    gcpRegion: cfg.gcpRegion,
    firestoreLocation: cfg.firestoreLocation,
    firestoreDatabaseId: cfg.firestoreDatabaseId,
    brokerImageDigest: cfg.brokerImageDigest,
    relayPublicOrigin: plannedRelayPublicOrigin,
    relayInternalUrl: plannedRelayInternalUrl,
    customBrokerDomain: cfg.customBrokerDomain,
    vpcName: foundation.vpcName,
    subnetworkName: foundation.subnetworkName,
    brokerServiceAccount: foundation.brokerServiceAccount,
    relayServiceAccount: foundation.relayServiceAccount,
    enableOidc: cfg.enableOidc,
    googleClientId: cfg.googleClientId,
    googleClientSecret: cfg.googleClientSecret,
    allowedEmails: cfg.allowedEmails,
    allowedDomains: cfg.allowedDomains,
    headscaleUrl: headscale?.headscaleUrl,
    headscaleApiKey: cfg.headscaleApiKey,
    deployHeadscale: cfg.deployHeadscale,
    apiDependencies: foundation.apis,
  },
  providerOpts,
);

// Least-privilege per-secret IAM for Headscale VM auto-mint & daily rotation into Secret Manager
if (headscale && authBroker.headscaleApiKeySecret && authBroker.headscaleApiKeySecretId) {
  const secretIamDeps = [authBroker.headscaleApiKeySecret, headscale.serviceAccount];
  for (const [suffix, role] of [
    ["adder", "roles/secretmanager.secretVersionAdder"],
    ["accessor", "roles/secretmanager.secretAccessor"],
    ["viewer", "roles/secretmanager.viewer"],
  ] as const) {
    new gcp.secretmanager.SecretIamMember(
      `ag-remote-headscale-apikey-${suffix}${cfg.resourceSuffix}`,
      {
        project: cfg.gcpProjectId,
        secretId: authBroker.headscaleApiKeySecretId,
        role,
        member: headscale.serviceAccount.member,
      },
      { provider: gcpProvider, dependsOn: secretIamDeps },
    );
  }
}

// 4. Track A Data Plane: Auto-Healed COS Managed Instance Group (HostRelay + SwarmBoard + Caddy Auto-TLS)
const relayGateway = new AgRemoteRelayGateway(
  `relay-gateway${cfg.resourceSuffix}`,
  {
    channel: cfg.channel,
    resourceSuffix: cfg.resourceSuffix,
    gcpProjectId: cfg.gcpProjectId,
    gcpRegion: cfg.gcpRegion,
    gcpZone: cfg.gcpZone,
    machineType: cfg.relayMachineType,
    replicas: cfg.relayReplicas,
    maxCallersPerHost: cfg.maxCallersPerHost,
    relayImageDigest: cfg.relayImageDigest,
    brokerPublicOrigin: authBroker.effectiveBrokerUrl,
    brokerServiceAccountEmail: foundation.brokerServiceAccount.email,
    firestoreDatabaseId: authBroker.firestoreDatabase.name,
    vpcId: foundation.vpcId,
    subnetworkId: foundation.subnetworkId,
    subnetworkCidr: foundation.subnetworkCidr,
    relayServiceAccount: foundation.relayServiceAccount,
    relayExternalIp: foundation.relayExternalIp,
    relayInternalIp: foundation.relayInternalIp,
    customRelayDomain: cfg.customRelayDomain,
    acmeEmail: cfg.acmeEmail,
    apiDependencies: foundation.apis,
  },
  providerOpts,
);

// 5. Optional Declarative Keyless GitHub Actions WIF (default enabled on `stable`)
let githubCi: AgRemoteGithubCi | undefined;
if (cfg.enableGithubWif) {
  githubCi = new AgRemoteGithubCi(
    "github-ci",
    {
      gcpProjectId: cfg.gcpProjectId,
      githubRepository: cfg.githubRepository,
      apiDependencies: foundation.apis,
    },
    providerOpts,
  );
}

// 6. Optional 100% Google Cloud DNS Records + Cloud Run Domain Mapping
if (hasCustomDomains && cfg.gcpDnsZoneName) {
  new AgRemoteDns(
    `dns${cfg.resourceSuffix}`,
    {
      resourceSuffix: cfg.resourceSuffix,
      gcpProjectId: cfg.gcpProjectId,
      gcpRegion: cfg.gcpRegion,
      gcpDnsZoneName: cfg.gcpDnsZoneName,
      brokerServiceName: authBroker.service.name,
      customBrokerDomain: cfg.customBrokerDomain,
      relayExternalIp: foundation.relayExternalIp.address,
      customRelayDomain: cfg.customRelayDomain,
      headscaleExternalIp: headscale?.headscaleIp,
      customHeadscaleDomain: cfg.customHeadscaleDomain,
      apiDependencies: foundation.apis,
    },
    providerOpts,
  );
}

// Compute exact Authorized Redirect URIs to register on the Google Cloud OAuth 2.0 Web Client.
export const oauthRedirectUris = pulumi
  .all([
    authBroker.runServiceUrl,
    cfg.customBrokerDomain ? pulumi.output(`https://${cfg.customBrokerDomain}`) : pulumi.output(undefined),
    headscale ? headscale.sslipUrl : pulumi.output(undefined),
    headscale?.customUrl ?? pulumi.output(undefined),
  ])
  .apply(([runUrl, customBroker, hsSslip, hsCustom]) => {
    const uris: string[] = [`${runUrl}/v1/auth/callback`];
    if (customBroker) uris.push(`${customBroker}/v1/auth/callback`);
    if (hsSslip) uris.push(`${hsSslip}/oidc/callback`);
    if (hsCustom) uris.push(`${hsCustom}/oidc/callback`);
    return uris;
  });

export const nextStepsNote = pulumi
  .all([
    authBroker.effectiveBrokerUrl,
    relayGateway.effectiveRelayUrl,
    headscale ? headscale.headscaleUrl : pulumi.output(undefined),
  ])
  .apply(([broker, relay, hs]) => {
    const notes: string[] = [
      `GCP ${cfg.channel} stack active: AuthBroker=${broker}, RelayGateway=${relay}${hs ? `, Headscale=${hs}` : " (Track A only; Headscale disabled)"}.`,
    ];
    if (!cfg.enableOidc) {
      notes.push(
        "Phase 1 bootstrap active (OIDC disabled): add all entries from `oauthRedirectUris` to your Google Cloud OAuth 2.0 Web Client, then run `pulumi config set googleClientId <id>`, `pulumi config set --secret googleClientSecret <secret>`, and `pulumi up`.",
      );
    }
    return notes.join(" ");
  });

// Canonical v4.0.0 Pure-GCP Stack Outputs
export const channel = cfg.channel;
export const deployHeadscale = cfg.deployHeadscale;
export const gcpProjectId = cfg.gcpProjectId;
export const gcpRegion = cfg.gcpRegion;
export const gcpZone = cfg.gcpZone;
export const oidcEnabled = cfg.enableOidc;

export const brokerRunUrl = authBroker.runServiceUrl;
export const brokerUrl = authBroker.effectiveBrokerUrl;
export const relaySslipUrl = relayGateway.sslipUrl;
export const relayUrl = relayGateway.effectiveRelayUrl;
export const relayIp = relayGateway.relayIp;
export const relayInternalUrl = relayGateway.relayInternalUrl;

export const firestoreDatabase = authBroker.firestoreDatabase.name;
export const kmsKeyName = authBroker.kmsCryptoKey.id;
export const artifactRegistryUrl = foundation.artifactRegistryUrl;

export const headscaleIp = headscale ? headscale.headscaleIp : null;
export const headscaleSslipUrl = headscale ? headscale.sslipUrl : null;
export const headscaleUrl = headscale ? headscale.headscaleUrl : null;
export const headscaleApiKeySecretName = authBroker.headscaleApiKeySecretName ?? null;
export const headscaleBackupBucket = headscale?.backupBucket ? headscale.backupBucket.name : null;

export const githubWorkloadIdentityProvider = githubCi
  ? githubCi.workloadIdentityProviderName
  : null;
export const githubServiceAccountEmail = githubCi ? githubCi.serviceAccountEmail : null;
