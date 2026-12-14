import * as crypto from "node:crypto";
import * as cloudflare from "@pulumi/cloudflare";
import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";
import { buildSslipHostname, type InfraConfig } from "./config";
import {
  buildHeadscaleConfigBundle,
  renderHeadscaleBootstrapScript,
} from "./headscale-cloud-init";

export const HEADSCALE_NETWORK_TAG = "ag-remote-headscale";
export const GCP_IAP_SSH_CIDR = "35.235.240.0/20";

export interface GcpHeadscaleOutputs {
  readonly computeApi: gcp.projects.Service;
  readonly vpc: gcp.compute.Network;
  readonly subnetwork: gcp.compute.Subnetwork;
  readonly serviceAccount: gcp.serviceaccount.Account;
  readonly staticIp: gcp.compute.Address;
  readonly headscaleIp: pulumi.Output<string>;
  readonly sslipHostname: pulumi.Output<string>;
  readonly sslipUrl: pulumi.Output<string>;
  readonly customUrl?: pulumi.Output<string>;
  readonly headscaleUrl: pulumi.Output<string>;
  readonly instance: gcp.compute.Instance;
  readonly dnsRecord?: cloudflare.DnsRecord;
}

/**
 * Track B: Provisions a self-hosted Headscale v0.25.1+ control plane behind Caddy auto-TLS
 * on a GCP Always Free `e2-micro` VM (`pd-standard` <= 30 GB, `STANDARD` network tier static IP).
 *
 * Security & operational properties:
 * - Zero public SSH exposure: TCP 22 allowed ONLY from GCP IAP CIDR `35.235.240.0/20` (priority 1000)
 *   with an explicit tag-scoped DENY on `0.0.0.0/0` TCP 22 (priority 2000) overriding `default-allow-ssh` (65534).
 * - `block-project-ssh-keys: "true"`, Shielded VM enabled, `/etc/headscale/config.yaml` chmod `0600`.
 * - Config bundle & startup script live in mutable `metadata` (not ForceNew `metadataStartupScript`)
 *   and are wrapped with `pulumi.secret` + `additionalSecretOutputs: ["metadata"]` so Phase 2 OIDC
 *   activation and custom-domain cutovers apply in-place without recreating the VM or losing `db.sqlite`.
 */
export function deployGcpHeadscale(
  cfg: InfraConfig,
  gcpProvider: gcp.Provider,
  cloudflareProvider: cloudflare.Provider,
): GcpHeadscaleOutputs {
  const gcpOpts: pulumi.CustomResourceOptions = { provider: gcpProvider };

  // 1. Enable Compute Engine API idempotently (never disable on destroy).
  const computeApi = new gcp.projects.Service(
    "ag-remote-compute-api",
    {
      project: cfg.gcpProjectId,
      service: "compute.googleapis.com",
      disableOnDestroy: false,
      disableDependentServices: false,
    },
    gcpOpts,
  );

  // 1b. Dedicated isolated custom VPC + subnetwork (avoids GCP `default` VPC allow-internal/rdp/icmp rules).
  const vpc = new gcp.compute.Network(
    "ag-remote-headscale-vpc",
    {
      name: "ag-remote-headscale-vpc",
      project: cfg.gcpProjectId,
      autoCreateSubnetworks: false,
      description: "Isolated VPC network for AntiGravity-Remote Headscale VM",
    },
    { ...gcpOpts, dependsOn: [computeApi] },
  );

  const subnetwork = new gcp.compute.Subnetwork(
    "ag-remote-headscale-subnet",
    {
      name: "ag-remote-headscale-subnet",
      project: cfg.gcpProjectId,
      region: cfg.gcpRegion,
      network: vpc.id,
      ipCidrRange: "10.240.0.0/24",
    },
    { ...gcpOpts, dependsOn: [vpc] },
  );

  // 1c. Dedicated least-privilege Service Account (never use the overprivileged Default Compute Engine SA).
  const serviceAccount = new gcp.serviceaccount.Account(
    "ag-remote-headscale-sa",
    {
      accountId: "ag-remote-headscale-vm",
      displayName: "AntiGravity-Remote Headscale VM",
      project: cfg.gcpProjectId,
    },
    gcpOpts,
  );

  // 2. Reserve 1 regional STANDARD network tier static external IPv4.
  //    Remains £0/mo Always Free while actively attached to the running e2-micro instance.
  const staticIp = new gcp.compute.Address(
    "ag-remote-headscale-ip",
    {
      name: "ag-remote-headscale-ip",
      project: cfg.gcpProjectId,
      region: cfg.gcpRegion,
      addressType: "EXTERNAL",
      networkTier: "STANDARD",
      description:
        "Pinned STANDARD-tier external IPv4 for AntiGravity-Remote Headscale + embedded DERP",
    },
    { ...gcpOpts, dependsOn: [computeApi] },
  );

  // 3. Dedicated least-privilege VPC firewall rules scoped to network tag `ag-remote-headscale`.
  const httpHttpsFirewall = new gcp.compute.Firewall(
    "ag-remote-headscale-http-https",
    {
      name: "ag-remote-headscale-http-https",
      project: cfg.gcpProjectId,
      network: vpc.id,
      direction: "INGRESS",
      description: "Allow Caddy ACME HTTP-01 (80) and Headscale HTTPS + embedded DERP (443)",
      allows: [
        {
          protocol: "tcp",
          ports: ["80", "443"],
        },
      ],
      sourceRanges: ["0.0.0.0/0"],
      targetTags: [HEADSCALE_NETWORK_TAG],
    },
    { ...gcpOpts, dependsOn: [vpc] },
  );

  const derpStunFirewall = new gcp.compute.Firewall(
    "ag-remote-headscale-derp-stun",
    {
      name: "ag-remote-headscale-derp-stun",
      project: cfg.gcpProjectId,
      network: vpc.id,
      direction: "INGRESS",
      description: "Allow Headscale embedded DERP STUN (UDP 3478)",
      allows: [
        {
          protocol: "udp",
          ports: ["3478"],
        },
      ],
      sourceRanges: ["0.0.0.0/0"],
      targetTags: [HEADSCALE_NETWORK_TAG],
    },
    { ...gcpOpts, dependsOn: [vpc] },
  );

  const sshIapFirewall = new gcp.compute.Firewall(
    "ag-remote-headscale-ssh-iap",
    {
      name: "ag-remote-headscale-ssh-iap",
      project: cfg.gcpProjectId,
      network: vpc.id,
      direction: "INGRESS",
      priority: 1000,
      description: "Allow SSH (TCP 22) strictly from GCP Identity-Aware Proxy (zero public SSH)",
      allows: [
        {
          protocol: "tcp",
          ports: ["22"],
        },
      ],
      sourceRanges: [GCP_IAP_SSH_CIDR],
      targetTags: [HEADSCALE_NETWORK_TAG],
    },
    { ...gcpOpts, dependsOn: [vpc] },
  );

  const denyPublicSshFirewall = new gcp.compute.Firewall(
    "ag-remote-headscale-deny-public-ssh",
    {
      name: "ag-remote-headscale-deny-public-ssh",
      project: cfg.gcpProjectId,
      network: vpc.id,
      direction: "INGRESS",
      priority: 2000,
      description:
        "Deny public SSH (TCP 22 from 0.0.0.0/0) on Headscale VM",
      denies: [
        {
          protocol: "tcp",
          ports: ["22"],
        },
      ],
      sourceRanges: ["0.0.0.0/0"],
      targetTags: [HEADSCALE_NETWORK_TAG],
    },
    { ...gcpOpts, dependsOn: [vpc] },
  );

  // 4. Derive automatic sslip.io FQDN and optional Cloudflare DNS-only A record.
  const sslipHostname = staticIp.address.apply((ip) => buildSslipHostname(ip));
  const sslipUrl = sslipHostname.apply((host) => `https://${host}`);

  let dnsRecord: cloudflare.DnsRecord | undefined;
  let customUrl: pulumi.Output<string> | undefined;

  if (cfg.customHeadscaleDomain && cfg.cloudflareZoneId) {
    dnsRecord = new cloudflare.DnsRecord(
      "ag-remote-headscale-dns",
      {
        zoneId: cfg.cloudflareZoneId,
        name: cfg.customHeadscaleDomain,
        type: "A",
        content: staticIp.address,
        // CRITICAL: Must be DNS-only (proxied: false) so Headscale HTTPS/Noise, Caddy ACME,
        // and embedded DERP UDP 3478 STUN resolve directly to the GCP VM static IPv4.
        proxied: false,
        ttl: 300,
        comment:
          "Managed by Pulumi antigravity-remote-infra (DNS-only A record for Headscale + DERP)",
      },
      { provider: cloudflareProvider },
    );
    customUrl = pulumi.output(`https://${cfg.customHeadscaleDomain}`);
  }

  const primaryHostname = cfg.customHeadscaleDomain
    ? pulumi.output(cfg.customHeadscaleDomain)
    : sslipHostname;
  const headscaleUrl = primaryHostname.apply((host) => `https://${host}`);

  // 5. Render config bundle (NO plaintext secrets in metadata!) and store googleClientSecret in GCP Secret Manager.
  const instanceDependencies: pulumi.Resource[] = [
    computeApi,
    vpc,
    subnetwork,
    serviceAccount,
    httpHttpsFirewall,
    derpStunFirewall,
    sshIapFirewall,
    denyPublicSshFirewall,
  ];

  let oidcSecretResourceName: pulumi.Output<string> = pulumi.output("");
  if (cfg.enableOidc && cfg.googleClientSecret) {
    const secretManagerApi = new gcp.projects.Service(
      "ag-remote-secretmanager-api",
      {
        project: cfg.gcpProjectId,
        service: "secretmanager.googleapis.com",
        disableOnDestroy: false,
        disableDependentServices: false,
      },
      gcpOpts,
    );
    const oidcSecret = new gcp.secretmanager.Secret(
      "ag-remote-headscale-oidc-secret",
      {
        project: cfg.gcpProjectId,
        secretId: "ag-remote-headscale-oidc-client-secret",
        replication: { auto: {} },
      },
      { ...gcpOpts, dependsOn: [secretManagerApi] },
    );
    const oidcSecretVersion = new gcp.secretmanager.SecretVersion(
      "ag-remote-headscale-oidc-secret-v1",
      {
        secret: oidcSecret.id,
        secretData: cfg.googleClientSecret,
      },
      { ...gcpOpts, dependsOn: [oidcSecret] },
    );
    const oidcSecretIam = new gcp.secretmanager.SecretIamMember(
      "ag-remote-headscale-oidc-secret-accessor",
      {
        project: cfg.gcpProjectId,
        secretId: oidcSecret.secretId,
        role: "roles/secretmanager.secretAccessor",
        member: serviceAccount.member,
      },
      { ...gcpOpts, dependsOn: [oidcSecret, serviceAccount] },
    );
    oidcSecretResourceName = pulumi.interpolate`projects/${cfg.gcpProjectId}/secrets/${oidcSecret.secretId}/versions/latest`;
    instanceDependencies.push(secretManagerApi, oidcSecret, oidcSecretVersion, oidcSecretIam);
  }

  const configBundle = pulumi
    .all([
      staticIp.address,
      sslipHostname,
      primaryHostname,
      cfg.googleClientSecret ?? pulumi.output(undefined),
    ])
    .apply(([ip, sslipHost, primaryHost, googleClientSecret]) =>
      buildHeadscaleConfigBundle(
        {
          primaryHostname: primaryHost,
          staticIpv4: ip,
          magicDnsBaseDomain: cfg.headscaleMagicDnsBaseDomain,
          enableOidc: cfg.enableOidc,
          googleClientId: cfg.googleClientId,
          ...(googleClientSecret
            ? {
                googleClientSecretDigest: crypto
                  .createHash("sha256")
                  .update(googleClientSecret, "utf8")
                  .digest("hex"),
              }
            : {}),
          allowedEmails: cfg.allowedEmails,
          allowedDomains: cfg.allowedDomains,
        },
        {
          sslipHostname: sslipHost,
          customHeadscaleDomain: cfg.customHeadscaleDomain,
          acmeEmail: cfg.acmeEmail,
        },
      ),
    );

  const startupScript = renderHeadscaleBootstrapScript(cfg.headscaleVersion);

  // 6. Provision GCP Always Free e2-micro VM (Debian 12, pd-standard 20 GB, STANDARD network tier).
  //    Uses mutable `metadata["startup-script"]` + `ag-headscale-bundle-b64` instead of ForceNew
  //    `metadataStartupScript` so Phase 2 OIDC updates apply in-place without destroying db.sqlite.
  if (dnsRecord) {
    instanceDependencies.push(dnsRecord);
  }

  const instance = new gcp.compute.Instance(
    "ag-remote-headscale-vm",
    {
      name: "ag-remote-headscale",
      project: cfg.gcpProjectId,
      zone: cfg.gcpZone,
      machineType: cfg.gcpMachineType,
      tags: [HEADSCALE_NETWORK_TAG],
      allowStoppingForUpdate: true,
      serviceAccount: {
        email: serviceAccount.email,
        scopes: cfg.enableOidc ? ["https://www.googleapis.com/auth/cloud-platform"] : [],
      },
      bootDisk: {
        autoDelete: true,
        initializeParams: {
          image: "debian-cloud/debian-12",
          type: cfg.gcpDiskType,
          size: cfg.gcpDiskSizeGb,
        },
      },
      networkInterfaces: [
        {
          subnetwork: subnetwork.id,
          accessConfigs: [
            {
              natIp: staticIp.address,
              networkTier: "STANDARD",
            },
          ],
        },
      ],
      shieldedInstanceConfig: {
        enableSecureBoot: true,
        enableVtpm: true,
        enableIntegrityMonitoring: true,
      },
      metadata: {
        "block-project-ssh-keys": "true",
        "startup-script": pulumi.secret(startupScript),
        "ag-headscale-bundle-b64": configBundle.apply((b) => b.bundleBase64),
        "ag-headscale-bundle-sha": configBundle.apply((b) => b.bundleSha256),
        "ag-headscale-oidc-secret-name": oidcSecretResourceName,
      },
      labels: {
        app: "antigravity-remote",
        component: "headscale",
        managed_by: "pulumi",
      },
    },
    {
      ...gcpOpts,
      dependsOn: instanceDependencies,
      additionalSecretOutputs: ["metadata"],
    },
  );

  return {
    computeApi,
    vpc,
    subnetwork,
    serviceAccount,
    staticIp,
    headscaleIp: staticIp.address,
    sslipHostname,
    sslipUrl,
    customUrl,
    headscaleUrl,
    instance,
    dnsRecord,
  };
}
