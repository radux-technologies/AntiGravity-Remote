import * as crypto from "node:crypto";
import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";
import { buildSslipHostname, type InfraChannel } from "../config";
import {
  buildHeadscaleConfigBundle,
  renderHeadscaleBootstrapScript,
} from "../headscale-cloud-init";

export const HEADSCALE_NETWORK_TAG = "ag-remote-headscale";
export const GCP_IAP_SSH_CIDR = "35.235.240.0/20";

export interface AgRemoteHeadscaleArgs {
  readonly channel: InfraChannel;
  readonly gcpProjectId: string;
  readonly gcpRegion: string;
  readonly gcpZone: string;
  readonly gcpMachineType: string;
  readonly gcpDiskType: string;
  readonly gcpDiskSizeGb: number;
  readonly headscaleVersion: string;
  readonly headscaleMagicDnsBaseDomain: string;
  readonly enableLitestreamBackup: boolean;
  readonly vpcId: pulumi.Input<string>;
  readonly subnetworkId: pulumi.Input<string>;
  readonly enableOidc: boolean;
  readonly googleClientId?: string;
  readonly googleClientSecret?: pulumi.Output<string>;
  readonly allowedEmails: readonly string[];
  readonly allowedDomains: readonly string[];
  readonly customHeadscaleDomain?: string;
  readonly acmeEmail?: string;
  readonly apiDependencies: readonly pulumi.Resource[];
}

/**
 * Track B Component (`ag-remote:infra:Headscale`).
 *
 * Preserves the existing live Headscale v0.25.1+ VM (`e2-micro`, `STANDARD` static IP,
 * Caddy auto-TLS, embedded DERP TCP 443 + UDP 3478) in-place via root stack aliases on
 * `stable`, and hardens SQLite durability via Litestream continuous WAL replication into
 * a private, versioned Google Cloud Storage bucket.
 */
export class AgRemoteHeadscale extends pulumi.ComponentResource {
  public readonly serviceAccount: gcp.serviceaccount.Account;
  public readonly staticIp: gcp.compute.Address;
  public readonly backupBucket?: gcp.storage.Bucket;
  public readonly headscaleIp: pulumi.Output<string>;
  public readonly sslipHostname: pulumi.Output<string>;
  public readonly sslipUrl: pulumi.Output<string>;
  public readonly customUrl?: pulumi.Output<string>;
  public readonly headscaleUrl: pulumi.Output<string>;
  public readonly instance: gcp.compute.Instance;

  constructor(
    name: string,
    args: AgRemoteHeadscaleArgs,
    opts?: pulumi.ComponentResourceOptions,
  ) {
    super("ag-remote:infra:Headscale", name, {}, opts);

    const isStable = args.channel === "stable";
    const rootAliasOpt = isStable ? { aliases: [{ parent: pulumi.rootStackResource }] } : {};
    const childOpts: pulumi.CustomResourceOptions = { parent: this };

    // 1. Dedicated least-privilege Service Account (preserved in-place on stable)
    this.serviceAccount = new gcp.serviceaccount.Account(
      "ag-remote-headscale-sa",
      {
        accountId: "ag-remote-headscale-vm",
        displayName: "AntiGravity-Remote Headscale VM",
        project: args.gcpProjectId,
      },
      { ...childOpts, ...rootAliasOpt, dependsOn: [...args.apiDependencies] },
    );

    // 2. Pinned STANDARD-tier static external IPv4 (preserved in-place on stable)
    this.staticIp = new gcp.compute.Address(
      "ag-remote-headscale-ip",
      {
        name: "ag-remote-headscale-ip",
        project: args.gcpProjectId,
        region: args.gcpRegion,
        addressType: "EXTERNAL",
        networkTier: "STANDARD",
        description:
          "Pinned STANDARD-tier external IPv4 for AntiGravity-Remote Headscale + embedded DERP",
      },
      { ...childOpts, ...rootAliasOpt, dependsOn: [...args.apiDependencies] },
    );

    // 3. Dedicated least-privilege VPC firewall rules (preserved in-place on stable)
    const httpHttpsFirewall = new gcp.compute.Firewall(
      "ag-remote-headscale-http-https",
      {
        name: "ag-remote-headscale-http-https",
        project: args.gcpProjectId,
        network: args.vpcId,
        direction: "INGRESS",
        description: "Allow Caddy ACME HTTP-01 (80) and Headscale HTTPS + embedded DERP (443)",
        allows: [{ protocol: "tcp", ports: ["80", "443"] }],
        sourceRanges: ["0.0.0.0/0"],
        targetTags: [HEADSCALE_NETWORK_TAG],
      },
      { ...childOpts, ...rootAliasOpt, dependsOn: [...args.apiDependencies] },
    );

    const derpStunFirewall = new gcp.compute.Firewall(
      "ag-remote-headscale-derp-stun",
      {
        name: "ag-remote-headscale-derp-stun",
        project: args.gcpProjectId,
        network: args.vpcId,
        direction: "INGRESS",
        description: "Allow Headscale embedded DERP STUN (UDP 3478)",
        allows: [{ protocol: "udp", ports: ["3478"] }],
        sourceRanges: ["0.0.0.0/0"],
        targetTags: [HEADSCALE_NETWORK_TAG],
      },
      { ...childOpts, ...rootAliasOpt, dependsOn: [...args.apiDependencies] },
    );

    const sshIapFirewall = new gcp.compute.Firewall(
      "ag-remote-headscale-ssh-iap",
      {
        name: "ag-remote-headscale-ssh-iap",
        project: args.gcpProjectId,
        network: args.vpcId,
        direction: "INGRESS",
        priority: 1000,
        description: "Allow SSH (TCP 22) strictly from GCP Identity-Aware Proxy (zero public SSH)",
        allows: [{ protocol: "tcp", ports: ["22"] }],
        sourceRanges: [GCP_IAP_SSH_CIDR],
        targetTags: [HEADSCALE_NETWORK_TAG],
      },
      { ...childOpts, ...rootAliasOpt, dependsOn: [...args.apiDependencies] },
    );

    const denyPublicSshFirewall = new gcp.compute.Firewall(
      "ag-remote-headscale-deny-public-ssh",
      {
        name: "ag-remote-headscale-deny-public-ssh",
        project: args.gcpProjectId,
        network: args.vpcId,
        direction: "INGRESS",
        priority: 2000,
        description: "Deny public SSH (TCP 22 from 0.0.0.0/0) on Headscale VM",
        denies: [{ protocol: "tcp", ports: ["22"] }],
        sourceRanges: ["0.0.0.0/0"],
        targetTags: [HEADSCALE_NETWORK_TAG],
      },
      { ...childOpts, ...rootAliasOpt, dependsOn: [...args.apiDependencies] },
    );

    // 4. Derive automatic sslip.io FQDN and optional custom hostname
    this.headscaleIp = this.staticIp.address;
    this.sslipHostname = this.staticIp.address.apply((ip) => buildSslipHostname(ip, "hs"));
    this.sslipUrl = this.sslipHostname.apply((host) => `https://${host}`);
    if (args.customHeadscaleDomain) {
      this.customUrl = pulumi.output(`https://${args.customHeadscaleDomain}`);
    }
    const primaryHostname = args.customHeadscaleDomain
      ? pulumi.output(args.customHeadscaleDomain)
      : this.sslipHostname;
    this.headscaleUrl = primaryHostname.apply((host) => `https://${host}`);

    const instanceDependencies: pulumi.Resource[] = [
      ...args.apiDependencies,
      this.serviceAccount,
      httpHttpsFirewall,
      derpStunFirewall,
      sshIapFirewall,
      denyPublicSshFirewall,
    ];

    // 5. Private versioned GCS bucket for Litestream continuous SQLite WAL replication
    let litestreamBucketName: pulumi.Output<string | undefined> = pulumi.output(undefined);
    if (args.enableLitestreamBackup) {
      const bucket = new gcp.storage.Bucket(
        "ag-remote-headscale-backup-bucket",
        {
          project: args.gcpProjectId,
          name: `${args.gcpProjectId}-ag-headscale-backup`,
          location: args.gcpRegion.toUpperCase(),
          storageClass: "STANDARD",
          uniformBucketLevelAccess: true,
          publicAccessPrevention: "enforced",
          versioning: { enabled: true },
          lifecycleRules: [
            {
              action: { type: "Delete" },
              condition: { numNewerVersions: 14 },
            },
          ],
          labels: {
            app: "antigravity-remote",
            component: "headscale-backup",
            managed_by: "pulumi",
          },
        },
        { ...childOpts, protect: isStable },
      );

      const bucketIam = new gcp.storage.BucketIAMMember(
        "ag-remote-headscale-backup-writer",
        {
          bucket: bucket.name,
          role: "roles/storage.objectAdmin",
          member: this.serviceAccount.member,
        },
        { ...childOpts, dependsOn: [bucket, this.serviceAccount] },
      );

      this.backupBucket = bucket;
      litestreamBucketName = bucket.name;
      instanceDependencies.push(bucket, bucketIam);
    }

    // 6. Optional Google OIDC Client Secret in GCP Secret Manager (preserved in-place on stable)
    let oidcSecretResourceName: pulumi.Output<string> = pulumi.output("");
    if (args.enableOidc && args.googleClientSecret) {
      const oidcSecret = new gcp.secretmanager.Secret(
        "ag-remote-headscale-oidc-secret",
        {
          project: args.gcpProjectId,
          secretId: "ag-remote-headscale-oidc-client-secret",
          replication: { auto: {} },
        },
        { ...childOpts, ...rootAliasOpt, dependsOn: [...args.apiDependencies] },
      );
      const oidcSecretVersion = new gcp.secretmanager.SecretVersion(
        "ag-remote-headscale-oidc-secret-v1",
        {
          secret: oidcSecret.id,
          secretData: args.googleClientSecret,
        },
        { ...childOpts, ...rootAliasOpt, dependsOn: [oidcSecret] },
      );
      const oidcSecretIam = new gcp.secretmanager.SecretIamMember(
        "ag-remote-headscale-oidc-secret-accessor",
        {
          project: args.gcpProjectId,
          secretId: oidcSecret.secretId,
          role: "roles/secretmanager.secretAccessor",
          member: this.serviceAccount.member,
        },
        { ...childOpts, ...rootAliasOpt, dependsOn: [oidcSecret, this.serviceAccount] },
      );
      oidcSecretResourceName = pulumi.interpolate`projects/${args.gcpProjectId}/secrets/${oidcSecret.secretId}/versions/latest`;
      instanceDependencies.push(oidcSecret, oidcSecretVersion, oidcSecretIam);
    }

    // 7. Render mutable metadata bundle (zero plaintext secrets; zero ForceNew VM replacement!)
    const configBundle = pulumi
      .all([
        this.staticIp.address,
        this.sslipHostname,
        primaryHostname,
        args.googleClientSecret ?? pulumi.output(undefined),
        litestreamBucketName,
      ])
      .apply(([ip, sslipHost, primaryHost, googleClientSecret, bucketName]) =>
        buildHeadscaleConfigBundle(
          {
            primaryHostname: primaryHost,
            staticIpv4: ip,
            magicDnsBaseDomain: args.headscaleMagicDnsBaseDomain,
            enableOidc: args.enableOidc,
            googleClientId: args.googleClientId,
            ...(googleClientSecret
              ? {
                  googleClientSecretDigest: crypto
                    .createHash("sha256")
                    .update(googleClientSecret, "utf8")
                    .digest("hex"),
                }
              : {}),
            allowedEmails: args.allowedEmails,
            allowedDomains: args.allowedDomains,
          },
          {
            sslipHostname: sslipHost,
            customHeadscaleDomain: args.customHeadscaleDomain,
            acmeEmail: args.acmeEmail,
          },
          bucketName,
        ),
      );

    const startupScript = renderHeadscaleBootstrapScript(args.headscaleVersion);
    const needsCloudPlatformScope = args.enableOidc || args.enableLitestreamBackup;

    // 8. Live Headscale Always Free VM (preserved in-place on stable via rootStackResource alias!)
    this.instance = new gcp.compute.Instance(
      "ag-remote-headscale-vm",
      {
        name: "ag-remote-headscale",
        project: args.gcpProjectId,
        zone: args.gcpZone,
        machineType: args.gcpMachineType,
        tags: [HEADSCALE_NETWORK_TAG],
        allowStoppingForUpdate: true,
        serviceAccount: {
          email: this.serviceAccount.email,
          scopes: needsCloudPlatformScope ? ["https://www.googleapis.com/auth/cloud-platform"] : [],
        },
        bootDisk: {
          autoDelete: true,
          initializeParams: {
            image: "debian-cloud/debian-12",
            type: args.gcpDiskType,
            size: args.gcpDiskSizeGb,
          },
        },
        networkInterfaces: [
          {
            subnetwork: args.subnetworkId,
            accessConfigs: [
              {
                natIp: this.staticIp.address,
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
        ...childOpts,
        ...rootAliasOpt,
        dependsOn: instanceDependencies,
        additionalSecretOutputs: ["metadata"],
      },
    );

    this.registerOutputs({
      headscaleIp: this.headscaleIp,
      sslipHostname: this.sslipHostname,
      sslipUrl: this.sslipUrl,
      headscaleUrl: this.headscaleUrl,
      backupBucketName: this.backupBucket?.name,
    });
  }
}
