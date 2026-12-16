import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";
import type { InfraChannel } from "../config";

export interface AgRemoteFoundationArgs {
  readonly channel: InfraChannel;
  readonly resourceSuffix: string;
  readonly gcpProjectId: string;
  readonly gcpRegion: string;
  readonly shareNetworkWithStable: boolean;
  readonly sharedVpcName: string;
  readonly sharedSubnetName: string;
  readonly sharedSubnetCidr: string;
  readonly artifactRepoId: string;
  readonly relayInternalIp: string;
  readonly enableCloudDnsApi: boolean;
}

/**
 * Shared GCP Foundation Component (`ag-remote:infra:Foundation`).
 *
 * Provisions or attaches:
 * - Required GCP APIs (`compute`, `run`, `firestore`, `cloudkms`, `secretmanager`, `artifactregistry`, optional `dns`)
 * - Dedicated VPC (`ag-remote-headscale-vpc`) & Subnetwork (`ag-remote-headscale-subnet`, `10.240.0.0/24`)
 *   - On `stable`: preserves live resources in-place via `aliases: [{ parent: pulumi.rootStackResource }]`.
 *   - On `canary`: looks up `stable`'s existing VPC/subnet cleanly via `getNetworkOutput` / `getSubnetworkOutput`.
 * - Shared Artifact Registry Docker repository (`ag-remote-images`) on `stable` (referenced by `canary`).
 * - Least-privilege Service Accounts for Cloud Run `AuthBroker` and COS `RelayGateway`.
 * - Reserved static external IPv4 (`STANDARD` tier) + static internal VPC IPv4 for the COS `RelayGateway`
 *   (allocated here so `AuthBroker` knows `RELAY_PUBLIC_ORIGIN` and `RELAY_INTERNAL_URL` with zero circular deps).
 */
export class AgRemoteFoundation extends pulumi.ComponentResource {
  public readonly apis: readonly gcp.projects.Service[];
  public readonly vpcId: pulumi.Output<string>;
  public readonly vpcName: pulumi.Output<string>;
  public readonly subnetworkId: pulumi.Output<string>;
  public readonly subnetworkName: pulumi.Output<string>;
  public readonly subnetworkCidr: pulumi.Output<string>;
  public readonly artifactRegistryUrl: pulumi.Output<string>;
  public readonly brokerServiceAccount: gcp.serviceaccount.Account;
  public readonly relayServiceAccount: gcp.serviceaccount.Account;
  public readonly relayExternalIp: gcp.compute.Address;
  public readonly relayInternalIp: gcp.compute.Address;

  constructor(
    name: string,
    args: AgRemoteFoundationArgs,
    opts?: pulumi.ComponentResourceOptions,
  ) {
    super("ag-remote:infra:Foundation", name, {}, opts);

    const isStable = args.channel === "stable";
    const sfx = args.resourceSuffix;
    const childOpts: pulumi.CustomResourceOptions = { parent: this };

    // 1. Enable required GCP APIs idempotently (never disable on destroy).
    const computeApi = new gcp.projects.Service(
      "ag-remote-compute-api",
      {
        project: args.gcpProjectId,
        service: "compute.googleapis.com",
        disableOnDestroy: false,
        disableDependentServices: false,
      },
      {
        ...childOpts,
        ...(isStable ? { aliases: [{ parent: pulumi.rootStackResource }] } : {}),
      },
    );

    const secretManagerApi = new gcp.projects.Service(
      "ag-remote-secretmanager-api",
      {
        project: args.gcpProjectId,
        service: "secretmanager.googleapis.com",
        disableOnDestroy: false,
        disableDependentServices: false,
      },
      {
        ...childOpts,
        ...(isStable ? { aliases: [{ parent: pulumi.rootStackResource }] } : {}),
      },
    );

    const extraServices = [
      ["ag-remote-run-api", "run.googleapis.com"],
      ["ag-remote-firestore-api", "firestore.googleapis.com"],
      ["ag-remote-kms-api", "cloudkms.googleapis.com"],
      ["ag-remote-ar-api", "artifactregistry.googleapis.com"],
      ["ag-remote-iam-api", "iam.googleapis.com"],
      ["ag-remote-storage-api", "storage.googleapis.com"],
      ...(args.enableCloudDnsApi ? [["ag-remote-dns-api", "dns.googleapis.com"]] : []),
    ] as const;

    const extraApis = extraServices.map(
      ([logicalName, service]) =>
        new gcp.projects.Service(
          `${logicalName}${sfx}`,
          {
            project: args.gcpProjectId,
            service,
            disableOnDestroy: false,
            disableDependentServices: false,
          },
          childOpts,
        ),
    );

    this.apis = [computeApi, secretManagerApi, ...extraApis];

    // 2. VPC & Subnetwork: create on stable (with root aliases preserving live Headscale VPC), lookup on canary.
    if (args.shareNetworkWithStable && !isStable) {
      const existingVpc = gcp.compute.getNetworkOutput(
        { name: args.sharedVpcName, project: args.gcpProjectId },
        { parent: this },
      );
      const existingSubnet = gcp.compute.getSubnetworkOutput(
        { name: args.sharedSubnetName, region: args.gcpRegion, project: args.gcpProjectId },
        { parent: this },
      );
      this.vpcId = existingVpc.id;
      this.vpcName = existingVpc.name;
      this.subnetworkId = existingSubnet.id;
      this.subnetworkName = existingSubnet.apply((s) => s.name ?? args.sharedSubnetName);
      this.subnetworkCidr = existingSubnet.apply((s) => s.ipCidrRange ?? args.sharedSubnetCidr);
    } else {
      const vpc = new gcp.compute.Network(
        isStable ? "ag-remote-headscale-vpc" : `ag-remote-vpc${sfx}`,
        {
          name: isStable ? args.sharedVpcName : `ag-remote-vpc${sfx}`,
          project: args.gcpProjectId,
          autoCreateSubnetworks: false,
          description: "Isolated VPC network for AntiGravity-Remote (Cloud Run Direct VPC, Relay, Headscale)",
        },
        {
          ...childOpts,
          dependsOn: [computeApi],
          ...(isStable ? { aliases: [{ parent: pulumi.rootStackResource }], ignoreChanges: ["description"] } : {}),
        },
      );

      const subnet = new gcp.compute.Subnetwork(
        isStable ? "ag-remote-headscale-subnet" : `ag-remote-subnet${sfx}`,
        {
          name: isStable ? args.sharedSubnetName : `ag-remote-subnet${sfx}`,
          project: args.gcpProjectId,
          region: args.gcpRegion,
          network: vpc.id,
          ipCidrRange: args.sharedSubnetCidr,
          privateIpGoogleAccess: true,
        },
        {
          ...childOpts,
          dependsOn: [vpc],
          ...(isStable ? { aliases: [{ parent: pulumi.rootStackResource }] } : {}),
        },
      );

      this.vpcId = vpc.id;
      this.vpcName = vpc.name;
      this.subnetworkId = subnet.id;
      this.subnetworkName = subnet.name;
      this.subnetworkCidr = subnet.ipCidrRange.apply((c) => c ?? args.sharedSubnetCidr);
    }

    // 3. Artifact Registry Docker repository (owned by stable, shared with canary in same project).
    if (isStable) {
      const arRepo = new gcp.artifactregistry.Repository(
        "ag-remote-artifact-repo",
        {
          project: args.gcpProjectId,
          location: args.gcpRegion,
          repositoryId: args.artifactRepoId,
          format: "DOCKER",
          description: "AntiGravity-Remote AuthBroker and COS Relay Gateway container images",
          cleanupPolicies: [
            {
              id: "keep-recent-versions",
              action: "KEEP",
              mostRecentVersions: { keepCount: 20 },
            },
          ],
        },
        { ...childOpts, dependsOn: [...this.apis] },
      );
      this.artifactRegistryUrl = pulumi.interpolate`${args.gcpRegion}-docker.pkg.dev/${args.gcpProjectId}/${arRepo.repositoryId}`;
    } else {
      this.artifactRegistryUrl = pulumi.output(
        `${args.gcpRegion}-docker.pkg.dev/${args.gcpProjectId}/${args.artifactRepoId}`,
      );
    }

    // 4. Least-privilege Service Accounts for AuthBroker and RelayGateway (distinct per channel).
    this.brokerServiceAccount = new gcp.serviceaccount.Account(
      `ag-remote-broker-sa${sfx}`,
      {
        accountId: `ag-remote-broker${sfx}`,
        displayName: `AntiGravity-Remote AuthBroker (${args.channel})`,
        project: args.gcpProjectId,
      },
      { ...childOpts, dependsOn: [...this.apis] },
    );

    this.relayServiceAccount = new gcp.serviceaccount.Account(
      `ag-remote-relay-sa${sfx}`,
      {
        accountId: `ag-remote-relay${sfx}`,
        displayName: `AntiGravity-Remote COS Relay Gateway (${args.channel})`,
        project: args.gcpProjectId,
      },
      { ...childOpts, dependsOn: [...this.apis] },
    );

    // Grant Relay VM SA read-only Artifact Registry pull permission
    new gcp.projects.IAMMember(
      `ag-remote-relay-ar-reader${sfx}`,
      {
        project: args.gcpProjectId,
        role: "roles/artifactregistry.reader",
        member: this.relayServiceAccount.member,
      },
      { ...childOpts, dependsOn: [this.relayServiceAccount] },
    );

    // 5. Reserve Relay Gateway static external IPv4 (STANDARD tier = 200 GiB/mo free egress)
    //    and static internal VPC IPv4 (deterministic target for Cloud Run Direct VPC Egress).
    this.relayExternalIp = new gcp.compute.Address(
      `ag-remote-relay-ext-ip${sfx}`,
      {
        name: `ag-remote-relay-ip${sfx}`,
        project: args.gcpProjectId,
        region: args.gcpRegion,
        addressType: "EXTERNAL",
        networkTier: "STANDARD",
        description: `Pinned STANDARD-tier external IPv4 for AntiGravity-Remote COS Relay Gateway (${args.channel})`,
      },
      { ...childOpts, dependsOn: [computeApi] },
    );

    this.relayInternalIp = new gcp.compute.Address(
      `ag-remote-relay-int-ip${sfx}`,
      {
        name: `ag-remote-relay-int-ip${sfx}`,
        project: args.gcpProjectId,
        region: args.gcpRegion,
        addressType: "INTERNAL",
        subnetwork: this.subnetworkId,
        address: args.relayInternalIp,
        description: `Pinned private VPC IPv4 for Cloud Run Direct VPC -> COS Relay internal disconnect (${args.channel})`,
      },
      { ...childOpts, dependsOn: [computeApi] },
    );

    this.registerOutputs({
      vpcId: this.vpcId,
      subnetworkId: this.subnetworkId,
      artifactRegistryUrl: this.artifactRegistryUrl,
      brokerServiceAccountEmail: this.brokerServiceAccount.email,
      relayServiceAccountEmail: this.relayServiceAccount.email,
      relayExternalIp: this.relayExternalIp.address,
      relayInternalIp: this.relayInternalIp.address,
    });
  }
}
