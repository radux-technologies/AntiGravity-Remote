import { describe, it } from "node:test";
import assert from "node:assert/strict";
import * as pulumi from "@pulumi/pulumi";

import { AgRemoteAuthBroker } from "../src/components/auth-broker";
import { AgRemoteDns } from "../src/components/dns";
import { AgRemoteFoundation } from "../src/components/foundation";
import { AgRemoteGithubCi } from "../src/components/github-ci";
import { AgRemoteHeadscale } from "../src/components/headscale";
import { AgRemoteRelayGateway } from "../src/components/relay-gateway";
import { buildSslipHostname } from "../src/config";
import { renderLitestreamConfigYaml } from "../src/headscale-cloud-init";

interface RecordedResource {
  readonly type: string;
  readonly name: string;
  readonly inputs: Record<string, unknown>;
}

const recordedResources: RecordedResource[] = [];

pulumi.runtime.setMocks(
  {
    newResource(args: pulumi.runtime.MockResourceArgs): { id: string; state: Record<string, unknown> } {
      recordedResources.push({ type: args.type, name: args.name, inputs: args.inputs });
      const state: Record<string, unknown> = { ...args.inputs };
      if (args.type === "gcp:compute/address:Address") {
        state["address"] = args.inputs["address"] ?? (args.name.includes("relay") ? "34.120.10.20" : "34.120.10.30");
        state["selfLink"] = `https://www.googleapis.com/compute/v1/projects/test-project/regions/europe-west2/addresses/${String(args.inputs["name"] ?? args.name)}`;
      } else if (args.type === "gcp:cloudrunv2/service:Service") {
        state["uri"] = `https://${String(args.inputs["name"] ?? args.name)}-abc.europe-west2.run.app`;
      } else if (args.type === "gcp:serviceaccount/account:Account") {
        const acctId = String(args.inputs["accountId"] ?? args.name);
        state["email"] = `${acctId}@test-project.iam.gserviceaccount.com`;
        state["member"] = `serviceAccount:${acctId}@test-project.iam.gserviceaccount.com`;
        state["name"] = `projects/test-project/serviceAccounts/${acctId}@test-project.iam.gserviceaccount.com`;
      } else if (args.type === "gcp:compute/network:Network") {
        state["id"] = `projects/test-project/global/networks/${String(args.inputs["name"])}`;
      } else if (args.type === "gcp:compute/subnetwork:Subnetwork") {
        state["id"] = `projects/test-project/regions/europe-west2/subnetworks/${String(args.inputs["name"])}`;
      } else if (args.type === "gcp:compute/instanceTemplate:InstanceTemplate") {
        state["selfLink"] = `https://www.googleapis.com/compute/v1/projects/test-project/global/instanceTemplates/${args.name}`;
      } else if (args.type === "gcp:iam/workloadIdentityPool:WorkloadIdentityPool") {
        state["name"] = `projects/123456789/locations/global/workloadIdentityPools/${String(args.inputs["workloadIdentityPoolId"])}`;
      } else if (args.type === "gcp:iam/workloadIdentityPoolProvider:WorkloadIdentityPoolProvider") {
        state["name"] = `projects/123456789/locations/global/workloadIdentityPools/${String(args.inputs["workloadIdentityPoolId"])}/providers/${String(args.inputs["workloadIdentityPoolProviderId"])}`;
      }
      return { id: `${args.name}-id`, state };
    },
    call(args: pulumi.runtime.MockCallArgs): Record<string, unknown> {
      if (args.token === "gcp:compute/getNetwork:getNetwork") {
        return { id: "projects/test-project/global/networks/ag-remote-headscale-vpc", name: "ag-remote-headscale-vpc" };
      }
      if (args.token === "gcp:compute/getSubnetwork:getSubnetwork") {
        return {
          id: "projects/test-project/regions/europe-west2/subnetworks/ag-remote-subnet-euw2",
          name: "ag-remote-subnet-euw2",
          ipCidrRange: "10.240.2.0/24",
        };
      }
      return {};
    },
  },
  "antigravity-remote-infra",
  "stable",
  false,
);

function toPromise<T>(out: pulumi.Output<T>): Promise<T> {
  return new Promise((resolve) => out.apply((v) => resolve(v)));
}

describe("Pure-GCP v4.0.0 London (europe-west2) Pulumi ComponentResources", () => {
  it("provisions 100% @pulumi/gcp stable stack in europe-west2 (KMS Ed25519, Firestore TTL + composite indexes, Stateful MIG PerInstanceConfig, Headscale + Litestream, GitHub WIF)", async () => {
    recordedResources.length = 0;

    const foundation = new AgRemoteFoundation("foundation", {
      channel: "stable",
      resourceSuffix: "",
      gcpProjectId: "test-project",
      gcpRegion: "europe-west2",
      shareNetworkWithStable: false,
      sharedVpcName: "ag-remote-headscale-vpc",
      sharedSubnetName: "ag-remote-subnet-euw2",
      sharedSubnetCidr: "10.240.2.0/24",
      artifactRepoId: "ag-remote-images",
      relayInternalIp: "10.240.2.10",
      enableCloudDnsApi: true,
    });

    const relayOrigin = foundation.relayExternalIp.address.apply(
      (ip) => `https://${buildSslipHostname(ip, "relay")}`,
    );
    const relayInternalUrl = pulumi.interpolate`http://${foundation.relayInternalIp.address}:8089`;

    const broker = new AgRemoteAuthBroker("auth-broker", {
      channel: "stable",
      resourceSuffix: "",
      gcpProjectId: "test-project",
      gcpRegion: "europe-west2",
      firestoreLocation: "europe-west2",
      firestoreDatabaseId: "(default)",
      brokerImageDigest: "europe-west2-docker.pkg.dev/test-project/ag-remote-images/auth-broker@sha256:" + "a".repeat(64),
      relayPublicOrigin: relayOrigin,
      relayInternalUrl,
      vpcName: foundation.vpcName,
      subnetworkName: foundation.subnetworkName,
      brokerServiceAccount: foundation.brokerServiceAccount,
      relayServiceAccount: foundation.relayServiceAccount,
      enableOidc: true,
      googleClientId: "test-client.apps.googleusercontent.com",
      googleClientSecret: pulumi.secret("super-secret-oauth-value"),
      allowedEmails: ["ops@radux.example"],
      allowedDomains: [],
      apiDependencies: foundation.apis,
    });

    const relay = new AgRemoteRelayGateway("relay-gateway", {
      channel: "stable",
      resourceSuffix: "",
      gcpProjectId: "test-project",
      gcpRegion: "europe-west2",
      gcpZone: "europe-west2-b",
      machineType: "e2-small",
      replicas: 1,
      maxCallersPerHost: 16,
      relayImageDigest: "europe-west2-docker.pkg.dev/test-project/ag-remote-images/relay-gateway@sha256:" + "b".repeat(64),
      brokerPublicOrigin: broker.effectiveBrokerUrl,
      brokerServiceAccountEmail: foundation.brokerServiceAccount.email,
      firestoreDatabaseId: broker.firestoreDatabase.name,
      vpcId: foundation.vpcId,
      subnetworkId: foundation.subnetworkId,
      subnetworkCidr: foundation.subnetworkCidr,
      relayServiceAccount: foundation.relayServiceAccount,
      relayExternalIp: foundation.relayExternalIp,
      relayInternalIp: foundation.relayInternalIp,
      acmeEmail: "ops@radux.example",
      apiDependencies: foundation.apis,
    });

    const headscale = new AgRemoteHeadscale("headscale", {
      channel: "stable",
      gcpProjectId: "test-project",
      gcpRegion: "europe-west2",
      gcpZone: "europe-west2-b",
      gcpMachineType: "e2-micro",
      gcpDiskType: "pd-standard",
      gcpDiskSizeGb: 20,
      headscaleVersion: "0.25.1",
      headscaleMagicDnsBaseDomain: "tailnet.example.internal",
      enableLitestreamBackup: true,
      vpcId: foundation.vpcId,
      subnetworkId: foundation.subnetworkId,
      enableOidc: true,
      googleClientId: "test-client.apps.googleusercontent.com",
      googleClientSecret: pulumi.secret("super-secret-oauth-value"),
      allowedEmails: ["ops@radux.example"],
      allowedDomains: [],
      apiDependencies: foundation.apis,
    });

    const githubCi = new AgRemoteGithubCi("github-ci", {
      gcpProjectId: "test-project",
      githubRepository: "radux-technologies/AntiGravity-Remote",
      apiDependencies: foundation.apis,
    });

    const dns = new AgRemoteDns("dns", {
      resourceSuffix: "",
      gcpProjectId: "test-project",
      gcpRegion: "europe-west2",
      gcpDnsZoneName: "radux-zone",
      brokerServiceName: broker.service.name,
      customBrokerDomain: "broker.radux.example",
      relayExternalIp: foundation.relayExternalIp.address,
      customRelayDomain: "relay.radux.example",
      headscaleExternalIp: headscale.headscaleIp,
      customHeadscaleDomain: "hs.radux.example",
      apiDependencies: foundation.apis,
    });
    assert.ok(dns);

    const [brokerUrl, relayUrl, hsUrl, wifProvider, ciSaEmail] = await Promise.all([
      toPromise(broker.effectiveBrokerUrl),
      toPromise(relay.effectiveRelayUrl),
      toPromise(headscale.headscaleUrl),
      toPromise(githubCi.workloadIdentityProviderName),
      toPromise(githubCi.serviceAccountEmail),
      toPromise(relay.instanceTemplate.id),
      toPromise(relay.instanceGroupManager.id),
      toPromise(relay.perInstanceConfig!.id),
      toPromise(headscale.instance.id),
      toPromise(dns.brokerCnameRecord!.id),
      toPromise(dns.relayARecord!.id),
      toPromise(dns.headscaleARecord!.id),
    ]);
    assert.equal(brokerUrl, "https://ag-remote-broker-abc.europe-west2.run.app");
    assert.equal(relayUrl, "https://relay-34-120-10-20.sslip.io");
    assert.equal(hsUrl, "https://hs-34-120-10-30.sslip.io");
    assert.equal(
      wifProvider,
      "projects/123456789/locations/global/workloadIdentityPools/ag-remote-github-pool/providers/github-oidc",
    );
    assert.equal(ciSaEmail, "ag-remote-ci@test-project.iam.gserviceaccount.com");

    // 1. ZERO Cloudflare and ZERO @pulumi/command resources anywhere!
    for (const r of recordedResources) {
      assert.equal(r.type.startsWith("cloudflare:"), false, `Unexpected Cloudflare resource: ${r.type}`);
      assert.equal(r.type.startsWith("command:"), false, `Unexpected @pulumi/command resource: ${r.type}`);
    }

    // 2. KMS key uses EC_SIGN_ED25519 + ASYMMETRIC_SIGN + PREVENT deletion on stable in europe-west2
    const kmsKey = recordedResources.find((r) => r.type === "gcp:kms/cryptoKey:CryptoKey");
    assert.ok(kmsKey, "Expected Cloud KMS CryptoKey");
    assert.equal(kmsKey.inputs["purpose"], "ASYMMETRIC_SIGN");
    assert.equal((kmsKey.inputs["versionTemplate"] as Record<string, unknown>)["algorithm"], "EC_SIGN_ED25519");
    assert.equal(kmsKey.inputs["deletionPolicy"], "PREVENT");

    // 3. Firestore Native in europe-west2 + all 8 TTL fields + 2 oauth_sessions composite indexes
    const fsDb = recordedResources.find((r) => r.type === "gcp:firestore/database:Database");
    assert.ok(fsDb);
    assert.equal(fsDb.inputs["type"], "FIRESTORE_NATIVE");
    assert.equal(fsDb.inputs["locationId"], "europe-west2");
    assert.equal(fsDb.inputs["name"], "(default)");
    const ttlFields = recordedResources.filter((r) => r.type === "gcp:firestore/field:Field");
    assert.equal(ttlFields.length, 8);
    const fsIndexes = recordedResources.filter((r) => r.type === "gcp:firestore/index:Index");
    assert.equal(fsIndexes.length, 2);

    // 4. Cloud Run v2 uses Direct VPC Egress (PRIVATE_RANGES_ONLY) and Secret Manager ref
    const runSvc = recordedResources.find((r) => r.type === "gcp:cloudrunv2/service:Service");
    assert.ok(runSvc);
    assert.equal(runSvc.inputs["location"], "europe-west2");
    const tpl = runSvc.inputs["template"] as Record<string, unknown>;
    assert.equal((tpl["vpcAccess"] as Record<string, unknown>)["egress"], "PRIVATE_RANGES_ONLY");
    const serializedRun = JSON.stringify(runSvc.inputs);
    assert.equal(serializedRun.includes("super-secret-oauth-value"), false, "Plaintext secret must never appear in Cloud Run inputs");

    // 5. COS Relay Stateful MIG uses PerInstanceConfig (preserving external + internal static IPs)
    const relayTpl = recordedResources.find((r) => r.type === "gcp:compute/instanceTemplate:InstanceTemplate");
    assert.ok(relayTpl);
    assert.equal(relayTpl.inputs["machineType"], "e2-small");
    const relayUserData = String((relayTpl.inputs["metadata"] as Record<string, unknown>)["user-data"] ?? "");
    assert.equal(relayUserData.includes("/usr/bin/mkdir"), false, "COS uses /bin/mkdir, not /usr/bin/mkdir");
    assert.equal(relayUserData.includes("/bin/mkdir -p /var/lib/ag-remote"), true);
    assert.equal(relayUserData.includes("ag-remote-firewall.service"), true);
    assert.equal(relayUserData.includes("80 443 8080 8089"), true);
    const mig = recordedResources.find((r) => r.type === "gcp:compute/instanceGroupManager:InstanceGroupManager");
    assert.ok(mig);
    assert.equal((mig.inputs["updatePolicy"] as Record<string, unknown>)["replacementMethod"], "RECREATE");
    const pic = recordedResources.find((r) => r.type === "gcp:compute/perInstanceConfig:PerInstanceConfig");
    assert.ok(pic, "Expected PerInstanceConfig for Stateful MIG static IP preservation");
    assert.equal(pic.inputs["name"], "ag-remote-relay-1");
    const internalFw = recordedResources.find((r) => r.name === "ag-remote-relay-internal-vpc");
    assert.ok(internalFw);
    assert.deepEqual(internalFw.inputs["sourceRanges"], ["10.240.2.0/24"]);

    // 6. GitHub WIF provider strictly locked to radux-technologies/AntiGravity-Remote
    const wifProv = recordedResources.find((r) => r.type === "gcp:iam/workloadIdentityPoolProvider:WorkloadIdentityPoolProvider");
    assert.ok(wifProv);
    assert.equal(wifProv.inputs["attributeCondition"], 'assertion.repository == "radux-technologies/AntiGravity-Remote"');

    // 7. Headscale VM + Litestream GCS bucket in EUROPE-WEST2
    const hsVm = recordedResources.find((r) => r.type === "gcp:compute/instance:Instance");
    assert.ok(hsVm);
    assert.equal(hsVm.name, "ag-remote-headscale-vm");
    assert.equal(hsVm.inputs["zone"], "europe-west2-b");
    const backupBucket = recordedResources.find((r) => r.type === "gcp:storage/bucket:Bucket");
    assert.ok(backupBucket);
    assert.equal(backupBucket.inputs["location"], "EUROPE-WEST2");
    assert.equal(backupBucket.inputs["publicAccessPrevention"], "enforced");

    const lsYaml = renderLitestreamConfigYaml({ gcsBucketName: "test-project-ag-headscale-backup" });
    assert.ok(lsYaml.includes("type: gcs"));
    assert.ok(lsYaml.includes("test-project-ag-headscale-backup"));
  });

  it("isolates canary stack cleanly in europe-west2 (ag-remote-canary Firestore DB, ABANDON KMS policy, shared VPC, zero second Headscale VM)", async () => {
    recordedResources.length = 0;

    const foundation = new AgRemoteFoundation("foundation-canary", {
      channel: "canary",
      resourceSuffix: "-canary",
      gcpProjectId: "test-project",
      gcpRegion: "europe-west2",
      shareNetworkWithStable: true,
      sharedVpcName: "ag-remote-headscale-vpc",
      sharedSubnetName: "ag-remote-subnet-euw2",
      sharedSubnetCidr: "10.240.2.0/24",
      artifactRepoId: "ag-remote-images",
      relayInternalIp: "10.240.2.11",
      enableCloudDnsApi: false,
    });

    const broker = new AgRemoteAuthBroker("auth-broker-canary", {
      channel: "canary",
      resourceSuffix: "-canary",
      gcpProjectId: "test-project",
      gcpRegion: "europe-west2",
      firestoreLocation: "europe-west2",
      firestoreDatabaseId: "ag-remote-canary",
      brokerImageDigest: "europe-west2-docker.pkg.dev/test-project/ag-remote-images/auth-broker@sha256:" + "c".repeat(64),
      relayPublicOrigin: "https://relay-34-120-10-20.sslip.io",
      relayInternalUrl: "http://10.240.2.11:8089",
      vpcName: foundation.vpcName,
      subnetworkName: foundation.subnetworkName,
      brokerServiceAccount: foundation.brokerServiceAccount,
      relayServiceAccount: foundation.relayServiceAccount,
      enableOidc: false,
      allowedEmails: ["ops@radux.example"],
      allowedDomains: [],
      apiDependencies: foundation.apis,
    });

    await toPromise(broker.effectiveBrokerUrl);

    const fsDb = recordedResources.find((r) => r.type === "gcp:firestore/database:Database");
    assert.ok(fsDb);
    assert.equal(fsDb.inputs["name"], "ag-remote-canary");
    assert.equal(fsDb.inputs["locationId"], "europe-west2");
    assert.equal(fsDb.inputs["deletionPolicy"], "DELETE");

    const kmsKey = recordedResources.find((r) => r.type === "gcp:kms/cryptoKey:CryptoKey");
    assert.ok(kmsKey);
    assert.equal(kmsKey.inputs["deletionPolicy"], "ABANDON");

    assert.equal(recordedResources.some((r) => r.type === "gcp:compute/network:Network"), false);
    assert.equal(recordedResources.some((r) => r.type === "gcp:compute/instance:Instance"), false);
  });
});
