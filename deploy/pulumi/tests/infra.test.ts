import { describe, it } from "node:test";
import assert from "node:assert/strict";
import * as pulumi from "@pulumi/pulumi";

import { AgRemoteAuthBroker } from "../src/components/auth-broker";
import { AgRemoteDns } from "../src/components/dns";
import { AgRemoteFoundation } from "../src/components/foundation";
import { AgRemoteGithubCi } from "../src/components/github-ci";
import { AgRemoteHeadscale } from "../src/components/headscale";
import { AgRemoteRelayGateway } from "../src/components/relay-gateway";
import { buildSslipHostname, loadInfraConfig } from "../src/config";
import { renderHeadscaleBootstrapScript, renderHeadscalePolicyHujson, renderLitestreamConfigYaml } from "../src/headscale-cloud-init";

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

describe("Pure-GCP v5.0.0 London (europe-west2) Pulumi ComponentResources", () => {
  it("provisions 100% @pulumi/gcp stable stack in europe-west2 (KMS Ed25519, Firestore TTL + composite indexes, Stateful MIG PerInstanceConfig, Headscale + Litestream, GitHub WIF)", async () => {
    recordedResources.length = 0;

    const foundation = new AgRemoteFoundation("foundation", {
      channel: "stable",
      resourceSuffix: "",
      gcpProjectId: "test-project",
      gcpRegion: "europe-west2",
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
      headscaleApiKeySecretName: "projects/test-project/secrets/ag-remote-broker-headscale-api-key",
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

    // 3. Firestore Native in europe-west2 + all 9 TTL fields + 4 composite indexes (oauth_sessions + hub_metrics)
    const fsDb = recordedResources.find((r) => r.type === "gcp:firestore/database:Database");
    assert.ok(fsDb);
    assert.equal(fsDb.inputs["type"], "FIRESTORE_NATIVE");
    assert.equal(fsDb.inputs["locationId"], "europe-west2");
    assert.equal(fsDb.inputs["name"], "(default)");
    const ttlFields = recordedResources.filter((r) => r.type === "gcp:firestore/field:Field");
    assert.equal(ttlFields.length, 9);
    assert.ok(ttlFields.some((f) => f.inputs["collection"] === "hub_metrics" && f.inputs["field"] === "expiresAt"));
    const fsIndexes = recordedResources.filter((r) => r.type === "gcp:firestore/index:Index");
    assert.equal(fsIndexes.length, 4);
    assert.equal(fsIndexes.filter((i) => i.inputs["collection"] === "hub_metrics").length, 2);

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

    // 8. No IAP SSH allow firewall rules; deny-public-ssh & block-project-ssh-keys remain enforced
    const firewalls = recordedResources.filter((r) => r.type === "gcp:compute/firewall:Firewall");
    assert.equal(
      firewalls.some((fw) => fw.name.includes("ssh-iap")),
      false,
      "IAP SSH allow firewall rules must not be provisioned",
    );
    assert.ok(firewalls.some((fw) => fw.name === "ag-remote-headscale-deny-public-ssh"));
    assert.ok(firewalls.some((fw) => fw.name === "ag-remote-relay-deny-public-ssh"));
    assert.equal((relayTpl.inputs["metadata"] as Record<string, unknown>)["block-project-ssh-keys"], "true");
    const hsMetadata = await toPromise(headscale.instance.metadata);
    assert.equal(hsMetadata?.["block-project-ssh-keys"], "true");
    assert.equal(
      hsMetadata?.["ag-headscale-api-key-secret-name"],
      "projects/test-project/secrets/ag-remote-broker-headscale-api-key",
    );
    const hsBundleJson = JSON.parse(
      Buffer.from(String(hsMetadata?.["ag-headscale-bundle-b64"] ?? ""), "base64").toString("utf8"),
    ) as { policyHujson: string };
    assert.ok(hsBundleJson.policyHujson.includes("tag:ag-host:8443,8444,8490"));
    assert.ok(hsBundleJson.policyHujson.includes("group:ag-operators:8443,8444,8490"));
    assert.equal(hsBundleJson.policyHujson.includes(":22"), false);

    const hsBoot = renderHeadscaleBootstrapScript("0.25.1");
    assert.ok(hsBoot.includes("/usr/local/sbin/ensure-headscale-api-key.sh"));
    assert.ok(hsBoot.includes("headscale apikeys create --expiration 365d"));
    assert.ok(hsBoot.includes("ag-headscale-apikey-rotate.timer"));
  });

  it("provisions Headscale API key Secret unconditionally when deployHeadscale=true without static headscaleApiKey or secretKeyRef", async () => {
    recordedResources.length = 0;
    const foundation = new AgRemoteFoundation("foundation-auto-hs", {
      channel: "stable",
      resourceSuffix: "",
      gcpProjectId: "test-project",
      gcpRegion: "europe-west2",
      sharedVpcName: "ag-remote-headscale-vpc",
      sharedSubnetName: "ag-remote-subnet-euw2",
      sharedSubnetCidr: "10.240.2.0/24",
      artifactRepoId: "ag-remote-images",
      relayInternalIp: "10.240.2.10",
      enableCloudDnsApi: false,
    });

    const broker = new AgRemoteAuthBroker("auth-broker-auto-hs", {
      channel: "stable",
      resourceSuffix: "",
      gcpProjectId: "test-project",
      gcpRegion: "europe-west2",
      firestoreLocation: "europe-west2",
      firestoreDatabaseId: "(default)",
      brokerImageDigest: "europe-west2-docker.pkg.dev/test-project/ag-remote-images/auth-broker@sha256:" + "d".repeat(64),
      relayPublicOrigin: "https://relay-34-120-10-20.sslip.io",
      relayInternalUrl: "http://10.240.2.10:8089",
      vpcName: foundation.vpcName,
      subnetworkName: foundation.subnetworkName,
      brokerServiceAccount: foundation.brokerServiceAccount,
      relayServiceAccount: foundation.relayServiceAccount,
      enableOidc: false,
      allowedEmails: ["ops@radux.example"],
      allowedDomains: [],
      headscaleUrl: "https://hs-34-120-10-30.sslip.io",
      deployHeadscale: true,
      apiDependencies: foundation.apis,
    });

    assert.ok(broker.headscaleApiKeySecret);
    await toPromise(broker.headscaleApiKeySecret.id);
    await toPromise(broker.service.id);

    const secretRes = recordedResources.find(
      (r) => r.type === "gcp:secretmanager/secret:Secret" && r.name === "ag-remote-broker-headscale-api-key",
    );
    assert.ok(secretRes, "Expected unconditional Secret Manager secret resource");
    assert.equal(
      recordedResources.some((r) => r.type === "gcp:secretmanager/secretVersion:SecretVersion"),
      false,
      "Must not create a placeholder SecretVersion in Pulumi when headscaleApiKey is unset",
    );

    const runSvc = recordedResources.find((r) => r.type === "gcp:cloudrunv2/service:Service");
    assert.ok(runSvc);
    const envs = ((runSvc.inputs["template"] as Record<string, unknown>)["containers"] as Array<Record<string, unknown>>)[0]!["envs"] as Array<Record<string, unknown>>;
    const secretNameEnv = envs.find((e) => e["name"] === "HEADSCALE_API_KEY_SECRET_NAME");
    assert.ok(secretNameEnv);
    assert.equal(secretNameEnv["value"], "projects/test-project/secrets/ag-remote-broker-headscale-api-key/versions/latest");
    assert.equal(envs.some((e) => e["name"] === "HEADSCALE_API_KEY"), false);
  });

  it("defaults loadInfraConfig to stable and rejects unsupported channels", () => {
    const baseConfig = {
      "antigravity-remote-infra:gcpProjectId": "test-project",
      "antigravity-remote-infra:allowedEmails": JSON.stringify(["ops@radux.example"]),
    };

    pulumi.runtime.setAllConfig(baseConfig);
    const cfg = loadInfraConfig();
    assert.equal(cfg.channel, "stable");
    assert.equal(cfg.resourceSuffix, "");
    assert.equal(cfg.deployHeadscale, true);
    assert.equal(cfg.shareNetworkWithStable, false);
    assert.equal(cfg.firestoreDatabaseId, "(default)");
    assert.equal(cfg.enableGithubWif, true);
    assert.equal(cfg.relayMachineType, "e2-small");
    assert.equal(cfg.relayInternalIp, "10.240.2.10");
    assert.equal(cfg.headscaleAllowGrpc, true);
    assert.equal(cfg.headscaleAllowMesh, true);
    assert.equal(cfg.headscaleApiKey, undefined);

    pulumi.runtime.setAllConfig({
      ...baseConfig,
      "antigravity-remote-infra:channel": "canary",
    });
    assert.throws(() => loadInfraConfig(), /Invalid channel "canary"/);
  });

  it("renders Headscale ACL without TCP 22 and permits TCP 8444/8490 gated by allowGrpc/allowMesh", () => {
    const stripComments = (hujson: string) =>
      hujson
        .split("\n")
        .filter((line) => !line.trimStart().startsWith("//"))
        .join("\n");

    const defaultRaw = renderHeadscalePolicyHujson(["ops@radux.example"]);
    assert.equal(defaultRaw.includes(":22"), false);
    assert.equal(defaultRaw.includes(",22"), false);
    const defaultPolicy = JSON.parse(stripComments(defaultRaw)) as {
      acls: Array<{ src: string[]; dst: string[] }>;
    };
    assert.deepEqual(defaultPolicy.acls[0]?.dst, [
      "tag:ag-host:8443,8444,8490",
      "group:ag-operators:8443,8444,8490",
    ]);
    assert.deepEqual(defaultPolicy.acls[1]?.dst, ["tag:ag-host:8443,8444,8490"]);

    const noGrpcRaw = renderHeadscalePolicyHujson(["ops@radux.example"], { allowGrpc: false });
    assert.equal(noGrpcRaw.includes(":22"), false);
    assert.equal(noGrpcRaw.includes(",22"), false);
    const noGrpcPolicy = JSON.parse(stripComments(noGrpcRaw)) as {
      acls: Array<{ src: string[]; dst: string[] }>;
    };
    assert.deepEqual(noGrpcPolicy.acls[0]?.dst, [
      "tag:ag-host:8443,8490",
      "group:ag-operators:8443,8490",
    ]);
    assert.deepEqual(noGrpcPolicy.acls[1]?.dst, ["tag:ag-host:8443,8490"]);

    const noMeshRaw = renderHeadscalePolicyHujson(["ops@radux.example"], { allowMesh: false });
    assert.equal(noMeshRaw.includes(":22"), false);
    assert.equal(noMeshRaw.includes(",22"), false);
    const noMeshPolicy = JSON.parse(stripComments(noMeshRaw)) as {
      acls: Array<{ src: string[]; dst: string[] }>;
    };
    assert.deepEqual(noMeshPolicy.acls[0]?.dst, [
      "tag:ag-host:8443,8444",
      "group:ag-operators:8443,8444",
    ]);
    assert.deepEqual(noMeshPolicy.acls[1]?.dst, ["tag:ag-host:8443,8444"]);

    const httpsOnlyRaw = renderHeadscalePolicyHujson(["ops@radux.example"], {
      allowGrpc: false,
      allowMesh: false,
    });
    assert.equal(httpsOnlyRaw.includes(":22"), false);
    assert.equal(httpsOnlyRaw.includes(",22"), false);
    const httpsOnlyPolicy = JSON.parse(stripComments(httpsOnlyRaw)) as {
      acls: Array<{ src: string[]; dst: string[] }>;
    };
    assert.deepEqual(httpsOnlyPolicy.acls[0]?.dst, ["tag:ag-host:8443", "group:ag-operators:8443"]);
    assert.deepEqual(httpsOnlyPolicy.acls[1]?.dst, ["tag:ag-host:8443"]);
  });

  it("wires HEADSCALE_URL and optional Secret Manager headscaleApiKey safely on AuthBroker", async () => {
    recordedResources.length = 0;
    const foundation = new AgRemoteFoundation("foundation-hs", {
      channel: "stable",
      resourceSuffix: "",
      gcpProjectId: "test-project",
      gcpRegion: "europe-west2",
      sharedVpcName: "ag-remote-headscale-vpc",
      sharedSubnetName: "ag-remote-subnet-euw2",
      sharedSubnetCidr: "10.240.2.0/24",
      artifactRepoId: "ag-remote-images",
      relayInternalIp: "10.240.2.10",
      enableCloudDnsApi: false,
    });

    const broker = new AgRemoteAuthBroker("auth-broker-hs", {
      channel: "stable",
      resourceSuffix: "",
      gcpProjectId: "test-project",
      gcpRegion: "europe-west2",
      firestoreLocation: "europe-west2",
      firestoreDatabaseId: "(default)",
      brokerImageDigest: "europe-west2-docker.pkg.dev/test-project/ag-remote-images/auth-broker@sha256:" + "c".repeat(64),
      relayPublicOrigin: "https://relay-34-120-10-20.sslip.io",
      relayInternalUrl: "http://10.240.2.10:8089",
      vpcName: foundation.vpcName,
      subnetworkName: foundation.subnetworkName,
      brokerServiceAccount: foundation.brokerServiceAccount,
      relayServiceAccount: foundation.relayServiceAccount,
      enableOidc: false,
      allowedEmails: ["ops@radux.example"],
      allowedDomains: [],
      headscaleUrl: "https://hs-34-120-10-30.sslip.io",
      headscaleApiKey: pulumi.secret("hs-super-secret-api-key-12345"),
      apiDependencies: foundation.apis,
    });

    assert.ok(broker.headscaleApiKeySecretName);
    const secretName = await toPromise(broker.headscaleApiKeySecretName);
    assert.equal(secretName, "projects/test-project/secrets/ag-remote-broker-headscale-api-key");
    await toPromise(broker.service.id);

    const runSvc = recordedResources.find((r) => r.type === "gcp:cloudrunv2/service:Service");
    assert.ok(runSvc);
    const serialized = JSON.stringify(runSvc.inputs);
    assert.equal(serialized.includes("hs-super-secret-api-key-12345"), false);
    assert.equal(serialized.includes("HEADSCALE_URL"), true);
    assert.equal(serialized.includes("HEADSCALE_API_KEY"), true);
    assert.equal(serialized.includes("https://hs-34-120-10-30.sslip.io"), true);
    assert.ok(
      recordedResources.some(
        (r) => r.type === "gcp:secretmanager/secretIamMember:SecretIamMember" && r.inputs["role"] === "roles/secretmanager.secretAccessor",
      ),
    );
  });
});
