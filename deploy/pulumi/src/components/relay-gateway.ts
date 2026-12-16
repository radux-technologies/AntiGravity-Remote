import * as crypto from "node:crypto";
import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";
import { buildSslipHostname, type InfraChannel } from "../config";

export const GCP_IAP_SSH_CIDR = "35.235.240.0/20";
export const GCP_HEALTH_CHECK_CIDRS = ["35.191.0.0/16", "130.211.0.0/22"] as const;

export interface AgRemoteRelayGatewayArgs {
  readonly channel: InfraChannel;
  readonly resourceSuffix: string;
  readonly gcpProjectId: string;
  readonly gcpRegion: string;
  readonly gcpZone: string;
  readonly machineType: string;
  readonly replicas: number;
  readonly maxCallersPerHost: number;
  readonly relayImageDigest: pulumi.Input<string>;
  readonly brokerPublicOrigin: pulumi.Input<string>;
  readonly brokerServiceAccountEmail: pulumi.Input<string>;
  readonly firestoreDatabaseId: pulumi.Input<string>;
  readonly vpcId: pulumi.Input<string>;
  readonly subnetworkId: pulumi.Input<string>;
  readonly subnetworkCidr: pulumi.Input<string>;
  readonly relayServiceAccount: gcp.serviceaccount.Account;
  readonly relayExternalIp: gcp.compute.Address;
  readonly relayInternalIp: gcp.compute.Address;
  readonly customRelayDomain?: string;
  readonly acmeEmail?: string;
  readonly apiDependencies: readonly pulumi.Resource[];
}

function renderRelayCaddyfile(params: {
  readonly sslipHostname: string;
  readonly customRelayDomain?: string;
  readonly acmeEmail?: string;
}): string {
  const lines: string[] = [
    "# Managed by Pulumi (antigravity-remote-infra). Do not edit manually.",
  ];
  if (params.acmeEmail) {
    lines.push("{", `  email ${JSON.stringify(params.acmeEmail)}`, "}", "");
  }
  const hostnames = [params.sslipHostname];
  if (params.customRelayDomain && params.customRelayDomain !== params.sslipHostname) {
    hostnames.unshift(params.customRelayDomain);
  }
  for (const host of hostnames) {
    lines.push(
      `${host} {`,
      "  reverse_proxy 127.0.0.1:8080 {",
      "    flush_interval -1",
      "  }",
      "}",
      "",
    );
  }
  return lines.join("\n");
}

function renderCosRelayCloudInit(params: {
  readonly gcpProjectId: string;
  readonly gcpRegion: string;
  readonly channel: string;
  readonly relayImageDigest: string;
  readonly brokerPublicOrigin: string;
  readonly relayPublicOrigin: string;
  readonly relayInternalUrl: string;
  readonly brokerServiceAccountEmail: string;
  readonly firestoreDatabaseId: string;
  readonly maxCallersPerHost: number;
  readonly caddyfile: string;
}): string {
  const caddyB64 = Buffer.from(params.caddyfile, "utf8").toString("base64");
  const registryHost = `${params.gcpRegion}-docker.pkg.dev`;
  const envContent = [
    "PORT=8080",
    "INTERNAL_PORT=8089",
    `CHANNEL=${params.channel}`,
    `GCP_PROJECT=${params.gcpProjectId}`,
    `FIRESTORE_DATABASE_ID=${params.firestoreDatabaseId}`,
    `BROKER_PUBLIC_ORIGIN=${params.brokerPublicOrigin}`,
    `RELAY_PUBLIC_ORIGIN=${params.relayPublicOrigin}`,
    `RELAY_INTERNAL_AUDIENCE=${params.relayInternalUrl}`,
    `BROKER_SA_EMAIL=${params.brokerServiceAccountEmail}`,
    `MAX_CALLERS_PER_HOST=${params.maxCallersPerHost}`,
  ].join("\n");
  const envB64 = Buffer.from(`${envContent}\n`, "utf8").toString("base64");

  return [
    "#cloud-config",
    "write_files:",
    "  - path: /etc/ag-remote/Caddyfile",
    "    permissions: '0644'",
    "    owner: root",
    "    encoding: b64",
    `    content: ${caddyB64}`,
    "  - path: /etc/ag-remote/relay.env",
    "    permissions: '0600'",
    "    owner: root",
    "    encoding: b64",
    `    content: ${envB64}`,
    "  - path: /etc/systemd/system/ag-remote-firewall.service",
    "    permissions: '0644'",
    "    owner: root",
    "    content: |",
    "      [Unit]",
    "      Description=AntiGravity-Remote COS Host Firewall Rules (80, 443, 8080, 8089)",
    "      Before=ag-remote-relay.service ag-remote-caddy.service",
    "      After=network-online.target",
    "      Wants=network-online.target",
    "      [Service]",
    "      Type=oneshot",
    "      RemainAfterExit=yes",
    "      ExecStart=/bin/sh -c 'for p in 80 443 8080 8089; do /sbin/iptables -C INPUT -p tcp --dport \"$p\" -j ACCEPT 2>/dev/null || /sbin/iptables -A INPUT -p tcp --dport \"$p\" -j ACCEPT; done'",
    "      [Install]",
    "      WantedBy=multi-user.target",
    "  - path: /etc/systemd/system/ag-remote-relay.service",
    "    permissions: '0644'",
    "    owner: root",
    "    content: |",
    "      [Unit]",
    "      Description=AntiGravity-Remote E2EE HostRelay and SwarmBoard Gateway",
    "      Wants=gcr-online.target docker.service ag-remote-firewall.service",
    "      After=gcr-online.target docker.service ag-remote-firewall.service",
    "      [Service]",
    "      Environment=HOME=/var/lib/ag-remote",
    "      ExecStartPre=/bin/mkdir -p /var/lib/ag-remote /var/lib/caddy/data /var/lib/caddy/config",
    `      ExecStartPre=/usr/bin/docker-credential-gcr configure-docker --registries=${registryHost}`,
    `      ExecStartPre=/usr/bin/docker pull ${params.relayImageDigest}`,
    "      ExecStartPre=-/usr/bin/docker rm -f ag-remote-relay",
    `      ExecStart=/usr/bin/docker run --rm --name ag-remote-relay --network host --env-file /etc/ag-remote/relay.env --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m ${params.relayImageDigest}`,
    "      ExecStop=/usr/bin/docker stop ag-remote-relay",
    "      Restart=always",
    "      RestartSec=3",
    "      [Install]",
    "      WantedBy=multi-user.target",
    "  - path: /etc/systemd/system/ag-remote-caddy.service",
    "    permissions: '0644'",
    "    owner: root",
    "    content: |",
    "      [Unit]",
    "      Description=AntiGravity-Remote Relay Auto-TLS Caddy Reverse Proxy",
    "      Wants=docker.service ag-remote-firewall.service ag-remote-relay.service",
    "      After=docker.service ag-remote-firewall.service ag-remote-relay.service",
    "      [Service]",
    "      ExecStartPre=/bin/mkdir -p /var/lib/caddy/data /var/lib/caddy/config",
    "      ExecStartPre=-/usr/bin/docker rm -f ag-remote-caddy",
    "      ExecStart=/usr/bin/docker run --rm --name ag-remote-caddy --network host -v /etc/ag-remote/Caddyfile:/etc/caddy/Caddyfile:ro -v /var/lib/caddy/data:/data -v /var/lib/caddy/config:/config caddy:2-alpine",
    "      ExecStop=/usr/bin/docker stop ag-remote-caddy",
    "      Restart=always",
    "      RestartSec=3",
    "      [Install]",
    "      WantedBy=multi-user.target",
    "runcmd:",
    "  - systemctl daemon-reload",
    "  - systemctl enable --now ag-remote-firewall.service",
    "  - systemctl enable --now ag-remote-relay.service",
    "  - systemctl enable --now ag-remote-caddy.service",
    "",
  ].join("\n");
}

/**
 * Track A Data Plane Component (`ag-remote:infra:RelayGateway`).
 *
 * Provisions an auto-healed Container-Optimized OS (COS) Managed Instance Group hosting
 * both the persistent zero-DB-write `HostRelay` WebSocket multiplexer and the `SwarmBoard`
 * real-time `@mention` gateway behind Caddy Auto-TLS (`relay-<ip>.sslip.io` or custom domain).
 */
export class AgRemoteRelayGateway extends pulumi.ComponentResource {
  public readonly sslipHostname: pulumi.Output<string>;
  public readonly sslipUrl: pulumi.Output<string>;
  public readonly effectiveRelayUrl: pulumi.Output<string>;
  public readonly relayIp: pulumi.Output<string>;
  public readonly relayInternalUrl: pulumi.Output<string>;
  public readonly healthCheck: gcp.compute.HealthCheck;
  public readonly instanceTemplate: gcp.compute.InstanceTemplate;
  public readonly instanceGroupManager: gcp.compute.InstanceGroupManager;
  public readonly perInstanceConfig?: gcp.compute.PerInstanceConfig;

  constructor(
    name: string,
    args: AgRemoteRelayGatewayArgs,
    opts?: pulumi.ComponentResourceOptions,
  ) {
    super("ag-remote:infra:RelayGateway", name, {}, opts);

    const sfx = args.resourceSuffix;
    const childOpts: pulumi.CustomResourceOptions = { parent: this };
    const networkTag = `ag-remote-relay${sfx}`;

    this.relayIp = args.relayExternalIp.address;
    this.sslipHostname = args.relayExternalIp.address.apply((ip) => buildSslipHostname(ip, "relay"));
    this.sslipUrl = this.sslipHostname.apply((host) => `https://${host}`);
    this.effectiveRelayUrl = args.customRelayDomain
      ? pulumi.output(`https://${args.customRelayDomain}`)
      : this.sslipUrl;
    this.relayInternalUrl = pulumi.interpolate`http://${args.relayInternalIp.address}:8089`;

    // 1. Least-privilege VPC firewall rules scoped strictly to `ag-remote-relay{sfx}`
    const publicHttpsFw = new gcp.compute.Firewall(
      `ag-remote-relay-http-https${sfx}`,
      {
        name: `ag-remote-relay-http-https${sfx}`,
        project: args.gcpProjectId,
        network: args.vpcId,
        direction: "INGRESS",
        description: `Allow Caddy ACME HTTP-01 (80) and WSS/HTTPS Relay (443) (${args.channel})`,
        allows: [{ protocol: "tcp", ports: ["80", "443"] }],
        sourceRanges: ["0.0.0.0/0"],
        targetTags: [networkTag],
      },
      { ...childOpts, dependsOn: [...args.apiDependencies] },
    );

    const internalVpcFw = new gcp.compute.Firewall(
      `ag-remote-relay-internal-vpc${sfx}`,
      {
        name: `ag-remote-relay-internal-vpc${sfx}`,
        project: args.gcpProjectId,
        network: args.vpcId,
        direction: "INGRESS",
        description: `Allow private Cloud Run Direct VPC Egress to Relay internal disconnect :8089 (${args.channel})`,
        allows: [{ protocol: "tcp", ports: ["8089"] }],
        sourceRanges: [args.subnetworkCidr],
        targetTags: [networkTag],
      },
      { ...childOpts, dependsOn: [...args.apiDependencies] },
    );

    const healthCheckFw = new gcp.compute.Firewall(
      `ag-remote-relay-healthcheck${sfx}`,
      {
        name: `ag-remote-relay-healthcheck${sfx}`,
        project: args.gcpProjectId,
        network: args.vpcId,
        direction: "INGRESS",
        description: `Allow Google Cloud MIG auto-healer probes on TCP 8080 (${args.channel})`,
        allows: [{ protocol: "tcp", ports: ["8080"] }],
        sourceRanges: [...GCP_HEALTH_CHECK_CIDRS],
        targetTags: [networkTag],
      },
      { ...childOpts, dependsOn: [...args.apiDependencies] },
    );

    const sshIapFw = new gcp.compute.Firewall(
      `ag-remote-relay-ssh-iap${sfx}`,
      {
        name: `ag-remote-relay-ssh-iap${sfx}`,
        project: args.gcpProjectId,
        network: args.vpcId,
        direction: "INGRESS",
        priority: 1000,
        description: `Allow SSH (TCP 22) strictly from GCP IAP (${args.channel})`,
        allows: [{ protocol: "tcp", ports: ["22"] }],
        sourceRanges: [GCP_IAP_SSH_CIDR],
        targetTags: [networkTag],
      },
      { ...childOpts, dependsOn: [...args.apiDependencies] },
    );

    const denyPublicSshFw = new gcp.compute.Firewall(
      `ag-remote-relay-deny-public-ssh${sfx}`,
      {
        name: `ag-remote-relay-deny-public-ssh${sfx}`,
        project: args.gcpProjectId,
        network: args.vpcId,
        direction: "INGRESS",
        priority: 2000,
        description: `Deny public SSH (TCP 22 from 0.0.0.0/0) on Relay VM (${args.channel})`,
        denies: [{ protocol: "tcp", ports: ["22"] }],
        sourceRanges: ["0.0.0.0/0"],
        targetTags: [networkTag],
      },
      { ...childOpts, dependsOn: [...args.apiDependencies] },
    );

    // 2. MIG Auto-Healing HTTP Health Check against Relay Gateway `GET :8080/health`
    this.healthCheck = new gcp.compute.HealthCheck(
      `ag-remote-relay-hc${sfx}`,
      {
        name: `ag-remote-relay-hc${sfx}`,
        project: args.gcpProjectId,
        checkIntervalSec: 15,
        timeoutSec: 5,
        healthyThreshold: 2,
        unhealthyThreshold: 3,
        httpHealthCheck: {
          port: 8080,
          requestPath: "/health",
        },
      },
      { ...childOpts, dependsOn: [...args.apiDependencies] },
    );

    // 3. Container-Optimized OS (COS) InstanceTemplate with pinned Relay image + Caddy Auto-TLS
    const cloudInit = pulumi
      .all([
        this.sslipHostname,
        this.effectiveRelayUrl,
        this.relayInternalUrl,
        args.relayImageDigest,
        args.brokerPublicOrigin,
        args.brokerServiceAccountEmail,
        args.firestoreDatabaseId,
      ])
      .apply(([sslipHost, relayUrl, internalUrl, imageDigest, brokerOrigin, brokerSaEmail, dbId]) => {
        const caddyfile = renderRelayCaddyfile({
          sslipHostname: sslipHost,
          customRelayDomain: args.customRelayDomain,
          acmeEmail: args.acmeEmail,
        });
        return renderCosRelayCloudInit({
          gcpProjectId: args.gcpProjectId,
          gcpRegion: args.gcpRegion,
          channel: args.channel,
          relayImageDigest: imageDigest,
          brokerPublicOrigin: brokerOrigin,
          relayPublicOrigin: relayUrl,
          relayInternalUrl: internalUrl,
          brokerServiceAccountEmail: brokerSaEmail,
          firestoreDatabaseId: dbId,
          maxCallersPerHost: args.maxCallersPerHost,
          caddyfile,
        });
      });

    const configHash = cloudInit.apply((txt) =>
      crypto.createHash("sha256").update(txt, "utf8").digest("hex").slice(0, 8),
    );

    this.instanceTemplate = new gcp.compute.InstanceTemplate(
      `ag-remote-relay-tpl${sfx}`,
      {
        project: args.gcpProjectId,
        namePrefix: `ag-remote-relay${sfx}-`,
        region: args.gcpRegion,
        machineType: args.machineType,
        tags: [networkTag],
        serviceAccount: {
          email: args.relayServiceAccount.email,
          scopes: ["https://www.googleapis.com/auth/cloud-platform"],
        },
        disks: [
          {
            sourceImage: "cos-cloud/cos-stable",
            autoDelete: true,
            boot: true,
            diskType: "pd-standard",
            diskSizeGb: 15,
          },
        ],
        networkInterfaces: [
          {
            subnetwork: args.subnetworkId,
            accessConfigs: [
              {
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
          "user-data": cloudInit,
          "ag-relay-config-sha": configHash,
        },
        labels: {
          app: "antigravity-remote",
          component: "relay-gateway",
          channel: args.channel,
          managed_by: "pulumi",
        },
      },
      {
        ...childOpts,
        replaceOnChanges: ["*"],
        deleteBeforeReplace: false,
        dependsOn: [
          publicHttpsFw,
          internalVpcFw,
          healthCheckFw,
          sshIapFw,
          denyPublicSshFw,
          args.relayExternalIp,
          args.relayInternalIp,
        ],
      },
    );

    // 4. Auto-healed Stateful Managed Instance Group
    //    When `replicas === 1`, a `PerInstanceConfig` attaches and preserves BOTH static
    //    external (`STANDARD` tier) and static internal VPC IPs across auto-healing & updates.
    const useStatefulSingleInstance = args.replicas === 1;
    this.instanceGroupManager = new gcp.compute.InstanceGroupManager(
      `ag-remote-relay-mig${sfx}`,
      {
        project: args.gcpProjectId,
        name: `ag-remote-relay-mig${sfx}`,
        baseInstanceName: `ag-remote-relay${sfx}`,
        zone: args.gcpZone,
        ...(useStatefulSingleInstance ? {} : { targetSize: args.replicas }),
        versions: [
          {
            name: "primary",
            instanceTemplate: this.instanceTemplate.selfLink,
          },
        ],
        autoHealingPolicies: {
          healthCheck: this.healthCheck.id,
          initialDelaySec: 180,
        },
        updatePolicy: {
          type: "PROACTIVE",
          minimalAction: "REPLACE",
          replacementMethod: useStatefulSingleInstance ? "RECREATE" : "SUBSTITUTE",
          maxSurgeFixed: 0,
          maxUnavailableFixed: 1,
        },
      },
      {
        ...childOpts,
        dependsOn: [this.instanceTemplate, this.healthCheck],
        ...(useStatefulSingleInstance ? { ignoreChanges: ["targetSize"] } : {}),
      },
    );

    if (useStatefulSingleInstance) {
      this.perInstanceConfig = new gcp.compute.PerInstanceConfig(
        `ag-remote-relay-pic${sfx}`,
        {
          project: args.gcpProjectId,
          zone: args.gcpZone,
          instanceGroupManager: this.instanceGroupManager.name,
          name: `ag-remote-relay${sfx}-1`,
          minimalAction: "REPLACE",
          mostDisruptiveAllowedAction: "REPLACE",
          removeInstanceOnDestroy: true,
          preservedState: {
            externalIps: [
              {
                interfaceName: "nic0",
                autoDelete: "NEVER",
                ipAddress: {
                  address: args.relayExternalIp.selfLink,
                },
              },
            ],
            internalIps: [
              {
                interfaceName: "nic0",
                autoDelete: "NEVER",
                ipAddress: {
                  address: args.relayInternalIp.selfLink,
                },
              },
            ],
          },
        },
        {
          ...childOpts,
          dependsOn: [this.instanceGroupManager, args.relayExternalIp, args.relayInternalIp],
        },
      );
    }

    this.registerOutputs({
      sslipHostname: this.sslipHostname,
      sslipUrl: this.sslipUrl,
      effectiveRelayUrl: this.effectiveRelayUrl,
      relayIp: this.relayIp,
      relayInternalUrl: this.relayInternalUrl,
    });
  }
}
