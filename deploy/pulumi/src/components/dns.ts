import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";

export interface AgRemoteDnsArgs {
  readonly resourceSuffix: string;
  readonly gcpProjectId: string;
  readonly gcpRegion: string;
  readonly gcpDnsZoneName: string;
  readonly brokerServiceName?: pulumi.Input<string>;
  readonly customBrokerDomain?: string;
  readonly relayExternalIp?: pulumi.Input<string>;
  readonly customRelayDomain?: string;
  readonly headscaleExternalIp?: pulumi.Input<string>;
  readonly customHeadscaleDomain?: string;
  readonly apiDependencies: readonly pulumi.Resource[];
}

function ensureTrailingDot(fqdn: string): string {
  return fqdn.endsWith(".") ? fqdn : `${fqdn}.`;
}

/**
 * Optional 100% Google Cloud DNS & Cloud Run Domain Mapping Component (`ag-remote:infra:Dns`).
 *
 * Only instantiated when `gcpDnsZoneName` + at least one custom domain are configured.
 * Zero Cloudflare DNS resources — 100% native `@pulumi/gcp`.
 */
export class AgRemoteDns extends pulumi.ComponentResource {
  public readonly brokerDomainMapping?: gcp.cloudrun.DomainMapping;
  public readonly brokerCnameRecord?: gcp.dns.RecordSet;
  public readonly relayARecord?: gcp.dns.RecordSet;
  public readonly headscaleARecord?: gcp.dns.RecordSet;

  constructor(
    name: string,
    args: AgRemoteDnsArgs,
    opts?: pulumi.ComponentResourceOptions,
  ) {
    super("ag-remote:infra:Dns", name, {}, opts);

    const sfx = args.resourceSuffix;
    const childOpts: pulumi.CustomResourceOptions = {
      parent: this,
      dependsOn: [...args.apiDependencies],
    };

    if (args.customBrokerDomain && args.brokerServiceName) {
      this.brokerDomainMapping = new gcp.cloudrun.DomainMapping(
        `ag-remote-broker-domain-mapping${sfx}`,
        {
          project: args.gcpProjectId,
          location: args.gcpRegion,
          name: args.customBrokerDomain,
          metadata: {
            namespace: args.gcpProjectId,
          },
          spec: {
            routeName: args.brokerServiceName,
          },
        },
        childOpts,
      );

      this.brokerCnameRecord = new gcp.dns.RecordSet(
        `ag-remote-broker-dns${sfx}`,
        {
          project: args.gcpProjectId,
          managedZone: args.gcpDnsZoneName,
          name: ensureTrailingDot(args.customBrokerDomain),
          type: "CNAME",
          ttl: 300,
          rrdatas: ["ghs.googlehosted.com."],
        },
        { ...childOpts, dependsOn: [...args.apiDependencies, this.brokerDomainMapping] },
      );
    }

    if (args.customRelayDomain && args.relayExternalIp) {
      this.relayARecord = new gcp.dns.RecordSet(
        `ag-remote-relay-dns${sfx}`,
        {
          project: args.gcpProjectId,
          managedZone: args.gcpDnsZoneName,
          name: ensureTrailingDot(args.customRelayDomain),
          type: "A",
          ttl: 300,
          rrdatas: [args.relayExternalIp],
        },
        childOpts,
      );
    }

    if (args.customHeadscaleDomain && args.headscaleExternalIp) {
      this.headscaleARecord = new gcp.dns.RecordSet(
        `ag-remote-headscale-dns${sfx}`,
        {
          project: args.gcpProjectId,
          managedZone: args.gcpDnsZoneName,
          name: ensureTrailingDot(args.customHeadscaleDomain),
          type: "A",
          ttl: 300,
          rrdatas: [args.headscaleExternalIp],
        },
        childOpts,
      );
    }

    this.registerOutputs({
      brokerDomain: args.customBrokerDomain ?? null,
      relayDomain: args.customRelayDomain ?? null,
      headscaleDomain: args.customHeadscaleDomain ?? null,
    });
  }
}
