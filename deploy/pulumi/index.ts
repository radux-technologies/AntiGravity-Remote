import * as cloudflare from "@pulumi/cloudflare";
import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";
import { deployCloudflareRelay } from "./src/cloudflare-relay";
import { loadInfraConfig } from "./src/config";
import { deployGcpHeadscale } from "./src/gcp-headscale";

const cfg = loadInfraConfig();

const gcpProvider = new gcp.Provider("ag-remote-gcp-provider", {
  project: cfg.gcpProjectId,
  region: cfg.gcpRegion,
  zone: cfg.gcpZone,
});

const cloudflareProvider = new cloudflare.Provider("ag-remote-cloudflare-provider", {
  apiToken: cfg.cloudflareApiToken,
});

// Track A: Cloudflare Workers Free OIDC Broker & Hibernating E2EE Relay
const relay = deployCloudflareRelay(cfg, cloudflareProvider);

// Track B: Self-Hosted Headscale v0.25.1+ + Caddy Auto-TLS on GCP Always Free e2-micro
const headscale = deployGcpHeadscale(cfg, gcpProvider, cloudflareProvider);

// Compute exact Authorized Redirect URIs to register on the Google Cloud OAuth 2.0 Web Client.
export const oauthRedirectUris = pulumi
  .all([
    relay.workersDevUrl,
    relay.customUrl ?? pulumi.output(undefined),
    headscale.sslipUrl,
    headscale.customUrl ?? pulumi.output(undefined),
  ])
  .apply(([workersDev, relayCustom, hsSslip, hsCustom]) => {
    const uris: string[] = [`${workersDev}/v1/auth/callback`];
    if (relayCustom) {
      uris.push(`${relayCustom}/v1/auth/callback`);
    }
    uris.push(`${hsSslip}/oidc/callback`);
    if (hsCustom) {
      uris.push(`${hsCustom}/oidc/callback`);
    }
    return uris;
  });

export const customDomainFollowUpNote = pulumi
  .all([
    relay.workersDevUrl,
    relay.customUrl ?? pulumi.output(undefined),
    headscale.sslipUrl,
    headscale.customUrl ?? pulumi.output(undefined),
  ])
  .apply(([workersDev, relayCustom, hsSslip, hsCustom]) => {
    const parts: string[] = [];

    if (!cfg.enableOidc) {
      parts.push(
        "Phase 1 bootstrap active (OIDC disabled): copy all entries from `oauthRedirectUris` into your Google Cloud OAuth 2.0 Web Client, then run `pulumi config set googleClientId <id>`, `pulumi config set --secret googleClientSecret <secret>`, and `pulumi up` to activate Google OIDC in-place without recreating the Headscale VM.",
      );
    }

    if (relayCustom && hsCustom) {
      parts.push(
        `Simultaneous dual-mode active: Track A serves both ${workersDev} and ${relayCustom}; Track B serves both ${hsSslip} and ${hsCustom} (Cloudflare DNS-only A record). Confirm all 4 redirect URIs in \`oauthRedirectUris\` are registered on your Google OAuth Web Client.`,
      );
    } else {
      const missing: string[] = [];
      if (!relayCustom) missing.push('`pulumi config set customRelayDomain "relay.example.com"`');
      if (!hsCustom) missing.push('`pulumi config set customHeadscaleDomain "hs.example.com"`');
      if (!cfg.cloudflareZoneId) missing.push('`pulumi config set cloudflareZoneId "<CF_ZONE_ID>"`');
      parts.push(
        `Default zero-cost endpoints active (${workersDev} + ${hsSslip}). To enable simultaneous custom domains later with zero downtime: (1) add the new redirect URIs in Google Cloud Console first, (2) run ${missing.join(", ")}, and (3) run \`pulumi up\`.`,
      );
    }

    return parts.join(" ");
  });

// Canonical stack outputs
export const relayWorkersDevUrl = relay.workersDevUrl;
export const relayCustomUrl = relay.customUrl ?? null;
export const relayEffectiveUrl = relay.effectiveUrl;

export const headscaleIp = headscale.headscaleIp;
export const headscaleSslipUrl = headscale.sslipUrl;
export const headscaleCustomUrl = headscale.customUrl ?? null;
export const headscaleUrl = headscale.headscaleUrl;

export const gcpProjectId = cfg.gcpProjectId;
export const gcpRegion = cfg.gcpRegion;
export const gcpZone = cfg.gcpZone;
export const oidcEnabled = cfg.enableOidc;
