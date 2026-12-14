import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import * as cloudflare from "@pulumi/cloudflare";
import * as command from "@pulumi/command";
import * as pulumi from "@pulumi/pulumi";
import type { InfraConfig } from "./config";

export interface CloudflareRelayOutputs {
  readonly deployCommand: command.local.Command;
  readonly workersDevUrl: pulumi.Output<string>;
  readonly customUrl?: pulumi.Output<string>;
  readonly effectiveUrl: pulumi.Output<string>;
  readonly customDomainResource?: cloudflare.WorkersCustomDomain;
}

interface WranglerSyncSummary {
  readonly workerName?: string;
  readonly workersDevUrl?: string;
}

function walkFilesSorted(dir: string): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) {
    return results;
  }
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFilesSorted(fullPath));
    } else if (entry.isFile()) {
      results.push(fullPath);
    }
  }
  return results;
}

/**
 * Computes a deterministic SHA-256 fingerprint across `deploy/cf-relay-broker/src/*`,
 * `wrangler.jsonc`, `package.json`, `package-lock.json`, and `scripts/wrangler-sync.mjs`.
 */
export function computeBrokerSourceHash(brokerDir: string, syncScriptPath: string): string {
  const hash = crypto.createHash("sha256");

  const srcFiles = walkFilesSorted(path.join(brokerDir, "src"));
  const rootFiles = ["wrangler.jsonc", "package.json", "package-lock.json"]
    .map((name) => path.join(brokerDir, name))
    .filter((filePath) => fs.existsSync(filePath));

  for (const filePath of [...srcFiles, ...rootFiles, syncScriptPath]) {
    const relLabel = path.relative(brokerDir, filePath).replace(/\\/g, "/");
    hash.update(`FILE:${relLabel}\n`);
    hash.update(fs.readFileSync(filePath));
    hash.update("\n---END---\n");
  }

  return hash.digest("hex");
}

function parseWorkersDevUrlFromStdout(stdout: string, workerName: string): string {
  const lines = stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const line = lines[i];
    if (!line || !line.startsWith("{")) {
      continue;
    }
    try {
      const parsed = JSON.parse(line) as WranglerSyncSummary;
      if (typeof parsed.workersDevUrl === "string" && parsed.workersDevUrl.startsWith("https://")) {
        return parsed.workersDevUrl;
      }
    } catch {
      // Keep scanning fallback lines.
    }
  }

  const escapedName = workerName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const fallbackMatch =
    stdout.match(new RegExp(`https://${escapedName}\\.[a-z0-9-]+\\.workers\\.dev`, "i")) ??
    stdout.match(/https:\/\/[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev/i);
  if (fallbackMatch) {
    return fallbackMatch[0].toLowerCase();
  }

  throw new Error(
    `Failed to parse live workers.dev URL from wrangler-sync output for worker "${workerName}".`,
  );
}

/**
 * Track A: Provisions the Cloudflare Workers Free OIDC attestation broker & hibernating E2EE relay.
 *
 * Always keeps `*.workers.dev` live (`workers_dev: true` in `wrangler.jsonc`), and optionally
 * attaches a declarative `cloudflare.WorkersCustomDomain` so both hostnames serve simultaneously.
 */
export function deployCloudflareRelay(
  cfg: InfraConfig,
  cloudflareProvider: cloudflare.Provider,
): CloudflareRelayOutputs {
  const pulumiRootDir = path.resolve(__dirname, "..");
  const brokerDir = path.resolve(pulumiRootDir, "..", "cf-relay-broker");
  const syncScriptPath = path.resolve(pulumiRootDir, "scripts", "wrangler-sync.mjs");
  const relSyncScript = path.relative(brokerDir, syncScriptPath).replace(/\\/g, "/");

  if (!fs.existsSync(path.join(brokerDir, "wrangler.jsonc"))) {
    throw new Error(`Expected Cloudflare Worker project at "${brokerDir}" (missing wrangler.jsonc).`);
  }

  const sourceHash = computeBrokerSourceHash(brokerDir, syncScriptPath);

  const secretPayload = pulumi
    .all([
      cfg.googleClientSecret ?? pulumi.output(undefined),
      cfg.brokerSigningKeyPkcs8 ?? pulumi.output(undefined),
    ])
    .apply(([googleClientSecret, brokerSigningKeyPkcs8]) => {
      const secrets: Record<string, string> = {};
      const clearKeys: string[] = [];

      if (cfg.enableOidc && cfg.googleClientId && googleClientSecret) {
        secrets.GOOGLE_CLIENT_ID = cfg.googleClientId;
        secrets.GOOGLE_CLIENT_SECRET = googleClientSecret;
      } else {
        clearKeys.push("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET");
      }

      if (cfg.allowedEmails.length > 0) {
        secrets.ALLOWED_EMAILS = cfg.allowedEmails.join(",");
      } else {
        clearKeys.push("ALLOWED_EMAILS");
      }

      if (cfg.allowedDomains.length > 0) {
        secrets.ALLOWED_DOMAINS = cfg.allowedDomains.join(",");
      } else {
        clearKeys.push("ALLOWED_DOMAINS");
      }

      if (brokerSigningKeyPkcs8 && brokerSigningKeyPkcs8.trim().length > 0) {
        secrets.BROKER_SIGNING_KEY_PKCS8 = brokerSigningKeyPkcs8.trim();
      }

      const json = JSON.stringify({ secrets, clearKeys });
      const digest = crypto.createHash("sha256").update(json).digest("hex");
      return { json, digest };
    });

  const secretStdinJson = pulumi.secret(secretPayload.apply((p) => p.json));
  const secretsHash = pulumi.secret(secretPayload.apply((p) => p.digest));

  const deployCommand = new command.local.Command("ag-remote-cf-relay-deploy", {
    dir: brokerDir,
    // Invoke node directly (bypassing Windows `cmd /C` quote escaping) across all platforms.
    interpreter: ["node"],
    create: relSyncScript,
    update: relSyncScript,
    stdin: secretStdinJson,
    addPreviousOutputInEnv: false,
    environment: {
      CLOUDFLARE_API_TOKEN: pulumi.secret(cfg.cloudflareApiToken),
      CLOUDFLARE_ACCOUNT_ID: pulumi.secret(cfg.cloudflareAccountId),
      AG_WORKER_NAME: cfg.workerName,
      CI: "true",
    },
    triggers: [sourceHash, secretsHash, cfg.workerName, pulumi.secret(cfg.cloudflareAccountId)],
  });

  const workersDevUrl = deployCommand.stdout.apply((stdout) =>
    parseWorkersDevUrlFromStdout(stdout, cfg.workerName),
  );

  let customDomainResource: cloudflare.WorkersCustomDomain | undefined;
  let customUrl: pulumi.Output<string> | undefined;

  if (cfg.customRelayDomain && cfg.cloudflareZoneId) {
    customDomainResource = new cloudflare.WorkersCustomDomain(
      "ag-remote-cf-relay-custom-domain",
      {
        accountId: cfg.cloudflareAccountId,
        zoneId: cfg.cloudflareZoneId,
        hostname: cfg.customRelayDomain,
        service: cfg.workerName,
        enabled: true,
      },
      {
        provider: cloudflareProvider,
        dependsOn: [deployCommand],
      },
    );
    customUrl = customDomainResource.hostname.apply((host) => `https://${host}`);
  }

  const effectiveUrl = customUrl ?? workersDevUrl;

  return {
    deployCommand,
    workersDevUrl,
    customUrl,
    effectiveUrl,
    customDomainResource,
  };
}
