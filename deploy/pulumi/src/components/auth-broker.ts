import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";
import type { InfraChannel } from "../config";

export interface AgRemoteAuthBrokerArgs {
  readonly channel: InfraChannel;
  readonly resourceSuffix: string;
  readonly gcpProjectId: string;
  readonly gcpRegion: string;
  readonly firestoreLocation: string;
  readonly firestoreDatabaseId: string;
  readonly brokerImageDigest: pulumi.Input<string>;
  readonly relayPublicOrigin: pulumi.Input<string>;
  readonly relayInternalUrl: pulumi.Input<string>;
  readonly customBrokerDomain?: string;
  readonly vpcName: pulumi.Input<string>;
  readonly subnetworkName: pulumi.Input<string>;
  readonly brokerServiceAccount: gcp.serviceaccount.Account;
  readonly relayServiceAccount: gcp.serviceaccount.Account;
  readonly enableOidc: boolean;
  readonly googleClientId?: string;
  readonly googleClientSecret?: pulumi.Output<string>;
  readonly allowedEmails: readonly string[];
  readonly allowedDomains: readonly string[];
  readonly headscaleUrl?: pulumi.Input<string>;
  readonly headscaleApiKey?: pulumi.Output<string>;
  readonly deployHeadscale?: boolean;
  readonly apiDependencies: readonly pulumi.Resource[];
}

/**
 * Track A Control Plane Component (`ag-remote:infra:AuthBroker`).
 *
 * Provisions:
 * - Firestore (Native Mode) database (`(default)`)
 *   plus native Firestore TTL policies on ephemeral collections (`oauth_sessions`, `pop_nonces`,
 *   `swarm_registry`, `swarm_boards`, `posts`, `post_idempotency`, `members`, `ws_ticket_jtis`,
 *   `hub_metrics`).
 * - Dedicated Cloud KMS KeyRing + asymmetric `EC_SIGN_ED25519` (`ASYMMETRIC_SIGN`, `SOFTWARE`)
 *   CryptoKey (`protect: true`, `deletionPolicy: "PREVENT"`).
 * - Secret Manager storage for `googleClientSecret` (never passed as plaintext env var).
 * - Cloud Run v2 Service with Direct VPC Egress (`PRIVATE_RANGES_ONLY`, $0 fixed connector fee)
 *   and public unauthenticated invoker (protected by Ed25519 `ag-pop-v1` + Google OIDC attestations).
 */
export class AgRemoteAuthBroker extends pulumi.ComponentResource {
  public readonly firestoreDatabase: gcp.firestore.Database;
  public readonly kmsKeyRing: gcp.kms.KeyRing;
  public readonly kmsCryptoKey: gcp.kms.CryptoKey;
  public readonly service: gcp.cloudrunv2.Service;
  public readonly runServiceUrl: pulumi.Output<string>;
  public readonly effectiveBrokerUrl: pulumi.Output<string>;
  public readonly headscaleApiKeySecret?: gcp.secretmanager.Secret;
  public readonly headscaleApiKeySecretId?: pulumi.Output<string>;
  public readonly headscaleApiKeySecretName?: pulumi.Output<string>;

  constructor(
    name: string,
    args: AgRemoteAuthBrokerArgs,
    opts?: pulumi.ComponentResourceOptions,
  ) {
    super("ag-remote:infra:AuthBroker", name, {}, opts);

    const sfx = args.resourceSuffix;
    const childOpts: pulumi.CustomResourceOptions = { parent: this };

    // 1. Firestore (Native Mode) database + native TTL policies
    this.firestoreDatabase = new gcp.firestore.Database(
      `ag-remote-firestore${sfx}`,
      {
        project: args.gcpProjectId,
        name: args.firestoreDatabaseId,
        locationId: args.firestoreLocation,
        type: "FIRESTORE_NATIVE",
        deleteProtectionState: "DELETE_PROTECTION_ENABLED",
        deletionPolicy: "ABANDON",
      },
      { ...childOpts, dependsOn: [...args.apiDependencies] },
    );

    const ttlCollections = [
      "oauth_sessions",
      "pop_nonces",
      "swarm_registry",
      "swarm_boards",
      "posts",
      "post_idempotency",
      "members",
      "ws_ticket_jtis",
      "hub_metrics",
    ] as const;

    const ttlFields = ttlCollections.map(
      (collection) =>
        new gcp.firestore.Field(
          `ag-remote-ttl-${collection.replace(/_/g, "-")}${sfx}`,
          {
            project: args.gcpProjectId,
            database: this.firestoreDatabase.name,
            collection,
            field: "expiresAt",
            ttlConfig: {},
            // Keep `expiresAt` indexed on `oauth_sessions` for pending-session range queries;
            // disable unused single-field indexes on pure-TTL collections to minimize write cost.
            indexConfig:
              collection === "oauth_sessions"
                ? {
                    indexes: [{ order: "ASCENDING", queryScope: "COLLECTION" }],
                  }
                : {},
          },
          { ...childOpts, dependsOn: [this.firestoreDatabase] },
        ),
    );

    // Composite indexes required by `countPendingOAuthSessions()` equality + inequality queries
    const oauthPendingIdx = new gcp.firestore.Index(
      `ag-remote-idx-oauth-pending${sfx}`,
      {
        project: args.gcpProjectId,
        database: this.firestoreDatabase.name,
        collection: "oauth_sessions",
        fields: [
          { fieldPath: "status", order: "ASCENDING" },
          { fieldPath: "expiresAt", order: "ASCENDING" },
        ],
      },
      { ...childOpts, dependsOn: [this.firestoreDatabase, ...ttlFields] },
    );

    const oauthHostPendingIdx = new gcp.firestore.Index(
      `ag-remote-idx-oauth-host-pending${sfx}`,
      {
        project: args.gcpProjectId,
        database: this.firestoreDatabase.name,
        collection: "oauth_sessions",
        fields: [
          { fieldPath: "hostId", order: "ASCENDING" },
          { fieldPath: "status", order: "ASCENDING" },
          { fieldPath: "expiresAt", order: "ASCENDING" },
        ],
      },
      { ...childOpts, dependsOn: [this.firestoreDatabase, ...ttlFields] },
    );

    // Composite indexes required by `GET /v1/metrics` owner-scoped 5-minute bucket range queries
    const hubMetricsOwnerIdx = new gcp.firestore.Index(
      `ag-remote-idx-hub-metrics-owner${sfx}`,
      {
        project: args.gcpProjectId,
        database: this.firestoreDatabase.name,
        collection: "hub_metrics",
        fields: [
          { fieldPath: "ownerScopeHash", order: "ASCENDING" },
          { fieldPath: "bucketStartMs", order: "ASCENDING" },
        ],
      },
      { ...childOpts, dependsOn: [this.firestoreDatabase, ...ttlFields] },
    );

    const hubMetricsOwnerSourceIdx = new gcp.firestore.Index(
      `ag-remote-idx-hub-metrics-owner-source${sfx}`,
      {
        project: args.gcpProjectId,
        database: this.firestoreDatabase.name,
        collection: "hub_metrics",
        fields: [
          { fieldPath: "ownerScopeHash", order: "ASCENDING" },
          { fieldPath: "sourceId", order: "ASCENDING" },
          { fieldPath: "bucketStartMs", order: "ASCENDING" },
        ],
      },
      { ...childOpts, dependsOn: [this.firestoreDatabase, ...ttlFields] },
    );

    // Grant Firestore datastore access to BOTH AuthBroker SA and COS Relay Gateway SA
    const brokerFirestoreIam = new gcp.projects.IAMMember(
      `ag-remote-broker-firestore-iam${sfx}`,
      {
        project: args.gcpProjectId,
        role: "roles/datastore.user",
        member: args.brokerServiceAccount.member,
      },
      { ...childOpts, dependsOn: [this.firestoreDatabase, args.brokerServiceAccount] },
    );

    new gcp.projects.IAMMember(
      `ag-remote-relay-firestore-iam${sfx}`,
      {
        project: args.gcpProjectId,
        role: "roles/datastore.user",
        member: args.relayServiceAccount.member,
      },
      { ...childOpts, dependsOn: [this.firestoreDatabase, args.relayServiceAccount] },
    );

    // 2. Cloud KMS KeyRing + asymmetric EC_SIGN_ED25519 CryptoKey (private keys never leave KMS)
    this.kmsKeyRing = new gcp.kms.KeyRing(
      `ag-remote-kms-ring${sfx}`,
      {
        project: args.gcpProjectId,
        location: args.gcpRegion,
        name: `ag-remote-broker-ring${sfx}`,
      },
      {
        ...childOpts,
        dependsOn: [...args.apiDependencies],
        protect: true,
      },
    );

    this.kmsCryptoKey = new gcp.kms.CryptoKey(
      `ag-remote-kms-ed25519-key${sfx}`,
      {
        name: `ag-remote-broker-ed25519${sfx}`,
        keyRing: this.kmsKeyRing.id,
        purpose: "ASYMMETRIC_SIGN",
        versionTemplate: {
          algorithm: "EC_SIGN_ED25519",
          protectionLevel: "SOFTWARE",
        },
        // GCP KMS keys cannot be permanently deleted; protect and prevent deletion on stable.
        deletionPolicy: "PREVENT",
        labels: {
          app: "antigravity-remote",
          channel: args.channel,
          managed_by: "pulumi",
        },
      },
      {
        ...childOpts,
        dependsOn: [this.kmsKeyRing],
        protect: true,
      },
    );

    // Least-privilege KMS IAM: AuthBroker SA may sign & read public keys on THIS CryptoKey only
    const kmsSignerIam = new gcp.kms.CryptoKeyIAMMember(
      `ag-remote-broker-kms-signer${sfx}`,
      {
        cryptoKeyId: this.kmsCryptoKey.id,
        role: "roles/cloudkms.signerVerifier",
        member: args.brokerServiceAccount.member,
      },
      { ...childOpts, dependsOn: [this.kmsCryptoKey, args.brokerServiceAccount] },
    );

    const kmsViewerIam = new gcp.kms.CryptoKeyIAMMember(
      `ag-remote-broker-kms-viewer${sfx}`,
      {
        cryptoKeyId: this.kmsCryptoKey.id,
        role: "roles/cloudkms.viewer",
        member: args.brokerServiceAccount.member,
      },
      { ...childOpts, dependsOn: [this.kmsCryptoKey, args.brokerServiceAccount] },
    );

    // 3. Optional Secret Manager secret for Google OAuth Client Secret (Phase 2 OIDC activation)
    const serviceDeps: pulumi.Resource[] = [
      ...args.apiDependencies,
      this.firestoreDatabase,
      ...ttlFields,
      oauthPendingIdx,
      oauthHostPendingIdx,
      hubMetricsOwnerIdx,
      hubMetricsOwnerSourceIdx,
      brokerFirestoreIam,
      kmsSignerIam,
      kmsViewerIam,
    ];

    const containerEnvs: gcp.types.input.cloudrunv2.ServiceTemplateContainerEnv[] = [
      { name: "CHANNEL", value: args.channel },
      { name: "GCP_PROJECT", value: args.gcpProjectId },
      { name: "FIRESTORE_DATABASE_ID", value: this.firestoreDatabase.name },
      { name: "KMS_CRYPTO_KEY_NAME", value: this.kmsCryptoKey.id },
      { name: "RELAY_PUBLIC_ORIGIN", value: args.relayPublicOrigin },
      { name: "RELAY_INTERNAL_URL", value: args.relayInternalUrl },
      { name: "ALLOWED_EMAILS", value: args.allowedEmails.join(",") },
      { name: "ALLOWED_DOMAINS", value: args.allowedDomains.join(",") },
    ];

    if (args.customBrokerDomain) {
      containerEnvs.push({
        name: "BROKER_PUBLIC_ORIGIN",
        value: `https://${args.customBrokerDomain}`,
      });
    }

    if (args.headscaleUrl) {
      containerEnvs.push({
        name: "HEADSCALE_URL",
        value: args.headscaleUrl,
      });
    }

    if (args.enableOidc && args.googleClientId && args.googleClientSecret) {
      const oauthSecret = new gcp.secretmanager.Secret(
        `ag-remote-broker-oauth-secret${sfx}`,
        {
          project: args.gcpProjectId,
          secretId: `ag-remote-broker-google-client-secret${sfx}`,
          replication: { auto: {} },
        },
        { ...childOpts, dependsOn: [...args.apiDependencies] },
      );

      const oauthSecretVersion = new gcp.secretmanager.SecretVersion(
        `ag-remote-broker-oauth-secret-v1${sfx}`,
        {
          secret: oauthSecret.id,
          secretData: args.googleClientSecret,
        },
        { ...childOpts, dependsOn: [oauthSecret] },
      );

      const oauthSecretIam = new gcp.secretmanager.SecretIamMember(
        `ag-remote-broker-oauth-secret-accessor${sfx}`,
        {
          project: args.gcpProjectId,
          secretId: oauthSecret.secretId,
          role: "roles/secretmanager.secretAccessor",
          member: args.brokerServiceAccount.member,
        },
        { ...childOpts, dependsOn: [oauthSecret, args.brokerServiceAccount] },
      );

      serviceDeps.push(oauthSecret, oauthSecretVersion, oauthSecretIam);
      containerEnvs.push(
        { name: "GOOGLE_CLIENT_ID", value: args.googleClientId },
        {
          name: "GOOGLE_CLIENT_SECRET",
          valueSource: {
            secretKeyRef: {
              secret: oauthSecret.secretId,
              version: "latest",
            },
          },
        },
      );
    }

    // Secret Manager secret for Headscale Admin API proxy (`/v1/headscale/*`):
    // created unconditionally whenever deployHeadscale is active so the Headscale VM can
    // mint and rotate versions without recreating Cloud Run or putting keys in Pulumi state.
    const shouldProvisionHeadscaleSecret =
      args.deployHeadscale ?? (Boolean(args.headscaleUrl) || Boolean(args.headscaleApiKey));
    if (shouldProvisionHeadscaleSecret) {
      const hsApiKeySecret = new gcp.secretmanager.Secret(
        `ag-remote-broker-headscale-api-key${sfx}`,
        {
          project: args.gcpProjectId,
          secretId: `ag-remote-broker-headscale-api-key${sfx}`,
          replication: { auto: {} },
        },
        { ...childOpts, dependsOn: [...args.apiDependencies] },
      );

      const hsApiKeySecretIam = new gcp.secretmanager.SecretIamMember(
        `ag-remote-broker-headscale-api-key-accessor${sfx}`,
        {
          project: args.gcpProjectId,
          secretId: hsApiKeySecret.secretId,
          role: "roles/secretmanager.secretAccessor",
          member: args.brokerServiceAccount.member,
        },
        { ...childOpts, dependsOn: [hsApiKeySecret, args.brokerServiceAccount] },
      );

      serviceDeps.push(hsApiKeySecret, hsApiKeySecretIam);
      this.headscaleApiKeySecret = hsApiKeySecret;
      this.headscaleApiKeySecretId = hsApiKeySecret.secretId;
      this.headscaleApiKeySecretName = pulumi.interpolate`projects/${args.gcpProjectId}/secrets/${hsApiKeySecret.secretId}`;

      // Plain env var (not secretKeyRef) avoids failing Cloud Run deploys before version 1 is minted
      // and enables zero-redeploy rotation via runtime Secret Manager lookups in AuthBroker.
      containerEnvs.push({
        name: "HEADSCALE_API_KEY_SECRET_NAME",
        value: pulumi.interpolate`projects/${args.gcpProjectId}/secrets/${hsApiKeySecret.secretId}/versions/latest`,
      });

      if (args.headscaleApiKey) {
        const hsApiKeySecretVersion = new gcp.secretmanager.SecretVersion(
          `ag-remote-broker-headscale-api-key-v1${sfx}`,
          {
            secret: hsApiKeySecret.id,
            secretData: args.headscaleApiKey,
          },
          { ...childOpts, dependsOn: [hsApiKeySecret] },
        );
        serviceDeps.push(hsApiKeySecretVersion);
        containerEnvs.push({
          name: "HEADSCALE_API_KEY",
          valueSource: {
            secretKeyRef: {
              secret: hsApiKeySecret.secretId,
              version: "latest",
            },
          },
        });
      }
    }

    // 4. Cloud Run v2 Service with Direct VPC Egress (PRIVATE_RANGES_ONLY -> $0 fixed connector fee)
    this.service = new gcp.cloudrunv2.Service(
      `ag-remote-broker-service${sfx}`,
      {
        project: args.gcpProjectId,
        name: `ag-remote-broker${sfx}`,
        location: args.gcpRegion,
        ingress: "INGRESS_TRAFFIC_ALL",
        deletionProtection: true,
        labels: {
          app: "antigravity-remote",
          component: "auth-broker",
          channel: args.channel,
          managed_by: "pulumi",
        },
        template: {
          serviceAccount: args.brokerServiceAccount.email,
          scaling: {
            minInstanceCount: 0,
            maxInstanceCount: 5,
          },
          maxInstanceRequestConcurrency: 80,
          timeout: "30s",
          vpcAccess: {
            egress: "PRIVATE_RANGES_ONLY",
            networkInterfaces: [
              {
                network: args.vpcName,
                subnetwork: args.subnetworkName,
              },
            ],
          },
          containers: [
            {
              image: args.brokerImageDigest,
              ports: { containerPort: 8080 },
              envs: containerEnvs,
              resources: {
                limits: {
                  cpu: "1",
                  memory: "512Mi",
                },
                cpuIdle: true,
                startupCpuBoost: true,
              },
              startupProbe: {
                httpGet: { path: "/health", port: 8080 },
                initialDelaySeconds: 2,
                periodSeconds: 5,
                timeoutSeconds: 3,
                failureThreshold: 6,
              },
              livenessProbe: {
                httpGet: { path: "/health", port: 8080 },
                periodSeconds: 30,
                timeoutSeconds: 3,
                failureThreshold: 3,
              },
            },
          ],
        },
      },
      { ...childOpts, dependsOn: serviceDeps },
    );

    // Public HTTP ingress (every API route enforces Ed25519 ag-pop-v1 / Google OIDC attestation)
    new gcp.cloudrunv2.ServiceIamMember(
      `ag-remote-broker-public-invoker${sfx}`,
      {
        project: args.gcpProjectId,
        location: args.gcpRegion,
        name: this.service.name,
        role: "roles/run.invoker",
        member: "allUsers",
      },
      { ...childOpts, dependsOn: [this.service] },
    );

    this.runServiceUrl = this.service.uri;
    this.effectiveBrokerUrl = args.customBrokerDomain
      ? pulumi.output(`https://${args.customBrokerDomain}`)
      : this.service.uri;

    this.registerOutputs({
      firestoreDatabaseName: this.firestoreDatabase.name,
      kmsKeyName: this.kmsCryptoKey.id,
      runServiceUrl: this.runServiceUrl,
      effectiveBrokerUrl: this.effectiveBrokerUrl,
      headscaleApiKeySecretName: this.headscaleApiKeySecretName,
    });
  }
}
