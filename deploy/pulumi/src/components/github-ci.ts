import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";

export interface AgRemoteGithubCiArgs {
  readonly gcpProjectId: string;
  readonly githubRepository: string;
  readonly apiDependencies: readonly pulumi.Resource[];
}

/**
 * Declarative Keyless GitHub Actions CI/CD Component (`ag-remote:infra:GithubCi`).
 *
 * Provisions 100% keyless Workload Identity Federation (WIF) in `@pulumi/gcp`:
 * - Enables `iamcredentials.googleapis.com` and `sts.googleapis.com`
 * - Creates a dedicated Workload Identity Pool (`ag-remote-github-pool`) and OIDC provider
 *   locked strictly to `assertion.repository == '<owner>/<repo>'`
 * - Creates the `ag-remote-ci` Service Account with least-privilege roles required to push
 *   Artifact Registry digests and run `pulumi up` on `canary` & `stable`
 * - Zero long-lived GCP JSON keys or credentials ever exist.
 */
export class AgRemoteGithubCi extends pulumi.ComponentResource {
  public readonly pool: gcp.iam.WorkloadIdentityPool;
  public readonly provider: gcp.iam.WorkloadIdentityPoolProvider;
  public readonly serviceAccount: gcp.serviceaccount.Account;
  public readonly workloadIdentityProviderName: pulumi.Output<string>;
  public readonly serviceAccountEmail: pulumi.Output<string>;

  constructor(
    name: string,
    args: AgRemoteGithubCiArgs,
    opts?: pulumi.ComponentResourceOptions,
  ) {
    super("ag-remote:infra:GithubCi", name, {}, opts);

    const childOpts: pulumi.CustomResourceOptions = { parent: this };

    const iamCredsApi = new gcp.projects.Service(
      "ag-remote-iamcredentials-api",
      {
        project: args.gcpProjectId,
        service: "iamcredentials.googleapis.com",
        disableOnDestroy: false,
        disableDependentServices: false,
      },
      childOpts,
    );

    const stsApi = new gcp.projects.Service(
      "ag-remote-sts-api",
      {
        project: args.gcpProjectId,
        service: "sts.googleapis.com",
        disableOnDestroy: false,
        disableDependentServices: false,
      },
      childOpts,
    );

    const allApiDeps: pulumi.Resource[] = [...args.apiDependencies, iamCredsApi, stsApi];

    this.pool = new gcp.iam.WorkloadIdentityPool(
      "ag-remote-github-pool",
      {
        project: args.gcpProjectId,
        workloadIdentityPoolId: "ag-remote-github-pool",
        displayName: "AG-Remote GitHub Actions",
        description: "Keyless OIDC federation pool for radux-technologies/AntiGravity-Remote CI/CD",
      },
      { ...childOpts, dependsOn: allApiDeps },
    );

    this.provider = new gcp.iam.WorkloadIdentityPoolProvider(
      "ag-remote-github-oidc",
      {
        project: args.gcpProjectId,
        workloadIdentityPoolId: this.pool.workloadIdentityPoolId,
        workloadIdentityPoolProviderId: "github-oidc",
        displayName: "GitHub Actions OIDC Provider",
        description: `Restricted strictly to GitHub repository ${args.githubRepository}`,
        attributeMapping: {
          "google.subject": "assertion.sub",
          "attribute.actor": "assertion.actor",
          "attribute.repository": "assertion.repository",
          "attribute.repository_owner": "assertion.repository_owner",
        },
        attributeCondition: `assertion.repository == "${args.githubRepository}"`,
        oidc: {
          issuerUri: "https://token.actions.githubusercontent.com",
        },
      },
      { ...childOpts, dependsOn: [this.pool] },
    );

    this.serviceAccount = new gcp.serviceaccount.Account(
      "ag-remote-ci-sa",
      {
        project: args.gcpProjectId,
        accountId: "ag-remote-ci",
        displayName: "AntiGravity-Remote GitHub Actions CI/CD",
        description: "Keyless WIF deployment service account for Pulumi canary & stable rollouts",
      },
      { ...childOpts, dependsOn: allApiDeps },
    );

    new gcp.serviceaccount.IAMMember(
      "ag-remote-ci-wif-binding",
      {
        serviceAccountId: this.serviceAccount.name,
        role: "roles/iam.workloadIdentityUser",
        member: pulumi.interpolate`principalSet://iam.googleapis.com/${this.pool.name}/attribute.repository/${args.githubRepository}`,
      },
      { ...childOpts, dependsOn: [this.pool, this.provider, this.serviceAccount] },
    );

    const ciRoles = [
      ["ar-writer", "roles/artifactregistry.writer"],
      ["run-admin", "roles/run.admin"],
      ["compute-admin", "roles/compute.admin"],
      ["datastore-owner", "roles/datastore.owner"],
      ["kms-admin", "roles/cloudkms.admin"],
      ["sm-admin", "roles/secretmanager.admin"],
      ["storage-admin", "roles/storage.admin"],
      ["sa-admin", "roles/iam.serviceAccountAdmin"],
      ["sa-user", "roles/iam.serviceAccountUser"],
      ["iam-admin", "roles/resourcemanager.projectIamAdmin"],
      ["svc-usage", "roles/serviceusage.serviceUsageAdmin"],
      ["wif-admin", "roles/iam.workloadIdentityPoolAdmin"],
    ] as const;

    for (const [slug, role] of ciRoles) {
      new gcp.projects.IAMMember(
        `ag-remote-ci-role-${slug}`,
        {
          project: args.gcpProjectId,
          role,
          member: this.serviceAccount.member,
        },
        { ...childOpts, dependsOn: [this.serviceAccount] },
      );
    }

    this.workloadIdentityProviderName = this.provider.name;
    this.serviceAccountEmail = this.serviceAccount.email;

    this.registerOutputs({
      workloadIdentityProviderName: this.workloadIdentityProviderName,
      serviceAccountEmail: this.serviceAccountEmail,
    });
  }
}
