import * as crypto from "node:crypto";

/**
 * Verified SHA-256 checksums for official Headscale Linux amd64 .deb releases
 * from https://github.com/juanfont/headscale/releases/download/v<ver>/checksums.txt
 */
export const HEADSCALE_DEB_SHA256: Readonly<Record<string, string>> = {
  "0.25.1": "eae66279f985a131338856193e88d0731391375961e3e75b27d1762380c594b3",
};

/**
 * Verified SHA-256 checksum for official Litestream v0.3.13 Linux amd64 .deb
 * from https://github.com/benbjohnson/litestream/releases/download/v0.3.13/litestream-v0.3.13-linux-amd64.deb
 */
export const LITESTREAM_VERSION = "0.3.13";
export const LITESTREAM_DEB_URL =
  "https://github.com/benbjohnson/litestream/releases/download/v0.3.13/litestream-v0.3.13-linux-amd64.deb";
export const LITESTREAM_DEB_SHA256 =
  "19b7d75242797e0557eb583a2477c85c51eb660c457e8a9c4a6b52ff57eb55fb";

export interface HeadscaleConfigRenderParams {
  readonly primaryHostname: string;
  readonly staticIpv4: string;
  readonly magicDnsBaseDomain: string;
  readonly enableOidc: boolean;
  readonly googleClientId?: string;
  readonly googleClientSecretDigest?: string;
  readonly allowedEmails: readonly string[];
  readonly allowedDomains: readonly string[];
  /** Permit TCP 8444 alongside 8443 for optional A2A gRPC over Tailnet (default: true). */
  readonly allowGrpc?: boolean;
  /** Permit TCP 8490 for AntiGravity-Mesh Mode B peer mesh over Tailnet (default: true). */
  readonly allowMesh?: boolean;
}

export interface CaddyfileRenderParams {
  readonly sslipHostname: string;
  readonly customHeadscaleDomain?: string;
  readonly acmeEmail?: string;
}

export interface HeadscaleConfigBundle {
  readonly bundleBase64: string;
  readonly bundleSha256: string;
}

export interface LitestreamConfigRenderParams {
  readonly gcsBucketName: string;
  readonly dbPath?: string;
  readonly objectPath?: string;
}

/**
 * Renders `/etc/litestream.yml` for continuous SQLite WAL replication of Headscale's
 * `/var/lib/headscale/db.sqlite` into a private, versioned GCS bucket.
 */
export function renderLitestreamConfigYaml(params: LitestreamConfigRenderParams): string {
  const dbPath = params.dbPath ?? "/var/lib/headscale/db.sqlite";
  const objectPath = params.objectPath ?? "headscale/db.sqlite";
  return [
    "# Managed by Pulumi (antigravity-remote-infra). Do not edit manually.",
    "dbs:",
    `  - path: ${JSON.stringify(dbPath)}`,
    "    replicas:",
    "      - type: gcs",
    `        bucket: ${JSON.stringify(params.gcsBucketName)}`,
    `        path: ${JSON.stringify(objectPath)}`,
    "        sync-interval: 10s",
    "        retention: 168h",
    "        snapshot-interval: 24h",
    "",
  ].join("\n");
}

function yamlString(value: string): string {
  return JSON.stringify(value);
}

function renderYamlStringList(items: readonly string[], indent: string): string {
  if (items.length === 0) {
    return " []";
  }
  return `\n${items.map((item) => `${indent}- ${yamlString(item)}`).join("\n")}`;
}

/**
 * Renders `/etc/headscale/config.yaml` for Headscale v0.25.1+, aligned with
 * `deploy/headscale/config.yaml.example`.
 *
 * Two-phase bootstrap behavior:
 * - When `enableOidc` is false (Phase 1), the `oidc:` block is omitted so Headscale
 *   boots cleanly behind Caddy HTTPS before the Google OAuth Web Client exists.
 * - When `enableOidc` is true (Phase 2), the Google OIDC block is rendered with
 *   non-sensitive `openid`, `profile`, `email` scopes, PKCE S256, and allowlists.
 */
export function renderHeadscaleConfigYaml(params: HeadscaleConfigRenderParams): string {
  const lines: string[] = [
    "# Managed by Pulumi (antigravity-remote-infra). Do not edit manually.",
    "# Aligned with deploy/headscale/config.yaml.example for Headscale v0.25.1+.",
    "",
    `server_url: ${yamlString(`https://${params.primaryHostname}`)}`,
    "listen_addr: 127.0.0.1:8080",
    "metrics_listen_addr: 127.0.0.1:9090",
    "grpc_listen_addr: 127.0.0.1:50443",
    "grpc_allow_insecure: false",
    "",
    "noise:",
    "  private_key_path: /var/lib/headscale/noise_private.key",
    "",
    "prefixes:",
    "  v4: 100.64.0.0/10",
    "  v6: fd7a:115c:a1e0::/48",
    "  allocation: sequential",
    "",
    "database:",
    "  type: sqlite",
    "  sqlite:",
    "    path: /var/lib/headscale/db.sqlite",
    "    write_ahead_log: true",
    "    wal_autocheckpoint: 1000",
    "",
    "dns:",
    "  magic_dns: true",
    `  base_domain: ${yamlString(params.magicDnsBaseDomain)}`,
    "  override_local_dns: false",
    "  nameservers:",
    "    global: []",
    "    split: {}",
    "  search_domains: []",
    "  extra_records: []",
    "",
    "unix_socket: /var/run/headscale/headscale.sock",
    'unix_socket_permission: "0770"',
    "",
  ];

  if (params.enableOidc && params.googleClientId) {
    lines.push(
      "# Google OIDC — non-sensitive openid/profile/email scopes only (zero Google App Verification).",
      "# Note: In Headscale v0.25.x, allowed_domains and allowed_users are evaluated with AND semantics",
      "# whenever both are non-empty; leave allowed_domains empty when authorizing personal Gmail accounts.",
      "oidc:",
      "  only_start_if_oidc_is_available: true",
      '  issuer: "https://accounts.google.com"',
      `  client_id: ${yamlString(params.googleClientId)}`,
      '  client_secret: "__AG_GOOGLE_CLIENT_SECRET__"',
      "  scope:",
      "    - openid",
      "    - profile",
      "    - email",
      "  expiry: 180d",
      "  use_expiry_from_token: false",
      "  strip_email_domain: false",
      "  map_legacy_users: false",
      "  pkce:",
      "    enabled: true",
      "    method: S256",
      `  allowed_domains:${renderYamlStringList(params.allowedDomains, "    ")}`,
      `  allowed_users:${renderYamlStringList(params.allowedEmails, "    ")}`,
      "",
    );
  } else {
    lines.push(
      "# Phase 1 bootstrap mode: Google OIDC disabled until googleClientId & googleClientSecret are set.",
      "# Run `pulumi config set googleClientId ...` and `pulumi config set --secret googleClientSecret ...`,",
      "# then `pulumi up` to activate OIDC in-place without recreating the VM or losing db.sqlite.",
      "",
    );
  }

  lines.push(
    "# Hybrid DERP: sovereign embedded DERP (region 999, UDP 3478 STUN + HTTPS 443)",
    "# combined with Tailscale public DERP map for global failover.",
    "derp:",
    "  server:",
    "    enabled: true",
    "    region_id: 999",
    '    region_code: "ag-embedded-derp"',
    '    region_name: "AntiGravity-Remote Embedded DERP"',
    '    stun_listen_addr: "0.0.0.0:3478"',
    "    private_key_path: /var/lib/headscale/derp_server_private.key",
    "    automatically_add_embedded_derp_region: true",
    `    ipv4: ${yamlString(params.staticIpv4)}`,
    '    ipv6: ""',
    "  urls:",
    "    - https://controlplane.tailscale.com/derpmap/default",
    "  paths: []",
    "  auto_update_enabled: true",
    "  update_frequency: 24h",
    "",
    "log:",
    "  format: text",
    "  level: info",
    "",
    "policy:",
    "  mode: file",
    "  path: /etc/headscale/policy.hujson",
    "",
    "logtail:",
    "  enabled: false",
    "",
    "randomize_client_port: false",
    "",
  );

  return lines.join("\n");
}

export interface HeadscalePolicyRenderOptions {
  /** Permit TCP 8444 alongside 8443 for optional A2A gRPC over Tailnet (default: true). */
  readonly allowGrpc?: boolean;
  /** Permit TCP 8490 for AntiGravity-Mesh Mode B peer mesh over Tailnet (default: true). */
  readonly allowMesh?: boolean;
}

/**
 * Renders `/etc/headscale/policy.hujson`, matching `deploy/headscale/policy.hujson.example`.
 *
 * Legacy TCP 22 (SSH) is intentionally omitted. TCP 8443 carries `overlay-https`
 * (A2A JSON-RPC/REST); TCP 8444 carries optional A2A gRPC over Tailnet;
 * TCP 8490 carries AntiGravity-Mesh (Remote Mesh) Mode B peer traffic over Tailnet.
 */
export function renderHeadscalePolicyHujson(
  allowedEmails: readonly string[],
  opts?: HeadscalePolicyRenderOptions,
): string {
  const allowGrpc = opts?.allowGrpc ?? true;
  const allowMesh = opts?.allowMesh ?? true;
  const portList = ["8443"];
  if (allowGrpc) portList.push("8444");
  if (allowMesh) portList.push("8490");
  const ports = portList.join(",");
  const policy = {
    groups: {
      "group:ag-operators": [...allowedEmails],
    },
    tagOwners: {
      "tag:ag-host": ["group:ag-operators"],
    },
    acls: [
      {
        action: "accept",
        src: ["group:ag-operators"],
        dst: [`tag:ag-host:${ports}`, `group:ag-operators:${ports}`],
      },
      {
        action: "accept",
        src: ["tag:ag-host"],
        dst: [`tag:ag-host:${ports}`],
      },
    ],
  };

  return [
    "// Managed by Pulumi (antigravity-remote-infra). Do not edit manually.",
    "// Least-privilege Headscale ACL policy for AntiGravity-Remote (Track B).",
    JSON.stringify(policy, null, 2),
    "",
  ].join("\n");
}

/**
 * Renders `/etc/caddy/Caddyfile` with automatic HTTPS and dual-CA ACME resilience
 * (Caddy v2 automatically falls back between Let's Encrypt and ZeroSSL when `email` is set,
 * preventing `sslip.io` rate-limit failures).
 *
 * Always serves the `sslip.io` hostname and simultaneously adds an independent site block
 * for `customHeadscaleDomain` whenever configured.
 */
export function renderCaddyfile(params: CaddyfileRenderParams): string {
  const blocks: string[] = [
    "# Managed by Pulumi (antigravity-remote-infra). Do not edit manually.",
  ];

  if (params.acmeEmail) {
    blocks.push(
      "{",
      `  email ${JSON.stringify(params.acmeEmail)}`,
      "}",
      "",
    );
  }

  const hostnames: string[] = [params.sslipHostname];
  if (params.customHeadscaleDomain && params.customHeadscaleDomain !== params.sslipHostname) {
    hostnames.unshift(params.customHeadscaleDomain);
  }

  for (const host of hostnames) {
    blocks.push(
      `${host} {`,
      "  encode zstd gzip",
      "  reverse_proxy 127.0.0.1:8080",
      "}",
      "",
    );
  }

  return blocks.join("\n");
}

/**
 * Encodes the rendered config set into a base64 JSON bundle + SHA-256 digest
 * delivered via GCE instance metadata (`ag-headscale-bundle-b64` / `ag-headscale-bundle-sha`).
 */
export function buildHeadscaleConfigBundle(
  configParams: HeadscaleConfigRenderParams,
  caddyParams: CaddyfileRenderParams,
  litestreamBucketName?: string,
): HeadscaleConfigBundle {
  const payload = JSON.stringify({
    configYaml: renderHeadscaleConfigYaml(configParams),
    policyHujson: renderHeadscalePolicyHujson(configParams.allowedEmails, {
      allowGrpc: configParams.allowGrpc,
      allowMesh: configParams.allowMesh,
    }),
    caddyfile: renderCaddyfile(caddyParams),
    litestreamYaml: litestreamBucketName
      ? renderLitestreamConfigYaml({ gcsBucketName: litestreamBucketName })
      : "",
    secretDigest: configParams.googleClientSecretDigest ?? "",
  });

  const bundleSha256 = crypto.createHash("sha256").update(payload, "utf8").digest("hex");
  const bundleBase64 = Buffer.from(payload, "utf8").toString("base64");

  return {
    bundleBase64,
    bundleSha256,
  };
}

/**
 * Renders the idempotent Debian 12 startup script stored in `metadata["startup-script"]`.
 *
 * Design highlights:
 * - Installs pinned Headscale `v<version>` amd64 `.deb` with SHA-256 verification and Caddy v2.
 * - Installs `/usr/local/sbin/apply-headscale-config.sh` to atomically render
 *   `/etc/headscale/config.yaml` (`0600 headscale:headscale`), `/etc/headscale/policy.hujson`
 *   (`0640 headscale:headscale`), and `/etc/caddy/Caddyfile` (`0644 root:root`) while
 *   preserving `/var/lib/headscale/db.sqlite` and WireGuard/DERP private keys.
 * - Installs `ag-headscale-config-watch.service`, which uses GCE metadata server's native
 *   blocking long-poll (`?wait_for_change=true`) so Phase 2 OIDC secret updates or custom-domain
 *   cutovers take effect automatically within ~2 seconds without recreating or rebooting the VM.
 */
export const CADDY_GPG_KEY_FINGERPRINT = "65760C51EDEA2017CEA2CA15155B6D79CA56EA34";

export function renderHeadscaleBootstrapScript(headscaleVersion: string): string {
  const pinnedSha256 = HEADSCALE_DEB_SHA256[headscaleVersion];
  if (!pinnedSha256) {
    throw new Error(
      `Unsupported unpinned headscaleVersion "${headscaleVersion}". Add an audited SHA-256 checksum to HEADSCALE_DEB_SHA256 before deploying.`,
    );
  }
  const debFilename = `headscale_${headscaleVersion}_linux_amd64.deb`;
  const debUrl = `https://github.com/juanfont/headscale/releases/download/v${headscaleVersion}/${debFilename}`;

  return `#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
HEADSCALE_VERSION=${JSON.stringify(headscaleVersion)}
HEADSCALE_DEB_FILENAME=${JSON.stringify(debFilename)}
HEADSCALE_DEB_URL=${JSON.stringify(debUrl)}
HEADSCALE_PINNED_SHA256=${JSON.stringify(pinnedSha256)}
CADDY_GPG_FPR=${JSON.stringify(CADDY_GPG_KEY_FINGERPRINT)}

log() {
  echo "[ag-headscale-bootstrap] $*" >&2
}

install_base_packages() {
  local missing=0
  for pkg in curl jq python3 ca-certificates gnupg debian-keyring debian-archive-keyring apt-transport-https; do
    if ! dpkg -s "$pkg" >/dev/null 2>&1; then
      missing=1
      break
    fi
  done
  if [ "$missing" -eq 1 ]; then
    log "Installing base OS packages..."
    apt-get update -y
    apt-get install -y --no-install-recommends \\
      curl jq python3 ca-certificates gnupg debian-keyring debian-archive-keyring apt-transport-https
  fi
}

install_caddy() {
  if command -v caddy >/dev/null 2>&1; then
    log "Caddy already installed ($(caddy version))."
    return
  fi
  log "Installing Caddy from official stable apt repository..."
  local caddy_tmp
  caddy_tmp="$(mktemp -d)"
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' -o "\${caddy_tmp}/caddy.asc"
  if ! gpg --show-keys --with-fingerprint --with-colons "\${caddy_tmp}/caddy.asc" | grep -q "fpr:::::::::\${CADDY_GPG_FPR}:"; then
    rm -rf "$caddy_tmp"
    log "ERROR: Caddy apt GPG key fingerprint mismatch!"
    return 1
  fi
  gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg < "\${caddy_tmp}/caddy.asc"
  rm -rf "$caddy_tmp"
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \\
    > /etc/apt/sources.list.d/caddy-stable.list
  chmod 0644 /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -y
  apt-get install -y caddy
}

install_headscale() {
  local current_version=""
  if command -v headscale >/dev/null 2>&1; then
    current_version="$(headscale version 2>/dev/null | head -n 1 || true)"
  fi
  if printf '%s' "$current_version" | grep -q "v\${HEADSCALE_VERSION}"; then
    log "Headscale v\${HEADSCALE_VERSION} already installed."
    return
  fi

  log "Downloading Headscale v\${HEADSCALE_VERSION} (\${HEADSCALE_DEB_FILENAME})..."
  local tmpdir
  tmpdir="$(mktemp -d)"
  if ! curl -fsSL -o "\${tmpdir}/\${HEADSCALE_DEB_FILENAME}" "\${HEADSCALE_DEB_URL}" \\
     || ! echo "\${HEADSCALE_PINNED_SHA256}  \${tmpdir}/\${HEADSCALE_DEB_FILENAME}" | sha256sum -c -; then
    rm -rf "$tmpdir"
    log "ERROR: Headscale download or pinned SHA-256 verification failed."
    return 1
  fi
  dpkg -i "\${tmpdir}/\${HEADSCALE_DEB_FILENAME}" || apt-get install -f -y
  rm -rf "$tmpdir"
  log "Installed Headscale v\${HEADSCALE_VERSION}."
}

ensure_directories() {
  if ! id -u headscale >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/headscale --shell /usr/sbin/nologin headscale
  fi
  install -d -o headscale -g headscale -m 0750 /etc/headscale /var/lib/headscale /run/headscale
  install -d -o root -g root -m 0755 /etc/systemd/system/headscale.service.d
  cat <<'DROPIN_EOF' > /etc/systemd/system/headscale.service.d/10-runtime-dir.conf
[Service]
RuntimeDirectory=headscale
RuntimeDirectoryMode=0750
StateDirectory=headscale
StateDirectoryMode=0750
DROPIN_EOF
  chmod 0644 /etc/systemd/system/headscale.service.d/10-runtime-dir.conf
}

write_apply_script() {
  cat <<'APPLY_EOF' > /usr/local/sbin/apply-headscale-config.sh
#!/usr/bin/env bash
set -euo pipefail
umask 077

META_BASE="http://metadata.google.internal/computeMetadata/v1/instance/attributes"
APPLIED_SHA_FILE="/var/lib/headscale/.applied-config.sha256"
FORCE=0
if [ "\${1:-}" = "--force" ]; then
  FORCE=1
fi

log() {
  echo "[apply-headscale-config] $*" >&2
}

fetch_meta() {
  local key="$1"
  curl -fsS --retry 3 --retry-delay 2 -H "Metadata-Flavor: Google" "\${META_BASE}/\${key}"
}

TARGET_SHA="$(fetch_meta "ag-headscale-bundle-sha")"
if [ -z "$TARGET_SHA" ]; then
  log "ERROR: Empty ag-headscale-bundle-sha metadata."
  exit 1
fi

CURRENT_SHA=""
if [ -f "$APPLIED_SHA_FILE" ]; then
  CURRENT_SHA="$(cat "$APPLIED_SHA_FILE" 2>/dev/null || true)"
fi

if [ "$FORCE" -eq 0 ] && [ "$TARGET_SHA" = "$CURRENT_SHA" ] \\
   && systemctl is-active --quiet headscale.service \\
   && systemctl is-active --quiet caddy.service; then
  /usr/local/sbin/ensure-headscale-api-key.sh || log "WARN: Headscale Admin API key auto-mint check returned non-zero."
  exit 0
fi

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

fetch_meta "ag-headscale-bundle-b64" | base64 -d > "\${TMPDIR}/bundle.json"
ACTUAL_SHA="$(sha256sum "\${TMPDIR}/bundle.json" | awk '{ print $1 }')"
if [ "$ACTUAL_SHA" != "$TARGET_SHA" ]; then
  log "ERROR: Bundle SHA-256 mismatch (expected \${TARGET_SHA}, got \${ACTUAL_SHA})."
  exit 1
fi

jq -r '.configYaml' "\${TMPDIR}/bundle.json" > "\${TMPDIR}/config.yaml"
jq -r '.policyHujson' "\${TMPDIR}/bundle.json" > "\${TMPDIR}/policy.hujson"
jq -r '.caddyfile' "\${TMPDIR}/bundle.json" > "\${TMPDIR}/Caddyfile"
jq -r '.litestreamYaml // ""' "\${TMPDIR}/bundle.json" > "\${TMPDIR}/litestream.yml"

OIDC_SECRET_NAME="$(fetch_meta "ag-headscale-oidc-secret-name" 2>/dev/null || true)"
if [ -n "$OIDC_SECRET_NAME" ]; then
  ACCESS_TOKEN="$(curl -fsS --retry 3 --retry-delay 2 -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token" | jq -r '.access_token')"
  curl -fsS --retry 3 --retry-delay 2 -H "Authorization: Bearer \${ACCESS_TOKEN}" \\
    "https://secretmanager.googleapis.com/v1/\${OIDC_SECRET_NAME}:access" \\
    | jq -r '.payload.data' | base64 -d > "\${TMPDIR}/oidc.secret"
  chmod 0600 "\${TMPDIR}/oidc.secret"
  python3 - "\${TMPDIR}/config.yaml" "\${TMPDIR}/oidc.secret" <<'PY_EOF'
import json, pathlib, sys
cfg_path, sec_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
sec = sec_path.read_text(encoding='utf-8')
cfg = cfg_path.read_text(encoding='utf-8')
cfg_path.write_text(cfg.replace('"__AG_GOOGLE_CLIENT_SECRET__"', json.dumps(sec)), encoding='utf-8')
PY_EOF
  rm -f "\${TMPDIR}/oidc.secret"
fi

# Validate policy HuJSON (stripping leading // comment lines) and Caddyfile before replacing live configuration
grep -v '^[[:space:]]*//' "\${TMPDIR}/policy.hujson" | jq -e . >/dev/null
caddy validate --config "\${TMPDIR}/Caddyfile" --adapter caddyfile >/dev/null

# Ensure directories & policy.hujson exist BEFORE headscale configtest (fresh VM boots lack policy.hujson)
install -d -o headscale -g headscale -m 0750 /etc/headscale /var/lib/headscale /var/run/headscale
install -o headscale -g headscale -m 0640 "\${TMPDIR}/policy.hujson" /etc/headscale/policy.hujson.new
mv -f /etc/headscale/policy.hujson.new /etc/headscale/policy.hujson

if command -v headscale >/dev/null 2>&1 && headscale configtest --help >/dev/null 2>&1; then
  headscale configtest -c "\${TMPDIR}/config.yaml" >/dev/null
fi

# Atomically install remaining configs with strict least-privilege permissions (preserving db.sqlite)
install -o headscale -g headscale -m 0600 "\${TMPDIR}/config.yaml" /etc/headscale/config.yaml.new
mv -f /etc/headscale/config.yaml.new /etc/headscale/config.yaml

install -o root -g root -m 0644 "\${TMPDIR}/Caddyfile" /etc/caddy/Caddyfile.new
mv -f /etc/caddy/Caddyfile.new /etc/caddy/Caddyfile

if [ -s "\${TMPDIR}/litestream.yml" ]; then
  if ! command -v litestream >/dev/null 2>&1; then
    log "Installing Litestream v${LITESTREAM_VERSION} for continuous SQLite WAL replication..."
    curl -fsSL -o "\${TMPDIR}/litestream.deb" ${JSON.stringify(LITESTREAM_DEB_URL)}
    echo "${LITESTREAM_DEB_SHA256}  \${TMPDIR}/litestream.deb" | sha256sum -c -
    dpkg -i "\${TMPDIR}/litestream.deb" || apt-get install -f -y
  fi
  install -o root -g root -m 0640 "\${TMPDIR}/litestream.yml" /etc/litestream.yml.new
  mv -f /etc/litestream.yml.new /etc/litestream.yml
  # Restore from GCS automatically only when db.sqlite does not yet exist (fresh VM rebuild)
  if [ ! -f /var/lib/headscale/db.sqlite ]; then
    litestream restore -if-db-not-exists -if-replica-exists -config /etc/litestream.yml /var/lib/headscale/db.sqlite || true
    if [ -f /var/lib/headscale/db.sqlite ]; then
      chown headscale:headscale /var/lib/headscale/db.sqlite
      chmod 0600 /var/lib/headscale/db.sqlite
    fi
  fi
  systemctl enable litestream.service >/dev/null 2>&1 || true
  systemctl restart litestream.service || true
fi

systemctl daemon-reload
systemctl enable headscale.service caddy.service >/dev/null 2>&1 || true

# Restart headscale so updated OIDC credentials, server_url, and policy take effect cleanly
systemctl restart headscale.service

# Reload Caddy if already running to keep TLS connections uninterrupted; otherwise start it
if systemctl is-active --quiet caddy.service; then
  systemctl reload caddy.service || systemctl restart caddy.service
else
  systemctl start caddy.service
fi

printf '%s\n' "$TARGET_SHA" > "$APPLIED_SHA_FILE"
chown headscale:headscale "$APPLIED_SHA_FILE"
chmod 0600 "$APPLIED_SHA_FILE"
/usr/local/sbin/ensure-headscale-api-key.sh || log "WARN: Headscale Admin API key auto-mint returned non-zero."
log "Applied Headscale + Caddy configuration (\${TARGET_SHA:0:12}) cleanly."
APPLY_EOF
  chmod 0750 /usr/local/sbin/apply-headscale-config.sh
  chown root:root /usr/local/sbin/apply-headscale-config.sh

  cat <<'KEY_EOF' > /usr/local/sbin/ensure-headscale-api-key.sh
#!/usr/bin/env bash
set -euo pipefail
umask 077

META_BASE="http://metadata.google.internal/computeMetadata/v1/instance/attributes"
EXPIRES_FILE="/var/lib/headscale/.api-key-expires-at"
ROTATE_FILE="/var/lib/headscale/.api-key-rotate-nonce"
ROTATE_WINDOW_SEC=2592000 # 30 days

log() {
  echo "[ensure-headscale-api-key] $*" >&2
}

fetch_meta() {
  local key="$1"
  curl -fsS --retry 3 --retry-delay 2 -H "Metadata-Flavor: Google" "\${META_BASE}/\${key}" 2>/dev/null || true
}

SECRET_NAME="$(fetch_meta "ag-headscale-api-key-secret-name")"
if [ -z "$SECRET_NAME" ]; then
  exit 0
fi

# Wait briefly for Headscale daemon readiness after startup/restart
for _ in $(seq 1 30); do
  if systemctl is-active --quiet headscale.service && headscale apikeys list -o json >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if ! systemctl is-active --quiet headscale.service; then
  log "ERROR: headscale.service is not active; cannot mint Admin API key."
  exit 1
fi

ACCESS_TOKEN="$(curl -fsS --retry 3 --retry-delay 2 -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token" | jq -r '.access_token')"
if [ -z "$ACCESS_TOKEN" ]; then
  log "ERROR: Failed to obtain GCE metadata OAuth token for Secret Manager."
  exit 1
fi

TMP_JSON="$(mktemp)"
trap 'rm -f "$TMP_JSON"; unset NEW_KEY ACCESS_TOKEN' EXIT

HTTP_CODE="$(curl -sS -o "$TMP_JSON" -w '%{http_code}' -H "Authorization: Bearer \${ACCESS_TOKEN}" "https://secretmanager.googleapis.com/v1/\${SECRET_NAME}/versions/latest" || true)"
HTTP_CODE="\${HTTP_CODE:-000}"
LATEST_STATE=""
if [ "$HTTP_CODE" = "200" ]; then
  LATEST_STATE="$(jq -r '.state // ""' "$TMP_JSON" 2>/dev/null || true)"
fi

ROTATE_NONCE="$(fetch_meta "ag-headscale-api-key-rotate-at")"
PREV_NONCE=""
if [ -f "$ROTATE_FILE" ]; then
  PREV_NONCE="$(cat "$ROTATE_FILE" 2>/dev/null || true)"
fi

SHOULD_MINT=0
if [ "$HTTP_CODE" = "404" ]; then
  SHOULD_MINT=1
elif [ "$HTTP_CODE" != "200" ]; then
  log "ERROR: Secret Manager versions/latest check returned HTTP \${HTTP_CODE}; refusing to mint duplicate key."
  exit 1
elif [ "$LATEST_STATE" != "ENABLED" ]; then
  SHOULD_MINT=1
elif [ -n "$ROTATE_NONCE" ] && [ "$ROTATE_NONCE" != "$PREV_NONCE" ]; then
  SHOULD_MINT=1
elif [ -f "$EXPIRES_FILE" ]; then
  EXP_RAW="$(cat "$EXPIRES_FILE" 2>/dev/null || true)"
  EXP_EPOCH="$(date -u -d "$EXP_RAW" '+%s' 2>/dev/null || echo "0")"
  NOW_EPOCH="$(date -u '+%s')"
  if [ $((EXP_EPOCH - NOW_EPOCH)) -lt "$ROTATE_WINDOW_SEC" ]; then
    SHOULD_MINT=1
  fi
fi

if [ "$SHOULD_MINT" -eq 0 ]; then
  exit 0
fi

# Never echo, log, or write plaintext key to disk; stream directly into jq + curl stdin
NEW_KEY="$(headscale apikeys create --expiration 365d | tail -n 1 | tr -d '\\r\\n')"
if [ -z "$NEW_KEY" ]; then
  log "ERROR: headscale apikeys create returned an empty key."
  exit 1
fi

ADD_CODE="$(printf '%s' "$NEW_KEY" | base64 | tr -d '\\r\\n' | jq -Rs '{payload:{data:.}}' | curl -sS -o "$TMP_JSON" -w '%{http_code}' -X POST -H "Authorization: Bearer \${ACCESS_TOKEN}" -H "Content-Type: application/json" --data-binary @- "https://secretmanager.googleapis.com/v1/\${SECRET_NAME}:addVersion" || true)"
unset NEW_KEY
ADD_CODE="\${ADD_CODE:-000}"

if ! [[ "$ADD_CODE" =~ ^[0-9]{3}$ ]] || [ "$ADD_CODE" -lt 200 ] || [ "$ADD_CODE" -ge 300 ]; then
  log "ERROR: Secret Manager :addVersion failed (HTTP \${ADD_CODE})."
  exit 1
fi

date -u -d '+365 days' '+%Y-%m-%dT%H:%M:%SZ' > "$EXPIRES_FILE"
chown headscale:headscale "$EXPIRES_FILE"
chmod 0600 "$EXPIRES_FILE"

if [ -n "$ROTATE_NONCE" ]; then
  printf '%s' "$ROTATE_NONCE" > "$ROTATE_FILE"
  chown headscale:headscale "$ROTATE_FILE"
  chmod 0600 "$ROTATE_FILE"
fi

log "Minted and uploaded 365-day Headscale Admin API key to Secret Manager cleanly."
KEY_EOF
  chmod 0750 /usr/local/sbin/ensure-headscale-api-key.sh
  chown root:root /usr/local/sbin/ensure-headscale-api-key.sh
}

write_apikey_rotate_timer() {
  cat <<'SVC_EOF' > /etc/systemd/system/ag-headscale-apikey-rotate.service
[Unit]
Description=AntiGravity-Remote Headscale Admin API Key Auto-Rotation
After=network-online.target headscale.service
Requires=headscale.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ensure-headscale-api-key.sh
User=root
Group=root
SVC_EOF
  chmod 0644 /etc/systemd/system/ag-headscale-apikey-rotate.service

  cat <<'TMR_EOF' > /etc/systemd/system/ag-headscale-apikey-rotate.timer
[Unit]
Description=Daily check for Headscale Admin API key minting and <30d rotation

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=15m

[Install]
WantedBy=timers.target
TMR_EOF
  chmod 0644 /etc/systemd/system/ag-headscale-apikey-rotate.timer
}

write_metadata_watcher() {
  cat <<'WATCH_EOF' > /usr/local/sbin/watch-headscale-metadata.sh
#!/usr/bin/env bash
set -euo pipefail

META_URL="http://metadata.google.internal/computeMetadata/v1/instance/attributes/ag-headscale-bundle-sha"
LAST_ETAG=""

while true; do
  HDR_FILE="$(mktemp)"
  QUERY="wait_for_change=true&timeout_sec=60"
  if [ -n "$LAST_ETAG" ]; then
    QUERY="\${QUERY}&last_etag=\${LAST_ETAG}"
  fi

  if curl -fsS --max-time 75 -D "$HDR_FILE" -H "Metadata-Flavor: Google" "\${META_URL}?\${QUERY}" >/dev/null 2>&1; then
    NEW_ETAG="$(awk 'tolower($1) == "etag:" { gsub(/\\r/, "", $2); print $2 }' "$HDR_FILE" | tail -n 1)"
    rm -f "$HDR_FILE"
    if [ -n "$NEW_ETAG" ] && [ "$NEW_ETAG" != "$LAST_ETAG" ]; then
      LAST_ETAG="$NEW_ETAG"
      /usr/local/sbin/apply-headscale-config.sh || true
    fi
  else
    rm -f "$HDR_FILE"
    sleep 5
  fi
done
WATCH_EOF
  chmod 0750 /usr/local/sbin/watch-headscale-metadata.sh
  chown root:root /usr/local/sbin/watch-headscale-metadata.sh

  cat <<'UNIT_EOF' > /etc/systemd/system/ag-headscale-config-watch.service
[Unit]
Description=AntiGravity-Remote Headscale GCE Metadata Config Watcher
After=network-online.target headscale.service caddy.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/watch-headscale-metadata.sh
Restart=always
RestartSec=5
User=root
Group=root

[Install]
WantedBy=multi-user.target
UNIT_EOF
  chmod 0644 /etc/systemd/system/ag-headscale-config-watch.service
}

main() {
  install_base_packages
  install_caddy
  install_headscale
  ensure_directories
  write_apply_script
  write_apikey_rotate_timer
  write_metadata_watcher
  /usr/local/sbin/apply-headscale-config.sh --force
  systemctl daemon-reload
  systemctl enable --now ag-headscale-config-watch.service
  systemctl enable --now ag-headscale-apikey-rotate.timer
  log "Headscale + Caddy bootstrap complete."
}

main "$@"
`;
}
