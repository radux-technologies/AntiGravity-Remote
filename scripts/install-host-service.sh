#!/usr/bin/env bash
set -euo pipefail

# Installs, initializes, or upgrades the standalone AntiGravity Remote Host Daemon on Linux/macOS.
# Usage:
#   ./scripts/install-host-service.sh [--source FILE] [--cli-source FILE] [--data-dir DIR] [--name HOSTNAME] [--enable-grpc] [--grpc-port PORT] [--systemd | --launchd] [--upgrade-only] [--skip-path-shim]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SOURCE_BUNDLE="${REPO_ROOT}/dist/antigravity-remote-host.mjs"
CLI_SOURCE_BUNDLE="${REPO_ROOT}/dist/antigravity-remote-cli.mjs"
DATA_DIR="${HOME}/.gemini/config/antigravity-remote"
DISPLAY_NAME="$(hostname)"
SERVICE_MODE="none"
UPGRADE_ONLY=0
SKIP_PATH_SHIM=0
ENABLE_GRPC=0
GRPC_PORT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source) SOURCE_BUNDLE="$2"; shift 2 ;;
    --cli-source) CLI_SOURCE_BUNDLE="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --name) DISPLAY_NAME="$2"; shift 2 ;;
    --enable-grpc) ENABLE_GRPC=1; shift ;;
    --grpc-port) GRPC_PORT="$2"; shift 2 ;;
    --systemd) SERVICE_MODE="systemd"; shift ;;
    --launchd) SERVICE_MODE="launchd"; shift ;;
    --upgrade-only) UPGRADE_ONLY=1; shift ;;
    --skip-path-shim) SKIP_PATH_SHIM=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--source FILE] [--cli-source FILE] [--data-dir DIR] [--name DISPLAY_NAME] [--enable-grpc] [--grpc-port PORT] [--systemd | --launchd] [--upgrade-only] [--skip-path-shim]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

assert_safe_posix_value() {
  local val="$1"
  local label="$2"
  case "$val" in
    ""|*$'\n'*|*$'\r'*|*";"*|*"|"*|*"&"*|*"$"*|*"\`"*|*"<"*|*">"*|*"("*|*")"*)
      echo "Error: unsafe characters rejected in ${label}." >&2
      exit 1
      ;;
  esac
}

assert_no_symlink() {
  local target="$1"
  local label="$2"
  if [[ -L "${target}" ]]; then
    echo "Error: refusing symlink for ${label}: ${target}" >&2
    exit 1
  fi
}

assert_safe_posix_value "${SOURCE_BUNDLE}" "--source"
assert_safe_posix_value "${CLI_SOURCE_BUNDLE}" "--cli-source"
assert_safe_posix_value "${DATA_DIR}" "--data-dir"
assert_safe_posix_value "${DISPLAY_NAME}" "--name"
assert_no_symlink "${SOURCE_BUNDLE}" "--source"
assert_no_symlink "${DATA_DIR}" "--data-dir"

if [[ -n "${GRPC_PORT}" ]]; then
  if ! [[ "${GRPC_PORT}" =~ ^[0-9]+$ ]] || (( GRPC_PORT < 1 || GRPC_PORT > 65535 )); then
    echo "Error: --grpc-port must be an integer between 1 and 65535 (got '${GRPC_PORT}')." >&2
    exit 1
  fi
  ENABLE_GRPC=1
elif [[ "${ENABLE_GRPC}" -eq 1 ]]; then
  GRPC_PORT="8444"
fi

if [[ ! -f "${SOURCE_BUNDLE}" ]]; then
  echo "Error: Host daemon bundle not found at ${SOURCE_BUNDLE}. Run 'npm run build' first." >&2
  exit 1
fi

NODE_BIN="$(command -v node || true)"
if [[ -z "${NODE_BIN}" ]]; then
  echo "Error: Node.js ('node') was not found on PATH." >&2
  exit 1
fi

"${NODE_BIN}" --check "${SOURCE_BUNDLE}"

DEST_SCRIPT="${DATA_DIR}/antigravity-remote-host.mjs"
BACKUP_SCRIPT="${DATA_DIR}/antigravity-remote-host.prev.mjs"
UNIT_FILE="${HOME}/.config/systemd/user/antigravity-remote-host.service"
PLIST_FILE="${HOME}/Library/LaunchAgents/com.radux.antigravity-remote-host.plist"

install_cli_path_shim() {
  if [[ "${SKIP_PATH_SHIM}" -eq 1 ]]; then
    return 0
  fi

  local bin_dir="${DATA_DIR}/bin"
  local dest_cli="${bin_dir}/antigravity-remote-cli.mjs"
  local backup_cli="${bin_dir}/antigravity-remote-cli.prev.mjs"
  local local_bin_dir="${HOME}/.local/bin"
  local shim_path="${local_bin_dir}/antigravity-remote"

  if [[ -f "${CLI_SOURCE_BUNDLE}" ]]; then
    assert_no_symlink "${CLI_SOURCE_BUNDLE}" "--cli-source"
    "${NODE_BIN}" --check "${CLI_SOURCE_BUNDLE}"
    assert_no_symlink "${bin_dir}" "bin dir"
    assert_no_symlink "${dest_cli}" "dest cli"

    local had_prev_cli=0
    if [[ -f "${dest_cli}" ]]; then
      had_prev_cli=1
    fi

    (
      umask 077
      mkdir -p "${bin_dir}"
      chmod 0700 "${bin_dir}"

      if [[ -f "${dest_cli}" ]]; then
        cp "${dest_cli}" "${backup_cli}"
        chmod 0700 "${backup_cli}"
      fi

      cp "${CLI_SOURCE_BUNDLE}" "${dest_cli}"
      chmod 0700 "${dest_cli}"
    )

    if [[ "${had_prev_cli}" -eq 1 ]]; then
      echo "[cli] Backed up previous CLI bundle to ${backup_cli}"
    fi
    "${NODE_BIN}" --check "${dest_cli}"
    echo "[cli] Installed CLI bundle at ${dest_cli}"
  elif [[ -f "${dest_cli}" ]]; then
    (
      umask 077
      chmod 0700 "${bin_dir}"
      chmod 0700 "${dest_cli}"
    )
    echo "[cli] CLI bundle not found at ${CLI_SOURCE_BUNDLE}; preserving existing ${dest_cli}"
  else
    echo "[cli] Note: CLI bundle not found at ${CLI_SOURCE_BUNDLE}; skipping CLI PATH shim installation (run 'npm run build' to produce it)."
    return 0
  fi

  local escaped_cli
  escaped_cli="$(printf '%s' "${dest_cli}" | sed "s/'/'\\\\''/g")"
  (
    umask 077
    mkdir -p "${local_bin_dir}"
    local tmp_shim="${shim_path}.tmp.$$"
    printf '#!/usr/bin/env sh\nexec node '\''%s'\'' "$@"\n' "${escaped_cli}" > "${tmp_shim}"
    chmod 0700 "${tmp_shim}"
    mv -f "${tmp_shim}" "${shim_path}"
  )
  echo "[cli] Installed POSIX CLI shim at ${shim_path}"

  case ":${PATH}:" in
    *":${local_bin_dir}:"*)
      ;;
    *)
      echo "[cli] Hint: ${local_bin_dir} is not on your PATH. Add it to your shell profile, e.g.: export PATH=\"\${HOME}/.local/bin:\${PATH}\""
      ;;
  esac
}

if [[ "${UPGRADE_ONLY}" -eq 1 ]]; then
  ACTIVE_SERVICE="${SERVICE_MODE}"
  if [[ "${ACTIVE_SERVICE}" == "none" ]]; then
    if command -v systemctl >/dev/null 2>&1 && [[ -f "${UNIT_FILE}" ]]; then
      ACTIVE_SERVICE="systemd"
    elif command -v launchctl >/dev/null 2>&1 && [[ -f "${PLIST_FILE}" ]]; then
      ACTIVE_SERVICE="launchd"
    fi
  fi

  if [[ "${ACTIVE_SERVICE}" == "systemd" ]]; then
    systemctl --user stop antigravity-remote-host.service 2>/dev/null || true
    echo "[upgrade] Stopped systemd user service antigravity-remote-host.service"
  elif [[ "${ACTIVE_SERVICE}" == "launchd" ]]; then
    launchctl unload "${PLIST_FILE}" 2>/dev/null || true
    echo "[upgrade] Unloaded launchd agent ${PLIST_FILE}"
  fi

    local_had_prev=0
  assert_no_symlink "${DEST_SCRIPT}" "dest script"
  if [[ -f "${DEST_SCRIPT}" ]]; then
    local_had_prev=1
  fi
  (
    umask 077
    mkdir -p "${DATA_DIR}"
    chmod 0700 "${DATA_DIR}"

    if [[ -f "${DEST_SCRIPT}" ]]; then
      cp "${DEST_SCRIPT}" "${BACKUP_SCRIPT}"
      chmod 0700 "${BACKUP_SCRIPT}"
    fi

    cp "${SOURCE_BUNDLE}" "${DEST_SCRIPT}"
    chmod 0700 "${DEST_SCRIPT}"
  )
  if [[ "${local_had_prev}" -eq 1 ]]; then
    echo "[upgrade] Backed up previous bundle to ${BACKUP_SCRIPT}"
  fi
  "${NODE_BIN}" --check "${DEST_SCRIPT}"
  echo "[upgrade] Replaced ${DEST_SCRIPT} (skipped init; preserved host-policy.json, daemon-config.json, and certs/)"

  if [[ "${ACTIVE_SERVICE}" == "systemd" ]]; then
    systemctl --user start antigravity-remote-host.service
    sleep 1
    if systemctl --user is-active --quiet antigravity-remote-host.service; then
      echo "[health] systemd user service antigravity-remote-host.service is active"
    else
      echo "[health] Warning: antigravity-remote-host.service is not active; inspect journalctl --user -u antigravity-remote-host.service" >&2
    fi
  elif [[ "${ACTIVE_SERVICE}" == "launchd" ]]; then
    launchctl load "${PLIST_FILE}"
    sleep 1
    if launchctl list com.radux.antigravity-remote-host >/dev/null 2>&1; then
      echo "[health] launchd agent com.radux.antigravity-remote-host is loaded"
    else
      echo "[health] Warning: launchd agent com.radux.antigravity-remote-host did not report active status" >&2
    fi
  fi

  if [[ -f "${DATA_DIR}/daemon-config.json" ]]; then
    "${NODE_BIN}" -e '
      const fs = require("node:fs");
      const net = require("node:net");
      try {
        const cfg = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
        const port = Number(cfg.httpsPort || 0);
        if (!Number.isInteger(port) || port <= 0) process.exit(0);
        const sock = net.createConnection({ host: "127.0.0.1", port, timeout: 1500 });
        sock.once("connect", () => { console.log(`[health] Verified local Host Daemon listening on 127.0.0.1:${port}`); sock.destroy(); process.exit(0); });
        sock.once("error", () => { console.log(`[health] Note: 127.0.0.1:${port} did not respond immediately`); process.exit(0); });
        sock.once("timeout", () => { sock.destroy(); console.log(`[health] Note: 127.0.0.1:${port} probe timed out`); process.exit(0); });
      } catch {
        process.exit(0);
      }
    ' "${DATA_DIR}/daemon-config.json" || true
  fi

  node "${DEST_SCRIPT}" firewall sync --data-dir "${DATA_DIR}" || echo "[firewall] Warning: firewall sync incomplete (run with sudo if OS firewall is active)."

  install_cli_path_shim

  echo "[done] Non-destructive Host Daemon upgrade complete."
  exit 0
fi

(
  umask 077
  mkdir -p "${DATA_DIR}"
  chmod 0700 "${DATA_DIR}"

  cp "${SOURCE_BUNDLE}" "${DEST_SCRIPT}"
  chmod 0700 "${DEST_SCRIPT}"
)

"${NODE_BIN}" "${DEST_SCRIPT}" init --data-dir "${DATA_DIR}" --name "${DISPLAY_NAME}"

if [[ "${ENABLE_GRPC}" -eq 1 ]]; then
  DAEMON_CONFIG_PATH="${DATA_DIR}/daemon-config.json"
  assert_no_symlink "${DAEMON_CONFIG_PATH}" "daemon-config.json"
  (
    umask 077
    "${NODE_BIN}" -e '
      const fs = require("node:fs");
      const cfgPath = process.argv[1];
      const port = Number(process.argv[2]);
      let cfg = {};
      if (fs.existsSync(cfgPath)) {
        try {
          const parsed = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) cfg = parsed;
        } catch {
          cfg = {};
        }
      }
      cfg.grpcEnabled = true;
      cfg.grpcPort = port;
      fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
    ' "${DAEMON_CONFIG_PATH}" "${GRPC_PORT}"
    chmod 0600 "${DAEMON_CONFIG_PATH}"
  )
  echo "[grpc] Configured daemon-config.json for A2A v1.0 gRPC on port ${GRPC_PORT}."
fi

if [[ "${SERVICE_MODE}" == "systemd" ]]; then
  UNIT_DIR="${HOME}/.config/systemd/user"
  mkdir -p "${UNIT_DIR}"
  cat > "${UNIT_FILE}" <<EOF
[Unit]
Description=AntiGravity Remote Host Daemon
After=network-online.target

[Service]
Type=simple
ExecStart="${NODE_BIN}" "${DEST_SCRIPT}" serve --service --data-dir "${DATA_DIR}"
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload
  systemctl --user enable --now antigravity-remote-host.service
  echo "[systemd] Installed and started ${UNIT_FILE}"
elif [[ "${SERVICE_MODE}" == "launchd" ]]; then
  PLIST_DIR="${HOME}/Library/LaunchAgents"
  mkdir -p "${PLIST_DIR}"
  XML_NODE_BIN="$(printf '%s' "${NODE_BIN}" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')"
  XML_DEST_SCRIPT="$(printf '%s' "${DEST_SCRIPT}" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')"
  XML_DATA_DIR="$(printf '%s' "${DATA_DIR}" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')"
  cat > "${PLIST_FILE}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.radux.antigravity-remote-host</string>
  <key>ProgramArguments</key>
  <array>
    <string>${XML_NODE_BIN}</string>
    <string>${XML_DEST_SCRIPT}</string>
    <string>serve</string>
    <string>--service</string>
    <string>--data-dir</string>
    <string>${XML_DATA_DIR}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
EOF
  launchctl unload "${PLIST_FILE}" 2>/dev/null || true
  launchctl load "${PLIST_FILE}"
  echo "[launchd] Installed and loaded ${PLIST_FILE}"
fi

node "${DEST_SCRIPT}" firewall sync --data-dir "${DATA_DIR}" || echo "[firewall] Warning: firewall sync incomplete (run with sudo if OS firewall is active)."

install_cli_path_shim

echo "[done] Host Daemon installed at ${DEST_SCRIPT}"
echo "[next] Edit ${DATA_DIR}/host-policy.json to allowlist workspaces, then run:"
echo "       node \"${DEST_SCRIPT}\" pair-token --data-dir \"${DATA_DIR}\" --endpoint <https-url>"
