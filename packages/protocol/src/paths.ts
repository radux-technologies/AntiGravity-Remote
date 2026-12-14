import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

export interface ResolvedRuntimeDirs {
  /**
   * Canonical shared directory for keys, auth-session.json, known-hosts.json,
   * leases.json, host-policy.json, and hub-endpoint.json.
   */
  readonly configDir: string;
  /**
   * Optional plugin-private ephemeral directory (${PLUGIN_DATA}) for diagnostics/cache only;
   * NEVER stores identity, OAuth sessions, known-hosts, or leases.
   */
  readonly pluginDataDir?: string | undefined;
}

export interface ResolveCanonicalConfigDirOptions {
  readonly argv?: readonly string[] | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
  /**
   * When true (standalone host-daemon CLI ONLY), `--data-dir` / `--data_dir` and
   * `ANTIGRAVITY_REMOTE_DATA_DIR` are accepted as legacy aliases for `configDir`.
   * On MCP server / Local Hub / CLI, `--data_dir` is treated exclusively as `pluginDataDir`
   * so `${PLUGIN_DATA}` never splits identity/fleet state from `~/.gemini/config/antigravity-remote`.
   */
  readonly acceptLegacyDataDirAsConfig?: boolean | undefined;
  readonly homeDir?: string | undefined;
}

export function getDefaultCanonicalConfigDir(homeDir?: string): string {
  return resolve(join(homeDir ?? homedir(), '.gemini', 'config', 'antigravity-remote'));
}

function readCliFlagValue(argv: readonly string[], names: readonly string[]): string | undefined {
  let found: string | undefined;
  const nameSet = new Set(names);

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (!arg.startsWith('--')) continue;

    const eqIdx = arg.indexOf('=');
    if (eqIdx > 2) {
      const flagName = arg.slice(2, eqIdx);
      if (nameSet.has(flagName)) {
        const val = arg.slice(eqIdx + 1).trim();
        if (val.length > 0) found = val;
      }
      continue;
    }

    const flagName = arg.slice(2);
    if (nameSet.has(flagName)) {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        const val = next.trim();
        if (val.length > 0) found = val;
        i += 1;
      }
    }
  }

  return found;
}

/**
 * Resolves the canonical shared configuration directory across all entrypoints
 * (Antigravity 2.0 App MCP server, `agy` CLI, Live SSE Sidecar, Local Hub, Human CLI, and Host Daemon).
 *
 * Precedence for `configDir`:
 * 1. `--config-dir` / `--config_dir` (plus `--data-dir` / `--data_dir` ONLY when `acceptLegacyDataDirAsConfig: true`)
 * 2. `ANTIGRAVITY_REMOTE_CONFIG_DIR` (plus `ANTIGRAVITY_REMOTE_DATA_DIR` ONLY when `acceptLegacyDataDirAsConfig: true`)
 * 3. `~/.gemini/config/antigravity-remote`
 *
 * `--plugin-data-dir` / `--plugin_data_dir` (and legacy `--data-dir` / `--data_dir` when
 * `acceptLegacyDataDirAsConfig` is false/omitted) populate `pluginDataDir` exclusively.
 */
export function resolveCanonicalConfigDir(
  opts: ResolveCanonicalConfigDirOptions = {},
): ResolvedRuntimeDirs {
  const argv = opts.argv ?? [];
  const env = opts.env ?? process.env;
  const acceptLegacy = opts.acceptLegacyDataDirAsConfig === true;

  const cliConfigDir = readCliFlagValue(
    argv,
    acceptLegacy
      ? ['config-dir', 'config_dir', 'data-dir', 'data_dir']
      : ['config-dir', 'config_dir'],
  );

  const envConfigDir =
    env['ANTIGRAVITY_REMOTE_CONFIG_DIR']?.trim() ||
    (acceptLegacy ? env['ANTIGRAVITY_REMOTE_DATA_DIR']?.trim() : undefined) ||
    undefined;

  const rawConfigDir = cliConfigDir ?? envConfigDir;
  const configDir = rawConfigDir
    ? resolve(rawConfigDir)
    : getDefaultCanonicalConfigDir(opts.homeDir);

  const cliPluginDataDir = readCliFlagValue(
    argv,
    acceptLegacy
      ? ['plugin-data-dir', 'plugin_data_dir']
      : ['plugin-data-dir', 'plugin_data_dir', 'data-dir', 'data_dir'],
  );

  const envPluginDataDir = env['ANTIGRAVITY_REMOTE_PLUGIN_DATA_DIR']?.trim() || undefined;
  const rawPluginDataDir = cliPluginDataDir ?? envPluginDataDir;
  const pluginDataDir = rawPluginDataDir ? resolve(rawPluginDataDir) : undefined;

  return {
    configDir,
    ...(pluginDataDir !== undefined ? { pluginDataDir } : {}),
  };
}
