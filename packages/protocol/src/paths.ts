import { homedir } from 'node:os';
import { join, posix as posixPath, resolve, win32 as win32Path } from 'node:path';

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

// ---------------------------------------------------------------------------
// Affected-Path Normalization & Mutating-Tool Classification (v9.1.0 #7B)
// ---------------------------------------------------------------------------

const ANTIGRAVITY_INTERNAL_SCRATCH_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)\.gemini\/antigravity[^/]*\/brain\/(?:.+\/)?[^/]+\.log$/i,
  /(?:^|\/)\.system_generated\/(?:steps|logs)(?:\/|$)/i,
];

function isAntigravityInternalScratchPath(normalizedPath: string): boolean {
  const slashPath = normalizedPath.replace(/\\/g, '/');
  return ANTIGRAVITY_INTERNAL_SCRATCH_PATTERNS.some((re) => re.test(slashPath));
}

function decodePercentEscapes(input: string): string {
  try {
    return decodeURIComponent(input);
  } catch {
    return input.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
  }
}

/**
 * Returns `true` when `rawPath` is a `file://` URI carrying a non-local authority
 * (anything other than an empty authority `file:///...` or `localhost`, case-insensitive).
 *
 * Examples returning `true`:
 * - `file://attacker/etc/passwd`
 * - `file://127.0.0.1/etc/passwd`
 * - `file://server/share/file.txt`
 * - `file://localhost\etc\passwd` (on POSIX, where `\` is not a path separator)
 *
 * Examples returning `false`:
 * - `file:///workspace/a.ts`
 * - `file://localhost/workspace/a.ts`
 * - `file:///C:/Work/a.ts`
 * - `/workspace/a.ts` (not a `file://` URI)
 */
export function isNonLocalFileUri(
  rawPath: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (typeof rawPath !== 'string') return false;
  const trimmed = rawPath.trim();
  if (!/^file:\/\//i.test(trimmed)) return false;
  const rest = trimmed.slice('file://'.length);
  if (!rest) return false;
  if (rest.startsWith('/') || (platform === 'win32' && rest.startsWith('\\'))) {
    return false;
  }
  const sepIdx =
    platform === 'win32'
      ? (() => {
          const s1 = rest.indexOf('/');
          const s2 = rest.indexOf('\\');
          if (s1 === -1) return s2;
          if (s2 === -1) return s1;
          return Math.min(s1, s2);
        })()
      : rest.indexOf('/');
  const authority = (sepIdx === -1 ? rest : rest.slice(0, sepIdx)).trim();
  if (!authority) return false;
  return !/^localhost$/i.test(authority);
}

/**
 * Resolves a valid LOCAL `file://` URI (`file:///...` or `file://localhost/...`) into a
 * normalized OS path. Returns `null` for non-`file://` strings, non-local authorities
 * (e.g. `file://attacker/etc/passwd`), pathless URIs (`file://`, `file://localhost`), or
 * NUL-containing paths.
 */
export function normalizeLocalFileUri(
  rawPath: string,
  platform: NodeJS.Platform = process.platform,
): string | null {
  if (typeof rawPath !== 'string') return null;
  const trimmed = rawPath.trim();
  if (!/^file:\/\//i.test(trimmed) || trimmed.includes('\0')) return null;
  if (isNonLocalFileUri(trimmed, platform)) return null;
  let rest = trimmed.slice('file://'.length);
  if (!rest || /^localhost$/i.test(rest)) return null;
  const localPrefixRe = platform === 'win32' ? /^localhost(?=[\\/])/i : /^localhost(?=\/)/i;
  if (localPrefixRe.test(rest)) {
    rest = rest.slice('localhost'.length);
  } else if (!(rest.startsWith('/') || (platform === 'win32' && rest.startsWith('\\')))) {
    return null;
  }
  let value = decodePercentEscapes(rest).trim();
  if (!value || value.includes('\0')) return null;

  if (platform === 'win32') {
    value = value.replace(/^\/+([A-Za-z]:[\\/])/, '$1');
  }

  const isWinNativePath =
    platform === 'win32' &&
    (/^[A-Za-z]:[\\/]/.test(value) || /^[\\/]{2}/.test(value) || value.includes('\\'));
  const normalized = isWinNativePath ? win32Path.normalize(value) : posixPath.normalize(value);
  if (!normalized || normalized.includes('\0')) return null;
  return normalized;
}

function normalizePathWithoutScratchFilter(
  raw: string,
  platform: NodeJS.Platform,
): string | null {
  if (typeof raw !== 'string') return null;
  let value = raw.trim();
  if (!value || value.includes('\0')) return null;

  if (/^file:\/\//i.test(value)) {
    let rest = value.slice('file://'.length);
    if (!rest || /^localhost$/i.test(rest)) return null;
    const localPrefixRe = platform === 'win32' ? /^localhost(?=[\\/])/i : /^localhost(?=\/)/i;
    if (localPrefixRe.test(rest)) {
      rest = rest.slice('localhost'.length);
    } else if (rest.startsWith('/') || (platform === 'win32' && rest.startsWith('\\'))) {
      // Local empty-authority `file:///...` URI
    } else if (platform === 'win32') {
      // Windows UNC `file://server/share/...` -> `\\server\share\...` (always non-relative)
      if (!rest.includes('/') && !rest.includes('\\')) return null;
      rest = `//${rest}`;
    } else {
      // POSIX non-local `file://<host>/...` authority: NEVER turn into a workspace-relative path
      return null;
    }
    value = decodePercentEscapes(rest).trim();
    if (!value || value.includes('\0')) return null;
  }

  if (platform === 'win32') {
    // Strip leading slash(es) before a Windows drive letter (e.g. /V:/Work/Foo.cs -> V:/Work/Foo.cs).
    value = value.replace(/^\/+([A-Za-z]:[\\/])/, '$1');
  }

  const isWinNativePath =
    platform === 'win32' &&
    (/^[A-Za-z]:[\\/]/.test(value) || /^[\\/]{2}/.test(value) || value.includes('\\'));
  const normalized = isWinNativePath ? win32Path.normalize(value) : posixPath.normalize(value);
  if (!normalized || normalized.includes('\0')) return null;
  return normalized;
}

/**
 * Normalizes a tool-reported file path across Windows and POSIX hosts for telemetry and `modifiedFiles`:
 * - Strips `file://` / `file:///` / `file://localhost/` URI prefixes and decodes `%XX` escapes.
 * - Converts leading `/([A-Za-z]:[\\/])` drive forms (e.g. `/V:/Work/Foo.cs`) to `$1` on `"win32"` only.
 * - Normalizes path separators using `path.win32.normalize` on `"win32"` and `path.posix.normalize` otherwise.
 * - Returns `null` for empty/null-byte paths or Antigravity internal scratch/brain log paths
 *   (`.gemini/antigravity*\/brain/**\/task-*.log`, `.system_generated/steps/**`, `.system_generated/logs/**`).
 *
 * SECURITY: Do NOT use this function to filter paths prior to permission evaluation!
 * Use `normalizePermissionAffectedPath` / `normalizePermissionAffectedPaths` for authorization checks.
 */
export function normalizeAffectedPath(
  raw: string,
  platform: NodeJS.Platform = process.platform,
): string | null {
  const normalized = normalizePathWithoutScratchFilter(raw, platform);
  if (normalized === null) return null;
  if (isAntigravityInternalScratchPath(normalized)) return null;
  return normalized;
}

/**
 * Authorization-safe path normalizer for permission evaluation.
 *
 * SECURITY INVARIANT:
 * - NEVER drops Antigravity internal scratch/brain log paths (`.gemini/.../*.log`,
 *   `.system_generated/...`) so outside-workspace writes to scratch-like paths always reach
 *   `evaluatePermissionRequest` / workspace jail enforcement.
 * - NEVER drops NUL-containing or malformed URI paths; falls back to the decoded NUL path
 *   or raw string verbatim so `evaluatePermissionRequest` explicitly denies or escalates them.
 */
export function normalizePermissionAffectedPath(
  raw: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const normalized = normalizePathWithoutScratchFilter(raw, platform);
  if (normalized !== null) {
    return normalized;
  }
  const trimmed = raw.trim();
  if (/^file:\/\//i.test(trimmed)) {
    const decoded = decodePercentEscapes(trimmed.slice('file://'.length));
    if (decoded.includes('\0')) {
      return decoded;
    }
  }
  return trimmed.length > 0 ? trimmed : raw;
}

/**
 * Authorization-safe path list normalizer for permission prompts.
 * Preserves EVERY non-empty raw target path (never dropping scratch logs, NUL bytes,
 * or malformed URIs), normalizing valid URI/drive forms and deduplicating only canonical
 * equivalents of valid paths.
 */
export function normalizePermissionAffectedPaths(
  paths: Iterable<string>,
  platform: NodeJS.Platform = process.platform,
): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  const caseInsensitive = platform === 'win32';

  for (const raw of paths) {
    if (typeof raw !== 'string' || raw.length === 0) continue;
    if (raw.trim().length === 0 && !raw.includes('\0')) continue;
    const normalized = normalizePermissionAffectedPath(raw, platform);
    const key =
      caseInsensitive && !normalized.includes('\0')
        ? normalized.replace(/\\/g, '/').toLowerCase()
        : normalized;
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(normalized);
  }

  return result;
}

/**
 * Normalizes and deduplicates an iterable of tool-reported paths, discarding `null` entries.
 * Deduplicates case-insensitively (and across `/` vs `\`) on `"win32"` (preserving first-seen casing)
 * and case-sensitively on POSIX platforms.
 */
export function dedupeAffectedPaths(
  paths: Iterable<string>,
  platform: NodeJS.Platform = process.platform,
): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  const caseInsensitive = platform === 'win32';

  for (const raw of paths) {
    const normalized = normalizeAffectedPath(raw, platform);
    if (normalized === null) continue;
    const key = caseInsensitive ? normalized.replace(/\\/g, '/').toLowerCase() : normalized;
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(normalized);
  }

  return result;
}

const MUTATING_TOOL_NAMES = new Set<string>([
  'edit_file',
  'write_file',
  'write_to_file',
  'replace_file_content',
  'multi_replace_file_content',
  'apply_patch',
  'patch_file',
  'delete_file',
  'remove_file',
  'rename_file',
  'move_file',
  'create_file',
  'notebook_edit',
  'edit',
  'write',
  'delete',
  'move',
  'str_replace_editor',
  'str_replace_based_edit_tool',
  'insert_text',
  'append_file',
  'truncate_file',
]);

/**
 * Explicit allowlist check identifying file-mutating tools (write/edit/patch/delete/rename).
 * Explicitly returns `false` for read-only, search, listing, and command-execution tools.
 */
export function isMutatingToolName(toolName: string | undefined): boolean {
  if (typeof toolName !== 'string') return false;
  const trimmed = toolName.trim().toLowerCase();
  if (!trimmed) return false;
  if (MUTATING_TOOL_NAMES.has(trimmed)) return true;

  const sepIdx = Math.max(
    trimmed.lastIndexOf(':'),
    trimmed.lastIndexOf('/'),
    trimmed.lastIndexOf('.'),
  );
  if (sepIdx >= 0 && MUTATING_TOOL_NAMES.has(trimmed.slice(sepIdx + 1))) {
    return true;
  }

  const doubleUnderscoreIdx = trimmed.lastIndexOf('__');
  if (doubleUnderscoreIdx >= 0 && MUTATING_TOOL_NAMES.has(trimmed.slice(doubleUnderscoreIdx + 2))) {
    return true;
  }

  return false;
}
