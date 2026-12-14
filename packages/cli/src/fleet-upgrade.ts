import { execFile } from 'node:child_process';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import type { HostCard, HostPlatform, KnownHostEntry } from '@ag-remote/protocol';

const SAFE_SSH_TARGET_RE =
  /^(?:[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}@)?[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$/;
const SAFE_STAGING_ID_RE = /^[a-zA-Z0-9_-]{4,64}$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
const SHELL_METACHAR_RE = /[;|&$`()<>{}[\]!*?~#"'\r\n\0\t\s=\\]/;
const UNSAFE_UNICODE_CONFUSABLE_RE = /[\u2018-\u201F\u2013-\u2015]/;

export type FleetUpgradeRole = 'canary' | 'remote' | 'local';

export type FleetUpgradeHostStatus =
  | 'planned'
  | 'upgraded'
  | 'failed'
  | 'rolled_back'
  | 'rollback_failed'
  | 'skipped';

export interface FleetUpgradeTarget {
  readonly hostId: string;
  readonly displayName: string;
  readonly platform: HostPlatform;
  readonly isLocal: boolean;
  readonly sshTarget?: string | undefined;
  readonly remoteShell?: 'posix' | 'win-cmd' | 'win-pwsh' | undefined;
  readonly dataDir?: string | undefined;
  readonly currentVersion?: string | undefined;
}

export interface OrderedFleetUpgradeTarget extends FleetUpgradeTarget {
  readonly role: FleetUpgradeRole;
  readonly orderIndex: number;
}

export interface LocalBundleInfo {
  readonly path: string;
  readonly fileName: string;
  readonly sizeBytes: number;
  readonly sha256: string;
  readonly syntaxChecked: boolean;
}

export interface LocalInstallerInfo {
  readonly windowsPath?: string | undefined;
  readonly posixPath?: string | undefined;
  readonly windowsSha256?: string | undefined;
  readonly posixSha256?: string | undefined;
}

export interface ExecCommandResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

export type CommandRunner = (
  file: string,
  args: readonly string[],
  opts?: { readonly timeoutMs?: number | undefined },
) => Promise<ExecCommandResult>;

export interface HostHealthProbeResult {
  readonly healthy: boolean;
  readonly reachable: boolean;
  readonly daemonVersion?: string | undefined;
  readonly activeTransport?: string | undefined;
  readonly error?: string | undefined;
}

export interface FleetUpgradeExecutors {
  /** Executes local binaries (`node`, `ssh`, `scp`, `powershell`, `bash`) with `shell: false`. */
  readonly execCommand?: CommandRunner | undefined;
  /** Optional override for copying a staged file to a remote host. Defaults to `scp` via `execCommand`. */
  readonly copyToRemote?:
    | ((req: {
        readonly target: OrderedFleetUpgradeTarget;
        readonly sshTarget: string;
        readonly localPath: string;
        readonly remotePath: string;
      }) => Promise<void>)
    | undefined;
  /** Optional override for computing SHA-256 of a staged file on a remote host. Defaults to `ssh ... node -e` via `execCommand`. */
  readonly computeRemoteSha256?:
    | ((req: {
        readonly target: OrderedFleetUpgradeTarget;
        readonly sshTarget: string;
        readonly remotePath: string;
      }) => Promise<string>)
    | undefined;
  /** Optional override for invoking `-UpgradeOnly` / `--upgrade-only` installer on target host. */
  readonly runInstallerUpgrade?:
    | ((req: {
        readonly target: OrderedFleetUpgradeTarget;
        readonly sshTarget?: string | undefined;
        readonly stagedHostPath: string;
        readonly stagedCliPath?: string | undefined;
        readonly installerPath: string;
        readonly dataDir?: string | undefined;
      }) => Promise<ExecCommandResult>)
    | undefined;
  /** Optional override for probing post-upgrade host health (`host/card` + `daemonVersion` / reachability). */
  readonly probeHostHealth?:
    | ((req: {
        readonly target: OrderedFleetUpgradeTarget;
        readonly expectedVersion?: string | undefined;
      }) => Promise<HostHealthProbeResult>)
    | undefined;
  /** Optional override for rolling back `.prev.mjs` and restarting service when upgrade or probe fails. */
  readonly rollbackHost?:
    | ((req: {
        readonly target: OrderedFleetUpgradeTarget;
        readonly sshTarget?: string | undefined;
        readonly dataDir?: string | undefined;
      }) => Promise<ExecCommandResult>)
    | undefined;
}

export interface FleetUpgradeHostResult {
  readonly orderIndex: number;
  readonly role: FleetUpgradeRole;
  readonly hostId: string;
  readonly displayName: string;
  readonly platform: HostPlatform;
  readonly isLocal: boolean;
  readonly sshTarget?: string | undefined;
  readonly status: FleetUpgradeHostStatus;
  readonly sha256Verified: boolean;
  readonly remoteHostSha256?: string | undefined;
  readonly remoteCliSha256?: string | undefined;
  readonly remoteInstallerSha256?: string | undefined;
  readonly serviceStopped: boolean;
  readonly probeHealthy?: boolean | undefined;
  readonly previousVersion?: string | undefined;
  readonly daemonVersion?: string | undefined;
  readonly rollbackAttempted: boolean;
  readonly rollbackSucceeded?: boolean | undefined;
  readonly rollbackOutput?: string | undefined;
  readonly detail?: string | undefined;
  readonly error?: string | undefined;
}

export interface FleetUpgradeReport {
  readonly ok: boolean;
  readonly dryRun: boolean;
  readonly aborted: boolean;
  readonly abortedAtHostId?: string | undefined;
  readonly startedAt: string;
  readonly finishedAt: string;
  readonly hostBundle: LocalBundleInfo;
  readonly cliBundle?: LocalBundleInfo | undefined;
  readonly installer?: LocalInstallerInfo | undefined;
  readonly planOrder: readonly OrderedFleetUpgradeTarget[];
  readonly results: readonly FleetUpgradeHostResult[];
}

export interface RunFleetUpgradeOptions {
  readonly targets: readonly FleetUpgradeTarget[];
  readonly hostsFilter?: string | undefined;
  readonly canaryHost?: string | undefined;
  readonly sourceHostPath: string;
  readonly sourceCliPath?: string | undefined;
  readonly sourceInstallerPath?: string | undefined;
  readonly dryRun?: boolean | undefined;
  readonly skipLocal?: boolean | undefined;
  readonly expectedVersion?: string | undefined;
  readonly stagingId?: string | undefined;
  readonly probeAttempts?: number | undefined;
  readonly probeRetryDelayMs?: number | undefined;
  readonly nodeBinary?: string | undefined;
  readonly executors?: FleetUpgradeExecutors | undefined;
}

export class UnsafeSshTargetError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsafeSshTargetError';
  }
}

export function isSafeSshTarget(rawTarget: string): boolean {
  if (typeof rawTarget !== 'string') return false;
  if (rawTarget.length === 0 || rawTarget.length > 320) return false;
  if (rawTarget.startsWith('-')) return false;
  if (UNSAFE_UNICODE_CONFUSABLE_RE.test(rawTarget)) return false;
  if (SHELL_METACHAR_RE.test(rawTarget)) return false;
  if (rawTarget.includes('..')) return false;
  return SAFE_SSH_TARGET_RE.test(rawTarget);
}

/**
 * Strictly validates an SSH destination (`alias`, `hostname`, `user@host`, or `user@ip`).
 * Blocks OpenSSH option injection (leading `-`), shell metacharacters, whitespace, and path traversal.
 */
export function validateSshTarget(rawTarget: string, label = 'SSH target'): string {
  if (!isSafeSshTarget(rawTarget)) {
    throw new UnsafeSshTargetError(
      `Security refusal: unsafe ${label} "${rawTarget}". Must match [user@]host with alphanumeric/dot/dash/underscore characters only (no leading "-" and no shell metacharacters).`,
    );
  }
  return rawTarget;
}

const UNSAFE_REMOTE_PATH_CHAR_RE = /[\x00-\x1f\x7f`$;|&<>"'%^!(){}\[\]*?#]/;

/**
 * Strictly validates a remote path before interpolation into any SSH/SCP or remote script expression.
 * Rejects control characters, shell/PowerShell/cmd.exe metacharacters, quotes, globs, leading `-`, and `..`.
 */
export function validateSafeRemotePath(rawPath: string, label: string): string {
  if (!rawPath || rawPath.length > 1024 || rawPath.startsWith('-')) {
    throw new Error(`Unsafe ${label}: "${rawPath}".`);
  }
  const rest =
    rawPath.startsWith('$HOME\\') || rawPath.startsWith('$HOME/')
      ? rawPath.slice(6)
      : rawPath.startsWith('~/')
        ? rawPath.slice(2)
        : rawPath;
  if (
    !rest ||
    rest.startsWith('-') ||
    UNSAFE_REMOTE_PATH_CHAR_RE.test(rest) ||
    UNSAFE_UNICODE_CONFUSABLE_RE.test(rest) ||
    rest.includes('..')
  ) {
    throw new Error(`Unsafe ${label}: "${rawPath}".`);
  }
  return rawPath;
}

function quotePosixSingle(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function quotePowerShellSingle(value: string): string {
  if (UNSAFE_UNICODE_CONFUSABLE_RE.test(value) || /[\r\n\0]/.test(value)) {
    throw new Error('Unsafe Unicode quote/dash or control character rejected in PowerShell argument.');
  }
  return `'${value.replace(/'/g, "''")}'`;
}

/**
 * Encodes a PowerShell script as UTF-16LE Base64 for `-EncodedCommand`.
 * The resulting `[A-Za-z0-9+/=]` payload is immune to both `cmd.exe` and `pwsh` quoting/metacharacters.
 */
export function encodePowerShellCommand(script: string): string {
  return Buffer.from(script, 'utf16le').toString('base64');
}

function buildRemoteWinPowerShellCmd(
  script: string,
  opts: { readonly bypassPolicy?: boolean | undefined } = {},
): string {
  const encoded = encodePowerShellCommand(script);
  return opts.bypassPolicy
    ? `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ${encoded}`
    : `powershell -NoProfile -NonInteractive -EncodedCommand ${encoded}`;
}

function defaultExecCommand(
  file: string,
  args: readonly string[],
  opts: { readonly timeoutMs?: number | undefined } = {},
): Promise<ExecCommandResult> {
  return new Promise<ExecCommandResult>((resolvePromise) => {
    execFile(
      file,
      [...args],
      {
        shell: false,
        windowsHide: true,
        timeout: opts.timeoutMs ?? 120_000,
        maxBuffer: 10 * 1024 * 1024,
        encoding: 'utf8',
      },
      (err, stdout, stderr) => {
        if (!err) {
          resolvePromise({ exitCode: 0, stdout: stdout ?? '', stderr: stderr ?? '' });
          return;
        }
        const errWithCode = err as NodeJS.ErrnoException & { status?: number | null };
        const numericCode =
          typeof errWithCode.code === 'number'
            ? errWithCode.code
            : typeof errWithCode.status === 'number'
              ? errWithCode.status
              : 1;
        resolvePromise({
          exitCode: numericCode === 0 ? 1 : numericCode,
          stdout: stdout ?? '',
          stderr: stderr || err.message,
        });
      },
    );
  });
}

function computeFileSha256(filePath: string): { readonly sha256: string; readonly sizeBytes: number } {
  const bytes = readFileSync(filePath);
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  return { sha256, sizeBytes: bytes.length };
}

function sha256HexEquals(a: string, b: string): boolean {
  const normA = a.trim().toLowerCase();
  const normB = b.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normA) || !SHA256_HEX_RE.test(normB)) return false;
  return timingSafeEqual(Buffer.from(normA, 'utf8'), Buffer.from(normB, 'utf8'));
}

function extractSha256Hex(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  const direct = SHA256_HEX_RE.exec(trimmed);
  if (direct) return direct[0];
  const match = /\b([a-f0-9]{64})\b/.exec(trimmed);
  return match ? match[1]! : '';
}

function sleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((res) => {
    const t = setTimeout(res, ms);
    t.unref();
  });
}

function matchesHostSelector(target: FleetUpgradeTarget, selector: string): boolean {
  const norm = selector.trim().toLowerCase();
  return (
    target.hostId.toLowerCase() === norm ||
    target.displayName.toLowerCase() === norm
  );
}

/**
 * Computes the strict rolling upgrade rollout order:
 *   1. Canary (explicit `--canary` or first non-local paired host)
 *   2. Remaining remote hosts (in stable order)
 *   3. Local host last (unless `--skip-local`)
 */
export function orderFleetUpgradeTargets(
  allTargets: readonly FleetUpgradeTarget[],
  opts: {
    readonly hostsFilter?: string | undefined;
    readonly canaryHost?: string | undefined;
    readonly skipLocal?: boolean | undefined;
  } = {},
): OrderedFleetUpgradeTarget[] {
  const skipLocal = opts.skipLocal === true;
  const rawFilter = opts.hostsFilter?.trim();

  let selected: FleetUpgradeTarget[];
  if (!rawFilter || rawFilter.toLowerCase() === 'all') {
    selected = [...allTargets];
  } else {
    const tokens = rawFilter
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (tokens.length === 0) {
      throw new Error('Invalid --hosts filter: expected comma-separated host IDs/names or "all".');
    }
    selected = [];
    const seenIds = new Set<string>();
    for (const token of tokens) {
      const match = allTargets.find((t) => matchesHostSelector(t, token));
      if (!match) {
        throw new Error(`Host "${token}" specified in --hosts was not found in paired/local hosts.`);
      }
      if (!seenIds.has(match.hostId)) {
        seenIds.add(match.hostId);
        selected.push(match);
      }
    }
  }

  if (skipLocal) {
    selected = selected.filter((t) => !t.isLocal);
  }

  const remotes = selected.filter((t) => !t.isLocal);
  const locals = selected.filter((t) => t.isLocal);

  if (remotes.length === 0 && locals.length === 0) {
    throw new Error('No upgrade targets selected.');
  }

  let canary: FleetUpgradeTarget | undefined;
  let remainingRemotes: FleetUpgradeTarget[] = [];

  if (opts.canaryHost && opts.canaryHost.trim().length > 0) {
    const canarySelector = opts.canaryHost.trim();
    const matchedRemoteIdx = remotes.findIndex((t) => matchesHostSelector(t, canarySelector));
    if (matchedRemoteIdx >= 0) {
      canary = remotes[matchedRemoteIdx]!;
      remainingRemotes = remotes.filter((_, idx) => idx !== matchedRemoteIdx);
    } else {
      const matchedLocal = locals.find((t) => matchesHostSelector(t, canarySelector));
      if (matchedLocal && remotes.length > 0) {
        throw new Error(
          `Canary host "${canarySelector}" is the local host, but local host must always upgrade last when remote hosts are included.`,
        );
      }
      if (matchedLocal) {
        canary = matchedLocal;
      } else {
        throw new Error(
          `Canary host "${canarySelector}" was not found in the selected upgrade targets.`,
        );
      }
    }
  } else if (remotes.length > 0) {
    canary = remotes[0]!;
    remainingRemotes = remotes.slice(1);
  }

  const ordered: OrderedFleetUpgradeTarget[] = [];
  if (canary && !canary.isLocal) {
    ordered.push({ ...canary, role: 'canary', orderIndex: ordered.length });
  }
  for (const r of remainingRemotes) {
    ordered.push({ ...r, role: 'remote', orderIndex: ordered.length });
  }
  for (const l of locals) {
    ordered.push({ ...l, role: 'local', orderIndex: ordered.length });
  }
  return ordered;
}

/**
 * Resolves local host/CLI/installer paths from explicit flags or default repository / install layout.
 */
export function resolveUpgradeInstallerPaths(
  sourceInstallerPath?: string,
  fallbackSearchDirs: readonly string[] = [],
): LocalInstallerInfo {
  if (sourceInstallerPath && sourceInstallerPath.trim().length > 0) {
    const resolved = resolve(sourceInstallerPath.trim());
    if (!existsSync(resolved)) {
      throw new Error(`Installer path not found: ${resolved}`);
    }
    const st = statSync(resolved);
    if (st.isDirectory()) {
      const ps1 = join(resolved, 'install-host-service.ps1');
      const sh = join(resolved, 'install-host-service.sh');
      return {
        ...(existsSync(ps1) ? { windowsPath: ps1 } : {}),
        ...(existsSync(sh) ? { posixPath: sh } : {}),
      };
    }
    if (resolved.toLowerCase().endsWith('.ps1')) {
      const siblingSh = join(dirname(resolved), 'install-host-service.sh');
      return {
        windowsPath: resolved,
        ...(existsSync(siblingSh) ? { posixPath: siblingSh } : {}),
      };
    }
    if (resolved.toLowerCase().endsWith('.sh')) {
      const siblingPs1 = join(dirname(resolved), 'install-host-service.ps1');
      return {
        ...(existsSync(siblingPs1) ? { windowsPath: siblingPs1 } : {}),
        posixPath: resolved,
      };
    }
    return { windowsPath: resolved, posixPath: resolved };
  }

  let windowsPath: string | undefined;
  let posixPath: string | undefined;
  for (const dir of fallbackSearchDirs) {
    if (!windowsPath) {
      const candidate = join(dir, 'install-host-service.ps1');
      if (existsSync(candidate)) windowsPath = resolve(candidate);
    }
    if (!posixPath) {
      const candidate = join(dir, 'install-host-service.sh');
      if (existsSync(candidate)) posixPath = resolve(candidate);
    }
  }
  return {
    ...(windowsPath ? { windowsPath } : {}),
    ...(posixPath ? { posixPath } : {}),
  };
}

/**
 * Pre-validates a local JavaScript bundle with `node --check` and computes its SHA-256 digest
 * BEFORE any remote or local host is touched.
 */
export async function prevalidateLocalBundle(
  bundlePath: string,
  execCommand: CommandRunner = defaultExecCommand,
  nodeBinary: string = process.execPath,
): Promise<LocalBundleInfo> {
  const resolved = resolve(bundlePath);
  if (!existsSync(resolved)) {
    throw new Error(`Source bundle not found: ${resolved}`);
  }
  const st = statSync(resolved);
  if (!st.isFile()) {
    throw new Error(`Source bundle is not a regular file: ${resolved}`);
  }

  const checkRes = await execCommand(nodeBinary, ['--check', resolved], { timeoutMs: 30_000 });
  if (checkRes.exitCode !== 0) {
    throw new Error(
      `Local bundle "${resolved}" failed "node --check" syntax validation (exit=${checkRes.exitCode}): ${(checkRes.stderr || checkRes.stdout).trim()}`,
    );
  }

  const { sha256, sizeBytes } = computeFileSha256(resolved);
  return {
    path: resolved,
    fileName: basename(resolved),
    sizeBytes,
    sha256,
    syntaxChecked: true,
  };
}

function buildSshBaseArgs(): string[] {
  return [
    '-T',
    '-o',
    'BatchMode=yes',
    '-o',
    'ConnectTimeout=15',
    '-o',
    'ServerAliveInterval=15',
    '-o',
    'ServerAliveCountMax=3',
  ];
}

function getRemotePaths(target: OrderedFleetUpgradeTarget, stagingId: string): {
  readonly stagingDir: string;
  readonly scpStagingDir: string;
  readonly stagedHostPath: string;
  readonly stagedCliPath: string;
  readonly stagedInstallerPath: string;
  readonly defaultDataDir: string;
} {
  if (!SAFE_STAGING_ID_RE.test(stagingId)) {
    throw new Error(`Invalid stagingId "${stagingId}".`);
  }
  if (target.platform === 'win32') {
    const relDir = `.gemini/config/antigravity-remote/staging/${stagingId}`;
    const psDataDir = target.dataDir
      ? validateSafeRemotePath(target.dataDir, 'remote dataDir')
      : '$HOME\\.gemini\\config\\antigravity-remote';
    const psStaging = `$HOME\\.gemini\\config\\antigravity-remote\\staging\\${stagingId}`;
    return {
      stagingDir: psStaging,
      scpStagingDir: relDir,
      stagedHostPath: `${psStaging}\\antigravity-remote-host.mjs`,
      stagedCliPath: `${psStaging}\\antigravity-remote-cli.mjs`,
      stagedInstallerPath: `${psStaging}\\install-host-service.ps1`,
      defaultDataDir: psDataDir,
    };
  }
  const posixDataDir = target.dataDir
    ? validateSafeRemotePath(target.dataDir, 'remote dataDir')
    : '~/.gemini/config/antigravity-remote';
  const relDir = `.gemini/config/antigravity-remote/staging/${stagingId}`;
  const posixStaging = `$HOME/${relDir}`;
  return {
    stagingDir: posixStaging,
    scpStagingDir: relDir,
    stagedHostPath: `${posixStaging}/antigravity-remote-host.mjs`,
    stagedCliPath: `${posixStaging}/antigravity-remote-cli.mjs`,
    stagedInstallerPath: `${posixStaging}/install-host-service.sh`,
    defaultDataDir: posixDataDir,
  };
}

export function expandWinPathExpr(raw: string): string {
  if (raw.startsWith('$HOME\\')) {
    return `Join-Path $HOME ${quotePowerShellSingle(raw.slice('$HOME\\'.length))}`;
  }
  return quotePowerShellSingle(raw);
}

export function expandPosixPathExpr(raw: string): string {
  if (raw.startsWith('$HOME/')) {
    const rest = raw.slice('$HOME/'.length);
    return rest ? `"$HOME"/${quotePosixSingle(rest)}` : '"$HOME"';
  }
  if (raw.startsWith('~/')) {
    const rest = raw.slice(2);
    return rest ? `"$HOME"/${quotePosixSingle(rest)}` : '"$HOME"';
  }
  return quotePosixSingle(raw);
}

async function defaultCopyToRemote(
  execCommand: CommandRunner,
  req: {
    readonly target: OrderedFleetUpgradeTarget;
    readonly sshTarget: string;
    readonly localPath: string;
    readonly remotePath: string;
  },
): Promise<void> {
  const safeTarget = validateSshTarget(req.sshTarget);
  validateSafeRemotePath(req.remotePath, 'remote staging path');
  const scpArgs = [
    '-o',
    'BatchMode=yes',
    '-o',
    'ConnectTimeout=15',
    '--',
    req.localPath,
    `${safeTarget}:${req.remotePath}`,
  ];
  const res = await execCommand('scp', scpArgs, { timeoutMs: 120_000 });
  if (res.exitCode !== 0) {
    throw new Error(
      `scp upload to "${safeTarget}:${req.remotePath}" failed (exit=${res.exitCode}): ${(res.stderr || res.stdout).trim()}`,
    );
  }
}

async function defaultComputeRemoteSha256(
  execCommand: CommandRunner,
  req: {
    readonly target: OrderedFleetUpgradeTarget;
    readonly sshTarget: string;
    readonly remotePath: string;
  },
): Promise<string> {
  const safeTarget = validateSshTarget(req.sshTarget);
  validateSafeRemotePath(req.remotePath, 'remote SHA-256 path');
  let remoteCmd: string;
  if (req.target.platform === 'win32') {
    const pathExpr = expandWinPathExpr(req.remotePath);
    const psExpr = `(Get-FileHash -Algorithm SHA256 -LiteralPath (${pathExpr})).Hash.ToLowerInvariant()`;
    remoteCmd = buildRemoteWinPowerShellCmd(psExpr);
  } else {
    const pathExpr = expandPosixPathExpr(req.remotePath);
    remoteCmd = `node -e 'const fs=require("node:fs"),c=require("node:crypto");process.stdout.write(c.createHash("sha256").update(fs.readFileSync(process.argv[1])).digest("hex"))' ${pathExpr}`;
  }
  const res = await execCommand('ssh', [...buildSshBaseArgs(), '--', safeTarget, remoteCmd], {
    timeoutMs: 30_000,
  });
  if (res.exitCode !== 0) {
    throw new Error(
      `Remote SHA-256 verification command failed on "${safeTarget}" (exit=${res.exitCode}): ${(res.stderr || res.stdout).trim()}`,
    );
  }
  const hex = extractSha256Hex(res.stdout);
  if (!hex) {
    throw new Error(
      `Remote SHA-256 verification returned non-hex output on "${safeTarget}": ${res.stdout.trim().slice(0, 120)}`,
    );
  }
  return hex;
}

async function defaultRunInstallerUpgrade(
  execCommand: CommandRunner,
  req: {
    readonly target: OrderedFleetUpgradeTarget;
    readonly sshTarget?: string | undefined;
    readonly stagedHostPath: string;
    readonly stagedCliPath?: string | undefined;
    readonly installerPath: string;
    readonly dataDir?: string | undefined;
  },
): Promise<ExecCommandResult> {
  if (req.target.isLocal) {
    if (req.target.platform === 'win32') {
      const psArgs = [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        req.installerPath,
        '-SourceBundle',
        req.stagedHostPath,
        ...(req.stagedCliPath ? ['-CliBundle', req.stagedCliPath] : []),
        ...(req.dataDir ? ['-DataDir', req.dataDir] : []),
        '-UpgradeOnly',
      ];
      return execCommand('powershell', psArgs, { timeoutMs: 120_000 });
    }
    const shArgs = [
      req.installerPath,
      '--source',
      req.stagedHostPath,
      ...(req.stagedCliPath ? ['--cli-source', req.stagedCliPath] : []),
      ...(req.dataDir ? ['--data-dir', req.dataDir] : []),
      '--upgrade-only',
    ];
    return execCommand('bash', shArgs, { timeoutMs: 120_000 });
  }

  const safeTarget = validateSshTarget(req.sshTarget ?? '');
  if (req.target.platform === 'win32') {
    const instExpr = expandWinPathExpr(validateSafeRemotePath(req.installerPath, 'remote installerPath'));
    const hostExpr = expandWinPathExpr(validateSafeRemotePath(req.stagedHostPath, 'remote stagedHostPath'));
    const cliClause = req.stagedCliPath
      ? ` -CliBundle (${expandWinPathExpr(validateSafeRemotePath(req.stagedCliPath, 'remote stagedCliPath'))})`
      : '';
    const dataClause = req.dataDir
      ? ` -DataDir (${expandWinPathExpr(validateSafeRemotePath(req.dataDir, 'remote dataDir'))})`
      : '';
    const psScript = `& (${instExpr}) -SourceBundle (${hostExpr})${cliClause}${dataClause} -UpgradeOnly`;
    const remoteCmd = buildRemoteWinPowerShellCmd(psScript, { bypassPolicy: true });
    return execCommand('ssh', [...buildSshBaseArgs(), '--', safeTarget, remoteCmd], {
      timeoutMs: 120_000,
    });
  }

  const instExpr = expandPosixPathExpr(validateSafeRemotePath(req.installerPath, 'remote installerPath'));
  const hostExpr = expandPosixPathExpr(validateSafeRemotePath(req.stagedHostPath, 'remote stagedHostPath'));
  const cliClause = req.stagedCliPath
    ? ` --cli-source ${expandPosixPathExpr(validateSafeRemotePath(req.stagedCliPath, 'remote stagedCliPath'))}`
    : '';
  const dataClause = req.dataDir
    ? ` --data-dir ${expandPosixPathExpr(validateSafeRemotePath(req.dataDir, 'remote dataDir'))}`
    : '';
  const remoteCmd = `bash ${instExpr} --source ${hostExpr}${cliClause}${dataClause} --upgrade-only`;
  return execCommand('ssh', [...buildSshBaseArgs(), '--', safeTarget, remoteCmd], {
    timeoutMs: 120_000,
  });
}

async function defaultRollbackHost(
  execCommand: CommandRunner,
  req: {
    readonly target: OrderedFleetUpgradeTarget;
    readonly sshTarget?: string | undefined;
    readonly dataDir?: string | undefined;
  },
): Promise<ExecCommandResult> {
  if (req.target.platform === 'win32') {
    const dataDirExpr = req.dataDir
      ? expandWinPathExpr(validateSafeRemotePath(req.dataDir, 'dataDir'))
      : "Join-Path $HOME '.gemini\\config\\antigravity-remote'";
    const psBody = [
      `$ErrorActionPreference='Stop'`,
      `$d=(${dataDirExpr})`,
      `$bin=Join-Path $d 'bin'`,
      `$cur=Join-Path $bin 'antigravity-remote-host.mjs'`,
      `$prev=Join-Path $bin 'antigravity-remote-host.prev.mjs'`,
      `if (-not (Test-Path -LiteralPath $prev -PathType Leaf)) { throw "Rollback backup missing: $prev" }`,
      `$principal=[System.Security.Principal.WindowsIdentity]::GetCurrent().Name`,
      `if (Get-Command Stop-ScheduledTask -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName 'AntiGravityRemoteHost' -ErrorAction SilentlyContinue; if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) { $deadline=(Get-Date).AddSeconds(10); while ((Get-Date) -lt $deadline) { $t=Get-ScheduledTask -TaskName 'AntiGravityRemoteHost' -ErrorAction SilentlyContinue; if (-not $t -or $t.State -ne 'Running') { break }; Start-Sleep -Milliseconds 300 } } }`,
      `Copy-Item -LiteralPath $prev -Destination $cur -Force`,
      `& icacls $cur /inheritance:r /grant:r "\${principal}:(F)" | Out-Null`,
      `if ($LASTEXITCODE -ne 0) { throw "Failed to harden owner-only ACL on $cur" }`,
      `$cliPrev=Join-Path $bin 'antigravity-remote-cli.prev.mjs'`,
      `$cliCur=Join-Path $bin 'antigravity-remote-cli.mjs'`,
      `if (Test-Path -LiteralPath $cliPrev -PathType Leaf) { Copy-Item -LiteralPath $cliPrev -Destination $cliCur -Force; & icacls $cliCur /inheritance:r /grant:r "\${principal}:(F)" | Out-Null; if ($LASTEXITCODE -ne 0) { throw "Failed to harden owner-only ACL on $cliCur" } }`,
      `if (Get-Command Start-ScheduledTask -ErrorAction SilentlyContinue) { Start-ScheduledTask -TaskName 'AntiGravityRemoteHost' }`,
      `Write-Output 'rollback-restored'`,
    ].join('; ');

    if (req.target.isLocal) {
      return execCommand(
        'powershell',
        [
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'Bypass',
          '-EncodedCommand',
          encodePowerShellCommand(psBody),
        ],
        { timeoutMs: 60_000 },
      );
    }
    const safeTarget = validateSshTarget(req.sshTarget ?? '');
    const remoteCmd = buildRemoteWinPowerShellCmd(psBody, { bypassPolicy: true });
    return execCommand('ssh', [...buildSshBaseArgs(), '--', safeTarget, remoteCmd], {
      timeoutMs: 60_000,
    });
  }

  const dataDirExpr = req.dataDir
    ? expandPosixPathExpr(validateSafeRemotePath(req.dataDir, 'dataDir'))
    : '"$HOME/.gemini/config/antigravity-remote"';
  const shBody = [
    `set -euo pipefail`,
    `D=${dataDirExpr}`,
    `PREV="$D/antigravity-remote-host.prev.mjs"`,
    `CUR="$D/antigravity-remote-host.mjs"`,
    `test -f "$PREV"`,
    `if command -v systemctl >/dev/null 2>&1 && test -f "$HOME/.config/systemd/user/antigravity-remote-host.service"; then systemctl --user stop antigravity-remote-host.service || true; fi`,
    `if command -v launchctl >/dev/null 2>&1 && test -f "$HOME/Library/LaunchAgents/com.radux.antigravity-remote-host.plist"; then launchctl unload "$HOME/Library/LaunchAgents/com.radux.antigravity-remote-host.plist" || true; fi`,
    `cp "$PREV" "$CUR"`,
    `chmod 0700 "$CUR"`,
    `if test -f "$D/bin/antigravity-remote-cli.prev.mjs"; then cp "$D/bin/antigravity-remote-cli.prev.mjs" "$D/bin/antigravity-remote-cli.mjs"; chmod 0700 "$D/bin/antigravity-remote-cli.mjs"; fi`,
    `if command -v systemctl >/dev/null 2>&1 && test -f "$HOME/.config/systemd/user/antigravity-remote-host.service"; then systemctl --user start antigravity-remote-host.service; fi`,
    `if command -v launchctl >/dev/null 2>&1 && test -f "$HOME/Library/LaunchAgents/com.radux.antigravity-remote-host.plist"; then launchctl load "$HOME/Library/LaunchAgents/com.radux.antigravity-remote-host.plist"; fi`,
    `echo rollback-restored`,
  ].join('; ');

  if (req.target.isLocal) {
    return execCommand('bash', ['-c', shBody], { timeoutMs: 60_000 });
  }
  const safeTarget = validateSshTarget(req.sshTarget ?? '');
  return execCommand('ssh', [...buildSshBaseArgs(), '--', safeTarget, `bash -c ${quotePosixSingle(shBody)}`], {
    timeoutMs: 60_000,
  });
}

async function ensureRemoteStagingDir(
  execCommand: CommandRunner,
  target: OrderedFleetUpgradeTarget,
  sshTarget: string,
  stagingDir: string,
): Promise<void> {
  const safeTarget = validateSshTarget(sshTarget);
  validateSafeRemotePath(stagingDir, 'remote staging directory');
  const remoteCmd =
    target.platform === 'win32'
      ? (() => {
          const psExpr = [
            `$ErrorActionPreference='Stop'`,
            `$s=(${expandWinPathExpr(stagingDir)})`,
            `New-Item -ItemType Directory -Path $s -Force | Out-Null`,
            `$principal=[System.Security.Principal.WindowsIdentity]::GetCurrent().Name`,
            `& icacls $s /inheritance:r /grant:r "\${principal}:(OI)(CI)(F)" | Out-Null`,
            `if ($LASTEXITCODE -ne 0) { throw "Failed to harden owner-only ACL on staging directory: $s" }`,
          ].join('; ');
          return buildRemoteWinPowerShellCmd(psExpr);
        })()
      : `mkdir -p ${expandPosixPathExpr(stagingDir)} && chmod 0700 ${expandPosixPathExpr(stagingDir)}`;
  const res = await execCommand('ssh', [...buildSshBaseArgs(), '--', safeTarget, remoteCmd], {
    timeoutMs: 30_000,
  });
  if (res.exitCode !== 0) {
    throw new Error(
      `Failed to create remote staging directory on "${safeTarget}" (exit=${res.exitCode}): ${(res.stderr || res.stdout).trim()}`,
    );
  }
}

/**
 * Builds `FleetUpgradeTarget[]` from `known-hosts.json`, optional live `HostCard[]` from Local Hub,
 * and optional local host metadata.
 */
export function buildFleetUpgradeTargetsFromHosts(opts: {
  readonly knownHosts: readonly KnownHostEntry[];
  readonly liveHosts?: readonly HostCard[] | undefined;
  readonly localHost?:
    | {
        readonly hostId: string;
        readonly displayName: string;
        readonly platform: HostPlatform;
        readonly currentVersion?: string | undefined;
        readonly dataDir?: string | undefined;
      }
    | undefined;
}): FleetUpgradeTarget[] {
  const liveById = new Map<string, HostCard>();
  for (const h of opts.liveHosts ?? []) {
    liveById.set(h.hostId, h);
  }

  const out: FleetUpgradeTarget[] = [];
  const seen = new Set<string>();

  for (const entry of opts.knownHosts) {
    if (opts.localHost && entry.hostId === opts.localHost.hostId) continue;
    if (seen.has(entry.hostId)) continue;
    seen.add(entry.hostId);

    const liveCard = liveById.get(entry.hostId);
    const card = liveCard ?? entry.cachedCard;
    const allTransports = [
      entry.transport,
      ...(entry.transports ?? []),
      ...(entry.fallbackTransports ?? []),
    ];
    const sshTransport = allTransports.find((t) => t.kind === 'ssh-stdio' || Boolean(t.sshAlias));
    const sshTarget =
      sshTransport?.sshAlias?.trim() ||
      (sshTransport?.kind === 'ssh-stdio' ? sshTransport.endpoint.trim() : undefined) ||
      allTransports.find((t) => t.overlayDnsName)?.overlayDnsName?.trim() ||
      entry.displayName.trim();
    const remoteShell = sshTransport?.remoteShell;
    const platform: HostPlatform =
      card?.resources.platform ??
      (remoteShell === 'win-cmd' || remoteShell === 'win-pwsh' ? 'win32' : 'linux');

    out.push({
      hostId: entry.hostId,
      displayName: card?.displayName ?? entry.displayName,
      platform,
      isLocal: false,
      ...(sshTarget ? { sshTarget } : {}),
      ...(remoteShell ? { remoteShell } : {}),
      ...(card?.daemonVersion ? { currentVersion: card.daemonVersion } : {}),
    });
  }

  if (opts.localHost && !seen.has(opts.localHost.hostId)) {
    const liveLocal = liveById.get(opts.localHost.hostId);
    out.push({
      hostId: opts.localHost.hostId,
      displayName: opts.localHost.displayName,
      platform: opts.localHost.platform,
      isLocal: true,
      ...(opts.localHost.dataDir ? { dataDir: opts.localHost.dataDir } : {}),
      ...(liveLocal?.daemonVersion ?? opts.localHost.currentVersion
        ? { currentVersion: liveLocal?.daemonVersion ?? opts.localHost.currentVersion }
        : {}),
    });
  }

  return out;
}

/**
 * Orchestrates an ordered Canary -> Remote -> Local rolling fleet upgrade with:
 *   1. Local `node --check` + SHA-256 pre-validation BEFORE touching any host.
 *   2. Strict SSH alias validation (no leading `-`, no shell metacharacters, `shell: false`).
 *   3. Remote staging + SHA-256 verification BEFORE stopping the service.
 *   4. Non-destructive `-UpgradeOnly` / `--upgrade-only` installer execution.
 *   5. Post-upgrade health probe (`host/card` + `daemonVersion` / reachability).
 *   6. Automatic `.prev.mjs` rollback + immediate rollout abort on any post-upgrade probe failure.
 */
export async function runFleetUpgrade(
  options: RunFleetUpgradeOptions,
): Promise<FleetUpgradeReport> {
  const startedAt = new Date().toISOString();
  const execCommand = options.executors?.execCommand ?? defaultExecCommand;
  const nodeBinary = options.nodeBinary ?? process.execPath;
  const dryRun = options.dryRun === true;
  const stagingId = options.stagingId ?? `upgrade-${randomBytes(6).toString('hex')}`;
  if (!SAFE_STAGING_ID_RE.test(stagingId)) {
    throw new Error(`Invalid stagingId "${stagingId}".`);
  }

  // 1. Order targets strictly: Canary -> Remaining Remotes -> Local
  const planOrder = orderFleetUpgradeTargets(options.targets, {
    hostsFilter: options.hostsFilter,
    canaryHost: options.canaryHost,
    skipLocal: options.skipLocal,
  });

  // 2. Validate ALL remote SSH targets & optional dataDirs upfront (even in --dry-run!) so unsafe inputs fail closed immediately
  for (const target of planOrder) {
    if (target.dataDir) {
      validateSafeRemotePath(target.dataDir, `dataDir for ${target.displayName} (${target.hostId})`);
    }
    if (!target.isLocal) {
      if (!target.sshTarget) {
        throw new UnsafeSshTargetError(
          `Remote host "${target.displayName}" (${target.hostId}) has no configured SSH target/alias for rolling upgrade.`,
        );
      }
      validateSshTarget(target.sshTarget, `SSH target for ${target.displayName} (${target.hostId})`);
    }
  }

  // 3. Pre-validate local bundles with `node --check` + SHA-256 BEFORE touching any host
  const hostBundle = await prevalidateLocalBundle(options.sourceHostPath, execCommand, nodeBinary);
  const cliBundle = options.sourceCliPath
    ? await prevalidateLocalBundle(options.sourceCliPath, execCommand, nodeBinary)
    : undefined;

  const installerSearchDirs = [
    resolve(dirname(hostBundle.path), '..', 'scripts'),
  ];
  const resolvedInstaller = resolveUpgradeInstallerPaths(
    options.sourceInstallerPath,
    installerSearchDirs,
  );
  const installer: LocalInstallerInfo = {
    ...resolvedInstaller,
    ...(resolvedInstaller.windowsPath && existsSync(resolvedInstaller.windowsPath)
      ? { windowsSha256: computeFileSha256(resolvedInstaller.windowsPath).sha256 }
      : {}),
    ...(resolvedInstaller.posixPath && existsSync(resolvedInstaller.posixPath)
      ? { posixSha256: computeFileSha256(resolvedInstaller.posixPath).sha256 }
      : {}),
  };

  // Fail closed upfront if any selected target lacks its required platform installer script
  for (const target of planOrder) {
    const requiredInstaller =
      target.platform === 'win32' ? installer.windowsPath : installer.posixPath;
    if (!requiredInstaller || !existsSync(requiredInstaller)) {
      const expectedName =
        target.platform === 'win32' ? 'install-host-service.ps1' : 'install-host-service.sh';
      throw new Error(
        `Required installer script "${expectedName}" for host "${target.displayName}" (${target.platform}) was not found. Pass --source-installer <path>.`,
      );
    }
  }

  // 4. Dry-run returns exact ordered plan + verified local hashes with ZERO mutations
  if (dryRun) {
    const dryResults: FleetUpgradeHostResult[] = planOrder.map((target) => ({
      orderIndex: target.orderIndex,
      role: target.role,
      hostId: target.hostId,
      displayName: target.displayName,
      platform: target.platform,
      isLocal: target.isLocal,
      ...(target.sshTarget ? { sshTarget: target.sshTarget } : {}),
      status: 'planned',
      sha256Verified: true,
      serviceStopped: false,
      ...(target.currentVersion ? { previousVersion: target.currentVersion } : {}),
      rollbackAttempted: false,
      detail: target.isLocal
        ? 'dry-run: local -UpgradeOnly plan validated (no changes made)'
        : `dry-run: stage via ${target.sshTarget}, verify sha256:${hostBundle.sha256.slice(0, 12)}, upgrade, probe`,
    }));
    return {
      ok: true,
      dryRun: true,
      aborted: false,
      startedAt,
      finishedAt: new Date().toISOString(),
      hostBundle,
      ...(cliBundle ? { cliBundle } : {}),
      installer,
      planOrder,
      results: dryResults,
    };
  }

  const copyToRemote =
    options.executors?.copyToRemote ??
    ((req) => defaultCopyToRemote(execCommand, req));
  const computeRemoteSha256 =
    options.executors?.computeRemoteSha256 ??
    ((req) => defaultComputeRemoteSha256(execCommand, req));
  const runInstallerUpgrade =
    options.executors?.runInstallerUpgrade ??
    ((req) => defaultRunInstallerUpgrade(execCommand, req));
  const rollbackHost =
    options.executors?.rollbackHost ??
    ((req) => defaultRollbackHost(execCommand, req));
  const probeHostHealth = options.executors?.probeHostHealth;
  const probeAttempts = Math.max(1, options.probeAttempts ?? 3);
  const probeRetryDelayMs = Math.max(0, options.probeRetryDelayMs ?? 1500);

  const results: FleetUpgradeHostResult[] = [];
  let aborted = false;
  let abortedAtHostId: string | undefined;
  let abortReason = '';

  for (const target of planOrder) {
    if (aborted) {
      results.push({
        orderIndex: target.orderIndex,
        role: target.role,
        hostId: target.hostId,
        displayName: target.displayName,
        platform: target.platform,
        isLocal: target.isLocal,
        ...(target.sshTarget ? { sshTarget: target.sshTarget } : {}),
        status: 'skipped',
        sha256Verified: false,
        serviceStopped: false,
        ...(target.currentVersion ? { previousVersion: target.currentVersion } : {}),
        rollbackAttempted: false,
        detail: abortReason,
      });
      continue;
    }

    const localInstallerForTarget =
      target.platform === 'win32' ? installer.windowsPath! : installer.posixPath!;
    const localInstallerSha256 =
      (target.platform === 'win32' ? installer.windowsSha256 : installer.posixSha256) ??
      computeFileSha256(localInstallerForTarget).sha256;

    let sha256Verified = target.isLocal;
    let remoteHostSha256: string | undefined;
    let remoteCliSha256: string | undefined;
    let remoteInstallerSha256: string | undefined;
    let serviceStopped = false;
    let stagedHostPath = hostBundle.path;
    let stagedCliPath = cliBundle?.path;
    let effectiveInstallerPath = localInstallerForTarget;

    try {
      if (!target.isLocal) {
        const sshTarget = validateSshTarget(target.sshTarget!);
        const rPaths = getRemotePaths(target, stagingId);

        // Create remote staging dir when using default copy/ssh flow
        if (!options.executors?.copyToRemote) {
          await ensureRemoteStagingDir(execCommand, target, sshTarget, rPaths.stagingDir);
        }

        // Stage host bundle, optional CLI bundle, and required platform installer script
        await copyToRemote({
          target,
          sshTarget,
          localPath: hostBundle.path,
          remotePath: `${rPaths.scpStagingDir}/antigravity-remote-host.mjs`,
        });
        stagedHostPath = rPaths.stagedHostPath;

        if (cliBundle) {
          await copyToRemote({
            target,
            sshTarget,
            localPath: cliBundle.path,
            remotePath: `${rPaths.scpStagingDir}/antigravity-remote-cli.mjs`,
          });
          stagedCliPath = rPaths.stagedCliPath;
        }

        const installerName =
          target.platform === 'win32' ? 'install-host-service.ps1' : 'install-host-service.sh';
        await copyToRemote({
          target,
          sshTarget,
          localPath: localInstallerForTarget,
          remotePath: `${rPaths.scpStagingDir}/${installerName}`,
        });
        effectiveInstallerPath = rPaths.stagedInstallerPath;

        // CRITICAL: Verify remote SHA-256 of host, CLI, AND installer BEFORE stopping the service!
        remoteHostSha256 = await computeRemoteSha256({
          target,
          sshTarget,
          remotePath: stagedHostPath,
        });
        if (!sha256HexEquals(remoteHostSha256, hostBundle.sha256)) {
          aborted = true;
          abortedAtHostId = target.hostId;
          abortReason = `Aborted after SHA-256 mismatch on ${target.displayName} (${target.hostId})`;
          results.push({
            orderIndex: target.orderIndex,
            role: target.role,
            hostId: target.hostId,
            displayName: target.displayName,
            platform: target.platform,
            isLocal: false,
            sshTarget,
            status: 'failed',
            sha256Verified: false,
            remoteHostSha256,
            serviceStopped: false,
            ...(target.currentVersion ? { previousVersion: target.currentVersion } : {}),
            rollbackAttempted: false,
            error: `Remote host bundle SHA-256 mismatch (expected ${hostBundle.sha256}, got ${remoteHostSha256}); aborted BEFORE stopping service.`,
          });
          continue;
        }

        if (cliBundle && stagedCliPath) {
          remoteCliSha256 = await computeRemoteSha256({
            target,
            sshTarget,
            remotePath: stagedCliPath,
          });
          if (!sha256HexEquals(remoteCliSha256, cliBundle.sha256)) {
            aborted = true;
            abortedAtHostId = target.hostId;
            abortReason = `Aborted after CLI SHA-256 mismatch on ${target.displayName} (${target.hostId})`;
            results.push({
              orderIndex: target.orderIndex,
              role: target.role,
              hostId: target.hostId,
              displayName: target.displayName,
              platform: target.platform,
              isLocal: false,
              sshTarget,
              status: 'failed',
              sha256Verified: false,
              remoteHostSha256,
              remoteCliSha256,
              serviceStopped: false,
              ...(target.currentVersion ? { previousVersion: target.currentVersion } : {}),
              rollbackAttempted: false,
              error: `Remote CLI bundle SHA-256 mismatch (expected ${cliBundle.sha256}, got ${remoteCliSha256}); aborted BEFORE stopping service.`,
            });
            continue;
          }
        }

        remoteInstallerSha256 = await computeRemoteSha256({
          target,
          sshTarget,
          remotePath: effectiveInstallerPath,
        });
        if (!sha256HexEquals(remoteInstallerSha256, localInstallerSha256)) {
          aborted = true;
          abortedAtHostId = target.hostId;
          abortReason = `Aborted after installer SHA-256 mismatch on ${target.displayName} (${target.hostId})`;
          results.push({
            orderIndex: target.orderIndex,
            role: target.role,
            hostId: target.hostId,
            displayName: target.displayName,
            platform: target.platform,
            isLocal: false,
            sshTarget,
            status: 'failed',
            sha256Verified: false,
            remoteHostSha256,
            ...(remoteCliSha256 ? { remoteCliSha256 } : {}),
            remoteInstallerSha256,
            serviceStopped: false,
            ...(target.currentVersion ? { previousVersion: target.currentVersion } : {}),
            rollbackAttempted: false,
            error: `Remote installer script SHA-256 mismatch (expected ${localInstallerSha256}, got ${remoteInstallerSha256}); aborted BEFORE stopping service.`,
          });
          continue;
        }

        sha256Verified = true;
      }

      // Invoke -UpgradeOnly / --upgrade-only installer (service stop + backup .prev.mjs + swap + start)
      serviceStopped = true;
      const upgradeRes = await runInstallerUpgrade({
        target,
        ...(target.sshTarget ? { sshTarget: target.sshTarget } : {}),
        stagedHostPath,
        ...(stagedCliPath ? { stagedCliPath } : {}),
        installerPath: effectiveInstallerPath,
        ...(target.dataDir ? { dataDir: target.dataDir } : {}),
      });

      if (upgradeRes.exitCode !== 0) {
        const upgradeErr = `Upgrade installer failed on ${target.displayName} (exit=${upgradeRes.exitCode}): ${(upgradeRes.stderr || upgradeRes.stdout).trim()}`;
        let rollbackSucceeded = false;
        let rollbackOutput = '';
        try {
          const rbRes = await rollbackHost({
            target,
            ...(target.sshTarget ? { sshTarget: target.sshTarget } : {}),
            ...(target.dataDir ? { dataDir: target.dataDir } : {}),
          });
          rollbackSucceeded = rbRes.exitCode === 0;
          rollbackOutput = (rbRes.stdout || rbRes.stderr).trim();
        } catch (rbErr) {
          rollbackSucceeded = false;
          rollbackOutput = rbErr instanceof Error ? rbErr.message : String(rbErr);
        }

        aborted = true;
        abortedAtHostId = target.hostId;
        abortReason = `Aborted after upgrade failure on ${target.displayName} (${target.hostId})`;
        results.push({
          orderIndex: target.orderIndex,
          role: target.role,
          hostId: target.hostId,
          displayName: target.displayName,
          platform: target.platform,
          isLocal: target.isLocal,
          ...(target.sshTarget ? { sshTarget: target.sshTarget } : {}),
          status: rollbackSucceeded ? 'rolled_back' : 'rollback_failed',
          sha256Verified,
          ...(remoteHostSha256 ? { remoteHostSha256 } : {}),
          ...(remoteCliSha256 ? { remoteCliSha256 } : {}),
          ...(remoteInstallerSha256 ? { remoteInstallerSha256 } : {}),
          serviceStopped: true,
          probeHealthy: false,
          ...(target.currentVersion ? { previousVersion: target.currentVersion } : {}),
          rollbackAttempted: true,
          rollbackSucceeded,
          ...(rollbackOutput ? { rollbackOutput } : {}),
          error: upgradeErr,
        });
        continue;
      }

      // Post-upgrade health probe (`host/card` + `daemonVersion` / reachable check)
      let probeRes: HostHealthProbeResult = {
        healthy: true,
        reachable: true,
        ...(options.expectedVersion ? { daemonVersion: options.expectedVersion } : {}),
      };

      if (probeHostHealth) {
        for (let attempt = 1; attempt <= probeAttempts; attempt += 1) {
          try {
            probeRes = await probeHostHealth({
              target,
              ...(options.expectedVersion ? { expectedVersion: options.expectedVersion } : {}),
            });
          } catch (probeErr) {
            probeRes = {
              healthy: false,
              reachable: false,
              error: probeErr instanceof Error ? probeErr.message : String(probeErr),
            };
          }
          if (
            probeRes.healthy &&
            probeRes.reachable &&
            (!options.expectedVersion ||
              !probeRes.daemonVersion ||
              probeRes.daemonVersion === options.expectedVersion)
          ) {
            break;
          }
          if (attempt < probeAttempts) {
            await sleep(probeRetryDelayMs);
          }
        }

        if (
          probeRes.healthy &&
          probeRes.reachable &&
          options.expectedVersion &&
          probeRes.daemonVersion &&
          probeRes.daemonVersion !== options.expectedVersion
        ) {
          probeRes = {
            ...probeRes,
            healthy: false,
            error: `Daemon version mismatch after upgrade (expected ${options.expectedVersion}, got ${probeRes.daemonVersion}).`,
          };
        }
      }

      if (!probeRes.healthy || !probeRes.reachable) {
        // Automatic rollback to .prev.mjs + restart + ABORT remaining hosts!
        let rollbackSucceeded = false;
        let rollbackOutput = '';
        try {
          const rbRes = await rollbackHost({
            target,
            ...(target.sshTarget ? { sshTarget: target.sshTarget } : {}),
            ...(target.dataDir ? { dataDir: target.dataDir } : {}),
          });
          rollbackSucceeded = rbRes.exitCode === 0;
          rollbackOutput = (rbRes.stdout || rbRes.stderr).trim();
        } catch (rbErr) {
          rollbackSucceeded = false;
          rollbackOutput = rbErr instanceof Error ? rbErr.message : String(rbErr);
        }

        aborted = true;
        abortedAtHostId = target.hostId;
        abortReason = `Aborted after post-upgrade health probe failure on ${target.displayName} (${target.hostId})`;
        results.push({
          orderIndex: target.orderIndex,
          role: target.role,
          hostId: target.hostId,
          displayName: target.displayName,
          platform: target.platform,
          isLocal: target.isLocal,
          ...(target.sshTarget ? { sshTarget: target.sshTarget } : {}),
          status: rollbackSucceeded ? 'rolled_back' : 'rollback_failed',
          sha256Verified,
          ...(remoteHostSha256 ? { remoteHostSha256 } : {}),
          ...(remoteCliSha256 ? { remoteCliSha256 } : {}),
          ...(remoteInstallerSha256 ? { remoteInstallerSha256 } : {}),
          serviceStopped: true,
          probeHealthy: false,
          ...(target.currentVersion ? { previousVersion: target.currentVersion } : {}),
          ...(probeRes.daemonVersion ? { daemonVersion: probeRes.daemonVersion } : {}),
          rollbackAttempted: true,
          rollbackSucceeded,
          ...(rollbackOutput ? { rollbackOutput } : {}),
          error:
            probeRes.error ||
            `Post-upgrade health probe failed for ${target.displayName} (${target.hostId}).`,
        });
        continue;
      }

      results.push({
        orderIndex: target.orderIndex,
        role: target.role,
        hostId: target.hostId,
        displayName: target.displayName,
        platform: target.platform,
        isLocal: target.isLocal,
        ...(target.sshTarget ? { sshTarget: target.sshTarget } : {}),
        status: 'upgraded',
        sha256Verified,
        ...(remoteHostSha256 ? { remoteHostSha256 } : {}),
        ...(remoteCliSha256 ? { remoteCliSha256 } : {}),
        ...(remoteInstallerSha256 ? { remoteInstallerSha256 } : {}),
        serviceStopped: true,
        probeHealthy: true,
        ...(target.currentVersion ? { previousVersion: target.currentVersion } : {}),
        ...(probeRes.daemonVersion ? { daemonVersion: probeRes.daemonVersion } : {}),
        rollbackAttempted: false,
        detail: probeRes.daemonVersion
          ? `healthy (v${probeRes.daemonVersion}${probeRes.activeTransport ? ` via ${probeRes.activeTransport}` : ''})`
          : 'healthy',
      });
    } catch (err) {
      aborted = true;
      abortedAtHostId = target.hostId;
      const errMsg = err instanceof Error ? err.message : String(err);
      abortReason = `Aborted after error on ${target.displayName} (${target.hostId})`;
      results.push({
        orderIndex: target.orderIndex,
        role: target.role,
        hostId: target.hostId,
        displayName: target.displayName,
        platform: target.platform,
        isLocal: target.isLocal,
        ...(target.sshTarget ? { sshTarget: target.sshTarget } : {}),
        status: 'failed',
        sha256Verified,
        ...(remoteHostSha256 ? { remoteHostSha256 } : {}),
        ...(remoteCliSha256 ? { remoteCliSha256 } : {}),
        ...(remoteInstallerSha256 ? { remoteInstallerSha256 } : {}),
        serviceStopped,
        ...(target.currentVersion ? { previousVersion: target.currentVersion } : {}),
        rollbackAttempted: false,
        error: errMsg,
      });
    }
  }

  return {
    ok: !aborted && results.every((r) => r.status === 'upgraded'),
    dryRun: false,
    aborted,
    ...(abortedAtHostId ? { abortedAtHostId } : {}),
    startedAt,
    finishedAt: new Date().toISOString(),
    hostBundle,
    ...(cliBundle ? { cliBundle } : {}),
    installer,
    planOrder,
    results,
  };
}
