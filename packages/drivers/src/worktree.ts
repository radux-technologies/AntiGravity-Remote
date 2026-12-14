import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  DEFAULT_MAX_PATCH_BYTES,
  isProcessAlive,
  truncateSnapshot,
  type EphemeralBranchResult,
  type IsolationMode,
  type WorkspaceExport,
} from '@ag-remote/protocol';

const SAFE_GIT_REF_RE = /^[a-zA-Z0-9][a-zA-Z0-9._/@-]{0,127}$/;
const SAFE_SESSION_SEGMENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$/;
const STAGED_DIR_NAME = '.ag-remote-staged';

export const EPHEMERAL_SWARM_BRANCH_RE =
  /^swarm\/[a-zA-Z0-9._-]{1,64}\/[a-z0-9][a-z0-9_-]{0,23}$/;
export const GIT_REMOTE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

const RESERVED_SWARM_REF_SEGMENTS = new Set(['main', 'master', 'head', 'refs', 'tags']);

function sanitizeGitRef(ref: string, label: string): string {
  const trimmed = ref.trim();
  if (
    !trimmed ||
    trimmed.startsWith('-') ||
    trimmed.includes('..') ||
    trimmed.includes('\0') ||
    !SAFE_GIT_REF_RE.test(trimmed)
  ) {
    throw new Error(`Invalid Git ${label}: "${ref}"`);
  }
  return trimmed;
}

function sanitizeSessionSegment(sessionId: string): string {
  const cleaned = sessionId.replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 80);
  if (!cleaned || !SAFE_SESSION_SEGMENT_RE.test(cleaned)) {
    throw new Error(`Invalid sessionId for worktree path/branch: "${sessionId}"`);
  }
  return cleaned;
}

function runGit(
  cwd: string,
  args: readonly string[],
  maxBuffer = 16 * 1024 * 1024,
  env?: NodeJS.ProcessEnv,
): string {
  return execFileSync('git', ['-C', cwd, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
    shell: false,
    encoding: 'utf8',
    maxBuffer,
    ...(env !== undefined ? { env } : {}),
  });
}

function extractGitErrorDetail(err: unknown): string {
  if (err && typeof err === 'object' && 'stderr' in err) {
    const stderr = String((err as { stderr?: unknown }).stderr ?? '').trim();
    if (stderr) return stderr;
  }
  return err instanceof Error ? err.message : String(err);
}

export function isGitRepository(dirPath: string): boolean {
  if (!existsSync(dirPath)) return false;
  try {
    const out = runGit(dirPath, ['rev-parse', '--is-inside-work-tree']).trim();
    return out === 'true';
  } catch {
    return false;
  }
}

export interface WorktreeCreateOptions {
  readonly workspace: WorkspaceExport;
  readonly isolationMode: IsolationMode;
  readonly sessionId: string;
  readonly worktreesBaseDir: string;
  readonly baseBranch?: string | undefined;
  readonly branchPrefix?: string | undefined;
}

export interface WorktreeHandle {
  readonly workspaceId: string;
  readonly workspaceRoot: string;
  readonly isolationMode: IsolationMode;
  readonly workingDir: string;
  readonly branch?: string | undefined;
  readonly baseRef?: string | undefined;
  readonly isManagedWorktree: boolean;
}

/**
 * Prepares the session's working directory according to `isolationMode`.
 *
 * FAIL-CLOSED INVARIANT:
 * If `isolationMode === 'worktree'` and `workspace.isGitRepo === false` (or the directory
 * is not a valid Git working tree), throws an explicit error — NEVER downgrades to `'folder'`.
 */
export function prepareSessionWorktree(opts: WorktreeCreateOptions): WorktreeHandle {
  const { workspace, isolationMode, sessionId } = opts;

  if (!workspace.allowedIsolations.includes(isolationMode)) {
    throw new Error(
      `Isolation mode "${isolationMode}" is not allowed for workspace "${workspace.id}" (allowed: ${workspace.allowedIsolations.join(', ')}).`,
    );
  }

  const workspaceRoot = resolve(workspace.rootPath);
  if (!existsSync(workspaceRoot)) {
    throw new Error(`Workspace root directory does not exist: ${workspaceRoot}`);
  }

  if (isolationMode === 'folder' || isolationMode === 'none') {
    return {
      workspaceId: workspace.id,
      workspaceRoot,
      isolationMode,
      workingDir: workspaceRoot,
      isManagedWorktree: false,
    };
  }

  // isolationMode === 'worktree' -> FAIL CLOSED on non-Git workspace!
  if (!workspace.isGitRepo) {
    throw new Error(
      `Fail-closed worktree error: workspace "${workspace.id}" has isGitRepo=false; refusing to downgrade "worktree" isolation to "folder".`,
    );
  }
  if (!isGitRepository(workspaceRoot)) {
    throw new Error(
      `Fail-closed worktree error: workspace "${workspace.id}" at "${workspaceRoot}" is not a valid Git repository.`,
    );
  }

  const safeSession = sanitizeSessionSegment(sessionId);
  const rawPrefix = opts.branchPrefix ?? 'ag-remote/';
  const prefix = rawPrefix.endsWith('/') ? rawPrefix : `${rawPrefix}/`;
  const branchName = sanitizeGitRef(`${prefix}${safeSession}`, 'branch name');

  const rawBaseRef = opts.baseBranch ?? workspace.defaultBranch ?? 'HEAD';
  const baseRef = sanitizeGitRef(rawBaseRef, 'base ref');

  const baseDir = resolve(opts.worktreesBaseDir);
  mkdirSync(baseDir, { recursive: true });
  const targetPath = join(baseDir, `${workspace.id}-${safeSession}`);

  if (existsSync(targetPath)) {
    throw new Error(`Worktree target path already exists: ${targetPath}`);
  }

  try {
    runGit(workspaceRoot, ['worktree', 'add', '-b', branchName, targetPath, baseRef]);
  } catch (err) {
    const stderr =
      err && typeof err === 'object' && 'stderr' in err
        ? String((err as { stderr?: unknown }).stderr ?? '').trim()
        : err instanceof Error
          ? err.message
          : String(err);
    throw new Error(
      `Failed to create Git worktree (branch="${branchName}", baseRef="${baseRef}"): ${stderr}`,
    );
  }

  return {
    workspaceId: workspace.id,
    workspaceRoot,
    isolationMode: 'worktree',
    workingDir: targetPath,
    branch: branchName,
    baseRef,
    isManagedWorktree: true,
  };
}

export interface WorktreeInspection {
  readonly branch: string;
  readonly headSha: string;
  readonly dirtyFiles: readonly string[];
  readonly isClean: boolean;
}

export function inspectWorktree(workingDir: string): WorktreeInspection {
  const abs = resolve(workingDir);
  if (!isGitRepository(abs)) {
    throw new Error(`Directory is not a Git repository/worktree: ${abs}`);
  }

  const branch = runGit(abs, ['rev-parse', '--abbrev-ref', 'HEAD']).trim();
  const headSha = runGit(abs, ['rev-parse', 'HEAD']).trim();
  const porcelain = runGit(abs, ['status', '--porcelain=v1']);
  const dirtyFiles: string[] = [];

  for (const rawLine of porcelain.split(/\r?\n/)) {
    if (!rawLine) continue;
    const filePart = rawLine.slice(3).trim();
    if (!filePart) continue;
    // Exclude internal staged context folder
    const norm = filePart.replace(/\\/g, '/');
    if (norm === STAGED_DIR_NAME || norm.startsWith(`${STAGED_DIR_NAME}/`)) continue;
    dirtyFiles.push(norm);
  }

  return {
    branch,
    headSha,
    dirtyFiles,
    isClean: dirtyFiles.length === 0,
  };
}

export interface ExportPatchOptions {
  readonly workingDir: string;
  readonly baseRef?: string | undefined;
  readonly maxBytes?: number | undefined;
}

export interface ExportPatchResult {
  readonly patch: string;
  readonly bytes: number;
  readonly truncated: boolean;
  readonly changedFiles: string[];
}

function runGitDiffNoIndex(cwd: string, relFile: string, maxBuffer: number): string {
  try {
    return execFileSync(
      'git',
      ['-C', cwd, 'diff', '--binary', '--no-ext-diff', '--no-index', '--', '/dev/null', relFile],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        encoding: 'utf8',
        maxBuffer,
      },
    );
  } catch (err) {
    // `git diff --no-index` exits with code 1 whenever files differ — stdout holds the valid patch.
    if (err && typeof err === 'object' && 'status' in err && (err as { status?: number }).status === 1) {
      const stdout = (err as { stdout?: string | Buffer }).stdout;
      return typeof stdout === 'string' ? stdout : stdout ? stdout.toString('utf8') : '';
    }
    throw err;
  }
}

/**
 * Exports a `git diff --binary` patch (capped at `maxBytes`, default 2 MiB; `<= 0` = unlimited),
 * including both tracked changes against `baseRef` (default `HEAD`) and new untracked files
 * (excluding `.ag-remote-staged/`).
 */
export function exportWorktreePatch(opts: ExportPatchOptions): ExportPatchResult {
  const abs = resolve(opts.workingDir);
  if (!isGitRepository(abs)) {
    throw new Error(`Cannot export patch: "${abs}" is not a Git repository/worktree.`);
  }

  const maxBytes = opts.maxBytes ?? DEFAULT_MAX_PATCH_BYTES;
  if (!Number.isInteger(maxBytes) || (maxBytes > 0 && maxBytes < 1024)) {
    throw new Error(`Invalid maxBytes for exportWorktreePatch: ${String(maxBytes)}`);
  }

  const unlimited = maxBytes <= 0;
  const baseRef = opts.baseRef ? sanitizeGitRef(opts.baseRef, 'baseRef') : 'HEAD';
  const maxBuffer = unlimited ? 256 * 1024 * 1024 : Math.max(maxBytes * 4, 8 * 1024 * 1024);

  const trackedDiff = runGit(
    abs,
    ['diff', '--binary', '--no-ext-diff', baseRef, '--', '.', `:(exclude)${STAGED_DIR_NAME}`],
    maxBuffer,
  );
  const trackedNamesRaw = runGit(
    abs,
    ['diff', '--name-only', baseRef, '--', '.', `:(exclude)${STAGED_DIR_NAME}`],
    maxBuffer,
  );
  const changedSet = new Set<string>(
    trackedNamesRaw
      .split(/\r?\n/)
      .map((s) => s.trim().replace(/\\/g, '/'))
      .filter(Boolean),
  );

  // Also include untracked non-ignored files outside `.ag-remote-staged/`
  const untrackedRaw = runGit(
    abs,
    ['ls-files', '--others', '--exclude-standard', '--', '.', `:(exclude)${STAGED_DIR_NAME}`],
    maxBuffer,
  );
  const untrackedFiles = untrackedRaw
    .split(/\r?\n/)
    .map((s) => s.trim().replace(/\\/g, '/'))
    .filter((f) => f && f !== STAGED_DIR_NAME && !f.startsWith(`${STAGED_DIR_NAME}/`));

  let combinedPatch = trackedDiff;
  for (const rel of untrackedFiles) {
    changedSet.add(rel);
    if (!unlimited && Buffer.byteLength(combinedPatch, 'utf8') > maxBytes) {
      break;
    }
    const untrackedDiff = runGitDiffNoIndex(abs, rel, maxBuffer);
    if (untrackedDiff) {
      combinedPatch = combinedPatch
        ? `${combinedPatch.endsWith('\n') ? combinedPatch : `${combinedPatch}\n`}${untrackedDiff}`
        : untrackedDiff;
    }
  }

  const { text, truncated, keptBytes } = truncateSnapshot(combinedPatch, maxBytes);
  return {
    patch: text,
    bytes: keptBytes,
    truncated,
    changedFiles: [...changedSet].sort(),
  };
}

export function cleanupWorktree(
  handle: WorktreeHandle,
  opts: { readonly removeBranch?: boolean | undefined } = {},
): boolean {
  if (!handle.isManagedWorktree) {
    return false;
  }

  let removed = false;
  try {
    runGit(handle.workspaceRoot, ['worktree', 'remove', '--force', handle.workingDir]);
    removed = true;
  } catch {
    if (existsSync(handle.workingDir)) {
      rmSync(handle.workingDir, {
        recursive: true,
        force: true,
        maxRetries: 8,
        retryDelay: 100,
      });
      removed = true;
    }
  }

  try {
    runGit(handle.workspaceRoot, ['worktree', 'prune']);
  } catch {
    // best-effort prune
  }

  if (opts.removeBranch !== false && handle.branch) {
    try {
      runGit(handle.workspaceRoot, ['branch', '-D', handle.branch]);
    } catch {
      // best-effort branch cleanup
    }
  }

  return removed;
}

// ---------------------------------------------------------------------------
// Sovereign Ephemeral Swarm Branch Push (Strict refs/heads/swarm/* Only)
// ---------------------------------------------------------------------------

function assertSafeSwarmSegment(value: string, label: 'swarmId' | 'workerName'): void {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`Invalid ephemeral swarm ${label}: must be a non-empty string.`);
  }
  if (
    /\s/.test(value) ||
    value.includes('\0') ||
    value.includes('..') ||
    value.includes('/') ||
    value.includes('\\') ||
    value.includes(':') ||
    value.includes('@{') ||
    value.startsWith('-') ||
    value.startsWith('.') ||
    value.endsWith('.') ||
    value.endsWith('.lock')
  ) {
    throw new Error(`Invalid ephemeral swarm ${label}: "${value}"`);
  }
  if (RESERVED_SWARM_REF_SEGMENTS.has(value.toLowerCase())) {
    throw new Error(`Invalid ephemeral swarm ${label}: "${value}" is a reserved Git ref name.`);
  }
}

/**
 * Produces and strictly validates an ephemeral swarm branch name matching:
 * `^swarm\/[a-zA-Z0-9._-]{1,64}\/[a-z0-9][a-z0-9_-]{0,23}$`
 *
 * Rejects `..`, `main`, `master`, `refs/tags/`, colons, whitespace, leading `-`,
 * leading/trailing `.`, `.lock` suffixes, and path traversal.
 */
export function validateEphemeralSwarmBranchName(swarmId: string, workerName: string): string {
  assertSafeSwarmSegment(swarmId, 'swarmId');
  assertSafeSwarmSegment(workerName, 'workerName');

  const branchName = `swarm/${swarmId}/${workerName}`;
  if (!EPHEMERAL_SWARM_BRANCH_RE.test(branchName)) {
    throw new Error(
      `Invalid ephemeral swarm branch name "${branchName}": must match ${EPHEMERAL_SWARM_BRANCH_RE.source}.`,
    );
  }
  return branchName;
}

/**
 * Validates a complete ephemeral swarm branch name string against the strict
 * `swarm/<swarmId>/<workerName>` contract.
 */
export function assertValidEphemeralSwarmBranchName(branchName: string): string {
  if (
    typeof branchName !== 'string' ||
    branchName.length === 0 ||
    /\s/.test(branchName) ||
    branchName.includes('\0') ||
    branchName.includes('..') ||
    branchName.includes(':') ||
    branchName.includes('\\') ||
    branchName.includes('@{') ||
    branchName.startsWith('-') ||
    branchName.startsWith('+') ||
    branchName.startsWith('refs/') ||
    !EPHEMERAL_SWARM_BRANCH_RE.test(branchName)
  ) {
    throw new Error(
      `Invalid ephemeral swarm branch name "${String(branchName)}": only non-force refs/heads/swarm/<swarmId>/<workerName> branches are allowed.`,
    );
  }
  const parts = branchName.split('/');
  if (parts.length !== 3 || parts[0] !== 'swarm') {
    throw new Error(`Invalid ephemeral swarm branch name "${branchName}".`);
  }
  return validateEphemeralSwarmBranchName(parts[1]!, parts[2]!);
}

/**
 * Strictly validates a Git remote name (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`).
 * Rejects `-` prefixes, URLs, slashes, colons, `..`, and whitespace.
 */
export function validateGitRemoteName(remoteName: string): string {
  if (
    typeof remoteName !== 'string' ||
    remoteName.length === 0 ||
    /\s/.test(remoteName) ||
    remoteName.includes('\0') ||
    remoteName.includes('..') ||
    remoteName.includes('/') ||
    remoteName.includes('\\') ||
    remoteName.includes(':') ||
    remoteName.startsWith('-') ||
    !GIT_REMOTE_NAME_RE.test(remoteName)
  ) {
    throw new Error(
      `Invalid Git remote name "${String(remoteName)}": must match ${GIT_REMOTE_NAME_RE.source} and must not be a URL or path.`,
    );
  }
  return remoteName;
}

export interface PushEphemeralSwarmBranchOptions {
  readonly swarmId?: string | undefined;
  readonly workerName?: string | undefined;
  readonly branchName?: string | undefined;
  readonly remoteName?: string | undefined;
  readonly commitMessage?: string | undefined;
}

function buildSafeGitCommitEnv(cwd: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, GIT_TERMINAL_PROMPT: '0' };
  const hasGitConfig = (key: string): boolean => {
    try {
      return runGit(cwd, ['config', '--get', key]).trim().length > 0;
    } catch {
      return false;
    }
  };

  const hasConfigName = hasGitConfig('user.name');
  const hasConfigEmail = hasGitConfig('user.email');
  if (!env['GIT_AUTHOR_NAME']?.trim() && !hasConfigName) {
    env['GIT_AUTHOR_NAME'] = 'Antigravity Remote Swarm';
  }
  if (!env['GIT_AUTHOR_EMAIL']?.trim() && !hasConfigEmail) {
    env['GIT_AUTHOR_EMAIL'] = 'antigravity-remote@localhost';
  }
  if (!env['GIT_COMMITTER_NAME']?.trim() && !hasConfigName) {
    env['GIT_COMMITTER_NAME'] = env['GIT_AUTHOR_NAME'] ?? 'Antigravity Remote Swarm';
  }
  if (!env['GIT_COMMITTER_EMAIL']?.trim() && !hasConfigEmail) {
    env['GIT_COMMITTER_EMAIL'] = env['GIT_AUTHOR_EMAIL'] ?? 'antigravity-remote@localhost';
  }
  return env;
}

/**
 * Stages & commits uncommitted worktree changes (excluding `.ag-remote-staged/`) and pushes
 * non-destructively to `refs/heads/swarm/<swarmId>/<workerName>` on a validated Git remote.
 *
 * SECURITY INVARIANTS:
 * - Always runs `execFileSync('git', ...)` with `shell: false` (never shell interpolation).
 * - NEVER passes `--force`, `-f`, or a `+` refspec prefix (non-fast-forward pushes fail closed).
 * - Only allows strict `swarm/<swarmId>/<workerName>` branches and validated configured remote names.
 */
export function pushEphemeralSwarmBranch(
  worktreePath: string,
  opts: PushEphemeralSwarmBranchOptions,
): EphemeralBranchResult {
  const abs = resolve(worktreePath);
  if (!isGitRepository(abs)) {
    throw new Error(
      `Cannot push ephemeral swarm branch: "${abs}" is not a valid Git repository/worktree.`,
    );
  }

  const remoteName = validateGitRemoteName(opts.remoteName ?? 'origin');
  let branchName: string;
  if (opts.branchName !== undefined) {
    branchName = assertValidEphemeralSwarmBranchName(opts.branchName);
    if (opts.swarmId !== undefined || opts.workerName !== undefined) {
      const derived = validateEphemeralSwarmBranchName(
        opts.swarmId ?? '',
        opts.workerName ?? '',
      );
      if (derived !== branchName) {
        throw new Error(
          `Ephemeral swarm branch mismatch: "${branchName}" does not match "${derived}".`,
        );
      }
    }
  } else {
    branchName = validateEphemeralSwarmBranchName(opts.swarmId ?? '', opts.workerName ?? '');
  }

  // Ensure the validated remote name is an actual configured Git remote (not a URL or path)
  try {
    const remoteUrl = runGit(abs, ['remote', 'get-url', '--', remoteName]).trim();
    if (!remoteUrl) {
      throw new Error(`Git remote "${remoteName}" has no configured URL.`);
    }
  } catch (err) {
    throw new Error(
      `Git remote "${remoteName}" is not configured in "${abs}": ${extractGitErrorDetail(err)}`,
    );
  }

  const rawMsg =
    typeof opts.commitMessage === 'string' && opts.commitMessage.trim().length > 0
      ? opts.commitMessage.trim()
      : `swarm(${branchName}): ephemeral landing snapshot`;
  if (rawMsg.includes('\0')) {
    throw new Error('Commit message must not contain null bytes.');
  }
  const commitMessage = rawMsg.slice(0, 512);

  // Stage tracked/untracked worktree changes while excluding internal `.ag-remote-staged/`
  try {
    runGit(abs, ['add', '-A', '--', '.', `:(exclude)${STAGED_DIR_NAME}`]);
  } catch (err) {
    throw new Error(
      `Failed to stage worktree changes for ephemeral branch push: ${extractGitErrorDetail(err)}`,
    );
  }

  // Commit only if there are staged changes (supports both pre-committed and uncommitted worktrees)
  const stagedNames = runGit(abs, [
    'diff',
    '--cached',
    '--name-only',
    '--',
    '.',
    `:(exclude)${STAGED_DIR_NAME}`,
  ])
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);

  if (stagedNames.length > 0) {
    const commitEnv = buildSafeGitCommitEnv(abs);
    try {
      runGit(abs, ['commit', '--no-verify', '-m', commitMessage], 16 * 1024 * 1024, commitEnv);
    } catch (err) {
      throw new Error(
        `Failed to commit staged worktree changes before ephemeral branch push: ${extractGitErrorDetail(err)}`,
      );
    }
  }

  const commitSha = runGit(abs, ['rev-parse', '--verify', 'HEAD']).trim();
  if (!/^[a-f0-9]{40,64}$/.test(commitSha)) {
    throw new Error(`Unable to resolve valid HEAD commit SHA in "${abs}": "${commitSha}"`);
  }

  // Non-destructive push ONLY: explicit `HEAD:refs/heads/<branchName>`, NEVER `--force` or `+` refspec!
  const refspec = `HEAD:refs/heads/${branchName}`;
  const pushEnv: NodeJS.ProcessEnv = { ...process.env, GIT_TERMINAL_PROMPT: '0' };
  try {
    runGit(abs, ['push', '--no-verify', remoteName, refspec], 16 * 1024 * 1024, pushEnv);
  } catch (err) {
    throw new Error(
      `Failed to push ephemeral branch "${branchName}" to remote "${remoteName}": ${extractGitErrorDetail(err)}`,
    );
  }

  return {
    branchName,
    commitSha,
    remoteName,
  };
}

// ---------------------------------------------------------------------------
// Cross-OS Process-Tree Reaper
// ---------------------------------------------------------------------------

export interface ReapProcessTreeOptions {
  readonly pid: number;
  readonly graceMs?: number | undefined;
  readonly sendCancel?: (() => Promise<void> | void) | undefined;
  readonly isAlive?: ((pid: number) => boolean) | undefined;
  readonly platform?: NodeJS.Platform | undefined;
}

export interface ReapProcessTreeResult {
  readonly gracefullyExited: boolean;
  readonly killed: boolean;
}

function sleep(ms: number): Promise<void> {
  return new Promise((res) => {
    const t = setTimeout(res, ms);
    t.unref();
  });
}

async function waitForExit(
  pid: number,
  timeoutMs: number,
  checkAlive: (pid: number) => boolean,
): Promise<boolean> {
  const deadline = Date.now() + Math.max(0, timeoutMs);
  while (Date.now() < deadline) {
    if (!checkAlive(pid)) return true;
    await sleep(Math.min(50, Math.max(10, deadline - Date.now())));
  }
  return !checkAlive(pid);
}

/**
 * Cleanly terminates a worker process tree across Windows and POSIX:
 * 1. Invokes optional ACP `session/cancel` callback.
 * 2. Waits up to `graceMs` (default 2,000ms) for voluntary exit.
 * 3. On Windows: runs `execFileSync('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true })` (never `shell: true`).
 * 4. On POSIX: sends `SIGTERM` to process group `-pid` (falling back to `pid`), waits briefly, then `SIGKILL`.
 */
export async function reapProcessTree(
  opts: ReapProcessTreeOptions,
): Promise<ReapProcessTreeResult> {
  const { pid } = opts;
  const graceMs = opts.graceMs ?? 2_000;
  const checkAlive = opts.isAlive ?? isProcessAlive;
  const platform = opts.platform ?? process.platform;

  if (!Number.isInteger(pid) || pid <= 0) {
    return { gracefullyExited: true, killed: false };
  }

  if (opts.sendCancel) {
    try {
      await opts.sendCancel();
    } catch {
      // proceed to grace wait & hard reap even if cancel IPC fails
    }
  }

  if (!checkAlive(pid)) {
    return { gracefullyExited: true, killed: false };
  }

  if (graceMs > 0) {
    const exited = await waitForExit(pid, graceMs, checkAlive);
    if (exited) {
      return { gracefullyExited: true, killed: false };
    }
  }

  if (platform === 'win32') {
    try {
      execFileSync('taskkill', ['/PID', String(pid), '/T', '/F'], {
        stdio: 'pipe',
        windowsHide: true,
      });
    } catch {
      // process may already have exited between liveness check and taskkill
    }
    // Wait briefly for Windows to release OS process & cwd directory handles
    await waitForExit(pid, 500, checkAlive);
    return { gracefullyExited: false, killed: true };
  }

  // POSIX process-group kill
  const signalGroupOrPid = (sig: NodeJS.Signals) => {
    try {
      process.kill(-pid, sig);
    } catch {
      try {
        process.kill(pid, sig);
      } catch {
        // already exited
      }
    }
  };

  signalGroupOrPid('SIGTERM');
  const exitedAfterTerm = await waitForExit(pid, 500, checkAlive);
  if (!exitedAfterTerm) {
    signalGroupOrPid('SIGKILL');
  }

  return { gracefullyExited: false, killed: true };
}
