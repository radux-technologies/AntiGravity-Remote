import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  unlinkSync,
} from 'node:fs';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';
import { writeFileAtomic } from '@ag-remote/protocol';

export interface StagedBinFile {
  readonly fileName: string;
  readonly sourcePath: string;
}

export interface AtomicPluginSwapOptions {
  readonly stagedPluginDir?: string | undefined;
  readonly targetPluginDir?: string | undefined;
  readonly stagedBinFiles?: readonly StagedBinFile[] | undefined;
  readonly targetBinDir?: string | undefined;
  readonly rollbackPluginDir: string;
  readonly rollbackBinDir: string;
  readonly validateAfterSwap?: ((targetPluginDir: string) => Promise<void>) | undefined;
}

export interface AtomicPluginSwapResult {
  readonly swappedPluginFiles: number;
  readonly swappedBinFiles: number;
  readonly removedStaleFiles: number;
}

/**
 * Recursively lists regular file relative paths inside `rootDir`.
 * Rejects symlinks and `node_modules` directories to preserve plugin hygiene & prevent traversal.
 */
export function walkRegularFilesStrict(
  rootDir: string,
  opts: { readonly allowNodeModules?: boolean | undefined } = {},
): string[] {
  const root = resolve(rootDir);
  if (!existsSync(root)) return [];
  const results: string[] = [];

  const visit = (dir: string) => {
    const entries = readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = join(dir, entry.name);
      const stat = lstatSync(fullPath);
      if (stat.isSymbolicLink()) {
        throw new Error(`Security error: symlink detected inside plugin tree: ${fullPath}`);
      }
      if (stat.isDirectory()) {
        if (!opts.allowNodeModules && entry.name === 'node_modules') {
          throw new Error(`Plugin hygiene error: forbidden node_modules directory at ${fullPath}`);
        }
        visit(fullPath);
      } else if (stat.isFile()) {
        const rel = relative(root, fullPath);
        if (rel.startsWith('..') || rel.includes(`..${sep}`)) {
          throw new Error(`Path traversal detected: ${rel}`);
        }
        results.push(rel);
      }
    }
  };

  visit(root);
  return results.sort();
}

/**
 * Copies every file in `sourceDir` into `destDir` using per-file atomic writes (`writeFileAtomic`)
 * so Windows directory-handle locks (e.g. Sidecar `cwd`) never cause `EPERM` directory rename errors.
 * Removes stale files in `destDir` that are absent in `sourceDir`.
 */
export function syncDirectoryAtomic(
  sourceDir: string,
  destDir: string,
): { readonly written: number; readonly removed: number } {
  const srcRoot = resolve(sourceDir);
  const dstRoot = resolve(destDir);
  const srcFiles = walkRegularFilesStrict(srcRoot);
  const srcSet = new Set(srcFiles.map((f) => f.replace(/\\/g, '/')));

  if (!existsSync(dstRoot)) {
    mkdirSync(dstRoot, { recursive: true });
  }

  let written = 0;
  for (const rel of srcFiles) {
    const srcPath = join(srcRoot, rel);
    const dstPath = join(dstRoot, rel);
    const content = readFileSync(srcPath);
    writeFileAtomic(dstPath, content, { ownerOnly: false });
    written += 1;
  }

  let removed = 0;
  const existingDstFiles = walkRegularFilesStrict(dstRoot, { allowNodeModules: true });
  for (const rel of existingDstFiles) {
    const norm = rel.replace(/\\/g, '/');
    if (!srcSet.has(norm)) {
      const stalePath = join(dstRoot, rel);
      try {
        unlinkSync(stalePath);
        removed += 1;
      } catch {
        // ignore if locked; best-effort stale cleanup
      }
    }
  }

  return { written, removed };
}

/**
 * Snapshots currently installed plugin directory and `bin/` files into an external rollback directory
 * (NEVER a sibling directory inside `~/.gemini/config/plugins/`).
 */
export function snapshotCurrentInstallation(opts: {
  readonly targetPluginDir?: string | undefined;
  readonly targetBinDir?: string | undefined;
  readonly binFileNames?: readonly string[] | undefined;
  readonly rollbackPluginDir: string;
  readonly rollbackBinDir: string;
}): { readonly pluginFiles: number; readonly binFiles: number } {
  let pluginFiles = 0;
  if (opts.targetPluginDir && existsSync(opts.targetPluginDir)) {
    if (existsSync(opts.rollbackPluginDir)) {
      rmSync(opts.rollbackPluginDir, { recursive: true, force: true });
    }
    const res = syncDirectoryAtomic(opts.targetPluginDir, opts.rollbackPluginDir);
    pluginFiles = res.written;
  }

  let binFiles = 0;
  if (opts.targetBinDir && existsSync(opts.targetBinDir)) {
    if (existsSync(opts.rollbackBinDir)) {
      rmSync(opts.rollbackBinDir, { recursive: true, force: true });
    }
    mkdirSync(opts.rollbackBinDir, { recursive: true });
    const names = opts.binFileNames ?? ['antigravity-remote-host.mjs', 'antigravity-remote-cli.mjs'];
    for (const name of names) {
      const src = join(opts.targetBinDir, name);
      if (existsSync(src)) {
        writeFileAtomic(join(opts.rollbackBinDir, name), readFileSync(src), { ownerOnly: false });
        binFiles += 1;
      }
    }
  }

  return { pluginFiles, binFiles };
}

/**
 * Restores a rollback snapshot back into `targetPluginDir` and `targetBinDir` via per-file atomic writes.
 */
export function restoreRollbackSnapshot(opts: {
  readonly rollbackPluginDir: string;
  readonly rollbackBinDir: string;
  readonly targetPluginDir?: string | undefined;
  readonly targetBinDir?: string | undefined;
}): { readonly restoredPluginFiles: number; readonly restoredBinFiles: number } {
  let restoredPluginFiles = 0;
  if (opts.targetPluginDir && existsSync(opts.rollbackPluginDir)) {
    const res = syncDirectoryAtomic(opts.rollbackPluginDir, opts.targetPluginDir);
    restoredPluginFiles = res.written;
  }

  let restoredBinFiles = 0;
  if (opts.targetBinDir && existsSync(opts.rollbackBinDir)) {
    mkdirSync(opts.targetBinDir, { recursive: true });
    for (const name of readdirSync(opts.rollbackBinDir)) {
      const src = join(opts.rollbackBinDir, name);
      if (lstatSync(src).isFile()) {
        writeFileAtomic(join(opts.targetBinDir, name), readFileSync(src), { ownerOnly: false });
        restoredBinFiles += 1;
      }
    }
  }

  return { restoredPluginFiles, restoredBinFiles };
}

/**
 * Performs a safe per-file atomic swap of plugin + `bin/` bundles with automatic rollback
 * if any write or post-swap validation fails.
 */
export async function performAtomicPluginSwap(
  opts: AtomicPluginSwapOptions,
): Promise<AtomicPluginSwapResult> {
  let swappedPluginFiles = 0;
  let removedStaleFiles = 0;
  let swappedBinFiles = 0;

  try {
    if (opts.stagedPluginDir && opts.targetPluginDir) {
      const res = syncDirectoryAtomic(opts.stagedPluginDir, opts.targetPluginDir);
      swappedPluginFiles = res.written;
      removedStaleFiles = res.removed;
    }

    if (opts.stagedBinFiles && opts.stagedBinFiles.length > 0 && opts.targetBinDir) {
      mkdirSync(opts.targetBinDir, { recursive: true });
      for (const bf of opts.stagedBinFiles) {
        const safeName = basename(bf.fileName);
        if (!safeName || safeName !== bf.fileName || bf.fileName.includes('..') || /[\\/]/.test(bf.fileName)) {
          throw new Error(`Security error: unsafe staged bin file name "${bf.fileName}"`);
        }
        const st = lstatSync(bf.sourcePath);
        if (!st.isFile() || st.isSymbolicLink()) {
          throw new Error(`Security error: staged bin file is not a regular non-symlink file: "${bf.sourcePath}"`);
        }
        const dest = join(opts.targetBinDir, safeName);
        writeFileAtomic(dest, readFileSync(bf.sourcePath), { ownerOnly: false });
        swappedBinFiles += 1;
      }
    }

    if (opts.validateAfterSwap && opts.targetPluginDir) {
      await opts.validateAfterSwap(opts.targetPluginDir);
    }

    return { swappedPluginFiles, swappedBinFiles, removedStaleFiles };
  } catch (err) {
    // Automatic fail-closed rollback to previous snapshot on ANY error
    try {
      restoreRollbackSnapshot({
        rollbackPluginDir: opts.rollbackPluginDir,
        rollbackBinDir: opts.rollbackBinDir,
        targetPluginDir: opts.targetPluginDir,
        targetBinDir: opts.targetBinDir,
      });
    } catch {
      // preserve original error
    }
    throw err;
  }
}

/**
 * Generates a self-contained zero-dependency detached Node ESM helper script written to
 * `<configDir>/updates/apply-update.mjs` to gracefully stop old daemons after swap if needed.
 */
export function generateDetachedRestartWorkerScript(): string {
  return [
    "import { existsSync, lstatSync, readFileSync } from 'node:fs';",
    "import { execFileSync, spawn } from 'node:child_process';",
    "const args = process.argv.slice(2);",
    "const pidArg = args.find((a) => a.startsWith('--restart-pid='))?.slice('--restart-pid='.length);",
    "const hostScript = args.find((a) => a.startsWith('--host-script='))?.slice('--host-script='.length);",
    "const configDir = args.find((a) => a.startsWith('--config-dir='))?.slice('--config-dir='.length);",
    "const sleep = (ms) => new Promise((r) => setTimeout(r, ms));",
    "function tryRestartRegisteredService() {",
    "  if (process.platform === 'win32') {",
    "    try {",
    "      execFileSync('schtasks.exe', ['/Query', '/TN', 'AntiGravityRemoteHost'], { stdio: 'ignore', windowsHide: true, timeout: 4000 });",
    "      execFileSync('schtasks.exe', ['/Run', '/TN', 'AntiGravityRemoteHost'], { stdio: 'ignore', windowsHide: true, timeout: 5000 });",
    "      return true;",
    "    } catch { return false; }",
    "  }",
    "  if (process.platform === 'linux') {",
    "    try {",
    "      execFileSync('systemctl', ['--user', 'is-enabled', 'antigravity-remote-host.service'], { stdio: 'ignore', windowsHide: true, timeout: 4000 });",
    "      execFileSync('systemctl', ['--user', 'restart', 'antigravity-remote-host.service'], { stdio: 'ignore', windowsHide: true, timeout: 8000 });",
    "      return true;",
    "    } catch { return false; }",
    "  }",
    "  return false;",
    "}",
    "async function main() {",
    "  const pid = pidArg ? Number.parseInt(pidArg, 10) : 0;",
    "  if (Number.isInteger(pid) && pid > 0 && pid !== process.pid) {",
    "    await sleep(300);",
    "    try { process.kill(pid, 'SIGTERM'); } catch {}",
    "  }",
    "  if (hostScript && configDir && existsSync(hostScript)) {",
    "    try {",
    "      const hsStat = lstatSync(hostScript);",
    "      if (!hsStat.isFile() || hsStat.isSymbolicLink()) return;",
    "    } catch { return; }",
    "    const ep = `${configDir}/host-endpoint.json`;",
    "    if (existsSync(ep)) {",
    "      try {",
    "        const epStat = lstatSync(ep);",
    "        if (!epStat.isFile() || epStat.isSymbolicLink()) return;",
    "        const parsed = JSON.parse(readFileSync(ep, 'utf8'));",
    "        if (Number.isInteger(parsed?.pid) && parsed.pid > 0) {",
    "          try { process.kill(parsed.pid, 'SIGTERM'); } catch {}",
    "          const isPidAlive = (p) => { try { process.kill(p, 0); return true; } catch { return false; } };",
    "          for (let i = 0; i < 40; i += 1) {",
    "            if (!isPidAlive(parsed.pid)) break;",
    "            await sleep(250);",
    "          }",
    "          await sleep(300);",
    "          if (tryRestartRegisteredService()) return;",
    "          const child = spawn(process.execPath, [hostScript, 'serve', `--data-dir=${configDir}`], { detached: true, stdio: 'ignore', windowsHide: true, shell: false });",
    "          child.unref();",
    "        }",
    "      } catch {}",
    "    }",
    "  }",
    "}",
    "void main();",
    '',
  ].join('\n');
}

export function ensureParentDir(filePath: string): void {
  const dir = dirname(filePath);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
}
