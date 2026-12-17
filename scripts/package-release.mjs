#!/usr/bin/env node
/**
 * Packages verified AntiGravity Remote release assets into `release-dist/`:
 * - `antigravity-remote-plugin-v<ver>.tar.gz`
 * - `antigravity-remote-plugin-v<ver>.zip`
 * - `antigravity-remote-host.mjs`
 * - `antigravity-remote-cli.mjs`
 * - `install-plugin.{ps1,sh}` & `install-host-service.{ps1,sh}` (when present)
 * - `release-manifest.json`
 * - `SHA256SUMS.txt`
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const REPO_ROOT = resolve(__dirname, '..');

function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

function assertRegularFileNoSymlink(filePath, label) {
  const st = lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing to package symlink or non-regular file for ${label}: ${filePath}`);
  }
}

function assertCleanPluginTree(rootDir) {
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      const st = lstatSync(full);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing to package symlink inside plugin tree: ${full}`);
      }
      if (st.isDirectory()) {
        if (entry.name === 'node_modules') {
          throw new Error(`Refusing to package forbidden node_modules directory: ${full}`);
        }
        walk(full);
      } else if (!st.isFile()) {
        throw new Error(`Refusing to package non-regular filesystem entry: ${full}`);
      }
    }
  };
  walk(rootDir);
}

function createZipArchive(pluginsParentDir, pluginFolderName, outZipPath) {
  if (process.platform === 'win32') {
    // Windows 10/11 & Server 2022+ ship bsdtar (`tar -a -cf`) which writes standard zip archives cleanly
    try {
      execFileSync('tar', ['-a', '-cf', outZipPath, '-C', pluginsParentDir, pluginFolderName], {
        stdio: 'pipe',
        windowsHide: true,
      });
      return;
    } catch {
      execFileSync(
        'pwsh',
        [
          '-NoProfile',
          '-Command',
          'Compress-Archive -LiteralPath $env:AG_ARCHIVE_SRC -DestinationPath $env:AG_ARCHIVE_DST -Force',
        ],
        {
          stdio: 'pipe',
          windowsHide: true,
          env: {
            ...process.env,
            AG_ARCHIVE_SRC: join(pluginsParentDir, pluginFolderName),
            AG_ARCHIVE_DST: outZipPath,
          },
        },
      );
      return;
    }
  }
  execFileSync('zip', ['-r', '-q', outZipPath, pluginFolderName], {
    cwd: pluginsParentDir,
    stdio: 'pipe',
  });
}

function main() {
  const args = process.argv.slice(2);
  let outDirArg = args.find((a) => a.startsWith('--out-dir='))?.slice('--out-dir='.length);
  if (!outDirArg) {
    const idx = args.indexOf('--out-dir');
    if (idx >= 0 && args[idx + 1] && !args[idx + 1].startsWith('--')) {
      outDirArg = args[idx + 1];
    }
  }
  const outDir = resolve(outDirArg || join(REPO_ROOT, 'release-dist'));

  const pkg = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8'));
  const pluginDir = join(REPO_ROOT, 'plugins', 'antigravity-remote');
  const pluginManifestPath = join(pluginDir, 'plugin.json');
  if (!existsSync(pluginManifestPath)) {
    throw new Error(`Missing built plugin manifest at ${pluginManifestPath}. Run "npm run build" first.`);
  }
  const pluginManifest = JSON.parse(readFileSync(pluginManifestPath, 'utf8'));
  if (pkg.version !== pluginManifest.version) {
    throw new Error(
      `Version mismatch between package.json (${pkg.version}) and plugin.json (${pluginManifest.version}).`,
    );
  }
  const version = String(pkg.version);
  const tagName = `v${version}`;
  const explicitChannelEq = args.find((a) => a.startsWith('--channel='))?.slice('--channel='.length);
  const explicitChannelIdx = args.indexOf('--channel');
  const explicitChannel = (
    explicitChannelEq ??
    (explicitChannelIdx >= 0 && args[explicitChannelIdx + 1] ? args[explicitChannelIdx + 1] : undefined)
  )
    ?.trim()
    .toLowerCase();
  if (explicitChannel && explicitChannel !== 'stable') {
    throw new Error(`Unsupported release channel "${explicitChannel}". Only "stable" is supported.`);
  }
  const channel = 'stable';

  assertCleanPluginTree(pluginDir);

  const hostBundle = join(REPO_ROOT, 'dist', 'antigravity-remote-host.mjs');
  const cliBundle = join(REPO_ROOT, 'dist', 'antigravity-remote-cli.mjs');
  for (const required of [hostBundle, cliBundle]) {
    if (!existsSync(required)) {
      throw new Error(`Missing required built bundle: ${required}. Run "npm run build" first.`);
    }
    assertRegularFileNoSymlink(required, 'release bundle');
  }

  if (existsSync(outDir)) {
    rmSync(outDir, { recursive: true, force: true });
  }
  mkdirSync(outDir, { recursive: true });

  const tarName = `antigravity-remote-plugin-${tagName}.tar.gz`;
  const zipName = `antigravity-remote-plugin-${tagName}.zip`;
  const tarPath = join(outDir, tarName);
  const zipPath = join(outDir, zipName);

  const pluginsParent = join(REPO_ROOT, 'plugins');
  execFileSync('tar', ['-czf', tarPath, '-C', pluginsParent, 'antigravity-remote'], {
    stdio: 'pipe',
    windowsHide: true,
  });
  createZipArchive(pluginsParent, 'antigravity-remote', zipPath);

  copyFileSync(hostBundle, join(outDir, 'antigravity-remote-host.mjs'));
  copyFileSync(cliBundle, join(outDir, 'antigravity-remote-cli.mjs'));

  const optionalScripts = [
    'install-plugin.ps1',
    'install-plugin.sh',
    'install-host-service.ps1',
    'install-host-service.sh',
  ];
  for (const scriptName of optionalScripts) {
    const src = join(REPO_ROOT, 'scripts', scriptName);
    if (existsSync(src)) {
      assertRegularFileNoSymlink(src, `installer script ${scriptName}`);
      copyFileSync(src, join(outDir, scriptName));
    }
  }

  const assetNames = readdirSync(outDir).sort();
  const assetRecords = assetNames.map((name) => {
    const full = join(outDir, name);
    return {
      name,
      size: statSync(full).size,
      sha256: sha256File(full),
    };
  });

  const manifest = {
    schemaVersion: 1,
    name: 'antigravity-remote',
    version,
    tagName,
    channel,
    builtAt: new Date().toISOString(),
    minNodeVersion: '26.0.0',
    assets: assetRecords,
  };
  const manifestPath = join(outDir, 'release-manifest.json');
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');

  const allHashedAssets = [
    ...assetRecords,
    {
      name: 'release-manifest.json',
      size: statSync(manifestPath).size,
      sha256: sha256File(manifestPath),
    },
  ].sort((a, b) => a.name.localeCompare(b.name));

  const sumsText = allHashedAssets.map((a) => `${a.sha256}  ${a.name}`).join('\n') + '\n';
  writeFileSync(join(outDir, 'SHA256SUMS.txt'), sumsText, 'utf8');

  process.stdout.write(
    `[package-release] Packaged ${allHashedAssets.length} verified assets for ${tagName} into ${outDir}\n`,
  );
}

main();
