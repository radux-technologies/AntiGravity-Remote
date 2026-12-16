#!/usr/bin/env node
/**
 * Semantic Versioning 2.0 release & version-parity sync tool for AntiGravity-Remote.
 *
 * Modes:
 *   node scripts/bump-version.mjs --canary [--dry-run] [--json]
 *     Computes the next Canary prerelease (`X.Y.Z-canary.<N>`) from Conventional Commits
 *     since the last Stable `v*.*.*` git tag (feat! / BREAKING CHANGE -> major,
 *     feat -> minor, fix / other -> patch) and increments `<N>` monotonically.
 *
 *   node scripts/bump-version.mjs --stable [--major|--minor|--patch] [--dry-run] [--json]
 *     Promotes a `-canary.<N>` version to `X.Y.Z`, or bumps an already-stable version
 *     from Conventional Commits / explicit bump flag.
 *
 *   node scripts/bump-version.mjs --set <semver> [--dry-run] [--json]
 *     Sets an explicit SemVer 2.0 version (e.g. `3.3.0-canary.1` or `3.3.0`).
 *
 *   node scripts/bump-version.mjs --check [--json]
 *     Verifies strict version parity across all workspace manifests and runtime constants.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const REPO_ROOT = resolve(__dirname, '..');

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;
const CANARY_PRE_RE = /^canary\.(\d+)$/i;

export function parseSemver(raw) {
  const clean = String(raw ?? '').trim().replace(/^v/i, '');
  const m = SEMVER_RE.exec(clean);
  if (!m) return null;
  const major = Number.parseInt(m[1], 10);
  const minor = Number.parseInt(m[2], 10);
  const patch = Number.parseInt(m[3], 10);
  const prereleaseRaw = m[4] ?? '';
  const prerelease = prereleaseRaw ? prereleaseRaw.split('.').filter(Boolean) : [];
  return {
    major,
    minor,
    patch,
    prerelease,
    prereleaseRaw,
    normalized: `${major}.${minor}.${patch}${prereleaseRaw ? `-${prereleaseRaw}` : ''}`,
    core: `${major}.${minor}.${patch}`,
    isPrerelease: prerelease.length > 0,
  };
}

export function compareSemver(aRaw, bRaw) {
  const a = parseSemver(aRaw);
  const b = parseSemver(bRaw);
  if (!a || !b) return String(aRaw).localeCompare(String(bRaw));
  if (a.major !== b.major) return a.major > b.major ? 1 : -1;
  if (a.minor !== b.minor) return a.minor > b.minor ? 1 : -1;
  if (a.patch !== b.patch) return a.patch > b.patch ? 1 : -1;
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  const len = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const ai = a.prerelease[i];
    const bi = b.prerelease[i];
    if (ai === undefined) return -1;
    if (bi === undefined) return 1;
    const aNum = /^\d+$/.test(ai);
    const bNum = /^\d+$/.test(bi);
    if (aNum && bNum) {
      const diff = Number.parseInt(ai, 10) - Number.parseInt(bi, 10);
      if (diff !== 0) return diff > 0 ? 1 : -1;
    } else if (aNum !== bNum) {
      return aNum ? -1 : 1;
    } else if (ai !== bi) {
      return ai > bi ? 1 : -1;
    }
  }
  return 0;
}

/**
 * Determines the highest SemVer bump (`major` | `minor` | `patch`) from Conventional Commit messages.
 */
export function classifyConventionalCommits(commitMessages) {
  let bump = 'patch';
  for (const msg of commitMessages) {
    const text = String(msg ?? '');
    const firstLine = text.split(/\r?\n/)[0]?.trim() ?? '';
    if (!firstLine) continue;
    if (
      /^[a-z]+(?:\([^)]+\))?!:/.test(firstLine) ||
      /^BREAKING[ -]CHANGE:\s*/m.test(text)
    ) {
      return 'major';
    }
    if (/^feat(?:\([^)]+\))?:/i.test(firstLine)) {
      bump = 'minor';
    }
  }
  return bump;
}

export function bumpCoreVersion(coreVer, bump) {
  const parsed = parseSemver(coreVer);
  if (!parsed) throw new Error(`Invalid base semver: "${coreVer}"`);
  if (bump === 'major') return `${parsed.major + 1}.0.0`;
  if (bump === 'minor') return `${parsed.major}.${parsed.minor + 1}.0`;
  return `${parsed.major}.${parsed.minor}.${parsed.patch + 1}`;
}

export function computeNextCanaryVersion({ currentVersion, gitTags = [], commitMessages = [] }) {
  const cur = parseSemver(currentVersion);
  if (!cur) throw new Error(`Invalid current version: "${currentVersion}"`);

  const parsedTags = gitTags
    .map((t) => ({ tag: t, parsed: parseSemver(t) }))
    .filter((entry) => entry.parsed !== null);

  const stableTags = parsedTags
    .filter((e) => !e.parsed.isPrerelease)
    .sort((a, b) => compareSemver(b.parsed.normalized, a.parsed.normalized));
  const latestStable = stableTags[0]?.parsed;

  const bump = classifyConventionalCommits(commitMessages);
  const bumpFromStable = latestStable ? bumpCoreVersion(latestStable.core, bump) : cur.core;

  // Target core is the highest of: current core (if already ahead of latest stable) or bumped stable core
  let targetCore;
  if (!latestStable) {
    targetCore = cur.isPrerelease ? cur.core : bumpCoreVersion(cur.core, bump);
  } else if (compareSemver(cur.core, latestStable.core) > 0) {
    targetCore = compareSemver(cur.core, bumpFromStable) >= 0 ? cur.core : bumpFromStable;
  } else {
    targetCore = bumpFromStable;
  }

  let maxCanaryNum = 0;
  if (cur.core === targetCore && cur.isPrerelease) {
    const curM = CANARY_PRE_RE.exec(cur.prereleaseRaw);
    if (curM) {
      maxCanaryNum = Math.max(maxCanaryNum, Number.parseInt(curM[1], 10));
    }
  }
  for (const entry of parsedTags) {
    if (entry.parsed.core !== targetCore || !entry.parsed.isPrerelease) continue;
    const m = CANARY_PRE_RE.exec(entry.parsed.prereleaseRaw);
    if (m) {
      maxCanaryNum = Math.max(maxCanaryNum, Number.parseInt(m[1], 10));
    }
  }

  const nextVersion = `${targetCore}-canary.${maxCanaryNum + 1}`;
  return {
    version: nextVersion,
    tagName: `v${nextVersion}`,
    channel: 'canary',
    bump,
    baseStableTag: stableTags[0]?.tag ?? null,
  };
}

export function computeNextStableVersion({ currentVersion, explicitBump, commitMessages = [] }) {
  const cur = parseSemver(currentVersion);
  if (!cur) throw new Error(`Invalid current version: "${currentVersion}"`);

  if (cur.isPrerelease && !explicitBump) {
    return {
      version: cur.core,
      tagName: `v${cur.core}`,
      channel: 'stable',
      bump: 'promote',
    };
  }
  const bump = explicitBump ?? classifyConventionalCommits(commitMessages);
  const nextCore = bumpCoreVersion(cur.core, bump);
  return {
    version: nextCore,
    tagName: `v${nextCore}`,
    channel: 'stable',
    bump,
  };
}

function readGitInfo(repoRoot) {
  try {
    const tagsRaw = execFileSync('git', ['tag', '-l', 'v*'], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    const gitTags = tagsRaw
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);

    const stableTags = gitTags
      .map((t) => ({ tag: t, parsed: parseSemver(t) }))
      .filter((e) => e.parsed && !e.parsed.isPrerelease)
      .sort((a, b) => compareSemver(b.parsed.normalized, a.parsed.normalized));
    const latestStableTag = stableTags[0]?.tag;

    const range = latestStableTag ? `${latestStableTag}..HEAD` : 'HEAD';
    const logRaw = execFileSync('git', ['log', range, '--format=%B%x1e'], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    const commitMessages = logRaw
      .split('\x1e')
      .map((s) => s.trim())
      .filter(Boolean);

    return { gitTags, commitMessages };
  } catch {
    return { gitTags: [], commitMessages: [] };
  }
}

function getRuntimeVersionSpecs(repoRoot) {
  return [
    {
      label: 'MCP_SERVER_INFO.version',
      path: join(repoRoot, 'packages', 'mcp-server', 'src', 'tool-registry.ts'),
      regex: /(export\s+const\s+MCP_SERVER_INFO\s*=\s*\{[\s\S]*?\bversion\s*:\s*['"])([^'"]+)(['"])/,
    },
    {
      label: 'DEFAULT_DAEMON_VERSION',
      path: join(repoRoot, 'packages', 'host-daemon', 'src', 'daemon.ts'),
      regex: /(export\s+const\s+DEFAULT_DAEMON_VERSION\s*=\s*['"])([^'"]+)(['"])/,
    },
    {
      label: 'packages/ui-mcp-app/src/fleet.ts App.version',
      path: join(repoRoot, 'packages', 'ui-mcp-app', 'src', 'fleet.ts'),
      regex: /(new\s+App\s*\(\s*\{\s*name\s*:\s*['"]Remote Fleet['"]\s*,\s*version\s*:\s*['"])([^'"]+)(['"]\s*\})/,
    },
    {
      label: 'packages/local-hub/src/hub-service.ts hubVersion',
      path: join(repoRoot, 'packages', 'local-hub', 'src', 'hub-service.ts'),
      regex: /(this\.hubVersion\s*=\s*opts\.hubVersion\s*\?\?\s*['"])([^'"]+)(['"])/,
    },
    {
      label: 'DEFAULT_LOCAL_HUB_VERSION',
      path: join(repoRoot, 'packages', 'local-hub', 'src', 'launcher.ts'),
      regex: /(export\s+const\s+DEFAULT_LOCAL_HUB_VERSION\s*=\s*['"])([^'"]+)(['"])/,
    },
    {
      label: 'packages/drivers/src/agy-acp-driver.ts default driverVersion',
      path: join(repoRoot, 'packages', 'drivers', 'src', 'agy-acp-driver.ts'),
      regex: /(this\.#detectedVersion\s*=\s*opts\.driverVersion\s*\?\?\s*['"])([^'"]+)(['"])/,
    },
    {
      label: 'packages/drivers/src/agy-acp-driver.ts clientInfo.version',
      path: join(repoRoot, 'packages', 'drivers', 'src', 'agy-acp-driver.ts'),
      regex: /(clientInfo\s*:\s*\{\s*name\s*:\s*['"]antigravity-remote-host['"]\s*,\s*version\s*:\s*['"])([^'"]+)(['"]\s*\})/,
    },
    {
      label: 'packages/drivers/src/a2a-v1-driver.ts default driverVersion',
      path: join(repoRoot, 'packages', 'drivers', 'src', 'a2a-v1-driver.ts'),
      regex: /(this\.#version\s*=\s*opts\.driverVersion\s*\?\?\s*['"])([^'"]+)(['"])/,
    },
    {
      label: 'packages/drivers/src/agy-sdk-driver.ts DEFAULT_DRIVER_VERSION',
      path: join(repoRoot, 'packages', 'drivers', 'src', 'agy-sdk-driver.ts'),
      regex: /(const\s+DEFAULT_DRIVER_VERSION\s*=\s*['"])([^'"]+)(['"])/,
    },
    {
      label: 'deploy/gcp-broker/src/shared/types.ts GCP_BROKER_VERSION',
      path: join(repoRoot, 'deploy', 'gcp-broker', 'src', 'shared', 'types.ts'),
      regex: /(export\s+const\s+GCP_BROKER_VERSION\s*=\s*['"])([^'"]+)(['"])/,
    },
  ];
}

function getJsonManifestPaths(repoRoot) {
  const paths = [
    join(repoRoot, 'package.json'),
    join(repoRoot, 'deploy', 'gcp-broker', 'package.json'),
    join(repoRoot, 'deploy', 'pulumi', 'package.json'),
    join(repoRoot, 'plugins', 'antigravity-remote', 'plugin.json'),
  ];
  const packagesDir = join(repoRoot, 'packages');
  if (existsSync(packagesDir)) {
    for (const ent of readdirSync(packagesDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    )) {
      if (!ent.isDirectory()) continue;
      const pkgPath = join(packagesDir, ent.name, 'package.json');
      if (existsSync(pkgPath)) paths.push(pkgPath);
    }
  }
  return paths;
}

export function checkVersionParity(repoRoot = REPO_ROOT) {
  const rootPkg = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8'));
  const expected = String(rootPkg.version ?? '').trim();
  const parsed = parseSemver(expected);
  const mismatches = [];
  if (!parsed) {
    mismatches.push(`package.json: invalid semver "${expected}"`);
  }
  for (const filePath of getJsonManifestPaths(repoRoot)) {
    const obj = JSON.parse(readFileSync(filePath, 'utf8'));
    const actual = String(obj.version ?? '');
    if (actual !== expected) {
      mismatches.push(`${filePath}: expected "${expected}", got "${actual}"`);
    }
    for (const depField of ['dependencies', 'devDependencies', 'peerDependencies']) {
      const deps = obj[depField];
      if (!deps || typeof deps !== 'object') continue;
      for (const [depName, depVer] of Object.entries(deps)) {
        if (depName.startsWith('@ag-remote/') && depVer !== expected) {
          mismatches.push(`${filePath} (${depField}.${depName}): expected "${expected}", got "${depVer}"`);
        }
      }
    }
  }
  for (const spec of getRuntimeVersionSpecs(repoRoot)) {
    if (!existsSync(spec.path)) {
      mismatches.push(`${spec.label}: missing file ${spec.path}`);
      continue;
    }
    const text = readFileSync(spec.path, 'utf8');
    const m = spec.regex.exec(text);
    if (!m) {
      mismatches.push(`${spec.label}: pattern not found`);
    } else if (m[2] !== expected) {
      mismatches.push(`${spec.label}: expected "${expected}", got "${m[2]}"`);
    }
  }
  return { ok: mismatches.length === 0, version: expected, mismatches };
}

export function applyVersionAcrossRepo(nextVersionRaw, { repoRoot = REPO_ROOT, dryRun = false } = {}) {
  const parsed = parseSemver(nextVersionRaw);
  if (!parsed) {
    throw new Error(`Invalid SemVer 2.0 version: "${nextVersionRaw}"`);
  }
  const nextVersion = parsed.normalized;
  const updatedFiles = [];

  for (const filePath of getJsonManifestPaths(repoRoot)) {
    const raw = readFileSync(filePath, 'utf8');
    const eol = raw.includes('\r\n') ? '\r\n' : '\n';
    const obj = JSON.parse(raw);
    let dirty = false;
    if (obj.version !== nextVersion) {
      obj.version = nextVersion;
      dirty = true;
    }
    for (const depField of ['dependencies', 'devDependencies', 'peerDependencies']) {
      const deps = obj[depField];
      if (!deps || typeof deps !== 'object') continue;
      for (const [depName, depVer] of Object.entries(deps)) {
        if (depName.startsWith('@ag-remote/') && depVer !== nextVersion) {
          deps[depName] = nextVersion;
          dirty = true;
        }
      }
    }
    if (dirty) {
      const serialized = `${JSON.stringify(obj, null, 2).replace(/\n/g, eol)}${eol}`;
      if (!dryRun) {
        writeFileSync(filePath, serialized, 'utf8');
      }
      updatedFiles.push(filePath);
    }
  }

  // Keep package-lock.json root, workspace versions, and internal @ag-remote/* dep versions aligned
  const lockPath = join(repoRoot, 'package-lock.json');
  if (existsSync(lockPath)) {
    const rawLock = readFileSync(lockPath, 'utf8');
    const eol = rawLock.includes('\r\n') ? '\r\n' : '\n';
    const lock = JSON.parse(rawLock);
    let lockDirty = false;
    if (lock.version !== nextVersion) {
      lock.version = nextVersion;
      lockDirty = true;
    }
    if (lock.packages && typeof lock.packages === 'object') {
      if (lock.packages[''] && lock.packages[''].version !== nextVersion) {
        lock.packages[''].version = nextVersion;
        lockDirty = true;
      }
      for (const [key, entry] of Object.entries(lock.packages)) {
        if (!key.startsWith('packages/') || !entry || typeof entry !== 'object') continue;
        if (entry.version !== nextVersion) {
          entry.version = nextVersion;
          lockDirty = true;
        }
        for (const depField of ['dependencies', 'devDependencies', 'peerDependencies']) {
          const deps = entry[depField];
          if (!deps || typeof deps !== 'object') continue;
          for (const [depName, depVer] of Object.entries(deps)) {
            if (depName.startsWith('@ag-remote/') && depVer !== nextVersion) {
              deps[depName] = nextVersion;
              lockDirty = true;
            }
          }
        }
      }
    }
    if (lockDirty) {
      if (!dryRun) {
        writeFileSync(lockPath, `${JSON.stringify(lock, null, 2).replace(/\n/g, eol)}${eol}`, 'utf8');
      }
      updatedFiles.push(lockPath);
    }
  }

  // Group runtime replacements by file so multi-pattern files write once cleanly
  const byFile = new Map();
  for (const spec of getRuntimeVersionSpecs(repoRoot)) {
    const list = byFile.get(spec.path) ?? [];
    list.push(spec);
    byFile.set(spec.path, list);
  }
  for (const [filePath, specs] of byFile.entries()) {
    let text = readFileSync(filePath, 'utf8');
    let changed = false;
    for (const spec of specs) {
      const m = spec.regex.exec(text);
      if (!m) {
        throw new Error(`Could not locate version constant (${spec.label}) in ${filePath}`);
      }
      if (m[2] !== nextVersion) {
        text = text.replace(spec.regex, `$1${nextVersion}$3`);
        changed = true;
      }
    }
    if (changed) {
      if (!dryRun) {
        writeFileSync(filePath, text, 'utf8');
      }
      updatedFiles.push(filePath);
    }
  }

  return {
    version: nextVersion,
    tagName: `v${nextVersion}`,
    channel: parsed.isPrerelease ? 'canary' : 'stable',
    dryRun,
    updatedFiles,
  };
}

function main() {
  const args = process.argv.slice(2);
  const asJson = args.includes('--json');
  const dryRun = args.includes('--dry-run');
  const isCheck = args.includes('--check');
  const isCanary = args.includes('--canary');
  const isStable = args.includes('--stable');
  const setIdx = args.indexOf('--set');
  const explicitSet = setIdx >= 0 ? args[setIdx + 1] : undefined;
  const explicitBump = args.includes('--major')
    ? 'major'
    : args.includes('--minor')
      ? 'minor'
      : args.includes('--patch')
        ? 'patch'
        : undefined;

  if (isCheck) {
    const res = checkVersionParity(REPO_ROOT);
    if (asJson) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else if (res.ok) {
      process.stdout.write(`Version parity OK: v${res.version}\n`);
    } else {
      process.stderr.write(`Version parity FAILED:\n- ${res.mismatches.join('\n- ')}\n`);
    }
    process.exitCode = res.ok ? 0 : 1;
    return;
  }

  const rootPkg = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8'));
  const currentVersion = String(rootPkg.version ?? '').trim();

  let target;
  if (explicitSet) {
    const parsed = parseSemver(explicitSet);
    if (!parsed) throw new Error(`Invalid --set version: "${explicitSet}"`);
    target = {
      version: parsed.normalized,
      tagName: `v${parsed.normalized}`,
      channel: parsed.isPrerelease ? 'canary' : 'stable',
      bump: 'explicit',
    };
  } else if (isCanary) {
    const { gitTags, commitMessages } = readGitInfo(REPO_ROOT);
    target = computeNextCanaryVersion({ currentVersion, gitTags, commitMessages });
  } else if (isStable) {
    const { commitMessages } = readGitInfo(REPO_ROOT);
    target = computeNextStableVersion({ currentVersion, explicitBump, commitMessages });
  } else {
    throw new Error(
      'Specify one of: --canary, --stable [--major|--minor|--patch], --set <semver>, or --check.',
    );
  }

  const applied = applyVersionAcrossRepo(target.version, { repoRoot: REPO_ROOT, dryRun });
  const result = {
    previousVersion: currentVersion,
    version: applied.version,
    tagName: applied.tagName,
    channel: applied.channel,
    bump: target.bump,
    dryRun,
    updatedFileCount: applied.updatedFiles.length,
    updatedFiles: applied.updatedFiles,
  };

  if (asJson) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    process.stdout.write(
      `[bump-version] ${currentVersion} -> ${result.version} (${result.channel}, ${result.updatedFileCount} file(s)${dryRun ? ', dry-run' : ''})\n`,
    );
  }
}

const isEntry =
  process.argv[1] &&
  resolve(process.argv[1]).toLowerCase() === resolve(__filename).toLowerCase();
if (isEntry) {
  main();
}
