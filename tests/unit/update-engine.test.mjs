import assert from 'node:assert/strict';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { sha256Hex, UpdateConfigPatchSchema } from '../../packages/protocol/dist/index.js';
import {
  compareSemver,
  ensureLocalHubRunning,
  generateDetachedRestartWorkerScript,
  isAutoUpdateDisabledByEnv,
  isValidGitHubRepoSlug,
  LocalHubService,
  LocalHubStore,
  parseSha256Sums,
  startHubIpcServer,
  UpdateEngine,
} from '../../packages/local-hub/dist/index.js';
import { runCli } from '../../packages/cli/dist/index.js';

const tempDirs = [];
function makeTempDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const d of tempDirs) {
    try {
      rmSync(d, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
});

function createPluginFixture(dir, version, extraMarker = 'v-old') {
  mkdirSync(join(dir, 'mcp', 'remote_hub'), { recursive: true });
  writeFileSync(
    join(dir, 'plugin.json'),
    JSON.stringify({ name: 'antigravity-remote', version }, null, 2) + '\n',
    'utf8',
  );
  writeFileSync(
    join(dir, 'mcp', 'remote_hub', 'server.mjs'),
    `export const VERSION = ${JSON.stringify(version)};\nexport const MARKER = ${JSON.stringify(extraMarker)};\n`,
    'utf8',
  );
}

describe('UpdateEngine SemVer, Auth Chain, Config & Test-Env Suppression', () => {
  it('compares SemVer 2.0 versions accurately and parses SHA256SUMS.txt', () => {
    assert.equal(compareSemver('2.0.1', '2.1.0'), -1);
    assert.equal(compareSemver('2.1.0', '2.1.0'), 0);
    assert.equal(compareSemver('2.1.0', '2.1.0-rc.1'), 1);
    assert.equal(compareSemver('2.1.0-beta.2', '2.1.0-beta.10'), -1);
    assert.equal(compareSemver('v2.2.0', '2.1.9'), 1);

    const h1 = 'a'.repeat(64);
    const h2 = 'b'.repeat(64);
    const parsed = parseSha256Sums(`${h1}  antigravity-remote-plugin-v2.1.0.tar.gz\n${h2} *./antigravity-remote-host.mjs\n`);
    assert.equal(parsed.get('antigravity-remote-plugin-v2.1.0.tar.gz'), h1);
    assert.equal(parsed.get('antigravity-remote-host.mjs'), h2);
  });

  it('defaults to autoApply=false, resolves auth chain gh -> env -> config PAT -> public, and never leaks PAT', async () => {
    const dir = makeTempDir('ag-upd-auth-');
    const store = new LocalHubStore(dir);

    let ghToken = 'gho_from_cli_1234567890';
    const engine = new UpdateEngine({
      store,
      currentVersion: '2.0.1',
      env: { GITHUB_TOKEN: 'ghp_from_env_1234567890' },
      execFileImpl: async (file, args) => {
        if (file === 'gh' && args[0] === 'auth') {
          return ghToken
            ? { ok: true, exitCode: 0, stdout: `${ghToken}\n`, stderr: '' }
            : { ok: false, exitCode: 1, stdout: '', stderr: 'not logged in' };
        }
        return { ok: true, exitCode: 0, stdout: '', stderr: '' };
      },
    });

    // Defaults: autoApply is OFF (fail-closed) by default
    const initial = engine.getUpdateStatus();
    assert.equal(initial.config.autoApply, false);
    assert.equal(initial.config.autoCheck, true);
    assert.equal(initial.config.channel, 'stable');
    assert.equal(initial.config.repo, 'radux-technologies/AntiGravity-Remote');
    assert.equal(initial.config.hasCustomToken, false);

    // 1. gh auth token wins first
    let auth = await engine.resolveGitHubAuth();
    assert.equal(auth.source, 'gh_cli');
    assert.equal(auth.token, 'gho_from_cli_1234567890');

    // 2. Fallback to env token when gh unavailable
    ghToken = '';
    auth = await engine.resolveGitHubAuth();
    assert.equal(auth.source, 'env_token');
    assert.equal(auth.token, 'ghp_from_env_1234567890');

    // 3. Fallback to owner-only config PAT when env absent, and NEVER expose raw PAT in status
    const engine2 = new UpdateEngine({
      store,
      currentVersion: '2.0.1',
      env: {},
      execFileImpl: async () => ({ ok: false, exitCode: 1, stdout: '', stderr: '', notFound: true }),
    });
    const updatedSnap = engine2.setConfig({ githubToken: 'github_pat_secret_override_999' });
    assert.equal(updatedSnap.config.hasCustomToken, true);
    assert.equal(JSON.stringify(updatedSnap).includes('github_pat_secret_override_999'), false);

    auth = await engine2.resolveGitHubAuth();
    assert.equal(auth.source, 'config_pat');
    assert.equal(auth.token, 'github_pat_secret_override_999');

    // 4. Clearing PAT falls back cleanly to public unauthenticated API
    const clearedSnap = engine2.setConfig({ githubToken: null });
    assert.equal(clearedSnap.config.hasCustomToken, false);
    auth = await engine2.resolveGitHubAuth();
    assert.equal(auth.source, 'public');
    assert.equal(auth.token, undefined);
  });

  it('filters stable vs prerelease channels and suppresses passive auto-update in test environments', async () => {
    const dir = makeTempDir('ag-upd-chan-');
    const store = new LocalHubStore(dir);

    assert.equal(isAutoUpdateDisabledByEnv({ ANTIGRAVITY_REMOTE_DISABLE_AUTO_UPDATE: '1' }, []), true);
    assert.equal(isAutoUpdateDisabledByEnv({ NODE_ENV: 'test' }, []), true);
    assert.equal(isAutoUpdateDisabledByEnv({}, ['--test']), true);
    assert.equal(isAutoUpdateDisabledByEnv({}, []), false);

    let fetchCount = 0;
    const mockReleases = [
      {
        tag_name: 'v2.2.0-rc.1',
        name: 'v2.2.0-rc.1',
        draft: false,
        prerelease: true,
        published_at: '2026-12-13T00:00:00Z',
        html_url: 'https://github.com/radux-technologies/AntiGravity-Remote/releases/tag/v2.2.0-rc.1',
        assets: [],
      },
      {
        tag_name: 'v2.1.0',
        name: 'v2.1.0',
        draft: false,
        prerelease: false,
        published_at: '2026-12-12T00:00:00Z',
        html_url: 'https://github.com/radux-technologies/AntiGravity-Remote/releases/tag/v2.1.0',
        assets: [],
      },
      {
        tag_name: 'v2.3.0',
        name: 'v2.3.0 Draft',
        draft: true,
        prerelease: false,
        published_at: '2026-12-14T00:00:00Z',
        html_url: 'https://github.com/radux-technologies/AntiGravity-Remote/releases/tag/v2.3.0',
        assets: [],
      },
    ];

    const engine = new UpdateEngine({
      store,
      currentVersion: '2.0.1',
      env: { NODE_ENV: 'test' },
      execFileImpl: async () => ({ ok: false, exitCode: 1, stdout: '', stderr: '', notFound: true }),
      fetchImpl: async () => {
        fetchCount += 1;
        return new Response(JSON.stringify(mockReleases), { status: 200 });
      },
    });

    // Passive background tick MUST NOT hit GitHub when NODE_ENV=test!
    await engine.runPassiveAutoUpdateTick();
    assert.equal(fetchCount, 0);

    // Stable channel picks v2.1.0 (skips rc.1 and draft v2.3.0)
    const stableSnap = await engine.checkUpdates({ force: true });
    assert.equal(stableSnap.latestVersion, '2.1.0');
    assert.equal(stableSnap.updateAvailable, true);
    assert.equal(fetchCount, 1);

    // Cached check does NOT re-fetch within 12h TTL
    await engine.checkUpdates({ force: false });
    assert.equal(fetchCount, 1);

    // Legacy prerelease channel input normalizes to stable and STILL skips rc.1 and draft
    engine.setConfig({ channel: 'prerelease' });
    const preSnap = await engine.checkUpdates({ force: true });
    assert.equal(preSnap.config.channel, 'stable');
    assert.equal(preSnap.latestVersion, '2.1.0');
    assert.equal(preSnap.latestRelease?.prerelease, false);
  });
});

describe('UpdateEngine SHA-256 Integrity, External Rollback Outside plugins/ & Atomic Swap', () => {
  it('fails closed on tampered asset SHA-256 without modifying installed plugin', async () => {
    const configDir = makeTempDir('ag-upd-tamper-cfg-');
    const pluginsParent = makeTempDir('ag-upd-tamper-plugins-');
    const pluginInstallDir = join(pluginsParent, 'antigravity-remote');
    createPluginFixture(pluginInstallDir, '2.0.1', 'original-safe');

    const store = new LocalHubStore(configDir);
    const archivePayload = Buffer.from('tampered-archive-payload');
    const wrongHash = '0'.repeat(64);
    const sumsText = `${wrongHash}  antigravity-remote-plugin-v2.1.0.tar.gz\n`;

    const engine = new UpdateEngine({
      store,
      currentVersion: '2.0.1',
      pluginInstallDir,
      binInstallDir: join(configDir, 'bin'),
      spawnRestartWorker: false,
      env: {},
      execFileImpl: async () => ({ ok: false, exitCode: 1, stdout: '', stderr: '', notFound: true }),
      fetchImpl: async (url) => {
        const u = String(url);
        if (u.includes('/releases?')) {
          return new Response(
            JSON.stringify([
              {
                tag_name: 'v2.1.0',
                name: 'v2.1.0',
                draft: false,
                prerelease: false,
                published_at: '2026-12-13T00:00:00Z',
                html_url: 'https://github.com/radux-technologies/AntiGravity-Remote/releases/tag/v2.1.0',
                assets: [
                  {
                    name: 'SHA256SUMS.txt',
                    size: sumsText.length,
                    url: 'https://api.github.com/repos/radux-technologies/AntiGravity-Remote/releases/assets/1',
                  },
                  {
                    name: 'antigravity-remote-plugin-v2.1.0.tar.gz',
                    size: archivePayload.length,
                    url: 'https://api.github.com/repos/radux-technologies/AntiGravity-Remote/releases/assets/2',
                  },
                ],
              },
            ]),
            { status: 200 },
          );
        }
        if (u.endsWith('/assets/1')) return new Response(sumsText, { status: 200 });
        if (u.endsWith('/assets/2')) return new Response(archivePayload, { status: 200 });
        return new Response('not found', { status: 404 });
      },
    });

    const res = await engine.applyUpdate({ updatePlugin: true, updateHostDaemon: false, updateCli: false });
    assert.equal(res.ok, false);
    assert.equal(res.status, 'failed');
    assert.match(res.error ?? '', /SHA-256 integrity mismatch/i);

    // Installed plugin remains 100% untouched!
    const afterManifest = JSON.parse(readFileSync(join(pluginInstallDir, 'plugin.json'), 'utf8'));
    assert.equal(afterManifest.version, '2.0.1');
    assert.ok(readFileSync(join(pluginInstallDir, 'mcp', 'remote_hub', 'server.mjs'), 'utf8').includes('original-safe'));
  });

  it('applies verified update atomically, keeps rollback strictly outside plugins/, refreshes MCP, auto-rolls back on validation failure, and supports explicit rollback', async () => {
    const configDir = makeTempDir('ag-upd-e2e-cfg-');
    const pluginsParent = makeTempDir('ag-upd-e2e-plugins-');
    const pluginInstallDir = join(pluginsParent, 'antigravity-remote');
    const binInstallDir = join(configDir, 'bin');
    createPluginFixture(pluginInstallDir, '2.0.1', 'old-201');
    mkdirSync(binInstallDir, { recursive: true });
    writeFileSync(join(binInstallDir, 'antigravity-remote-host.mjs'), 'export const HOST = "2.0.1";\n');
    writeFileSync(join(binInstallDir, 'antigravity-remote-cli.mjs'), 'export const CLI = "2.0.1";\n');

    const store = new LocalHubStore(configDir);
    const archiveBytes = Buffer.from('synthetic-verified-archive-v2.1.0');
    const hostBytes = Buffer.from('export const HOST = "2.1.0";\n');
    const cliBytes = Buffer.from('export const CLI = "2.1.0";\n');
    const sumsText = [
      `${sha256Hex(archiveBytes)}  antigravity-remote-plugin-v2.1.0.tar.gz`,
      `${sha256Hex(hostBytes)}  antigravity-remote-host.mjs`,
      `${sha256Hex(cliBytes)}  antigravity-remote-cli.mjs`,
    ].join('\n') + '\n';

    let refreshCalledWith = null;
    let failAgyValidateAfterSwap = false;
    let agyValidateCalls = 0;

    const makeEngine = (envOverride) =>
      new UpdateEngine({
        store,
        currentVersion: '2.0.1',
        pluginInstallDir,
        binInstallDir,
        spawnRestartWorker: false,
        env: envOverride,
        extractArchiveImpl: async (_archivePath, destDir) => {
          createPluginFixture(join(destDir, 'antigravity-remote'), '2.1.0', 'new-210');
        },
        execFileImpl: async (file, args) => {
          if (file === 'gh') return { ok: false, exitCode: 1, stdout: '', stderr: '', notFound: true };
          if (file === 'agy' && args[0] === 'plugin') {
            agyValidateCalls += 1;
            // Call 1 validates staging, call 2 validates post-swap target
            if (failAgyValidateAfterSwap && agyValidateCalls === 2) {
              return { ok: false, exitCode: 1, stdout: '', stderr: 'Simulated post-swap validation failure' };
            }
            return { ok: true, exitCode: 0, stdout: 'valid', stderr: '' };
          }
          // `node --check` passes cleanly
          return { ok: true, exitCode: 0, stdout: '', stderr: '' };
        },
        fetchImpl: async (url, init) => {
          const u = String(url);
          if (u.includes('RefreshMcpServers')) {
            refreshCalledWith = {
              csrf: init?.headers?.['x-codeium-csrf-token'],
              body: JSON.parse(String(init?.body ?? '{}')),
            };
            return new Response('{}', { status: 200 });
          }
          if (u.includes('/releases?')) {
            return new Response(
              JSON.stringify([
                {
                  tag_name: 'v2.1.0',
                  name: 'v2.1.0',
                  draft: false,
                  prerelease: false,
                  published_at: '2026-12-13T00:00:00Z',
                  html_url: 'https://github.com/radux-technologies/AntiGravity-Remote/releases/tag/v2.1.0',
                  assets: [
                    { name: 'SHA256SUMS.txt', size: sumsText.length, url: 'https://api.github.com/repos/radux-technologies/AntiGravity-Remote/releases/assets/10' },
                    { name: 'antigravity-remote-plugin-v2.1.0.tar.gz', size: archiveBytes.length, url: 'https://api.github.com/repos/radux-technologies/AntiGravity-Remote/releases/assets/11' },
                    { name: 'antigravity-remote-host.mjs', size: hostBytes.length, url: 'https://api.github.com/repos/radux-technologies/AntiGravity-Remote/releases/assets/12' },
                    { name: 'antigravity-remote-cli.mjs', size: cliBytes.length, url: 'https://api.github.com/repos/radux-technologies/AntiGravity-Remote/releases/assets/13' },
                  ],
                },
              ]),
              { status: 200 },
            );
          }
          if (u.endsWith('/assets/10')) return new Response(sumsText, { status: 200 });
          if (u.endsWith('/assets/11')) return new Response(archiveBytes, { status: 200 });
          if (u.endsWith('/assets/12')) return new Response(hostBytes, { status: 200 });
          if (u.endsWith('/assets/13')) return new Response(cliBytes, { status: 200 });
          return new Response('not found', { status: 404 });
        },
      });

    // 1. First verify automatic rollback if post-swap validation fails!
    failAgyValidateAfterSwap = true;
    agyValidateCalls = 0;
    const failedSwap = await makeEngine({}).applyUpdate({});
    assert.equal(failedSwap.ok, false);
    assert.match(failedSwap.error ?? '', /Simulated post-swap validation failure/);
    assert.equal(
      JSON.parse(readFileSync(join(pluginInstallDir, 'plugin.json'), 'utf8')).version,
      '2.0.1',
      'Plugin must auto-rollback to 2.0.1 on post-swap validation failure',
    );
    assert.ok(readFileSync(join(binInstallDir, 'antigravity-remote-host.mjs'), 'utf8').includes('2.0.1'));

    // 2. Now perform a clean verified update WITH Antigravity LS RefreshMcpServers env markers!
    failAgyValidateAfterSwap = false;
    agyValidateCalls = 0;
    const engineOk = makeEngine({
      ANTIGRAVITY_LS_ADDRESS: '127.0.0.1:45678',
      ANTIGRAVITY_CSRF_TOKEN: 'csrf-test-token-abc',
    });
    const applied = await engineOk.applyUpdate({ triggerFleetUpgrade: true });
    assert.equal(applied.ok, true);
    assert.equal(applied.status, 'applied');
    assert.equal(applied.fromVersion, '2.0.1');
    assert.equal(applied.toVersion, '2.1.0');
    assert.deepEqual(applied.updatedComponents, ['plugin', 'host_daemon', 'cli']);
    assert.equal(applied.mcpRefreshed, true);
    assert.equal(applied.reloadRequired, false);
    assert.deepEqual(refreshCalledWith, {
      csrf: 'csrf-test-token-abc',
      body: { serverName: 'antigravity-remote_hub' },
    });

    // CRITICAL: Verify ZERO sibling directories inside `~/.gemini/config/plugins/`!
    assert.deepEqual(readdirSync(pluginsParent), ['antigravity-remote']);
    assert.equal(existsSync(join(configDir, 'updates', 'rollback', '2.0.1', 'plugin', 'plugin.json')), true);

    // Verify swapped files on disk
    assert.equal(JSON.parse(readFileSync(join(pluginInstallDir, 'plugin.json'), 'utf8')).version, '2.1.0');
    assert.ok(readFileSync(join(binInstallDir, 'antigravity-remote-host.mjs'), 'utf8').includes('2.1.0'));
    assert.ok(readFileSync(join(binInstallDir, 'antigravity-remote-cli.mjs'), 'utf8').includes('2.1.0'));

    // 3. Explicit rollback restores 2.0.1 cleanly
    const rb = await engineOk.rollbackUpdate();
    assert.equal(rb.ok, true);
    assert.equal(rb.restoredVersion, '2.0.1');
    assert.equal(JSON.parse(readFileSync(join(pluginInstallDir, 'plugin.json'), 'utf8')).version, '2.0.1');
    assert.ok(readFileSync(join(binInstallDir, 'antigravity-remote-host.mjs'), 'utf8').includes('2.0.1'));
  });

  it('launcher ensureLocalHubRunning honors expectedVersion check without killing current process', async () => {
    const dir = makeTempDir('ag-launcher-ver-');
    const store = new LocalHubStore(dir);
    const service = new LocalHubService({ store, hubVersion: '2.0.1', enableAutoUpdateTimer: false });
    const running = await startHubIpcServer({ service });
    try {
      const matched = await ensureLocalHubRunning({
        configDir: dir,
        expectedVersion: '2.0.1',
        restartOnVersionMismatch: true,
      });
      assert.equal(matched.version, '2.0.1');
      assert.equal(matched.pid, process.pid);
    } finally {
      await running.close();
    }
  });

  it('spawns host-daemon with serve subcommand, rejects tar symlinks & zip-slip via env-based pwsh fallback, and validates repo/interval strictly', async () => {
    // 1. Detached restart worker MUST use 'serve' (never 'start') with shell: false
    const workerSrc = generateDetachedRestartWorkerScript();
    assert.ok(workerSrc.includes("[hostScript, 'serve',"), 'Restart worker must spawn host-daemon with serve subcommand');
    assert.equal(workerSrc.includes("[hostScript, 'start',"), false, 'Restart worker must never use non-existent start subcommand');
    assert.ok(workerSrc.includes('shell: false'), 'Restart worker spawn must explicitly pass shell: false');
    assert.ok(workerSrc.includes('tryRestartRegisteredService()'), 'Restart worker must try registered Scheduled Task / systemd service');
    const workerBody = workerSrc.split('\n').filter((line) => !line.startsWith('import ')).join('\n');
    const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
    assert.doesNotThrow(() => new AsyncFunction(workerBody), 'Restart worker script must parse without syntax errors');

    // 2. Reject '.' and '..' path-traversal segments in GitHub repo slug & out-of-range checkIntervalMinutes / checkIntervalHours
    for (const badRepo of ['../users', 'owner/..', './repo', 'owner/.', 'a/b/c']) {
      assert.equal(isValidGitHubRepoSlug(badRepo), false, `Expected invalid repo slug: ${badRepo}`);
      assert.equal(UpdateConfigPatchSchema.safeParse({ repo: badRepo }).success, false);
    }
    assert.equal(isValidGitHubRepoSlug('radux-technologies/AntiGravity-Remote'), true);

    const dir = makeTempDir('ag-upd-hardening-');
    const store = new LocalHubStore(dir);
    const engine = new UpdateEngine({ store, currentVersion: '2.1.0', spawnRestartWorker: false });
    assert.throws(() => engine.setConfig({ repo: '../users' }), /Invalid GitHub repository slug/i);
    assert.throws(() => engine.setConfig({ checkIntervalMinutes: 0 }), /Invalid checkIntervalMinutes/i);
    assert.throws(() => engine.setConfig({ checkIntervalMinutes: 4 }), /Invalid checkIntervalMinutes/i);
    assert.throws(() => engine.setConfig({ checkIntervalMinutes: 10081 }), /Invalid checkIntervalMinutes/i);
    assert.throws(() => engine.setConfig({ checkIntervalMinutes: 2.5 }), /Invalid checkIntervalMinutes/i);
    assert.throws(() => engine.setConfig({ checkIntervalMinutes: Number.NaN }), /Invalid checkIntervalMinutes/i);
    assert.equal(UpdateConfigPatchSchema.safeParse({ checkIntervalHours: 12 }).success, false);

    // CLI `--interval-minutes` validation
    const cliBadZero = await runCli(['update', 'config', '--interval-minutes=0', `--config-dir=${dir}`], {
      env: {},
      isTTY: true,
    });
    assert.equal(cliBadZero.exitCode, 1);
    assert.match(cliBadZero.stderr, /Invalid --interval-minutes/i);

    const cliBadNan = await runCli(['update', 'config', '--interval-minutes=abc', `--config-dir=${dir}`], {
      env: {},
      isTTY: true,
    });
    assert.equal(cliBadNan.exitCode, 1);
    assert.match(cliBadNan.stderr, /Invalid --interval-minutes/i);

    // 3. Tar extraction MUST reject symlink/hardlink entries via `tar -tvf` before `tar -xf`
    const archiveBytes = Buffer.from('fake-tar-gz-bytes');
    const sumsTar = `${sha256Hex(archiveBytes)}  antigravity-remote-plugin-v2.2.0.tar.gz\n`;
    const tarExecLog = [];
    const tarSymlinkEngine = new UpdateEngine({
      store,
      currentVersion: '2.1.0',
      platform: 'linux',
      pluginInstallDir: join(dir, 'plugins', 'antigravity-remote'),
      binInstallDir: join(dir, 'bin'),
      spawnRestartWorker: false,
      execFileImpl: async (file, args) => {
        tarExecLog.push({ file, args });
        if (file === 'tar' && args[0] === '-tf') {
          return { ok: true, exitCode: 0, stdout: 'antigravity-remote/plugin.json\nantigravity-remote/evil-link\n', stderr: '' };
        }
        if (file === 'tar' && args[0] === '-tvf') {
          return {
            ok: true,
            exitCode: 0,
            stdout: '-rw-r--r-- 0/0 12 2026-12-13 antigravity-remote/plugin.json\nlrwxrwxrwx 0/0 0 2026-12-13 antigravity-remote/evil-link -> /etc/passwd\n',
            stderr: '',
          };
        }
        return { ok: false, exitCode: 1, stdout: '', stderr: 'not found', notFound: true };
      },
      fetchImpl: async (url) => {
        const u = String(url);
        if (u.includes('/releases?')) {
          return new Response(
            JSON.stringify([
              {
                tag_name: 'v2.2.0',
                draft: false,
                prerelease: false,
                assets: [
                  { name: 'SHA256SUMS.txt', size: sumsTar.length, url: 'https://api.github.com/repos/radux-technologies/AntiGravity-Remote/releases/assets/20' },
                  { name: 'antigravity-remote-plugin-v2.2.0.tar.gz', size: archiveBytes.length, url: 'https://api.github.com/repos/radux-technologies/AntiGravity-Remote/releases/assets/21' },
                ],
              },
            ]),
            { status: 200 },
          );
        }
        if (u.endsWith('/assets/20')) return new Response(sumsTar, { status: 200 });
        if (u.endsWith('/assets/21')) return new Response(archiveBytes, { status: 200 });
        return new Response('not found', { status: 404 });
      },
    });
    const symlinkRes = await tarSymlinkEngine.applyUpdate({ updateHostDaemon: false, updateCli: false });
    assert.equal(symlinkRes.ok, false);
    assert.match(symlinkRes.error ?? '', /symlink or hardlink archive entry rejected/i);
    assert.equal(tarExecLog.some((c) => c.file === 'tar' && c.args[0] === '-xzf'), false, 'tar -xzf must never run after symlink detection');

    // 4. Windows pwsh fallback MUST pass archive/dest strictly via env vars (no trailing positional args) and check ZipFile.Entries
    const pwshDir = makeTempDir('ag-upd-pwsh-');
    const pwshStore = new LocalHubStore(pwshDir);
    const zipBytes = Buffer.from('PK-fake-zip-bytes');
    const sumsZip = `${sha256Hex(zipBytes)}  antigravity-remote-plugin-v2.2.0.zip\n`;
    let capturedPwshCall = null;
    const pwshFallbackEngine = new UpdateEngine({
      store: pwshStore,
      currentVersion: '2.1.0',
      platform: 'win32',
      pluginInstallDir: join(pwshDir, 'plugins', 'antigravity-remote'),
      binInstallDir: join(pwshDir, 'bin'),
      spawnRestartWorker: false,
      execFileImpl: async (file, args, opts) => {
        if (file === 'tar') {
          return { ok: false, exitCode: 1, stdout: '', stderr: 'tar unavailable', notFound: true };
        }
        if (file === 'pwsh') {
          capturedPwshCall = { args, env: opts?.env };
          return { ok: false, exitCode: 1, stdout: '', stderr: 'Security error: unsafe archive entry rejected: ../escape.txt' };
        }
        return { ok: false, exitCode: 1, stdout: '', stderr: '', notFound: true };
      },
      fetchImpl: async (url) => {
        const u = String(url);
        if (u.includes('/releases?')) {
          return new Response(
            JSON.stringify([
              {
                tag_name: 'v2.2.0',
                draft: false,
                prerelease: false,
                assets: [
                  { name: 'SHA256SUMS.txt', size: sumsZip.length, url: 'https://api.github.com/repos/radux-technologies/AntiGravity-Remote/releases/assets/30' },
                  { name: 'antigravity-remote-plugin-v2.2.0.zip', size: zipBytes.length, url: 'https://api.github.com/repos/radux-technologies/AntiGravity-Remote/releases/assets/31' },
                ],
              },
            ]),
            { status: 200 },
          );
        }
        if (u.endsWith('/assets/30')) return new Response(sumsZip, { status: 200 });
        if (u.endsWith('/assets/31')) return new Response(zipBytes, { status: 200 });
        return new Response('not found', { status: 404 });
      },
    });
    const pwshRes = await pwshFallbackEngine.applyUpdate({ updateHostDaemon: false, updateCli: false });
    assert.equal(pwshRes.ok, false);
    assert.ok(capturedPwshCall, 'Expected pwsh fallback call when tar is unavailable on win32');
    assert.equal(capturedPwshCall.args.length, 3, 'pwsh -NoProfile -Command <script> must NOT pass trailing positional path args');
    assert.equal(capturedPwshCall.args[0], '-NoProfile');
    assert.equal(capturedPwshCall.args[1], '-Command');
    assert.ok(capturedPwshCall.args[2].includes('[System.IO.Compression.ZipFile]::OpenRead($env:AG_ARCHIVE_SRC)'));
    assert.ok(capturedPwshCall.args[2].includes('$env:AG_ARCHIVE_DST'));
    assert.ok(typeof capturedPwshCall.env?.AG_ARCHIVE_SRC === 'string' && capturedPwshCall.env.AG_ARCHIVE_SRC.endsWith('.zip'));
    assert.ok(typeof capturedPwshCall.env?.AG_ARCHIVE_DST === 'string' && capturedPwshCall.env.AG_ARCHIVE_DST.length > 0);
  });
});
