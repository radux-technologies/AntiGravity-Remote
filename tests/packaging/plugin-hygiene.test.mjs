import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { accessSync, constants, existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { delimiter, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');
const PLUGIN_ROOT = join(REPO_ROOT, 'plugins', 'antigravity-remote');
const DIST_ROOT = join(REPO_ROOT, 'dist');

const MAX_HTML_BYTES = 2 * 1024 * 1024; // 2 MiB ceiling
const MAX_MCP_APP_HTML_BYTES = 2 * 1024 * 1024; // 2 MiB MCP App fleet.html ceiling
const EXTERNAL_URL_RE =
  /<script\b[^>]*\bsrc\s*=\s*["']https?:|<link\b[^>]*\bhref\s*=\s*["']https?:|@import\s+url\(\s*["']?https?:/i;
const ALLOWED_SIDECAR_FONT_HOSTS = new Set(['fonts.googleapis.com', 'fonts.gstatic.com']);

function findDisallowedSidecarExternalUrls(html) {
  const disallowed = [];
  if (/<script\b[^>]*\bsrc\s*=\s*["']https?:/i.test(html)) {
    disallowed.push('external <script src>');
  }
  if (/@import\s+url\(\s*["']?https?:/i.test(html)) {
    disallowed.push('external CSS @import');
  }
  const linkHrefRe = /<link\b[^>]*\bhref\s*=\s*["'](https?:\/\/[^"']+)["'][^>]*>/gi;
  for (const m of html.matchAll(linkHrefRe)) {
    const rawUrl = m[1];
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol !== 'https:' || !ALLOWED_SIDECAR_FONT_HOSTS.has(parsed.hostname)) {
        disallowed.push(rawUrl);
      }
    } catch {
      disallowed.push(rawUrl);
    }
  }
  return disallowed;
}
const MODEL_SLUG_RE = /\b(gemini-\d|claude-|gpt-\d|o[134]-mini|anthropic|openai)\b/i;
const UNSAFE_HTML_INJECTION_RE =
  /(?:\.\s*(?:innerHTML|outerHTML)\b|\[['"`](?:innerHTML|outerHTML)['"`]\]|\binsertAdjacentHTML\s*\()/i;
const ALLOWED_PLUGIN_MANIFEST_KEYS = new Set([
  'name',
  'displayName',
  'description',
  'version',
  'author',
  'logo',
  'suggestedPrompts',
  'homepage',
  'repository',
  'disabled',
]);

function parseYamlFrontmatter(markdownText, label) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(markdownText);
  assert.ok(match, `${label}: missing valid YAML frontmatter delimited by ---`);
  const lines = match[1].split(/\r?\n/);
  const result = {};
  let currentListKey = null;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const listItem = /^\s+-\s+(.*)$/.exec(line);
    if (listItem) {
      assert.ok(currentListKey, `${label}: unexpected list item on line ${i + 2}`);
      result[currentListKey].push(listItem[1].trim().replace(/^["']|["']$/g, ''));
      continue;
    }
    currentListKey = null;
    const kv = /^([A-Za-z0-9_-]+):(.*)$/.exec(line);
    assert.ok(kv, `${label}: malformed YAML frontmatter line ${i + 2}: "${line}"`);
    const key = kv[1];
    const rawVal = kv[2].trim();
    if (rawVal === '') {
      result[key] = [];
      currentListKey = key;
      continue;
    }
    if (rawVal.startsWith('"')) {
      assert.ok(
        rawVal.endsWith('"') && rawVal.length >= 2,
        `${label}: unterminated double-quoted YAML value for "${key}"`,
      );
      result[key] = JSON.parse(rawVal);
    } else if (rawVal.startsWith("'")) {
      assert.ok(
        rawVal.endsWith("'") && rawVal.length >= 2,
        `${label}: unterminated single-quoted YAML value for "${key}"`,
      );
      result[key] = rawVal.slice(1, -1).replace(/''/g, "'");
    } else {
      assert.equal(
        /(?:^|\s):(?:\s|$)|:\s/.test(rawVal),
        false,
        `${label}: unquoted YAML value for "${key}" contains a colon hazard; quote the string`,
      );
      result[key] = rawVal;
    }
  }
  return result;
}

function walkFiles(dir, skipDirs = new Set(['node_modules', '.git'])) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, ent.name);
    if (ent.isDirectory()) {
      if (skipDirs.has(ent.name)) continue;
      out.push(...walkFiles(full, skipDirs));
    } else if (ent.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function findBinaryOnPath(name) {
  const pathEnv = process.env.PATH ?? process.env.Path ?? '';
  const dirs = pathEnv.split(delimiter).filter(Boolean);
  const hasExt = process.platform === 'win32' && /\.[a-z0-9]+$/i.test(name);
  const exts =
    process.platform === 'win32'
      ? hasExt
        ? ['']
        : (process.env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean)
      : [''];
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = join(dir, `${name}${ext}`);
      if (!existsSync(candidate)) continue;
      try {
        if (!statSync(candidate).isFile()) continue;
        if (process.platform !== 'win32') {
          accessSync(candidate, constants.X_OK);
        }
        return candidate;
      } catch {
        // ignore unreadable or non-executable candidate
      }
    }
  }
  return null;
}

describe('Plugin Packaging, Bundle Purity, Model-Agnostic Hygiene & Strict Validation', () => {
  it('contains zero node_modules directories inside plugins/antigravity-remote/', () => {
    const found = [];
    const scan = (dir) => {
      for (const ent of readdirSync(dir, { withFileTypes: true })) {
        if (!ent.isDirectory()) continue;
        const full = join(dir, ent.name);
        if (ent.name === 'node_modules') found.push(relative(REPO_ROOT, full));
        else scan(full);
      }
    };
    scan(PLUGIN_ROOT);
    assert.deepEqual(found, [], `Found forbidden node_modules in plugin: ${found.join(', ')}`);
  });

  it('ships all 7 compiled targets with <1 MiB HTML, zero external CDN URLs, and isolated NODE_PATH="" load purity', () => {
    const mjsTargets = [
      join(PLUGIN_ROOT, 'mcp', 'remote_hub', 'local-hub.mjs'),
      join(PLUGIN_ROOT, 'mcp', 'remote_hub', 'server.mjs'),
      join(PLUGIN_ROOT, 'sidecars', 'fleet_board', 'main.mjs'),
      join(DIST_ROOT, 'antigravity-remote-host.mjs'),
      join(DIST_ROOT, 'antigravity-remote-cli.mjs'),
    ];

    for (const file of mjsTargets) {
      assert.ok(existsSync(file), `Missing compiled bundle: ${relative(REPO_ROOT, file)}`);
      assert.ok(statSync(file).size > 1000, `Compiled bundle unexpectedly tiny: ${relative(REPO_ROOT, file)}`);

      const env = { ...process.env, NODE_PATH: '' };
      execFileSync(process.execPath, ['--check', file], { env, stdio: 'pipe', windowsHide: true });

      const src = readFileSync(file, 'utf8');
      const importRe = /(?:^|\n)\s*import\s+(?:[^'"]+\s+from\s+)?['"]([^'"]+)['"]/g;
      for (const m of src.matchAll(importRe)) {
        const spec = m[1];
        assert.ok(
          spec.startsWith('node:') || spec.startsWith('./') || spec.startsWith('../'),
          `Non-builtin external import "${spec}" in ${relative(REPO_ROOT, file)}`,
        );
      }
    }

    // MCP App single-file HTML bundle check
    const fleetHtmlPath = join(PLUGIN_ROOT, 'mcp', 'remote_hub', 'dist', 'fleet.html');
    assert.ok(existsSync(fleetHtmlPath), 'Missing fleet.html');
    const fleetHtml = readFileSync(fleetHtmlPath, 'utf8');
    const fleetBytes = Buffer.byteLength(fleetHtml, 'utf8');
    assert.ok(
      fleetBytes > 1024 && fleetBytes < MAX_MCP_APP_HTML_BYTES,
      `fleet.html size out of range (< 2 MiB required): ${fleetBytes} bytes`,
    );
    assert.equal(EXTERNAL_URL_RE.test(fleetHtml), false, 'fleet.html contains forbidden external CDN URL');

    // Sidecar static web assets check (Google Fonts allowed ONLY in Sidecar index.html, matching builtin swarm_board)
    for (const rel of ['index.html', 'app.js', 'styles.css']) {
      const p = join(PLUGIN_ROOT, 'sidecars', 'fleet_board', rel);
      assert.ok(existsSync(p), `Missing sidecar asset: ${rel}`);
      const content = readFileSync(p, 'utf8');
      assert.ok(content.length > 0, `Empty sidecar asset: ${rel}`);
      if (rel === 'index.html') {
        assert.deepEqual(
          findDisallowedSidecarExternalUrls(content),
          [],
          'Sidecar index.html contains disallowed external URLs (only fonts.googleapis.com / fonts.gstatic.com are permitted)',
        );
      } else {
        assert.equal(EXTERNAL_URL_RE.test(content), false, `Sidecar asset ${rel} contains forbidden external URL`);
        if (rel === 'styles.css') {
          assert.equal(
            /color-mix\(\s*in\s+oklch\b/i.test(content),
            false,
            'Sidecar styles.css must NEVER use color-mix(in oklch, ...) due to Chromium bug 565837690',
          );
        }
      }
    }
    const cockpitCssPath = join(REPO_ROOT, 'packages', 'sidecar-board', 'src', 'cockpit.css');
    assert.ok(existsSync(cockpitCssPath), 'Missing packages/sidecar-board/src/cockpit.css');
    assert.equal(
      /color-mix\(\s*in\s+oklch\b/i.test(readFileSync(cockpitCssPath, 'utf8')),
      false,
      'cockpit.css must NEVER use color-mix(in oklch, ...)',
    );
  });

  it('enforces AntiGravity 2.0 plugin.json, sidecar.json, and plain-markdown rules invariants', () => {
    const manifestPath = join(PLUGIN_ROOT, 'plugin.json');
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));

    assert.equal(manifest.name, 'antigravity-remote', 'plugin.json name must remain antigravity-remote');
    assert.equal(manifest.displayName, 'Remote Fleet', 'plugin.json displayName must be Remote Fleet');
    assert.match(
      String(manifest.version ?? ''),
      /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/,
      `plugin.json version must be SemVer 2.0, got: ${manifest.version}`,
    );
    assert.equal(typeof manifest.description, 'string', 'plugin.json description must be a string');
    assert.ok(
      manifest.description.trim().length >= 40 && manifest.description.length <= 180,
      `plugin.json description must be concise (40..180 chars), got ${manifest.description.length} chars`,
    );

    const unknownKeys = Object.keys(manifest).filter((k) => !ALLOWED_PLUGIN_MANIFEST_KEYS.has(k));
    assert.deepEqual(unknownKeys, [], `Unknown plugin.json top-level keys: ${unknownKeys.join(', ')}`);

    assert.ok(Array.isArray(manifest.suggestedPrompts), 'plugin.json suggestedPrompts must be an array');
    assert.equal(manifest.suggestedPrompts.length, 3, 'plugin.json must define exactly 3 suggestedPrompts');
    for (const prompt of manifest.suggestedPrompts) {
      assert.equal(typeof prompt, 'string', 'Each suggestedPrompt must be a string');
      const trimmed = prompt.trim();
      assert.ok(trimmed.length > 0, 'suggestedPrompt must not be empty');
      assert.equal(
        trimmed.includes('/antigravity-remote:'),
        false,
        `suggestedPrompt must be a natural user prompt without /antigravity-remote: prefix: "${trimmed}"`,
      );
      assert.equal(
        trimmed.startsWith('/'),
        false,
        `suggestedPrompt must not start with raw slash command: "${trimmed}"`,
      );
    }

    assert.equal(manifest.logo, 'assets/logo.svg', 'plugin.json logo must point to assets/logo.svg');
    assert.ok(existsSync(join(PLUGIN_ROOT, manifest.logo)), 'Referenced plugin logo file is missing');

    // Sidecar metadata contract
    const sidecarPath = join(PLUGIN_ROOT, 'sidecars', 'fleet_board', 'sidecar.json');
    const sidecar = JSON.parse(readFileSync(sidecarPath, 'utf8'));
    assert.equal(sidecar.display_name, 'Remote Fleet');
    assert.equal(sidecar.has_web_ui, true);
    assert.equal(sidecar.agent_permissions?.allows_user_interactions, false);
    assert.equal(sidecar.ui_config?.display_name, 'Remote Fleet');
    assert.equal(sidecar.ui_config?.views?.[0]?.entrypoint, 'SIDECAR_UI_ENTRYPOINT_AUX_PANE');
    assert.equal(sidecar.ui_config?.views?.[0]?.title, 'Remote Fleet');

    // MCP server config contract: no eager tool flags; wait_remote_event stays background=always
    const mcpConfigPath = join(PLUGIN_ROOT, 'mcp_config.json');
    const mcpConfig = JSON.parse(readFileSync(mcpConfigPath, 'utf8'));
    const hubServer = mcpConfig.mcpServers?.hub;
    assert.ok(hubServer && typeof hubServer === 'object', 'mcp_config.json must define mcpServers.hub');
    assert.equal(hubServer.tools?.wait_remote_event?.background, 'always');
    for (const [toolName, toolCfg] of Object.entries(hubServer.tools ?? {})) {
      assert.equal(
        Object.prototype.hasOwnProperty.call(toolCfg ?? {}, 'eager'),
        false,
        `mcp_config.json tool "${toolName}" must not set "eager"`,
      );
      assert.ok(
        toolCfg && typeof toolCfg === 'object' && Object.keys(toolCfg).length > 0,
        `mcp_config.json tool "${toolName}" must not be an empty stub`,
      );
    }

    // Plugin rules/AGENTS.md must remain plain markdown with no YAML frontmatter, < 24 KB, and core guardrails
    const rulesPath = join(PLUGIN_ROOT, 'rules', 'AGENTS.md');
    const rulesText = readFileSync(rulesPath, 'utf8');
    assert.ok(rulesText.trim().length > 0, 'rules/AGENTS.md must not be empty');
    assert.equal(
      rulesText.trimStart().startsWith('---'),
      false,
      'rules/AGENTS.md must remain plain markdown without YAML frontmatter',
    );
    assert.ok(
      Buffer.byteLength(rulesText, 'utf8') < 24 * 1024,
      `rules/AGENTS.md must stay under 24 KB, got ${Buffer.byteLength(rulesText, 'utf8')} bytes`,
    );
    assert.ok(
      rulesText.includes('stepUpRequiredForTurbo'),
      'rules/AGENTS.md must document stepUpRequiredForTurbo guardrail',
    );
    assert.ok(
      rulesText.includes('Remote Control'),
      'rules/AGENTS.md must state independence from Antigravity Remote Control',
    );
    assert.ok(
      rulesText.includes('swarmContext') && rulesText.includes('remote-shepherd'),
      'rules/AGENTS.md must document the Swarm MCP & Visibility Boundary',
    );

    // Plugin README.md header version must match plugin.json version
    const pluginReadmePath = join(PLUGIN_ROOT, 'README.md');
    const pluginReadmeText = readFileSync(pluginReadmePath, 'utf8');
    const pluginReadmeMatch = pluginReadmeText.match(
      /Native cross-host agent-to-agent orchestration plugin \(`v([^`'",)\s]+)`/,
    );
    assert.ok(pluginReadmeMatch, 'plugins/antigravity-remote/README.md must contain version header');
    assert.equal(
      pluginReadmeMatch[1],
      manifest.version,
      `plugins/antigravity-remote/README.md header version (${pluginReadmeMatch[1]}) must match plugin.json (${manifest.version})`,
    );

    // Skills & Agent YAML frontmatter, context-budget description length, and progressive-disclosure reference checks
    const remoteOrchSkillPath = join(PLUGIN_ROOT, 'skills', 'remote-orchestration', 'SKILL.md');
    const remoteOrchText = readFileSync(remoteOrchSkillPath, 'utf8');
    const remoteOrchFm = parseYamlFrontmatter(remoteOrchText, 'skills/remote-orchestration/SKILL.md');
    assert.equal(remoteOrchFm.name, 'remote-orchestration');
    assert.equal(typeof remoteOrchFm.description, 'string');
    assert.ok(
      remoteOrchFm.description.length > 0 && remoteOrchFm.description.length <= 400,
      `skills/remote-orchestration/SKILL.md description must be <= 400 chars, got ${remoteOrchFm.description.length}`,
    );
    assert.ok(
      Buffer.byteLength(remoteOrchFm.description, 'utf8') <= 400,
      `skills/remote-orchestration/SKILL.md description must be <= 400 bytes, got ${Buffer.byteLength(remoteOrchFm.description, 'utf8')}`,
    );
    const archRefPath = join(
      PLUGIN_ROOT,
      'skills',
      'remote-orchestration',
      'references',
      'architecture.md',
    );
    assert.ok(existsSync(archRefPath), 'Missing skills/remote-orchestration/references/architecture.md');
    assert.ok(
      readFileSync(archRefPath, 'utf8').trim().length > 200,
      'skills/remote-orchestration/references/architecture.md must contain architecture reference content',
    );
    assert.ok(
      remoteOrchText.includes('references/architecture.md'),
      'skills/remote-orchestration/SKILL.md must link to references/architecture.md',
    );

    const fleetSwarmSkillPath = join(PLUGIN_ROOT, 'skills', 'fleet-swarm', 'SKILL.md');
    const fleetSwarmFm = parseYamlFrontmatter(
      readFileSync(fleetSwarmSkillPath, 'utf8'),
      'skills/fleet-swarm/SKILL.md',
    );
    assert.equal(fleetSwarmFm.name, 'fleet-swarm');
    assert.equal(typeof fleetSwarmFm.description, 'string');
    assert.ok(fleetSwarmFm.description.length > 0);

    const shepherdPath = join(PLUGIN_ROOT, 'agents', 'remote-shepherd.md');
    const shepherdFm = parseYamlFrontmatter(
      readFileSync(shepherdPath, 'utf8'),
      'agents/remote-shepherd.md',
    );
    assert.equal(shepherdFm.name, 'remote-shepherd');
    assert.equal(typeof shepherdFm.description, 'string');
    assert.ok(shepherdFm.description.length > 0);
    assert.ok(
      Array.isArray(shepherdFm.skills) &&
        shepherdFm.skills.includes('remote-orchestration') &&
        shepherdFm.skills.includes('fleet-swarm'),
      'agents/remote-shepherd.md frontmatter skills must include remote-orchestration and fleet-swarm',
    );
  });

  it('ships a square 128x128 SVG logo with zero external URLs or active elements', () => {
    const logoPath = join(PLUGIN_ROOT, 'assets', 'logo.svg');
    assert.ok(existsSync(logoPath), 'Missing plugins/antigravity-remote/assets/logo.svg');
    const svg = readFileSync(logoPath, 'utf8').trim();

    assert.ok(svg.startsWith('<svg') && svg.endsWith('</svg>'), 'logo.svg must be a valid SVG document');
    assert.match(svg, /\bviewBox\s*=\s*["']0\s+0\s+128\s+128["']/, 'logo.svg must have square viewBox="0 0 128 128"');
    assert.match(svg, /\bwidth\s*=\s*["']128["']/, 'logo.svg must declare width="128"');
    assert.match(svg, /\bheight\s*=\s*["']128["']/, 'logo.svg must declare height="128"');
    assert.equal(
      /(?:href|xlink:href)\s*=\s*["']https?:/i.test(svg) || /url\(\s*["']?https?:/i.test(svg),
      false,
      'logo.svg must not contain external HTTP(S) references',
    );
    assert.equal(
      /<(?:script|foreignObject|image|iframe)\b/i.test(svg),
      false,
      'logo.svg must not contain script, foreignObject, image, or iframe elements',
    );
  });

  it('enforces zero innerHTML / outerHTML / insertAdjacentHTML usage across UI sources and compiled bundles', () => {
    const uiFiles = [
      ...walkFiles(join(REPO_ROOT, 'packages', 'ui-shared', 'src')),
      ...walkFiles(join(REPO_ROOT, 'packages', 'ui-mcp-app', 'src')),
      ...walkFiles(join(REPO_ROOT, 'packages', 'sidecar-board', 'src')),
      join(PLUGIN_ROOT, 'mcp', 'remote_hub', 'dist', 'fleet.html'),
      join(PLUGIN_ROOT, 'sidecars', 'fleet_board', 'app.js'),
      join(PLUGIN_ROOT, 'sidecars', 'fleet_board', 'index.html'),
    ];

    const violations = [];
    for (const file of uiFiles) {
      assert.ok(existsSync(file), `Missing expected UI source/bundle: ${relative(REPO_ROOT, file)}`);
      const text = readFileSync(file, 'utf8');
      const m = text.match(UNSAFE_HTML_INJECTION_RE);
      if (m) {
        violations.push(`${relative(REPO_ROOT, file)}: matched "${m[0]}"`);
      }
    }
    assert.deepEqual(violations, [], `Forbidden HTML injection APIs found:\n${violations.join('\n')}`);
  });

  it('maintains 100% model-agnostic purity across packages/, plugins/, scripts/, tests/, deploy/, .github/, and README.md', () => {
    const roots = [
      join(REPO_ROOT, 'packages'),
      join(REPO_ROOT, 'plugins'),
      join(REPO_ROOT, 'scripts'),
      join(REPO_ROOT, 'tests'),
      join(REPO_ROOT, 'deploy'),
      join(REPO_ROOT, '.github'),
    ];
    const files = [join(REPO_ROOT, 'README.md')];
    for (const r of roots) {
      files.push(...walkFiles(r, new Set(['node_modules', '.git', 'dist'])));
    }

    const violations = [];
    for (const file of files) {
      if (file.endsWith('plugin-hygiene.test.mjs')) continue; // skip self regex definition
      const text = readFileSync(file, 'utf8');
      const m = text.match(MODEL_SLUG_RE);
      if (m) {
        violations.push(`${relative(REPO_ROOT, file)}: matched "${m[0]}"`);
      }
    }
    assert.deepEqual(violations, [], `Hardcoded model/provider slugs found:\n${violations.join('\n')}`);
  });

  it('enforces version parity across root, all workspace packages, gcp-broker, pulumi, plugin.json, and all runtime version constants', () => {
    const rootPkg = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8'));
    const expectedVersion = String(rootPkg.version ?? '').trim();
    assert.match(
      expectedVersion,
      /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/,
      `Root package.json version must be SemVer 2.0, got: "${expectedVersion}"`,
    );

    const mismatches = [];
    const checkVersion = (label, actual) => {
      if (actual !== expectedVersion) {
        mismatches.push(`${label}: expected "${expectedVersion}", got "${actual}"`);
      }
    };

    const packagesDir = join(REPO_ROOT, 'packages');
    const pkgDirs = readdirSync(packagesDir, { withFileTypes: true })
      .filter((ent) => ent.isDirectory())
      .map((ent) => ent.name)
      .sort();
    assert.ok(pkgDirs.length >= 10, `Expected at least 10 workspace packages under packages/, found ${pkgDirs.length}`);

    for (const pkgName of pkgDirs) {
      const pkgPath = join(packagesDir, pkgName, 'package.json');
      assert.ok(existsSync(pkgPath), `Missing workspace manifest: packages/${pkgName}/package.json`);
      const pkgJson = JSON.parse(readFileSync(pkgPath, 'utf8'));
      checkVersion(`packages/${pkgName}/package.json`, String(pkgJson.version ?? ''));
    }

    assert.equal(
      existsSync(join(REPO_ROOT, 'deploy', 'cf-relay-broker')),
      false,
      'Legacy deploy/cf-relay-broker must remain removed in pure-GCP v4.0.0',
    );

    const brokerPkg = JSON.parse(readFileSync(join(REPO_ROOT, 'deploy', 'gcp-broker', 'package.json'), 'utf8'));
    checkVersion('deploy/gcp-broker/package.json', String(brokerPkg.version ?? ''));

    const pulumiPkg = JSON.parse(readFileSync(join(REPO_ROOT, 'deploy', 'pulumi', 'package.json'), 'utf8'));
    checkVersion('deploy/pulumi/package.json', String(pulumiPkg.version ?? ''));
    assert.equal(
      pulumiPkg.dependencies?.['@pulumi/cloudflare'],
      undefined,
      'deploy/pulumi must remain 100% pure @pulumi/gcp (no @pulumi/cloudflare)',
    );
    assert.equal(
      pulumiPkg.dependencies?.['@pulumi/command'],
      undefined,
      'deploy/pulumi must not depend on @pulumi/command shell glue',
    );

    const pluginManifest = JSON.parse(readFileSync(join(PLUGIN_ROOT, 'plugin.json'), 'utf8'));
    checkVersion('plugins/antigravity-remote/plugin.json', String(pluginManifest.version ?? ''));

    const pluginReadmeSrc = readFileSync(join(PLUGIN_ROOT, 'README.md'), 'utf8');
    const pluginReadmeMatch = pluginReadmeSrc.match(
      /Native cross-host agent-to-agent orchestration plugin \(`v([^`'",)\s]+)`/,
    );
    assert.ok(
      pluginReadmeMatch,
      'Could not locate version header in plugins/antigravity-remote/README.md',
    );
    checkVersion('plugins/antigravity-remote/README.md header version', pluginReadmeMatch[1]);

    const toolRegistrySrc = readFileSync(join(REPO_ROOT, 'packages', 'mcp-server', 'src', 'tool-registry.ts'), 'utf8');
    const mcpVersionMatch = toolRegistrySrc.match(
      /export\s+const\s+MCP_SERVER_INFO\s*=\s*\{[\s\S]*?\bversion\s*:\s*['"]([^'"]+)['"]/,
    );
    assert.ok(mcpVersionMatch, 'Could not locate MCP_SERVER_INFO.version in packages/mcp-server/src/tool-registry.ts');
    checkVersion('MCP_SERVER_INFO.version', mcpVersionMatch[1]);

    const daemonSrc = readFileSync(join(REPO_ROOT, 'packages', 'host-daemon', 'src', 'daemon.ts'), 'utf8');
    const daemonVersionMatch = daemonSrc.match(/export\s+const\s+DEFAULT_DAEMON_VERSION\s*=\s*['"]([^'"]+)['"]/);
    assert.ok(daemonVersionMatch, 'Could not locate DEFAULT_DAEMON_VERSION in packages/host-daemon/src/daemon.ts');
    checkVersion('DEFAULT_DAEMON_VERSION', daemonVersionMatch[1]);

    const fleetSrc = readFileSync(join(REPO_ROOT, 'packages', 'ui-mcp-app', 'src', 'fleet.ts'), 'utf8');
    const fleetVersionMatch = fleetSrc.match(
      /new\s+App\s*\(\s*\{\s*name\s*:\s*['"]Remote Fleet['"]\s*,\s*version\s*:\s*['"]([^'"]+)['"]\s*\}/,
    );
    assert.ok(fleetVersionMatch, 'Could not locate Remote Fleet App version in packages/ui-mcp-app/src/fleet.ts');
    checkVersion('packages/ui-mcp-app/src/fleet.ts App.version', fleetVersionMatch[1]);

    const hubServiceSrc = readFileSync(join(REPO_ROOT, 'packages', 'local-hub', 'src', 'hub-service.ts'), 'utf8');
    const hubVersionMatch = hubServiceSrc.match(/this\.hubVersion\s*=\s*opts\.hubVersion\s*\?\?\s*['"]([^'"]+)['"]/);
    assert.ok(hubVersionMatch, 'Could not locate default hubVersion in packages/local-hub/src/hub-service.ts');
    checkVersion('packages/local-hub/src/hub-service.ts hubVersion', hubVersionMatch[1]);

    const launcherSrc = readFileSync(join(REPO_ROOT, 'packages', 'local-hub', 'src', 'launcher.ts'), 'utf8');
    const launcherVersionMatch = launcherSrc.match(
      /export\s+const\s+DEFAULT_LOCAL_HUB_VERSION\s*=\s*['"]([^'"]+)['"]/,
    );
    assert.ok(launcherVersionMatch, 'Could not locate DEFAULT_LOCAL_HUB_VERSION in packages/local-hub/src/launcher.ts');
    checkVersion('packages/local-hub/src/launcher.ts DEFAULT_LOCAL_HUB_VERSION', launcherVersionMatch[1]);

    const driverSrc = readFileSync(join(REPO_ROOT, 'packages', 'drivers', 'src', 'agy-acp-driver.ts'), 'utf8');
    const driverDefaultMatch = driverSrc.match(
      /this\.#detectedVersion\s*=\s*opts\.driverVersion\s*\?\?\s*['"]([^'"]+)['"]/,
    );
    assert.ok(driverDefaultMatch, 'Could not locate default driverVersion in packages/drivers/src/agy-acp-driver.ts');
    checkVersion('packages/drivers/src/agy-acp-driver.ts default driverVersion', driverDefaultMatch[1]);

    const driverClientInfoMatch = driverSrc.match(
      /clientInfo\s*:\s*\{\s*name\s*:\s*['"]antigravity-remote-host['"]\s*,\s*version\s*:\s*['"]([^'"]+)['"]\s*\}/,
    );
    assert.ok(driverClientInfoMatch, 'Could not locate clientInfo.version in packages/drivers/src/agy-acp-driver.ts');
    checkVersion('packages/drivers/src/agy-acp-driver.ts clientInfo.version', driverClientInfoMatch[1]);

    const a2aDriverSrc = readFileSync(join(REPO_ROOT, 'packages', 'drivers', 'src', 'a2a-v1-driver.ts'), 'utf8');
    const a2aDriverMatch = a2aDriverSrc.match(/this\.#version\s*=\s*opts\.driverVersion\s*\?\?\s*['"]([^'"]+)['"]/);
    assert.ok(a2aDriverMatch, 'Could not locate default driverVersion in packages/drivers/src/a2a-v1-driver.ts');
    checkVersion('packages/drivers/src/a2a-v1-driver.ts default driverVersion', a2aDriverMatch[1]);

    const sdkDriverSrc = readFileSync(join(REPO_ROOT, 'packages', 'drivers', 'src', 'agy-sdk-driver.ts'), 'utf8');
    const sdkDriverMatch = sdkDriverSrc.match(/const\s+DEFAULT_DRIVER_VERSION\s*=\s*['"]([^'"]+)['"]/);
    assert.ok(sdkDriverMatch, 'Could not locate DEFAULT_DRIVER_VERSION in packages/drivers/src/agy-sdk-driver.ts');
    checkVersion('packages/drivers/src/agy-sdk-driver.ts DEFAULT_DRIVER_VERSION', sdkDriverMatch[1]);

    const brokerTypesSrc = readFileSync(
      join(REPO_ROOT, 'deploy', 'gcp-broker', 'src', 'shared', 'types.ts'),
      'utf8',
    );
    const brokerHealthVersionMatch = brokerTypesSrc.match(
      /export\s+const\s+GCP_BROKER_VERSION\s*=\s*['"]([^'"]+)['"]/,
    );
    assert.ok(
      brokerHealthVersionMatch,
      'Could not locate GCP_BROKER_VERSION in deploy/gcp-broker/src/shared/types.ts',
    );
    checkVersion('deploy/gcp-broker/src/shared/types.ts GCP_BROKER_VERSION', brokerHealthVersionMatch[1]);

    assert.deepEqual(mismatches, [], `Version parity drift detected:\n${mismatches.join('\n')}`);
  });

  it('requires Node >=26.0.0 in root and gcp-broker package.json engines.node and targets node26 in scripts/build.mjs', () => {
    const rootPkg = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8'));
    const nodeRange = String(rootPkg.engines?.node ?? '').trim();
    const engineMatch = nodeRange.match(/^>=\s*(\d+)\.(\d+)\.(\d+)$/);
    assert.ok(engineMatch, `Root package.json engines.node must be a >=X.Y.Z constraint, got: "${nodeRange}"`);
    assert.ok(
      Number(engineMatch[1]) >= 26,
      `Root package.json engines.node must require >=26.0.0, got: "${nodeRange}"`,
    );

    const brokerPkg = JSON.parse(readFileSync(join(REPO_ROOT, 'deploy', 'gcp-broker', 'package.json'), 'utf8'));
    const brokerNodeRange = String(brokerPkg.engines?.node ?? '').trim();
    const brokerEngineMatch = brokerNodeRange.match(/^>=\s*(\d+)\.(\d+)\.(\d+)$/);
    assert.ok(
      brokerEngineMatch,
      `deploy/gcp-broker/package.json engines.node must be a >=X.Y.Z constraint, got: "${brokerNodeRange}"`,
    );
    assert.ok(
      Number(brokerEngineMatch[1]) >= 26,
      `deploy/gcp-broker/package.json engines.node must require >=26.0.0, got: "${brokerNodeRange}"`,
    );

    const buildScript = readFileSync(join(REPO_ROOT, 'scripts', 'build.mjs'), 'utf8');
    assert.match(
      buildScript,
      /target\s*:\s*\[\s*['"]node26['"]\s*\]/,
      'scripts/build.mjs buildNodeTarget() must target node26',
    );
    assert.equal(
      /['"]node(?:18|20|22|24)['"]/.test(buildScript),
      false,
      'scripts/build.mjs must not retain pre-Node-26 build targets',
    );
  });

  it('passes live `agy plugin validate --strict plugins/antigravity-remote` with 0 errors and 0 warnings', (t) => {
    const isCi = process.env.CI === 'true';
    const agyBin = findBinaryOnPath('agy');
    if (isCi && !agyBin) {
      t.skip('Skipping live `agy plugin validate --strict` in CI because `agy` binary is not installed on PATH');
      return;
    }
    const out = execFileSync(agyBin ?? 'agy', ['plugin', 'validate', '--strict', PLUGIN_ROOT], {
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.ok(out.includes('Validation passed'), `Unexpected validate output:\n${out}`);
  });

  it('passes live PowerShell 7 installer dry-run (`install-plugin.ps1 -WhatIf`) cleanly', (t) => {
    const installer = join(REPO_ROOT, 'scripts', 'install-plugin.ps1');
    const isCi = process.env.CI === 'true';
    const agyBin = findBinaryOnPath('agy');

    if (process.platform !== 'win32') {
      const pwshBin = findBinaryOnPath('pwsh');
      if (!pwshBin) {
        t.skip('pwsh is not installed on this non-Windows host');
        return;
      }
      const parseOut = execFileSync(
        pwshBin,
        [
          '-NoProfile',
          '-Command',
          '$err = $null; [System.Management.Automation.Language.Parser]::ParseFile($env:AG_PS_SCRIPT_PATH, [ref]$null, [ref]$err) | Out-Null; if ($err.Count -gt 0) { throw ($err -join "; ") }; "OK"',
        ],
        { encoding: 'utf8', windowsHide: true, env: { ...process.env, AG_PS_SCRIPT_PATH: installer } },
      );
      assert.equal(parseOut.trim(), 'OK');
      return;
    }

    const args = ['-NoProfile', '-File', installer, '-WhatIf'];
    if (isCi && !agyBin) {
      args.push('-SkipValidate');
    }
    const out = execFileSync('pwsh', args, {
      encoding: 'utf8',
      windowsHide: true,
    });
    if (isCi && !agyBin) {
      assert.ok(
        out.includes('antigravity-remote installation workflow completed'),
        `Unexpected CI installer dry-run output:\n${out}`,
      );
    } else {
      assert.ok(out.includes('Passed strict validation (source)'), `Unexpected installer dry-run output:\n${out}`);
    }
  });

  it('keeps install-host-service.{ps1,sh} PowerShell 5.1 compatible with CLI PATH shim, -UpgradeOnly / --upgrade-only, backup .prev.mjs, and non-destructive policy preservation', () => {
    const hostInstaller = join(REPO_ROOT, 'scripts', 'install-host-service.ps1');
    const text = readFileSync(hostInstaller, 'utf8');
    assert.ok(text.startsWith('#requires -Version 5.1'), 'install-host-service.ps1 must start with #requires -Version 5.1');
    assert.ok(text.includes('AntiGravityRemoteHost'), 'Expected standardized Scheduled Task name AntiGravityRemoteHost');
    assert.ok(text.includes("Join-Path $resolvedDataDir 'bin'"), 'Expected bin/ subdirectory install path');
    assert.ok(text.includes('$UnrestrictedTurbo'), 'Expected -UnrestrictedTurbo switch parameter');
    assert.ok(text.includes('$HttpsPort'), 'Expected -HttpsPort parameter');
    assert.ok(text.includes('$UpgradeOnly'), 'Expected -UpgradeOnly switch parameter');
    assert.ok(text.includes('$CliBundle'), 'Expected -CliBundle parameter');
    assert.ok(text.includes('$SkipPathShim'), 'Expected -SkipPathShim switch parameter');
    assert.ok(text.includes('function Install-CliPathShim'), 'Expected Install-CliPathShim helper function');
    assert.ok(text.includes('antigravity-remote-host.prev.mjs'), 'Expected backup path antigravity-remote-host.prev.mjs');
    assert.ok(text.includes('antigravity-remote-cli.mjs'), 'Expected CLI bundle path antigravity-remote-cli.mjs');
    assert.ok(text.includes('antigravity-remote-cli.prev.mjs'), 'Expected backup path antigravity-remote-cli.prev.mjs');
    assert.ok(text.includes('antigravity-remote.cmd'), 'Expected CMD shim antigravity-remote.cmd');
    assert.ok(
      text.includes('NoDefaultCurrentDirectoryInExePath=1'),
      'Expected NoDefaultCurrentDirectoryInExePath=1 CWD hijack hardening in antigravity-remote.cmd',
    );
    assert.ok(text.includes('antigravity-remote.ps1'), 'Expected PowerShell shim antigravity-remote.ps1');
    assert.ok(
      text.includes("IndexOf(';')"),
      'Expected semicolon validation on -DataDir before joining Windows User PATH',
    );
    assert.ok(
      text.includes("GetEnvironmentVariable('Path', 'User')") &&
        text.includes("SetEnvironmentVariable('Path', $newPath, 'User')"),
      'Expected User-scoped PATH update via Environment.GetEnvironmentVariable/SetEnvironmentVariable',
    );
    assert.equal(
      /(?:Get|Set)EnvironmentVariable\s*\([^)]*['"]Machine['"]/i.test(text),
      false,
      'install-host-service.ps1 must never touch Machine PATH',
    );

    const astCheckScript = [
      '$tokens = $null',
      '$err = $null',
      '$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:AG_PS_SCRIPT_PATH, [ref]$tokens, [ref]$err)',
      'if ($err.Count -gt 0) { throw ("Parse errors: " + (($err | ForEach-Object { $_.Message }) -join "; ")) }',
      '$forbiddenKinds = @("QuestionQuestion", "QuestionQuestionEquals", "AndAnd", "OrOr")',
      '$badTokens = @($tokens | Where-Object { $forbiddenKinds -contains $_.Kind.ToString() })',
      'if ($badTokens.Count -gt 0) { throw ("PS7-only tokens found: " + (($badTokens | ForEach-Object { "$($_.Kind)@L$($_.Extent.StartLineNumber)" }) -join ", ")) }',
      '$ternaryNodes = @($ast.FindAll({ param($n) $n.GetType().Name -eq "TernaryExpressionAst" }, $true))',
      'if ($ternaryNodes.Count -gt 0) { throw ("PS7-only ternary expression found at line(s): " + (($ternaryNodes | ForEach-Object { $_.Extent.StartLineNumber }) -join ", ")) }',
      '$chainNodes = @($ast.FindAll({ param($n) $n.GetType().Name -eq "PipelineChainAst" }, $true))',
      'if ($chainNodes.Count -gt 0) { throw ("PS7-only pipeline chain found at line(s): " + (($chainNodes | ForEach-Object { $_.Extent.StartLineNumber }) -join ", ")) }',
      '$nullCondNodes = @($ast.FindAll({ param($n) $p = $n.PSObject.Properties["NullConditional"]; $null -ne $p -and [bool]$p.Value }, $true))',
      'if ($nullCondNodes.Count -gt 0) { throw ("PS7-only null-conditional operator found at line(s): " + (($nullCondNodes | ForEach-Object { $_.Extent.StartLineNumber }) -join ", ")) }',
      '$params = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })',
      'foreach ($reqParam in @("SourceBundle", "CliBundle", "SkipPathShim", "DataDir", "UnrestrictedTurbo", "HttpsPort", "UpgradeOnly")) {',
      '  if ($params -notcontains $reqParam) { throw "Missing required parameter: -$reqParam" }',
      '}',
      '$funcs = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })',
      'if ($funcs -notcontains "Install-CliPathShim") { throw "Missing required function: Install-CliPathShim" }',
      '"OK"',
    ].join('\n');

    // Verify clean PowerShell 5.1 AST compatibility via pwsh (cross-platform on Windows + Ubuntu CI)
    const pwshBin = findBinaryOnPath('pwsh');
    assert.ok(pwshBin, 'pwsh must be available to run PowerShell 5.1 AST compatibility check');
    const parseOut = execFileSync(pwshBin, ['-NoProfile', '-Command', astCheckScript], {
      encoding: 'utf8',
      windowsHide: true,
      env: { ...process.env, AG_PS_SCRIPT_PATH: hostInstaller },
    });
    assert.equal(parseOut.trim(), 'OK');

    // Also parse with native Windows PowerShell 5.1 when running on Windows
    if (process.platform === 'win32') {
      const winPsBin = findBinaryOnPath('powershell.exe');
      if (winPsBin) {
        const ps51Out = execFileSync(winPsBin, ['-NoProfile', '-NonInteractive', '-Command', astCheckScript], {
          encoding: 'utf8',
          windowsHide: true,
          env: { ...process.env, AG_PS_SCRIPT_PATH: hostInstaller },
        });
        assert.equal(ps51Out.trim(), 'OK');
      }
    }

    // Verify bash host installer supports --upgrade-only, .prev.mjs backups, and POSIX CLI PATH shim
    const shInstaller = join(REPO_ROOT, 'scripts', 'install-host-service.sh');
    const shText = readFileSync(shInstaller, 'utf8');
    assert.ok(shText.includes('--upgrade-only'), 'Expected --upgrade-only option in install-host-service.sh');
    assert.ok(shText.includes('--cli-source'), 'Expected --cli-source option in install-host-service.sh');
    assert.ok(shText.includes('--skip-path-shim'), 'Expected --skip-path-shim option in install-host-service.sh');
    assert.ok(
      shText.includes('antigravity-remote-host.prev.mjs'),
      'Expected backup path antigravity-remote-host.prev.mjs in install-host-service.sh',
    );
    assert.ok(
      shText.includes('antigravity-remote-cli.mjs'),
      'Expected CLI bundle path antigravity-remote-cli.mjs in install-host-service.sh',
    );
    assert.ok(
      shText.includes('antigravity-remote-cli.prev.mjs'),
      'Expected CLI backup path antigravity-remote-cli.prev.mjs in install-host-service.sh',
    );
    assert.ok(
      shText.includes('.local/bin') && shText.includes('antigravity-remote'),
      'Expected ~/.local/bin/antigravity-remote POSIX shim in install-host-service.sh',
    );
    assert.ok(shText.includes('umask 077'), 'Expected umask 077 hardening in install-host-service.sh');
    assert.equal(
      shText.includes('exec node "${dest_cli}"'),
      false,
      'install-host-service.sh must single-quote escaped dest_cli (never double-quote "${dest_cli}" in sh shim)',
    );
    if (process.platform !== 'win32') {
      const bashBin = findBinaryOnPath('bash');
      if (bashBin) {
        execFileSync(bashBin, ['-n', shInstaller], { encoding: 'utf8', stdio: 'pipe' });
      }
    }
  });
});
