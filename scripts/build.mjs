import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { isBuiltin } from 'node:module';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const REPO_ROOT = resolve(__dirname, '..');
const PLUGIN_ROOT = join(REPO_ROOT, 'plugins', 'antigravity-remote');
const DIST_ROOT = join(REPO_ROOT, 'dist');

const MIN_NODE_MAJOR = 26;
const MAX_HTML_BYTES = 2 * 1024 * 1024; // 2 MiB strict ceiling
const EXTERNAL_URL_RE =
  /<(?:script|link|img|iframe|object|embed|source|base)\b[^>]*(?:src|href)\s*=\s*["']https?:|@import\s+(?:url\(\s*)?["']?https?:|\burl\(\s*["']?https?:/i;
const ALLOWED_EXTERNAL_NODE_IMPORTS = new Set(['sidecar_sdk']);
const ALLOWED_SIDECAR_FONT_HOSTS = new Set(['fonts.googleapis.com', 'fonts.gstatic.com']);

function assertSidecarHtmlExternalUrlsAllowed(html, label) {
  if (/<script\b[^>]*\bsrc\s*=\s*["']https?:/i.test(html) || /@import\s+url\(\s*["']?https?:/i.test(html)) {
    throw new Error(`Sidecar UI ${label} contains forbidden external script or CSS @import URLs.`);
  }
  const linkHrefRe = /<link\b[^>]*\bhref\s*=\s*["'](https?:\/\/[^"']+)["'][^>]*>/gi;
  for (const m of html.matchAll(linkHrefRe)) {
    const rawUrl = m[1];
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      throw new Error(`Sidecar UI ${label} contains invalid external link URL: ${rawUrl}`);
    }
    if (parsed.protocol !== 'https:' || !ALLOWED_SIDECAR_FONT_HOSTS.has(parsed.hostname)) {
      throw new Error(
        `Sidecar UI ${label} contains forbidden external link host "${parsed.hostname}" (only Google Fonts is allowed on Sidecar).`,
      );
    }
  }
}

function assertSupportedNodeRuntime() {
  const major = Number(process.versions.node.split('.')[0]);
  if (!Number.isFinite(major) || major < MIN_NODE_MAJOR) {
    throw new Error(
      `Node.js >= ${MIN_NODE_MAJOR}.0.0 (Active LTS) is required to build antigravity-remote; detected v${process.versions.node}.`,
    );
  }
}

/**
 * Resolve @ag-remote/* workspace imports directly to TypeScript source files
 * so `scripts/build.mjs` works cleanly with or without a prior `tsc -b` emit.
 */
/**
 * Normalize bare Node built-in specifiers emitted by CJS dependencies (e.g. `express`,
 * `@grpc/grpc-js`) to `node:*` so every bundle retains 100% strict `node:`-only external
 * imports under `NODE_PATH=""`, and stub optional `supports-color` (probed inside a
 * `try/catch` by `debug`).
 */
function nodeBuiltinNormalizePlugin() {
  return {
    name: 'ag-remote-node-builtin-normalize',
    setup(build) {
      build.onResolve({ filter: /^[^./]/ }, (args) => {
        if (args.path === 'supports-color') {
          return { path: args.path, namespace: 'ag-optional-empty' };
        }
        if (!args.path.startsWith('node:') && isBuiltin(args.path)) {
          return { path: `node:${args.path}`, external: true };
        }
        return null;
      });
      build.onLoad({ filter: /.*/, namespace: 'ag-optional-empty' }, () => ({
        contents: 'module.exports = false;',
        loader: 'js',
      }));
    },
  };
}

const ESM_CREATE_REQUIRE_BANNER =
  "import { createRequire as __agCreateRequire } from 'node:module'; const require = __agCreateRequire(import.meta.url);";

function workspaceAliasPlugin() {
  const pkgMap = new Map([
    ['@ag-remote/protocol', join(REPO_ROOT, 'packages', 'protocol', 'src', 'index.ts')],
    ['@ag-remote/drivers', join(REPO_ROOT, 'packages', 'drivers', 'src', 'index.ts')],
    ['@ag-remote/transport', join(REPO_ROOT, 'packages', 'transport', 'src', 'index.ts')],
    ['@ag-remote/host-daemon', join(REPO_ROOT, 'packages', 'host-daemon', 'src', 'index.ts')],
    ['@ag-remote/local-hub', join(REPO_ROOT, 'packages', 'local-hub', 'src', 'index.ts')],
    ['@ag-remote/local-hub/launcher', join(REPO_ROOT, 'packages', 'local-hub', 'src', 'launcher.ts')],
    ['@ag-remote/mcp-server', join(REPO_ROOT, 'packages', 'mcp-server', 'src', 'index.ts')],
    ['@ag-remote/cli', join(REPO_ROOT, 'packages', 'cli', 'src', 'index.ts')],
    ['@ag-remote/ui-shared', join(REPO_ROOT, 'packages', 'ui-shared', 'src', 'index.ts')],
    ['@ag-remote/ui-mcp-app', join(REPO_ROOT, 'packages', 'ui-mcp-app', 'src', 'index.ts')],
    ['@ag-remote/sidecar-board', join(REPO_ROOT, 'packages', 'sidecar-board', 'src', 'index.ts')],
  ]);

  return {
    name: 'ag-remote-workspace-alias',
    setup(build) {
      build.onResolve({ filter: /^@ag-remote\/[^/]+(?:\/[^/]+)?$/ }, (args) => {
        const target = pkgMap.get(args.path);
        if (target && existsSync(target)) {
          return { path: target };
        }
        return null;
      });
    },
  };
}

function escapeHtmlText(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function escapeInlineCss(code) {
  return code.replace(/<\/style/gi, '<\\/style');
}

function escapeInlineScript(code) {
  return code.replace(/<\/script/gi, '<\\/script');
}

function buildSingleFileHtml({ title, css, js }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <title>${escapeHtmlText(title)}</title>
  <style>${escapeInlineCss(css)}</style>
</head>
<body>
  <div id="root"></div>
  <script>${escapeInlineScript(js)}</script>
</body>
</html>
`;
}

function buildSidecarHtml({ title, templatePath }) {
  if (templatePath && existsSync(templatePath)) {
    return readFileSync(templatePath, 'utf8');
  }
  return `<!DOCTYPE html>
<html lang="en" data-fonts="google-sans">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <title>${escapeHtmlText(title)}</title>
  <script src="/preload.js"></script>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Google+Sans+Flex:ROND,opsz,slnt,wdth,wght@0..100,6..144,-10..0,92..100,100..1000&family=Google+Sans+Code:ital,wght@0,300..800;1,300..800&display=swap" />
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <div id="root"></div>
  <script src="/app.js"></script>
</body>
</html>
`;
}

function assertZeroNodeModulesInPlugin() {
  if (!existsSync(PLUGIN_ROOT)) return;
  const found = [];
  const walk = (dir) => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      const full = join(dir, ent.name);
      if (ent.name === 'node_modules') {
        found.push(relative(REPO_ROOT, full));
      } else {
        walk(full);
      }
    }
  };
  walk(PLUGIN_ROOT);
  if (found.length > 0) {
    throw new Error(`Forbidden node_modules inside plugin directory: ${found.join(', ')}`);
  }
}

function verifyIsolatedNodeBundle(outFile) {
  const env = { ...process.env };
  env.NODE_PATH = '';
  // Syntax + static module graph verification without executing main()
  execFileSync(process.execPath, ['--check', outFile], {
    env,
    stdio: 'pipe',
    windowsHide: true,
  });

  // Also ensure zero bare non-node: imports remain in the bundled ESM output
  const source = readFileSync(outFile, 'utf8');
  const importRe = /(?:^|\n)\s*import\s+(?:[^'"]+\s+from\s+)?['"]([^'"]+)['"]/g;
  for (const m of source.matchAll(importRe)) {
    const spec = m[1];
    if (!spec.startsWith('node:') && !spec.startsWith('./') && !spec.startsWith('../')) {
      throw new Error(`Bundled file ${relative(REPO_ROOT, outFile)} has non-builtin external import "${spec}"`);
    }
  }
}

const NODE_TARGETS = [
  {
    id: 'local-hub',
    entry: join(REPO_ROOT, 'packages', 'local-hub', 'src', 'bin.ts'),
    outFile: join(PLUGIN_ROOT, 'mcp', 'remote_hub', 'local-hub.mjs'),
    banner: '',
  },
  {
    id: 'mcp-server',
    entry: join(REPO_ROOT, 'packages', 'mcp-server', 'src', 'index.ts'),
    outFile: join(PLUGIN_ROOT, 'mcp', 'remote_hub', 'server.mjs'),
    banner: '',
  },
  {
    id: 'sidecar-backend',
    entry: join(REPO_ROOT, 'packages', 'sidecar-board', 'src', 'main.ts'),
    outFile: join(PLUGIN_ROOT, 'sidecars', 'fleet_board', 'main.mjs'),
    banner: '',
  },
  {
    id: 'host-daemon',
    entry: join(REPO_ROOT, 'packages', 'host-daemon', 'src', 'index.ts'),
    outFile: join(DIST_ROOT, 'antigravity-remote-host.mjs'),
    banner: '#!/usr/bin/env node',
  },
  {
    id: 'cli',
    entry: join(REPO_ROOT, 'packages', 'cli', 'src', 'index.ts'),
    outFile: join(DIST_ROOT, 'antigravity-remote-cli.mjs'),
    banner: '#!/usr/bin/env node',
  },
];

const UI_TARGETS = [
  {
    id: 'mcp-app-ui',
    kind: 'singlefile-html',
    entry: join(REPO_ROOT, 'packages', 'ui-mcp-app', 'src', 'fleet.ts'),
    cssPath: join(REPO_ROOT, 'packages', 'ui-shared', 'src', 'styles.css'),
    extraCssPaths: [join(REPO_ROOT, 'packages', 'sidecar-board', 'src', 'cockpit.css')],
    outFile: join(PLUGIN_ROOT, 'mcp', 'remote_hub', 'dist', 'fleet.html'),
    title: 'Remote Fleet',
    maxBytes: 2 * 1024 * 1024,
  },
  {
    id: 'sidecar-frontend',
    kind: 'sidecar-web',
    entry: join(REPO_ROOT, 'packages', 'sidecar-board', 'src', 'frontend.ts'),
    htmlPath: join(REPO_ROOT, 'packages', 'sidecar-board', 'src', 'index.html'),
    cssPath: join(REPO_ROOT, 'packages', 'ui-shared', 'src', 'styles.css'),
    extraCssPaths: [join(REPO_ROOT, 'packages', 'sidecar-board', 'src', 'cockpit.css')],
    outDir: join(PLUGIN_ROOT, 'sidecars', 'fleet_board'),
    title: 'Remote Fleet',
  },
];

function parseTargetFilter(argv) {
  const idx = argv.indexOf('--targets');
  if (idx >= 0 && argv[idx + 1]) {
    return new Set(argv[idx + 1].split(',').map((s) => s.trim()).filter(Boolean));
  }
  const eq = argv.find((a) => a.startsWith('--targets='));
  if (eq) {
    return new Set(eq.slice('--targets='.length).split(',').map((s) => s.trim()).filter(Boolean));
  }
  return null;
}

async function buildNodeTarget(t) {
  if (!existsSync(t.entry)) {
    console.log(`[build] skip ${t.id} (entry not yet present: ${relative(REPO_ROOT, t.entry)})`);
    return;
  }
  mkdirSync(dirname(t.outFile), { recursive: true });

  let define;
  if (t.id === 'host-daemon') {
    const workerPyPath = join(REPO_ROOT, 'packages', 'drivers', 'src', 'agy-sdk-worker.py');
    if (!existsSync(workerPyPath)) {
      throw new Error(`Missing required agy-sdk Python worker source: ${relative(REPO_ROOT, workerPyPath)}`);
    }
    const pySrc = readFileSync(workerPyPath, 'utf8');
    define = {
      __AGY_SDK_WORKER_PY_B64__: JSON.stringify(Buffer.from(pySrc, 'utf8').toString('base64')),
    };
  }

  const bannerJs = t.banner
    ? `${t.banner}\n${ESM_CREATE_REQUIRE_BANNER}`
    : ESM_CREATE_REQUIRE_BANNER;

  const buildRes = await esbuild.build({
    entryPoints: [t.entry],
    outfile: t.outFile,
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: ['node26'],
    metafile: true,
    // Keep only Node built-ins external; never statically bundle sidecar_sdk
    external: ['node:*', 'sidecar_sdk'],
    plugins: [workspaceAliasPlugin(), nodeBuiltinNormalizePlugin()],
    ...(define ? { define } : {}),
    banner: { js: bannerJs },
    legalComments: 'none',
    sourcemap: false,
    logLevel: 'warning',
  });

  if (buildRes.metafile) {
    for (const outputMeta of Object.values(buildRes.metafile.outputs)) {
      for (const imp of outputMeta.imports ?? []) {
        if (!imp.external) continue;
        if (!imp.path.startsWith('node:') && !ALLOWED_EXTERNAL_NODE_IMPORTS.has(imp.path)) {
          throw new Error(
            `Bundle ${relative(REPO_ROOT, t.outFile)} imports disallowed external specifier "${imp.path}"`,
          );
        }
      }
    }
  }

  verifyIsolatedNodeBundle(t.outFile);
  const size = statSync(t.outFile).size;
  console.log(`[build] ${t.id} -> ${relative(REPO_ROOT, t.outFile)} (${(size / 1024).toFixed(1)} KiB)`);
}

async function buildUiTarget(t) {
  if (!existsSync(t.entry)) {
    console.log(`[build] skip ${t.id} (entry not yet present: ${relative(REPO_ROOT, t.entry)})`);
    return;
  }

  const cssPaths = [
    t.cssPath,
    ...(Array.isArray(t.extraCssPaths) ? t.extraCssPaths : []),
  ].filter((p) => typeof p === 'string' && existsSync(p));
  let css = '';
  if (cssPaths.length > 0) {
    const rawCss = cssPaths.map((p) => readFileSync(p, 'utf8')).join('\n');
    const cssRes = await esbuild.transform(rawCss, { loader: 'css', minify: true });
    css = cssRes.code;
  }

  const jsRes = await esbuild.build({
    entryPoints: [t.entry],
    bundle: true,
    write: false,
    format: 'iife',
    platform: 'browser',
    target: ['es2020'],
    minify: true,
    legalComments: 'none',
    plugins: [workspaceAliasPlugin()],
    define: { 'process.env.NODE_ENV': '"production"' },
    logLevel: 'warning',
  });

  const js = jsRes.outputFiles?.[0]?.text ?? '';

  if (t.kind === 'singlefile-html') {
    const html = buildSingleFileHtml({ title: t.title, css, js });
    const bytes = Buffer.byteLength(html, 'utf8');
    const maxBytes = typeof t.maxBytes === 'number' ? t.maxBytes : MAX_HTML_BYTES;
    if (bytes >= maxBytes) {
      throw new Error(
        `UI bundle ${t.id} is ${bytes} bytes (>= ${Math.round(maxBytes / 1024)} KiB ceiling).`,
      );
    }
    if (EXTERNAL_URL_RE.test(html)) {
      throw new Error(`UI bundle ${t.id} contains forbidden external http(s) script/style URLs.`);
    }
    mkdirSync(dirname(t.outFile), { recursive: true });
    writeFileSync(t.outFile, html, 'utf8');
    console.log(`[build] ${t.id} -> ${relative(REPO_ROOT, t.outFile)} (${(bytes / 1024).toFixed(1)} KiB)`);
  } else if (t.kind === 'sidecar-web') {
    mkdirSync(t.outDir, { recursive: true });
    const html = buildSidecarHtml({ title: t.title, templatePath: t.htmlPath });
    assertSidecarHtmlExternalUrlsAllowed(html, t.id);
    if (EXTERNAL_URL_RE.test(css)) {
      throw new Error(`Sidecar UI ${t.id} CSS contains forbidden external http(s) URLs.`);
    }
    writeFileSync(join(t.outDir, 'index.html'), html, 'utf8');
    writeFileSync(join(t.outDir, 'app.js'), js, 'utf8');
    writeFileSync(join(t.outDir, 'styles.css'), css, 'utf8');
    const total = Buffer.byteLength(html, 'utf8') + Buffer.byteLength(js, 'utf8') + Buffer.byteLength(css, 'utf8');
    console.log(`[build] ${t.id} -> ${relative(REPO_ROOT, t.outDir)}/{index.html,app.js,styles.css} (${(total / 1024).toFixed(1)} KiB)`);
  }
}

async function main() {
  assertSupportedNodeRuntime();
  const filter = parseTargetFilter(process.argv.slice(2));
  assertZeroNodeModulesInPlugin();

  for (const t of NODE_TARGETS) {
    if (filter && !filter.has(t.id)) continue;
    await buildNodeTarget(t);
  }
  for (const t of UI_TARGETS) {
    if (filter && !filter.has(t.id)) continue;
    await buildUiTarget(t);
  }

  assertZeroNodeModulesInPlugin();
  console.log('[build] All requested targets built and verified cleanly.');
}

main().catch((err) => {
  console.error('[build] FAILED:', err instanceof Error ? err.message : err);
  process.exit(1);
});
