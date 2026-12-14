#!/usr/bin/env node
/**
 * Cross-platform helper invoked by Pulumi `@pulumi/command` (`local.Command`)
 * from `deploy/cf-relay-broker` to:
 *   1. Ensure local Wrangler dependencies are installed (`npm ci` if missing).
 *   2. Run `wrangler deploy` and capture the live `*.workers.dev` URL.
 *   3. Sync Worker secrets via `wrangler secret bulk` over stdin (never writing
 *      secrets to disk or printing secret values to stdout/stderr).
 *   4. Delete any explicitly cleared managed secrets if currently present.
 *
 * Expects JSON on stdin:
 *   { "secrets": { "KEY": "value" }, "clearKeys": ["KEY_TO_REMOVE"] }
 *
 * Emits a single JSON summary line on stdout:
 *   { "workerName": "...", "workersDevUrl": "https://...", "syncedSecretKeys": [...], "clearedSecretKeys": [...] }
 */

import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const ANSI_ESCAPE_RE = /\u001b\[[0-9;]*[a-zA-Z]/g;

function stripAnsi(text) {
  return text.replace(ANSI_ESCAPE_RE, '');
}

async function readStdinText() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function resolveWranglerEntrypoint(cwd) {
  const pkgPath = join(cwd, 'node_modules', 'wrangler', 'package.json');
  if (!existsSync(pkgPath)) {
    return null;
  }
  const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
  const binRel = typeof pkg.bin === 'string' ? pkg.bin : pkg.bin?.wrangler;
  if (!binRel) {
    return null;
  }
  const fullPath = resolve(cwd, 'node_modules', 'wrangler', binRel);
  return existsSync(fullPath) ? fullPath : null;
}

function ensureBrokerDependencies(cwd) {
  let wranglerEntry = resolveWranglerEntrypoint(cwd);
  if (wranglerEntry) {
    return wranglerEntry;
  }

  process.stderr.write('[wrangler-sync] Installing deploy/cf-relay-broker dependencies via npm ci...\n');
  const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  const sanitizedEnv = { ...process.env };
  delete sanitizedEnv.CLOUDFLARE_API_TOKEN;
  delete sanitizedEnv.CLOUDFLARE_ACCOUNT_ID;
  const installRes = spawnSync(npmCmd, ['ci', '--no-audit', '--no-fund'], {
    cwd,
    env: sanitizedEnv,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    shell: process.platform === 'win32',
    windowsHide: true,
  });

  if (installRes.status !== 0) {
    if (installRes.stdout) process.stderr.write(installRes.stdout);
    if (installRes.stderr) process.stderr.write(installRes.stderr);
    throw new Error(`npm ci failed with exit code ${installRes.status ?? 'unknown'}`);
  }

  wranglerEntry = resolveWranglerEntrypoint(cwd);
  if (!wranglerEntry) {
    throw new Error('Could not locate wrangler binary after npm ci in deploy/cf-relay-broker.');
  }
  return wranglerEntry;
}

function runWrangler(wranglerEntry, args, cwd, stdinInput) {
  const res = spawnSync(process.execPath, [wranglerEntry, ...args], {
    cwd,
    env: {
      ...process.env,
      CI: 'true',
      NO_COLOR: '1',
      WRANGLER_SEND_METRICS: 'false',
    },
    input: stdinInput,
    encoding: 'utf8',
    stdio: [stdinInput !== undefined ? 'pipe' : 'ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  return res;
}

function extractWorkersDevUrl(outputText, workerName) {
  const clean = stripAnsi(outputText);
  const escapedName = workerName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const exactRe = new RegExp(`https://${escapedName}\\.[a-z0-9-]+\\.workers\\.dev`, 'i');
  const exactMatch = clean.match(exactRe);
  if (exactMatch) {
    return exactMatch[0].toLowerCase();
  }
  const genericMatch = clean.match(/https:\/\/[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev/i);
  if (genericMatch) {
    return genericMatch[0].toLowerCase();
  }
  return null;
}

async function main() {
  const cwd = process.cwd();
  const workerName = (process.env.AG_WORKER_NAME || 'ag-remote-broker').trim();
  if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(workerName)) {
    throw new Error(
      `Invalid AG_WORKER_NAME "${workerName}". Expected lowercase Cloudflare Worker slug matching ^[a-z0-9][a-z0-9-]{0,62}$.`,
    );
  }

  if (!process.env.CLOUDFLARE_API_TOKEN || !process.env.CLOUDFLARE_ACCOUNT_ID) {
    throw new Error('CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID environment variables are required.');
  }

  const rawStdin = (await readStdinText()).trim();
  const payload = rawStdin.length > 0 ? JSON.parse(rawStdin) : { secrets: {}, clearKeys: [] };
  const secrets =
    payload && typeof payload.secrets === 'object' && payload.secrets !== null ? payload.secrets : {};
  const clearKeys = Array.isArray(payload?.clearKeys) ? payload.clearKeys : [];

  const wranglerEntry = ensureBrokerDependencies(cwd);
  const workerNameArgs = workerName ? ['--name', workerName] : [];

  // 1. Deploy the Worker first so brand-new accounts create the Worker before secret sync.
  process.stderr.write(`[wrangler-sync] Deploying Cloudflare Worker "${workerName}"...\n`);
  const deployRes = runWrangler(wranglerEntry, ['deploy', ...workerNameArgs], cwd);
  const combinedDeployOut = `${deployRes.stdout ?? ''}\n${deployRes.stderr ?? ''}`;
  if (deployRes.status !== 0) {
    process.stderr.write(stripAnsi(combinedDeployOut));
    throw new Error(`wrangler deploy failed with exit code ${deployRes.status ?? 'unknown'}`);
  }

  const workersDevUrl = extractWorkersDevUrl(combinedDeployOut, workerName);
  if (!workersDevUrl) {
    process.stderr.write(stripAnsi(combinedDeployOut));
    throw new Error(
      `wrangler deploy succeeded, but no https://${workerName}.<subdomain>.workers.dev URL was found in output.`,
    );
  }
  process.stderr.write(`[wrangler-sync] Deployed live URL: ${workersDevUrl}\n`);

  // 2. Sync non-empty secrets via `wrangler secret bulk` piped strictly over stdin (zero disk writes).
  const secretKeys = Object.keys(secrets).sort();
  if (secretKeys.length > 0) {
    process.stderr.write(`[wrangler-sync] Syncing ${secretKeys.length} secret key(s): ${secretKeys.join(', ')}\n`);
    const bulkRes = runWrangler(wranglerEntry, ['secret', 'bulk', ...workerNameArgs], cwd, JSON.stringify(secrets));
    if (bulkRes.status !== 0) {
      // Never dump stdin; Wrangler stdout/stderr does not contain secret values.
      if (bulkRes.stderr) process.stderr.write(stripAnsi(bulkRes.stderr));
      throw new Error(`wrangler secret bulk failed with exit code ${bulkRes.status ?? 'unknown'}`);
    }
  } else {
    process.stderr.write('[wrangler-sync] No non-empty Worker secrets configured for this phase; skipping bulk push.\n');
  }

  // 3. Remove any managed keys explicitly cleared (only if currently present on the Worker).
  const clearedSecretKeys = [];
  if (clearKeys.length > 0) {
    const listRes = runWrangler(wranglerEntry, ['secret', 'list', '--format', 'json', ...workerNameArgs], cwd);
    if (listRes.status === 0 && listRes.stdout) {
      let existingNames = new Set();
      try {
        const parsed = JSON.parse(stripAnsi(listRes.stdout).trim());
        if (Array.isArray(parsed)) {
          existingNames = new Set(parsed.map((item) => String(item?.name ?? '')));
        }
      } catch {
        // Ignore non-JSON list output and skip speculative deletes.
      }
      for (const key of clearKeys) {
        if (!existingNames.has(key)) {
          continue;
        }
        process.stderr.write(`[wrangler-sync] Removing cleared secret key: ${key}\n`);
        const delRes = runWrangler(wranglerEntry, ['secret', 'delete', key, '--force', ...workerNameArgs], cwd);
        if (delRes.status !== 0) {
          if (delRes.stderr) process.stderr.write(stripAnsi(delRes.stderr));
          throw new Error(`wrangler secret delete ${key} failed with exit code ${delRes.status ?? 'unknown'}`);
        }
        clearedSecretKeys.push(key);
      }
    }
  }

  process.stdout.write(
    `${JSON.stringify({
      workerName,
      workersDevUrl,
      syncedSecretKeys: secretKeys,
      clearedSecretKeys,
    })}\n`,
  );
}

main().catch((err) => {
  process.stderr.write(`[wrangler-sync] ERROR: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
