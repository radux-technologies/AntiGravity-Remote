import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
  statSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { exportWorktreePatch } from '@ag-remote/drivers';
import {
  DEFAULT_MAX_ARTIFACT_CHUNK_BYTES,
  evaluatePermissionRequest,
  minPositive,
  resolveJailedPath,
  writeFileAtomic,
  type HostPolicy,
  type McpToolSchemas,
  type WorkspaceExport,
} from '@ag-remote/protocol';
import type { AuditLog } from './audit-log.js';

export const STAGED_CONTEXT_SUBDIR = '.ag-remote-staged';

export interface ArtifactSessionContext {
  readonly sessionId: string;
  readonly workingDir: string;
  readonly workspace: WorkspaceExport;
  /** `0` means unlimited artifact/patch/stage byte cap. */
  readonly leaseMaxArtifactBytes: number;
  /**
   * True ONLY when `session.effectiveMode === 'turbo' && hostPolicy.unrestrictedTurbo === true`.
   * Bypasses workspace path-jailing and `hardDenyPathGlobs` for artifact fetch/stage.
   */
  readonly unrestricted?: boolean | undefined;
}

function isLikelyUtf8Text(buf: Buffer): boolean {
  if (buf.includes(0x00)) return false;
  const decoded = buf.toString('utf8');
  return Buffer.compare(Buffer.from(decoded, 'utf8'), buf) === 0;
}

function measureDirectoryBytes(dirPath: string): number {
  if (!existsSync(dirPath)) return 0;
  let total = 0;
  const walk = (d: string) => {
    for (const ent of readdirSync(d, { withFileTypes: true })) {
      const full = join(d, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile()) {
        total += statSync(full).size;
      }
    }
  };
  walk(dirPath);
  return total;
}

/**
 * Exports a `git diff --binary` patch (bounded by `minPositive(policy.maxPatchBytes, lease.maxArtifactBytes)`,
 * or unlimited when both are `0`).
 */
export function exportSessionPatch(
  ctx: ArtifactSessionContext,
  params: { readonly baseRef?: string | undefined; readonly maxBytes?: number | undefined },
  policy: HostPolicy,
  auditLog: AuditLog,
): McpToolSchemas['export_remote_patch']['output'] {
  const unrestricted = ctx.unrestricted === true;
  if (!unrestricted && !ctx.workspace.allowArtifactRead) {
    auditLog.append({
      sessionId: ctx.sessionId,
      event: 'artifact.export_patch',
      decision: 'deny',
      details: { reason: 'workspace_artifact_read_disabled' },
    });
    throw new Error(
      `Patch export is disabled for workspace "${ctx.workspace.id}" (allowArtifactRead=false).`,
    );
  }

  const hardCeiling = minPositive(policy.maxPatchBytes, ctx.leaseMaxArtifactBytes);
  let maxBytes: number;
  if (params.maxBytes !== undefined) {
    if (params.maxBytes <= 0) {
      maxBytes = hardCeiling;
    } else {
      maxBytes = hardCeiling > 0 ? Math.min(params.maxBytes, hardCeiling) : params.maxBytes;
    }
  } else {
    maxBytes = hardCeiling;
  }

  const result = exportWorktreePatch({
    workingDir: ctx.workingDir,
    baseRef: params.baseRef,
    maxBytes,
  });

  if (!unrestricted && result.changedFiles.length > 0) {
    const denyCheck = evaluatePermissionRequest(
      'turbo',
      { toolName: 'artifact/exportPatch', affectedPaths: result.changedFiles },
      { ...policy, unrestrictedTurbo: false },
      ctx.workingDir,
    );
    if (denyCheck.action === 'deny') {
      auditLog.append({
        sessionId: ctx.sessionId,
        event: 'artifact.export_patch',
        decision: 'deny',
        details: {
          reason: denyCheck.reason,
          matchedRule: denyCheck.matchedRule,
          changedFileCount: result.changedFiles.length,
        },
      });
      throw new Error(
        `Refused patch export: changed file matches hard-deny policy (${denyCheck.matchedRule ?? denyCheck.reason}).`,
      );
    }
  }

  auditLog.append({
    sessionId: ctx.sessionId,
    event: 'artifact.export_patch',
    decision: 'allow',
    details: {
      baseRef: params.baseRef ?? 'HEAD',
      bytes: result.bytes,
      truncated: result.truncated,
      changedFileCount: result.changedFiles.length,
    },
  });

  return result;
}

/**
 * Byte-ranged file read for a remote session.
 * - Standard modes (`bridged`, `sandbox_auto`, constrained `turbo`): strictly path-jailed inside `ctx.workingDir`,
 *   rejects `..`, escaping symlinks, forbidden system paths, and `hardDenyPathGlobs`, and respects `allowArtifactRead`.
 * - Unrestricted Turbo (`ctx.unrestricted === true`): permits arbitrary absolute or relative paths and `length === 0`
 *   (or `leaseMaxArtifactBytes === 0`) unlimited reads.
 */
export function fetchSessionArtifact(
  ctx: ArtifactSessionContext,
  params: {
    readonly relativePath: string;
    readonly offset?: number | undefined;
    readonly length?: number | undefined;
  },
  policy: HostPolicy,
  auditLog: AuditLog,
): McpToolSchemas['fetch_remote_artifact']['output'] {
  const unrestricted = ctx.unrestricted === true;

  let targetPath: string;
  if (unrestricted) {
    if (
      typeof params.relativePath !== 'string' ||
      !params.relativePath.trim() ||
      params.relativePath.includes('\0')
    ) {
      throw new Error('Invalid artifact path.');
    }
    const trimmed = params.relativePath.trim();
    targetPath = isAbsolute(trimmed) ? resolve(trimmed) : resolve(ctx.workingDir, trimmed);
    if (!existsSync(targetPath)) {
      throw new Error(`Artifact path not found: ${trimmed}`);
    }
  } else {
    if (!ctx.workspace.allowArtifactRead) {
      auditLog.append({
        sessionId: ctx.sessionId,
        event: 'artifact.fetch',
        decision: 'deny',
        details: { relativePath: params.relativePath, reason: 'workspace_artifact_read_disabled' },
      });
      throw new Error(
        `Artifact read is disabled for workspace "${ctx.workspace.id}" (allowArtifactRead=false).`,
      );
    }

    targetPath = resolveJailedPath(ctx.workingDir, params.relativePath, {
      allowNonExistentLeaf: false,
    });

    // Enforce hardDenyPathGlobs against resolved target (force constrained evaluation for non-unrestricted sessions)
    const denyCheck = evaluatePermissionRequest(
      'turbo',
      { toolName: 'artifact/fetch', affectedPaths: [targetPath] },
      { ...policy, unrestrictedTurbo: false },
      ctx.workingDir,
    );
    if (denyCheck.action === 'deny') {
      auditLog.append({
        sessionId: ctx.sessionId,
        event: 'artifact.fetch',
        decision: 'deny',
        details: {
          relativePath: params.relativePath,
          reason: denyCheck.reason,
          matchedRule: denyCheck.matchedRule,
        },
      });
      throw new Error(
        `Refused artifact fetch: path matches hard-deny policy (${denyCheck.matchedRule ?? denyCheck.reason}).`,
      );
    }
  }

  const st = statSync(targetPath);
  if (!st.isFile()) {
    throw new Error(`Artifact path is not a regular file: ${params.relativePath}`);
  }

  const totalBytes = st.size;
  const offset = params.offset ?? 0;
  if (!Number.isInteger(offset) || offset < 0) {
    throw new Error(`Invalid byte offset: ${String(offset)}`);
  }

  const SAFE_NON_UNRESTRICTED_MAX_READ_BYTES = 16 * 1024 * 1024;
  const unlimitedRead =
    unrestricted && ctx.leaseMaxArtifactBytes <= 0 && (params.length === undefined || params.length === 0);

  let chunkLen: number;
  if (params.length !== undefined) {
    if (!Number.isInteger(params.length) || params.length < 0) {
      throw new Error(`Invalid byte length: ${String(params.length)}`);
    }
    if (params.length === 0) {
      const zeroCap = unrestricted ? Number.MAX_SAFE_INTEGER : SAFE_NON_UNRESTRICTED_MAX_READ_BYTES;
      const cap =
        ctx.leaseMaxArtifactBytes <= 0
          ? zeroCap
          : Math.min(zeroCap, ctx.leaseMaxArtifactBytes);
      chunkLen = cap;
    } else if (unlimitedRead || (unrestricted && ctx.leaseMaxArtifactBytes <= 0)) {
      chunkLen = params.length;
    } else {
      const maxChunk =
        ctx.leaseMaxArtifactBytes <= 0
          ? DEFAULT_MAX_ARTIFACT_CHUNK_BYTES
          : Math.min(DEFAULT_MAX_ARTIFACT_CHUNK_BYTES, ctx.leaseMaxArtifactBytes);
      chunkLen = Math.min(params.length, maxChunk);
    }
  } else if (unlimitedRead) {
    chunkLen = Number.MAX_SAFE_INTEGER;
  } else {
    chunkLen =
      ctx.leaseMaxArtifactBytes <= 0
        ? DEFAULT_MAX_ARTIFACT_CHUNK_BYTES
        : Math.min(DEFAULT_MAX_ARTIFACT_CHUNK_BYTES, ctx.leaseMaxArtifactBytes);
  }

  if (offset >= totalBytes) {
    auditLog.append({
      sessionId: ctx.sessionId,
      event: 'artifact.fetch',
      decision: 'allow',
      details: { relativePath: params.relativePath, offset, bytesRead: 0, totalBytes, eof: true },
    });
    return {
      content: '',
      encoding: 'utf8',
      offset,
      bytesRead: 0,
      totalBytes,
      eof: true,
    };
  }

  const toRead = Math.min(chunkLen, totalBytes - offset);
  const buf = Buffer.alloc(toRead);
  const fd = openSync(targetPath, 'r');
  let bytesRead = 0;
  try {
    bytesRead = readSync(fd, buf, 0, toRead, offset);
  } finally {
    closeSync(fd);
  }

  const slice = buf.subarray(0, bytesRead);
  const encoding: 'utf8' | 'base64' = isLikelyUtf8Text(slice) ? 'utf8' : 'base64';
  const content = slice.toString(encoding);
  const eof = offset + bytesRead >= totalBytes;

  auditLog.append({
    sessionId: ctx.sessionId,
    event: 'artifact.fetch',
    decision: 'allow',
    details: { relativePath: params.relativePath, offset, bytesRead, totalBytes, encoding, eof },
  });

  return {
    content,
    encoding,
    offset,
    bytesRead,
    totalBytes,
    eof,
  };
}

/**
 * Stages context files for a remote session.
 * - Standard modes (`bridged`, `sandbox_auto`, constrained `turbo`): writes strictly inside `<workingDir>/.ag-remote-staged/`,
 *   enforces `workspace.allowContextStage === true` and `minPositive(policy.maxStageBytes, lease.maxArtifactBytes)`.
 * - Unrestricted Turbo (`ctx.unrestricted === true`): allows staging arbitrary absolute or relative paths and `0` = unlimited size.
 */
export function stageSessionContext(
  ctx: ArtifactSessionContext,
  params: {
    readonly files: ReadonlyArray<{
      readonly relativePath: string;
      readonly content: string;
      readonly encoding?: 'utf8' | 'base64' | undefined;
    }>;
  },
  policy: HostPolicy,
  auditLog: AuditLog,
): McpToolSchemas['stage_remote_context']['output'] {
  const unrestricted = ctx.unrestricted === true;

  if (!unrestricted && !ctx.workspace.allowContextStage) {
    auditLog.append({
      sessionId: ctx.sessionId,
      event: 'artifact.stage',
      decision: 'deny',
      details: { reason: 'workspace_context_stage_disabled', fileCount: params.files.length },
    });
    throw new Error(
      `Context staging is disabled for workspace "${ctx.workspace.id}" (allowContextStage=false).`,
    );
  }

  if (!Array.isArray(params.files) || params.files.length === 0) {
    throw new Error('stageSessionContext requires at least one file.');
  }

  const stageLimit = minPositive(policy.maxStageBytes, ctx.leaseMaxArtifactBytes);

  let stageDir: string | undefined;
  let existingBytes = 0;
  if (!unrestricted) {
    // Resolve and create `<workingDir>/.ag-remote-staged/` inside the session jail
    stageDir = resolveJailedPath(ctx.workingDir, STAGED_CONTEXT_SUBDIR, {
      allowNonExistentLeaf: true,
    });
    if (!existsSync(stageDir)) {
      mkdirSync(stageDir, { recursive: true });
    }
    existingBytes = measureDirectoryBytes(stageDir);
  }

  // Pre-validate every file path and decoded payload size BEFORE writing anything
  const realPathFn = realpathSync.native ?? realpathSync;
  const workingDirBase = existsSync(resolve(ctx.workingDir))
    ? realPathFn(resolve(ctx.workingDir))
    : resolve(ctx.workingDir);
  const prepared: Array<{ targetPath: string; relStagedPath: string; data: Buffer }> = [];
  let batchBytes = 0;

  for (const file of params.files) {
    const encoding = file.encoding ?? 'utf8';
    const data =
      encoding === 'base64'
        ? Buffer.from(file.content, 'base64')
        : Buffer.from(file.content, 'utf8');
    batchBytes += data.length;

    if (stageLimit > 0 && (batchBytes > stageLimit || existingBytes + batchBytes > stageLimit)) {
      auditLog.append({
        sessionId: ctx.sessionId,
        event: 'artifact.stage',
        decision: 'deny',
        details: {
          reason: 'stage_size_limit_exceeded',
          existingBytes,
          batchBytes,
          stageLimit,
        },
      });
      throw new Error(
        `Staged context exceeds limit of ${stageLimit} bytes (existing=${existingBytes}, incoming=${batchBytes}).`,
      );
    }

    if (unrestricted) {
      if (
        typeof file.relativePath !== 'string' ||
        !file.relativePath.trim() ||
        file.relativePath.includes('\0')
      ) {
        throw new Error('Invalid stage file path.');
      }
      const trimmed = file.relativePath.trim();
      const targetPath = isAbsolute(trimmed) ? resolve(trimmed) : resolve(workingDirBase, trimmed);
      const relStagedPath = isAbsolute(trimmed)
        ? targetPath
        : relative(workingDirBase, targetPath).replace(/\\/g, '/');
      prepared.push({ targetPath, relStagedPath, data });
    } else {
      const targetPath = resolveJailedPath(stageDir!, file.relativePath, {
        allowNonExistentLeaf: true,
      });
      const relStagedPath = relative(workingDirBase, targetPath).replace(/\\/g, '/');
      prepared.push({ targetPath, relStagedPath, data });
    }
  }

  const stagedPaths: string[] = [];
  for (const item of prepared) {
    const parent = dirname(item.targetPath);
    if (!existsSync(parent)) {
      mkdirSync(parent, { recursive: true });
    }
    writeFileAtomic(item.targetPath, item.data, { ownerOnly: false });
    stagedPaths.push(item.relStagedPath);
  }

  auditLog.append({
    sessionId: ctx.sessionId,
    event: 'artifact.stage',
    decision: 'allow',
    details: { stagedPaths, totalBytes: batchBytes },
  });

  return {
    stagedPaths,
    totalBytes: batchBytes,
  };
}
