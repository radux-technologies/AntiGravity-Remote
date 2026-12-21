import { existsSync, lstatSync, readlinkSync, realpathSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, resolve, sep } from 'node:path';
import { canonicalJson, sha256Hex } from './crypto.js';
import { isNonLocalFileUri, normalizeLocalFileUri } from './paths.js';
import {
  DEFAULT_RATE_LIMIT_PER_HOUR,
  MAX_DELEGATION_HOST_REENTRIES,
  PERMISSION_MODE_RANK,
  type CapabilityLease,
  type DelegationHop,
  type HostPolicy,
  type PermissionMode,
  type TrustedPeerPolicy,
  type WorkspaceExport,
} from './types.js';

/**
 * Returns the smallest positive (`> 0`) cap among `values`, or `0` if all values are `<= 0` (unlimited).
 */
export function minPositive(...values: readonly number[]): number {
  let best = 0;
  for (const v of values) {
    if (Number.isFinite(v) && v > 0) {
      if (best === 0 || v < best) {
        best = v;
      }
    }
  }
  return best;
}

const RANK_TO_MODE: readonly [PermissionMode, PermissionMode, PermissionMode] = [
  'bridged',
  'sandbox_auto',
  'turbo',
];

export const DEFAULT_HARD_DENY_PATH_GLOBS: readonly string[] = [
  '**/.gemini/config/config.json',
  '**/antigravity-remote/keys/**',
  '**/antigravity-remote/keys/*',
  '**/antigravity-remote/certs/**',
  '**/antigravity-remote/certs/*',
  '**/antigravity-remote/host-policy.json',
  '**/antigravity-remote/hub-endpoint.json',
  '**/antigravity-remote/auth-session.json',
  '**/antigravity-remote/host-attestation.json',
  '**/antigravity-remote/leases.json',
  '**/antigravity-remote/daemon-config.json',
  '**/antigravity-remote/hub-config.json',
  '**/antigravity-remote/known-hosts.json',
  '**/antigravity-remote/revocations.json',
];

export const DEFAULT_HARD_DENY_COMMAND_REGEXES: readonly string[] = [
  '\\.gemini[/\\\\]config[/\\\\]config\\.json',
  'antigravity-remote[/\\\\](keys|certs)',
  'antigravity-remote[/\\\\](host-policy|hub-endpoint|auth-session|host-attestation|leases|daemon-config|hub-config|known-hosts|revocations)\\.json',
];

export const DEFAULT_SANDBOX_AUTO_ESCALATE_REGEXES: readonly string[] = [
  '\\bgit\\s+push\\b',
  '\\bgit\\s+reset\\s+--hard\\b',
  '\\bgit\\s+clean\\s+-[a-z]*f',
  '\\brm\\s+-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*\\s+(/|~|\\$HOME)',
  '\\b(curl|wget)\\b[^\\r\\n|]{0,512}\\|\\s*(sh|bash|zsh|pwsh|powershell)\\b',
  '\\b(iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\\b[^\\r\\n|]{0,512}\\|\\s*(iex|Invoke-Expression)\\b',
  '\\b(sudo|su|runas|icacls|chown|chmod\\s+[0-7]*7)\\b',
  '\\b(shutdown|reboot|Format-Volume)\\b',
  '\\bRemove-Item\\b(?=[^\\r\\n]{0,512}-Recurse)(?=[^\\r\\n]{0,512}-Force)',
];

export class TurboStepUpRequiredError extends Error {
  readonly code = 'TURBO_STEP_UP_REQUIRED' as const;
  readonly peerHostId: string;
  readonly hostId: string;

  constructor(peerHostId: string, hostId: string, message?: string) {
    super(
      message ??
        `TURBO_STEP_UP_REQUIRED: auto-enrolled peer "${peerHostId}" on host "${hostId}" requires explicit human SAS step-up before using "turbo" mode.`,
    );
    this.name = 'TurboStepUpRequiredError';
    this.peerHostId = peerHostId;
    this.hostId = hostId;
  }
}

export function isTurboStepUpRequiredError(err: unknown): err is TurboStepUpRequiredError {
  return (
    err instanceof TurboStepUpRequiredError ||
    (typeof err === 'object' &&
      err !== null &&
      (err as { code?: unknown }).code === 'TURBO_STEP_UP_REQUIRED')
  );
}

export function isPeerAutoEnrolledWithoutTurboStepUp(
  peer: TrustedPeerPolicy | undefined,
): boolean {
  if (!peer) return false;
  const isAutoEnrolled =
    peer.enrolledVia === 'google_oidc_auto' || peer.enrolledVia === 'overlay_whois_auto';
  return isAutoEnrolled && !peer.turboPromotedAt;
}

export interface ComputeEffectiveModeInput {
  readonly callerMode: PermissionMode;
  readonly requestedMode?: PermissionMode | undefined;
  readonly lease: CapabilityLease;
  readonly hostPolicy: HostPolicy;
  readonly workspacePolicy?: WorkspaceExport | undefined;
  readonly trustedPeer?: TrustedPeerPolicy | undefined;
  readonly delegationDepth?: number | undefined;
  readonly delegationChain?: readonly DelegationHop[] | undefined;
  readonly maxHostReentries?: number | undefined;
}

export interface ComputeEffectiveModeResult {
  readonly effectiveMode: PermissionMode;
  readonly notInherited: string[];
}

/**
 * Enforces the 5-way Sovereign Permission clamping invariant:
 *   effectiveMode = min(callerMode, lease.maxMode, hostPolicy.maxAllowedMode, workspacePolicy.maxAllowedMode, trustedPeer.maxAllowedMode)
 * Plus strict anti-escalation & turbo step-up rules:
 *   - A non-turbo caller HARD-ERRORS if explicitly requesting `turbo`.
 *   - An auto-enrolled peer (`google_oidc_auto` / `overlay_whois_auto`) without explicit
 *     per-device SAS promotion (`turboPromotedAt`) throws `TurboStepUpRequiredError` when
 *     explicitly requesting `turbo` and clamps to `<= sandbox_auto` when inheriting.
 *   - Requesting `turbo` HARD-ERRORS unless hostPolicy.allowTurbo, workspacePolicy.allowTurbo (when workspace scoped),
 *     trustedPeer.maxAllowedMode === 'turbo' (when peer provided), AND lease.humanAuthorized are ALL true.
 *   - Delegation depth HARD-ERRORS above `minPositive(lease.maxDepth, hostPolicy.maxDepth)` when positive (`0` = unlimited).
 */
export function computeEffectiveMode(input: ComputeEffectiveModeInput): ComputeEffectiveModeResult {
  const { callerMode, requestedMode, lease, hostPolicy, workspacePolicy, trustedPeer } = input;
  const effectiveMaxDepth = minPositive(lease.maxDepth, hostPolicy.maxDepth);
  if (input.delegationDepth !== undefined) {
    if (!Number.isInteger(input.delegationDepth) || input.delegationDepth < 0) {
      throw new Error(`Invalid delegationDepth: ${String(input.delegationDepth)}`);
    }
    if (effectiveMaxDepth > 0 && input.delegationDepth > effectiveMaxDepth) {
      throw new Error(
        `Delegation depth ${input.delegationDepth} exceeds hard ceiling ${effectiveMaxDepth}.`,
      );
    }
  }

  // Multi-hop cycle / re-entry protection & ancestor mode ceiling
  let chainModeCeiling: PermissionMode | undefined;
  if (input.delegationChain && input.delegationChain.length > 0) {
    const reentryLimit =
      input.maxHostReentries !== undefined
        ? input.maxHostReentries
        : MAX_DELEGATION_HOST_REENTRIES;
    const countsByHost = new Map<string, number>();
    let minRank: 0 | 1 | 2 = 2;
    for (const hop of input.delegationChain) {
      countsByHost.set(hop.hostId, (countsByHost.get(hop.hostId) ?? 0) + 1);
      const hopRank = PERMISSION_MODE_RANK[hop.effectiveMode];
      if (hopRank === undefined) {
        throw new Error(
          `Invalid delegation hop effectiveMode: "${String(hop.effectiveMode)}".`,
        );
      }
      if (hopRank < minRank) minRank = hopRank;
    }
    chainModeCeiling = RANK_TO_MODE[minRank];

    if (reentryLimit > 0) {
      const targetNextCount = (countsByHost.get(hostPolicy.hostId) ?? 0) + 1;
      if (targetNextCount > reentryLimit) {
        throw new Error(
          `Delegation cycle detected: host "${hostPolicy.hostId}" would appear ${targetNextCount} times (max re-entries: ${reentryLimit}).`,
        );
      }
      for (const [hopHostId, count] of countsByHost.entries()) {
        if (count > reentryLimit) {
          throw new Error(
            `Delegation cycle detected: host "${hopHostId}" appears ${count} times in chain (max re-entries: ${reentryLimit}).`,
          );
        }
      }
    }
  }

  const peerNeedsTurboStepUp = isPeerAutoEnrolledWithoutTurboStepUp(trustedPeer);

  const turboOptInsMissing: string[] = [];
  if (!hostPolicy.allowTurbo) turboOptInsMissing.push('hostPolicy.allowTurbo');
  if (workspacePolicy && !workspacePolicy.allowTurbo) {
    turboOptInsMissing.push(`workspacePolicy(${workspacePolicy.id}).allowTurbo`);
  }
  if (!lease.humanAuthorized) turboOptInsMissing.push('lease.humanAuthorized');

  // Explicit anti-escalation checks when caller asks for turbo
  if (requestedMode === 'turbo') {
    if (callerMode !== 'turbo') {
      throw new Error(
        `Anti-escalation violation: caller in "${callerMode}" mode cannot escalate a remote session to "turbo".`,
      );
    }
    if (chainModeCeiling && chainModeCeiling !== 'turbo') {
      throw new Error(
        `Anti-escalation violation: delegation chain ceiling is "${chainModeCeiling}" and cannot escalate to "turbo".`,
      );
    }
    if (peerNeedsTurboStepUp && trustedPeer) {
      throw new TurboStepUpRequiredError(trustedPeer.peerHostId, hostPolicy.hostId);
    }
    if (trustedPeer && trustedPeer.maxAllowedMode !== 'turbo') {
      throw new Error(
        `Turbo mode denied: trusted peer "${trustedPeer.peerHostId}" maxAllowedMode is "${trustedPeer.maxAllowedMode}".`,
      );
    }
    if (turboOptInsMissing.length > 0) {
      throw new Error(
        `Turbo mode denied: missing mandatory opt-in(s): ${turboOptInsMissing.join(', ')}.`,
      );
    }
  }

  // Also prevent requesting above callerMode in general (callerMode is a strict ceiling)
  const desiredMode: PermissionMode = requestedMode ?? callerMode;
  const notInherited: string[] = [];

  let rank: 0 | 1 | 2 = PERMISSION_MODE_RANK[desiredMode];

  const applyCeiling = (ceiling: PermissionMode, sourceLabel: string) => {
    const cRank = PERMISSION_MODE_RANK[ceiling];
    if (rank > cRank) {
      notInherited.push(
        `mode clamped from "${RANK_TO_MODE[rank]}" to "${ceiling}" by ${sourceLabel}`,
      );
      rank = cRank;
    }
  };

  applyCeiling(callerMode, 'callerMode');
  if (chainModeCeiling) {
    applyCeiling(chainModeCeiling, 'delegationChain');
  }
  applyCeiling(lease.maxMode, 'lease.maxMode');
  applyCeiling(hostPolicy.maxAllowedMode, 'hostPolicy.maxAllowedMode');
  if (workspacePolicy) {
    applyCeiling(workspacePolicy.maxAllowedMode, `workspacePolicy(${workspacePolicy.id}).maxAllowedMode`);
  }
  if (trustedPeer) {
    applyCeiling(
      trustedPeer.maxAllowedMode,
      `trustedPeer(${trustedPeer.peerHostId}).maxAllowedMode`,
    );
  }

  // Structural turbo step-up ceiling for unpromoted auto-enrolled peers (even when implicitly inherited)
  if (peerNeedsTurboStepUp && trustedPeer && desiredMode === 'turbo') {
    if (rank === PERMISSION_MODE_RANK.turbo) {
      rank = PERMISSION_MODE_RANK.sandbox_auto;
    }
    notInherited.push(
      `turbo not inherited (TURBO_STEP_UP_REQUIRED for auto-enrolled peer "${trustedPeer.peerHostId}"); clamped to "${RANK_TO_MODE[rank]}"`,
    );
  }

  // Even when implicitly inherited (requestedMode omitted), turbo requires ALL opt-ins
  if (rank === PERMISSION_MODE_RANK.turbo && turboOptInsMissing.length > 0) {
    rank = PERMISSION_MODE_RANK.sandbox_auto;
    notInherited.push(
      `turbo not inherited (missing ${turboOptInsMissing.join(', ')}); clamped to "sandbox_auto"`,
    );
    // Re-apply all 5 ceilings in case host/lease/workspace/peer is bridged
    applyCeiling(callerMode, 'callerMode');
    applyCeiling(lease.maxMode, 'lease.maxMode');
    applyCeiling(hostPolicy.maxAllowedMode, 'hostPolicy.maxAllowedMode');
    if (workspacePolicy) {
      applyCeiling(workspacePolicy.maxAllowedMode, `workspacePolicy(${workspacePolicy.id}).maxAllowedMode`);
    }
    if (trustedPeer) {
      applyCeiling(
        trustedPeer.maxAllowedMode,
        `trustedPeer(${trustedPeer.peerHostId}).maxAllowedMode`,
      );
    }
  }

  return {
    effectiveMode: RANK_TO_MODE[rank],
    notInherited,
  };
}

// ---------------------------------------------------------------------------
// Permission Request Evaluation (Enforced Inside HostDaemon For All 3 Modes)
// ---------------------------------------------------------------------------

export interface PermissionEvaluationInput {
  readonly kind?: 'tool_permission' | 'elicitation' | undefined;
  readonly toolName: string;
  readonly commandLine?: string | undefined;
  readonly affectedPaths?: readonly string[] | undefined;
}

export interface PermissionEvaluationResult {
  readonly action: 'allow' | 'deny' | 'ask_human';
  readonly reason:
    | 'hard_deny_rule'
    | 'bridged_mode'
    | 'sandbox_auto_in_jail'
    | 'sandbox_auto_escalation'
    | 'host_ask_rule'
    | 'elicitation'
    | 'turbo_authorized_audited'
    | 'turbo_unrestricted';
  readonly matchedRule?: string | undefined;
}

const GLOB_REGEX_CACHE = new Map<string, RegExp>();

function globToRegex(glob: string): RegExp {
  const cached = GLOB_REGEX_CACHE.get(glob);
  if (cached) return cached;
  const norm = glob.replace(/\\/g, '/').replace(/(?:\*\*\/){2,}/g, '**/');
  let out = '^';
  for (let i = 0; i < norm.length; i += 1) {
    const ch = norm[i]!;
    if (ch === '*') {
      if (norm[i + 1] === '*') {
        if (norm[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += '$';
  const compiled = new RegExp(out, process.platform === 'win32' || process.platform === 'darwin' ? 'i' : '');
  if (GLOB_REGEX_CACHE.size >= 512) {
    const oldest = GLOB_REGEX_CACHE.keys().next().value;
    if (oldest !== undefined) GLOB_REGEX_CACHE.delete(oldest);
  }
  GLOB_REGEX_CACHE.set(glob, compiled);
  return compiled;
}

function matchesAnyGlob(candidatePath: string, globs: readonly string[]): string | null {
  const norm = candidatePath.replace(/\\/g, '/');
  for (const g of globs) {
    if (globToRegex(g).test(norm)) {
      return g;
    }
  }
  return null;
}

function matchesAnyRegex(text: string, patterns: readonly string[]): string | null {
  for (const pat of patterns) {
    try {
      const re = new RegExp(pat, 'i');
      if (re.test(text)) return pat;
    } catch {
      // Fail-closed on malformed deny/escalate regex
      return `invalid_regex:${pat}`;
    }
  }
  return null;
}

function stripNtfsAdsPath(p: string): string {
  if (process.platform !== 'win32') return p;
  return p.replace(
    /^([a-zA-Z]:|[\\/]{2}[^/\\]+[\\/][^/\\]+)?(.*)$/,
    (_, prefix = '', rest: string) => prefix + rest.replace(/:[^/\\]*/g, ''),
  );
}

function normalizeCmp(p: string): string {
  const abs = stripNtfsAdsPath(resolve(p));
  return process.platform === 'win32' || process.platform === 'darwin' ? abs.toLowerCase() : abs;
}

function safeRealOrResolved(p: string, depth = 0): string {
  const abs = stripNtfsAdsPath(resolve(p));
  if (depth > 16) return abs;
  const realPathFn = realpathSync.native ?? realpathSync;
  if (existsSync(abs)) {
    try {
      return realPathFn(abs);
    } catch {
      return abs;
    }
  }
  try {
    const lst = lstatSync(abs);
    if (lst.isSymbolicLink()) {
      const linkTarget = readlinkSync(abs);
      const resolvedTarget = isAbsolute(linkTarget)
        ? linkTarget
        : resolve(dirname(abs), linkTarget);
      return safeRealOrResolved(resolvedTarget, depth + 1);
    }
  } catch {
    // abs does not exist as a symlink
  }
  // Walk upward to the deepest existing ancestor (or dangling symlink) so multi-level
  // non-existent leaf paths under an escaping symlink/junction are resolved accurately.
  const tail: string[] = [basename(abs)];
  let probe = dirname(abs);
  while (!existsSync(probe)) {
    try {
      const lst = lstatSync(probe);
      if (lst.isSymbolicLink()) {
        const linkTarget = readlinkSync(probe);
        const resolvedTarget = isAbsolute(linkTarget)
          ? linkTarget
          : resolve(dirname(probe), linkTarget);
        return safeRealOrResolved(join(resolvedTarget, ...tail), depth + 1);
      }
    } catch {
      // probe does not exist at all; keep walking up
    }
    const parent = dirname(probe);
    if (parent === probe) {
      return abs;
    }
    tail.unshift(basename(probe));
    probe = parent;
  }
  try {
    return join(realPathFn(probe), ...tail);
  } catch {
    return abs;
  }
}

export function isPathContainedInRoot(candidatePath: string, rootDir: string): boolean {
  if (!candidatePath || candidatePath.includes('\0')) return false;
  if (isNonLocalFileUri(candidatePath)) return false;
  let effectiveCandidate = candidatePath;
  if (/^file:\/\//i.test(candidatePath.trim())) {
    const localPath = normalizeLocalFileUri(candidatePath);
    if (localPath === null) return false;
    effectiveCandidate = localPath;
  }
  const resolvedCandidate = isAbsolute(effectiveCandidate)
    ? resolve(effectiveCandidate)
    : resolve(rootDir, effectiveCandidate);
  const candReal = normalizeCmp(safeRealOrResolved(resolvedCandidate));
  const rootReal = normalizeCmp(safeRealOrResolved(rootDir));
  if (candReal === rootReal) return true;
  const prefix = rootReal.endsWith(sep) ? rootReal : `${rootReal}${sep}`;
  return candReal.startsWith(prefix);
}

/**
 * Evaluates a single intercepted ACP permission or elicitation request.
 * Invariant:
 * - When `effectiveMode === 'turbo' && hostPolicy.unrestrictedTurbo === true`: returns `{ action: 'allow', reason: 'turbo_unrestricted' }`
 *   immediately (bypassing `hardDeny*` and workspace jail checks).
 * - Across `bridged`, `sandbox_auto`, and constrained `turbo` (`unrestrictedTurbo !== true`):
 *   `hardDenyPathGlobs`, `hardDenyCommandRegexes`, symlink escape checks, and workspace jail checks ALWAYS execute!
 */
export function evaluatePermissionRequest(
  effectiveMode: PermissionMode,
  req: PermissionEvaluationInput,
  hostPolicy: HostPolicy,
  sessionWorkspaceRoot?: string | undefined,
): PermissionEvaluationResult {
  if (req.kind === 'elicitation') {
    return { action: 'ask_human', reason: 'elicitation', matchedRule: 'elicitation' };
  }

  if (effectiveMode === 'turbo' && hostPolicy.unrestrictedTurbo === true) {
    return { action: 'allow', reason: 'turbo_unrestricted' };
  }

  const allDenyGlobs = [...DEFAULT_HARD_DENY_PATH_GLOBS, ...hostPolicy.hardDenyPathGlobs];
  const allDenyCmds = [...DEFAULT_HARD_DENY_COMMAND_REGEXES, ...hostPolicy.hardDenyCommandRegexes];

  if (req.affectedPaths) {
    for (const rawPath of req.affectedPaths) {
      if (rawPath.includes('\0')) {
        return { action: 'deny', reason: 'hard_deny_rule', matchedRule: 'null_byte_path' };
      }
      if (isNonLocalFileUri(rawPath)) {
        return { action: 'deny', reason: 'hard_deny_rule', matchedRule: 'non_local_file_uri' };
      }
      let candidateForCheck = rawPath;
      if (/^file:\/\//i.test(rawPath.trim())) {
        const localPath = normalizeLocalFileUri(rawPath);
        if (localPath === null) {
          return { action: 'deny', reason: 'hard_deny_rule', matchedRule: 'invalid_file_uri' };
        }
        candidateForCheck = localPath;
      }
      const absPath =
        sessionWorkspaceRoot && !isAbsolute(candidateForCheck)
          ? resolve(sessionWorkspaceRoot, candidateForCheck)
          : resolve(candidateForCheck);
      const absStripped = stripNtfsAdsPath(absPath);
      const realPath = safeRealOrResolved(absPath);
      const hit = matchesAnyGlob(absStripped, allDenyGlobs) ?? matchesAnyGlob(realPath, allDenyGlobs);
      if (hit) {
        return { action: 'deny', reason: 'hard_deny_rule', matchedRule: hit };
      }
    }
  }

  if (req.commandLine) {
    const cmdHit = matchesAnyRegex(req.commandLine, allDenyCmds);
    if (cmdHit) {
      return { action: 'deny', reason: 'hard_deny_rule', matchedRule: cmdHit };
    }
  }

  if (effectiveMode === 'bridged') {
    return { action: 'ask_human', reason: 'bridged_mode' };
  }

  if (effectiveMode === 'sandbox_auto') {
    if (req.commandLine && hostPolicy.hostAskCommandRegexes?.length) {
      const askHit = matchesAnyRegex(req.commandLine, hostPolicy.hostAskCommandRegexes);
      if (askHit) {
        return { action: 'ask_human', reason: 'host_ask_rule', matchedRule: askHit };
      }
    }

    if (req.commandLine) {
      const escalatePatterns = [
        ...DEFAULT_SANDBOX_AUTO_ESCALATE_REGEXES,
        ...hostPolicy.sandboxAutoEscalateRegexes,
      ];
      const escHit = matchesAnyRegex(req.commandLine, escalatePatterns);
      if (escHit) {
        return { action: 'ask_human', reason: 'sandbox_auto_escalation', matchedRule: escHit };
      }
    }

    if (req.affectedPaths && req.affectedPaths.length > 0) {
      if (!sessionWorkspaceRoot) {
        return {
          action: 'ask_human',
          reason: 'sandbox_auto_escalation',
          matchedRule: 'no_session_workspace_root',
        };
      }
      for (const p of req.affectedPaths) {
        if (!isPathContainedInRoot(p, sessionWorkspaceRoot)) {
          return {
            action: 'ask_human',
            reason: 'sandbox_auto_escalation',
            matchedRule: 'outside_workspace_root',
          };
        }
      }
    }

    return { action: 'allow', reason: 'sandbox_auto_in_jail' };
  }

  // effectiveMode === 'turbo' (hard-deny already passed above; caller MUST still audit-log)
  return { action: 'allow', reason: 'turbo_authorized_audited' };
}

// ---------------------------------------------------------------------------
// Sliding-Window Rate Limiter & [source, requestId] Idempotency Cache
// ---------------------------------------------------------------------------

export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly resetAtMs: number;
}

export class SlidingWindowRateLimiter {
  readonly #maxPerWindow: number;
  readonly #windowMs: number;
  readonly #buckets = new Map<string, number[]>();

  constructor(maxPerWindow = DEFAULT_RATE_LIMIT_PER_HOUR, windowMs = 60 * 60 * 1000) {
    if (!Number.isInteger(maxPerWindow)) {
      throw new Error('maxPerWindow must be an integer (<= 0 for unlimited).');
    }
    if (!Number.isInteger(windowMs) || windowMs < 1000) {
      throw new Error('windowMs must be >= 1000 ms.');
    }
    this.#maxPerWindow = maxPerWindow;
    this.#windowMs = windowMs;
  }

  allow(key: string, nowMs: number = Date.now()): RateLimitDecision {
    return this.checkAndRecord(key, nowMs);
  }

  checkAndRecord(key: string, nowMs: number = Date.now()): RateLimitDecision {
    if (this.#maxPerWindow <= 0) {
      return {
        allowed: true,
        remaining: Number.MAX_SAFE_INTEGER,
        resetAtMs: nowMs + this.#windowMs,
      };
    }

    const cutoff = nowMs - this.#windowMs;
    const prev = this.#buckets.get(key) ?? [];
    const active = prev.filter((ts) => ts > cutoff);

    if (active.length >= this.#maxPerWindow) {
      this.#buckets.set(key, active);
      const oldest = active[0] ?? nowMs;
      return {
        allowed: false,
        remaining: 0,
        resetAtMs: oldest + this.#windowMs,
      };
    }

    active.push(nowMs);
    this.#buckets.set(key, active);
    const oldest = active[0] ?? nowMs;
    return {
      allowed: true,
      remaining: Math.max(0, this.#maxPerWindow - active.length),
      resetAtMs: oldest + this.#windowMs,
    };
  }
}

export type IdempotencyCheckResult<TResult = unknown> =
  | { readonly status: 'new'; readonly payloadHash: string }
  | { readonly status: 'replay'; readonly payloadHash: string; readonly cachedResult: TResult }
  | { readonly status: 'conflict'; readonly reason: string };

interface IdempotencyEntry<TResult> {
  readonly payloadHash: string;
  readonly expiresAtMs: number;
  result: TResult;
}

export class IdempotencyCache<TResult = unknown> {
  readonly #ttlMs: number;
  readonly #maxEntries: number;
  readonly #entries = new Map<string, IdempotencyEntry<TResult>>();

  constructor(ttlMs = 60 * 60 * 1000, maxEntries = 2048) {
    this.#ttlMs = ttlMs;
    this.#maxEntries = maxEntries;
  }

  #key(source: string, requestId: string): string {
    return `${source}\0${requestId}`;
  }

  #prune(nowMs: number): void {
    for (const [k, entry] of this.#entries.entries()) {
      if (entry.expiresAtMs <= nowMs) {
        this.#entries.delete(k);
      }
    }
    while (this.#entries.size > this.#maxEntries) {
      const oldestKey = this.#entries.keys().next().value;
      if (oldestKey === undefined) break;
      this.#entries.delete(oldestKey);
    }
  }

  check(
    source: string,
    requestId: string,
    payload: unknown,
    nowMs: number = Date.now(),
  ): IdempotencyCheckResult<TResult> {
    this.#prune(nowMs);
    const payloadHash = sha256Hex(canonicalJson(payload));
    const existing = this.#entries.get(this.#key(source, requestId));
    if (!existing) {
      return { status: 'new', payloadHash };
    }
    if (existing.payloadHash !== payloadHash) {
      return {
        status: 'conflict',
        reason: `Idempotency conflict for requestId "${requestId}": payload differs from original request.`,
      };
    }
    return {
      status: 'replay',
      payloadHash,
      cachedResult: existing.result,
    };
  }

  store(
    source: string,
    requestId: string,
    payload: unknown,
    result: TResult,
    nowMs: number = Date.now(),
  ): void {
    this.#prune(nowMs);
    const payloadHash = sha256Hex(canonicalJson(payload));
    this.#entries.set(this.#key(source, requestId), {
      payloadHash,
      expiresAtMs: nowMs + this.#ttlMs,
      result,
    });
  }
}
