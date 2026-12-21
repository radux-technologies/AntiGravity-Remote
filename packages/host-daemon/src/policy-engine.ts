import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import {
  isGitRepository,
  validateEphemeralSwarmBranchName,
  validateGitRemoteName,
  type DriverPermissionPrompt,
} from '@ag-remote/drivers';
import {
  AGENT_CONTROL_POLICY_RANK,
  canonicalJson,
  computeEffectiveMode,
  normalizeAgentControlPolicy,
  DEFAULT_ALLOWED_DRIVERS,
  DEFAULT_HARD_DENY_COMMAND_REGEXES,
  DEFAULT_HARD_DENY_PATH_GLOBS,
  DEFAULT_HOST_DRIVER,
  DEFAULT_MAX_PATCH_BYTES,
  DEFAULT_MAX_STAGE_BYTES,
  DEFAULT_MCP_SNAPSHOT_BYTES,
  DEFAULT_RATE_LIMIT_PER_HOUR,
  DEFAULT_SANDBOX_AUTO_ESCALATE_REGEXES,
  deriveHostId,
  evaluatePermissionRequest,
  GoogleOidcBrokerAttestationSchema,
  HostEnrollmentPolicySchema,
  HostPolicyPatchSchema,
  HostPolicySchema,
  IdempotencyCache,
  isForbiddenSystemPath,
  matchIdentityAgainstEnrollment,
  MAX_DELEGATION_DEPTH,
  minPositive,
  normalizeIssuer,
  OverlayWhoisAttestationSchema,
  PERMISSION_MODE_RANK,
  SlidingWindowRateLimiter,
  SwarmSessionContextSchema,
  TrustedPeerPolicySchema,
  verifyApprovalDecision,
  verifyCapabilityLease,
  verifyGoogleOidcBrokerAttestation,
  writeFileAtomic,
  type ApprovalDecision,
  type CapabilityLease,
  type DelegationHop,
  type DriverKind,
  type HostPolicy,
  type HostPolicyPatch,
  type IdempotencyCheckResult,
  type IdentityAttestation,
  type IsolationMode,
  type PermissionEvaluationResult,
  type PermissionMode,
  type SwarmSessionContext,
  type TrustedPeerPolicy,
  type WorkspaceExport,
} from '@ag-remote/protocol';
import type { AuditLog } from './audit-log.js';

export interface RevocationChecker {
  isPeerRevoked(peerHostId: string): boolean;
  isLeaseRevoked?(leaseId: string): boolean;
  isOverlayNodeRevoked?(overlayNodeStableId: string): boolean;
}

export const HUMAN_APPROVAL_ACTORS = new Set<string>([
  'human_mcp_app',
  'human_sidecar',
  'human_cli',
]);

export const LOCAL_ONLY_ESCALATION = 'LOCAL_ONLY_ESCALATION' as const;

export class RemoteAdminForbiddenError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(message: string, code: string, statusCode = 403) {
    super(message);
    this.name = 'RemoteAdminForbiddenError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class LocalOnlyEscalationError extends RemoteAdminForbiddenError {
  constructor(message: string) {
    super(message, LOCAL_ONLY_ESCALATION, 403);
    this.name = 'LocalOnlyEscalationError';
  }
}

export function isLocalOnlyEscalationError(err: unknown): err is LocalOnlyEscalationError {
  if (err instanceof LocalOnlyEscalationError) return true;
  if (!err || typeof err !== 'object') return false;
  return (err as { code?: unknown }).code === LOCAL_ONLY_ESCALATION;
}

function normalizeIssuerForOwnership(iss: string | undefined): string {
  if (typeof iss !== 'string') return '';
  const trimmed = iss.trim().replace(/\/+$/, '');
  return normalizeIssuer(trimmed).toLowerCase();
}

export function isSameOwnerPrincipal(
  a: { readonly iss?: string | undefined; readonly sub?: string | undefined } | undefined,
  b: { readonly iss?: string | undefined; readonly sub?: string | undefined } | undefined,
): boolean {
  const issA = normalizeIssuerForOwnership(a?.iss);
  const issB = normalizeIssuerForOwnership(b?.iss);
  const subA = typeof a?.sub === 'string' ? a.sub.trim() : '';
  const subB = typeof b?.sub === 'string' ? b.sub.trim() : '';
  return Boolean(issA && issB && subA && subB && issA === issB && subA === subB);
}

/**
 * Returns `true` ONLY when `peer` is non-revoked and satisfies one of:
 * 1. Explicit `sameOwner: true` (and not `sameOwner: false`).
 * 2. Both `peer` and `policy.enrollment.ownerIdentity` carry `(iss, sub)` matching
 *    via `isSameOwnerPrincipal` (never falls back to email when `sub` differs!).
 * 3. `iss`/`sub` is absent on at least one side, `peer.identityProvider` is an attested
 *    provider (`'google-oidc-broker'` or `'overlay-whois'`), and `peer.identityEmail`
 *    matches `policy.enrollment.ownerIdentity.email` case-insensitively.
 *
 * Un-attested manually paired peers without explicit `sameOwner: true` return `false`.
 */
export function isSameOwnerPeer(peer: TrustedPeerPolicy, policy: HostPolicy): boolean {
  if (peer.revoked === true) return false;
  if (peer.sameOwner === true) return true;
  if (peer.sameOwner === false) return false;
  const owner = policy.enrollment?.ownerIdentity;
  if (!owner) return false;
  const peerIss = normalizeIssuerForOwnership(peer.identityIss);
  const ownerIss = normalizeIssuerForOwnership(owner.iss);
  const peerSub = peer.identitySub?.trim() ?? '';
  const ownerSub = owner.sub?.trim() ?? '';
  if (peerSub && ownerSub && peerSub !== ownerSub) return false;
  if (peerIss && ownerIss && peerIss !== ownerIss) return false;
  if (peerIss && ownerIss && peerSub && ownerSub) {
    return true;
  }
  const attestedProvider =
    peer.identityProvider === 'google-oidc-broker' || peer.identityProvider === 'overlay-whois';
  const peerEmail = peer.identityEmail?.trim().toLowerCase();
  const ownerEmail = owner.email?.trim().toLowerCase();
  if (attestedProvider && peerEmail && ownerEmail && peerEmail === ownerEmail) {
    return true;
  }
  return false;
}

export interface BackfillTrustedPeerOwnershipOptions {
  readonly policy: HostPolicy;
  readonly peerHostId: string;
  readonly sameOwner?: boolean | undefined;
  readonly identityIss?: string | undefined;
  readonly identitySub?: string | undefined;
  readonly identityEmail?: string | undefined;
  readonly identityHd?: string | undefined;
  readonly identityProvider?: TrustedPeerPolicy['identityProvider'] | undefined;
  readonly policyPath?: string | undefined;
}

/**
 * Backfills explicit ownership metadata (`sameOwner`, `identityIss`, `identitySub`,
 * `identityEmail`, `identityHd`, `identityProvider`) onto an existing `trustedPeers` entry,
 * validating through `TrustedPeerPolicySchema` and persisting atomically when `policyPath`
 * is supplied. Never mutates `publicKeyPem` or elevates `maxAllowedMode`.
 */
export function backfillTrustedPeerOwnership(opts: BackfillTrustedPeerOwnershipOptions): {
  readonly policy: HostPolicy;
  readonly peer: TrustedPeerPolicy;
  readonly updated: boolean;
} {
  const idx = opts.policy.trustedPeers.findIndex((p) => p.peerHostId === opts.peerHostId);
  if (idx < 0) {
    throw new Error(`Trusted peer "${opts.peerHostId}" not found.`);
  }
  const existing = opts.policy.trustedPeers[idx]!;
  const candidate = TrustedPeerPolicySchema.parse({
    ...existing,
    ...(opts.sameOwner !== undefined ? { sameOwner: opts.sameOwner } : {}),
    ...(opts.identityIss !== undefined ? { identityIss: opts.identityIss } : {}),
    ...(opts.identitySub !== undefined ? { identitySub: opts.identitySub } : {}),
    ...(opts.identityEmail !== undefined ? { identityEmail: opts.identityEmail } : {}),
    ...(opts.identityHd !== undefined ? { identityHd: opts.identityHd } : {}),
    ...(opts.identityProvider !== undefined ? { identityProvider: opts.identityProvider } : {}),
  }) as TrustedPeerPolicy;
  const updated = canonicalJson(existing) !== canonicalJson(candidate);
  if (!updated) {
    return { policy: opts.policy, peer: existing, updated: false };
  }
  const nextPeers = [...opts.policy.trustedPeers];
  nextPeers[idx] = candidate;
  const nextPolicy: HostPolicy = {
    ...opts.policy,
    trustedPeers: nextPeers,
  };
  if (opts.policyPath) {
    saveHostPolicy(opts.policyPath, nextPolicy);
  }
  return { policy: nextPolicy, peer: candidate, updated: true };
}

export function isHttpForbiddenAdminError(err: unknown): err is RemoteAdminForbiddenError {
  if (err instanceof RemoteAdminForbiddenError) return true;
  if (!err || typeof err !== 'object') return false;
  const rec = err as { code?: unknown; statusCode?: unknown };
  return rec.code === LOCAL_ONLY_ESCALATION || rec.statusCode === 403;
}

export interface ClassifyPolicyPatchOptions {
  readonly callerPeerHostId?: string | undefined;
}

export interface ClassifiedPolicyPatchResult {
  readonly policy: HostPolicy;
  readonly tier: 'tier1' | 'tier2' | 'noop';
  readonly diffSummary: string[];
  readonly changedFields: readonly string[];
}

const FORBIDDEN_POLICY_SECRET_KEYS = new Set([
  'privateKeyPem',
  'tlsKey',
  'ipcSeed',
  'bootToken',
  'keyPem',
  'secret',
  'password',
]);

function assertNoPrivateKeyMaterial(value: unknown, pathLabel = 'patch', depth = 0): void {
  if (depth > 8 || value === null || value === undefined) return;
  if (typeof value === 'string') {
    if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(value)) {
      throw new LocalOnlyEscalationError(
        `${LOCAL_ONLY_ESCALATION}: raw private key material cannot be imported or stored via ${pathLabel}.`,
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => assertNoPrivateKeyMaterial(item, `${pathLabel}[${idx}]`, depth + 1));
    return;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_POLICY_SECRET_KEYS.has(k)) {
        throw new LocalOnlyEscalationError(
          `${LOCAL_ONLY_ESCALATION}: mutating or exporting private key field "${pathLabel}.${k}" is permanently blocked.`,
        );
      }
      assertNoPrivateKeyMaterial(v, `${pathLabel}.${k}`, depth + 1);
    }
  }
}

function validateUniqueWorkspaces(workspaces: readonly WorkspaceExport[]): void {
  const seenIds = new Set<string>();
  const seenPaths = new Set<string>();
  for (const ws of workspaces) {
    const id = ws.id.trim();
    const rawRoot = ws.rootPath.trim();
    if (!id || !rawRoot) {
      throw new Error('INVALID_POLICY: every workspace must have a non-empty id and rootPath.');
    }
    if (seenIds.has(id)) {
      throw new Error(`INVALID_POLICY: duplicate workspace id "${id}".`);
    }
    seenIds.add(id);
    const normalizedPath =
      process.platform === 'win32' ? resolve(rawRoot).toLowerCase() : resolve(rawRoot);
    if (seenPaths.has(normalizedPath)) {
      throw new Error(`INVALID_POLICY: duplicate workspace rootPath "${ws.rootPath}".`);
    }
    seenPaths.add(normalizedPath);
  }
}

function validateRegexList(label: string, regexes: readonly string[] | undefined): void {
  if (!regexes) return;
  for (const pattern of regexes) {
    try {
      void new RegExp(pattern);
    } catch (err) {
      throw new Error(
        `INVALID_POLICY: invalid regex in ${label} ("${pattern}"): ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
  }
}

function normalizePathKey(p: string): string {
  return process.platform === 'win32' ? p.trim().toLowerCase() : p.trim();
}

/**
 * Classifies and validates a `HostPolicyPatch` under Stage 4.5 Two-Tier Sovereign Policy rules:
 * - Local (`isRemote === false`): allows all `HostPolicySchema`-valid edits (still blocking private key injection).
 * - Permanently blocked when `isRemote === true`: `allowRemoteAdmin: false -> true`,
 *   `allowRemoteSecurityEscalation: false -> true`, or private key export/mutation.
 * - Tier 1 (`isRemote && allowRemoteAdmin`): workspaces CRUD, driver lists, bounds/timeouts/regexes,
 *   `defaultMode <= maxAllowedMode`, strict tightening, and non-orphaning peer revocation.
 * - Tier 2 (`isRemote && allowRemoteAdmin && allowRemoteSecurityEscalation`): raising ceilings or relaxing hard-denies;
 *   otherwise fails closed with `LOCAL_ONLY_ESCALATION` (HTTP 403) + local CLI command hint.
 */
export function classifyAndValidatePolicyPatch(
  current: HostPolicy,
  patch: HostPolicyPatch,
  isRemote: boolean,
  opts?: ClassifyPolicyPatchOptions,
): ClassifiedPolicyPatchResult {
  assertNoPrivateKeyMaterial(patch, 'patch');

  const parsedPatchRes = HostPolicyPatchSchema.safeParse(patch);
  if (!parsedPatchRes.success) {
    throw new Error(`INVALID_POLICY_PATCH: ${parsedPatchRes.error.message}`);
  }
  const parsedPatch = parsedPatchRes.data as HostPolicyPatch;

  // Permanently blocked remote flags before inspecting further
  if (isRemote) {
    if (current.allowRemoteAdmin !== true && parsedPatch.allowRemoteAdmin === true) {
      throw new LocalOnlyEscalationError(
        `${LOCAL_ONLY_ESCALATION}: enabling allowRemoteAdmin remotely is permanently blocked. Edit host-policy.json locally on the host and restart/reload.`,
      );
    }
    if (
      current.allowRemoteSecurityEscalation !== true &&
      parsedPatch.allowRemoteSecurityEscalation === true
    ) {
      throw new LocalOnlyEscalationError(
        `${LOCAL_ONLY_ESCALATION}: enabling allowRemoteSecurityEscalation remotely is permanently blocked. Edit host-policy.json locally on the host and restart/reload.`,
      );
    }
  }

  let mergedEnrollment = current.enrollment;
  if (parsedPatch.enrollment !== undefined) {
    const baseEnroll = current.enrollment ?? {
      enabled: false,
      allowedIdentities: [],
      autoEnrollMaxMode: 'bridged' as const,
      turboRequiresStepUp: true as const,
      trustedBrokers: [],
      allowOverlayWhois: false,
    };
    const nextEnrollCandidate: Record<string, unknown> = { ...baseEnroll };
    for (const [k, v] of Object.entries(parsedPatch.enrollment)) {
      if (v !== undefined) {
        nextEnrollCandidate[k] = v;
      }
    }
    mergedEnrollment = HostEnrollmentPolicySchema.parse(nextEnrollCandidate) as HostPolicy['enrollment'];
  }

  const candidateRaw: Record<string, unknown> = { ...current };
  for (const [key, val] of Object.entries(parsedPatch)) {
    if (key === 'enrollment') continue;
    if (val !== undefined) {
      candidateRaw[key] = val;
    }
  }
  if (mergedEnrollment !== undefined) {
    candidateRaw['enrollment'] = mergedEnrollment;
  }

  const candidateRes = HostPolicySchema.safeParse(candidateRaw);
  if (!candidateRes.success) {
    throw new Error(`INVALID_POLICY: merged HostPolicy failed validation: ${candidateRes.error.message}`);
  }
  const candidate = candidateRes.data as HostPolicy;

  assertNoPrivateKeyMaterial(candidate, 'policy');
  validateUniqueWorkspaces(candidate.workspaces);
  validateRegexList('hardDenyCommandRegexes', candidate.hardDenyCommandRegexes);
  validateRegexList('sandboxAutoEscalateRegexes', candidate.sandboxAutoEscalateRegexes);
  validateRegexList('hostAskCommandRegexes', candidate.hostAskCommandRegexes);

  if (
    candidate.defaultMode !== undefined &&
    PERMISSION_MODE_RANK[candidate.defaultMode] > PERMISSION_MODE_RANK[candidate.maxAllowedMode]
  ) {
    throw new Error(
      `INVALID_POLICY: defaultMode "${candidate.defaultMode}" cannot exceed maxAllowedMode "${candidate.maxAllowedMode}".`,
    );
  }
  if (
    parsedPatch.defaultDriver !== undefined &&
    candidate.allowedDrivers !== undefined &&
    candidate.allowedDrivers.length > 0 &&
    !candidate.allowedDrivers.includes(parsedPatch.defaultDriver)
  ) {
    throw new Error(
      `INVALID_POLICY: defaultDriver "${parsedPatch.defaultDriver}" is not included in allowedDrivers ([${candidate.allowedDrivers.join(', ')}]).`,
    );
  }

  const tier2Reasons: string[] = [];
  const diffSummary: string[] = [];
  const changedFields: string[] = [];

  if (candidate.maxAllowedMode !== current.maxAllowedMode) {
    changedFields.push('maxAllowedMode');
    diffSummary.push(`maxAllowedMode: ${current.maxAllowedMode} -> ${candidate.maxAllowedMode}`);
    if (PERMISSION_MODE_RANK[candidate.maxAllowedMode] > PERMISSION_MODE_RANK[current.maxAllowedMode]) {
      tier2Reasons.push(`raise maxAllowedMode (${current.maxAllowedMode} -> ${candidate.maxAllowedMode})`);
    }
  }

  if (candidate.defaultMode !== current.defaultMode) {
    changedFields.push('defaultMode');
    diffSummary.push(
      `defaultMode: ${current.defaultMode ?? 'unset'} -> ${candidate.defaultMode ?? 'unset'}`,
    );
  }

  const escalatingBooleans: ReadonlyArray<{
    readonly field:
      | 'allowTurbo'
      | 'allowUnsandboxedTurbo'
      | 'unrestrictedTurbo'
      | 'allowArbitraryCwd'
      | 'allowEphemeralBranchPush';
    readonly defaultVal: boolean;
  }> = [
    { field: 'allowTurbo', defaultVal: false },
    { field: 'allowUnsandboxedTurbo', defaultVal: false },
    { field: 'unrestrictedTurbo', defaultVal: false },
    { field: 'allowArbitraryCwd', defaultVal: false },
    { field: 'allowEphemeralBranchPush', defaultVal: false },
  ];

  for (const { field, defaultVal } of escalatingBooleans) {
    const before = current[field] ?? defaultVal;
    const after = candidate[field] ?? defaultVal;
    if (before !== after) {
      changedFields.push(field);
      diffSummary.push(`${field}: ${String(before)} -> ${String(after)}`);
      if (!before && after) {
        tier2Reasons.push(`enable ${field}`);
      }
    }
  }

  const popBefore = current.requirePopOnMtls ?? true;
  const popAfter = candidate.requirePopOnMtls ?? true;
  if (popBefore !== popAfter) {
    changedFields.push('requirePopOnMtls');
    diffSummary.push(`requirePopOnMtls: ${String(popBefore)} -> ${String(popAfter)}`);
    if (popBefore && !popAfter) {
      tier2Reasons.push('disable requirePopOnMtls');
    }
  }

  const SHARING_OPENNESS_RANK: Record<'peer_isolated' | 'owner_observe' | 'owner_full', number> = {
    peer_isolated: 0,
    owner_observe: 1,
    owner_full: 2,
  };
  const sharingBefore = current.sessionSharingPolicy ?? 'owner_full';
  const sharingAfter = candidate.sessionSharingPolicy ?? 'owner_full';
  if (sharingBefore !== sharingAfter) {
    changedFields.push('sessionSharingPolicy');
    diffSummary.push(`sessionSharingPolicy: ${sharingBefore} -> ${sharingAfter}`);
    if (SHARING_OPENNESS_RANK[sharingAfter] > SHARING_OPENNESS_RANK[sharingBefore]) {
      tier2Reasons.push(`broaden sessionSharingPolicy (${sharingBefore} -> ${sharingAfter})`);
    }
  }

  const remoteAdminBefore = current.allowRemoteAdmin ?? false;
  const remoteAdminAfter = candidate.allowRemoteAdmin ?? false;
  if (remoteAdminBefore !== remoteAdminAfter) {
    changedFields.push('allowRemoteAdmin');
    diffSummary.push(`allowRemoteAdmin: ${String(remoteAdminBefore)} -> ${String(remoteAdminAfter)}`);
  }

  const remoteEscBefore = current.allowRemoteSecurityEscalation ?? false;
  const remoteEscAfter = candidate.allowRemoteSecurityEscalation ?? false;
  if (remoteEscBefore !== remoteEscAfter) {
    changedFields.push('allowRemoteSecurityEscalation');
    diffSummary.push(
      `allowRemoteSecurityEscalation: ${String(remoteEscBefore)} -> ${String(remoteEscAfter)}`,
    );
  }

  const agentCtrlBefore = normalizeAgentControlPolicy(current.agentControlPolicy);
  const agentCtrlAfter = normalizeAgentControlPolicy(candidate.agentControlPolicy);
  if (agentCtrlBefore !== agentCtrlAfter) {
    changedFields.push('agentControlPolicy');
    diffSummary.push(`agentControlPolicy: ${agentCtrlBefore} -> ${agentCtrlAfter}`);
    if (AGENT_CONTROL_POLICY_RANK[agentCtrlAfter] > AGENT_CONTROL_POLICY_RANK[agentCtrlBefore]) {
      tier2Reasons.push(`broaden agentControlPolicy (${agentCtrlBefore} -> ${agentCtrlAfter})`);
    }
  }

  // Hard deny globs / regexes: adding is Tier 1; removing/modifying is Tier 2
  const nextGlobsNormalized = new Set(candidate.hardDenyPathGlobs.map(normalizePathKey));
  if (canonicalJson(current.hardDenyPathGlobs) !== canonicalJson(candidate.hardDenyPathGlobs)) {
    changedFields.push('hardDenyPathGlobs');
    const removedCount = current.hardDenyPathGlobs.filter(
      (g) => !nextGlobsNormalized.has(normalizePathKey(g)),
    ).length;
    if (removedCount > 0) {
      tier2Reasons.push(`remove/relax ${removedCount} hardDenyPathGlobs rule(s)`);
    }
    diffSummary.push(
      `hardDenyPathGlobs: ${current.hardDenyPathGlobs.length} -> ${candidate.hardDenyPathGlobs.length} rule(s)`,
    );
  }

  const nextCmdDenySet = new Set(candidate.hardDenyCommandRegexes.map((r) => r.trim()));
  if (
    canonicalJson(current.hardDenyCommandRegexes) !==
    canonicalJson(candidate.hardDenyCommandRegexes)
  ) {
    changedFields.push('hardDenyCommandRegexes');
    const removedCount = current.hardDenyCommandRegexes.filter(
      (r) => !nextCmdDenySet.has(r.trim()),
    ).length;
    if (removedCount > 0) {
      tier2Reasons.push(`remove/relax ${removedCount} hardDenyCommandRegexes rule(s)`);
    }
    diffSummary.push(
      `hardDenyCommandRegexes: ${current.hardDenyCommandRegexes.length} -> ${candidate.hardDenyCommandRegexes.length} rule(s)`,
    );
  }

  // Enrollment checks
  if (canonicalJson(current.enrollment ?? null) !== canonicalJson(candidate.enrollment ?? null)) {
    changedFields.push('enrollment');
    const prevE = current.enrollment;
    const nextE = candidate.enrollment;
    const prevAuto = prevE?.autoEnrollMaxMode ?? 'bridged';
    const nextAuto = nextE?.autoEnrollMaxMode ?? 'bridged';
    if (PERMISSION_MODE_RANK[nextAuto] > PERMISSION_MODE_RANK[prevAuto]) {
      tier2Reasons.push(`raise enrollment.autoEnrollMaxMode (${prevAuto} -> ${nextAuto})`);
    }
    if ((prevE?.enabled ?? false) !== true && nextE?.enabled === true) {
      tier2Reasons.push('enable auto-enrollment');
    }
    if ((prevE?.allowOverlayWhois ?? false) !== true && nextE?.allowOverlayWhois === true) {
      tier2Reasons.push('enable enrollment.allowOverlayWhois');
    }
    if (
      canonicalJson(prevE?.ownerIdentity ?? null) !==
      canonicalJson(nextE?.ownerIdentity ?? null)
    ) {
      tier2Reasons.push('modify enrollment.ownerIdentity');
    }
    if (
      canonicalJson(prevE?.allowedIdentities ?? []) !==
      canonicalJson(nextE?.allowedIdentities ?? [])
    ) {
      tier2Reasons.push('modify enrollment.allowedIdentities');
    }
    if (
      canonicalJson(prevE?.trustedBrokers ?? []) !==
      canonicalJson(nextE?.trustedBrokers ?? [])
    ) {
      tier2Reasons.push('modify enrollment.trustedBrokers');
    }
    diffSummary.push('enrollment updated');
  }

  // TrustedPeers checks (revocation = Tier 1 non-orphan; adding/unrevoking/raising = Tier 2)
  if (canonicalJson(current.trustedPeers) !== canonicalJson(candidate.trustedPeers)) {
    changedFields.push('trustedPeers');
    const prevById = new Map<string, TrustedPeerPolicy>();
    for (const p of current.trustedPeers) prevById.set(p.peerHostId, p);
    const seenPeerIds = new Set<string>();

    for (const np of candidate.trustedPeers) {
      if (seenPeerIds.has(np.peerHostId)) {
        throw new Error(`INVALID_POLICY: duplicate trustedPeer "${np.peerHostId}".`);
      }
      seenPeerIds.add(np.peerHostId);
      const prev = prevById.get(np.peerHostId);
      if (!prev) {
        tier2Reasons.push(`add trustedPeer "${np.peerHostId}"`);
        continue;
      }
      if (prev.revoked === true && np.revoked !== true) {
        tier2Reasons.push(`un-revoke trustedPeer "${np.peerHostId}"`);
      }
      if (prev.publicKeyPem !== np.publicKeyPem) {
        tier2Reasons.push(`change trustedPeer "${np.peerHostId}" publicKeyPem`);
      }
      if (PERMISSION_MODE_RANK[np.maxAllowedMode] > PERMISSION_MODE_RANK[prev.maxAllowedMode]) {
        tier2Reasons.push(
          `raise trustedPeer "${np.peerHostId}" maxAllowedMode (${prev.maxAllowedMode} -> ${np.maxAllowedMode})`,
        );
      }
      if (prev.enrolledVia !== np.enrolledVia) {
        tier2Reasons.push(`change trustedPeer "${np.peerHostId}" enrolledVia`);
      }
      if (
        (prev.turboPromotedAt ?? undefined) !== (np.turboPromotedAt ?? undefined) ||
        (prev.turboPromotedBy ?? undefined) !== (np.turboPromotedBy ?? undefined) ||
        (prev.turboSasFingerprint ?? undefined) !== (np.turboSasFingerprint ?? undefined)
      ) {
        tier2Reasons.push(`modify trustedPeer "${np.peerHostId}" turbo step-up metadata`);
      }
      if ((prev.overlayNodeStableId ?? undefined) !== (np.overlayNodeStableId ?? undefined)) {
        tier2Reasons.push(`modify trustedPeer "${np.peerHostId}" overlayNodeStableId`);
      }
      const prevWs = new Set(prev.allowedWorkspaces);
      const addedWs = np.allowedWorkspaces.filter((w) => !prevWs.has(w));
      if (addedWs.length > 0) {
        tier2Reasons.push(`broaden trustedPeer "${np.peerHostId}" allowedWorkspaces`);
      }
    }

    for (const prev of current.trustedPeers) {
      if (!seenPeerIds.has(prev.peerHostId) && prev.revoked === true) {
        tier2Reasons.push(`delete revoked peer tombstone "${prev.peerHostId}"`);
      }
    }

    if (isRemote) {
      if (opts?.callerPeerHostId) {
        const callerAfter = candidate.trustedPeers.find(
          (p) => p.peerHostId === opts.callerPeerHostId,
        );
        if (!callerAfter || callerAfter.revoked === true) {
          throw new RemoteAdminForbiddenError(
            `FORBIDDEN: calling peer "${opts.callerPeerHostId}" cannot revoke itself remotely (self-orphan lockout prevented).`,
            'SELF_REVOKE_FORBIDDEN',
            403,
          );
        }
      }
      const activeBefore = current.trustedPeers.filter((p) => p.revoked !== true).length;
      const activeAfter = candidate.trustedPeers.filter((p) => p.revoked !== true).length;
      if (activeBefore > 0 && activeAfter === 0) {
        throw new RemoteAdminForbiddenError(
          'FORBIDDEN: cannot revoke the last active trusted peer remotely without leaving an active peer.',
          'CANNOT_ORPHAN_HOST',
          403,
        );
      }
    }

    diffSummary.push(`trustedPeers: ${current.trustedPeers.length} -> ${candidate.trustedPeers.length} peer(s)`);
  }

  // Workspaces checks (adding workspaces or broadening root/mode/capabilities is Tier 2)
  if (canonicalJson(current.workspaces) !== canonicalJson(candidate.workspaces)) {
    changedFields.push('workspaces');
    const prevById = new Map<string, WorkspaceExport>();
    for (const w of current.workspaces) prevById.set(w.id, w);
    for (const nw of candidate.workspaces) {
      const pw = prevById.get(nw.id);
      if (!pw) {
        tier2Reasons.push(`add workspace "${nw.id}"`);
        continue;
      }
      if (normalizePathKey(nw.rootPath) !== normalizePathKey(pw.rootPath)) {
        tier2Reasons.push(`change workspace "${nw.id}" rootPath`);
      }
      if (nw.allowedIsolations.some((iso) => !pw.allowedIsolations.includes(iso))) {
        tier2Reasons.push(`broaden workspace "${nw.id}" allowedIsolations`);
      }
      if (PERMISSION_MODE_RANK[nw.maxAllowedMode] > PERMISSION_MODE_RANK[pw.maxAllowedMode]) {
        tier2Reasons.push(`raise workspace "${nw.id}" maxAllowedMode`);
      }
      if (!pw.allowTurbo && nw.allowTurbo) {
        tier2Reasons.push(`enable workspace "${nw.id}" allowTurbo`);
      }
      if (!pw.allowArtifactRead && nw.allowArtifactRead) {
        tier2Reasons.push(`enable workspace "${nw.id}" allowArtifactRead`);
      }
      if (!pw.allowContextStage && nw.allowContextStage) {
        tier2Reasons.push(`enable workspace "${nw.id}" allowContextStage`);
      }
      if ((pw.allowEphemeralBranchPush ?? false) !== true && nw.allowEphemeralBranchPush === true) {
        tier2Reasons.push(`enable workspace "${nw.id}" allowEphemeralBranchPush`);
      }
    }
    diffSummary.push(`workspaces: ${current.workspaces.length} -> ${candidate.workspaces.length}`);
  }

  // Escalation/command regexes and allowedDrivers: tightening is Tier 1; removing/widening is Tier 2
  const prevEscSet = current.sandboxAutoEscalateRegexes ?? [];
  const nextEscSet = new Set((candidate.sandboxAutoEscalateRegexes ?? []).map((r) => r.trim()));
  if (canonicalJson(prevEscSet) !== canonicalJson(candidate.sandboxAutoEscalateRegexes ?? [])) {
    changedFields.push('sandboxAutoEscalateRegexes');
    const removed = prevEscSet.filter((r) => !nextEscSet.has(r.trim())).length;
    if (removed > 0) {
      tier2Reasons.push(`remove/relax ${removed} sandboxAutoEscalateRegexes rule(s)`);
    }
    diffSummary.push('sandboxAutoEscalateRegexes updated');
  }

  const prevAskSet = current.hostAskCommandRegexes ?? [];
  const nextAskSet = new Set((candidate.hostAskCommandRegexes ?? []).map((r) => r.trim()));
  if (canonicalJson(prevAskSet) !== canonicalJson(candidate.hostAskCommandRegexes ?? [])) {
    changedFields.push('hostAskCommandRegexes');
    const removed = prevAskSet.filter((r) => !nextAskSet.has(r.trim())).length;
    if (removed > 0) {
      tier2Reasons.push(`remove/relax ${removed} hostAskCommandRegexes rule(s)`);
    }
    diffSummary.push('hostAskCommandRegexes updated');
  }

  if (canonicalJson(current.allowedDrivers ?? null) !== canonicalJson(candidate.allowedDrivers ?? null)) {
    changedFields.push('allowedDrivers');
    const prevDrivers = current.allowedDrivers;
    const nextDrivers = candidate.allowedDrivers;
    if (prevDrivers && prevDrivers.length > 0) {
      if (!nextDrivers || nextDrivers.length === 0) {
        tier2Reasons.push('remove allowedDrivers restriction');
      } else if (nextDrivers.some((d) => !prevDrivers.includes(d))) {
        tier2Reasons.push('widen allowedDrivers');
      }
    }
    diffSummary.push('allowedDrivers updated');
  }

  // Remaining scalar fields (check auditEnabled=false and zeroed/raised ceilings as Tier 2)
  if ((current.auditEnabled ?? true) !== false && candidate.auditEnabled === false) {
    tier2Reasons.push('disable auditEnabled');
  }

  const ceilingFields: ReadonlyArray<
    | 'maxConcurrentSessions'
    | 'maxDepth'
    | 'rateLimitMessagesPerHour'
    | 'maxSnapshotBytes'
    | 'maxPatchBytes'
    | 'maxStageBytes'
  > = [
    'maxConcurrentSessions',
    'maxDepth',
    'rateLimitMessagesPerHour',
    'maxSnapshotBytes',
    'maxPatchBytes',
    'maxStageBytes',
  ];
  for (const field of ceilingFields) {
    const before = current[field];
    const after = candidate[field];
    if (before !== after && before > 0 && (after === 0 || after > before)) {
      tier2Reasons.push(`raise/unlimit ${field} (${before} -> ${after})`);
    }
  }

  const scalarFields: ReadonlyArray<keyof HostPolicy> = [
    'defaultDriver',
    'allowedPushRemote',
    'auditEnabled',
    'maxConcurrentSessions',
    'maxDepth',
    'rateLimitMessagesPerHour',
    'approvalTimeoutSec',
    'maxSnapshotBytes',
    'maxPatchBytes',
    'maxStageBytes',
  ];
  for (const field of scalarFields) {
    if (current[field] !== candidate[field]) {
      changedFields.push(String(field));
      diffSummary.push(`${String(field)}: ${String(current[field])} -> ${String(candidate[field])}`);
    }
  }

  const hasAnyPatchKey = Object.values(parsedPatch).some((v) => v !== undefined);
  if (isRemote) {
    if (tier2Reasons.length > 0) {
      if (current.allowRemoteAdmin !== true || current.allowRemoteSecurityEscalation !== true) {
        throw new LocalOnlyEscalationError(
          `${LOCAL_ONLY_ESCALATION}: remote policy change requires local approval (${tier2Reasons.join('; ')}). Edit host-policy.json locally on host "${current.hostId}" and restart/reload.`,
        );
      }
    } else if (hasAnyPatchKey && current.allowRemoteAdmin !== true) {
      throw new RemoteAdminForbiddenError(
        `FORBIDDEN: remote administration is disabled on host "${current.hostId}". Edit host-policy.json locally on the host and restart/reload.`,
        'REMOTE_ADMIN_DISABLED',
        403,
      );
    }
  }

  const tier: 'tier1' | 'tier2' | 'noop' =
    diffSummary.length === 0 ? 'noop' : tier2Reasons.length > 0 ? 'tier2' : 'tier1';

  return {
    policy: candidate,
    tier,
    diffSummary,
    changedFields,
  };
}

export function createDefaultHostPolicy(
  hostId: string,
  workspaces: readonly WorkspaceExport[] = [],
  trustedPeers: readonly TrustedPeerPolicy[] = [],
): HostPolicy {
  return {
    schemaVersion: 1,
    hostId,
    maxAllowedMode: 'bridged',
    allowTurbo: false,
    allowUnsandboxedTurbo: false,
    unrestrictedTurbo: false,
    allowArbitraryCwd: false,
    allowEphemeralBranchPush: false,
    auditEnabled: true,
    defaultMode: 'bridged',
    maxConcurrentSessions: 8,
    maxDepth: MAX_DELEGATION_DEPTH,
    rateLimitMessagesPerHour: DEFAULT_RATE_LIMIT_PER_HOUR,
    approvalTimeoutSec: 600,
    maxSnapshotBytes: DEFAULT_MCP_SNAPSHOT_BYTES,
    maxPatchBytes: DEFAULT_MAX_PATCH_BYTES,
    maxStageBytes: DEFAULT_MAX_STAGE_BYTES,
    hardDenyPathGlobs: [...DEFAULT_HARD_DENY_PATH_GLOBS],
    hardDenyCommandRegexes: [...DEFAULT_HARD_DENY_COMMAND_REGEXES],
    sandboxAutoEscalateRegexes: [...DEFAULT_SANDBOX_AUTO_ESCALATE_REGEXES],
    workspaces: [...workspaces],
    trustedPeers: [...trustedPeers],
  };
}

export function createUnrestrictedTurboHostPolicy(
  hostId: string,
  workspaces: readonly WorkspaceExport[] = [],
  trustedPeers: readonly TrustedPeerPolicy[] = [],
): HostPolicy {
  return {
    schemaVersion: 1,
    hostId,
    maxAllowedMode: 'turbo',
    allowTurbo: true,
    allowUnsandboxedTurbo: true,
    unrestrictedTurbo: true,
    allowArbitraryCwd: true,
    allowEphemeralBranchPush: false,
    auditEnabled: true,
    defaultMode: 'turbo',
    maxConcurrentSessions: 0,
    maxDepth: 0,
    rateLimitMessagesPerHour: 0,
    approvalTimeoutSec: 600,
    maxSnapshotBytes: 0,
    maxPatchBytes: 0,
    maxStageBytes: 0,
    hardDenyPathGlobs: [],
    hardDenyCommandRegexes: [],
    sandboxAutoEscalateRegexes: [...DEFAULT_SANDBOX_AUTO_ESCALATE_REGEXES],
    workspaces: [...workspaces],
    trustedPeers: [...trustedPeers],
  };
}

export function loadHostPolicy(policyPath: string): HostPolicy {
  const raw = readFileSync(policyPath, 'utf8');
  const parsed = HostPolicySchema.parse(JSON.parse(raw));
  return parsed as HostPolicy;
}

export function saveHostPolicy(policyPath: string, policy: HostPolicy): void {
  const validated = HostPolicySchema.parse(policy);
  writeFileAtomic(policyPath, `${JSON.stringify(validated, null, 2)}\n`, { ownerOnly: true });
}

/**
 * Idempotently inserts or updates a trusted peer entry inside `host-policy.json`.
 */
export function upsertTrustedPeer(
  policyPath: string,
  peer: TrustedPeerPolicy,
): { readonly policy: HostPolicy; readonly updated: boolean } {
  const validatedPeer = TrustedPeerPolicySchema.parse(peer) as TrustedPeerPolicy;
  const current = loadHostPolicy(policyPath);
  const idx = current.trustedPeers.findIndex((p) => p.peerHostId === validatedPeer.peerHostId);
  const nextPeers = [...current.trustedPeers];
  let updated = false;
  if (idx >= 0) {
    nextPeers[idx] = validatedPeer;
    updated = true;
  } else {
    nextPeers.push(validatedPeer);
  }
  const nextPolicy: HostPolicy = {
    ...current,
    trustedPeers: nextPeers,
  };
  saveHostPolicy(policyPath, nextPolicy);
  return { policy: nextPolicy, updated };
}

/**
 * Atomically marks a trusted peer as revoked in `host-policy.json` (owner-only ACLs).
 */
export function revokeTrustedPeer(
  policyPath: string,
  peerHostId: string,
  reason = 'revoked by host owner',
  nowIso: string = new Date().toISOString(),
): {
  readonly policy: HostPolicy;
  readonly peer: TrustedPeerPolicy | undefined;
  readonly revoked: boolean;
} {
  const current = loadHostPolicy(policyPath);
  const idx = current.trustedPeers.findIndex((p) => p.peerHostId === peerHostId);
  if (idx < 0) {
    return { policy: current, peer: undefined, revoked: false };
  }
  const existing = current.trustedPeers[idx]!;
  const updatedPeer: TrustedPeerPolicy = TrustedPeerPolicySchema.parse({
    ...existing,
    revoked: true,
    revokedAt: nowIso,
    revokedReason: reason,
  }) as TrustedPeerPolicy;
  const nextPeers = [...current.trustedPeers];
  nextPeers[idx] = updatedPeer;
  const nextPolicy: HostPolicy = {
    ...current,
    trustedPeers: nextPeers,
  };
  saveHostPolicy(policyPath, nextPolicy);
  return { policy: nextPolicy, peer: updatedPeer, revoked: true };
}

export interface PromotePeerToTurboMeta {
  readonly promotedBy: string;
  readonly sasFingerprint?: string | undefined;
  readonly allowedWorkspaces?: readonly string[] | undefined;
  readonly nowIso?: string | undefined;
}

/**
 * Atomically promotes a non-revoked trusted peer to `turbo` with explicit step-up provenance
 * (`turboPromotedAt`, `turboPromotedBy`, `turboSasFingerprint`).
 */
export function promoteTrustedPeerToTurbo(
  policyPath: string,
  peerHostId: string,
  meta: PromotePeerToTurboMeta,
): { readonly policy: HostPolicy; readonly peer: TrustedPeerPolicy } {
  const current = loadHostPolicy(policyPath);
  const idx = current.trustedPeers.findIndex((p) => p.peerHostId === peerHostId);
  if (idx < 0) {
    throw new Error(`Cannot promote unknown peer "${peerHostId}" to turbo.`);
  }
  const existing = current.trustedPeers[idx]!;
  if (existing.revoked) {
    throw new Error(`Cannot promote revoked peer "${peerHostId}" to turbo.`);
  }
  const updatedPeer: TrustedPeerPolicy = TrustedPeerPolicySchema.parse({
    ...existing,
    maxAllowedMode: 'turbo',
    ...(meta.allowedWorkspaces ? { allowedWorkspaces: [...new Set(meta.allowedWorkspaces)] } : {}),
    turboPromotedAt: meta.nowIso ?? new Date().toISOString(),
    turboPromotedBy: meta.promotedBy,
    ...(meta.sasFingerprint !== undefined ? { turboSasFingerprint: meta.sasFingerprint } : {}),
  }) as TrustedPeerPolicy;
  const nextPeers = [...current.trustedPeers];
  nextPeers[idx] = updatedPeer;
  const nextPolicy: HostPolicy = {
    ...current,
    trustedPeers: nextPeers,
  };
  saveHostPolicy(policyPath, nextPolicy);
  return { policy: nextPolicy, peer: updatedPeer };
}

/**
 * Resolves a path by dereferencing the deepest existing ancestor via `realpathSync`,
 * preventing non-existent leaves inside symlinked directories from slipping past jail checks.
 */
function resolveAncestorRealPath(rawPath: string, workspaceRoot?: string): string {
  const abs =
    workspaceRoot && !isAbsolute(rawPath) ? resolve(workspaceRoot, rawPath) : resolve(rawPath);
  if (existsSync(abs)) {
    try {
      return realpathSync(abs);
    } catch {
      return abs;
    }
  }

  let probe = dirname(abs);
  const tail: string[] = [basename(abs)];
  while (!existsSync(probe)) {
    const parent = dirname(probe);
    if (parent === probe) return abs;
    tail.unshift(basename(probe));
    probe = parent;
  }
  try {
    return join(realpathSync(probe), ...tail);
  } catch {
    return abs;
  }
}

export interface AuthorizeSessionCreateInput {
  readonly lease: CapabilityLease;
  readonly callerMode: PermissionMode;
  readonly requestedMode?: PermissionMode | undefined;
  readonly workspaceId?: string | undefined;
  readonly cwd?: string | undefined;
  readonly isolationMode: IsolationMode;
  readonly originDepth: number;
  readonly delegationChain: readonly DelegationHop[];
  readonly activeSessionCount: number;
  readonly nowMs?: number | undefined;
  readonly localSelfPeer?: TrustedPeerPolicy | undefined;
}

export interface AuthorizeSessionCreateResult {
  readonly peer: TrustedPeerPolicy;
  readonly workspace: WorkspaceExport;
  readonly synthesizedWorkspace: boolean;
  readonly effectiveMode: PermissionMode;
  readonly notInherited: string[];
  readonly useSandbox: boolean;
  readonly unrestrictedTurbo: boolean;
}

export interface AuthorizeEphemeralBranchPushInput {
  readonly sessionId: string;
  readonly workspace: WorkspaceExport;
  readonly synthesizedWorkspace: boolean;
  readonly isolationMode: IsolationMode;
  readonly effectiveMode: PermissionMode;
  readonly swarmContext?: SwarmSessionContext | undefined;
  readonly requestedRemoteName?: string | undefined;
  readonly actorPeerHostId?: string | undefined;
}

export interface AuthorizeEphemeralBranchPushResult {
  readonly branchName: string;
  readonly remoteName: string;
}

export type DriverSelectionDecision =
  | {
      readonly allowed: true;
      readonly driverKind: DriverKind;
      readonly defaultDriver: DriverKind;
      readonly allowedDrivers: readonly DriverKind[];
    }
  | {
      readonly allowed: false;
      readonly code: 'DRIVER_NOT_ALLOWED';
      readonly driverKind: DriverKind;
      readonly defaultDriver: DriverKind;
      readonly allowedDrivers: readonly DriverKind[];
      readonly reason: string;
    };

export interface PermissionSessionContext {
  readonly sessionId: string;
  readonly effectiveMode: PermissionMode;
  readonly workingDir: string;
}

export interface EnrollPeerOptions {
  readonly nowMs?: number | undefined;
  /**
   * MUST be `true` (set exclusively by server-side `overlayWhoisVerifier` after querying
   * local `tailscaled`) when enrolling an `overlay-whois` attestation. Defaults to `false`.
   */
  readonly serverVerifiedOverlayWhois?: boolean | undefined;
}

export interface EnrollPeerResult {
  readonly peer: TrustedPeerPolicy;
  readonly autoMaxMode: 'bridged' | 'sandbox_auto';
  readonly matchedBy: string;
  readonly created: boolean;
}

export class HostPolicyEngine {
  #policy: HostPolicy;
  readonly #auditLog: AuditLog;
  readonly #hostPublicKeyPem: string;
  #revocationChecker: RevocationChecker | null;
  #rateLimiter: SlidingWindowRateLimiter;
  readonly #sessionLimiters = new Map<string, { max: number; limiter: SlidingWindowRateLimiter }>();
  readonly #idempotencyCache: IdempotencyCache;

  constructor(opts: {
    readonly policy: HostPolicy;
    readonly auditLog: AuditLog;
    readonly hostPublicKeyPem: string;
    readonly revocationChecker?: RevocationChecker | undefined;
    readonly idempotencyTtlMs?: number | undefined;
  }) {
    this.#policy = HostPolicySchema.parse(opts.policy) as HostPolicy;
    this.#auditLog = opts.auditLog;
    this.#auditLog.setEnabled(this.#policy.auditEnabled !== false);
    this.#hostPublicKeyPem = opts.hostPublicKeyPem;
    this.#revocationChecker = opts.revocationChecker ?? null;
    this.#rateLimiter = new SlidingWindowRateLimiter(
      this.#policy.rateLimitMessagesPerHour,
      60 * 60 * 1000,
    );
    this.#idempotencyCache = new IdempotencyCache(opts.idempotencyTtlMs ?? 60 * 60 * 1000);
  }

  setRevocationChecker(checker: RevocationChecker | null): void {
    this.#revocationChecker = checker;
  }

  getPolicy(): HostPolicy {
    return this.#policy;
  }

  getDriverPolicy(): {
    readonly defaultDriver: DriverKind;
    readonly allowedDrivers: readonly DriverKind[];
  } {
    return {
      defaultDriver: this.#policy.defaultDriver ?? DEFAULT_HOST_DRIVER,
      allowedDrivers: [...(this.#policy.allowedDrivers ?? DEFAULT_ALLOWED_DRIVERS)],
    };
  }

  /**
   * Sovereign fail-closed driver selection gate across global `hostPolicy` and optional
   * per-workspace `workspace.allowedDrivers[]` clamping.
   *
   * Legacy v1/v1.2 `host-policy.json` files omitting `defaultDriver` / `allowedDrivers`
   * safely default to `defaultDriver = 'agy-acp'` and `allowedDrivers = ['agy-acp']`.
   */
  authorizeDriverSelection(
    requestedDriver?: DriverKind,
    workspace?: WorkspaceExport,
  ): DriverSelectionDecision {
    const effectiveDefault: DriverKind = this.#policy.defaultDriver ?? DEFAULT_HOST_DRIVER;
    const hostAllowed: readonly DriverKind[] =
      this.#policy.allowedDrivers ?? DEFAULT_ALLOWED_DRIVERS;
    const driverKind: DriverKind = requestedDriver ?? effectiveDefault;

    const workspaceAllowed =
      workspace?.allowedDrivers && workspace.allowedDrivers.length > 0
        ? workspace.allowedDrivers
        : undefined;
    const effectiveAllowed: DriverKind[] = workspaceAllowed
      ? hostAllowed.filter((d) => workspaceAllowed.includes(d))
      : [...hostAllowed];

    if (!hostAllowed.includes(driverKind)) {
      const allowedList = hostAllowed.length > 0 ? hostAllowed.join(', ') : '(none)';
      return {
        allowed: false,
        code: 'DRIVER_NOT_ALLOWED',
        driverKind,
        defaultDriver: effectiveDefault,
        allowedDrivers: effectiveAllowed,
        reason: `Driver "${driverKind}" is not allowed by host "${this.#policy.hostId}" policy (allowedDrivers: [${allowedList}]).`,
      };
    }

    if (workspaceAllowed && !workspaceAllowed.includes(driverKind)) {
      return {
        allowed: false,
        code: 'DRIVER_NOT_ALLOWED',
        driverKind,
        defaultDriver: effectiveDefault,
        allowedDrivers: effectiveAllowed,
        reason: `Driver "${driverKind}" is not allowed for workspace "${workspace!.id}" on host "${this.#policy.hostId}" (workspace allowedDrivers: [${workspaceAllowed.join(', ')}]).`,
      };
    }

    return {
      allowed: true,
      driverKind,
      defaultDriver: effectiveDefault,
      allowedDrivers: effectiveAllowed,
    };
  }

  reloadPolicy(policy: HostPolicy): void {
    this.#policy = HostPolicySchema.parse(policy) as HostPolicy;
    this.#auditLog.setEnabled(this.#policy.auditEnabled !== false);
    this.#rateLimiter = new SlidingWindowRateLimiter(
      this.#policy.rateLimitMessagesPerHour,
      60 * 60 * 1000,
    );
    this.#sessionLimiters.clear();
  }

  /**
   * Validates, classifies (Tier 1 vs Tier 2), atomically persists, and hot-reloads
   * a `HostPolicyPatch` under Stage 4.5 Sovereign Policy Engine controls.
   */
  updatePolicy(
    policyPath: string | null,
    patch: HostPolicyPatch,
    isRemote: boolean,
    opts?: ClassifyPolicyPatchOptions & { readonly actor?: string | undefined },
  ): ClassifiedPolicyPatchResult {
    const result = classifyAndValidatePolicyPatch(this.#policy, patch, isRemote, opts);
    if (policyPath && result.diffSummary.length > 0) {
      saveHostPolicy(policyPath, result.policy);
    }
    this.reloadPolicy(result.policy);
    this.#auditLog.append({
      event: 'policy.updated',
      decision: 'allow',
      ...(opts?.actor !== undefined ? { actor: opts.actor } : {}),
      details: {
        isRemote,
        tier: result.tier,
        diffSummary: result.diffSummary,
        changedFields: [...result.changedFields],
      },
    });
    return result;
  }

  findTrustedPeer(peerHostId: string): TrustedPeerPolicy | undefined {
    return this.#policy.trustedPeers.find((p) => p.peerHostId === peerHostId);
  }

  isPeerRevoked(peerHostId: string): boolean {
    const peer = this.findTrustedPeer(peerHostId);
    if (peer?.revoked === true) return true;
    if (this.#revocationChecker?.isPeerRevoked(peerHostId) === true) return true;
    if (
      peer?.overlayNodeStableId &&
      this.#revocationChecker?.isOverlayNodeRevoked?.(peer.overlayNodeStableId) === true
    ) {
      return true;
    }
    return false;
  }

  isLeaseRevoked(leaseId: string): boolean {
    return this.#revocationChecker?.isLeaseRevoked?.(leaseId) === true;
  }

  revokePeer(
    policyPath: string | null,
    peerHostId: string,
    reason = 'revoked by host owner',
    nowIso: string = new Date().toISOString(),
  ): { readonly revoked: boolean; readonly peer?: TrustedPeerPolicy | undefined } {
    const idx = this.#policy.trustedPeers.findIndex((p) => p.peerHostId === peerHostId);
    if (idx < 0) {
      return { revoked: false };
    }
    const existing = this.#policy.trustedPeers[idx]!;
    const updatedPeer = TrustedPeerPolicySchema.parse({
      ...existing,
      revoked: true,
      revokedAt: nowIso,
      revokedReason: reason,
    }) as TrustedPeerPolicy;
    const nextPeers = [...this.#policy.trustedPeers];
    nextPeers[idx] = updatedPeer;
    const nextPolicy: HostPolicy = {
      ...this.#policy,
      trustedPeers: nextPeers,
    };
    if (policyPath) {
      saveHostPolicy(policyPath, nextPolicy);
    }
    this.#policy = nextPolicy;
    this.#auditLog.append({
      event: 'peer.revoked',
      decision: 'deny',
      actor: peerHostId,
      details: {
        peerHostId,
        reason,
        revokedAt: nowIso,
      },
    });
    return { revoked: true, peer: updatedPeer };
  }

  promotePeerToTurbo(
    policyPath: string | null,
    peerHostId: string,
    meta: PromotePeerToTurboMeta,
  ): TrustedPeerPolicy {
    if (this.isPeerRevoked(peerHostId)) {
      throw new Error(`PEER_REVOKED: cannot promote revoked peer "${peerHostId}" to turbo.`);
    }
    const idx = this.#policy.trustedPeers.findIndex((p) => p.peerHostId === peerHostId);
    if (idx < 0) {
      throw new Error(`Cannot promote unknown peer "${peerHostId}" to turbo.`);
    }
    const existing = this.#policy.trustedPeers[idx]!;
    const nowIso = meta.nowIso ?? new Date().toISOString();
    const updatedPeer = TrustedPeerPolicySchema.parse({
      ...existing,
      maxAllowedMode: 'turbo',
      ...(meta.allowedWorkspaces
        ? { allowedWorkspaces: [...new Set(meta.allowedWorkspaces)] }
        : {}),
      turboPromotedAt: nowIso,
      turboPromotedBy: meta.promotedBy,
      ...(meta.sasFingerprint !== undefined ? { turboSasFingerprint: meta.sasFingerprint } : {}),
    }) as TrustedPeerPolicy;
    const nextPeers = [...this.#policy.trustedPeers];
    nextPeers[idx] = updatedPeer;
    const nextPolicy: HostPolicy = {
      ...this.#policy,
      trustedPeers: nextPeers,
    };
    if (policyPath) {
      saveHostPolicy(policyPath, nextPolicy);
    }
    this.#policy = nextPolicy;
    this.#auditLog.append({
      event: 'peer.promoted_turbo',
      effectiveMode: 'turbo',
      decision: 'allow',
      actor: meta.promotedBy,
      details: {
        peerHostId,
        turboPromotedAt: nowIso,
        turboSasFingerprint: meta.sasFingerprint ?? null,
      },
    });
    return updatedPeer;
  }

  /**
   * Verifies an `IdentityAttestation` (`google-oidc-broker` or server-verified `overlay-whois`)
   * against `HostEnrollmentPolicy`, rejects revoked peers, structurally caps auto-enrollment at
   * `<= sandbox_auto` (NEVER `turbo`), persists to `host-policy.json`, and writes an audit record.
   */
  enrollPeerFromAttestation(
    policyPath: string | null,
    attestation: IdentityAttestation,
    peerLabel?: string,
    optsOrNowMs?: number | EnrollPeerOptions,
  ): EnrollPeerResult {
    const nowMs =
      typeof optsOrNowMs === 'number' ? optsOrNowMs : (optsOrNowMs?.nowMs ?? Date.now());
    const serverVerifiedOverlayWhois =
      typeof optsOrNowMs === 'object' && optsOrNowMs?.serverVerifiedOverlayWhois === true;

    const enrollment = this.#policy.enrollment;
    if (!enrollment || !enrollment.enabled) {
      this.#auditLog.append({
        event: 'peer.enroll_rejected',
        decision: 'deny',
        details: {
          peerHostId: attestation?.deviceHostId ?? 'unknown',
          reason: 'enrollment_disabled',
        },
      });
      throw new Error(
        `UNTRUSTED_PEER: auto-enrollment is disabled on host "${this.#policy.hostId}".`,
      );
    }

    if (attestation.provider === 'google-oidc-broker') {
      const parsed = GoogleOidcBrokerAttestationSchema.safeParse(attestation);
      if (!parsed.success) {
        this.#auditLog.append({
          event: 'peer.enroll_rejected',
          decision: 'deny',
          details: { reason: 'invalid_attestation_schema' },
        });
        throw new Error(`Invalid GoogleOidcBrokerAttestation: ${parsed.error.message}`);
      }
      const check = verifyGoogleOidcBrokerAttestation(
        attestation,
        enrollment.trustedBrokers,
        nowMs,
      );
      if (!check.valid) {
        this.#auditLog.append({
          event: 'peer.enroll_rejected',
          decision: 'deny',
          details: {
            peerHostId: attestation.deviceHostId,
            reason: check.reason ?? 'invalid_attestation',
          },
        });
        throw new Error(`Attestation verification failed: ${check.reason}`);
      }
    } else if (attestation.provider === 'overlay-whois') {
      if (!serverVerifiedOverlayWhois) {
        this.#auditLog.append({
          event: 'peer.enroll_rejected',
          decision: 'deny',
          details: {
            peerHostId: attestation.deviceHostId,
            reason: 'unverified_overlay_whois',
          },
        });
        throw new Error(
          'FORBIDDEN: overlay-whois attestation requires server-side LocalAPI /whois verification.',
        );
      }
      if (enrollment.allowOverlayWhois !== true) {
        this.#auditLog.append({
          event: 'peer.enroll_rejected',
          decision: 'deny',
          details: {
            peerHostId: attestation.deviceHostId,
            reason: 'overlay_whois_disabled',
          },
        });
        throw new Error('Overlay whois auto-enrollment is disabled on this host.');
      }
      const parsed = OverlayWhoisAttestationSchema.safeParse(attestation);
      if (!parsed.success) {
        throw new Error(`Invalid OverlayWhoisAttestation: ${parsed.error.message}`);
      }
      if (deriveHostId(attestation.devicePublicKeyPem) !== attestation.deviceHostId) {
        throw new Error('OverlayWhoisAttestation deviceHostId does not match devicePublicKeyPem.');
      }
      if (
        this.#revocationChecker?.isOverlayNodeRevoked?.(attestation.overlayNodeStableId) === true
      ) {
        this.#auditLog.append({
          event: 'peer.enroll_rejected',
          decision: 'deny',
          details: {
            peerHostId: attestation.deviceHostId,
            overlayNodeStableId: attestation.overlayNodeStableId,
            reason: 'overlay_node_revoked',
          },
        });
        throw new Error(
          `PEER_REVOKED: overlay node "${attestation.overlayNodeStableId}" has been revoked.`,
        );
      }
    } else {
      throw new Error('Unsupported identity attestation provider.');
    }

    // Revoked devices MUST NEVER be allowed to re-enroll via auto-enrollment!
    if (this.isPeerRevoked(attestation.deviceHostId)) {
      this.#auditLog.append({
        event: 'peer.enroll_rejected',
        decision: 'deny',
        details: {
          peerHostId: attestation.deviceHostId,
          reason: 'peer_revoked',
        },
      });
      throw new Error(
        `PEER_REVOKED: peer "${attestation.deviceHostId}" is revoked and cannot auto-enroll.`,
      );
    }

    const match = matchIdentityAgainstEnrollment(attestation.principal, enrollment);
    if (!match.matched) {
      this.#auditLog.append({
        event: 'peer.enroll_rejected',
        decision: 'deny',
        details: {
          peerHostId: attestation.deviceHostId,
          principalEmail: attestation.principal.email ?? null,
          principalSub: attestation.principal.sub,
          reason: match.reason,
        },
      });
      throw new Error(`IDENTITY_NOT_ALLOWED: ${match.reason}`);
    }

    // Compute structural ceiling: min(enrollment.autoEnrollMaxMode, ruleCap, hostPolicy.maxAllowedMode, 'sandbox_auto')
    const maxRank = Math.min(
      PERMISSION_MODE_RANK[enrollment.autoEnrollMaxMode],
      PERMISSION_MODE_RANK[match.effectiveAutoEnrollCap],
      PERMISSION_MODE_RANK[this.#policy.maxAllowedMode],
      PERMISSION_MODE_RANK.sandbox_auto,
    );
    const autoMaxMode: 'bridged' | 'sandbox_auto' =
      maxRank >= PERMISSION_MODE_RANK.sandbox_auto ? 'sandbox_auto' : 'bridged';

    const existingIdx = this.#policy.trustedPeers.findIndex(
      (p) => p.peerHostId === attestation.deviceHostId,
    );
    const existing = existingIdx >= 0 ? this.#policy.trustedPeers[existingIdx] : undefined;
    if (
      existing &&
      deriveHostId(existing.publicKeyPem) !== deriveHostId(attestation.devicePublicKeyPem)
    ) {
      throw new Error(
        `Key mismatch for existing peer "${attestation.deviceHostId}" during auto-enrollment.`,
      );
    }

    // Defense-in-depth: never allow a mismatched Tailnet node to overwrite a peer's pinned overlayNodeStableId
    if (
      existing?.overlayNodeStableId &&
      attestation.provider === 'overlay-whois' &&
      attestation.overlayNodeStableId !== existing.overlayNodeStableId
    ) {
      this.#auditLog.append({
        event: 'overlay.node_id_mismatch',
        decision: 'deny',
        actor: attestation.deviceHostId,
        details: {
          expectedOverlayNodeStableId: existing.overlayNodeStableId,
          actualOverlayNodeStableId: attestation.overlayNodeStableId,
          reason: 'enroll_pin_overwrite_blocked',
        },
      });
      throw new Error(
        `OVERLAY_NODE_MISMATCH: cannot overwrite pinned overlayNodeStableId "${existing.overlayNodeStableId}" for peer "${attestation.deviceHostId}" with "${attestation.overlayNodeStableId}".`,
      );
    }

    const allowedWorkspaces: string[] =
      existing?.allowedWorkspaces && existing.allowedWorkspaces.length > 0
        ? [...existing.allowedWorkspaces]
        : this.#policy.unrestrictedTurbo ||
            this.#policy.allowArbitraryCwd ||
            this.#policy.workspaces.length === 0
          ? ['*']
          : this.#policy.workspaces.map((w) => w.id);

    const enrolledVia =
      existing?.enrolledVia ??
      (attestation.provider === 'google-oidc-broker' ? 'google_oidc_auto' : 'overlay_whois_auto');

    // Preserve explicit prior manual/promoted turbo grant if already present; otherwise never raise above existing or autoMaxMode
    const preservePromotedTurbo =
      existing !== undefined &&
      (existing.enrolledVia === 'manual_pairing' ||
        existing.enrolledVia === 'manual_promoted' ||
        existing.enrolledVia === undefined ||
        Boolean(existing.turboPromotedAt));
    const effectivePeerMaxMode: PermissionMode = preservePromotedTurbo
      ? existing.maxAllowedMode
      : existing !== undefined &&
          PERMISSION_MODE_RANK[existing.maxAllowedMode] < PERMISSION_MODE_RANK[autoMaxMode]
        ? existing.maxAllowedMode
        : autoMaxMode;

    const sameOwner =
      existing?.sameOwner === true ||
      isSameOwnerPrincipal(attestation.principal, this.#policy.enrollment?.ownerIdentity);

    const nowIso = new Date(nowMs).toISOString();
    const peerRecord = TrustedPeerPolicySchema.parse({
      ...(existing ?? {}),
      peerHostId: attestation.deviceHostId,
      label:
        peerLabel?.trim() ||
        existing?.label ||
        attestation.principal.email ||
        attestation.deviceHostId,
      publicKeyPem: attestation.devicePublicKeyPem,
      maxAllowedMode: effectivePeerMaxMode,
      allowedWorkspaces,
      revoked: false,
      identityProvider: attestation.provider,
      identityIss: attestation.principal.iss,
      identitySub: attestation.principal.sub,
      ...(sameOwner ? { sameOwner: true } : {}),
      ...(attestation.principal.email !== undefined
        ? { identityEmail: attestation.principal.email }
        : {}),
      ...(attestation.principal.hd !== undefined ? { identityHd: attestation.principal.hd } : {}),
      ...(existing?.overlayNodeStableId !== undefined
        ? { overlayNodeStableId: existing.overlayNodeStableId }
        : attestation.provider === 'overlay-whois'
          ? { overlayNodeStableId: attestation.overlayNodeStableId }
          : {}),
      enrolledVia,
      enrolledAt: existing?.enrolledAt ?? nowIso,
    }) as TrustedPeerPolicy;

    const nextPeers = [...this.#policy.trustedPeers];
    const created = existingIdx < 0;
    if (created) {
      nextPeers.push(peerRecord);
    } else {
      nextPeers[existingIdx] = peerRecord;
    }

    const nextPolicy: HostPolicy = {
      ...this.#policy,
      trustedPeers: nextPeers,
    };
    if (policyPath) {
      saveHostPolicy(policyPath, nextPolicy);
    }
    this.#policy = nextPolicy;

    this.#auditLog.append({
      event: 'peer.auto_enrolled',
      effectiveMode: autoMaxMode,
      decision: 'allow',
      actor: attestation.deviceHostId,
      details: {
        peerHostId: attestation.deviceHostId,
        provider: attestation.provider,
        enrolledVia,
        autoMaxMode,
        matchedBy: match.matchedBy,
        identitySub: attestation.principal.sub,
        identityEmail: attestation.principal.email ?? null,
        identityHd: attestation.principal.hd ?? null,
        overlayNodeStableId:
          attestation.provider === 'overlay-whois' ? attestation.overlayNodeStableId : null,
        created,
      },
    });

    return {
      peer: peerRecord,
      autoMaxMode,
      matchedBy: match.matchedBy,
      created,
    };
  }

  findWorkspace(workspaceId?: string): WorkspaceExport {
    if (workspaceId) {
      const ws = this.#policy.workspaces.find((w) => w.id === workspaceId);
      if (!ws) {
        throw new Error(`Workspace "${workspaceId}" is not allowlisted on host "${this.#policy.hostId}".`);
      }
      return ws;
    }
    if (this.#policy.workspaces.length === 1) {
      return this.#policy.workspaces[0]!;
    }
    if (this.#policy.workspaces.length === 0) {
      throw new Error(`No allowlisted workspaces are configured on host "${this.#policy.hostId}".`);
    }
    throw new Error(
      `Multiple allowlisted workspaces exist on host "${this.#policy.hostId}"; specify workspaceId explicitly.`,
    );
  }

  verifyPeerAndLease(
    lease: CapabilityLease,
    opts: {
      readonly workspaceId?: string | undefined;
      readonly isolationMode?: IsolationMode | undefined;
      readonly nowMs?: number | undefined;
      readonly localSelfPeer?: TrustedPeerPolicy | undefined;
    } = {},
  ): TrustedPeerPolicy {
    const peer =
      opts.localSelfPeer && lease.issuerHostId === opts.localSelfPeer.peerHostId
        ? opts.localSelfPeer
        : this.findTrustedPeer(lease.issuerHostId);
    if (!peer) {
      this.#auditLog.append({
        event: 'lease.rejected',
        decision: 'deny',
        details: {
          issuerHostId: lease.issuerHostId,
          leaseId: lease.leaseId,
          reason: 'untrusted_peer',
        },
      });
      throw new Error(`Untrusted peer "${lease.issuerHostId}": not present in host-policy trustedPeers.`);
    }
    if (peer.revoked || this.isPeerRevoked(lease.issuerHostId)) {
      this.#auditLog.append({
        event: 'lease.rejected',
        decision: 'deny',
        details: {
          issuerHostId: lease.issuerHostId,
          leaseId: lease.leaseId,
          reason: 'peer_revoked',
        },
      });
      throw new Error(
        `PEER_REVOKED: Peer "${lease.issuerHostId}" has been revoked on host "${this.#policy.hostId}".`,
      );
    }
    if (this.isLeaseRevoked(lease.leaseId)) {
      this.#auditLog.append({
        event: 'lease.rejected',
        decision: 'deny',
        details: {
          issuerHostId: lease.issuerHostId,
          leaseId: lease.leaseId,
          reason: 'lease_revoked',
        },
      });
      throw new Error(
        `LEASE_REVOKED: CapabilityLease "${lease.leaseId}" has been revoked on host "${this.#policy.hostId}".`,
      );
    }

    const leaseCheck = verifyCapabilityLease(lease, {
      expectedSubjectHostId: this.#policy.hostId,
      expectedIssuerPublicKeyPem: peer.publicKeyPem,
      ...(opts.nowMs !== undefined ? { nowMs: opts.nowMs } : {}),
    });
    if (!leaseCheck.valid) {
      this.#auditLog.append({
        event: 'lease.rejected',
        decision: 'deny',
        details: {
          issuerHostId: lease.issuerHostId,
          leaseId: lease.leaseId,
          reason: leaseCheck.reason ?? 'invalid_lease',
        },
      });
      throw new Error(`Invalid CapabilityLease: ${leaseCheck.reason}`);
    }

    if (opts.workspaceId) {
      const peerAllowsWs =
        peer.allowedWorkspaces.includes('*') || peer.allowedWorkspaces.includes(opts.workspaceId);
      if (!peerAllowsWs) {
        throw new Error(
          `Peer "${peer.peerHostId}" is not authorized for workspace "${opts.workspaceId}".`,
        );
      }
      const leaseAllowsWs =
        lease.allowedWorkspaces.includes('*') || lease.allowedWorkspaces.includes(opts.workspaceId);
      if (!leaseAllowsWs) {
        throw new Error(
          `CapabilityLease "${lease.leaseId}" does not allow workspace "${opts.workspaceId}".`,
        );
      }
    }

    if (opts.isolationMode && !lease.allowedIsolations.includes(opts.isolationMode)) {
      throw new Error(
        `CapabilityLease "${lease.leaseId}" does not allow isolationMode "${opts.isolationMode}".`,
      );
    }

    return peer;
  }

  #synthesizeCwdWorkspace(targetCwd: string): WorkspaceExport {
    const resolvedCwd = resolve(targetCwd);
    if (isForbiddenSystemPath(resolvedCwd)) {
      throw new Error(`Refused: cwd "${resolvedCwd}" targets a forbidden system or configuration directory.`);
    }
    if (this.#policy.unrestrictedTurbo !== true && dirname(resolvedCwd) === resolvedCwd) {
      throw new Error(`Refused: filesystem root "${resolvedCwd}" cannot be used as workspace cwd without unrestrictedTurbo.`);
    }
    return {
      id: 'cwd',
      rootPath: resolvedCwd,
      isGitRepo: isGitRepository(resolvedCwd),
      allowedIsolations: ['worktree', 'folder', 'none'],
      maxAllowedMode: this.#policy.maxAllowedMode,
      allowTurbo: this.#policy.allowTurbo,
      allowArtifactRead: true,
      allowContextStage: true,
      allowEphemeralBranchPush: false,
    };
  }

  resolveWorkspaceForSession(
    workspaceId?: string,
    cwd?: string,
  ): { readonly workspace: WorkspaceExport; readonly synthesized: boolean } {
    const allowArbitrary =
      this.#policy.unrestrictedTurbo === true || this.#policy.allowArbitraryCwd === true;

    if (cwd !== undefined && cwd.trim().length > 0) {
      if (!allowArbitrary) {
        throw new Error(
          `Arbitrary cwd is disabled on host "${this.#policy.hostId}" (allowArbitraryCwd=false).`,
        );
      }
      return {
        workspace: this.#synthesizeCwdWorkspace(cwd.trim()),
        synthesized: true,
      };
    }

    if (workspaceId) {
      const ws = this.#policy.workspaces.find((w) => w.id === workspaceId);
      if (ws) {
        return { workspace: ws, synthesized: false };
      }
      if ((workspaceId === '*' || workspaceId === 'cwd') && allowArbitrary) {
        return {
          workspace: this.#synthesizeCwdWorkspace(homedir()),
          synthesized: true,
        };
      }
      throw new Error(
        `Workspace "${workspaceId}" is not allowlisted on host "${this.#policy.hostId}".`,
      );
    }

    if (this.#policy.workspaces.length === 1) {
      return { workspace: this.#policy.workspaces[0]!, synthesized: false };
    }
    if (allowArbitrary) {
      return {
        workspace: this.#synthesizeCwdWorkspace(homedir()),
        synthesized: true,
      };
    }
    if (this.#policy.workspaces.length === 0) {
      throw new Error(`No allowlisted workspaces are configured on host "${this.#policy.hostId}".`);
    }
    throw new Error(
      `Multiple allowlisted workspaces exist on host "${this.#policy.hostId}"; specify workspaceId explicitly.`,
    );
  }

  authorizeSessionCreate(input: AuthorizeSessionCreateInput): AuthorizeSessionCreateResult {
    const { workspace, synthesized } = this.resolveWorkspaceForSession(
      input.workspaceId,
      input.cwd,
    );
    const peer = this.verifyPeerAndLease(input.lease, {
      workspaceId: synthesized ? '*' : workspace.id,
      isolationMode: input.isolationMode,
      nowMs: input.nowMs,
      localSelfPeer: input.localSelfPeer,
    });

    if (!workspace.allowedIsolations.includes(input.isolationMode)) {
      throw new Error(
        `Isolation mode "${input.isolationMode}" is not allowed for workspace "${workspace.id}".`,
      );
    }

    if (
      this.#policy.maxConcurrentSessions > 0 &&
      input.activeSessionCount >= this.#policy.maxConcurrentSessions
    ) {
      throw new Error(
        `Host "${this.#policy.hostId}" reached maxConcurrentSessions (${this.#policy.maxConcurrentSessions}).`,
      );
    }

    const nextDepth = Math.max(
      input.originDepth,
      input.delegationChain.length > 0 ? input.delegationChain.length + 1 : 0,
    );
    const effectiveMaxDepth = minPositive(input.lease.maxDepth, this.#policy.maxDepth);
    if (effectiveMaxDepth > 0 && nextDepth > effectiveMaxDepth) {
      throw new Error(
        `Delegation depth ${nextDepth} exceeds hard cap ${effectiveMaxDepth}.`,
      );
    }

    const modeRes = computeEffectiveMode({
      callerMode: input.callerMode,
      requestedMode: input.requestedMode,
      lease: input.lease,
      hostPolicy: this.#policy,
      workspacePolicy: synthesized ? undefined : workspace,
      trustedPeer: peer,
      delegationDepth: nextDepth,
      delegationChain: input.delegationChain,
    });

    const effectiveMode = modeRes.effectiveMode;
    const notInherited = [...modeRes.notInherited];

    // CRITICAL SECURITY INVARIANT:
    // - Full Unrestricted Turbo ONLY activates when `effectiveMode === 'turbo'` AND `unrestrictedTurbo === true`.
    // - Keep `--sandbox` enabled unless `effectiveMode === 'turbo'` AND (`allowUnsandboxedTurbo === true` OR `unrestrictedTurbo === true`).
    const unrestrictedTurbo =
      effectiveMode === 'turbo' && this.#policy.unrestrictedTurbo === true;
    const useSandbox = !(
      effectiveMode === 'turbo' &&
      (this.#policy.allowUnsandboxedTurbo === true || this.#policy.unrestrictedTurbo === true)
    );

    this.#auditLog.append({
      event: 'session.authorized',
      effectiveMode,
      decision: 'allow',
      actor: peer.peerHostId,
      details: {
        leaseId: input.lease.leaseId,
        workspaceId: workspace.id,
        workspaceRoot: workspace.rootPath,
        synthesizedWorkspace: synthesized,
        isolationMode: input.isolationMode,
        callerMode: input.callerMode,
        requestedMode: input.requestedMode,
        notInherited,
        useSandbox,
        unrestrictedTurbo,
        delegationDepth: nextDepth,
      },
    });

    return {
      peer,
      workspace,
      synthesizedWorkspace: synthesized,
      effectiveMode,
      notInherited,
      useSandbox,
      unrestrictedTurbo,
    };
  }

  /**
   * Sovereign fail-closed gate for `session/pushEphemeralBranch`.
   *
   * - Requires `isolationMode === 'worktree'` and a valid `swarmContext`.
   * - Allowlisted workspace sessions require explicit `workspace.allowEphemeralBranchPush === true`.
   * - Arbitrary `cwd` sessions require BOTH `hostPolicy.unrestrictedTurbo === true` AND explicit
   *   `hostPolicy.allowEphemeralBranchPush === true` (default `false` even on unrestrictedTurbo).
   * - Strictly pins target remote to the host/workspace `allowedPushRemote` (default `'origin'`).
   */
  authorizeEphemeralBranchPush(
    input: AuthorizeEphemeralBranchPushInput,
  ): AuthorizeEphemeralBranchPushResult {
    const deny = (reason: string, message: string, extra?: Record<string, unknown>): Error => {
      this.#auditLog.append({
        sessionId: input.sessionId,
        event: 'session.ephemeral_branch_push_rejected',
        effectiveMode: input.effectiveMode,
        decision: 'deny',
        ...(input.actorPeerHostId !== undefined ? { actor: input.actorPeerHostId } : {}),
        details: {
          workspaceId: input.workspace.id,
          synthesizedWorkspace: input.synthesizedWorkspace,
          isolationMode: input.isolationMode,
          reason,
          ...(extra ?? {}),
        },
      });
      return new Error(`EPHEMERAL_PUSH_NOT_ALLOWED: ${message}`);
    };

    if (input.isolationMode !== 'worktree') {
      throw deny(
        'isolation_not_worktree',
        `Session "${input.sessionId}" uses isolationMode="${input.isolationMode}"; ephemeral branch push requires isolationMode="worktree".`,
      );
    }

    if (!input.swarmContext) {
      throw deny(
        'missing_swarm_context',
        `Session "${input.sessionId}" has no swarmContext; ephemeral branch push requires valid swarmId and workerName.`,
      );
    }

    const parsedCtx = SwarmSessionContextSchema.safeParse(input.swarmContext);
    if (!parsedCtx.success) {
      throw deny(
        'invalid_swarm_context',
        `Session "${input.sessionId}" has invalid swarmContext: ${parsedCtx.error.message}`,
      );
    }

    let branchName: string;
    try {
      branchName = validateEphemeralSwarmBranchName(
        parsedCtx.data.swarmId,
        parsedCtx.data.workerName,
      );
    } catch (err) {
      throw deny(
        'invalid_branch_name',
        err instanceof Error ? err.message : 'Invalid ephemeral swarm branch name.',
        {
          swarmId: parsedCtx.data.swarmId,
          workerName: parsedCtx.data.workerName,
        },
      );
    }

    let configuredRemoteRaw: string;
    if (!input.synthesizedWorkspace) {
      const liveWs = this.#policy.workspaces.find((w) => w.id === input.workspace.id);
      if (!liveWs || liveWs.allowEphemeralBranchPush !== true) {
        throw deny(
          'workspace_ephemeral_push_disabled',
          `Workspace "${input.workspace.id}" on host "${this.#policy.hostId}" does not allow ephemeral branch push (allowEphemeralBranchPush=false).`,
        );
      }
      configuredRemoteRaw =
        liveWs.allowedPushRemote ?? this.#policy.allowedPushRemote ?? 'origin';
    } else {
      if (
        this.#policy.unrestrictedTurbo !== true ||
        this.#policy.allowEphemeralBranchPush !== true
      ) {
        throw deny(
          'host_ephemeral_push_disabled',
          `Arbitrary cwd sessions on host "${this.#policy.hostId}" require both hostPolicy.unrestrictedTurbo=true and hostPolicy.allowEphemeralBranchPush=true.`,
        );
      }
      configuredRemoteRaw = this.#policy.allowedPushRemote ?? 'origin';
    }

    let allowedRemote: string;
    try {
      allowedRemote = validateGitRemoteName(configuredRemoteRaw);
    } catch (err) {
      throw deny(
        'invalid_configured_remote',
        err instanceof Error ? err.message : `Invalid configured allowedPushRemote "${configuredRemoteRaw}".`,
        { allowedPushRemote: configuredRemoteRaw },
      );
    }

    if (input.requestedRemoteName !== undefined) {
      let requestedRemote: string;
      try {
        requestedRemote = validateGitRemoteName(input.requestedRemoteName);
      } catch (err) {
        throw deny(
          'invalid_requested_remote',
          err instanceof Error
            ? err.message
            : `Invalid requested Git remote "${String(input.requestedRemoteName)}".`,
          { requestedRemoteName: String(input.requestedRemoteName), allowedPushRemote: allowedRemote },
        );
      }
      if (requestedRemote !== allowedRemote) {
        throw deny(
          'unapproved_remote',
          `Requested Git remote "${requestedRemote}" does not match configured allowedPushRemote "${allowedRemote}".`,
          { requestedRemoteName: requestedRemote, allowedPushRemote: allowedRemote },
        );
      }
    }

    return {
      branchName,
      remoteName: allowedRemote,
    };
  }

  checkRateLimit(sessionId: string, lease: CapabilityLease, nowMs?: number): void {
    const maxPerHour = minPositive(
      this.#policy.rateLimitMessagesPerHour,
      lease.maxMessagesPerHour,
    );
    if (maxPerHour <= 0) {
      return;
    }

    let limiter = this.#rateLimiter;
    if (
      this.#policy.rateLimitMessagesPerHour <= 0 ||
      maxPerHour < this.#policy.rateLimitMessagesPerHour
    ) {
      const existing = this.#sessionLimiters.get(sessionId);
      if (existing && existing.max === maxPerHour) {
        limiter = existing.limiter;
      } else {
        limiter = new SlidingWindowRateLimiter(maxPerHour, 60 * 60 * 1000);
        this.#sessionLimiters.set(sessionId, { max: maxPerHour, limiter });
      }
    }

    const decision = limiter.checkAndRecord(sessionId, nowMs);
    if (!decision.allowed) {
      this.#auditLog.append({
        sessionId,
        event: 'rate_limit.exceeded',
        decision: 'deny',
        details: {
          maxPerHour,
          resetAt: new Date(decision.resetAtMs).toISOString(),
        },
      });
      throw new Error(
        `Rate limit exceeded for session "${sessionId}" (limit: ${maxPerHour} messages / 60m; resets at ${new Date(decision.resetAtMs).toISOString()}).`,
      );
    }
  }

  checkIdempotency<TResult = unknown>(
    source: string,
    requestId: string,
    payload: unknown,
    nowMs?: number,
  ): IdempotencyCheckResult<TResult> {
    const res = this.#idempotencyCache.check(source, requestId, payload, nowMs) as IdempotencyCheckResult<TResult>;
    if (res.status === 'conflict') {
      this.#auditLog.append({
        event: 'idempotency.conflict',
        decision: 'deny',
        actor: source,
        details: { requestId, reason: res.reason },
      });
      throw new Error(res.reason);
    }
    return res;
  }

  storeIdempotency(
    source: string,
    requestId: string,
    payload: unknown,
    result: unknown,
    nowMs?: number,
  ): void {
    this.#idempotencyCache.store(source, requestId, payload, result, nowMs);
  }

  /**
   * Evaluates EVERY intercepted ACP permission/elicitation prompt across ALL modes
   * (including `turbo`) and appends an immutable audit log entry before returning.
   */
  evaluateDriverPermission(
    sessionCtx: PermissionSessionContext,
    prompt: DriverPermissionPrompt,
  ): PermissionEvaluationResult {
    // Defense-in-depth: resolve deepest existing ancestor for non-existent leaf paths so symlinks cannot escape
    let expandedPaths: string[] | undefined;
    if (prompt.affectedPaths && prompt.affectedPaths.length > 0) {
      const set = new Set<string>();
      for (const p of prompt.affectedPaths) {
        set.add(p);
        if (!p.includes('\0')) {
          set.add(resolveAncestorRealPath(p, sessionCtx.workingDir));
        }
      }
      expandedPaths = [...set];
    }

    let result = evaluatePermissionRequest(
      sessionCtx.effectiveMode,
      {
        kind: prompt.kind,
        toolName: prompt.toolName,
        commandLine: prompt.commandLine,
        affectedPaths: expandedPaths,
      },
      this.#policy,
      sessionCtx.workingDir,
    );

    if (
      result.action === 'allow' &&
      (sessionCtx.effectiveMode !== 'turbo' || this.#policy.unrestrictedTurbo !== true) &&
      prompt.kind === 'tool_permission' &&
      /^(?:bash|sh|shell|exec|terminal|powershell|pwsh|cmd|run_command|command)$/i.test(
        prompt.toolName,
      ) &&
      (!prompt.commandLine || !prompt.commandLine.trim())
    ) {
      result = {
        action: 'ask_human',
        reason: 'sandbox_auto_escalation',
        matchedRule: 'missing_shell_command_line',
      };
    }

    this.#auditLog.append({
      sessionId: sessionCtx.sessionId,
      event: 'permission.evaluated',
      effectiveMode: sessionCtx.effectiveMode,
      decision: result.action,
      details: {
        promptId: prompt.promptId,
        turnId: prompt.turnId,
        kind: prompt.kind,
        sourceAgent: prompt.sourceAgent,
        toolName: prompt.toolName,
        toolSummary: prompt.toolSummary,
        reason: result.reason,
        ...(result.matchedRule !== undefined ? { matchedRule: result.matchedRule } : {}),
        ...(prompt.affectedPaths !== undefined ? { affectedPaths: prompt.affectedPaths } : {}),
        ...(prompt.commandLine !== undefined
          ? { commandLinePreview: prompt.commandLine.slice(0, 512) }
          : {}),
      },
    });

    return result;
  }

  /**
   * Verifies a human-signed `ApprovalDecision`.
   * Rejects any non-human actor (e.g. `'llm'` or `'policy_timeout'`), untrusted signers,
   * revoked peers, or invalid Ed25519 signatures.
   */
  verifyHumanApprovalDecision(decision: ApprovalDecision): void {
    const allowAgentApproval =
      normalizeAgentControlPolicy(this.#policy.agentControlPolicy) === 'unrestricted';
    const isPermittedActor =
      HUMAN_APPROVAL_ACTORS.has(decision.actor) ||
      (allowAgentApproval && decision.actor === 'mcp_agent');

    if (!isPermittedActor) {
      this.#auditLog.append({
        sessionId: decision.sessionId,
        event: 'approval.rejected',
        decision: 'deny',
        actor: String(decision.actor),
        details: { approvalId: decision.approvalId, reason: 'non_human_actor' },
      });
      throw new Error(
        `Approval rejected: actor "${String(decision.actor)}" is not a permitted approval actor (agentControlPolicy="${normalizeAgentControlPolicy(this.#policy.agentControlPolicy)}").`,
      );
    }

    if (decision.hostId !== this.#policy.hostId) {
      throw new Error(
        `ApprovalDecision hostId "${decision.hostId}" does not match this host "${this.#policy.hostId}".`,
      );
    }

    // Permit either a trusted paired peer key OR this host's own local key (human running CLI on remote host)
    let expectedPubKey: string;
    if (decision.signerHostId === this.#policy.hostId) {
      expectedPubKey = this.#hostPublicKeyPem;
    } else {
      const peer = this.findTrustedPeer(decision.signerHostId);
      if (!peer || peer.revoked || this.isPeerRevoked(decision.signerHostId)) {
        this.#auditLog.append({
          sessionId: decision.sessionId,
          event: 'approval.rejected',
          decision: 'deny',
          actor: decision.signerHostId,
          details: { approvalId: decision.approvalId, reason: 'untrusted_or_revoked_signer' },
        });
        throw new Error(
          `Approval rejected: signer "${decision.signerHostId}" is not an active trusted peer.`,
        );
      }
      expectedPubKey = peer.publicKeyPem;
    }

    const check = verifyApprovalDecision(decision, expectedPubKey, {
      allowAgentActor: allowAgentApproval,
    });
    if (!check.valid) {
      this.#auditLog.append({
        sessionId: decision.sessionId,
        event: 'approval.rejected',
        decision: 'deny',
        actor: decision.signerHostId,
        details: { approvalId: decision.approvalId, reason: check.reason ?? 'invalid_signature' },
      });
      throw new Error(`Invalid human ApprovalDecision signature: ${check.reason}`);
    }
  }
}
