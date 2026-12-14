import { z } from 'zod';

// ---------------------------------------------------------------------------
// Stage 4: VS Code Agent Host Protocol (AHP v1.1 / v1.2) Wire Schemas & Reducer
//
// Pure TypeScript + Zod v4 contracts with zero external dependencies,
// strict SSRF URL validation, and deterministic monotonic-seq state reduction.
// ---------------------------------------------------------------------------

export const AHP_SUPPORTED_PROTOCOL_VERSIONS = ['1.2.0', '1.1.0', '1.0.0'] as const;
export const MAX_AHP_FRAME_BYTES = 2 * 1024 * 1024; // 2 MiB JSON-RPC frame cap
export const DEFAULT_AHP_TIMEOUT_MS = 30_000;
export const MAX_AHP_TURN_TEXT_CHARS = 512 * 1024; // 512 KiB bounded turn accumulator
export const MAX_AHP_MODIFIED_FILES = 512;

const AhpIdSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-zA-Z0-9._-]+$/);

const AhpEnvVarNameSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z_][A-Za-z0-9_]*$/);

// ---------------------------------------------------------------------------
// Strict SSRF Validation for Outbound AHP WebSocket Targets
// ---------------------------------------------------------------------------

function unbracketHost(hostname: string): string {
  const lower = hostname.toLowerCase();
  return lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
}

/**
 * Parses an IPv6 literal (including `::` compression and optional dotted-quad
 * IPv4 tail) into 8 exact 16-bit hextets, or returns `null` if not an IPv6 literal.
 */
function parseIpv6Hextets(rawHost: string): number[] | null {
  if (!rawHost.includes(':')) return null;
  if (rawHost.includes('%')) return null;

  let host = rawHost;
  // Convert optional dotted-quad IPv4 tail (e.g., ::ffff:169.254.169.254) into two 16-bit hex groups
  const lastColon = host.lastIndexOf(':');
  const tail = host.slice(lastColon + 1);
  if (tail.includes('.')) {
    const octets = tail.split('.');
    if (octets.length !== 4) return null;
    const nums = octets.map((o) => (/^\d{1,3}$/.test(o) ? Number.parseInt(o, 10) : -1));
    if (nums.some((n) => n < 0 || n > 255)) return null;
    const hi = ((nums[0]! << 8) | nums[1]!).toString(16);
    const lo = ((nums[2]! << 8) | nums[3]!).toString(16);
    host = `${host.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const parts = host.split('::');
  if (parts.length > 2) return null;

  const parseGroups = (seg: string): number[] | null => {
    if (seg === '') return [];
    const tokens = seg.split(':');
    const out: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      out.push(Number.parseInt(tok, 16));
    }
    return out;
  };

  if (parts.length === 1) {
    const groups = parseGroups(parts[0]!);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseGroups(parts[0]!);
  const right = parseGroups(parts[1]!);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isBlockedIpv4Octets(a: number, b: number, c: number, d: number): string | null {
  if (a === 0 && b === 0 && c === 0 && d === 0) return 'unspecified';
  if (a === 169 && b === 254) return 'link-local/metadata';
  if (a === 100 && b === 100 && c === 100 && d === 200) return 'cloud metadata';
  return null;
}

export interface ValidateRemoteSsrfUrlOptions {
  readonly allowedProtocols: readonly string[];
  readonly allowLoopbackPlaintext?: boolean | undefined;
  readonly plaintextProtocols?: readonly string[] | undefined;
  readonly label?: string | undefined;
}

/**
 * Validates an outbound remote endpoint URL against SSRF and plaintext-transport rules:
 * - Restricts schemes to `allowedProtocols`; embedded credentials and fragments are rejected.
 * - Trailing-dot metadata FQDNs (`metadata.google.internal.`, `metadata.goog.`, etc.),
 *   unspecified (`0.0.0.0`, `::`), link-local (`169.254.*`, `fe80::/10`), cloud IMDS
 *   (`100.100.100.200`, `fd00:ec2::254`), and IPv6-embedded IPv4 encodings
 *   (IPv4-mapped `::ffff:0:0/96`, RFC 2765 IPv4-translated `::ffff:0:0:0/96`,
 *   IPv4-compatible `::/96`, RFC 6052 NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`) are ALWAYS rejected.
 * - Plaintext schemes (`ws:` or `http:`) are strictly forbidden unless `allowLoopbackPlaintext === true`
 *   AND the hostname is strictly `127.0.0.1`, `::1`, or `localhost`.
 */
export function validateRemoteSsrfUrl(rawUrl: string, opts: ValidateRemoteSsrfUrlOptions): URL {
  const label = opts.label ?? 'URL';
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error(`${label} must be a non-empty string.`);
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${label} is not a valid absolute URL.`);
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error(`${label} must not contain embedded credentials.`);
  }
  if (parsed.hash !== '') {
    throw new Error(`${label} must not contain a URL fragment.`);
  }
  if (!opts.allowedProtocols.includes(parsed.protocol)) {
    throw new Error(
      `${label} must use ${opts.allowedProtocols.join(' or ')} (got "${parsed.protocol}").`,
    );
  }

  const host = unbracketHost(parsed.hostname);
  const hostNoTrailingDot = host.replace(/\.+$/, '');
  if (!hostNoTrailingDot) {
    throw new Error(`SSRF protection rejected empty/invalid ${label} host "${host}".`);
  }

  // Reject zone-scoped IPv6 literals or embedded percent-encoding in hostnames
  if (hostNoTrailingDot.includes('%')) {
    throw new Error(`SSRF protection rejected zone-scoped ${label} host "${host}".`);
  }

  // Metadata FQDNs (with or without trailing DNS root dot)
  if (
    hostNoTrailingDot === 'metadata.google.internal' ||
    hostNoTrailingDot.endsWith('.metadata.google.internal') ||
    hostNoTrailingDot === 'metadata.goog' ||
    hostNoTrailingDot.endsWith('.metadata.goog') ||
    hostNoTrailingDot === 'metadata.azure.internal' ||
    hostNoTrailingDot === 'instance-data'
  ) {
    throw new Error(`SSRF protection rejected cloud metadata ${label} host "${host}".`);
  }

  // IPv4 literal checks (Node WHATWG URL normalizes decimal/hex/octal IPv4 to dotted-quad)
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(hostNoTrailingDot);
  if (ipv4Match) {
    const a = Number.parseInt(ipv4Match[1]!, 10);
    const b = Number.parseInt(ipv4Match[2]!, 10);
    const c = Number.parseInt(ipv4Match[3]!, 10);
    const d = Number.parseInt(ipv4Match[4]!, 10);
    const blockedReason = isBlockedIpv4Octets(a, b, c, d);
    if (blockedReason) {
      throw new Error(`SSRF protection rejected ${blockedReason} ${label} host "${host}".`);
    }
  }

  // IPv6 literal checks (exact 8-hextet normalization covering all RFC encodings)
  if (hostNoTrailingDot.includes(':')) {
    const g = parseIpv6Hextets(hostNoTrailingDot);
    if (!g) {
      throw new Error(`SSRF protection rejected malformed IPv6 ${label} host "${host}".`);
    }
    if (g.every((h) => h === 0)) {
      throw new Error(`SSRF protection rejected unspecified ${label} host "${host}".`);
    }
    // fe80::/10 link-local
    if ((g[0]! & 0xffc0) === 0xfe80) {
      throw new Error(`SSRF protection rejected link-local IPv6 ${label} host "${host}".`);
    }
    // AWS EC2 IPv6 IMDS: fd00:ec2::254
    if (
      g[0] === 0xfd00 &&
      g[1] === 0x0ec2 &&
      g[2] === 0 &&
      g[3] === 0 &&
      g[4] === 0 &&
      g[5] === 0 &&
      g[6] === 0 &&
      g[7] === 0x0254
    ) {
      throw new Error(`SSRF protection rejected AWS EC2 IPv6 metadata ${label} host "${host}".`);
    }

    const isIpv4Mapped =
      g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff;
    const isIpv4Translated =
      g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0;
    const isIpv4Compatible =
      g[0] === 0 &&
      g[1] === 0 &&
      g[2] === 0 &&
      g[3] === 0 &&
      g[4] === 0 &&
      g[5] === 0 &&
      !(g[6] === 0 && g[7] === 1);
    const isNat64 =
      g[0] === 0x0064 &&
      g[1] === 0xff9b &&
      ((g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) || g[2] === 0x0001);

    if (isIpv4Mapped || isIpv4Translated || isIpv4Compatible || isNat64) {
      const a = (g[6]! >> 8) & 0xff;
      const b = g[6]! & 0xff;
      const c = (g[7]! >> 8) & 0xff;
      const d = g[7]! & 0xff;
      const blockedReason = isBlockedIpv4Octets(a, b, c, d);
      if (blockedReason) {
        throw new Error(
          `SSRF protection rejected IPv6-embedded ${blockedReason} ${label} host "${host}".`,
        );
      }
    }
  }

  const plaintextSchemes = opts.plaintextProtocols ?? ['ws:', 'http:'];
  if (plaintextSchemes.includes(parsed.protocol)) {
    if (!opts.allowLoopbackPlaintext) {
      throw new Error(
        `Plaintext ${parsed.protocol} ${label} is forbidden without explicit loopback allow (host "${host}").`,
      );
    }
    const isStrictLoopback = host === '127.0.0.1' || host === '::1' || host === 'localhost';
    if (!isStrictLoopback) {
      throw new Error(
        `Plaintext ${parsed.protocol} with loopback allow is strictly limited to 127.0.0.1, ::1, or localhost (got "${host}").`,
      );
    }
  }

  return parsed;
}

/**
 * Validates an outbound AHP WebSocket URL against SSRF and plaintext-transport rules.
 */
export function validateAhpWsUrl(rawUrl: string, allowWsLocalhost: boolean): URL {
  return validateRemoteSsrfUrl(rawUrl, {
    allowedProtocols: ['wss:', 'ws:'],
    allowLoopbackPlaintext: allowWsLocalhost,
    plaintextProtocols: ['ws:'],
    label: 'AHP endpointUrl',
  });
}

// ---------------------------------------------------------------------------
// Config Schemas
// ---------------------------------------------------------------------------

export const AhpTargetConfigSchema = z
  .object({
    id: AhpIdSchema,
    label: z.string().trim().min(1).max(128),
    transport: z.enum(['ws', 'stdio']),
    endpointUrl: z.string().max(2048).optional(),
    allowWsLocalhost: z.boolean().optional(),
    command: z.string().max(4096).optional(),
    args: z.array(z.string().max(4096)).max(64).optional(),
    authEnvVar: AhpEnvVarNameSchema.optional(),
    protocolVersions: z.array(z.string().trim().min(1).max(32)).min(1).max(8).optional(),
    timeoutMs: z.number().int().min(100).max(600_000).optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.transport === 'ws') {
      if (!val.endpointUrl || !val.endpointUrl.trim()) {
        ctx.addIssue({
          code: 'custom',
          path: ['endpointUrl'],
          message: 'AHP ws target requires a non-empty endpointUrl.',
        });
      } else {
        try {
          validateAhpWsUrl(val.endpointUrl, val.allowWsLocalhost === true);
        } catch (err) {
          ctx.addIssue({
            code: 'custom',
            path: ['endpointUrl'],
            message: err instanceof Error ? err.message : 'Invalid AHP WebSocket URL.',
          });
        }
      }
      if (val.command !== undefined) {
        ctx.addIssue({
          code: 'custom',
          path: ['command'],
          message: 'AHP ws target must not specify stdio field "command".',
        });
      }
      if (val.args !== undefined) {
        ctx.addIssue({
          code: 'custom',
          path: ['args'],
          message: 'AHP ws target must not specify stdio field "args".',
        });
      }
    } else {
      if (!val.command || !val.command.trim()) {
        ctx.addIssue({
          code: 'custom',
          path: ['command'],
          message: 'AHP stdio target requires a non-empty command.',
        });
      }
      if (val.endpointUrl !== undefined) {
        ctx.addIssue({
          code: 'custom',
          path: ['endpointUrl'],
          message: 'AHP stdio target must not specify ws field "endpointUrl".',
        });
      }
      if (val.allowWsLocalhost !== undefined) {
        ctx.addIssue({
          code: 'custom',
          path: ['allowWsLocalhost'],
          message: 'AHP stdio target must not specify ws field "allowWsLocalhost".',
        });
      }
    }
  });
export type AhpTargetConfig = z.infer<typeof AhpTargetConfigSchema>;

export const AhpDriverConfigSchema = z
  .object({
    enabled: z.boolean(),
    targets: z
      .array(AhpTargetConfigSchema)
      .max(32)
      .refine((arr) => new Set(arr.map((t) => t.id)).size === arr.length, {
        message: 'drivers.ahp.targets must have unique target IDs.',
      }),
  })
  .strict();
export type AhpDriverConfig = z.infer<typeof AhpDriverConfigSchema>;

// ---------------------------------------------------------------------------
// AHP JSON-RPC 2.0 Wire Frame & Action Envelope Schemas
// ---------------------------------------------------------------------------

export const AhpServerCapabilitiesSchema = z.object({
  fork: z.boolean().optional(),
  steer: z.boolean().optional(),
  cancel: z.boolean().optional(),
  diffs: z.boolean().optional(),
  subagentApprovals: z.boolean().optional(),
  sandbox: z.boolean().optional(),
  replay: z.boolean().optional(),
});
export type AhpServerCapabilities = z.infer<typeof AhpServerCapabilitiesSchema>;

export const AhpInitializeResultSchema = z.object({
  protocolVersion: z.string().min(1).max(32),
  serverInfo: z
    .object({
      name: z.string().min(1).max(128),
      version: z.string().min(1).max(64).optional(),
    })
    .optional(),
  capabilities: AhpServerCapabilitiesSchema.optional(),
});
export type AhpInitializeResult = z.infer<typeof AhpInitializeResultSchema>;

export const AhpPermissionOptionSchema = z.object({
  optionId: z.string().min(1).max(64),
  label: z.string().min(1).max(128),
  kind: z.enum(['allow_once', 'allow_always', 'reject_once', 'reject_always']),
});

const AhpActionBase = {
  seq: z.number().int().nonnegative(),
  sessionId: z.string().min(1).max(128),
  turnId: z.string().min(1).max(128),
  timestamp: z.string().min(1).max(64).optional(),
};

export const AhpActionEnvelopeSchema = z.discriminatedUnion('type', [
  z.object({
    ...AhpActionBase,
    type: z.literal('chat/turnStarted'),
  }),
  z.object({
    ...AhpActionBase,
    type: z.literal('chat/delta'),
    text: z.string(),
    channel: z.enum(['message', 'thought']).optional(),
  }),
  z.object({
    ...AhpActionBase,
    type: z.literal('chat/toolCall'),
    toolCallId: z.string().min(1).max(128),
    toolName: z.string().min(1).max(128),
    status: z.enum(['pending', 'in_progress', 'completed', 'failed']),
    sourceAgent: z.enum(['primary', 'subagent']).optional(),
    subagentId: z.string().min(1).max(128).optional(),
    summary: z.string().max(1024).optional(),
    affectedPaths: z.array(z.string().max(1024)).max(64).optional(),
  }),
  z.object({
    ...AhpActionBase,
    type: z.literal('chat/diff'),
    path: z.string().min(1).max(1024),
    diff: z.string(),
  }),
  z.object({
    ...AhpActionBase,
    type: z.literal('chat/permissionRequested'),
    promptId: z.string().min(1).max(128),
    kind: z.enum(['tool_permission', 'elicitation']).default('tool_permission'),
    sourceAgent: z.enum(['primary', 'subagent']).default('primary'),
    subagentId: z.string().min(1).max(128).optional(),
    toolName: z.string().min(1).max(128).optional(),
    toolSummary: z.string().min(1).max(512),
    commandLine: z.string().max(4096).optional(),
    argumentsPreview: z.string().max(8192).default(''),
    affectedPaths: z.array(z.string().max(1024)).max(64).optional(),
    options: z.array(AhpPermissionOptionSchema).max(8).optional(),
  }),
  z.object({
    ...AhpActionBase,
    type: z.literal('chat/turnCompleted'),
    text: z.string().optional(),
    stopReason: z.string().max(128).optional(),
    modifiedFiles: z.array(z.string().max(1024)).max(512).optional(),
  }),
  z.object({
    ...AhpActionBase,
    type: z.literal('chat/turnFailed'),
    error: z.string().max(4096),
  }),
  z.object({
    ...AhpActionBase,
    type: z.literal('chat/turnCancelled'),
    reason: z.string().max(1024).optional(),
  }),
]);
export type AhpActionEnvelope = z.infer<typeof AhpActionEnvelopeSchema>;

export const AhpChannelSnapshotSchema = z.object({
  channel: z.string().min(1).max(256),
  seq: z.number().int().nonnegative(),
  state: z.record(z.string(), z.unknown()).optional(),
  pendingActions: z.array(AhpActionEnvelopeSchema).optional(),
});
export type AhpChannelSnapshot = z.infer<typeof AhpChannelSnapshotSchema>;

export const AhpSubscribeResultSchema = z.object({
  channel: z.string().min(1).max(256),
  seq: z.number().int().nonnegative(),
  snapshot: AhpChannelSnapshotSchema.optional(),
});
export type AhpSubscribeResult = z.infer<typeof AhpSubscribeResultSchema>;

export const AhpCreateSessionResultSchema = z.object({
  sessionId: z.string().min(1).max(128),
  channel: z.string().min(1).max(256).optional(),
  supportedModes: z.array(z.enum(['bridged', 'sandbox_auto', 'turbo'])).optional(),
  supportsSteer: z.boolean().optional(),
  supportsFork: z.boolean().optional(),
});
export type AhpCreateSessionResult = z.infer<typeof AhpCreateSessionResultSchema>;

// ---------------------------------------------------------------------------
// Deterministic Monotonic-Seq Pure Session Reducer (Reconnect Replay Safe)
// ---------------------------------------------------------------------------

export interface AhpSessionReducerState {
  readonly sessionId: string;
  readonly lastSeq: number;
  readonly activeTurnId: string | undefined;
  readonly turnText: string;
  readonly modifiedFiles: readonly string[];
  readonly status: 'idle' | 'running' | 'completed' | 'failed' | 'cancelled';
}

export function createInitialAhpSessionState(sessionId: string): AhpSessionReducerState {
  return {
    sessionId,
    lastSeq: -1,
    activeTurnId: undefined,
    turnText: '',
    modifiedFiles: [],
    status: 'idle',
  };
}

function appendBoundedTurnText(existing: string, delta: string): string {
  if (existing.length >= MAX_AHP_TURN_TEXT_CHARS) return existing;
  const remaining = MAX_AHP_TURN_TEXT_CHARS - existing.length;
  return delta.length <= remaining ? existing + delta : existing + delta.slice(0, remaining);
}

function clampTurnText(text: string): string {
  return text.length <= MAX_AHP_TURN_TEXT_CHARS
    ? text
    : text.slice(0, MAX_AHP_TURN_TEXT_CHARS);
}

function mergeBoundedFiles(
  existing: readonly string[],
  incoming: readonly string[] | undefined,
): readonly string[] {
  if (!incoming || incoming.length === 0) return existing;
  if (existing.length >= MAX_AHP_MODIFIED_FILES) return existing;
  const seen = new Set(existing);
  const out = [...existing];
  for (const f of incoming) {
    if (out.length >= MAX_AHP_MODIFIED_FILES) break;
    if (!seen.has(f)) {
      seen.add(f);
      out.push(f);
    }
  }
  return out;
}

/**
 * Pure reducer advancing session state strictly on matching `sessionId` and
 * monotonic `action.seq > state.lastSeq` (starting from `lastSeq: -1` so `seq: 0` is valid).
 * Enforces bounded `turnText` (512 KiB) and `modifiedFiles` (512 paths), resets per-turn
 * accumulators on new turns, and prevents stale-turn actions from clobbering an active turn.
 */
export function applyAhpActionToState(
  state: AhpSessionReducerState,
  action: AhpActionEnvelope,
): { readonly nextState: AhpSessionReducerState; readonly applied: boolean } {
  if (action.sessionId !== state.sessionId) {
    return { nextState: state, applied: false };
  }
  if (action.seq <= state.lastSeq) {
    return { nextState: state, applied: false };
  }

  const base = { ...state, lastSeq: action.seq };
  if (action.type === 'chat/turnStarted') {
    return {
      applied: true,
      nextState: {
        ...base,
        activeTurnId: action.turnId,
        turnText: '',
        modifiedFiles: [],
        status: 'running',
      },
    };
  }

  // Prevent stale actions for an older turn from clobbering a newer active turn
  if (
    state.status === 'running' &&
    state.activeTurnId !== undefined &&
    state.activeTurnId !== action.turnId
  ) {
    return { nextState: base, applied: false };
  }

  // Starting an implicit turn without an explicit chat/turnStarted resets prior turn buffers
  const isImplicitNewTurn = state.status !== 'running' || state.activeTurnId === undefined;
  const currentTurnText = isImplicitNewTurn ? '' : state.turnText;
  const currentModifiedFiles = isImplicitNewTurn ? [] : state.modifiedFiles;

  switch (action.type) {
    case 'chat/delta':
      return {
        applied: true,
        nextState: {
          ...base,
          activeTurnId: action.turnId,
          turnText:
            action.channel === 'thought'
              ? currentTurnText
              : appendBoundedTurnText(currentTurnText, action.text),
          modifiedFiles: currentModifiedFiles,
          status: 'running',
        },
      };

    case 'chat/toolCall':
      return {
        applied: true,
        nextState: {
          ...base,
          activeTurnId: action.turnId,
          turnText: currentTurnText,
          modifiedFiles: mergeBoundedFiles(currentModifiedFiles, action.affectedPaths),
          status: 'running',
        },
      };

    case 'chat/diff':
      return {
        applied: true,
        nextState: {
          ...base,
          activeTurnId: action.turnId,
          turnText: currentTurnText,
          modifiedFiles: mergeBoundedFiles(currentModifiedFiles, [action.path]),
          status: 'running',
        },
      };

    case 'chat/permissionRequested':
      return {
        applied: true,
        nextState: {
          ...base,
          activeTurnId: action.turnId,
          turnText: currentTurnText,
          modifiedFiles: currentModifiedFiles,
          status: 'running',
        },
      };

    case 'chat/turnCompleted':
      return {
        applied: true,
        nextState: {
          ...base,
          activeTurnId: undefined,
          turnText:
            action.text !== undefined ? clampTurnText(action.text) : currentTurnText,
          modifiedFiles: mergeBoundedFiles(currentModifiedFiles, action.modifiedFiles),
          status: 'completed',
        },
      };

    case 'chat/turnFailed':
      return {
        applied: true,
        nextState: {
          ...base,
          activeTurnId: undefined,
          turnText: currentTurnText,
          modifiedFiles: currentModifiedFiles,
          status: 'failed',
        },
      };

    case 'chat/turnCancelled':
      return {
        applied: true,
        nextState: {
          ...base,
          activeTurnId: undefined,
          turnText: currentTurnText,
          modifiedFiles: currentModifiedFiles,
          status: 'cancelled',
        },
      };
  }
}
