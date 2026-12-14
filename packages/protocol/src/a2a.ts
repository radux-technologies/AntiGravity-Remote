import { z } from 'zod';

// ---------------------------------------------------------------------------
// Agent2Agent (A2A) Protocol v1.0 Shared Wire Schemas & Types
//
// Pure TypeScript + Zod v4 contracts shared cleanly between Plan D's outbound
// `A2aV1Driver` client and any future v2.1+ opt-in inbound A2A v1.0 server.
// ---------------------------------------------------------------------------

export const DEFAULT_MAX_SSE_EVENT_BYTES = 1024 * 1024; // 1 MiB

export const A2aInterfaceBindingSchema = z.object({
  url: z.string().min(1).max(2048),
  protocolBinding: z.string().min(1).max(64).optional(),
  transport: z.string().min(1).max(64).optional(),
  protocolVersion: z.string().min(1).max(32).optional(),
  tenant: z.string().min(1).max(128).optional(),
});
export type A2aInterfaceBinding = z.infer<typeof A2aInterfaceBindingSchema>;

export const A2aSkillSchema = z.object({
  id: z.string().min(1).max(128),
  name: z.string().min(1).max(256),
  description: z.string().max(4096).optional(),
  tags: z.array(z.string().min(1).max(64)).optional(),
  examples: z.array(z.string().min(1).max(1024)).optional(),
  inputModes: z.array(z.string().min(1).max(128)).optional(),
  outputModes: z.array(z.string().min(1).max(128)).optional(),
});
export type A2aSkill = z.infer<typeof A2aSkillSchema>;

export const A2aCapabilitiesSchema = z.object({
  streaming: z.boolean().optional(),
  pushNotifications: z.boolean().optional(),
  stateTransitionHistory: z.boolean().optional(),
  extendedAgentCard: z.boolean().optional(),
});
export type A2aCapabilities = z.infer<typeof A2aCapabilitiesSchema>;

export const A2aAuthenticationSchema = z.object({
  schemes: z.array(z.string().min(1).max(64)).min(1),
  credentials: z.string().max(1024).nullable().optional(),
});
export type A2aAuthentication = z.infer<typeof A2aAuthenticationSchema>;

export const A2aAgentCardSchema = z.object({
  name: z.string().min(1).max(256),
  description: z.string().max(4096),
  url: z.string().min(1).max(2048).optional(),
  version: z.string().min(1).max(64).optional(),
  protocolVersion: z.string().min(1).max(32).optional(),
  documentationUrl: z.string().min(1).max(2048).optional(),
  supportedInterfaces: z.array(A2aInterfaceBindingSchema),
  defaultInputModes: z.array(z.string().min(1).max(128)),
  defaultOutputModes: z.array(z.string().min(1).max(128)),
  skills: z.array(A2aSkillSchema),
  capabilities: A2aCapabilitiesSchema.optional(),
  authentication: A2aAuthenticationSchema.optional(),
});
export type A2aAgentCard = z.infer<typeof A2aAgentCardSchema>;

export const A2aTaskStateSchema = z.enum([
  'submitted',
  'working',
  'input-required',
  'completed',
  'failed',
  'canceled',
  'rejected',
]);
export type A2aTaskState = z.infer<typeof A2aTaskStateSchema>;

export const A2aFileContentSchema = z
  .object({
    name: z.string().min(1).max(512).optional(),
    mimeType: z.string().min(1).max(256).optional(),
    mediaType: z.string().min(1).max(256).optional(),
    bytes: z.string().optional(),
    uri: z.string().min(1).max(2048).optional(),
  })
  .refine((f) => f.bytes !== undefined || f.uri !== undefined, {
    message: 'A2A file part must include either "bytes" or "uri".',
  });
export type A2aFileContent = z.infer<typeof A2aFileContentSchema>;

export const A2aTextPartSchema = z.object({
  kind: z.literal('text'),
  text: z.string(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});
export type A2aTextPart = z.infer<typeof A2aTextPartSchema>;

export const A2aDataPartSchema = z.object({
  kind: z.literal('data'),
  data: z.record(z.string(), z.unknown()),
  metadata: z.record(z.string(), z.unknown()).optional(),
});
export type A2aDataPart = z.infer<typeof A2aDataPartSchema>;

export const A2aFilePartSchema = z.object({
  kind: z.literal('file'),
  file: A2aFileContentSchema,
  metadata: z.record(z.string(), z.unknown()).optional(),
});
export type A2aFilePart = z.infer<typeof A2aFilePartSchema>;

export const A2aPartSchema = z.discriminatedUnion('kind', [
  A2aTextPartSchema,
  A2aDataPartSchema,
  A2aFilePartSchema,
]);
export type A2aPart = z.infer<typeof A2aPartSchema>;

export const A2aMessageRoleSchema = z.enum(['user', 'agent']);
export type A2aMessageRole = z.infer<typeof A2aMessageRoleSchema>;

export const A2aMessageSchema = z.object({
  kind: z.literal('message').optional(),
  messageId: z.string().min(1).max(128).optional(),
  role: A2aMessageRoleSchema,
  parts: z.array(A2aPartSchema),
  taskId: z.string().min(1).max(128).optional(),
  contextId: z.string().min(1).max(128).optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});
export type A2aMessage = z.infer<typeof A2aMessageSchema>;

export const A2aArtifactSchema = z.object({
  artifactId: z.string().min(1).max(128),
  name: z.string().min(1).max(512).optional(),
  description: z.string().max(4096).optional(),
  parts: z.array(A2aPartSchema),
  index: z.number().int().nonnegative().optional(),
  append: z.boolean().optional(),
  lastChunk: z.boolean().optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});
export type A2aArtifact = z.infer<typeof A2aArtifactSchema>;

export const A2aTaskStatusSchema = z.object({
  state: A2aTaskStateSchema,
  message: A2aMessageSchema.optional(),
  timestamp: z.string().min(1).max(64).optional(),
});
export type A2aTaskStatus = z.infer<typeof A2aTaskStatusSchema>;

export const A2aTaskSchema = z.object({
  kind: z.literal('task').optional(),
  id: z.string().min(1).max(128),
  contextId: z.string().min(1).max(128).optional(),
  status: A2aTaskStatusSchema,
  artifacts: z.array(A2aArtifactSchema).optional(),
  history: z.array(A2aMessageSchema).optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});
export type A2aTask = z.infer<typeof A2aTaskSchema>;

export const A2aJsonRpcIdSchema = z.union([z.string().min(1).max(128), z.number().int()]);
export type A2aJsonRpcId = z.infer<typeof A2aJsonRpcIdSchema>;

export const A2aJsonRpcErrorSchema = z.object({
  code: z.number().int(),
  message: z.string(),
  data: z.unknown().optional(),
});
export type A2aJsonRpcError = z.infer<typeof A2aJsonRpcErrorSchema>;

export const A2aJsonRpcRequestSchema = z.object({
  jsonrpc: z.literal('2.0'),
  id: A2aJsonRpcIdSchema.optional(),
  method: z.string().min(1).max(128),
  params: z.record(z.string(), z.unknown()).optional(),
});
export type A2aJsonRpcRequest = z.infer<typeof A2aJsonRpcRequestSchema>;

export const A2aJsonRpcResponseSchema = z
  .object({
    jsonrpc: z.literal('2.0'),
    id: A2aJsonRpcIdSchema.nullable(),
    result: z.unknown().optional(),
    error: A2aJsonRpcErrorSchema.optional(),
  })
  .refine((r) => (r.result !== undefined) !== (r.error !== undefined), {
    message: 'JSON-RPC 2.0 response must contain exactly one of "result" or "error".',
  });
export type A2aJsonRpcResponse = z.infer<typeof A2aJsonRpcResponseSchema>;

export const A2aTaskStatusUpdateEventSchema = z.object({
  kind: z.literal('status-update').optional(),
  taskId: z.string().min(1).max(128),
  contextId: z.string().min(1).max(128).optional(),
  status: A2aTaskStatusSchema,
  final: z.boolean().optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});
export type A2aTaskStatusUpdateEvent = z.infer<typeof A2aTaskStatusUpdateEventSchema>;

export const A2aTaskArtifactUpdateEventSchema = z.object({
  kind: z.literal('artifact-update').optional(),
  taskId: z.string().min(1).max(128),
  contextId: z.string().min(1).max(128).optional(),
  artifact: A2aArtifactSchema,
  append: z.boolean().optional(),
  lastChunk: z.boolean().optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});
export type A2aTaskArtifactUpdateEvent = z.infer<typeof A2aTaskArtifactUpdateEventSchema>;

export const A2aStreamResultSchema = z.union([
  A2aTaskStatusUpdateEventSchema,
  A2aTaskArtifactUpdateEventSchema,
  A2aTaskSchema,
  A2aMessageSchema,
]);
export type A2aStreamResult = z.infer<typeof A2aStreamResultSchema>;

// ---------------------------------------------------------------------------
// Stage 3: Opt-In Inbound A2A v1.0 HostDaemon Server Configuration Schemas
// ---------------------------------------------------------------------------

export const InboundA2aAuthModeSchema = z.enum(['fleet_pop_mtls', 'bearer_token']);
export type InboundA2aAuthMode = z.infer<typeof InboundA2aAuthModeSchema>;

export const InboundA2aSkillConfigSchema = z
  .object({
    id: z.string().regex(/^[a-zA-Z0-9._-]{1,64}$/),
    name: z.string().min(1).max(128),
    description: z.string().max(1024),
    tags: z.array(z.string().min(1).max(64)).max(16).optional(),
    workspaceId: z.string().min(1).max(64),
    driverKind: z.enum(['agy-acp', 'a2a-v1.0', 'agy-sdk', 'ahp-v1.1']).optional(),
    driverProfile: z
      .string()
      .min(1)
      .max(64)
      .regex(/^[a-zA-Z0-9._-]+$/)
      .optional(),
    isolationMode: z.enum(['worktree', 'folder']).default('worktree'),
    maxAllowedMode: z.enum(['bridged', 'sandbox_auto', 'turbo']).default('bridged'),
  })
  .strict();
export type InboundA2aSkillConfig = z.infer<typeof InboundA2aSkillConfigSchema>;

export const InboundA2aConfigSchema = z
  .object({
    enabled: z.boolean().default(false),
    publicAgentCard: z.boolean().default(false),
    authModes: z
      .array(InboundA2aAuthModeSchema)
      .min(1)
      .default(['fleet_pop_mtls'])
      .refine((arr) => new Set(arr).size === arr.length, {
        message: 'inboundA2a.authModes must not contain duplicates.',
      }),
    bearerTokenEnvVars: z
      .array(z.string().regex(/^[A-Za-z_][A-Za-z0-9_]{1,63}$/))
      .max(8)
      .optional(),
    maxConcurrentTasks: z.number().int().min(1).max(32).default(4),
    rateLimitPerHour: z.number().int().min(1).max(10_000).default(120),
    skills: z
      .array(InboundA2aSkillConfigSchema)
      .max(32)
      .default([])
      .refine((skills) => new Set(skills.map((s) => s.id)).size === skills.length, {
        message: 'inboundA2a.skills must have unique skill IDs.',
      }),
  })
  .strict();
export type InboundA2aConfig = z.infer<typeof InboundA2aConfigSchema>;

/**
 * Strictly sanitized summary advertised on signed `HostCard`s — NEVER includes
 * bearer token env var names, secrets, or filesystem paths.
 */
export const HostCardInboundA2aSummarySchema = z
  .object({
    enabled: z.boolean(),
    skillCount: z.number().int().nonnegative(),
    authModes: z.array(InboundA2aAuthModeSchema),
  })
  .strict();
export type HostCardInboundA2aSummary = z.infer<typeof HostCardInboundA2aSummarySchema>;

// ---------------------------------------------------------------------------
// Bounded Pure-Node-26 Server-Sent Events (SSE) Stream Parser
// ---------------------------------------------------------------------------

export interface SseEvent {
  readonly event?: string | undefined;
  readonly id?: string | undefined;
  readonly data: string;
}

export interface ParseSseStreamOptions {
  readonly maxEventBytes?: number | undefined;
  readonly maxLineBytes?: number | undefined;
  readonly signal?: AbortSignal | undefined;
}

function concatUint8Arrays(chunks: readonly Uint8Array[], totalBytes: number): Uint8Array {
  if (chunks.length === 0) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0]!;
  const out = new Uint8Array(totalBytes);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function createAbortError(signal: AbortSignal): Error {
  const reason: unknown = signal.reason;
  if (reason instanceof Error) return reason;
  if (reason !== undefined) return new Error(String(reason));
  return new DOMException('SSE stream aborted.', 'AbortError');
}

/**
 * Incrementally parses a Server-Sent Events (`text/event-stream`) `ReadableStream<Uint8Array>`
 * across arbitrary chunk boundaries (LF, CR, and CRLF line endings) with strict per-line and
 * per-event byte caps to prevent unbounded memory growth from hostile or corrupt servers.
 */
export async function* parseSseStream(
  stream: ReadableStream<Uint8Array>,
  opts: ParseSseStreamOptions = {},
): AsyncGenerator<SseEvent, void, void> {
  const maxEventBytes = opts.maxEventBytes ?? DEFAULT_MAX_SSE_EVENT_BYTES;
  if (!Number.isInteger(maxEventBytes) || maxEventBytes < 64) {
    throw new Error('maxEventBytes must be an integer >= 64.');
  }
  const maxLineBytes = opts.maxLineBytes ?? maxEventBytes;
  if (!Number.isInteger(maxLineBytes) || maxLineBytes < 64) {
    throw new Error('maxLineBytes must be an integer >= 64.');
  }

  const signal = opts.signal;
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  const reader = stream.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: false });

  let abortReject: ((err: Error) => void) | null = null;
  const onAbort = () => {
    const err = createAbortError(signal!);
    void reader.cancel(err).catch(() => {
      // ignore cancel errors on already-closed streams
    });
    if (abortReject) {
      const rejectFn = abortReject;
      abortReject = null;
      rejectFn(err);
    }
  };
  if (signal) {
    signal.addEventListener('abort', onAbort, { once: true });
  }

  let lineChunks: Uint8Array[] = [];
  let lineBytes = 0;
  let lastWasCr = false;
  let isFirstLine = true;

  let currentEvent: string | undefined;
  let currentId: string | undefined;
  let dataLines: string[] = [];
  let hasData = false;
  let currentEventBytes = 0;

  const resetEvent = () => {
    currentEvent = undefined;
    currentId = undefined;
    dataLines = [];
    hasData = false;
    currentEventBytes = 0;
  };

  const processLine = (rawLineBytes: Uint8Array): SseEvent | null => {
    let line = decoder.decode(rawLineBytes);
    if (isFirstLine) {
      isFirstLine = false;
      if (line.startsWith('\uFEFF')) {
        line = line.slice(1);
      }
    }

    // Blank line dispatches the accumulated event (if any `data:` field was present)
    if (line.length === 0) {
      if (!hasData) {
        resetEvent();
        return null;
      }
      const ev: SseEvent = {
        ...(currentEvent !== undefined && currentEvent.length > 0 ? { event: currentEvent } : {}),
        ...(currentId !== undefined ? { id: currentId } : {}),
        data: dataLines.join('\n'),
      };
      resetEvent();
      return ev;
    }

    // Comment line (starts with ':')
    if (line.startsWith(':')) {
      return null;
    }

    const colonIdx = line.indexOf(':');
    let field: string;
    let value: string;
    if (colonIdx === -1) {
      field = line;
      value = '';
    } else {
      field = line.slice(0, colonIdx);
      value = line.slice(colonIdx + 1);
      if (value.startsWith(' ')) {
        value = value.slice(1);
      }
    }

    if (field === 'data') {
      const valueBytes = Buffer.byteLength(value, 'utf8');
      const sepBytes = dataLines.length > 0 ? 1 : 0;
      currentEventBytes += valueBytes + sepBytes;
      if (currentEventBytes > maxEventBytes) {
        resetEvent();
        throw new Error(`SSE event exceeds maximum allowed size of ${maxEventBytes} bytes.`);
      }
      dataLines.push(value);
      hasData = true;
    } else if (field === 'event') {
      const prevBytes = currentEvent !== undefined ? Buffer.byteLength(currentEvent, 'utf8') : 0;
      const nextBytes = Buffer.byteLength(value, 'utf8');
      currentEventBytes = currentEventBytes - prevBytes + nextBytes;
      if (currentEventBytes > maxEventBytes) {
        resetEvent();
        throw new Error(`SSE event exceeds maximum allowed size of ${maxEventBytes} bytes.`);
      }
      currentEvent = value;
    } else if (field === 'id') {
      if (!value.includes('\0')) {
        const prevBytes = currentId !== undefined ? Buffer.byteLength(currentId, 'utf8') : 0;
        const nextBytes = Buffer.byteLength(value, 'utf8');
        currentEventBytes = currentEventBytes - prevBytes + nextBytes;
        if (currentEventBytes > maxEventBytes) {
          resetEvent();
          throw new Error(`SSE event exceeds maximum allowed size of ${maxEventBytes} bytes.`);
        }
        currentId = value;
      }
    }
    // Other fields (e.g. `retry`) are safely ignored for A2A event parsing.
    return null;
  };

  let streamDone = false;
  try {
    while (true) {
      if (signal?.aborted) {
        throw createAbortError(signal);
      }

      const readResult = signal
        ? await new Promise<Awaited<ReturnType<typeof reader.read>>>((resolveRead, rejectRead) => {
            if (signal.aborted) {
              rejectRead(createAbortError(signal));
              return;
            }
            abortReject = rejectRead;
            reader.read().then(
              (res) => {
                abortReject = null;
                resolveRead(res);
              },
              (err) => {
                abortReject = null;
                rejectRead(err);
              },
            );
          })
        : await reader.read();

      if (readResult.done) {
        streamDone = true;
        break;
      }

      const chunk = readResult.value;
      if (!chunk || chunk.byteLength === 0) continue;

      let segStart = 0;
      for (let i = 0; i < chunk.byteLength; i += 1) {
        const byte = chunk[i]!;
        if (lastWasCr) {
          lastWasCr = false;
          if (byte === 0x0a) {
            segStart = i + 1;
            continue;
          }
        }

        if (byte === 0x0a || byte === 0x0d) {
          const segLen = i - segStart;
          const totalLen = lineBytes + segLen;
          if (totalLen > maxLineBytes) {
            lineChunks = [];
            lineBytes = 0;
            throw new Error(`SSE line exceeds maximum allowed size of ${maxLineBytes} bytes.`);
          }

          let rawLine: Uint8Array;
          if (lineChunks.length === 0) {
            rawLine = chunk.subarray(segStart, i);
          } else {
            if (segLen > 0) {
              lineChunks.push(chunk.subarray(segStart, i));
            }
            rawLine = concatUint8Arrays(lineChunks, totalLen);
            lineChunks = [];
            lineBytes = 0;
          }

          if (byte === 0x0d) {
            lastWasCr = true;
          }
          segStart = i + 1;

          const event = processLine(rawLine);
          if (event !== null) {
            if (signal?.aborted) {
              throw createAbortError(signal);
            }
            yield event;
          }
        } else if (lineBytes + (i - segStart + 1) > maxLineBytes) {
          lineChunks = [];
          lineBytes = 0;
          throw new Error(`SSE line exceeds maximum allowed size of ${maxLineBytes} bytes.`);
        }
      }

      if (segStart < chunk.byteLength) {
        const tailLen = chunk.byteLength - segStart;
        lineBytes += tailLen;
        if (lineBytes > maxLineBytes) {
          lineChunks = [];
          lineBytes = 0;
          throw new Error(`SSE line exceeds maximum allowed size of ${maxLineBytes} bytes.`);
        }
        lineChunks.push(chunk.slice(segStart));
      }
    }
  } finally {
    abortReject = null;
    if (signal) {
      signal.removeEventListener('abort', onAbort);
    }
    if (!streamDone) {
      try {
        await reader.cancel();
      } catch {
        // ignore cancellation errors during cleanup
      }
    }
    try {
      reader.releaseLock();
    } catch {
      // ignore if lock was already released
    }
  }
}
