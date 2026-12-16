import { randomBytes } from 'node:crypto';
import { existsSync, lstatSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { connectToLocalHub } from '@ag-remote/local-hub';
import {
  NdjsonFramer,
  normalizeAgentControlPolicy,
  resolveCanonicalConfigDir,
  timingSafeEqualStrings,
  type AgentControlPolicy,
  type LocalIpcClientKind,
} from '@ag-remote/protocol';
import { handleAgentToolCall, type HubRpcClient } from './handlers-agent.js';
import { handleAppToolCall } from './handlers-app.js';
import {
  DEFAULT_MCP_PROTOCOL_VERSION,
  getVisibleResources,
  getVisibleTools,
  isAgentTool,
  isAppOnlyTool,
  isUiOnlyTool,
  MCP_SERVER_INFO,
  UI_EXTENSION_ID,
  UI_RESOURCE_MIME,
  UI_RESOURCE_URI,
} from './tool-registry.js';

export * from './tool-registry.js';
export * from './handlers-agent.js';
export * from './handlers-app.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export interface McpSessionOptions {
  readonly agentHubClient?: HubRpcClient | undefined;
  readonly appHubClient?: HubRpcClient | undefined;
  readonly configDir?: string | undefined;
  readonly pluginDataDir?: string | undefined;
  readonly uiHtmlPath?: string | undefined;
  readonly uiSessionNonce?: string | undefined;
  readonly agentControlPolicy?: AgentControlPolicy | undefined;
}

function readAgentControlPolicyFromConfigDir(configDir: string): AgentControlPolicy {
  const hubConfigPath = join(resolve(configDir), 'hub-config.json');
  if (!existsSync(hubConfigPath)) return 'standard';
  try {
    const raw = JSON.parse(readFileSync(hubConfigPath, 'utf8')) as { agentControlPolicy?: unknown };
    return normalizeAgentControlPolicy(raw?.agentControlPolicy);
  } catch {
    return 'standard';
  }
}

export interface JsonRpcResponse {
  readonly jsonrpc: '2.0';
  readonly id: string | number | null;
  readonly result?: unknown;
  readonly error?: { readonly code: number; readonly message: string; readonly data?: unknown } | undefined;
}

function detectUiExtension(params: Record<string, unknown> | undefined): boolean {
  const caps = params?.['capabilities'];
  if (!caps || typeof caps !== 'object' || Array.isArray(caps)) return false;
  const exts = (caps as Record<string, unknown>)['extensions'];
  if (!exts || typeof exts !== 'object' || Array.isArray(exts)) return false;
  return Boolean((exts as Record<string, unknown>)[UI_EXTENSION_ID]);
}

function resolveUiHtmlPath(override?: string): string {
  if (override) return override;
  if (process.env.ANTIGRAVITY_REMOTE_UI_HTML) return process.env.ANTIGRAVITY_REMOTE_UI_HTML;
  return join(__dirname, 'dist', 'fleet.html');
}

export function createMcpSession(opts: McpSessionOptions = {}) {
  let supportsUiExtension = false;
  const uiSessionNonce = opts.uiSessionNonce ?? randomBytes(32).toString('base64url');
  let lazyAgentHub: Promise<HubRpcClient> | null = null;
  let lazyAppHub: Promise<HubRpcClient> | null = null;

  const resolveActiveAgentControlPolicy = (): AgentControlPolicy => {
    if (opts.agentControlPolicy !== undefined) {
      return normalizeAgentControlPolicy(opts.agentControlPolicy);
    }
    if (opts.configDir) {
      return readAgentControlPolicyFromConfigDir(opts.configDir);
    }
    // Keep mock-client unit tests isolated from host workstation hub-config.json
    if (opts.agentHubClient || opts.appHubClient) {
      return 'standard';
    }
    return readAgentControlPolicyFromConfigDir(resolveCanonicalConfigDir().configDir);
  };

  const getHub = (kind: LocalIpcClientKind): Promise<HubRpcClient> => {
    if (kind === 'mcp_app_ui') {
      if (opts.appHubClient) return Promise.resolve(opts.appHubClient);
      if (opts.agentHubClient) return Promise.resolve(opts.agentHubClient);
      if (!lazyAppHub) {
        lazyAppHub = connectToLocalHub('mcp_app_ui', {
          configDir: opts.configDir,
          expectedVersion: MCP_SERVER_INFO.version,
          restartOnVersionMismatch: true,
        });
      }
      return lazyAppHub;
    }
    if (opts.agentHubClient) return Promise.resolve(opts.agentHubClient);
    if (!lazyAgentHub) {
      lazyAgentHub = connectToLocalHub('mcp_agent', {
        configDir: opts.configDir,
        expectedVersion: MCP_SERVER_INFO.version,
        restartOnVersionMismatch: true,
      });
    }
    return lazyAgentHub;
  };

  async function handleMessage(rawMessage: unknown): Promise<JsonRpcResponse | null> {
    if (!rawMessage || typeof rawMessage !== 'object' || Array.isArray(rawMessage)) {
      return {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request' },
      };
    }

    const msg = rawMessage as Record<string, unknown>;
    const id =
      typeof msg['id'] === 'string' || typeof msg['id'] === 'number' ? msg['id'] : null;
    const isNotification = msg['id'] === undefined || msg['id'] === null;
    const method = typeof msg['method'] === 'string' ? msg['method'] : '';
    const params =
      msg['params'] && typeof msg['params'] === 'object' && !Array.isArray(msg['params'])
        ? (msg['params'] as Record<string, unknown>)
        : undefined;

    if (msg['jsonrpc'] !== '2.0' || !method) {
      return isNotification
        ? null
        : { jsonrpc: '2.0', id, error: { code: -32600, message: 'Invalid Request' } };
    }

    const ok = (result: unknown): JsonRpcResponse | null =>
      isNotification ? null : { jsonrpc: '2.0', id, result };
    const fail = (code: number, message: string): JsonRpcResponse | null =>
      isNotification ? null : { jsonrpc: '2.0', id, error: { code, message } };

    try {
      switch (method) {
        case 'initialize': {
          supportsUiExtension = detectUiExtension(params);
          const protocolVersion =
            typeof params?.['protocolVersion'] === 'string' && params['protocolVersion']
              ? params['protocolVersion']
              : DEFAULT_MCP_PROTOCOL_VERSION;
          return ok({
            protocolVersion,
            capabilities: {
              tools: {},
              ...(supportsUiExtension ? { resources: {} } : {}),
            },
            serverInfo: MCP_SERVER_INFO,
          });
        }

        case 'notifications/initialized':
        case 'notifications/cancelled':
          return null;

        case 'ping':
          return ok({});

        case 'tools/list':
          return ok({
            tools: getVisibleTools(supportsUiExtension, resolveActiveAgentControlPolicy()),
          });

        case 'tools/call': {
          const toolName = typeof params?.['name'] === 'string' ? params['name'] : '';
          if (!toolName) {
            return fail(-32602, 'Invalid params: missing tool name');
          }

          // Strict CLI hygiene & security boundary: non-UI MCP clients (e.g. agy CLI)
          // NEVER see and CANNOT invoke open_remote_fleet or app_* tools.
          if (isUiOnlyTool(toolName)) {
            if (!supportsUiExtension) {
              return fail(
                -32601,
                `Tool "${toolName}" is unavailable: client did not advertise ${UI_EXTENSION_ID}.`,
              );
            }
            const rawArgs = params?.['arguments'];
            const argsObj =
              rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)
                ? (rawArgs as Record<string, unknown>)
                : undefined;
            if (isAppOnlyTool(toolName)) {
              const metaObj =
                params?.['_meta'] &&
                typeof params['_meta'] === 'object' &&
                !Array.isArray(params['_meta'])
                  ? (params['_meta'] as Record<string, unknown>)
                  : undefined;
              const providedNonce =
                typeof argsObj?.['_uiSessionNonce'] === 'string'
                  ? argsObj['_uiSessionNonce']
                  : typeof metaObj?.['uiSessionNonce'] === 'string'
                    ? metaObj['uiSessionNonce']
                    : '';
              if (!providedNonce || !timingSafeEqualStrings(providedNonce, uiSessionNonce)) {
                return fail(
                  -32001,
                  'Invalid or missing MCP App UI session nonce; reload the UI resource.',
                );
              }
            }
            let forwardArgs: unknown = rawArgs;
            if (argsObj && '_uiSessionNonce' in argsObj) {
              const { _uiSessionNonce: _omit, ...rest } = argsObj;
              forwardArgs = rest;
            }
            const hub = await getHub('mcp_app_ui');
            const res = await handleAppToolCall(toolName, forwardArgs, hub);
            return ok(res);
          }

          const activeAgentPolicy = resolveActiveAgentControlPolicy();
          if (isAgentTool(toolName, activeAgentPolicy)) {
            const hub = await getHub('mcp_agent');
            const res = await handleAgentToolCall(toolName, params?.['arguments'], hub, {
              agentControlPolicy: activeAgentPolicy,
            });
            return ok(res);
          }

          return fail(-32601, `Unknown tool: ${toolName}`);
        }

        case 'resources/list':
          return ok({ resources: getVisibleResources(supportsUiExtension) });

        case 'resources/read': {
          if (!supportsUiExtension) {
            return fail(-32601, `Resources unavailable without ${UI_EXTENSION_ID}.`);
          }
          const uri = typeof params?.['uri'] === 'string' ? params['uri'] : '';
          if (uri !== UI_RESOURCE_URI) {
            return fail(-32602, `Unknown resource URI: ${uri}`);
          }
          const htmlPath = resolveUiHtmlPath(opts.uiHtmlPath);
          if (!existsSync(htmlPath)) {
            return fail(-32603, `MCP App UI bundle not found: ${htmlPath}`);
          }
          const st = lstatSync(htmlPath);
          if (!st.isFile() || st.isSymbolicLink() || st.size > 2 * 1024 * 1024) {
            return fail(-32603, `MCP App UI bundle invalid or oversized: ${htmlPath}`);
          }
          const rawHtml = readFileSync(htmlPath, 'utf8');
          const nonceMeta = `<meta name="ag-ui-nonce" content="${uiSessionNonce}">`;
          const html = /<head(\s[^>]*)?>/i.test(rawHtml)
            ? rawHtml.replace(/<head(\s[^>]*)?>/i, `$&${nonceMeta}`)
            : `${nonceMeta}${rawHtml}`;
          return ok({
            contents: [
              {
                uri: UI_RESOURCE_URI,
                mimeType: UI_RESOURCE_MIME,
                text: html,
                _meta: {
                  ui: {
                    prefersBorder: false,
                    csp: {
                      connectDomains: [],
                      resourceDomains: [],
                      frameDomains: [],
                    },
                  },
                },
              },
            ],
          });
        }

        default:
          if (method.startsWith('notifications/')) return null;
          return fail(-32601, `Method not found: ${method}`);
      }
    } catch (err) {
      return fail(-32603, err instanceof Error ? err.message : 'Internal error');
    }
  }

  return {
    get supportsUiExtension() {
      return supportsUiExtension;
    },
    get uiSessionNonce() {
      return uiSessionNonce;
    },
    handleMessage,
    async close() {
      if (lazyAgentHub) (await lazyAgentHub).close?.();
      if (lazyAppHub) (await lazyAppHub).close?.();
    },
  };
}

export function startStdioMcpServer(opts: McpSessionOptions = {}): void {
  const session = createMcpSession(opts);
  const framer = new NdjsonFramer();
  const inFlight = new Set<Promise<void>>();
  let closed = false;

  const finishShutdown = () => {
    if (closed) return;
    closed = true;
    void Promise.allSettled([...inFlight])
      .then(() => session.close())
      .finally(() => process.exit(0));
  };

  process.stdin.on('data', (chunk: Buffer | string) => {
    let messages: unknown[];
    try {
      messages = framer.push(chunk);
    } catch (err) {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32700,
            message: err instanceof Error ? err.message : 'Parse error',
          },
        }) + '\n',
      );
      return;
    }

    for (const parsed of messages) {
      const task = session
        .handleMessage(parsed)
        .then((resp) => {
          if (resp !== null) {
            process.stdout.write(JSON.stringify(resp) + '\n');
          }
        })
        .finally(() => {
          inFlight.delete(task);
        });
      inFlight.add(task);
    }
  });

  process.stdin.on('end', finishShutdown);
  process.stdin.on('close', finishShutdown);
  process.stdin.resume();

  process.stderr.write(
    `[remote_hub] MCP stdio server started (${MCP_SERVER_INFO.name} v${MCP_SERVER_INFO.version})\n`,
  );
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  const self = resolve(fileURLToPath(import.meta.url));
  const entry = resolve(process.argv[1]);
  return process.platform === 'win32'
    ? self.toLowerCase() === entry.toLowerCase()
    : self === entry;
})();

if (isMain) {
  const resolved = resolveCanonicalConfigDir({ argv: process.argv.slice(2) });
  startStdioMcpServer({
    configDir: resolved.configDir,
    pluginDataDir: resolved.pluginDataDir,
  });
}
