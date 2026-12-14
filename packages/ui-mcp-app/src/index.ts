export const PACKAGE_NAME = '@ag-remote/ui-mcp-app' as const;

export {
  ToolCallScheduler,
  createMcpAppTransport,
  mountMcpFleetApp,
  type McpAppTransport,
  type MountedMcpFleetApp,
  type SchedulerPriority,
} from './fleet.js';
