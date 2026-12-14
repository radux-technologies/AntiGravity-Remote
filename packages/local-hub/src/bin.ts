import { startLocalHubDaemon } from './index.js';

startLocalHubDaemon().catch((err) => {
  process.stderr.write(
    `[local-hub] fatal error: ${err instanceof Error ? err.message : String(err)}\n`,
  );
  process.exit(1);
});
