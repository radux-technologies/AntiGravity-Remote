import { FirestoreBrokerStore } from '../shared/firestore-store.js';
import { GcpOidcInternalAuthVerifier, StaticInternalTokenAuth } from '../shared/gcp-iam-auth.js';
import { createRelayGatewayServers } from './server.js';

function parseOptionalInt(raw: string | undefined): number | undefined {
  if (!raw?.trim()) return undefined;
  const n = Number(raw);
  return Number.isFinite(n) ? Math.floor(n) : undefined;
}

async function main(): Promise<void> {
  const publicPort = parseOptionalInt(process.env['PORT']) ?? 8080;
  const internalPort = parseOptionalInt(process.env['INTERNAL_PORT']) ?? 8089;
  const channel = process.env['CHANNEL']?.trim() || 'stable';
  const brokerPublicOrigin = process.env['BROKER_PUBLIC_ORIGIN']?.trim();
  const relayPublicOrigin = process.env['RELAY_PUBLIC_ORIGIN']?.trim();

  if (!brokerPublicOrigin) {
    throw new Error('BROKER_PUBLIC_ORIGIN environment variable is required.');
  }
  if (!relayPublicOrigin) {
    throw new Error('RELAY_PUBLIC_ORIGIN environment variable is required.');
  }

  const staticInternalToken = process.env['INTERNAL_STATIC_AUTH_TOKEN']?.trim();
  const expectedAudience = process.env['RELAY_INTERNAL_AUDIENCE']?.trim();
  const expectedBrokerSaEmail = process.env['BROKER_SA_EMAIL']?.trim();

  let internalAuthVerifier;
  if (staticInternalToken) {
    internalAuthVerifier = new StaticInternalTokenAuth(staticInternalToken);
  } else {
    if (!expectedAudience || !expectedBrokerSaEmail) {
      throw new Error(
        'RELAY_INTERNAL_AUDIENCE and BROKER_SA_EMAIL are required for GCP OIDC verification on :8089.',
      );
    }
    internalAuthVerifier = new GcpOidcInternalAuthVerifier({
      expectedAudience,
      expectedBrokerSaEmail,
    });
  }

  const store = new FirestoreBrokerStore({
    projectId: process.env['GCP_PROJECT']?.trim() || process.env['GOOGLE_CLOUD_PROJECT']?.trim(),
    databaseId: process.env['FIRESTORE_DATABASE_ID']?.trim() || '(default)',
  });

  const { publicServer, internalServer, close } = createRelayGatewayServers({
    config: {
      channel,
      brokerPublicOrigin,
      relayPublicOrigin,
      maxCallersPerHost: parseOptionalInt(process.env['MAX_CALLERS_PER_HOST']),
    },
    store,
    internalAuthVerifier,
  });

  publicServer.listen(publicPort, '0.0.0.0', () => {
    console.log(
      `[ag-remote-relay] public gateway listening on 0.0.0.0:${publicPort} (channel=${channel}, origin=${relayPublicOrigin})`,
    );
  });
  internalServer.listen(internalPort, '0.0.0.0', () => {
    console.log(`[ag-remote-relay] internal VPC disconnect listener on 0.0.0.0:${internalPort}`);
  });

  const shutdown = () => {
    void close().finally(() => process.exit(0));
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

main().catch((err) => {
  console.error('[ag-remote-relay] Fatal startup error:', err);
  process.exit(1);
});
