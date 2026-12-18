import { FirestoreBrokerStore } from '../shared/firestore-store.js';
import { GcpOidcInternalAuthClient, StaticInternalTokenAuth } from '../shared/gcp-iam-auth.js';
import { CloudKmsEd25519Signer, LocalEd25519Signer } from '../shared/kms-signer.js';
import { createAuthBrokerServer } from './server.js';

function parseOptionalInt(raw: string | undefined): number | undefined {
  if (!raw?.trim()) return undefined;
  const n = Number(raw);
  return Number.isFinite(n) ? Math.floor(n) : undefined;
}

async function main(): Promise<void> {
  const port = parseOptionalInt(process.env['PORT']) ?? 8080;
  const channel = process.env['CHANNEL']?.trim() || 'stable';
  const relayPublicOrigin = process.env['RELAY_PUBLIC_ORIGIN']?.trim();
  if (!relayPublicOrigin) {
    throw new Error('RELAY_PUBLIC_ORIGIN environment variable is required.');
  }

  const kmsKeyName = process.env['KMS_CRYPTO_KEY_NAME']?.trim();
  const localPrivKey = process.env['LOCAL_BROKER_SIGNING_KEY_PEM']?.trim();
  const signer = kmsKeyName
    ? new CloudKmsEd25519Signer({ cryptoKeyName: kmsKeyName })
    : new LocalEd25519Signer(localPrivKey);

  const store = new FirestoreBrokerStore({
    projectId: process.env['GCP_PROJECT']?.trim() || process.env['GOOGLE_CLOUD_PROJECT']?.trim(),
    databaseId: process.env['FIRESTORE_DATABASE_ID']?.trim() || '(default)',
  });

  const staticInternalToken = process.env['INTERNAL_STATIC_AUTH_TOKEN']?.trim();
  const internalAuth = staticInternalToken
    ? new StaticInternalTokenAuth(staticInternalToken)
    : new GcpOidcInternalAuthClient();

  const { server } = createAuthBrokerServer({
    config: {
      channel,
      brokerPublicOrigin: process.env['BROKER_PUBLIC_ORIGIN']?.trim(),
      relayPublicOrigin,
      relayInternalUrl: process.env['RELAY_INTERNAL_URL']?.trim(),
      headscaleUrl: process.env['HEADSCALE_URL']?.trim(),
      headscaleApiKey: process.env['HEADSCALE_API_KEY']?.trim(),
      headscaleApiKeySecretName: process.env['HEADSCALE_API_KEY_SECRET_NAME']?.trim(),
      googleClientId: process.env['GOOGLE_CLIENT_ID']?.trim(),
      googleClientSecret: process.env['GOOGLE_CLIENT_SECRET']?.trim(),
      googleAuthUrl: process.env['GOOGLE_AUTH_URL']?.trim(),
      googleTokenUrl: process.env['GOOGLE_TOKEN_URL']?.trim(),
      googleJwksUrl: process.env['GOOGLE_JWKS_URL']?.trim(),
      attestationTtlSec: parseOptionalInt(process.env['ATTESTATION_TTL_SEC']),
      relayTicketTtlSec: parseOptionalInt(process.env['RELAY_TICKET_TTL_SEC']),
      allowedEmails: process.env['ALLOWED_EMAILS']?.trim(),
      allowedDomains: process.env['ALLOWED_DOMAINS']?.trim(),
    },
    store,
    signer,
    internalAuth,
  });

  server.listen(port, '0.0.0.0', () => {
    console.log(`[ag-remote-broker] listening on 0.0.0.0:${port} (channel=${channel}, relay=${relayPublicOrigin})`);
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

main().catch((err) => {
  console.error('[ag-remote-broker] Fatal startup error:', err);
  process.exit(1);
});
