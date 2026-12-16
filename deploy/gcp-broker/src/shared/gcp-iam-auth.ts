import { GoogleAuth, OAuth2Client } from 'google-auth-library';
import { constantTimeEqualStrings } from './crypto.js';

export interface InternalAuthHeaderProvider {
  getAuthorizationHeader(targetAudienceUrl: string): Promise<string>;
}

export interface InternalAuthVerifier {
  verifyAuthorizationHeader(authHeader: string): Promise<{ readonly valid: boolean; readonly reason?: string | undefined }>;
}

/**
 * Fetches a Google-signed OIDC ID token from the Cloud Run / GCE Metadata Server
 * (`google-auth-library` `GoogleAuth.getIdTokenClient`) for private VPC calls to the Relay VM.
 */
export class GcpOidcInternalAuthClient implements InternalAuthHeaderProvider {
  readonly #auth = new GoogleAuth();

  async getAuthorizationHeader(targetAudienceUrl: string): Promise<string> {
    const client = await this.#auth.getIdTokenClient(targetAudienceUrl);
    const headers = await client.getRequestHeaders(targetAudienceUrl);
    const auth = headers.get('authorization');
    if (typeof auth !== 'string' || !auth.startsWith('Bearer ')) {
      throw new Error('Failed to mint GCP OIDC ID token for internal VPC call.');
    }
    return auth;
  }
}

/**
 * Verifies Google-signed OIDC ID tokens on the COS Relay VM's internal VPC listener (`:8089`),
 * strictly pinning `aud === expectedAudience` and `email === expectedBrokerSaEmail` (`email_verified === true`).
 */
export class GcpOidcInternalAuthVerifier implements InternalAuthVerifier {
  readonly #oauth = new OAuth2Client();
  readonly #expectedAudience: string;
  readonly #expectedBrokerSaEmail: string;

  constructor(opts: { readonly expectedAudience: string; readonly expectedBrokerSaEmail: string }) {
    this.#expectedAudience = opts.expectedAudience.trim();
    this.#expectedBrokerSaEmail = opts.expectedBrokerSaEmail.trim().toLowerCase();
  }

  async verifyAuthorizationHeader(
    authHeader: string,
  ): Promise<{ readonly valid: boolean; readonly reason?: string | undefined }> {
    const trimmed = authHeader.trim();
    if (!trimmed.toLowerCase().startsWith('bearer ')) {
      return { valid: false, reason: 'Missing Bearer OIDC ID token.' };
    }
    const idToken = trimmed.slice(7).trim();
    if (!idToken) {
      return { valid: false, reason: 'Empty Bearer OIDC ID token.' };
    }
    try {
      const ticket = await this.#oauth.verifyIdToken({
        idToken,
        audience: this.#expectedAudience,
      });
      const payload = ticket.getPayload();
      if (!payload) {
        return { valid: false, reason: 'OIDC ID token payload missing.' };
      }
      const email = (payload.email ?? '').trim().toLowerCase();
      if (!payload.email_verified || email !== this.#expectedBrokerSaEmail) {
        return {
          valid: false,
          reason: `OIDC caller email "${email}" does not match authorized broker service account.`,
        };
      }
      return { valid: true };
    } catch (err) {
      return {
        valid: false,
        reason: `OIDC ID token verification failed: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }
}

/**
 * Deterministic internal token authenticator for local/unit tests running outside GCP.
 */
export class StaticInternalTokenAuth implements InternalAuthHeaderProvider, InternalAuthVerifier {
  readonly #token: string;

  constructor(token: string) {
    if (!token.trim()) throw new Error('StaticInternalTokenAuth requires a non-empty token.');
    this.#token = token.trim();
  }

  async getAuthorizationHeader(): Promise<string> {
    return `Bearer ${this.#token}`;
  }

  async verifyAuthorizationHeader(
    authHeader: string,
  ): Promise<{ readonly valid: boolean; readonly reason?: string | undefined }> {
    const trimmed = authHeader.trim();
    if (!trimmed.toLowerCase().startsWith('bearer ')) {
      return { valid: false, reason: 'Missing Bearer token.' };
    }
    const presented = trimmed.slice(7).trim();
    if (!constantTimeEqualStrings(presented, this.#token)) {
      return { valid: false, reason: 'Invalid internal bearer token.' };
    }
    return { valid: true };
  }
}
