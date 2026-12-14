/**
 * Scrubs accidental credential/token substrings before sending telemetry
 * (alerts, swarm summaries, live stream entries, daemon logs, coordinator nudges)
 * across the Sidecar boundary.
 */
export function redactSidecarText(raw: string): string {
  return raw
    .replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
      '[REDACTED_PRIVATE_KEY]',
    )
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, 'Bearer [REDACTED]')
    .replace(/\bBasic\s+[A-Za-z0-9+/=]{8,}/gi, 'Basic [REDACTED]')
    .replace(/\bya29\.[A-Za-z0-9._-]{8,}/g, '[REDACTED]')
    .replace(/\b1\/\/[A-Za-z0-9._-]{8,}/g, '[REDACTED]')
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,})\b/g, '[REDACTED]')
    .replace(/\bAIza[0-9A-Za-z_-]{35}\b/g, '[REDACTED]')
    .replace(/\bsk-(?:ant-|or-v1-)?[A-Za-z0-9_-]{20,}\b/g, '[REDACTED]')
    .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, '[REDACTED]')
    .replace(/\btskey-[a-z]+-[A-Za-z0-9-]+\b/g, '[REDACTED]')
    .replace(/\bag(?:rp|rt|st|dt)1\.[A-Za-z0-9._-]{12,}/g, '[REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED]')
    .replace(/(https?:\/\/)[^:@\s/]+:[^@\s/]+@/gi, '$1[REDACTED]@')
    .replace(
      /\b(x-sidecar-token|x-codeium-csrf-token|brokerSessionHandle|bootToken|agentBootToken|boardKeyB64u|AG_REMOTE_SWARM_TOKEN|ANTIGRAVITY_CSRF_TOKEN|ANTIGRAVITY_SIDECAR_UI_TOKEN|githubToken|csrfToken|uiToken|pairingToken|leaseToken|idToken|access[_-]?token|refresh[_-]?token|api[_-]?key|client[_-]?secret|private[_-]?key|secret|password|passwd|authorization)['"]?\s*([:=])\s*(?:"[^"\r\n]{6,}"|'[^'\r\n]{6,}'|[^\s'",;}\]]{6,})/gi,
      (_m, key: string, sep: string) => `${key}${sep}[REDACTED]`,
    );
}
