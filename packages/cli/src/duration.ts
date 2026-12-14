import {
  DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC,
  MAX_FINITE_LEASE_TTL_SEC,
  PERMANENT_TTL_SENTINEL,
} from '@ag-remote/protocol';

export { DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC, MAX_FINITE_LEASE_TTL_SEC, PERMANENT_TTL_SENTINEL };

export interface ParsedLeaseDuration {
  readonly permanent: boolean;
  readonly ttlSec: number;
}

const UNIT_MULTIPLIERS: Readonly<Record<string, number>> = {
  s: 1,
  sec: 1,
  secs: 1,
  second: 1,
  seconds: 1,
  m: 60,
  min: 60,
  mins: 60,
  minute: 60,
  minutes: 60,
  h: 3600,
  hr: 3600,
  hrs: 3600,
  hour: 3600,
  hours: 3600,
  d: 86_400,
  day: 86_400,
  days: 86_400,
  w: 604_800,
  wk: 604_800,
  wks: 604_800,
  week: 604_800,
  weeks: 604_800,
  y: 31_536_000,
  yr: 31_536_000,
  yrs: 31_536_000,
  year: 31_536_000,
  years: 31_536_000,
};

/**
 * Parses human-friendly lease durations (`1y`, `365d`, `90d`, `24h`, `15m`, `3600`, `0`, `never`, `permanent`).
 * Enforces `MAX_FINITE_LEASE_TTL_SEC` (`31_536_000` s = 1 year) for finite leases and rejects
 * negative, fractional, or > 1 year finite values cleanly, directing operators to `--permanent`.
 */
export function parseLeaseDuration(raw: string): ParsedLeaseDuration {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    throw new Error('Duration cannot be empty. Examples: 1y, 90d, 24h, 15m, 3600, never, permanent.');
  }

  if (trimmed === '0' || trimmed === 'never' || trimmed === 'permanent') {
    return { permanent: true, ttlSec: PERMANENT_TTL_SENTINEL };
  }

  if (trimmed.startsWith('-')) {
    throw new Error(
      `Invalid duration "${raw}": negative durations are not allowed. Use a positive duration (up to 1y) or --permanent.`,
    );
  }

  let totalSec: number;
  if (/^\d+$/.test(trimmed)) {
    totalSec = Number(trimmed);
  } else {
    const match = /^(\d+)\s*([a-z]+)$/.exec(trimmed);
    if (!match) {
      throw new Error(
        `Invalid duration "${raw}". Expected an integer duration like 1y, 365d, 90d, 24h, 15m, 3600, 0, never, or permanent.`,
      );
    }
    const amount = Number(match[1]!);
    const unit = match[2]!;
    const mult = UNIT_MULTIPLIERS[unit];
    if (mult === undefined) {
      throw new Error(
        `Unknown duration unit "${unit}" in "${raw}". Supported units: s, m, h, d, w, y (or never/permanent).`,
      );
    }
    totalSec = amount * mult;
  }

  if (!Number.isSafeInteger(totalSec) || totalSec < 0) {
    throw new Error(`Invalid duration "${raw}": expected a finite integer number of seconds.`);
  }

  if (totalSec === 0) {
    return { permanent: true, ttlSec: PERMANENT_TTL_SENTINEL };
  }

  if (totalSec > MAX_FINITE_LEASE_TTL_SEC) {
    throw new Error(
      `Duration "${raw}" (${totalSec}s) exceeds maximum finite lease TTL of 1y (${MAX_FINITE_LEASE_TTL_SEC}s). Pass --permanent (or --ttl permanent) for a non-expiring lease.`,
    );
  }

  return { permanent: false, ttlSec: totalSec };
}

/**
 * Formats a lease expiration timestamp (or `null` for permanent) into a concise human string
 * such as `364d 23h`, `23h 59m`, `14m`, `permanent`, or `expired`.
 */
export function formatRemainingDuration(
  expiresAt: string | null,
  nowMs: number = Date.now(),
): string {
  if (expiresAt === null) return 'permanent';
  const expMs = Date.parse(expiresAt);
  if (!Number.isFinite(expMs)) return expiresAt.slice(0, 24);
  const diffSec = Math.floor((expMs - nowMs) / 1000);
  if (diffSec <= 0) return 'expired';

  if (diffSec >= 86_400) {
    const days = Math.floor(diffSec / 86_400);
    const hours = Math.floor((diffSec % 86_400) / 3600);
    return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
  }
  if (diffSec >= 3600) {
    const hours = Math.floor(diffSec / 3600);
    const mins = Math.floor((diffSec % 3600) / 60);
    return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
  }
  if (diffSec >= 60) {
    const mins = Math.floor(diffSec / 60);
    const secs = diffSec % 60;
    return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
  }
  return `${diffSec}s`;
}
