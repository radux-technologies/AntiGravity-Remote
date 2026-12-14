/**
 * AntiGravity 2.0 Onyx Theme Bridge for Remote Fleet Dual-Surface UI.
 *
 * Host CSS variables are bridged natively in `styles.css` via
 * `var(--color-*, var(--*, <Onyx fallback>))` without mutating stale alias
 * properties onto `:root`. This module handles:
 * 1. Accurate luminance detection for hex, rgb()/rgba(), CSS Color 4
 *    `color(srgb r g b)` / `color(display-p3 ...)`, and hsl()/hsla().
 * 2. Live computed-style probe resolution on `var(--color-background-primary, var(--background))`.
 * 3. Sidecar `:root[style]` MutationObserver + `theme-change` postMessage sync +
 *    standalone `prefers-color-scheme: dark` listener.
 * 4. Subtle header Light/Dark toggle override (`data-theme-source="user"`) that
 *    cleanly yields whenever the host pushes a new theme update.
 */

export type ThemeMode = 'light' | 'dark';
export type ThemeSource = 'host' | 'user' | 'system';

export interface McpThemeContextLike {
  readonly theme?: ThemeMode | undefined;
  readonly styles?:
    | {
        readonly variables?: Readonly<Record<string, string | undefined>> | undefined;
      }
    | undefined;
}

export interface SidecarThemeBridgeOptions {
  readonly initialTheme?: ThemeMode | null | undefined;
  readonly onThemeChange?: ((theme: ThemeMode, source: ThemeSource) => void) | undefined;
}

function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0;
  if (value < 0) return 0;
  if (value > 1) return 1;
  return value;
}

function relativeLuminance(r: number, g: number, b: number): number {
  return 0.2126 * clamp01(r) + 0.7152 * clamp01(g) + 0.0722 * clamp01(b);
}

function parseRgbChannel(raw: string): number | null {
  const trimmed = raw.trim();
  if (trimmed.endsWith('%')) {
    const pct = Number.parseFloat(trimmed.slice(0, -1));
    return Number.isFinite(pct) ? pct / 100 : null;
  }
  const n = Number.parseFloat(trimmed);
  return Number.isFinite(n) ? n / 255 : null;
}

function parseHslToRgb(hDeg: number, sPct: number, lPct: number): [number, number, number] {
  const h = ((hDeg % 360) + 360) % 360;
  const s = clamp01(sPct / 100);
  const l = clamp01(lPct / 100);
  const c = (1 - Math.abs(2 * l - 1)) * s;
  const x = c * (1 - Math.abs(((h / 60) % 2) - 1));
  const m = l - c / 2;
  let r1 = 0;
  let g1 = 0;
  let b1 = 0;
  if (h < 60) {
    r1 = c;
    g1 = x;
  } else if (h < 120) {
    r1 = x;
    g1 = c;
  } else if (h < 180) {
    g1 = c;
    b1 = x;
  } else if (h < 240) {
    g1 = x;
    b1 = c;
  } else if (h < 300) {
    r1 = x;
    b1 = c;
  } else {
    r1 = c;
    b1 = x;
  }
  return [r1 + m, g1 + m, b1 + m];
}

/**
 * Parses a CSS color string into an approximate sRGB luminance in `[0, 1]`.
 * Handles `#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`, `rgb()/rgba()` (0..255 or %),
 * CSS Color 4 `color(srgb r g b ...)` (0..1 or %), and `hsl()/hsla()`.
 */
export function parseColorLuminance(colorStr: string): number | null {
  const s = colorStr.trim().toLowerCase();
  if (!s) return null;

  // 1. Hex (#rgb, #rgba, #rrggbb, #rrggbbaa)
  const hexMatch = /^#([0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})$/.exec(s);
  if (hexMatch) {
    const raw = hexMatch[1]!;
    const hex =
      raw.length === 3 || raw.length === 4
        ? `${raw[0]}${raw[0]}${raw[1]}${raw[1]}${raw[2]}${raw[2]}`
        : raw.slice(0, 6);
    const r = Number.parseInt(hex.slice(0, 2), 16) / 255;
    const g = Number.parseInt(hex.slice(2, 4), 16) / 255;
    const b = Number.parseInt(hex.slice(4, 6), 16) / 255;
    return relativeLuminance(r, g, b);
  }

  // 2. CSS Color 4 `color(srgb r g b [/ a])` (values are 0..1, or %)
  const colorFnMatch = /^color\(\s*[a-z0-9-]+\s+([^/\s)]+)\s+([^/\s)]+)\s+([^/\s)]+)/.exec(s);
  if (colorFnMatch) {
    const channels = [colorFnMatch[1]!, colorFnMatch[2]!, colorFnMatch[3]!].map((part) => {
      const trimmed = part.trim();
      if (trimmed.endsWith('%')) {
        const pct = Number.parseFloat(trimmed.slice(0, -1));
        return Number.isFinite(pct) ? pct / 100 : NaN;
      }
      return Number.parseFloat(trimmed);
    });
    if (channels.every((n) => Number.isFinite(n))) {
      return relativeLuminance(channels[0]!, channels[1]!, channels[2]!);
    }
  }

  // 3. `rgb()` / `rgba()` (legacy comma-separated and CSS Color 4 space-separated)
  const rgbMatch = /^rgba?\(\s*([^,\s/)]+)[,\s]+([^,\s/)]+)[,\s]+([^,\s/)]+)/.exec(s);
  if (rgbMatch) {
    const r = parseRgbChannel(rgbMatch[1]!);
    const g = parseRgbChannel(rgbMatch[2]!);
    const b = parseRgbChannel(rgbMatch[3]!);
    if (r !== null && g !== null && b !== null) {
      return relativeLuminance(r, g, b);
    }
  }

  // 4. `hsl()` / `hsla()`
  const hslMatch =
    /^hsla?\(\s*(-?\d+(?:\.\d+)?)(?:deg)?[,\s]+(\d+(?:\.\d+)?)%[,\s]+(\d+(?:\.\d+)?)%/.exec(s);
  if (hslMatch) {
    const h = Number.parseFloat(hslMatch[1]!);
    const sat = Number.parseFloat(hslMatch[2]!);
    const light = Number.parseFloat(hslMatch[3]!);
    if (Number.isFinite(h) && Number.isFinite(sat) && Number.isFinite(light)) {
      const [r, g, b] = parseHslToRgb(h, sat, light);
      return relativeLuminance(r, g, b);
    }
  }

  return null;
}

export function detectThemeFromColor(colorStr: string): ThemeMode | null {
  const lum = parseColorLuminance(colorStr);
  if (lum === null) return null;
  return lum < 0.5 ? 'dark' : 'light';
}

export function detectThemeFromCssVariables(
  vars: Readonly<Record<string, string | undefined>>,
): ThemeMode | null {
  const bg = vars['--color-background-primary'] ?? vars['--background'];
  if (!bg) return null;
  return detectThemeFromColor(bg);
}

function readHostBgVariableValue(root: HTMLElement): string {
  const inlineMcp = root.style?.getPropertyValue?.('--color-background-primary')?.trim() ?? '';
  if (inlineMcp) return inlineMcp;
  const inlineSidecar = root.style?.getPropertyValue?.('--background')?.trim() ?? '';
  if (inlineSidecar) return inlineSidecar;
  if (typeof getComputedStyle === 'function') {
    try {
      const cs = getComputedStyle(root);
      const mcpVal = cs.getPropertyValue('--color-background-primary').trim();
      if (mcpVal) return mcpVal;
      const sidecarVal = cs.getPropertyValue('--background').trim();
      if (sidecarVal) return sidecarVal;
    } catch {
      // ignore non-DOM test shims
    }
  }
  return '';
}

function readHostThemeSignature(root: HTMLElement): string {
  const style = root.style;
  if (!style || typeof style.getPropertyValue !== 'function') return '';
  return [
    style.getPropertyValue('--color-background-primary').trim(),
    style.getPropertyValue('--background').trim(),
    style.getPropertyValue('--color-text-primary').trim(),
    style.getPropertyValue('--foreground').trim(),
  ].join('|');
}

/**
 * Resolves the host's active background variable (`--color-background-primary`
 * or `--background`) through a hidden probe `<span>` so any CSS Color 4 value
 * (`oklch()`, `color(srgb ...)`, `color-mix()`, `var(...)`) is normalized by
 * Chromium/Electron's computed style engine.
 *
 * Returns `null` when no host background token is present (standalone mode).
 */
export function detectThemeFromComputedRoot(
  root: HTMLElement | null = typeof document !== 'undefined' ? document.documentElement : null,
): ThemeMode | null {
  if (!root) return null;
  const rawVar = readHostBgVariableValue(root);
  if (!rawVar) return null;

  const doc = root.ownerDocument;
  if (doc && typeof doc.createElement === 'function' && typeof getComputedStyle === 'function') {
    const probe = doc.createElement('span');
    probe.style.cssText =
      'position:absolute;visibility:hidden;pointer-events:none;color:var(--color-background-primary, var(--background))';
    try {
      root.appendChild(probe);
      const computed = getComputedStyle(probe).color;
      probe.remove();
      const fromComputed = detectThemeFromColor(computed);
      if (fromComputed) return fromComputed;
    } catch {
      try {
        probe.remove();
      } catch {
        // ignore
      }
    }
  }

  return detectThemeFromColor(rawVar);
}

export function getSystemPreferredTheme(): ThemeMode {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    try {
      return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    } catch {
      // ignore
    }
  }
  return 'light';
}

export function normalizeHostThemeType(raw: unknown): ThemeMode | null {
  if (typeof raw !== 'string') return null;
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'light' || normalized === 'hclight') return 'light';
  if (normalized === 'dark' || normalized === 'hcdark') return 'dark';
  return null;
}

export function hasHostThemeTokens(
  root: HTMLElement | null = typeof document !== 'undefined' ? document.documentElement : null,
): boolean {
  if (!root) return false;
  if (root.dataset['themeSource'] === 'host') return true;
  return Boolean(readHostBgVariableValue(root));
}

export function getActiveThemeMode(
  root: HTMLElement | null = typeof document !== 'undefined' ? document.documentElement : null,
): ThemeMode {
  if (root) {
    const explicit = root.dataset['theme'];
    if (explicit === 'light' || explicit === 'dark') return explicit;
    const fromHost = detectThemeFromComputedRoot(root);
    if (fromHost) return fromHost;
  }
  return getSystemPreferredTheme();
}

export function applyUnifiedThemeMode(
  theme: ThemeMode,
  root: HTMLElement | null = typeof document !== 'undefined' ? document.documentElement : null,
  source: ThemeSource = 'host',
): void {
  if (!root) return;
  if (root.dataset['theme'] !== theme) {
    root.dataset['theme'] = theme;
  }
  if (root.dataset['themeSource'] !== source) {
    root.dataset['themeSource'] = source;
  }
  if (root.style && root.style.colorScheme !== theme) {
    root.style.colorScheme = theme;
  }
}

/**
 * Toggles between Onyx Light and Onyx Dark as a user override.
 * Automatically yields back to host theme whenever the host pushes an update.
 */
export function toggleUserTheme(
  root: HTMLElement | null = typeof document !== 'undefined' ? document.documentElement : null,
): ThemeMode {
  const current = getActiveThemeMode(root);
  const next: ThemeMode = current === 'dark' ? 'light' : 'dark';
  applyUnifiedThemeMode(next, root, 'user');
  return next;
}

/**
 * Applies CSS custom properties directly onto `:root` WITHOUT mutating or
 * copying stale cross-surface aliases (CSS `var(--color-*, var(--*, fallback))`
 * resolves both host contracts natively).
 */
export function applyThemeCssVariables(
  vars: Readonly<Record<string, string | undefined>>,
  root: HTMLElement | null = typeof document !== 'undefined' ? document.documentElement : null,
): void {
  if (!root) return;
  for (const [key, value] of Object.entries(vars)) {
    if (!key.startsWith('--') || typeof value !== 'string' || !value.trim()) continue;
    root.style.setProperty(key, value);
  }
  const detected = detectThemeFromComputedRoot(root) ?? detectThemeFromCssVariables(vars);
  if (detected) {
    applyUnifiedThemeMode(detected, root, 'host');
  }
}

/**
 * Applies MCP App host theme cleanly. Prefers explicit `ctx.theme`; only falls
 * back to computed-style / CSS variable luminance if `ctx.theme` is absent.
 * Always yields any prior user Light/Dark toggle back to the host.
 */
export function applyMcpHostContextTheme(
  ctx: McpThemeContextLike | undefined | null,
  root: HTMLElement | null = typeof document !== 'undefined' ? document.documentElement : null,
): ThemeMode | null {
  if (!ctx || !root) return null;

  if (ctx.theme === 'light' || ctx.theme === 'dark') {
    applyUnifiedThemeMode(ctx.theme, root, 'host');
    return ctx.theme;
  }

  const detected =
    detectThemeFromComputedRoot(root) ??
    (ctx.styles?.variables ? detectThemeFromCssVariables(ctx.styles.variables) : null);
  if (detected) {
    applyUnifiedThemeMode(detected, root, 'host');
    return detected;
  }

  return null;
}

/**
 * Installs Sidecar host theme synchronization:
 * - Reads computed host background via hidden probe `<span>` (rgb + color(srgb ...))
 * - Observes `:root[style]` via `MutationObserver` for `/preload.js` updates
 * - Listens for `theme-change` postMessage payloads
 * - Follows `prefers-color-scheme: dark` when opened standalone (no host vars)
 * - Yields any user header Light/Dark toggle whenever the host pushes a new theme
 */
export function installSidecarThemeBridge(
  root: HTMLElement | null = typeof document !== 'undefined' ? document.documentElement : null,
  opts: SidecarThemeBridgeOptions = {},
): () => void {
  if (typeof window === 'undefined' || !root) {
    return () => {};
  }

  let lastHostSig = readHostThemeSignature(root);

  const notify = (theme: ThemeMode, source: ThemeSource) => {
    opts.onThemeChange?.(theme, source);
  };

  const syncFromHostOrSystem = (forceHostYield: boolean): void => {
    const fromHost = detectThemeFromComputedRoot(root);
    if (fromHost) {
      if (forceHostYield || root.dataset['themeSource'] !== 'user') {
        const prev = root.dataset['theme'];
        const prevSource = root.dataset['themeSource'];
        applyUnifiedThemeMode(fromHost, root, 'host');
        if (prev !== fromHost || prevSource !== 'host') {
          notify(fromHost, 'host');
        }
      }
      return;
    }

    if (root.dataset['themeSource'] !== 'user') {
      const sys = getSystemPreferredTheme();
      const prev = root.dataset['theme'];
      applyUnifiedThemeMode(sys, root, 'system');
      if (prev !== sys) {
        notify(sys, 'system');
      }
    }
  };

  // Initial theme setup: deep-link ?theme=light|dark acts as an initial user override
  // that still yields if the host subsequently pushes a live theme update.
  if (opts.initialTheme === 'light' || opts.initialTheme === 'dark') {
    applyUnifiedThemeMode(opts.initialTheme, root, 'user');
    notify(opts.initialTheme, 'user');
  } else {
    syncFromHostOrSystem(true);
  }

  // 1. Observe `:root[style]` written by `/preload.js`
  let observer: MutationObserver | null = null;
  if (typeof MutationObserver !== 'undefined') {
    observer = new MutationObserver(() => {
      const nextSig = readHostThemeSignature(root);
      if (nextSig && nextSig !== lastHostSig) {
        lastHostSig = nextSig;
        syncFromHostOrSystem(true);
      }
    });
    observer.observe(root, { attributes: true, attributeFilter: ['style'] });
  }

  // 2. Listen to `theme-change` postMessage directly (covers fallback/standalone frames)
  const isSafeCssCustomPropValue = (raw: string): boolean => {
    const trimmed = raw.trim();
    return (
      trimmed.length > 0 &&
      trimmed.length <= 128 &&
      !/[;{}\r\n]/.test(trimmed) &&
      !/(?:url|expression)\s*\(/i.test(trimmed) &&
      /^[#a-zA-Z0-9(),.%\s/+_-]+$/.test(trimmed)
    );
  };
  const isAllowedThemeOrigin = (origin: string | undefined): boolean => {
    if (!origin || origin === 'null') return true;
    return (
      origin.startsWith('vscode-webview://') ||
      origin.startsWith('vscode-file://') ||
      origin.startsWith('file://') ||
      /^https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?$/i.test(origin)
    );
  };
  const messageHandler = (event: MessageEvent) => {
    if ('parent' in window && window.parent && event.source && event.source !== window.parent) {
      return;
    }
    if (!isAllowedThemeOrigin((event as { origin?: string }).origin)) {
      return;
    }
    const data = event.data as
      | {
          type?: string;
          payload?: {
            theme?: string;
            themeType?: string;
            cssVariables?: Record<string, string | undefined>;
          };
        }
      | undefined;
    if (!data || data.type !== 'theme-change') return;

    const vars = data.payload?.cssVariables;
    if (vars && typeof vars === 'object') {
      for (const [key, value] of Object.entries(vars)) {
        if (!/^--[a-zA-Z0-9_-]{1,64}$/.test(key) || typeof value !== 'string' || !isSafeCssCustomPropValue(value)) {
          continue;
        }
        if (root.style.getPropertyValue(key).trim() !== value.trim()) {
          root.style.setProperty(key, value);
        }
      }
      lastHostSig = readHostThemeSignature(root);
    }

    const explicitMode =
      normalizeHostThemeType(data.payload?.themeType) ??
      normalizeHostThemeType(data.payload?.theme);
    if (explicitMode) {
      applyUnifiedThemeMode(explicitMode, root, 'host');
      notify(explicitMode, 'host');
      return;
    }

    const detected =
      detectThemeFromComputedRoot(root) ??
      (vars && typeof vars === 'object' ? detectThemeFromCssVariables(vars) : null);
    if (detected) {
      applyUnifiedThemeMode(detected, root, 'host');
      notify(detected, 'host');
    }
  };
  window.addEventListener('message', messageHandler);

  // 3. Follow system `prefers-color-scheme: dark` dynamically when standalone
  let mql: MediaQueryList | null = null;
  const mqlHandler = () => {
    if (!readHostBgVariableValue(root) && root.dataset['themeSource'] !== 'user') {
      const sys = getSystemPreferredTheme();
      applyUnifiedThemeMode(sys, root, 'system');
      notify(sys, 'system');
    }
  };
  if (typeof window.matchMedia === 'function') {
    try {
      mql = window.matchMedia('(prefers-color-scheme: dark)');
      if (typeof mql.addEventListener === 'function') {
        mql.addEventListener('change', mqlHandler);
      } else if (typeof mql.addListener === 'function') {
        mql.addListener(mqlHandler);
      }
    } catch {
      mql = null;
    }
  }

  return () => {
    observer?.disconnect();
    window.removeEventListener('message', messageHandler);
    if (mql) {
      try {
        if (typeof mql.removeEventListener === 'function') {
          mql.removeEventListener('change', mqlHandler);
        } else if (typeof mql.removeListener === 'function') {
          mql.removeListener(mqlHandler);
        }
      } catch {
        // ignore
      }
    }
  };
}
