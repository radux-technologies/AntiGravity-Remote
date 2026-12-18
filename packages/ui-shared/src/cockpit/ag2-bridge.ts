export interface Ag2SidecarRuntimeConfig {
  readonly token?: string | undefined;
  readonly conversationId?: string | undefined;
  readonly remoteHost?: boolean | undefined;
}

export interface Ag2ArtifactCommentInput {
  readonly id?: string | undefined;
  readonly uri: string;
  readonly comment: string;
  readonly selection?: unknown;
  readonly pageTitle?: string | undefined;
  readonly sidecarViewLink?: string | undefined;
  readonly fallbackConversationId?: string | undefined;
}

interface WindowWithAg2Sidecar {
  __ANTIGRAVITY_SIDECAR_CONFIG__?: Ag2SidecarRuntimeConfig;
  sidecar?: {
    readonly conversationId?: string | null;
    fetch?: (url: string, options?: RequestInit) => Promise<Response>;
    getWorkspaceUris?: () => Promise<string[]>;
    onWorkspaceChange?: (cb: (uris: string[]) => void) => () => void;
    ui?: {
      toggleAuxPane?: (opts: Record<string, unknown>) => Promise<unknown> | unknown;
      toggleConversation?: (conversationId: string, opts?: Record<string, unknown>) => Promise<unknown> | unknown;
      closeConversation?: () => Promise<unknown> | unknown;
      addArtifactComment?: (payload: Record<string, unknown>) => Promise<unknown> | unknown;
      setTabTitle?: (title: string | null) => void;
    };
  };
  innerWidth?: number;
  innerHeight?: number;
  addEventListener?: (ev: string, fn: () => void) => void;
  removeEventListener?: (ev: string, fn: () => void) => void;
}

function getWin(): WindowWithAg2Sidecar | null {
  return typeof window !== 'undefined' ? (window as unknown as WindowWithAg2Sidecar) : null;
}

export function isRemoteHost(): boolean {
  try {
    return getWin()?.__ANTIGRAVITY_SIDECAR_CONFIG__?.remoteHost === true;
  } catch {
    return false;
  }
}

export function getConversationId(): string | null {
  try {
    const win = getWin();
    const raw =
      win?.sidecar?.conversationId ?? win?.__ANTIGRAVITY_SIDECAR_CONFIG__?.conversationId ?? '';
    return typeof raw === 'string' && raw.trim() ? raw.trim() : null;
  } catch {
    return null;
  }
}

export function isHiddenFrame(): boolean {
  try {
    const docHidden =
      typeof document !== 'undefined' && document.visibilityState === 'hidden';
    const win = getWin();
    const zeroViewport =
      win !== null &&
      typeof win.innerWidth === 'number' &&
      typeof win.innerHeight === 'number' &&
      win.innerWidth === 0 &&
      win.innerHeight === 0;
    return Boolean(docHidden || zeroViewport);
  } catch {
    return false;
  }
}

export function subscribeFrameVisibility(onChange: (hidden: boolean) => void): () => void {
  let lastHidden = isHiddenFrame();
  const notify = () => {
    const next = isHiddenFrame();
    if (next !== lastHidden) {
      lastHidden = next;
      onChange(next);
    }
  };

  let resizeObserver: ResizeObserver | null = null;
  try {
    if (
      typeof ResizeObserver !== 'undefined' &&
      typeof document !== 'undefined' &&
      document.documentElement
    ) {
      resizeObserver = new ResizeObserver(() => notify());
      resizeObserver.observe(document.documentElement);
    }
  } catch {
    // ignore ResizeObserver failures inside headless/fake DOMs
  }

  const win = getWin();
  try {
    win?.addEventListener?.('resize', notify);
  } catch {
    // ignore
  }
  try {
    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      document.addEventListener('visibilitychange', notify);
    }
  } catch {
    // ignore
  }

  return () => {
    try {
      resizeObserver?.disconnect();
    } catch {
      // ignore
    }
    try {
      win?.removeEventListener?.('resize', notify);
    } catch {
      // ignore
    }
    try {
      if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
        document.removeEventListener('visibilitychange', notify);
      }
    } catch {
      // ignore
    }
  };
}

export function setTabTitle(title: string | null): void {
  try {
    getWin()?.sidecar?.ui?.setTabTitle?.(title);
  } catch {
    // ignore outside AG2
  }
}

function isBridgeCallOk(result: unknown): boolean {
  if (result === false) return false;
  if (result && typeof result === 'object') {
    const rec = result as { isError?: unknown; ok?: unknown };
    if (rec.isError === true || rec.ok === false) return false;
  }
  return true;
}

export async function toggleConversation(
  conversationId: string,
  options?: Record<string, unknown>,
): Promise<boolean> {
  try {
    const fn = getWin()?.sidecar?.ui?.toggleConversation;
    if (typeof fn !== 'function') return false;
    const res = await fn(conversationId, options);
    return isBridgeCallOk(res);
  } catch {
    return false;
  }
}

export async function addArtifactComment(input: Ag2ArtifactCommentInput): Promise<boolean> {
  try {
    const fn = getWin()?.sidecar?.ui?.addArtifactComment;
    if (typeof fn !== 'function') return false;
    const res = await fn({ ...input });
    return isBridgeCallOk(res);
  } catch {
    return false;
  }
}

export async function openAuxPaneFileView(uri: string): Promise<boolean> {
  try {
    const fn = getWin()?.sidecar?.ui?.toggleAuxPane;
    if (typeof fn !== 'function') return false;
    const res = await fn({ tabType: 'fileView', uri });
    return isBridgeCallOk(res);
  } catch {
    return false;
  }
}

export async function getWorkspaceUris(): Promise<string[]> {
  try {
    const fn = getWin()?.sidecar?.getWorkspaceUris;
    if (typeof fn !== 'function') return [];
    const uris = await fn();
    return Array.isArray(uris) ? uris.filter((u): u is string => typeof u === 'string') : [];
  } catch {
    return [];
  }
}

export function onWorkspaceChange(cb: (uris: string[]) => void): () => void {
  try {
    const sub = getWin()?.sidecar?.onWorkspaceChange;
    if (typeof sub !== 'function') return () => {};
    return sub((uris) => {
      cb(Array.isArray(uris) ? uris.filter((u): u is string => typeof u === 'string') : []);
    });
  } catch {
    return () => {};
  }
}

export function safeLocalStorageGet(key: string): string | null {
  try {
    if (typeof localStorage !== 'undefined' && typeof localStorage.getItem === 'function') {
      return localStorage.getItem(key);
    }
  } catch {
    // sandboxed iframe / null origin
  }
  return null;
}

export function safeLocalStorageSet(key: string, val: string): void {
  try {
    if (typeof localStorage !== 'undefined' && typeof localStorage.setItem === 'function') {
      localStorage.setItem(key, val);
    }
  } catch {
    // sandboxed iframe / null origin
  }
}

export async function safeCopyText(doc: Document, text: string): Promise<boolean> {
  if (!text) return false;
  try {
    if (
      typeof navigator !== 'undefined' &&
      navigator.clipboard &&
      typeof navigator.clipboard.writeText === 'function'
    ) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fallback below
  }
  try {
    if (doc?.body && typeof doc.createElement === 'function' && typeof doc.execCommand === 'function') {
      const ta = doc.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', 'true');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      doc.body.appendChild(ta);
      ta.select();
      const ok = doc.execCommand('copy');
      ta.remove();
      return Boolean(ok);
    }
  } catch {
    // ignore
  }
  return false;
}
