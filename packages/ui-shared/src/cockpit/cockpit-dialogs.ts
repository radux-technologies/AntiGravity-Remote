const SVG_NS = 'http://www.w3.org/2000/svg';

export function domEl<K extends keyof HTMLElementTagNameMap>(
  doc: Document,
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function svgEl(
  doc: Document,
  tag: string,
  attrs: Readonly<Record<string, string | number>> = {},
): SVGElement {
  const node = doc.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  return node;
}

export function createStatusPill(
  doc: Document,
  tone: 'neutral' | 'ok' | 'warn' | 'danger',
  label: string,
): HTMLElement {
  const cls =
    tone === 'neutral'
      ? 'agr-cockpit-status-pill'
      : `agr-cockpit-status-pill ${tone}`;
  const pill = domEl(doc, 'span', cls);
  const dot = domEl(
    doc,
    'span',
    `agr-dot ${tone === 'ok' ? 'agr-dot-online' : tone === 'warn' ? 'agr-dot-degraded' : tone === 'danger' ? 'agr-dot-offline' : ''}`,
  );
  dot.setAttribute('aria-hidden', 'true');
  pill.appendChild(dot);
  pill.appendChild(domEl(doc, 'span', undefined, label));
  return pill;
}

export function createSemanticTable(
  doc: Document,
  captionText: string,
  columns: readonly string[],
  rows: readonly (readonly (string | HTMLElement)[])[],
): HTMLElement {
  const wrap = domEl(doc, 'div', 'agr-cockpit-table-wrap');
  const table = domEl(doc, 'table', 'agr-cockpit-table');
  const caption = domEl(doc, 'caption', undefined, captionText);
  table.appendChild(caption);

  const thead = domEl(doc, 'thead');
  const headTr = domEl(doc, 'tr');
  for (const col of columns) {
    const th = domEl(doc, 'th', undefined, col);
    th.setAttribute('scope', 'col');
    headTr.appendChild(th);
  }
  thead.appendChild(headTr);
  table.appendChild(thead);

  const tbody = domEl(doc, 'tbody');
  for (const rowCells of rows) {
    const tr = domEl(doc, 'tr');
    rowCells.forEach((cell, idx) => {
      const td = idx === 0 ? domEl(doc, 'th') : domEl(doc, 'td');
      if (idx === 0) td.setAttribute('scope', 'row');
      if (typeof cell === 'string') {
        td.textContent = cell;
      } else {
        td.appendChild(cell);
      }
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
  return wrap;
}

export interface CockpitModalOptions {
  readonly doc: Document;
  readonly hostParent?: HTMLElement | undefined;
  readonly title: string;
  readonly closedBy?: 'closerequest' | 'none' | 'any' | undefined;
  readonly bodyBuilder: (body: HTMLElement, close: () => void) => void;
}

export interface CockpitDialogHandle {
  readonly dialog: HTMLDialogElement;
  close(): void;
}

function getDialogMountTarget(doc: Document, hostParent?: HTMLElement): HTMLElement {
  if (hostParent) return hostParent;
  return doc.body ?? doc.documentElement;
}

/**
 * Opens an accessible native `<dialog>` modal with `showModal()`, `closedby` attribute,
 * Escape enforcement, and bounding-rect backdrop light-dismiss fallback.
 */
export function openCockpitModal(opts: CockpitModalOptions): CockpitDialogHandle {
  const { doc, title } = opts;
  const closedBy = opts.closedBy ?? 'closerequest';
  const dialog = doc.createElement('dialog') as HTMLDialogElement;
  dialog.className = 'agr-dialog';
  dialog.setAttribute('closedby', closedBy);
  dialog.setAttribute('aria-modal', 'true');
  dialog.setAttribute('data-cockpit-dialog', 'modal');

  const header = domEl(doc, 'div', 'agr-dialog-header');
  header.appendChild(domEl(doc, 'strong', 'agr-section-title', title));
  const closeBtn = domEl(doc, 'button', 'agr-btn agr-btn-ghost agr-btn-sm', 'Close');
  closeBtn.type = 'button';
  closeBtn.setAttribute('data-action', 'dialog-close');
  header.appendChild(closeBtn);
  dialog.appendChild(header);

  const body = domEl(doc, 'div', 'agr-stack-sm');
  dialog.appendChild(body);

  const close = () => {
    try {
      if (typeof dialog.close === 'function' && dialog.open) {
        dialog.close();
      } else {
        dialog.removeAttribute?.('open');
      }
    } catch {
      dialog.removeAttribute?.('open');
    }
    dialog.remove?.();
  };

  closeBtn.addEventListener('click', close);

  dialog.addEventListener('cancel', (ev) => {
    if (closedBy === 'none') {
      ev.preventDefault?.();
    } else {
      close();
    }
  });

  dialog.addEventListener('click', (ev) => {
    if (closedBy === 'none') return;
    if (ev.target !== dialog) return;
    if (typeof dialog.getBoundingClientRect === 'function') {
      const rect = dialog.getBoundingClientRect();
      const mouse = ev as MouseEvent;
      if (
        typeof mouse.clientX === 'number' &&
        typeof mouse.clientY === 'number' &&
        (mouse.clientX < rect.left ||
          mouse.clientX > rect.right ||
          mouse.clientY < rect.top ||
          mouse.clientY > rect.bottom)
      ) {
        close();
      }
    }
  });

  opts.bodyBuilder(body, close);
  getDialogMountTarget(doc, opts.hostParent).appendChild(dialog);

  try {
    if (typeof dialog.showModal === 'function') {
      dialog.showModal();
    } else {
      dialog.setAttribute('open', 'true');
    }
  } catch {
    dialog.setAttribute('open', 'true');
  }

  return { dialog, close };
}

export interface ConfirmModalOptions {
  readonly doc: Document;
  readonly hostParent?: HTMLElement | undefined;
  readonly title: string;
  readonly message: string;
  readonly detail?: string | undefined;
  readonly confirmLabel?: string | undefined;
  readonly cancelLabel?: string | undefined;
  readonly confirmTone?: 'primary' | 'danger' | undefined;
  readonly onConfirm: () => Promise<void> | void;
}

export function openConfirmModal(opts: ConfirmModalOptions): CockpitDialogHandle {
  return openCockpitModal({
    doc: opts.doc,
    hostParent: opts.hostParent,
    title: opts.title,
    closedBy: 'closerequest',
    bodyBuilder(body, close) {
      body.appendChild(domEl(opts.doc, 'p', 'agr-text-sm', opts.message));
      if (opts.detail) {
        body.appendChild(domEl(opts.doc, 'p', 'agr-muted agr-text-xs', opts.detail));
      }
      const actions = domEl(opts.doc, 'div', 'agr-dialog-footer');
      const cancelBtn = domEl(
        opts.doc,
        'button',
        'agr-btn agr-btn-ghost agr-btn-sm',
        opts.cancelLabel ?? 'Cancel',
      );
      cancelBtn.type = 'button';
      cancelBtn.setAttribute('data-action', 'confirm-modal-cancel');
      cancelBtn.addEventListener('click', close);

      const toneCls = opts.confirmTone === 'danger' ? 'agr-btn-danger' : 'agr-btn-primary';
      const confirmBtn = domEl(
        opts.doc,
        'button',
        `agr-btn ${toneCls} agr-btn-sm`,
        opts.confirmLabel ?? 'Confirm',
      );
      confirmBtn.type = 'button';
      confirmBtn.setAttribute('data-action', 'confirm-modal-ok');
      confirmBtn.addEventListener('click', async () => {
        confirmBtn.disabled = true;
        cancelBtn.disabled = true;
        try {
          await opts.onConfirm();
        } finally {
          close();
        }
      });

      actions.appendChild(cancelBtn);
      actions.appendChild(confirmBtn);
      body.appendChild(actions);
    },
  });
}

/**
 * Opens a non-modal `<dialog popover="manual">` inspector drawer so operators can keep
 * interacting with underlying tables and controls while inspecting details.
 */
const activePopoverCloseByDoc = new WeakMap<object, () => void>();

export function openCockpitPopoverInspector(opts: {
  readonly doc: Document;
  readonly hostParent?: HTMLElement | undefined;
  readonly title: string;
  readonly bodyBuilder: (body: HTMLElement, close: () => void) => void;
}): CockpitDialogHandle {
  const { doc, title } = opts;
  const prevClose = activePopoverCloseByDoc.get(doc as object);
  if (prevClose) {
    prevClose();
  }
  const existing = doc.querySelector?.('[data-cockpit-popover="true"]');
  if (existing && typeof existing.remove === 'function') {
    existing.remove();
  }

  const dialog = doc.createElement('dialog') as HTMLDialogElement & {
    showPopover?: () => void;
    hidePopover?: () => void;
  };
  dialog.className = 'agr-popover-inspector';
  dialog.setAttribute('popover', 'manual');
  dialog.setAttribute('data-cockpit-popover', 'true');

  const header = domEl(doc, 'div', 'agr-dialog-header agr-popover-drag-handle');
  header.appendChild(domEl(doc, 'strong', 'agr-section-title', title));
  const closeBtn = domEl(doc, 'button', 'agr-btn agr-btn-ghost agr-btn-sm', 'Close');
  closeBtn.type = 'button';
  closeBtn.setAttribute('aria-label', 'Close inspector');
  closeBtn.setAttribute('data-action', 'popover-close');
  header.appendChild(closeBtn);
  dialog.appendChild(header);

  const body = domEl(doc, 'div', 'agr-stack-sm');
  dialog.appendChild(body);

  let dragActive = false;
  let dragStartX = 0;
  let dragStartY = 0;
  let origLeft = 0;
  let origTop = 0;

  const onPointerMove = (ev: Event) => {
    if (!dragActive) return;
    const pe = ev as PointerEvent;
    if (typeof pe.clientX !== 'number' || typeof pe.clientY !== 'number') return;
    const nextLeft = Math.max(8, origLeft + (pe.clientX - dragStartX));
    const nextTop = Math.max(8, origTop + (pe.clientY - dragStartY));
    dialog.style.left = `${nextLeft}px`;
    dialog.style.top = `${nextTop}px`;
    dialog.style.right = 'auto';
    dialog.style.bottom = 'auto';
  };
  const onPointerUp = () => {
    dragActive = false;
  };
  const onKeyDown = (ev: Event) => {
    if ((ev as KeyboardEvent).key === 'Escape') {
      close();
    }
  };

  header.addEventListener('pointerdown', (ev) => {
    const pe = ev as PointerEvent;
    const target = ev.target as HTMLElement | null;
    if (target && target.closest?.('button')) return;
    if (typeof dialog.getBoundingClientRect !== 'function') return;
    if (typeof pe.clientX !== 'number' || typeof pe.clientY !== 'number') return;
    const rect = dialog.getBoundingClientRect();
    dragActive = true;
    dragStartX = pe.clientX;
    dragStartY = pe.clientY;
    origLeft = rect.left;
    origTop = rect.top;
  });

  const winObj = typeof window !== 'undefined' ? window : null;
  winObj?.addEventListener?.('pointermove', onPointerMove);
  winObj?.addEventListener?.('pointerup', onPointerUp);
  winObj?.addEventListener?.('pointercancel', onPointerUp);
  doc.addEventListener?.('keydown', onKeyDown);

  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    dragActive = false;
    winObj?.removeEventListener?.('pointermove', onPointerMove);
    winObj?.removeEventListener?.('pointerup', onPointerUp);
    winObj?.removeEventListener?.('pointercancel', onPointerUp);
    doc.removeEventListener?.('keydown', onKeyDown);
    if (activePopoverCloseByDoc.get(doc as object) === close) {
      activePopoverCloseByDoc.delete(doc as object);
    }
    try {
      if (typeof dialog.hidePopover === 'function') dialog.hidePopover();
    } catch {
      // ignore
    }
    dialog.removeAttribute?.('open');
    dialog.remove?.();
  };
  activePopoverCloseByDoc.set(doc as object, close);

  closeBtn.addEventListener('click', close);
  opts.bodyBuilder(body, close);
  getDialogMountTarget(doc, opts.hostParent).appendChild(dialog);

  try {
    if (typeof dialog.showPopover === 'function') {
      dialog.showPopover();
    } else {
      dialog.setAttribute('open', 'true');
    }
  } catch {
    dialog.setAttribute('open', 'true');
  }

  return { dialog, close };
}
