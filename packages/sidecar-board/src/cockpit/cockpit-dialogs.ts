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
        dialog.removeAttribute('open');
      }
    } catch {
      dialog.removeAttribute('open');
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

/**
 * Opens a non-modal `<dialog popover="manual">` inspector drawer so operators can keep
 * interacting with underlying tables and controls while inspecting details.
 */
export function openCockpitPopoverInspector(opts: {
  readonly doc: Document;
  readonly hostParent?: HTMLElement | undefined;
  readonly title: string;
  readonly bodyBuilder: (body: HTMLElement, close: () => void) => void;
}): CockpitDialogHandle {
  const { doc, title } = opts;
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

  const header = domEl(doc, 'div', 'agr-dialog-header');
  header.appendChild(domEl(doc, 'strong', 'agr-section-title', title));
  const closeBtn = domEl(doc, 'button', 'agr-btn agr-btn-ghost agr-btn-sm', 'Close');
  closeBtn.type = 'button';
  header.appendChild(closeBtn);
  dialog.appendChild(header);

  const body = domEl(doc, 'div', 'agr-stack-sm');
  dialog.appendChild(body);

  const close = () => {
    try {
      if (typeof dialog.hidePopover === 'function') dialog.hidePopover();
    } catch {
      // ignore
    }
    dialog.removeAttribute('open');
    dialog.remove?.();
  };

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
