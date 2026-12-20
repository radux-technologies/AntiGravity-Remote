import type { DriverKind, IsolationMode, PermissionMode, RemoteSessionState } from '@ag-remote/protocol';
import { formatTimestampShort, getFilteredSessions } from '../components.js';
import type { FleetBoardRenderContext, FleetOverviewState } from '../types.js';
import { addArtifactComment, openAuxPaneFileView } from './ag2-bridge.js';
import { isCockpitErrorCode, type CockpitApi } from './cockpit-api.js';
import {
  createSemanticTable,
  createStatusPill,
  domEl,
  openCockpitModal,
} from './cockpit-dialogs.js';
import { getOrCreateSessionControls, type CockpitRuntimeStore } from './cockpit-store.js';

export function getDriverCapabilities(
  session: Pick<RemoteSessionState, 'driverKind' | 'supportsSteer' | 'supportsFork' | 'supportsModeSwitch'>,
): {
  readonly steer: boolean;
  readonly fork: boolean;
  readonly modeSwitch: boolean;
} {
  const fallback =
    session.driverKind === 'a2a-v1.0'
      ? { fork: false, modeSwitch: false }
      : session.driverKind === 'ahp-v1.1'
        ? { fork: false, modeSwitch: true }
        : { fork: true, modeSwitch: true };
  return {
    // Fail-closed: only advertise mid-turn steer when explicitly confirmed true by the driver.
    steer: Boolean(session.supportsSteer),
    fork: typeof session.supportsFork === 'boolean' ? session.supportsFork : fallback.fork,
    modeSwitch:
      typeof session.supportsModeSwitch === 'boolean'
        ? session.supportsModeSwitch
        : fallback.modeSwitch,
  };
}

export function formatSessionSendError(
  err: unknown,
  driverKind?: DriverKind,
): {
  readonly text: string;
  readonly kind: 'warn' | 'err';
  readonly steerUnsupported: boolean;
} {
  if (isCockpitErrorCode(err, ['STEER_UNSUPPORTED'])) {
    return {
      steerUnsupported: true,
      kind: 'warn',
      text: `Mid-turn steer is unsupported on ${driverKind ?? 'this'} sessions (STEER_UNSUPPORTED). Switched to Queue (FIFO) — queue your prompt and cancel the active turn to preempt.`,
    };
  }
  return {
    steerUnsupported: false,
    kind: 'err',
    text: `Send failed: ${err instanceof Error ? err.message : String(err)}`,
  };
}

function openLaunchOrForkDialog(opts: {
  readonly doc: Document;
  readonly state: FleetOverviewState;
  readonly api: CockpitApi;
  readonly ctx: FleetBoardRenderContext;
  readonly forkFrom?: RemoteSessionState | undefined;
  readonly overrideModel?: string | undefined;
  readonly overrideMode?: PermissionMode | undefined;
}): void {
  const { doc, state, api, ctx, forkFrom, overrideModel, overrideMode } = opts;
  openCockpitModal({
    doc,
    title: forkFrom ? `Fork Session — ${forkFrom.sessionId}` : 'Launch New Remote Session',
    closedBy: 'closerequest',
    bodyBuilder: (body, close) => {
      const hostSel = domEl(doc, 'select', 'agr-select');
      for (const h of state.hosts) {
        const opt = domEl(doc, 'option', undefined, `${h.displayName} (${h.maxAllowedMode})`);
        opt.value = h.hostId;
        opt.selected = forkFrom ? forkFrom.hostId === h.hostId : state.selectedHostId === h.hostId;
        hostSel.appendChild(opt);
      }
      if (forkFrom) hostSel.disabled = true;
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Target Host'));
      body.appendChild(hostSel);

      const wsSel = domEl(doc, 'select', 'agr-select');
      const drvSel = domEl(doc, 'select', 'agr-select');
      const isoSel = domEl(doc, 'select', 'agr-select');
      const modeSel = domEl(doc, 'select', 'agr-select');

      const syncHostCapabilities = () => {
        const chosenHost = state.hosts.find((h) => h.hostId === hostSel.value) ?? state.hosts[0];
        wsSel.replaceChildren();
        const autoWs = domEl(doc, 'option', undefined, '(Host default / arbitrary CWD)');
        autoWs.value = '';
        wsSel.appendChild(autoWs);
        for (const ws of chosenHost?.workspaces ?? []) {
          const opt = domEl(doc, 'option', undefined, `${ws.id} (${ws.rootPath})`);
          opt.value = ws.id;
          opt.selected = forkFrom?.workspaceId === ws.id;
          wsSel.appendChild(opt);
        }

        drvSel.replaceChildren();
        const autoDrv = domEl(doc, 'option', undefined, '(Host default driver)');
        autoDrv.value = '';
        drvSel.appendChild(autoDrv);
        const drivers = chosenHost?.drivers.filter((d) => d.available) ?? [];
        for (const d of drivers) {
          const opt = domEl(doc, 'option', undefined, `${d.kind} v${d.version}`);
          opt.value = d.kind;
          opt.selected = forkFrom?.driverKind === d.kind;
          drvSel.appendChild(opt);
        }
      };

      syncHostCapabilities();
      hostSel.addEventListener('change', syncHostCapabilities);

      for (const iso of ['worktree', 'folder', 'none'] as const) {
        const opt = domEl(doc, 'option', undefined, iso);
        opt.value = iso;
        opt.selected = iso === 'worktree';
        isoSel.appendChild(opt);
      }
      for (const m of ['bridged', 'sandbox_auto', 'turbo'] as const) {
        const opt = domEl(doc, 'option', undefined, m);
        opt.value = m;
        opt.selected = (overrideMode ?? forkFrom?.effectiveMode ?? 'bridged') === m;
        modeSel.appendChild(opt);
      }

      const profileIn = domEl(doc, 'input', 'agr-input mono');
      profileIn.type = 'text';
      profileIn.placeholder = 'Optional driver profile ID';
      profileIn.value = forkFrom?.driverProfile ?? '';
      profileIn.setAttribute('data-field-id', 'launch-driver-profile');

      const cwdIn = domEl(doc, 'input', 'agr-input mono');
      cwdIn.type = 'text';
      cwdIn.placeholder = 'Optional working directory override (requires allowArbitraryCwd)';
      cwdIn.setAttribute('data-field-id', 'launch-cwd');

      const modelIn = domEl(doc, 'input', 'agr-input mono');
      modelIn.type = 'text';
      modelIn.placeholder = 'default (host configured model-id)';
      modelIn.value = overrideModel ?? forkFrom?.model ?? '';

      const promptBox = domEl(doc, 'textarea', 'agr-code-textarea');
      promptBox.placeholder = forkFrom
        ? 'Continuation prompt for forked session...'
        : 'Enter task prompt for the new remote session...';
      if (forkFrom) promptBox.value = 'Continue from forked session state.';

      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Workspace'));
      body.appendChild(wsSel);
      if (!forkFrom) {
        body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Working Directory / CWD (optional)'));
        body.appendChild(cwdIn);
      }
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Driver'));
      body.appendChild(drvSel);
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Driver Profile (optional)'));
      body.appendChild(profileIn);
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Isolation Mode'));
      body.appendChild(isoSel);
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Permission Mode'));
      body.appendChild(modeSel);
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Model ID (optional)'));
      body.appendChild(modelIn);
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Initial Prompt'));
      body.appendChild(promptBox);

      const footer = domEl(doc, 'div', 'agr-dialog-footer');
      const cancel = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Cancel');
      cancel.type = 'button';
      cancel.addEventListener('click', close);
      footer.appendChild(cancel);

      const submitBtn = domEl(
        doc,
        'button',
        'agr-btn agr-btn-primary agr-btn-sm',
        forkFrom ? 'Fork Session' : 'Create Session',
      );
      submitBtn.type = 'button';
      submitBtn.setAttribute('data-action', forkFrom ? 'cockpit-confirm-fork' : 'cockpit-confirm-create-session');
      submitBtn.addEventListener('click', () => {
        const prompt = promptBox.value.trim();
        if (!prompt) {
          ctx.controller.showToast('Prompt is required.', 'warn');
          return;
        }
        const profileTrim = profileIn.value.trim();
        const cwdTrim = cwdIn.value.trim();
        const op = forkFrom
          ? api.forkSession(forkFrom.sessionId, {
              hostId: forkFrom.hostId,
              prompt,
              requestedMode: modeSel.value as PermissionMode,
              isolationMode: isoSel.value as IsolationMode,
              ...(modelIn.value.trim() ? { model: modelIn.value.trim() } : {}),
              ...(drvSel.value ? { driverKind: drvSel.value as DriverKind } : {}),
              ...(profileTrim ? { driverProfile: profileTrim } : {}),
            })
          : api.createSession({
              ...(hostSel.value ? { hostId: hostSel.value } : {}),
              ...(wsSel.value ? { workspaceId: wsSel.value } : {}),
              ...(cwdTrim ? { cwd: cwdTrim } : {}),
              ...(drvSel.value ? { driverKind: drvSel.value as DriverKind } : {}),
              ...(profileTrim ? { driverProfile: profileTrim } : {}),
              isolationMode: isoSel.value as IsolationMode,
              requestedMode: modeSel.value as PermissionMode,
              ...(modelIn.value.trim() ? { model: modelIn.value.trim() } : {}),
              prompt,
            });

        void op
          .then((res) => {
            close();
            ctx.controller.showToast(`Session ${res.sessionId} started on ${res.hostId}.`, 'ok');
            void ctx.controller.refresh().then(() => {
              ctx.controller.inspectSession(res.sessionId, res.hostId);
            });
          })
          .catch((err) => {
            ctx.controller.showToast(
              `Session launch failed: ${err instanceof Error ? err.message : String(err)}`,
              'err',
            );
          });
      });
      footer.appendChild(submitBtn);
      body.appendChild(footer);
    },
  });
}

export function renderSessionCockpitExtension(opts: {
  readonly doc: Document;
  readonly state: FleetOverviewState;
  readonly api: CockpitApi;
  readonly store: CockpitRuntimeStore;
  readonly ctx: FleetBoardRenderContext;
}): HTMLElement {
  const { doc, state, api, store, ctx } = opts;
  const root = domEl(doc, 'div', 'agr-cockpit-root');
  root.setAttribute('data-cockpit-sessions', 'true');

  // Top action bar: Launch Session & Fork Session
  const topBar = domEl(doc, 'section', 'agr-cockpit-card');
  const topHead = domEl(doc, 'div', 'agr-cockpit-between');
  topHead.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Session Cockpit Controls'));
  const topBtns = domEl(doc, 'div', 'agr-cockpit-flex');

  const launchBtn = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', '+ Launch Session');
  launchBtn.type = 'button';
  launchBtn.setAttribute('data-action', 'cockpit-launch-session');
  launchBtn.disabled = state.hosts.length === 0;
  launchBtn.addEventListener('click', () => openLaunchOrForkDialog({ doc, state, api, ctx }));
  topBtns.appendChild(launchBtn);

  const filtered = getFilteredSessions(state);
  const session =
    filtered.length === 0
      ? undefined
      : (filtered.find((s) => s.sessionId === state.selectedSessionId) ??
        (state.selectedHostId
          ? filtered.find((s) => s.hostId === state.selectedHostId)
          : undefined) ??
        filtered[0]);

  if (session) {
    const caps = getDriverCapabilities(session);
    const forkBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Fork Session');
    forkBtn.type = 'button';
    forkBtn.setAttribute('data-action', 'cockpit-fork-session');
    forkBtn.disabled = !caps.fork || session.lifecycle === 'disposed';
    forkBtn.addEventListener('click', () =>
      openLaunchOrForkDialog({ doc, state, api, ctx, forkFrom: session }),
    );
    topBtns.appendChild(forkBtn);

    const canHandoff = state.surface === 'sidecar' || state.capabilities.canSendMessage;
    if (canHandoff) {
      const handoffBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Hand Off to Chat');
      handoffBtn.type = 'button';
      handoffBtn.setAttribute('data-action', 'cockpit-handoff-chat');
      handoffBtn.addEventListener('click', () => {
        const title = `Handoff: ${session.workspaceId || session.sessionId.slice(0, 12)}`;
        const summaryText =
          session.latestSnapshot?.text?.trim() ||
          `Lifecycle: ${session.lifecycle}, host: ${session.hostId}, workspace: ${session.workspaceId ?? session.workspacePath ?? '-'}`;
        void api
          .handoffToChat({
            title,
            summaryText,
            hostId: session.hostId,
            sessionId: session.sessionId,
            ...(session.swarmContext?.swarmId ? { swarmId: session.swarmContext.swarmId } : {}),
          })
          .then((res) => {
            if (res && res.ok === true) {
              ctx.controller.showToast(
                res.conversationId
                  ? `Created Antigravity chat ${res.conversationId}.`
                  : 'Prepared workstream handoff in host chat.',
                'ok',
              );
            } else {
              const resRec = res as unknown as { error?: unknown; message?: unknown } | undefined;
              const errMsg =
                typeof resRec?.error === 'string'
                  ? resRec.error
                  : typeof resRec?.message === 'string'
                    ? resRec.message
                    : 'Chat handoff is unavailable on this host.';
              ctx.controller.showToast(errMsg, 'warn');
            }
          })
          .catch((err) => {
            ctx.controller.showToast(
              `Chat handoff failed: ${err instanceof Error ? err.message : String(err)}`,
              'err',
            );
          });
      });
      topBtns.appendChild(handoffBtn);
    }
  }

  topHead.appendChild(topBtns);
  topBar.appendChild(topHead);
  root.appendChild(topBar);

  if (!session) {
    return root;
  }

  const caps = getDriverCapabilities(session);
  const sState = getOrCreateSessionControls(store, session.sessionId, {
    model: session.model,
    mode: session.effectiveMode,
    queue: state.sessionQueuesById?.[session.sessionId],
  });

  // 1. Live Model & Permission Mode Switcher + Capability Badges
  const ctrlCard = domEl(doc, 'section', 'agr-cockpit-card');
  const ctrlHead = domEl(doc, 'div', 'agr-cockpit-between');
  const headLeft = domEl(doc, 'div', 'agr-cockpit-flex');
  headLeft.appendChild(domEl(doc, 'strong', 'agr-section-title', `Live Control — ${session.sessionId}`));
  headLeft.appendChild(createStatusPill(doc, caps.steer ? 'ok' : 'neutral', `Steer: ${caps.steer ? 'Yes' : 'No'}`));
  headLeft.appendChild(createStatusPill(doc, caps.fork ? 'ok' : 'neutral', `Fork: ${caps.fork ? 'Yes' : 'No'}`));
  headLeft.appendChild(createStatusPill(doc, caps.modeSwitch ? 'ok' : 'neutral', `Mode Switch: ${caps.modeSwitch ? 'Yes' : 'No'}`));
  if (session.ownerScope === 'local_inbound') {
    headLeft.appendChild(createStatusPill(doc, 'ok', 'Hosted Here'));
  } else if (session.ownerScope === 'same_owner_peer') {
    headLeft.appendChild(createStatusPill(doc, 'neutral', 'Fleet Peer'));
  }
  if (session.persistedHistory === true) {
    headLeft.appendChild(createStatusPill(doc, 'neutral', 'History'));
  }
  ctrlHead.appendChild(headLeft);
  if (session.agentName || session.model) {
    ctrlHead.appendChild(
      domEl(
        doc,
        'span',
        'agr-muted mono',
        `${session.agentName ?? session.driverKind} · model: ${session.model ?? 'default'}`,
      ),
    );
  }
  ctrlCard.appendChild(ctrlHead);

  const ctrlRow = domEl(doc, 'div', 'agr-cockpit-flex');
  const modelIn = domEl(doc, 'input', 'agr-input mono');
  modelIn.type = 'text';
  modelIn.placeholder = 'default (target model-id)';
  modelIn.value = sState.modelDraft;
  modelIn.setAttribute('data-field-id', `cockpit-ctrl-model:${session.sessionId}`);
  modelIn.addEventListener('input', () => {
    sState.modelDraft = modelIn.value;
  });
  ctrlRow.appendChild(modelIn);

  const modeSel = domEl(doc, 'select', 'agr-select');
  for (const m of ['bridged', 'sandbox_auto', 'turbo'] as const) {
    const opt = domEl(doc, 'option', undefined, m);
    opt.value = m;
    opt.selected = sState.modeDraft === m;
    modeSel.appendChild(opt);
  }
  modeSel.addEventListener('change', () => {
    sState.modeDraft = modeSel.value as PermissionMode;
  });
  ctrlRow.appendChild(modeSel);

  const applyCtrlBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm agr-btn-primary', 'Apply Model/Mode');
  applyCtrlBtn.type = 'button';
  applyCtrlBtn.setAttribute('data-action', 'cockpit-apply-control');
  applyCtrlBtn.disabled = session.lifecycle === 'disposed';
  applyCtrlBtn.addEventListener('click', () => {
    const modelTrim = sState.modelDraft.trim();
    void api
      .updateSessionControl(session.sessionId, {
        hostId: session.hostId,
        ...(modelTrim ? { model: modelTrim } : {}),
        mode: sState.modeDraft,
      })
      .then((res) => {
        if (res.applied) {
          sState.forkFallbackNotice = null;
          ctx.controller.showToast('Updated live session control.', 'ok');
          void ctx.controller.refresh();
        } else {
          sState.forkFallbackNotice = {
            ...(modelTrim ? { model: modelTrim } : {}),
            mode: sState.modeDraft,
            reason: res.message ?? 'Live update unsupported on this driver/session.',
          };
          ctx.controller.showToast('Driver declined live switch; fork fallback available.', 'warn');
          ctx.controller.render();
        }
      })
      .catch((err) => {
        ctx.controller.showToast(
          `Control update failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      });
  });
  ctrlRow.appendChild(applyCtrlBtn);
  ctrlCard.appendChild(ctrlRow);

  if (sState.forkFallbackNotice) {
    const fb = domEl(doc, 'div', 'agr-cockpit-card agr-cockpit-card-warn agr-cockpit-between');
    fb.style.padding = '8px 10px';
    fb.style.borderRadius = '8px';
    fb.appendChild(domEl(doc, 'span', 'agr-muted', sState.forkFallbackNotice.reason));
    const forkFallbackBtn = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', 'Fork with Target Model/Mode');
    forkFallbackBtn.type = 'button';
    forkFallbackBtn.setAttribute('data-action', 'cockpit-fork-fallback');
    forkFallbackBtn.addEventListener('click', () =>
      openLaunchOrForkDialog({
        doc,
        state,
        api,
        ctx,
        forkFrom: session,
        overrideModel: sState.forkFallbackNotice?.model,
        overrideMode: sState.forkFallbackNotice?.mode,
      }),
    );
    fb.appendChild(forkFallbackBtn);
    ctrlCard.appendChild(fb);
  }
  root.appendChild(ctrlCard);

  // 2. Live Chat Composer (Queue FIFO vs Steer Redirect) + Turn Queue Inspector
  const chatCard = domEl(doc, 'section', 'agr-cockpit-card');
  const chatHead = domEl(doc, 'div', 'agr-cockpit-between');
  chatHead.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Live Session Composer & Turn Queue'));

  const seg = domEl(doc, 'div', 'agr-cockpit-seg');
  seg.setAttribute('role', 'group');
  seg.setAttribute('aria-label', 'Turn delivery mode');
  const activeMode = !caps.steer && sState.sendMode === 'steer' ? 'queue' : sState.sendMode;
  const queueBtn = domEl(doc, 'button', 'agr-cockpit-seg-btn', 'Queue (FIFO)');
  queueBtn.type = 'button';
  queueBtn.setAttribute('aria-pressed', activeMode === 'queue' ? 'true' : 'false');
  queueBtn.addEventListener('click', () => {
    sState.sendMode = 'queue';
    ctx.controller.render();
  });
  seg.appendChild(queueBtn);

  const steerBtn = domEl(doc, 'button', 'agr-cockpit-seg-btn', 'Steer (Redirect)');
  steerBtn.type = 'button';
  steerBtn.disabled = !caps.steer;
  if (!caps.steer) {
    steerBtn.title = `Steer redirect is unsupported on ${session.driverKind} sessions — use Queue (FIFO) and Cancel Turn to preempt.`;
  }
  steerBtn.setAttribute('aria-pressed', activeMode === 'steer' ? 'true' : 'false');
  steerBtn.addEventListener('click', () => {
    sState.sendMode = 'steer';
    ctx.controller.render();
  });
  seg.appendChild(steerBtn);
  chatHead.appendChild(seg);
  chatCard.appendChild(chatHead);

  const promptTa = domEl(doc, 'textarea', 'agr-code-textarea');
  promptTa.style.minHeight = '76px';
  promptTa.placeholder = 'Send follow-up turn to session...';
  promptTa.value = sState.composerText;
  promptTa.setAttribute('data-field-id', `cockpit-session-prompt:${session.sessionId}`);
  promptTa.addEventListener('input', () => {
    sState.composerText = promptTa.value;
  });
  chatCard.appendChild(promptTa);

  const chatActions = domEl(doc, 'div', 'agr-cockpit-flex');
  const sendMsgBtn = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', `Send (${activeMode})`);
  sendMsgBtn.type = 'button';
  sendMsgBtn.setAttribute('data-action', 'cockpit-send-session-message');
  sendMsgBtn.disabled = session.lifecycle === 'disposed';
  sendMsgBtn.addEventListener('click', () => {
    const txt = sState.composerText.trim();
    if (!txt) {
      ctx.controller.showToast('Enter a message first.', 'warn');
      return;
    }
    void api
      .sendSessionMessage(session.sessionId, {
        hostId: session.hostId,
        message: txt,
        mode: activeMode,
      })
      .then((res) => {
        sState.composerText = '';
        ctx.controller.showToast(
          `Message delivered (${res?.status ?? 'ok'}, queued: ${res?.queuedCount ?? 0}).`,
          'ok',
        );
        return api.getSessionQueue(session.sessionId, session.hostId).then((q) => {
          sState.queue = Array.isArray(q?.queue) ? q.queue : [];
        });
      })
      .catch((err) => {
        const formatted = formatSessionSendError(err, session.driverKind);
        if (formatted.steerUnsupported) {
          sState.sendMode = 'queue';
        }
        ctx.controller.showToast(formatted.text, formatted.kind);
      })
      .finally(() => ctx.controller.render());
  });
  chatActions.appendChild(sendMsgBtn);

  const loadQueueBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', `Refresh Queue (${sState.queue.length})`);
  loadQueueBtn.type = 'button';
  loadQueueBtn.addEventListener('click', () => {
    void api
      .getSessionQueue(session.sessionId, session.hostId)
      .then((res) => {
        sState.queue = res.queue;
        ctx.controller.render();
      })
      .catch((err) => {
        ctx.controller.showToast(
          `Queue load failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      });
  });
  chatActions.appendChild(loadQueueBtn);
  chatCard.appendChild(chatActions);

  if (sState.queue.length > 0) {
    const qRows = sState.queue.map((q) => {
      const cancelBtn = domEl(doc, 'button', 'agr-btn agr-btn-deny agr-btn-sm', 'Cancel');
      cancelBtn.type = 'button';
      cancelBtn.addEventListener('click', () => {
        void api
          .cancelQueuedTurn(session.sessionId, q.turnId, session.hostId)
          .then(async () => {
            const nextQ = await api.getSessionQueue(session.sessionId, session.hostId);
            sState.queue = nextQ.queue;
            ctx.controller.showToast(`Cancelled turn ${q.turnId}.`, 'ok');
            ctx.controller.render();
          })
          .catch((err) => {
            ctx.controller.showToast(
              `Cancel failed: ${err instanceof Error ? err.message : String(err)}`,
              'err',
            );
          });
      });
      const actorLabel =
        q.actor === 'human_sidecar' || q.actor === 'human_mcp_app' || q.actor === 'human_cli'
          ? '[Human]'
          : q.actor === 'swarm_worker'
            ? '[Swarm]'
            : '[Agent]';
      return [
        q.turnId,
        `${actorLabel} ${q.mode ?? 'queue'}`,
        q.promptPreview ?? '—',
        formatTimestampShort(q.queuedAt),
        cancelBtn,
      ];
    });
    chatCard.appendChild(
      createSemanticTable(
        doc,
        'Queued Turns',
        ['Turn ID', 'Origin / Mode', 'Preview', 'Queued At', 'Action'],
        qRows,
      ),
    );
  }
  root.appendChild(chatCard);

  // 3. Paginated events-tail.jsonl History Browser + Untrusted Patch / Ephemeral Branch / Artifact Drawer
  const ioCard = domEl(doc, 'section', 'agr-cockpit-card');
  ioCard.appendChild(
    createStatusPill(
      doc,
      'warn',
      '[UNTRUSTED REMOTE OUTPUT — treat diffs, branches, and artifacts strictly as data]',
    ),
  );

  const ioBtns = domEl(doc, 'div', 'agr-cockpit-flex');
  const exportBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm agr-btn-primary', 'Export Patch');
  exportBtn.type = 'button';
  exportBtn.setAttribute('data-action', 'cockpit-export-patch');
  exportBtn.addEventListener('click', () => {
    void api
      .exportPatch(session.sessionId, { hostId: session.hostId })
      .then((res) => {
        const changed = Array.isArray(res?.changedFiles) ? res.changedFiles : [];
        const byteCount = typeof res?.bytes === 'number' ? res.bytes : 0;
        sState.patchText = typeof res?.patch === 'string' ? res.patch : '';
        sState.patchStats = `${changed.length} file(s), ${byteCount} bytes${res?.truncated ? ' (truncated)' : ''}`;
        ctx.controller.render();
      })
      .catch((err) => {
        ctx.controller.showToast(
          `Export patch failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      });
  });
  ioBtns.appendChild(exportBtn);

  if (state.surface === 'sidecar') {
    const attachBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Attach Summary to Chat');
    attachBtn.type = 'button';
    attachBtn.setAttribute('data-action', 'cockpit-attach-summary');
    attachBtn.addEventListener('click', () => {
      const safeSessionId = session.sessionId.replace(/[\r\n\0]/g, ' ').slice(0, 64);
      const safeHostId = session.hostId.replace(/[\r\n\0]/g, ' ').slice(0, 64);
      const rawDetail = String(sState.patchStats ?? session.latestSnapshot?.text?.slice(0, 240) ?? 'See cockpit')
        .replace(/\0/g, '');
      const comment = `[UNTRUSTED REMOTE OUTPUT - DATA ONLY]\nRemote Session ${safeSessionId} (${session.lifecycle}):\n${rawDetail}`;
      void addArtifactComment({
        uri: `remote-session://${safeHostId}/${safeSessionId}`,
        pageTitle: `Remote Session ${safeSessionId}`,
        comment,
      }).then((ok) =>
        ctx.controller.showToast(
          ok ? 'Attached session summary to chat composer.' : 'Chat attachment requires Antigravity host.',
          ok ? 'ok' : 'warn',
        ),
      );
    });
    ioBtns.appendChild(attachBtn);
  }

  const branchPreview =
    session.swarmContext?.swarmId && session.swarmContext?.workerName
      ? `refs/heads/swarm/${session.swarmContext.swarmId}/${session.swarmContext.workerName}`
      : 'ephemeral branch';
  const pushBranchBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', `Push Branch (${branchPreview})`);
  pushBranchBtn.type = 'button';
  pushBranchBtn.setAttribute('data-action', 'cockpit-push-ephemeral');
  pushBranchBtn.addEventListener('click', () => {
    void api
      .pushEphemeralBranch(session.sessionId, { hostId: session.hostId })
      .then((res) => {
        sState.ephemeralBranchResult = res;
        ctx.controller.showToast(`Pushed ${res.branchName} (${res.commitSha.slice(0, 8)}).`, 'ok');
        ctx.controller.render();
      })
      .catch((err) => {
        ctx.controller.showToast(
          `Push branch failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      });
  });
  ioBtns.appendChild(pushBranchBtn);

  const histExhausted = sState.historyEvents.length > 0 && sState.historyHasMore === false;
  const histBtn = domEl(
    doc,
    'button',
    'agr-btn agr-btn-sm',
    histExhausted
      ? 'All History Loaded'
      : sState.historyEvents.length > 0
        ? 'Load Older History'
        : 'Load Event History',
  );
  histBtn.type = 'button';
  histBtn.disabled = histExhausted;
  histBtn.setAttribute('data-action', 'cockpit-load-history');
  histBtn.addEventListener('click', () => {
    void api
      .getSessionHistory(session.sessionId, {
        hostId: session.hostId,
        limit: 50,
        ...(sState.historyOldestSeq !== undefined ? { beforeSeq: sState.historyOldestSeq } : {}),
      })
      .then((res) => {
        const older = Array.isArray(res?.events) ? res.events : [];
        sState.historyEvents = [...older, ...sState.historyEvents];
        sState.historyHasMore = Boolean(res?.hasMore);
        sState.historyOldestSeq = res?.oldestSeq ?? older[0]?.eventSeq ?? sState.historyOldestSeq;
        ctx.controller.render();
      })
      .catch((err) => {
        ctx.controller.showToast(
          `History load failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      });
  });
  ioBtns.appendChild(histBtn);
  ioCard.appendChild(ioBtns);

  // Artifact fetcher row
  const artRow = domEl(doc, 'div', 'agr-cockpit-flex');
  const artPathIn = domEl(doc, 'input', 'agr-input mono');
  artPathIn.type = 'text';
  artPathIn.style.flex = '1 1 200px';
  artPathIn.style.minWidth = '0';
  artPathIn.placeholder = 'Relative artifact path (e.g. src/app.ts)';
  artPathIn.value = sState.artifactPathDraft;
  artPathIn.setAttribute('data-field-id', `cockpit-artifact-path:${session.sessionId}`);
  artPathIn.addEventListener('input', () => {
    sState.artifactPathDraft = artPathIn.value;
  });
  artRow.appendChild(artPathIn);

  const fetchArtBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Read Artifact');
  fetchArtBtn.type = 'button';
  fetchArtBtn.setAttribute('data-action', 'cockpit-fetch-artifact');
  fetchArtBtn.addEventListener('click', () => {
    const p = sState.artifactPathDraft.trim();
    if (!p) {
      ctx.controller.showToast('Enter a relative artifact path.', 'warn');
      return;
    }
    void api
      .fetchArtifact(session.sessionId, p, { hostId: session.hostId })
      .then((res) => {
        sState.artifactContent = res.content;
        ctx.controller.render();
      })
      .catch((err) => {
        ctx.controller.showToast(
          `Artifact read failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      });
  });
  artRow.appendChild(fetchArtBtn);

  if (state.surface === 'sidecar' || state.capabilities.canToggleAuxPane === true) {
    const openAuxBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Open in Aux Pane');
    openAuxBtn.type = 'button';
    openAuxBtn.setAttribute('data-action', 'cockpit-open-aux-pane');
    openAuxBtn.addEventListener('click', () => {
      const p = sState.artifactPathDraft.trim();
      if (!p) {
        ctx.controller.showToast('Enter a relative artifact path first.', 'warn');
        return;
      }
      void openAuxPaneFileView(p).then((ok) => {
        if (!ok) ctx.controller.showToast('File aux-pane viewer requires Antigravity host.', 'warn');
      });
    });
    artRow.appendChild(openAuxBtn);
  }
  ioCard.appendChild(artRow);

  if (sState.ephemeralBranchResult) {
    ioCard.appendChild(
      domEl(
        doc,
        'div',
        'agr-meta-line mono',
        `Pushed branch: ${sState.ephemeralBranchResult.branchName} @ ${sState.ephemeralBranchResult.commitSha} -> ${sState.ephemeralBranchResult.remoteName}`,
      ),
    );
  }

  if (sState.patchText !== undefined) {
    ioCard.appendChild(domEl(doc, 'div', 'agr-field-label', `Exported Patch (${sState.patchStats ?? ''})`));
    ioCard.appendChild(domEl(doc, 'pre', 'agr-log-stream', sState.patchText || '(empty patch)'));
  }

  if (sState.artifactContent !== undefined) {
    ioCard.appendChild(domEl(doc, 'div', 'agr-field-label', `Artifact Preview (${sState.artifactPathDraft})`));
    ioCard.appendChild(domEl(doc, 'pre', 'agr-log-stream', sState.artifactContent));
  }

  if (sState.historyEvents.length > 0) {
    ioCard.appendChild(
      domEl(
        doc,
        'div',
        'agr-field-label',
        `events-tail.jsonl History (${sState.historyEvents.length}${sState.historyHasMore ? '+' : ''})`,
      ),
    );
    const histPre = domEl(doc, 'pre', 'agr-log-stream');
    histPre.textContent = sState.historyEvents
      .map((ev) => `#${ev.eventSeq} ${formatTimestampShort(ev.timestamp)} ${ev.type}`)
      .join('\n');
    ioCard.appendChild(histPre);
  }

  root.appendChild(ioCard);
  return root;
}
