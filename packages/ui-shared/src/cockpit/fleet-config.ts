import type {
  AgentControlPolicy,
  DaemonConfigPatch,
  DesktopBookmarkMirrorMode,
  DriverKind,
  FleetUpgradeJobState,
  HostConfigSnapshot,
  HostPolicyPatch,
  IsolationMode,
  PermissionMode,
  SessionSharingPolicy,
  TransportKind,
  WorkspaceExport,
} from '@ag-remote/protocol';
import { formatTimestampShort, GLOBAL_FIRST_TRANSPORT_ORDER } from '../components.js';
import type { FleetBoardRenderContext, FleetOverviewState } from '../types.js';
import { getWorkspaceUris, safeCopyText } from './ag2-bridge.js';
import { isCockpitErrorCode, type CockpitApi } from './cockpit-api.js';
import {
  createSemanticTable,
  createStatusPill,
  domEl,
  openCockpitModal,
  openConfirmModal,
} from './cockpit-dialogs.js';
import type { CockpitRuntimeStore } from './cockpit-store.js';
import {
  renderRemoteAdminBadge,
  renderTelemetryInspectorCard,
  resolveTargetHostCard,
} from './telemetry-panel.js';

const ALL_MODES: readonly PermissionMode[] = ['bridged', 'sandbox_auto', 'turbo'];
const ALL_DRIVERS: readonly DriverKind[] = ['agy-acp', 'agy-sdk', 'ahp-v1.1', 'a2a-v1.0'];
const ALL_SHARING_POLICIES: readonly SessionSharingPolicy[] = [
  'owner_full',
  'owner_observe',
  'peer_isolated',
];
const ALL_MIRROR_MODES: readonly DesktopBookmarkMirrorMode[] = ['off', 'swarms', 'all'];
const ALL_AGENT_CONTROL_POLICIES: readonly AgentControlPolicy[] = [
  'standard',
  'updates',
  'admin',
  'unrestricted',
];

function openEnrollHostDialog(
  doc: Document,
  api: CockpitApi,
  ctx: FleetBoardRenderContext,
): void {
  openCockpitModal({
    doc,
    title: 'Enroll This Host at Broker / Registry',
    closedBy: 'closerequest',
    bodyBuilder: (body, close) => {
      const brokerInput = domEl(doc, 'input', 'agr-input mono');
      brokerInput.type = 'text';
      brokerInput.placeholder = 'Optional Broker URL override';
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Broker URL'));
      body.appendChild(brokerInput);

      const nameInput = domEl(doc, 'input', 'agr-input');
      nameInput.type = 'text';
      nameInput.placeholder = 'Optional display name override';
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Display Name'));
      body.appendChild(nameInput);

      const modeSel = domEl(doc, 'select', 'agr-select');
      for (const m of ['sandbox_auto', 'bridged'] as const) {
        const opt = domEl(doc, 'option', undefined, m);
        opt.value = m;
        modeSel.appendChild(opt);
      }
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Auto-Enroll Max Mode'));
      body.appendChild(modeSel);

      const footer = domEl(doc, 'div', 'agr-dialog-footer');
      const cancelBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Cancel');
      cancelBtn.type = 'button';
      cancelBtn.addEventListener('click', close);
      footer.appendChild(cancelBtn);

      const submitBtn = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', 'Enroll Host');
      submitBtn.type = 'button';
      submitBtn.addEventListener('click', () => {
        void api
          .enrollHost({
            ...(brokerInput.value.trim() ? { brokerUrl: brokerInput.value.trim() } : {}),
            ...(nameInput.value.trim() ? { displayName: nameInput.value.trim() } : {}),
            autoEnrollMaxMode: modeSel.value as 'bridged' | 'sandbox_auto',
          })
          .then((res) => {
            close();
            ctx.controller.showToast(`Host enrolled: ${res.hostId}`, 'ok');
            void ctx.controller.refresh();
          })
          .catch((err) => {
            ctx.controller.showToast(
              `Enroll failed: ${err instanceof Error ? err.message : String(err)}`,
              'err',
            );
          });
      });
      footer.appendChild(submitBtn);
      body.appendChild(footer);
    },
  });
}

const FORBIDDEN_DIFF_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Computes a minimal additive patch from `base` to `next`.
 * Omitted keys are intentionally skipped (never emitted as `null`) because
 * `DaemonConfigPatchSchema` is non-nullable and preserves omitted fields.
 */
export function computeMinimalConfigDiff(
  base: Record<string, unknown>,
  next: Record<string, unknown>,
): Record<string, unknown> {
  const diff: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(next)) {
    if (FORBIDDEN_DIFF_KEYS.has(key)) continue;
    const prev = Object.prototype.hasOwnProperty.call(base, key) ? base[key] : undefined;
    if (prev === val) continue;
    if (
      val !== null &&
      typeof val === 'object' &&
      !Array.isArray(val) &&
      prev !== null &&
      typeof prev === 'object' &&
      !Array.isArray(prev)
    ) {
      const nested = computeMinimalConfigDiff(
        prev as Record<string, unknown>,
        val as Record<string, unknown>,
      );
      if (Object.keys(nested).length > 0) diff[key] = nested;
      continue;
    }
    if (JSON.stringify(prev) !== JSON.stringify(val)) {
      diff[key] = val;
    }
  }
  return diff;
}

export function openEditKnownHostDialog(
  doc: Document,
  hostId: string,
  displayName: string,
  api: CockpitApi,
  ctx: FleetBoardRenderContext,
  existingOverlayOnly = false,
): void {
  openCockpitModal({
    doc,
    title: `Edit Known Host — ${displayName}`,
    closedBy: 'closerequest',
    bodyBuilder: (body, close) => {
      const nameInput = domEl(doc, 'input', 'agr-input');
      nameInput.type = 'text';
      nameInput.value = displayName;
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Display Name'));
      body.appendChild(nameInput);

      const modeSel = domEl(doc, 'select', 'agr-select');
      for (const m of ['', ...ALL_MODES]) {
        const opt = domEl(doc, 'option', undefined, m || '(Unchanged)');
        opt.value = m;
        modeSel.appendChild(opt);
      }
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Default Mode'));
      body.appendChild(modeSel);

      const overlayOnlyLabel = domEl(doc, 'label', 'agr-checkbox-row');
      const overlayOnlyCb = domEl(doc, 'input');
      overlayOnlyCb.type = 'checkbox';
      overlayOnlyCb.checked = existingOverlayOnly === true;
      overlayOnlyCb.setAttribute('data-field-id', 'known-host-overlay-only');
      overlayOnlyLabel.appendChild(overlayOnlyCb);
      overlayOnlyLabel.appendChild(doc.createTextNode('Restrict to Overlay HTTPS only (overlayOnly)'));
      body.appendChild(overlayOnlyLabel);

      const footer = domEl(doc, 'div', 'agr-dialog-footer');
      const cancelBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Cancel');
      cancelBtn.type = 'button';
      cancelBtn.addEventListener('click', close);
      footer.appendChild(cancelBtn);

      const saveBtn = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', 'Save Known Host');
      saveBtn.type = 'button';
      saveBtn.addEventListener('click', () => {
        const patch: Record<string, unknown> = {};
        if (nameInput.value.trim() && nameInput.value.trim() !== displayName) {
          patch['displayName'] = nameInput.value.trim();
        }
        if (modeSel.value) patch['defaultMode'] = modeSel.value;
        patch['overlayOnly'] = overlayOnlyCb.checked;

        void api
          .updateKnownHost(hostId, patch)
          .then(() => {
            close();
            ctx.controller.showToast(`Updated known host ${displayName}.`, 'ok');
            void ctx.controller.refresh();
          })
          .catch((err) => {
            ctx.controller.showToast(
              `Known host update failed: ${err instanceof Error ? err.message : String(err)}`,
              'err',
            );
          });
      });
      footer.appendChild(saveBtn);
      body.appendChild(footer);
    },
  });
}

function openWorkspaceCrudDialog(opts: {
  readonly doc: Document;
  readonly hostId: string;
  readonly snapshot: HostConfigSnapshot;
  readonly existing?: WorkspaceExport | undefined;
  readonly api: CockpitApi;
  readonly store: CockpitRuntimeStore;
  readonly ctx: FleetBoardRenderContext;
}): void {
  const { doc, hostId, snapshot, existing, api, store, ctx } = opts;
  openCockpitModal({
    doc,
    title: existing ? `Edit Workspace — ${existing.id}` : 'Add Host Workspace',
    closedBy: 'closerequest',
    bodyBuilder: (body, close) => {
      const idInput = domEl(doc, 'input', 'agr-input mono');
      idInput.type = 'text';
      idInput.value = existing?.id ?? '';
      idInput.disabled = Boolean(existing);
      idInput.placeholder = 'e.g. repo-main';
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Workspace ID'));
      body.appendChild(idInput);

      const rootInput = domEl(doc, 'input', 'agr-input mono');
      rootInput.type = 'text';
      rootInput.value = existing?.rootPath ?? '';
      rootInput.placeholder = 'Absolute path on target host';
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Root Path'));
      body.appendChild(rootInput);

      const modeSel = domEl(doc, 'select', 'agr-select');
      for (const m of ALL_MODES) {
        const opt = domEl(doc, 'option', undefined, m);
        opt.value = m;
        opt.selected = (existing?.maxAllowedMode ?? 'sandbox_auto') === m;
        modeSel.appendChild(opt);
      }
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Max Allowed Mode'));
      body.appendChild(modeSel);

      const isoInput = domEl(doc, 'input', 'agr-input mono');
      isoInput.type = 'text';
      isoInput.value = (existing?.allowedIsolations ?? ['worktree', 'folder']).join(', ');
      body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Allowed Isolations (comma-separated: worktree, folder, none)'));
      body.appendChild(isoInput);

      const turboLbl = domEl(doc, 'label', 'agr-checkbox-row');
      const turboCb = domEl(doc, 'input');
      turboCb.type = 'checkbox';
      turboCb.checked = existing?.allowTurbo ?? false;
      turboLbl.appendChild(turboCb);
      turboLbl.appendChild(doc.createTextNode('Allow Turbo inside workspace (allowTurbo)'));
      body.appendChild(turboLbl);

      const confirmInput = domEl(doc, 'input', 'agr-input mono');
      confirmInput.type = 'text';
      confirmInput.placeholder = `Type ${hostId} to confirm`;
      body.appendChild(domEl(doc, 'label', 'agr-field-label', `Confirm Host ID (${hostId})`));
      body.appendChild(confirmInput);

      const footer = domEl(doc, 'div', 'agr-dialog-footer');
      const cancelBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Cancel');
      cancelBtn.type = 'button';
      cancelBtn.addEventListener('click', close);
      footer.appendChild(cancelBtn);

      const saveBtn = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', 'Save Workspace');
      saveBtn.type = 'button';
      saveBtn.addEventListener('click', () => {
        const wsId = idInput.value.trim();
        const root = rootInput.value.trim();
        if (!wsId || !root) {
          ctx.controller.showToast('Workspace ID and Root Path are required.', 'warn');
          return;
        }
        const isolations = isoInput.value
          .split(',')
          .map((s) => s.trim())
          .filter((s): s is IsolationMode => s === 'worktree' || s === 'folder' || s === 'none');
        const nextWs: WorkspaceExport = {
          id: wsId,
          rootPath: root,
          isGitRepo: existing?.isGitRepo ?? true,
          allowArtifactRead: existing?.allowArtifactRead ?? true,
          allowContextStage: existing?.allowContextStage ?? false,
          maxAllowedMode: modeSel.value as PermissionMode,
          allowTurbo: turboCb.checked,
          allowedIsolations: isolations.length > 0 ? isolations : ['worktree'],
          ...(existing?.defaultBranch !== undefined
            ? { defaultBranch: existing.defaultBranch }
            : {}),
          ...(existing?.allowEphemeralBranchPush !== undefined
            ? { allowEphemeralBranchPush: existing.allowEphemeralBranchPush }
            : {}),
          ...(existing?.allowedPushRemote !== undefined
            ? { allowedPushRemote: existing.allowedPushRemote }
            : {}),
          ...(existing?.allowedDrivers !== undefined
            ? { allowedDrivers: existing.allowedDrivers }
            : {}),
        };
        const nextList = existing
          ? snapshot.hostPolicy.workspaces.map((w) => (w.id === existing.id ? nextWs : w))
          : [...snapshot.hostPolicy.workspaces, nextWs];

        const confirmVal = confirmInput.value.trim();
        void api
          .updateHostPolicy(
            hostId,
            { workspaces: nextList },
            {
              ...(confirmVal ? { confirmHostId: confirmVal } : {}),
              expectedConfigHash: snapshot.configHash,
            },
          )
          .then(async () => {
            close();
            store.hostConfigsById[hostId] = await api.getHostConfig(hostId);
            ctx.controller.showToast(`Updated workspaces for ${hostId}.`, 'ok');
            ctx.controller.render();
          })
          .catch((err) => {
            if (isCockpitErrorCode(err, ['LOCAL_ONLY_ESCALATION'])) {
              store.adminEscalationCliHintByHostId[hostId] =
                'Edit host-policy.json locally on the host and restart/reload.';
            }
            ctx.controller.showToast(
              `Workspace update failed: ${err instanceof Error ? err.message : String(err)}`,
              'err',
            );
          });
      });
      footer.appendChild(saveBtn);
      body.appendChild(footer);
    },
  });
}

function renderHostAdminPanel(opts: {
  readonly doc: Document;
  readonly state: FleetOverviewState;
  readonly api: CockpitApi;
  readonly store: CockpitRuntimeStore;
  readonly ctx: FleetBoardRenderContext;
}): HTMLElement {
  const { doc, state, api, store, ctx } = opts;
  const resolvedHost = resolveTargetHostCard(state, store);
  const hostId = resolvedHost?.hostId ?? '';
  const snap = hostId ? store.hostConfigsById[hostId] : undefined;

  const card = domEl(doc, 'section', 'agr-cockpit-card');
  card.setAttribute('data-cockpit-host-admin', 'true');

  const head = domEl(doc, 'div', 'agr-cockpit-between');
  const titleSide = domEl(doc, 'div', 'agr-cockpit-flex');
  titleSide.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Sovereign Host Policy & Daemon Config'));
  if (snap) {
    titleSide.appendChild(renderRemoteAdminBadge(doc, snap.remoteAdminStatus));
  }
  head.appendChild(titleSide);

  if (hostId) {
    const actions = domEl(doc, 'div', 'agr-cockpit-flex');
    const loadBtn = domEl(
      doc,
      'button',
      'agr-btn agr-btn-sm agr-btn-primary',
      store.busy[`cfg:${hostId}`] ? 'Loading...' : snap ? 'Reload Config' : 'Load Host Config',
    );
    loadBtn.type = 'button';
    loadBtn.setAttribute('data-action', 'cockpit-load-host-config');
    loadBtn.disabled = Boolean(store.busy[`cfg:${hostId}`]);
    loadBtn.addEventListener('click', () => {
      store.busy[`cfg:${hostId}`] = true;
      ctx.controller.render();
      void api
        .getHostConfig(hostId)
        .then((res) => {
          store.hostConfigsById[hostId] = res;
          delete store.adminEscalationCliHintByHostId[hostId];
          ctx.controller.showToast(`Loaded config for ${hostId} (${res.configHash.slice(0, 8)}).`, 'ok');
        })
        .catch((err) => {
          ctx.controller.showToast(
            `Host config load failed: ${err instanceof Error ? err.message : String(err)}`,
            'err',
          );
        })
        .finally(() => {
          store.busy[`cfg:${hostId}`] = false;
          ctx.controller.render();
        });
    });
    actions.appendChild(loadBtn);

    if (snap) {
      for (const [act, lbl] of [
        ['reload_policy', 'Reload Policy'],
        ['restart_daemon', 'Restart Daemon'],
      ] as const) {
        const b = domEl(
          doc,
          'button',
          act === 'restart_daemon' ? 'agr-btn agr-btn-deny agr-btn-sm' : 'agr-btn agr-btn-sm',
          lbl,
        );
        b.type = 'button';
        b.setAttribute('data-action', `cockpit-${act}`);
        b.addEventListener('click', () => {
          openCockpitModal({
            doc,
            title: `Confirm ${lbl} — ${hostId}`,
            closedBy: 'none',
            bodyBuilder: (body, close) => {
              body.appendChild(
                domEl(doc, 'div', 'agr-muted', `Type exact hostId "${hostId}" to authorize ${lbl}.`),
              );
              const confirmIn = domEl(doc, 'input', 'agr-input mono');
              confirmIn.type = 'text';
              confirmIn.placeholder = hostId;
              body.appendChild(confirmIn);

              const footer = domEl(doc, 'div', 'agr-dialog-footer');
              const cancel = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Cancel');
              cancel.type = 'button';
              cancel.addEventListener('click', close);
              footer.appendChild(cancel);

              const go = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', `Confirm ${lbl}`);
              go.type = 'button';
              go.addEventListener('click', () => {
                void api
                  .reloadOrRestartHost(hostId, act, confirmIn.value.trim())
                  .then((res) => {
                    close();
                    ctx.controller.showToast(res.message ?? `${lbl} succeeded.`, 'ok');
                  })
                  .catch((err) => {
                    ctx.controller.showToast(
                      `${lbl} failed: ${err instanceof Error ? err.message : String(err)}`,
                      'err',
                    );
                  });
              });
              footer.appendChild(go);
              body.appendChild(footer);
            },
          });
        });
        actions.appendChild(b);
      }
    }
    head.appendChild(actions);
  }
  card.appendChild(head);

  if (!hostId) {
    card.appendChild(domEl(doc, 'div', 'agr-muted', 'Pair a host first to manage sovereign policy and daemon settings.'));
    return card;
  }

  const cliHint = store.adminEscalationCliHintByHostId[hostId];
  if (cliHint) {
    const warn = domEl(doc, 'div', 'agr-cockpit-card agr-cockpit-card-warn agr-stack-xs');
    warn.style.padding = '10px';
    warn.style.borderRadius = '10px';
    warn.appendChild(domEl(doc, 'strong', undefined, 'Tier-2 / Local-Only Escalation Lock'));
    const isCliCommand = cliHint.startsWith('antigravity-remote ');
    warn.appendChild(
      domEl(
        doc,
        'div',
        'agr-muted',
        isCliCommand
          ? 'Run this command locally on the target host to unlock or apply this change:'
          : 'Apply this change locally on the target host:',
      ),
    );
    const cmdPre = domEl(doc, 'pre', 'agr-log-stream', cliHint);
    warn.appendChild(cmdPre);
    if (isCliCommand) {
      const copyBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Copy CLI Command');
      copyBtn.type = 'button';
      copyBtn.addEventListener('click', () => {
        void safeCopyText(doc, cliHint).then((ok) =>
          ctx.controller.showToast(ok ? 'Copied CLI command.' : 'Copy command manually.', ok ? 'ok' : 'warn'),
        );
      });
      warn.appendChild(copyBtn);
    }
    card.appendChild(warn);
  }

  if (!snap) {
    card.appendChild(
      domEl(
        doc,
        'div',
        'agr-muted',
        'Click "Load Host Config" to inspect workspaces, permission ceilings, driver profiles, and daemon-config.json.',
      ),
    );
    return card;
  }

  card.appendChild(
    domEl(
      doc,
      'div',
      'agr-meta-line mono',
      `configHash ${snap.configHash.slice(0, 12)} · Captured ${formatTimestampShort(snap.capturedAt)} · Two-Tier Lock: ${snap.remoteAdminStatus}`,
    ),
  );

  // Quick policy controls + Pre-Apply Diff Preview modal (draft persisted across polls)
  const currentSharing: SessionSharingPolicy = snap.hostPolicy.sessionSharingPolicy ?? 'owner_full';
  const currentAgentCtrl: AgentControlPolicy = snap.hostPolicy.agentControlPolicy ?? 'standard';
  let pDraft = store.policyDraftsByHostId[hostId];
  if (!pDraft || pDraft.configHash !== snap.configHash) {
    pDraft = {
      configHash: snap.configHash,
      maxAllowedMode: snap.hostPolicy.maxAllowedMode,
      defaultDriver: snap.hostPolicy.defaultDriver ?? 'agy-acp',
      maxConcurrentSessions: String(snap.hostPolicy.maxConcurrentSessions),
      sessionSharingPolicy: currentSharing,
      agentControlPolicy: currentAgentCtrl,
      allowEphemeralBranchPush: snap.hostPolicy.allowEphemeralBranchPush === true,
    };
    store.policyDraftsByHostId[hostId] = pDraft;
  }
  const activePolicyDraft = pDraft;

  const policyGrid = domEl(doc, 'div', 'agr-form-grid');
  const maxModeSel = domEl(doc, 'select', 'agr-select');
  maxModeSel.setAttribute('data-field-id', `policy-max-mode:${hostId}`);
  for (const m of ALL_MODES) {
    const opt = domEl(doc, 'option', undefined, m);
    opt.value = m;
    opt.selected = activePolicyDraft.maxAllowedMode === m;
    maxModeSel.appendChild(opt);
  }
  maxModeSel.addEventListener('change', () => {
    activePolicyDraft.maxAllowedMode = maxModeSel.value;
  });
  const mWrap = domEl(doc, 'div');
  mWrap.appendChild(domEl(doc, 'label', 'agr-field-label', 'Max Allowed Mode Ceiling'));
  mWrap.appendChild(maxModeSel);
  policyGrid.appendChild(mWrap);

  const defDriverSel = domEl(doc, 'select', 'agr-select');
  defDriverSel.setAttribute('data-field-id', `policy-default-driver:${hostId}`);
  for (const d of ALL_DRIVERS) {
    const opt = domEl(doc, 'option', undefined, d);
    opt.value = d;
    opt.selected = activePolicyDraft.defaultDriver === d;
    defDriverSel.appendChild(opt);
  }
  defDriverSel.addEventListener('change', () => {
    activePolicyDraft.defaultDriver = defDriverSel.value;
  });
  const dWrap = domEl(doc, 'div');
  dWrap.appendChild(domEl(doc, 'label', 'agr-field-label', 'Default Driver'));
  dWrap.appendChild(defDriverSel);
  policyGrid.appendChild(dWrap);

  const concInput = domEl(doc, 'input', 'agr-input tabular');
  concInput.type = 'number';
  concInput.value = activePolicyDraft.maxConcurrentSessions;
  concInput.setAttribute('data-field-id', `policy-max-concurrent:${hostId}`);
  concInput.addEventListener('input', () => {
    activePolicyDraft.maxConcurrentSessions = concInput.value;
  });
  const cWrap = domEl(doc, 'div');
  cWrap.appendChild(domEl(doc, 'label', 'agr-field-label', 'Max Concurrent Sessions'));
  cWrap.appendChild(concInput);
  policyGrid.appendChild(cWrap);

  const sharingSel = domEl(doc, 'select', 'agr-select');
  sharingSel.setAttribute('data-field-id', `policy-session-sharing:${hostId}`);
  for (const sp of ALL_SHARING_POLICIES) {
    const opt = domEl(doc, 'option', undefined, sp);
    opt.value = sp;
    opt.selected = activePolicyDraft.sessionSharingPolicy === sp;
    sharingSel.appendChild(opt);
  }
  sharingSel.addEventListener('change', () => {
    activePolicyDraft.sessionSharingPolicy = sharingSel.value;
  });
  const sWrap = domEl(doc, 'div');
  sWrap.appendChild(domEl(doc, 'label', 'agr-field-label', 'Same-Owner Session Sharing'));
  sWrap.appendChild(sharingSel);
  policyGrid.appendChild(sWrap);

  const agentCtrlSel = domEl(doc, 'select', 'agr-select');
  agentCtrlSel.setAttribute('data-field-id', `policy-agent-control:${hostId}`);
  for (const acp of ALL_AGENT_CONTROL_POLICIES) {
    const opt = domEl(doc, 'option', undefined, acp);
    opt.value = acp;
    opt.selected = activePolicyDraft.agentControlPolicy === acp;
    agentCtrlSel.appendChild(opt);
  }
  agentCtrlSel.addEventListener('change', () => {
    activePolicyDraft.agentControlPolicy = agentCtrlSel.value;
  });
  const acpWrap = domEl(doc, 'div');
  acpWrap.appendChild(domEl(doc, 'label', 'agr-field-label', 'Agent Control Policy'));
  acpWrap.appendChild(agentCtrlSel);
  policyGrid.appendChild(acpWrap);

  const ephemLbl = domEl(doc, 'label', 'agr-checkbox-row');
  const ephemCb = domEl(doc, 'input');
  ephemCb.type = 'checkbox';
  ephemCb.checked = activePolicyDraft.allowEphemeralBranchPush;
  ephemCb.setAttribute('data-field-id', `policy-ephemeral-push:${hostId}`);
  ephemCb.addEventListener('change', () => {
    activePolicyDraft.allowEphemeralBranchPush = ephemCb.checked;
  });
  ephemLbl.appendChild(ephemCb);
  ephemLbl.appendChild(doc.createTextNode('Allow Ephemeral Branch Push'));
  policyGrid.appendChild(ephemLbl);

  card.appendChild(policyGrid);

  const applyPolicyBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm agr-btn-primary', 'Preview & Apply Policy Diff');
  applyPolicyBtn.type = 'button';
  applyPolicyBtn.setAttribute('data-action', 'cockpit-preview-policy-diff');
  applyPolicyBtn.addEventListener('click', () => {
    const patch: HostPolicyPatch = {};
    const diffs: Array<[string, unknown, unknown]> = [];
    if (maxModeSel.value !== snap.hostPolicy.maxAllowedMode) {
      (patch as Record<string, unknown>)['maxAllowedMode'] = maxModeSel.value;
      diffs.push(['maxAllowedMode', snap.hostPolicy.maxAllowedMode, maxModeSel.value]);
    }
    if (defDriverSel.value !== (snap.hostPolicy.defaultDriver ?? 'agy-acp')) {
      (patch as Record<string, unknown>)['defaultDriver'] = defDriverSel.value;
      diffs.push(['defaultDriver', snap.hostPolicy.defaultDriver ?? 'agy-acp', defDriverSel.value]);
    }
    const nextConc = Number.parseInt(concInput.value, 10);
    if (Number.isInteger(nextConc) && nextConc !== snap.hostPolicy.maxConcurrentSessions) {
      (patch as Record<string, unknown>)['maxConcurrentSessions'] = nextConc;
      diffs.push(['maxConcurrentSessions', snap.hostPolicy.maxConcurrentSessions, nextConc]);
    }
    if (ephemCb.checked !== Boolean(snap.hostPolicy.allowEphemeralBranchPush)) {
      (patch as Record<string, unknown>)['allowEphemeralBranchPush'] = ephemCb.checked;
      diffs.push(['allowEphemeralBranchPush', Boolean(snap.hostPolicy.allowEphemeralBranchPush), ephemCb.checked]);
    }
    if (sharingSel.value !== currentSharing) {
      (patch as Record<string, unknown>)['sessionSharingPolicy'] = sharingSel.value;
      diffs.push(['sessionSharingPolicy', currentSharing, sharingSel.value]);
    }
    if (agentCtrlSel.value !== currentAgentCtrl) {
      (patch as Record<string, unknown>)['agentControlPolicy'] = agentCtrlSel.value;
      diffs.push(['agentControlPolicy', currentAgentCtrl, agentCtrlSel.value]);
    }

    if (diffs.length === 0) {
      ctx.controller.showToast('No policy fields changed.', 'warn');
      return;
    }

    openCockpitModal({
      doc,
      title: `Pre-Apply Policy Diff — ${hostId}`,
      closedBy: 'closerequest',
      bodyBuilder: (body, close) => {
        body.appendChild(domEl(doc, 'div', 'agr-muted mono', `expectedConfigHash: ${snap.configHash}`));
        const diffGrid = domEl(doc, 'div', 'agr-diff-grid');
        for (const [k, before, after] of diffs) {
          const r = domEl(doc, 'div', 'agr-diff-row');
          r.appendChild(domEl(doc, 'strong', undefined, k));
          r.appendChild(domEl(doc, 'span', undefined, `${String(before)} -> ${String(after)}`));
          diffGrid.appendChild(r);
        }
        body.appendChild(diffGrid);

        const confirmIn = domEl(doc, 'input', 'agr-input mono');
        confirmIn.type = 'text';
        confirmIn.placeholder = `Type ${hostId} (required for Tier-2 fields)`;
        body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Confirm Host ID'));
        body.appendChild(confirmIn);

        const footer = domEl(doc, 'div', 'agr-dialog-footer');
        const cancel = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Cancel');
        cancel.type = 'button';
        cancel.addEventListener('click', close);
        footer.appendChild(cancel);

        const confirmBtn = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', 'Apply Policy');
        confirmBtn.type = 'button';
        confirmBtn.addEventListener('click', () => {
          void api
            .updateHostPolicy(hostId, patch, {
              ...(confirmIn.value.trim() ? { confirmHostId: confirmIn.value.trim() } : {}),
              expectedConfigHash: snap.configHash,
            })
            .then(async (res) => {
              close();
              store.hostConfigsById[hostId] = await api.getHostConfig(hostId);
              delete store.adminEscalationCliHintByHostId[hostId];
              ctx.controller.showToast(`Policy applied: ${res.diffSummary.join(', ')}`, 'ok');
              ctx.controller.render();
            })
            .catch((err) => {
              if (
                isCockpitErrorCode(err, ['LOCAL_ONLY_ESCALATION', 'REMOTE_ADMIN_DISABLED'])
              ) {
                store.adminEscalationCliHintByHostId[hostId] =
                  'Edit host-policy.json locally on the host and restart/reload.';
                ctx.controller.render();
              }
              ctx.controller.showToast(
                `Policy apply failed: ${err instanceof Error ? err.message : String(err)}`,
                'err',
              );
            });
        });
        footer.appendChild(confirmBtn);
        body.appendChild(footer);
      },
    });
  });

  // Workspaces CRUD section
  const wsHead = domEl(doc, 'div', 'agr-cockpit-between');
  wsHead.appendChild(domEl(doc, 'strong', 'agr-field-label', `Allowlisted Workspaces (${snap.hostPolicy.workspaces.length})`));
  const addWsBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', '+ Add Workspace');
  addWsBtn.type = 'button';
  addWsBtn.addEventListener('click', () =>
    openWorkspaceCrudDialog({ doc, hostId, snapshot: snap, api, store, ctx }),
  );
  wsHead.appendChild(addWsBtn);

  const editDaemonBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Edit Daemon Config & Drivers JSON');
  editDaemonBtn.type = 'button';
  editDaemonBtn.setAttribute('data-action', 'cockpit-edit-daemon-config');
  editDaemonBtn.addEventListener('click', () => {
    openCockpitModal({
      doc,
      title: `Daemon Config & Driver Profiles — ${hostId}`,
      closedBy: 'closerequest',
      bodyBuilder: (body, close) => {
        body.appendChild(
          domEl(
            doc,
            'div',
            'agr-muted',
            'Edit daemonConfig fields (httpsPort, grpcEnabled, grpcPort, restEnabled, overlayEnabled, overlayTlsMode, relay, drivers.a2a/agySdk/ahp, inboundA2a). Omitted keys are preserved; edit daemon-config.json locally to remove optional keys.',
          ),
        );
        const ta = domEl(doc, 'textarea', 'agr-code-textarea');
        ta.style.minHeight = '210px';
        ta.value = JSON.stringify(snap.daemonConfig, null, 2);
        body.appendChild(ta);

        const confirmIn = domEl(doc, 'input', 'agr-input mono');
        confirmIn.type = 'text';
        confirmIn.placeholder = `Optional confirmHostId (${hostId})`;
        body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Confirm Host ID'));
        body.appendChild(confirmIn);

        const footer = domEl(doc, 'div', 'agr-dialog-footer');
        const cancel = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Cancel');
        cancel.type = 'button';
        cancel.addEventListener('click', close);
        footer.appendChild(cancel);

        const saveBtn = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', 'Apply Daemon Config');
        saveBtn.type = 'button';
        saveBtn.addEventListener('click', () => {
          let parsed: Record<string, unknown>;
          try {
            parsed = JSON.parse(ta.value) as Record<string, unknown>;
          } catch {
            ctx.controller.showToast('Daemon config JSON is invalid.', 'err');
            return;
          }
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            ctx.controller.showToast('Daemon config JSON must be an object.', 'err');
            return;
          }
          const minimalPatch = computeMinimalConfigDiff(
            (snap.daemonConfig ?? {}) as Record<string, unknown>,
            parsed,
          );
          if (Object.keys(minimalPatch).length === 0) {
            ctx.controller.showToast(
              'No daemon config fields changed (omitted keys are preserved; edit daemon-config.json locally to remove keys).',
              'warn',
            );
            return;
          }
          void api
            .updateHostDaemonConfig(hostId, minimalPatch as DaemonConfigPatch, {
              ...(confirmIn.value.trim() ? { confirmHostId: confirmIn.value.trim() } : {}),
              expectedConfigHash: snap.configHash,
            })
            .then(async (res) => {
              close();
              store.hostConfigsById[hostId] = await api.getHostConfig(hostId);
              ctx.controller.showToast(
                `Daemon config updated (${res.restartRequired ? 'restart recommended' : 'applied'}).`,
                'ok',
              );
              ctx.controller.render();
            })
            .catch((err) => {
              if (isCockpitErrorCode(err, ['LOCAL_ONLY_ESCALATION'])) {
                store.adminEscalationCliHintByHostId[hostId] =
                  'Edit daemon-config.json locally on the host and restart.';
                ctx.controller.render();
              }
              ctx.controller.showToast(
                `Daemon config failed: ${err instanceof Error ? err.message : String(err)}`,
                'err',
              );
            });
        });
        footer.appendChild(saveBtn);
        body.appendChild(footer);
      },
    });
  });

  const actionRow = domEl(doc, 'div', 'agr-cockpit-flex');
  actionRow.appendChild(applyPolicyBtn);
  actionRow.appendChild(editDaemonBtn);
  card.appendChild(actionRow);

  // A2A v1.0 Transport Listener settings (daemon-config.json)
  const a2aHead = domEl(doc, 'div', 'agr-cockpit-between');
  a2aHead.appendChild(domEl(doc, 'strong', 'agr-field-label', 'A2A v1.0 Listeners (daemon-config.json)'));
  card.appendChild(a2aHead);

  const a2aGrid = domEl(doc, 'div', 'agr-form-grid');
  const currentGrpcEnabled = snap.daemonConfig.grpcEnabled === true;
  const currentGrpcPort =
    typeof snap.daemonConfig.grpcPort === 'number' && Number.isInteger(snap.daemonConfig.grpcPort)
      ? snap.daemonConfig.grpcPort
      : 8444;
  const currentRestEnabled = snap.daemonConfig.restEnabled !== false;
  let aDraft = store.a2aDraftsByHostId[hostId];
  if (!aDraft || aDraft.configHash !== snap.configHash) {
    aDraft = {
      configHash: snap.configHash,
      enabled: currentRestEnabled || currentGrpcEnabled,
      jsonRpc: true,
      rest: currentRestEnabled,
      grpc: currentGrpcEnabled,
      grpcPort: String(currentGrpcPort),
      confirmHostId: '',
    };
    store.a2aDraftsByHostId[hostId] = aDraft;
  }
  const activeA2aDraft = aDraft;

  const restLbl = domEl(doc, 'label', 'agr-checkbox-row');
  const restCb = domEl(doc, 'input');
  restCb.type = 'checkbox';
  restCb.checked = activeA2aDraft.rest;
  restCb.setAttribute('data-field-id', 'daemon-rest-enabled');
  restCb.addEventListener('change', () => {
    activeA2aDraft.rest = restCb.checked;
  });
  restLbl.appendChild(restCb);
  restLbl.appendChild(doc.createTextNode('REST Enabled (HTTP+JSON /v1/*)'));
  a2aGrid.appendChild(restLbl);

  const grpcLbl = domEl(doc, 'label', 'agr-checkbox-row');
  const grpcCb = domEl(doc, 'input');
  grpcCb.type = 'checkbox';
  grpcCb.checked = activeA2aDraft.grpc;
  grpcCb.setAttribute('data-field-id', 'daemon-grpc-enabled');
  grpcCb.addEventListener('change', () => {
    activeA2aDraft.grpc = grpcCb.checked;
  });
  grpcLbl.appendChild(grpcCb);
  grpcLbl.appendChild(doc.createTextNode('gRPC Enabled (lf.a2a.v1.A2AService)'));
  a2aGrid.appendChild(grpcLbl);

  const grpcPortWrap = domEl(doc, 'div');
  grpcPortWrap.appendChild(domEl(doc, 'label', 'agr-field-label', 'gRPC Port'));
  const grpcPortIn = domEl(doc, 'input', 'agr-input tabular');
  grpcPortIn.type = 'number';
  grpcPortIn.min = '1';
  grpcPortIn.max = '65535';
  grpcPortIn.placeholder = '8444';
  grpcPortIn.value = activeA2aDraft.grpcPort;
  grpcPortIn.setAttribute('data-field-id', 'daemon-grpc-port');
  grpcPortIn.addEventListener('input', () => {
    activeA2aDraft.grpcPort = grpcPortIn.value;
  });
  grpcPortWrap.appendChild(grpcPortIn);
  a2aGrid.appendChild(grpcPortWrap);

  const a2aConfirmWrap = domEl(doc, 'div');
  a2aConfirmWrap.appendChild(domEl(doc, 'label', 'agr-field-label', 'Confirm Host ID (optional Tier-2)'));
  const a2aConfirmIn = domEl(doc, 'input', 'agr-input mono');
  a2aConfirmIn.type = 'text';
  a2aConfirmIn.placeholder = hostId;
  a2aConfirmIn.value = activeA2aDraft.confirmHostId;
  a2aConfirmIn.setAttribute('data-field-id', 'daemon-a2a-confirm-host');
  a2aConfirmIn.addEventListener('input', () => {
    activeA2aDraft.confirmHostId = a2aConfirmIn.value;
  });
  a2aConfirmWrap.appendChild(a2aConfirmIn);
  a2aGrid.appendChild(a2aConfirmWrap);
  card.appendChild(a2aGrid);

  const saveA2aBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Save A2A Listeners');
  saveA2aBtn.type = 'button';
  saveA2aBtn.setAttribute('data-action', 'cockpit-save-a2a-listeners');
  saveA2aBtn.addEventListener('click', () => {
    const nextPort = Number.parseInt(grpcPortIn.value, 10);
    if (!Number.isInteger(nextPort) || nextPort < 1 || nextPort > 65535) {
      ctx.controller.showToast('gRPC Port must be an integer between 1 and 65535.', 'warn');
      return;
    }
    const patch: Record<string, unknown> = {};
    if (grpcCb.checked !== currentGrpcEnabled) patch['grpcEnabled'] = grpcCb.checked;
    if (nextPort !== currentGrpcPort) patch['grpcPort'] = nextPort;
    if (restCb.checked !== currentRestEnabled) patch['restEnabled'] = restCb.checked;
    if (Object.keys(patch).length === 0) {
      ctx.controller.showToast('No A2A listener fields changed.', 'warn');
      return;
    }
    const confirmHostVal = a2aConfirmIn.value.trim();
    void api
      .updateHostDaemonConfig(hostId, patch as DaemonConfigPatch, {
        ...(confirmHostVal ? { confirmHostId: confirmHostVal } : {}),
        expectedConfigHash: snap.configHash,
      })
      .then(async (res) => {
        store.hostConfigsById[hostId] = await api.getHostConfig(hostId);
        ctx.controller.showToast(
          `A2A listeners updated (${res.restartRequired ? 'restart recommended' : 'applied'}).`,
          'ok',
        );
        ctx.controller.render();
      })
      .catch((err) => {
        if (isCockpitErrorCode(err, ['LOCAL_ONLY_ESCALATION'])) {
          store.adminEscalationCliHintByHostId[hostId] =
            'Edit daemon-config.json locally on the host and restart.';
          ctx.controller.render();
        }
        ctx.controller.showToast(
          `A2A listener update failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      });
  });
  const a2aActionRow = domEl(doc, 'div', 'agr-cockpit-flex');
  a2aActionRow.appendChild(saveA2aBtn);
  card.appendChild(a2aActionRow);

  card.appendChild(wsHead);
  if (snap.hostPolicy.workspaces.length > 0) {
    const wsRows = snap.hostPolicy.workspaces.map((ws) => {
      const btn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Edit');
      btn.type = 'button';
      btn.addEventListener('click', () =>
        openWorkspaceCrudDialog({ doc, hostId, snapshot: snap, existing: ws, api, store, ctx }),
      );
      return [
        ws.id,
        ws.rootPath,
        `${ws.maxAllowedMode}${ws.allowTurbo ? ' +turbo' : ''}`,
        ws.allowedIsolations.join(', '),
        btn,
      ];
    });
    card.appendChild(
      createSemanticTable(
        doc,
        'Allowlisted Host Workspaces',
        ['ID', 'Root Path', 'Mode Ceiling', 'Isolations', 'Action'],
        wsRows,
      ),
    );
  }

  return card;
}

export function openHubConfigDialog(
  doc: Document,
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): void {
  void api
    .getHubConfig()
    .then((res) => {
      store.hubConfig = res.config;
      const hadBroker = Boolean(res.config.defaultBrokerUrl);
      openCockpitModal({
        doc,
        title: 'Local Hub Configuration (hub-config.json)',
        closedBy: 'closerequest',
        bodyBuilder: (body, close) => {
          const defModeSel = domEl(doc, 'select', 'agr-select');
          for (const m of ALL_MODES) {
            const opt = domEl(doc, 'option', undefined, m);
            opt.value = m;
            opt.selected = (res.config.defaultMode ?? 'bridged') === m;
            defModeSel.appendChild(opt);
          }
          body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Default Mode'));
          body.appendChild(defModeSel);

          const brokerIn = domEl(doc, 'input', 'agr-input mono');
          brokerIn.type = 'text';
          brokerIn.value = res.config.defaultBrokerUrl ?? '';
          brokerIn.placeholder = 'https://ag-remote-broker-xxx.a.run.app (leave blank to clear)';
          brokerIn.setAttribute('data-field-id', 'hub-cfg-broker-url');
          const brokerRow = domEl(doc, 'div', 'agr-cockpit-flex');
          brokerIn.style.flex = '1 1 200px';
          brokerRow.appendChild(brokerIn);
          if (hadBroker) {
            const clearBtn = domEl(doc, 'button', 'agr-btn agr-btn-ghost agr-btn-sm', 'Clear');
            clearBtn.type = 'button';
            clearBtn.setAttribute('data-action', 'hub-cfg-clear-broker');
            clearBtn.addEventListener('click', () => {
              brokerIn.value = '';
            });
            brokerRow.appendChild(clearBtn);
          }
          body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Default Broker URL'));
          body.appendChild(brokerRow);

          const failbackIn = domEl(doc, 'input', 'agr-input tabular');
          failbackIn.type = 'number';
          failbackIn.value = String(res.config.failbackProbeIntervalMs ?? 30_000);
          body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Failback Probe Interval (ms)'));
          body.appendChild(failbackIn);

          const orderIn = domEl(doc, 'input', 'agr-input mono');
          orderIn.type = 'text';
          orderIn.value = (res.config.defaultTransportOrder ?? GLOBAL_FIRST_TRANSPORT_ORDER).join(', ');
          body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Default Transport Order (comma-separated)'));
          body.appendChild(orderIn);

          const mirrorSel = domEl(doc, 'select', 'agr-select');
          const currentMirror: DesktopBookmarkMirrorMode =
            res.config.mirrorToDesktopConversations ?? 'off';
          for (const mm of ALL_MIRROR_MODES) {
            const opt = domEl(doc, 'option', undefined, mm);
            opt.value = mm;
            opt.selected = currentMirror === mm;
            mirrorSel.appendChild(opt);
          }
          body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Mirror to Desktop Conversations'));
          body.appendChild(mirrorSel);

          const hubAcpSel = domEl(doc, 'select', 'agr-select');
          hubAcpSel.setAttribute('data-field-id', 'hub-cfg-acp');
          const currentHubAcp: AgentControlPolicy = res.config.agentControlPolicy ?? 'standard';
          for (const acp of ALL_AGENT_CONTROL_POLICIES) {
            const opt = domEl(doc, 'option', undefined, acp);
            opt.value = acp;
            opt.selected = currentHubAcp === acp;
            hubAcpSel.appendChild(opt);
          }
          body.appendChild(domEl(doc, 'label', 'agr-field-label', 'Agent Control Policy'));
          body.appendChild(hubAcpSel);

          const acpWarn = domEl(doc, 'div', 'agr-cockpit-card agr-cockpit-card-danger agr-text-xs');
          acpWarn.setAttribute('data-hub-cfg-acp-warn', 'true');
          acpWarn.textContent =
            'Warning: "unrestricted" allows agents to invoke all hub & host control actions without approval gates. Note: agentControlPolicy syncs across all same-owner Hubs when E2EE Hub Sync is enabled.';
          acpWarn.style.display = currentHubAcp === 'unrestricted' ? 'flex' : 'none';
          const acpSyncNote = domEl(
            doc,
            'div',
            'agr-muted agr-text-xs',
            'Note: agentControlPolicy, defaultBrokerUrl, and defaultTransportOrder sync across all same-owner Hubs when E2EE sync is enabled.',
          );
          hubAcpSel.addEventListener('change', () => {
            acpWarn.style.display = hubAcpSel.value === 'unrestricted' ? 'flex' : 'none';
          });
          body.appendChild(acpWarn);
          body.appendChild(acpSyncNote);

          const footer = domEl(doc, 'div', 'agr-dialog-footer');
          const cancel = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Cancel');
          cancel.type = 'button';
          cancel.addEventListener('click', close);
          footer.appendChild(cancel);

          const save = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', 'Save Hub Config');
          save.type = 'button';
          save.addEventListener('click', () => {
            const order = orderIn.value
              .split(',')
              .map((s) => s.trim())
              .filter((s): s is TransportKind =>
                GLOBAL_FIRST_TRANSPORT_ORDER.includes(s as TransportKind),
              );
            const interval = Number.parseInt(failbackIn.value, 10);
            const brokerTrim = brokerIn.value.trim();
            void api
              .updateHubConfig({
                defaultMode: defModeSel.value as PermissionMode,
                ...(brokerTrim
                  ? { defaultBrokerUrl: brokerTrim }
                  : hadBroker
                    ? { defaultBrokerUrl: '' }
                    : {}),
                agentControlPolicy: hubAcpSel.value as AgentControlPolicy,
                ...(Number.isInteger(interval) && interval >= 0 ? { failbackProbeIntervalMs: interval } : {}),
                ...(order.length > 0 ? { defaultTransportOrder: order } : {}),
                mirrorToDesktopConversations: mirrorSel.value as DesktopBookmarkMirrorMode,
              })
              .then((upd) => {
                store.hubConfig = upd.config;
                close();
                ctx.controller.showToast(`Saved hub config (${upd.updatedFields.join(', ') || 'ok'}).`, 'ok');
              })
              .catch((err) => {
                ctx.controller.showToast(
                  `Hub config failed: ${err instanceof Error ? err.message : String(err)}`,
                  'err',
                );
              });
          });
          footer.appendChild(save);
          body.appendChild(footer);
        },
      });
    })
    .catch((err) => {
      ctx.controller.showToast(
        `Load hub config failed: ${err instanceof Error ? err.message : String(err)}`,
        'err',
      );
    });
}

export function renderFleetCockpitExtension(opts: {
  readonly doc: Document;
  readonly state: FleetOverviewState;
  readonly api: CockpitApi;
  readonly store: CockpitRuntimeStore;
  readonly ctx: FleetBoardRenderContext;
}): HTMLElement {
  const { doc, state, api, store, ctx } = opts;
  const root = domEl(doc, 'div', 'agr-cockpit-root');
  root.setAttribute('data-cockpit-fleet', 'true');

  if (state.localHostCard) {
    const localCard = state.localHostCard;
    const localSessions = state.sessions.filter(
      (s) => s.hostId === localCard.hostId || s.ownerScope === 'local_inbound',
    );
    const hostedCount = state.sessions.filter((s) => s.ownerScope === 'local_inbound').length;
    const thisHostCard = domEl(doc, 'section', 'agr-cockpit-card');
    thisHostCard.setAttribute('data-this-host-card', 'true');

    const thHead = domEl(doc, 'div', 'agr-cockpit-between');
    const thLeft = domEl(doc, 'div', 'agr-cockpit-flex');
    thLeft.appendChild(domEl(doc, 'strong', 'agr-section-title', `This Host — ${localCard.displayName}`));
    thLeft.appendChild(createStatusPill(doc, 'ok', 'Local Daemon Attached'));
    thLeft.appendChild(createStatusPill(doc, 'neutral', localCard.maxAllowedMode));
    if (hostedCount > 0) {
      thLeft.appendChild(createStatusPill(doc, 'ok', `${hostedCount} Hosted Here`));
    }
    thHead.appendChild(thLeft);

    const thBtns = domEl(doc, 'div', 'agr-cockpit-flex');
    const inspectLocalBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm agr-btn-primary', 'Inspect Local Sessions');
    inspectLocalBtn.type = 'button';
    inspectLocalBtn.setAttribute('data-action', 'cockpit-inspect-local-sessions');
    inspectLocalBtn.addEventListener('click', () => {
      state.sessionScopeFilter = hostedCount > 0 ? 'local_inbound' : 'all';
      ctx.controller.selectTab('sessions', { hostId: localCard.hostId });
    });
    thBtns.appendChild(inspectLocalBtn);

    const cfgLocalBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Configure Local Policy');
    cfgLocalBtn.type = 'button';
    cfgLocalBtn.setAttribute('data-action', 'cockpit-configure-local-host');
    cfgLocalBtn.addEventListener('click', () => {
      store.selectedAdminHostId = localCard.hostId;
      store.busy[`cfg:${localCard.hostId}`] = true;
      ctx.controller.render();
      void api
        .getHostConfig(localCard.hostId)
        .then((res) => {
          store.hostConfigsById[localCard.hostId] = res;
          delete store.adminEscalationCliHintByHostId[localCard.hostId];
        })
        .catch((err) => {
          ctx.controller.showToast(
            `Local host config load failed: ${err instanceof Error ? err.message : String(err)}`,
            'err',
          );
        })
        .finally(() => {
          store.busy[`cfg:${localCard.hostId}`] = false;
          ctx.controller.render();
        });
    });
    thBtns.appendChild(cfgLocalBtn);
    thHead.appendChild(thBtns);
    thisHostCard.appendChild(thHead);

    const wsSummary =
      localCard.workspaces.length > 0
        ? localCard.workspaces.map((w) => w.id).join(', ')
        : '(none)';
    thisHostCard.appendChild(
      domEl(
        doc,
        'div',
        'agr-meta-line mono',
        `hostId ${localCard.hostId} · v${localCard.daemonVersion} · workspaces: ${wsSummary} · local/inbound sessions: ${localSessions.length}`,
      ),
    );
    root.appendChild(thisHostCard);
  }

  // 1. Hub Lifecycle & Host Actions Bar (Enroll Host, Known Host Edit, Refresh Drivers, Remove Host, Hub Config)
  const lifecycleCard = domEl(doc, 'section', 'agr-cockpit-card');
  const lifeHead = domEl(doc, 'div', 'agr-cockpit-between');
  lifeHead.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Fleet Hub & Host Lifecycle Controls'));
  const lifeBtns = domEl(doc, 'div', 'agr-cockpit-flex');

  const enrollBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm agr-btn-primary', 'Enroll This Host');
  enrollBtn.type = 'button';
  enrollBtn.setAttribute('data-action', 'cockpit-enroll-host');
  enrollBtn.addEventListener('click', () => openEnrollHostDialog(doc, api, ctx));
  lifeBtns.appendChild(enrollBtn);

  const hubCfgBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Hub Config (hub-config.json)');
  hubCfgBtn.type = 'button';
  hubCfgBtn.setAttribute('data-action', 'cockpit-open-hub-config');
  hubCfgBtn.addEventListener('click', () => {
    openHubConfigDialog(doc, api, store, ctx);
  });
  lifeBtns.appendChild(hubCfgBtn);

  const selectedHost = resolveTargetHostCard(state, store);
  const selectedIsRemoteKnown = Boolean(
    selectedHost && state.hosts.some((h) => h.hostId === selectedHost.hostId),
  );
  if (selectedHost) {
    if (selectedIsRemoteKnown) {
      const existingOverlayOnly =
        (selectedHost as { overlayOnly?: boolean }).overlayOnly === true ||
        (state.transportSummaryByHostId[selectedHost.hostId]?.transportOrder?.length === 1 &&
          state.transportSummaryByHostId[selectedHost.hostId]?.transportOrder?.[0] === 'overlay-https');
      const editKnownBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', `Edit ${selectedHost.displayName}`);
      editKnownBtn.type = 'button';
      editKnownBtn.addEventListener('click', () =>
        openEditKnownHostDialog(doc, selectedHost.hostId, selectedHost.displayName, api, ctx, existingOverlayOnly),
      );
      lifeBtns.appendChild(editKnownBtn);
    }

    const refreshDrvBtn = domEl(
      doc,
      'button',
      'agr-btn agr-btn-sm',
      `Refresh Drivers (${selectedHost.displayName})`,
    );
    refreshDrvBtn.type = 'button';
    refreshDrvBtn.setAttribute('data-action', 'cockpit-refresh-drivers');
    refreshDrvBtn.title = `Refresh drivers on ${selectedHost.displayName} (${selectedHost.hostId})`;
    refreshDrvBtn.addEventListener('click', () => {
      void api
        .refreshHostDrivers(selectedHost.hostId)
        .then((res) => {
          ctx.controller.showToast(
            `Refreshed ${res.drivers.length} driver(s) on ${selectedHost.displayName}.`,
            'ok',
          );
          void ctx.controller.refresh();
        })
        .catch((err) => {
          ctx.controller.showToast(
            `Driver refresh failed: ${err instanceof Error ? err.message : String(err)}`,
            'err',
          );
        });
    });
    lifeBtns.appendChild(refreshDrvBtn);

    if (selectedIsRemoteKnown) {
      const removeBtn = domEl(
        doc,
        'button',
        'agr-btn agr-btn-deny agr-btn-sm',
        `Remove ${selectedHost.displayName}`,
      );
      removeBtn.type = 'button';
      removeBtn.setAttribute('data-action', 'cockpit-remove-host');
      removeBtn.title = `Remove ${selectedHost.displayName} (${selectedHost.hostId})`;
      removeBtn.addEventListener('click', () => {
        openCockpitModal({
          doc,
          title: `Remove Paired Host — ${selectedHost.displayName}`,
          closedBy: 'none',
          bodyBuilder: (body, close) => {
            body.appendChild(
              domEl(
                doc,
                'div',
                'agr-muted',
                `Removes "${selectedHost.displayName}" (${selectedHost.hostId}) from local known-hosts.json without revoking remote keys.`,
              ),
            );
            const footer = domEl(doc, 'div', 'agr-dialog-footer');
            const cancel = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Cancel');
            cancel.type = 'button';
            cancel.addEventListener('click', close);
            footer.appendChild(cancel);

            const confirmBtn = domEl(doc, 'button', 'agr-btn agr-btn-deny agr-btn-sm', 'Confirm Remove');
            confirmBtn.type = 'button';
            confirmBtn.addEventListener('click', () => {
              void api
                .removeHost(selectedHost.hostId)
                .then(() => {
                  close();
                  ctx.controller.showToast(`Removed ${selectedHost.displayName}.`, 'ok');
                  void ctx.controller.refresh();
                })
                .catch((err) => {
                  ctx.controller.showToast(
                    `Remove host failed: ${err instanceof Error ? err.message : String(err)}`,
                    'err',
                  );
                });
            });
            footer.appendChild(confirmBtn);
            body.appendChild(footer);
          },
        });
      });
      lifeBtns.appendChild(removeBtn);
    }
  }
  lifeHead.appendChild(lifeBtns);
  lifecycleCard.appendChild(lifeHead);
  root.appendChild(lifecycleCard);

  // 2. Host Telemetry & Log Tail Inspector
  root.appendChild(renderTelemetryInspectorCard({ doc, state, api, store, ctx }));

  // 3. Sovereign Host Config / Policy / Daemon-Config Panel
  root.appendChild(renderHostAdminPanel({ doc, state, api, store, ctx }));

  return root;
}

export function renderSetupCockpitExtension(opts: {
  readonly doc: Document;
  readonly state: FleetOverviewState;
  readonly api: CockpitApi;
  readonly store: CockpitRuntimeStore;
  readonly ctx: FleetBoardRenderContext;
}): HTMLElement {
  const { doc, state, api, store, ctx } = opts;
  const root = domEl(doc, 'div', 'agr-cockpit-root');
  root.setAttribute('data-cockpit-setup', 'true');

  // 1. Extended Update Config + Rolling Fleet Upgrade Runner
  const upgradeCard = domEl(doc, 'section', 'agr-cockpit-card');
  const upHead = domEl(doc, 'div', 'agr-cockpit-between');
  upHead.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Rolling Fleet Upgrade (Remote -> Local)'));

  const upBtns = domEl(doc, 'div', 'agr-cockpit-flex');

  const dryRunBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Dry-Run Plan');
  dryRunBtn.type = 'button';
  dryRunBtn.setAttribute('data-action', 'cockpit-fleet-upgrade-dry');
  dryRunBtn.addEventListener('click', () => {
    void api
      .runFleetUpgrade({
        dryRun: true,
      })
      .then((job) => {
        store.fleetUpgradeJob = job;
        state.fleetUpgradeJob = job;
        ctx.controller.showToast(`Fleet upgrade dry run: ${job.status}`, 'ok');
        ctx.controller.render();
      })
      .catch((err) => {
        ctx.controller.showToast(
          `Fleet upgrade dry run failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      });
  });
  upBtns.appendChild(dryRunBtn);

  const runUpgradeBtn = domEl(doc, 'button', 'agr-btn agr-btn-primary agr-btn-sm', 'Run Rolling Upgrade');
  runUpgradeBtn.type = 'button';
  runUpgradeBtn.setAttribute('data-action', 'cockpit-fleet-upgrade-run');
  runUpgradeBtn.addEventListener('click', () => {
    openConfirmModal({
      doc,
      title: 'Run Rolling Fleet Upgrade?',
      message: `Upgrades ${state.hosts.length} paired remote host(s) followed by the local host (Remote -> Local).`,
      detail: 'Run Dry-Run Plan first if you want to inspect the upgrade stages before applying.',
      confirmLabel: 'Run Rolling Upgrade',
      confirmTone: 'primary',
      onConfirm: async () => {
        try {
          const job = await api.runFleetUpgrade({ dryRun: false });
          store.fleetUpgradeJob = job;
          state.fleetUpgradeJob = job;
          ctx.controller.showToast(`Fleet upgrade ${job.status} (${job.jobId})`, 'ok');
          ctx.controller.render();
        } catch (err) {
          ctx.controller.showToast(
            `Fleet upgrade failed: ${err instanceof Error ? err.message : String(err)}`,
            'err',
          );
        }
      },
    });
  });
  upBtns.appendChild(runUpgradeBtn);
  upHead.appendChild(upBtns);
  upgradeCard.appendChild(upHead);

  const job: FleetUpgradeJobState | null = state.fleetUpgradeJob ?? store.fleetUpgradeJob;
  if (job) {
    const jobMeta = domEl(doc, 'div', 'agr-cockpit-flex');
    jobMeta.appendChild(
      createStatusPill(
        doc,
        job.status === 'completed' ? 'ok' : job.status === 'aborted' || job.status === 'failed' ? 'danger' : 'warn',
        `Job ${job.jobId.slice(0, 10)}: ${job.status}${job.dryRun ? ' (dry-run)' : ''}`,
      ),
    );
    upgradeCard.appendChild(jobMeta);

    if (job.hosts.length > 0) {
      const rows = job.hosts.map((h) => [
        h.displayName,
        h.role,
        createStatusPill(
          doc,
          h.status === 'upgraded'
            ? 'ok'
            : h.status === 'failed' || h.status === 'rollback_failed'
              ? 'danger'
              : 'warn',
          h.status,
        ),
        h.daemonVersion ?? h.previousVersion ?? '—',
        h.error ?? h.detail ?? '—',
      ]);
      upgradeCard.appendChild(
        createSemanticTable(
          doc,
          'Rolling Fleet Upgrade Stages',
          ['Host', 'Role', 'Stage', 'Version', 'Detail'],
          rows,
        ),
      );
    }
  }
  root.appendChild(upgradeCard);

  // 2. Antigravity 2.0 Installation Inspector & Bundle Drift Check (Sidecar-only)
  if (state.surface === 'sidecar') {
    root.appendChild(renderAg2InspectorCard(doc, state, api, store, ctx));
  } else {
    const hint = domEl(
      doc,
      'div',
      'agr-muted agr-text-xs',
      'Open the Remote Fleet Aux Pane sidecar for AG2 runtime controls.',
    );
    hint.setAttribute('data-mcp-sidecar-hint', 'true');
    root.appendChild(hint);
  }

  return root;
}

export function renderAg2InspectorCard(
  doc: Document,
  state: FleetOverviewState,
  api: CockpitApi,
  store: CockpitRuntimeStore,
  ctx: FleetBoardRenderContext,
): HTMLElement {
  const ag2Card = domEl(doc, 'section', 'agr-cockpit-card');
  ag2Card.setAttribute('data-ag2-inspector', 'true');
  const ag2Head = domEl(doc, 'div', 'agr-cockpit-between');
  ag2Head.appendChild(domEl(doc, 'strong', 'agr-section-title', 'Antigravity 2.0 Plugin & Drift Inspector'));

  const ag2Btns = domEl(doc, 'div', 'agr-cockpit-flex');
  const inspectAg2Btn = domEl(
    doc,
    'button',
    'agr-btn agr-btn-sm agr-btn-primary',
    store.busy['ag2:health'] ? 'Checking...' : 'Check AG2 Health & Drift',
  );
  inspectAg2Btn.type = 'button';
  inspectAg2Btn.setAttribute('data-action', 'cockpit-ag2-health');
  inspectAg2Btn.disabled = Boolean(store.busy['ag2:health']);
  inspectAg2Btn.addEventListener('click', () => {
    store.busy['ag2:health'] = true;
    ctx.controller.render();
    void getWorkspaceUris()
      .then((uris) => api.getAg2Health(uris.length > 0 ? uris : store.workspaceUris))
      .then((res) => {
        store.ag2Health = res;
        if (!res.available) {
          ctx.controller.showToast(
            res.reason || 'AG2 Language Server unavailable outside Antigravity.',
            'warn',
          );
        } else {
          ctx.controller.showToast(
            `AG2 inspected (${res.drift.syncRecommended ? 'drift detected' : 'synced'})`,
            res.drift.syncRecommended ? 'warn' : 'ok',
          );
        }
      })
      .catch((err) => {
        ctx.controller.showToast(
          `AG2 check failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      })
      .finally(() => {
        store.busy['ag2:health'] = false;
        ctx.controller.render();
      });
  });
  ag2Btns.appendChild(inspectAg2Btn);

  const refreshMcpBtn = domEl(doc, 'button', 'agr-btn agr-btn-sm', 'Refresh MCP Servers');
  refreshMcpBtn.type = 'button';
  refreshMcpBtn.setAttribute('data-action', 'cockpit-ag2-refresh-mcp');
  refreshMcpBtn.addEventListener('click', () => {
    const srv = store.ag2Health?.mcpServers[0]?.serverName;
    void api
      .refreshAg2Mcp(srv)
      .then((res) => {
        if (res.ok === false) {
          ctx.controller.showToast(`Failed to refresh AG2 MCP server "${res.serverName}".`, 'warn');
        } else {
          ctx.controller.showToast(`Refreshed AG2 MCP server "${res.serverName}".`, 'ok');
        }
      })
      .catch((err) => {
        ctx.controller.showToast(
          `RefreshMcpServers failed: ${err instanceof Error ? err.message : String(err)}`,
          'err',
        );
      });
  });
  ag2Btns.appendChild(refreshMcpBtn);
  ag2Head.appendChild(ag2Btns);
  ag2Card.appendChild(ag2Head);

  if (store.ag2Health) {
    const h = store.ag2Health;
    const pills = domEl(doc, 'div', 'agr-cockpit-flex');
    pills.appendChild(
      createStatusPill(doc, h.available ? 'ok' : 'neutral', h.available ? 'LS Connected' : 'LS Detached'),
    );
    if (h.version) {
      pills.appendChild(createStatusPill(doc, 'neutral', `Installed v${h.version}`));
    }
    if (h.drift.syncRecommended) {
      pills.appendChild(
        createStatusPill(
          doc,
          'warn',
          `Drift: ${h.drift.staleFiles.length} stale file(s)`,
        ),
      );
    }
    if (
      state.surface === 'sidecar' &&
      h.customizationUri &&
      /^customization:\/\/[a-zA-Z0-9._-]+$/.test(h.customizationUri)
    ) {
      const custLink = domEl(doc, 'a', 'agr-btn agr-btn-sm agr-btn-link', `Open Customization (${h.customizationUri})`);
      custLink.href = h.customizationUri;
      custLink.style.textDecoration = 'none';
      pills.appendChild(custLink);
    }
    ag2Card.appendChild(pills);

    if (h.mcpServers.length > 0) {
      ag2Card.appendChild(
        domEl(
          doc,
          'div',
          'agr-meta-line mono',
          `MCP: ${h.mcpServers.map((s) => s.serverName).join(', ')} · Sidecars: ${h.sidecars.map((s) => s.sidecarId).join(', ') || 'none'}`,
        ),
      );
    }
    if (h.drift.staleFiles.length > 0) {
      ag2Card.appendChild(
        domEl(
          doc,
          'div',
          'agr-muted mono',
          `Stale installed bundles vs workspace (${h.drift.workspaceVersion ?? '?'} vs ${h.drift.installedVersion ?? '?'}): ${h.drift.staleFiles.join(', ')}`,
        ),
      );
    }
  }
  return ag2Card;
}
