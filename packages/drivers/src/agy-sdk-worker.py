#!/usr/bin/env python3
"""Self-contained NDJSON JSON-RPC stdio worker wrapping the host-installed
google-antigravity Python SDK (`google_antigravity` / `google.antigravity`).

Design invariants:
- Python 3.10+ stdlib only (plus the host-installed SDK).
- Line-delimited JSON-RPC 2.0 on stdin/stdout; stdout flushed per line; stderr for diagnostics.
- Secrets stay strictly host-local in process env; all error/diagnostic outputs redact secrets.
- Sandbox fail-closed: `sandbox=False` is rejected unless `unrestrictedTurbo=True`.
"""

from __future__ import annotations

import asyncio
import datetime
import importlib
import inspect
import json
import os
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable


def _utc_now() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _configure_stdio() -> None:
    for stream_name, line_buf in (("stdin", False), ("stdout", True), ("stderr", True)):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                if stream_name == "stdin":
                    stream.reconfigure(encoding="utf-8", errors="replace")
                else:
                    stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=line_buf)
            except Exception:
                pass


class SecretRedactor:
    """Redacts host-local secret strings before any error or log leaves the worker."""

    def __init__(self) -> None:
        self._secrets: set[str] = set()

    def add_value(self, value: str | None) -> None:
        if isinstance(value, str) and len(value) >= 4:
            self._secrets.add(value)

    def add_env_vars(self, names: Iterable[str]) -> None:
        for name in names:
            if isinstance(name, str) and name.strip():
                self.add_value(os.environ.get(name.strip()))

    def redact(self, text: str) -> str:
        if not text or not self._secrets:
            return text
        out = text
        for secret in sorted(self._secrets, key=len, reverse=True):
            if secret in out:
                out = out.replace(secret, "[REDACTED]")
        return out


class JsonRpcTransport:
    """Thread-safe NDJSON writer on stdout and redacted diagnostics on stderr."""

    def __init__(self, redactor: SecretRedactor) -> None:
        self._lock = threading.Lock()
        self._redactor = redactor

    def send(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    def send_result(self, req_id: Any, result: Any) -> None:
        self.send({"jsonrpc": "2.0", "id": req_id, "result": result})

    def send_error(self, req_id: Any, code: int, message: str) -> None:
        safe_msg = self._redactor.redact(str(message))
        self.send({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": safe_msg}})

    def send_notification(self, method: str, params: dict[str, Any]) -> None:
        self.send({"jsonrpc": "2.0", "method": method, "params": params})

    def log_diag(self, message: str) -> None:
        safe = self._redactor.redact(str(message))
        with self._lock:
            sys.stderr.write(f"[agy-sdk-worker] {safe}\n")
            sys.stderr.flush()


def _load_sdk() -> Any:
    last_err: Exception | None = None
    for module_name in ("google_antigravity", "google.antigravity"):
        try:
            return importlib.import_module(module_name)
        except ImportError as exc:
            last_err = exc
    raise RuntimeError(
        "Unable to import host-installed google-antigravity Python SDK "
        f"('google_antigravity' / 'google.antigravity'): {last_err}"
    )


def _filter_kwargs_for_callable(fn: Any, raw_kwargs: dict[str, Any]) -> dict[str, Any]:
    """Passes only keyword arguments supported by `fn` (or all if `**kwargs` is accepted)."""
    clean = {k: v for k, v in raw_kwargs.items() if v is not None}
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return clean
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return clean
    accepted = {
        name
        for name, p in params.items()
        if p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
    }
    return {k: v for k, v in clean.items() if k in accepted}


def _call_with_supported_kwargs(fn: Any, *args: Any, **kwargs: Any) -> Any:
    filtered = _filter_kwargs_for_callable(fn, kwargs)
    return fn(*args, **filtered)


def _is_path_within_workspaces(
    candidate: str, workspaces: list[str], cwd: str | None = None
) -> bool:
    try:
        p = Path(candidate)
        if not p.is_absolute() and cwd:
            resolved = (Path(cwd) / p).resolve()
        else:
            resolved = p.resolve()
    except Exception:
        return False
    for root in workspaces:
        try:
            root_path = Path(root)
            root_resolved = (
                (Path(cwd) / root_path).resolve()
                if (not root_path.is_absolute() and cwd)
                else root_path.resolve()
            )
            if resolved == root_resolved or root_resolved in resolved.parents:
                return True
        except Exception:
            continue
    return False


def _normalize_str_list(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        if isinstance(item, str) and item.strip():
            out.append(item.strip())
    return out


def _as_dict_or_attrs(obj: Any, keys: Iterable[str]) -> dict[str, Any]:
    if isinstance(obj, dict):
        return dict(obj)
    out: dict[str, Any] = {}
    for k in keys:
        if hasattr(obj, k):
            out[k] = getattr(obj, k)
    return out


def _normalize_permission_options(raw: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if isinstance(raw, list):
        for item in raw:
            rec = _as_dict_or_attrs(item, ("optionId", "option_id", "id", "label", "name", "kind"))
            option_id = rec.get("optionId") or rec.get("option_id") or rec.get("id")
            if not isinstance(option_id, str) or not option_id.strip():
                continue
            label = rec.get("label") or rec.get("name") or option_id
            kind_raw = str(rec.get("kind") or "reject_once")
            if kind_raw in ("allow_once", "allow_always", "allow"):
                kind = "allow_once"
            elif kind_raw in ("custom_answer", "answer"):
                kind = "custom_answer"
            else:
                kind = "reject_once"
            out.append({"optionId": option_id.strip(), "label": str(label), "kind": kind})
    if not out:
        out = [
            {"optionId": "allow_once", "label": "Allow once", "kind": "allow_once"},
            {"optionId": "reject_once", "label": "Deny", "kind": "reject_once"},
        ]
    return out


def _build_agent_config(
    sdk: Any,
    profile: dict[str, Any],
    *,
    cwd: str,
    workspaces: list[str],
    sandbox: bool,
    unrestricted_turbo: bool,
    effective_mode: str,
    override_model: str | None,
    agent_name: str | None,
    permission_handler: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    safety_predicate: Callable[[dict[str, Any]], bool],
    redactor: SecretRedactor,
) -> tuple[Any, str]:
    backend = str(profile.get("backend") or "").strip()
    profile_id = str(profile.get("id") or "default").strip()
    model = override_model or profile.get("model")

    common_kwargs: dict[str, Any] = {
        "cwd": cwd,
        "workspaces": workspaces,
        "sandbox": sandbox,
        "unrestricted_turbo": unrestricted_turbo,
        "effective_mode": effective_mode,
        "agent_name": agent_name,
        "permission_handler": permission_handler,
        "on_permission_request": permission_handler,
        "safety_predicate": safety_predicate,
    }
    if model:
        common_kwargs["model"] = str(model)

    caps_cls = getattr(sdk, "CapabilitiesConfig", None)
    if callable(caps_cls):
        try:
            common_kwargs["capabilities"] = _call_with_supported_kwargs(
                caps_cls,
                sandbox=sandbox,
                unrestricted_turbo=unrestricted_turbo,
            )
        except Exception:
            pass

    if backend == "local-compat":
        cfg_cls = getattr(sdk, "LocalOpenAIAgentConfig", None)
        if cfg_cls is None:
            raise RuntimeError("SDK missing required LocalOpenAIAgentConfig class.")
        kwargs = dict(common_kwargs)
        base_url = profile.get("baseUrl")
        if isinstance(base_url, str) and base_url.strip():
            kwargs["base_url"] = base_url.strip()
        api_key_env = profile.get("apiKeyEnvVar")
        if isinstance(api_key_env, str) and api_key_env.strip():
            val = os.environ.get(api_key_env.strip())
            if val:
                redactor.add_value(val)
                kwargs["api_key"] = val
        config = _call_with_supported_kwargs(cfg_cls, **kwargs)
        return config, cfg_cls.__name__

    if backend == "litert":
        cfg_cls = getattr(sdk, "LiteRTAgentConfig", None)
        if cfg_cls is None:
            raise RuntimeError("SDK missing required LiteRTAgentConfig class.")
        kwargs = dict(common_kwargs)
        model_path = profile.get("modelPath")
        if isinstance(model_path, str) and model_path.strip():
            kwargs["model_path"] = model_path.strip()
        config = _call_with_supported_kwargs(cfg_cls, **kwargs)
        return config, cfg_cls.__name__

    if backend == "gemini-api":
        cfg_cls = getattr(sdk, "LocalAgentConfig", None)
        if cfg_cls is None:
            raise RuntimeError("SDK missing required LocalAgentConfig class.")
        api_key_env = str(profile.get("apiKeyEnvVar") or "GEMINI_API_KEY").strip()
        api_key = os.environ.get(api_key_env)
        redactor.add_value(api_key)
        if not api_key:
            raise ValueError(
                f"Missing required host environment variable '{api_key_env}' "
                f"for gemini-api profile '{profile_id}'."
            )
        kwargs = dict(common_kwargs)
        kwargs["api_key"] = api_key
        config = _call_with_supported_kwargs(cfg_cls, **kwargs)
        return config, cfg_cls.__name__

    if backend == "vertex":
        cfg_cls = getattr(sdk, "LocalAgentConfig", None)
        if cfg_cls is None:
            raise RuntimeError("SDK missing required LocalAgentConfig class.")
        project_env = profile.get("projectEnvVar")
        if isinstance(project_env, str) and project_env.strip():
            project = os.environ.get(project_env.strip())
            if not project:
                raise ValueError(
                    f"Missing required host environment variable '{project_env.strip()}' "
                    f"for vertex profile '{profile_id}'."
                )
        else:
            project = os.environ.get("GOOGLE_CLOUD_PROJECT")
        location = (
            str(profile.get("location") or "").strip()
            or os.environ.get("GOOGLE_CLOUD_LOCATION")
            or "us-central1"
        )
        kwargs = dict(common_kwargs)
        kwargs["vertex"] = True
        if project:
            kwargs["project"] = project
        kwargs["location"] = location
        api_key_env = profile.get("apiKeyEnvVar")
        if isinstance(api_key_env, str) and api_key_env.strip():
            val = os.environ.get(api_key_env.strip())
            if val:
                redactor.add_value(val)
                kwargs["api_key"] = val
        config = _call_with_supported_kwargs(cfg_cls, **kwargs)
        return config, cfg_cls.__name__

    raise ValueError(f"Unsupported agy-sdk backend kind: {backend!r}")


class WorkerSession:
    def __init__(
        self,
        *,
        session_id: str,
        agent: Any,
        agent_cm: Any,
        config: Any,
        config_class: str,
        profile: dict[str, Any],
        cwd: str,
        workspaces: list[str],
        sandbox: bool,
        unrestricted_turbo: bool,
        effective_mode: str,
        agent_name: str | None,
    ) -> None:
        self.session_id = session_id
        self.agent = agent
        self.agent_cm = agent_cm
        self.config = config
        self.config_class = config_class
        self.profile = profile
        self.cwd = cwd
        self.workspaces = workspaces
        self.sandbox = sandbox
        self.unrestricted_turbo = unrestricted_turbo
        self.effective_mode = effective_mode
        self.agent_name = agent_name
        self.active_tasks: dict[str, asyncio.Task[None]] = {}
        self.cancelled_turns: set[str] = set()
        self.cancel_reason: str | None = None
        self.current_turn_id: str | None = None
        self.history: list[str] = []


class AgySdkWorkerServer:
    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.redactor = SecretRedactor()
        self.transport = JsonRpcTransport(self.redactor)
        self.sdk: Any = None
        self.sessions: dict[str, WorkerSession] = {}
        self.pending_permissions: dict[str, tuple[str, asyncio.Future[dict[str, Any]]]] = {}
        self.shutting_down = False

    def _ensure_sdk(self) -> Any:
        if self.sdk is None:
            self.sdk = _load_sdk()
        return self.sdk

    def _make_safety_predicate(
        self, sandbox: bool, workspaces: list[str], cwd: str | None = None
    ) -> Callable[[dict[str, Any]], bool]:
        path_keys = (
            "path",
            "file_path",
            "filePath",
            "targetFile",
            "target_file",
            "destination",
            "cwd",
            "directory",
        )
        list_keys = ("affectedPaths", "affected_paths", "paths", "files")

        def _collect_paths(obj: dict[str, Any], out: list[str]) -> None:
            for lk in list_keys:
                out.extend(_normalize_str_list(obj.get(lk)))
            for pk in path_keys:
                val = obj.get(pk)
                if isinstance(val, str) and val.strip():
                    out.append(val.strip())

        def _predicate(action: dict[str, Any]) -> bool:
            if not sandbox:
                return True
            if not isinstance(action, dict):
                return False
            paths: list[str] = []
            _collect_paths(action, paths)
            for sub_key in ("rawInput", "arguments", "input"):
                sub = action.get(sub_key)
                if isinstance(sub, dict):
                    _collect_paths(sub, paths)
            for p in paths:
                if not _is_path_within_workspaces(p, workspaces, cwd):
                    return False
            return True

        return _predicate

    def _make_permission_handler(
        self, session_id_ref: list[str]
    ) -> Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]:
        async def _request_permission(payload: dict[str, Any]) -> dict[str, Any]:
            sid = session_id_ref[0]
            session = self.sessions.get(sid)
            if session is None or self.shutting_down:
                return {"outcome": "cancelled", "reason": "Session closed"}

            rec = payload if isinstance(payload, dict) else {}
            request_id = str(rec.get("requestId") or f"perm-{uuid.uuid4().hex[:12]}")
            turn_id = str(rec.get("turnId") or session.current_turn_id or "unknown-turn")
            tool_name = str(rec.get("toolName") or rec.get("name") or "tool")
            tool_summary = str(rec.get("toolSummary") or rec.get("title") or tool_name)
            kind_raw = str(rec.get("kind") or "tool_permission")
            kind = "elicitation" if kind_raw == "elicitation" else "tool_permission"
            source_raw = str(
                rec.get("sourceAgent") or rec.get("source_agent") or ""
            ).lower()
            perm_subagent_raw = rec.get("subagentId") or rec.get("subagent_id")
            has_subagent_id = (
                isinstance(perm_subagent_raw, str) and bool(perm_subagent_raw.strip())
            )
            source_agent = (
                "subagent"
                if source_raw == "subagent"
                or rec.get("subagent") is True
                or has_subagent_id
                else "primary"
            )
            raw_args = rec.get("argumentsPreview")
            if raw_args is None:
                raw_args = rec.get("arguments") or rec.get("args") or ""
            args_preview = (
                raw_args
                if isinstance(raw_args, str)
                else json.dumps(raw_args, ensure_ascii=False)
            )
            args_preview = self.redactor.redact(args_preview)[:4096]
            options = _normalize_permission_options(rec.get("options"))

            notif_params: dict[str, Any] = {
                "sessionId": sid,
                "turnId": turn_id,
                "requestId": request_id,
                "kind": kind,
                "sourceAgent": source_agent,
                "toolName": tool_name,
                "toolSummary": self.redactor.redact(tool_summary),
                "argumentsPreview": args_preview,
                "options": options,
                "timestamp": _utc_now(),
            }
            command_line = rec.get("commandLine") or rec.get("command")
            if isinstance(command_line, str) and command_line.strip():
                notif_params["commandLine"] = self.redactor.redact(command_line.strip())
            affected_paths = _normalize_str_list(rec.get("affectedPaths") or rec.get("paths"))
            if affected_paths:
                notif_params["affectedPaths"] = affected_paths

            fut: asyncio.Future[dict[str, Any]] = self.loop.create_future()
            self.pending_permissions[request_id] = (sid, fut)
            self.transport.send_notification("permission.request", notif_params)

            try:
                return await fut
            except asyncio.CancelledError:
                return {"outcome": "cancelled", "reason": "Turn cancelled"}
            finally:
                self.pending_permissions.pop(request_id, None)

        return _request_permission

    async def _enter_agent(
        self,
        sdk: Any,
        config: Any,
        permission_handler: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    ) -> tuple[Any, Any]:
        agent_cls = getattr(sdk, "Agent", None)
        if agent_cls is None:
            raise RuntimeError("SDK missing required Agent class.")
        agent_cm = _call_with_supported_kwargs(
            agent_cls,
            config,
            permission_handler=permission_handler,
            on_permission_request=permission_handler,
        )
        if hasattr(agent_cm, "set_permission_handler") and callable(agent_cm.set_permission_handler):
            agent_cm.set_permission_handler(permission_handler)

        if hasattr(agent_cm, "__aenter__") and callable(agent_cm.__aenter__):
            entered = await agent_cm.__aenter__()
            agent = entered if entered is not None else agent_cm
        else:
            agent = agent_cm

        if hasattr(agent, "set_permission_handler") and callable(agent.set_permission_handler):
            agent.set_permission_handler(permission_handler)
        return agent, agent_cm

    async def _close_session_agent(self, session: WorkerSession) -> None:
        try:
            if hasattr(session.agent_cm, "__aexit__") and callable(session.agent_cm.__aexit__):
                await session.agent_cm.__aexit__(None, None, None)
            elif hasattr(session.agent, "close") and callable(session.agent.close):
                res = session.agent.close()
                if inspect.isawaitable(res):
                    await res
        except Exception as exc:
            self.transport.log_diag(f"Error closing agent for session {session.session_id}: {exc}")

    async def handle_init(self, params: dict[str, Any]) -> dict[str, Any]:
        # Register secret env var names immediately before any operation that could fail
        secret_env_vars = _normalize_str_list(params.get("secretEnvVars"))
        profile = params.get("profile")
        if not isinstance(profile, dict):
            raise ValueError("worker/init requires a 'profile' object.")
        if isinstance(profile.get("apiKeyEnvVar"), str):
            secret_env_vars.append(profile["apiKeyEnvVar"])
        if profile.get("backend") == "gemini-api":
            secret_env_vars.append("GEMINI_API_KEY")
        self.redactor.add_env_vars(secret_env_vars)

        sandbox_raw = params.get("sandbox", True)
        unrestricted_raw = params.get("unrestrictedTurbo", False)
        if sandbox_raw is False and unrestricted_raw is not True:
            raise PermissionError(
                "Security invariant violation: AgySdkWorker refuses sandbox=False without unrestrictedTurbo=True."
            )
        effective_sandbox = not (sandbox_raw is False and unrestricted_raw is True)
        effective_unrestricted = not effective_sandbox

        cwd = str(params.get("cwd") or os.getcwd())
        additional_dirs = _normalize_str_list(params.get("additionalDirs"))
        workspaces = [cwd, *additional_dirs]
        effective_mode = str(params.get("effectiveMode") or "bridged")
        override_model = params.get("model")
        if override_model is not None:
            override_model = str(override_model)
        agent_name = params.get("agentName")
        if agent_name is not None:
            agent_name = str(agent_name)

        session_id = str(params.get("sessionId") or f"sdk-{uuid.uuid4().hex[:12]}")
        session_id_ref = [session_id]
        permission_handler = self._make_permission_handler(session_id_ref)
        safety_predicate = self._make_safety_predicate(effective_sandbox, workspaces, cwd)

        sdk = self._ensure_sdk()
        config, config_class = _build_agent_config(
            sdk,
            profile,
            cwd=cwd,
            workspaces=workspaces,
            sandbox=effective_sandbox,
            unrestricted_turbo=effective_unrestricted,
            effective_mode=effective_mode,
            override_model=override_model,
            agent_name=agent_name,
            permission_handler=permission_handler,
            safety_predicate=safety_predicate,
            redactor=self.redactor,
        )
        agent, agent_cm = await self._enter_agent(sdk, config, permission_handler)

        session = WorkerSession(
            session_id=session_id,
            agent=agent,
            agent_cm=agent_cm,
            config=config,
            config_class=config_class,
            profile=profile,
            cwd=cwd,
            workspaces=workspaces,
            sandbox=effective_sandbox,
            unrestricted_turbo=effective_unrestricted,
            effective_mode=effective_mode,
            agent_name=agent_name,
        )
        self.sessions[session_id] = session

        sdk_version = str(getattr(sdk, "__version__", "unknown"))
        supported_modes = ["bridged", "sandbox_auto", "turbo"]
        agent_modes = getattr(agent, "supported_modes", None)
        if isinstance(agent_modes, (list, tuple)) and all(isinstance(m, str) for m in agent_modes):
            if len(agent_modes) > 0:
                supported_modes = list(agent_modes)

        return {
            "sessionId": session_id,
            "sdkVersion": sdk_version,
            "backend": str(profile.get("backend") or ""),
            "configClass": config_class,
            "sandbox": effective_sandbox,
            "unrestrictedTurbo": effective_unrestricted,
            "cwd": cwd,
            "supportedModes": supported_modes,
            "supportsSteer": True,
            "supportsFork": True,
        }

    async def handle_fork(self, params: dict[str, Any]) -> dict[str, Any]:
        parent_id = str(params.get("sessionId") or "")
        parent = self.sessions.get(parent_id)
        if parent is None:
            raise ValueError(f"Cannot fork unknown session '{parent_id}'.")

        new_session_id = str(params.get("newSessionId") or f"fork-{uuid.uuid4().hex[:12]}")
        new_cwd = str(params.get("cwd") or parent.cwd)
        override_model = params.get("model")
        if override_model is not None:
            override_model = str(override_model)

        session_id_ref = [new_session_id]
        permission_handler = self._make_permission_handler(session_id_ref)
        workspaces = [new_cwd, *[d for d in parent.workspaces if d != parent.cwd]]
        safety_predicate = self._make_safety_predicate(parent.sandbox, workspaces, new_cwd)

        sdk = self._ensure_sdk()
        forked_agent = None
        forked_cm = None
        forked_config = parent.config
        config_class = parent.config_class

        if hasattr(parent.agent, "fork") and callable(parent.agent.fork):
            res = _call_with_supported_kwargs(
                parent.agent.fork,
                cwd=new_cwd,
                model=override_model,
                permission_handler=permission_handler,
                safety_predicate=safety_predicate,
            )
            if inspect.isawaitable(res):
                res = await res
            if hasattr(res, "__aenter__") and callable(res.__aenter__):
                forked_cm = res
                entered = await res.__aenter__()
                forked_agent = entered if entered is not None else res
            else:
                forked_cm = res
                forked_agent = res
            if hasattr(forked_agent, "set_permission_handler") and callable(
                forked_agent.set_permission_handler
            ):
                forked_agent.set_permission_handler(permission_handler)
        else:
            forked_config, config_class = _build_agent_config(
                sdk,
                parent.profile,
                cwd=new_cwd,
                workspaces=workspaces,
                sandbox=parent.sandbox,
                unrestricted_turbo=parent.unrestricted_turbo,
                effective_mode=parent.effective_mode,
                override_model=override_model,
                agent_name=parent.agent_name,
                permission_handler=permission_handler,
                safety_predicate=safety_predicate,
                redactor=self.redactor,
            )
            forked_agent, forked_cm = await self._enter_agent(
                sdk, forked_config, permission_handler
            )

        child_session = WorkerSession(
            session_id=new_session_id,
            agent=forked_agent,
            agent_cm=forked_cm,
            config=forked_config,
            config_class=config_class,
            profile=dict(parent.profile),
            cwd=new_cwd,
            workspaces=workspaces,
            sandbox=parent.sandbox,
            unrestricted_turbo=parent.unrestricted_turbo,
            effective_mode=parent.effective_mode,
            agent_name=parent.agent_name,
        )
        child_session.history = list(parent.history)
        self.sessions[new_session_id] = child_session

        return {
            "sessionId": new_session_id,
            "supportedModes": ["bridged", "sandbox_auto", "turbo"],
            "supportsSteer": True,
            "supportsFork": True,
        }

    async def handle_prompt(self, params: dict[str, Any], *, steer: bool) -> dict[str, Any]:
        session_id = str(params.get("sessionId") or "")
        session = self.sessions.get(session_id)
        if session is None:
            raise ValueError(f"Unknown session '{session_id}'.")

        turn_id = str(params.get("turnId") or f"turn-{uuid.uuid4().hex[:10]}")
        prompt = str(params.get("prompt") or "")

        task = self.loop.create_task(self._run_turn(session, turn_id, prompt, steer=steer))
        session.active_tasks[turn_id] = task
        return {"accepted": True, "turnId": turn_id, "steered": steer}

    async def handle_cancel(self, params: dict[str, Any]) -> dict[str, Any]:
        session_id = str(params.get("sessionId") or "")
        reason = str(params.get("reason") or "cancelled")
        session = self.sessions.get(session_id)
        if session is None:
            return {"cancelled": False}

        session.cancel_reason = self.redactor.redact(reason)
        for tid in list(session.active_tasks.keys()):
            session.cancelled_turns.add(tid)

        # Unblock any pending permission requests for this session immediately
        for req_id, (owner_sid, fut) in list(self.pending_permissions.items()):
            if owner_sid == session_id and not fut.done():
                fut.set_result({"outcome": "cancelled", "reason": session.cancel_reason})
                self.pending_permissions.pop(req_id, None)

        if hasattr(session.agent, "cancel") and callable(session.agent.cancel):
            try:
                res = _call_with_supported_kwargs(
                    session.agent.cancel, reason=session.cancel_reason
                )
                if inspect.isawaitable(res):
                    await res
            except Exception as exc:
                self.transport.log_diag(f"agent.cancel raised: {exc}")

        for task in list(session.active_tasks.values()):
            if not task.done():
                task.cancel()

        return {"cancelled": True}

    async def handle_permission_response(self, params: dict[str, Any]) -> dict[str, Any]:
        request_id = str(params.get("requestId") or "")
        entry = self.pending_permissions.pop(request_id, None)
        if entry is None:
            return {"ok": False, "reason": f"No pending permission request '{request_id}'."}
        _, fut = entry
        if not fut.done():
            fut.set_result(
                {
                    "outcome": str(params.get("outcome") or "deny"),
                    "optionId": params.get("optionId"),
                    "answerText": params.get("answerText"),
                    "reason": params.get("reason"),
                }
            )
        return {"ok": True}

    async def handle_shutdown(self, params: dict[str, Any]) -> dict[str, Any]:
        self.shutting_down = True
        reason = str(params.get("reason") or "Worker shutdown")
        for sid in list(self.sessions.keys()):
            await self.handle_cancel({"sessionId": sid, "reason": reason})
        for session in list(self.sessions.values()):
            for task in list(session.active_tasks.values()):
                if not task.done():
                    try:
                        await asyncio.wait_for(task, timeout=0.5)
                    except Exception:
                        pass
            await self._close_session_agent(session)
        self.sessions.clear()
        return {"ok": True}

    def _emit_tool_call(
        self,
        session_id: str,
        turn_id: str,
        raw: Any,
        modified_files: set[str],
    ) -> None:
        rec = _as_dict_or_attrs(
            raw,
            (
                "toolCallId",
                "tool_call_id",
                "id",
                "toolName",
                "tool_name",
                "name",
                "status",
                "summary",
                "title",
                "sourceAgent",
                "source_agent",
                "subagentId",
                "subagent_id",
                "subagent",
                "affectedPaths",
                "affected_paths",
                "args",
                "arguments",
            ),
        )
        tool_call_id = str(
            rec.get("toolCallId")
            or rec.get("tool_call_id")
            or rec.get("id")
            or f"tc-{uuid.uuid4().hex[:8]}"
        )
        tool_name = str(
            rec.get("toolName") or rec.get("tool_name") or rec.get("name") or "tool"
        )
        raw_status = str(rec.get("status") or "started").lower()
        if raw_status in ("completed", "done", "ok"):
            status = "completed"
        elif raw_status in ("failed", "error"):
            status = "failed"
        elif raw_status == "in_progress":
            status = "in_progress"
        else:
            status = "started"
        summary = rec.get("summary") or rec.get("title")
        subagent_id_raw = rec.get("subagentId") or rec.get("subagent_id")
        subagent_id = (
            self.redactor.redact(subagent_id_raw.strip())[:128]
            if isinstance(subagent_id_raw, str) and subagent_id_raw.strip()
            else None
        )
        source_raw = str(rec.get("sourceAgent") or rec.get("source_agent") or "").lower()
        is_subagent = (
            source_raw == "subagent"
            or rec.get("subagent") is True
            or subagent_id is not None
        )
        source_agent = "subagent" if is_subagent else "primary"
        affected = _normalize_str_list(rec.get("affectedPaths") or rec.get("affected_paths"))
        for p in affected:
            modified_files.add(p)

        payload: dict[str, Any] = {
            "sessionId": session_id,
            "turnId": turn_id,
            "toolCallId": tool_call_id,
            "toolName": tool_name,
            "status": status,
            "sourceAgent": source_agent,
            "timestamp": _utc_now(),
        }
        if subagent_id is not None:
            payload["subagentId"] = subagent_id
        if isinstance(summary, str) and summary.strip():
            payload["summary"] = self.redactor.redact(summary.strip())
        if affected:
            payload["affectedPaths"] = affected
        self.transport.send_notification("turn.tool_call", payload)

    def _emit_diff(
        self,
        session_id: str,
        turn_id: str,
        raw: Any,
        modified_files: set[str],
    ) -> None:
        rec = _as_dict_or_attrs(raw, ("path", "file_path", "diff", "patch"))
        file_path = str(rec.get("path") or rec.get("file_path") or "unknown")
        diff_text = str(rec.get("diff") or rec.get("patch") or "")
        if file_path != "unknown":
            modified_files.add(file_path)
        self.transport.send_notification(
            "turn.diff",
            {
                "sessionId": session_id,
                "turnId": turn_id,
                "path": file_path,
                "diff": self.redactor.redact(diff_text),
                "timestamp": _utc_now(),
            },
        )

    async def _run_turn(
        self,
        session: WorkerSession,
        turn_id: str,
        prompt: str,
        *,
        steer: bool,
    ) -> None:
        session.current_turn_id = turn_id
        session.history.append(prompt)
        accumulated_parts: list[str] = []
        modified_files: set[str] = set()

        self.transport.send_notification(
            "turn.started",
            {
                "sessionId": session.session_id,
                "turnId": turn_id,
                "timestamp": _utc_now(),
            },
        )

        try:
            agent = session.agent
            if steer and hasattr(agent, "steer") and callable(agent.steer):
                response = _call_with_supported_kwargs(
                    agent.steer,
                    prompt,
                    turn_id=turn_id,
                    session_id=session.session_id,
                )
            elif hasattr(agent, "chat") and callable(agent.chat):
                response = _call_with_supported_kwargs(
                    agent.chat,
                    prompt,
                    steer=steer,
                    turn_id=turn_id,
                    session_id=session.session_id,
                )
            elif hasattr(agent, "run") and callable(agent.run):
                response = _call_with_supported_kwargs(
                    agent.run,
                    prompt,
                    steer=steer,
                    turn_id=turn_id,
                )
            else:
                raise RuntimeError("Agent object exposes neither chat(), steer(), nor run().")

            if inspect.isawaitable(response):
                response = await response

            await self._consume_response(
                session, turn_id, response, accumulated_parts, modified_files
            )

            if turn_id in session.cancelled_turns:
                self.transport.send_notification(
                    "turn.cancelled",
                    {
                        "sessionId": session.session_id,
                        "turnId": turn_id,
                        "reason": self.redactor.redact(session.cancel_reason or "cancelled"),
                        "timestamp": _utc_now(),
                    },
                )
            else:
                self.transport.send_notification(
                    "turn.completed",
                    {
                        "sessionId": session.session_id,
                        "turnId": turn_id,
                        "text": self.redactor.redact("".join(accumulated_parts)),
                        "stopReason": "end_turn",
                        "modifiedFiles": sorted(modified_files),
                        "timestamp": _utc_now(),
                    },
                )
        except asyncio.CancelledError:
            self.transport.send_notification(
                "turn.cancelled",
                {
                    "sessionId": session.session_id,
                    "turnId": turn_id,
                    "reason": self.redactor.redact(session.cancel_reason or "cancelled"),
                    "timestamp": _utc_now(),
                },
            )
        except Exception as exc:
            safe_error = self.redactor.redact(str(exc) or exc.__class__.__name__)
            self.transport.send_notification(
                "turn.failed",
                {
                    "sessionId": session.session_id,
                    "turnId": turn_id,
                    "error": safe_error,
                    "timestamp": _utc_now(),
                },
            )
        finally:
            session.active_tasks.pop(turn_id, None)
            session.cancelled_turns.discard(turn_id)
            if session.current_turn_id == turn_id:
                session.current_turn_id = next(iter(session.active_tasks.keys()), None)

    async def _consume_response(
        self,
        session: WorkerSession,
        turn_id: str,
        response: Any,
        accumulated_parts: list[str],
        modified_files: set[str],
    ) -> None:
        if response is None:
            return

        if isinstance(response, str):
            if response:
                accumulated_parts.append(response)
                self.transport.send_notification(
                    "turn.delta",
                    {
                        "sessionId": session.session_id,
                        "turnId": turn_id,
                        "channel": "message",
                        "text": self.redactor.redact(response),
                        "timestamp": _utc_now(),
                    },
                )
            return

        # 1. Unified ordered event stream if exposed by SDK or mock
        events_stream = getattr(response, "events", None)
        if events_stream is not None and (
            hasattr(events_stream, "__aiter__") or hasattr(events_stream, "__iter__")
        ):
            if hasattr(events_stream, "__aiter__"):
                async for ev in events_stream:
                    await self._dispatch_structured_event(
                        session, turn_id, ev, accumulated_parts, modified_files
                    )
            else:
                for ev in events_stream:
                    await self._dispatch_structured_event(
                        session, turn_id, ev, accumulated_parts, modified_files
                    )
            return

        # 2. Standard google-antigravity Response channels: thoughts, tool_calls, diffs, token iterator
        tasks: list[asyncio.Task[None]] = []

        thoughts = getattr(response, "thoughts", None)
        if thoughts is not None and hasattr(thoughts, "__aiter__"):
            async def _drain_thoughts() -> None:
                async for chunk in thoughts:
                    text = str(chunk)
                    if text:
                        self.transport.send_notification(
                            "turn.delta",
                            {
                                "sessionId": session.session_id,
                                "turnId": turn_id,
                                "channel": "thought",
                                "text": self.redactor.redact(text),
                                "timestamp": _utc_now(),
                            },
                        )

            tasks.append(self.loop.create_task(_drain_thoughts()))

        tool_calls = getattr(response, "tool_calls", None)
        if tool_calls is not None and hasattr(tool_calls, "__aiter__"):
            async def _drain_tool_calls() -> None:
                async for call in tool_calls:
                    self._emit_tool_call(session.session_id, turn_id, call, modified_files)

            tasks.append(self.loop.create_task(_drain_tool_calls()))

        diffs = getattr(response, "diffs", None)
        if diffs is not None and hasattr(diffs, "__aiter__"):
            async def _drain_diffs() -> None:
                async for diff_item in diffs:
                    self._emit_diff(session.session_id, turn_id, diff_item, modified_files)

            tasks.append(self.loop.create_task(_drain_diffs()))

        async def _drain_messages() -> None:
            if hasattr(response, "__aiter__"):
                async for token in response:
                    text = str(token)
                    if text:
                        accumulated_parts.append(text)
                        self.transport.send_notification(
                            "turn.delta",
                            {
                                "sessionId": session.session_id,
                                "turnId": turn_id,
                                "channel": "message",
                                "text": self.redactor.redact(text),
                                "timestamp": _utc_now(),
                            },
                        )
            elif hasattr(response, "text") and callable(response.text):
                text_val = response.text()
                if inspect.isawaitable(text_val):
                    text_val = await text_val
                text = str(text_val or "")
                if text:
                    accumulated_parts.append(text)
                    self.transport.send_notification(
                        "turn.delta",
                        {
                            "sessionId": session.session_id,
                            "turnId": turn_id,
                            "channel": "message",
                            "text": self.redactor.redact(text),
                            "timestamp": _utc_now(),
                        },
                    )

        tasks.append(self.loop.create_task(_drain_messages()))

        try:
            await asyncio.gather(*tasks)
        except BaseException:
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise

    async def _dispatch_structured_event(
        self,
        session: WorkerSession,
        turn_id: str,
        ev: Any,
        accumulated_parts: list[str],
        modified_files: set[str],
    ) -> None:
        rec = _as_dict_or_attrs(ev, ("type", "channel", "text", "path", "diff"))
        ev_type = str(rec.get("type") or "")
        if ev_type in ("thought", "turn.thought"):
            text = str(rec.get("text") or "")
            if text:
                self.transport.send_notification(
                    "turn.delta",
                    {
                        "sessionId": session.session_id,
                        "turnId": turn_id,
                        "channel": "thought",
                        "text": self.redactor.redact(text),
                        "timestamp": _utc_now(),
                    },
                )
        elif ev_type in ("message", "delta", "turn.delta"):
            text = str(rec.get("text") or "")
            channel = "thought" if rec.get("channel") == "thought" else "message"
            if text:
                if channel == "message":
                    accumulated_parts.append(text)
                self.transport.send_notification(
                    "turn.delta",
                    {
                        "sessionId": session.session_id,
                        "turnId": turn_id,
                        "channel": channel,
                        "text": self.redactor.redact(text),
                        "timestamp": _utc_now(),
                    },
                )
        elif ev_type in ("tool_call", "turn.tool_call"):
            self._emit_tool_call(session.session_id, turn_id, ev, modified_files)
        elif ev_type in ("diff", "turn.diff"):
            self._emit_diff(session.session_id, turn_id, ev, modified_files)
        elif ev_type in ("permission_request", "permission.request"):
            perm_payload = dict(ev) if isinstance(ev, dict) else _as_dict_or_attrs(
                ev,
                (
                    "requestId",
                    "kind",
                    "sourceAgent",
                    "toolName",
                    "toolSummary",
                    "argumentsPreview",
                    "commandLine",
                    "affectedPaths",
                    "options",
                ),
            )
            perm_payload.setdefault("turnId", turn_id)
            handler = self._make_permission_handler([session.session_id])
            decision = await handler(perm_payload)
            on_decision = rec.get("on_decision") if isinstance(ev, dict) else getattr(ev, "on_decision", None)
            if callable(on_decision):
                res = on_decision(decision)
                if inspect.isawaitable(res):
                    await res

    async def dispatch_message(self, raw_line: str) -> None:
        try:
            msg = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            self.transport.log_diag(f"Ignoring malformed JSON line: {exc}")
            return

        if not isinstance(msg, dict):
            return

        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if not isinstance(method, str):
            return

        try:
            if method == "worker/init":
                result = await self.handle_init(params)
            elif method == "worker/prompt":
                result = await self.handle_prompt(params, steer=False)
            elif method == "worker/steer":
                result = await self.handle_prompt(params, steer=True)
            elif method == "worker/cancel":
                result = await self.handle_cancel(params)
            elif method == "worker/fork":
                result = await self.handle_fork(params)
            elif method == "worker/permission_response":
                result = await self.handle_permission_response(params)
            elif method == "worker/shutdown":
                result = await self.handle_shutdown(params)
            else:
                if req_id is not None:
                    self.transport.send_error(req_id, -32601, f"Unknown worker method: {method}")
                return

            if req_id is not None:
                self.transport.send_result(req_id, result)
        except Exception as exc:
            if req_id is not None:
                self.transport.send_error(req_id, -32000, str(exc) or exc.__class__.__name__)
            else:
                self.transport.log_diag(f"Error handling notification {method}: {exc}")

    async def run(self) -> int:
        inbox: asyncio.Queue[str | None] = asyncio.Queue()

        def _stdin_reader() -> None:
            try:
                for raw in sys.stdin:
                    line = raw.strip()
                    if line:
                        self.loop.call_soon_threadsafe(inbox.put_nowait, line)
            except Exception as exc:
                self.transport.log_diag(f"stdin reader stopped: {exc}")
            finally:
                try:
                    self.loop.call_soon_threadsafe(inbox.put_nowait, None)
                except RuntimeError:
                    pass

        reader_thread = threading.Thread(target=_stdin_reader, name="stdin-reader", daemon=True)
        reader_thread.start()

        while True:
            item = await inbox.get()
            if item is None:
                if not self.shutting_down:
                    await self.handle_shutdown({"reason": "stdin EOF"})
                break
            await self.dispatch_message(item)
            if self.shutting_down:
                break
        return 0


def main() -> int:
    _configure_stdio()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    server = AgySdkWorkerServer(loop)
    try:
        return loop.run_until_complete(server.run())
    except KeyboardInterrupt:
        return 0
    finally:
        try:
            loop.close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
