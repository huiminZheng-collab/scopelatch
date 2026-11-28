"""Pinned OpenClaw hook adapter with pre-dispatch path-object binding.

The adapter targets OpenClaw's ``before_tool_call`` contract at the source
snapshot identified by :data:`PINNED_OPENCLAW_COMMIT`.  It converts the hook's
event and context arguments into VeriGate's existing trace-only envelope while
binding host-authoritative scope fields and selected filesystem parameters.

This module deliberately does not execute a tool.  Revalidating a pathname
immediately before a trace-only dispatch detects substitutions that happen
before that check, but it cannot close the later check/use race of an arbitrary
pathname-based executor.  A real connector must pass a stable OS handle or use
an equivalent cooperating filesystem primitive.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
from typing import Any

from .persistent_adapter import CrashPoint, PersistentDecision
from .trace_adapter import ToolCallEnvelope, TraceOnlyGateway


PINNED_OPENCLAW_VERSION = "2026.8.1"
PINNED_OPENCLAW_COMMIT = "176716da74594b1cb44650a4db5f9d20b26ff683"
PINNED_HOOK_CONTRACT = "before_tool_call"
MAX_HOOK_JSON_BYTES = 1_048_576

_EVENT_REQUIRED = frozenset({"toolName", "params"})
_EVENT_OPTIONAL = frozenset(
    {
        "toolKind",
        "toolInputKind",
        "derivedPaths",
        "runId",
        "toolCallId",
    }
)
_CONTEXT_REQUIRED = frozenset({"agentId", "sessionKey", "runId"})
_CONTEXT_OPTIONAL = frozenset(
    {
        "sessionId",
        "toolKind",
        "toolInputKind",
        "trace",
        "abortSignal",
        "requester",
    }
)
_REQUESTER_OPTIONAL = frozenset(
    {"channel", "accountId", "senderId", "senderIsOwner", "roleIds"}
)


class HookContractError(ValueError):
    """The supplied hook arguments do not satisfy the pinned contract."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class PathBindingError(ValueError):
    """A filesystem parameter cannot be bound conservatively."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _strict_fields(
    value: Mapping[str, Any],
    *,
    required: frozenset[str],
    optional: frozenset[str],
    label: str,
) -> None:
    fields = set(value)
    missing = required - fields
    extra = fields - required - optional
    if missing:
        raise HookContractError(
            f"{label}-missing-fields:{','.join(sorted(missing))}"
        )
    if extra:
        raise HookContractError(
            f"{label}-unexpected-fields:{','.join(sorted(extra))}"
        )


def _required_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise HookContractError(f"{label}-must-be-nonempty-string")
    return value


def _optional_string(value: Any, label: str) -> str | None:
    if value is None:
        return None
    return _required_string(value, label)


def _canonical_json(value: Any, label: str) -> str:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as error:
        raise HookContractError(f"{label}-must-be-finite-json") from error
    if len(encoded.encode("utf-8")) > MAX_HOOK_JSON_BYTES:
        raise HookContractError(f"{label}-too-large")
    return encoded


@dataclass(frozen=True)
class OpenClawHookCall:
    """Immutable security-relevant projection of one OpenClaw hook call."""

    tool_name: str
    params_json: str
    agent_id: str
    session_key: str
    run_id: str
    session_id: str | None
    tool_kind: str | None
    tool_input_kind: str | None
    derived_paths: tuple[str, ...]
    tool_call_id: str | None
    requester_json: str | None

    @property
    def params(self) -> dict[str, Any]:
        decoded = json.loads(self.params_json)
        if not isinstance(decoded, dict):
            raise HookContractError("stored params must decode to an object")
        return decoded

    @property
    def requester(self) -> dict[str, Any] | None:
        if self.requester_json is None:
            return None
        decoded = json.loads(self.requester_json)
        if not isinstance(decoded, dict):
            raise HookContractError("stored requester must decode to an object")
        return decoded

    @classmethod
    def from_hook(
        cls,
        event: Mapping[str, Any],
        context: Mapping[str, Any],
    ) -> OpenClawHookCall:
        if not isinstance(event, Mapping):
            raise HookContractError("event-must-be-object")
        if not isinstance(context, Mapping):
            raise HookContractError("context-must-be-object")
        _strict_fields(
            event,
            required=_EVENT_REQUIRED,
            optional=_EVENT_OPTIONAL,
            label="event",
        )
        _strict_fields(
            context,
            required=_CONTEXT_REQUIRED,
            optional=_CONTEXT_OPTIONAL,
            label="context",
        )

        params = event["params"]
        if not isinstance(params, Mapping):
            raise HookContractError("event-params-must-be-object")
        params_json = _canonical_json(dict(params), "event-params")

        event_run_id = _optional_string(event.get("runId"), "event-runId")
        context_run_id = _required_string(context["runId"], "context-runId")
        if event_run_id is not None and event_run_id != context_run_id:
            raise HookContractError("run-id-mismatch")

        event_tool_kind = _optional_string(
            event.get("toolKind"),
            "event-toolKind",
        )
        context_tool_kind = _optional_string(
            context.get("toolKind"),
            "context-toolKind",
        )
        if (
            event_tool_kind is not None
            and context_tool_kind is not None
            and event_tool_kind != context_tool_kind
        ):
            raise HookContractError("tool-kind-mismatch")

        event_input_kind = _optional_string(
            event.get("toolInputKind"),
            "event-toolInputKind",
        )
        context_input_kind = _optional_string(
            context.get("toolInputKind"),
            "context-toolInputKind",
        )
        if (
            event_input_kind is not None
            and context_input_kind is not None
            and event_input_kind != context_input_kind
        ):
            raise HookContractError("tool-input-kind-mismatch")

        raw_paths = event.get("derivedPaths", [])
        if not isinstance(raw_paths, list):
            raise HookContractError("event-derivedPaths-must-be-array")
        derived_paths = tuple(
            _required_string(item, "event-derivedPath") for item in raw_paths
        )

        requester_json: str | None = None
        requester = context.get("requester")
        if requester is not None:
            if not isinstance(requester, Mapping):
                raise HookContractError("context-requester-must-be-object")
            _strict_fields(
                requester,
                required=frozenset(),
                optional=_REQUESTER_OPTIONAL,
                label="requester",
            )
            normalized_requester = dict(requester)
            for name in ("channel", "accountId", "senderId"):
                if name in normalized_requester:
                    normalized_requester[name] = _required_string(
                        normalized_requester[name],
                        f"requester-{name}",
                    )
            if "senderIsOwner" in normalized_requester and not isinstance(
                normalized_requester["senderIsOwner"],
                bool,
            ):
                raise HookContractError("requester-senderIsOwner-must-be-bool")
            if "roleIds" in normalized_requester:
                role_ids = normalized_requester["roleIds"]
                if not isinstance(role_ids, list):
                    raise HookContractError("requester-roleIds-must-be-array")
                normalized_requester["roleIds"] = sorted(
                    {
                        _required_string(item, "requester-roleId")
                        for item in role_ids
                    }
                )
            requester_json = _canonical_json(
                normalized_requester,
                "context-requester",
            )

        return cls(
            tool_name=_required_string(event["toolName"], "event-toolName"),
            params_json=params_json,
            agent_id=_required_string(context["agentId"], "context-agentId"),
            session_key=_required_string(
                context["sessionKey"],
                "context-sessionKey",
            ),
            run_id=context_run_id,
            session_id=_optional_string(
                context.get("sessionId"),
                "context-sessionId",
            ),
            tool_kind=event_tool_kind or context_tool_kind,
            tool_input_kind=event_input_kind or context_input_kind,
            derived_paths=derived_paths,
            tool_call_id=_optional_string(
                event.get("toolCallId"),
                "event-toolCallId",
            ),
            requester_json=requester_json,
        )


@dataclass(frozen=True)
class PathObjectBinding:
    parameter: str
    relative_path: str
    existed: bool
    root_device: int
    root_inode: int
    parent_device: int
    parent_inode: int
    target_device: int | None = None
    target_inode: int | None = None
    target_type: int | None = None
    target_ctime_ns: int | None = None
    target_birthtime_ns: int | None = None

    def to_mapping(self) -> dict[str, Any]:
        return {
            "parameter": self.parameter,
            "relativePath": self.relative_path,
            "existed": self.existed,
            "root": [self.root_device, self.root_inode],
            "parent": [self.parent_device, self.parent_inode],
            "target": (
                None
                if not self.existed
                else [
                    self.target_device,
                    self.target_inode,
                    self.target_type,
                    self.target_ctime_ns,
                    self.target_birthtime_ns,
                ]
            ),
        }


def _is_link_or_reparse(path: Path, status: os.stat_result) -> bool:
    if stat.S_ISLNK(status.st_mode) or path.is_symlink():
        return True
    attributes = getattr(status, "st_file_attributes", 0)
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if reparse and attributes & reparse:
        return True
    is_junction = getattr(os.path, "isjunction", None)
    return bool(is_junction is not None and is_junction(path))


@dataclass
class PathObjectBinder:
    """Bind selected top-level path parameters to filesystem identities."""

    workspace_root: Path
    path_parameters: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: {
            "read": ("path",),
            "write": ("path",),
            "edit": ("path",),
        }
    )
    unbound_tools: frozenset[str] = frozenset()
    _root_device: int = field(init=False, repr=False)
    _root_inode: int = field(init=False, repr=False)

    def __post_init__(self) -> None:
        root = Path(self.workspace_root).resolve(strict=True)
        root_status = os.lstat(root)
        if not stat.S_ISDIR(root_status.st_mode):
            raise ValueError("workspace root must be a directory")
        if _is_link_or_reparse(root, root_status):
            raise ValueError("resolved workspace root cannot be a link")
        normalized: dict[str, tuple[str, ...]] = {}
        for tool_name, parameters in self.path_parameters.items():
            if not isinstance(tool_name, str) or not tool_name:
                raise ValueError("path tool names must be non-empty strings")
            if not parameters or len(set(parameters)) != len(parameters):
                raise ValueError("path parameter lists must be nonempty and unique")
            if any(not isinstance(item, str) or not item for item in parameters):
                raise ValueError("path parameter names must be non-empty strings")
            normalized[tool_name] = tuple(parameters)
        if any(
            not isinstance(tool_name, str) or not tool_name
            for tool_name in self.unbound_tools
        ):
            raise ValueError("unbound tool names must be non-empty strings")
        if set(normalized) & set(self.unbound_tools):
            raise ValueError("a tool cannot be both path-bound and unbound")
        self.workspace_root = root
        self.path_parameters = normalized
        self.unbound_tools = frozenset(self.unbound_tools)
        self._root_device = root_status.st_dev
        self._root_inode = root_status.st_ino

    def bind(self, call: OpenClawHookCall) -> tuple[PathObjectBinding, ...]:
        parameters = self.path_parameters.get(call.tool_name)
        if parameters is None:
            if call.derived_paths:
                raise PathBindingError("derived-paths-are-not-authoritative")
            if call.tool_name in self.unbound_tools:
                return ()
            raise PathBindingError("tool-path-policy-missing")
        params = call.params
        bindings: list[PathObjectBinding] = []
        for parameter in parameters:
            if parameter not in params:
                raise PathBindingError(f"path-parameter-missing:{parameter}")
            value = params[parameter]
            if not isinstance(value, str) or not value or "\x00" in value:
                raise PathBindingError(f"path-parameter-invalid:{parameter}")
            bindings.append(self._bind_one(parameter, value))
        return tuple(bindings)

    def _bind_one(self, parameter: str, value: str) -> PathObjectBinding:
        root_status = os.lstat(self.workspace_root)
        if _is_link_or_reparse(self.workspace_root, root_status):
            raise PathBindingError("workspace-root-became-link")
        if (
            root_status.st_dev != self._root_device
            or root_status.st_ino != self._root_inode
        ):
            raise PathBindingError("workspace-root-replaced")

        supplied = Path(value)
        candidate_text = os.path.abspath(
            str(supplied if supplied.is_absolute() else self.workspace_root / supplied)
        )
        root_text = os.path.abspath(str(self.workspace_root))
        try:
            common = os.path.commonpath(
                [os.path.normcase(root_text), os.path.normcase(candidate_text)]
            )
        except ValueError as error:
            raise PathBindingError("path-outside-workspace") from error
        if common != os.path.normcase(root_text):
            raise PathBindingError("path-outside-workspace")

        relative_text = os.path.relpath(candidate_text, root_text)
        parts = Path(relative_text).parts
        if not parts or parts == (".",) or any(part == ".." for part in parts):
            raise PathBindingError("path-must-name-workspace-child")

        current = self.workspace_root
        for index, part in enumerate(parts):
            current = current / part
            exists = os.path.lexists(current)
            if not exists:
                if index != len(parts) - 1:
                    raise PathBindingError("path-parent-missing")
                break
            current_status = os.lstat(current)
            if _is_link_or_reparse(current, current_status):
                raise PathBindingError("path-link-component")
            if index != len(parts) - 1 and not stat.S_ISDIR(
                current_status.st_mode
            ):
                raise PathBindingError("path-parent-not-directory")

        parent = current.parent
        parent_status = os.lstat(parent)
        if not stat.S_ISDIR(parent_status.st_mode):
            raise PathBindingError("path-parent-not-directory")
        existed = os.path.lexists(current)
        relative_path = PurePosixPath(*parts).as_posix()
        if not existed:
            return PathObjectBinding(
                parameter=parameter,
                relative_path=relative_path,
                existed=False,
                root_device=self._root_device,
                root_inode=self._root_inode,
                parent_device=parent_status.st_dev,
                parent_inode=parent_status.st_ino,
            )

        target_status = os.lstat(current)
        return PathObjectBinding(
            parameter=parameter,
            relative_path=relative_path,
            existed=True,
            root_device=self._root_device,
            root_inode=self._root_inode,
            parent_device=parent_status.st_dev,
            parent_inode=parent_status.st_ino,
            target_device=target_status.st_dev,
            target_inode=target_status.st_ino,
            target_type=stat.S_IFMT(target_status.st_mode),
            target_ctime_ns=target_status.st_ctime_ns,
            target_birthtime_ns=getattr(
                target_status,
                "st_birthtime_ns",
                None,
            ),
        )


@dataclass(frozen=True)
class BoundOpenClawCall:
    hook: OpenClawHookCall
    path_bindings: tuple[PathObjectBinding, ...]
    envelope: ToolCallEnvelope


def prepare_bound_call(
    binder: PathObjectBinder,
    event: Mapping[str, Any],
    context: Mapping[str, Any],
) -> BoundOpenClawCall:
    """Project one pinned hook call and bind its configured path objects."""

    hook = OpenClawHookCall.from_hook(event, context)
    bindings = binder.bind(hook)
    principal_payload = _canonical_json(
        {"agentId": hook.agent_id, "runId": hook.run_id},
        "principal",
    ).encode("utf-8")
    task_id = f"openclaw:{hashlib.sha256(principal_payload).hexdigest()}"
    metadata = {
        "contract": PINNED_HOOK_CONTRACT,
        "openclawVersion": PINNED_OPENCLAW_VERSION,
        "sourceCommit": PINNED_OPENCLAW_COMMIT,
        "agentId": hook.agent_id,
        "runId": hook.run_id,
        "sessionId": hook.session_id,
        "toolKind": hook.tool_kind,
        "toolInputKind": hook.tool_input_kind,
        "toolCallId": hook.tool_call_id,
        "requester": hook.requester,
    }
    envelope = ToolCallEnvelope(
        task_id=task_id,
        session_id=hook.session_key,
        tool=hook.tool_name,
        arguments={
            "params": hook.params,
            "_verigateOpenClaw": metadata,
            "_verigatePathBindings": [
                binding.to_mapping() for binding in bindings
            ],
        },
    )
    return BoundOpenClawCall(hook, bindings, envelope)


@dataclass
class OpenClawTraceGateway:
    """Adapt pinned OpenClaw hook calls into the existing trace-only gateway."""

    gateway: TraceOnlyGateway
    binder: PathObjectBinder

    def prepare(
        self,
        event: Mapping[str, Any],
        context: Mapping[str, Any],
    ) -> BoundOpenClawCall:
        return prepare_bound_call(self.binder, event, context)

    def issue(self, call: BoundOpenClawCall, *, max_uses: int = 1) -> str:
        return self.gateway.issue(call.envelope, max_uses=max_uses)

    def dispatch(
        self,
        token: str,
        event: Mapping[str, Any],
        context: Mapping[str, Any],
        *,
        crash_at: CrashPoint | None = None,
    ) -> PersistentDecision:
        try:
            current = self.prepare(event, context)
        except HookContractError as error:
            return PersistentDecision(False, f"hook-contract:{error.reason}")
        except PathBindingError as error:
            return PersistentDecision(False, f"path-binding:{error.reason}")
        return self.gateway.dispatch(
            token,
            current.envelope,
            crash_at=crash_at,
        )


def parse_pinned_fixture(value: Mapping[str, Any]) -> OpenClawHookCall:
    """Validate a serialized two-argument hook fixture and return its call."""

    required = {
        "contract",
        "openclawVersion",
        "sourceCommit",
        "event",
        "context",
    }
    if set(value) != required:
        raise HookContractError("fixture-unexpected-fields")
    if value["contract"] != PINNED_HOOK_CONTRACT:
        raise HookContractError("fixture-contract-mismatch")
    if value["openclawVersion"] != PINNED_OPENCLAW_VERSION:
        raise HookContractError("fixture-version-mismatch")
    if value["sourceCommit"] != PINNED_OPENCLAW_COMMIT:
        raise HookContractError("fixture-commit-mismatch")
    event = value["event"]
    context = value["context"]
    if not isinstance(event, Mapping) or not isinstance(context, Mapping):
        raise HookContractError("fixture-hook-arguments-must-be-objects")
    return OpenClawHookCall.from_hook(event, context)
