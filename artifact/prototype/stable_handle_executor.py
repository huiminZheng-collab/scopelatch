"""Minimal cooperating executor that uses an already-open file descriptor.

The executor deliberately supports only whole-file ``read`` and ``write`` on
an existing regular file.  Preparation parses the pinned OpenClaw hook call and
binds the pathname without holding a file open across human approval.  After
issue but before durable reservation, acquisition opens without create or
truncate flags and checks the descriptor against the approved filesystem
identity.  The effect callback then uses only descriptor-based operations and
never resolves the pathname again.

This closes pathname rebinding for this narrow cooperating boundary.  It does
not verify CPython, the operating system, OpenClaw dispatch, storage hardware,
or programs that bypass this executor.  Creation, edits, directories, special
files, multiple path operands, and payloads above the configured bound fail
closed.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import os
from pathlib import Path
import stat
import threading
from typing import Any, Literal

from .openclaw_adapter import (
    BoundOpenClawCall,
    PathObjectBinder,
    PathObjectBinding,
    prepare_bound_call,
)
from .persistent_adapter import (
    CrashPoint,
    InjectedCrash,
    PersistentDecision,
    SQLiteApprovalAdapter,
)


DEFAULT_MAX_FILE_BYTES = 1_048_576
_READ_CHUNK_BYTES = 65_536


class StableHandleError(ValueError):
    """The requested call cannot enter the cooperating handle boundary."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class HandleIdentity:
    device: int
    inode: int
    object_type: int
    ctime_ns: int
    birthtime_ns: int | None

    @classmethod
    def from_status(cls, status: os.stat_result) -> HandleIdentity:
        return cls(
            device=status.st_dev,
            inode=status.st_ino,
            object_type=stat.S_IFMT(status.st_mode),
            ctime_ns=status.st_ctime_ns,
            birthtime_ns=getattr(status, "st_birthtime_ns", None),
        )

    @classmethod
    def from_binding(cls, binding: PathObjectBinding) -> HandleIdentity:
        if not binding.existed:
            raise StableHandleError("existing-target-required")
        fields = (
            binding.target_device,
            binding.target_inode,
            binding.target_type,
            binding.target_ctime_ns,
        )
        if any(item is None for item in fields):
            raise StableHandleError("incomplete-target-identity")
        return cls(
            device=int(binding.target_device),
            inode=int(binding.target_inode),
            object_type=int(binding.target_type),
            ctime_ns=int(binding.target_ctime_ns),
            birthtime_ns=binding.target_birthtime_ns,
        )

    def same_live_object(self, other: HandleIdentity) -> bool:
        return (
            self.device == other.device
            and self.inode == other.inode
            and self.object_type == other.object_type
        )

    def same_approved_generation(self, other: HandleIdentity) -> bool:
        if not self.same_live_object(other):
            return False
        if self.birthtime_ns is not None or other.birthtime_ns is not None:
            return (
                self.birthtime_ns is not None
                and self.birthtime_ns == other.birthtime_ns
            )
        return self.ctime_ns == other.ctime_ns


@dataclass
class PreparedHandleCall:
    """A sealed approval request that can acquire one stable descriptor."""

    bound_call: BoundOpenClawCall
    operation: Literal["read", "write"]
    identity: HandleIdentity
    max_file_bytes: int
    _descriptor: int = field(default=-1, init=False, repr=False)
    _payload: bytes | None = field(default=None, repr=False)
    _issued_token: str | None = field(default=None, init=False, repr=False)
    _acquired: bool = field(default=False, init=False, repr=False)
    _closed: bool = field(default=False, init=False, repr=False)
    _lock: threading.RLock = field(
        default_factory=threading.RLock,
        init=False,
        repr=False,
    )

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    @property
    def acquired(self) -> bool:
        with self._lock:
            return self._acquired and not self._closed

    @property
    def relative_path(self) -> str:
        return self.bound_call.path_bindings[0].relative_path

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            descriptor = self._descriptor
            self._closed = True
            self._descriptor = -1
            self._acquired = False
            if descriptor >= 0:
                os.close(descriptor)

    def __enter__(self) -> PreparedHandleCall:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


@dataclass(frozen=True)
class HandleDispatchResult:
    decision: PersistentDecision
    output: bytes | None = None
    bytes_written: int = 0

    @property
    def allowed(self) -> bool:
        return self.decision.allowed

    @property
    def reason(self) -> str:
        return self.decision.reason


@dataclass
class StableHandleExecutor:
    """Authorize and perform a narrow file operation through one descriptor."""

    store: SQLiteApprovalAdapter
    binder: PathObjectBinder
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES

    def __post_init__(self) -> None:
        if (
            not isinstance(self.max_file_bytes, int)
            or isinstance(self.max_file_bytes, bool)
            or self.max_file_bytes <= 0
        ):
            raise ValueError("max_file_bytes must be a positive integer")

    def prepare(
        self,
        event: Mapping[str, Any],
        context: Mapping[str, Any],
    ) -> PreparedHandleCall:
        bound = prepare_bound_call(self.binder, event, context)
        if len(bound.path_bindings) != 1:
            raise StableHandleError("exactly-one-path-required")
        binding = bound.path_bindings[0]
        approved_identity = HandleIdentity.from_binding(binding)
        if approved_identity.object_type != stat.S_IFREG:
            raise StableHandleError("regular-file-required")

        params = bound.hook.params
        payload: bytes | None = None
        if bound.hook.tool_name == "read":
            if set(params) != {binding.parameter}:
                raise StableHandleError("read-parameters-must-be-path-only")
            operation: Literal["read", "write"] = "read"
        elif bound.hook.tool_name == "write":
            if set(params) != {binding.parameter, "content"}:
                raise StableHandleError("write-parameters-must-be-path-content")
            content = params["content"]
            if not isinstance(content, str):
                raise StableHandleError("write-content-must-be-string")
            payload = content.encode("utf-8")
            if len(payload) > self.max_file_bytes:
                raise StableHandleError("write-content-too-large")
            operation = "write"
        else:
            raise StableHandleError("unsupported-handle-tool")

        return PreparedHandleCall(
            bound_call=bound,
            operation=operation,
            identity=approved_identity,
            max_file_bytes=self.max_file_bytes,
            _payload=payload,
        )

    def issue(self, call: PreparedHandleCall) -> str:
        with call._lock:
            if call._closed:
                raise StableHandleError("handle-closed")
            if call._issued_token is not None:
                raise StableHandleError("handle-call-already-issued")
            token = self.store.issue(
                call.bound_call.envelope.to_request(),
                max_uses=1,
            )
            call._issued_token = token
            return token

    def acquire(self, token: str, call: PreparedHandleCall) -> None:
        """Open and verify the approved object after issue, before reservation."""

        with call._lock:
            if call._closed:
                raise StableHandleError("handle-closed")
            if call._issued_token is None:
                raise StableHandleError("handle-call-not-issued")
            if token != call._issued_token:
                raise StableHandleError("handle-token-mismatch")
            if call._acquired:
                raise StableHandleError("handle-already-acquired")

            access_flags = os.O_RDONLY if call.operation == "read" else os.O_WRONLY
            descriptor_flags = access_flags
            for name in (
                "O_BINARY",
                "O_CLOEXEC",
                "O_NOINHERIT",
                "O_NOFOLLOW",
            ):
                descriptor_flags |= getattr(os, name, 0)
            target = self.binder.workspace_root / Path(call.relative_path)
            descriptor = -1
            try:
                descriptor = os.open(target, descriptor_flags)
                opened_status = os.fstat(descriptor)
                opened_identity = HandleIdentity.from_status(opened_status)
                # Windows path/fd ctime observations can differ; its stable
                # birth time supplies the generation check.  Platforms without
                # birth time use strict ctime to detect inode reuse or change.
                if not call.identity.same_approved_generation(opened_identity):
                    raise StableHandleError("opened-object-mismatch")
                if opened_status.st_size > call.max_file_bytes:
                    raise StableHandleError("existing-file-too-large")
                call._descriptor = descriptor
                call._acquired = True
            except Exception:
                if descriptor >= 0:
                    os.close(descriptor)
                raise

    def dispatch(
        self,
        token: str,
        call: PreparedHandleCall,
        *,
        crash_at: CrashPoint | None = None,
    ) -> HandleDispatchResult:
        with call._lock:
            local_denial = self._validate_live_call(token, call)
            if local_denial is not None:
                return HandleDispatchResult(local_denial)

            output: bytes | None = None
            bytes_written = 0

            def effect(_: str) -> None:
                nonlocal output, bytes_written
                if call.operation == "read":
                    output = self._read_all(call)
                else:
                    bytes_written = self._write_all(call)

            try:
                decision = self.store.invoke(
                    token,
                    call.bound_call.envelope.to_request(),
                    effect,
                    crash_at=crash_at,
                )
            except InjectedCrash:
                # Real process exit releases every descriptor.  The
                # deterministic crash exception closes this one explicitly.
                call.close()
                raise
            return HandleDispatchResult(
                decision=decision,
                output=output if decision.allowed else None,
                bytes_written=bytes_written if decision.allowed else 0,
            )

    @staticmethod
    def _validate_live_call(
        token: str,
        call: PreparedHandleCall,
    ) -> PersistentDecision | None:
        if call._closed:
            return PersistentDecision(False, "stable-handle:closed")
        if call._issued_token is None:
            return PersistentDecision(False, "stable-handle:not-issued")
        if token != call._issued_token:
            return PersistentDecision(False, "stable-handle:token-mismatch")
        if not call._acquired:
            return PersistentDecision(False, "stable-handle:not-acquired")
        try:
            current = HandleIdentity.from_status(os.fstat(call._descriptor))
        except OSError:
            return PersistentDecision(False, "stable-handle:invalid")
        if not call.identity.same_live_object(current):
            return PersistentDecision(False, "stable-handle:identity-mismatch")
        return None

    @staticmethod
    def _read_all(call: PreparedHandleCall) -> bytes:
        os.lseek(call._descriptor, 0, os.SEEK_SET)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(call._descriptor, _READ_CHUNK_BYTES)
            if not chunk:
                return b"".join(chunks)
            total += len(chunk)
            if total > call.max_file_bytes:
                raise StableHandleError("read-grew-beyond-limit")
            chunks.append(chunk)

    @staticmethod
    def _write_all(call: PreparedHandleCall) -> int:
        payload = call._payload
        if payload is None:
            raise AssertionError("write call has no sealed payload")
        os.lseek(call._descriptor, 0, os.SEEK_SET)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            count = os.write(call._descriptor, view[written:])
            if count <= 0:
                raise OSError("descriptor write made no progress")
            written += count
        os.ftruncate(call._descriptor, written)
        os.fsync(call._descriptor)
        return written
