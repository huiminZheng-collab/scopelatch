"""Bridge the strict approval model to a pinned published OpenClaw package.

The Node bridge imports OpenClaw's compiled embedded approval broker and its
deferred approval function.  This module validates the package again, sends a
strict JSON batch to that bridge, and parses the actual runtime outcomes.

No tool is dispatched by the Node process.  A caller may mint a local strict
receipt only when the published broker reports an explicit ``allow-once``.
Timeout, cancellation, denial, ``allow-always``, malformed output, version
drift, and artifact hash drift all fail closed.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import shutil
import subprocess
from typing import Any, Iterable, Mapping

from .approval_composition import (
    ApprovalRequest,
    ApprovalResolution,
    BoundApprovalReceipt,
    TimeoutBehavior,
    issue_strict_receipt,
)


PUBLISHED_OPENCLAW_VERSION = "2026.7.1-2"
PUBLISHED_APPROVAL_MODULE = "dist/agent-tools.before-tool-call-C95DXQXZ.js"
PUBLISHED_APPROVAL_MODULE_SHA256 = (
    "02e0b2199ad0ccdea06f7a7516642ca9b6265e8d05a2859816cd3497adb2c7c1"
)
PUBLISHED_HOOK_MODULE = "dist/hook-runner-global-BmIrGlLG.js"
PUBLISHED_HOOK_MODULE_SHA256 = (
    "c066170e97a2355603f0bdd3079a687bf835632856a741fa9a92683d7d4b2750"
)
BRIDGE_SCHEMA_VERSION = 1
MAX_BRIDGE_JSON_BYTES = 1_048_576


class PublishedOpenClawError(RuntimeError):
    """The pinned package or bridge result did not satisfy its contract."""


def _canonical_json(value: Any) -> str:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as error:
        raise PublishedOpenClawError("bridge-input-must-be-finite-json") from error


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1_048_576):
            digest.update(chunk)
    return digest.hexdigest()


def _exact_fields(
    value: Mapping[str, Any],
    expected: frozenset[str],
    label: str,
) -> None:
    fields = set(value)
    if fields != set(expected):
        missing = sorted(set(expected) - fields)
        extra = sorted(fields - set(expected))
        raise PublishedOpenClawError(
            f"{label}-field-mismatch:missing={missing}:extra={extra}"
        )


def _nonempty_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise PublishedOpenClawError(f"{label}-must-be-nonempty-string")
    return value


@dataclass(frozen=True)
class PublishedApprovalSpec:
    plugin_id: str
    title: str
    description: str
    allowed_decisions: tuple[str, ...] = ("allow-once", "deny")
    timeout_ms: int = 100
    timeout_behavior: TimeoutBehavior = TimeoutBehavior.DENY
    severity: str | None = None
    timeout_reason: str | None = None

    def __post_init__(self) -> None:
        if not self.plugin_id or not self.title or not self.description:
            raise ValueError("approval strings must be nonempty")
        allowed = {"allow-once", "allow-always", "deny"}
        if (
            not self.allowed_decisions
            or len(set(self.allowed_decisions)) != len(self.allowed_decisions)
            or any(item not in allowed for item in self.allowed_decisions)
        ):
            raise ValueError("allowed_decisions are invalid")
        if (
            not isinstance(self.timeout_ms, int)
            or isinstance(self.timeout_ms, bool)
            or not 1 <= self.timeout_ms <= 600_000
        ):
            raise ValueError("timeout_ms must be an integer in [1, 600000]")

    def to_mapping(self) -> dict[str, Any]:
        return {
            "pluginId": self.plugin_id,
            "title": self.title,
            "description": self.description,
            "allowedDecisions": list(self.allowed_decisions),
            "timeoutMs": self.timeout_ms,
            "timeoutBehavior": self.timeout_behavior.value,
            **({} if self.severity is None else {"severity": self.severity}),
            **(
                {}
                if self.timeout_reason is None
                else {"timeoutReason": self.timeout_reason}
            ),
        }

    def strict_request(self) -> ApprovalRequest:
        return ApprovalRequest(
            plugin_id=self.plugin_id,
            title=self.title,
            description=self.description,
            allowed_decisions=self.allowed_decisions,
            timeout_behavior=self.timeout_behavior,
        )


@dataclass(frozen=True)
class PublishedBrokerRequest:
    request_id: str
    tool_name: str
    base_params: dict[str, Any]
    approval: PublishedApprovalSpec
    decision: ApprovalResolution
    override_params: dict[str, Any] | None = None
    tool_call_id: str | None = None
    context: dict[str, Any] | None = None

    def to_mapping(self) -> dict[str, Any]:
        if self.decision is ApprovalResolution.CANCELLED:
            raise ValueError("the published embedded broker has no cancelled reply")
        return {
            "id": self.request_id,
            "toolName": self.tool_name,
            "baseParams": self.base_params,
            "approval": self.approval.to_mapping(),
            "decision": self.decision.value,
            **(
                {}
                if self.override_params is None
                else {"overrideParams": self.override_params}
            ),
            **(
                {} if self.tool_call_id is None else {"toolCallId": self.tool_call_id}
            ),
            **({} if self.context is None else {"context": self.context}),
        }


@dataclass(frozen=True)
class PublishedPackageEvidence:
    name: str
    version: str
    approval_module_sha256: str
    hook_module_sha256: str
    node_version: str
    platform: str


@dataclass(frozen=True)
class PublishedBrokerOutcome:
    request_id: str
    requested_decision: ApprovalResolution
    blocked: bool
    legacy_allowed: bool
    approval_resolution: ApprovalResolution
    params: dict[str, Any]
    reason: str | None
    disposition: str | None
    denied_reason: str | None
    broker_events: tuple[str, ...]
    elapsed_ms: float


@dataclass(frozen=True)
class PublishedBrokerBatch:
    package: PublishedPackageEvidence
    outcomes: tuple[PublishedBrokerOutcome, ...]


@dataclass
class PublishedOpenClawBridge:
    package_root: Path
    node_executable: Path | str | None = None
    bridge_script: Path | None = None
    timeout_seconds: float = 60.0

    def __post_init__(self) -> None:
        self.package_root = Path(self.package_root).resolve(strict=True)
        if self.bridge_script is None:
            self.bridge_script = (
                Path(__file__).parents[1]
                / "integration"
                / "openclaw_published_broker.mjs"
            )
        self.bridge_script = Path(self.bridge_script).resolve(strict=True)
        if self.node_executable is None:
            discovered = shutil.which("node")
            if discovered is None:
                raise PublishedOpenClawError("node-executable-not-found")
            self.node_executable = discovered
        self.node_executable = Path(self.node_executable).resolve(strict=True)
        if self.timeout_seconds <= 0 or not math.isfinite(self.timeout_seconds):
            raise ValueError("timeout_seconds must be finite and positive")
        self._verify_package()

    def _verify_package(self) -> None:
        package_file = self.package_root / "package.json"
        try:
            metadata = json.loads(package_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise PublishedOpenClawError("package-metadata-unreadable") from error
        if metadata.get("name") != "openclaw":
            raise PublishedOpenClawError("package-name-mismatch")
        if metadata.get("version") != PUBLISHED_OPENCLAW_VERSION:
            raise PublishedOpenClawError("package-version-mismatch")
        expected = (
            (PUBLISHED_APPROVAL_MODULE, PUBLISHED_APPROVAL_MODULE_SHA256),
            (PUBLISHED_HOOK_MODULE, PUBLISHED_HOOK_MODULE_SHA256),
        )
        for relative, expected_hash in expected:
            artifact = (self.package_root / Path(relative)).resolve(strict=True)
            try:
                artifact.relative_to(self.package_root)
            except ValueError as error:
                raise PublishedOpenClawError("package-artifact-escape") from error
            if not artifact.is_file() or _sha256(artifact) != expected_hash:
                raise PublishedOpenClawError(
                    f"package-artifact-hash-mismatch:{relative}"
                )

    def run(self, requests: Iterable[PublishedBrokerRequest]) -> PublishedBrokerBatch:
        materialized = tuple(requests)
        if not materialized:
            raise ValueError("at least one broker request is required")
        request_ids = [request.request_id for request in materialized]
        if len(set(request_ids)) != len(request_ids):
            raise ValueError("broker request identifiers must be unique")
        payload = {
            "schemaVersion": BRIDGE_SCHEMA_VERSION,
            "requests": [request.to_mapping() for request in materialized],
        }
        serialized = _canonical_json(payload)
        if len(serialized.encode("utf-8")) > MAX_BRIDGE_JSON_BYTES:
            raise PublishedOpenClawError("bridge-input-too-large")
        try:
            completed = subprocess.run(
                [
                    str(self.node_executable),
                    str(self.bridge_script),
                    "--package-root",
                    str(self.package_root),
                ],
                input=serialized,
                text=True,
                encoding="utf-8",
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise PublishedOpenClawError("published-bridge-execution-failed") from error
        if completed.returncode != 0:
            detail = completed.stderr.strip() or f"exit={completed.returncode}"
            raise PublishedOpenClawError(f"published-bridge-rejected:{detail}")
        try:
            decoded = json.loads(completed.stdout)
        except json.JSONDecodeError as error:
            raise PublishedOpenClawError("published-bridge-output-invalid-json") from error
        return self._parse_batch(decoded, materialized)

    @staticmethod
    def _parse_batch(
        value: Any,
        requests: tuple[PublishedBrokerRequest, ...],
    ) -> PublishedBrokerBatch:
        if not isinstance(value, Mapping):
            raise PublishedOpenClawError("bridge-output-must-be-object")
        _exact_fields(
            value,
            frozenset({"schemaVersion", "package", "results"}),
            "bridge-output",
        )
        if value["schemaVersion"] != BRIDGE_SCHEMA_VERSION:
            raise PublishedOpenClawError("bridge-output-schema-mismatch")
        package_value = value["package"]
        if not isinstance(package_value, Mapping):
            raise PublishedOpenClawError("bridge-package-must-be-object")
        _exact_fields(
            package_value,
            frozenset(
                {
                    "name",
                    "version",
                    "approvalModuleSha256",
                    "hookModuleSha256",
                    "nodeVersion",
                    "platform",
                }
            ),
            "bridge-package",
        )
        package = PublishedPackageEvidence(
            name=_nonempty_string(package_value["name"], "package-name"),
            version=_nonempty_string(package_value["version"], "package-version"),
            approval_module_sha256=_nonempty_string(
                package_value["approvalModuleSha256"],
                "approval-module-hash",
            ),
            hook_module_sha256=_nonempty_string(
                package_value["hookModuleSha256"],
                "hook-module-hash",
            ),
            node_version=_nonempty_string(
                package_value["nodeVersion"], "node-version"
            ),
            platform=_nonempty_string(package_value["platform"], "node-platform"),
        )
        if package != PublishedPackageEvidence(
            name="openclaw",
            version=PUBLISHED_OPENCLAW_VERSION,
            approval_module_sha256=PUBLISHED_APPROVAL_MODULE_SHA256,
            hook_module_sha256=PUBLISHED_HOOK_MODULE_SHA256,
            node_version=package.node_version,
            platform=package.platform,
        ):
            raise PublishedOpenClawError("bridge-package-evidence-mismatch")
        results = value["results"]
        if not isinstance(results, list) or len(results) != len(requests):
            raise PublishedOpenClawError("bridge-result-count-mismatch")
        outcomes = tuple(
            PublishedOpenClawBridge._parse_outcome(result, request)
            for result, request in zip(results, requests, strict=True)
        )
        return PublishedBrokerBatch(package, outcomes)

    @staticmethod
    def _parse_outcome(
        value: Any,
        request: PublishedBrokerRequest,
    ) -> PublishedBrokerOutcome:
        if not isinstance(value, Mapping):
            raise PublishedOpenClawError("bridge-result-must-be-object")
        _exact_fields(
            value,
            frozenset(
                {
                    "id",
                    "requestedDecision",
                    "blocked",
                    "legacyAllowed",
                    "approvalResolution",
                    "params",
                    "reason",
                    "disposition",
                    "deniedReason",
                    "brokerEvents",
                    "elapsedMs",
                }
            ),
            "bridge-result",
        )
        if value["id"] != request.request_id:
            raise PublishedOpenClawError("bridge-result-id-mismatch")
        try:
            requested = ApprovalResolution(value["requestedDecision"])
            resolution = ApprovalResolution(value["approvalResolution"])
        except ValueError as error:
            raise PublishedOpenClawError("bridge-resolution-invalid") from error
        if requested is not request.decision:
            raise PublishedOpenClawError("bridge-requested-decision-mismatch")
        blocked = value["blocked"]
        legacy_allowed = value["legacyAllowed"]
        if not isinstance(blocked, bool) or not isinstance(legacy_allowed, bool):
            raise PublishedOpenClawError("bridge-result-booleans-invalid")
        if legacy_allowed == blocked:
            raise PublishedOpenClawError("bridge-result-allow-block-inconsistent")
        params = value["params"]
        if not isinstance(params, dict):
            raise PublishedOpenClawError("bridge-result-params-invalid")
        broker_events = value["brokerEvents"]
        if not isinstance(broker_events, list) or any(
            not isinstance(item, str) for item in broker_events
        ):
            raise PublishedOpenClawError("bridge-result-events-invalid")
        elapsed_ms = value["elapsedMs"]
        if (
            not isinstance(elapsed_ms, (int, float))
            or isinstance(elapsed_ms, bool)
            or not math.isfinite(float(elapsed_ms))
            or elapsed_ms < 0
        ):
            raise PublishedOpenClawError("bridge-result-elapsed-invalid")
        nullable_strings: dict[str, str | None] = {}
        for output_name, input_name in (
            ("reason", "reason"),
            ("disposition", "disposition"),
            ("denied_reason", "deniedReason"),
        ):
            item = value[input_name]
            if item is not None and not isinstance(item, str):
                raise PublishedOpenClawError(
                    f"bridge-result-{input_name}-invalid"
                )
            nullable_strings[output_name] = item
        return PublishedBrokerOutcome(
            request_id=request.request_id,
            requested_decision=requested,
            blocked=blocked,
            legacy_allowed=legacy_allowed,
            approval_resolution=resolution,
            params=params,
            broker_events=tuple(broker_events),
            elapsed_ms=float(elapsed_ms),
            **nullable_strings,
        )


def strict_receipt_from_published_outcome(
    request: PublishedBrokerRequest,
    outcome: PublishedBrokerOutcome,
) -> BoundApprovalReceipt | None:
    """Mint no authority except for an explicit, unblocked allow-once result."""

    if outcome.request_id != request.request_id or outcome.blocked:
        return None
    if outcome.approval_resolution is not ApprovalResolution.ALLOW_ONCE:
        return None
    return issue_strict_receipt(
        request.tool_name,
        outcome.params,
        request.approval.strict_request(),
        outcome.approval_resolution,
    )
