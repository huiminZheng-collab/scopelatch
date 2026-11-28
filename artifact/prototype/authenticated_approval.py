"""Authenticated approval envelopes composed with confirmation budgets.

The earlier confirmation monitor accepted an ``authenticated=True`` label.
This module replaces that label on the executable path with an HMAC-SHA-256
envelope.  The tag binds the principal, session, request, canonical action
digest, budget, and a monitor-generated per-request challenge.  Exact
redelivery is idempotent; field mutation, a wrong key, cross-request replay,
or a late envelope cannot create authority.  The protected consumption API
also requires a host-authenticated actor context.  Issued permits bind that
actor to the approved principal, and admission and effect recording repeat
the comparison without mutating counters on failure.

HMAC authenticates bytes, not what a human saw.  A production UI must still
display the bound fields faithfully, protect its key, and persist the monitor
state against rollback.  Likewise, :func:`attest_host_actor` is a trusted-host
operation, not an authentication protocol: its key and invocation must remain
outside model/tool control and it may only sign an identity established by the
host (for example, an authenticated channel principal).  A model-provided
principal string is not evidence of actor identity.  Python code running in
the trusted host can always bypass this reference boundary, and independent
authority domains do not acquire a shared global budget merely by using it.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import secrets
import threading
from typing import Any, Mapping

from .approval_composition import ApprovalResolution
from .confirmation_provenance import (
    BudgetCounts,
    ConfirmationAuthority,
    ConfirmationEvent,
    TerminalReason,
)


ENVELOPE_SCHEMA = "scopelatch.approval-envelope.v1"
HOST_ACTOR_SCHEMA = "scopelatch.host-actor-context.v1"
PERMIT_SCHEMA = "scopelatch.actor-bound-permit.v1"
SNAPSHOT_SCHEMA = "scopelatch.authenticated-approval-authority.v2"
DEFAULT_AUTHORITY_DOMAIN = "scopelatch.local-authority"


def _nonempty(value: str, label: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError(f"{label} must be a nonempty string")
    return value


def _positive_int(value: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _key_bytes(key: bytes) -> bytes:
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("approval key must contain at least 32 bytes")
    return key


@dataclass(frozen=True)
class ApprovalRequest:
    principal_id: str
    session_id: str
    request_id: str
    action_digest: str
    budget: int
    challenge: str

    def __post_init__(self) -> None:
        for label in (
            "principal_id",
            "session_id",
            "request_id",
            "action_digest",
            "challenge",
        ):
            _nonempty(getattr(self, label), label)
        _positive_int(self.budget, "budget")


@dataclass(frozen=True)
class ApprovalPayload:
    schema: str
    decision: str
    principal_id: str
    session_id: str
    request_id: str
    action_digest: str
    budget: int
    challenge: str

    def __post_init__(self) -> None:
        if self.schema != ENVELOPE_SCHEMA:
            raise ValueError("approval envelope schema mismatch")
        if self.decision != ApprovalResolution.ALLOW_ONCE.value:
            raise ValueError("only explicit allow-once can be authenticated")
        ApprovalRequest(
            principal_id=self.principal_id,
            session_id=self.session_id,
            request_id=self.request_id,
            action_digest=self.action_digest,
            budget=self.budget,
            challenge=self.challenge,
        )

    @classmethod
    def from_request(cls, request: ApprovalRequest) -> "ApprovalPayload":
        return cls(
            schema=ENVELOPE_SCHEMA,
            decision=ApprovalResolution.ALLOW_ONCE.value,
            principal_id=request.principal_id,
            session_id=request.session_id,
            request_id=request.request_id,
            action_digest=request.action_digest,
            budget=request.budget,
            challenge=request.challenge,
        )

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            asdict(self),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")


@dataclass(frozen=True)
class ApprovalEnvelope:
    payload: ApprovalPayload
    tag: str

    def __post_init__(self) -> None:
        if not isinstance(self.tag, str) or len(self.tag) != 64:
            raise ValueError("approval tag must be a SHA-256 hexadecimal tag")
        try:
            bytes.fromhex(self.tag)
        except ValueError as error:
            raise ValueError("approval tag must be hexadecimal") from error

    def evidence_id(self) -> str:
        encoded = self.payload.canonical_bytes() + b"." + self.tag.encode("ascii")
        return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class HostActorContext:
    """Opaque-to-the-agent evidence of an identity established by the host.

    Possession is not a delegation mechanism.  The trusted host supplies a
    fresh call with the context corresponding to its authenticated channel or
    process identity; model and tool arguments must never select or construct
    this value.
    """

    schema: str
    authority_domain: str
    principal_id: str
    session_id: str
    tag: str

    def __post_init__(self) -> None:
        if self.schema != HOST_ACTOR_SCHEMA:
            raise ValueError("host actor context schema mismatch")
        for label in ("authority_domain", "principal_id", "session_id"):
            _nonempty(getattr(self, label), label)
        _hex_tag(self.tag, "host actor context tag")

    def canonical_bytes(self) -> bytes:
        return _canonical_bytes(
            {
                "schema": self.schema,
                "authority_domain": self.authority_domain,
                "principal_id": self.principal_id,
                "session_id": self.session_id,
            }
        )


@dataclass(frozen=True)
class ActorBoundPermit:
    """A monitor-issued permit bound to one approved actor and request."""

    schema: str
    authority_domain: str
    request_id: str
    confirmation_event_id: str
    permit_id: str
    principal_id: str
    session_id: str
    action_digest: str
    tag: str

    def __post_init__(self) -> None:
        if self.schema != PERMIT_SCHEMA:
            raise ValueError("actor-bound permit schema mismatch")
        for label in (
            "authority_domain",
            "request_id",
            "confirmation_event_id",
            "permit_id",
            "principal_id",
            "session_id",
            "action_digest",
        ):
            _nonempty(getattr(self, label), label)
        _hex_tag(self.tag, "actor-bound permit tag")

    def canonical_bytes(self) -> bytes:
        return _canonical_bytes(
            {
                "schema": self.schema,
                "authority_domain": self.authority_domain,
                "request_id": self.request_id,
                "confirmation_event_id": self.confirmation_event_id,
                "permit_id": self.permit_id,
                "principal_id": self.principal_id,
                "session_id": self.session_id,
                "action_digest": self.action_digest,
            }
        )


def _canonical_bytes(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _hex_tag(value: str, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError(f"{label} must be a SHA-256 hexadecimal tag")
    try:
        bytes.fromhex(value)
    except ValueError as error:
        raise ValueError(f"{label} must be hexadecimal") from error
    return value


def _derive_key(key: bytes, label: bytes) -> bytes:
    return hmac.new(_key_bytes(key), label, hashlib.sha256).digest()


def attest_host_actor(
    key: bytes,
    authority_domain: str,
    principal_id: str,
    session_id: str,
) -> HostActorContext:
    """Trusted-host operation: attest an identity the host already verified.

    Calling this function on a principal selected by an agent defeats the
    boundary.  Production code must keep ``key`` and this operation inside the
    trusted gateway/identity adapter, then pass only the resulting context to
    the protected consumption methods.
    """

    key = _key_bytes(key)
    unsigned = HostActorContext(
        schema=HOST_ACTOR_SCHEMA,
        authority_domain=authority_domain,
        principal_id=principal_id,
        session_id=session_id,
        tag="0" * 64,
    )
    tag = hmac.new(key, unsigned.canonical_bytes(), hashlib.sha256).hexdigest()
    return HostActorContext(
        schema=unsigned.schema,
        authority_domain=unsigned.authority_domain,
        principal_id=unsigned.principal_id,
        session_id=unsigned.session_id,
        tag=tag,
    )


def verify_host_actor_context(key: bytes, actor: HostActorContext) -> bool:
    if not isinstance(actor, HostActorContext):
        return False
    expected = hmac.new(
        _key_bytes(key),
        actor.canonical_bytes(),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, actor.tag)


def sign_allow_once(key: bytes, request: ApprovalRequest) -> ApprovalEnvelope:
    """Trusted-UI operation: authenticate one exact approval request."""

    key = _key_bytes(key)
    payload = ApprovalPayload.from_request(request)
    tag = hmac.new(key, payload.canonical_bytes(), hashlib.sha256).hexdigest()
    return ApprovalEnvelope(payload=payload, tag=tag)


def verify_envelope_tag(key: bytes, envelope: ApprovalEnvelope) -> bool:
    key = _key_bytes(key)
    expected = hmac.new(
        key,
        envelope.payload.canonical_bytes(),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, envelope.tag)


class AuthenticatedApprovalAuthority:
    """Serialize HMAC verification with confirmation and budget transitions."""

    def __init__(
        self,
        key: bytes,
        *,
        actor_key: bytes | None = None,
        authority_domain: str = DEFAULT_AUTHORITY_DOMAIN,
    ) -> None:
        self._key = _key_bytes(key)
        self._actor_key = (
            _derive_key(self._key, b"scopelatch.host-actor-key.v1")
            if actor_key is None
            else _key_bytes(actor_key)
        )
        self._permit_key = _derive_key(
            self._key,
            b"scopelatch.actor-bound-permit-key.v1",
        )
        self._authority_domain = _nonempty(
            authority_domain,
            "authority_domain",
        )
        self._authority = ConfirmationAuthority()
        self._requests: dict[str, ApprovalRequest] = {}
        self._permits: dict[str, ActorBoundPermit] = {}
        self._admission_actors: dict[str, str] = {}
        self._effect_actors: dict[str, str] = {}
        self._lock = threading.RLock()

    def start_request(
        self,
        principal_id: str,
        session_id: str,
        request_id: str,
        action_digest: str,
        *,
        budget: int = 1,
        challenge: str | None = None,
    ) -> ApprovalRequest:
        if challenge is None:
            challenge = secrets.token_hex(32)
        request = ApprovalRequest(
            principal_id=principal_id,
            session_id=session_id,
            request_id=request_id,
            action_digest=action_digest,
            budget=budget,
            challenge=challenge,
        )
        with self._lock:
            if any(
                existing.challenge == request.challenge
                for existing in self._requests.values()
            ):
                raise ValueError("approval challenge cannot be reused")
            self._authority.start_request(
                request.request_id,
                request.action_digest,
                budget=request.budget,
            )
            self._requests[request.request_id] = request
        return request

    def submit(
        self,
        request_id: str,
        envelope: ApprovalEnvelope,
    ) -> ConfirmationEvent | None:
        """Verify and linearize an envelope for one expected pending request."""

        with self._lock:
            request = self._request(request_id)
            if not verify_envelope_tag(self._key, envelope):
                return self._authority.resolve(
                    request_id,
                    ApprovalResolution.ALLOW_ONCE,
                    response_id=envelope.evidence_id(),
                    authenticated=False,
                )
            if envelope.payload != ApprovalPayload.from_request(request):
                return self._authority.resolve(
                    request_id,
                    TerminalReason.MALFORMED,
                )
            return self._authority.resolve(
                request_id,
                ApprovalResolution.ALLOW_ONCE,
                response_id=envelope.evidence_id(),
                authenticated=True,
            )

    def close(
        self,
        request_id: str,
        result: ApprovalResolution | TerminalReason,
    ) -> None:
        with self._lock:
            self._request(request_id)
            self._authority.resolve(request_id, result)

    def issue(
        self,
        request_id: str,
        event_id: str,
        action_digest: str,
        *,
        actor: HostActorContext | None = None,
    ) -> ActorBoundPermit | None:
        with self._lock:
            request = self._request(request_id)
            if not self._actor_matches(request, actor):
                return None
            permit_id = self._authority.issue(
                request_id,
                event_id,
                action_digest,
            )
            if permit_id is None:
                return None
            permit = self._mint_permit(request, event_id, permit_id)
            self._permits[permit_id] = permit
            return permit

    def admit(
        self,
        request_id: str,
        permit: ActorBoundPermit,
        *,
        actor: HostActorContext | None = None,
    ) -> bool:
        with self._lock:
            request = self._request(request_id)
            if (
                not self._actor_matches(request, actor)
                or not self._permit_matches(request, permit)
            ):
                return False
            if not self._authority.admit(request_id, permit.permit_id):
                return False
            if actor is None:
                raise RuntimeError("validated actor context unexpectedly absent")
            self._admission_actors[permit.permit_id] = actor.principal_id
            return True

    def record_effect(
        self,
        request_id: str,
        permit: ActorBoundPermit,
        *,
        actor: HostActorContext | None = None,
    ) -> bool:
        with self._lock:
            request = self._request(request_id)
            if (
                not self._actor_matches(request, actor)
                or not self._permit_matches(request, permit)
                or self._admission_actors.get(permit.permit_id)
                != request.principal_id
            ):
                return False
            if not self._authority.record_effect(request_id, permit.permit_id):
                return False
            if actor is None:
                raise RuntimeError("validated actor context unexpectedly absent")
            self._effect_actors[permit.permit_id] = actor.principal_id
            return True

    def counts(self, request_id: str) -> BudgetCounts:
        with self._lock:
            return self._authority.counts(request_id)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "schema": SNAPSHOT_SCHEMA,
                "authority_domain": self._authority_domain,
                "requests": [
                    asdict(request)
                    for request in sorted(
                        self._requests.values(),
                        key=lambda item: item.request_id,
                    )
                ],
                "permits": [
                    asdict(permit)
                    for permit in sorted(
                        self._permits.values(),
                        key=lambda item: item.permit_id,
                    )
                ],
                "admission_actors": self._actor_audit_snapshot(
                    self._admission_actors
                ),
                "effect_actors": self._actor_audit_snapshot(
                    self._effect_actors
                ),
                "authority": self._authority.snapshot(),
            }

    @classmethod
    def from_snapshot(
        cls,
        key: bytes,
        value: Mapping[str, Any],
        *,
        actor_key: bytes | None = None,
    ) -> "AuthenticatedApprovalAuthority":
        if value.get("schema") != SNAPSHOT_SCHEMA:
            raise ValueError("authenticated approval snapshot schema mismatch")
        authority_domain = value.get("authority_domain")
        raw_requests = value.get("requests")
        raw_permits = value.get("permits")
        raw_admission_actors = value.get("admission_actors")
        raw_effect_actors = value.get("effect_actors")
        authority_value = value.get("authority")
        if (
            not isinstance(authority_domain, str)
            or not isinstance(raw_requests, list)
            or not isinstance(raw_permits, list)
            or not isinstance(raw_admission_actors, list)
            or not isinstance(raw_effect_actors, list)
            or not isinstance(authority_value, Mapping)
        ):
            raise ValueError("authenticated approval snapshot is malformed")
        result = cls(
            key,
            actor_key=actor_key,
            authority_domain=authority_domain,
        )
        result._authority = ConfirmationAuthority.from_snapshot(authority_value)
        for raw_request in raw_requests:
            if not isinstance(raw_request, Mapping):
                raise ValueError("authenticated approval request is malformed")
            try:
                request = ApprovalRequest(**dict(raw_request))
            except TypeError as error:
                raise ValueError(
                    "authenticated approval request fields are malformed"
                ) from error
            if request.request_id in result._requests:
                raise ValueError("duplicate authenticated approval request")
            if any(
                existing.challenge == request.challenge
                for existing in result._requests.values()
            ):
                raise ValueError("reused approval challenge in snapshot")
            result._requests[request.request_id] = request
        authority_records = {
            item.get("request_id"): item
            for item in authority_value.get("records", [])
            if isinstance(item, Mapping)
        }
        if set(authority_records) != set(result._requests):
            raise ValueError("approval bindings and authority records disagree")
        for request_id, request in result._requests.items():
            record = authority_records[request_id]
            if (
                record.get("action_digest") != request.action_digest
                or record.get("budget") != request.budget
            ):
                raise ValueError("approval binding does not match authority")
        issued_owner: dict[str, str] = {}
        admitted: set[str] = set()
        effects: set[str] = set()
        for request_id, record in authority_records.items():
            for permit_id in record.get("issued", []):
                if permit_id in issued_owner:
                    raise ValueError("issued permit appears in multiple requests")
                issued_owner[permit_id] = request_id
            admitted.update(record.get("admitted", []))
            effects.update(record.get("effects", []))
        for raw_permit in raw_permits:
            if not isinstance(raw_permit, Mapping):
                raise ValueError("actor-bound permit snapshot is malformed")
            try:
                permit = ActorBoundPermit(**dict(raw_permit))
            except TypeError as error:
                raise ValueError(
                    "actor-bound permit snapshot fields are malformed"
                ) from error
            if permit.permit_id in result._permits:
                raise ValueError("duplicate actor-bound permit in snapshot")
            request = result._requests.get(permit.request_id)
            if request is None or not result._permit_fields_match(request, permit):
                raise ValueError("actor-bound permit binding is invalid")
            event_value = authority_records[permit.request_id].get("event")
            if (
                not isinstance(event_value, Mapping)
                or event_value.get("event_id") != permit.confirmation_event_id
            ):
                raise ValueError("actor-bound permit confirmation is invalid")
            if not result._verify_permit_tag(permit):
                raise ValueError("actor-bound permit tag is invalid")
            if issued_owner.get(permit.permit_id) != permit.request_id:
                raise ValueError("actor-bound permit is not issued by authority")
            result._permits[permit.permit_id] = permit
        if set(result._permits) != set(issued_owner):
            raise ValueError("issued permits lack actor bindings")
        result._admission_actors = result._parse_actor_audit(
            raw_admission_actors,
            "admission",
        )
        result._effect_actors = result._parse_actor_audit(
            raw_effect_actors,
            "effect",
        )
        if set(result._admission_actors) != admitted:
            raise ValueError("admission actor audit disagrees with authority")
        if set(result._effect_actors) != effects:
            raise ValueError("effect actor audit disagrees with authority")
        for permit_id, principal_id in result._admission_actors.items():
            if result._permits[permit_id].principal_id != principal_id:
                raise ValueError("actor audit does not match approved principal")
        for permit_id, principal_id in result._effect_actors.items():
            if (
                result._permits[permit_id].principal_id != principal_id
                or result._admission_actors.get(permit_id) != principal_id
            ):
                raise ValueError("effect actor audit does not match admission")
        return result

    def _request(self, request_id: str) -> ApprovalRequest:
        try:
            return self._requests[request_id]
        except KeyError as error:
            raise KeyError(f"unknown authenticated request: {request_id}") from error

    def _actor_matches(
        self,
        request: ApprovalRequest,
        actor: HostActorContext | None,
    ) -> bool:
        return (
            isinstance(actor, HostActorContext)
            and verify_host_actor_context(self._actor_key, actor)
            and actor.authority_domain == self._authority_domain
            and actor.principal_id == request.principal_id
            and actor.session_id == request.session_id
        )

    def _mint_permit(
        self,
        request: ApprovalRequest,
        event_id: str,
        permit_id: str,
    ) -> ActorBoundPermit:
        unsigned = ActorBoundPermit(
            schema=PERMIT_SCHEMA,
            authority_domain=self._authority_domain,
            request_id=request.request_id,
            confirmation_event_id=event_id,
            permit_id=permit_id,
            principal_id=request.principal_id,
            session_id=request.session_id,
            action_digest=request.action_digest,
            tag="0" * 64,
        )
        tag = hmac.new(
            self._permit_key,
            unsigned.canonical_bytes(),
            hashlib.sha256,
        ).hexdigest()
        return ActorBoundPermit(
            schema=unsigned.schema,
            authority_domain=unsigned.authority_domain,
            request_id=unsigned.request_id,
            confirmation_event_id=unsigned.confirmation_event_id,
            permit_id=unsigned.permit_id,
            principal_id=unsigned.principal_id,
            session_id=unsigned.session_id,
            action_digest=unsigned.action_digest,
            tag=tag,
        )

    def _permit_matches(
        self,
        request: ApprovalRequest,
        permit: ActorBoundPermit,
    ) -> bool:
        return (
            isinstance(permit, ActorBoundPermit)
            and self._permits.get(permit.permit_id) == permit
            and self._permit_fields_match(request, permit)
            and self._verify_permit_tag(permit)
        )

    def _permit_fields_match(
        self,
        request: ApprovalRequest,
        permit: ActorBoundPermit,
    ) -> bool:
        return (
            permit.authority_domain == self._authority_domain
            and permit.request_id == request.request_id
            and permit.principal_id == request.principal_id
            and permit.session_id == request.session_id
            and permit.action_digest == request.action_digest
        )

    def _verify_permit_tag(self, permit: ActorBoundPermit) -> bool:
        expected = hmac.new(
            self._permit_key,
            permit.canonical_bytes(),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, permit.tag)

    @staticmethod
    def _actor_audit_snapshot(value: Mapping[str, str]) -> list[dict[str, str]]:
        return [
            {"permit_id": permit_id, "principal_id": principal_id}
            for permit_id, principal_id in sorted(value.items())
        ]

    @staticmethod
    def _parse_actor_audit(
        value: list[Any],
        label: str,
    ) -> dict[str, str]:
        result: dict[str, str] = {}
        for item in value:
            if not isinstance(item, Mapping):
                raise ValueError(f"{label} actor audit is malformed")
            permit_id = _nonempty(item.get("permit_id"), "permit_id")
            principal_id = _nonempty(item.get("principal_id"), "principal_id")
            if permit_id in result:
                raise ValueError(f"duplicate {label} actor audit entry")
            result[permit_id] = principal_id
        return result
