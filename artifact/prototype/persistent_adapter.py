"""Crash-conservative SQLite adapter for approval-scoped tool effects.

The adapter deliberately promises at-most-once *attempts*, not exactly-once
external effects.  It durably reserves a concrete permit before calling a
tool.  If the process disappears while that call is outstanding, startup
recovery quarantines the permit as ``unknown``; it never guesses that the
effect did not happen and never automatically retries it.

This is research code, not a production sandbox.  A process-lifetime OS lease
enforces exclusive ownership among cooperating local adapters; it does not
constrain programs that bypass the lock-file protocol.
"""

from __future__ import annotations

from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from enum import Enum
import os
from pathlib import Path
import sqlite3
import threading
from typing import BinaryIO, Callable, Iterator
import uuid

from .verigate import Request


class DurablePhase(str, Enum):
    AVAILABLE = "available"
    PREPARED = "prepared"
    UNKNOWN = "unknown"
    COMMITTED = "committed"
    RETIRED = "retired"


class CrashPoint(str, Enum):
    """Deterministic process-crash locations used by the fault-injection suite."""

    AFTER_PREPARE = "after-prepare"
    AFTER_EFFECT = "after-effect"
    AFTER_COMMIT = "after-commit"


class InjectedCrash(RuntimeError):
    """Simulated abrupt process loss; callers must discard the adapter."""

    def __init__(self, point: CrashPoint):
        super().__init__(f"injected crash at {point.value}")
        self.point = point


class LeaseUnavailable(RuntimeError):
    """Another live process owns the persistent adapter database."""


@dataclass
class ProcessLease:
    """One-byte OS lock held for the lifetime of an adapter process.

    The lock file is deliberately never deleted: deleting a locked pathname
    can let two processes lock different inodes.  Windows releases the byte
    range and POSIX releases ``flock`` automatically when a process exits.
    """

    path: Path
    _stream: BinaryIO | None = field(default=None, init=False, repr=False)

    @property
    def acquired(self) -> bool:
        return self._stream is not None

    def acquire(self) -> None:
        if self.acquired:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        stream = open(self.path, "a+b", buffering=0)
        try:
            stream.seek(0, 2)
            if stream.tell() == 0:
                stream.write(b"\0")
            stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(
                    stream.fileno(),
                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                )
        except (OSError, BlockingIOError) as error:
            stream.close()
            raise LeaseUnavailable(
                f"persistent store already leased: {self.path}"
            ) from error
        self._stream = stream

    def release(self) -> None:
        stream = self._stream
        if stream is None:
            return
        self._stream = None
        try:
            stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        finally:
            stream.close()


@dataclass(frozen=True)
class PersistentDecision:
    allowed: bool
    reason: str
    attempt_id: str | None = None
    permit_id: str | None = None
    idempotency_key: str | None = None


@dataclass(frozen=True)
class PersistentSnapshot:
    token: str
    revoked: bool
    phases: tuple[str, ...]
    attempts: tuple[tuple[str, str, str], ...]
    events: tuple[str, ...]

    @property
    def available_count(self) -> int:
        return self.phases.count(DurablePhase.AVAILABLE.value)

    @property
    def unknown_count(self) -> int:
        return self.phases.count(DurablePhase.UNKNOWN.value)

    @property
    def committed_count(self) -> int:
        return self.phases.count(DurablePhase.COMMITTED.value)

    @property
    def retired_count(self) -> int:
        return self.phases.count(DurablePhase.RETIRED.value)


@dataclass
class SQLiteApprovalAdapter:
    """A fail-closed, file-backed tool-call adapter.

    SQLite serializes permit reservation with ``BEGIN IMMEDIATE``.  WAL mode
    and ``synchronous=FULL`` make successful commits durable under SQLite's
    documented VFS assumptions.  The transaction cannot include an arbitrary
    external tool, so the remaining ambiguity is represented explicitly by
    ``prepared`` and closed conservatively by ``recover``.
    """

    path: Path
    timeout_seconds: float = 10.0
    _lease: ProcessLease = field(init=False, repr=False)
    _closed: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        self.path = Path(self.path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lease = ProcessLease(
            self.path.with_name(f"{self.path.name}.lease")
        )
        self._lease.acquire()
        try:
            self._initialize()
        except BaseException:
            self.close()
            raise

    @property
    def lease_path(self) -> Path:
        return self._lease.path

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._lease.release()

    def __enter__(self) -> SQLiteApprovalAdapter:
        self._ensure_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def issue(self, request: Request, *, max_uses: int) -> str:
        if max_uses <= 0:
            raise ValueError("max_uses must be positive")
        token = uuid.uuid4().hex
        with self._transaction() as connection:
            connection.execute(
                """
                INSERT INTO grants(
                    token, task_id, session_id, action_digest,
                    permit_count, revoked
                ) VALUES (?, ?, ?, ?, ?, 0)
                """,
                (
                    token,
                    request.task_id,
                    request.session_id,
                    request.digest,
                    max_uses,
                ),
            )
            connection.executemany(
                """
                INSERT INTO permits(permit_id, token, ordinal, phase)
                VALUES (?, ?, ?, ?)
                """,
                (
                    (
                        f"{token}:{ordinal}",
                        token,
                        ordinal,
                        DurablePhase.AVAILABLE.value,
                    )
                    for ordinal in range(max_uses)
                ),
            )
            self._append_event(
                connection,
                token=token,
                attempt_id=None,
                kind="issue",
            )
        return token

    def invoke(
        self,
        token: str,
        request: Request,
        effect: Callable[[str], None],
        *,
        crash_at: CrashPoint | None = None,
    ) -> PersistentDecision:
        """Reserve durably, invoke once, then store the known outcome.

        The callback receives a stable idempotency key.  This adapter does not
        automatically retry even when the downstream service supports that
        key; reconciliation is an explicit separate operation.
        """

        prepared = self._prepare(token, request)
        if not prepared.allowed:
            return prepared
        if crash_at == CrashPoint.AFTER_PREPARE:
            self._inject_crash(crash_at)

        if prepared.attempt_id is None or prepared.idempotency_key is None:
            raise RuntimeError("prepared invocation lacks durable identifiers")
        try:
            effect(prepared.idempotency_key)
        except Exception:
            # A raised exception does not prove that no external effect
            # occurred.  Quarantine the permit while this process is alive;
            # if this write itself is interrupted, startup recovery will see
            # the older PREPARED record and reach the same UNKNOWN state.
            self._mark_unknown(prepared.attempt_id, "effect-exception")
            raise

        if crash_at == CrashPoint.AFTER_EFFECT:
            self._inject_crash(crash_at)

        committed = self._commit(prepared.attempt_id)
        if crash_at == CrashPoint.AFTER_COMMIT:
            self._inject_crash(crash_at)
        return committed

    def recover(self) -> int:
        """Quarantine all outstanding calls after exclusive process restart.

        The caller must ensure no other adapter process is live.  The update
        is idempotent; repeated recovery returns zero after the first pass.
        """

        recovered = 0
        with self._transaction() as connection:
            rows = connection.execute(
                """
                SELECT attempt_id, token, permit_id
                FROM attempts
                WHERE state = ?
                ORDER BY attempt_id
                """,
                (DurablePhase.PREPARED.value,),
            ).fetchall()
            for row in rows:
                updated = connection.execute(
                    """
                    UPDATE attempts SET state = ?
                    WHERE attempt_id = ? AND state = ?
                    """,
                    (
                        DurablePhase.UNKNOWN.value,
                        row["attempt_id"],
                        DurablePhase.PREPARED.value,
                    ),
                ).rowcount
                if updated != 1:
                    continue
                permit_updated = connection.execute(
                    """
                    UPDATE permits SET phase = ?
                    WHERE permit_id = ? AND phase = ?
                    """,
                    (
                        DurablePhase.UNKNOWN.value,
                        row["permit_id"],
                        DurablePhase.PREPARED.value,
                    ),
                ).rowcount
                if permit_updated != 1:
                    raise AssertionError("attempt/permit recovery diverged")
                self._append_event(
                    connection,
                    token=row["token"],
                    attempt_id=row["attempt_id"],
                    kind="recover-unknown",
                )
                recovered += 1
        self.check_invariants()
        return recovered

    def retry(self, attempt_id: str) -> PersistentDecision:
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT attempt_id, permit_id, state
                FROM attempts WHERE attempt_id = ?
                """,
                (attempt_id,),
            ).fetchone()
        if row is None:
            return PersistentDecision(False, "unknown-attempt")
        if row["state"] == DurablePhase.UNKNOWN.value:
            reason = "outcome-unknown"
        else:
            reason = f"attempt-{row['state']}"
        return PersistentDecision(
            False,
            reason,
            attempt_id=row["attempt_id"],
            permit_id=row["permit_id"],
        )

    def resolve_unknown(
        self,
        attempt_id: str,
        *,
        committed: bool,
    ) -> PersistentDecision:
        next_phase = (
            DurablePhase.COMMITTED
            if committed
            else DurablePhase.RETIRED
        )
        kind = "resolve-committed" if committed else "resolve-failed"
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT attempt_id, token, permit_id, state, idempotency_key
                FROM attempts WHERE attempt_id = ?
                """,
                (attempt_id,),
            ).fetchone()
            if row is None:
                return PersistentDecision(False, "unknown-attempt")
            if row["state"] != DurablePhase.UNKNOWN.value:
                return PersistentDecision(
                    False,
                    f"attempt-{row['state']}",
                    attempt_id=row["attempt_id"],
                    permit_id=row["permit_id"],
                    idempotency_key=row["idempotency_key"],
                )
            connection.execute(
                "UPDATE attempts SET state = ? WHERE attempt_id = ?",
                (next_phase.value, attempt_id),
            )
            connection.execute(
                "UPDATE permits SET phase = ? WHERE permit_id = ?",
                (next_phase.value, row["permit_id"]),
            )
            self._append_event(
                connection,
                token=row["token"],
                attempt_id=attempt_id,
                kind=kind,
            )
            decision = PersistentDecision(
                True,
                kind,
                attempt_id=attempt_id,
                permit_id=row["permit_id"],
                idempotency_key=row["idempotency_key"],
            )
        self.check_invariants()
        return decision

    def revoke(self, token: str) -> PersistentDecision:
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT revoked FROM grants WHERE token = ?",
                (token,),
            ).fetchone()
            if row is None:
                return PersistentDecision(False, "unknown-token")
            if row["revoked"]:
                return PersistentDecision(False, "revoked")
            connection.execute(
                "UPDATE grants SET revoked = 1 WHERE token = ?",
                (token,),
            )
            self._append_event(
                connection,
                token=token,
                attempt_id=None,
                kind="revoke",
            )
        return PersistentDecision(True, "revoked")

    def snapshot(self, token: str) -> PersistentSnapshot:
        with closing(self._connect()) as connection:
            grant = connection.execute(
                "SELECT revoked FROM grants WHERE token = ?",
                (token,),
            ).fetchone()
            if grant is None:
                raise KeyError(token)
            permits = connection.execute(
                """
                SELECT phase FROM permits
                WHERE token = ? ORDER BY ordinal
                """,
                (token,),
            ).fetchall()
            attempts = connection.execute(
                """
                SELECT attempt_id, permit_id, state FROM attempts
                WHERE token = ? ORDER BY permit_id
                """,
                (token,),
            ).fetchall()
            events = connection.execute(
                """
                SELECT kind FROM events
                WHERE token = ? ORDER BY sequence
                """,
                (token,),
            ).fetchall()
        return PersistentSnapshot(
            token=token,
            revoked=bool(grant["revoked"]),
            phases=tuple(row["phase"] for row in permits),
            attempts=tuple(
                (row["attempt_id"], row["permit_id"], row["state"])
                for row in attempts
            ),
            events=tuple(row["kind"] for row in events),
        )

    def sqlite_settings(self) -> dict[str, int | str]:
        with closing(self._connect()) as connection:
            return {
                "journal_mode": connection.execute(
                    "PRAGMA journal_mode"
                ).fetchone()[0],
                "synchronous": connection.execute(
                    "PRAGMA synchronous"
                ).fetchone()[0],
                "foreign_keys": connection.execute(
                    "PRAGMA foreign_keys"
                ).fetchone()[0],
            }

    def check_invariants(self) -> bool:
        with closing(self._connect()) as connection:
            grants = connection.execute(
                "SELECT token, permit_count FROM grants"
            ).fetchall()
            for grant in grants:
                permits = connection.execute(
                    """
                    SELECT permit_id, phase FROM permits
                    WHERE token = ? ORDER BY ordinal
                    """,
                    (grant["token"],),
                ).fetchall()
                if len(permits) != grant["permit_count"]:
                    raise AssertionError("permit count diverged from grant")
                attempts = connection.execute(
                    """
                    SELECT permit_id, state FROM attempts WHERE token = ?
                    """,
                    (grant["token"],),
                ).fetchall()
                by_permit = {
                    row["permit_id"]: row["state"] for row in attempts
                }
                if len(by_permit) != len(attempts):
                    raise AssertionError("permit reused by multiple attempts")
                for permit in permits:
                    phase = permit["phase"]
                    attempt_phase = by_permit.get(permit["permit_id"])
                    if phase == DurablePhase.AVAILABLE.value:
                        if attempt_phase is not None:
                            raise AssertionError(
                                "available permit has an attempt"
                            )
                    elif attempt_phase != phase:
                        raise AssertionError("attempt/permit phase mismatch")
        return True

    def _prepare(self, token: str, request: Request) -> PersistentDecision:
        with self._transaction() as connection:
            grant = connection.execute(
                """
                SELECT task_id, session_id, action_digest, revoked
                FROM grants WHERE token = ?
                """,
                (token,),
            ).fetchone()
            if grant is None:
                return PersistentDecision(False, "unknown-token")
            if grant["revoked"]:
                return PersistentDecision(False, "revoked")
            if (
                grant["task_id"],
                grant["session_id"],
            ) != (request.task_id, request.session_id):
                return PersistentDecision(False, "scope-mismatch")
            if grant["action_digest"] != request.digest:
                return PersistentDecision(False, "action-mismatch")
            permit = connection.execute(
                """
                SELECT permit_id FROM permits
                WHERE token = ? AND phase = ?
                ORDER BY ordinal LIMIT 1
                """,
                (token, DurablePhase.AVAILABLE.value),
            ).fetchone()
            if permit is None:
                return PersistentDecision(False, "budget-exhausted")

            attempt_id = uuid.uuid4().hex
            idempotency_key = f"verigate:{attempt_id}"
            permit_updated = connection.execute(
                """
                UPDATE permits SET phase = ?
                WHERE permit_id = ? AND phase = ?
                """,
                (
                    DurablePhase.PREPARED.value,
                    permit["permit_id"],
                    DurablePhase.AVAILABLE.value,
                ),
            ).rowcount
            if permit_updated != 1:
                raise AssertionError("atomic permit reservation lost")
            connection.execute(
                """
                INSERT INTO attempts(
                    attempt_id, token, permit_id, request_digest,
                    state, idempotency_key
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    attempt_id,
                    token,
                    permit["permit_id"],
                    request.digest,
                    DurablePhase.PREPARED.value,
                    idempotency_key,
                ),
            )
            self._append_event(
                connection,
                token=token,
                attempt_id=attempt_id,
                kind="prepare",
            )
            return PersistentDecision(
                True,
                "prepared",
                attempt_id=attempt_id,
                permit_id=permit["permit_id"],
                idempotency_key=idempotency_key,
            )

    def _commit(self, attempt_id: str) -> PersistentDecision:
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT token, permit_id, state, idempotency_key
                FROM attempts WHERE attempt_id = ?
                """,
                (attempt_id,),
            ).fetchone()
            if row is None:
                return PersistentDecision(False, "unknown-attempt")
            if row["state"] != DurablePhase.PREPARED.value:
                return PersistentDecision(
                    False,
                    f"attempt-{row['state']}",
                    attempt_id=attempt_id,
                    permit_id=row["permit_id"],
                    idempotency_key=row["idempotency_key"],
                )
            connection.execute(
                "UPDATE attempts SET state = ? WHERE attempt_id = ?",
                (DurablePhase.COMMITTED.value, attempt_id),
            )
            connection.execute(
                "UPDATE permits SET phase = ? WHERE permit_id = ?",
                (DurablePhase.COMMITTED.value, row["permit_id"]),
            )
            self._append_event(
                connection,
                token=row["token"],
                attempt_id=attempt_id,
                kind="commit",
            )
            return PersistentDecision(
                True,
                "committed",
                attempt_id=attempt_id,
                permit_id=row["permit_id"],
                idempotency_key=row["idempotency_key"],
            )

    def _mark_unknown(self, attempt_id: str, kind: str) -> None:
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT token, permit_id, state FROM attempts
                WHERE attempt_id = ?
                """,
                (attempt_id,),
            ).fetchone()
            if row is None or row["state"] != DurablePhase.PREPARED.value:
                return
            connection.execute(
                "UPDATE attempts SET state = ? WHERE attempt_id = ?",
                (DurablePhase.UNKNOWN.value, attempt_id),
            )
            connection.execute(
                "UPDATE permits SET phase = ? WHERE permit_id = ?",
                (DurablePhase.UNKNOWN.value, row["permit_id"]),
            )
            self._append_event(
                connection,
                token=row["token"],
                attempt_id=attempt_id,
                kind=kind,
            )

    def _initialize(self) -> None:
        with closing(
            sqlite3.connect(
                self.path,
                timeout=self.timeout_seconds,
                isolation_level=None,
            )
        ) as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute(
                f"PRAGMA busy_timeout={int(self.timeout_seconds * 1000)}"
            )
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS grants(
                    token TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    action_digest TEXT NOT NULL,
                    permit_count INTEGER NOT NULL CHECK(permit_count > 0),
                    revoked INTEGER NOT NULL CHECK(revoked IN (0, 1))
                );

                CREATE TABLE IF NOT EXISTS permits(
                    permit_id TEXT PRIMARY KEY,
                    token TEXT NOT NULL REFERENCES grants(token),
                    ordinal INTEGER NOT NULL,
                    phase TEXT NOT NULL CHECK(phase IN (
                        'available', 'prepared', 'unknown',
                        'committed', 'retired'
                    )),
                    UNIQUE(token, ordinal)
                );

                CREATE TABLE IF NOT EXISTS attempts(
                    attempt_id TEXT PRIMARY KEY,
                    token TEXT NOT NULL REFERENCES grants(token),
                    permit_id TEXT NOT NULL UNIQUE REFERENCES permits(permit_id),
                    request_digest TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN (
                        'prepared', 'unknown', 'committed', 'retired'
                    )),
                    idempotency_key TEXT NOT NULL UNIQUE
                );

                CREATE TABLE IF NOT EXISTS events(
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    token TEXT NOT NULL REFERENCES grants(token),
                    attempt_id TEXT REFERENCES attempts(attempt_id),
                    kind TEXT NOT NULL
                );
                """
            )

    def _connect(self) -> sqlite3.Connection:
        self._ensure_open()
        connection = sqlite3.connect(
            self.path,
            timeout=self.timeout_seconds,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute(
            f"PRAGMA busy_timeout={int(self.timeout_seconds * 1000)}"
        )
        return connection

    def _ensure_open(self) -> None:
        if self._closed or not self._lease.acquired:
            raise RuntimeError("persistent adapter is closed")

    def _inject_crash(self, point: CrashPoint) -> None:
        # A real process exit releases the OS lease.  Closing here makes the
        # deterministic exception model reproduce that ownership change.
        self.close()
        raise InjectedCrash(point)

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _append_event(
        connection: sqlite3.Connection,
        *,
        token: str,
        attempt_id: str | None,
        kind: str,
    ) -> None:
        connection.execute(
            """
            INSERT INTO events(token, attempt_id, kind) VALUES (?, ?, ?)
            """,
            (token, attempt_id, kind),
        )


class RecordingEffect:
    """Thread-safe external-effect witness used by the fault-injection tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._keys: list[str] = []

    def __call__(self, idempotency_key: str) -> None:
        with self._lock:
            self._keys.append(idempotency_key)

    @property
    def keys(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._keys)
