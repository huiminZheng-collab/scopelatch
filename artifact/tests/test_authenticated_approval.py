from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
import unittest

from prototype.approval_composition import ApprovalResolution
from prototype.authenticated_approval import (
    ActorBoundPermit,
    ApprovalEnvelope,
    AuthenticatedApprovalAuthority,
    HostActorContext,
    attest_host_actor,
    sign_allow_once,
)


KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
ACTOR_KEY = bytes(range(32, 64))
OTHER_ACTOR_KEY = bytes(range(33, 65))
AUTHORITY_DOMAIN = "host-domain-1"


class AuthenticatedApprovalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.authority = AuthenticatedApprovalAuthority(
            KEY,
            actor_key=ACTOR_KEY,
            authority_domain=AUTHORITY_DOMAIN,
        )
        self.request = self.authority.start_request(
            "principal-1",
            "session-1",
            "request-1",
            "digest-1",
            budget=2,
            challenge="challenge-1",
        )
        self.actor = self.actor_context("principal-1", "session-1")
        self.other_actor = self.actor_context("principal-2", "session-1")

    def envelope(self) -> ApprovalEnvelope:
        return sign_allow_once(KEY, self.request)

    @staticmethod
    def actor_context(principal_id: str, session_id: str) -> HostActorContext:
        return attest_host_actor(
            ACTOR_KEY,
            AUTHORITY_DOMAIN,
            principal_id,
            session_id,
        )

    def confirmed_event(self):
        event = self.authority.submit("request-1", self.envelope())
        self.assertIsNotNone(event)
        assert event is not None
        return event

    def issued_permit(self) -> ActorBoundPermit:
        event = self.confirmed_event()
        permit = self.authority.issue(
            "request-1",
            event.event_id,
            "digest-1",
            actor=self.actor,
        )
        self.assertIsNotNone(permit)
        assert permit is not None
        return permit

    def test_valid_envelope_drives_full_budget_chain(self) -> None:
        event = self.confirmed_event()
        permits = [
            self.authority.issue(
                "request-1",
                event.event_id,
                "digest-1",
                actor=self.actor,
            )
            for _ in range(3)
        ]
        self.assertIsNotNone(permits[0])
        self.assertIsNotNone(permits[1])
        self.assertIsNone(permits[2])
        assert permits[0] is not None
        self.assertTrue(
            self.authority.admit("request-1", permits[0], actor=self.actor)
        )
        self.assertTrue(
            self.authority.record_effect(
                "request-1",
                permits[0],
                actor=self.actor,
            )
        )
        self.assertTrue(self.authority.counts("request-1").safe)

    def test_wrong_key_is_rejected_and_terminal(self) -> None:
        forged = sign_allow_once(OTHER_KEY, self.request)
        self.assertIsNone(self.authority.submit("request-1", forged))
        self.assertIsNone(self.authority.submit("request-1", self.envelope()))

    def test_all_bound_fields_are_authenticated(self) -> None:
        mutations = {
            "principal_id": "principal-2",
            "session_id": "session-2",
            "request_id": "request-2",
            "action_digest": "digest-2",
            "budget": 3,
            "challenge": "challenge-2",
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                authority = AuthenticatedApprovalAuthority(KEY)
                request = authority.start_request(
                    "principal-1",
                    "session-1",
                    "request-1",
                    "digest-1",
                    budget=2,
                    challenge="challenge-1",
                )
                mutated = replace(request, **{field: value})
                envelope = sign_allow_once(KEY, mutated)
                self.assertIsNone(authority.submit("request-1", envelope))

    def test_payload_mutation_without_resigning_fails_tag_check(self) -> None:
        envelope = self.envelope()
        tampered = ApprovalEnvelope(
            payload=replace(envelope.payload, action_digest="digest-2"),
            tag=envelope.tag,
        )
        self.assertIsNone(self.authority.submit("request-1", tampered))

    def test_exact_redelivery_is_idempotent(self) -> None:
        envelope = self.envelope()
        first = self.authority.submit("request-1", envelope)
        second = self.authority.submit("request-1", envelope)
        self.assertIsNotNone(first)
        self.assertEqual(first, second)

    def test_cross_request_replay_is_rejected(self) -> None:
        envelope = self.envelope()
        self.authority.start_request(
            "principal-1",
            "session-1",
            "request-2",
            "digest-1",
            challenge="challenge-2",
        )
        self.assertIsNone(self.authority.submit("request-2", envelope))

    def test_challenge_cannot_be_reused(self) -> None:
        with self.assertRaisesRegex(ValueError, "challenge cannot be reused"):
            self.authority.start_request(
                "principal-2",
                "session-2",
                "request-2",
                "digest-2",
                challenge="challenge-1",
            )

    def test_timeout_then_valid_envelope_cannot_revive(self) -> None:
        envelope = self.envelope()
        self.authority.close("request-1", ApprovalResolution.TIMEOUT)
        self.assertIsNone(self.authority.submit("request-1", envelope))
        self.assertEqual(self.authority.counts("request-1").issued, 0)

    def test_concurrent_duplicate_delivery_has_one_identity(self) -> None:
        envelope = self.envelope()
        with ThreadPoolExecutor(max_workers=8) as pool:
            events = list(
                pool.map(
                    lambda _: self.authority.submit("request-1", envelope),
                    range(8),
                )
            )
        self.assertTrue(all(event is not None for event in events))
        self.assertEqual(len({event.event_id for event in events if event}), 1)

    def test_snapshot_preserves_binding_and_duplicate_identity(self) -> None:
        envelope = self.envelope()
        event = self.authority.submit("request-1", envelope)
        restored = AuthenticatedApprovalAuthority.from_snapshot(
            KEY,
            self.authority.snapshot(),
        )
        self.assertEqual(restored.submit("request-1", envelope), event)

    def test_snapshot_rejects_binding_forgery(self) -> None:
        snapshot = deepcopy(self.authority.snapshot())
        snapshot["requests"][0]["budget"] = 99
        with self.assertRaisesRegex(ValueError, "does not match authority"):
            AuthenticatedApprovalAuthority.from_snapshot(KEY, snapshot)

    def test_snapshot_rejects_challenge_reuse(self) -> None:
        self.authority.start_request(
            "principal-2",
            "session-2",
            "request-2",
            "digest-2",
            challenge="challenge-2",
        )
        snapshot = deepcopy(self.authority.snapshot())
        snapshot["requests"][1]["challenge"] = "challenge-1"
        with self.assertRaisesRegex(ValueError, "reused approval challenge"):
            AuthenticatedApprovalAuthority.from_snapshot(KEY, snapshot)

    def test_two_approved_principals_use_only_their_own_permits(self) -> None:
        second_request = self.authority.start_request(
            "principal-2",
            "session-2",
            "request-2",
            "digest-2",
            challenge="challenge-2",
        )
        second_actor = self.actor_context("principal-2", "session-2")
        first_event = self.confirmed_event()
        second_event = self.authority.submit(
            "request-2",
            sign_allow_once(KEY, second_request),
        )
        self.assertIsNotNone(second_event)
        assert second_event is not None
        first_permit = self.authority.issue(
            "request-1",
            first_event.event_id,
            "digest-1",
            actor=self.actor,
        )
        second_permit = self.authority.issue(
            "request-2",
            second_event.event_id,
            "digest-2",
            actor=second_actor,
        )
        self.assertIsNotNone(first_permit)
        self.assertIsNotNone(second_permit)
        assert first_permit is not None and second_permit is not None
        self.assertTrue(
            self.authority.admit("request-1", first_permit, actor=self.actor)
        )
        self.assertTrue(
            self.authority.record_effect(
                "request-1",
                first_permit,
                actor=self.actor,
            )
        )
        self.assertTrue(
            self.authority.admit("request-2", second_permit, actor=second_actor)
        )
        self.assertTrue(
            self.authority.record_effect(
                "request-2",
                second_permit,
                actor=second_actor,
            )
        )
        self.assertEqual(self.authority.counts("request-1").effects, 1)
        self.assertEqual(self.authority.counts("request-2").effects, 1)

    def test_cross_principal_and_untrusted_actor_inputs_fail_without_counts(self) -> None:
        event = self.confirmed_event()
        wrong_key_actor = attest_host_actor(
            OTHER_ACTOR_KEY,
            AUTHORITY_DOMAIN,
            "principal-1",
            "session-1",
        )
        wrong_domain_actor = attest_host_actor(
            ACTOR_KEY,
            "other-domain",
            "principal-1",
            "session-1",
        )
        for invalid_actor in (
            self.other_actor,
            wrong_key_actor,
            wrong_domain_actor,
            "principal-1",
            None,
        ):
            with self.subTest(actor=invalid_actor):
                self.assertIsNone(
                    self.authority.issue(
                        "request-1",
                        event.event_id,
                        "digest-1",
                        actor=invalid_actor,  # type: ignore[arg-type]
                    )
                )
                self.assertEqual(self.authority.counts("request-1").issued, 0)

        permit = self.authority.issue(
            "request-1",
            event.event_id,
            "digest-1",
            actor=self.actor,
        )
        self.assertIsNotNone(permit)
        assert permit is not None
        self.assertFalse(
            self.authority.admit(
                "request-1",
                permit,
                actor=self.other_actor,
            )
        )
        self.assertEqual(self.authority.counts("request-1").admitted, 0)
        self.assertTrue(
            self.authority.admit("request-1", permit, actor=self.actor)
        )
        self.assertFalse(
            self.authority.record_effect(
                "request-1",
                permit,
                actor=self.other_actor,
            )
        )
        self.assertEqual(self.authority.counts("request-1").effects, 0)
        self.assertTrue(
            self.authority.record_effect(
                "request-1",
                permit,
                actor=self.actor,
            )
        )

    def test_two_principals_racing_one_permit_have_one_matching_effect(self) -> None:
        permit = self.issued_permit()
        actors = [self.actor, self.other_actor] * 8
        with ThreadPoolExecutor(max_workers=16) as pool:
            admissions = list(
                pool.map(
                    lambda actor: self.authority.admit(
                        "request-1",
                        permit,
                        actor=actor,
                    ),
                    actors,
                )
            )
        self.assertEqual(sum(admissions), 1)
        self.assertEqual(self.authority.counts("request-1").admitted, 1)
        with ThreadPoolExecutor(max_workers=16) as pool:
            effects = list(
                pool.map(
                    lambda actor: self.authority.record_effect(
                        "request-1",
                        permit,
                        actor=actor,
                    ),
                    actors,
                )
            )
        self.assertEqual(sum(effects), 1)
        self.assertEqual(self.authority.counts("request-1").effects, 1)
        actor_audit = self.authority.snapshot()["effect_actors"]
        self.assertEqual(
            actor_audit,
            [{"permit_id": permit.permit_id, "principal_id": "principal-1"}],
        )

    def test_actor_binding_survives_snapshot_recovery(self) -> None:
        permit = self.issued_permit()
        self.assertTrue(
            self.authority.admit("request-1", permit, actor=self.actor)
        )
        snapshot = self.authority.snapshot()
        tampered = deepcopy(snapshot)
        tampered["admission_actors"][0]["principal_id"] = "principal-2"
        with self.assertRaisesRegex(
            ValueError,
            "actor audit does not match approved principal",
        ):
            AuthenticatedApprovalAuthority.from_snapshot(
                KEY,
                tampered,
                actor_key=ACTOR_KEY,
            )
        restored = AuthenticatedApprovalAuthority.from_snapshot(
            KEY,
            snapshot,
            actor_key=ACTOR_KEY,
        )
        self.assertFalse(
            restored.record_effect(
                "request-1",
                permit,
                actor=self.other_actor,
            )
        )
        self.assertEqual(restored.counts("request-1").effects, 0)
        self.assertTrue(
            restored.record_effect(
                "request-1",
                permit,
                actor=self.actor,
            )
        )
        restored_again = AuthenticatedApprovalAuthority.from_snapshot(
            KEY,
            restored.snapshot(),
            actor_key=ACTOR_KEY,
        )
        self.assertFalse(
            restored_again.record_effect(
                "request-1",
                permit,
                actor=self.actor,
            )
        )
        self.assertEqual(restored_again.counts("request-1").effects, 1)


if __name__ == "__main__":
    unittest.main()
