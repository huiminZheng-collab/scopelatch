from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from prototype.openclaw_adapter import (
    HookContractError,
    OpenClawHookCall,
    OpenClawTraceGateway,
    PathBindingError,
    PathObjectBinder,
    parse_pinned_fixture,
)
from prototype.persistent_adapter import SQLiteApprovalAdapter
from prototype.trace_adapter import TraceOnlyGateway


FIXTURE = (
    Path(__file__).parents[1]
    / "formal"
    / "openclaw"
    / "fixtures"
    / "before-tool-call-v2026.8.1.json"
)


class OpenClawAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        temporary = Path(self.temporary_directory.name)
        self.workspace = temporary / "workspace"
        self.workspace.mkdir()
        (self.workspace / "notes").mkdir()
        database = temporary / "openclaw.sqlite3"
        self.store = SQLiteApprovalAdapter(database)
        self.addCleanup(self.store.close)
        self.trace_gateway = TraceOnlyGateway(self.store)
        self.gateway = OpenClawTraceGateway(
            self.trace_gateway,
            PathObjectBinder(self.workspace),
        )
        self.fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.event = self.fixture["event"]
        self.context = self.fixture["context"]

    def prepare(self):
        return self.gateway.prepare(self.event, self.context)

    def test_pinned_fixture_parses_real_hook_projection(self) -> None:
        call = parse_pinned_fixture(self.fixture)
        self.assertEqual(call.tool_name, "write")
        self.assertEqual(call.run_id, "run-001")
        self.assertEqual(call.session_key, "agent:main:main")
        self.assertEqual(call.params["path"], "notes/report.txt")
        self.assertEqual(call.requester["senderId"], "owner-001")

    def test_hook_parser_rejects_schema_and_scope_drift(self) -> None:
        extra = deepcopy(self.event)
        extra["executeDirectly"] = True
        with self.assertRaisesRegex(
            HookContractError,
            "event-unexpected-fields",
        ):
            OpenClawHookCall.from_hook(extra, self.context)

        mismatched = deepcopy(self.context)
        mismatched["runId"] = "other-run"
        with self.assertRaisesRegex(HookContractError, "run-id-mismatch"):
            OpenClawHookCall.from_hook(self.event, mismatched)

        missing = deepcopy(self.context)
        del missing["runId"]
        with self.assertRaisesRegex(
            HookContractError,
            "context-missing-fields:runId",
        ):
            OpenClawHookCall.from_hook(self.event, missing)

    def test_unchanged_nonexistent_target_is_traced_without_creation(self) -> None:
        target = self.workspace / "notes" / "report.txt"
        self.assertFalse(target.exists())
        approved = self.prepare()
        self.assertFalse(approved.path_bindings[0].existed)
        token = self.gateway.issue(approved)

        decision = self.gateway.dispatch(token, self.event, self.context)

        self.assertTrue(decision.allowed)
        self.assertFalse(target.exists())
        self.assertEqual(len(self.trace_gateway.sink.records), 1)
        self.assertIn("_verigatePathBindings", approved.envelope.arguments)

    def test_existing_target_replacement_is_denied_without_consumption(self) -> None:
        target = self.workspace / "notes" / "report.txt"
        target.write_text("approved object", encoding="utf-8")
        approved = self.prepare()
        self.assertTrue(approved.path_bindings[0].existed)
        token = self.gateway.issue(approved)

        replacement = self.workspace / "notes" / "replacement.txt"
        replacement.write_text("different object", encoding="utf-8")
        os.replace(replacement, target)
        decision = self.gateway.dispatch(token, self.event, self.context)

        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "action-mismatch")
        self.assertEqual(self.trace_gateway.sink.records, ())
        self.assertEqual(self.store.snapshot(token).available_count, 1)

    def test_absent_leaf_appearing_after_approval_is_denied(self) -> None:
        target = self.workspace / "notes" / "report.txt"
        approved = self.prepare()
        token = self.gateway.issue(approved)
        target.write_text("raced creation", encoding="utf-8")

        decision = self.gateway.dispatch(token, self.event, self.context)

        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "action-mismatch")
        self.assertEqual(self.store.snapshot(token).available_count, 1)

    def test_parameter_and_tool_call_tampering_change_authority(self) -> None:
        approved = self.prepare()
        token = self.gateway.issue(approved, max_uses=2)

        changed_content = deepcopy(self.event)
        changed_content["params"]["content"] = "unapproved replacement"
        first = self.gateway.dispatch(token, changed_content, self.context)
        self.assertFalse(first.allowed)
        self.assertEqual(first.reason, "action-mismatch")

        changed_call = deepcopy(self.event)
        changed_call["toolCallId"] = "call-002"
        second = self.gateway.dispatch(token, changed_call, self.context)
        self.assertFalse(second.allowed)
        self.assertEqual(second.reason, "action-mismatch")
        self.assertEqual(self.store.snapshot(token).available_count, 2)

    def test_workspace_escape_and_missing_parent_fail_closed(self) -> None:
        escaped = deepcopy(self.event)
        escaped["params"]["path"] = "../outside.txt"
        with self.assertRaisesRegex(PathBindingError, "path-outside-workspace"):
            self.gateway.prepare(escaped, self.context)

        missing_parent = deepcopy(self.event)
        missing_parent["params"]["path"] = "missing/child.txt"
        with self.assertRaisesRegex(PathBindingError, "path-parent-missing"):
            self.gateway.prepare(missing_parent, self.context)

    def test_link_component_is_rejected_when_platform_can_create_it(self) -> None:
        outside = Path(self.temporary_directory.name) / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("secret", encoding="utf-8")
        link = self.workspace / "alias"
        try:
            os.symlink(outside, link, target_is_directory=True)
        except OSError as error:
            if os.name != "nt":
                self.skipTest(f"platform cannot create test symlink: {error}")
            junction = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link), str(outside)],
                capture_output=True,
                text=True,
                check=False,
            )
            if junction.returncode != 0:
                self.skipTest(
                    "platform cannot create test symlink or junction: "
                    f"{junction.stderr.strip()}"
                )
            self.addCleanup(
                lambda: os.rmdir(link) if os.path.lexists(link) else None
            )

        linked = deepcopy(self.event)
        linked["params"]["path"] = "alias/secret.txt"
        with self.assertRaisesRegex(PathBindingError, "path-link-component"):
            self.gateway.prepare(linked, self.context)

    def test_derived_paths_are_provenance_not_authority(self) -> None:
        patch_event = deepcopy(self.event)
        patch_event["toolName"] = "apply_patch"
        patch_event["params"] = {"patch": "*** Begin Patch\n*** End Patch"}
        patch_event["derivedPaths"] = ["notes/report.txt"]
        with self.assertRaisesRegex(
            PathBindingError,
            "derived-paths-are-not-authoritative",
        ):
            self.gateway.prepare(patch_event, self.context)

    def test_unclassified_tool_is_denied_unless_explicitly_unbound(self) -> None:
        search_event = deepcopy(self.event)
        search_event["toolName"] = "web_search"
        search_event["params"] = {"query": "formal verification"}
        search_event["derivedPaths"] = []
        with self.assertRaisesRegex(PathBindingError, "tool-path-policy-missing"):
            self.gateway.prepare(search_event, self.context)

        configured = OpenClawTraceGateway(
            self.trace_gateway,
            PathObjectBinder(
                self.workspace,
                unbound_tools=frozenset({"web_search"}),
            ),
        )
        prepared = configured.prepare(search_event, self.context)
        self.assertEqual(prepared.path_bindings, ())

    def test_dispatch_contract_error_does_not_reach_persistent_store(self) -> None:
        approved = self.prepare()
        token = self.gateway.issue(approved)
        invalid = deepcopy(self.event)
        invalid["params"] = []

        decision = self.gateway.dispatch(token, invalid, self.context)

        self.assertFalse(decision.allowed)
        self.assertEqual(
            decision.reason,
            "hook-contract:event-params-must-be-object",
        )
        self.assertEqual(self.store.snapshot(token).available_count, 1)
        self.assertEqual(self.trace_gateway.sink.records, ())


if __name__ == "__main__":
    unittest.main()
