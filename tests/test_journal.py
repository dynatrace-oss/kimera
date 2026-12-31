# Copyright 2025 Dynatrace LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch
from uuid import UUID

import pytest

from kimera.container.core.journal import (
    JournalStateError,
    cleanup_matching,
    load_state,
    pending_operations,
    record_applied,
    record_intent,
)
from kimera.container.environment.run_journal import open_run_journal
from kimera.container.environment.state_store import StateStore, check_run_consistency
from kimera.domain.journal import JournalDocument, OperationClass, OperationState
from kimera.domain.object_ref import ObjectRef, ObjectScope


def _patch_state_path(tmp_path: Path) -> Any:
    return patch(
        "kimera.container.core.journal._state_path",
        return_value=tmp_path / ".kimera-state.json",
    )


class TestJournal:
    """Test operation journal for tracking exploit actions."""

    def test_load_empty_state(self, tmp_path: Path) -> None:
        with _patch_state_path(tmp_path):
            state = load_state()
        assert state == JournalDocument()

    def test_pending_operations_filters_by_namespace(self, tmp_path: Path) -> None:
        with _patch_state_path(tmp_path):
            first = record_intent("make_vulnerable", "privileged-containers", "svc-a", "ns-1")
            record_applied(first, "patched")
            second = record_intent("make_vulnerable", "dangerous-capabilities", "svc-b", "ns-2")
            record_applied(second, "patched")
            ops = pending_operations(namespace="ns-1")

        assert len(ops) == 1
        assert ops[0].namespace == "ns-1"

    def test_cleanup_matching_transitions_operations(self, tmp_path: Path) -> None:
        with _patch_state_path(tmp_path):
            first = record_intent("make_vulnerable", "privileged-containers", "svc-a", "ns-1")
            record_applied(first, "patched")
            second = record_intent("make_vulnerable", "dangerous-capabilities", "svc-b", "ns-1")
            record_applied(second, "patched")

            count = cleanup_matching("privileged-containers", "svc-a", "ns-1")
            ops = pending_operations("ns-1")
            doc = load_state()

        assert count == 1
        assert [op.exploit_type for op in ops] == ["dangerous-capabilities"]
        cleaned = [op for op in doc.operations if op.exploit_type == "privileged-containers"]
        assert cleaned[0].state is OperationState.CLEANUP_VERIFIED

    def test_load_corrupt_state_returns_empty(self, tmp_path: Path) -> None:
        state_file = tmp_path / ".kimera-state.json"
        state_file.write_text("not valid json{{{")
        with _patch_state_path(tmp_path):
            state = load_state()
        assert state == JournalDocument()

    def test_corrupt_state_is_kept_aside_not_overwritten(self, tmp_path: Path) -> None:
        state_file = tmp_path / ".kimera-state.json"
        state_file.write_text("not valid json{{{")
        with _patch_state_path(tmp_path):
            record_intent("make_vulnerable", "privileged-containers", "svc", "ns")
        assert (tmp_path / ".kimera-state.json.corrupt").read_text() == "not valid json{{{"
        assert json.loads(state_file.read_text())["operations"]

    def test_full_journal_drops_settled_operations(self, tmp_path: Path) -> None:
        with (
            _patch_state_path(tmp_path),
            patch("kimera.container.core.journal_store._MAX_OPERATIONS", 2),
        ):
            first = record_intent("make_vulnerable", "privileged-containers", "svc-a", "ns")
            record_applied(first, "patched")
            cleanup_matching("privileged-containers", "svc-a", "ns")
            record_intent("make_vulnerable", "privileged-containers", "svc-b", "ns")
            record_intent("make_vulnerable", "privileged-containers", "svc-c", "ns")
            ops = load_state().operations
        assert [op.service for op in ops] == ["svc-b", "svc-c"]

    def test_state_file_is_valid_json(self, tmp_path: Path) -> None:
        with _patch_state_path(tmp_path):
            record_intent("make_vulnerable", "privileged-containers", "svc", "ns")
            state_file = tmp_path / ".kimera-state.json"
            data = json.loads(state_file.read_text())
        assert data["version"] == 3
        assert data["operations"][0]["target"]["scope"] == "namespaced"
        assert "operations" in data
        assert "runs" in data


class TestRunJournal:
    """Test adaptation between canonical journal v3 and guarded environment state."""

    def test_environment_journal_preserves_consistency_envelope(self, tmp_path: Path) -> None:
        state_root = tmp_path / "state"
        cluster_uid = "cluster-uid-example"
        namespace_uid = "namespace-uid-example"
        run_id = "00000000-0000-4000-8000-000000000001"
        profile_digest = "a" * 64
        store = StateStore(state_root)
        environment_dir = store.ensure_environment_dir(cluster_uid, namespace_uid)
        common = {
            "run_id": run_id,
            "cluster_uid": cluster_uid,
            "namespace_uid": namespace_uid,
            "profile_digest": profile_digest,
        }
        documents = {
            "run.json": {"schema_version": 1, **common},
            "journal.json": {"schema_version": 3, **common, "operations": []},
            "baseline.json": {"schema_version": 1, **common, "objects": []},
        }
        for file_name, document in documents.items():
            payload = json.dumps(document, indent=2, sort_keys=True).encode("utf-8") + b"\n"
            store.write_bytes(environment_dir / file_name, payload)

        journal = open_run_journal(state_root, cluster_uid, namespace_uid)
        journal.begin_run("example", run_id=UUID(run_id))
        effect = SimpleNamespace(
            action="patch_deployment",
            target=ObjectRef(
                api_version="apps/v1",
                kind="Deployment",
                name="example-deployment",
                namespace="example",
                scope=ObjectScope.NAMESPACED,
                uid=None,
                resource_version=None,
            ),
            cleanup_of=None,
        )
        operation_id = journal.record_intent(
            effect,
            operation_class=OperationClass.EXPERIMENT,
        )

        journal_payload = json.loads((environment_dir / "journal.json").read_text(encoding="utf-8"))
        assert journal_payload["schema_version"] == 3
        assert journal_payload["version"] == 3
        for field, value in common.items():
            assert journal_payload[field] == value
        assert journal_payload["operations"][0]["operation_id"] == str(operation_id)
        assert journal_payload["operations"][0]["state"] == "in_progress"

        report = check_run_consistency(
            state_root,
            cluster_uid=cluster_uid,
            namespace_uid=namespace_uid,
            run_id=run_id,
            profile_digest=profile_digest,
        )
        assert report.consistent, report.problems

        reopened = open_run_journal(state_root, cluster_uid, namespace_uid)
        reopened.begin_run("example", run_id=UUID(run_id))
        assert len(reopened.load_state().runs) == 1
        with pytest.raises(JournalStateError, match="run selection mismatch"):
            reopened.begin_run(
                "example",
                run_id=UUID("00000000-0000-4000-8000-000000000002"),
            )

    def test_environment_journal_rejects_missing_file(self, tmp_path: Path) -> None:
        state_root = tmp_path / "state"
        cluster_uid = "cluster-uid-example"
        namespace_uid = "namespace-uid-example"
        StateStore(state_root).ensure_environment_dir(cluster_uid, namespace_uid)

        with pytest.raises(JournalStateError, match="missing or unreadable"):
            open_run_journal(state_root, cluster_uid, namespace_uid)
