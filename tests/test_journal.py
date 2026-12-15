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
from typing import Any
from unittest.mock import patch

from kimera.container.core.journal import (
    cleanup_matching,
    load_state,
    pending_operations,
    record_applied,
    record_intent,
)
from kimera.domain.journal import JournalDocument, OperationState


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

    def test_state_file_is_valid_json(self, tmp_path: Path) -> None:
        with _patch_state_path(tmp_path):
            record_intent("make_vulnerable", "test", "svc", "ns")
            state_file = tmp_path / ".kimera-state.json"
            data = json.loads(state_file.read_text())
        assert data["version"] == 2
        assert "operations" in data
        assert "runs" in data
