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

from collections.abc import Iterator
from datetime import UTC, datetime

from kimera.mcp.runs.client import RunRecord, RunRequest
from kimera.mcp.runs.tools import RunTools

PLAN_DIGEST = "a" * 64
DEADLINE = datetime(2027, 1, 1, tzinfo=UTC)


class CreateOnlyRunClient:
    """Accepts plan and create. Any other call fails the test."""

    def __init__(self) -> None:
        self.created: list[RunRequest] = []

    def plan(self, request: RunRequest) -> str:
        return PLAN_DIGEST

    def create(self, request: RunRequest) -> RunRecord:
        self.created.append(request)
        return RunRecord(run_id="run-0001", plan_digest=request.plan_digest, deadline=DEADLINE)

    def get(self, run_id: str) -> RunRecord:
        raise AssertionError("unexpected get")

    def watch(self, run_id: str) -> Iterator[RunRecord]:
        raise AssertionError("unexpected watch")

    def suspend(self, run_id: str) -> RunRecord:
        raise AssertionError("unexpected suspend")

    def cancel(self, run_id: str) -> RunRecord:
        raise AssertionError("unexpected cancel")


def _arguments(**overrides: object) -> dict[str, object]:
    args: dict[str, object] = {
        "namespace": "unguard",
        "recipe_ref": "unguard-egress",
        "recipe_digest": "b" * 64,
        "plan_digest": PLAN_DIGEST,
        "target": {"namespaces": [{"name": "unguard"}]},
        "deadline": DEADLINE.isoformat(),
    }
    args.update(overrides)
    return args


def test_no_elicitation_degrades_to_out_of_band_approval() -> None:
    client = CreateOnlyRunClient()
    tools = RunTools(client, server_subject="svc-kimera", claims_provider=lambda: None)
    result = tools.create_run(_arguments())
    assert result["status"] == "awaiting_out_of_band_approval"
    assert result["subject"] == "svc-kimera"
    assert result["plan_digest"] == PLAN_DIGEST
    assert client.created[0].approval_ref is None


def test_attached_approval_reports_created_without_out_of_band_step() -> None:
    client = CreateOnlyRunClient()
    tools = RunTools(client, server_subject="svc-kimera", claims_provider=lambda: None)
    result = tools.create_run(_arguments(approval_ref="approval-0001"))
    assert result["status"] == "created"
    assert "subject" not in result
