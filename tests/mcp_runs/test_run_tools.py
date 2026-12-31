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

import pytest
from pydantic import ValidationError

from kimera.mcp.runs.client import RunRecord, RunRequest
from kimera.mcp.runs.identity import IdentityError, VerifiedClaims
from kimera.mcp.runs.tools import MAX_PAGE_SIZE, PlanMismatchError, RunTools

PLAN_DIGEST = "a" * 64
RECIPE_DIGEST = "b" * 64
DEADLINE = datetime(2027, 1, 1, tzinfo=UTC)
WORKLOAD_UID = "3f2c9d0e-1a2b-4c3d-8e4f-5a6b7c8d9e0f"


class FakeRunClient:
    """Serves canned records and records only writes. No cluster access."""

    def __init__(self, *, events: list[RunRecord] | None = None) -> None:
        self.events = events or []
        self.runs: dict[str, RunRecord] = {}
        self.writes: list[tuple[str, str]] = []

    def plan(self, request: RunRequest) -> str:
        return PLAN_DIGEST

    def create(self, request: RunRequest) -> RunRecord:
        run_id = f"run-{len(self.runs) + 1:04d}"
        record = RunRecord(
            run_id=run_id, plan_digest=request.plan_digest, deadline=request.deadline
        )
        self.runs[run_id] = record
        self.writes.append(("create", run_id))
        return record

    def get(self, run_id: str) -> RunRecord:
        return self.runs[run_id]

    def watch(self, run_id: str) -> Iterator[RunRecord]:
        yield from self.events

    def suspend(self, run_id: str) -> RunRecord:
        record = self.runs[run_id].model_copy(update={"suspend": True})
        self.runs[run_id] = record
        self.writes.append(("suspend", run_id))
        return record

    def cancel(self, run_id: str) -> RunRecord:
        record = self.runs[run_id].model_copy(update={"cancel": True})
        self.runs[run_id] = record
        self.writes.append(("cancel", run_id))
        return record


def _arguments(plan_digest: str = PLAN_DIGEST) -> dict[str, object]:
    return {
        "namespace": "unguard",
        "recipe_ref": "unguard-egress",
        "recipe_digest": RECIPE_DIGEST,
        "plan_digest": plan_digest,
        "target": {
            "namespaces": [
                {
                    "name": "unguard",
                    "workloads": [{"kind": "Deployment", "name": "orders", "uid": WORKLOAD_UID}],
                }
            ]
        },
        "deadline": DEADLINE.isoformat(),
    }


def _tools(client: FakeRunClient) -> RunTools:
    return RunTools(
        client,
        server_subject="svc-kimera",
        claims_provider=lambda: VerifiedClaims(sub="alice@example.com"),
    )


def test_create_sets_plan_digest_and_never_mutates_cluster_directly() -> None:
    client = FakeRunClient()
    result = _tools(client).create_run(_arguments())
    assert result["plan_digest"] == PLAN_DIGEST
    assert client.writes == [("create", "run-0001")]


def test_create_rejects_caller_plan_digest_mismatch() -> None:
    client = FakeRunClient()
    with pytest.raises(PlanMismatchError):
        _tools(client).create_run(_arguments(plan_digest="c" * 64))
    assert client.writes == []


def test_tool_rejects_identity_argument() -> None:
    client = FakeRunClient()
    with pytest.raises(IdentityError, match="subject"):
        _tools(client).get_run({"run_id": "run-0001", "subject": "mallory"})


def test_run_id_is_the_durable_handle_across_reconnect() -> None:
    client = FakeRunClient()
    run_id = str(_tools(client).create_run(_arguments())["run_id"])
    reconnected = _tools(client)
    record = reconnected.get_run({"run_id": run_id})
    assert record["run_id"] == run_id
    assert record["plan_digest"] == PLAN_DIGEST


def test_cancel_maps_to_spec_cancel() -> None:
    client = FakeRunClient()
    tools = _tools(client)
    run_id = str(tools.create_run(_arguments())["run_id"])
    result = tools.cancel_run({"run_id": run_id})
    assert result["cancel"] is True
    assert result["suspend"] is False
    assert client.writes[-1] == ("cancel", run_id)


def test_list_results_are_paginated_and_size_capped() -> None:
    events = [
        RunRecord(run_id="run-0001", plan_digest=PLAN_DIGEST, deadline=DEADLINE)
        for _ in range(MAX_PAGE_SIZE + 50)
    ]
    tools = _tools(FakeRunClient(events=events))
    page = tools.watch_run({"run_id": "run-0001", "limit": MAX_PAGE_SIZE})
    records = page["records"]
    assert isinstance(records, list)
    assert len(records) == MAX_PAGE_SIZE
    assert page["has_more"] is True
    with pytest.raises(ValidationError):
        tools.watch_run({"run_id": "run-0001", "limit": MAX_PAGE_SIZE + 1})
