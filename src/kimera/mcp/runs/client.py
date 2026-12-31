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
from typing import Protocol

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

DIGEST_PATTERN = r"^[0-9a-f]{64}$"
RECIPE_REF_PATTERN = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$"
UID_PATTERN = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"


class WorkloadRef(BaseModel):
    """One exact workload target pinned by object UID."""

    model_config = ConfigDict(frozen=True)

    kind: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=253)
    uid: str = Field(max_length=36, pattern=UID_PATTERN)


class NamespaceTarget(BaseModel):
    """One target namespace and the workloads pinned inside it."""

    model_config = ConfigDict(frozen=True)

    name: str = Field(min_length=1, max_length=63)
    workloads: list[WorkloadRef] = Field(default_factory=list, max_length=8)


class RunTarget(BaseModel):
    """Mutation scope of a run, 1 to 8 namespace entries."""

    model_config = ConfigDict(frozen=True)

    namespaces: list[NamespaceTarget] = Field(min_length=1, max_length=8)


class RunRequest(BaseModel):
    """Inputs that create one ValidationRun object."""

    model_config = ConfigDict(frozen=True)

    namespace: str = Field(min_length=1, description="Namespace that holds the ValidationRun.")
    recipe_ref: str = Field(
        min_length=1,
        max_length=253,
        pattern=RECIPE_REF_PATTERN,
        description="Recipe the run executes.",
    )
    recipe_digest: str = Field(pattern=DIGEST_PATTERN, description="SHA-256 of the recipe.")
    plan_digest: str = Field(pattern=DIGEST_PATTERN, description="SHA-256 of the plan.")
    target: RunTarget = Field(description="Mutation scope, workloads pinned by UID.")
    deadline: AwareDatetime = Field(description="Run lifetime bound, timezone-aware.")
    approval_ref: str | None = Field(
        default=None, description="ValidationApproval name, set once attached."
    )


class RunRecord(BaseModel):
    """Observed state of one ValidationRun object."""

    model_config = ConfigDict(frozen=True)

    run_id: str = Field(min_length=1, description="ValidationRun object name, the durable handle.")
    plan_digest: str = Field(pattern=DIGEST_PATTERN)
    deadline: AwareDatetime
    suspend: bool = False
    cancel: bool = False


class RunClient(Protocol):
    """Lifecycle operations over ValidationRun objects."""

    def plan(self, request: RunRequest) -> str:
        """Return the plan digest for the request without creating a run."""

    def create(self, request: RunRequest) -> RunRecord:
        """Create a ValidationRun and return its record."""

    def get(self, run_id: str) -> RunRecord:
        """Return the current record of a run."""

    def watch(self, run_id: str) -> Iterator[RunRecord]:
        """Yield a record on each observed change of a run."""

    def suspend(self, run_id: str) -> RunRecord:
        """Set spec.suspend to true and return the record."""

    def cancel(self, run_id: str) -> RunRecord:
        """Set spec.cancel to true and return the record."""
