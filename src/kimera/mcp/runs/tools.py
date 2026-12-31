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

from collections.abc import Callable, Mapping
from typing import Final

from pydantic import BaseModel, ConfigDict, Field

from .client import RunClient, RunRequest
from .identity import VerifiedClaims, derive_subject

DEFAULT_PAGE_SIZE: Final = 20
# ponytail: one fixed page cap, add a cursor when a client needs more than one page.
MAX_PAGE_SIZE: Final = 100


class PlanMismatchError(Exception):
    """Raised when the caller's plan digest differs from the operator's digest."""


class _RunRef(BaseModel):
    model_config = ConfigDict(frozen=True)

    run_id: str = Field(min_length=1)


class _WatchRequest(_RunRef):
    limit: int = Field(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE)


class RunTools:
    """Run lifecycle tools over a RunClient. The subject comes from derive_subject only."""

    def __init__(
        self,
        client: RunClient,
        *,
        server_subject: str | None,
        claims_provider: Callable[[], VerifiedClaims | None],
    ) -> None:
        """Bind the run client and the identity sources of one session."""
        self._client = client
        self._server_subject = server_subject
        self._claims_provider = claims_provider

    def _subject(self, arguments: Mapping[str, object]) -> str:
        return derive_subject(
            server_subject=self._server_subject,
            claims=self._claims_provider(),
            tool_arguments=arguments,
        )

    def plan_run(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """Return the plan digest the operator computes for a request."""
        self._subject(arguments)
        request = RunRequest.model_validate(arguments)
        return {"plan_digest": self._client.plan(request)}

    def create_run(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """Create a run whose caller-supplied plan digest the operator has confirmed."""
        subject = self._subject(arguments)
        request = RunRequest.model_validate(arguments)
        planned = self._client.plan(request)
        if planned != request.plan_digest:
            raise PlanMismatchError(
                f"plan digest mismatch: caller {request.plan_digest}, operator {planned}"
            )
        record = self._client.create(request)
        if request.approval_ref is not None:
            return {"status": "created", "run_id": record.run_id, "plan_digest": planned}
        return {
            "status": "awaiting_out_of_band_approval",
            "run_id": record.run_id,
            "plan_digest": planned,
            "subject": subject,
        }

    def get_run(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """Return the current record of a run by its durable run ID."""
        self._subject(arguments)
        ref = _RunRef.model_validate(arguments)
        return self._client.get(ref.run_id).model_dump(mode="json")

    def watch_run(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """Return up to limit observed records and whether more remain."""
        self._subject(arguments)
        request = _WatchRequest.model_validate(arguments)
        # ponytail: waits for limit+1 events; a live watch needs a timeout before production use.
        records: list[dict[str, object]] = []
        for record in self._client.watch(request.run_id):
            if len(records) == request.limit:
                return {"records": records, "has_more": True}
            records.append(record.model_dump(mode="json"))
        return {"records": records, "has_more": False}

    def suspend_run(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """Set spec.suspend on a run and return its record."""
        self._subject(arguments)
        ref = _RunRef.model_validate(arguments)
        return self._client.suspend(ref.run_id).model_dump(mode="json")

    def cancel_run(self, arguments: Mapping[str, object]) -> dict[str, object]:
        """Set spec.cancel on a run and return its record."""
        self._subject(arguments)
        ref = _RunRef.model_validate(arguments)
        return self._client.cancel(ref.run_id).model_dump(mode="json")
