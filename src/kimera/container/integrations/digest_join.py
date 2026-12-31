# Copyright 2026 Dynatrace LLC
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

from collections import defaultdict
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from itertools import groupby
from typing import Literal

from pydantic import AwareDatetime, BaseModel

from kimera.container.integrations.trivy_importer import ImportedReport
from kimera.domain.workload_identity import WorkloadIdentity

_UnmatchedReason = Literal["missing_registry_digest", "no_eligible_match"]
_Scope = tuple[str | None, str | None, str | None]


class FindingJoin(BaseModel, frozen=True):
    """Matches for one JSON pointer in the original report."""

    source_pointer: str
    matches: tuple[WorkloadIdentity, ...]
    unmatched_reason: _UnmatchedReason | None
    inventory_observed_at: AwareDatetime | None


class JoinedReport(BaseModel, frozen=True):
    """Import provenance and one outcome per finding in original report order."""

    report_sha256: str
    producer_sha256: str
    producer_version: str
    db_version: int
    db_updated_at: str
    schema_version: int
    cluster: str | None
    artifact_name: str | None
    as_of: AwareDatetime
    findings: tuple[FindingJoin, ...]


def _scopes(cluster: str | None, obs: WorkloadIdentity) -> Iterator[_Scope]:
    if cluster is None:
        yield None, None, None
    elif obs.cluster == cluster:
        yield obs.namespace, "Pod", obs.pod_name
        if obs.workload_kind != "Pod":
            yield obs.namespace, obs.workload_kind, obs.workload_name


def _current_containers(
    pods: dict[tuple[str, str, str], list[WorkloadIdentity]],
) -> Iterator[WorkloadIdentity]:
    for pod in sorted(pods):
        history = pods[pod]
        # The offset spelling breaks ties between otherwise identical source observations.
        history.sort(
            key=lambda o: (o.observed_at, o.container_name, o.observed_at.isoformat()), reverse=True
        )
        current_uid = history[0].pod_uid
        seen: set[str] = set()
        for _, simultaneous in groupby(history, key=lambda o: o.observed_at):
            batch = list(simultaneous)
            if any(o.pod_uid != current_uid for o in batch):
                break
            for name, tied in groupby(batch, key=lambda o: o.container_name):
                if name in seen:
                    continue
                seen.add(name)
                first, *others = tied
                if all(o == first for o in others):
                    yield first


def join_workload_findings(
    report: ImportedReport, observations: Iterable[WorkloadIdentity], *, as_of: datetime
) -> JoinedReport:
    """Join registry digests to the last observed container states at or before an aware cutoff."""
    if as_of.utcoffset() is None:
        raise ValueError("as_of must be timezone-aware")

    pods: dict[tuple[str, str, str], list[WorkloadIdentity]] = defaultdict(list)
    latest: dict[_Scope, datetime] = {}
    for obs in observations:
        if obs.observed_at > as_of:
            continue
        pods[obs.cluster, obs.namespace, obs.pod_name].append(obs)
        for scope in _scopes(report.cluster, obs):
            if scope not in latest or obs.observed_at > latest[scope]:
                latest[scope] = obs.observed_at.astimezone(UTC)

    by_scope: dict[tuple[_Scope, str | None], list[WorkloadIdentity]] = defaultdict(list)
    for obs in _current_containers(pods):
        if digest := obs.registry_digest:
            for scope in _scopes(report.cluster, obs):
                by_scope[scope, digest].append(obs)

    findings: list[FindingJoin] = []
    for finding in report.findings:
        scope = (finding.namespace, finding.resource_kind, finding.resource_name)
        matches = tuple(by_scope.get((scope, finding.registry_digest), ()))
        reason: _UnmatchedReason = (
            "missing_registry_digest" if finding.registry_digest is None else "no_eligible_match"
        )
        findings.append(
            FindingJoin(
                source_pointer=finding.source_pointer,
                matches=matches,
                unmatched_reason=None if matches else reason,
                inventory_observed_at=latest.get(scope),
            )
        )
    return JoinedReport(
        report_sha256=report.report_sha256,
        producer_sha256=report.producer_sha256,
        producer_version=report.producer_version,
        db_version=report.db_version,
        db_updated_at=report.db_updated_at,
        schema_version=report.schema_version,
        cluster=report.cluster,
        artifact_name=report.artifact_name,
        as_of=as_of,
        findings=tuple(findings),
    )
