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

import re
from datetime import timedelta
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from kimera.container.assessment.multi_provider import Observation
from kimera.domain.evidence_graph import _Instant, _Text
from kimera.domain.provider_capabilities import EvidenceKind, ProviderDescriptor, ProviderHealth

VERSION = "1.3.0"
Family = Literal[
    "process_exec",
    "process_exit",
    "process_kprobe",
    "process_tracepoint",
    "process_uprobe",
    "process_lsm",
    "process_loader",
]
_Filter = Annotated[_Text, Field(max_length=256)]
_Time = Annotated[_Instant, Field(strict=True)]
_Status = Literal["AVAILABLE", "INCONCLUSIVE", "UNAVAILABLE"]


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", revalidate_instances="always")


class _Source(_Record):
    environment: _Filter
    node: _Filter
    cluster_name: _Filter | None = None


class ExportRequest(_Source):
    """Exact source and workload selectors for a half-open observation interval."""

    family: Family
    namespace: _Filter | None = None
    workload: _Filter | None = None
    workload_kind: _Filter | None = None
    pod: _Filter | None = None
    container: _Filter | None = None
    start: _Time
    end: _Time
    max_record_bytes: int = Field(default=256 * 1024, ge=1, le=1024**2, strict=True)
    max_bytes: int = Field(default=4 * 1024**2, ge=1, le=16 * 1024**2, strict=True)
    max_records: int = Field(default=2048, ge=1, le=10_000, strict=True)
    max_per_second: int = Field(default=1024, ge=1, le=10_000, strict=True)
    max_reopens: int = Field(default=2, ge=0, le=4, strict=True)
    backoff_ms: int = Field(default=25, ge=1, le=250, strict=True)

    @model_validator(mode="after")
    def _interval(self) -> Self:
        if not timedelta() < self.end - self.start <= timedelta(days=31):
            raise ValueError("interval must be positive and at most 31 days")
        return self


class Capabilities(_Source):
    """Recorded producer facts for the requested node during the export interval."""

    installed: Annotated[bool, Field(strict=True)] | None = None
    version: _Filter | None = None
    enabled_families: Annotated[frozenset[_Filter], Field(max_length=64)] | None = None
    kernel_release: _Filter | None = None
    btf: Annotated[bool, Field(strict=True)] | None = None
    required_features: Annotated[bool, Field(strict=True)] | None = None


class CapabilityResult(_Record):
    """Assessment of the supplied node facts and local file availability."""

    status: _Status
    gaps: tuple[str, ...]
    evidence: Capabilities | None
    descriptor: ProviderDescriptor


class ExportResult(_Record):
    """Native envelopes and scoped assessment observations in export order."""

    request: ExportRequest
    capability: CapabilityResult
    events: tuple[dict[str, object], ...]
    observations: tuple[Observation, ...]
    gaps: tuple[str, ...]


def _capability(
    request: ExportRequest, facts: Capabilities | None, source_available: bool
) -> CapabilityResult:
    unavailable = [] if source_available else ["source_unavailable"]
    unknown: list[str] = []
    if facts and (facts.environment, facts.node, facts.cluster_name) != (
        request.environment,
        request.node,
        request.cluster_name,
    ):
        unknown.append("capability_scope_mismatch")
        bound = None
    else:
        bound = facts
    kernel = bound.kernel_release if bound else None
    parsed = re.fullmatch(r"([0-9]+)\.([0-9]+)(?:\.[0-9]+)*(?:[-+][\w.+-]+)?", kernel or "")
    version = bound.version if bound else None
    checks = (
        ("installation", "not_installed", bound.installed if bound else None),
        (
            "version",
            "unsupported_version",
            version.removeprefix("v") == VERSION if version else None,
        ),
        (
            "kernel",
            "unsupported_kernel",
            (int(parsed[1]), int(parsed[2])) >= (4, 19) if parsed else None,
        ),
        ("btf", "missing_btf", bound.btf if bound else None),
        ("features", "missing_features", bound.required_features if bound else None),
        (
            "families",
            "family_disabled",
            request.family in bound.enabled_families
            if bound and bound.enabled_families is not None
            else None,
        ),
    )
    for name, failure, supported in checks:
        if supported is None:
            unknown.append("unknown_" + name)
        elif not supported:
            unavailable.append(failure)
    status: _Status = "UNAVAILABLE" if unavailable else "INCONCLUSIVE" if unknown else "AVAILABLE"
    return CapabilityResult(
        status=status,
        gaps=tuple(unavailable + unknown),
        evidence=facts,
        descriptor=ProviderDescriptor(
            source="tetragon",
            environment=request.environment,
            version=f"tetragon-json-schema/{VERSION}",
            health={
                "AVAILABLE": ProviderHealth.HEALTHY,
                "INCONCLUSIVE": ProviderHealth.DEGRADED,
                "UNAVAILABLE": ProviderHealth.UNAVAILABLE,
            }[status],
            capabilities=frozenset({EvidenceKind.RUNTIME_EVENTS})
            if status == "AVAILABLE"
            else frozenset(),
        ),
    )
