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
from typing import Annotated, Literal, Self

from pydantic import Field, JsonValue, model_validator

from kimera.container.assessment.multi_provider import Observation
from kimera.domain.evidence_graph import _Instant, _Record, _Text

LABEL = r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?"
NAME = re.compile(rf"{LABEL}(?:\.{LABEL})*")
INSTANCE_ID = re.compile(
    r"apiVersion-[^/]+(?:/[^/]+)?/namespace-([^/]+)/kind-([^/]+)/name-([^/]+)/[^/]+Name-([^/]+)"
)
WLID = re.compile(r"wlid://cluster-[^/]+/namespace-([^/]+)/([^-\/]+)-([^/]+)")
Namespace = Annotated[str, Field(pattern=rf"^{LABEL}$", max_length=63)]
ObjectName = Annotated[str, Field(pattern=rf"^{NAME.pattern}$", max_length=253)]
Digest = Annotated[
    str, Field(pattern=r"^(sha256:[a-f0-9]{64}|sha384:[a-f0-9]{96}|sha512:[a-f0-9]{128})$")
]
Learning = Literal["COMPLETE", "PARTIAL", "UNKNOWN"]


class ProfileCapture(_Record):
    """Collector's scan-time record of the profile version used and the interval it covered."""

    profile_uid: _Text
    profile_version: _Text
    manifest_uid: _Text
    manifest_version: _Text
    report_created_at: _Text
    start: _Instant
    end: _Instant

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.end <= self.start:
            raise ValueError("the captured interval must have positive duration")
        return self


class RelevancyRequest(_Record):
    """A single container revision and package, with an explicit namespace allowlist."""

    environment: _Text
    namespace: Namespace
    summary_name: ObjectName
    allowed_namespaces: frozenset[Namespace]
    wlid: _Text
    instance_id: _Text
    template_hash: _Text | None = None
    container: _Text
    image_digest: Digest
    advisory: _Text
    purl: _Text | None = None
    package: _Text | None = None
    version: _Text | None = None
    profile_name: ObjectName | None = None
    read_rollup: bool = False
    read_sbom: bool = False
    capture: ProfileCapture | None = None
    max_reads: int = Field(default=6, ge=0, le=6, strict=True)
    max_records: int = Field(default=10000, ge=0, le=100000, strict=True)
    max_bytes: int = Field(default=16 << 20, ge=0, le=64 << 20, strict=True)
    timeout_seconds: float = Field(default=10, ge=0, le=30, allow_inf_nan=False)

    @model_validator(mode="after")
    def _identity(self) -> Self:
        if (self.package is None) != (self.version is None) or not (self.package or self.purl):
            raise ValueError("provide a purl or both package and version")
        workload, instance = WLID.fullmatch(self.wlid), INSTANCE_ID.fullmatch(self.instance_id)
        if (
            not workload
            or not instance
            or workload[1] != self.namespace
            or instance[1] != self.namespace
            or instance[4] != self.container
        ):
            raise ValueError("workload and instance IDs must match the namespace and container")
        return self


class RelevancyResult(_Record):
    """Named native documents, diagnostics and the corresponding assessment observations."""

    documents: dict[str, dict[str, JsonValue]]
    gaps: tuple[str, ...]
    severities: dict[str, JsonValue]
    learning: Learning
    observations: tuple[Observation, ...]
