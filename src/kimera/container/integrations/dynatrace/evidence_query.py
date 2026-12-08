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
from datetime import UTC, datetime
from typing import Annotated, Literal, NamedTuple, Self
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    SecretStr,
    field_validator,
    model_validator,
)

from kimera.domain.evidence_graph import ProviderRef
from kimera.domain.provider_capabilities import ProviderDescriptor, ProviderLimits
from kimera.domain.workload_identity import WorkloadIdentity

from .entity_resolver import EntityObservation, resolve_entity

Family = Literal["vulnerability_findings", "runtime_events", "logs", "traces", "problems"]
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]*", re.ASCII)
_Positive = Annotated[int, Field(gt=0, le=2**63 - 1, strict=True)]


def _literal(value: str) -> str:
    if not _IDENTIFIER.fullmatch(value):
        raise ValueError("invalid scope identifier")
    return value


_Identifier = Annotated[str, AfterValidator(_literal)]


class _Record(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", revalidate_instances="always", hide_input_in_errors=True
    )


class EvidenceLimits(_Record):
    """Mandatory operator ceilings, independent of registry and request limits."""

    max_rows: _Positive
    max_bytes: _Positive
    max_elapsed_ms: _Positive
    max_lookback_seconds: _Positive

    def narrow(self, *limits: ProviderLimits) -> Self:
        """Take the lowest declared ceiling, refusing a zero grant."""
        return type(self).model_validate(
            {
                key: min(v for model in (self, *limits) if (v := getattr(model, key)) is not None)
                for key in type(self).model_fields
            }
        )


class EvidenceDeployment(_Record):
    """Trusted grant for one workload, literal bucket and hosted MCP deployment."""

    origin: str
    bearer: SecretStr = Field(repr=False, exclude=True)
    server_name: Annotated[str, Field(pattern=r"\S")]
    server_build: Annotated[str, Field(pattern=r"\S")]
    schema_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    descriptor: ProviderDescriptor
    bucket: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{2,99}$")]
    families: frozenset[Family]
    limits: EvidenceLimits
    scan_limit_gbytes: _Positive
    cluster_uid: _Identifier
    workload: WorkloadIdentity
    observations: tuple[EntityObservation, ...]

    @field_validator("origin")
    @classmethod
    def _https_origin(cls, origin: str) -> str:
        parts = urlsplit(origin)
        if (
            not origin.isascii()
            or not origin.isprintable()
            or re.search(r"[\s\\?#%@]", origin)
            or parts.scheme != "https"
            or not parts.hostname
            or parts.path not in ("", "/")
        ):
            raise ValueError("expected an HTTPS origin")
        return str(HttpUrl(origin)).rstrip("/")

    @field_validator("bearer")
    @classmethod
    def _bearer(cls, bearer: SecretStr) -> SecretStr:
        if not re.fullmatch(r"[a-zA-Z0-9._~+/-]+=*", bearer.get_secret_value()):
            raise ValueError("invalid bearer")
        return bearer

    @model_validator(mode="after")
    def _validate_scope(self) -> Self:
        if self.descriptor.source != "dynatrace":
            raise ValueError("not a Dynatrace deployment")
        for value in (self.workload.namespace, self.workload.pod_uid, self.workload.container_name):
            _literal(value)
        return self


class EvidenceRequest(_Record):
    """One evidence family over an absolute interval in the named environment."""

    environment: str
    family: Family
    start: AwareDatetime
    end: AwareDatetime
    limits: ProviderLimits = Field(default_factory=ProviderLimits)

    @field_validator("start", "end", mode="before")
    @classmethod
    def _instant(cls, value: object) -> object:
        if not isinstance(value, datetime | str):
            raise ValueError("expected a timezone-aware timestamp")
        return value


class _Query(NamedTuple):
    text: str
    entity: ProviderRef
    limits: EvidenceLimits


def _covers_interval(
    deployment: EvidenceDeployment, entity: ProviderRef, start: datetime, end: datetime
) -> bool:
    spans = []
    for row in deployment.observations:
        since, until = max(row.valid_from, start), min(row.valid_until or end, end)
        if since >= until or row.ref.environment != entity.environment:
            continue
        # Test each intersecting observation at a point in its own validity interval.
        workload = deployment.workload.model_copy(update={"observed_at": since})
        match = resolve_entity(workload, environment=entity.environment, observations=(row,))
        if match.candidates and row.ref != entity:
            return False
        if match.selected == entity:
            spans.append((since, until))
    covered = start
    for since, until in sorted(spans):
        if since > covered:
            break
        covered = max(covered, until)
    return covered == end


def _prepare(
    deployment: EvidenceDeployment, request: EvidenceRequest, limits: EvidenceLimits
) -> _Query | str:
    provider = deployment.descriptor
    family = request.family
    if request.environment != provider.environment:
        return "environment_mismatch"
    if provider.health == "unavailable":
        return "provider_unavailable"
    if family not in deployment.families or family not in provider.capabilities:
        return "family_not_granted"
    now = datetime.now(UTC)
    start, end = request.start.astimezone(UTC), request.end.astimezone(UTC)
    if not start < end <= now or (now - start).total_seconds() > limits.max_lookback_seconds:
        return "interval_not_granted"
    workload = deployment.workload
    resolution = resolve_entity(
        workload, environment=request.environment, observations=deployment.observations
    )
    entity = resolution.selected
    if entity is None:
        return f"entity_{resolution.status}"
    if not _IDENTIFIER.fullmatch(entity.native_id):
        return "invalid_native_identifier"
    if not _covers_interval(deployment, entity, start, end):
        return "interval_outside_mapping"
    native = f'"{entity.native_id}"'
    pod = (
        f'k8s.cluster.uid == "{deployment.cluster_uid}" and k8s.namespace.name == "{workload.namespace}"'
        f' and k8s.pod.uid == "{workload.pod_uid}"'
    )
    if family in ("logs", "traces"):
        table = "logs" if family == "logs" else "spans"
        predicate = f'{pod} and k8s.container.name == "{workload.container_name}"'
    elif family == "runtime_events":
        table, predicate = "events", f'event.provider == "KUBERNETES_EVENT" and {pod}'
    elif family == "problems":
        table, predicate = "dt.davis.problems", f"in({native}, affected_entity_ids)"
    else:
        table = "security.events"
        predicate = (
            f'(event.type == "VULNERABILITY_STATE_REPORT_EVENT" and event.level == "ENTITY" and affected_entity.id == {native})'
            f' or (event.type == "VULNERABILITY_FINDING" and dt.source_entity == {native})'
        )
    interval = "/".join(t.isoformat().replace("+00:00", "Z") for t in (start, end))
    return _Query(
        f'fetch {table}, bucket:{{"{deployment.bucket}"}}, timeframe:"{interval}", '
        f"scanLimitGBytes:{deployment.scan_limit_gbytes}\n| filter {predicate}\n| limit {limits.max_rows}",
        entity,
        limits,
    )
