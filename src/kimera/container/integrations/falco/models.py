# Copyright 2026 Dynatrace LLC
# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
from typing import Annotated, Self

from pydantic import Field, StrictBool, model_validator

from kimera.container.assessment.multi_provider import Observation
from kimera.domain.evidence_graph import ProviderRef, _Instant, _Record, _Text
from kimera.domain.provider_capabilities import ProviderDescriptor

FALCO_VERSION = "0.40.0"
_Count = Annotated[int, Field(ge=0, strict=True)]
_Positive = Annotated[int, Field(gt=0, strict=True)]


class FalcoRequest(_Record):
    """Select one Pod instance in a half-open UTC event-time interval."""

    cluster_uid: _Text
    namespace: _Text
    pod_uid: _Text
    start: _Instant
    end: _Instant

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.end <= self.start:
            raise ValueError("end must follow start")
        return self


class RetainedFile(_Record):
    """File provenance supplied by the archive owner, independent of the requested Pod."""

    path: Path
    cluster_uid: _Text | None = None
    run_id: _Text | None = None
    falco_version: _Text | None = None
    rules_version: _Text | None = None
    driver_schema_version: _Text | None = None
    retained_from: _Instant | None = None
    retained_until: _Instant | None = None
    flushed_through: _Instant | None = None
    buffered: StrictBool | None = None
    dropped_events: _Count | None = None
    arrivals: dict[_Positive, _Instant] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.retained_from and self.retained_until and self.retained_until <= self.retained_from:
            raise ValueError("retained_until must follow retained_from")
        return self


class ReadLimits(_Record):
    """Total file, byte and physical line budgets, plus a per-line parsing limit."""

    max_files: _Positive = 32
    max_bytes: _Positive = 8 * 1024 * 1024
    max_rows: _Positive = 10_000
    max_line_bytes: _Positive = 256 * 1024


class Gap(_Record):
    """Reason and source location for incomplete evidence."""

    reason: str
    path: Path | None = None
    line: int | None = None
    start: _Instant | None = None
    end: _Instant | None = None
    reported_at: _Instant | None = None
    dropped_events: _Count | None = None


class AlertCopy(_Record):
    """One physical line and its optional independently recorded file arrival time."""

    path: Path
    line: int
    sha256: str
    arrived_at: _Instant | None
    delivery_delay_ns: int | None


class FalcoAlert(_Record):
    """Native syscall alert with nanosecond event time and retained copies."""

    ref: ProviderRef
    source: str
    hostname: str
    rule: str
    priority: str
    namespace: str
    pod_uid: str
    event_time: str
    event_number: int | None
    run_id: str | None
    falco_version: str
    rules_version: str | None
    driver_schema_version: str | None
    copies: tuple[AlertCopy, ...]


class FalcoResult(_Record):
    """Native records and assessment observations from one bounded read."""

    provider: ProviderDescriptor
    formatter_revision: str = "ce4b4408988dc0be4aaff4bb06aa184ee1f14da3"
    files: tuple[RetainedFile, ...]
    alerts: tuple[FalcoAlert, ...]
    gaps: tuple[Gap, ...]
    observations: tuple[Observation, ...]
