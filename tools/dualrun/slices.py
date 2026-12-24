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

"""The vertical-slice migration registry.

The harness models slice coverage declaratively: each slice of the migration
sequence declares its disposition (migrate or retain), the Go driver that
implements it once one exists, and the contract tests that pin its frozen
surfaces. A scenario whose slice names no Go driver reports ``unmigrated`` —
which is the honest difference report while the operator executes nothing.
"""

from enum import StrEnum
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field


class Disposition(StrEnum):
    """Whether the slice converts to the Go path or stays in Python."""

    MIGRATE = "migrate"
    RETAIN = "retain"


class SliceKind(StrEnum):
    """The architectural tier the slice belongs to."""

    VALIDATION_FAMILY = "validation-family"
    EXECUTION_PATH = "execution-path"
    SURFACE = "surface"


class Slice(BaseModel):
    """One vertical slice of the migration sequence."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    order: int
    kind: SliceKind
    disposition: Disposition
    summary: str
    wave: str
    depends_on: list[str] = []
    go_driver: str | None = None
    contract_tests: list[str] = Field(min_length=1)


def load_slices(path: Path) -> list[Slice]:
    """Load and validate the slice registry, in declared migration order."""
    document = yaml.safe_load(path.read_text())
    if not isinstance(document, dict) or document.get("version") != 1:
        raise ValueError(f"{path}: expected a version-1 slice registry")
    slices = [Slice.model_validate(entry) for entry in document["slices"]]
    ids = [slice_.id for slice_ in slices]
    if len(ids) != len(set(ids)):
        raise ValueError(f"{path}: duplicate slice ids")
    known = set(ids)
    for slice_ in slices:
        unknown = set(slice_.depends_on) - known
        if unknown:
            raise ValueError(f"{path}: {slice_.id} depends on unknown slices {sorted(unknown)}")
    return slices
