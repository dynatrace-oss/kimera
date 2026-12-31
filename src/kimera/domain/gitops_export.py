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

import json
from collections.abc import Sequence
from difflib import unified_diff
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

PATCH_NAME: Final = "change.patch"
BODY_NAME: Final = "pull_request_body.md"
_MAX_PARAMETERS: Final = 32


class ChangeKind(StrEnum):
    """Closed change-set vocabulary, mirroring controller ChangeKind."""

    PATCH_DEPLOYMENT = "PatchDeployment"
    CREATE_OWNED_OBJECT = "CreateOwnedObject"
    DELETE_OWNED_OBJECT = "DeleteOwnedObject"
    PATCH_NAMESPACE_LABELS = "PatchNamespaceLabels"


class Parameter(BaseModel):
    """One name/value pair, constrained like the controller apicommon.Parameter."""

    model_config = ConfigDict(frozen=True)

    name: Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z][A-Za-z0-9_.-]*$")]
    value: Annotated[str, Field(max_length=1024)]


class ChangeSetEntry(BaseModel):
    """One typed change with its bounded parameter list."""

    model_config = ConfigDict(frozen=True)

    kind: ChangeKind
    parameters: Annotated[tuple[Parameter, ...], Field(max_length=_MAX_PARAMETERS)] = ()

    @model_validator(mode="after")
    def _unique_names(self) -> Self:
        names = [parameter.name for parameter in self.parameters]
        if len(names) != len(set(names)):
            raise ValueError("parameter names must be unique")
        return self


def _entry_path(index: int, entry: ChangeSetEntry) -> str:
    return f"changes/{index:03d}-{entry.kind.value}.json"


def _entry_lines(entry: ChangeSetEntry) -> list[str]:
    document = {
        "kind": entry.kind.value,
        "parameters": [parameter.model_dump() for parameter in entry.parameters],
    }
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").splitlines(keepends=True)


def _render_patch(entries: Sequence[ChangeSetEntry]) -> str:
    return "".join(
        "".join(
            unified_diff(
                [],
                _entry_lines(entry),
                fromfile="/dev/null",
                tofile=f"b/{_entry_path(index, entry)}",
            )
        )
        for index, entry in enumerate(entries, start=1)
    )


def _render_body(entries: Sequence[ChangeSetEntry]) -> str:
    rows = "\n".join(
        f"{index}. `{entry.kind.value}`, {len(entry.parameters)} parameter(s), "
        f"file `{_entry_path(index, entry)}`"
        for index, entry in enumerate(entries, start=1)
    )
    return (
        "# Remediation change set\n\n"
        f"`{PATCH_NAME}` adds {len(entries)} change file(s). Apply it with `git apply`.\n\n"
        f"{rows}\n"
    )


def export_change_set(entries: Sequence[ChangeSetEntry], out_dir: Path) -> tuple[Path, Path]:
    """Write the patch and pull-request body for a change set into an existing directory.

    Raises:
        ValueError: If the change set is empty.
        FileExistsError: If either output file already exists. Neither file is left behind.
    """
    if not entries:
        raise ValueError("change set is empty")
    patch_path = out_dir / PATCH_NAME
    body_path = out_dir / BODY_NAME
    patch_text = _render_patch(entries)
    body_text = _render_body(entries)
    patch_file = patch_path.open("x", encoding="utf-8")
    try:
        body_file = body_path.open("x", encoding="utf-8")
    except FileExistsError:
        patch_file.close()
        patch_path.unlink()
        raise
    with patch_file, body_file:
        patch_file.write(patch_text)
        body_file.write(body_text)
    return patch_path, body_path
