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

from pathlib import Path

import pytest
from pydantic import ValidationError

from kimera.domain.gitops_export import (
    BODY_NAME,
    PATCH_NAME,
    ChangeKind,
    ChangeSetEntry,
    Parameter,
    export_change_set,
)

GOLDEN = Path(__file__).parent / "fixtures" / "gitops_export" / "golden.patch"

ENTRIES = [
    ChangeSetEntry(
        kind=ChangeKind.PATCH_DEPLOYMENT,
        parameters=(
            Parameter(name="namespace", value="shop"),
            Parameter(name="deployment", value="checkout"),
            Parameter(name="container", value="app"),
        ),
    ),
    ChangeSetEntry(
        kind=ChangeKind.CREATE_OWNED_OBJECT,
        parameters=(
            Parameter(name="kind", value="NetworkPolicy"),
            Parameter(name="name", value="checkout-egress"),
        ),
    ),
    ChangeSetEntry(
        kind=ChangeKind.DELETE_OWNED_OBJECT,
        parameters=(
            Parameter(name="kind", value="NetworkPolicy"),
            Parameter(name="name", value="legacy-allow-all"),
        ),
    ),
    ChangeSetEntry(
        kind=ChangeKind.PATCH_NAMESPACE_LABELS,
        parameters=(
            Parameter(name="namespace", value="shop"),
            Parameter(name="key", value="pod-security.kubernetes.io/enforce"),
            Parameter(name="value", value="restricted"),
        ),
    ),
]


def test_export_writes_patch_and_body_only(tmp_path: Path) -> None:
    patch_path, body_path = export_change_set(ENTRIES, tmp_path)

    assert sorted(p.name for p in tmp_path.iterdir()) == sorted([BODY_NAME, PATCH_NAME])
    assert patch_path == tmp_path / PATCH_NAME
    assert body_path == tmp_path / BODY_NAME


def test_export_matches_golden(tmp_path: Path) -> None:
    patch_path, _ = export_change_set(ENTRIES, tmp_path)

    assert patch_path.read_bytes() == GOLDEN.read_bytes()


@pytest.mark.parametrize("existing", [PATCH_NAME, BODY_NAME])
def test_existing_file_is_not_overwritten(tmp_path: Path, existing: str) -> None:
    (tmp_path / existing).write_text("operator notes", encoding="utf-8")

    with pytest.raises(FileExistsError):
        export_change_set(ENTRIES, tmp_path)

    assert (tmp_path / existing).read_text(encoding="utf-8") == "operator notes"
    assert [p.name for p in tmp_path.iterdir()] == [existing]


def test_empty_change_set_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="empty"):
        export_change_set([], tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_duplicate_parameter_names_are_refused() -> None:
    with pytest.raises(ValidationError, match="unique"):
        ChangeSetEntry(
            kind=ChangeKind.PATCH_DEPLOYMENT,
            parameters=(
                Parameter(name="shop", value="a"),
                Parameter(name="shop", value="b"),
            ),
        )
