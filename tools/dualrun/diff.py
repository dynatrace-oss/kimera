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

"""Field-level diff engine for dual-run comparison.

The engine compares two JSON-shaped structures and reports every difference
as a typed field diff with a dotted path. Equality is strict: Python's
``True == 1`` must not hide a boolean-versus-number divergence, so container
equality is decided recursively here rather than by ``==``. ``int`` and
``float`` are one JSON number type. ``None`` is a scalar value, so null
against a non-null scalar is a value difference, not a type difference; type
differences cover every other type-name mismatch. A list whose elements form
the same multiset in a different order yields one ordering diff at the list
path instead of element noise.
"""

import json
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict

from dualrun.observation import Observation


class DiffKind(StrEnum):
    """The typed difference categories the harness reports."""

    VALUE = "value"
    TYPE = "type"
    MISSING_IN_GO = "missing_in_go"
    MISSING_IN_LEGACY = "missing_in_legacy"
    ORDERING = "ordering"


class FieldDiff(BaseModel):
    """One field-level difference between the legacy and the Go observation."""

    model_config = ConfigDict(frozen=True)

    path: str
    kind: DiffKind
    legacy: Any = None
    go: Any = None


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "str"
    if isinstance(value, dict):
        return "dict"
    return "list"


def _strict_equal(legacy: Any, go: Any) -> bool:
    """JSON-semantics equality: numbers unified, bool distinct, containers recursive."""
    if isinstance(legacy, bool) or isinstance(go, bool):
        return bool(type(legacy) is type(go) and legacy == go)
    if isinstance(legacy, (int, float)) and isinstance(go, (int, float)):
        return bool(legacy == go)
    if type(legacy) is not type(go):
        return False
    if isinstance(legacy, dict):
        return legacy.keys() == go.keys() and all(
            _strict_equal(legacy[key], go[key]) for key in legacy
        )
    if isinstance(legacy, list):
        return len(legacy) == len(go) and all(
            _strict_equal(left, right) for left, right in zip(legacy, go, strict=True)
        )
    return bool(legacy == go)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _same_elements_reordered(legacy: list[Any], go: list[Any]) -> bool:
    if len(legacy) != len(go) or _strict_equal(legacy, go):
        return False
    remaining = [_canonical(item) for item in go]
    for item in legacy:
        encoded = _canonical(item)
        if encoded not in remaining:
            return False
        remaining.remove(encoded)
    return not remaining


def diff_structures(legacy: Any, go: Any, path: str = "") -> list[FieldDiff]:
    """Diff two JSON-shaped structures, returning one entry per differing field.

    Dict keys join with dots, list indices with ``[i]``. A key absent on one
    side is missing-key, never a null-versus-value ambiguity; an explicit
    ``None`` is a scalar value.
    """
    if _strict_equal(legacy, go):
        return []
    if isinstance(legacy, dict) and isinstance(go, dict):
        diffs: list[FieldDiff] = []
        for key in sorted(legacy.keys() - go.keys()):
            child = f"{path}.{key}" if path else key
            diffs.append(FieldDiff(path=child, kind=DiffKind.MISSING_IN_GO, legacy=legacy[key]))
        for key in sorted(go.keys() - legacy.keys()):
            child = f"{path}.{key}" if path else key
            diffs.append(FieldDiff(path=child, kind=DiffKind.MISSING_IN_LEGACY, go=go[key]))
        for key in sorted(legacy.keys() & go.keys()):
            child = f"{path}.{key}" if path else key
            diffs.extend(diff_structures(legacy[key], go[key], child))
        return diffs
    if isinstance(legacy, list) and isinstance(go, list):
        if _same_elements_reordered(legacy, go):
            return [FieldDiff(path=path, kind=DiffKind.ORDERING, legacy=legacy, go=go)]
        diffs = []
        for index in range(max(len(legacy), len(go))):
            child = f"{path}[{index}]"
            if index >= len(legacy):
                diffs.append(FieldDiff(path=child, kind=DiffKind.MISSING_IN_LEGACY, go=go[index]))
            elif index >= len(go):
                diffs.append(
                    FieldDiff(path=child, kind=DiffKind.MISSING_IN_GO, legacy=legacy[index])
                )
            else:
                diffs.extend(diff_structures(legacy[index], go[index], child))
        return diffs
    if legacy is not None and go is not None and _type_name(legacy) != _type_name(go):
        return [FieldDiff(path=path, kind=DiffKind.TYPE, legacy=legacy, go=go)]
    return [FieldDiff(path=path, kind=DiffKind.VALUE, legacy=legacy, go=go)]


def diff_observations(legacy: Observation, go: Observation) -> list[FieldDiff]:
    """Diff two captured observations field by field over their canonical form."""
    return diff_structures(legacy.canonical(), go.canonical())
