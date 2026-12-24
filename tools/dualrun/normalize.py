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

"""Nondeterminism normalization for dual-run captures.

Run identity (UUIDs) and wall-clock timestamps can never match across a dual
run, so they normalize to placeholders before comparison. Everything else is
left byte-exact; a migration that changes behavior must show up as a diff.
"""

import re
from typing import Any

_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?$")


def normalize(value: Any) -> Any:
    """Replace UUID and RFC3339 timestamp strings with placeholders, recursively.

    Typed as Any: callers pass decoded JSON whose literal inference never
    satisfies a recursive alias, and the transform is shape-preserving.
    """
    if isinstance(value, str):
        if _UUID.match(value):
            return "<uuid>"
        if _TIMESTAMP.match(value):
            return "<timestamp>"
        return value
    if isinstance(value, dict):
        return {key: normalize(item) for key, item in value.items()}
    if isinstance(value, list):
        return [normalize(item) for item in value]
    return value
