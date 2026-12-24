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

"""The structured observation one scenario execution leaves behind.

Both paths of the dual run produce this shape: the legacy Python CLI through
the harness driver, the Go path through a registered driver. The diff engine
compares two observations field by field, so every observable surface of a
fixture is a field here: invocations (arguments, exit code, stdout, stderr),
written files, the parsed operation journal, recorded Kubernetes API calls
and a transport-level error.
"""

import hashlib
import json
from typing import Any

from pydantic import BaseModel, ConfigDict

from dualrun.normalize import normalize


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True)


class InvocationObservation(_Frozen):
    """One CLI invocation inside a scenario run."""

    args: list[str]
    exit_code: int
    stdout: str
    stderr: str


class ApiCallRecord(_Frozen):
    """One recorded interaction with the (mocked) Kubernetes API surface."""

    api: str
    method: str
    args: list[Any]
    kwargs: dict[str, Any]


class Observation(_Frozen):
    """Everything a fixture scenario leaves behind, in comparison-ready form."""

    invocations: list[InvocationObservation] = []
    files: dict[str, str] = {}
    journal: dict[str, Any] | None = None
    api_calls: list[ApiCallRecord] = []
    error: str | None = None

    def canonical(self) -> dict[str, Any]:
        """Normalized JSON-safe structure: the exact input the diff engine sees."""
        document: dict[str, Any] = normalize(json.loads(self.model_dump_json()))
        return document

    def digest(self) -> str:
        """Content digest of the canonical observation, stable across runs."""
        encoded = json.dumps(self.canonical(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(encoded.encode()).hexdigest()
