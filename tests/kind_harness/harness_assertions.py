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

import json
from typing import Any

from .harness_environment import HarnessEnvironment


def command_output(result: Any) -> str:
    """Format a completed subprocess for assertion failures."""
    return f"exit={result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"


def read_lock_data(lock: dict[str, Any]) -> dict[str, str]:
    """Read the string data object of the production lock."""
    data = lock.get("data")
    assert isinstance(data, dict)
    return {str(key): str(value) for key, value in data.items()}


def journal_operations(harness: HarnessEnvironment) -> list[dict[str, Any]]:
    """Read object-shaped operations from the durable journal."""
    operations = harness.journal().get("operations")
    assert isinstance(operations, list)
    return [operation for operation in operations if isinstance(operation, dict)]


def recovery_json(result: Any) -> dict[str, Any]:
    """Decode production recovery output or fail with subprocess output."""
    try:
        decoded = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise AssertionError(f"recovery output is not JSON\n{command_output(result)}") from error
    assert isinstance(decoded, dict)
    return decoded
