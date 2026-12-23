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

from collections.abc import Callable
from enum import StrEnum
from pathlib import Path
from typing import Any, NamedTuple


class CompositionError(RuntimeError):
    """Environment composition failed before the selected command could write."""


class CompositionUnavailableError(CompositionError):
    """A required guarded-runtime composition factory is not available."""


class CompositionMode(StrEnum):
    """Mutation admission mode selected for the invoked command."""

    NONE = "none"
    LEGACY = "legacy"
    EXPERIMENT = "experiment"
    SERVER_DRY_RUN = "server_dry_run"
    RECOVERY = "recovery"
    MANUAL_RECOVERY = "manual_recovery"


RECOVERY_MODES = frozenset({CompositionMode.RECOVERY, CompositionMode.MANUAL_RECOVERY})


class CompositionPlan(NamedTuple):
    """Offline environment decision made before Kubernetes client construction."""

    mode: CompositionMode
    profile_path: Path | None
    profile: Any | None
    client_kwargs: dict[str, Any]
    approval_path: Path | None


class ActiveComposition(NamedTuple):
    """Runtime collaboration objects exposed through the Click context."""

    mutation_writer: Any | None = None
    run_id: str | None = None
    session: Any | None = None
    legacy_writer_factory: Callable[[str], Any] | None = None
    server_dry_run_authorizer: Callable[[], object] | None = None
    recovery_runtime: Any | None = None
    guarded: bool = False
