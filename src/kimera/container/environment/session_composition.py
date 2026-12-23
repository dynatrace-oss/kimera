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

from datetime import datetime
from pathlib import Path
from typing import Any

from kimera.domain.environment import EnvironmentSession as DomainEnvironmentSession


class EnvironmentSession:
    """Composition facade over the immutable verified session record."""

    def __init__(self, record: DomainEnvironmentSession, runtime: Any) -> None:
        """Bind the verified record to its explicit runtime ports."""
        self._record = record
        self._runtime = runtime

    @classmethod
    def open(
        cls,
        profile_path: Path | None = None,
        *,
        profile: Any | None = None,
        kubernetes_client: Any,
        admission: str = "experiment",
        approval_path: Path | None = None,
    ) -> "EnvironmentSession":
        """Open or join the guarded run using trusted profile input and its client."""
        if admission != "experiment":
            raise ValueError("session facade currently supports experiment admission")
        if profile is None and profile_path is None:
            raise ValueError("environment profile input is missing")
        from .runtime_composition import compose_guarded_runtime

        runtime = compose_guarded_runtime(
            profile_path,
            profile=profile,
            kubernetes_client=kubernetes_client,
            approval_path=approval_path,
        )
        return cls(runtime.session, runtime)

    @property
    def record(self) -> DomainEnvironmentSession:
        """Immutable domain session evidence."""
        return self._record

    @property
    def runtime(self) -> Any:
        """Composed runtime ports owned by this session."""
        return self._runtime

    @property
    def writer(self) -> Any:
        """Guarded writer composed for this session."""
        return self._runtime.writer

    def __getattr__(self, name: str) -> Any:
        """Delegate immutable session-record attributes to the facade."""
        return getattr(self._record, name)

    def run_deadline_expired(self, now: datetime) -> bool:
        """Return whether the run deadline has expired at ``now``."""
        return self._record.run_deadline_expired(now)
