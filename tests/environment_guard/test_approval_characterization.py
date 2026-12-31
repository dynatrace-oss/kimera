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

from pathlib import Path

import pytest

from kimera.container.environment.preflight import PreflightDenied
from tests.environment_guard.approval_support import (
    RUN_ID_B,
    compose_runtime,
    write_plain_profile,
)
from tests.test_runtime_composition import FakeCoreApi


def test_approval_free_open_characterization_is_unchanged(tmp_path: Path) -> None:
    profile_path = write_plain_profile(tmp_path)

    runtime, events = compose_runtime(profile_path, FakeCoreApi())

    assert runtime.admission_outcome == "opened"
    assert events == ["inventory", "measurement"]
    assert runtime.session.max_operations == 10


def test_approval_free_join_characterization_is_unchanged(tmp_path: Path) -> None:
    profile_path = write_plain_profile(tmp_path)
    core = FakeCoreApi()
    first, first_events = compose_runtime(profile_path, core)

    second, second_events = compose_runtime(profile_path, core, run_id=RUN_ID_B)

    assert first.admission_outcome == "opened"
    assert first_events == ["inventory", "measurement"]
    assert second.admission_outcome == "joined"
    assert second.session.run_id == first.session.run_id
    assert second_events == []


def test_approval_free_denial_ordering_is_unchanged(tmp_path: Path) -> None:
    profile_path = write_plain_profile(tmp_path)
    core = FakeCoreApi()

    with pytest.raises(PreflightDenied, match="tenant binding"):
        compose_runtime(profile_path, core, tenant_bound=False)

    assert core.configmaps == {}
    assert list((tmp_path / "state").iterdir()) == []
