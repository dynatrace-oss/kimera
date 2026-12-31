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

from types import SimpleNamespace
from typing import Any

import pytest

from kimera.container.environment import runtime_composition
from kimera.container.environment.session_composition import EnvironmentSession


def test_open_passes_trusted_profile_and_explicit_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    profile = SimpleNamespace(digest="trusted")
    kubernetes_client = SimpleNamespace()
    record: Any = SimpleNamespace(run_deadline_expired=lambda _now: False)
    writer = SimpleNamespace(begin_operation=lambda *_args: None)
    captured: dict[str, Any] = {}

    def fake_compose(
        profile_path: Any,
        *,
        profile: Any,
        kubernetes_client: Any,
        **kwargs: Any,
    ) -> Any:
        captured["profile_path"] = profile_path
        captured["profile"] = profile
        captured["kubernetes_client"] = kubernetes_client
        captured["kwargs"] = kwargs
        return SimpleNamespace(session=record, writer=writer)

    monkeypatch.setattr(runtime_composition, "compose_guarded_runtime", fake_compose)

    session = EnvironmentSession.open(profile=profile, kubernetes_client=kubernetes_client)

    assert captured == {
        "profile_path": None,
        "profile": profile,
        "kubernetes_client": kubernetes_client,
        "kwargs": {"approval_path": None},
    }
    assert session.record is record
    assert session.writer is writer
