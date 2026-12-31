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
import re
import socket
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
DOC = REPO_ROOT / "docs" / "compatibility" / "dynatrace.md"
PACKAGE = REPO_ROOT / "src" / "kimera" / "container" / "integrations" / "dynatrace"
FIXTURES = REPO_ROOT / "tests" / "fixtures" / "dynatrace"
MANIFEST = FIXTURES / "redaction_manifest.json"
REFERENCE = re.compile(r"`([\w./-]+\.(?:py|json)):(\d+)(?:-(\d+))?`")
STRATEGIES = ("targeted", "llm-query", "davis")


def _doc_text() -> str:
    return DOC.read_text(encoding="utf-8")


def _manifest() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(MANIFEST.read_text(encoding="utf-8"))
    return loaded


def _resolve(ref: str) -> Path | None:
    name = Path(ref).name
    for candidate in (REPO_ROOT / ref, PACKAGE / name, FIXTURES / name):
        if candidate.is_file():
            return candidate
    return None


def test_every_source_reference_resolves() -> None:
    refs = REFERENCE.findall(_doc_text())
    assert refs, "doc holds no file:line references"
    for ref, start, end in refs:
        path = _resolve(ref)
        assert path is not None, f"missing file: {ref}"
        line_count = len(path.read_text(encoding="utf-8").splitlines())
        last = int(end or start)
        assert 1 <= int(start) <= last <= line_count, f"{ref}:{start} outside {line_count} lines"


def test_every_integration_module_is_listed() -> None:
    text = _doc_text()
    modules = sorted(p.name for p in PACKAGE.glob("*.py") if p.name != "__init__.py")
    listed_prefix = "`src/kimera/container/integrations/dynatrace/"
    missing = [name for name in modules if f"{listed_prefix}{name}`" not in text]
    assert not missing, f"modules absent from doc: {missing}"


def test_strategies_and_fallbacks_are_listed() -> None:
    text = _doc_text()
    missing = [name for name in STRATEGIES if f"`{name}`" not in text]
    assert not missing, f"strategies absent from doc: {missing}"
    assert "## Failure and fallback" in text


def test_fixtures_replay_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def _network_blocked(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network access during fixture replay")

    monkeypatch.setattr(socket, "socket", _network_blocked)
    for entry in _manifest()["fixtures"]:
        payload = json.loads((FIXTURES / entry["file"]).read_text(encoding="utf-8"))
        assert isinstance(payload, dict), f"{entry['file']} is not a JSON object"


def test_manifest_covers_every_fixture() -> None:
    manifest = _manifest()
    listed = {entry["file"] for entry in manifest["fixtures"]}
    on_disk = {p.name for p in FIXTURES.glob("*.json") if p.name != MANIFEST.name}
    assert listed == on_disk
    provenance = {entry["provenance"] for entry in manifest["fixtures"]}
    assert provenance <= {"source-derived", "captured"}
    assert manifest["managed"] == "not applicable, no code path"
