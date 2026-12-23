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

import base64
import hashlib
from pathlib import Path
from typing import Any

import yaml

from tests.environment_guard.support import load_contract_module

CHECKER_MODULE = "tests.policy.synthetic_identifier_checker"
REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_PROFILE_PATH = REPO_ROOT / "examples" / "environment-profile.yaml"
CORPUS_PATH = REPO_ROOT / "tests" / "fixtures" / "environment_guard" / "synthetic-identifiers.yaml"
SYNTHETIC_APPROVAL_PUBLIC_KEY = base64.b64encode(bytes(32)).decode("ascii")
SYNTHETIC_APPROVAL_FINGERPRINT = hashlib.sha256(bytes(32)).hexdigest()


def _scan(checker: Any, paths: list[Path]) -> list[Any]:
    return list(checker.scan_paths(paths, corpus_path=CORPUS_PATH))


def test_tracked_approval_example_is_synthetic() -> None:
    checker = load_contract_module(CHECKER_MODULE)
    data = yaml.safe_load(EXAMPLE_PROFILE_PATH.read_text(encoding="utf-8"))

    assert data["approval"]["trusted_keys"] == [SYNTHETIC_APPROVAL_PUBLIC_KEY]
    assert hashlib.sha256(bytes(32)).hexdigest() == SYNTHETIC_APPROVAL_FINGERPRINT
    assert "private" not in yaml.dump(data["approval"]).lower()
    assert _scan(checker, [EXAMPLE_PROFILE_PATH]) == []


def test_non_corpus_approval_identifier_fails_the_check(tmp_path: Path) -> None:
    checker = load_contract_module(CHECKER_MODULE)
    offending_path = tmp_path / "approval-note.yaml"
    fingerprint = "f" * 64
    artifact = "eyJhbGciOiJFZERTQSJ9.eyJub25jZSI6InJlYWwifQ.signature"
    offending_path.write_text(
        f"approval_key_fingerprint: {fingerprint}\napproval_artifact: {artifact}\n",
        encoding="utf-8",
    )

    findings = _scan(checker, [offending_path])

    assert findings
    assert any(fingerprint in str(finding) for finding in findings)
    assert any(artifact in str(finding) for finding in findings)
    assert any(str(offending_path) in str(finding) for finding in findings)
