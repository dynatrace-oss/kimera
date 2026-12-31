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
from pathlib import Path

from tests.policy import synthetic_identifier_checker as checker

CORPUS_PATH = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "environment_guard"
    / "synthetic-identifiers.yaml"
)


def _scan(path: Path) -> list[str]:
    return [str(finding) for finding in checker.scan_paths([path], corpus_path=CORPUS_PATH)]


def test_python_constructor_expressions_are_not_environment_data(tmp_path: Path) -> None:
    source = tmp_path / "sample.py"
    source.write_text(
        "class Pod:\n"
        "    def __init__(self, namespace: str) -> None:\n"
        "        self.namespace = namespace\n"
        "\n"
        "def build(pod: object, namespace: str) -> None:\n"
        "    client.get(namespace=pod.metadata.namespace)\n"
        "    item = {'namespace': namespace}\n",
        encoding="utf-8",
    )
    assert _scan(source) == []


def test_python_keyed_real_identifier_is_flagged(tmp_path: Path) -> None:
    source = tmp_path / "leak.py"
    source.write_text('namespace = "production-payments"\n', encoding="utf-8")
    findings = _scan(source)
    assert len(findings) == 1
    assert "production-payments" in findings[0]
    assert "non-corpus environment identifier" in findings[0]
    assert "leak.py:1" in findings[0]


def test_python_unkeyed_uuid_literal_is_flagged(tmp_path: Path) -> None:
    source = tmp_path / "uid_leak.py"
    source.write_text(
        'operation_id_for("a1b2c3d4-1111-2222-3333-444455556666")\n',
        encoding="utf-8",
    )
    findings = _scan(source)
    assert any("non-corpus UUID identifier" in finding for finding in findings)


def test_python_corpus_and_sequential_zero_uuids_pass(tmp_path: Path) -> None:
    source = tmp_path / "synthetic.py"
    source.write_text(
        'NAMESPACE_UID = "00000000-0000-0000-0000-000000000002"\n'
        'other = "00000000-0000-4000-8000-000000000999"\n',
        encoding="utf-8",
    )
    assert _scan(source) == []


def test_python_keyword_argument_and_dict_key_contexts(tmp_path: Path) -> None:
    source = tmp_path / "keyed.py"
    source.write_text(
        'connect(context="real-prod-context")\nprofile = {"tenant": "real-tenant-name"}\n',
        encoding="utf-8",
    )
    findings = _scan(source)
    assert any("real-prod-context" in finding for finding in findings)
    assert any("real-tenant-name" in finding for finding in findings)


def test_python_tenant_host_url_flagged_without_key(tmp_path: Path) -> None:
    source = tmp_path / "tenant.py"
    source.write_text(
        'items = ["https://abc12345.live.dynatrace.com"]\n',
        encoding="utf-8",
    )
    findings = _scan(source)
    assert any("non-corpus tenant URL" in finding for finding in findings)


def test_python_example_invalid_url_passes(tmp_path: Path) -> None:
    source = tmp_path / "ok.py"
    source.write_text('origin = "https://example.invalid"\n', encoding="utf-8")
    assert _scan(source) == []


def test_python_type_annotation_only_is_clean(tmp_path: Path) -> None:
    source = tmp_path / "ann.py"
    source.write_text(
        "def f(namespace: str, cluster: object, user: str | None = None) -> None:\n    pass\n",
        encoding="utf-8",
    )
    assert _scan(source) == []


def test_textual_yaml_behavior_unchanged(tmp_path: Path) -> None:
    source = tmp_path / "note.yaml"
    source.write_text(
        "dynatrace:\n  origin: https://non-corpus-tenant.example\n",
        encoding="utf-8",
    )
    findings = _scan(source)
    assert any("non-corpus environment URL" in finding for finding in findings)


def test_syntax_error_python_falls_back_to_textual(tmp_path: Path) -> None:
    source = tmp_path / "broken.py"
    source.write_text(
        "def broken(:\norigin: https://non-corpus-tenant.example\n",
        encoding="utf-8",
    )
    findings = _scan(source)
    assert any("non-corpus environment URL" in finding for finding in findings)


def test_python_interpolated_namespace_prefix_is_not_scalar_identifier(tmp_path: Path) -> None:
    source = tmp_path / "interpolated.py"
    source.write_text('namespace = f"kind-cluster-{suffix}"\n', encoding="utf-8")
    assert _scan(source) == []


def test_python_static_fstring_keeps_key_context(tmp_path: Path) -> None:
    source = tmp_path / "static_interpolated.py"
    source.write_text('namespace = f"production-payments"\n', encoding="utf-8")
    findings = _scan(source)
    assert any("production-payments" in finding for finding in findings)


def test_eddsa_shaped_artifact_is_flagged_without_approval_context(tmp_path: Path) -> None:
    source = tmp_path / "artifact.txt"
    signature = "test" * 21 + "AA"
    artifact = f"eyJh.eyJi.{signature}"
    source.write_text(f"{artifact}\n", encoding="utf-8")
    findings = _scan(source)
    assert len(signature) == 86
    assert any("non-corpus approval artifact" in finding for finding in findings)
    assert any(artifact in finding for finding in findings)


def test_non_corpus_ed25519_public_key_is_flagged(tmp_path: Path) -> None:
    source = tmp_path / "approval-key.yaml"
    key = base64.b64encode(bytes(range(32))).decode("ascii")
    source.write_text(f"approval:\n  trusted_keys:\n    - {key}\n", encoding="utf-8")
    findings = _scan(source)
    assert any("non-corpus approval public key" in finding for finding in findings)
    assert any(key in finding for finding in findings)


def test_private_key_material_is_flagged(tmp_path: Path) -> None:
    source = tmp_path / "key.pem"
    source.write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")
    findings = _scan(source)
    assert any("private key material" in finding for finding in findings)


def test_markdown_project_link_is_not_environment_data(tmp_path: Path) -> None:
    source = tmp_path / "README.md"
    source.write_text(
        "See the [cluster documentation](https://dynatrace-oss.github.io/kimera/).\n",
        encoding="utf-8",
    )
    assert _scan(source) == []
