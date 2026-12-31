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

from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_ROOTS = (REPO_ROOT / "examples", REPO_ROOT / "controller" / "config" / "samples")
CRD_ROOT = REPO_ROOT / "controller" / "config" / "crd"
KIMERA_GROUP_SUFFIX = ".kimera.dev"


def _relative(path: Path) -> str:
    return path.relative_to(REPO_ROOT).as_posix()


def _example_files() -> list[Path]:
    files: list[Path] = []
    for root in EXAMPLE_ROOTS:
        files.extend(root.rglob("*.yaml"))
        files.extend(root.rglob("*.yml"))
    return sorted(files)


def _load_crd_versions() -> dict[tuple[str, str], set[str]]:
    # Maps (group, kind) to the version names the generated CRD declares.
    crds: dict[tuple[str, str], set[str]] = {}
    for path in sorted(CRD_ROOT.rglob("*.yaml")):
        for document in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if not isinstance(document, dict) or document.get("kind") != "CustomResourceDefinition":
                continue
            spec: dict[str, Any] = document["spec"]
            key = (spec["group"], spec["names"]["kind"])
            crds[key] = {version["name"] for version in spec["versions"]}
    return crds


CRD_VERSIONS = _load_crd_versions()


@pytest.mark.parametrize("path", _example_files(), ids=_relative)
def test_kimera_documents_match_crd(path: Path) -> None:
    for index, document in enumerate(yaml.safe_load_all(path.read_text(encoding="utf-8"))):
        if not isinstance(document, dict):
            continue
        api_version = document.get("apiVersion")
        kind = document.get("kind")
        if not isinstance(api_version, str) or not isinstance(kind, str):
            continue
        group, _, version = api_version.rpartition("/")
        if not group.endswith(KIMERA_GROUP_SUFFIX):
            continue
        served = CRD_VERSIONS.get((group, kind))
        if served is None or version not in served:
            pytest.fail(
                f"{_relative(path)} document {index}: no CRD under {CRD_ROOT.relative_to(REPO_ROOT)} "
                f"serves {api_version} kind {kind}"
            )
