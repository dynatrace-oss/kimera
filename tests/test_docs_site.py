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

"""Scenarios of the docs-site capability: generated catalog, reference coverage, README links."""

import ast
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

import pytest

from kimera.cli import cli
from kimera.core.technique_registry import TechniqueRegistry

REPO = Path(__file__).resolve().parents[1]
GENERATOR = REPO / "scripts" / "gen_technique_catalog.py"
README = REPO / "README.md"
CONTENT = REPO / "docs" / "src" / "content" / "docs"
CATALOG_PAGE = CONTENT / "reference" / "techniques.md"
MCP_PAGE = CONTENT / "reference" / "mcp-tools.md"
CLI_PAGE = CONTENT / "reference" / "cli.md"
DIAGRAM_SVG = REPO / "docs" / "src" / "assets" / "diagrams" / "overview.svg"
MCP_SERVER = REPO / "src" / "kimera" / "mcp" / "server.py"

RAW_PREFIX = "https://raw.githubusercontent.com/dynatrace-oss/kimera/main/"
BLOB_PREFIX = "https://github.com/dynatrace-oss/kimera/blob/main/"
DOCS_PREFIX = "https://dynatrace-oss.github.io/kimera/"
AUTHORIZED_USE_URL = DOCS_PREFIX + "explanation/authorized-use/"
FIX_COMMAND = "python scripts/gen_technique_catalog.py"

CLUSTER_CHANGING_FORMS = [
    "dry_run=False",
    "kimera vuln",
    "kimera exploit",
    "kimera apply",
    "kimera enforce",
    "kimera rollback",
    "kimera technique run",
    "kimera validate-control",
    "--apply",
    "helm install",
]


def _run_generator(*args: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, str(GENERATOR), *map(str, args)],
        capture_output=True,
        text=True,
        cwd=REPO,
        check=False,
    )


def _output(result: subprocess.CompletedProcess[str]) -> str:
    return result.stdout + result.stderr


@pytest.fixture
def generated_copies(tmp_path: Path) -> tuple[Path, Path]:
    """Copies of the README and catalog page with regions freshly written by the generator."""
    readme = tmp_path / "README.md"
    catalog = tmp_path / "techniques.md"
    shutil.copy(README, readme)
    shutil.copy(CATALOG_PAGE, catalog)
    result = _run_generator(readme, catalog)
    assert result.returncode == 0, _output(result)
    return readme, catalog


def _region(text: str, name: str) -> str:
    match = re.search(rf"<!-- BEGIN:{name} -->\n(.*?)<!-- END:{name} -->", text, re.DOTALL)
    assert match is not None, f"no {name} region"
    return match.group(1)


def _table_first_cells(region: str) -> list[str]:
    rows = [line for line in region.splitlines() if line.startswith("|")]
    return [row.split("|")[1].strip().strip("`") for row in rows[2:]]


def _registry_phase_counts() -> Counter[str]:
    return Counter(t["phase"] for t in TechniqueRegistry().list_techniques())


def _readme_targets() -> list[str]:
    text = README.read_text()
    markdown = re.findall(r"\]\(([^)\s]+)", text)
    html = re.findall(r'(?:src|href|srcset)="([^"]+)"', text)
    return markdown + html


def _strip(url: str) -> str:
    return url.split("#", 1)[0].split("?", 1)[0]


def _docs_source_exists(url: str) -> bool:
    path = _strip(url)[len(DOCS_PREFIX) :].strip("/") or "index"
    candidates = [f"{path}.md", f"{path}.mdx", f"{path}/index.md", f"{path}/index.mdx"]
    return any((CONTENT / candidate).is_file() for candidate in candidates)


# Requirement: The technique catalog is generated and drift fails the check


def test_freshly_generated_files_pass_the_check(generated_copies: tuple[Path, Path]) -> None:
    result = _run_generator("--check", *generated_copies)
    assert result.returncode == 0, _output(result)


def test_a_hand_edited_catalog_page_fails_the_check(generated_copies: tuple[Path, Path]) -> None:
    _, catalog = generated_copies
    text = catalog.read_text()
    catalog.write_text(
        text.replace("<!-- END:catalog -->", "| X9 | edited | | | | |\n<!-- END:catalog -->")
    )
    result = _run_generator("--check", catalog)
    assert result.returncode != 0
    assert "techniques.md" in _output(result)
    assert FIX_COMMAND in _output(result)


def test_regenerating_is_idempotent(generated_copies: tuple[Path, Path]) -> None:
    before = [path.read_text() for path in generated_copies]
    result = _run_generator(*generated_copies)
    assert result.returncode == 0, _output(result)
    assert [path.read_text() for path in generated_copies] == before


def test_a_file_without_markers_is_an_error(tmp_path: Path) -> None:
    page = tmp_path / "no-markers.md"
    page.write_text("# A page\n\nNo generated region here.\n")
    result = _run_generator("--check", page)
    assert result.returncode != 0
    assert "no-markers.md" in _output(result)
    assert "BEGIN" in _output(result)


def test_an_unterminated_region_is_an_error(tmp_path: Path) -> None:
    page = tmp_path / "unterminated.md"
    original = "# Techniques\n\n<!-- BEGIN:catalog -->\nstale\n"
    page.write_text(original)
    result = _run_generator(page)
    assert result.returncode != 0
    assert "unterminated.md" in _output(result)
    assert "<!-- END:catalog -->" in _output(result)
    assert page.read_text() == original


def test_the_repository_files_are_current() -> None:
    result = _run_generator("--check")
    assert result.returncode == 0, _output(result)


def test_the_catalog_lists_every_registered_technique() -> None:
    ids = _table_first_cells(_region(CATALOG_PAGE.read_text(), "catalog"))
    registered = [t["id"] for t in TechniqueRegistry().list_techniques()]
    assert sorted(ids) == sorted(registered)


# Requirement: The MCP tools reference covers every tool


def test_mcp_tool_headings_equal_the_decorated_functions() -> None:
    tree = ast.parse(MCP_SERVER.read_text())
    tools = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and any(
            isinstance(dec, ast.Call)
            and isinstance(dec.func, ast.Attribute)
            and dec.func.attr == "tool"
            and isinstance(dec.func.value, ast.Name)
            and dec.func.value.id == "mcp_server"
            for dec in node.decorator_list
        )
    }
    headings = set(re.findall(r"^## `([^`]+)`\s*$", MCP_PAGE.read_text(), re.MULTILINE))
    assert tools
    assert headings == tools


# Requirement: The CLI reference covers every command


def test_cli_headings_equal_the_registered_commands() -> None:
    headings = set(re.findall(r"^## `kimera ([^`]+)`\s*$", CLI_PAGE.read_text(), re.MULTILINE))
    assert headings == set(cli.commands)


# Requirement: The overview diagram's phase counts match the registry


def test_diagram_counts_equal_registry_counts() -> None:
    root = ET.parse(DIAGRAM_SVG).getroot()  # noqa: S314
    counts: dict[str, str] = {}
    for element in root.iter():
        match = re.fullmatch(r"phase-(.+)-count", element.get("id", ""))
        if match:
            counts[match.group(1)] = "".join(element.itertext()).strip()
    expected = _registry_phase_counts()
    assert set(counts) == set(expected)
    assert {phase: int(text) for phase, text in counts.items()} == dict(expected)


def test_the_readme_carries_the_png_export_of_the_architecture_diagram() -> None:
    images = [
        t
        for t in _readme_targets()
        if t.endswith("docs/src/assets/diagrams/architecture-thumbnail.png")
    ]
    assert images
    assert (REPO / "docs" / "src" / "assets" / "diagrams" / "architecture-thumbnail.png").is_file()
    assert (REPO / "docs" / "src" / "assets" / "diagrams" / "architecture-thumbnail.svg").is_file()


# Requirement: README links are absolute and resolve


def test_no_readme_link_is_relative() -> None:
    targets = _readme_targets()
    assert targets
    relative = [t for t in targets if not t.startswith(("https://", "#"))]
    assert relative == []


def test_repository_and_docs_site_urls_resolve() -> None:
    targets = _readme_targets()
    assert any(t.startswith(DOCS_PREFIX) for t in targets), (
        "README links nowhere into the docs site"
    )
    missing = []
    for target in targets:
        for prefix in (RAW_PREFIX, BLOB_PREFIX):
            if target.startswith(prefix) and not (REPO / _strip(target)[len(prefix) :]).exists():
                missing.append(target)
        if target.startswith(DOCS_PREFIX) and not _docs_source_exists(target):
            missing.append(target)
    assert missing == []


def test_the_readme_links_to_the_authorized_use_page_before_the_first_command() -> None:
    text = README.read_text()
    assert AUTHORIZED_USE_URL in text
    assert "```bash" in text
    assert text.index(AUTHORIZED_USE_URL) < text.index("```bash")


# Requirement: Pages that change a cluster carry a caution note


@pytest.mark.parametrize("form", CLUSTER_CHANGING_FORMS)
def test_a_page_naming_a_cluster_changing_command_has_a_caution_note(form: str) -> None:
    pages = [p for p in sorted(CONTENT.rglob("*.md*")) if form in p.read_text()]
    assert pages, f"no docs page contains {form!r}; the scenario's precondition is unmet"
    for page in pages:
        text = page.read_text()
        assert ":::caution" in text, f"{page.relative_to(REPO)} names {form!r} without :::caution"
        if page.stem != "authorized-use":
            assert re.search(r"\]\([^)]*authorized-use", text), (
                f"{page.relative_to(REPO)} names {form!r} without a link to authorized-use"
            )
