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

import subprocess
import sys
from pathlib import Path

from kimera.cli import cli

REPO = Path(__file__).resolve().parents[2]
GENERATOR = REPO / "scripts" / "gen_cli_mcp_reference.py"
PAGE = REPO / "docs" / "src" / "content" / "docs" / "reference" / "cli-mcp-surface.md"


def _run_generator() -> bytes:
    completed = subprocess.run(  # noqa: S603
        [sys.executable, str(GENERATOR)],
        capture_output=True,
        check=True,
    )
    return completed.stdout


def test_committed_page_equals_generator_output() -> None:
    assert PAGE.read_bytes() == _run_generator(), (
        f"{PAGE.relative_to(REPO)} is stale. Regenerate with: "
        "uv run python scripts/gen_cli_mcp_reference.py > "
        "docs/src/content/docs/reference/cli-mcp-surface.md"
    )


def test_every_click_command_has_a_heading() -> None:
    page = PAGE.read_text(encoding="utf-8")
    missing = [name for name in cli.commands if f"## `kimera {name}`" not in page]
    assert missing == []


def test_output_is_identical_across_two_runs() -> None:
    assert _run_generator() == _run_generator()
