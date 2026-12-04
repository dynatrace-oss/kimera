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

import argparse
import re
import sys
from pathlib import Path

from kimera.core.technique_registry import TechniqueRegistry

REPO = Path(__file__).resolve().parents[1]
DEFAULT_FILES = (REPO / "README.md", REPO / "docs/src/content/docs/reference/techniques.md")
FIX_COMMAND = "python scripts/gen_technique_catalog.py"
ATTACK_URL = "https://attack.mitre.org/techniques"
MARKER = re.compile(r"<!-- (BEGIN|END):(phases|catalog) -->")


def _render_regions(techniques: list[dict[str, str]]) -> dict[str, list[str]]:
    phases: dict[str, list[str]] = {}
    catalog_rows = [
        "| ID | Name | Phase | ATT&CK ID | Noise | Mode |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for technique in techniques:
        tech_id = f"`{technique['id']}`"
        phase = technique["phase"]
        phases.setdefault(phase, []).append(tech_id)
        name = " ".join(technique["name"].splitlines()).replace("\\", "\\\\").replace("|", r"\|")
        mitre_id = technique["mitre_id"]
        attack_link = (
            f"[{mitre_id}]({ATTACK_URL}/{mitre_id.replace('.', '/')}/)" if mitre_id else ""
        )
        catalog_rows.append(
            f"| {tech_id} | {name} | {phase} | {attack_link} | {technique['noise']} | {technique['mode']} |"
        )

    phase_rows = ["| Phase | Count | Technique IDs |", "| --- | --- | --- |"]
    phase_rows.extend(
        f"| {phase} | {len(ids)} | {', '.join(ids)} |" for phase, ids in phases.items()
    )
    return {"phases": phase_rows, "catalog": catalog_rows}


def _replace_regions(text: str, regions: dict[str, list[str]]) -> str:
    parts: list[str] = []
    start: re.Match[str] | None = None
    cursor = 0
    for marker in MARKER.finditer(text):
        kind, region = marker.groups()
        if kind == "BEGIN":
            if start is not None:
                raise ValueError(f"missing <!-- END:{start[2]} -->")
            start = marker
        elif start is not None and region == start[2]:
            newline = "\r\n" if text.startswith("\r\n", start.end()) else "\n"
            parts.append(text[cursor : start.end()])
            parts.append(newline.join(["", "", *regions[region], "", ""]))
            cursor = marker.start()
            start = None

    if start is not None:
        raise ValueError(f"missing <!-- END:{start[2]} -->")
    if not parts:
        raise ValueError("missing <!-- BEGIN:phases --> or <!-- BEGIN:catalog -->")
    return "".join([*parts, text[cursor:]])


def main() -> int:
    """Generate Markdown tables or check them for drift.

    Returns:
        Zero if all files are current or rewritten, otherwise one.
    """
    parser = argparse.ArgumentParser(description="Generate Kimera's technique catalog.")
    parser.add_argument("--check", action="store_true", help="Check for drift without writing.")
    parser.add_argument(
        "files", nargs="*", type=Path, help="Markdown files with generated regions."
    )
    args = parser.parse_args()

    regions = _render_regions(TechniqueRegistry().list_techniques())
    status = 0
    for path in args.files or DEFAULT_FILES:
        try:
            original = path.read_bytes().decode("utf-8")
            rendered = _replace_regions(original, regions)
            if original != rendered:
                if args.check:
                    sys.stderr.write(f"{path}: stale generated regions. Run {FIX_COMMAND}\n")
                    status = 1
                else:
                    path.write_bytes(rendered.encode("utf-8"))
        except (OSError, ValueError) as error:
            sys.stderr.write(f"{path}: {error}\n")
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
