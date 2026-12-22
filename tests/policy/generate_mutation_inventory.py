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

"""Regenerate the checked-in mutation-site inventory from source."""

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from tests.policy.mutation_entry_point_checker import scan_source
from tests.policy.mutation_site import Site

_DESCRIPTION = (
    "Kubernetes mutation entry points and write sites in src/kimera. Interfaces are the "
    "operator-facing CLI/MCP paths that require admission. Sites are statically detected "
    "Kubernetes API writes, kubectl write subprocesses, and dynamic typed-substrate writes. "
    "Matching uses (module, qualname, target) with occurrence counts; line numbers are "
    "deliberately excluded so unrelated edits do not create drift. classification records "
    "persisted-mutation versus server-dry-run capability, write_mechanism records raw-api, "
    "kubectl-subprocess, or dynamic-api, and boundary records typed-substrate, "
    "client-transport, admission-seam, guard-infrastructure, or outside-substrate."
)


def scan_snapshot(src_root: Path, package: str) -> tuple[list[Site], str]:
    """Scan one consistent byte snapshot and return its deterministic digest."""
    digest = hashlib.sha256()
    sites: list[Site] = []
    for path in sorted((src_root / package).rglob("*.py")):
        content = path.read_bytes()
        rel = path.relative_to(src_root)
        digest.update(str(rel).encode("utf-8") + b"\0" + content + b"\0")
        module = ".".join(rel.with_suffix("").parts)
        sites.extend(scan_source(content.decode("utf-8"), module))
    return sites, digest.hexdigest()


def site_entry(site: Site) -> dict[str, str]:
    """Return the stable inventory representation of one scanned occurrence."""
    return {
        "module": site.module,
        "qualname": site.qualname,
        "target": site.target,
        "classification": site.classification,
        "write_mechanism": site.write_mechanism,
        "boundary": site.boundary,
        "detail": site.detail,
    }


def regenerate_inventory(src_root: Path, package: str, inventory_path: Path) -> int:
    """Regenerate scanned sites while preserving the curated interface contract."""
    current: dict[str, Any] = json.loads(inventory_path.read_text(encoding="utf-8"))
    sites, snapshot_sha256 = scan_snapshot(src_root, package)
    document = {
        "version": 2,
        "description": _DESCRIPTION,
        "source_tree": f"{src_root.name}/{package}",
        "source_snapshot_sha256": snapshot_sha256,
        "interfaces": current["interfaces"],
        "sites": [site_entry(site) for site in sites],
    }
    inventory_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return len(sites)


def main() -> int:
    parser = argparse.ArgumentParser()
    repo_root = Path(__file__).resolve().parents[2]
    parser.add_argument("--src-root", type=Path, default=repo_root / "src")
    parser.add_argument("--package", default="kimera")
    parser.add_argument(
        "--inventory", type=Path, default=Path(__file__).with_name("mutation_entry_points.json")
    )
    args = parser.parse_args()
    regenerate_inventory(args.src_root, args.package, args.inventory)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
