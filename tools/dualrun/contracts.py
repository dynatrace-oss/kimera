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

"""Frozen contract snapshots and drift detection.

Three contracts pin the migration comparison surface, each versioned and
machine-readable: the CRD API schemas generated from the Go types, the CLI
output contract (command surface plus golden captures of every
scenario), and the Dynatrace provider contract (vocabularies, capability
negotiation, enrichment surface). The snapshots are derived artifacts:
freezing re-derives them from live code, and drift detection re-derives and
compares, so an intentional contract change is exactly one deliberate
snapshot bump.
"""

import enum
import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from dualrun.diff import diff_structures
from dualrun.drivers import LegacyDriver
from dualrun.harness import capture_golden
from dualrun.scenarios import Scenario

SNAPSHOT_FILES = {
    "crd-api": "crd/v1/manifest.json",
    "cli-output": "cli/v1/cli-contract.json",
    "dynatrace-provider": "dynatrace/v1/dynatrace-provider.json",
}
CONTRACT_VERSION = "1.0.0"


def snapshot_path(base_dir: Path, contract: str) -> Path:
    """The snapshot document location for a frozen contract."""
    return base_dir / SNAPSHOT_FILES[contract]


def golden_path(base_dir: Path, scenario_id: str) -> Path:
    """The golden capture location for one scenario."""
    return base_dir / "cli" / "v1" / "golden" / f"{scenario_id}.json"


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _provenance() -> dict[str, str]:
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git is required for freeze provenance")
    commit = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    date = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [git, "show", "-s", "--format=%cs", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    return {"frozen_at_commit": commit, "frozen_at_date": date}


# ---------------------------------------------------------------------------
# CRD API contract


def derive_crd_manifest(controller_dir: Path) -> dict[str, str]:
    """Hash every generated CRD schema in the live tree."""
    bases = controller_dir / "config" / "crd" / "bases"
    schemas: dict[str, str] = {}
    if bases.is_dir():
        for path in sorted(bases.iterdir()):
            if path.suffix in {".yaml", ".yml"}:
                schemas[path.name] = _sha256(path.read_bytes())
    return schemas


def check_crd_contract(snapshot: Path, controller_dir: Path) -> list[str]:
    """Report drift between the frozen CRD manifest and the live schemas."""
    manifest = json.loads(snapshot.read_text())
    frozen: dict[str, str] = manifest["schemas"]
    live = derive_crd_manifest(controller_dir)
    drift: list[str] = []
    for name in sorted(frozen.keys() - live.keys()):
        drift.append(f"schema removed: {name}")
    for name in sorted(live.keys() - frozen.keys()):
        drift.append(f"schema added: {name}")
    for name in sorted(frozen.keys() & live.keys()):
        if frozen[name] != live[name]:
            drift.append(f"schema changed: {name}")
    return drift


# ---------------------------------------------------------------------------
# CLI output contract


def _default_snapshot(value: Any) -> Any:
    """A bounded JSON-compatible form of an option default.

    Primitives pass through, so None stays distinct from any non-primitive.
    Enum members pin their qualified member name (covers click's
    Sentinel.UNSET). Containers convert recursively. Anything else pins only
    its type name; a repr is never emitted because it can carry memory
    addresses, which would make the contract non-deterministic.
    """
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, enum.Enum):
        return {"constant": f"{type(value).__name__}.{value.name}"}
    if isinstance(value, (list, tuple)):
        return {"sequence": [_default_snapshot(item) for item in value]}
    if isinstance(value, dict):
        return {
            "mapping": {
                str(key): _default_snapshot(item)
                for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
            }
        }
    return {"opaque": type(value).__name__}


def _option_snapshot(param: Any) -> dict[str, Any]:
    return {
        "name": param.name,
        "opts": sorted(getattr(param, "opts", []) + getattr(param, "secondary_opts", [])),
        "required": bool(param.required),
        "is_flag": bool(getattr(param, "is_flag", False)),
        "default": _default_snapshot(param.default),
        "multiple": bool(getattr(param, "multiple", False)),
        "type": type(param.type).__name__,
    }


def _params_snapshot(params: Any) -> dict[str, Any]:
    options = []
    arguments = []
    for param in params:
        entry = _option_snapshot(param)
        if param.param_type_name == "argument":
            arguments.append(entry)
        else:
            options.append(entry)
    return {
        "options": sorted(options, key=lambda entry: entry["name"]),
        "arguments": sorted(arguments, key=lambda entry: entry["name"]),
    }


def derive_cli_surface() -> dict[str, Any]:
    """Introspect the live click command tree into a stable description.

    The root group's own params are pinned under ``group`` — a document key,
    not a command name, so it cannot collide with any command entry.
    """
    from kimera.cli import cli

    return {
        "group": _params_snapshot(cli.params),
        "commands": {
            name: _params_snapshot(cli.commands[name].params) for name in sorted(cli.commands)
        },
    }


def derive_mcp_surface() -> dict[str, Any]:
    """Introspect the live MCP server tool registrations into a stable description.

    The tool name, model-facing description and input schema are the output
    contract an MCP client observes. Descriptions are pinned with docstring indentation
    removed, because Python 3.13 strips it at compile time and earlier versions keep it.
    """
    import asyncio
    import inspect

    from kimera.mcp.server import mcp_server

    tools = asyncio.run(mcp_server.list_tools())
    surface: dict[str, Any] = {}
    for tool in sorted(tools, key=lambda entry: entry.name):
        surface[tool.name] = {
            "description": inspect.cleandoc(tool.description or ""),
            "input_schema": json.loads(json.dumps(tool.input_schema, default=str)),
        }
    return surface


def check_cli_contract(snapshot: Path) -> list[str]:
    """Report drift between the frozen CLI/MCP surfaces and the live trees."""
    document = json.loads(snapshot.read_text())
    drift: list[str] = []
    cli_surface = derive_cli_surface()
    frozen_group = document.get("group")
    if frozen_group is None:
        drift.append("group entry missing from the frozen contract")
    else:
        for diff in diff_structures(frozen_group, cli_surface["group"], "group"):
            drift.append(f"group changed: {diff.path} ({diff.kind.value})")
    for surface_key, live, label in (
        ("commands", cli_surface["commands"], "command"),
        ("mcp_tools", derive_mcp_surface(), "mcp tool"),
    ):
        frozen = document.get(surface_key, {})
        for name in sorted(frozen.keys() - live.keys()):
            drift.append(f"{label} removed: {name}")
        for name in sorted(live.keys() - frozen.keys()):
            drift.append(f"{label} added: {name}")
        for name in sorted(frozen.keys() & live.keys()):
            for diff in diff_structures(frozen[name], live[name], name):
                drift.append(f"{label} changed: {diff.path} ({diff.kind.value})")
    return drift


def check_golden_drift(
    scenarios: list[Scenario], base_dir: Path, driver: LegacyDriver
) -> list[str]:
    """Re-capture every scenario through the legacy path and diff against goldens."""
    drifted: list[str] = []
    for scenario in scenarios:
        path = golden_path(base_dir, scenario.id)
        if not path.is_file():
            drifted.append(f"{scenario.id}: golden missing")
            continue
        golden = json.loads(path.read_text())
        live = capture_golden(driver.run(scenario))
        if live != golden:
            drifted.append(f"{scenario.id}: capture drifted")
    return drifted


# ---------------------------------------------------------------------------
# Dynatrace provider contract


def derive_dynatrace_contract() -> dict[str, Any]:
    """Re-derive the provider contract surface from live code, offline."""
    from kimera.container.integrations.dynatrace.query_strategies import create_strategy
    from kimera.core.enrichment import EnrichmentContext
    from kimera.domain.provider_capabilities import (
        CapabilityRequest,
        EvidenceKind,
        ProviderDescriptor,
        ProviderHealth,
        ProviderRegistry,
        WorkflowCoverage,
    )

    fixture = (
        Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "dynatrace" / "platform.json"
    )
    descriptor = ProviderDescriptor(
        source="dynatrace",
        environment="platform",
        version="fixture",
        health=ProviderHealth.HEALTHY,
        capabilities=frozenset({EvidenceKind.QUERY, EvidenceKind.ENTITY_TOPOLOGY}),
    )
    query = frozenset({EvidenceKind.QUERY})
    topology = frozenset({EvidenceKind.ENTITY_TOPOLOGY})
    gaps = frozenset(
        {
            EvidenceKind.TRACES,
            EvidenceKind.VULNERABILITY_FINDINGS,
            EvidenceKind.RUNTIME_EVENTS,
            EvidenceKind.LOGS,
            EvidenceKind.PROBLEMS,
            EvidenceKind.WRITE_BACK,
        }
    )
    empty: frozenset[EvidenceKind] = frozenset()
    cases = [
        ("platform", query, empty),
        ("platform", topology, empty),
        ("platform", query | topology, gaps),
        ("platform", gaps, query | topology),
        ("managed", query, topology),
    ]
    registry = ProviderRegistry([descriptor])
    table = []
    for environment, required, optional in cases:
        result = registry.negotiate(
            CapabilityRequest(
                source="dynatrace",
                environment=environment,
                required=required,
                optional=optional,
            )
        )
        table.append(
            {
                "environment": environment,
                "required": sorted(kind.value for kind in required),
                "optional": sorted(kind.value for kind in optional),
                "coverage": result.coverage.value,
                "available": sorted(kind.value for kind in result.available),
                "missing_required": sorted(kind.value for kind in result.missing_required),
                "missing_optional": sorted(kind.value for kind in result.missing_optional),
                "provider_present": result.provider is not None,
            }
        )
    return {
        "vocabularies": {
            "evidence_kinds": sorted(kind.value for kind in EvidenceKind),
            "provider_health": sorted(health.value for health in ProviderHealth),
            "workflow_coverage": sorted(coverage.value for coverage in WorkflowCoverage),
            "enrichment_strategies": sorted(
                create_strategy(name).name for name in ("targeted", "llm-query", "davis")
            ),
        },
        "negotiation_truth_table": table,
        "enrichment_context_fields": sorted(EnrichmentContext.__dataclass_fields__),
        "platform_fixture_sha256": _sha256(fixture.read_bytes()) if fixture.is_file() else "",
    }


def check_dynatrace_contract(snapshot: Path) -> list[str]:
    """Report drift between the frozen provider contract and the live surface."""
    frozen = json.loads(snapshot.read_text())
    live = derive_dynatrace_contract()
    provenance = {"frozen_at_commit", "frozen_at_date", "contract", "version"}
    frozen_body = {key: value for key, value in frozen.items() if key not in provenance}
    return [
        f"{diff.path or '<root>'} ({diff.kind.value})"
        for diff in diff_structures(frozen_body, live)
    ]


# ---------------------------------------------------------------------------
# Freeze


def freeze_contracts(
    repo_root: Path,
    base_dir: Path,
    scenarios: list[Scenario],
    driver: LegacyDriver,
) -> list[Path]:
    """Regenerate every frozen snapshot and golden capture from the live tree.

    Freezing is the deliberate act of accepting a contract state; the output
    is versioned and carries the provenance commit so reviewers can audit what
    changed since the last freeze.
    """
    provenance = _provenance()
    written: list[Path] = []

    controller_dir = repo_root / "controller"
    schemas = derive_crd_manifest(controller_dir)
    digest = hashlib.sha256(json.dumps(schemas, sort_keys=True).encode()).hexdigest()
    manifest = {
        "contract": "crd-api",
        "version": CONTRACT_VERSION,
        **provenance,
        "schemas": schemas,
        "digest": digest,
    }
    manifest_path = snapshot_path(base_dir, "crd-api")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    written.append(manifest_path)
    copies = manifest_path.parent / "bases"
    copies.mkdir(exist_ok=True)
    for path in sorted((controller_dir / "config" / "crd" / "bases").iterdir()):
        if path.suffix in {".yaml", ".yml"}:
            (copies / path.name).write_bytes(path.read_bytes())
            written.append(copies / path.name)

    goldens: dict[str, str] = {}
    golden_dir = base_dir / "cli" / "v1" / "golden"
    golden_dir.mkdir(parents=True, exist_ok=True)
    for scenario in scenarios:
        capture = capture_golden(driver.run(scenario))
        encoded = json.dumps(capture, indent=2, sort_keys=True) + "\n"
        path = golden_path(base_dir, scenario.id)
        path.write_text(encoded)
        written.append(path)
        goldens[scenario.id] = _sha256(encoded.encode())
    cli_surface = derive_cli_surface()
    cli_document = {
        "contract": "cli-output",
        "version": CONTRACT_VERSION,
        **provenance,
        "group": cli_surface["group"],
        "commands": cli_surface["commands"],
        "mcp_tools": derive_mcp_surface(),
        "golden_sha256": goldens,
    }
    cli_path = snapshot_path(base_dir, "cli-output")
    cli_path.parent.mkdir(parents=True, exist_ok=True)
    cli_path.write_text(json.dumps(cli_document, indent=2, sort_keys=True) + "\n")
    written.append(cli_path)

    dynatrace_document = {
        "contract": "dynatrace-provider",
        "version": CONTRACT_VERSION,
        **provenance,
        **derive_dynatrace_contract(),
    }
    dynatrace_path = snapshot_path(base_dir, "dynatrace-provider")
    dynatrace_path.parent.mkdir(parents=True, exist_ok=True)
    dynatrace_path.write_text(json.dumps(dynatrace_document, indent=2, sort_keys=True) + "\n")
    written.append(dynatrace_path)

    return written
