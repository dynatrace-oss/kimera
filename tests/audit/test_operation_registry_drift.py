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

"""Migration coverage audit, mirror parity and no-dispatch conformance.

The audit consumes the merged TICKET migration matrix as input evidence. It never
authors, extends or repairs the migration record.
"""

import ast
import copy
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from kimera.domain.mutation import EffectAction, MutationFamily
from kimera.domain.operation_registry import OPERATION_REGISTRY, REGISTRY_DOCUMENT_SHA256

MUTATION_FAMILIES_COMPAT = frozenset(member.value for member in MutationFamily)
EFFECT_ACTIONS_COMPAT = frozenset(member.value for member in EffectAction)

REPO_ROOT = Path(__file__).resolve().parents[2]
COVERAGE_PATH = REPO_ROOT / "tests" / "audit" / "operation_registry_migration_decisions.json"
MATRIX_PATH = REPO_ROOT / "tests" / "audit" / "execution_migration_matrix.json"
MIRROR_PATH = REPO_ROOT / "src" / "kimera" / "domain" / "operation_registry.py"
GENERATOR_PATH = REPO_ROOT / "tools" / "generate_operation_mirror.py"

DISPOSITIONS = {
    "typed-initial",
    "typed-future",
    "compat-only",
    "removal-target",
    "denied-v1",
    "out-of-scope-fixed-local",
}

# Consistency between a coverage row disposition and the matrix migration target of its
# surface. typed replacements never pair with removal: the migration record says the
# surface is not needed, so claiming a typed replacement contradicts it. typed-initial
# never pairs with probe targets because executable registry v1 has no probe operation.
CONSISTENT = {
    "api-observation": {
        "typed-initial",
        "typed-future",
        "removal-target",
        "compat-only",
        "denied-v1",
    },
    "server-side-dry-run": {
        "typed-initial",
        "typed-future",
        "removal-target",
        "compat-only",
        "denied-v1",
    },
    "purpose-built-probe": {"typed-future", "removal-target", "compat-only"},
    "approved-container-context-probe": {"typed-future", "removal-target", "compat-only"},
    "removal": {"removal-target", "compat-only", "out-of-scope-fixed-local"},
}

MATRIX_ROW_FIELDS = {
    "security_claim",
    "inputs",
    "privileges",
    "side_effects",
    "output_parsing",
    "cleanup_behavior",
    "failure_ambiguity",
    "migration_target",
    "rationale",
    "stable_identity",
    "executable_kind",
    "definition_sha256",
    "locator",
}

GENERIC_REPLACEMENT_TOKENS = {"create", "patch", "shell", "command", "exec", "manifest"}


def load_coverage() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(COVERAGE_PATH.read_text(encoding="utf-8"))
    return loaded


def load_matrix() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
    return loaded


def audit_coverage(coverage: dict[str, Any], matrix: dict[str, Any]) -> list[str]:
    """Run the coverage audit and return every violation. An empty result passes."""
    violations: list[str] = []
    rows = coverage.get("rows", [])

    initial_operations = set(coverage.get("initial_operations", []))
    future_families = set(coverage.get("future_operation_families", []))
    dispositions = set(coverage.get("dispositions", []))
    if dispositions != DISPOSITIONS:
        violations.append(
            f"coverage dispositions {sorted(dispositions)} diverge from the closed vocabulary"
        )

    # Matrix completeness against the task list field list.
    matrix_rows = matrix.get("rows", [])
    if not matrix_rows:
        violations.append("migration matrix is absent or carries no rows")
    for matrix_row in matrix_rows:
        missing = MATRIX_ROW_FIELDS - set(matrix_row)
        if missing:
            violations.append(
                f"matrix row {matrix_row.get('stable_identity', '?')} incomplete: missing {sorted(missing)}"
            )

    matrix_targets = {
        row.get("stable_identity"): row.get("migration_target") for row in matrix_rows
    }

    # Row validity, exact coverage of matrix surfaces and contradiction freedom.
    matrix_surface_rows: dict[str, dict[str, Any]] = {}
    vocabulary_rows: dict[str, dict[str, Any]] = {}
    for row in rows:
        surface = row.get("surface", "?")
        if row.get("disposition") not in DISPOSITIONS:
            violations.append(f"{surface}: invalid disposition {row.get('disposition')!r}")
        if not row.get("owner"):
            violations.append(f"{surface}: owner missing")
        if row.get("surface_kind") == "matrix-surface":
            if surface in matrix_surface_rows:
                violations.append(f"{surface}: duplicate coverage row")
            matrix_surface_rows[surface] = row
        else:
            if surface in vocabulary_rows:
                violations.append(f"{surface}: duplicate vocabulary row")
            vocabulary_rows[surface] = row

        disposition = row.get("disposition")
        replacement = row.get("replacement")
        if replacement is not None:
            if replacement in GENERIC_REPLACEMENT_TOKENS:
                violations.append(
                    f"{surface}: replacement {replacement!r} is a generic operation contract"
                )
            if disposition == "typed-initial" and replacement not in initial_operations:
                violations.append(
                    f"{surface}: typed-initial replacement {replacement!r} is not a registered initial operation"
                )
            if disposition == "typed-future" and replacement not in future_families:
                violations.append(
                    f"{surface}: typed-future replacement {replacement!r} is not a documented future-operation family"
                )
        if disposition == "typed-initial" and replacement is None:
            violations.append(f"{surface}: typed-initial row names no replacement")
        if row.get("surface_kind") == "matrix-surface" and surface in matrix_targets:
            target = matrix_targets[surface]
            if row.get("migration_target") != target:
                violations.append(
                    f"{surface}: coverage migration target {row.get('migration_target')!r} contradicts matrix target {target!r}"
                )
            elif disposition not in CONSISTENT.get(target, set()):
                violations.append(
                    f"{surface}: disposition {disposition!r} inconsistent with matrix target {target!r}"
                )

    for stable_identity in matrix_targets:
        if stable_identity not in matrix_surface_rows:
            violations.append(f"matrix surface {stable_identity} lacks a coverage row")
    for surface in matrix_surface_rows:
        if surface not in matrix_targets:
            violations.append(f"coverage row {surface} documents a surface absent from the matrix")

    return violations


def test_coverage_artifact_passes_against_merged_matrix() -> None:
    violations = audit_coverage(load_coverage(), load_matrix())
    assert violations == [], "\n".join(violations)


def test_vocabulary_surfaces_exactly_covered() -> None:
    coverage = load_coverage()
    rows = {
        row["surface"]: row for row in coverage["rows"] if row["surface_kind"] != "matrix-surface"
    }

    techniques = {
        f.stem.split("-")[0]
        for f in (REPO_ROOT / "src" / "kimera" / "config" / "techniques").glob("[A-Z]*-*.yaml")
    }
    for technique in techniques:
        assert f"technique:{technique}" in rows, f"technique {technique} lacks a coverage row"
    technique_rows = [surface for surface in rows if surface.startswith("technique:")]
    assert len(technique_rows) == len(set(technique_rows)), "duplicate technique rows"

    for probe in [
        "app_request",
        "capability_check",
        "command",
        "count_check",
        "dns_resolve",
        "file_content",
        "path_exists",
        "port_open",
        "socket_check",
        "writable",
    ]:
        assert f"probe-type:{probe}" in rows, f"probe type {probe} lacks a coverage row"

    exploits = {
        f.stem
        for f in (REPO_ROOT / "src" / "kimera" / "config" / "exploits").glob("*.yaml")
        if f.stem != "registry"
    }
    for exploit in exploits:
        assert f"exploit-type:{exploit}" in rows, f"exploit type {exploit} lacks a coverage row"

    for family in sorted(MUTATION_FAMILIES_COMPAT):
        assert f"mutation-family:{family}" in rows, f"mutation family {family} lacks a coverage row"
    for action in sorted(EFFECT_ACTIONS_COMPAT):
        assert f"effect-action:{action}" in rows, f"effect action {action} lacks a coverage row"
    for verdict in ["pass", "fail", "error", "skipped"]:
        assert f"verdict:{verdict}" in rows, f"verdict {verdict} lacks a coverage row"
    for token in ["PRESENT", "ABSENT", "NOT_OBSERVED", "UNKNOWN"]:
        assert f"provider-observation:{token}" in rows, (
            f"provider observation {token} lacks a coverage row"
        )
    for token in ["COMPLETE", "PARTIAL", "UNAVAILABLE"]:
        assert f"provider-coverage:{token}" in rows, (
            f"provider coverage {token} lacks a coverage row"
        )


def test_mutation_vocabulary_exact_comparison() -> None:
    """The registry mutation_families and effect_actions exactly equal the legacy Python
    compatibility vocabularies. Python is not the authority; drift fails the audit."""
    assert set(OPERATION_REGISTRY.mutation_families) == set(MUTATION_FAMILIES_COMPAT)
    assert set(OPERATION_REGISTRY.effect_actions) == set(EFFECT_ACTIONS_COMPAT)
    assert set(OPERATION_REGISTRY.denied_effect_actions) == {"delete_collection"}
    assert set(OPERATION_REGISTRY.denied_effect_actions) <= set(OPERATION_REGISTRY.effect_actions)


def test_mirror_document_hash_equals_embedded_hash() -> None:
    import hashlib

    embedded = (REPO_ROOT / "controller" / "operations" / "registry.v1.json").read_bytes()
    assert REGISTRY_DOCUMENT_SHA256 == hashlib.sha256(embedded).hexdigest()


def render_mirror_bytes() -> bytes:
    """Render the mirror through the generator module in-process."""
    spec = importlib.util.spec_from_file_location("generate_operation_mirror", GENERATOR_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("generator module spec unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rendered: bytes = module.render_mirror().encode("utf-8")
    return rendered


def test_generated_mirror_byte_clean() -> None:
    assert MIRROR_PATH.read_bytes() == render_mirror_bytes(), (
        "mirror drift; regenerate with tools/generate_operation_mirror.py"
    )


def test_generated_mirror_byte_drift_detected() -> None:
    """Oracle proof: the byte comparison distinguishes a tampered mirror from the render."""
    rendered = render_mirror_bytes()
    tampered = rendered + b"\n"
    assert MIRROR_PATH.read_bytes() == rendered
    assert tampered != rendered


def test_mirror_digest_mismatch_detected() -> None:
    """Oracle proof: a mirror digest not matching the embedded bytes fails the comparison."""
    import hashlib

    embedded = (REPO_ROOT / "controller" / "operations" / "registry.v1.json").read_bytes()
    embedded_digest = hashlib.sha256(embedded).hexdigest()
    tampered_digest = hashlib.sha256(embedded + b" ").hexdigest()
    assert embedded_digest != tampered_digest
    assert REGISTRY_DOCUMENT_SHA256 == embedded_digest


def test_no_dispatch_scan() -> None:
    """The mirror contains no Kubernetes client import, subprocess import, dynamic import,
    pod-exec reference, callable handler table or dispatch method."""
    source = MIRROR_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import | ast.ImportFrom):
            module = getattr(node, "module", "") or ""
            names = [alias.name for alias in node.names]
            for forbidden in ("kubernetes", "subprocess", "importlib"):
                assert forbidden not in module and forbidden not in names, (
                    f"mirror imports {forbidden}"
                )
    forbidden_fragments = ["exec_in_pod", "exec-in-pod", "handler_table", "dispatch", "importlib"]
    for fragment in forbidden_fragments:
        assert fragment not in source, f"mirror references {fragment}"
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            pytest.fail(
                f"mirror defines function {node.name}; it is frozen metadata, never dispatch machinery"
            )
        if isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, ast.FunctionDef) and member.name not in ("model_config",):
                    pytest.fail(f"mirror class {node.name} defines method {member.name}")


def _mutated_coverage(mutate: Any) -> dict[str, Any]:
    coverage = copy.deepcopy(load_coverage())
    mutate(coverage)
    return coverage


def _mutated_matrix(mutate: Any) -> dict[str, Any]:
    matrix = copy.deepcopy(load_matrix())
    mutate(matrix)
    return matrix


def test_contradiction_rejection() -> None:
    """A coverage row migration target contradicting the matrix fails the audit."""

    def contradict(coverage: dict[str, Any]) -> None:
        for row in coverage["rows"]:
            if row["surface_kind"] == "matrix-surface":
                row["migration_target"] = (
                    "removal" if row["migration_target"] != "removal" else "api-observation"
                )
                return

    violations = audit_coverage(_mutated_coverage(contradict), load_matrix())
    assert any("contradicts" in violation for violation in violations)


def test_disposition_inconsistency_rejection() -> None:
    """A typed replacement claimed for a removal-targeted surface contradicts the matrix."""

    def contradict(coverage: dict[str, Any]) -> None:
        matrix = load_matrix()
        removal_surface = next(
            row["stable_identity"] for row in matrix["rows"] if row["migration_target"] == "removal"
        )
        for row in coverage["rows"]:
            if row["surface"] == removal_surface:
                row["disposition"] = "typed-initial"
                row["replacement"] = "assess_namespace"
                return

    violations = audit_coverage(_mutated_coverage(contradict), load_matrix())
    assert any("inconsistent" in violation for violation in violations)


def test_absent_matrix_fails() -> None:
    violations = audit_coverage(load_coverage(), {"rows": []})
    assert any("absent" in violation or "no rows" in violation for violation in violations)


def test_incomplete_matrix_fails() -> None:
    def strip(matrix: dict[str, Any]) -> None:
        del matrix["rows"][0]["security_claim"]

    violations = audit_coverage(load_coverage(), _mutated_matrix(strip))
    assert any("incomplete" in violation for violation in violations)


def test_missing_surface_row_fails() -> None:
    def drop(coverage: dict[str, Any]) -> None:
        # Drop exactly one matrix-surface row.
        seen = False
        kept = []
        for row in coverage["rows"]:
            if row["surface_kind"] == "matrix-surface" and not seen:
                seen = True
                continue
            kept.append(row)
        coverage["rows"] = kept

    violations = audit_coverage(_mutated_coverage(drop), load_matrix())
    assert any("lacks a coverage row" in violation for violation in violations)


def test_undocumented_surface_row_fails() -> None:
    def add(coverage: dict[str, Any]) -> None:
        coverage["rows"].append(
            {
                "surface": "python:kimera.nowhere::phantom#surface",
                "surface_kind": "matrix-surface",
                "migration_target": "removal",
                "disposition": "removal-target",
                "replacement": None,
                "owner": "test",
                "rationale": "phantom",
            }
        )

    violations = audit_coverage(_mutated_coverage(add), load_matrix())
    assert any("absent from the matrix" in violation for violation in violations)


def test_invalid_disposition_rejection() -> None:
    def invalidate(coverage: dict[str, Any]) -> None:
        coverage["rows"][0]["disposition"] = "typed-someday"

    violations = audit_coverage(_mutated_coverage(invalidate), load_matrix())
    assert any("invalid disposition" in violation for violation in violations)


def test_unregistered_initial_replacement_rejection() -> None:
    """A typed-initial row naming an operation outside the registered initial set fails."""

    def falsify(coverage: dict[str, Any]) -> None:
        for row in coverage["rows"]:
            if row["disposition"] == "typed-initial":
                row["replacement"] = "probe_tcp"
                return

    violations = audit_coverage(_mutated_coverage(falsify), load_matrix())
    assert any("not a registered initial operation" in violation for violation in violations)


def test_typed_future_must_name_documented_family() -> None:
    def falsify(coverage: dict[str, Any]) -> None:
        for row in coverage["rows"]:
            if row["disposition"] == "typed-future" and row["replacement"]:
                row["replacement"] = "assess_namespace"
                return

    violations = audit_coverage(_mutated_coverage(falsify), load_matrix())
    assert any("not a documented future-operation family" in violation for violation in violations)


def test_generic_replacement_rejection() -> None:
    def falsify(coverage: dict[str, Any]) -> None:
        for row in coverage["rows"]:
            if row["disposition"] == "typed-future" and row["replacement"]:
                row["replacement"] = "exec"
                return

    violations = audit_coverage(_mutated_coverage(falsify), load_matrix())
    assert any("generic operation contract" in violation for violation in violations)


def test_purpose_specific_names_not_rejected_by_substring() -> None:
    """patch_namespace_psa contains 'patch' but is a validated purpose-specific family."""
    violations = audit_coverage(load_coverage(), load_matrix())
    assert violations == []
    coverage = load_coverage()
    psa_rows = [row for row in coverage["rows"] if row.get("replacement") == "patch_namespace_psa"]
    assert psa_rows, "fixture must contain a purpose-specific replacement row"
