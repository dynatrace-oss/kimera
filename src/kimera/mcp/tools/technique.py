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

"""Technique tool logic: listing, noise-budget enforcement, execution, reload."""

from collections.abc import Callable
from typing import Any

from ...core import policy
from ...core.findings import TechniqueResult
from ...core.technique_engine import TechniqueRegistry
from . import ComposeExperimentWriter, GetK8s, RequireMutation


def list_techniques(registry: TechniqueRegistry, phase: str | None = None) -> dict[str, Any]:
    """List registered techniques, optionally filtered by attack phase."""
    if phase:
        ids = registry.list_by_phase(phase)
        techniques = [t for t in registry.list_techniques() if t["id"] in ids]
    else:
        techniques = registry.list_techniques()

    return {
        "techniques": techniques,
        "total": len(techniques),
        "summary": f"{len(techniques)} techniques available"
        + (f" in phase '{phase}'" if phase else " across all phases"),
    }


def attempt_technique(
    *,
    technique_id: str,
    namespace: str,
    target_pod: str | None,
    params: dict[str, str] | None,
    dry_run: bool,
    noise_budget: str,
    kubeconfig: str | None,
    registry: TechniqueRegistry,
    get_k8s: GetK8s,
    require_mutation: RequireMutation,
    execute: Callable[..., TechniqueResult],
    compose_writer: ComposeExperimentWriter,
) -> dict[str, Any]:
    """Execute one technique, enforcing the noise budget and mutation policy."""
    k8s = get_k8s(namespace, kubeconfig)

    # Enforce noise budget
    technique = registry.get(technique_id)
    if technique and noise_budget != "aggressive":
        noise_levels = {"stealth": ["very-low"], "cautious": ["very-low", "low", "medium"]}
        allowed = noise_levels.get(noise_budget, [])
        meta = registry._registry_data.get(technique_id, {})
        tech_noise = meta.get("noise", "high")
        if tech_noise not in allowed:
            return {
                "technique_id": technique_id,
                "blocked_by": "noise_budget",
                "noise_budget": noise_budget,
                "technique_noise": tech_noise,
                "summary": (
                    f"Technique {technique_id} blocked: noise level '{tech_noise}' "
                    f"exceeds budget '{noise_budget}'. "
                    f"Allowed levels: {allowed}"
                ),
            }
        if noise_budget == "cautious" and technique.mode == "exec":
            return {
                "technique_id": technique_id,
                "blocked_by": "noise_budget",
                "noise_budget": noise_budget,
                "summary": (
                    f"Technique {technique_id} blocked: exec-mode techniques "
                    f"are not allowed in cautious mode (detectable by Falco/Tetragon)."
                ),
            }

    if not dry_run:
        require_mutation(policy.MUTATE_NAMESPACE, namespace, 1)

    mutation_writer = None
    if not dry_run and technique is not None and technique.mode == "api":
        composed = compose_writer(k8s)
        if composed is not None:
            mutation_writer = composed.mutation_writer

    result: TechniqueResult = execute(
        k8s=k8s,
        registry=registry,
        technique_id=technique_id,
        target_pod=target_pod,
        params=params,
        dry_run=dry_run,
        mutation_writer=mutation_writer,
    )
    data: dict[str, Any] = result.model_dump()
    data["summary"] = result.to_summary()
    return data


def reload_techniques(registry: TechniqueRegistry) -> dict[str, Any]:
    """Reload technique definitions from disk and report the count delta."""
    old_count = registry.technique_count
    registry.reload()
    new_count = registry.technique_count
    added = new_count - old_count

    return {
        "previous_count": old_count,
        "current_count": new_count,
        "added": added,
        "techniques": registry.list_techniques(),
        "summary": (
            f"Reloaded: {new_count} techniques"
            + (f" (+{added} new)" if added > 0 else " (no changes)")
        ),
    }
