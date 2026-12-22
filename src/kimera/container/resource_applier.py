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

import yaml

from kimera.domain.mutation import (
    MUTATE_NETWORK_POLICY,
    EffectSpec,
    MutationWriter,
    WriteOutcome,
)

from .core.k8s_client import K8sClient
from .core.logger import SecurityLogger
from .resource_apply_effects import ResourceApplyResult, create_effect, execute_effects
from .resource_apply_exploits import apply_exploit_patch_file

TOOLKIT_LABEL = "app.kubernetes.io/managed-by"
TOOLKIT_LABEL_VALUE = "kimera"
RUN_ID_LABEL = "kimera.io/run-id"

# Resource kinds we know how to apply
SUPPORTED_KINDS = {"NetworkPolicy"}


class ResourceApplier:
    """Applies Kubernetes resources from YAML files with safety validation.

    Handles multi-document YAML, injects kimera management labels, validates
    resources, and records operations in the journal for clean revert.
    """

    def __init__(
        self,
        k8s: K8sClient,
        logger: SecurityLogger,
        mutation_writer: MutationWriter | None = None,
        run_id: str | None = None,
    ) -> None:
        """Configure the applier with an optional explicit mutation writer."""
        self.k8s = k8s
        self.logger = logger
        self.mutation_writer = mutation_writer
        self.run_id = run_id

    def apply_from_file(
        self,
        path: str | Path,
        namespace: str | None = None,
        dry_run: bool = False,
    ) -> ResourceApplyResult:
        """Apply Kubernetes resources from a YAML file.

        Args:
            path: Path to multi-document YAML file.
            namespace: Target namespace (injected if not set on resources).
            dry_run: If True, validate but do not apply.

        Returns:
            Legacy ``(applied_count, total_count)`` pair carrying declared effects
            and any writer outcomes.
        """
        ns = namespace or self.k8s.namespace
        resources = self._parse_yaml(path)

        if not resources:
            self.logger.warning(f"No valid resources found in {path}")
            return ResourceApplyResult(0, 0)

        effects: list[EffectSpec] = []
        outcomes: tuple[WriteOutcome, ...] = ()
        if self.mutation_writer is not None and not dry_run:
            for resource in resources:
                self._inject_label(resource)
                self._inject_namespace(resource, ns)
                effects.append(create_effect(resource))
            outcomes = execute_effects(self.mutation_writer, MUTATE_NETWORK_POLICY, tuple(effects))
            applied = len(outcomes)
        else:
            applied = 0
            for resource in resources:
                self._inject_label(resource)
                self._inject_namespace(resource, ns)
                effects.append(create_effect(resource))
                success = self._apply_resource(resource, ns, dry_run)
                if success:
                    applied += 1

        if not dry_run:
            self._report(applied, len(resources), "resources", path)

        return ResourceApplyResult(
            applied,
            len(resources),
            effects=tuple(effects),
            outcomes=outcomes,
        )

    def _report(self, applied: int, total: int, noun: str, path: str | Path) -> None:
        """Report an apply outcome at a severity that matches what happened."""
        summary = f"Applied {applied}/{total} {noun} from {path}"
        if applied == total:
            self.logger.success(summary)
        elif applied == 0:
            self.logger.error(summary)
        else:
            self.logger.warning(summary)

    def _parse_yaml(self, path: str | Path) -> list[dict[str, Any]]:
        """Parse a multi-document YAML file into a list of resource dicts."""
        path = Path(path)
        if not path.exists():
            self.logger.error(f"File not found: {path}")
            return []

        try:
            text = path.read_text()
        except OSError as e:
            self.logger.error(f"Failed to read {path}: {e}")
            return []

        resources: list[dict[str, Any]] = []
        try:
            for doc in yaml.safe_load_all(text):
                if doc is None:
                    continue
                if not self._validate_resource(doc):
                    continue
                resources.append(doc)
        except yaml.YAMLError as e:
            self.logger.error(f"Invalid YAML in {path}: {e}")
            return []

        return resources

    def _validate_resource(self, resource: dict[str, Any]) -> bool:
        """Validate a resource dict has required Kubernetes fields."""
        missing = []
        if "apiVersion" not in resource:
            missing.append("apiVersion")
        if "kind" not in resource:
            missing.append("kind")
        if not resource.get("metadata", {}).get("name"):
            missing.append("metadata.name")

        if missing:
            self.logger.warning(f"Skipping resource: missing {', '.join(missing)}")
            return False

        kind = resource["kind"]
        if kind not in SUPPORTED_KINDS:
            self.logger.warning(f"Unsupported resource kind: {kind} — skipping")
            return False

        return True

    def _inject_label(self, resource: dict[str, Any]) -> None:
        """Ensure the kimera managed-by label is present."""
        metadata = resource.setdefault("metadata", {})
        labels = metadata.setdefault("labels", {})

        if labels.get(TOOLKIT_LABEL) != TOOLKIT_LABEL_VALUE:
            labels[TOOLKIT_LABEL] = TOOLKIT_LABEL_VALUE
            name = metadata.get("name", "unknown")
            self.logger.info(f"Injected {TOOLKIT_LABEL}: {TOOLKIT_LABEL_VALUE} on {name}")
        if self.run_id is not None:
            labels[RUN_ID_LABEL] = self.run_id

    def _inject_namespace(self, resource: dict[str, Any], namespace: str) -> None:
        """Set the namespace on a resource if not already set."""
        metadata = resource.setdefault("metadata", {})
        if not metadata.get("namespace"):
            metadata["namespace"] = namespace

    def apply_exploit_patches(
        self,
        path: str | Path,
        namespace: str | None = None,
        dry_run: bool = False,
    ) -> ResourceApplyResult:
        """Apply exploit patches from a YAML file to deployments.

        Each YAML document must have ``target.deployment``, ``type``, and ``patches``
        fields. Patches are applied via ``K8sClient.patch_deployment()``.

        Args:
            path: Path to multi-document exploit YAML file.
            namespace: Fallback namespace (used if not set on target).
            dry_run: If True, validate but do not apply.

        Returns:
            Legacy ``(applied_count, total_count)`` pair carrying declared effects
            and any writer outcomes.
        """
        return apply_exploit_patch_file(self, path, namespace, dry_run)

    def _apply_resource(self, resource: dict[str, Any], namespace: str, dry_run: bool) -> bool:
        """Apply a single resource to the cluster."""
        kind = resource["kind"]
        name = resource["metadata"]["name"]

        if kind == "NetworkPolicy":
            return self.k8s.create_network_policy(resource, namespace, dry_run=dry_run)

        self.logger.warning(f"Cannot apply {kind}/{name} — unsupported kind")
        return False
