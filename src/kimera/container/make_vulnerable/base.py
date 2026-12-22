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

import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any

from rich.panel import Panel

from ...domain.journal import OperationRecord
from ...domain.models import AttackPath, ExploitResult, SecurityTest
from ...domain.mutation import MUTATE_DEPLOYMENT, EffectAction, EffectSpec, MutationWriter
from ...domain.object_ref import ObjectRef, ObjectScope
from ..core.journal import pending_operations
from ..core.k8s_client import K8sClient
from ..core.logger import SecurityLogger, console, setup_logger
from .legacy_mutations import (
    cleanup_legacy_mutation,
    mark_legacy_manual_recovery,
    patch_deployment_with_legacy_journal,
)
from .probe_execution import (
    display_results,
    extract_paths,
    marker_matches,
    run_interactive_flow,
    run_security_tests,
)

# technique_engine imports the original private helper from this module.
_marker_matches = marker_matches


class BaseExploit(ABC):
    """Base class for all security exploits."""

    name: str = ""
    risk_level: str = "MEDIUM"
    vulnerability_type: str = ""
    description: str = ""

    def __init__(
        self,
        k8s_client: K8sClient,
        service: str | None = None,
        logger: SecurityLogger | None = None,
        *,
        mutation_writer: MutationWriter | None = None,
        run_id: str | None = None,
    ):
        """Initialize exploit with Kubernetes client, service, and logger.

        ``mutation_writer`` is the explicit write surface injected by CLI/MCP
        composition; when absent, mutations use the legacy inline path.
        ``run_id`` is the guarded run identity used for run-owned names and
        labels, and is supplied only for guarded composition.
        """
        self.k8s = k8s_client
        self.service = service or self.get_default_service()
        if not self.service:
            raise ValueError(
                f"No service specified for {self.name}. "
                "Use --service or configure exploit_mappings in your profile."
            )
        self.logger = logger or SecurityLogger(setup_logger(__name__))
        self._writer = mutation_writer
        self._run_id = run_id

    def get_default_service(self) -> str:
        """Get the default service for this exploit.

        Returns empty string by default. Override in subclasses or pass
        a service to ``__init__`` / configure via ``exploit_mappings``.
        """
        return ""

    @abstractmethod
    def get_vulnerable_patch(self) -> list[dict[str, Any]]:
        """Get JSON patch to make service vulnerable."""
        pass

    def get_secure_patch(self) -> list[dict[str, Any]]:
        """Return empty list — secure patches are generated dynamically via LLM."""
        return []

    @abstractmethod
    def check_vulnerability(self) -> bool:
        """Check if service is vulnerable."""
        pass

    @abstractmethod
    def demonstrate(self) -> ExploitResult:
        """Demonstrate the exploit."""
        pass

    def show_info(self) -> None:
        """Display exploit information."""
        content = (
            f"[bold]Target:[/bold] {self.service}\n"
            f"[bold]Risk:[/bold]   {self.risk_level}\n\n"
            f"{self.description}"
        )
        console.print()
        console.print(Panel(content, title=f"[bold]{self.name}[/bold]", border_style="red"))

    def make_vulnerable(self, dry_run: bool = False) -> bool:
        """Apply vulnerable configuration."""
        self.logger.info(f"Applying vulnerable configuration to {self.service}...")
        patches = self.get_vulnerable_patch()
        if dry_run:
            return self.k8s.patch_deployment(self.service, patches, dry_run=True)

        if self._writer is not None:
            effect = EffectSpec(
                action=EffectAction.PATCH_DEPLOYMENT,
                target=self._deployment_ref(),
                patch=tuple(patches),
            )
            self._writer_operation(MUTATE_DEPLOYMENT, [effect])
            self.logger.success(f"Applied vulnerable configuration to {self.service}")
            return True

        success = patch_deployment_with_legacy_journal(
            exploit_type=self.vulnerability_type,
            service=self.service,
            namespace=self.k8s.namespace,
            target_uid=self._deployment_uid(),
            write=lambda: self.k8s.patch_deployment(self.service, patches, dry_run=False),
        )
        if success:
            self.logger.success(f"Applied vulnerable configuration to {self.service}")
        return success

    def _writer_operation(self, family: str, effects: list[EffectSpec]) -> None:
        """Execute a complete typed effect plan through the injected writer.

        Writer errors (denial, conflict, deadline, write failure) propagate:
        the operation has already journaled the exact slot outcome, and a
        quiet False would conflate an authorization verdict with a failure.
        """
        if self._writer is None:
            raise RuntimeError("writer operation requires an injected mutation writer")
        operation = self._writer.begin_operation(family, effects)
        for effect in effects:
            # Executable slot actions share their name with the operation method.
            slot = getattr(operation, str(effect.action))
            slot(effect)
        operation.complete()

    def _deployment_ref(self) -> ObjectRef:
        """Typed reference to the target Deployment with identity preconditions."""
        uid, resource_version = self._deployment_identity()
        return ObjectRef(
            api_version="apps/v1",
            kind="Deployment",
            name=self.service,
            namespace=self.k8s.namespace,
            scope=ObjectScope.NAMESPACED,
            uid=uid,
            resource_version=resource_version,
        )

    def _owned_name(self, base_name: str) -> str:
        """Run-unique object name in guarded composition, fixed legacy name otherwise."""
        if not self._run_id:
            return base_name
        return f"{base_name}-{str(self._run_id).replace('-', '')}"

    def _ownership_labels(self) -> dict[str, str]:
        """Ownership labels for run-created objects; run-id only in guarded composition."""
        labels = {"app.kubernetes.io/managed-by": "kimera"}
        if self._run_id:
            labels["kimera.io/run-id"] = str(self._run_id)
        return labels

    def _deployment_identity(self) -> tuple[str | None, str | None]:
        deployment = self.k8s.get_deployment(self.service)
        metadata = deployment.metadata if deployment is not None else None
        if metadata is None:
            return None, None
        uid = metadata.uid
        resource_version = metadata.resource_version
        return (
            uid if isinstance(uid, str) else None,
            resource_version if isinstance(resource_version, str) else None,
        )

    def _deployment_uid(self) -> str | None:
        return self._deployment_identity()[0]

    def _matching_pending(self) -> OperationRecord | None:
        for op in pending_operations(self.k8s.namespace):
            if op.exploit_type == self.vulnerability_type and op.service == self.service:
                return op
        return None

    def make_secure(self, dry_run: bool = False) -> bool:
        """Print remediation guidance for this exploit type.

        Remediations are generated dynamically via ``kimera generate`` and
        applied via ``kimera apply``. This method provides the commands needed.
        """
        ns = self.k8s.namespace
        console.print(f"\n[bold]Remediation: {self.name}[/bold]\n")
        console.print(f"  kimera -n {ns} generate --type {self.vulnerability_type} --apply\n")
        console.print("[dim]Or generate to file first:[/dim]")
        console.print(f"  kimera -n {ns} generate --type {self.vulnerability_type} -o fix.yaml")
        console.print(f"  kimera -n {ns} apply fix.yaml\n")
        return True

    def revert(self, dry_run: bool = False) -> bool:
        """Revert to the original deployment state via rollback.

        Unlike ``make_secure`` (which applies a hardened config),
        this rolls back to the deployment's previous revision.
        """
        self.logger.info(f"Reverting {self.service} to previous revision...")
        if dry_run:
            self.logger.info(f"DRY RUN: Would rollback {self.service}")
            return True

        operation = self._matching_pending()
        if operation is not None and operation.target_uid:
            current_uid = self._deployment_uid()
            if current_uid is not None and current_uid != operation.target_uid:
                self.logger.warning(
                    f"{self.service} was recreated since the mutation; refusing rollback."
                )
                mark_legacy_manual_recovery(operation)
                return False

        success = self.k8s.rollback_deployment(self.service)
        if success:
            # Verify the rollback actually removed the vulnerability
            still_vulnerable = self.check_vulnerability()
            if still_vulnerable:
                self.logger.warning(
                    f"Rollback completed but {self.service} still appears vulnerable. "
                    "The previous revision may itself be vulnerable."
                )
            else:
                self.logger.success(f"Reverted {self.service} — verified not vulnerable")
            cleanup_legacy_mutation(self.vulnerability_type, self.service, self.k8s.namespace)
        return success

    def _run_tests(
        self,
        pod_name: str,
        tests: list[SecurityTest],
        message: str = "",
    ) -> ExploitResult:
        """Run a list of security tests in a pod and collect evidence."""
        return run_security_tests(
            pod_name,
            tests,
            message,
            fallback_message=f"{self.name} exploit demonstrated",
            exec_in_pod=self.k8s.exec_in_pod,
            extract_output=self._extract_paths,
            match_marker=lambda marker, output: _marker_matches(marker, output),
            logger=self.logger,
            display_console=console,
        )

    def _extract_paths(self, output: str) -> tuple[str, list[AttackPath]]:
        """Split probe output into operator-visible text and recorded attack paths."""
        return extract_paths(output, source=self.service, logger=self.logger)

    def run_interactive(
        self, make_vulnerable_if_needed: Callable[[], bool] | None = None
    ) -> ExploitResult:
        """Run the demonstration, offering to introduce the vulnerability first."""
        return run_interactive_flow(
            self,
            make_vulnerable_if_needed,
            display_console=console,
            display_result=self._display_results,
            sleep=time.sleep,
        )

    def _display_results(self, result: ExploitResult) -> None:
        """Display consolidated exploit findings."""
        display_results(result, display_console=console)
