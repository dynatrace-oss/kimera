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

"""Exploit for overly permissive RBAC configuration.

Demonstrates the impact of granting excessive permissions to ServiceAccounts
by creating an overpermissive SA, binding it to a powerful role, and showing
what an attacker could do from a pod running as that SA.
"""

from typing import Any, cast

from kubernetes.client import V1ClusterRole, V1Role, V1RoleBinding

from ...domain.models import ExploitResult
from ...domain.mutation import MUTATE_RBAC, MutationWriter
from ..core.k8s_client import K8sClient
from ..core.logger import SecurityLogger, console
from .base import BaseExploit
from .legacy_mutations import (
    cleanup_legacy_mutation,
    mark_legacy_manual_recovery,
    mutate_rbac_with_legacy_journal,
)
from .rbac_plan import build_rbac_effect_plan, build_rbac_manifests
from .test_loader import load_exploit_tests

# Resources created by this exploit (for cleanup)
_SA_NAME = "kimera-overpermissive-sa"
_ROLE_NAME = "kimera-overpermissive-role"
_BINDING_NAME = "kimera-overpermissive-binding"


class RBACExploit(BaseExploit):
    """Exploit demonstrating overpermissive RBAC configuration.

    Creates a ServiceAccount with broad permissions (list secrets, exec into pods,
    patch deployments) and demonstrates what an attacker can do with it.
    """

    name = "RBAC Abuse"
    risk_level = "CRITICAL"
    vulnerability_type = "rbac-abuse"
    description = """This exploit demonstrates the impact of overpermissive RBAC:

                - Service accounts with cluster-admin or broad roles
                - Ability to list and read secrets across the namespace
                - Ability to exec into other pods (container escape)
                - Ability to create/patch deployments (inject malicious containers)
                - Ability to access the Kubernetes API for lateral movement

                RBAC misconfigurations are the #1 real-world Kubernetes attack
                vector. A compromised pod with an overpermissive SA can escalate
                to full cluster compromise."""

    def __init__(
        self,
        k8s_client: K8sClient,
        service: str | None = None,
        logger: SecurityLogger | None = None,
        *,
        mutation_writer: MutationWriter | None = None,
        run_id: str | None = None,
    ) -> None:
        """Initialize RBAC exploit."""
        super().__init__(
            k8s_client, service, logger, mutation_writer=mutation_writer, run_id=run_id
        )
        self._created_resources: list[str] = []

    def get_vulnerable_patch(self) -> list[dict[str, Any]]:
        """Patch the deployment to use the overpermissive SA.

        Unlike container-level exploits, this also creates the SA, Role, and
        RoleBinding before patching the deployment.
        """
        return [
            {
                "op": "add",
                "path": "/spec/template/spec/serviceAccountName",
                "value": self._owned_name(_SA_NAME),
            },
            {
                "op": "add",
                "path": "/spec/template/spec/automountServiceAccountToken",
                "value": True,
            },
        ]

    def make_vulnerable(self, dry_run: bool = False) -> bool:
        """Create overpermissive RBAC resources and patch the deployment."""
        namespace = self.k8s.namespace
        self.logger.info(f"Creating overpermissive RBAC resources in {namespace}...")

        if dry_run:
            self.logger.info(
                f"DRY RUN: Would create SA {_SA_NAME}, Role {_ROLE_NAME}, "
                f"RoleBinding {_BINDING_NAME}"
            )
            return True

        if self._writer is not None:
            return self._writer_make_vulnerable(namespace)

        legacy_labels = {"app.kubernetes.io/managed-by": "kimera"}
        sa_body, role_body, binding_body = build_rbac_manifests(
            namespace, _SA_NAME, _ROLE_NAME, _BINDING_NAME, legacy_labels
        )
        return mutate_rbac_with_legacy_journal(
            exploit_type=self.vulnerability_type,
            service=self.service,
            namespace=namespace,
            target_uid=self._deployment_uid(),
            sa_name=_SA_NAME,
            role_name=_ROLE_NAME,
            binding_name=_BINDING_NAME,
            create_service_account=lambda: self.k8s.create_service_account(sa_body, namespace),
            create_role=lambda: self.k8s.rbac_v1.create_namespaced_role(
                namespace=namespace, body=cast(V1Role, role_body)
            ),
            create_role_binding=lambda: self.k8s.rbac_v1.create_namespaced_role_binding(
                namespace=namespace, body=cast(V1RoleBinding, binding_body)
            ),
            patch_deployment=lambda: self.k8s.patch_deployment(
                self.service, self.get_vulnerable_patch(), dry_run=False
            ),
            track_created=self._created_resources.append,
            logger=self.logger,
        )

    def _writer_make_vulnerable(self, namespace: str) -> bool:
        """Fan the RBAC demonstration out into four typed object effects.

        One composite operation — ServiceAccount, Role, RoleBinding creates
        plus the Deployment patch — so the guarded writer accounts for each
        object and reserves the full budget before the first write.
        """
        labels = self._ownership_labels()
        sa_name = self._owned_name(_SA_NAME)
        role_name = self._owned_name(_ROLE_NAME)
        binding_name = self._owned_name(_BINDING_NAME)
        effects = build_rbac_effect_plan(
            namespace=namespace,
            sa_name=sa_name,
            role_name=role_name,
            binding_name=binding_name,
            labels=labels,
            deployment_ref=self._deployment_ref(),
            deployment_patch=tuple(self.get_vulnerable_patch()),
        )
        self._writer_operation(MUTATE_RBAC, effects)
        self.logger.success(f"Patched {self.service} to use SA {sa_name}")
        return True

    def check_vulnerability(self) -> bool:
        """Check if the service is using an overpermissive SA."""
        pod_name = self.k8s.find_pod_for_service(self.service)
        if not pod_name:
            return False

        try:
            pod = self.k8s.v1.read_namespaced_pod(pod_name, self.k8s.namespace)
            sa_name = (pod.spec.service_account_name if pod.spec else None) or "default"

            # Check if the SA has any RoleBindings with dangerous permissions
            namespace = self.k8s.namespace
            try:
                bindings = self.k8s.rbac_v1.list_namespaced_role_binding(namespace)
                for rb in bindings.items:
                    for subject in rb.subjects or []:
                        if subject.kind == "ServiceAccount" and subject.name == sa_name:
                            role_name = rb.role_ref.name
                            role: V1ClusterRole | V1Role
                            try:
                                if rb.role_ref.kind == "ClusterRole":
                                    role = self.k8s.rbac_v1.read_cluster_role(role_name)
                                else:
                                    role = self.k8s.rbac_v1.read_namespaced_role(
                                        role_name, namespace
                                    )
                                for rule in role.rules or []:
                                    resources = rule.resources or []
                                    verbs = rule.verbs or []
                                    if "secrets" in resources and (
                                        "list" in verbs or "get" in verbs or "*" in verbs
                                    ):
                                        return True
                                    if "*" in resources and "*" in verbs:
                                        return True
                            except Exception:  # noqa: S110, S112
                                continue
            except Exception:  # noqa: S110
                pass

            return False

        except Exception as e:
            self.logger.error(f"Error checking RBAC for {self.service}: {e}")
            return False

    def demonstrate(self) -> ExploitResult:
        """Demonstrate RBAC abuse from inside a pod."""
        self.logger.exploit("Demonstrating RBAC abuse risks...")

        pod_name = self.k8s.find_pod_for_service(self.service)
        if not pod_name:
            return ExploitResult(success=False, message="Pod not found for service")

        tests, summary_impact = load_exploit_tests(self.vulnerability_type)
        result = self._run_tests(pod_name, tests, "RBAC abuse exploit demonstrated")

        self.logger.exploit("=== Impact Summary ===")
        for item in summary_impact:
            console.print(f"  • {item}")

        return result

    def revert(self, dry_run: bool = False) -> bool:
        """Revert RBAC changes: rollback deployment + delete created resources."""
        namespace = self.k8s.namespace

        if dry_run:
            self.logger.info(
                f"DRY RUN: Would rollback {self.service} and delete "
                f"SA/{_SA_NAME}, Role/{_ROLE_NAME}, RoleBinding/{_BINDING_NAME}"
            )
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

        # Rollback deployment first
        self.k8s.rollback_deployment(self.service)

        # Delete RBAC resources
        try:
            self.k8s.rbac_v1.delete_namespaced_role_binding(_BINDING_NAME, namespace)
            self.logger.success(f"Deleted RoleBinding {_BINDING_NAME}")
        except Exception:  # noqa: S110
            pass

        try:
            self.k8s.rbac_v1.delete_namespaced_role(_ROLE_NAME, namespace)
            self.logger.success(f"Deleted Role {_ROLE_NAME}")
        except Exception:  # noqa: S110
            pass

        self.k8s.delete_service_account(_SA_NAME, namespace)

        cleanup_legacy_mutation(self.vulnerability_type, self.service, namespace)
        self.logger.success("RBAC exploit reverted")
        return True
