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

from functools import partial
from typing import Any

from ...domain.models import ExploitResult, SecurityTest
from ...domain.mutation import MUTATE_NETWORK_POLICY, EffectAction, EffectSpec
from ...domain.object_ref import ObjectRef, ObjectScope
from ..core.k8s_meta import meta_name
from ..core.logger import console
from . import network_policy_probes
from .base import BaseExploit
from .legacy_mutations import (
    cleanup_legacy_mutation,
    delete_network_policy_with_legacy_journal,
)
from .network_policy_probes import (
    DataStoreTarget,
    ServiceTarget,
    build_data_store_probes,
    build_dynamic_tests,
    discover_data_store_services,
    discover_reachable_services,
    discover_services,
)
from .test_loader import load_exploit_tests

# Compatibility exports for consumers that import probe constants from this module.
DATA_STORE_PORTS = network_policy_probes.DATA_STORE_PORTS
REDIS_PORT = network_policy_probes.REDIS_PORT
PROBE_TIMEOUT_SECONDS = network_policy_probes.PROBE_TIMEOUT_SECONDS
MAX_LATERAL_TARGETS = network_policy_probes.MAX_LATERAL_TARGETS

# Label used to identify network policies created by this toolkit
TOOLKIT_LABEL = "app.kubernetes.io/managed-by"
TOOLKIT_LABEL_VALUE = "kimera"


class MissingNetworkPoliciesExploit(BaseExploit):
    """Exploit demonstrating risks of missing network policies.

    Operates at the namespace level rather than patching deployments:
    ``make_vulnerable`` removes NetworkPolicies, restoring the flat network.
    """

    name = "Missing Network Policies"
    risk_level = "HIGH"
    vulnerability_type = "missing-network-policies"
    description = """Demonstrates risks of missing Kubernetes network policies:

                - Cross-namespace service discovery via DNS
                - Unrestricted lateral movement between pods
                - Data store access from unauthorized namespaces
                - Infrastructure reachability from application pods

                Without network policies, every pod can communicate with
                every other pod across all namespaces by default."""

    def get_vulnerable_patch(self) -> list[dict[str, Any]]:
        """Not used — vulnerability is the absence of network policies."""
        return []

    def check_vulnerability(self) -> bool:
        """Check if the namespace lacks network policies."""
        policies = self.k8s.list_network_policies(self.k8s.namespace)
        if not policies:
            self.logger.warning(f"No NetworkPolicies found in namespace {self.k8s.namespace}")
            return True
        self.logger.info(f"Found {len(policies)} NetworkPolicies in {self.k8s.namespace}")
        return False

    def make_vulnerable(self, dry_run: bool = False) -> bool:
        """Remove toolkit-managed network policies, restoring the flat network."""
        self.logger.info(f"Removing toolkit-managed NetworkPolicies from {self.k8s.namespace}...")
        policies = self.k8s.list_network_policies(self.k8s.namespace)
        toolkit = [
            policy
            for policy in policies
            if ((policy.metadata.labels if policy.metadata else None) or {}).get(TOOLKIT_LABEL)
            == TOOLKIT_LABEL_VALUE
        ]

        if not toolkit:
            self.logger.info("No toolkit-managed NetworkPolicies found to remove")
            return True

        for policy in toolkit:
            name = meta_name(policy.metadata)
            if dry_run:
                self.logger.info(f"DRY RUN: Would delete NetworkPolicy {name}")
                continue
            metadata = policy.metadata
            uid = metadata.uid if metadata else None
            resource_version = metadata.resource_version if metadata else None
            if not isinstance(uid, str):
                uid = None
            if not isinstance(resource_version, str):
                resource_version = None
            if self._writer is not None:
                self._writer_delete_policy(name, uid, resource_version)
                continue
            delete_network_policy_with_legacy_journal(
                exploit_type=self.vulnerability_type,
                service=self.service,
                namespace=self.k8s.namespace,
                target_uid=uid,
                resource_version=resource_version,
                write=partial(
                    self.k8s.delete_network_policy,
                    name,
                    self.k8s.namespace,
                    uid=uid,
                    resource_version=resource_version,
                ),
            )

        if not dry_run:
            self.logger.success(f"Removed {len(toolkit)} NetworkPolicies — flat network restored")
        return True

    def _writer_delete_policy(
        self, name: str, uid: str | None, resource_version: str | None
    ) -> None:
        """Delete one NetworkPolicy as a typed effect with identity preconditions.

        One operation per policy, matching the legacy per-policy journal
        shape. The guarded writer denies the operation before any write when
        the live object is not owned by the current run.
        """
        target = ObjectRef(
            api_version="networking.k8s.io/v1",
            kind="NetworkPolicy",
            name=name,
            namespace=self.k8s.namespace,
            scope=ObjectScope.NAMESPACED,
            uid=uid,
            resource_version=resource_version,
        )
        effect = EffectSpec(action=EffectAction.DELETE_OWNED_OBJECT, target=target)
        self._writer_operation(MUTATE_NETWORK_POLICY, [effect])

    def make_secure(self, dry_run: bool = False) -> bool:
        """Print remediation guidance for network policies.

        Extends base guidance with enforcement check since NetworkPolicies
        require a policy-enforcing CNI (Cilium).
        """
        super().make_secure(dry_run=dry_run)
        console.print("[bold]Verify enforcement (Cilium required):[/bold]")
        console.print("  kimera enforce enable\n")
        return True

    def revert(self, dry_run: bool = False) -> bool:
        """Remove toolkit-managed network policies (alias for make_vulnerable)."""
        result = self.make_vulnerable(dry_run=dry_run)
        if result and not dry_run:
            cleanup_legacy_mutation(self.vulnerability_type, self.service, self.k8s.namespace)
        return result

    # -- Demonstration -----------------------------------------------------------

    def _discover_services(self) -> list[str]:
        """Discover service names in the namespace via the Kubernetes API."""
        return discover_services(self.k8s)

    def _discover_data_store_services(self) -> list[DataStoreTarget]:
        """Find services listening on common data store ports."""
        return discover_data_store_services(self.k8s)

    def _discover_reachable_services(self) -> list[ServiceTarget]:
        """Find application services to probe for lateral movement."""
        return discover_reachable_services(
            self.k8s,
            source_service=self.service,
            logger=self.logger,
        )

    def _build_dynamic_tests(self) -> list[SecurityTest]:
        """Build tests that depend on auto-discovered services."""
        return build_dynamic_tests(
            discover_service_names=self._discover_services,
            discover_data_stores=self._discover_data_store_services,
            discover_lateral_targets=self._discover_reachable_services,
            build_data_store_probe_list=self._data_store_probes,
        )

    @staticmethod
    def _data_store_probes(data_stores: list[DataStoreTarget]) -> list[dict[str, Any]]:
        """Build the probe list for discovered data stores."""
        return build_data_store_probes(data_stores)

    def demonstrate(self) -> ExploitResult:
        """Demonstrate network policy absence by running connectivity tests."""
        self.logger.exploit("Demonstrating missing network policy risks...")

        pod_name = self.k8s.find_pod_for_service(self.service)
        if not pod_name:
            return ExploitResult(success=False, message=f"Pod not found for {self.service}")

        # Dynamic tests (service-dependent) + static tests from YAML
        static_tests, summary_impact = load_exploit_tests(self.vulnerability_type)
        all_tests = self._build_dynamic_tests() + static_tests

        result = self._run_tests(
            pod_name, all_tests, "Missing network policies exploit demonstrated"
        )

        self.logger.exploit("=== Impact Summary ===")
        for item in summary_impact:
            console.print(f"  • {item}")

        return result
