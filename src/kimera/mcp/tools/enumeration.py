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

"""Enumeration tool logic: attack-surface discovery."""

from typing import Any

from ...core.enumerator import enumerate_targets
from . import GetK8s


def enumerate_attack_surface(
    namespace: str,
    kubeconfig: str | None,
    *,
    get_k8s: GetK8s,
) -> dict[str, Any]:
    """Inventory security-relevant resources in a namespace."""
    k8s = get_k8s(namespace, kubeconfig)
    inventory = enumerate_targets(k8s)

    dep_count = len(inventory.get("deployments", []))
    svc_count = len(inventory.get("services", []))
    secret_count = len(inventory.get("secrets_metadata", []))
    netpol_count = len(inventory.get("network_policies", []))

    inventory["summary"] = (
        f"Namespace '{namespace}': {dep_count} deployments, {svc_count} services, "
        f"{secret_count} secrets, {netpol_count} network policies"
    )
    return inventory
