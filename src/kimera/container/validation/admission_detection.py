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

"""Admission-controller discovery."""

from kubernetes.client import ApiException

from ..core.k8s_client import K8sClient
from ..core.k8s_meta import meta_name


def _detect_admission_controllers(k8s: K8sClient) -> list[dict[str, str]]:
    """Detect which admission controllers are active in the cluster.

    Checks for:
    - Pod Security Admission (PSA) via namespace labels
    - Kyverno via CRDs
    - OPA Gatekeeper via CRDs
    - ValidatingWebhookConfigurations
    """
    controllers: list[dict[str, str]] = []

    # Check PSA labels on the target namespace
    try:
        ns = k8s.v1.read_namespace(k8s.namespace)
        labels = (ns.metadata.labels if ns.metadata else None) or {}
        psa_enforce = labels.get("pod-security.kubernetes.io/enforce", "")
        if psa_enforce:
            controllers.append(
                {
                    "type": "PSA",
                    "name": f"pod-security.kubernetes.io/enforce={psa_enforce}",
                    "level": psa_enforce,
                }
            )
    except ApiException:
        pass

    # Check for Kyverno CRDs
    try:
        crds = k8s.apiextensions_v1.list_custom_resource_definition()
        for crd in crds.items:
            name = meta_name(crd.metadata)
            if "kyverno.io" in name:
                controllers.append(
                    {
                        "type": "Kyverno",
                        "name": name,
                    }
                )
                break
    except ApiException:
        pass

    # Check for Gatekeeper CRDs
    try:
        crds = k8s.apiextensions_v1.list_custom_resource_definition()
        for crd in crds.items:
            name = meta_name(crd.metadata)
            if "gatekeeper.sh" in name:
                controllers.append(
                    {
                        "type": "OPA/Gatekeeper",
                        "name": name,
                    }
                )
                break
    except ApiException:
        pass

    # Check ValidatingWebhookConfigurations
    try:
        webhooks = k8s.admissionregistration_v1.list_validating_webhook_configuration()
        for wh in webhooks.items:
            name = meta_name(wh.metadata)
            # Skip kube-system internal webhooks
            if "kube-system" in name or "cert-manager" in name:
                continue
            controllers.append(
                {
                    "type": "ValidatingWebhook",
                    "name": name,
                }
            )
    except ApiException:
        pass

    return controllers
