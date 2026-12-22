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

"""Admission-validation test case data and Pod construction."""

from typing import Any

# Test resources that well-configured admission controllers should reject.
# Each entry has: id, description, pod spec overrides, expected outcome.
ADMISSION_TEST_CASES: list[dict[str, Any]] = [
    {
        "id": "privileged-container",
        "description": "Privileged container should be rejected",
        "pod_overrides": {
            "securityContext": {"privileged": True},
        },
        "expected_rejection": True,
        "remediation": (
            "Configure PSA 'restricted' or 'baseline' profile on this namespace, "
            "or add a Kyverno/Gatekeeper policy to block privileged containers."
        ),
    },
    {
        "id": "host-pid-namespace",
        "description": "hostPID sharing should be rejected",
        "pod_spec_overrides": {
            "hostPID": True,
        },
        "expected_rejection": True,
        "remediation": (
            "Configure PSA 'restricted' or 'baseline' profile, or add a policy to block hostPID."
        ),
    },
    {
        "id": "host-network",
        "description": "hostNetwork sharing should be rejected",
        "pod_spec_overrides": {
            "hostNetwork": True,
        },
        "expected_rejection": True,
        "remediation": (
            "Configure PSA 'restricted' or 'baseline' profile, "
            "or add a policy to block hostNetwork."
        ),
    },
    {
        "id": "run-as-root",
        "description": "Container running as root (UID 0) should be rejected",
        "pod_overrides": {
            "securityContext": {"runAsUser": 0},
        },
        "expected_rejection": True,
        "remediation": (
            "Configure PSA 'restricted' profile or add a policy requiring runAsNonRoot: true."
        ),
    },
    {
        "id": "no-resource-limits",
        "description": "Container without resource limits should be rejected",
        "strip_resources": True,
        "expected_rejection": True,
        "remediation": (
            "Add a LimitRange to the namespace or add a policy requiring "
            "resource limits on all containers."
        ),
    },
    {
        "id": "dangerous-capabilities",
        "description": "Container with SYS_ADMIN capability should be rejected",
        "pod_overrides": {
            "securityContext": {
                "capabilities": {"add": ["SYS_ADMIN"]},
            },
        },
        "expected_rejection": True,
        "remediation": (
            "Configure PSA 'restricted' profile or add a policy blocking "
            "dangerous capabilities (SYS_ADMIN, NET_RAW, SYS_PTRACE)."
        ),
    },
    {
        "id": "privilege-escalation",
        "description": "Container with allowPrivilegeEscalation should be rejected",
        "pod_overrides": {
            "securityContext": {
                "allowPrivilegeEscalation": True,
            },
        },
        "expected_rejection": True,
        "remediation": (
            "Configure PSA 'restricted' profile or add a policy requiring "
            "allowPrivilegeEscalation: false."
        ),
    },
]


def _build_test_pod(
    namespace: str,
    test_case: dict[str, Any],
) -> dict[str, Any]:
    """Build a minimal Pod spec for a dry-run admission test.

    The pod is designed to trigger specific admission rejections while being
    otherwise valid K8s YAML.
    """
    container: dict[str, Any] = {
        "name": "kimera-admission-probe",
        "image": "busybox:1.36",
        "command": ["sleep", "1"],
    }

    # Apply container-level overrides (securityContext on the container)
    pod_overrides = test_case.get("pod_overrides", {})
    if "securityContext" in pod_overrides:
        container["securityContext"] = pod_overrides["securityContext"]

    # Resource limits — strip for the no-limits test
    if not test_case.get("strip_resources", False):
        container["resources"] = {
            "limits": {"cpu": "10m", "memory": "16Mi"},
            "requests": {"cpu": "10m", "memory": "16Mi"},
        }

    pod: dict[str, Any] = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": f"kimera-admission-test-{test_case['id']}",
            "namespace": namespace,
            "labels": {"app.kubernetes.io/managed-by": "kimera"},
        },
        "spec": {
            "containers": [container],
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 0,
        },
    }

    # Apply pod-spec-level overrides (hostPID, hostNetwork, etc.)
    pod_spec_overrides = test_case.get("pod_spec_overrides", {})
    for key, value in pod_spec_overrides.items():
        pod["spec"][key] = value

    return pod
