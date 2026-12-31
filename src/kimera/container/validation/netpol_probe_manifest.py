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

"""NetworkPolicy probe Pod manifest construction."""

import hashlib
from typing import Any

PROBE_POD_NAME = "kimera-netpol-probe"
PROBE_IMAGE = "busybox:1.36"
RUN_ID_LABEL = "kimera.io/run-id"
RUN_ID_SUFFIX_LENGTH = 12
PROBE_LABELS = {
    "app.kubernetes.io/managed-by": "kimera",
    "app.kubernetes.io/component": "netpol-probe",
}


def build_probe_pod_manifest(namespace: str, run_id: str | None = None) -> dict[str, Any]:
    """Build the probe Pod manifest, run-owned and run-unique when a run ID is supplied."""
    labels = dict(PROBE_LABELS)
    name = PROBE_POD_NAME
    if run_id is not None:
        digest = hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:RUN_ID_SUFFIX_LENGTH]
        name = f"{PROBE_POD_NAME}-{digest}"
        labels[RUN_ID_LABEL] = run_id

    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": labels,
        },
        "spec": {
            "containers": [
                {
                    "name": "probe",
                    "image": PROBE_IMAGE,
                    "command": ["sleep", "300"],
                    "resources": {
                        "limits": {"cpu": "10m", "memory": "16Mi"},
                        "requests": {"cpu": "10m", "memory": "16Mi"},
                    },
                    "securityContext": {
                        "runAsNonRoot": False,
                        "allowPrivilegeEscalation": False,
                    },
                }
            ],
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 0,
            "activeDeadlineSeconds": 300,
        },
    }
