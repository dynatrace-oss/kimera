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

import logging
import time
from typing import cast

from kubernetes.client import ApiException, V1Pod

from ..core.k8s_client import K8sClient
from ..make_vulnerable.probe_prelude import PROBE_PRELUDE, UNKNOWN_STATE
from . import netpol_probe_lifecycle as _probe_lifecycle
from . import netpol_probe_manifest as _probe_manifest

PROBE_IMAGE = _probe_manifest.PROBE_IMAGE
PROBE_LABELS = _probe_manifest.PROBE_LABELS
PROBE_POD_NAME = _probe_manifest.PROBE_POD_NAME
RUN_ID_LABEL = _probe_manifest.RUN_ID_LABEL
RUN_ID_SUFFIX_LENGTH = _probe_manifest.RUN_ID_SUFFIX_LENGTH
build_probe_pod_manifest = _probe_manifest.build_probe_pod_manifest
cleanup_probe_pod = _probe_lifecycle.cleanup_probe_pod
deploy_probe_pod = _probe_lifecycle.deploy_probe_pod
_wait_for_probe = _probe_lifecycle._wait_for_probe

logger = logging.getLogger(__name__)


def _deploy_probe_pod(k8s: K8sClient, namespace: str) -> str | None:
    """Deploy the legacy fixed-name probe pod, returning the failure reason."""
    pod_body = build_probe_pod_manifest(namespace)
    try:
        k8s.v1.create_namespaced_pod(namespace=namespace, body=cast(V1Pod, pod_body))
    except ApiException as e:
        if e.status == 409:
            try:
                k8s.v1.delete_namespaced_pod(PROBE_POD_NAME, namespace)
                time.sleep(5)
                k8s.v1.create_namespaced_pod(namespace=namespace, body=cast(V1Pod, pod_body))
            except ApiException as retry_error:
                return f"recreate failed: HTTP {retry_error.status} {retry_error.reason}"
        elif e.status in (403, 422):
            logger.warning(
                "Probe pod rejected by admission controller: %s. "
                "This may indicate strict policies that also block the probe itself.",
                e.reason,
            )
            return f"rejected by admission control: HTTP {e.status} {e.reason}"
        else:
            return f"create failed: HTTP {e.status} {e.reason}"

    return _wait_for_probe(k8s, namespace, PROBE_POD_NAME)


def _cleanup_probe_pod(
    k8s: K8sClient,
    namespace: str,
    pod_name: str = PROBE_POD_NAME,
) -> None:
    """Remove the legacy fixed-name probe pod."""
    try:
        k8s.v1.delete_namespaced_pod(
            pod_name,
            namespace,
            grace_period_seconds=0,
        )
    except ApiException:
        pass


def _test_connectivity(
    k8s: K8sClient,
    namespace: str,
    host: str,
    port: int,
    timeout: int = 3,
    pod_name: str = PROBE_POD_NAME,
) -> str:
    """Test TCP connectivity from the probe pod.

    Returns:
        ``"OPEN"``, ``"CLOSED"``, or ``UNKNOWN_STATE`` when the probe pod has no
        usable probe tool. ``UNKNOWN_STATE`` must never be collapsed into
        ``"CLOSED"`` — an untested port is not a blocked port.
    """
    cmd = f"{PROBE_PRELUDE}\nkimera_port_open {host} {port} {timeout}"
    try:
        output = k8s.exec_in_pod(pod_name, cmd, container="probe")
    except Exception:
        return UNKNOWN_STATE
    if "OPEN" in output:
        return "OPEN"
    if "CLOSED" in output:
        return "CLOSED"
    return UNKNOWN_STATE
