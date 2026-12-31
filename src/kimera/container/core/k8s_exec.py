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

import sys
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from kubernetes.client.rest import ApiException

from kimera.container.core.exceptions import K8sError

if TYPE_CHECKING:
    from .k8s_client import K8sClient


def exec_in_pod(
    k8s: "K8sClient",
    pod_name: str,
    command: str,
    container: str | None = None,
    *,
    stream_factory: Callable[..., Any],
) -> str:
    """Execute command in pod."""
    try:
        pod = k8s.v1.read_namespaced_pod(pod_name, k8s.namespace)
        container_names = [c.name for c in (pod.spec.containers if pod.spec else [])]

        if not container and len(container_names) > 1:
            k8s.logger.warning("Multiple containers found. Using the first container by default.")

        exec_command = ["/bin/sh", "-c", command]
        kwargs = {
            "name": pod_name,
            "namespace": k8s.namespace,
            "command": exec_command,
            "stderr": True,
            "stdin": False,
            "stdout": True,
            "tty": False,
            "_preload_content": False,
        }

        if container:
            kwargs["container"] = container
        elif len(container_names) > 1:
            kwargs["container"] = container_names[0]

        resp = stream_factory(k8s.v1.connect_get_namespaced_pod_exec, **kwargs)
        output = ""

        while resp.is_open():
            resp.update(timeout=k8s.timeouts.stream)
            if resp.peek_stdout():
                data = resp.read_stdout()
                output += data
                if k8s.verbose:
                    print(data, end="")
            if resp.peek_stderr():
                data = resp.read_stderr()
                output += data
                if k8s.verbose:
                    print(data, end="", file=sys.stderr)

        resp.close()
        return output.strip()
    except ApiException as e:
        raise K8sError(f"Failed to exec in pod {pod_name}: {e}") from e
