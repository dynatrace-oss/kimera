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

"""Assessment tool logic: namespace misconfiguration scan."""

from collections.abc import Callable
from typing import Any

from mcp.server.mcpserver.exceptions import ToolError

from ...container.core.k8s_client import K8sClient
from ...core import policy
from ...core.findings import AssessmentReport
from . import GetK8s


def assess_target(
    namespace: str,
    kubeconfig: str | None,
    *,
    get_k8s: GetK8s,
    assess: Callable[[K8sClient], AssessmentReport],
) -> dict[str, Any]:
    """Scan a namespace, deciding policy before any client construction."""
    decision = policy.decide(policy.assessment_request(namespace))
    if not decision.allowed:
        raise ToolError(decision.reason)
    k8s = get_k8s(namespace, kubeconfig)
    report: AssessmentReport = assess(k8s)
    data: dict[str, Any] = report.model_dump()
    data["summary"] = report.to_summary()
    return data
