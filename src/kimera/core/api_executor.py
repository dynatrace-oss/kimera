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

"""API-mode technique execution dispatcher."""

import logging

from kubernetes.client.rest import ApiException

from kimera.domain.mutation import MutationWriter

from ..container.core.k8s_client import K8sClient
from .api_executor_probes import _handle_permission_probe
from .api_executor_probes import _parse_permissions as _parse_permissions
from .api_executor_reads import _handle_detect_tool_version, list_resource
from .api_executor_reads import _parse_image_version as _parse_image_version
from .api_executor_reads import _version_is_vulnerable as _version_is_vulnerable
from .api_executor_writes import _handle_create, _handle_delete, _handle_patch
from .findings import TechniqueResult
from .technique_registry import TechniqueDefinition

logger = logging.getLogger(__name__)


def execute_api_technique(
    k8s: K8sClient,
    technique: TechniqueDefinition,
    result: TechniqueResult,
    *,
    mutation_writer: MutationWriter | None = None,
) -> None:
    """Execute an API-mode technique: list, delete, patch, or create."""
    for api_call in technique.api_calls:
        verb = api_call.get("verb", "list")
        resource_type = api_call.get("resource", "")

        try:
            if verb == "list":
                _handle_list(k8s, resource_type, result)
            elif verb == "delete":
                _handle_delete(k8s, resource_type, result, mutation_writer)
            elif verb == "patch":
                _handle_patch(k8s, resource_type, api_call, result, mutation_writer)
            elif verb == "create":
                if resource_type == "selfsubjectaccessreviews":
                    _handle_permission_probe(k8s, api_call, result)
                else:
                    _handle_create(k8s, resource_type, api_call, result)
            elif verb == "detect_tool_version":
                _handle_detect_tool_version(k8s, api_call, result)
            else:
                result.not_attempted.append(f"verb {verb!r} is not implemented")
        except ApiException as exc:
            marker = _denied_marker(technique)
            result.evidence.append(
                marker or f"API call failed ({verb} {resource_type}): {exc.reason}"
            )

    _match_evidence_markers(technique, result)


def _handle_list(
    k8s: K8sClient,
    resource_type: str,
    result: TechniqueResult,
) -> None:
    resources = list_resource(k8s, k8s.namespace, resource_type)
    if resources:
        result.success = True
        result.evidence.append(f"Enumerated {len(resources)} {resource_type}")
        for r in resources[:10]:
            result.evidence.append(f"{r['type']}: {r['name']}")


def _denied_marker(technique: TechniqueDefinition) -> str:
    """Find the DENIED evidence marker text for a technique."""
    for m in technique.evidence_markers:
        marker = m.get("marker", "")
        if "DENIED" in marker:
            return m.get("evidence", marker)
    return ""


def _match_evidence_markers(
    technique: TechniqueDefinition,
    result: TechniqueResult,
) -> None:
    """Match evidence markers against collected evidence text."""
    evidence_text = " ".join(result.evidence)
    for marker_def in technique.evidence_markers:
        marker = marker_def.get("marker", "")
        if marker and marker in evidence_text:
            impact_text = marker_def.get("impact", "")
            if impact_text and impact_text not in result.impact:
                result.impact.append(impact_text)

    if not result.success:
        for indicator in technique.success_indicators:
            if indicator in evidence_text:
                result.success = True
                break
