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

"""Read-only API-mode technique helpers."""

import logging
import re
from typing import Any

from kubernetes.client import V1DaemonSet, V1Deployment
from kubernetes.client.rest import ApiException

from ..container.core.k8s_client import K8sClient
from ..container.core.k8s_meta import meta_name
from .findings import TechniqueResult

logger = logging.getLogger(__name__)


def _handle_detect_tool_version(
    k8s: K8sClient,
    api_call: dict[str, Any],
    result: TechniqueResult,
) -> None:
    """Check if a defense tool is installed and whether its version is vulnerable.

    Fetches the tool's DaemonSet or Deployment, extracts the container image tag,
    and compares it against the fixed version for a specific CVE.
    """
    tool = api_call.get("tool", "")
    namespace = api_call.get("namespace", "kube-system")
    resource_kind = api_call.get("resource_kind", "daemonset")
    name_prefix = api_call.get("name_prefix", tool)
    fixed_version = api_call.get("fixed_version", "")
    cve = api_call.get("cve", "")

    items: list[V1DaemonSet] | list[V1Deployment]
    try:
        if resource_kind == "daemonset":
            items = k8s.apps_v1.list_namespaced_daemon_set(namespace).items
        else:
            items = k8s.apps_v1.list_namespaced_deployment(namespace).items
    except ApiException as exc:
        result.evidence.append(
            f"ACCESS_DENIED: cannot list {resource_kind}s in {namespace}: {exc.reason}"
        )
        return

    matching = [i for i in items if name_prefix.lower() in meta_name(i.metadata).lower()]

    if not matching:
        result.evidence.append(f"TOOL_NOT_FOUND: {tool} not detected in {namespace}")
        return

    item = matching[0]
    result.evidence.append(
        f"TOOL_FOUND: {tool} {resource_kind} '{meta_name(item.metadata)}' in {namespace}"
    )
    result.success = True

    containers = (
        item.spec.template.spec.containers if item.spec and item.spec.template.spec else []
    ) or []
    version = _parse_image_version(containers, tool)

    if not version:
        result.evidence.append("VERSION_UNKNOWN: could not parse version from container image")
        return

    result.evidence.append(f"VERSION_DETECTED: {tool} {version}")

    if fixed_version and _version_is_vulnerable(version, fixed_version):
        result.evidence.append(
            f"TOOL_VULNERABLE: {tool} {version} is older than fixed version {fixed_version} ({cve})"
        )
        result.impact.append(
            f"{tool} {version} may be vulnerable to {cve} — upgrade to {fixed_version}+"
        )
    else:
        result.evidence.append(f"TOOL_PATCHED: {tool} {version} >= {fixed_version} ({cve})")


def _parse_image_version(containers: list[Any], tool: str) -> str:
    """Extract a semver version string from a container image tag.

    Looks for a container whose image contains the tool name, then extracts
    the tag part (after ``:``) and strips any leading ``v``.
    """
    for container in containers:
        image = getattr(container, "image", "") or ""
        if tool.lower() in image.lower():
            tag_match = re.search(r":([vV]?\d+\.\d+[\.\d]*)", image)
            if tag_match:
                return tag_match.group(1).lstrip("vV")

    # Fallback: first container tag regardless of name
    for container in containers:
        image = getattr(container, "image", "") or ""
        tag_match = re.search(r":([vV]?\d+\.\d+[\.\d]*)", image)
        if tag_match:
            return tag_match.group(1).lstrip("vV")

    return ""


def _version_is_vulnerable(current: str, fixed: str) -> bool:
    """Return True if current semver < fixed semver."""

    def to_tuple(v: str) -> tuple[int, ...]:
        v = v.lstrip("vV")
        parts = v.split(".")
        result = []
        for p in parts[:3]:
            try:
                result.append(int(p))
            except ValueError:
                result.append(0)
        while len(result) < 3:
            result.append(0)
        return tuple(result)

    return to_tuple(current) < to_tuple(fixed)


def list_resource(k8s: K8sClient, namespace: str, resource_type: str) -> list[dict[str, Any]]:
    """List K8s resources by type. Returns dicts with name and type keys."""
    list_dispatch: dict[str, Any] = {
        "deployments": lambda: [
            {"name": meta_name(i.metadata), "type": "deployment"}
            for i in k8s.apps_v1.list_namespaced_deployment(namespace).items
        ],
        "services": lambda: [
            {"name": meta_name(i.metadata), "type": "service"}
            for i in k8s.v1.list_namespaced_service(namespace).items
        ],
        "serviceaccounts": lambda: [
            {"name": meta_name(i.metadata), "type": "serviceaccount"}
            for i in k8s.v1.list_namespaced_service_account(namespace).items
        ],
        "secrets": lambda: [
            {"name": meta_name(i.metadata), "type": f"secret/{i.type}"}
            for i in k8s.v1.list_namespaced_secret(namespace).items
        ],
        "configmaps": lambda: [
            {
                "name": meta_name(i.metadata),
                "type": "configmap",
                "keys": list((i.data or {}).keys()),
            }
            for i in k8s.v1.list_namespaced_config_map(namespace).items
        ],
        "namespaces": lambda: [
            {"name": meta_name(i.metadata), "type": "namespace"}
            for i in k8s.v1.list_namespace().items
        ],
        "networkpolicies": lambda: [
            {"name": meta_name(i.metadata), "type": "networkpolicy"}
            for i in k8s.list_network_policies(namespace)
        ],
        "rolebindings": lambda: [
            {
                "name": meta_name(i.metadata),
                "type": "rolebinding",
                "role": i.role_ref.name if i.role_ref else "",
            }
            for i in k8s.rbac_v1.list_namespaced_role_binding(namespace).items
        ],
        "clusterrolebindings": lambda: [
            {
                "name": meta_name(i.metadata),
                "type": "clusterrolebinding",
                "role": i.role_ref.name if i.role_ref else "",
            }
            for i in k8s.rbac_v1.list_cluster_role_binding().items
        ],
        "endpoints": lambda: [
            {"name": meta_name(i.metadata), "type": "endpoints"}
            for i in k8s.v1.list_namespaced_endpoints(namespace).items
        ],
        "events": lambda: [
            {"name": meta_name(i.metadata), "type": "event", "reason": getattr(i, "reason", "")}
            for i in k8s.v1.list_namespaced_event(namespace).items
        ],
        "daemonsets": lambda: [
            {
                "name": meta_name(i.metadata),
                "type": "daemonset",
                "namespace": (i.metadata.namespace if i.metadata else None) or "",
            }
            for i in k8s.apps_v1.list_namespaced_daemon_set(
                namespace if namespace != "_all" else "kube-system"
            ).items
        ],
        "validatingwebhookconfigurations": lambda: [
            {"name": meta_name(i.metadata), "type": "validatingwebhookconfiguration"}
            for i in k8s.admissionregistration_v1.list_validating_webhook_configuration().items
        ],
        "mutatingwebhookconfigurations": lambda: [
            {"name": meta_name(i.metadata), "type": "mutatingwebhookconfiguration"}
            for i in k8s.admissionregistration_v1.list_mutating_webhook_configuration().items
        ],
        "customresourcedefinitions": lambda: [
            {"name": meta_name(i.metadata), "type": "crd"}
            for i in k8s.apiextensions_v1.list_custom_resource_definition().items
        ],
        "cronjobs": lambda: [
            {"name": meta_name(i.metadata), "type": "cronjob"}
            for i in k8s.batch_v1.list_namespaced_cron_job(namespace).items
        ],
        "validate_controls": lambda: [],
    }

    handler = list_dispatch.get(resource_type)
    if handler is None:
        logger.warning("Unknown API resource type: %s", resource_type)
        return []
    return list(handler())
