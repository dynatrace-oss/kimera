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

from typing import Any

from ...domain.mutation import EffectAction, EffectSpec
from ...domain.object_ref import ObjectRef, ObjectScope


def object_ref(api_version: str, kind: str, name: str, namespace: str) -> ObjectRef:
    """Build a namespaced typed reference without identity preconditions."""
    return ObjectRef(
        api_version=api_version,
        kind=kind,
        name=name,
        namespace=namespace,
        scope=ObjectScope.NAMESPACED,
    )


def build_rbac_manifests(
    namespace: str,
    sa_name: str,
    role_name: str,
    binding_name: str,
    labels: dict[str, str],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Build the ServiceAccount, Role, and RoleBinding manifests for one binding chain."""
    sa_body: dict[str, Any] = {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": sa_name, "namespace": namespace, "labels": labels},
    }
    role_body: dict[str, Any] = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": role_name, "namespace": namespace, "labels": labels},
        "rules": [
            {
                "apiGroups": [""],
                "resources": ["secrets"],
                "verbs": ["get", "list", "watch"],
            },
            {
                "apiGroups": [""],
                "resources": ["pods", "pods/exec", "pods/log"],
                "verbs": ["get", "list", "create"],
            },
            {
                "apiGroups": ["apps"],
                "resources": ["deployments"],
                "verbs": ["get", "list", "patch", "update"],
            },
            {
                "apiGroups": [""],
                "resources": ["configmaps", "services", "endpoints"],
                "verbs": ["get", "list"],
            },
        ],
    }
    binding_body: dict[str, Any] = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": binding_name, "namespace": namespace, "labels": labels},
        "subjects": [
            {
                "kind": "ServiceAccount",
                "name": sa_name,
                "namespace": namespace,
            }
        ],
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "Role",
            "name": role_name,
        },
    }
    return sa_body, role_body, binding_body


def build_rbac_effect_plan(
    *,
    namespace: str,
    sa_name: str,
    role_name: str,
    binding_name: str,
    labels: dict[str, str],
    deployment_ref: ObjectRef,
    deployment_patch: tuple[dict[str, Any], ...],
) -> list[EffectSpec]:
    """Build the composite typed-effect plan for one RBAC demonstration."""
    sa_body, role_body, binding_body = build_rbac_manifests(
        namespace, sa_name, role_name, binding_name, labels
    )
    rbac_api = "rbac.authorization.k8s.io/v1"
    return [
        EffectSpec(
            action=EffectAction.CREATE_OWNED_OBJECT,
            target=object_ref("v1", "ServiceAccount", sa_name, namespace),
            body=sa_body,
        ),
        EffectSpec(
            action=EffectAction.CREATE_OWNED_OBJECT,
            target=object_ref(rbac_api, "Role", role_name, namespace),
            body=role_body,
        ),
        EffectSpec(
            action=EffectAction.CREATE_OWNED_OBJECT,
            target=object_ref(rbac_api, "RoleBinding", binding_name, namespace),
            body=binding_body,
        ),
        EffectSpec(
            action=EffectAction.PATCH_DEPLOYMENT,
            target=deployment_ref,
            patch=deployment_patch,
        ),
    ]
