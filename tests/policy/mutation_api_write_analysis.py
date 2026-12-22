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

import ast
import re

API_GROUP = re.compile(r"^(?:(?:[a-z][a-z0-9]*_)?v[0-9]+(?:_beta[0-9]+)?|custom_objects)$")
WRITE_METHOD = re.compile(
    r"^(?:create|delete|patch|replace)_(?:collection_)?(?:namespaced_)?"
    r"[a-z0-9]+(?:_[a-z0-9]+)*$"
)
NON_PERSISTING_REVIEW = re.compile(
    r"^create_(?:namespaced_local_subject_access|self_subject(?:_access|_rules)?"
    r"|subject_access|token)_review(?:_with_http_info)?$"
)
_FACTORY_GROUPS = {
    "AdmissionregistrationV1Api": "admissionregistration_v1",
    "ApiextensionsV1Api": "apiextensions_v1",
    "AppsV1Api": "apps_v1",
    "AuthenticationV1Api": "authentication_v1",
    "AuthorizationV1Api": "authorization_v1",
    "BatchV1Api": "batch_v1",
    "CoreV1Api": "v1",
    "CustomObjectsApi": "custom_objects",
    "NetworkingV1Api": "networking_v1",
    "RbacAuthorizationV1Api": "rbac_v1",
}


def is_kubernetes_write_method(name: str) -> bool:
    return bool(WRITE_METHOD.fullmatch(name)) and not NON_PERSISTING_REVIEW.fullmatch(name)


def direct_api_group(node: ast.expr) -> str | None:
    if isinstance(node, ast.Attribute) and API_GROUP.fullmatch(node.attr):
        return node.attr
    if isinstance(node, ast.Name) and API_GROUP.fullmatch(node.id):
        return node.id
    return None


def receiver_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def api_factory_group(node: ast.expr) -> str | None:
    if not isinstance(node, ast.Call):
        return None
    return _FACTORY_GROUPS.get(receiver_name(node.func))


def is_api_factory(node: ast.expr) -> bool:
    return api_factory_group(node) is not None


def server_dry_run_keyword(call: ast.Call | None) -> bool | None:
    if call is None:
        return False
    for keyword in call.keywords:
        if keyword.arg != "dry_run":
            continue
        value = keyword.value
        if isinstance(value, ast.Constant) and value.value in (None, False):
            return False
        if isinstance(value, ast.Constant):
            return value.value == "All"
        if isinstance(value, (ast.List, ast.Tuple)):
            return any(
                isinstance(item, ast.Constant) and item.value == "All" for item in value.elts
            )
        return None
    return False


def write_classification(server_dry_run: bool | None) -> str:
    if server_dry_run is True:
        return "server-dry-run"
    if server_dry_run is None:
        return "persisted-mutation|server-dry-run"
    return "persisted-mutation"


def dynamic_write_assignment(node: ast.expr) -> str | None:
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
        return None
    if node.func.id != "getattr" or len(node.args) < 2:
        return None
    method_name = node.args[1]
    if not isinstance(method_name, ast.Call) or not method_name.args:
        return None
    if receiver_name(method_name.func) != "_method_name":
        return None
    verb = method_name.args[0]
    if isinstance(verb, ast.Constant) and verb.value in {"create", "delete", "patch", "replace"}:
        return str(verb.value)
    return None
