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

from kimera.domain.mutation import EffectAction, EffectSpec, MutationDeniedError
from kimera.domain.object_ref import ObjectRef

from .operation import _OwnershipValidator, effects_equal
from .write_handlers import (
    has_container_zero,
    object_ref_from_manifest,
    parse_json_pointer,
    patch_operations,
)

_EXECUTABLE_ACTIONS = frozenset(action.value for action in EffectAction) - {"delete_collection"}
_POD_SPEC_ROOT = ("spec", "template", "spec")
_DEPLOYMENT_SCALAR_ROOTS = {
    (*_POD_SPEC_ROOT, name)
    for name in ("hostPID", "hostNetwork", "serviceAccountName", "automountServiceAccountToken")
}
_DEPLOYMENT_OBJECT_ROOTS = {
    (*_POD_SPEC_ROOT, "containers", "0", name) for name in ("securityContext", "resources")
}
_POD_SECURITY_LABEL = "pod-security.kubernetes.io/"
_APPROVED_NAMESPACE_LABELS = frozenset(
    {_POD_SECURITY_LABEL + name for name in ("enforce", "audit", "warn")}
)


class GuardedEffectValidator:
    """Validate effect ownership, object identity, and approved patch paths."""

    def __init__(self, write_handler: Any, *, run_id: Any, namespace: str) -> None:
        """Configure validation for one admitted run and namespace."""
        self._write_handler = write_handler
        self._namespace = namespace
        self._ownership = _OwnershipValidator(write_handler, run_id)

    def validate_effects(self, effects: tuple[EffectSpec, ...]) -> None:
        """Reject an empty, duplicate, or ineligible effect plan before reservation."""
        _require(bool(effects), "mutation operation declares no object effects")
        for index, effect in enumerate(effects):
            if any(effects_equal(effect, other) for other in effects[index + 1 :]):
                raise MutationDeniedError("duplicate effect slots are ambiguous")
            self.validate_effect(effect)

    def validate_effect(self, effect: EffectSpec) -> None:
        """Validate one typed effect against ownership and patch admissions."""
        action = enum_text(effect.action)
        _require(action in _EXECUTABLE_ACTIONS, "effect action has no typed write handler")
        if action == "create_owned_object":
            self._validate_create(effect)
        elif action == "delete_owned_object":
            self._ownership.validate_delete(effect, self._namespace)
        elif action in {"patch_deployment", "rollback_deployment"}:
            self._validate_deployment_mutation(effect, patch=action == "patch_deployment")
        else:
            self._validate_namespace_patch(effect)

    def validate_run_owned_manifest(self, manifest: dict[str, Any]) -> None:
        """Require current-run Kimera ownership labels on a manifest."""
        metadata = manifest.get("metadata")
        labels = metadata.get("labels", {}) if isinstance(metadata, dict) else {}
        self._ownership.validate_run_labels(labels, "run-owned object")

    def manifest_ref(self, manifest: dict[str, Any]) -> ObjectRef:
        """Extract a typed reference or deny an incomplete object manifest."""
        try:
            return object_ref_from_manifest(manifest)
        except (TypeError, ValueError) as error:
            raise MutationDeniedError("object manifest identity is incomplete") from error

    def _validate_create(self, effect: EffectSpec) -> None:
        target = effect.target
        if not isinstance(effect.body, dict):
            raise MutationDeniedError("create effect requires a manifest body")
        manifest = effect.body
        _require(
            enum_text(target.scope) == "namespaced" and target.namespace == self._namespace,
            "create target is outside the authorized namespace",
        )
        self.validate_run_owned_manifest(manifest)
        manifest_ref = self.manifest_ref(manifest)
        fields = {"api_version", "kind", "name", "namespace"}
        actual = manifest_ref.model_dump(include=fields)
        expected = target.model_dump(include=fields)
        _require(actual == expected, "create target does not match the manifest identity")

    def _validate_deployment_mutation(self, effect: EffectSpec, *, patch: bool) -> None:
        target = effect.target
        identity = (target.api_version, target.kind, enum_text(target.scope), target.namespace)
        _require(
            identity == ("apps/v1", "Deployment", "namespaced", self._namespace),
            "only Deployments in the authorized namespace are mutable",
        )
        observable, live = self._ownership.observe_object(target)
        if live is not None:
            self._ownership.validate_observed_identity(target, live.get("metadata"))
        elif observable:
            raise MutationDeniedError("deployment target is absent")
        else:
            _require(
                bool(target.uid and target.resource_version), "deployment identity is unproven"
            )
        if patch:
            self._validate_deployment_patch(effect.patch, live)

    def _validate_deployment_patch(self, patch: Any, live: dict[str, Any] | None) -> None:
        for operation in patch_operations(patch):
            tokens = tuple(parse_json_pointer(operation.get("path")))
            scalar = tokens in _DEPLOYMENT_SCALAR_ROOTS
            object_path = any(tokens[: len(root)] == root for root in _DEPLOYMENT_OBJECT_ROOTS)
            _require(scalar or object_path, "deployment patch path is not approved")
            if object_path and live is not None:
                _require(has_container_zero(live), "deployment patch requires container zero")

    def _validate_namespace_patch(self, effect: EffectSpec) -> None:
        target = effect.target
        identity = (
            target.api_version,
            target.kind,
            enum_text(target.scope),
            target.namespace,
            target.name,
        )
        _require(
            identity == ("v1", "Namespace", "cluster", None, self._namespace),
            "only the authorized Namespace labels are mutable",
        )
        for operation in patch_operations(effect.patch):
            tokens = parse_json_pointer(operation.get("path"))
            approved = (
                len(tokens) == 3
                and tokens[:2] == ["metadata", "labels"]
                and tokens[2] in _APPROVED_NAMESPACE_LABELS
            )
            _require(approved, "namespace label patch path is not approved")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise MutationDeniedError(message)


def enum_text(value: Any) -> str:
    """Return the string value carried by either an enum or plain text."""
    return str(getattr(value, "value", value))
