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

from enum import StrEnum
from pathlib import Path
from typing import Any

from kubernetes import config
from pydantic import BaseModel, ConfigDict


class CredentialSelectionError(Exception):
    """Raised when a profile does not select exactly one usable credential mode."""


class CredentialMode(StrEnum):
    """Credential modes permitted by an environment profile."""

    KUBECONFIG = "kubeconfig"
    IN_CLUSTER = "in_cluster"


class CredentialSelection(BaseModel):
    """Explicit credential source selected by a validated environment profile."""

    model_config = ConfigDict(frozen=True)

    mode: CredentialMode
    kubeconfig_path: str | None = None
    context: str | None = None

    def client_kwargs(self) -> dict[str, str | bool]:
        """Return K8sClient keyword arguments for this exact credential source."""
        if self.mode is CredentialMode.IN_CLUSTER:
            return {"force_in_cluster": True}
        if self.kubeconfig_path is None or self.context is None:
            raise CredentialSelectionError("kubeconfig credential selection is incomplete")
        return {
            "kubeconfig_path": self.kubeconfig_path,
            "context": self.context,
        }


def select_credentials(profile: Any) -> CredentialSelection:
    """Select the one credential mode explicitly present on a validated profile."""
    credentials = getattr(profile, "credentials", None)
    if credentials is None:
        raise CredentialSelectionError("profile credentials are missing")

    kubeconfig = getattr(credentials, "kubeconfig", None)
    in_cluster = getattr(credentials, "in_cluster", None)
    has_kubeconfig = kubeconfig is not None
    has_in_cluster = in_cluster is not None
    if has_kubeconfig == has_in_cluster:
        raise CredentialSelectionError("profile credential selection is ambiguous")

    if has_in_cluster:
        return CredentialSelection(mode=CredentialMode.IN_CLUSTER)

    path = getattr(kubeconfig, "path", None)
    context = getattr(kubeconfig, "context", None)
    if (
        not isinstance(path, str | Path)
        or not str(path)
        or not isinstance(context, str)
        or not context
    ):
        raise CredentialSelectionError("kubeconfig credential selection is incomplete")
    return CredentialSelection(
        mode=CredentialMode.KUBECONFIG,
        kubeconfig_path=str(path),
        context=context,
    )


def selected_context_exists(selection: CredentialSelection) -> bool:
    """Return whether the explicitly selected kubeconfig context exists."""
    if selection.mode is CredentialMode.IN_CLUSTER:
        return True
    if selection.kubeconfig_path is None or selection.context is None:
        return False
    try:
        contexts, _ = config.list_kube_config_contexts(config_file=selection.kubeconfig_path)
    except Exception:
        return False
    return any(
        isinstance(context, dict) and context.get("name") == selection.context
        for context in contexts
    )
