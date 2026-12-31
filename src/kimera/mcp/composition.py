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

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple, cast

from mcp.server.mcpserver.exceptions import ToolError

from ..container.core.k8s_client import K8sClient
from .runs.client import RunClient
from .runs.tools import RunTools

ENVIRONMENT_PROFILE_ENV = "KIMERA_ENVIRONMENT_PROFILE"
APPROVAL_ENV = "KIMERA_APPROVAL"


class ExperimentWriterComposition(NamedTuple):
    """Guarded experiment write surface plus its owning run identity."""

    mutation_writer: Any
    run_id: str | None


class ValidationGuards(NamedTuple):
    """Guarded-validation seams selected by control type."""

    mutation_writer: Any | None
    run_id: str | None
    server_dry_run_authorizer: Callable[[], object] | None


def server_process_profile_path() -> Path | None:
    """Return the operator-configured profile path, never a caller-supplied one."""
    value = os.environ.get(ENVIRONMENT_PROFILE_ENV)
    if not value:
        return None
    return Path(value)


def server_process_approval_path() -> Path | None:
    """Return the operator-configured approval path, never a caller-supplied one."""
    value = os.environ.get(APPROVAL_ENV)
    if not value:
        return None
    return Path(value)


def load_server_profile(profile_path: Path) -> Any:
    """Load the strict profile offline, failing closed on any validation error."""
    from kimera.application.config.environment_profile import load_environment_profile

    try:
        return load_environment_profile(Path(profile_path), admission="experiment")
    except Exception as exc:
        raise ToolError(f"environment profile cannot be loaded: {exc}") from exc


def resolve_client(
    namespace: str,
    kubeconfig: str | None,
    *,
    client_factory: Callable[..., K8sClient],
) -> K8sClient:
    """Build the per-invocation client from server-process configuration only."""
    del kubeconfig  # caller-controlled credential paths must never select the boundary
    profile_path = server_process_profile_path()
    if profile_path is None:
        return client_factory(namespace=namespace)
    profile = load_server_profile(profile_path)
    if profile.namespace.name != namespace:
        raise ToolError("tool namespace does not match the server environment profile namespace")
    from kimera.container.environment.credentials import select_credentials

    kwargs = select_credentials(profile).client_kwargs()
    return client_factory(namespace=namespace, **kwargs)


def experiment_writer_for_client(k8s: K8sClient) -> ExperimentWriterComposition | None:
    """Compose the guarded experiment writer, or None when no profile is configured."""
    profile_path = server_process_profile_path()
    if profile_path is None:
        return None
    return _experiment_writer(profile_path, k8s)


def validation_guards_for_client(k8s: K8sClient, control_type: str) -> ValidationGuards | None:
    """Compose the guarded-validation seams for the control type, or None when unguarded."""
    profile_path = server_process_profile_path()
    if profile_path is None:
        return None
    authorizer: Callable[[], object] | None = None
    mutation_writer: Any | None = None
    run_id: str | None = None
    if control_type in ("admission", "all"):
        authorizer = _compose_server_dry_run_authorizer(profile_path, k8s)
    if control_type in ("network-policy", "all"):
        composed = _experiment_writer(profile_path, k8s)
        mutation_writer = composed.mutation_writer
        run_id = composed.run_id
    return ValidationGuards(
        mutation_writer=mutation_writer,
        run_id=run_id,
        server_dry_run_authorizer=authorizer,
    )


def _experiment_writer(profile_path: Path, k8s: K8sClient) -> ExperimentWriterComposition:
    try:
        from kimera.container.environment.session_composition import EnvironmentSession
    except ImportError as exc:
        raise ToolError("guarded experiment session composition is unavailable") from exc
    try:
        approval_path = server_process_approval_path()
        approval_kwargs: dict[str, Any] = {}
        if approval_path is not None:
            approval_kwargs["approval_path"] = approval_path
        session = EnvironmentSession.open(
            Path(profile_path),
            kubernetes_client=k8s,
            **approval_kwargs,
        )
    except ToolError:
        raise
    except Exception as exc:
        raise ToolError(f"guarded experiment composition failed: {exc}") from exc
    run_id = getattr(session, "run_id", None)
    return ExperimentWriterComposition(
        mutation_writer=session.writer,
        run_id=str(run_id) if run_id is not None else None,
    )


def run_client_for_server() -> RunClient | None:
    """Return the operator-configured run client, or None when none is configured."""
    # ponytail: no run-client source exists in this build; add the operator-configured factory here.
    return None


def run_tools_for_server() -> RunTools | None:
    """Build the run tools over the configured client, or None when none is configured."""
    client = run_client_for_server()
    if client is None:
        return None
    # No subject source is configured, so every call fails closed with IdentityError.
    return RunTools(client, server_subject=None, claims_provider=lambda: None)


def _compose_server_dry_run_authorizer(profile_path: Path, k8s: K8sClient) -> Callable[[], object]:
    try:
        from kimera.container.environment import runtime_composition
    except ImportError as exc:
        raise ToolError("server-side dry-run composition is unavailable") from exc
    factory = getattr(runtime_composition, "compose_server_dry_run_authorizer", None)
    if not callable(factory):
        raise ToolError(
            "guarded server-side dry-run composition is unavailable: "
            "compose_server_dry_run_authorizer is not implemented in this build"
        )
    profile = load_server_profile(profile_path)
    approval_kwargs: dict[str, Any] = {}
    approval_path = server_process_approval_path()
    if approval_path is not None:
        approval_kwargs["approval_path"] = approval_path
    try:
        authorizer: Any = factory(profile=profile, kubernetes_client=k8s, **approval_kwargs)
    except ToolError:
        raise
    except Exception as exc:
        raise ToolError(f"server-side dry-run composition failed: {exc}") from exc
    if not callable(authorizer):
        raise ToolError("server-side dry-run composition did not return an authorizer")
    return cast("Callable[[], object]", authorizer)
