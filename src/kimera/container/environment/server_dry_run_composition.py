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

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from kubernetes import client

from kimera.domain.environment import (
    ServerDryRunDecision,
    SessionDeniedError,
    evaluate_server_dry_run,
)

from .composition_support import aware_now, default_tenant_binding, validate_client_selection
from .credentials import select_credentials
from .lock_store import EnvironmentLock, LockStore
from .preflight import PreflightVerifier
from .session_state import read_creator_username
from .state_store import check_run_consistency


def compose_server_dry_run_authorizer(
    *,
    profile: Any,
    kubernetes_client: Any,
    authentication_api: Any | None = None,
    authorization_api: Any | None = None,
    tenant_binding: Callable[[], bool] | None = None,
    clock: Callable[[], datetime] | None = None,
    selected_context_exists: bool | None = None,
) -> Callable[[], ServerDryRunDecision]:
    """Compose repeatable stateless server-side dry-run admission."""
    credential_kwargs = select_credentials(profile).client_kwargs()
    validate_client_selection(
        kubernetes_client,
        namespace=profile.namespace.name,
        credential_kwargs=credential_kwargs,
    )
    now_clock = clock or (lambda: datetime.now(tz=UTC))
    binding = tenant_binding or default_tenant_binding(profile, now_clock)
    authentication = authentication_api or client.AuthenticationV1Api()
    authorization = authorization_api or client.AuthorizationV1Api()

    def authorize() -> ServerDryRunDecision:
        aware_now(now_clock)
        verifier = PreflightVerifier(
            profile=profile,
            core_api=kubernetes_client.v1,
            authentication_api=authentication,
            authorization_api=authorization,
            admission="experiment",
            tenant_binding=lambda: True,
        )
        environment = verifier.verify_environment_identity(
            target_namespace=profile.namespace.name,
            selected_context_exists=selected_context_exists,
        )
        caller = verifier.verify_caller()
        verifier.verify_permissions()
        lock_store = LockStore(
            kubernetes_client.v1,
            namespace=environment.namespace_name,
            cluster_uid=environment.cluster_uid,
            namespace_uid=environment.namespace_uid,
        )
        try:
            lock = lock_store.read()
        except Exception as exc:
            raise SessionDeniedError("server-side dry-run lock state cannot be read") from exc
        return evaluate_server_dry_run(
            profile_digest=profile.digest,
            lock=_lock_payload(lock),
            local_state=_local_state(profile, lock_store, lock),
            authenticated_username=caller.username,
            tenant_binding=binding,
        )

    return authorize


def _lock_payload(lock: EnvironmentLock | None) -> dict[str, object] | None:
    if lock is None:
        return None
    return lock.model_dump(mode="python")


def _local_state(
    profile: Any, lock_store: LockStore, lock: EnvironmentLock | None
) -> dict[str, object] | None:
    if lock is None:
        return None
    consistent = False
    creator: str | None = None
    if profile.state_dir.exists():
        try:
            consistent = check_run_consistency(
                profile.state_dir,
                cluster_uid=lock_store.cluster_uid,
                namespace_uid=lock_store.namespace_uid,
                run_id=lock.run_id,
                profile_digest=lock.profile_digest,
            ).consistent
            creator = read_creator_username(
                profile.state_dir,
                cluster_uid=lock_store.cluster_uid,
                namespace_uid=lock_store.namespace_uid,
            )
        except Exception:
            consistent = False
            creator = None
    return {"consistent": consistent, "run_creator_username": creator}
