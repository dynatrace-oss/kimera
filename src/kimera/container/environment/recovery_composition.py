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
from pathlib import Path
from typing import Any, cast

from kubernetes import client

from kimera.application.config.environment_profile import parse_environment_profile_schema

from .cluster_state import KubernetesClusterState
from .composition_support import CompositionDeniedError, aware_now, validate_client_selection
from .credentials import select_credentials
from .lock_store import LockStore
from .measurement_execution import MeasurementMatrixExecutor
from .preflight import PreflightVerifier
from .recovery import RecoveryResult, recover_run
from .recovery import complete_manual_recovery as complete_manual_recovery_operation
from .recovery_permissions import verify_recovery_permissions
from .recovery_writer import compose_recovery_measurement_writer
from .session import admit_recovery


class ComposedRecoveryRuntime:
    """Explicit recovery ports bound to one admitted locked run."""

    def __init__(
        self,
        *,
        lock_store: LockStore,
        state_root: Path,
        cluster: KubernetesClusterState,
        post_cleanup_measurement_runner: Callable[[], dict[str, dict[str, Any]]],
        clock: Callable[[], datetime],
    ) -> None:
        """Bind recovery operations to their production collaboration ports."""
        self._lock_store = lock_store
        self._state_root = state_root
        self._cluster = cluster
        self._post_cleanup_measurement_runner = post_cleanup_measurement_runner
        self._clock = clock

    def recover(self) -> RecoveryResult:
        """Run automatic observation-based recovery and verification."""
        return recover_run(
            lock_store=self._lock_store,
            state_root=self._state_root,
            cluster=self._cluster,
            now=aware_now(self._clock),
            post_cleanup_measurement_runner=self._post_cleanup_measurement_runner,
        )

    def complete_manual_recovery(self, acknowledge: bool) -> RecoveryResult:
        """Complete the manual boundary only with explicit operator acknowledgement."""
        return complete_manual_recovery_operation(
            lock_store=self._lock_store,
            state_root=self._state_root,
            cluster=self._cluster,
            now=aware_now(self._clock),
            acknowledge=acknowledge,
        )


def compose_recovery_runtime(
    *,
    profile_path: Path | None = None,
    profile: Any | None = None,
    kubernetes_client: Any,
    authentication_api: Any | None = None,
    authorization_api: Any | None = None,
    clock: Callable[[], datetime] | None = None,
    selected_context_exists: bool | None = None,
    measurement_executor_factory: Callable[..., Any] = MeasurementMatrixExecutor,
    policy_port: Any | None = None,
) -> ComposedRecoveryRuntime:
    """Compose recovery admission, cluster access, and post-cleanup measurement ports."""
    selected_profile = _recovery_profile(profile_path, profile)
    credential_kwargs = select_credentials(selected_profile).client_kwargs()
    validate_client_selection(
        kubernetes_client,
        namespace=selected_profile.namespace.name,
        credential_kwargs=credential_kwargs,
    )
    now_clock = clock or (lambda: datetime.now(tz=UTC))
    authorization = authorization_api or client.AuthorizationV1Api()
    verifier = PreflightVerifier(
        profile=selected_profile,
        core_api=kubernetes_client.v1,
        authentication_api=authentication_api or client.AuthenticationV1Api(),
        authorization_api=authorization,
        admission="recovery",
        tenant_binding=lambda: False,
    )
    environment = verifier.verify_environment_identity(
        target_namespace=selected_profile.namespace.name,
        selected_context_exists=selected_context_exists,
    )
    caller = verifier.verify_caller()
    verifier.verify_permissions()
    verify_recovery_permissions(
        authorization,
        namespace=environment.namespace_name,
        mutation_families=selected_profile.mutation_families,
    )

    lock_store = LockStore(
        kubernetes_client.v1,
        namespace=environment.namespace_name,
        cluster_uid=environment.cluster_uid,
        namespace_uid=environment.namespace_uid,
    )
    lock = _admitted_lock(lock_store, selected_profile.digest)
    if selected_profile.state_dir.exists():
        admission = admit_recovery(
            lock_store=lock_store,
            state_root=selected_profile.state_dir,
            profile_digest=selected_profile.digest,
            username=caller.username,
            now=aware_now(now_clock),
            profile_valid_until=selected_profile.valid_until,
            check_tenant_binding=lambda: False,
        )
        inconsistent_only = admission.reason == "local run state is inconsistent"
        if admission.outcome == "denied" and not inconsistent_only:
            raise CompositionDeniedError(admission.reason or "recovery admission denied")

    cluster = KubernetesClusterState(kubernetes_client, namespace=environment.namespace_name)

    def post_cleanup_measurements() -> dict[str, dict[str, Any]]:
        writer = compose_recovery_measurement_writer(
            profile=selected_profile,
            lock=lock,
            username=caller.username,
            kubernetes_client=kubernetes_client,
            lock_store=lock_store,
            clock=now_clock,
            policy_port=policy_port,
        )
        executor = measurement_executor_factory(
            writer=writer,
            kubernetes_client=kubernetes_client,
            namespace=environment.namespace_name,
            run_id=lock.run_id,
            probe_ready_deadline_seconds=selected_profile.convergence_deadline_seconds,
        )
        return cast(
            dict[str, dict[str, Any]],
            executor.execute(selected_profile.measurement_matrix),
        )

    return ComposedRecoveryRuntime(
        lock_store=lock_store,
        state_root=selected_profile.state_dir,
        cluster=cluster,
        post_cleanup_measurement_runner=post_cleanup_measurements,
        clock=now_clock,
    )


def _recovery_profile(profile_path: Path | None, profile: Any | None) -> Any:
    if profile is not None:
        return profile
    if profile_path is None:
        raise CompositionDeniedError("environment profile input is missing")
    return parse_environment_profile_schema(Path(profile_path))


def _admitted_lock(lock_store: LockStore, profile_digest: str) -> Any:
    try:
        lock = lock_store.read()
    except Exception as exc:
        raise CompositionDeniedError("recovery lock state cannot be read") from exc
    if lock is None:
        raise CompositionDeniedError("no existing run lock")
    if lock.profile_digest != profile_digest:
        raise CompositionDeniedError("profile digest mismatch")
    if lock.phase not in {"open", "cleaning", "recovery-required"}:
        raise CompositionDeniedError("run phase does not admit recovery")
    return lock
