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

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from kubernetes import client

from kimera.application.config.environment_profile import load_environment_profile
from kimera.domain.approval import ApprovalGrant
from kimera.domain.environment import (
    AuthenticatedCaller,
    EnvironmentIdentity,
    EnvironmentSession,
    RelaxationMode,
    RunPhase,
)

from ..core.k8s_client import K8sClient
from ..mutation.guarded_writer import GuardedMutationWriter
from ..mutation.write_handlers import KubernetesWriteHandler
from .approval import ApprovalVerificationError, verify_approval_artifact
from .approval_state import ApprovalStateError, read_approval_ledger
from .baseline_capture import capture_baseline
from .baseline_documents import (
    BaselineDocumentError,
    read_durable_measurements,
    read_namespace_inventory,
    write_baseline_document,
)
from .composition_support import (
    CompositionDeniedError,
    LocalMutationPolicy,
    aware_now,
    default_tenant_binding,
    parse_instant,
    validate_client_selection,
)
from .credentials import select_credentials
from .lock_store import LockStore
from .measurement_execution import MeasurementMatrixExecutor
from .measurements import evaluate_baseline_outcomes, validate_measurement_outcomes
from .operation_budget import JournalOperationBudget
from .preflight import PreflightVerifier
from .recovery_composition import compose_recovery_runtime as compose_recovery_runtime
from .run_documents import read_approval_scope
from .run_journal import open_run_journal
from .run_state import RunStateStore
from .server_dry_run_composition import (
    compose_server_dry_run_authorizer as compose_server_dry_run_authorizer,
)
from .session import admit_experiment
from .state_store import StateIntegrityError, StateStore


@dataclass(frozen=True)
class GuardedRuntime:
    """Fully composed guarded runtime plus its explicit collaboration ports."""

    session: EnvironmentSession
    writer: GuardedMutationWriter
    journal_store: Any
    lock_store: Any
    run_state: RunStateStore
    kubernetes_client: Any
    admission_outcome: str
    baseline_measurements: dict[str, dict[str, Any]]


def compose_guarded_runtime(
    profile_path: Path | None = None,
    *,
    profile: Any | None = None,
    kubernetes_client: Any | None = None,
    client_factory: Callable[..., Any] = K8sClient,
    tenant_binding: Callable[[], bool] | None = None,
    authentication_api: Any | None = None,
    authorization_api: Any | None = None,
    inventory_reader: Callable[[], dict[str, Any]] | None = None,
    measurement_executor_factory: Callable[..., Any] = MeasurementMatrixExecutor,
    policy_port: Any | None = None,
    clock: Callable[[], datetime] | None = None,
    monotonic: Callable[[], float] = time.monotonic,
    run_id_factory: Callable[[], UUID] = uuid4,
    selected_context_exists: bool | None = None,
    approval_path: Path | None = None,
) -> GuardedRuntime:
    """Compose the production guarded runtime in the approved admission order."""
    now_clock = clock or (lambda: datetime.now(tz=UTC))
    trusted_profile_input = profile is not None
    if profile is None:
        if profile_path is None:
            raise CompositionDeniedError("environment profile input is missing")
        profile = load_environment_profile(Path(profile_path), admission="experiment")
    state_store = StateStore(profile.state_dir)
    selection = select_credentials(profile)
    credential_kwargs = selection.client_kwargs()
    explicit_client = kubernetes_client is not None
    if kubernetes_client is None:
        kubernetes_client = client_factory(
            namespace=profile.namespace.name,
            **credential_kwargs,
        )
    if explicit_client or trusted_profile_input:
        validate_client_selection(
            kubernetes_client,
            namespace=profile.namespace.name,
            credential_kwargs=credential_kwargs,
        )
    binding = tenant_binding or default_tenant_binding(profile, now_clock)
    verifier = PreflightVerifier(
        profile=profile,
        core_api=kubernetes_client.v1,
        authentication_api=authentication_api or client.AuthenticationV1Api(),
        authorization_api=authorization_api or client.AuthorizationV1Api(),
        admission="experiment",
        tenant_binding=binding,
    )
    environment = verifier.verify_environment_identity(
        target_namespace=profile.namespace.name,
        selected_context_exists=selected_context_exists,
    )
    caller = verifier.verify_caller()
    verifier.verify_permissions()
    verifier.verify_tenant_binding()

    lock_store = LockStore(
        kubernetes_client.v1,
        namespace=environment.namespace_name,
        cluster_uid=environment.cluster_uid,
        namespace_uid=environment.namespace_uid,
    )
    try:
        now = aware_now(now_clock)
    except ValueError as exc:
        raise CompositionDeniedError(str(exc)) from exc
    approval = _verify_opening_approval(
        profile=profile,
        lock_store=lock_store,
        approval_path=approval_path,
        caller=caller,
        now=now,
    )
    admission = admit_experiment(
        lock_store=lock_store,
        state_root=profile.state_dir,
        profile_digest=profile.digest,
        username=caller.username,
        now=now,
        run_deadline_seconds=profile.run_deadline_seconds,
        candidate_run_id=str(run_id_factory()),
        profile_valid_until=profile.valid_until,
        approval=approval,
        approval_required=profile.approval is not None,
    )
    if admission.outcome == "denied" or admission.run_id is None:
        raise CompositionDeniedError(admission.reason or "experiment admission denied")
    lock = lock_store.read()
    if lock is None or lock.run_id != admission.run_id:
        raise CompositionDeniedError("admitted run lock is unavailable")
    run_deadline = parse_instant(lock.deadline_expiry)
    if run_deadline is None:
        raise CompositionDeniedError("admitted run deadline is malformed")
    if profile.approval is not None and lock.approval_digest is None:
        raise CompositionDeniedError("run lock is missing approval evidence")
    if profile.approval is not None and admission.outcome == "opened" and approval is None:
        raise CompositionDeniedError("missing approval artifact")
    approval_scope = None
    if lock.approval_digest is not None:
        try:
            approval_scope = read_approval_scope(lock_store, profile.state_dir, lock)
        except (ValueError, OSError, StateIntegrityError) as exc:
            raise CompositionDeniedError(str(exc)) from exc
    if approval_scope is None:
        effective_families = frozenset(family.value for family in profile.mutation_families)
        effective_max_operations = profile.max_operations
    else:
        effective_families, effective_max_operations = approval_scope

    session = EnvironmentSession(
        identity=EnvironmentIdentity(
            cluster_uid=environment.cluster_uid,
            namespace_name=environment.namespace_name,
            namespace_uid=environment.namespace_uid,
        ),
        profile_digest=profile.digest,
        run_id=UUID(admission.run_id),
        username=caller.username,
        mutation_families=effective_families,
        max_operations=effective_max_operations,
        phase=RunPhase(lock.phase),
        run_deadline=run_deadline,
        convergence_deadline_seconds=profile.convergence_deadline_seconds,
        state_dir=profile.state_dir,
        relaxation_mode=RelaxationMode.EXPERIMENT,
    )
    environment_dir = state_store.environment_dir(
        environment.cluster_uid, environment.namespace_uid
    )
    journal_store = open_run_journal(
        profile.state_dir,
        environment.cluster_uid,
        environment.namespace_uid,
    )
    journal_store.begin_run(environment.namespace_name, UUID(admission.run_id))
    run_state = RunStateStore(
        state_store=state_store,
        path=environment_dir / "run.json",
        run_id=admission.run_id,
        cluster_uid=environment.cluster_uid,
        namespace_uid=environment.namespace_uid,
        profile_digest=profile.digest,
        clock=now_clock,
    )
    writer = GuardedMutationWriter(
        session=session,
        journal_store=journal_store,
        write_handler=KubernetesWriteHandler(kubernetes_client),
        lock_store=lock_store,
        budget=JournalOperationBudget(
            journal_store=journal_store,
            max_operations=effective_max_operations,
            run_id=UUID(admission.run_id),
        ),
        policy=policy_port or LocalMutationPolicy(namespace=environment.namespace_name),
        run_state=run_state,
        clock=now_clock,
    )

    if admission.outcome == "opened":
        measurements = _capture_first_run_baseline(
            profile=profile,
            session=session,
            state_store=state_store,
            environment_dir=environment_dir,
            kubernetes_client=kubernetes_client,
            writer=writer,
            inventory_reader=inventory_reader,
            measurement_executor_factory=measurement_executor_factory,
            monotonic=monotonic,
        )
    else:
        expected = {measurement.name for measurement in profile.measurement_matrix.measurements}
        try:
            measurements = read_durable_measurements(state_store, environment_dir, expected)
        except BaselineDocumentError as exc:
            raise CompositionDeniedError(str(exc)) from exc
    return GuardedRuntime(
        session=session,
        writer=writer,
        journal_store=journal_store,
        lock_store=lock_store,
        run_state=run_state,
        kubernetes_client=kubernetes_client,
        admission_outcome=admission.outcome,
        baseline_measurements=measurements,
    )


def _verify_opening_approval(
    *,
    profile: Any,
    lock_store: LockStore,
    approval_path: Path | None,
    caller: AuthenticatedCaller,
    now: datetime,
) -> ApprovalGrant | None:
    if profile.approval is None:
        return None
    try:
        existing_lock = lock_store.read()
    except Exception as exc:
        raise CompositionDeniedError("run lock cannot be read") from exc
    if existing_lock is not None:
        return None
    if approval_path is None:
        raise CompositionDeniedError("missing approval artifact")
    try:
        ledger = read_approval_ledger(
            profile.state_dir,
            cluster_uid=lock_store.cluster_uid,
            namespace_uid=lock_store.namespace_uid,
        )
        return verify_approval_artifact(
            approval_path,
            trusted_keys=profile.approval.trusted_keys,
            profile_digest=profile.digest,
            caller=caller,
            profile_families=profile.mutation_families,
            profile_max_operations=profile.max_operations,
            now=now,
            consumed_nonces={entry.nonce for entry in ledger.entries},
        )
    except (ApprovalVerificationError, ApprovalStateError, StateIntegrityError) as exc:
        raise CompositionDeniedError(str(exc)) from exc


def _capture_first_run_baseline(
    *,
    profile: Any,
    session: EnvironmentSession,
    state_store: StateStore,
    environment_dir: Path,
    kubernetes_client: Any,
    writer: GuardedMutationWriter,
    inventory_reader: Callable[[], dict[str, Any]] | None,
    measurement_executor_factory: Callable[..., Any],
    monotonic: Callable[[], float],
) -> dict[str, dict[str, Any]]:
    reader = inventory_reader or (
        lambda: read_namespace_inventory(kubernetes_client, session.namespace)
    )
    capture = capture_baseline(
        reader,
        namespace=session.namespace,
        convergence_deadline_seconds=session.convergence_deadline_seconds,
        monotonic=monotonic,
    )
    if not capture.complete or capture.baseline is None:
        raise CompositionDeniedError(capture.failure or "baseline capture incomplete")
    executor = measurement_executor_factory(
        writer=writer,
        kubernetes_client=kubernetes_client,
        namespace=session.namespace,
        run_id=str(session.run_id),
        probe_ready_deadline_seconds=session.convergence_deadline_seconds,
    )
    measurements = validate_measurement_outcomes(executor.execute(profile.measurement_matrix))
    expected = {measurement.name for measurement in profile.measurement_matrix.measurements}
    if measurements is None or set(measurements) != expected:
        raise CompositionDeniedError("baseline measurement evidence is missing or malformed")
    if not evaluate_baseline_outcomes(measurements).allows_experiment:
        raise CompositionDeniedError("baseline measurement evidence is unknown")
    try:
        write_baseline_document(
            state_store,
            environment_dir,
            capture.baseline,
            measurements,
            expected_identity=session,
        )
    except BaselineDocumentError as exc:
        raise CompositionDeniedError(str(exc)) from exc
    return measurements
