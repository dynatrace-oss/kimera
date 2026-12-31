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

from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any, NoReturn
from uuid import UUID

from kimera.domain.environment import (
    EnvironmentIdentity,
    EnvironmentSession,
    RelaxationMode,
    RunPhase,
)
from kimera.domain.mutation import EffectSpec, MutationDeniedError

from ..mutation.guarded_writer import GuardedMutationWriter
from ..mutation.write_handlers import KubernetesWriteHandler
from .composition_support import CompositionDeniedError, LocalMutationPolicy, parse_instant
from .run_journal import open_run_journal
from .run_state import RunStateStore
from .state_store import StateStore


class RecoveryMeasurementWriter(GuardedMutationWriter):
    """Guard-infrastructure measurement writer that admits no budgeted mutation operation."""

    def begin_operation(
        self,
        family: str,
        effects: Sequence[EffectSpec],
        *,
        recovery: bool = False,
    ) -> NoReturn:
        """Reject experiment and recovery object mutations through the measurement port."""
        del family, effects, recovery
        raise MutationDeniedError("measurement writer admits only guard infrastructure")


class FailClosedOperationBudget:
    """Budget port that prevents use if an incorrect writer reaches operation accounting."""

    def reserve(self, count: int) -> bool:
        """Deny every budget reservation through the measurement writer."""
        del count
        raise MutationDeniedError("measurement writer does not consume the operation budget")

    def release(self, count: int) -> None:
        """Deny budget release through the measurement writer."""
        del count
        raise MutationDeniedError("measurement writer does not consume the operation budget")


def compose_recovery_measurement_writer(
    *,
    profile: Any,
    lock: Any,
    username: str,
    kubernetes_client: Any,
    lock_store: Any,
    clock: Callable[[], datetime],
    policy_port: Any | None,
) -> RecoveryMeasurementWriter:
    """Compose the narrow writer used exclusively by post-cleanup measurements."""
    if lock.profile_digest != profile.digest:
        raise CompositionDeniedError("profile digest mismatch")
    run_deadline = parse_instant(lock.deadline_expiry)
    if run_deadline is None:
        raise CompositionDeniedError("admitted run deadline is malformed")
    session = EnvironmentSession(
        identity=EnvironmentIdentity(
            cluster_uid=lock_store.cluster_uid,
            namespace_name=lock_store.namespace,
            namespace_uid=lock_store.namespace_uid,
        ),
        profile_digest=profile.digest,
        run_id=UUID(lock.run_id),
        username=username,
        mutation_families=frozenset(family.value for family in profile.mutation_families),
        max_operations=profile.max_operations,
        phase=RunPhase(lock.phase),
        run_deadline=run_deadline,
        convergence_deadline_seconds=profile.convergence_deadline_seconds,
        state_dir=profile.state_dir,
        relaxation_mode=RelaxationMode.RECOVERY,
    )
    state_store = StateStore(profile.state_dir)
    environment_dir = state_store.environment_dir(lock_store.cluster_uid, lock_store.namespace_uid)
    journal_store = open_run_journal(
        profile.state_dir,
        lock_store.cluster_uid,
        lock_store.namespace_uid,
    )
    run_state = RunStateStore(
        state_store=state_store,
        path=environment_dir / "run.json",
        run_id=lock.run_id,
        cluster_uid=lock_store.cluster_uid,
        namespace_uid=lock_store.namespace_uid,
        profile_digest=profile.digest,
        clock=clock,
    )
    return RecoveryMeasurementWriter(
        session=session,
        journal_store=journal_store,
        write_handler=KubernetesWriteHandler(kubernetes_client),
        lock_store=lock_store,
        budget=FailClosedOperationBudget(),
        policy=policy_port or LocalMutationPolicy(namespace=lock_store.namespace),
        run_state=run_state,
        clock=clock,
    )
