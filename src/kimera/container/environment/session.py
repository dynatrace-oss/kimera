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
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from kimera.domain.approval import ApprovalGrant

from .server_dry_run import (
    ServerDryRunDecision,
    SessionDenied,
    SessionDeniedError,
    evaluate_server_dry_run,
)
from .session_composition import EnvironmentSession
from .session_state import read_creator_username, write_initial_state
from .state_store import StateStore, check_run_consistency
from .utc_format import format_utc_instant

__all__ = [
    "EnvironmentSession",
    "ExperimentAdmission",
    "RecoveryAdmission",
    "ServerDryRunDecision",
    "SessionDenied",
    "SessionDeniedError",
    "admit_experiment",
    "admit_recovery",
    "evaluate_server_dry_run",
]


class ExperimentAdmission(BaseModel):
    """Open or join decision for an experiment mutation."""

    model_config = ConfigDict(frozen=True)

    outcome: Literal["opened", "joined", "denied"]
    run_id: str | None = None
    reason: str | None = None


class RecoveryAdmission(BaseModel):
    """Admission decision for recovery, with explicit relaxation evidence."""

    model_config = ConfigDict(frozen=True)

    outcome: Literal["admitted", "denied"]
    run_id: str | None = None
    relaxations: tuple[str, ...] = ()
    reason: str | None = None


def admit_experiment(
    *,
    lock_store: Any,
    state_root: Path,
    profile_digest: str,
    username: str,
    now: datetime,
    run_deadline_seconds: int,
    candidate_run_id: str,
    profile_valid_until: datetime,
    approval: ApprovalGrant | None = None,
    approval_required: bool = False,
) -> ExperimentAdmission:
    """Open a run or join it only when digest, caller, phase, deadline, and state match."""
    if profile_valid_until <= now:
        return ExperimentAdmission(outcome="denied", reason="environment profile is expired")
    try:
        store = StateStore(Path(state_root))
    except Exception as e:
        return ExperimentAdmission(outcome="denied", reason=f"state store is invalid: {e}")

    deadline_expiry = format_utc_instant(now + timedelta(seconds=run_deadline_seconds))
    try:
        acquisition = lock_store.acquire(
            run_id=candidate_run_id,
            profile_digest=profile_digest,
            deadline_expiry=deadline_expiry,
            approval_digest=approval.artifact_digest if approval is not None else None,
        )
    except Exception as e:
        return ExperimentAdmission(outcome="denied", reason=f"lock acquisition failed: {e}")

    lock = acquisition.lock
    if acquisition.created:
        if approval_required and approval is None:
            rollback_error: Exception | None = None
            rollback_complete = False
            try:
                rollback_complete = lock_store.delete_if_current(lock.resource_version)
            except Exception as e:
                rollback_error = e
            reason = "approval evidence is required to open a run"
            if rollback_error is not None or not rollback_complete:
                detail = str(rollback_error) if rollback_error is not None else "lock changed"
                reason = f"{reason}; unapproved lock rollback failed: {detail}"
            return ExperimentAdmission(outcome="denied", reason=reason)
        try:
            write_initial_state(
                store,
                cluster_uid=str(lock_store.cluster_uid),
                namespace_uid=str(lock_store.namespace_uid),
                run_id=candidate_run_id,
                profile_digest=profile_digest,
                username=username,
                now=now,
                approval=approval,
            )
        except Exception as e:
            return ExperimentAdmission(outcome="denied", reason=f"local run state failed: {e}")
        return ExperimentAdmission(outcome="opened", run_id=candidate_run_id)

    denial = _join_denial(
        lock=lock,
        lock_store=lock_store,
        state_root=Path(state_root),
        profile_digest=profile_digest,
        username=username,
        now=now,
        approval_required=approval_required,
    )
    if denial is not None:
        return ExperimentAdmission(outcome="denied", run_id=lock.run_id, reason=denial)
    return ExperimentAdmission(outcome="joined", run_id=lock.run_id)


def admit_recovery(
    *,
    lock_store: Any,
    state_root: Path,
    profile_digest: str,
    username: str,
    now: datetime,
    profile_valid_until: datetime,
    check_tenant_binding: Callable[[], bool],
) -> RecoveryAdmission:
    """Admit only same-lock recovery without evaluating tenant freshness or opening a run."""
    try:
        lock = lock_store.read()
    except Exception as e:
        return RecoveryAdmission(outcome="denied", reason=f"lock read failed: {e}")
    if lock is None:
        return RecoveryAdmission(outcome="denied", reason="no existing run lock")
    if lock.profile_digest != profile_digest:
        return RecoveryAdmission(
            outcome="denied", run_id=lock.run_id, reason="profile digest mismatch"
        )
    if lock.phase not in {"open", "cleaning", "recovery-required"}:
        return RecoveryAdmission(
            outcome="denied", run_id=lock.run_id, reason="run phase does not admit recovery"
        )

    relaxations = ["tenant_binding"]
    if profile_valid_until <= now:
        relaxations.append("profile_expiry")
    cluster_uid = str(lock_store.cluster_uid)
    namespace_uid = str(lock_store.namespace_uid)
    if not _run_state_consistent(
        Path(state_root),
        cluster_uid=cluster_uid,
        namespace_uid=namespace_uid,
        run_id=lock.run_id,
        profile_digest=profile_digest,
        approval_digest=lock.approval_digest,
        evaluate_approval_state=False,
    ):
        return RecoveryAdmission(
            outcome="denied", run_id=lock.run_id, reason="local run state is inconsistent"
        )
    creator = read_creator_username(
        Path(state_root),
        cluster_uid=cluster_uid,
        namespace_uid=namespace_uid,
    )
    if creator != username:
        return RecoveryAdmission(
            outcome="denied", run_id=lock.run_id, reason="run creator mismatch"
        )
    return RecoveryAdmission(
        outcome="admitted",
        run_id=lock.run_id,
        relaxations=tuple(relaxations),
    )


def _run_state_consistent(
    state_root: Path,
    *,
    cluster_uid: str,
    namespace_uid: str,
    run_id: str,
    profile_digest: str,
    approval_digest: str | None = None,
    evaluate_approval_state: bool = True,
    approval_required: bool = False,
) -> bool:
    return check_run_consistency(
        state_root,
        cluster_uid=cluster_uid,
        namespace_uid=namespace_uid,
        run_id=run_id,
        profile_digest=profile_digest,
        approval_digest=approval_digest if evaluate_approval_state else None,
        evaluate_approval_state=evaluate_approval_state,
        approval_required=approval_required,
    ).consistent


def _join_denial(
    *,
    lock: Any,
    lock_store: Any,
    state_root: Path,
    profile_digest: str,
    username: str,
    now: datetime,
    approval_required: bool = False,
) -> str | None:
    if lock.profile_digest != profile_digest:
        return "profile digest mismatch"
    if lock.phase != "open":
        return "run phase does not admit experiment mutation"
    if lock.active_operation_id not in (None, ""):
        return "active operation state is occupied"
    deadline = _parse_instant(lock.deadline_expiry)
    if deadline is None:
        return "run deadline is malformed"
    if now >= deadline:
        return "run deadline has expired"
    if approval_required and lock.approval_digest is None:
        return "run lock is missing approval evidence"

    cluster_uid = str(lock_store.cluster_uid)
    namespace_uid = str(lock_store.namespace_uid)
    if not _run_state_consistent(
        state_root,
        cluster_uid=cluster_uid,
        namespace_uid=namespace_uid,
        run_id=lock.run_id,
        profile_digest=profile_digest,
        approval_digest=lock.approval_digest,
        approval_required=approval_required,
    ):
        return "local run state is inconsistent"
    creator = read_creator_username(
        state_root,
        cluster_uid=cluster_uid,
        namespace_uid=namespace_uid,
    )
    if creator != username:
        return "run creator mismatch"
    return None


def _parse_instant(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)
