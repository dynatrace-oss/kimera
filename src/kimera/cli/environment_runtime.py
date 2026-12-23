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
from typing import Any, cast
from uuid import UUID

from kimera.container.core import journal as legacy_journal
from kimera.container.mutation.write_handlers import KubernetesWriteHandler

from .environment_models import (
    ActiveComposition,
    CompositionPlan,
    CompositionUnavailableError,
)


def activate_legacy(kubernetes_client: Any, legacy_writer_type: Any) -> ActiveComposition:
    """Build explicit legacy writers for exploit and command-level mutation paths."""
    write_handler = KubernetesWriteHandler(kubernetes_client)
    writer = legacy_writer_type(
        write_handler,
        legacy_journal,
        namespace=kubernetes_client.namespace,
    )
    writers: dict[str, Any] = {}

    def writer_for_exploit(exploit_type: str) -> Any:
        if exploit_type not in writers:
            writers[exploit_type] = legacy_writer_type(
                write_handler,
                legacy_journal,
                namespace=kubernetes_client.namespace,
                legacy_exploit_type=exploit_type,
            )
        return writers[exploit_type]

    return ActiveComposition(
        mutation_writer=writer,
        legacy_writer_factory=writer_for_exploit,
    )


def activate_experiment(
    plan: CompositionPlan,
    kubernetes_client: Any,
    environment_session_type: Any,
    guarded_writer_type: Any,
) -> ActiveComposition:
    """Open guarded experiment composition through the available runtime facade."""
    open_session = getattr(environment_session_type, "open", None)
    writer_for_session = getattr(guarded_writer_type, "for_session", None)
    if not callable(open_session) or not callable(writer_for_session):
        raise CompositionUnavailableError("guarded experiment session composition is unavailable")
    session = open_session(
        profile=plan.profile,
        kubernetes_client=kubernetes_client,
        admission="experiment",
        approval_path=plan.approval_path,
    )
    writer = writer_for_session(session)
    run_id = getattr(session, "run_id", None)

    cached_authorizer: Callable[[], object] | None = None

    def server_dry_run_authorizer() -> object:
        nonlocal cached_authorizer
        if cached_authorizer is None:
            cached_authorizer = compose_server_dry_run_authorizer(plan, kubernetes_client)
        return cached_authorizer()

    return ActiveComposition(
        mutation_writer=writer,
        run_id=str(run_id) if isinstance(run_id, UUID | str) else None,
        session=session,
        server_dry_run_authorizer=server_dry_run_authorizer,
        guarded=True,
    )


def compose_server_dry_run_authorizer(
    plan: CompositionPlan,
    kubernetes_client: Any,
) -> Callable[[], object]:
    """Compose stateless server-side dry-run admission without opening a run."""
    runtime_composition = _runtime_composition("server-side dry-run runtime composition")
    factory = getattr(runtime_composition, "compose_server_dry_run_authorizer", None)
    if not callable(factory):
        raise CompositionUnavailableError(
            "runtime composition factory compose_server_dry_run_authorizer is unavailable"
        )
    approval_kwargs: dict[str, Any] = {}
    if plan.approval_path is not None:
        approval_kwargs["approval_path"] = plan.approval_path
    authorizer = factory(
        profile=plan.profile,
        kubernetes_client=kubernetes_client,
        **approval_kwargs,
    )
    return cast(Callable[[], object], authorizer)


def compose_recovery_runtime(plan: CompositionPlan, kubernetes_client: Any) -> Any:
    """Compose recovery admission and its runtime collaboration ports."""
    runtime_composition = _runtime_composition("recovery runtime composition")
    factory = getattr(runtime_composition, "compose_recovery_runtime", None)
    if not callable(factory):
        raise CompositionUnavailableError(
            "runtime composition factory compose_recovery_runtime is unavailable"
        )
    return factory(
        profile_path=plan.profile_path,
        profile=plan.profile,
        kubernetes_client=kubernetes_client,
    )


def execute_guarded_recovery(runtime: Any) -> Any:
    """Execute automatic recovery through the runtime-track composition object."""
    recover = getattr(runtime, "recover", None)
    if not callable(recover):
        raise CompositionUnavailableError("recovery runtime does not expose recover()")
    return recover()


def execute_manual_recovery_completion(runtime: Any, *, acknowledge: bool) -> Any:
    """Execute manual-recovery completion through the runtime composition object."""
    complete = getattr(runtime, "complete_manual_recovery", None)
    if not callable(complete):
        raise CompositionUnavailableError(
            "recovery runtime does not expose complete_manual_recovery()"
        )
    return complete(acknowledge=acknowledge)


def _runtime_composition(description: str) -> Any:
    try:
        from kimera.container.environment import runtime_composition
    except ImportError as exc:
        raise CompositionUnavailableError(f"{description} is unavailable") from exc
    return runtime_composition
