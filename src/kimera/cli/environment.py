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

from pathlib import Path
from typing import Any

import click

from kimera.application.config.environment_profile import (
    load_environment_profile,
    parse_environment_profile_schema,
)
from kimera.container.environment.credentials import select_credentials

from .environment_classification import explicit_rollback_revision, write_operation
from .environment_models import (
    RECOVERY_MODES,
    ActiveComposition,
    CompositionError,
    CompositionMode,
    CompositionPlan,
    CompositionUnavailableError,
)
from .environment_runtime import (
    activate_experiment,
    activate_legacy,
    compose_recovery_runtime,
    compose_server_dry_run_authorizer,
    execute_guarded_recovery,
    execute_manual_recovery_completion,
)

__all__ = [
    "ActiveComposition",
    "CompositionError",
    "CompositionMode",
    "CompositionPlan",
    "CompositionUnavailableError",
    "KimeraGroup",
    "activate_composition",
    "execute_guarded_recovery",
    "execute_manual_recovery_completion",
    "exploit_kwargs",
    "plan_composition",
]


class KimeraGroup(click.Group):
    """Capture subcommand arguments before Click consumes them."""

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        """Parse group arguments and retain the raw subcommand tail."""
        rest = super().parse_args(ctx, args)
        ctx.meta["kimera.subcommand_args"] = tuple(rest)
        return rest


def plan_composition(
    *,
    invoked_command: str | None,
    subcommand_args: tuple[str, ...],
    environment_profile: Path | None,
    approval_path: Path | None,
    target_namespace: str,
    client_side_dry_run: bool,
) -> CompositionPlan:
    """Resolve profile credentials and admission mode before constructing a client."""
    operation, uses_legacy_writer = write_operation(invoked_command, subcommand_args)
    if operation is CompositionMode.NONE or client_side_dry_run:
        return CompositionPlan(CompositionMode.NONE, None, None, {}, approval_path)

    if environment_profile is None:
        mode = CompositionMode.LEGACY if uses_legacy_writer else CompositionMode.NONE
        return CompositionPlan(mode, None, None, {}, approval_path)

    if explicit_rollback_revision(invoked_command, subcommand_args):
        raise CompositionError(
            "guarded rollback to an explicit revision requires a revision-aware typed writer"
        )

    if operation in RECOVERY_MODES:
        profile = parse_environment_profile_schema(environment_profile)
    else:
        profile = load_environment_profile(environment_profile, admission="experiment")
    if profile.namespace.name != target_namespace:
        raise CompositionError(
            "environment profile namespace does not match the selected target namespace"
        )
    client_kwargs = dict(select_credentials(profile).client_kwargs())
    return CompositionPlan(operation, environment_profile, profile, client_kwargs, approval_path)


def activate_composition(
    plan: CompositionPlan,
    *,
    kubernetes_client: Any,
    environment_session_type: Any,
    guarded_writer_type: Any,
    legacy_writer_type: Any,
) -> ActiveComposition:
    """Build the writer or recovery runtime selected by the offline plan."""
    if plan.mode is CompositionMode.NONE:
        return ActiveComposition()
    if plan.mode is CompositionMode.LEGACY:
        return activate_legacy(kubernetes_client, legacy_writer_type)
    if plan.mode is CompositionMode.EXPERIMENT:
        return activate_experiment(
            plan,
            kubernetes_client,
            environment_session_type,
            guarded_writer_type,
        )
    if plan.mode is CompositionMode.SERVER_DRY_RUN:
        authorizer = compose_server_dry_run_authorizer(plan, kubernetes_client)
        return ActiveComposition(server_dry_run_authorizer=authorizer, guarded=True)
    if plan.mode in RECOVERY_MODES:
        runtime = compose_recovery_runtime(plan, kubernetes_client)
        return ActiveComposition(recovery_runtime=runtime, guarded=True)
    return ActiveComposition()


def exploit_kwargs(ctx: click.Context, exploit_type: str) -> dict[str, Any]:
    """Return optional mutation-writer constructor arguments for one exploit."""
    factory = ctx.obj.get("legacy_writer_factory")
    writer = factory(exploit_type) if callable(factory) else ctx.obj.get("mutation_writer")
    return {
        "mutation_writer": writer,
        "run_id": ctx.obj.get("run_id"),
    }
