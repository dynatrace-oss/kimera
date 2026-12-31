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

import click

from .environment import execute_manual_recovery_completion


@click.command("complete-manual-recovery")
@click.option(
    "--acknowledge-missing-object-accounting",
    is_flag=True,
    help="Acknowledge that automatic object accounting is unavailable for the repaired run.",
)
@click.pass_context
def complete_manual_recovery(
    ctx: click.Context,
    acknowledge_missing_object_accounting: bool,
) -> None:
    """Close a manually repaired guarded run after explicit acknowledgement."""
    recovery_runtime = ctx.obj.get("recovery_runtime")
    if recovery_runtime is None:
        raise click.ClickException(
            "manual recovery completion requires --environment-profile or KIMERA_ENVIRONMENT_PROFILE"
        )
    result = execute_manual_recovery_completion(
        recovery_runtime,
        acknowledge=acknowledge_missing_object_accounting,
    )
    emit_recovery_result(ctx, result)


def emit_recovery_result(ctx: click.Context, result: object) -> None:
    """Emit structured recovery state and return a failing status while it is open."""
    model_dump_json = getattr(result, "model_dump_json", None)
    click.echo(model_dump_json(indent=2) if callable(model_dump_json) else str(result))
    if not getattr(result, "closed", False):
        ctx.exit(1)
