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

from .environment_models import CompositionMode


def write_operation(
    invoked_command: str | None,
    args: tuple[str, ...],
) -> tuple[CompositionMode, bool]:
    """Classify the invoked command and whether legacy composition owns a writer."""
    if invoked_command in {
        "exploit",
        "exploit-all",
        "vuln",
        "vuln-service",
        "apply",
    }:
        return CompositionMode.EXPERIMENT, True
    if invoked_command in {"rollback", "rollback-original"}:
        return CompositionMode.EXPERIMENT, False
    if invoked_command == "generate":
        if "--apply" in args:
            return CompositionMode.EXPERIMENT, True
        return CompositionMode.NONE, False
    if invoked_command == "technique":
        if args[:1] == ("run",) and "--dry-run" not in args[1:]:
            return CompositionMode.EXPERIMENT, False
        return CompositionMode.NONE, False
    if invoked_command == "validate-control":
        control_type = _option_value(args, "--type") or "all"
        if control_type == "rbac":
            return CompositionMode.NONE, False
        if control_type == "admission":
            return CompositionMode.SERVER_DRY_RUN, False
        return CompositionMode.EXPERIMENT, False
    if invoked_command == "revert":
        return CompositionMode.RECOVERY, True
    if invoked_command == "complete-manual-recovery":
        return CompositionMode.MANUAL_RECOVERY, False
    return CompositionMode.NONE, False


def explicit_rollback_revision(invoked_command: str | None, args: tuple[str, ...]) -> bool:
    """Return whether the invocation requires revision-aware rollback semantics."""
    if invoked_command == "rollback-original":
        return True
    if invoked_command != "rollback":
        return False
    return any(
        arg in {"--revision", "-r"} or arg.startswith("--revision=") or arg.startswith("-r")
        for arg in args
    )


def _option_value(args: tuple[str, ...], option: str) -> str | None:
    prefix = f"{option}="
    for index, arg in enumerate(args):
        if arg == option and index + 1 < len(args):
            return args[index + 1]
        if arg.startswith(prefix):
            return arg[len(prefix) :]
    return None
