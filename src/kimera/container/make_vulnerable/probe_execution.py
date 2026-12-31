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

import re
from collections.abc import Callable
from typing import Protocol

from rich.console import Console

from ...domain.models import AttackPath, ExploitResult, PathResult, SecurityTest
from ..core.logger import SecurityLogger
from .probe_prelude import PROBE_PRELUDE
from .probe_runner import PATH_MARKER

# kimera_port_open's vocabulary. Anything else, including the no-tool state, is
# UNKNOWN rather than BLOCKED.
_PROBE_STATE_TO_RESULT = {
    "OPEN": PathResult.REACHABLE,
    "CLOSED": PathResult.BLOCKED,
}


class InteractiveExploit(Protocol):
    """Runtime surface the interactive demonstration flow requires."""

    def show_info(self) -> None:
        """Display exploit information."""
        ...

    def check_vulnerability(self) -> bool:
        """Return whether the target is already vulnerable."""
        ...

    def make_vulnerable(self) -> bool:
        """Apply the vulnerable configuration."""
        ...

    def demonstrate(self) -> ExploitResult:
        """Run the exploit demonstration."""
        ...


def marker_matches(marker: str, output: str) -> bool:
    r"""Check whether a marker appears as a whole token in probe output.

    Whole-token, or ``REACHABLE`` would fire on ``UNREACHABLE``; lookarounds
    rather than ``\b`` because a marker may start with a non-word character.
    """
    return re.search(rf"(?<![A-Za-z0-9_]){re.escape(marker)}(?![A-Za-z0-9_])", output) is not None


def extract_paths(
    output: str,
    *,
    source: str,
    logger: SecurityLogger,
) -> tuple[str, list[AttackPath]]:
    """Split probe output into what the operator sees and the paths it recorded.

    Malformed records are dropped with a warning — a half-parsed path would
    be acted on like a measured one.
    """
    visible: list[str] = []
    paths: list[AttackPath] = []

    for line in output.splitlines():
        if not line.startswith(PATH_MARKER):
            visible.append(line)
            continue
        fields = line[len(PATH_MARKER) :].split("|")
        if len(fields) != 4:
            logger.warning(f"Malformed path record, ignored: {line!r}")
            continue
        host, port, protocol, state = fields
        try:
            port_number = int(port)
        except ValueError:
            logger.warning(f"Path record has a non-numeric port, ignored: {line!r}")
            continue
        paths.append(
            AttackPath(
                source=source,
                host=host,
                port=port_number,
                protocol=protocol,
                result=_PROBE_STATE_TO_RESULT.get(state.strip(), PathResult.UNKNOWN),
            )
        )

    rendered = "\n".join(visible)
    return (rendered + "\n" if output.endswith("\n") and rendered else rendered), paths


def run_security_tests(
    pod_name: str,
    tests: list[SecurityTest],
    message: str,
    *,
    fallback_message: str,
    exec_in_pod: Callable[[str, str], str],
    extract_output: Callable[[str], tuple[str, list[AttackPath]]],
    match_marker: Callable[[str, str], bool],
    logger: SecurityLogger,
    display_console: Console,
) -> ExploitResult:
    """Run security tests in a pod and collect evidence.

    Markers match the visible text only, so a path record never satisfies one.
    """
    evidence: list[str] = []
    impact: list[str] = []
    attack_paths: list[AttackPath] = []

    for number, test in enumerate(tests, start=1):
        logger.exploit(f"Test {number}: {test.name}")
        try:
            output = exec_in_pod(pod_name, PROBE_PRELUDE + "\n" + test.script)
            visible, paths = extract_output(output)
            attack_paths.extend(paths)
            display_console.print(visible, highlight=False)

            for marker in test.evidence_markers:
                if match_marker(marker.marker, visible):
                    evidence.append(marker.evidence)
                    if marker.impact:
                        impact.append(marker.impact)
        except Exception as e:
            logger.error(f"{test.name} failed: {e}")

    return ExploitResult(
        success=bool(evidence),
        message=message or fallback_message,
        evidence=evidence,
        impact=impact,
        attack_paths=attack_paths,
    )


def run_interactive_flow(
    exploit: InteractiveExploit,
    make_vulnerable_if_needed: Callable[[], bool] | None,
    *,
    display_console: Console,
    display_result: Callable[[ExploitResult], None],
    sleep: Callable[[float], None],
) -> ExploitResult:
    """Run the demonstration, offering to introduce the vulnerability first.

    The decision is injected, not read from stdin: under ``--non-interactive``
    a raw ``input()`` here ended the run on EOF.
    """
    exploit.show_info()

    if not exploit.check_vulnerability():
        decide = make_vulnerable_if_needed or (lambda: False)
        if decide():
            exploit.make_vulnerable()
            display_console.print()
            sleep(2)

    result = exploit.demonstrate()
    display_result(result)
    return result


def display_results(result: ExploitResult, *, display_console: Console) -> None:
    """Display consolidated exploit findings."""
    if result.evidence:
        display_console.print("\n[bold]Evidence:[/bold]")
        for item in result.evidence:
            display_console.print(f"  [green]•[/green] {item}")

    if result.impact:
        display_console.print("\n[bold]Impact:[/bold]")
        for item in result.impact:
            display_console.print(f"  [red]•[/red] {item}")
