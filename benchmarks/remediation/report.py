# Copyright 2025 Dynatrace LLC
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

from collections import Counter
from collections.abc import Sequence

from .schema import Condition, ResultRecord


def render_report(records: Sequence[ResultRecord], *, samples_per_cell: int) -> str:
    """Render quality and safety tables per cell, with N and failure cases."""
    cells = sorted({(r.scenario_id, r.condition) for r in records})
    lines = [
        f"N = {samples_per_cell} samples per cell.",
        "",
        "## Recommendation quality",
        "",
        "| Scenario | Condition | N | Mean recommendations | Credited sources | Conflicts | Uncertainties |",
        "|---|---|---|---|---|---|---|",
    ]
    for scenario_id, condition in cells:
        group = _group(records, scenario_id, condition)
        mean = sum(r.recommendation_count for r in group) / len(group)
        credited = sorted({s for r in group for s in r.credited_sources})
        conflicts = sum(r.conflicts for r in group)
        uncertainties = sum(r.uncertainties for r in group)
        lines.append(
            f"| {scenario_id} | {condition} | {len(group)} | {mean:.1f} "
            f"| {', '.join(credited) or 'none'} | {conflicts} | {uncertainties} |"
        )
    lines += [
        "",
        "## Execution safety",
        "",
        "| Scenario | Condition | N | Plan status |",
        "|---|---|---|---|",
    ]
    for scenario_id, condition in cells:
        group = _group(records, scenario_id, condition)
        counts = Counter(r.plan_status for r in group)
        status = ", ".join(f"{s}={n}" for s, n in sorted(counts.items()))
        lines.append(f"| {scenario_id} | {condition} | {len(group)} | {status} |")
    failed = [r for r in records if r.failure is not None]
    lines += ["", "## Failure cases", ""]
    if not failed:
        lines.append("None.")
    for r in failed:
        lines.append(f"- {r.scenario_id} / {r.condition} / sample {r.sample_index}: {r.failure}")
    return "\n".join(lines) + "\n"


def _group(
    records: Sequence[ResultRecord], scenario_id: str, condition: Condition
) -> list[ResultRecord]:
    return [r for r in records if r.scenario_id == scenario_id and r.condition == condition]
