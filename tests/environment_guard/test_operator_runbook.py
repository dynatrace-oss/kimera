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

RUNBOOK_PATH = (
    Path(__file__).resolve().parents[2] / "docs" / "security" / "environment-guard-runbook.md"
)


def concept_present(
    text: str, phrase_groups: tuple[tuple[str, ...], ...], window: int = 600
) -> bool:
    for start in range(len(text)):
        excerpt = text[start : start + window]
        if all(any(phrase in excerpt for phrase in group) for group in phrase_groups):
            return True
    return False


def test_runbook_covers_recovery_boundary() -> None:
    text = " ".join(RUNBOOK_PATH.read_text(encoding="utf-8").lower().split())

    assert concept_present(
        text,
        (
            ("automatic", "guarded"),
            ("recovery", "recover"),
            ("lock", "run"),
        ),
    )
    assert concept_present(
        text,
        (
            ("manual", "operator"),
            ("missing", "inconsistent", "unavailable", "unrecoverable"),
            ("local state", "journal", "baseline"),
        ),
    )
    assert concept_present(
        text,
        (
            ("lock",),
            ("not proof", "no proof", "not evidence", "does not prove", "never proof"),
            ("application state", "desired state", "restored", "restoration"),
        ),
    )
