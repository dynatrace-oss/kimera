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

"""Remediation tool logic: fix guidance for assessment findings."""

from typing import Any


def get_remediation(check_id: str) -> dict[str, Any]:
    """Return remediation guidance for one check, or a structured error."""
    from ...core.assessor import _load_checks

    checks = _load_checks()
    for check in checks:
        if check.get("id") == check_id:
            return {
                "check_id": check_id,
                "title": check.get("title", ""),
                "severity": check.get("severity", ""),
                "remediation": check.get("remediation", ""),
                "mitre_id": check.get("mitre_id", ""),
                "mitre_name": check.get("mitre_name", ""),
                "cis_controls": check.get("cis_controls", []),
                "summary": f"Remediation for {check_id}: {check.get('remediation', 'N/A')}",
            }

    return {
        "check_id": check_id,
        "error": f"Unknown check_id: {check_id}",
        "summary": f"No remediation found for check_id '{check_id}'",
    }
