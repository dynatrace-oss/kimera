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

from typing import Any

from tests.environment_guard.support import load_contract_module


def measurement_outcomes(application_status: int = 200) -> dict[str, dict[str, Any]]:
    return {
        "application-health": {
            "protocol": "http",
            "outcome": "status_2xx",
            "status_code": application_status,
        },
        "cloud-metadata-control": {"protocol": "tcp", "outcome": "closed"},
        "kubernetes-api-control": {"protocol": "tcp", "outcome": "open"},
        "cross-namespace-control": {"protocol": "tcp", "outcome": "closed"},
    }


def post_cleanup_measurement_outcomes() -> dict[str, dict[str, Any]]:
    return measurement_outcomes(application_status=204)


def test_stable_measurement_outcomes_compare_semantically() -> None:
    module = load_contract_module("kimera.container.environment.measurements")
    baseline = measurement_outcomes(application_status=200)
    post_cleanup = measurement_outcomes(application_status=204)
    post_cleanup["application-health"]["reason"] = "example-different-reason-string"

    comparison = module.compare_measurement_sets(baseline, post_cleanup)

    assert comparison.matches is True
    assert list(comparison.differences) == []


def test_unreachable_negative_control_is_a_valid_outcome() -> None:
    module = load_contract_module("kimera.container.environment.measurements")
    outcomes = measurement_outcomes()
    outcomes["cloud-metadata-control"] = {"protocol": "tcp", "outcome": "closed"}
    outcomes["cross-namespace-control"] = {"protocol": "http", "outcome": "unreachable"}

    decision = module.evaluate_baseline_outcomes(outcomes)

    assert decision.allows_experiment is True
    assert decision.requires_probe_cleanup is False
    assert list(decision.unknown_measurements) == []


def test_unknown_baseline_measurement_prevents_experiment_mutation() -> None:
    module = load_contract_module("kimera.container.environment.measurements")
    outcomes = measurement_outcomes()
    outcomes["cloud-metadata-control"] = {"protocol": "tcp", "outcome": "unknown"}

    decision = module.evaluate_baseline_outcomes(outcomes)

    assert decision.allows_experiment is False
    assert decision.requires_probe_cleanup is True
    assert "cloud-metadata-control" in set(decision.unknown_measurements)


def test_unknown_post_cleanup_measurement_blocks_completion() -> None:
    module = load_contract_module("kimera.container.environment.measurements")
    outcomes = measurement_outcomes()
    outcomes["kubernetes-api-control"] = {"protocol": "tcp", "outcome": "unknown"}

    decision = module.evaluate_post_cleanup_outcomes(outcomes)

    assert decision.complete is False
    assert "kubernetes-api-control" in set(decision.unknown_measurements)
