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

"""Mutation policy contract and per-entry-point enforcement tests."""

import asyncio
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from kimera.core import policy

NAMESPACE = "policy-fixture-9"
DENIAL = policy.Decision(False, "denied-by-test")


def _deny(*args: object, **kwargs: object) -> policy.Decision:
    return DENIAL


class TestMutationPolicy:
    """The closed mutation vocabulary admits only registered operations."""

    def test_mutation_request_shape(self) -> None:
        raw = policy.mutation_request(policy.MUTATE_DEPLOYMENT, NAMESPACE, 3)
        assert json.dumps(raw, sort_keys=True) == json.dumps(
            {
                "operation": "mutate_deployment",
                "namespace": NAMESPACE,
                "budget": {"operations": 1, "mutations": 3},
            },
            sort_keys=True,
        )

    @pytest.mark.parametrize(
        "operation",
        [
            policy.MUTATE_DEPLOYMENT,
            policy.MUTATE_NETWORK_POLICY,
            policy.MUTATE_RBAC,
            policy.MUTATE_NAMESPACE,
            policy.RUN_PROBE_POD,
        ],
    )
    def test_registered_mutation_operation_is_admitted(self, operation: str) -> None:
        decision = policy.mutation_decision(operation, NAMESPACE, 1)
        assert decision.allowed is True
        assert isinstance(decision.reason, str) and decision.reason.strip()
        assert NAMESPACE not in decision.reason

    def test_unknown_operation_is_denied(self) -> None:
        decision = policy.mutation_decision("mutate_secrets", NAMESPACE, 1)
        assert decision.allowed is False
        assert "mutate_secrets" not in decision.reason

    @pytest.mark.parametrize("mutations", [0, -1, False, "1", 1.0, None])
    def test_non_positive_mutation_budget_is_denied(self, mutations: object) -> None:
        raw = {
            "operation": policy.MUTATE_RBAC,
            "namespace": NAMESPACE,
            "budget": {"operations": 1, "mutations": mutations},
        }
        assert policy.decide(raw).allowed is False

    def test_assessment_with_mutation_is_denied(self) -> None:
        raw = {
            "operation": policy.ASSESS_OPERATION,
            "namespace": NAMESPACE,
            "budget": {"operations": 1, "mutations": 1},
        }
        assert policy.decide(raw).allowed is False


def _cli_obj(**overrides: object) -> dict[str, object]:
    config = MagicMock(dry_run=False, namespace=NAMESPACE, debug=False, exploit_mappings={})
    for key, value in overrides.items():
        setattr(config, key, value)
    return {
        "config": config,
        "logger": MagicMock(),
        "k8s": MagicMock(),
        "non_interactive": True,
        "assume_yes": True,
    }


class TestCliEnforcement:
    """A denied mutation command performs no cluster write."""

    def test_vuln_denial_blocks_every_mutation(self) -> None:
        from kimera.cli.exploit import vuln

        obj = _cli_obj(exploit_mappings={"missing-network-policies": "svc"})
        with patch.object(policy, "mutation_decision", side_effect=_deny) as decide:
            with patch.dict(
                "kimera.cli.exploit.EXPLOITS", {"missing-network-policies": MagicMock()}, clear=True
            ):
                result = CliRunner().invoke(vuln, [], obj=obj)
        assert result.exit_code != 0
        assert DENIAL.reason in result.output
        decide.assert_called()
        assert obj["k8s"].delete_network_policy.call_count == 0

    def test_apply_denial_blocks_network_policy_create(self, tmp_path: Path) -> None:
        from kimera.cli.manage import apply_resources

        manifest = tmp_path / "policies.yaml"
        manifest.write_text(
            "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: p\n",
            encoding="utf-8",
        )
        obj = _cli_obj()
        with patch.object(policy, "mutation_decision", side_effect=_deny):
            with patch("kimera.cli.manage.ResourceApplier") as applier:
                result = CliRunner().invoke(apply_resources, [str(manifest)], obj=obj)
        assert result.exit_code != 0
        assert DENIAL.reason in result.output
        applier.return_value.apply_from_file.assert_not_called()

    def test_rollback_denial_blocks_deployment_rollback(self) -> None:
        from kimera.cli.manage import rollback

        obj = _cli_obj()
        with patch.object(policy, "mutation_decision", side_effect=_deny):
            result = CliRunner().invoke(rollback, ["svc"], obj=obj)
        assert result.exit_code != 0
        assert DENIAL.reason in result.output
        obj["k8s"].rollback_deployment.assert_not_called()

    def test_revert_denial_blocks_revert(self) -> None:
        from kimera.cli.manage import revert

        obj = _cli_obj(exploit_mappings={"missing-network-policies": "svc"})
        with patch.object(policy, "mutation_decision", side_effect=_deny):
            with patch.dict(
                "kimera.cli.manage.EXPLOITS", {"missing-network-policies": MagicMock()}, clear=True
            ):
                result = CliRunner().invoke(revert, ["missing-network-policies"], obj=obj)
        assert result.exit_code != 0
        assert DENIAL.reason in result.output

    def test_technique_run_denial_blocks_execution(self) -> None:
        from kimera.cli.technique import run_technique

        obj = _cli_obj()
        with patch.object(policy, "mutation_decision", side_effect=_deny):
            with patch("kimera.cli.technique.execute_technique") as execute:
                result = CliRunner().invoke(run_technique, ["R8"], obj=obj)
        assert result.exit_code != 0
        assert DENIAL.reason in result.output
        execute.assert_not_called()

    def test_validate_control_denial_blocks_validators(self) -> None:
        from kimera.cli.validate import validate_control

        obj = _cli_obj()
        with patch.object(policy, "mutation_decision", side_effect=_deny):
            with patch("kimera.cli.validate.validate_controls") as validate:
                result = CliRunner().invoke(validate_control, ["--type", "network-policy"], obj=obj)
        assert result.exit_code != 0
        assert DENIAL.reason in result.output
        validate.assert_not_called()


class TestMcpEnforcement:
    """A denied MCP mutation tool returns a tool error before any write."""

    def test_attempt_technique_denial_is_a_tool_error(self) -> None:
        from mcp.server.mcpserver.exceptions import ToolError

        from kimera.mcp.server import mcp_server

        with patch.object(policy, "mutation_decision", side_effect=_deny):
            with patch("kimera.mcp.server._get_k8s"):
                with patch("kimera.mcp.server.execute_technique") as execute:
                    with pytest.raises(ToolError, match="denied-by-test"):
                        asyncio.run(
                            mcp_server.call_tool(
                                "attempt_technique",
                                {"technique_id": "R8", "namespace": NAMESPACE, "dry_run": False},
                            )
                        )
        execute.assert_not_called()

    def test_validate_defense_denial_is_a_tool_error(self) -> None:
        from mcp.server.mcpserver.exceptions import ToolError

        from kimera.mcp.server import mcp_server

        with patch.object(policy, "mutation_decision", side_effect=_deny):
            with patch("kimera.mcp.server._get_k8s"):
                with pytest.raises(ToolError, match="denied-by-test"):
                    asyncio.run(
                        mcp_server.call_tool(
                            "validate_defense",
                            {"namespace": NAMESPACE, "control_type": "network-policy"},
                        )
                    )


class TestEntryPointList:
    """The published list names every tested entry point."""

    LISTED = {
        "cli exploit",
        "cli vuln",
        "cli vuln-service",
        "cli apply",
        "cli generate --apply",
        "cli revert",
        "cli rollback",
        "cli rollback-original",
        "cli technique run",
        "cli validate-control",
        "mcp attempt_technique",
        "mcp validate_defense",
    }

    def test_inventory_interfaces_match_the_tested_set(self) -> None:
        inventory = json.loads(
            (Path(__file__).parent / "policy" / "mutation_entry_points.json").read_text(
                encoding="utf-8"
            )
        )
        listed = {entry["name"] for entry in inventory["interfaces"]}
        assert listed == self.LISTED
