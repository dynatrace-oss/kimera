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

import asyncio
import json
from copy import deepcopy
from unittest.mock import Mock, patch

import pytest
from click.testing import CliRunner
from kubernetes.client import V1DeploymentList
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import CallToolResult

from kimera.cli import cli
from kimera.core.assessor import assess_namespace
from kimera.mcp.server import mcp_server

NAMESPACE = "policy-fixture-7"
MARKER = "private-canary"


def _request(**fields: object) -> dict[str, object]:
    return {
        "operation": "assess_namespace",
        "namespace": NAMESPACE,
        "budget": {"operations": 1, "mutations": 0},
        **fields,
    }


@pytest.mark.parametrize("namespace", [NAMESPACE, "a", "a" * 63])
def test_allowed_request(namespace: str) -> None:
    from kimera.core import policy

    raw = policy.assessment_request(namespace)
    expected = _request(namespace=namespace)
    assert json.dumps(raw, sort_keys=True) == json.dumps(expected, sort_keys=True)
    decision = policy.decide(raw)
    assert raw == expected
    assert decision.allowed is True
    assert isinstance(decision.reason, str) and decision.reason.strip()
    assert policy.decide(deepcopy(raw)).reason == decision.reason
    assert NAMESPACE not in decision.reason


@pytest.mark.parametrize(
    "raw",
    [
        None,
        [],
        MARKER,
        {},
        _request(operation=MARKER),
        _request(operation=[]),
        _request(**{MARKER: True}),
        *[{k: v for k, v in _request().items() if k != key} for key in _request()],
        _request(budget=None),
        _request(budget=[1, 0]),
        _request(budget={"operations": 1}),
        _request(budget={"mutations": 0}),
        _request(budget={"operations": 1, "mutations": 0, MARKER: True}),
        *[
            _request(budget={"operations": value, "mutations": 0})
            for value in (0, 2, -1, True, "1", 1.0, None)
        ],
        *[
            _request(budget={"operations": 1, "mutations": value})
            for value in (1, -1, False, "0", 0.0, None)
        ],
        *[
            _request(namespace=value)
            for value in (
                None,
                list[object](),
                "",
                "UPPER",
                "-front",
                "end-",
                "two.labels",
                f"{MARKER}\n",
                f"valid\n{MARKER}",
                "é",
                "a" * 64,
            )
        ],
    ],
)
def test_invalid_request_is_denied_without_mutation_or_reflection(raw: object) -> None:
    from kimera.core import policy

    original = deepcopy(raw)
    decision = policy.decide(raw)
    assert raw == original
    assert decision.allowed is False
    assert isinstance(decision.reason, str) and decision.reason.strip()
    assert MARKER not in decision.reason
    assert NAMESPACE not in decision.reason
    assert policy.decide(original).reason == decision.reason


@pytest.fixture
def cluster(monkeypatch: pytest.MonkeyPatch) -> Mock:
    boundary = Mock(spec_set=["namespace", "apps_v1", "list_network_policies"])
    boundary.apps_v1.list_namespaced_deployment.return_value = V1DeploymentList(items=[])
    boundary.list_network_policies.return_value = []

    def client(namespace: str, **kwargs: object) -> Mock:
        assert namespace == NAMESPACE
        boundary.namespace = namespace
        return boundary

    monkeypatch.setattr("kimera.cli.K8sClient", client)
    monkeypatch.setattr("kimera.mcp.server.K8sClient", client)
    return boundary


def _call_mcp(namespace: str = NAMESPACE) -> CallToolResult:
    result = asyncio.run(mcp_server.call_tool("assess_target", {"namespace": namespace}))
    assert isinstance(result, CallToolResult)
    return result


def _mcp_denial(namespace: str) -> str:
    try:
        response = _call_mcp(namespace)
    except ToolError as exc:
        return str(exc)
    assert response.is_error is True
    return response.model_dump_json()


@pytest.mark.parametrize("interface", ["cli", "mcp"])
def test_assessment_returns_existing_report(interface: str, cluster: Mock) -> None:
    if interface == "cli":
        result = CliRunner().invoke(cli, ["-n", NAMESPACE, "assess", "--json"])
        assert result.exit_code == 0, result.output
        report = json.loads(result.stdout)
    else:
        response = _call_mcp()
        assert not response.is_error
        report = response.structured_content

    assert isinstance(report, dict)
    cluster.apps_v1.list_namespaced_deployment.assert_called_once_with(NAMESPACE)
    assert set(report) == {"namespace", "workloads_scanned", "findings", "summary"}
    assert report["namespace"] == NAMESPACE
    assert report["workloads_scanned"] == 0
    assert [finding["check_id"] for finding in report["findings"]] == ["no_network_policies"]
    assert report["summary"] == "0 workloads scanned, 1 findings (1 high)"


@pytest.mark.parametrize("interface", ["cli", "mcp"])
def test_shared_veto_prevents_assessment(interface: str, cluster: Mock) -> None:
    from kimera.core import policy

    denial = policy.decide(_request(operation=MARKER))
    assert denial.allowed is False
    handler = "kimera.cli.assess" if interface == "cli" else "kimera.mcp.server"
    with (
        patch.object(policy, "decide", return_value=denial) as decide,
        patch(f"{handler}.assess_namespace", wraps=assess_namespace) as assess,
    ):
        if interface == "cli":
            result = CliRunner().invoke(cli, ["-n", NAMESPACE, "assess", "--json"])
            assert result.exit_code != 0
            message = result.output
        else:
            message = _mcp_denial(NAMESPACE)

    decide.assert_called_once_with(_request())
    assess.assert_not_called()
    cluster.apps_v1.list_namespaced_deployment.assert_not_called()
    cluster.list_network_policies.assert_not_called()
    assert denial.reason in message
    assert "workloads_scanned" not in message and "no findings" not in message.lower()


@pytest.mark.parametrize("interface", ["cli", "mcp"])
def test_invalid_namespace_at_interface(interface: str, cluster: Mock) -> None:
    from kimera.core import policy

    invalid = "invalid.namespace"
    denial = policy.decide(_request(namespace=invalid))
    assert denial.allowed is False
    if interface == "cli":
        with patch(
            "kimera.cli.K8sClient", side_effect=AssertionError("unexpected client construction")
        ) as client_factory:
            result = CliRunner().invoke(cli, ["-n", invalid, "assess", "--json"])
        client_factory.assert_not_called()
        assert result.exit_code != 0
        message = result.output
    else:
        with patch("kimera.mcp.server.K8sClient", return_value=cluster) as client_factory:
            message = _mcp_denial(invalid)
        client_factory.assert_not_called()

    assert denial.reason in message
    assert "workloads_scanned" not in message and "no findings" not in message.lower()
    cluster.apps_v1.list_namespaced_deployment.assert_not_called()
    cluster.list_network_policies.assert_not_called()
