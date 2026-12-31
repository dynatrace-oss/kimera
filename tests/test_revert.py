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

"""Tests for the revert mechanism and rollback verification."""

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, Mock, patch

from kimera.container.core.journal import (
    pending_operations,
    record_applied,
    record_intent,
)
from kimera.container.core.k8s_client import K8sClient
from kimera.container.core.logger import SecurityLogger
from kimera.container.make_vulnerable.deployment_patch import DeploymentPatchExploit
from kimera.container.make_vulnerable.missing_network_policies import (
    TOOLKIT_LABEL,
    TOOLKIT_LABEL_VALUE,
    MissingNetworkPoliciesExploit,
)
from kimera.domain.journal import OperationState


def _create_mock_k8s_client() -> tuple[K8sClient, MagicMock]:
    """Create a mock K8sClient."""
    with (
        patch("kimera.container.core.k8s_client.config") as mock_config,
        patch("kimera.container.core.k8s_client.client") as mock_k8s_client,
    ):
        config_exception = type("ConfigException", (Exception,), {})
        mock_config.ConfigException = config_exception
        mock_config.load_incluster_config.side_effect = config_exception("Not in cluster")
        mock_config.load_kube_config.return_value = None

        mock_k8s_client.CoreV1Api.return_value = MagicMock()
        mock_k8s_client.AppsV1Api.return_value = MagicMock()
        mock_k8s_client.NetworkingV1Api.return_value = MagicMock()

        mock_logger = MagicMock(spec=SecurityLogger)
        k8s = K8sClient(namespace="test-ns", logger=mock_logger)

    return k8s, mock_logger


def _patch_journal(tmp_path: Path) -> Any:
    """Redirect journal state file to tmp_path."""
    return patch(
        "kimera.container.core.journal._state_path",
        return_value=tmp_path / ".kimera-state.json",
    )


def _record_applied(
    tmp_path: Path,
    exploit_type: str,
    service: str,
    namespace: str,
    target_uid: str | None = None,
) -> None:
    with _patch_journal(tmp_path):
        operation_id = record_intent(
            "make_vulnerable", exploit_type, service, namespace, target_uid=target_uid
        )
        record_applied(operation_id, "patched")


def _deployment(uid: str) -> Mock:
    deployment = Mock()
    deployment.metadata = Mock()
    deployment.metadata.uid = uid
    return deployment


class TestDeploymentRevert:
    """Test revert on deployment-based exploits."""

    def test_revert_calls_rollback(self, tmp_path: Path) -> None:
        k8s, logger = _create_mock_k8s_client()
        k8s.rollback_deployment = MagicMock(return_value=True)  # type: ignore[method-assign]

        exploit = DeploymentPatchExploit(
            k8s, "test-svc", logger, config_key="privileged-containers"
        )
        exploit.check_vulnerability = MagicMock(return_value=False)  # type: ignore[method-assign]

        with _patch_journal(tmp_path):
            result = exploit.revert()

        assert result is True
        k8s.rollback_deployment.assert_called_once_with("test-svc")

    def test_revert_verifies_vulnerability_removed(self, tmp_path: Path) -> None:
        k8s, logger = _create_mock_k8s_client()
        k8s.rollback_deployment = MagicMock(return_value=True)  # type: ignore[method-assign]

        exploit = DeploymentPatchExploit(
            k8s, "test-svc", logger, config_key="privileged-containers"
        )
        exploit.check_vulnerability = MagicMock(return_value=False)  # type: ignore[method-assign]

        with _patch_journal(tmp_path):
            exploit.revert()

        exploit.check_vulnerability.assert_called_once()

    def test_revert_dry_run(self, tmp_path: Path) -> None:
        k8s, logger = _create_mock_k8s_client()
        k8s.rollback_deployment = MagicMock()  # type: ignore[method-assign]

        exploit = DeploymentPatchExploit(
            k8s, "test-svc", logger, config_key="privileged-containers"
        )

        with _patch_journal(tmp_path):
            result = exploit.revert(dry_run=True)

        assert result is True
        k8s.rollback_deployment.assert_not_called()

    def test_revert_transitions_journal_entry(self, tmp_path: Path) -> None:
        k8s, logger = _create_mock_k8s_client()
        k8s.rollback_deployment = MagicMock(return_value=True)  # type: ignore[method-assign]

        exploit = DeploymentPatchExploit(
            k8s, "test-svc", logger, config_key="privileged-containers"
        )
        exploit.check_vulnerability = MagicMock(return_value=False)  # type: ignore[method-assign]

        with _patch_journal(tmp_path):
            _record_applied(tmp_path, "privileged-containers", "test-svc", "test-ns")
            exploit.revert()
            ops = pending_operations("test-ns")

        assert ops == []

    def test_revert_refuses_when_target_recreated(self, tmp_path: Path) -> None:
        k8s, logger = _create_mock_k8s_client()
        k8s.rollback_deployment = MagicMock(return_value=True)  # type: ignore[method-assign]
        k8s.get_deployment = MagicMock(return_value=_deployment("uid-2"))  # type: ignore[method-assign]

        exploit = DeploymentPatchExploit(
            k8s, "test-svc", logger, config_key="privileged-containers"
        )
        exploit.check_vulnerability = MagicMock(return_value=False)  # type: ignore[method-assign]

        with _patch_journal(tmp_path):
            _record_applied(tmp_path, "privileged-containers", "test-svc", "test-ns", "uid-1")
            result = exploit.revert()

        assert result is False
        k8s.rollback_deployment.assert_not_called()


class TestNetworkPolicyRevert:
    """Test revert on network policy exploit."""

    def _toolkit_policy(self, name: str, uid: str) -> Mock:
        policy = Mock()
        policy.metadata.name = name
        policy.metadata.uid = uid
        policy.metadata.resource_version = "1"
        policy.metadata.labels = {TOOLKIT_LABEL: TOOLKIT_LABEL_VALUE}
        return policy

    def test_revert_removes_toolkit_policies(self, tmp_path: Path) -> None:
        k8s, logger = _create_mock_k8s_client()

        policy = self._toolkit_policy("default-deny-all", "uid-1")
        k8s.list_network_policies = MagicMock(return_value=[policy])  # type: ignore[method-assign]
        k8s.delete_network_policy = MagicMock(return_value=True)  # type: ignore[method-assign]

        exploit = MissingNetworkPoliciesExploit(k8s, "test-svc", logger)

        with _patch_journal(tmp_path):
            result = exploit.revert()

        assert result is True
        k8s.delete_network_policy.assert_called_once()

    def test_make_vulnerable_records_per_policy(self, tmp_path: Path) -> None:
        k8s, logger = _create_mock_k8s_client()

        policy = self._toolkit_policy("default-deny-all", "uid-1")
        k8s.list_network_policies = MagicMock(return_value=[policy])  # type: ignore[method-assign]
        k8s.delete_network_policy = MagicMock(return_value=True)  # type: ignore[method-assign]

        exploit = MissingNetworkPoliciesExploit(k8s, "test-svc", logger)

        with _patch_journal(tmp_path):
            exploit.make_vulnerable()
            ops = pending_operations("test-ns")

        assert len(ops) == 1
        assert ops[0].state is OperationState.APPLIED
        assert ops[0].target_uid == "uid-1"


class TestJournalIntegration:
    """Test that make_vulnerable and make_secure record operations."""

    def test_make_vulnerable_records_operation(self, tmp_path: Path) -> None:
        k8s, logger = _create_mock_k8s_client()
        k8s.patch_deployment = MagicMock(return_value=True)  # type: ignore[method-assign]

        exploit = DeploymentPatchExploit(
            k8s, "test-svc", logger, config_key="privileged-containers"
        )

        with _patch_journal(tmp_path):
            exploit.make_vulnerable()
            ops = pending_operations("test-ns")

        assert len(ops) == 1
        assert ops[0].action == "make_vulnerable"
        assert ops[0].exploit_type == "privileged-containers"
        assert ops[0].state is OperationState.APPLIED

    def test_make_secure_prints_guidance(self, tmp_path: Path) -> None:
        k8s, logger = _create_mock_k8s_client()

        exploit = DeploymentPatchExploit(
            k8s, "test-svc", logger, config_key="privileged-containers"
        )

        with _patch_journal(tmp_path):
            result = exploit.make_secure()
            ops = pending_operations("test-ns")

        assert result is True
        assert ops == []

    def test_dry_run_does_not_record(self, tmp_path: Path) -> None:
        k8s, logger = _create_mock_k8s_client()
        k8s.patch_deployment = MagicMock(return_value=True)  # type: ignore[method-assign]

        exploit = DeploymentPatchExploit(
            k8s, "test-svc", logger, config_key="privileged-containers"
        )

        with _patch_journal(tmp_path):
            exploit.make_vulnerable(dry_run=True)
            ops = pending_operations("test-ns")

        assert ops == []
