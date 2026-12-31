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

"""Revert observes the cluster before rolling back and tolerates an unreadable cluster."""

from unittest.mock import MagicMock, patch

from kimera.cli.manage import _observer
from kimera.container.core.logger import SecurityLogger
from kimera.domain.journal import OperationRecord


def _record() -> OperationRecord:
    return MagicMock(
        spec=OperationRecord,
        action="apply",
        exploit_type="missing-network-policies",
        service="svc",
        namespace="observer-fixture-1",
    )


def test_observer_assumes_applied_when_cluster_unreadable() -> None:
    k8s = MagicMock()
    k8s.list_network_policies.side_effect = RuntimeError("api unavailable")
    logger = MagicMock(spec=SecurityLogger)

    assert _observer(k8s, logger)(_record()) is True
    logger.warning.assert_called_once()


def test_observer_reports_absent_when_no_toolkit_policy() -> None:
    k8s = MagicMock()
    k8s.list_network_policies.return_value = []

    assert _observer(k8s, MagicMock(spec=SecurityLogger))(_record()) is False


def test_dry_run_revert_skips_reconcile() -> None:
    from click.testing import CliRunner

    from kimera.cli.manage import revert

    config = MagicMock(dry_run=True, namespace="observer-fixture-1", exploit_mappings={})
    obj = {"config": config, "k8s": MagicMock(), "logger": MagicMock(spec=SecurityLogger)}
    with (
        patch("kimera.cli.manage.pending_operations", return_value=[_record()]),
        patch("kimera.cli.manage.reconcile") as reconcile,
    ):
        CliRunner().invoke(revert, [], obj=obj)
    reconcile.assert_not_called()
