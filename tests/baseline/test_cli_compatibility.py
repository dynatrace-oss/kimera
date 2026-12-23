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

import json
import subprocess
import uuid
from pathlib import Path
from unittest.mock import ANY, Mock, patch

import pytest
import yaml
from click.testing import CliRunner, Result
from kubernetes import client
from kubernetes.client.rest import ApiException

from kimera.cli import cli
from kimera.container.core import k8s_client
from kimera.container.core.exceptions import K8sError
from kimera.core.enrichment import EnrichmentContext

OUTPUT = Path("kimera-remediations.yaml")
JOURNAL = Path(".kimera-state.json")


def invoke(*args: str, exit_code: int = 0) -> Result:
    result = CliRunner().invoke(cli, ["--namespace", "payments", *args], catch_exceptions=False)
    assert result.exit_code == exit_code, result.output
    return result


class TestCliCompatibility:
    def test_assess_reports_findings_on_stdout_and_banner_on_stderr(self, apps: Mock) -> None:
        result = invoke("assess", "--json")
        report = json.loads(result.stdout)
        assert report["namespace"] == "payments"
        assert report["workloads_scanned"] == 1
        assert "Namespace: payments" in result.stderr
        findings = {(f["target"], f["check_id"], f["severity"]) for f in report["findings"]}
        assert ("ledger/worker", "missing_resource_limits", "high") in findings
        assert ("payments", "no_network_policies", "high") in findings
        assert report["summary"].startswith(f"1 workloads scanned, {len(findings)} findings")
        apps.list_namespaced_deployment.assert_called_once_with("payments")

    @pytest.mark.parametrize("with_limits", [False, True])
    def test_verify_reports_the_selected_namespaces_pod_and_policy_status(
        self, with_limits: bool, apps: Mock, core: Mock, network: Mock, pod: client.V1Pod
    ) -> None:
        if with_limits:
            assert pod.spec is not None
            pod.spec.containers[0].resources = client.V1ResourceRequirements(limits={"cpu": "1"})
        network.list_namespaced_network_policy.return_value = client.V1NetworkPolicyList(
            items=[client.V1NetworkPolicy(metadata=client.V1ObjectMeta(name="ledger-ingress"))]
        )
        result = invoke("verify")
        assert "Security Verification Results" in result.stdout
        assert "ledger" in result.stdout
        assert "1 NetworkPolicies in namespace payments" in result.stdout
        if with_limits:
            assert "Secure" in result.stdout
            assert "All security verifications passed!" in result.stdout
            assert "No resource limits" not in result.stdout
        else:
            assert "No resource limits" in result.stdout
            assert "Some security issues remain" in result.stdout
            assert "All security verifications passed!" not in result.stdout
        apps.list_namespaced_deployment.assert_called_once_with("payments")
        core.read_namespaced_pod.assert_called_once_with("ledger-0", "payments")
        network.list_namespaced_network_policy.assert_called_once_with("payments")

    def test_generate_writes_and_previews_validated_remediation_only(
        self, policy_yaml: str, network: Mock
    ) -> None:
        result = invoke("generate")
        assert yaml.safe_load(OUTPUT.read_text()) == yaml.safe_load(policy_yaml)
        assert "Remediation scope: namespace" in result.stdout
        assert f"Generated remediations written to {OUTPUT}" in result.stdout
        assert f"Preview:\n{policy_yaml}" in result.stdout
        assert f"kimera apply {OUTPUT}" in result.stdout
        network.create_namespaced_network_policy.assert_not_called()
        assert not JOURNAL.exists()

    @pytest.mark.parametrize("from_file", [False, True], ids=["generate-apply", "apply"])
    def test_dry_run_previews_policy_without_writing_to_api_or_journal(
        self, from_file: bool, network: Mock, policy_yaml: str
    ) -> None:
        if from_file:
            OUTPUT.write_text(policy_yaml)
            result = invoke("--dry-run", "apply", str(OUTPUT))
        else:
            result = invoke("--dry-run", "generate", "--apply")
        assert "DRY RUN: Would create NetworkPolicy ledger-ingress in payments" in result.stdout
        network.create_namespaced_network_policy.assert_not_called()
        assert not JOURNAL.exists()

    def test_non_interactive_generate_declines_application_by_default(self, network: Mock) -> None:
        result = invoke("--non-interactive", "generate", "--apply")
        assert "Cancelled" in result.stdout
        assert OUTPUT.is_file()
        network.create_namespaced_network_policy.assert_not_called()
        assert not JOURNAL.exists()

    def test_generate_denied_namespace_fails_before_completion_or_file_creation(
        self, apps: Mock, completion: Mock
    ) -> None:
        apps.list_namespaced_deployment.side_effect = ApiException(status=403, reason="Forbidden")
        result = invoke("generate", "--apply", exit_code=1)
        assert (
            "Generation failed: Cannot read deployments in the namespace (HTTP 403)"
            in result.stderr
        )
        completion.assert_not_called()
        assert not OUTPUT.exists()
        assert not JOURNAL.exists()

    @pytest.mark.parametrize("strategy", [None, "targeted", "llm-query", "davis"])
    def test_generate_passes_selected_dynatrace_strategy_and_uses_its_context(
        self, strategy: str | None, completion: Mock
    ) -> None:
        options = ["--enrich-strategy", strategy] if strategy else []
        with patch(
            "kimera.container.integrations.dynatrace.enrichment.DynatraceEnrichmentProvider",
            autospec=True,
        ) as provider:
            provider.return_value.fetch.return_value = EnrichmentContext(
                compliance_context="offline posture finding", source="dynatrace"
            )
            result = invoke("generate", "--enrich", "dynatrace", "--model", "offline", *options)
        provider.assert_called_once_with(strategy_name=strategy or "targeted", model="offline")
        provider.return_value.fetch.assert_called_once_with(
            logger=ANY,
            namespace="payments",
            cluster_name="",
            exploit_type="missing-network-policies",
        )
        assert "offline posture finding" in completion.call_args.kwargs["user"]
        assert f"Generated remediations written to {OUTPUT}" in result.stdout

    def test_revert_preview_preserves_journal_and_non_managed_policies(
        self, applied_journal: Path, network: Mock
    ) -> None:
        before = applied_journal.read_bytes()
        result = invoke("--dry-run", "revert")
        assert "Reverting 2 recorded operation(s)" in result.stdout
        assert result.stdout.count("DRY RUN: Would delete NetworkPolicy ledger-ingress") == 1
        assert "operator-ingress" not in result.stdout
        network.delete_namespaced_network_policy.assert_not_called()
        assert applied_journal.read_bytes() == before


class TestObservedUnsafeEffectsForRemoval:
    def test_assess_denied_namespace_misreports_a_clean_empty_scan(self, apps: Mock) -> None:
        apps.list_namespaced_deployment.side_effect = ApiException(status=403, reason="Forbidden")
        report = json.loads(invoke("assess", "--json").stdout)
        assert report == {
            "namespace": "payments",
            "workloads_scanned": 0,
            "findings": [],
            "summary": "0 workloads scanned, 0 findings (none)",
        }
        rendered = invoke("assess").stdout
        assert "No findings in namespace 'payments'" in rendered
        assert "Scanned 0 workloads" in rendered

    @pytest.mark.parametrize("from_file", [False, True], ids=["generate-apply", "apply"])
    def test_apply_sends_a_labeled_policy_and_records_its_origin(
        self, from_file: bool, network: Mock, policy_yaml: str
    ) -> None:
        if from_file:
            OUTPUT.write_text(policy_yaml)
            result = invoke("apply", str(OUTPUT))
        else:
            result = invoke("generate", "--apply", "--yes")
        body = yaml.safe_load(policy_yaml)
        body["metadata"].update(
            namespace="payments", labels={"app.kubernetes.io/managed-by": "kimera"}
        )
        network.create_namespaced_network_policy.assert_called_once_with(
            namespace="payments", body=body
        )
        assert f"Applied 1/1 resources from {OUTPUT}" in result.stdout
        document = json.loads(JOURNAL.read_text())
        assert document["version"] == 3
        [run] = document["runs"]
        assert run["namespace"] == "payments"
        assert run["manual_recovery"] is False
        [operation] = document["operations"]
        assert operation["run_id"] == run["run_id"]
        assert uuid.UUID(operation["operation_id"])
        assert operation["action"] == "apply"
        assert operation["exploit_type"] == (
            "applied-resources" if from_file else "missing-network-policies"
        )
        # f01bc5c: an applied file can hold several objects, so the aggregate operation
        # records only the namespace; object identity is never fabricated.
        assert operation["target"] == {
            "api_version": None,
            "kind": None,
            "name": None,
            "namespace": "payments",
            "scope": None,
            "uid": None,
            "resource_version": None,
        }
        assert operation["operation_class"] == "experiment"
        assert operation["state"] == "applied"
        assert operation["result"] == "applied"
        assert operation["intent_at"] is not None
        assert operation["applied_at"] is not None
        assert operation["failed_at"] is None
        assert operation["verified_at"] is None

    def test_revert_deletes_only_managed_policy_and_preserves_other_namespace_journal(
        self, applied_journal: Path, network: Mock
    ) -> None:
        assert "billing" in {
            op["target"]["namespace"]
            for op in json.loads(applied_journal.read_text())["operations"]
        }
        result = invoke("revert")
        # f01bc5c: the unguarded track carries no object identity, so the delete helper
        # passes precondition options that evaluate to None.
        network.delete_namespaced_network_policy.assert_called_once_with(
            name="ledger-ingress", namespace="payments", body=None
        )
        assert "Removed 1 toolkit-managed resources" in result.stdout
        assert "All operations reverted" in result.stdout
        # f01bc5c: revert no longer discards the journal; operations transition to
        # cleanup_verified individually and other namespaces stay pending.
        document = json.loads(applied_journal.read_text())
        assert document["version"] == 3
        payments_ops = [
            op for op in document["operations"] if op["target"]["namespace"] == "payments"
        ]
        assert len(payments_ops) == 2
        for operation in payments_ops:
            assert operation["state"] == "cleanup_verified"
            assert operation["verified_at"] is not None
        [billing_op] = [
            op for op in document["operations"] if op["target"]["namespace"] == "billing"
        ]
        assert billing_op["state"] == "applied"
        assert billing_op["verified_at"] is None

    @pytest.mark.parametrize("preview", [False, True], ids=["rollback", "rollback-dry-run"])
    def test_rollback_requests_a_process_only_outside_preview(self, preview: bool) -> None:
        with patch.object(subprocess, "run", autospec=True) as process:
            process.return_value = subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr=""
            )
            result = invoke(
                *(["--dry-run"] if preview else []), "rollback", "ledger", "--revision", "3"
            )
        if preview:
            # 2eb682c: dry-run returns before the kubectl spawn instead of rolling back.
            process.assert_not_called()
            assert "DRY RUN: Would rollback ledger" in result.stdout
            assert "Rolled back ledger" not in result.stdout
            return
        process.assert_called_once_with(
            [
                "kubectl",
                "rollout",
                "undo",
                "deployment/ledger",
                "-n",
                "payments",
                "--to-revision",
                "3",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert "Rolled back ledger to revision 3." in result.stdout

    def test_empty_exec_request_reaches_a_rejected_transport(self, core: Mock) -> None:
        k8s = k8s_client.K8sClient(namespace="payments")
        with (
            patch.object(k8s_client, "stream", side_effect=ApiException(status=403)) as transport,
            pytest.raises(K8sError, match="Failed to exec in pod"),
        ):
            k8s.exec_in_pod("ledger-0", "")
        transport.assert_called_once()
        args, kwargs = transport.call_args
        assert args == (core.connect_get_namespaced_pod_exec,)
        assert (kwargs["name"], kwargs["namespace"]) == ("ledger-0", "payments")
        assert kwargs["command"] == ["/bin/sh", "-c", ""]
