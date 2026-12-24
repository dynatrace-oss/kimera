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

"""Execution drivers for both sides of the dual run.

The legacy driver reproduces the TICKET baseline environment exactly — the
same mocked cluster shape, the same mocked LLM completion, the same journal
seeding — and invokes the real ``kimera`` CLI through click's test runner,
capturing everything observable into an :class:`Observation`. Go drivers
implement the same scenario through the operator path; while the production
registry is intentionally empty, no Go driver is registered and every slice
reports ``unmigrated``.
"""

import json
import logging
import os
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any, Protocol
from unittest.mock import Mock, patch

from click.testing import CliRunner
from kubernetes import client
from kubernetes.client.rest import ApiException

from dualrun.observation import ApiCallRecord, InvocationObservation, Observation
from dualrun.scenarios import DriverKind, Scenario
from kimera.cli import cli
from kimera.container.core import k8s_client
from kimera.container.core.journal import begin_run, record_applied, record_intent
from kimera.container.remediations import generator
from kimera.core.enrichment import EnrichmentContext

POLICY_YAML = (
    "apiVersion: networking.k8s.io/v1\n"
    "kind: NetworkPolicy\n"
    "metadata:\n  name: ledger-ingress\n"
    "spec:\n  podSelector:\n    matchLabels:\n      app: ledger\n  policyTypes: [Ingress]"
)
JOURNAL_FILE = ".kimera-state.json"


def _json_safe(value: Any) -> Any:
    """Coerce mock-call payloads into JSON-safe values, deterministically."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, Mock):
        return {"__mock__": type(value).__name__}
    return {"__repr__": repr(type(value))}


@contextmanager
def _scrubbed_environment() -> Iterator[None]:
    """Drop KIMERA_/DT_ variables and pin the terminal width, like the baseline."""
    saved = {key: os.environ[key] for key in os.environ if key.startswith(("KIMERA_", "DT_"))}
    for key in saved:
        del os.environ[key]
    os.environ["COLUMNS"] = "160"
    try:
        yield
    finally:
        del os.environ["COLUMNS"]
        os.environ.update(saved)


@contextmanager
def _chdir(workdir: Path) -> Iterator[None]:
    previous = os.getcwd()
    os.chdir(workdir)
    try:
        yield
    finally:
        os.chdir(previous)


@contextmanager
def _pinned_logging() -> Iterator[None]:
    """Detain root logger handlers for the capture duration.

    Unhandled records fall through to logging.lastResort, which writes to the
    current sys.stderr — inside the CLI capture, as a real CLI user sees it.
    Test-runner handlers (pytest's log capture) would otherwise swallow those
    records and make the capture depend on the runner context.
    """
    root = logging.getLogger()
    saved = root.handlers[:]
    root.handlers.clear()
    try:
        yield
    finally:
        root.handlers[:] = saved


class ClusterHarness:
    """The mocked-cluster environment of the TICKET baseline, reusable outside pytest.

    The construction mirrors tests/baseline/conftest.py exactly; the binding
    that keeps it honest is the scenario coverage test plus the parity
    assertions in the end-to-end harness test.
    """

    def __init__(self, scenario: Scenario) -> None:
        """Build the mock cluster shape for one scenario's environment variant."""
        env = scenario.environment
        spec = client.V1PodSpec(containers=[client.V1Container(name="worker")])
        if env.pod_limits:
            spec.containers[0].resources = client.V1ResourceRequirements(limits={"cpu": "1"})
        self.pod = client.V1Pod(
            metadata=client.V1ObjectMeta(name="ledger-0", namespace="payments"),
            spec=spec,
            status=client.V1PodStatus(phase="Running"),
        )
        deployment = client.V1Deployment(
            metadata=client.V1ObjectMeta(name="ledger", namespace="payments"),
            spec=client.V1DeploymentSpec(
                selector=client.V1LabelSelector(match_labels={"app": "ledger"}),
                template=client.V1PodTemplateSpec(spec=spec),
            ),
        )
        self.apps = Mock(spec_set=client.AppsV1Api)
        self.apps.list_namespaced_deployment.return_value = client.V1DeploymentList(
            items=[deployment]
        )
        self.apps.list_namespaced_stateful_set.return_value = client.V1StatefulSetList(items=[])
        if env.deny_deployments:
            self.apps.list_namespaced_deployment.side_effect = ApiException(
                status=403, reason="Forbidden"
            )

        self.core = Mock(spec_set=client.CoreV1Api)
        self.core.list_namespaced_pod.return_value = client.V1PodList(items=[self.pod])
        self.core.read_namespaced_pod.return_value = self.pod
        self.core.list_namespaced_service.return_value = client.V1ServiceList(items=[])

        self.network = Mock(spec_set=client.NetworkingV1Api)
        self.network.list_namespaced_network_policy.return_value = client.V1NetworkPolicyList(
            items=[
                client.V1NetworkPolicy(metadata=client.V1ObjectMeta(name=name, labels=labels))
                for name, labels in self._policies(scenario)
            ]
        )

    @staticmethod
    def _policies(scenario: Scenario) -> list[tuple[str, dict[str, str] | None]]:
        env = scenario.environment
        if env.applied_journal:
            # The applied-journal variant mirrors the baseline fixture exactly: one
            # toolkit-managed policy and one foreign policy in the namespace.
            return [
                ("ledger-ingress", {"app.kubernetes.io/managed-by": "kimera"}),
                ("operator-ingress", {"app.kubernetes.io/managed-by": "operator"}),
            ]
        return [(name, None) for name in env.network_policy_names]

    def sdk_mock(self) -> Mock:
        """The patched ``kubernetes.client`` module surface."""
        sdk = Mock(spec_set=client)
        sdk.AppsV1Api.return_value = self.apps
        sdk.CoreV1Api.return_value = self.core
        sdk.NetworkingV1Api.return_value = self.network
        sdk.BatchV1Api.return_value.list_namespaced_cron_job.return_value = client.V1CronJobList(
            items=[]
        )
        return sdk

    def recorded_calls(self) -> list[ApiCallRecord]:
        """Normalized Kubernetes API interactions recorded on the mocks."""
        records: list[ApiCallRecord] = []
        for api, mock in (
            ("apps", self.apps),
            ("core", self.core),
            ("networking", self.network),
        ):
            for entry in mock.mock_calls:
                records.append(
                    ApiCallRecord(
                        api=api,
                        method=entry[0],
                        args=[_json_safe(arg) for arg in entry[1]],
                        kwargs={key: _json_safe(item) for key, item in entry[2].items()},
                    )
                )
        return records


class GoDriver(Protocol):
    """The Go-path execution contract.

    Implementations run one scenario through the operator path and capture the
    same observation shape. The legacy reference capture is handed over for
    fixture adaptation only; a driver that merely echoes it is a test double,
    never a production implementation.
    """

    def run(self, scenario: Scenario, legacy: Observation) -> Observation:
        """Execute the scenario through the Go path."""
        ...


@contextmanager
def _enrichment_patch(records: list[ApiCallRecord]) -> Iterator[None]:
    """Patch the Dynatrace enrichment provider exactly as the baseline does."""
    with patch(
        "kimera.container.integrations.dynatrace.enrichment.DynatraceEnrichmentProvider",
        autospec=True,
    ) as provider:
        provider.return_value.fetch.return_value = EnrichmentContext(
            compliance_context="offline posture finding", source="dynatrace"
        )
        yield
    constructor = provider.mock_calls[0] if provider.mock_calls else None
    if constructor is not None:
        records.append(
            ApiCallRecord(
                api="enrichment",
                method="constructor",
                args=[],
                kwargs={key: _json_safe(item) for key, item in constructor[2].items()},
            )
        )
    fetch = provider.return_value.fetch
    if fetch.mock_calls:
        entry = fetch.mock_calls[0]
        records.append(
            ApiCallRecord(
                api="enrichment",
                method="fetch",
                args=[],
                kwargs={key: _json_safe(item) for key, item in entry[2].items() if key != "logger"},
            )
        )


@contextmanager
def _subprocess_patch(records: list[ApiCallRecord]) -> Iterator[None]:
    """Intercept subprocess.run and record invocations, as the baseline does."""
    with patch.object(subprocess, "run", autospec=True) as process:
        process.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        yield
    for entry in process.mock_calls:
        if entry[0] == "":
            records.append(
                ApiCallRecord(
                    api="subprocess",
                    method="run",
                    args=[_json_safe(arg) for arg in entry[1]],
                    kwargs={key: _json_safe(item) for key, item in entry[2].items()},
                )
            )


class LegacyDriver:
    """Run a scenario through the real legacy Python CLI and capture the observation."""

    def run(self, scenario: Scenario) -> Observation:
        """Execute the scenario fully offline and capture every observable field."""
        if scenario.driver is DriverKind.EXEC:
            return self._run_exec(scenario)
        try:
            return self._run_cli(scenario)
        except Exception as exc:  # an uncaptured failure is itself the observation
            return Observation(error=f"{type(exc).__name__}: {exc}")

    def _run_cli(self, scenario: Scenario) -> Observation:
        env = scenario.environment
        with tempfile.TemporaryDirectory() as tmp:
            workdir = Path(tmp)
            harness = ClusterHarness(scenario)
            for name, content in env.input_files.items():
                (workdir / name).write_text(content)
            before = {p.name: p.read_bytes() for p in workdir.iterdir() if p.is_file()}

            if env.applied_journal:
                with _chdir(workdir):
                    self._seed_journal()

            completion = Mock(return_value=f"```yaml\n{POLICY_YAML}\n```")
            records: list[ApiCallRecord] = []
            invocations: list[InvocationObservation] = []
            with ExitStack() as stack:
                stack.enter_context(_scrubbed_environment())
                stack.enter_context(_pinned_logging())
                stack.enter_context(_chdir(workdir))
                stack.enter_context(patch.object(k8s_client, "client", harness.sdk_mock()))
                stack.enter_context(
                    patch.object(k8s_client, "config", Mock(spec_set=["load_incluster_config"]))
                )
                stack.enter_context(patch.object(generator, "complete", completion))
                if env.enrichment:
                    stack.enter_context(_enrichment_patch(records))
                if env.patch_subprocess:
                    stack.enter_context(_subprocess_patch(records))
                for args in scenario.invocations:
                    result = CliRunner().invoke(
                        cli, ["--namespace", "payments", *args], catch_exceptions=False
                    )
                    invocations.append(
                        InvocationObservation(
                            args=list(args),
                            exit_code=result.exit_code,
                            stdout=result.stdout,
                            stderr=result.stderr,
                        )
                    )

            files = {}
            for path in sorted(workdir.iterdir()):
                if not path.is_file() or path.name == JOURNAL_FILE:
                    # The journal is a structured surface: it is captured parsed,
                    # so normalization reaches the run identity inside it.
                    continue
                raw = path.read_bytes()
                if path.name not in before or before[path.name] != raw:
                    files[path.name] = raw.decode()
            journal = None
            journal_path = workdir / JOURNAL_FILE
            if journal_path.is_file():
                journal = json.loads(journal_path.read_text())
            return Observation(
                invocations=invocations,
                files=files,
                journal=journal,
                api_calls=harness.recorded_calls() + records,
            )

    @staticmethod
    def _seed_journal() -> None:
        # The baseline seeds one run per namespace entry, mirroring three separate
        # CLI invocations: two in payments, one in billing.
        for namespace in ("payments", "payments", "billing"):
            begin_run(namespace)
            operation_id = record_intent("apply", "applied-resources", "policy.yaml", namespace)
            record_applied(operation_id, "applied")

    def _run_exec(self, scenario: Scenario) -> Observation:
        harness = ClusterHarness(scenario)
        with (
            patch.object(k8s_client, "client", harness.sdk_mock()),
            patch.object(k8s_client, "config", Mock(spec_set=["load_incluster_config"])),
        ):
            k8s = k8s_client.K8sClient(namespace="payments")
            transport = Mock(side_effect=ApiException(status=403))
            with patch.object(k8s_client, "stream", transport):
                error = None
                try:
                    k8s.exec_in_pod("ledger-0", "")
                except Exception as exc:
                    error = f"{type(exc).__name__}: {exc}"
        calls = []
        if transport.mock_calls:
            entry = transport.mock_calls[0]
            calls.append(
                ApiCallRecord(
                    api="stream",
                    method="connect_get_namespaced_pod_exec",
                    args=[],
                    kwargs={
                        key: _json_safe(item)
                        for key, item in entry[2].items()
                        if key in {"name", "namespace", "command"}
                    },
                )
            )
        return Observation(error=error, api_calls=calls)
