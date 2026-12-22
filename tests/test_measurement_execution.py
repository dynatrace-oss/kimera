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

import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from kimera.container.environment.measurement_execution import (
    MEASUREMENT_PROBE_PURPOSE,
    MeasurementMatrixExecutor,
    build_http_probe_command,
    build_tcp_probe_command,
    parse_http_probe_output,
    parse_tcp_probe_output,
)
from kimera.container.make_vulnerable.probe_prelude import PROBE_PRELUDE
from kimera.container.mutation.write_handlers import object_ref_from_manifest
from kimera.domain.baseline import (
    Measurement,
    MeasurementCategory,
    MeasurementExecutionPoint,
    MeasurementMatrix,
    MeasurementProtocol,
)
from kimera.domain.object_ref import ObjectRef


class FakeWriter:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def create_guard_infrastructure_object(
        self, manifest: dict[str, Any], *, purpose: str
    ) -> ObjectRef:
        self.events.append(f"create:{purpose}")
        reference = object_ref_from_manifest(manifest)
        return reference.model_copy(update={"uid": "probe-uid", "resource_version": "7"})

    def delete_guard_infrastructure_object(
        self, object_ref: ObjectRef, *, purpose: str
    ) -> ObjectRef:
        self.events.append(f"delete:{purpose}")
        return object_ref


class FakeCoreApi:
    def read_namespaced_pod(self, name: str, namespace: str) -> Any:
        del name, namespace
        return SimpleNamespace(status=SimpleNamespace(phase="Running"))


class FakeClient:
    def __init__(self, events: list[str], outputs: list[str]) -> None:
        self.events = events
        self.outputs = outputs
        self.v1 = FakeCoreApi()

    def exec_in_pod(self, pod_name: str, command: str, container: str | None = None) -> str:
        del pod_name, container
        self.events.append("exec")
        return self.outputs.pop(0) if self.outputs else "unrecognized"


def matrix() -> MeasurementMatrix:
    def measurement(
        name: str,
        category: MeasurementCategory,
        protocol: MeasurementProtocol,
        destination: str,
        path: str | None = None,
    ) -> Measurement:
        return Measurement(
            name=name,
            category=category,
            protocol=protocol,
            destination=destination,
            port=443,
            path=path,
            timeout_seconds=1,
            retries=0,
            execution_point=MeasurementExecutionPoint.RUN_PROBE,
        )

    return MeasurementMatrix(
        measurements=(
            measurement(
                "application",
                MeasurementCategory.APPLICATION,
                MeasurementProtocol.HTTP,
                "service.example",
                "/healthz",
            ),
            measurement(
                "cloud",
                MeasurementCategory.CLOUD_METADATA,
                MeasurementProtocol.TCP,
                "169.254.169.254",
            ),
            measurement(
                "api",
                MeasurementCategory.KUBERNETES_API,
                MeasurementProtocol.TCP,
                "kubernetes.default.svc",
            ),
            measurement(
                "cross",
                MeasurementCategory.CROSS_NAMESPACE,
                MeasurementProtocol.TCP,
                "service.other",
            ),
        )
    )


def executor(events: list[str], outputs: list[str]) -> MeasurementMatrixExecutor:
    return MeasurementMatrixExecutor(
        writer=FakeWriter(events),
        kubernetes_client=FakeClient(events, outputs),
        namespace="example",
        run_id="00000000-0000-0000-0000-000000000010",
        probe_ready_deadline_seconds=5,
        sleeper=lambda _: None,
        monotonic=lambda: 0.0,
    )


def test_probe_measurements_use_one_run_owned_probe_and_clean_it_up() -> None:
    events: list[str] = []
    outputs = [
        "KIMERA_HTTP_RESULT:STATUS 200",
        "KIMERA_TCP_RESULT:REFUSED",
        "KIMERA_TCP_RESULT:OPEN",
        "KIMERA_TCP_RESULT:REFUSED",
    ]

    outcomes = executor(events, outputs).execute(matrix())

    assert events == [
        f"create:{MEASUREMENT_PROBE_PURPOSE}",
        "exec",
        "exec",
        "exec",
        "exec",
        f"delete:{MEASUREMENT_PROBE_PURPOSE}",
    ]
    assert outcomes["application"]["outcome"] == "status_2xx"
    assert outcomes["cloud"]["outcome"] == "closed"
    assert outcomes["api"]["outcome"] == "open"
    assert outcomes["cross"]["outcome"] == "closed"


def test_unparseable_probe_output_is_unknown_and_probe_is_still_deleted() -> None:
    events: list[str] = []

    outcomes = executor(events, ["garbage", "garbage", "garbage", "garbage"]).execute(matrix())

    assert all(entry["outcome"] == "unknown" for entry in outcomes.values())
    assert events[-1] == f"delete:{MEASUREMENT_PROBE_PURPOSE}"


def test_probe_commands_use_the_shared_prelude_contract() -> None:
    measurements = matrix().measurements
    http_command = build_http_probe_command(measurements[0])
    tcp_command = build_tcp_probe_command(measurements[1])

    assert "kimera_http_reachable_detailed()" in http_command
    assert "kimera_port_open_detailed()" in tcp_command
    assert "out=$(kimera_http_reachable_detailed" in http_command
    assert "out=$(kimera_port_open_detailed" in tcp_command
    assert parse_tcp_probe_output("KIMERA_TCP_RESULT:OPEN")[0] == "open"
    assert parse_tcp_probe_output("KIMERA_TCP_RESULT:CLOSED")[0] == "closed"
    assert parse_http_probe_output("KIMERA_HTTP_RESULT:REACHABLE (HTTP 200)")[0] == "status_2xx"
    assert parse_http_probe_output("KIMERA_HTTP_RESULT:UNREACHABLE")[0] == "unreachable"


def test_probe_parsers_do_not_treat_indeterminate_transport_failure_as_refusal() -> None:
    assert parse_tcp_probe_output("KIMERA_TCP_UNKNOWN")[0] == "unknown"
    assert parse_tcp_probe_output("KIMERA_TCP_CLOSED")[0] == "closed"
    assert parse_http_probe_output("KIMERA_HTTP_STATUS:404")[0] == "status_4xx"
    assert parse_http_probe_output("KIMERA_HTTP_UNKNOWN")[0] == "unknown"


def test_detailed_probe_markers_classify_timeout_and_refusal_honestly() -> None:
    assert parse_tcp_probe_output("KIMERA_TCP_RESULT:TIMEOUT")[0] == "unknown"
    assert parse_tcp_probe_output("KIMERA_TCP_RESULT:INDETERMINATE")[0] == "unknown"
    assert parse_tcp_probe_output("KIMERA_TCP_RESULT:REFUSED")[0] == "closed"
    assert parse_http_probe_output("KIMERA_HTTP_RESULT:TIMEOUT")[0] == "unknown"
    assert parse_http_probe_output("KIMERA_HTTP_RESULT:INDETERMINATE")[0] == "unknown"
    assert parse_http_probe_output("KIMERA_HTTP_RESULT:REFUSED")[0] == "unreachable"
    assert parse_http_probe_output("KIMERA_HTTP_RESULT:STATUS 503")[0] == "status_5xx"


def run_prelude_with_tools(tmp_path: Path, tools: dict[str, str], invocation: str) -> str:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name, script in tools.items():
        tool = bin_dir / name
        tool.write_text(script, encoding="utf-8")
        tool.chmod(0o755)
    result = subprocess.run(  # noqa: S603 - fixed argv, fake tools, no network
        ["/bin/sh", "-c", f"{PROBE_PRELUDE}\n{invocation}"],
        capture_output=True,
        text=True,
        env={"PATH": str(bin_dir)},
        check=False,
    )
    assert result.returncode == 0
    return result.stdout.strip()


def test_detailed_tcp_bash_timeout_exit_statuses(tmp_path: Path) -> None:
    timeout = '#!/bin/sh\nshift\nexec "$@"\n'
    for exit_code, expected in ((0, "OPEN"), (1, "REFUSED"), (124, "TIMEOUT")):
        output = run_prelude_with_tools(
            tmp_path,
            {"bash": f"#!/bin/sh\nexit {exit_code}\n", "timeout": timeout},
            "kimera_port_open_detailed example.test 443 1",
        )
        assert output == expected


def test_detailed_http_curl_exit_statuses(tmp_path: Path) -> None:
    cases = (
        (0, "200", "STATUS 200"),
        (7, "000", "REFUSED"),
        (28, "000", "TIMEOUT"),
        (6, "000", "INDETERMINATE"),
    )
    for exit_code, payload, expected in cases:
        output = run_prelude_with_tools(
            tmp_path,
            {"curl": f"#!/bin/sh\nprintf %s '{payload}'\nexit {exit_code}\n"},
            "kimera_http_reachable_detailed http://example.test/ 1",
        )
        assert output == expected


def test_nc_only_detailed_tcp_failure_is_indeterminate(tmp_path: Path) -> None:
    output = run_prelude_with_tools(
        tmp_path,
        {"nc": "#!/bin/sh\nexit 1\n"},
        "kimera_port_open_detailed example.test 443 1",
    )

    assert output == "INDETERMINATE"


def test_wget_only_detailed_http_failure_is_indeterminate(tmp_path: Path) -> None:
    output = run_prelude_with_tools(
        tmp_path,
        {"wget": "#!/bin/sh\nexit 1\n"},
        "kimera_http_reachable_detailed http://example.test/ 1",
    )

    assert output == "INDETERMINATE"
