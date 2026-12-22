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

import http.client
import socket
import time
from collections.abc import Callable
from typing import Any

from kimera.domain.baseline import (
    Measurement,
    MeasurementExecutionPoint,
    MeasurementMatrix,
    MeasurementProtocol,
)
from kimera.domain.object_ref import ObjectRef

from .measurement_probe import (
    build_http_probe_command,
    build_measurement_probe_manifest,
    build_tcp_probe_command,
    parse_http_probe_output,
    parse_tcp_probe_output,
)
from .measurements import classify_http_outcome, classify_tcp_outcome

MEASUREMENT_PROBE_PURPOSE = "measurement-probe"


class MeasurementExecutionError(RuntimeError):
    """The fixed measurement matrix could not produce complete evidence."""


class MeasurementMatrixExecutor:
    """Execute operator measurements in-process and probe measurements in a run-owned Pod."""

    def __init__(
        self,
        *,
        writer: Any,
        kubernetes_client: Any,
        namespace: str,
        run_id: str,
        probe_ready_deadline_seconds: int,
        sleeper: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        """Configure measurement execution with explicit write and client ports."""
        if probe_ready_deadline_seconds <= 0:
            raise ValueError("probe readiness deadline must be positive")
        self._writer = writer
        self._client = kubernetes_client
        self._namespace = namespace
        self._run_id = run_id
        self._probe_ready_deadline_seconds = probe_ready_deadline_seconds
        self._sleep = sleeper
        self._monotonic = monotonic

    def execute(self, matrix: MeasurementMatrix) -> dict[str, dict[str, Any]]:
        """Execute the complete matrix and delete probe machinery before returning."""
        outcomes: dict[str, dict[str, Any]] = {}
        probe_measurements = []
        for measurement in matrix.measurements:
            if measurement.execution_point is MeasurementExecutionPoint.OPERATOR:
                outcomes[measurement.name] = self._execute_operator(measurement)
            else:
                probe_measurements.append(measurement)
        if probe_measurements:
            outcomes.update(self._execute_probe_measurements(tuple(probe_measurements)))
        expected = {measurement.name for measurement in matrix.measurements}
        if set(outcomes) != expected:
            raise MeasurementExecutionError("measurement evidence is missing matrix entries")
        return outcomes

    def _execute_probe_measurements(
        self, measurements: tuple[Measurement, ...]
    ) -> dict[str, dict[str, Any]]:
        manifest = build_measurement_probe_manifest(self._namespace, self._run_id)
        pod_name = str(manifest["metadata"]["name"])
        probe_ref = self._writer.create_guard_infrastructure_object(
            manifest, purpose=MEASUREMENT_PROBE_PURPOSE
        )
        try:
            self._wait_for_probe(pod_name)
            return {
                measurement.name: self._execute_in_probe(measurement, pod_name)
                for measurement in measurements
            }
        finally:
            self._delete_probe(probe_ref)

    def _execute_operator(self, measurement: Measurement) -> dict[str, Any]:
        def attempt() -> tuple[str, str]:
            if measurement.protocol is MeasurementProtocol.TCP:
                return self._operator_tcp_attempt(measurement)
            return self._operator_http_attempt(measurement)

        return self._with_retries(measurement, attempt)

    def _execute_in_probe(self, measurement: Measurement, pod_name: str) -> dict[str, Any]:
        def attempt() -> tuple[str, str]:
            command = (
                build_tcp_probe_command(measurement)
                if measurement.protocol is MeasurementProtocol.TCP
                else build_http_probe_command(measurement)
            )
            try:
                output = self._client.exec_in_pod(pod_name, command, container="probe")
            except Exception as error:
                return "unknown", f"probe exec failed: {type(error).__name__}"
            parser = (
                parse_tcp_probe_output
                if measurement.protocol is MeasurementProtocol.TCP
                else parse_http_probe_output
            )
            outcome, detail = parser(output)
            return outcome, detail

        return self._with_retries(measurement, attempt)

    def _with_retries(
        self, measurement: Measurement, attempt: Callable[[], tuple[str, str]]
    ) -> dict[str, Any]:
        outcome = "unknown"
        detail = "measurement was not attempted"
        for index in range(measurement.retries + 1):
            outcome, detail = attempt()
            if outcome != "unknown" or index == measurement.retries:
                break
        return {
            "protocol": measurement.protocol.value,
            "outcome": outcome,
            "detail": detail,
        }

    def _operator_tcp_attempt(self, measurement: Measurement) -> tuple[str, str]:
        try:
            with socket.create_connection(
                (measurement.destination, measurement.port), timeout=measurement.timeout_seconds
            ):
                return classify_tcp_outcome(connected=True), "tcp connect succeeded"
        except ConnectionRefusedError:
            return classify_tcp_outcome(connected=False, definitive_refusal=True), "tcp refused"
        except OSError as error:
            return classify_tcp_outcome(
                connected=False
            ), f"tcp indeterminate: {type(error).__name__}"

    def _operator_http_attempt(self, measurement: Measurement) -> tuple[str, str]:
        connection = http.client.HTTPConnection(
            measurement.destination,
            measurement.port,
            timeout=measurement.timeout_seconds,
        )
        try:
            connection.request("GET", measurement.path or "/")
            response = connection.getresponse()
            status = response.status
            response.read()
            return classify_http_outcome(status_code=status), f"http status {status}"
        except ConnectionRefusedError:
            return classify_http_outcome(definitive_refusal=True), "http connection refused"
        except (OSError, http.client.HTTPException) as error:
            return classify_http_outcome(), f"http indeterminate: {type(error).__name__}"
        finally:
            connection.close()

    def _wait_for_probe(self, pod_name: str) -> None:
        deadline = self._monotonic() + self._probe_ready_deadline_seconds
        while self._monotonic() < deadline:
            try:
                pod = self._client.v1.read_namespaced_pod(pod_name, self._namespace)
            except Exception:
                pod = None
            if getattr(getattr(pod, "status", None), "phase", None) == "Running":
                return
            self._sleep(1.0)
        raise MeasurementExecutionError("measurement probe did not become ready")

    def _delete_probe(self, probe_ref: ObjectRef) -> None:
        try:
            self._writer.delete_guard_infrastructure_object(
                probe_ref, purpose=MEASUREMENT_PROBE_PURPOSE
            )
        except Exception as error:
            raise MeasurementExecutionError("measurement probe cleanup failed") from error
