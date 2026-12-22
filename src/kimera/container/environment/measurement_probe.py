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

import hashlib
import ipaddress
import shlex
from typing import Any

from kimera.domain.baseline import Measurement

from ..make_vulnerable.probe_prelude import PROBE_PRELUDE
from .measurements import classify_http_outcome, classify_tcp_outcome

# Measurement probes need bash plus an HTTP client with status/refusal/timeout split;
# busybox-class images cannot prove refusal, so they do not share PROBE_IMAGE.
MEASUREMENT_PROBE_IMAGE = "wbitt/network-multitool:3.24.4"

_MEASUREMENT_PROBE_NAME = "kimera-measurement-probe"
_RUN_ID_SUFFIX_LENGTH = 12
_TCP_OPEN = "KIMERA_TCP_OPEN"
_TCP_CLOSED = "KIMERA_TCP_CLOSED"
_TCP_RESULT = "KIMERA_TCP_RESULT:"
_HTTP_STATUS = "KIMERA_HTTP_STATUS:"
_HTTP_REFUSED = "KIMERA_HTTP_REFUSED"
_HTTP_RESULT = "KIMERA_HTTP_RESULT:"


def build_measurement_probe_manifest(namespace: str, run_id: str) -> dict[str, Any]:
    """Build the fixed run-owned measurement probe Pod manifest."""
    digest = hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:_RUN_ID_SUFFIX_LENGTH]
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": f"{_MEASUREMENT_PROBE_NAME}-{digest}",
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "kimera",
                "app.kubernetes.io/component": "measurement-probe",
                "kimera.io/run-id": run_id,
            },
        },
        "spec": {
            "containers": [
                {
                    "name": "probe",
                    "image": MEASUREMENT_PROBE_IMAGE,
                    "command": ["sleep", "300"],
                    "resources": {
                        "limits": {"cpu": "10m", "memory": "16Mi"},
                        "requests": {"cpu": "10m", "memory": "16Mi"},
                    },
                    "securityContext": {
                        "runAsNonRoot": False,
                        "allowPrivilegeEscalation": False,
                    },
                }
            ],
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 0,
            "activeDeadlineSeconds": 300,
        },
    }


def build_tcp_probe_command(measurement: Measurement) -> str:
    """Build a prelude-backed probe emitting one TCP classification."""
    host = shlex.quote(measurement.destination)
    return (
        f"{PROBE_PRELUDE}\n"
        f"out=$(kimera_port_open_detailed {host} {measurement.port} "
        f"{measurement.timeout_seconds}); "
        'printf "%s:%s\\n" KIMERA_TCP_RESULT "$out"'
    )


def build_http_probe_command(measurement: Measurement) -> str:
    """Build a prelude-backed probe emitting one HTTP classification."""
    host = measurement.destination
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and address.version == 6:
        host = f"[{host}]"
    url = shlex.quote(f"http://{host}:{measurement.port}{measurement.path or '/'}")
    return (
        f"{PROBE_PRELUDE}\n"
        f"out=$(kimera_http_reachable_detailed {url} {measurement.timeout_seconds}); "
        'printf "%s:%s\\n" KIMERA_HTTP_RESULT "$out"'
    )


def parse_tcp_probe_output(output: str) -> tuple[str, str]:
    """Parse the TCP probe marker."""
    lines = output.splitlines()
    for line in lines:
        if line.startswith(_TCP_RESULT):
            result = line.removeprefix(_TCP_RESULT)
            if result == "OPEN":
                return classify_tcp_outcome(connected=True), "probe tcp connect succeeded"
            if result in {"CLOSED", "REFUSED"}:
                return (
                    classify_tcp_outcome(connected=False, definitive_refusal=True),
                    "probe tcp closed",
                )
            return classify_tcp_outcome(connected=False), "probe tcp outcome indeterminate"
    if _TCP_OPEN in lines:
        return classify_tcp_outcome(connected=True), "probe tcp connect succeeded"
    if _TCP_CLOSED in lines:
        return classify_tcp_outcome(connected=False, definitive_refusal=True), "probe tcp refused"
    return classify_tcp_outcome(connected=False), "probe tcp outcome indeterminate"


def parse_http_probe_output(output: str) -> tuple[str, str]:
    """Parse the HTTP probe marker."""
    for line in output.splitlines():
        if line.startswith(_HTTP_RESULT):
            return _parse_prelude_http_result(line.removeprefix(_HTTP_RESULT))
        if line.startswith(_HTTP_STATUS):
            try:
                status = int(line.removeprefix(_HTTP_STATUS))
            except ValueError:
                break
            return classify_http_outcome(status_code=status), f"probe http status {status}"
    if _HTTP_REFUSED in output.splitlines():
        return classify_http_outcome(definitive_refusal=True), "probe http connection refused"
    return classify_http_outcome(), "probe http outcome indeterminate"


def _parse_prelude_http_result(result: str) -> tuple[str, str]:
    if result.startswith("STATUS "):
        return _parse_http_status(result.removeprefix("STATUS "))
    if result.startswith("REACHABLE (HTTP ") and result.endswith(")"):
        return _parse_http_status(result.removeprefix("REACHABLE (HTTP ").removesuffix(")"))
    if result in {"REFUSED", "UNREACHABLE"}:
        return classify_http_outcome(definitive_refusal=True), "probe http unreachable"
    return classify_http_outcome(), "probe http outcome indeterminate"


def _parse_http_status(value: str) -> tuple[str, str]:
    try:
        status = int(value)
    except ValueError:
        return classify_http_outcome(), "probe http outcome indeterminate"
    outcome = classify_http_outcome(status_code=status)
    if outcome == "unknown":
        return outcome, "probe http outcome indeterminate"
    return outcome, f"probe http status {status}"
