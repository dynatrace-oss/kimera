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

from collections.abc import Callable
from typing import Any

from ...domain.models import EvidenceMarker, SecurityTest
from ..core.k8s_client import K8sClient
from ..core.k8s_meta import meta_name
from ..core.logger import SecurityLogger
from .probe_runner import ProbeRunner

# Common data store ports to probe during demonstrations
DATA_STORE_PORTS: dict[int, str] = {
    3306: "MySQL/MariaDB",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}

REDIS_PORT = 6379

# Long enough for a cross-namespace hop, short enough that a namespace of
# unreachable services does not stall the demonstration.
PROBE_TIMEOUT_SECONDS = 3

# Probing every port of every service scales the demonstration with namespace
# size; the first port of each service is what a lateral move would try. The
# bound is reported when it bites — an unreported cap understates the attack
# surface, and every path count downstream inherits the understatement.
MAX_LATERAL_TARGETS = 25

DataStoreTarget = tuple[str, int, str]
ServiceTarget = tuple[str, int]


def discover_services(k8s: K8sClient) -> list[str]:
    """Discover service names in the namespace via the Kubernetes API."""
    try:
        svc_list = k8s.v1.list_namespaced_service(k8s.namespace)
        return [meta_name(svc.metadata) for svc in svc_list.items]
    except Exception:
        return []


def discover_data_store_services(k8s: K8sClient) -> list[DataStoreTarget]:
    """Find services listening on common data store ports."""
    targets: list[DataStoreTarget] = []
    try:
        svc_list = k8s.v1.list_namespaced_service(k8s.namespace)
        for svc in svc_list.items:
            if svc.spec and svc.spec.ports:
                for port_spec in svc.spec.ports:
                    port_num = port_spec.port
                    if port_num in DATA_STORE_PORTS:
                        targets.append(
                            (meta_name(svc.metadata), port_num, DATA_STORE_PORTS[port_num])
                        )
    except Exception:  # noqa: S110
        return targets
    return targets


def discover_reachable_services(
    k8s: K8sClient,
    *,
    source_service: str,
    logger: SecurityLogger,
) -> list[ServiceTarget]:
    """Find application services to probe for lateral movement.

    Data stores have their own test; the source workload reaching itself is
    not a lateral move.
    """
    targets: list[ServiceTarget] = []
    try:
        svc_list = k8s.v1.list_namespaced_service(k8s.namespace)
    except Exception as e:
        logger.warning(f"Could not list services for lateral movement test: {e}")
        return targets

    for svc in svc_list.items:
        name = meta_name(svc.metadata)
        if name == source_service or not svc.spec or not svc.spec.ports:
            continue
        port = svc.spec.ports[0].port
        if port in DATA_STORE_PORTS:
            continue
        targets.append((name, port))

    if len(targets) > MAX_LATERAL_TARGETS:
        dropped = ", ".join(name for name, _ in targets[MAX_LATERAL_TARGETS:])
        logger.warning(
            f"Probing {MAX_LATERAL_TARGETS} of {len(targets)} services; not probed: {dropped}"
        )
    return targets[:MAX_LATERAL_TARGETS]


def build_dynamic_tests(
    *,
    discover_service_names: Callable[[], list[str]],
    discover_data_stores: Callable[[], list[DataStoreTarget]],
    discover_lateral_targets: Callable[[], list[ServiceTarget]],
    build_data_store_probe_list: Callable[[list[DataStoreTarget]], list[dict[str, Any]]],
) -> list[SecurityTest]:
    """Build tests that depend on auto-discovered services.

    Probes go through ``ProbeRunner`` like YAML-declared ones — hand-writing
    the shell here would bypass the builders that record attack paths.
    """
    tests: list[SecurityTest] = []
    runner = ProbeRunner()

    svc_names = discover_service_names()
    if svc_names:
        tests.append(
            SecurityTest(
                name="DNS service enumeration",
                script=runner.build_script([{"type": "dns_resolve", "hosts": svc_names}]),
                evidence_markers=[
                    EvidenceMarker(
                        "FOUND:",
                        "DNS enumeration discovered services in the namespace",
                        "Attacker can map all services via predictable DNS names",
                    ),
                ],
            )
        )

    data_stores = discover_data_stores()
    if data_stores:
        tests.append(
            SecurityTest(
                name="Data store accessibility",
                script=runner.build_script(build_data_store_probe_list(data_stores)),
                evidence_markers=[
                    EvidenceMarker(
                        "OPEN",
                        "Data store ports reachable from application pod",
                        "Database/cache accessible from unauthorized service",
                    ),
                ],
            )
        )

    lateral_targets = discover_lateral_targets()
    if lateral_targets:
        tests.append(
            SecurityTest(
                name="Lateral movement to application services",
                script=runner.build_script(
                    [
                        {
                            "type": "port_open",
                            "host": name,
                            "port": port,
                            "timeout": PROBE_TIMEOUT_SECONDS,
                            "label": f"{name}:{port}",
                        }
                        for name, port in lateral_targets
                    ]
                ),
                evidence_markers=[
                    EvidenceMarker(
                        "OPEN",
                        "Application services reachable from an unrelated pod",
                        "A compromised pod can reach every service in the namespace",
                    ),
                ],
            )
        )

    return tests


def build_data_store_probes(data_stores: list[DataStoreTarget]) -> list[dict[str, Any]]:
    """Build the probe list for discovered data stores."""
    probes: list[dict[str, Any]] = []
    for svc_name, port, label in data_stores:
        probes.append(
            {
                "type": "port_open",
                "host": svc_name,
                "port": port,
                "timeout": PROBE_TIMEOUT_SECONDS,
                "label": f"{label} ({svc_name}:{port})",
            }
        )
        if port == REDIS_PORT:
            # A real DBSIZE exchange, so it reads as Redis protocol traffic
            # rather than a bare connection. No typed builder writes payloads.
            probes.append(
                {
                    "type": "command",
                    "run": (
                        f'key_count=$(printf "*1\\r\\n\\$6\\r\\nDBSIZE\\r\\n"'
                        f" | kimera_tcp_send {svc_name} {port} {PROBE_TIMEOUT_SECONDS}"
                        f' | tr -d "\\r" | grep -o "[0-9]*")\n'
                        f'[ -n "$key_count" ] && echo "[*] Redis key count: $key_count"'
                    ),
                }
            )
    return probes
