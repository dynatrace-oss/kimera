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
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from tests.environment_guard.approval_support import generate_approval_key, sign_payload

from .entities_stub import DT_AUTH_ENV, DT_AUTH_VALUE, EntitiesStub, write_ca_and_leaf
from .fixture_workload import install_fixture_workload
from .harness_environment import HarnessEnvironment
from .kind_cluster import delete_namespaces, ensure_kind_cluster
from .process import executable, run_argv
from .profile import write_profile

REPO_ROOT = Path(__file__).resolve().parents[2]


def _kubectl_json(kubeconfig: Path, args: list[str]) -> dict[str, object]:
    result = run_argv(
        [executable("kubectl"), "--kubeconfig", str(kubeconfig), *args, "-o", "json"],
        timeout=30,
    )
    decoded = json.loads(result.stdout)
    if not isinstance(decoded, dict):
        raise AssertionError("kubectl JSON output is not an object")
    return decoded


@pytest.fixture(scope="session")
def kind_harness(tmp_path_factory: pytest.TempPathFactory) -> Iterator[HarnessEnvironment]:
    """Build an isolated runtime environment on the reused throwaway kind cluster."""
    runtime_dir = tmp_path_factory.mktemp("kind-harness-runtime")
    kubeconfig, context = ensure_kind_cluster(runtime_dir)
    suffix = uuid4().hex[:8]
    namespace = f"kind-harness-{suffix}"
    external_namespace = f"kind-harness-ext-{suffix}"
    sentinel_ip = install_fixture_workload(kubeconfig, namespace, external_namespace)

    kube_system = _kubectl_json(kubeconfig, ["get", "namespace", "kube-system"])
    namespace_object = _kubectl_json(kubeconfig, ["get", "namespace", namespace])
    whoami = _kubectl_json(kubeconfig, ["auth", "whoami"])
    user_info = whoami.get("status", {}).get("userInfo", {})
    if not isinstance(user_info, dict):
        raise AssertionError("live caller identity is malformed")
    caller_username = user_info.get("username")
    raw_groups = user_info.get("groups", [])
    if not isinstance(raw_groups, list) or not all(
        isinstance(group, str) and group for group in raw_groups
    ):
        raise AssertionError("live caller groups are malformed")
    caller_groups = list(raw_groups)
    cluster_uid = kube_system.get("metadata", {}).get("uid")
    namespace_uid = namespace_object.get("metadata", {}).get("uid")
    if not all(
        isinstance(value, str) and value for value in (caller_username, cluster_uid, namespace_uid)
    ):
        raise AssertionError("live cluster or caller identity is incomplete")
    ca_file, certificate, key = write_ca_and_leaf(runtime_dir / "tls")
    entities_stub = EntitiesStub(
        cluster_uid=str(cluster_uid),
        namespace=namespace,
        certificate=certificate,
        key=key,
        suffix=suffix.upper(),
    )
    state_dir = runtime_dir / "state"
    profile_path = runtime_dir / "environment-profile.yaml"
    approval_key = generate_approval_key()
    write_profile(
        profile_path,
        cluster_uid=str(cluster_uid),
        namespace=namespace,
        namespace_uid=str(namespace_uid),
        kubeconfig=kubeconfig,
        context=context,
        caller_username=str(caller_username),
        caller_groups=caller_groups,
        sentinel_ip=sentinel_ip,
        state_dir=state_dir,
        dynatrace_origin=entities_stub.origin,
        approval_trusted_keys=[approval_key.public_key_b64],
    )
    approval_now = datetime.now(tz=UTC)
    approval_payload_document = {
        "version": 1,
        "nonce": f"kind-harness-{uuid4().hex}",
        "profile_digest": hashlib.sha256(profile_path.read_bytes()).hexdigest(),
        "caller": {
            "username": str(caller_username),
            "groups": caller_groups,
            "extra": {},
        },
        "families": ["mutate_deployment", "mutate_network_policy", "run_probe_pod"],
        "max_operations": 20,
        "not_before": (approval_now - timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
        "expires_at": (approval_now + timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
    }
    approval_artifact = sign_payload(approval_payload_document, approval_key)
    approval_path = runtime_dir / "approval.jws"
    approval_path.write_text(approval_artifact, encoding="ascii")

    environment = HarnessEnvironment(
        repo_root=REPO_ROOT,
        runtime_dir=runtime_dir,
        kubeconfig=kubeconfig,
        context=context,
        namespace=namespace,
        external_namespace=external_namespace,
        cluster_uid=str(cluster_uid),
        namespace_uid=str(namespace_uid),
        caller_username=str(caller_username),
        sentinel_ip=sentinel_ip,
        profile_path=profile_path,
        approval_path=approval_path,
        approval_artifact=approval_artifact,
        state_dir=state_dir,
        ca_file=ca_file,
        entities_stub=entities_stub,
    )
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setenv(DT_AUTH_ENV, DT_AUTH_VALUE)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_file))
    try:
        yield environment
    finally:
        entities_stub.close()
        delete_namespaces(kubeconfig, [namespace, external_namespace])
        monkeypatch.undo()


@pytest.fixture(scope="module")
def harness_state() -> dict[str, str]:
    """State handed deliberately between the ordered harness scenarios."""
    return {}
