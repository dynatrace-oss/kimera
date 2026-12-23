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

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from kimera.container.environment.lock_store import LockStore
from kimera.container.environment.state_store import StateStore
from kimera.domain.environment import AuthenticatedCaller
from tests.environment_guard.support import (
    CLUSTER_UID,
    EXTRA_KEY,
    EXTRA_VALUE,
    GROUP,
    NAMESPACE,
    NAMESPACE_UID,
    USERNAME,
    valid_profile_data,
    write_yaml,
)
from tests.environment_guard.test_run_lock import RUN_ID, plant_state_fixture
from tests.test_runtime_composition import (
    FakeAuthenticationApi,
    FakeAuthorizationApi,
    FakeCoreApi,
    FakeKubernetesClient,
    inventory,
    measurement_factory,
)

APPROVAL_NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
APPROVAL_DEADLINE_EXPIRY = (
    (APPROVAL_NOW + timedelta(seconds=900)).isoformat().replace("+00:00", "Z")
)
NOT_BEFORE = "2026-06-01T11:00:00Z"
EXPIRES_AT = "2026-06-01T13:00:00Z"
NONCE_A = "approval-nonce-00000001"
NONCE_B = "approval-nonce-00000002"
RUN_ID_A = UUID(RUN_ID)
RUN_ID_B = UUID("00000000-0000-0000-0000-000000000020")
DEFAULT_FAMILIES = ["mutate_deployment", "mutate_network_policy"]
ARTIFACT_FIXTURE_DIGEST = "a" * 64
KEY_FIXTURE_FINGERPRINT = "b" * 64


class ApprovalKey(NamedTuple):
    private_key: Ed25519PrivateKey
    public_key_bytes: bytes
    public_key_b64: str
    fingerprint: str


def generate_approval_key() -> ApprovalKey:
    private_key = Ed25519PrivateKey.generate()
    public_key_bytes = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return ApprovalKey(
        private_key=private_key,
        public_key_bytes=public_key_bytes,
        public_key_b64=base64.b64encode(public_key_bytes).decode("ascii"),
        fingerprint=hashlib.sha256(public_key_bytes).hexdigest(),
    )


def authenticated_caller(
    *, username: str = USERNAME, extra_value: str = EXTRA_VALUE
) -> AuthenticatedCaller:
    return AuthenticatedCaller(
        username=username,
        groups=(GROUP,),
        extra={EXTRA_KEY: (extra_value,)},
    )


def write_approval_profile(
    tmp_path: Path,
    keys: list[ApprovalKey],
    *,
    families: list[str] | None = None,
    max_operations: int = 10,
    name: str = "approval-profile.yaml",
) -> Path:
    state_dir = tmp_path / "state"
    state_dir.mkdir(exist_ok=True)
    data = valid_profile_data(state_dir)
    if families is not None:
        data["mutation_families"] = families
    data["max_operations"] = max_operations
    data["approval"] = {"trusted_keys": [key.public_key_b64 for key in keys]}
    return write_yaml(tmp_path / name, data)


def write_plain_profile(tmp_path: Path, *, name: str = "plain-profile.yaml") -> Path:
    state_dir = tmp_path / "state"
    state_dir.mkdir(exist_ok=True)
    return write_yaml(tmp_path / name, valid_profile_data(state_dir))


def approval_payload(
    profile_path: Path,
    *,
    nonce: str = NONCE_A,
    families: list[str] | None = None,
    max_operations: int = 2,
    username: str = USERNAME,
    extra_value: str = EXTRA_VALUE,
    groups: list[str] | None = None,
    not_before: str = NOT_BEFORE,
    expires_at: str = EXPIRES_AT,
    digest: str | None = None,
) -> dict[str, Any]:
    return {
        "version": 1,
        "nonce": nonce,
        "profile_digest": digest or hashlib.sha256(profile_path.read_bytes()).hexdigest(),
        "caller": {
            "username": username,
            "groups": [GROUP] if groups is None else list(groups),
            "extra": {EXTRA_KEY: [extra_value]},
        },
        "families": list(DEFAULT_FAMILIES if families is None else families),
        "max_operations": max_operations,
        "not_before": not_before,
        "expires_at": expires_at,
    }


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _json_bytes(document: dict[str, Any]) -> bytes:
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sign_payload(
    payload: dict[str, Any],
    key: ApprovalKey,
    *,
    header: dict[str, Any] | None = None,
) -> str:
    encoded_header = _base64url(
        _json_bytes({"alg": "EdDSA", "kid": key.fingerprint} if header is None else header)
    )
    encoded_payload = _base64url(_json_bytes(payload))
    signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
    signature = key.private_key.sign(signing_input)
    return f"{encoded_header}.{encoded_payload}.{_base64url(signature)}"


def write_artifact(
    path: Path,
    payload: dict[str, Any],
    key: ApprovalKey,
    *,
    artifact: str | None = None,
) -> Path:
    path.write_text(
        sign_payload(payload, key) if artifact is None else artifact,
        encoding="ascii",
    )
    return path


def artifact_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def decode_payload_segment(artifact: str) -> dict[str, Any]:
    encoded = artifact.split(".")[1]
    padded = encoded + "=" * (-len(encoded) % 4)
    decoded = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    if not isinstance(decoded, dict):
        raise TypeError("approval payload segment is not an object")
    return decoded


def encode_payload_segment(document: dict[str, Any]) -> str:
    return _base64url(_json_bytes(document))


def tampered_budget_artifact(artifact: str) -> str:
    header, _payload, signature = artifact.split(".")
    document = decode_payload_segment(artifact)
    document["max_operations"] = 3
    return f"{header}.{encode_payload_segment(document)}.{signature}"


def mutated_signature_artifact(artifact: str) -> str:
    header, payload, signature = artifact.split(".")
    replacement = "A" if signature[0] != "A" else "B"
    return f"{header}.{payload}.{replacement}{signature[1:]}"


def verification_kwargs(profile_path: Path, key: ApprovalKey) -> dict[str, Any]:
    return {
        "trusted_keys": [key.public_key_b64],
        "profile_digest": hashlib.sha256(profile_path.read_bytes()).hexdigest(),
        "caller": authenticated_caller(),
        "profile_families": {
            "mutate_deployment",
            "mutate_network_policy",
            "mutate_rbac",
            "mutate_namespace",
            "run_probe_pod",
        },
        "profile_max_operations": 10,
        "now": APPROVAL_NOW,
        "consumed_nonces": set(),
    }


def selected_client(core: FakeCoreApi, profile: Any) -> FakeKubernetesClient:
    from kimera.container.environment.credentials import select_credentials

    kubernetes_client = FakeKubernetesClient(core)
    kubernetes_client.namespace = profile.namespace.name
    credential_kwargs = select_credentials(profile).client_kwargs()
    kubernetes_client.kubeconfig_path = credential_kwargs.get("kubeconfig_path")
    kubernetes_client.context = credential_kwargs.get("context")
    kubernetes_client.force_in_cluster = bool(credential_kwargs.get("force_in_cluster", False))
    return kubernetes_client


def compose_runtime(
    profile_path: Path,
    core: FakeCoreApi,
    *,
    approval_path: Path | None | object = ...,
    tenant_bound: bool = True,
    run_id: UUID = RUN_ID_A,
    clock: datetime = APPROVAL_NOW,
) -> tuple[Any, list[str]]:
    from kimera.container.environment.runtime_composition import compose_guarded_runtime

    events: list[str] = []
    factory, _ = measurement_factory(events, profile_path)
    kubernetes_client = FakeKubernetesClient(core)

    def client_factory(**kwargs: Any) -> FakeKubernetesClient:
        del kwargs
        return kubernetes_client

    kwargs: dict[str, Any] = {}
    if approval_path is not ...:
        kwargs["approval_path"] = approval_path
    runtime = compose_guarded_runtime(
        profile_path,
        client_factory=client_factory,
        tenant_binding=lambda: tenant_bound,
        authentication_api=FakeAuthenticationApi(),
        authorization_api=FakeAuthorizationApi(),
        inventory_reader=lambda: inventory(events),
        measurement_executor_factory=factory,
        clock=lambda: clock,
        run_id_factory=lambda: run_id,
        selected_context_exists=True,
        **kwargs,
    )
    return runtime, events


def delete_runtime_lock(core: FakeCoreApi) -> None:
    store = LockStore(
        core,
        namespace=NAMESPACE,
        cluster_uid=CLUSTER_UID,
        namespace_uid=NAMESPACE_UID,
    )
    core.configmaps.pop((NAMESPACE, store.name), None)


def environment_state_dir(profile: Any) -> Path:
    return StateStore(profile.state_dir).environment_dir(CLUSTER_UID, NAMESPACE_UID)


def plant_plain_lock(core: FakeCoreApi, profile_digest: str, *, run_id: str = RUN_ID) -> LockStore:
    store = LockStore(
        core,
        namespace=NAMESPACE,
        cluster_uid=CLUSTER_UID,
        namespace_uid=NAMESPACE_UID,
    )
    acquisition = store.acquire(
        run_id=run_id,
        profile_digest=profile_digest,
        deadline_expiry=APPROVAL_DEADLINE_EXPIRY,
    )
    assert acquisition.created is True
    return store


def plant_approval_state_fixture(
    state_root: Path,
    profile_digest: str,
    *,
    artifact_digest_value: str = ARTIFACT_FIXTURE_DIGEST,
    nonce: str = NONCE_A,
    key_fingerprint: str = KEY_FIXTURE_FINGERPRINT,
) -> Path:
    environment_dir = plant_state_fixture(state_root, "active_run", profile_digest)
    run_path = environment_dir / "run.json"
    run_document = json.loads(run_path.read_text(encoding="utf-8"))
    run_document["approval_scope"] = {
        "families": DEFAULT_FAMILIES,
        "max_operations": 2,
    }
    run_document["approval_evidence"] = {
        "artifact_digest": artifact_digest_value,
        "nonce": nonce,
        "key_fingerprint": key_fingerprint,
        "not_before": NOT_BEFORE,
        "expires_at": EXPIRES_AT,
    }
    run_path.write_text(json.dumps(run_document, indent=2, sort_keys=True) + "\n")
    ledger = {
        "schema_version": 1,
        "cluster_uid": CLUSTER_UID,
        "namespace_uid": NAMESPACE_UID,
        "entries": [
            {
                "nonce": nonce,
                "artifact_digest": artifact_digest_value,
                "run_id": RUN_ID,
                "key_fingerprint": key_fingerprint,
                "not_before": NOT_BEFORE,
                "expires_at": EXPIRES_AT,
                "consumed_at": "2026-06-01T12:00:00Z",
            }
        ],
    }
    (environment_dir / "approvals.json").write_text(
        json.dumps(ledger, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return environment_dir
