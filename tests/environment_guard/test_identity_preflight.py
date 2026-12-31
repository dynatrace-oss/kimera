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
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from kubernetes import client
from kubernetes.client.exceptions import ApiException

from tests.environment_guard.support import (
    CLUSTER_UID,
    CONTEXT,
    EXTRA_KEY,
    EXTRA_VALUE,
    GROUP,
    NAMESPACE,
    NAMESPACE_UID,
    USERNAME,
    load_contract_module,
    valid_profile_data,
    write_yaml,
)

OTHER_NAMESPACE = "other-namespace"
OTHER_USERNAME = "system:serviceaccount:example:other"
ALT_EXTRA_VALUE = "example-principal-alt"
REVIEW_FIELDS = ("api_group", "resource", "verb", "namespace", "subresource", "name")


class ProfileFixture(NamedTuple):
    profile: Any
    path: Path


class FakeCoreApi:
    def __init__(
        self,
        *,
        cluster_uid: str = CLUSTER_UID,
        namespace_name: str = NAMESPACE,
        namespace_uid: str = NAMESPACE_UID,
    ) -> None:
        self.namespaces = {
            "kube-system": _namespace("kube-system", cluster_uid),
            namespace_name: _namespace(namespace_name, namespace_uid),
        }
        self.reads: list[str] = []
        self.write_calls: list[str] = []

    def read_namespace(self, name: str, **kwargs: Any) -> Any:
        del kwargs
        self.reads.append(name)
        if name not in self.namespaces:
            raise ApiException(status=404, reason="Not Found")
        return self.namespaces[name]

    def __getattr__(self, name: str) -> Any:
        if name.startswith(("create_", "delete_", "patch_", "replace_")):

            def record_write(*args: Any, **kwargs: Any) -> None:
                del args, kwargs
                self.write_calls.append(name)

            return record_write
        raise AttributeError(name)


class FakeAuthenticationApi:
    def __init__(self, response: object, error: Exception | None = None) -> None:
        self.response = response
        self.error = error
        self.calls = 0

    def create_self_subject_review(self, *args: Any, **kwargs: Any) -> object:
        del args, kwargs
        self.calls += 1
        if self.error is not None:
            raise self.error
        return self.response


class FakeAuthorizationApi:
    def __init__(
        self,
        *,
        denied: tuple[object, ...] | None = None,
        outcome: str = "allowed",
    ) -> None:
        self.denied = denied
        self.outcome = outcome
        self.calls: list[tuple[object, ...]] = []

    def create_self_subject_access_review(self, *args: Any, **kwargs: Any) -> object:
        del kwargs
        body = args[0] if args else None
        assert body is not None
        attributes = body.spec.resource_attributes
        review = (
            attributes.group or "",
            attributes.resource,
            attributes.verb,
            attributes.namespace,
            attributes.subresource,
            attributes.name,
        )
        self.calls.append(review)
        if self.outcome == "error":
            raise RuntimeError("example transport failure")
        if self.outcome == "malformed":
            return object()
        return client.V1SelfSubjectAccessReview(
            spec=client.V1SelfSubjectAccessReviewSpec(),
            status=client.V1SubjectAccessReviewStatus(allowed=review != self.denied),
        )


def _namespace(name: str, uid: str) -> client.V1Namespace:
    return client.V1Namespace(metadata=client.V1ObjectMeta(name=name, uid=uid))


def _self_subject_review(
    *,
    username: str = USERNAME,
    groups: list[str] | None = None,
    extra: dict[str, list[str]] | None = None,
) -> client.V1SelfSubjectReview:
    return client.V1SelfSubjectReview(
        status=client.V1SelfSubjectReviewStatus(
            user_info=client.V1UserInfo(
                username=username,
                groups=[GROUP] if groups is None else groups,
                extra={EXTRA_KEY: [EXTRA_VALUE]} if extra is None else extra,
            )
        )
    )


def _profile_fixture(
    tmp_path: Path, mutate: Callable[[dict[str, Any]], None] | None = None
) -> ProfileFixture:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    data = valid_profile_data(state_dir)
    valid_until = datetime.now(UTC) + timedelta(days=1)
    data["valid_until"] = valid_until.isoformat().replace("+00:00", "Z")
    if mutate is not None:
        mutate(data)
    kubeconfig = Path(data["credentials"]["kubeconfig"]["path"])
    kubeconfig.write_text(
        "apiVersion: v1\n"
        f"current-context: {CONTEXT}\n"
        "contexts:\n"
        f"- name: {CONTEXT}\n"
        "  context: {cluster: example-cluster, user: example-user}\n"
        "clusters:\n"
        "- name: example-cluster\n"
        "  cluster: {server: 'https://example.invalid'}\n"
        "users:\n"
        "- name: example-user\n"
        "  user: {}\n",
        encoding="utf-8",
    )
    path = write_yaml(tmp_path / "environment.yaml", data)
    module = load_contract_module("kimera.application.config.environment_profile")
    return ProfileFixture(module.load_environment_profile(path, admission="experiment"), path)


def _profile(tmp_path: Path, mutate: Callable[[dict[str, Any]], None] | None = None) -> Any:
    return _profile_fixture(tmp_path, mutate).profile


def _preflight() -> Any:
    return load_contract_module("kimera.container.environment.preflight")


def _verifier(
    profile: Any,
    *,
    core: FakeCoreApi | None = None,
    authentication: FakeAuthenticationApi | None = None,
    authorization: FakeAuthorizationApi | None = None,
    admission: str = "experiment",
    tenant_binding: Callable[[], bool] | None = None,
) -> Any:
    return _preflight().PreflightVerifier(
        profile=profile,
        core_api=core or FakeCoreApi(),
        authentication_api=authentication or FakeAuthenticationApi(_self_subject_review()),
        authorization_api=authorization or FakeAuthorizationApi(),
        admission=admission,
        tenant_binding=tenant_binding or (lambda: True),
    )


def _matrix_tuple(review: Any) -> tuple[object, ...]:
    return tuple(getattr(review, field) for field in REVIEW_FIELDS)


def _expected_matrix() -> dict[str, set[tuple[object, ...]]]:
    lock_suffix = hashlib.sha256((CLUSTER_UID + NAMESPACE_UID).encode()).hexdigest()[:32]
    lock_name = f"kimera-run-lock-{lock_suffix}"

    def review(
        group: str,
        resource: str,
        verb: str,
        namespace: str | None = NAMESPACE,
        name: str | None = None,
    ) -> tuple[object, ...]:
        return (group, resource, verb, namespace, None, name)

    return {
        "mutate_deployment": {review("apps", "deployments", "patch")},
        "mutate_network_policy": {
            review("networking.k8s.io", "networkpolicies", "create"),
            review("networking.k8s.io", "networkpolicies", "delete"),
        },
        "mutate_rbac": {
            review("rbac.authorization.k8s.io", "roles", "create"),
            review("rbac.authorization.k8s.io", "roles", "delete"),
            review("rbac.authorization.k8s.io", "rolebindings", "create"),
            review("rbac.authorization.k8s.io", "rolebindings", "delete"),
            review("", "serviceaccounts", "create"),
            review("", "serviceaccounts", "delete"),
            review("apps", "deployments", "patch"),
        },
        "mutate_namespace": {review("", "namespaces", "patch", None, NAMESPACE)},
        "run_probe_pod": {
            review("", "pods", "create"),
            review("", "pods", "delete"),
        },
        "guard_lock": {
            review("", "configmaps", "create"),
            review("", "configmaps", "get"),
            review("", "configmaps", "update", NAMESPACE, lock_name),
            review("", "configmaps", "delete", NAMESPACE, lock_name),
        },
        "guard_baseline_probe": {
            review("", "pods", "create"),
            review("", "pods", "delete"),
        },
        "guard_baseline_inventory": {
            review("apps", "deployments", "get"),
            review("apps", "deployments", "list"),
            review("networking.k8s.io", "networkpolicies", "get"),
            review("networking.k8s.io", "networkpolicies", "list"),
            review("", "serviceaccounts", "get"),
            review("", "serviceaccounts", "list"),
            review("rbac.authorization.k8s.io", "roles", "get"),
            review("rbac.authorization.k8s.io", "roles", "list"),
            review("rbac.authorization.k8s.io", "rolebindings", "get"),
            review("rbac.authorization.k8s.io", "rolebindings", "list"),
            review("", "namespaces", "get", None),
        },
    }


def _server_dry_run_decision(
    fixture: ProfileFixture,
    *,
    lock: dict[str, object] | None,
    local_state: dict[str, object] | None,
    binding: Callable[[], bool],
) -> Any:
    session = load_contract_module("kimera.container.environment.session")
    digest = hashlib.sha256(fixture.path.read_bytes()).hexdigest()
    return session.evaluate_server_dry_run(
        profile_digest=digest,
        lock=lock,
        local_state=local_state,
        authenticated_username=USERNAME,
        tenant_binding=binding,
    )


def test_exact_environment_identity_passes_preflight(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    core = FakeCoreApi()

    verified = _verifier(profile, core=core).verify_environment_identity(
        target_namespace=NAMESPACE,
        selected_context_exists=True,
    )

    assert verified.cluster_uid == CLUSTER_UID
    assert verified.namespace_name == NAMESPACE
    assert verified.namespace_uid == NAMESPACE_UID
    assert sorted(core.reads) == sorted(["kube-system", NAMESPACE])
    assert core.write_calls == []


@pytest.mark.parametrize(
    ("field", "core_kwargs", "context_exists"),
    [
        ("kubeconfig context", {}, False),
        (
            "cluster UID",
            {"cluster_uid": "00000000-0000-0000-0000-000000000003"},
            True,
        ),
        ("namespace name", {"namespace_name": OTHER_NAMESPACE}, True),
        (
            "namespace UID",
            {"namespace_uid": "00000000-0000-0000-0000-000000000003"},
            True,
        ),
    ],
    ids=lambda value: str(value),
)
def test_environment_identity_mismatch_fails_before_writes(
    tmp_path: Path,
    field: str,
    core_kwargs: dict[str, str],
    context_exists: bool,
) -> None:
    del field
    profile = _profile(tmp_path)
    core = FakeCoreApi(**core_kwargs)

    with pytest.raises(_preflight().PreflightDenied):
        _verifier(profile, core=core).verify_environment_identity(
            target_namespace=NAMESPACE,
            selected_context_exists=context_exists,
        )

    assert core.write_calls == []


def test_operation_targeting_another_namespace_is_denied(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    core = FakeCoreApi()

    with pytest.raises(_preflight().PreflightDenied):
        _verifier(profile, core=core).verify_environment_identity(
            target_namespace=OTHER_NAMESPACE,
            selected_context_exists=True,
        )

    assert core.write_calls == []


def test_recreated_namespace_is_not_the_authorized_namespace(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    core = FakeCoreApi(namespace_uid="00000000-0000-0000-0000-000000000003")

    with pytest.raises(_preflight().PreflightDenied):
        _verifier(profile, core=core).verify_environment_identity(
            target_namespace=NAMESPACE,
            selected_context_exists=True,
        )

    assert core.write_calls == []


def test_exact_caller_matches(tmp_path: Path) -> None:
    def exact_set(data: dict[str, Any]) -> None:
        data["caller"]["extra"] = {EXTRA_KEY: [EXTRA_VALUE, ALT_EXTRA_VALUE]}

    profile = _profile(tmp_path, exact_set)
    authentication = FakeAuthenticationApi(
        _self_subject_review(extra={EXTRA_KEY: [ALT_EXTRA_VALUE, EXTRA_VALUE]})
    )

    verified = _verifier(profile, authentication=authentication).verify_caller()

    assert verified.username == USERNAME
    assert authentication.calls == 1


@pytest.mark.parametrize(
    "case",
    [
        "username",
        "extra value",
        "missing group",
        "uppercase key",
        "key collision",
        "duplicate value",
    ],
)
def test_caller_mismatch_fails_closed(tmp_path: Path, case: str) -> None:
    response = {
        "username": _self_subject_review(username=OTHER_USERNAME),
        "extra value": _self_subject_review(extra={EXTRA_KEY: [ALT_EXTRA_VALUE]}),
        "missing group": _self_subject_review(groups=[]),
        "uppercase key": _self_subject_review(extra={EXTRA_KEY.upper(): [EXTRA_VALUE]}),
        "key collision": _self_subject_review(
            extra={EXTRA_KEY: [EXTRA_VALUE], EXTRA_KEY.upper(): [EXTRA_VALUE]}
        ),
        "duplicate value": _self_subject_review(extra={EXTRA_KEY: [EXTRA_VALUE, EXTRA_VALUE]}),
    }[case]
    profile = _profile(tmp_path)

    with pytest.raises(_preflight().PreflightDenied):
        _verifier(profile, authentication=FakeAuthenticationApi(response)).verify_caller()


def test_additional_unconfigured_groups_do_not_fail_verification(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    authentication = FakeAuthenticationApi(
        _self_subject_review(groups=[GROUP, "system:authenticated"])
    )

    verified = _verifier(profile, authentication=authentication).verify_caller()

    assert verified.username == USERNAME


def test_different_username_cannot_join_despite_matching_predicates(tmp_path: Path) -> None:
    def extra_only(data: dict[str, Any]) -> None:
        data["caller"].pop("username")
        data["caller"]["groups"] = []

    profile = _profile(tmp_path, extra_only)
    authentication = FakeAuthenticationApi(_self_subject_review(username=OTHER_USERNAME, groups=[]))

    with pytest.raises(_preflight().PreflightDenied):
        _verifier(profile, authentication=authentication).verify_caller(
            run_creator_username=USERNAME
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("username", "arn:aws:iam::000000000000:role/example"),
        ("username", "system:serviceaccount:example:*"),
        ("extra_key", "example.com/*"),
        ("groups", ["*"]),
    ],
)
def test_parsed_role_identity_is_not_accepted(tmp_path: Path, field: str, value: object) -> None:
    def invalidate(data: dict[str, Any]) -> None:
        if field == "extra_key":
            data["caller"]["extra"] = {str(value): [EXTRA_VALUE]}
        else:
            data["caller"][field] = value

    profile_module = load_contract_module("kimera.application.config.environment_profile")

    with pytest.raises(profile_module.ProfileValidationError):
        _profile_fixture(tmp_path, invalidate)


@pytest.mark.parametrize(
    "failure", ["error", "unsupported", "no status", "no user info", "wrong type"]
)
def test_self_subject_review_failure_fails_closed(tmp_path: Path, failure: str) -> None:
    responses: dict[str, object] = {
        "no status": client.V1SelfSubjectReview(),
        "no user info": client.V1SelfSubjectReview(status=client.V1SelfSubjectReviewStatus()),
        "wrong type": object(),
    }
    errors: dict[str, Exception | None] = {
        "error": RuntimeError("example transport failure"),
        "unsupported": ApiException(status=404, reason="Not Found"),
    }
    authentication = FakeAuthenticationApi(
        responses.get(failure, _self_subject_review()),
        error=errors.get(failure),
    )
    profile = _profile(tmp_path)

    with pytest.raises(_preflight().PreflightDenied):
        _verifier(profile, authentication=authentication).verify_caller()


def test_all_required_permissions_are_present(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    preflight = _preflight()
    matrix = preflight.permission_matrix(profile)
    actual_matrix = {
        key: {_matrix_tuple(review) for review in reviews} for key, reviews in matrix.items()
    }
    expected_matrix = _expected_matrix()
    authorization = FakeAuthorizationApi()

    _verifier(profile, authorization=authorization).verify_permissions()

    assert actual_matrix == expected_matrix
    assert set(authorization.calls) == set().union(*expected_matrix.values())


@pytest.mark.parametrize("outcome", ["denied", "error", "malformed"])
def test_one_missing_permission_blocks_the_run(tmp_path: Path, outcome: str) -> None:
    profile = _profile(tmp_path)
    denied = ("apps", "deployments", "patch", NAMESPACE, None, None)
    authorization = FakeAuthorizationApi(
        denied=denied if outcome == "denied" else None,
        outcome="allowed" if outcome == "denied" else outcome,
    )

    with pytest.raises(_preflight().PreflightDenied):
        _verifier(profile, authorization=authorization).verify_permissions()


def test_server_side_dry_run_is_guarded_but_stateless(tmp_path: Path) -> None:
    fixture = _profile_fixture(tmp_path)
    binding_calls: list[str] = []

    def binding() -> bool:
        binding_calls.append("verify")
        return True

    decision = _server_dry_run_decision(
        fixture,
        lock=None,
        local_state=None,
        binding=binding,
    )

    assert binding_calls == ["verify"]
    assert decision.allowed is True
    assert decision.opens_run is False
    assert decision.joins_run is False
    assert decision.writes_journal_operation is False
    assert decision.consumes_budget is False


def test_server_side_dry_run_is_denied_during_an_incompatible_run(tmp_path: Path) -> None:
    fixture = _profile_fixture(tmp_path)
    session = load_contract_module("kimera.container.environment.session")

    with pytest.raises(session.SessionDenied):
        _server_dry_run_decision(
            fixture,
            lock={"profile_digest": "f" * 64, "phase": "open"},
            local_state={"run_creator_username": USERNAME, "consistent": True},
            binding=lambda: True,
        )


def test_server_side_dry_run_verifies_tenant_freshness(tmp_path: Path) -> None:
    fixture = _profile_fixture(tmp_path)
    session = load_contract_module("kimera.container.environment.session")
    binding_calls: list[str] = []

    def stale_binding() -> bool:
        binding_calls.append("verify")
        return False

    with pytest.raises(session.SessionDenied):
        _server_dry_run_decision(
            fixture,
            lock=None,
            local_state=None,
            binding=stale_binding,
        )

    assert binding_calls == ["verify"]


def test_recovery_admission_skips_tenant_freshness(tmp_path: Path) -> None:
    profile = _profile(tmp_path)
    binding_calls: list[str] = []

    def unavailable_binding() -> bool:
        binding_calls.append("verify")
        return False

    core = FakeCoreApi()
    authentication = FakeAuthenticationApi(_self_subject_review())
    authorization = FakeAuthorizationApi()
    verifier = _verifier(
        profile,
        core=core,
        authentication=authentication,
        authorization=authorization,
        admission="recovery",
        tenant_binding=unavailable_binding,
    )

    verifier.verify(target_namespace=NAMESPACE)

    assert binding_calls == []
    assert sorted(core.reads) == sorted(["kube-system", NAMESPACE])
    assert authentication.calls == 1
    assert authorization.calls
