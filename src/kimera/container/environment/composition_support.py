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

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from kimera.core import policy


class CompositionDeniedError(RuntimeError):
    """Guarded runtime composition failed closed before mutation admission completed."""


class LocalMutationPolicy:
    """Adapt the repository's local mutation policy to the writer-facing port."""

    def __init__(self, *, namespace: str) -> None:
        """Configure the authorized namespace used in every local decision."""
        self._namespace = namespace

    def authorize(
        self, write_class: str, family: str | None = None, recovery: bool = False
    ) -> policy.Decision:
        """Apply the local family policy while admitting guard machinery itself."""
        del recovery
        if write_class == "guard-infrastructure":
            return policy.Decision(True, "guard infrastructure allowed")
        if family is None:
            return policy.Decision(False, "mutation family is required")
        return policy.mutation_decision(family, self._namespace, 1)


def validate_client_selection(
    kubernetes_client: Any, *, namespace: str, credential_kwargs: dict[str, Any]
) -> None:
    """Require an explicitly supplied client to use the profile-selected credentials."""
    if getattr(kubernetes_client, "namespace", None) != namespace:
        raise ValueError("client namespace does not match the environment profile")
    expected = {
        "kubeconfig_path": credential_kwargs.get("kubeconfig_path"),
        "context": credential_kwargs.get("context"),
        "force_in_cluster": bool(credential_kwargs.get("force_in_cluster", False)),
    }
    construction_kwargs = getattr(kubernetes_client, "kwargs", None)
    for field, expected_value in expected.items():
        if hasattr(kubernetes_client, field):
            actual = getattr(kubernetes_client, field)
        elif isinstance(construction_kwargs, dict) and field in construction_kwargs:
            actual = construction_kwargs[field]
        else:
            raise ValueError("client credential selection is not observable")
        if field == "kubeconfig_path" and actual is not None:
            actual = str(actual)
        if field == "force_in_cluster":
            actual = bool(actual)
        if actual != expected_value:
            raise ValueError("client credential selection does not match the environment profile")


def default_tenant_binding(profile: Any, clock: Callable[[], datetime]) -> Callable[[], bool]:
    """Build the production Dynatrace freshness-binding callable for one profile."""

    def check() -> bool:
        from ..integrations.dynatrace.entities_client import verify_tenant_binding

        result = asyncio.run(
            verify_tenant_binding(
                origin=profile.dynatrace.origin,
                token_env=profile.dynatrace.token_env,
                cluster_uid=profile.cluster.uid,
                namespace=profile.namespace.name,
                max_entity_age_seconds=profile.dynatrace.max_entity_age_seconds,
                now=clock(),
            )
        )
        return result.status == "ok"

    return check


def aware_now(clock: Callable[[], datetime]) -> datetime:
    """Return the clock value normalized to UTC, rejecting naive values."""
    now = clock()
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("composition clock must return an aware datetime")
    return now.astimezone(UTC)


def parse_instant(value: object) -> datetime | None:
    """Parse an aware RFC 3339 datetime, returning None for malformed input."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)
