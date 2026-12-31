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
import json
import math
import os
from collections.abc import Callable
from datetime import datetime
from time import monotonic
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx2
from pydantic import BaseModel, ConfigDict, Field

__all__ = ["TenantBindingResult", "verify_tenant_binding"]

_Status = Literal["ok", "empty", "denied", "unavailable", "invalid"]

_ENTITY_FIELDS = "+lastSeenTms,+properties,+toRelationships,+fromRelationships"
_DEADLINE_SECONDS = 15.0
_CLUSTER_TYPE = "KUBERNETES_CLUSTER"
_NAMESPACE_TYPE = "CLOUD_APPLICATION_NAMESPACE"


class TenantBindingResult(BaseModel):
    """Outcome of the tenant freshness binding. Only ``ok`` authorizes a run."""

    model_config = ConfigDict(frozen=True)
    status: _Status
    reason: str


class _Relationship(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True)
    id: str
    type: str


class _Entity(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True)
    entity_id: str = Field(alias="entityId")
    type: str
    display_name: str = Field(alias="displayName")
    last_seen_tms: int = Field(alias="lastSeenTms")
    properties: dict[str, Any] = Field(default_factory=dict)
    to_relationships: dict[str, list[_Relationship]] = Field(
        default_factory=dict, alias="toRelationships"
    )
    from_relationships: dict[str, list[_Relationship]] = Field(
        default_factory=dict, alias="fromRelationships"
    )


class _Page(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True)
    entities: list[_Entity]
    total_count: int | None = Field(default=None, alias="totalCount")
    page_size: int | None = Field(default=None, alias="pageSize")
    next_page_key: str | None = Field(default=None, alias="nextPageKey")


def _failure(status: _Status, reason: str) -> TenantBindingResult:
    return TenantBindingResult(status=status, reason=reason)


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _not_json(_: str) -> None:
    raise ValueError("nonfinite JSON number")


def _finite(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("nonfinite JSON number")
    return value


def _cluster_selector(cluster_uid: str) -> str:
    return f'type("{_CLUSTER_TYPE}"),kubernetesClusterId("{cluster_uid}")'


def _namespace_selector(namespace: str) -> str:
    return f'type("{_NAMESPACE_TYPE}"),entityName.equals("{namespace}")'


async def _fetch_page(
    client: httpx2.AsyncClient, url: str, params: dict[str, str]
) -> _Page | TenantBindingResult:
    response = await client.get(url, params=params)
    status = response.status_code
    if status in (401, 403):
        return _failure("denied", f"http_{status}")
    if 300 <= status < 400:
        return _failure("unavailable", "redirect")
    if status != 200:
        return _failure("unavailable", f"http_{status}")
    try:
        payload = json.loads(
            response.text, object_pairs_hook=_unique, parse_constant=_not_json, parse_float=_finite
        )
        return _Page.model_validate(payload)
    except ValueError:
        return _failure("invalid", "invalid_response")


async def _fetch_entities(
    client: httpx2.AsyncClient, url: str, selector: str
) -> list[_Entity] | TenantBindingResult:
    entities: list[_Entity] = []
    params = {"entitySelector": selector, "fields": _ENTITY_FIELDS}
    seen_keys: set[str] = set()
    while True:
        page = await _fetch_page(client, url, params)
        if isinstance(page, TenantBindingResult):
            return page
        entities.extend(page.entities)
        key = page.next_page_key
        if key is None:
            return entities
        if not key or key in seen_keys:
            return _failure("invalid", "paging_failure")
        seen_keys.add(key)
        # The Entities API requires every other parameter to be omitted on continuation.
        params = {"nextPageKey": key}


def _single_match(
    entities: list[_Entity],
    entity_type: str,
    matches: Callable[[_Entity], bool],
    not_found: str,
    ambiguous: str,
) -> _Entity | TenantBindingResult:
    survivors = [entity for entity in entities if entity.type == entity_type and matches(entity)]
    if not survivors:
        return _failure("empty", not_found)
    if len(survivors) > 1:
        return _failure("invalid", ambiguous)
    return survivors[0]


def _fresh(entity: _Entity, now_ms: float, max_entity_age_seconds: int) -> bool:
    # Inclusive bound: an entity exactly at the configured age is still fresh.
    return (now_ms - entity.last_seen_tms) / 1000 <= max_entity_age_seconds


def _linked(namespace_entity: _Entity, cluster_uid: str, cluster_entity_id: str) -> bool:
    # The linkage shape is unverified offline, so either the cluster-identifying
    # property or a relationship targeting the verified cluster entity suffices.
    if namespace_entity.properties.get("kubernetesClusterId") == cluster_uid:
        return True
    for relationships in (namespace_entity.to_relationships, namespace_entity.from_relationships):
        for entries in relationships.values():
            for entry in entries:
                if entry.type == _CLUSTER_TYPE and entry.id == cluster_entity_id:
                    return True
    return False


async def verify_tenant_binding(
    *,
    origin: str,
    token_env: str,
    cluster_uid: str,
    namespace: str,
    max_entity_age_seconds: int,
    now: datetime,
) -> TenantBindingResult:
    """Verify the tenant holds exactly one fresh cluster and namespace entity for the environment.

    Fail-closed: every transport, parsing, matching, freshness, and linkage failure
    returns a non-``ok`` result rather than raising.
    """
    token = os.environ.get(token_env)
    if not token:
        return _failure("denied", "missing_token")
    parts = urlsplit(origin)
    if parts.scheme != "https" or not parts.hostname:
        return _failure("invalid", "insecure_origin")

    deadline = monotonic() + _DEADLINE_SECONDS
    url = f"{origin.rstrip('/')}/api/v2/entities"

    async def check_deadline(_: httpx2.Request) -> None:
        if monotonic() >= deadline:
            raise TimeoutError

    try:
        async with asyncio.timeout(max(0.0, deadline - monotonic())):
            async with httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {token}"},
                timeout=httpx2.Timeout(_DEADLINE_SECONDS),
                follow_redirects=False,
                max_redirects=0,
                event_hooks={"request": [check_deadline]},
            ) as client:
                cluster_entities = await _fetch_entities(
                    client, url, _cluster_selector(cluster_uid)
                )
                if isinstance(cluster_entities, TenantBindingResult):
                    return cluster_entities
                namespace_entities = await _fetch_entities(
                    client, url, _namespace_selector(namespace)
                )
                if isinstance(namespace_entities, TenantBindingResult):
                    return namespace_entities
    except (TimeoutError, httpx2.TimeoutException):
        return _failure("unavailable", "local_deadline")
    except httpx2.TransportError:
        return _failure("unavailable", "transport_error")

    now_ms = now.timestamp() * 1000
    cluster = _single_match(
        cluster_entities,
        _CLUSTER_TYPE,
        lambda entity: entity.properties.get("kubernetesClusterId") == cluster_uid,
        "cluster_not_found",
        "ambiguous_cluster",
    )
    if isinstance(cluster, TenantBindingResult):
        return cluster
    if not _fresh(cluster, now_ms, max_entity_age_seconds):
        return _failure("invalid", "stale_cluster")

    # entityName.equals is case-insensitive server-side, so re-filter exactly.
    namespace_entity = _single_match(
        namespace_entities,
        _NAMESPACE_TYPE,
        lambda entity: entity.display_name == namespace,
        "namespace_not_found",
        "ambiguous_namespace",
    )
    if isinstance(namespace_entity, TenantBindingResult):
        return namespace_entity
    if not _fresh(namespace_entity, now_ms, max_entity_age_seconds):
        return _failure("invalid", "stale_namespace")
    if not _linked(namespace_entity, cluster_uid, cluster.entity_id):
        return _failure("invalid", "namespace_not_linked")
    return _failure("ok", "verified")
