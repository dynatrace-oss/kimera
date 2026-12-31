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
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2
import pytest

from tests.environment_guard.support import (
    CLUSTER_UID,
    DT_AUTH_ENV,
    NAMESPACE,
    TENANT_ORIGIN,
    load_contract_module,
)

FIXTURE_PATH = (
    Path(__file__).parents[1]
    / "fixtures"
    / "environment_guard"
    / "entities"
    / "fresh_entities.json"
)
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CLUSTER_SELECTOR = f'type("KUBERNETES_CLUSTER"),kubernetesClusterId("{CLUSTER_UID}")'
NAMESPACE_SELECTOR = f'type("CLOUD_APPLICATION_NAMESPACE"),entityName.equals("{NAMESPACE}")'
ENTITY_FIELDS = "+lastSeenTms,+properties,+toRelationships,+fromRelationships"


class EntitiesWire:
    def __init__(self, mode: str = "fresh") -> None:
        self.mode = mode
        self.cluster_pages = deepcopy(FIXTURE["cluster_pages"])
        self.namespace_pages = deepcopy(FIXTURE["namespace_pages"])
        self.requests: list[httpx2.Request] = []
        self.params: list[dict[str, str]] = []
        self._apply_mode()

    async def respond(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        self.params.append(dict(request.url.params))
        if self.mode == "redirect":
            return httpx2.Response(302, headers={"location": f"{TENANT_ORIGIN}/moved"})
        if self.mode == "http 401":
            return httpx2.Response(401, json={"error": "example unauthorized"})
        if self.mode == "http 403":
            return httpx2.Response(403, json={"error": "example forbidden"})
        if self.mode == "unavailable api":
            return httpx2.Response(503, json={"error": "example unavailable"})
        if self.mode == "malformed entities response":
            return httpx2.Response(200, json={"unexpected": []})

        params = dict(request.url.params)
        page_key = params.get("nextPageKey")
        if page_key == "cluster-page-2":
            page = self.cluster_pages[1]
        elif page_key == "namespace-page-2":
            page = self.namespace_pages[1]
        elif params.get("entitySelector") == CLUSTER_SELECTOR:
            page = self.cluster_pages[0]
        elif params.get("entitySelector") == NAMESPACE_SELECTOR:
            page = self.namespace_pages[0]
        else:
            return httpx2.Response(400, json={"error": "unexpected selector"})
        return httpx2.Response(200, json=page)

    def _apply_mode(self) -> None:
        cluster_entity = self.cluster_pages[1]["entities"][0]
        namespace_entity = self.namespace_pages[1]["entities"][0]
        stale = FIXTURE["now_ms"] - (FIXTURE["max_entity_age_seconds"] + 1) * 1000
        if self.mode == "no matching cluster entity":
            self.cluster_pages[1]["entities"] = []
        elif self.mode == "a stale cluster entity":
            cluster_entity["lastSeenTms"] = stale
        elif self.mode == "no matching namespace entity":
            self.namespace_pages[1]["entities"] = []
        elif self.mode == "a stale namespace entity":
            namespace_entity["lastSeenTms"] = stale
        elif self.mode == "multiple matching cluster entities":
            duplicate = deepcopy(cluster_entity)
            duplicate["entityId"] = "KUBERNETES_CLUSTER-000000000004"
            self.cluster_pages[1]["entities"].append(duplicate)
        elif self.mode == "multiple matching namespace entities":
            duplicate = deepcopy(namespace_entity)
            duplicate["entityId"] = "CLOUD_APPLICATION_NAMESPACE-000000000005"
            self.namespace_pages[1]["entities"].append(duplicate)
        elif self.mode == "namespace entity without cluster relationship":
            namespace_entity["properties"].pop("kubernetesClusterId")
            namespace_entity["toRelationships"] = {}
            namespace_entity["fromRelationships"] = {}


def _wire(monkeypatch: pytest.MonkeyPatch, mode: str = "fresh") -> EntitiesWire:
    wire = EntitiesWire(mode)

    async def respond(_: httpx2.AsyncHTTPTransport, request: httpx2.Request) -> httpx2.Response:
        return await wire.respond(request)

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", respond)
    return wire


def _verify() -> Any:
    entities = load_contract_module("kimera.container.integrations.dynatrace.entities_client")
    now = datetime.fromtimestamp(FIXTURE["now_ms"] / 1000, UTC)
    return asyncio.run(
        entities.verify_tenant_binding(
            origin=TENANT_ORIGIN,
            token_env=DT_AUTH_ENV,
            cluster_uid=CLUSTER_UID,
            namespace=NAMESPACE,
            max_entity_age_seconds=FIXTURE["max_entity_age_seconds"],
            now=now,
        )
    )


def test_fresh_cluster_and_namespace_entities_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(DT_AUTH_ENV, FIXTURE["token"])
    wire = _wire(monkeypatch)

    result = _verify()

    assert result.status == "ok"
    assert len(wire.requests) == 4
    for request in wire.requests:
        assert request.method == "GET"
        assert request.url.scheme == "https"
        assert request.url.host == "example.invalid"
        assert request.url.path == "/api/v2/entities"
        assert request.headers["authorization"] == f"Bearer {FIXTURE['token']}"

    initial = [params for params in wire.params if "nextPageKey" not in params]
    continuations = [params for params in wire.params if "nextPageKey" in params]
    assert len(initial) == 2
    assert {params["entitySelector"] for params in initial} == {
        CLUSTER_SELECTOR,
        NAMESPACE_SELECTOR,
    }
    assert {params["fields"] for params in initial} == {ENTITY_FIELDS}
    assert len(continuations) == 2
    assert {tuple(params) for params in continuations} == {("nextPageKey",)}
    assert {params["nextPageKey"] for params in continuations} == {
        "cluster-page-2",
        "namespace-page-2",
    }


@pytest.mark.parametrize(
    "failure",
    [
        "missing token environment variable",
        "http 401",
        "http 403",
        "unavailable api",
        "malformed entities response",
        "no matching cluster entity",
        "a stale cluster entity",
        "no matching namespace entity",
        "a stale namespace entity",
        "multiple matching cluster entities",
        "multiple matching namespace entities",
        "namespace entity without cluster relationship",
        "redirect",
    ],
)
def test_tenant_binding_failure_fails_closed(monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    if failure != "missing token environment variable":
        monkeypatch.setenv(DT_AUTH_ENV, FIXTURE["token"])
    else:
        monkeypatch.delenv(DT_AUTH_ENV, raising=False)
    wire = _wire(monkeypatch, failure)

    result = _verify()

    assert result.status != "ok"
    if failure == "missing token environment variable":
        assert wire.requests == []
    if failure == "redirect":
        assert wire.requests
        assert all(request.url.path == "/api/v2/entities" for request in wire.requests)
