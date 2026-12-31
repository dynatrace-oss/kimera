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

import json
from collections.abc import Mapping
from copy import copy
from time import monotonic
from typing import TypeAlias, cast

from kubernetes.client import ApiClient, CustomObjectsApi
from kubernetes.client.exceptions import ApiException
from pydantic import JsonValue, TypeAdapter
from urllib3 import HTTPResponse, PoolManager, Timeout
from urllib3.exceptions import HTTPError
from urllib3.response import BaseHTTPResponse

from kimera.container.integrations.trivy_importer import _invalid_constant, _object

from .models import NAME, RelevancyRequest

GROUP = "spdx.softwarecomposition.kubescape.io"
VERSION = "v1beta1"
ROLLUP = "vulnerabilitysummaries"
SUMMARY = "vulnerabilitymanifestsummaries"
MANIFEST = "vulnerabilitymanifests"
PROFILE = "containerprofiles"
SBOM = "sbomsyftfiltereds"
KINDS = {
    ROLLUP: "VulnerabilitySummary",
    SUMMARY: "VulnerabilityManifestSummary",
    MANIFEST: "VulnerabilityManifest",
    PROFILE: "ContainerProfile",
    SBOM: "SBOMSyftFiltered",
}
Doc: TypeAlias = dict[str, JsonValue]
_DOCUMENT = TypeAdapter(Doc)


def _count(value: JsonValue) -> int:
    if isinstance(value, list):
        return len(value) + sum(map(_count, value))
    return sum(map(_count, value.values())) if isinstance(value, dict) else 0


def mapping(value: JsonValue | None) -> Doc:
    """Return a wire object without coercing scalars or arrays."""
    return value if isinstance(value, dict) else {}


class _SingleGet(PoolManager):
    def __init__(self, pool: PoolManager, deadline: float) -> None:
        super().__init__()
        self.pool = pool
        self.deadline = deadline

    def request(
        self,
        method: str,
        url: str,
        body: object = None,
        fields: object = None,
        headers: Mapping[str, str] | None = None,
        json: object = None,
        **_: object,
    ) -> BaseHTTPResponse:
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError
        if method != "GET" or body is not None or fields or json is not None:
            raise ValueError("unexpected SDK method")
        response = self.pool.request(
            method,
            url,
            headers=headers,
            redirect=False,
            retries=False,
            preload_content=False,
            timeout=Timeout(total=remaining),
        )
        if response.status != 200:
            response.close()
            response.release_conn()
            raise ValueError(f"HTTP {response.status}")
        return response


class Reads:
    """Budgets shared by all named resources in one assessment."""

    def __init__(self, client: ApiClient, request: RelevancyRequest) -> None:
        """Bind reads to the supplied SDK client and namespace allowlist."""
        self.request = request
        self.deadline = monotonic() + request.timeout_seconds
        # Scope transport controls to this read while preserving the caller's TLS, auth and pool.
        sdk = copy(client)
        sdk.rest_client = copy(client.rest_client)
        sdk.rest_client.configuration = copy(client.configuration)
        sdk.rest_client.configuration.client_go_retries = False
        sdk.rest_client.pool_manager = _SingleGet(client.rest_client.pool_manager, self.deadline)
        self.api = CustomObjectsApi(sdk)
        self.bytes = request.max_bytes
        self.records = request.max_records
        self.calls = 0
        self.documents: dict[str, Doc] = {}
        self.gaps: list[str] = []

    def rows(self, value: JsonValue | None, path: str) -> tuple[list[JsonValue], bool]:
        """Distinguish a missing array from a complete empty array."""
        if not isinstance(value, list):
            self.gaps.append(f"{path}: missing or invalid list")
            return [], False
        return value, True

    def get(self, resource: str, ns: JsonValue | None, name: JsonValue | None) -> tuple[str, Doc]:
        """Read one JSON object with the SDK's authentication and configured TLS transport."""
        key = f"{ns}/{resource}/{name}"
        if (
            resource not in KINDS
            or not isinstance(ns, str)
            or ns not in self.request.allowed_namespaces
            or not isinstance(name, str)
            or len(name) > 253
            or not NAME.fullmatch(name)
        ):
            self.gaps.append(f"{key}: outside scope or invalid reference")
            return key, {}
        if (
            self.calls >= self.request.max_reads
            or not self.request.max_records
            or self.bytes <= 0
            or monotonic() >= self.deadline
        ):
            self.gaps.append(f"{key}: read budget exhausted")
            return key, {}
        self.calls += 1
        try:
            response = cast(
                HTTPResponse,
                self.api.get_namespaced_custom_object(
                    GROUP,
                    VERSION,
                    ns,
                    resource,
                    name,
                    _preload_content=False,
                    _request_timeout=self.deadline - monotonic(),
                ),
            )
            try:
                if response.headers.get("Content-Encoding", "identity") != "identity":
                    raise ValueError("unexpected content encoding")
                body = bytearray()
                while monotonic() < self.deadline:
                    chunk = response.read1(min(self.bytes + 1, 65536), decode_content=False)
                    if not chunk:
                        break
                    self.bytes -= len(chunk)
                    if self.bytes < 0:
                        raise ValueError("byte limit")
                    body.extend(chunk)
                if monotonic() >= self.deadline:
                    raise TimeoutError
            finally:
                response.close()
                response.release_conn()
            value = _DOCUMENT.validate_python(
                json.loads(body, object_pairs_hook=_object, parse_constant=_invalid_constant)
            )
            meta = mapping(value.get("metadata"))
            if not (
                value.get("apiVersion") == f"{GROUP}/{VERSION}"
                and value.get("kind") == KINDS[resource]
                and meta.get("name") == name
                and meta.get("namespace", ns if resource == ROLLUP and ns == name else None) == ns
            ):
                raise ValueError("object identity mismatch")
            count = _count(value)
            if count > self.records:
                raise ValueError("record limit")
            self.records -= count
            if monotonic() >= self.deadline:
                raise TimeoutError
            self.documents[key] = value
            return key, value
        except (ApiException, HTTPError, OSError, ValueError, RecursionError) as exc:
            # Transport errors can contain credentials. Only local validation reasons are returned.
            reason = str(exc) if type(exc) is ValueError else type(exc).__name__
            self.gaps.append(f"{key}: {reason}")
            return key, {}
