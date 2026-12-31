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
from itertools import product

import pytest
from pydantic import ValidationError

SCOPE = {"source": "archive", "environment": "Tenant A "}
KINDS = (
    "vulnerability_findings",
    "runtime_events",
    "logs",
    "traces",
    "problems",
    "entity_topology",
    "query",
    "write_back",
)


def _declaration(**fields: object) -> dict[str, object]:
    return {**SCOPE, "version": " v1 ", "health": "healthy", "capabilities": ["logs"], **fields}


def test_preserve_the_capability_declaration() -> None:
    from kimera.domain.provider_capabilities import EvidenceKind, ProviderDescriptor, ProviderHealth

    limits = {"max_rows": 0, "max_bytes": 1000, "max_elapsed_ms": 50, "max_lookback_seconds": 3600}
    wire = _declaration(capabilities=list(KINDS), limits=limits)
    declared = ProviderDescriptor.model_validate_json(json.dumps(wire))
    assert declared.model_dump(exclude={"capabilities", "limits"}) == {
        **SCOPE,
        "version": " v1 ",
        "health": "healthy",
    }
    assert declared.health is ProviderHealth.HEALTHY
    assert set(EvidenceKind) == set(KINDS) == declared.capabilities
    assert all(isinstance(kind, EvidenceKind) for kind in declared.capabilities)
    assert declared.limits.model_dump() == limits
    unspecified = ProviderDescriptor.model_validate(_declaration(capabilities=[]))
    assert not unspecified.capabilities
    assert unspecified.limits.model_dump() == dict.fromkeys(limits)
    for key in limits:
        with pytest.raises(ValidationError, match="frozen"):
            setattr(declared.limits, key, 99)

    for field in ("source", "environment", "version", "health"):
        with pytest.raises(ValidationError):
            ProviderDescriptor.model_validate({k: v for k, v in wire.items() if k != field})
    invalid_descriptors: list[dict[str, object]] = [
        {"source": " \n"},
        {"environment": ""},
        {"version": "\t"},
        {"source": 17},
        {"health": "available"},
        {"capabilities": ["unlisted"]},
        {"capabilities": "logs"},
        {"capabilities": {"logs": False}},
        {"capabilities": [True]},
        {"query": True},
        {"limits": {"rows": 5}},
    ]
    invalid_descriptors.extend(
        {"limits": {key: value}} for key in limits for value in (-1, 0.5, True, "20")
    )
    for invalid in invalid_descriptors:
        with pytest.raises(ValidationError):
            ProviderDescriptor.model_validate(wire | invalid)
        with pytest.raises(ValidationError):
            ProviderDescriptor.model_validate_json(json.dumps(wire | invalid))
    for field, raw in (("source", b"archive"), ("health", b"healthy"), ("capabilities", [b"logs"])):
        with pytest.raises(ValidationError):
            ProviderDescriptor.model_validate(wire | {field: raw})


def test_isolate_provider_environments() -> None:
    from kimera.domain.provider_capabilities import (
        CapabilityRequest,
        ProviderDescriptor,
        ProviderRegistry,
        WorkflowCoverage,
    )

    supported = ["logs"]
    first = ProviderDescriptor.model_validate(_declaration(capabilities=supported))
    second = ProviderDescriptor.model_validate(
        _declaration(environment="Tenant A", capabilities=["traces"])
    )
    third = ProviderDescriptor.model_validate(
        _declaration(source="other", capabilities=["problems"])
    )
    entries = [first, second, third]
    with pytest.raises(ValueError, match="duplicate"):
        ProviderRegistry([*entries, first])
    registry = ProviderRegistry(entries)
    entries.clear()
    supported.append("query")
    for provider, expected in ((first, "logs"), (second, "traces"), (third, "problems")):
        request = CapabilityRequest.model_validate(
            {"source": provider.source, "environment": provider.environment, "optional": KINDS}
        )
        result = registry.negotiate(request)
        assert result.provider == provider
        assert result.available == {expected}
    for source, environment in (
        ("Archive", "Tenant A "),
        ("other", "Tenant A"),
        ("archive", "tenant a "),
    ):
        for field in ("required", "optional"):
            request = CapabilityRequest.model_validate(
                {"source": source, "environment": environment, field: ["logs"]}
            )
            result = registry.negotiate(request)
            assert result.provider is None
            assert result.coverage is WorkflowCoverage.UNAVAILABLE
            assert not result.available
            assert result.missing_required == request.required
            assert result.missing_optional == request.optional


def test_report_required_and_optional_gaps() -> None:
    from kimera.domain.provider_capabilities import (
        CapabilityRequest,
        ProviderDescriptor,
        ProviderRegistry,
    )

    descriptor = ProviderDescriptor.model_validate(_declaration(limits={"max_rows": 0}))
    registry = ProviderRegistry([descriptor])
    for required, optional, status, missing_required, missing_optional in (
        (["logs", "traces"], ["query"], "unavailable", {"traces"}, {"query"}),
        (["logs"], ["traces"], "degraded", set(), {"traces"}),
        ([], ["logs", "traces"], "degraded", set(), {"traces"}),
        (["traces"], ["logs"], "unavailable", {"traces"}, set()),
        (["logs"], [], "available", set(), set()),
    ):
        request = CapabilityRequest.model_validate_json(
            json.dumps({**SCOPE, "required": required, "optional": optional})
        )
        result = registry.negotiate(request)
        assert result.coverage.value == status
        assert result.available == {"logs"}
        assert result.missing_required == missing_required
        assert result.missing_optional == missing_optional
    invalid_requests: list[dict[str, object]] = [
        {},
        {"required": [], "optional": []},
        {"required": ["logs"], "optional": ["logs"]},
        {"required": ["unknown"]},
        {"optional": {"logs": False}},
        {"optional": "query"},
        {"required": ["logs"], "environment": "  "},
        {"optional": ["traces"], "source": ""},
        {"optional": ["logs"], "fallback": "all"},
    ]
    for invalid in invalid_requests:
        with pytest.raises(ValidationError):
            CapabilityRequest.model_validate({**SCOPE, **invalid})
        with pytest.raises(ValidationError):
            CapabilityRequest.model_validate_json(json.dumps({**SCOPE, **invalid}))
    request = CapabilityRequest.model_validate({**SCOPE, "required": ["logs"]})
    with pytest.raises(ValidationError):
        registry.negotiate(request.model_copy(update={"source": " "}))
    with pytest.raises(ValidationError):
        ProviderRegistry([descriptor.model_copy(update={"health": "unknown"})])


def test_negotiate_exact_evidence_without_substitution() -> None:
    from kimera.domain.provider_capabilities import (
        CapabilityRequest,
        ProviderDescriptor,
        ProviderRegistry,
    )

    for advertised, health in product(KINDS, ("healthy", "degraded", "unavailable")):
        registry = ProviderRegistry(
            [
                ProviderDescriptor.model_validate(
                    _declaration(capabilities=[advertised], health=health)
                )
            ]
        )
        for requested, field in product(KINDS, ("required", "optional")):
            request = CapabilityRequest.model_validate({**SCOPE, field: [requested]})
            result = registry.negotiate(request)
            assert result.provider is not None
            assert result.provider.health.value == health
            assert result.provider.capabilities == {advertised}
            usable = advertised == requested and health != "unavailable"
            assert result.available == ({requested} if usable else set())
            assert result.missing_required == (request.required if not usable else set())
            assert result.missing_optional == (request.optional if not usable else set())
            if health == "unavailable" or (not usable and field == "required"):
                assert result.coverage.value == "unavailable"
            elif health == "degraded" or not usable:
                assert result.coverage.value == "degraded"
            else:
                assert result.coverage.value == "available"
