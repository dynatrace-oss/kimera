# Copyright 2025 Dynatrace LLC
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

from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import httpx2
import pytest

from benchmarks.providers.metrics import (
    GroundTruth,
    TruthClaim,
    correlation_scores,
    false_certainty_rate,
)
from benchmarks.providers.modes import (
    DYNATRACE_SOURCE,
    EvidenceMode,
    assess_mode,
    select_inputs,
    unavailable_observation,
)
from benchmarks.providers.runner import (
    FIXTURES_DIR,
    PROVIDERS_DIR,
    Amendments,
    Scenarios,
    load_model,
    run_matrix,
    write_exclusive,
)
from kimera.container.assessment.multi_provider import Observation, Scope
from kimera.domain.evidence_graph import ProviderRef

CUTOFF = datetime(2026, 10, 28, 8, 30, tzinfo=UTC)
SUBJECT = "/opt/ledger/lib/fee.so"


class CountingTransport(httpx2.BaseTransport):
    """Wrap a transport and count requests and response body bytes."""

    def __init__(self, inner: httpx2.BaseTransport) -> None:
        """Wrap inner and start both counters at zero."""
        self._inner = inner
        self.requests = 0
        self.response_bytes = 0

    def handle_request(self, request: httpx2.Request) -> httpx2.Response:
        """Forward the request and add its response body size to the counters."""
        response = self._inner.handle_request(request)
        self.requests += 1
        self.response_bytes += len(response.content)
        return response


def _observation(
    source: str,
    claim: str = "artifact_use",
    assertion: Literal["PRESENT", "ABSENT", "UNKNOWN"] = "PRESENT",
) -> Observation:
    target = ProviderRef(source=source, environment="prod", kind="record", native_id=f"{source}/1")
    return Observation(
        claim=claim,
        subject=SUBJECT,
        scope=Scope(target=target),
        ref=target,
        assertion=assertion,
    )


def test_dynatrace_only_mode_excludes_open_source_observations() -> None:
    dynatrace = _observation(DYNATRACE_SOURCE)
    falco = _observation("falco")
    _, kept = select_inputs(EvidenceMode.DYNATRACE_ONLY, reads=(), observations=(dynatrace, falco))
    assert kept == (dynatrace,)


def test_open_source_only_mode_excludes_dynatrace_reads() -> None:
    falco = _observation("falco")
    reads, kept = select_inputs(
        EvidenceMode.OPEN_SOURCE_ONLY,
        reads=("dynatrace-read",),
        observations=(_observation(DYNATRACE_SOURCE), falco),
    )
    assert reads == ()
    assert kept == (falco,)


def test_combined_mode_equals_union_of_both_inputs() -> None:
    observations = (_observation(DYNATRACE_SOURCE), _observation("falco"), _observation("trivy"))
    reads = ("dynatrace-read",)
    combined_reads, combined = select_inputs(
        EvidenceMode.COMBINED, reads=reads, observations=observations
    )
    _, dynatrace_only = select_inputs(
        EvidenceMode.DYNATRACE_ONLY, reads=reads, observations=observations
    )
    _, open_source_only = select_inputs(
        EvidenceMode.OPEN_SOURCE_ONLY, reads=reads, observations=observations
    )
    assert combined_reads == reads
    assert combined == dynatrace_only + open_source_only


def test_missing_provider_reports_unavailable_not_absent() -> None:
    scope = Scope(
        target=ProviderRef(source="falco", environment="prod", kind="record", native_id="empty")
    )
    missing = unavailable_observation(
        provider="falco", claim="artifact_use", subject=SUBJECT, scope=scope
    )
    assessment = assess_mode(EvidenceMode.OPEN_SOURCE_ONLY, as_of=CUTOFF, observations=(missing,))
    assert missing.assertion == "UNKNOWN"
    assert all(observation.assertion != "ABSENT" for observation in assessment.observations)
    assert assessment.availability == "UNAVAILABLE"


def test_false_certainty_counts_present_claim_where_truth_is_unknown() -> None:
    truth = GroundTruth(
        claims=(
            TruthClaim(claim="artifact_use", subject=SUBJECT, state="UNKNOWN"),
            TruthClaim(claim="loaded", subject=SUBJECT, state="PRESENT"),
        ),
        pairs=(),
    )
    assessment = assess_mode(
        EvidenceMode.COMBINED,
        as_of=CUTOFF,
        observations=(
            _observation("falco", claim="artifact_use", assertion="PRESENT"),
            _observation("trivy", claim="artifact_use", assertion="UNKNOWN"),
            _observation("falco", claim="loaded", assertion="PRESENT"),
        ),
    )
    assert false_certainty_rate(assessment, truth) == pytest.approx(1 / 3)


@pytest.mark.parametrize(
    ("reported", "truth_pairs", "expected"),
    [
        (frozenset(), (("artifact_use", "loaded"),), (0.0, 0.0)),
        (frozenset({frozenset({"a", "b"})}), (), (0.0, 0.0)),
        (frozenset({frozenset({"a", "b"}), frozenset({"c", "d"})}), (("a", "b"),), (0.5, 1.0)),
    ],
)
def test_precision_recall_boundaries(
    reported: frozenset[frozenset[str]],
    truth_pairs: tuple[tuple[str, str], ...],
    expected: tuple[float, float],
) -> None:
    truth = GroundTruth(claims=(), pairs=truth_pairs)
    assert correlation_scores(reported, truth) == expected


def test_query_count_matches_requests_made() -> None:
    body = b'{"records": []}'
    transport = CountingTransport(
        httpx2.MockTransport(lambda request: httpx2.Response(200, content=body))
    )
    with httpx2.Client(transport=transport) as client:
        for _ in range(3):
            client.get("https://dynatrace.invalid/api/v2/query")
    assert transport.requests == 3
    assert transport.response_bytes == 3 * len(body)


def test_result_records_sample_size_and_provider_limits() -> None:
    scenarios = load_model(PROVIDERS_DIR / "scenarios.yaml", Scenarios)
    truth = load_model(PROVIDERS_DIR / "ground_truth.yaml", GroundTruth)
    amendments = load_model(PROVIDERS_DIR / "amendments.yaml", Amendments)
    rows = run_matrix(
        scenarios=scenarios,
        truth=truth,
        amendments=amendments,
        fixtures_dir=FIXTURES_DIR,
        trials=2,
    )
    assert len(rows) == len(scenarios.scenarios) * len(EvidenceMode) * 2
    for row in rows:
        assert row.n == 2
        assert row.limitations


def test_results_file_is_never_overwritten(tmp_path: Path) -> None:
    target = tmp_path / "results-fixed.json"
    write_exclusive(target, "first\n")
    with pytest.raises(FileExistsError):
        write_exclusive(target, "second\n")
    assert target.read_text(encoding="utf-8") == "first\n"
