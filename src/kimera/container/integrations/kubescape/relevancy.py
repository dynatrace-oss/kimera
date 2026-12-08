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
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Literal

from kubernetes.client import ApiClient, Configuration

from kimera.container.assessment.multi_provider import Observation, Scope
from kimera.domain.evidence_graph import ProviderRef

from .models import RelevancyRequest, RelevancyResult
from .native import _attr, _identity, _learning, _package, _same_revision, _scan_time
from .reader import MANIFEST, PROFILE, ROLLUP, SBOM, SUMMARY, Doc, Reads, mapping


def _assess(rd: Reads) -> RelevancyResult:
    req = rd.request
    ns = req.namespace
    skey, summary = rd.get(SUMMARY, ns, req.summary_name)
    spec = mapping(summary.get("spec"))
    counts = mapping(spec.get("severities"))
    docs: dict[str, tuple[str, Doc]] = {}
    if req.read_rollup:
        key, rollup = rd.get(ROLLUP, ns, ns)
        links, _ = rd.rows(mapping(rollup.get("spec")).get("vulnerabilitiesRef"), key)
        if not any(
            (ref := mapping(link)).get("namespace") == ns
            and ref.get("name") == req.summary_name
            and ref.get("kind") == "vulnerabilitymanifestsummary"
            for link in links
        ):
            rd.gaps.append(f"{key}: no reference to requested workload summary")
    if summary and not _identity(summary, req, SUMMARY):
        rd.gaps.append(f"{skey}: workload identity missing or conflicting")
    elif summary:
        refs = mapping(spec.get("vulnerabilitiesRef"))
        if refs.get("relevant") and refs.get("relevant") == refs.get("all"):
            rd.gaps.append(f"{skey}: conflicting image and filtered references")
            refs = {}
        for role in ("relevant", "all"):
            link = mapping(refs.get(role))
            if link.get("kind") != MANIFEST:
                rd.gaps.append(f"{skey}: {role} reference missing or wrong kind")
                continue
            filtered = role == "relevant"
            if filtered and _attr(summary, "labels", "context") not in (None, "filtered"):
                rd.gaps.append(f"{skey}: summary contradicts filtered reference")
                continue
            key, doc = rd.get(MANIFEST, link.get("namespace"), link.get("name"))
            if filtered and req.read_sbom:
                sbkey, sbom = rd.get(SBOM, link.get("namespace"), link.get("name"))
                if sbom and _identity(sbom, req, SBOM) and _same_revision(summary, doc, sbom):
                    docs["sbom"] = sbkey, sbom
                elif sbom:
                    rd.gaps.append(f"{sbkey}: workload identity mismatch")
            if not doc:
                continue
            if (
                not _identity(doc, req, MANIFEST if filtered else "image")
                or (filtered and not _same_revision(summary, doc))
                or mapping(mapping(doc.get("spec")).get("metadata")).get("withRelevancy")
                is not filtered
                or _attr(doc, "labels", "context") != ("filtered" if filtered else "non-filtered")
            ):
                rd.gaps.append(f"{key}: context or identity mismatch")
                continue
            docs[role] = key, doc
    fkey, manifest = docs.get("relevant", (skey, {}))
    profile: Doc = {}
    if req.profile_name:
        pkey, profile = rd.get(PROFILE, ns, req.profile_name)
        if profile and (
            not _identity(profile, req, PROFILE) or not _same_revision(summary, manifest, profile)
        ):
            rd.gaps.append(f"{pkey}: workload identity mismatch")
            profile = {}
    metadata = mapping(mapping(manifest.get("spec")).get("metadata"))
    timestamp = mapping(metadata.get("report")).get("createdAt")
    learning = _learning(req, manifest, profile, timestamp)
    if learning == "UNKNOWN":
        rd.gaps.append(f"{fkey}: no matching scan-time learning evidence")
    cap = req.capture if learning == "COMPLETE" else None

    def native_ref(kind: str, native_id: str) -> ProviderRef:
        return ProviderRef(
            source="kubescape", environment=req.environment, kind=kind, native_id=native_id
        )

    def subject(*parts: str | None) -> str:
        return json.dumps(parts, separators=(",", ":"), ensure_ascii=False)

    target = native_ref(
        "container-revision",
        subject(req.wlid, req.instance_id, req.template_hash, req.container, req.image_digest),
    )
    scope = Scope(
        target=target,
        namespace=ns,
        container_name=req.container,
        start=cap.start if cap else None,
        end=cap.end if cap else None,
    )
    observations: list[Observation] = []
    signals = {"relevant": "filtered_match", "all": "image_match", "sbom": "filtered_package"}
    for role, claim in signals.items():
        if role not in docs and role != "relevant":
            continue
        key, doc = docs.get(role, (fkey, {}))
        spec = mapping(doc.get("spec"))
        is_sbom = role == "sbom"
        branch, leaf = ("syft", "artifacts") if is_sbom else ("payload", "matches")
        rows, complete = (
            rd.rows(mapping(spec.get(branch)).get(leaf), f"{key}#/{branch}/{leaf}")
            if doc
            else ([], False)
        )
        scan = _scan_time(mapping(mapping(spec.get("metadata")).get("report")).get("createdAt"))
        image_ref = native_ref("image-digest", req.image_digest)
        signal_scope = (
            Scope(target=image_ref)
            if role == "all"
            else (
                scope
                if role == "relevant"
                else Scope(target=target, namespace=ns, container_name=req.container)
            )
        )
        signal_subject = subject(
            None if is_sbom else req.advisory, req.purl, req.package, req.version
        )
        matched = False
        for i, row in enumerate(rows):
            native = mapping(row)
            advisory = mapping(native.get("vulnerability")).get("id")
            if not is_sbom and not (isinstance(advisory, str) and advisory.strip()):
                complete = False
                continue
            if not is_sbom and advisory != req.advisory:
                continue
            package = _package(native if is_sbom else mapping(native.get("artifact")), req)
            if package is None:
                complete = False
            elif package:
                matched = True
                observations.append(
                    Observation(
                        claim=claim,
                        assertion="PRESENT",
                        coverage="COMPLETE"
                        if role == "all" or (role == "relevant" and cap)
                        else "PARTIAL",
                        subject=signal_subject,
                        scope=signal_scope,
                        ref=native_ref(
                            SBOM if is_sbom else MANIFEST, f"{key}#/spec/{branch}/{leaf}/{i}"
                        ),
                        observed_at=scan,
                        valid_from=cap.start if role == "relevant" and cap else None,
                        valid_until=cap.end if role == "relevant" and cap else None,
                    )
                )
        if doc and not complete:
            rd.gaps.append(f"{key}: incomplete {leaf}")
        if role == "relevant" and not matched:
            assertion: Literal["NOT_OBSERVED", "UNKNOWN"] = (
                "NOT_OBSERVED" if cap and complete else "UNKNOWN"
            )
            observations.append(
                Observation(
                    claim=claim,
                    assertion=assertion,
                    coverage="COMPLETE"
                    if assertion == "NOT_OBSERVED"
                    else "PARTIAL"
                    if doc
                    else "UNAVAILABLE",
                    subject=signal_subject,
                    scope=signal_scope,
                    ref=native_ref(MANIFEST if doc else SUMMARY, key),
                    observed_at=scan,
                    valid_from=cap.start if cap else None,
                    valid_until=cap.end if cap else None,
                )
            )
    collected = datetime.now(UTC)
    return RelevancyResult(
        documents=rd.documents,
        severities=counts,
        gaps=tuple(rd.gaps),
        learning=learning,
        observations=tuple(o.model_copy(update={"collected_at": collected}) for o in observations),
    )


def read_relevancy(client: ApiClient | Configuration, request: RelevancyRequest) -> RelevancyResult:
    """Assess one named workload summary without discovering a cluster or modifying the client."""
    if not isinstance(client, (Configuration, ApiClient)):
        raise TypeError("an explicit Kubernetes ApiClient or Configuration is required")
    with ApiClient(client) if isinstance(client, Configuration) else nullcontext(client) as sdk:
        return _assess(Reads(sdk, RelevancyRequest.model_validate(request)))
