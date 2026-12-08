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

from datetime import UTC, datetime

from pydantic import JsonValue

from kimera.domain.workload_identity import registry_reference_digest

from .models import INSTANCE_ID, WLID, Learning, RelevancyRequest
from .reader import PROFILE, SUMMARY, Doc, mapping


def _attr(doc: Doc, group: str, key: str) -> JsonValue | None:
    return mapping(mapping(doc.get("metadata")).get(group)).get("kubescape.io/" + key)


def _same_revision(*documents: Doc) -> bool:
    hashes = [
        v
        for doc in documents
        for group in ("labels", "annotations")
        if (v := _attr(doc, group, "instance-template-hash")) is not None
    ]
    return all(isinstance(v, str) and v == hashes[0] for v in hashes)


def _identity(doc: Doc, req: RelevancyRequest, kind: str) -> bool:
    expected = {
        "image-id": req.image_digest,
        "wlid": req.wlid,
        "instance-id": req.instance_id,
        "workload-container-name": req.container,
        "workload-namespace": req.namespace,
    }
    if kind != "image" and req.template_hash:
        expected["instance-template-hash"] = req.template_hash
    owners = [
        m
        for pattern, value in ((INSTANCE_ID, req.instance_id), (WLID, req.wlid))
        if (m := pattern.fullmatch(value))
    ]
    for group in ("labels", "annotations"):
        owner_kind, owner_name = (_attr(doc, group, k) for k in ("workload-kind", "workload-name"))
        if (owner_kind or owner_name) and not any(
            (owner_kind is None or str(owner_kind).lower() == m[2].lower())
            and (owner_name is None or owner_name == m[3])
            for m in owners
        ):
            return False
    for key, want in expected.items():
        vals = [
            v for group in ("annotations", "labels") if (v := _attr(doc, group, key)) is not None
        ]
        if key == "image-id":
            image = mapping(doc.get("spec")).get("imageID")
            if kind == PROFILE and image:
                vals.append(image)
            if any(
                not isinstance(v, str)
                or (
                    v != want
                    and registry_reference_digest(v.removeprefix("docker-pullable://")) != want
                )
                for v in vals
            ):
                return False
        elif any(v != want for v in vals):
            return False
        required = (
            key == "image-id"
            or (kind != "image" and key in ("wlid", "workload-container-name"))
            or (kind not in ("image", SUMMARY) and key == "instance-id")
            or (kind not in ("image", SUMMARY) and key == "instance-template-hash")
        )
        # The profile reader derives the container name from the instance ID.
        if required and not vals and not (kind == PROFILE and key == "workload-container-name"):
            return False
    return _same_revision(doc)


def _package(artifact: Doc, req: RelevancyRequest) -> bool | None:
    purl = artifact.get("purl")
    pair = artifact.get("name"), artifact.get("version")
    if req.purl and isinstance(purl, str) and purl:
        if purl != req.purl:
            return False
        if req.package and any(
            value and value != wanted
            for value, wanted in zip(pair, (req.package, req.version), strict=True)
        ):
            return None
        return True
    if req.package and all(isinstance(value, str) and value for value in pair):
        return pair == (req.package, req.version)
    return None


def _scan_time(value: JsonValue | None) -> datetime | None:
    if isinstance(value, str):
        try:
            instant = datetime.fromisoformat(value)
            if instant.tzinfo is not None and instant.year > 1:
                return instant.astimezone(UTC)
        except (ValueError, OverflowError):
            pass
    return None


def _learning(
    req: RelevancyRequest, manifest: Doc, profile: Doc, timestamp: JsonValue | None
) -> Learning:
    copied = _attr(manifest, "annotations", "completion")
    cap, scan = req.capture, _scan_time(timestamp)
    pm, mm = mapping(profile.get("metadata")), mapping(manifest.get("metadata"))
    if not (
        cap
        and scan
        and cap.end <= scan <= datetime.now(UTC)
        and cap.report_created_at == timestamp
        and (cap.manifest_uid, cap.manifest_version) == (mm.get("uid"), mm.get("resourceVersion"))
        and (cap.profile_uid, cap.profile_version) == (pm.get("uid"), pm.get("resourceVersion"))
    ):
        return "PARTIAL" if copied == "partial" else "UNKNOWN"
    created = pm.get("creationTimestamp")
    if created is not None and not ((at := _scan_time(created)) and at <= scan):
        return "UNKNOWN"
    completion, status = (_attr(profile, "annotations", k) for k in ("completion", "status"))
    if copied not in (None, completion):
        return "UNKNOWN"
    if status not in ("ready", "completed") or completion not in ("partial", "complete"):
        return "UNKNOWN"
    return "COMPLETE" if (completion, status) == ("complete", "completed") else "PARTIAL"
