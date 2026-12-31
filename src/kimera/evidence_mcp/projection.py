import json
from datetime import datetime
from pathlib import Path
from typing import Any

COLLECTIONS = ("findings", "evidence", "workloads")
MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 20_000
Record = dict[str, Any]


def _object(value: object) -> Record:
    if not isinstance(value, dict):
        raise ValueError("Expected an object")
    return value


def _array(value: object) -> list[Any]:
    if not isinstance(value, list) or len(value) > MAX_RECORDS:
        raise ValueError("Invalid snapshot array")
    return value


def _enum(value: object, *choices: str) -> str:
    return value if isinstance(value, str) and value in choices else "UNKNOWN"


def _positions(value: object, length: int) -> set[int]:
    positions = _array(value)
    if any(type(i) is not int or not 0 <= i < length for i in positions):
        raise ValueError("Invalid observation reference")
    return set(positions)


class Snapshot:
    """Retain only bounded, display-safe records from a saved assessment."""

    def __init__(self, path: Path) -> None:
        """Read the operator's file once, before accepting requests."""
        with path.open("rb") as stream:
            encoded = stream.read(MAX_SNAPSHOT_BYTES + 1)
        if len(encoded) > MAX_SNAPSHOT_BYTES:
            raise ValueError("Snapshot exceeds input limit")
        report = _object(json.loads(encoded))
        if datetime.fromisoformat(report["as_of"]).utcoffset() is None:
            raise ValueError("Snapshot cutoff has no timezone")
        if report["exploitability"] != "INCONCLUSIVE":
            raise ValueError("Unknown assessment contract")
        self.availability = _enum(report.get("availability"), "AVAILABLE", "PARTIAL", "UNAVAILABLE")
        self.collections: dict[str, list[Record]] = {kind: [] for kind in COLLECTIONS}
        self.by_id: dict[str, Record] = {}
        self._project(report)

    def _add(self, kind: str, **fields: object) -> str:
        if len(self.by_id) >= MAX_RECORDS:
            raise ValueError("Snapshot exceeds record limit")
        rows = self.collections[kind]
        key = f"{kind[0]}-{len(rows) + 1}"
        row = {"id": key, **fields}
        rows.append(row)
        self.by_id[key] = row
        return key

    def _project(self, report: Record) -> None:
        observations = _array(report["observations"])
        current = _positions(report["current_indices"], len(observations))
        conflicted: set[int] = set()
        for conflict in _array(report["conflicts"]):
            for side in ("present", "absent"):
                conflicted.update(_positions(_object(conflict)[side], len(observations)))
        freshness = (
            _array(report["freshness"])
            if "freshness" in report
            else ["CURRENT" if i in current else "UNKNOWN" for i in range(len(observations))]
        )
        if len(freshness) != len(observations):
            raise ValueError("Unaligned observation freshness")
        image = {} if report["image"] is None else _object(report["image"])
        image_links = self._image_findings(image)
        for index, raw in enumerate(observations):
            obs = _object(raw)
            ref, scope = _object(obs["ref"]), _object(obs["scope"])
            assertion = _enum(obs["assertion"], "PRESENT", "ABSENT", "NOT_OBSERVED")
            fields: Record = {
                "type": "observation",
                "claim": _enum(
                    obs["claim"],
                    "image_presence",
                    "vulnerability_finding",
                    "query_records",
                    "artifact_use",
                ),
                "source": _enum(ref["source"], "trivy", "dynatrace", "loader", "inventory"),
                "assertion": assertion,
                "coverage": _enum(obs["coverage"], "COMPLETE", "PARTIAL", "UNAVAILABLE"),
                "freshness": _enum(
                    freshness[index],
                    "CURRENT",
                    "EXPIRED",
                    "NOT_YET_COLLECTED",
                    "NOT_YET_VALID",
                    "NOT_YET_OBSERVED",
                ),
                "current": index in current,
                "conflicted": index in conflicted,
            }
            confidence = obs.get("confidence")
            fields["confidence"] = (
                confidence
                if isinstance(confidence, (float, int))
                and not isinstance(confidence, bool)
                and 0 <= confidence <= 1
                else None
            )
            if (
                obs["claim"] == "image_presence"
                and ref["source"] == "trivy"
                and ref.get("kind") == "json_pointer"
                and ref.get("environment") == image.get("report_sha256")
                and isinstance(ref.get("native_id"), str)
                and isinstance(obs.get("subject"), str)
            ):
                fid = image_links.get((ref["native_id"], obs["subject"]))
                if fid is not None:
                    fields["findingId"] = fid
            elif obs["claim"] == "vulnerability_finding":
                fields["findingId"] = self._add("findings", type="provider", assertion=assertion)
            if isinstance(scope.get("pod_uid"), str) and scope["pod_uid"]:
                fields["workloadId"] = self._add(
                    "workloads",
                    type="observation-scope",
                    scope="container" if scope.get("container_name") else "pod",
                )
            self._add("evidence", **fields)
        for read in _array(report["reads"]):
            self._add(
                "evidence",
                type="provider-read",
                coverage=_enum(
                    _object(read)["coverage"],
                    "RECORDS_OBSERVED",
                    "NOT_OBSERVED",
                    "PARTIAL",
                    "UNAVAILABLE",
                ),
            )

    def _image_findings(self, image: Record) -> dict[tuple[str, str], str | None]:
        links: dict[tuple[str, str], str | None] = {}
        for raw in _array(image.get("findings", [])):
            row = _object(raw)
            matches = _array(row["matches"])
            fid = self._add(
                "findings",
                type="image",
                assertion=_enum(row["image_presence"], "PRESENT"),
                matchCount=len(matches),
                kev=_enum(
                    _object(row["kev"])["membership"], "listed", "not_listed", "not_comparable"
                ),
            )
            pointer, subject = row["source_pointer"], row["vulnerability_id"]
            if isinstance(pointer, str) and isinstance(subject, str):
                key = (pointer, subject)
                links[key] = None if key in links else fid
            for match in matches:
                identity = _object(_object(match)["identity"])
                exposure = match["exposure"]
                flags = _object(_object(exposure)["declarations"]) if exposure is not None else {}
                self._add(
                    "workloads",
                    type="digest-match",
                    findingId=fid,
                    workloadKind=_enum(
                        identity["workload_kind"],
                        "Pod",
                        "Deployment",
                        "DaemonSet",
                        "StatefulSet",
                        "Job",
                        "CronJob",
                        "ReplicaSet",
                    ),
                    privileged=_enum(flags.get("privileged"), "TRUE", "FALSE"),
                    hostNetwork=_enum(flags.get("host_network"), "TRUE", "FALSE"),
                )
        return links
