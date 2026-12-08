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
from concurrent.futures import Future, ThreadPoolExecutor
from time import monotonic
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from kimera.domain.evidence_graph import ProviderRef

from .evidence_query import EvidenceDeployment, EvidenceLimits, EvidenceRequest, _prepare, _Query

if TYPE_CHECKING:
    from mcp.types import CallToolResult

__all__ = [
    "EvidenceDeployment",
    "EvidenceRequest",
    "EvidenceResult",
    "NativeEvidence",
    "read_evidence",
]

_Status = Literal["ok", "empty", "denied", "unavailable", "invalid", "truncated", "deadline"]
_TRANSPORT_POOL = ThreadPoolExecutor(thread_name_prefix="dynatrace-evidence")


class NativeEvidence(BaseModel):
    """Native rows and metadata with the exact source query and entity reference."""

    model_config = ConfigDict(frozen=True)
    query: str
    bucket: str
    entity: ProviderRef
    records: list[dict[str, Any]]
    metadata: list[dict[str, Any]]


class EvidenceResult(BaseModel):
    """Only `empty` represents a completed zero-row read."""

    model_config = ConfigDict(frozen=True)
    status: _Status
    reason: str
    evidence: NativeEvidence | None = None


def _failure(reason: str) -> EvidenceResult:
    status: _Status
    if reason in {
        "gateway_unavailable",
        "provider_unavailable",
        "gateway_error",
        "gateway_cancelled",
    }:
        status = "unavailable"
    elif reason == "local_deadline":
        status = "deadline"
    elif reason in {"invalid_request", "invalid_response", "credential_in_response"}:
        status = "invalid"
    else:
        status = "denied"
    return EvidenceResult(status=status, reason=reason)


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


def _decode(
    reply: "CallToolResult", deployment: EvidenceDeployment, query: _Query
) -> EvidenceResult:
    from .evidence_gateway import _metadata_signal

    records: list[dict[str, Any]] = []
    metadata: list[dict[str, Any]] = []
    blocks: list[tuple[str, Any]] = []
    explicit = False
    if reply.model_extra:
        metadata.append(reply.model_extra)
    if reply.meta is not None:
        metadata.append({"_meta": reply.meta})
    for block in reply.content:
        if block.type != "text":
            return _failure("invalid_response")
        kind, text = "result", block.text.strip()
        for prefix, label in (("Query metadata:", "metadata"), ("Query result records:", "rows")):
            if text.startswith(prefix):
                kind, text = label, text[len(prefix) :]
                break
        meta = block.model_dump(
            by_alias=True, mode="json", exclude={"type", "text"}, exclude_none=True
        )
        if meta:
            metadata.append(meta)
        try:
            payload = json.loads(
                text, object_pairs_hook=_unique, parse_constant=_not_json, parse_float=_finite
            )
        except ValueError:
            return _failure("gateway_error" if reply.is_error else "invalid_response")
        blocks.append((kind, payload))
    if reply.structured_content is not None:
        if not blocks:
            blocks.append(("result", reply.structured_content))
        elif blocks != [("result", reply.structured_content)]:
            return _failure("invalid_response")
    for kind, payload in blocks:
        if kind == "metadata":
            if not isinstance(payload, dict):
                return _failure("invalid_response")
            metadata.append(payload)
            continue
        if kind == "result" and isinstance(payload, dict):
            attributes = {k: v for k, v in payload.items() if k != "records"}
            if attributes:
                metadata.append(attributes)
            if "records" not in payload:
                if payload.get("error") or payload.get("errors"):
                    continue
                return _failure("invalid_response")
            payload = payload["records"]
        if not isinstance(payload, list) or not all(isinstance(row, dict) for row in payload):
            return _failure("invalid_response")
        explicit = True
        records.extend(payload)
    partial = False
    for attrs in metadata:
        signal = _metadata_signal(attrs)
        if signal == "backend_partial":
            partial = True
        elif signal:
            return _failure(signal)
    if reply.is_error:
        return _failure("gateway_error")
    if not explicit or reply.result_type != "complete":
        return _failure("invalid_response")
    row_limit = query.limits.max_rows
    status: _Status = "ok" if records else "empty"
    reason = "completed"
    if partial or len(records) >= row_limit:
        status, reason = "truncated", "backend_partial" if partial else "row_limit"
    evidence = NativeEvidence(
        query=query.text,
        entity=query.entity,
        bucket=deployment.bucket,
        metadata=metadata,
        records=records[:row_limit],
    )
    encoded = evidence.model_dump_json().encode()
    if deployment.bearer.get_secret_value().encode() in encoded:
        return _failure("credential_in_response")
    cap = query.limits.max_bytes
    if len(encoded) > cap:
        status, reason = "truncated", "byte_limit"
        low, high = 0, len(evidence.records)
        while low < high:
            mid = (low + high + 1) // 2
            candidate = evidence.model_copy(update={"records": records[:mid]})
            if len(candidate.model_dump_json().encode()) <= cap:
                low = mid
            else:
                high = mid - 1
        evidence = evidence.model_copy(update={"records": records[:low]})
        if len(evidence.model_dump_json().encode()) > cap:
            return EvidenceResult(status=status, reason=reason)
    return EvidenceResult(status=status, reason=reason, evidence=evidence)


async def _read(
    deployment: EvidenceDeployment,
    semantic: EvidenceRequest,
    limits: EvidenceLimits,
    deadline: float,
) -> EvidenceResult:
    try:
        from .evidence_gateway import _retrieve

        deployment = EvidenceDeployment.model_validate(deployment)
        query = _prepare(deployment, semantic, limits)
        if monotonic() >= deadline:
            return _failure("local_deadline")
        if isinstance(query, str):
            return _failure(query)
        async with asyncio.timeout(deadline - monotonic()):
            reply = await _retrieve(deployment, query, deadline)
            if isinstance(reply, str):
                return _failure(reply)
            return _decode(reply, deployment, query)
    except TimeoutError:
        return _failure("local_deadline")
    except ImportError:
        return _failure("gateway_unavailable")
    except (ValueError, RecursionError, OverflowError):
        return _failure("invalid_response")


async def read_evidence(deployment: EvidenceDeployment, request: object) -> EvidenceResult:
    """Retrieve one authorized family. Local expiration does not confirm backend cancellation."""
    started = monotonic()
    try:
        semantic = EvidenceRequest.model_validate(request)
    except ValidationError:
        return _failure("invalid_request")
    try:
        limits = deployment.limits.narrow(deployment.descriptor.limits, semantic.limits)
    except ValueError:
        return _failure("zero_budget")
    deadline = started + limits.max_elapsed_ms / 1000
    # SDK decoding and teardown can block its event loop. Keep the caller's timer independent.
    ready: Future[tuple[asyncio.AbstractEventLoop, asyncio.Task[EvidenceResult]]] = Future()

    async def run() -> EvidenceResult:
        loop = asyncio.get_running_loop()
        task = loop.create_task(_read(deployment, semantic, limits, deadline))
        ready.set_result((loop, task))
        return await task

    def cancel(
        worker: Future[tuple[asyncio.AbstractEventLoop, asyncio.Task[EvidenceResult]]],
    ) -> None:
        loop, task = worker.result()
        if not task.done():
            try:
                loop.call_soon_threadsafe(task.cancel)
            except RuntimeError:
                return

    try:
        async with asyncio.timeout(max(0, deadline - monotonic())):
            result = await asyncio.get_running_loop().run_in_executor(
                _TRANSPORT_POOL, lambda: asyncio.run(run())
            )
        return _failure("local_deadline") if monotonic() >= deadline else result
    except TimeoutError:
        return _failure("local_deadline")
    finally:
        ready.add_done_callback(cancel)
