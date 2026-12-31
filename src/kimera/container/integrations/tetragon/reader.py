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

import os
import stat
import time
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from kimera.container.assessment.multi_provider import Observation

from .model import Capabilities, CapabilityResult, ExportRequest, ExportResult, _capability
from .native import _extract, _scope

_CHUNK_BYTES = 16 * 1024


@contextmanager
def _open(path: Path) -> Iterator[BinaryIO]:
    if not stat.S_ISREG(path.stat().st_mode):
        raise OSError("export is not a regular file")
    # Do not block if the path becomes a FIFO between stat and open.
    with open(
        path, "rb", buffering=0, opener=lambda p, f: os.open(p, f | getattr(os, "O_NONBLOCK", 0))
    ) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("export is not a regular file")
        yield stream


def probe_export(
    path: Path, request: ExportRequest, capabilities: Capabilities | None = None
) -> CapabilityResult:
    """Check that the file opens and evaluate supplied producer facts without reading events."""
    request = ExportRequest.model_validate(request)
    if capabilities is not None:
        capabilities = Capabilities.model_validate(capabilities)
    try:
        with _open(path):
            return _capability(request, capabilities, True)
    except OSError:
        return _capability(request, capabilities, False)


class _Read:
    def __init__(self, request: ExportRequest) -> None:
        self.request = request
        self.remaining = request.max_bytes
        self.count = self.offset = self.high_water = 0
        self.identity: tuple[int, int] | None = None
        self.recent: deque[float] = deque()
        self.gaps: set[str] = set()
        self.seen: set[bytes] = set()
        self.events: list[dict[str, object]] = []
        self.observations: list[Observation] = []

    def _blocked(self) -> bool:
        now = time.monotonic()
        while self.recent and self.recent[0] <= now - 1:
            self.recent.popleft()
        if self.count >= self.request.max_records:
            self.gaps.add("record_limit")
        elif len(self.recent) >= self.request.max_per_second:
            self.gaps.add("rate_limit")
        else:
            self.recent.append(now)
            self.count += 1
            return False
        return True

    def _accept(self, raw: bytes) -> None:
        try:
            event = _extract(raw, self.request, self.gaps)
        except (ValueError, RecursionError, OverflowError):
            self.gaps.add("invalid_record")
            return
        if event is not None:
            digest, envelope, observation = event
            if digest not in self.seen:
                self.seen.add(digest)
                self.events.append(envelope)
                if observation is not None:
                    self.observations.append(observation)

    def consume(self, stream: BinaryIO, path: Path) -> bool:
        """Return whether the path needs reopening."""
        file = os.fstat(stream.fileno())
        identity = file.st_dev, file.st_ino
        if self.identity is not None and (
            identity != self.identity or file.st_size < self.high_water
        ):
            self.gaps.add("export_rotated")
            self.offset = self.high_water = 0
        self.identity = identity
        stream.seek(self.offset)
        partial = bytearray()
        oversized = False
        while True:
            position = stream.tell()
            chunk = stream.read(min(_CHUNK_BYTES, self.remaining)) if self.remaining else b""
            if not chunk:
                current = path.stat()
                if (current.st_dev, current.st_ino) != identity or current.st_size < position:
                    self.gaps.add("export_rotated")
                    return True
                if partial or oversized:
                    self.gaps.add("partial_record")
                if not self.remaining and (current.st_size > position or self.offset < position):
                    self.gaps.add("byte_limit")
                    return False
                if self.offset < position:
                    return True
                return False
            self.remaining -= len(chunk)
            self.high_water = max(self.high_water, stream.tell())
            start = 0
            while start < len(chunk):
                if not partial and not oversized and self._blocked():
                    return False
                newline = chunk.find(b"\n", start)
                end = len(chunk) if newline == -1 else newline + 1
                if len(partial) + end - start > self.request.max_record_bytes:
                    self.gaps.add("oversized_record")
                    oversized = True
                if not oversized:
                    partial.extend(chunk[start:end])
                if newline != -1:
                    if not oversized:
                        self._accept(bytes(partial))
                    self.offset = position + end
                    partial.clear()
                    oversized = False
                start = end


def read_export(
    path: Path, request: ExportRequest, capabilities: Capabilities | None = None
) -> ExportResult:
    """Read a bounded local export. Producer metadata and argument strings are inert data."""
    request = ExportRequest.model_validate(request)
    if capabilities is not None:
        capabilities = Capabilities.model_validate(capabilities)
    capability = _capability(request, capabilities, True)
    read = _Read(request)
    opened = False
    for attempt in range(request.max_reopens + 1):
        if attempt:
            time.sleep(min(1000, request.backoff_ms * 2 ** (attempt - 1)) / 1000)
        try:
            with _open(path) as stream:
                opened = True
                if capability.status == "UNAVAILABLE" or not read.consume(stream, path):
                    break
        except OSError:
            read.gaps.add("source_interrupted")
    if not opened:
        capability = _capability(request, capabilities, False)
        read.gaps.discard("source_interrupted")
    gaps = read.gaps.union(capability.gaps)
    if not read.events and not gaps:
        gaps.add("no_matching_event")
    if gaps:
        scope = _scope(request, request.namespace, request.container)
        read.observations.append(
            Observation(
                claim="runtime_event_coverage",
                subject=request.family,
                ref=scope.target,
                scope=scope,
                assertion="UNKNOWN",
                coverage="UNAVAILABLE" if capability.status == "UNAVAILABLE" else "PARTIAL",
            )
        )
    return ExportResult(
        request=request,
        capability=capability,
        gaps=tuple(sorted(gaps)),
        events=tuple(read.events),
        observations=tuple(read.observations),
    )
