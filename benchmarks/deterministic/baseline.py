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
import itertools
import json
from pathlib import Path
from typing import Any

import mcp_types as mcp

from kimera.evidence_mcp.protocol import DEFAULT_CAP, REVISION, Reader


class ReaderTransport:
    """Send tools/call frames through the production evidence read surface."""

    def __init__(self, reader: Reader) -> None:
        """Bind the reader and a request ID sequence."""
        self._reader = reader
        self._ids = itertools.count(1)

    def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Return the decoded reply to one tools/call frame."""
        meta = {mcp.PROTOCOL_VERSION_META_KEY: REVISION, mcp.CLIENT_CAPABILITIES_META_KEY: {}}
        frame = {
            "jsonrpc": "2.0",
            "id": next(self._ids),
            "method": "tools/call",
            "params": {"_meta": meta, "name": name, "arguments": arguments},
        }
        reply: dict[str, Any] = json.loads(self._reader.reply(json.dumps(frame).encode()))
        return reply


def open_baseline(snapshot: Path) -> ReaderTransport:
    """Serve one saved assessment snapshot through the read surface."""
    return ReaderTransport(Reader.open(snapshot, DEFAULT_CAP))
