import json
import re
import secrets
from collections.abc import Callable, Sequence
from importlib.resources import files
from pathlib import Path
from typing import Any, Self

import mcp_types as mcp
from pydantic import ValidationError

from .projection import COLLECTIONS, Record, Snapshot

MANIFEST = json.loads(files(__package__).joinpath("manifest.json").read_bytes())
REVISION: str = MANIFEST["protocolVersion"]
META = {mcp.SERVER_INFO_META_KEY: {k: MANIFEST[k] for k in ("name", "version")}}
TOOLS = [mcp.Tool.model_validate(tool) for tool in MANIFEST["tools"]]
URI = "kimera://snapshot/"
MIME = "application/json"
MIN_CAP, DEFAULT_CAP, MAX_CAP = 1024, 8192, 1024 * 1024
MAX_FRAME = 64 * 1024
MAX_PAGE = 128


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _frame(rid: object, key: str, body: object) -> bytes:
    return (_json({"jsonrpc": "2.0", "id": rid, key: body}) + "\n").encode()


def _result(rid: object, result: mcp.Result) -> bytes:
    body = result.model_dump(by_alias=True, exclude_none=True)
    body["_meta"] = META
    return _frame(rid, "result", body)


def _tool(body: Record) -> mcp.CallToolResult:
    return mcp.CallToolResult(structured_content=body, content=[mcp.TextContent(text=_json(body))])


class _InvalidParamsError(ValueError):
    """Malformed protocol parameters."""


def _keys(params: Record, required: tuple[str, ...] = (), optional: tuple[str, ...] = ()) -> None:
    if not set(required) <= params.keys() <= set(required + optional):
        raise _InvalidParamsError


def _object(value: object) -> Record:
    if not isinstance(value, dict):
        raise _InvalidParamsError
    return value


def _string(value: object) -> str:
    if not isinstance(value, str):
        raise _InvalidParamsError
    return value


def _nonfinite(_: str) -> None:
    raise _InvalidParamsError


class Reader:
    """Answer independent requests against one in-memory projection."""

    def __init__(self, snapshot: Snapshot, cap: int) -> None:
        """Bind the byte budget and continuation tokens to this process."""
        self.snapshot = snapshot
        self.cap = cap
        self._nonce = secrets.token_hex(8)
        self._resources = [
            mcp.Resource(uri=URI + key, name=key, mime_type=MIME) for key in snapshot.by_id
        ]

    @classmethod
    def open(cls, path: Path, cap: int) -> Self:
        """Validate the deployment settings before opening its snapshot."""
        if not MIN_CAP <= cap <= MAX_CAP:
            raise ValueError("Invalid response budget")
        return cls(Snapshot(path), cap)

    def error(self, rid: object, code: int, message: str, **fields: object) -> bytes:
        """Keep even an error with an unrepresentable correlation ID within budget."""
        body = {"code": code, "message": message, **fields}
        try:
            line = _frame(rid, "error", body)
            if len(line) <= self.cap:
                return line
            small = _frame(
                rid, "error", {"code": -32602, "message": "Response exceeds byte budget"}
            )
            if len(small) <= self.cap:
                return small
        except UnicodeEncodeError:
            pass
        return _frame(None, "error", {"code": -32600, "message": "Request ID exceeds wire limits"})

    def reply(self, line: bytes) -> bytes:
        """Process one UTF-8 frame without returning parser diagnostics."""
        if len(line) > MAX_FRAME:
            return self.error(None, -32600, "Request frame too large")
        try:
            msg = json.loads(line.decode(), parse_constant=_nonfinite)
        except (ValueError, RecursionError):
            return self.error(None, -32700, "Parse error")
        if (
            not isinstance(msg, dict)
            or msg.get("jsonrpc") != "2.0"
            or not isinstance(msg.get("method"), str)
        ):
            return self.error(None, -32600, "Invalid Request")
        if "id" not in msg:
            return b""
        rid, method = msg["id"], msg["method"]
        if type(rid) not in (int, str):
            return self.error(None, -32600, "Invalid request ID")
        if msg.keys() - {"jsonrpc", "id", "method", "params"}:
            return self.error(rid, -32600, "Invalid Request")
        try:
            params = _object(msg.get("params")).copy()
            meta = _object(params.pop("_meta", None))
            version = _string(meta.get(mcp.PROTOCOL_VERSION_META_KEY))
            if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", version):
                raise _InvalidParamsError
            mcp.ClientCapabilities.model_validate(
                _object(meta.get(mcp.CLIENT_CAPABILITIES_META_KEY)), strict=True
            )
            if mcp.CLIENT_INFO_META_KEY in meta:
                mcp.Implementation.model_validate(meta[mcp.CLIENT_INFO_META_KEY], strict=True)
            if version != REVISION:
                return self.error(
                    rid,
                    -32022,
                    "Unsupported protocol version",
                    data={"supported": [REVISION], "requested": version},
                )
            reply = self._dispatch(rid, method, params)
        except (_InvalidParamsError, ValidationError, UnicodeEncodeError):
            return self.error(rid, -32602, "Invalid parameters")
        return (
            reply
            if len(reply) <= self.cap
            else self.error(rid, -32602, "Response exceeds byte budget")
        )

    def _page(
        self,
        rid: object,
        namespace: str,
        cursor: object,
        rows: Sequence[Any],
        build: Callable[[list[Any], str | None], mcp.Result],
    ) -> bytes:
        prefix = f"{self._nonce}.{namespace}."
        start = 0
        if cursor is not None:
            token = _string(cursor)
            if not token.startswith(prefix) or not re.fullmatch(
                r"[1-9][0-9]{0,5}", token[len(prefix) :]
            ):
                raise _InvalidParamsError
            start = int(token[len(prefix) :])
            if start >= len(rows):
                raise _InvalidParamsError
        if not rows:
            return _result(rid, build([], None))
        low, high = 1, min(MAX_PAGE, len(rows) - start)
        if start + high == len(rows):
            final = _result(rid, build(list(rows[start:]), None))
            if len(final) <= self.cap:
                return final
            high -= 1
        best = b""
        while low <= high:
            count = (low + high) // 2
            end = start + count
            continuation = f"{prefix}{end}" if end < len(rows) else None
            frame = _result(rid, build(list(rows[start:end]), continuation))
            if len(frame) <= self.cap:
                best, low = frame, count + 1
            else:
                high = count - 1
        return best or self.error(rid, -32602, "Page item exceeds byte budget")

    def _dispatch(self, rid: object, method: str, params: Record) -> bytes:
        if "cursor" in params:
            _string(params["cursor"])
        if method == "server/discover":
            _keys(params)
            return _result(
                rid,
                mcp.DiscoverResult(
                    supported_versions=[REVISION],
                    capabilities=mcp.ServerCapabilities.model_validate(MANIFEST["capabilities"]),
                ),
            )
        if method == "ping":
            _keys(params)
            return _result(rid, mcp.EmptyResult(result_type="complete"))
        if method == "tools/list":
            _keys(params, optional=("cursor",))
            return self._page(
                rid,
                "tools",
                params.get("cursor"),
                TOOLS,
                lambda rows, token: mcp.ListToolsResult(tools=rows, next_cursor=token),
            )
        if method == "resources/list":
            _keys(params, optional=("cursor",))
            return self._page(
                rid,
                "resources",
                params.get("cursor"),
                self._resources,
                lambda rows, token: mcp.ListResourcesResult(resources=rows, next_cursor=token),
            )
        if method == "resources/templates/list":
            _keys(params)
            return _result(rid, mcp.ListResourceTemplatesResult(resource_templates=[]))
        if method == "resources/read":
            _keys(params, ("uri",))
            uri = _string(params["uri"])
            row = self.snapshot.by_id.get(uri.removeprefix(URI)) if uri.startswith(URI) else None
            if row is None:
                raise _InvalidParamsError
            return _result(
                rid,
                mcp.ReadResourceResult(
                    contents=[mcp.TextResourceContents(uri=uri, mime_type=MIME, text=_json(row))]
                ),
            )
        if method != "tools/call":
            return self.error(rid, -32601, "Method not found")
        _keys(params, ("name",), ("arguments",))
        name = _string(params["name"])
        args = _object(params.get("arguments", {}))
        if name not in ("list-records", "get-record"):
            return self.error(rid, -32602, "Unknown tool")
        try:
            if name == "get-record":
                _keys(args, ("id",))
                row = self.snapshot.by_id.get(_string(args["id"]))
                if row is None:
                    raise _InvalidParamsError
                return _result(rid, _tool(row))
            _keys(args, ("collection",), ("cursor",))
            kind = _string(args["collection"])
            if kind not in COLLECTIONS:
                raise _InvalidParamsError
            if "cursor" in args:
                _string(args["cursor"])

            def page(rows: list[Any], token: str | None) -> mcp.CallToolResult:
                body = {
                    "records": rows,
                    "availability": self.snapshot.availability,
                    "exploitability": "INCONCLUSIVE",
                }
                if token is not None:
                    body["nextCursor"] = token
                return _tool(body)

            return self._page(rid, kind, args.get("cursor"), self.snapshot.collections[kind], page)
        except _InvalidParamsError:
            return _result(
                rid,
                mcp.CallToolResult(
                    is_error=True,
                    content=[
                        mcp.TextContent(
                            text="Invalid tool arguments or unknown record. Use a listed collection, ID or continuation."
                        )
                    ],
                ),
            )
