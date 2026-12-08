import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import mcp_types as mcp
import pytest
from mcp import Client, StdioServerParameters

FIXTURES = Path(__file__).parent / "fixtures" / "evidence_mcp"
DISCOVER = json.loads((FIXTURES / "discover.json").read_bytes())
META = DISCOVER["params"]["_meta"]
CAP = 8192
CANARY = "dt0s16.synthetic-private-雪"
KINDS = ("findings", "evidence", "workloads")


def request(method: str, **params: Any) -> dict[str, Any]:
    return {**DISCOVER, "method": method, "params": {"_meta": META, **params}}


def call(name: str, **arguments: Any) -> dict[str, Any]:
    return request("tools/call", name=name, arguments=arguments)


def reader(snapshot: Path = FIXTURES / "assessment.json", cap: int = CAP) -> Any:
    from kimera.evidence_mcp.protocol import Reader

    return Reader.open(snapshot, cap)


def exchange(server: Any, message: Any, cap: int = CAP) -> Any:
    line = json.dumps(message, ensure_ascii=False).encode() + b"\n"
    response = server.reply(line)
    assert 0 < len(response) <= cap and response.endswith(b"\n")
    assert CANARY not in response.decode() and CANARY not in str(json.loads(response))
    return json.loads(response)


def test_negotiate_each_request_independently() -> None:
    server = reader()
    direct = exchange(server, request("resources/list") | {"id": "req-42"})
    assert direct["id"] == "req-42" and "resources" in direct["result"]
    result = exchange(server, DISCOVER)["result"]
    parsed = mcp.DiscoverResult.model_validate(result)
    assert parsed.supported_versions == ["2026-07-28"]
    assert result["capabilities"] == {"tools": {}, "resources": {}}
    assert {"resultType", "ttlMs", "cacheScope"} <= result.keys()
    for field in META:
        incomplete = {key: value for key, value in META.items() if key != field}
        assert exchange(server, request("tools/list", _meta=incomplete))["error"]["code"] == -32602
    for revision in ["1900-01-01", "2025-11-25"]:
        unknown = META | {"io.modelcontextprotocol/protocolVersion": revision}
        error = exchange(server, request("tools/list", _meta=unknown))["error"]
        assert error["code"] == -32022
        assert error["data"] == {"supported": ["2026-07-28"], "requested": revision}
    assert exchange(server, request("ping"))["result"]["resultType"] == "complete"


def test_list_and_retrieve_linked_evidence() -> None:
    server = reader()
    tools = exchange(server, request("tools/list"))["result"]
    assert {t.name for t in mcp.ListToolsResult.model_validate(tools).tools} == {
        "list-records",
        "get-record",
    }
    assert all(t["annotations"]["readOnlyHint"] for t in tools["tools"])
    listed = next(t for t in tools["tools"] if t["name"] == "list-records")
    assert set(listed["inputSchema"]["properties"]["collection"]["enum"]) == set(KINDS)
    assert all(t["inputSchema"]["additionalProperties"] is False for t in tools["tools"])
    resources = exchange(server, request("resources/list"))["result"]
    for result in (tools, resources):
        assert (result["resultType"], result["cacheScope"], result["ttlMs"]) == (
            "complete",
            "private",
            0,
        )
    by_id = {}
    for resource in mcp.ListResourcesResult.model_validate(resources).resources:
        result = exchange(server, request("resources/read", uri=str(resource.uri)))["result"]
        assert (result["resultType"], result["cacheScope"], result["ttlMs"]) == (
            "complete",
            "private",
            0,
        )
        content = result["contents"][0]
        assert content["uri"] == str(resource.uri) and content["mimeType"] == "application/json"
        row = json.loads(content["text"])
        by_id[row["id"]] = row
    found = {}
    for kind in KINDS:
        result = exchange(server, call("list-records", collection=kind))["result"]
        assert result["resultType"] == "complete" and not result.get("isError")
        page = mcp.CallToolResult.model_validate(result).structured_content
        assert page["availability"] == "PARTIAL" and page["exploitability"] == "INCONCLUSIVE"
        assert page["records"] and "nextCursor" not in page
        found[kind] = page["records"]
        for row in page["records"]:
            got = exchange(server, call("get-record", id=row["id"]))["result"]["structuredContent"]
            assert got == by_id[row["id"]] == row
    (finding,) = found["findings"]
    (workload,) = found["workloads"]
    scan, partial = found["evidence"]
    assert len(by_id) == 4
    assert workload["findingId"] == scan["findingId"] == finding["id"]
    assert finding["matchCount"] == 1 and finding["kev"] == "listed"
    assert (scan["assertion"], partial["coverage"], partial["freshness"]) == (
        "PRESENT",
        "PARTIAL",
        "EXPIRED",
    )


def test_redact_all_returned_surfaces(tmp_path: Path) -> None:
    raw = json.loads((FIXTURES / "assessment.json").read_bytes())
    raw["image"]["findings"][0].update(explanation=CANARY, package=CANARY)
    raw["reads"] = [{"coverage": "PARTIAL", "read": {"query": CANARY, "records": [CANARY]}}]
    raw["freshness"][1] = CANARY
    obs = raw["observations"][1]
    obs.update(claim=CANARY, subject=CANARY, coverage=CANARY)
    obs["ref"] = dict.fromkeys(obs["ref"], CANARY)
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(raw))
    server = reader(path)
    for kind in KINDS:
        page = exchange(server, call("list-records", collection=kind))["result"][
            "structuredContent"
        ]
        for row in page["records"]:
            assert (
                row
                == exchange(server, call("get-record", id=row["id"]))["result"]["structuredContent"]
            )
    resources = exchange(server, request("resources/list"))["result"]["resources"]
    for resource in resources:
        exchange(server, request("resources/read", uri=resource["uri"]))
    for meta in [
        None,
        [],
        META | {"io.modelcontextprotocol/protocolVersion": CANARY},
        META | {"io.modelcontextprotocol/clientCapabilities": CANARY},
        META | {"io.modelcontextprotocol/clientInfo": {"version": CANARY}},
        META | {"io.modelcontextprotocol/clientCapabilities": {"extensions": [CANARY]}},
    ]:
        assert exchange(server, request("tools/list", _meta=meta))["error"]["code"] == -32602
    assert exchange(server, request(CANARY))["error"]["code"] == -32601


def test_bound_encoded_responses(tmp_path: Path) -> None:
    raw = json.loads((FIXTURES / "assessment.json").read_bytes())
    cap = 1024
    raw.update(image=None, observations=[raw["observations"][1]] * 90, freshness=["EXPIRED"] * 90)
    raw["observations"][0]["subject"] = "界" * 3000
    path = tmp_path / "rows.json"
    path.write_text(json.dumps(raw, ensure_ascii=False))
    server = reader(path, cap)
    for method, key in [
        ("tools/list", "tools"),
        ("resources/list", "resources"),
        ("tools/call", "records"),
    ]:
        cursor: dict[str, str] = {}
        rows = []
        seen = set()
        while True:
            msg = (
                call("list-records", collection="evidence", **cursor)
                if method == "tools/call"
                else request(method, **cursor)
            )
            result = exchange(server, msg, cap)["result"]
            page = result["structuredContent"] if method == "tools/call" else result
            rows.extend(page[key])
            if "nextCursor" not in page:
                break
            assert page[key] and page["nextCursor"] not in seen
            seen.add(page["nextCursor"])
            cursor = {"cursor": page["nextCursor"]}
        assert (
            len(rows)
            == len({row.get("id") or row["name"] for row in rows})
            == (2 if method == "tools/list" else 90)
        )
    near = exchange(
        server, request("resources/read", uri="kimera://snapshot/e-1") | {"id": "雪" * 275}, cap
    )
    assert near["id"] == "雪" * 275 and "error" in near
    raw.update(observations=[], freshness=[], availability="UNAVAILABLE")
    path.write_text(json.dumps(raw))
    assert (
        exchange(server, call("get-record", id="e-90"), cap)["result"]["structuredContent"]["id"]
        == "e-90"
    )
    blank = exchange(reader(path, cap), call("list-records", collection="evidence"), cap)["result"]
    assert (
        blank["structuredContent"]["records"] == []
        and blank["structuredContent"]["availability"] == "UNAVAILABLE"
    )


def test_reject_input_outside_the_read_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    server = reader()

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("A request reached an external I/O sink")

    for sink in (
        "builtins.open",
        "io.open",
        "os.open",
        "os.system",
        "subprocess.Popen",
        "socket.socket",
    ):
        monkeypatch.setattr(sink, forbidden)
    for kind in KINDS:
        page = exchange(server, call("list-records", collection=kind))["result"][
            "structuredContent"
        ]
        for row in page["records"]:
            assert (
                exchange(server, call("get-record", id=row["id"]))["result"]["structuredContent"]
                == row
            )
    for resource in exchange(server, request("resources/list"))["result"]["resources"]:
        assert exchange(server, request("resources/read", uri=resource["uri"]))["result"][
            "contents"
        ]
    for query in ("../../outside", "fetch logs", "https://example.invalid", CANARY):
        for msg in (
            request("resources/read", uri=query),
            request("resources/list", cursor=query),
            request("tools/list", path=query),
            call("get-record", id=query),
            call("list-records", collection="findings", dql=query),
            call("execute", command=query),
            request("tools/call", name="get-record", arguments=[query]),
        ):
            reply = exchange(server, msg)
            assert "error" in reply or reply["result"]["isError"]
            assert query not in str(reply)


def test_installed_stdio_frames_and_exit() -> None:
    async def conversation() -> tuple[bytes, bytes, int | None]:
        proc = await asyncio.create_subprocess_exec(
            str(Path(sys.executable).with_name("kimera-evidence-mcp")),
            "--snapshot",
            str(FIXTURES / "assessment.json"),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        notification = {
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 2},
        }
        frames = [
            json.dumps(notification).encode(),
            b"{" + CANARY.encode(),
            b"x" * 200000,
            (FIXTURES / "discover.json").read_bytes().strip(),
        ]
        out, err = await asyncio.wait_for(proc.communicate(b"\n".join(frames) + b"\n"), timeout=10)
        return out, err, proc.returncode

    out, err, code = asyncio.run(conversation())
    assert code == 0 and err == b""
    first, second, final = [json.loads(line) for line in out.splitlines()]
    assert CANARY.encode() not in out
    assert first["error"]["code"] == -32700 and "error" in second
    assert final["result"]["supportedVersions"] == ["2026-07-28"]


def test_sdk_client_reads_the_installed_stdio_server() -> None:
    async def read_both_forms() -> None:
        launch = StdioServerParameters(
            command=str(Path(sys.executable).with_name("kimera-evidence-mcp")),
            args=["--snapshot", str(FIXTURES / "assessment.json")],
        )
        async with Client(launch, read_timeout_seconds=5) as client:
            assert {t.name for t in (await client.list_tools()).tools} == {
                "get-record",
                "list-records",
            }
            resources = (await client.list_resources()).resources
            page = await client.call_tool("list-records", {"collection": "findings"})
            (row,) = page.structured_content["records"]
            got = await client.call_tool("get-record", {"id": row["id"]})
            uri = next(r.uri for r in resources if r.name == row["id"])
            (content,) = (await client.read_resource(uri)).contents
            assert isinstance(content, mcp.TextResourceContents)
            assert row == got.structured_content == json.loads(content.text)

    asyncio.run(read_both_forms())


def test_unknown_claims_stay_unknown_and_conflicts_remain_visible(tmp_path: Path) -> None:
    raw = json.loads((FIXTURES / "assessment.json").read_bytes())
    obs = raw["observations"][1]
    obs["claim"] = "vulnerability_finding"
    obs["scope"].update(pod_uid=CANARY, container_name=CANARY)
    raw.update(
        image=None,
        availability="AVAILABLE",
        freshness=["CURRENT", "CURRENT"],
        current_indices=[0, 1],
        conflicts=[{"present": [0], "absent": [1]}],
        observations=[
            obs | {"confidence": None, "assertion": "PRESENT", "coverage": "COMPLETE"},
            obs | {"confidence": 0.0, "assertion": "ABSENT", "coverage": "COMPLETE"},
        ],
    )
    path = tmp_path / "conflicting.json"
    path.write_text(json.dumps(raw))
    server = reader(path)
    evidence = exchange(server, call("list-records", collection="evidence"))["result"][
        "structuredContent"
    ]["records"]
    assert [row["confidence"] for row in evidence] == [None, 0.0]
    for row in evidence:
        assert row["current"] and row["conflicted"]
        finding = exchange(server, call("get-record", id=row["findingId"]))["result"][
            "structuredContent"
        ]
        assert finding["assertion"] == row["assertion"]
        scope = exchange(server, call("get-record", id=row["workloadId"]))["result"][
            "structuredContent"
        ]
        assert scope["scope"] == "container"


def test_invalid_snapshot_exits_without_echo(tmp_path: Path) -> None:
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps({"as_of": CANARY}))

    async def launch() -> None:
        child = await asyncio.create_subprocess_exec(
            str(Path(sys.executable).with_name("kimera-evidence-mcp")),
            "--snapshot",
            str(path),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await child.communicate()
        assert (
            child.returncode != 0
            and not out
            and err == b"Invalid snapshot or response byte budget.\n"
        )

    asyncio.run(launch())
