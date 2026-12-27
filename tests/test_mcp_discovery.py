"""Loopback checks for the directory's advertised MCP 2026-07-28 revision.

https://modelcontextprotocol.io/specification/2026-07-28/server/discover
https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching
"""

import pytest

from chaos_support import request, serving
from server.app import SubcentServerApp
from server.ledger import ClearingLedger
from server.protocol import MCP_PROTOCOL_VERSION
from server.tools import TOOLS_BY_NAME


class DiscoveryUnsupported(AssertionError):
    pass


class MissingListMetadata(AssertionError):
    pass


def rpc(method):
    assert MCP_PROTOCOL_VERSION == "2026-07-28"
    meta = {
        "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "offline-check", "version": "1.0.0"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {"_meta": meta}}
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        "Mcp-Method": method,
    }
    with ClearingLedger(":memory:") as ledger, serving(SubcentServerApp(ledger)) as server:
        status, response_headers, reply = request(server, "/mcp", body, headers)
        assert ledger.get_stats()["gross_micro_calls"] == 0
    assert response_headers["MCP-Protocol-Version"] == MCP_PROTOCOL_VERSION
    assert response_headers.get_content_type() == "application/json"
    assert reply["id"] == body["id"] and reply["jsonrpc"] == "2.0"
    return status, reply


def assert_complete(result):
    assert result["resultType"] == "complete"
    assert type(result["ttlMs"]) is int and result["ttlMs"] >= 0
    assert result["cacheScope"] in ("public", "private")


@pytest.mark.xfail(strict=True, raises=DiscoveryUnsupported,
                   reason="manual_review_only: server/app.py rejects server/discover")
def test_server_discover():
    status, reply = rpc("server/discover")
    if status == 400 and reply["error"]["code"] == -32601:
        assert "result" not in reply
        assert reply["error"]["data"]["error_code"] == "E_MCP_ERROR"
        assert reply["error"]["data"]["leaked_micro"] == 0
        raise DiscoveryUnsupported("server/discover returned 400 / -32601 (unknown method)")
    assert status == 200 and "error" not in reply
    result = reply["result"]
    assert_complete(result)
    assert MCP_PROTOCOL_VERSION in result["supportedVersions"]
    assert isinstance(result["capabilities"]["tools"], dict)


@pytest.fixture
def tool_list():
    status, reply = rpc("tools/list")
    assert status == 200 and "error" not in reply
    return reply["result"]


def test_tools_list_with_per_request_metadata(tool_list):
    assert {tool["name"] for tool in tool_list["tools"]} == set(TOOLS_BY_NAME)


@pytest.mark.xfail(strict=True, raises=MissingListMetadata,
                   reason="manual_review_only: server/app.py returns only tools in the list result")
def test_tools_list_cache_metadata(tool_list):
    if set(tool_list) == {"tools"}:
        raise MissingListMetadata("tools/list omitted resultType, ttlMs and cacheScope")
    assert_complete(tool_list)
