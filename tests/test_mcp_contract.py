"""Exercise all tools and the MCP 2026-07-28 response and error contracts.

https://modelcontextprotocol.io/specification/2026-07-28/server/tools
https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning
https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
"""

import json

import pytest
from jsonschema import Draft202012Validator

from chaos_support import serving
from server.app import SubcentServerApp
from server.ledger import ClearingLedger
from server.protocol import MCP_PROTOCOL_VERSION
from server.tools import TOOLS_BY_NAME
from starter.python import TabClient
from test_wave2 import ARGS, HOOKS, request

TOOLS = ("extract", "verify_domain", "audit_diff")
BAD_INPUTS = {
    "extract": [{"url": ""}, {"url": "a" * 2049}, {"url": "x", "max_chars": True},
                {"url": "x", "max_chars": 199}, {"url": "x", "max_chars": 50001}],
    "verify_domain": [{"domain": ""}, {"domain": "x" * 254}, {"domain": "x", "timeout_sec": True},
                      {"domain": "x", "timeout_sec": 0}, {"domain": "x", "timeout_sec": 11}],
    "audit_diff": [{"diff": ""}, {"manifest": ""}, {"diff": False},
                   {"manifest": "x", "manifest_type": "unknown"}],
}


@pytest.fixture
def origin():
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, resolver=HOOKS["resolver"], connect_fn=HOOKS["connect_fn"],
                               dns_transport=HOOKS["dns_transport"], tls_probe_fn=HOOKS["tls_probe_fn"])
        with serving(app) as server:
            yield server


def envelope(method, version=MCP_PROTOCOL_VERSION, **params):
    meta = {
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientInfo": {"name": "contract-test", "version": "1.0.0"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
               "MCP-Protocol-Version": version, "Mcp-Method": method}
    if "name" in params:
        headers["Mcp-Name"] = params["name"]
    body = {"jsonrpc": "2.0", "id": "contract", "method": method, "params": {"_meta": meta, **params}}
    return body, headers


def call_tool(server, name):
    spec = TOOLS_BY_NAME[name]
    client = TabClient(rail="mcp")
    voucher = client.sign_call(endpoint=spec.path, tool_name=name, seq=1,
                               amount_micro=spec.price_micro_usd, schema_sha256=spec.schema_sha256)
    body, headers = envelope("tools/call", name=name, arguments=ARGS[name])
    status, head, reply = request(server, "/mcp", body, {**headers, **client.build_tab_headers(voucher)})
    assert status == 200 and head.get_content_type() == "application/json"
    assert reply["id"] == body["id"] and reply["jsonrpc"] == "2.0" and "error" not in reply
    return reply["result"]


@pytest.mark.parametrize("name", TOOLS)
def test_input_and_structured_delivery(origin, name):
    status, head, reply = request(origin, "/mcp", *envelope("tools/list"))
    assert status == 200 and head["MCP-Protocol-Version"] == MCP_PROTOCOL_VERSION
    tools = reply["result"]["tools"]
    assert [tool["name"] for tool in tools] == list(TOOLS)
    descriptor = next(tool for tool in tools if tool["name"] == name)
    assert descriptor == TOOLS_BY_NAME[name].descriptor
    for field in ("inputSchema", "outputSchema"):
        schema = descriptor[field]
        Draft202012Validator.check_schema(schema)
        assert schema["type"] == "object" and schema["additionalProperties"] is False
    inputs = Draft202012Validator(descriptor["inputSchema"])
    assert inputs.is_valid(ARGS[name])
    for bad in [{}, {**ARGS[name], "unknown": 0}, *BAD_INPUTS[name]]:
        assert not inputs.is_valid(bad)

    result = call_tool(origin, name)
    assert result["isError"] is False
    delivery = result["structuredContent"]
    outputs = Draft202012Validator(descriptor["outputSchema"])
    assert outputs.is_valid(delivery)
    assert not outputs.is_valid({**delivery, "unexpected": True})
    for field in descriptor["outputSchema"]["required"]:
        assert not outputs.is_valid({k: v for k, v in delivery.items() if k != field})
    assert len(result["content"]) == 1 and result["content"][0]["type"] == "text"
    assert json.loads(result["content"][0]["text"]) == delivery
    assert origin.app.ledger.get_stats()["gross_micro_calls"] == 1


@pytest.mark.parametrize("case, code", [
    ("malformed", -32700), ("version", -32600), ("invalid-id", -32600),
    ("unknown-tool", -32602), ("bad-arguments", -32602), ("list-params", -32602),
])
def test_rpc_errors_are_free(origin, case, code):
    body, headers = envelope("tools/list")
    if case == "malformed":
        body = b"{"
    elif case == "version":
        body["jsonrpc"] = "1.0"
    elif case == "invalid-id":
        body["id"] = True
    elif case == "unknown-tool":
        body, headers = envelope("tools/call", name="missing", arguments={})
    elif case == "bad-arguments":
        body, headers = envelope("tools/call", name="extract", arguments=[])
    else:
        body["params"]["unknown"] = True
    status, _, reply = request(origin, "/mcp", body, headers)
    assert status == 400 and reply["jsonrpc"] == "2.0" and "result" not in reply
    assert reply.get("id") == (None if case in ("malformed", "invalid-id") else "contract")
    assert reply["error"]["code"] == code and reply["error"]["message"]
    assert origin.app.ledger.get_stats()["gross_micro_calls"] == 0


@pytest.mark.parametrize("name", TOOLS)
def test_call_result_type(origin, name):
    result_type = call_tool(origin, name).get("resultType")
    assert result_type == "complete"


def test_internal_rpc_error(origin, monkeypatch):
    def fail(*args):
        raise RuntimeError("synthetic internal detail")

    monkeypatch.setattr(origin.app, "post", fail)
    body, headers = envelope("tools/list")
    _, _, reply = request(origin, "/mcp", body, headers)
    assert "synthetic internal detail" not in json.dumps(reply)
    assert reply.get("error", {}).get("code") == -32603
    assert reply["jsonrpc"] == "2.0" and reply["id"] == body["id"]


@pytest.mark.parametrize("case, expected", [
    ("unknown-method", (404, -32601)),
    ("unsupported-version", (400, -32022)),
    ("missing-method", (400, -32020)),
    ("missing-version", (400, -32020)),
    ("missing-name", (400, -32020)),
    ("different-method", (400, -32020)),
    ("different-version", (400, -32020)),
    ("different-name", (400, -32020)),
])
def test_streamable_http_errors(origin, case, expected):
    other_version = "1900-01-01"
    body, headers = envelope("tools/list")
    if case == "unknown-method":
        body, headers = envelope("unknown")
    elif case == "unsupported-version":
        body, headers = envelope("tools/list", version=other_version)
    elif case == "missing-method":
        del headers["Mcp-Method"]
    elif case == "missing-version":
        del headers["MCP-Protocol-Version"]
    elif case == "different-method":
        headers["Mcp-Method"] = "server/discover"
    elif case == "different-version":
        body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = other_version
    else:
        body, headers = envelope("tools/call", name="extract", arguments=ARGS["extract"])
        if case == "missing-name":
            del headers["Mcp-Name"]
        else:
            headers["Mcp-Name"] = "audit_diff"
    status, _, reply = request(origin, "/mcp", body, headers)
    assert origin.app.ledger.get_stats()["gross_micro_calls"] == 0
    error = reply.get("error", {})
    assert (status, error.get("code")) == expected
    assert "result" not in reply and reply["jsonrpc"] == "2.0" and reply["id"] == body["id"]
    if case == "unsupported-version":
        assert error["data"]["requested"] == other_version
        assert MCP_PROTOCOL_VERSION in error["data"]["supported"]
