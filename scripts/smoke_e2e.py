"""Exercise a live loopback origin with deterministic public-web transport fixtures."""

import http.client
import json
import struct
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.app import SubcentServerApp, create_http_server
from server.jcs_strict import strict_jcs_bytes, strict_json_loads
from server.ledger import ClearingLedger
from server.protocol import MCP_PROTOCOL_VERSION
from server.receipts import build_telemetry_receipt, verify_receipt_offline
from server.tools import TOOLS_BY_NAME
from starter.python import TabClient


def dns(query, name, kind):
    records = [bytes([1, 1, 1, 1])] if kind == 1 else []
    packet = query[:2] + struct.pack("!5H", 0x8180, 1, len(records), 0, 0) + query[12:]
    for record in records:
        packet += b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(record)) + record
    return packet


HOOKS = {
    "resolver": lambda *_: ["1.1.1.1"],
    "connect_fn": lambda *_: (200, {"Content-Type": "text/html"}, b"<title>Smoke</title><p>Example</p>"),
    "dns_transport": dns,
    "tls_probe_fn": lambda *_: {"tls": {"reachable": True, "cert_verified": True}, "headers": {"https_status": 200}},
}
INPUTS = {"extract": {"url": "https://example.org/"}, "verify_domain": {"domain": "example.org"},
          "audit_diff": {"diff": "+print(42)"}}


def run(server, ledger):
    verified = 0

    def verify(fragment):
        nonlocal verified
        proof = verify_receipt_offline(fragment, expected_server_pubkey_hex=ledger.server_pubkey_hex)
        assert proof["zero_rpc"] and proof["proof_fragment"].startswith("v1z.")
        assert proof["payload"]["custody_held_micro"] == proof["payload"]["leaked_micro"] == 0
        verified += 1
        return proof["payload"]

    def request(path, data=None, headers=None, status=200):
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
        try:
            wire = None if data is None else strict_jcs_bytes(data)
            conn.request("GET" if wire is None else "POST", path, wire, headers or {})
            response = conn.getresponse()
            h, obj = response.headers, strict_json_loads(response.read())
            assert response.status == status, (path, response.status, obj.get("error_code"))
            assert h["X-Valun-Custody-Micro"] == "0"
            if path == "/mcp":
                assert h["MCP-Protocol-Version"] == MCP_PROTOCOL_VERSION
            if status == 200 and (path.startswith("/v1/") or path == "/mcp" and data["method"] == "tools/call"):
                assert h["X-Valun-Verify-Url"].endswith("#proof=" + h["X-Valun-Proof"])
                signed = verify(h["X-Valun-Verify-Url"])
                if path == "/mcp":
                    assert obj["result"]["_meta"]["valun_proof"] == h["X-Valun-Proof"]
                if "amount_micro" in signed:
                    assert signed["total_micro"] == int(h["X-Valun-Cumulative-Micro"])
                else:
                    assert obj["proof_fragment"] == h["X-Valun-Proof"]
            return obj
        finally:
            conn.close()

    def voucher(client, spec, seq):
        return client.sign_call(endpoint=spec.path, tool_name=spec.name, amount_micro=spec.price_micro_usd,
                                schema_sha256=spec.schema_sha256, seq=seq)

    rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert len(request("/mcp", rpc)["result"]["tools"]) == 3
    for rail in ("x402", "mpp", "valun_tab", "mcp"):
        client = TabClient(rail=rail)
        total = 0
        for seq, spec in enumerate(TOOLS_BY_NAME.values(), 1):
            v = voucher(client, spec, seq)
            total += spec.price_micro_usd
            data = INPUTS[spec.name]
            if rail == "mcp":
                request("/mcp", {**rpc, "method": "tools/call", "params": {"name": spec.name, "arguments": data}},
                        {**client.build_tab_headers(v), "MCP-Protocol-Version": MCP_PROTOCOL_VERSION})
            else:
                headers = (client.build_x402_headers(v) if rail == "x402" else
                           client.build_mpp_headers(v, cumulative_micro=total) if rail == "mpp" else
                           client.build_tab_headers(v))
                request(spec.path, data, headers)
        assert request("/v1/tabs/settle", {"tab_id": client.tab_id})["net_settlement_micro"] == total

    client, spec = TabClient(), TOOLS_BY_NAME["audit_diff"]
    for seq in range(32, 0, -1):
        headers = {**client.build_tab_headers(voucher(client, spec, seq)), "Idempotency-Key": str(seq)}
        request(spec.path, {"diff": f"+print({seq})"}, headers)
    assert request(spec.path, {"diff": "+print(1)"}, headers, 409)["error_code"] == "E_SEQ_REPLAY"
    retry = {**client.build_tab_headers(voucher(client, spec, 33)), "Idempotency-Key": "1"}
    rejected = request(spec.path, {"diff": "+print(1)"}, retry, 409)
    assert rejected["error_code"] == "E_RETRY_LOOP_DETECTED" and rejected["details"]["incremental_spend_micro"] == 0
    verify(rejected["details"]["prior_receipt_fragment"])
    extract = TOOLS_BY_NAME["extract"]
    blocked = request(extract.path, {"url": "https://127.0.0.1/"},
                      client.build_tab_headers(voucher(client, extract, 33)), 403)
    assert blocked["error_code"] == "E_SSRF_BLOCKED"
    settlement = request("/v1/tabs/settle", {"tab_id": client.tab_id})
    assert settlement["batch_compression"] == "32 -> 1" and settlement["net_settlement_micro"] == 256000
    verify(request("/receipt/latest")["verify_url"])
    stats = request("/stats")
    summary = verify(build_telemetry_receipt(stats, ledger.server_kp)["verify_url"])
    assert summary["gross_micro_calls"] == 44 and summary["gross_volume_micro"] == 316000
    assert summary["ssrf_blocked"] == summary["replays_blocked"] == summary["retry_loops_killed"] == 1
    return {"ok": True, "transport": "loopback HTTP with fixture DNS/TLS/HTTPS", "offline_checks": verified,
            "burst": settlement["batch_compression"], **summary}


def main():
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, **HOOKS)
        with create_http_server(app, port=0) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.02,))
            thread.start()
            try:
                print(json.dumps(run(server, ledger), sort_keys=True, indent=2))
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
