"""Local HTTP contracts. All upstream transports are in-memory fixtures."""

import hashlib
import json
import re
import threading
import tomllib
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from scripts.smoke_e2e import HOOKS, dns
from server._valun_loader import decode_proof_fragment, encode_proof_fragment
from server.app import SubcentServerApp, create_http_server
from server.errors import SubcentError
from server.jcs_strict import (
    compute_schema_sha256, strict_jcs_bytes, validate_object_against_schema,
)
from server.ledger import ClearingLedger
from server.receipts import verify_receipt_offline
from server.tools import TOOLS_BY_NAME
from starter.python import TabClient, with_valun_tab, withValunTab
from test_wave2 import request, rpc, unpack

ROOT = Path(__file__).resolve().parents[1]
EXTRACT, DOMAIN, AUDIT = (TOOLS_BY_NAME[k] for k in ("extract", "verify_domain", "audit_diff"))
PIN = "X-Valun-Schema-Sha256"
WRONG = "0" * 64
SCHEMA = {"type": "object", "required": ["n"], "additionalProperties": False,
          "properties": {"n": {"type": "integer", "minimum": 0}}}


@contextmanager
def serving(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@pytest.fixture
def origin():
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, **HOOKS)
        with serving(create_http_server(app, port=0)) as server:
            yield server


@pytest.fixture
def starter():
    assert with_valun_tab is withValunTab
    paid = withValunTab(lambda x: {"n": x["n"]}, price_micro=2000, schema=SCHEMA)
    try:
        yield paid
    finally:
        paid.close()


def stats(server):
    status, _, data = request(server, "/stats")
    assert status == 200 and data["unit"] == "USD_MICRO"
    assert data["custody_held_micro"] == data["leaked_micro"] == 0
    assert data["api_keys_required"] is False
    return data


def voucher(client, spec, seq, pin=None):
    return client.sign_call(endpoint=spec.path, tool_name=spec.name, seq=seq,
                            amount_micro=spec.price_micro_usd, schema_sha256=pin or spec.schema_sha256)


def checked(server, fragment):
    proof = verify_receipt_offline(fragment, expected_server_pubkey_hex=server.app.ledger.server_pubkey_hex)
    assert proof["ok"] and proof["zero_rpc"] is True and "#proof=v1z." in proof["verify_url"]
    payload = proof["payload"]
    assert payload["custody_held_micro"] == payload["leaked_micro"] == 0
    return payload


def delivered(server, spec, args, response):
    status, h, body = response
    assert status == 200, body
    if "jsonrpc" in body:
        assert body["result"]["_meta"]["valun_proof"] == h["X-Valun-Proof"]
        body = body["result"]["structuredContent"]
    payload = checked(server, h["X-Valun-Proof"])
    assert h["X-Valun-Verify-Url"].endswith("#proof=" + h["X-Valun-Proof"])
    assert h[PIN] == payload["schema_sha256"] == compute_schema_sha256(spec.output_schema)
    assert validate_object_against_schema(body, spec.output_schema) is None
    assert payload["amount_micro"] == spec.price_micro_usd == int(h["X-Valun-Amount-Micro"])
    assert payload["endpoint"] == spec.path
    for value, field in ((args, "input_sha256"), (body, "output_sha256")):
        assert hashlib.sha256(strict_jcs_bytes(value, utf16_keys=True)).hexdigest() == payload[field]
    return payload


def rejected(server, path, args, headers, status, code):
    before = stats(server)
    actual, h, error = request(server, path, args, headers)
    assert (actual, error.get("error_code")) == (status, code), error
    assert "X-Valun-Proof" not in h
    assert error["custody_held_micro"] == error["leaked_micro"] == 0
    after = stats(server)
    for field in ("gross_volume_micro", "gross_micro_calls", "tabs_open", "latest_proof_fragment"):
        assert before[field] == after[field]
    return error.get("details")


def settle(server, client, lines, total):
    status, h, batch = request(server, "/v1/tabs/settle", client.sign_settle())
    assert status == 200 and h["X-Valun-Proof"] == batch["proof_fragment"]
    payload = checked(server, batch["verify_url"])
    n = len(lines)
    commitment = hashlib.sha256(b"valun-subcent/calls/1\0")
    for seq in sorted(lines):
        commitment.update(hashlib.sha256(lines[seq].encode("ascii")).digest())
    expected = {"calls_count": n, "settlement_tickets": 1, "calls_sha256": commitment.hexdigest(),
                "batch_compression": f"{n} -> 1", "total_micro": total, "net_settlement_micro": total,
                "fees_saved_vs_card_30c_micro": (n - 1) * 300_000,
                "fees_saved_vs_mpp_50c_micro": (n - 1) * 500_000}
    for key, value in expected.items():
        assert payload[key] == batch[key] == value
    assert type(payload["net_settlement_micro"]) is int
    fragment = batch["proof_fragment"]
    bundle = decode_proof_fragment(fragment)
    sig = bytearray.fromhex(bundle["signature_hex"])
    sig[-1] ^= 1
    bundle["signature_hex"] = sig.hex()
    with pytest.raises(SubcentError, match="E_BUNDLE_FORMAT"):
        verify_receipt_offline(encode_proof_fragment(bundle))
    with pytest.raises(SubcentError, match="E_QUERY_LEAK_FORBIDDEN"):
        verify_receipt_offline("?proof=" + fragment)
    return batch


def test_public_https_policy_and_accounting(origin):
    # No DNS or network access is possible through these fixtures.
    resolver, connect, probe = Mock(return_value=["93.184.216.34"]), Mock(), Mock()
    origin.app.hooks["extract"].update(resolver=resolver, connect_fn=connect)
    origin.app.hooks["verify_domain"]["tls_probe_fn"] = probe
    client = TabClient()
    blocked = 0

    def deny(spec, args):
        nonlocal blocked
        headers = client.build_tab_headers(voucher(client, spec, 1))
        rejected(origin, spec.path, args, headers, 403, "E_SSRF_BLOCKED")
        blocked += 1
        snapshot = stats(origin)
        assert snapshot["ssrf_blocked"] == blocked
        assert snapshot["gross_volume_micro"] == snapshot["gross_micro_calls"] == 0

    for url in ("http://example.com", "file:///etc/passwd", "ftp://example.com",
                "gopher://127.0.0.1:70", "data:text/html,hi", "https://169.254.169.254/latest/meta-data/"):
        deny(EXTRACT, {"url": url})
    for host in ("127.0.0.1", "localhost", "0.0.0.0", "10.0.0.1", "172.16.0.1", "192.168.1.1",
                 "100.64.0.1", "[::1]", "[::ffff:127.0.0.1]", "[::ffff:169.254.169.254]",
                 "[fe80::1]", "[fc00::1]", "[fd00:ec2::254]", "[64:ff9b::127.0.0.1]",
                 "metadata.google.internal", "printer.local", "db.internal", "2130706433",
                 "0x7f000001", "user:pass@example.com", "example.com:8443"):
        deny(EXTRACT, {"url": f"https://{host}/"})
    resolver.assert_not_called()
    resolver.return_value = ["93.184.216.34", "127.0.0.1"]
    page = {"url": "https://pub.example/a"}
    deny(EXTRACT, page)
    connect.assert_not_called()
    resolver.return_value = ["93.184.216.34"]
    for location in ("http://pub.example/b", "https://169.254.169.254/"):
        connect.reset_mock()
        connect.return_value = (302, {"Location": location}, b"")
        deny(EXTRACT, page)
        connect.assert_called_once()

    def private_answer(query, name, kind):
        packet = dns(query, name, kind)
        return packet[:-4] + bytes([169, 254, 169, 254]) if kind == 1 else packet

    origin.app.hooks["verify_domain"]["dns_transport"] = private_answer
    deny(DOMAIN, {"domain": "pub.example"})
    probe.assert_not_called()
    assert blocked == 31


def reverse_burst(server, client, entries):
    lines, sent, total = {}, {}, 0
    for seq, spec, args in entries:
        headers = client.build_tab_headers(voucher(client, spec, seq))
        response = request(server, spec.path, args, headers)
        payload = delivered(server, spec, args, response)
        total += spec.price_micro_usd
        assert payload["seq"] == seq and payload["total_micro"] == total
        lines[seq] = response[1]["X-Valun-Proof"]
        sent[seq] = (spec.path, args, headers)
    return lines, sent, total


def test_mixed_reverse_window_and_age_64(origin):
    def entry(seq):
        spec, args = ((EXTRACT, {"url": f"https://example.org/{seq}"}),
                      (DOMAIN, {"domain": f"d{seq}.example.org"}),
                      (AUDIT, {"diff": f"+print({seq})"}))[(seq - 1) % 3]
        return seq, spec, args

    client = TabClient()
    lines, sent, total = reverse_burst(origin, client, map(entry, range(32, 0, -1)))
    assert total == 11 * 3000 + 11 * 4000 + 10 * 8000
    for count, seq in enumerate((1, 16, 32), 1):
        rejected(origin, *sent[seq], 409, "E_SEQ_REPLAY")
        assert stats(origin)["replays_blocked"] == count
    _, spec, args = entry(65)
    result = request(origin, spec.path, args, client.build_tab_headers(voucher(client, spec, 65)))
    total += 4000
    assert delivered(origin, spec, args, result)["total_micro"] == total
    lines[65] = result[1]["X-Valun-Proof"]
    rejected(origin, *sent[1], 409, "E_SEQ_TOO_OLD")
    assert stats(origin)["replays_blocked"] == 4
    assert settle(origin, client, lines, total)["calls_count"] == 33


@pytest.mark.parametrize("count", [32, 64])
def test_full_reverse_tab(origin, count):
    client = TabClient()
    entries = ((i, EXTRACT, {"url": f"https://example.org/{i}"}) for i in range(count, 0, -1))
    lines, _, total = reverse_burst(origin, client, entries)
    assert total == count * 3000
    settle(origin, client, lines, total)


def test_retry_bucket(origin, monkeypatch):
    # Freeze the ledger clock so scheduling across a minute boundary cannot change the action.
    monkeypatch.setattr("server.ledger._now", lambda now_sec=None: 1_800_000_001)
    client = TabClient()
    args = {"diff": "+print('once')"}
    result = request(origin, AUDIT.path, args, client.build_tab_headers(voucher(client, AUDIT, 1)))
    assert delivered(origin, AUDIT, args, result)["amount_micro"] == 8000
    details = rejected(origin, AUDIT.path, args, client.build_tab_headers(voucher(client, AUDIT, 2)),
                       409, "E_RETRY_LOOP_DETECTED")
    assert details["incremental_spend_micro"] == 0 and details["prior_seq"] == 1
    assert details["prior_receipt_fragment"] == result[1]["X-Valun-Proof"]
    data = stats(origin)
    assert (data["gross_micro_calls"], data["gross_volume_micro"], data["retry_loops_killed"]) == (1, 8000, 1)


def test_preflight_and_delivery_latch(origin, monkeypatch):
    client, args = TabClient(), {"url": "https://example.org/page"}
    headers = client.build_tab_headers(voucher(client, EXTRACT, 1))
    fetch = Mock(wraps=HOOKS["connect_fn"])
    origin.app.hooks["extract"]["connect_fn"] = fetch
    rejected(origin, EXTRACT.path, args, {**headers, PIN: WRONG}, 409, "E_SCHEMA_DRIFT")
    rejected(origin, EXTRACT.path, args, client.build_tab_headers(voucher(client, EXTRACT, 1, WRONG)),
             409, "E_SCHEMA_DRIFT")
    oversized = TabClient(tab_cap_micro=500_001)
    rejected(origin, EXTRACT.path, args, oversized.build_tab_headers(voucher(oversized, EXTRACT, 1)),
             403, "E_TAB_CAP_EXCEEDED")
    fetch.assert_not_called()
    for change in ({"schema_sha256": WRONG}, {"content_sha256": "invalid"}):
        def malformed(args, **hooks):
            return {**EXTRACT.execute(args, **hooks), **change}

        with monkeypatch.context() as patch:
            patch.setitem(origin.app.routes, EXTRACT.path, (replace(EXTRACT, execute=malformed), ""))
            rejected(origin, EXTRACT.path, args, headers, 422, "E_DELIVERY_SCHEMA_MISMATCH")
    assert fetch.call_count == 2
    assert stats(origin)["gross_volume_micro"] == 0
    delivered(origin, EXTRACT, args, request(origin, EXTRACT.path, args, headers))


def test_public_snapshots_and_strip(origin):
    client = TabClient(tab_id="private-tab-wave4")
    samples = ["ghp_" + "Q7" * 15, "sk_live_" + "W9" * 12]
    lines = [f"+const value{i} = '{s}'" for i, s in enumerate(samples)]
    path_marker = "private-path-94c2"
    url = f"https://example.org/{path_marker}"
    private = [*samples, *lines, path_marker, url, client.tab_id, client.key_pair.pubkey.hex()]
    for seq, (spec, args) in enumerate(((AUDIT, {"diff": "\n".join(lines)}), (EXTRACT, {"url": url})), 1):
        response = request(origin, spec.path, args, client.build_tab_headers(voucher(client, spec, seq)))
        delivered(origin, spec, args, response)
        if spec == AUDIT:
            assert response[2]["summary"]["exposed_secret"] == 2
            assert all(s not in json.dumps(response[2]) for s in samples)
        counters = stats(origin)
        status, _, latest = request(origin, "/receipt/latest")
        assert status == 200
        assert latest["proof_fragment"] == counters["latest_proof_fragment"] == response[1]["X-Valun-Proof"]
        decoded = decode_proof_fragment(latest["proof_fragment"])
        assert latest["bundle"] == decoded
        status, h, page = request(origin, "/")
        assert status == 200 and h.get_content_type() == "text/html"
        assert h["Content-Security-Policy"] == "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        assert not re.search(r"<(?:script|link)\b|@import|url\(['\"]?https://", page, re.I)
        for marker in ("Dichroic Clearing Strip", "#040509", "blur(18px)", "#2EE6D6", "#7B61FF",
                       "#FF4D9D", "#FF914D", "#FFFFFF", "Δ = 0", '<a href="/stats">/stats</a>',
                       decoded["evidence_hash"], f"Gross Micro-Calls</dt><dd>{seq}</dd>",
                       f'Gross Volume</dt><dd>$0.{counters["gross_volume_micro"]:06d}</dd>'):
            assert marker in page
        for text in (page, json.dumps(counters), json.dumps(latest), json.dumps(decoded)):
            assert all(value not in text for value in private)
    browser = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
    assert request(origin, "/stats", headers=browser)[2] == counters


def test_starter_callable(starter):
    client, spec = TabClient(), starter.spec
    assert starter({})["status"] == 402
    for seq in range(32, 0, -1):
        result = starter({"n": seq}, voucher(client, spec, seq), idempotency_key=str(seq))
        assert result["data"] == {"n": seq}
        assert client.tab_id not in json.dumps(result["receipt"])
        proof = verify_receipt_offline(result["verify_url"], expected_server_pubkey_hex=starter.server_pubkey_hex)
        assert proof["zero_rpc"] and proof["payload"]["total_micro"] == (33 - seq) * 2000
    with pytest.raises(SubcentError, match="E_SEQ_REPLAY"):
        starter({"n": 1}, voucher(client, spec, 1))
    with pytest.raises(SubcentError, match="E_RETRY_LOOP_DETECTED"):
        starter({"n": 1}, voucher(client, spec, 33), idempotency_key="1")
    with pytest.raises(SubcentError, match="E_SCHEMA_DRIFT"):
        starter({"n": 33}, voucher(client, spec, 33, WRONG))
    batch = starter.settle_tab(client.tab_id)
    payload = verify_receipt_offline(batch["verify_url"], expected_server_pubkey_hex=starter.server_pubkey_hex)["payload"]
    assert payload["batch_compression"] == "32 -> 1" and payload["total_micro"] == 64_000


@pytest.mark.parametrize("rail", ["x402", "mpp", "valun_tab", "mcp"])
def test_starter_negotiation(starter, rail):
    client, spec, args = TabClient(rail=rail), starter.spec, {"n": 8}
    with serving(starter.create_server(port=0)) as server:
        path, body = spec.path, args
        if rail == "mcp":
            status, h, listing = request(server, "/mcp", rpc("tools/list"))
            assert status == 200 and h["MCP-Protocol-Version"] == "2026-07-28"
            assert listing["result"]["tools"] == [spec.descriptor]
            path, body = "/mcp", rpc("tools/call", name=spec.name, arguments=args)
        status, h, _ = request(server, path, body, {"X-Payment-Protocol": "mpp"} if rail == "mpp" else {})
        assert status == 402 and h[PIN] == spec.schema_sha256
        v = voucher(client, spec, 1)
        if rail == "mpp":
            challenge = unpack(h["X-MPP-Challenge"])
            assert "PAYMENT-REQUIRED" not in h
            assert unpack(challenge["request"])["amount"] == "2000"
            headers = client.build_mpp_headers(v, challenge["id"])
        else:
            offer = unpack(h["PAYMENT-REQUIRED"])
            assert "WWW-Authenticate" not in h and offer["x402Version"] == 2
            quote = offer["accepts"][0]["extra"]["quoteId"]
            headers = client.build_x402_headers(v, quote) if rail == "x402" else client.build_tab_headers(v)
        result = request(server, path, body, headers)
        assert delivered(server, spec, args, result)["protocol"] == rail
        assert stats(server)["gross_volume_micro"] == 2000


def test_starter_http_reverse_and_retry(starter, monkeypatch):
    monkeypatch.setattr("server.ledger._now", lambda now_sec=None: 1_800_000_001)
    client, spec = TabClient(), starter.spec
    with serving(starter.create_server(port=0)) as server:
        entries = ((i, spec, {"n": i}) for i in range(32, 0, -1))
        lines, sent, total = reverse_burst(server, client, entries)
        rejected(server, *sent[1], 409, "E_SEQ_REPLAY")
        headers = client.build_tab_headers(voucher(client, spec, 33))
        details = rejected(server, spec.path, {"n": 1}, headers, 409, "E_RETRY_LOOP_DETECTED")
        assert details["prior_receipt_fragment"] == lines[1] and details["incremental_spend_micro"] == 0
        rejected(server, spec.path, {"n": 33}, {**headers, PIN: WRONG}, 409, "E_SCHEMA_DRIFT")
        rejected(server, spec.path, {"n": -1}, headers, 422, "E_DELIVERY_SCHEMA_MISMATCH")
        assert total == 64_000
        settle(server, client, lines, total)


def test_deployment_contracts():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
    assert project["project"]["dependencies"] == ["valun-core==1.2.2"]
    package = json.loads((ROOT / "package.json").read_text("utf-8"))
    assert not package["dependencies"]
    docker = (ROOT / "Dockerfile").read_text("utf-8")
    assert re.findall(r"^USER\s+(\S+)", docker, re.M)[-1] == "valun"
    assert "valun-core==1.2.2" in docker and "EXPOSE 8080" in docker
    assert re.search(r"^HEALTHCHECK .*:8080/healthz", docker, re.M)
    cmd = json.loads(re.findall(r"^CMD (.*)", docker, re.M)[-1])
    assert cmd[:4] == ["python", "-B", "-m", "server.app"]
    fly = tomllib.loads((ROOT / "fly.toml").read_text("utf-8"))
    assert fly["mounts"]["destination"] == "/data"
    assert cmd[cmd.index("--db") + 1] == fly["env"]["VALUN_DB_PATH"] == "/data/valun_subcent.db"
    service = fly["http_service"]
    assert service["internal_port"] == 8080 and service["force_https"] is True
    assert any(check["path"] == "/healthz" for check in service["checks"])
    folder = ROOT / "deploy/cloudflare"
    worker = tomllib.loads((folder / "wrangler.toml").read_text("utf-8"))
    assert (folder / worker["main"]).is_file()
    assert worker["vars"]["ORIGIN_URL"] == fly["env"]["VALUN_PUBLIC_BASE_URL"]
    assert worker["vars"]["VALUN_NETWORK"] == fly["env"]["VALUN_NETWORK"]
