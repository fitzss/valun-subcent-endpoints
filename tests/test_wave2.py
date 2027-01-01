"""Offline HTTP and wire-format tests for the Wave 2 endpoints."""

import base64
import hashlib
import http.client
import ipaddress
import json
import re
import struct
import threading
import time
import unittest
from unittest.mock import Mock, patch

from server._valun_loader import KeyPair
from server.app import SubcentServerApp, create_http_server
from server.errors import SubcentError
from server.jcs_strict import compute_schema_sha256, strict_jcs_bytes, strict_json_loads
from server.ledger import ClearingLedger, sign_tab_settle, sign_voucher
from server.protocol import MCP_PROTOCOL_VERSION, parse_inbound_payment
from server.receipts import verify_receipt_offline
from server.tools import TOOLS_BY_NAME, audit_diff, extract, verify_domain
from server.tools.audit_diff import verify_audit_diff_signature
from server.tools.verify_domain import _exchange, build_dns_query, parse_dns_response

HTML = b"""<html lang="en"><head><title> One &amp; two </title><meta name="author" content="A">
<meta name="description" content="Test"><link rel="canonical" href="https://example.org/">
<meta property="article:published_time" content="2026-01-01"></head>
<nav><br>noise</nav><h1>Title</h1><div class="sidebar"><div>noise</div></div>
<p>Words <a href="/ok">here</a> <a href="java&#10;script:void(0)">bad</a></p>
<ul><li>item</li></ul><blockquote>Quote</blockquote><pre><code>x = 1</code></pre>
<table><tr><td>one</td><td>two</td></tr></table><script>noise</script></html>"""
TOKEN = "ghp_" + "Z" * 30
ARGS = {"extract": {"url": "https://example.org/"},
        "verify_domain": {"domain": "Example.org"},
        "audit_diff": {"diff": "-eval(old)\n+const token = '" + TOKEN + "'\n+eval(value)"}}


def dns(query, name, kind):
    if kind == 1:
        values = [ipaddress.ip_address("1.1.1.1").packed]
    elif kind == 28:
        values = [ipaddress.ip_address("2606:4700:4700::1111").packed]
    elif kind == 15:
        values = [struct.pack("!H", n) + b"\x04mail\xc0\x0c" for n in (20, 10)]
    else:
        txt = (b"v=DMARC1; p=reject; pct=90; rua=mailto:reports@example.org"
               if name.startswith("_dmarc.") else b"v=spf1 include:example.org -all")
        values = [bytes([3]) + txt[:3] + bytes([len(txt) - 3]) + txt[3:]]
    return (query[:2] + struct.pack("!5H", 0x8180, 1, len(values), 0, 0) + query[12:]
            + b"".join(b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(v)) + v for v in values))


def tls(domain, ip, timeout):
    assert (domain, ip, timeout) == ("example.org", "1.1.1.1", 5)
    return {"tls": {"reachable": True, "cert_verified": True, "protocol": "TLSv1.3"},
            "headers": {"https_status": 200, "hsts": True, "csp": True, "x_content_type_options": True,
                        "x_frame_options": True, "referrer_policy": True}}


HOOKS = {"resolver": lambda *_: ["1.1.1.1"], "connect_fn": lambda *_: (200, {"Content-Type": "text/html"}, HTML),
         "dns_transport": dns, "tls_probe_fn": tls}


def encoded(data, url=False):
    raw = strict_jcs_bytes(data)
    return (base64.urlsafe_b64encode(raw).decode().rstrip("=") if url else base64.b64encode(raw).decode())


def unpack(value):
    return strict_json_loads(base64.urlsafe_b64decode(value + "==="))


def payment(app, payer, rail, tab, seq, spec, total=0, challenge="challenge"):
    amount = spec.price_micro_usd
    voucher = sign_voucher(payer, dict(tab_id=tab, seq=seq, endpoint=spec.path, tool_name=spec.name,
                                      rail=rail, network=app.network, amount_micro=amount, issued_at=123,
                                      expected_schema_sha256=spec.schema_sha256))
    headers = {"X-Valun-Tab-Id": tab, "X-Valun-Seq": str(seq), "X-Valun-Schema-Sha256": spec.schema_sha256}
    if rail == "x402":
        headers["PAYMENT-SIGNATURE"] = encoded({
            "x402Version": 2, "accepted": {"scheme": "valun-netted", "network": app.network,
                                          "extra": {"quoteId": challenge}},
            "payload": {"voucher": voucher, "tabId": tab, "seq": seq}})
    elif rail == "mpp":
        data = {"voucher": voucher, "session_tab_id": tab, "seq": seq, "amount_micro": amount,
                "cumulative_micro": amount + total, "challenge_id": challenge}
        headers.update({"Authorization": "Payment " + encoded(data, True), "X-MPP-Session-Id": tab})
    else:
        headers["X-Valun-Voucher"] = encoded(voucher)
    return headers


def request(server, path, data=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
    try:
        body = data if isinstance(data, bytes) or data is None else strict_jcs_bytes(data)
        conn.request("GET" if data is None else "POST", path, body, headers or {})
        response = conn.getresponse()
        h = response.headers
        for key, value in (("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                           ("Referrer-Policy", "no-referrer"), ("X-Valun-Custody-Micro", "0")):
            assert h[key] == value, (key, h[key])
        raw = response.read()
        obj = raw.decode() if h.get_content_type() == "text/html" else strict_json_loads(raw)
        return response.status, h, obj
    finally:
        conn.close()


def rpc(method, **params):
    return {"jsonrpc": "2.0", "method": method, "id": 7, "params": params}


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.db = ClearingLedger(":memory:")
        self.addCleanup(self.db.close)
        self.app = SubcentServerApp(self.db, **HOOKS)
        self.server = create_http_server(self.app, port=0)
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        self.payer = KeyPair.generate()

    def test_matrix(self):
        check_matrix(self.server, self.app, self.payer)

    def test_paid_aliases_and_mpp_amount(self):
        spec = TOOLS_BY_NAME["extract"]
        path = "/v1/mpp/extract"
        headers = payment(self.app, self.payer, "mpp", "tab", 1, spec, total=3000)
        fetch = Mock(wraps=HOOKS["connect_fn"])
        self.app.hooks["extract"]["connect_fn"] = fetch
        status, _, data = request(self.server, path, ARGS["extract"], headers)
        self.assertEqual((status, data["error_code"]), (400, "E_HTTP402_INVALID"))
        fetch.assert_not_called()
        self.assertEqual(self.db.get_stats()["gross_volume_micro"], 0)
        for rail in ("mpp", "x402"):
            for spec in TOOLS_BY_NAME.values():
                path = spec.path.replace("/v1/", f"/v1/{rail}/")
                headers = payment(self.app, self.payer, rail, rail + spec.name, 1, spec)
                status, _, data = request(self.server, path, ARGS[spec.name], headers)
                self.assertEqual((status, data["tool"]), (200, spec.name))
        self.assertEqual(self.db.get_stats()["gross_volume_micro"], 30000)

    def test_mpp_balance_race(self):
        spec = TOOLS_BY_NAME["extract"]
        def prepare(seq):
            headers = payment(self.app, self.payer, "mpp", "shared", seq, spec)
            ctx = parse_inbound_payment(headers)
            return self.db.preflight_tab_call(
                ctx["voucher"], endpoint=spec.path, tool_name=spec.name, args=ARGS["extract"],
                schema=spec.output_schema, protocol="mpp", idempotency_key=str(seq),
                expected_cumulative_micro=ctx["cumulative_micro"])
        first, second = prepare(1), prepare(2)
        result = extract(ARGS["extract"], **self.app.hooks["extract"])
        self.db.commit_paid_call(first, result)
        with self.assertRaisesRegex(SubcentError, "E_HTTP402_INVALID"):
            self.db.commit_paid_call(second, result)
        self.assertEqual(self.db.get_stats()["gross_volume_micro"], 3000)

    def test_mcp_errors(self):
        for body, code in ((rpc("unknown"), -32601), (rpc("tools/call", name="bad"), -32602),
                           (b"{", -32700), ([], -32600)):
            status, headers, data = request(self.server, "/mcp", body)
            self.assertEqual((status, data["error"]["code"]), (400, code))
            self.assertEqual(headers["MCP-Protocol-Version"], MCP_PROTOCOL_VERSION)
        status, headers, data = request(self.server, "/mcp", rpc("tools/call", name="extract"))
        self.assertEqual(status, 402)
        self.assertIn("PAYMENT-REQUIRED", headers)
        self.assertEqual(data["error"]["data"]["error_code"], "E_PAYMENT_REQUIRED")

    def test_routes_and_errors(self):
        for path in ("/", "/strip", "/healthz", "/.well-known/x402", "/.well-known/mcp.json"):
            status, headers, data = request(self.server, path)
            self.assertEqual(status, 200)
            if path in ("/", "/strip"):
                self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        for raw, status, code in [(b'{"x":0.1}', 400, "E_FLOAT_FORBIDDEN"),
                                  (b'{"x":1,"x":1}', 400, "E_DUPLICATE_JSON_KEY"),
                                  (b" " * 262145, 413, "E_PAYLOAD_TOO_LARGE")]:
            actual, _, obj = request(self.server, "/v1/extract", raw)
            self.assertEqual((actual, obj["error_code"]), (status, code))
        spec = TOOLS_BY_NAME["extract"]
        h = payment(self.app, self.payer, "x402", "test", 1, spec)
        for changes, code in [({"X-Valun-Seq": "2"}, "E_HTTP402_INVALID"),
                              ({"Authorization": "Payment z"}, "E_HTTP402_INVALID"),
                              ({"X-Valun-Schema-Sha256": "0" * 64}, "E_SCHEMA_DRIFT")]:
            obj = request(self.server, spec.path, ARGS["extract"], {**h, **changes})[2]
            self.assertEqual(obj["error_code"], code)
        self.assertEqual(self.db.get_stats()["gross_volume_micro"], 0)
        for bad in ({"X-Valun-Seq": "1"}, {"Authorization": "Payment %"},
                    {"PAYMENT-SIGNATURE": encoded({"x402Version": 1})}):
            with self.assertRaisesRegex(SubcentError, "E_HTTP402_INVALID"):
                parse_inbound_payment(bad)
        with self.assertRaisesRegex(SubcentError, "E_MAINNET_BLOCKED"):
            SubcentServerApp(self.db, network="valun:mainnet")


def check_matrix(server, app, payer):
    status, h, obj = request(server, "/mcp", rpc("tools/list"))
    assert status == 200 and h["MCP-Protocol-Version"] == MCP_PROTOCOL_VERSION
    assert len(obj["result"]["tools"]) == 3
    for descriptor in obj["result"]["tools"]:
        spec = TOOLS_BY_NAME[descriptor["name"]]
        assert compute_schema_sha256(descriptor) == spec.descriptor_sha256
        assert compute_schema_sha256(descriptor["outputSchema"]) == spec.schema_sha256
    key = app.ledger.server_pubkey_hex
    for mcp in (False, True):
        for rail in ("x402", "mpp", "valun_tab"):
            tab = f"private-{rail}-{mcp}"
            total = 0
            for seq, spec in enumerate(TOOLS_BY_NAME.values(), 1):
                args = ARGS[spec.name]
                path = "/mcp" if mcp else spec.path
                data = rpc("tools/call", name=spec.name, arguments=args) if mcp else args
                if not mcp and rail == "mpp":
                    data = {"tool": spec.name, "args": args}
                challenge = "test"
                if rail != "valun_tab":
                    alias = spec.path.replace("/v1/", f"/v1/{rail}/")
                    status, h, obj = request(server, alias, args)
                    assert status == 402 and h["X-Valun-Schema-Sha256"] == spec.schema_sha256
                    if rail == "x402":
                        offer = unpack(h["PAYMENT-REQUIRED"])
                        assert offer["x402Version"] == 2 and "WWW-Authenticate" not in h
                        assert [v["scheme"] for v in offer["accepts"]] == ["valun-netted", "exact"]
                        challenge = offer["accepts"][0]["extra"]["quoteId"]
                    else:
                        envelope = unpack(h["X-MPP-Challenge"])
                        assert "PAYMENT-REQUIRED" not in h and envelope["request"] in h["WWW-Authenticate"]
                        assert unpack(envelope["request"])["amount"] == str(spec.price_micro_usd)
                        challenge = re.search('id="([^"]+)"', h["WWW-Authenticate"])[1]
                        assert challenge == envelope["id"]
                paid = payment(app, payer, rail, tab, seq, spec, total, challenge)
                status, h, obj = request(server, path, data, paid)
                assert status == 200, (status, obj)
                total += spec.price_micro_usd
                assert h["X-Valun-Schema-Sha256"] == spec.schema_sha256
                receipt_name = {"x402": "PAYMENT-RESPONSE", "mpp": "Payment-Receipt",
                                "valun_tab": "X-Valun-Receipt"}[rail]
                receipt = unpack(h[receipt_name])
                assert receipt["cumulative_micro"] == total == int(h["X-Valun-Cumulative-Micro"])
                assert receipt["proof_fragment"] == h["X-Valun-Proof"]
                proof = verify_receipt_offline(h["X-Valun-Verify-Url"], expected_server_pubkey_hex=key)
                assert proof["payload"]["total_micro"] == total
                if mcp:
                    assert obj["result"]["_meta"]["valun_proof"] == h["X-Valun-Proof"]
                    obj = obj["result"]["structuredContent"]
                assert obj["schema_sha256"] == spec.schema_sha256
                assert hashlib.sha256(strict_jcs_bytes(obj, utf16_keys=True)).hexdigest() == proof["payload"]["output_sha256"]
                if spec.name == "extract":
                    assert "noise" not in obj["markdown"] and "javascript" not in obj["markdown"]
                    assert obj["title"] == "One & two" and obj["link_count"] == 1
                    assert "| one | two |" in obj["markdown"] and "[here](/ok)" in obj["markdown"]
                elif spec.name == "verify_domain":
                    assert obj["score"] == 100 and obj["grade"] == "A"
                    assert obj["dns"]["mx"][0] == {"preference": 10, "exchange": "mail.example.org"}
                else:
                    assert verify_audit_diff_signature(obj, expected_server_pubkey_hex=key)
                    assert TOKEN not in json.dumps(obj) and "ghp_****[len=34]" in json.dumps(obj)
                    assert not verify_audit_diff_signature({**obj, "verdict": "PASS"})
                    assert obj["risk_score"] == 55
    spec = TOOLS_BY_NAME["extract"]
    for url in ("https://127.0.0.1/", "http://169.254.169.254/"):
        h = payment(app, payer, "valun_tab", "blocked", 1, spec)
        status, _, error = request(server, spec.path, {"url": url}, h)
        assert status == 403 and error["error_code"] == "E_SSRF_BLOCKED"
    for kind in ("call", "settlement"):
        if kind == "settlement":
            status, h, obj = request(server, "/v1/tabs/settle", sign_tab_settle(payer, tab))
            assert status == 200 and obj["batch_compression"] == "3 -> 1"
            assert obj["total_micro"] == 15000 and obj["proof_fragment"] == h["X-Valun-Proof"]
        _, h, latest = request(server, "/receipt/latest")
        assert h["Cache-Control"] == "no-store" and latest["kind"] == kind
        assert "#proof=v1z." in latest["verify_url"]
        assert verify_receipt_offline(latest["verify_url"], expected_server_pubkey_hex=key)["bundle"] == latest["bundle"]
    _, h, stats = request(server, "/stats")
    assert h["Cache-Control"] == "no-store"
    assert stats["gross_volume_micro"] == 90000 and stats["gross_micro_calls"] == 18
    assert stats["ssrf_blocked"] == 2 and stats["calls_by_protocol"]["mcp"] == 9
    assert stats["custody_held_micro"] == stats["leaked_micro"] == 0
    for private in (TOKEN, "private-", "example.org"):
        assert private not in json.dumps([stats, latest])
    return stats


class ToolTests(unittest.TestCase):
    def test_tcp_frames_and_tls_pinning(self):
        query = build_dns_query("example.org", 1, 42)
        packet = dns(query, "example.org", 1)
        prefix = struct.pack("!H", len(packet))
        with patch("socket.socket") as sockets:
            sock = sockets.return_value.__enter__.return_value
            sock.recv.side_effect = [prefix[:1], prefix[1:], packet[:7], packet[7:]]
            self.assertEqual(_exchange(query, "1.1.1.1", True, time.monotonic() + 5), packet)
            sock.connect.assert_called_once_with(("1.1.1.1", 53))
            sock.sendall.assert_called_once_with(struct.pack("!H", len(query)) + query)

        wire = bytearray(b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=3600\r\n"
                         b"X-Content-Type-Options: nosniff\r\n\r\n")

        def receive(buf):
            size = min(len(buf), len(wire), 8)
            buf[:size] = wire[:size]
            del wire[:size]
            return size

        with patch("socket.socket") as sockets, patch("ssl.create_default_context") as ctx:
            sock = sockets.return_value.__enter__.return_value
            wrap = ctx.return_value.wrap_socket
            conn = wrap.return_value.__enter__.return_value
            conn.recv_into.side_effect = receive
            conn.version.return_value = "TLSv1.3"
            conn.cipher.return_value = ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)
            conn.getpeercert.return_value = {
                "subject": ((("commonName", "example.org"),),),
                "issuer": ((("commonName", "test issuer"),),),
                "notBefore": "Jan  1 00:00:00 2026 GMT", "notAfter": "Jan  1 00:00:00 2027 GMT",
                "subjectAltName": (("DNS", "example.org"),)}
            result = verify_domain(ARGS["verify_domain"], dns_transport=dns)
            sock.connect.assert_called_once_with(("1.1.1.1", 443))
            wrap.assert_called_once_with(sock, server_hostname="example.org")
            self.assertIn(b"HEAD / HTTP/1.1\r\nHost: example.org\r\n", conn.sendall.call_args.args[0])
            self.assertEqual(result["tls"]["issuer"], "test issuer")
            self.assertTrue(result["headers"]["hsts"])
            self.assertEqual(result["score"], 91)

    def test_text_formats(self):
        def render(body, mime="text/html"):
            return extract({**ARGS["extract"], "max_chars": 200}, resolver=HOOKS["resolver"],
                           connect_fn=lambda *_: (200, {"Content-Type": mime}, body))
        html = (b"<blockquote><p>line</p></blockquote><p><code>inline</code></p>"
                b"<div role='navigation'>ignored</div><embed><h3>Hello</h3><pre>one\n  two</pre>")
        text = render(html)["markdown"]
        for pattern in ("> line", "### Hello", "one\n  two", chr(96) + "inline" + chr(96)):
            self.assertIn(pattern, text)
        self.assertNotIn("ignored", text)
        plain = render(b"<script>text</script> " + b"a" * 500, "text/plain")
        self.assertTrue(plain["truncated"])
        self.assertTrue(plain["markdown"].startswith("<script>"))
        self.assertEqual(plain["char_count"], 200)
        self.assertEqual(plain["content_sha256"], hashlib.sha256(plain["markdown"].encode()).hexdigest())

    def test_secret_families(self):
        values = ["AKIA" + "X" * 16, TOKEN, "github_pat_" + "x" * 24, "sk_live_" + "X" * 12,
                  "sk-ant-" + "y" * 18, "sk-" + "z" * 24, "xoxb-" + "x" * 16,
                  "-----BEGIN RSA PRIVATE KEY-----", "mongodb+srv://user:abcdef@example.org",  # synthetic fixture
                  "password = 'a long secret string'"]  # synthetic fixture
        result = audit_diff({"manifest": "\n".join(values)}, server_kp=KeyPair.generate())
        hits = [f for f in result["findings"] if f["category"] == "exposed_secret"]
        self.assertEqual(len(hits), len(values))
        for value in values:
            self.assertNotIn(value, json.dumps(result))
        self.assertNotIn("a long secret string", json.dumps(result))
        self.assertEqual(result["risk_score"], 100)

    def test_dns_wire(self):
        q = build_dns_query("example.org", 1, 77)
        a = dns(q, "example.org", 1)
        for packet in (a[:-1], a[:12] + b"\xc0\x0c" + a[14:], a.replace(b"\xc0\x0c", b"\xff\xff"),
                       a.replace(b"\xc0\x0c", b"\xc0\x1d"), a + b"\0", b""):
            with self.assertRaises(SubcentError):
                parse_dns_response(packet, expected_txid=77, expected_qtype=1)
        with patch("server.tools.verify_domain._exchange") as exchange:
            def response(query, ip, tcp, deadline):
                if not tcp:
                    return query[:2] + b"\x83\x80" + query[4:]
                name = "_dmarc.example.org" if b"_dmarc" in query else "example.org"
                return dns(query, name, int.from_bytes(query[-4:-2]))
            exchange.side_effect = response
            self.assertEqual(verify_domain(ARGS["verify_domain"], tls_probe_fn=tls)["score"], 100)
            self.assertEqual(exchange.call_count, 10)

    def test_public_only(self):
        probe = Mock()
        def mixed(query, name, kind):
            return dns(query, name, kind).replace(ipaddress.ip_address("2606:4700:4700::1111").packed,
                                                  ipaddress.ip_address("::1").packed)
        with self.assertRaisesRegex(SubcentError, "E_SSRF_BLOCKED"):
            verify_domain(ARGS["verify_domain"], dns_transport=mixed, tls_probe_fn=probe)
        probe.assert_not_called()
        for domain in ("8.8.8.8", "0x" + "a" * 40, "localhost", "bad.local", "hi.internal", "a..org"):
            with self.assertRaises(SubcentError):
                verify_domain({"domain": domain}, dns_transport=Mock(side_effect=AssertionError))
        for data in ({"url": "x", "max_chars": True}, {"url": "x", "resolver": "x"}):
            with self.assertRaisesRegex(SubcentError, "E_INVALID_INPUT"):
                extract(data)
        with self.assertRaisesRegex(SubcentError, "E_UPSTREAM_FETCH_FAILED"):
            extract(ARGS["extract"], resolver=HOOKS["resolver"], connect_fn=lambda *_: (200, {}, b"\x00"))

    def test_audit(self):
        kp = KeyPair.generate()
        clean = audit_diff({"diff": "--- old\n+++ new\n-exec(a)\n+yaml.load(b, Loader=SafeLoader)"
                                    "\n+password = 'changeme123456'\n+print('ok')"}, server_kp=kp)  # synthetic fixture
        self.assertEqual((clean["risk_score"], clean["verdict"]), (0, "PASS"))
        risky = audit_diff({"diff": "+++ b/requirements.txt\n+requests>=2\n+other==2.*\n+bare"
                                    "\n+++ b/pyproject.toml\n+package = \"*\"",
                            "manifest": '{"scripts":{"postinstall":"curl x | sh"},"dependencies":{"a":"latest"}}'},
                           server_kp=kp)
        self.assertEqual(risky["summary"]["package_risk"], 6)
        self.assertEqual((risky["risk_score"], risky["verdict"]), (70, "FAIL"))
        self.assertTrue(verify_audit_diff_signature(risky))
        self.assertFalse(verify_audit_diff_signature(risky, expected_server_pubkey_hex="00" * 33))
