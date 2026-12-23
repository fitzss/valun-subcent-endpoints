"""Offline regression tests. File-backed databases live only under the project root."""

import base64
import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

from server import ENDPOINT_PRICES
from server._valun_loader import (
    KeyPair, blake2b256, decode_proof_fragment, domain_hash_jcs_sha256,
    encode_proof_fragment, schnorr_verify, schnorr_verify_ct,
)
from server.errors import SubcentError
from server.jcs_strict import (
    compute_action_ref, compute_schema_sha256, enforce_schema_latch, require_int,
    strict_jcs_bytes, strict_json_loads, validate_object_against_schema,
)
from server.ledger import (
    META_VOUCHER_SCHEMA, ClearingLedger, advance_seen_mask, sign_voucher, verify_voucher,
)
from server.receipts import (
    CALL_RECEIPT_SCHEMA, TAB_SETTLEMENT_SCHEMA, TELEMETRY_RECEIPT_SCHEMA,
    build_telemetry_receipt, verify_receipt_offline,
)
from server.ssrf import (
    is_public_ip, resolve_and_validate_public_ips, safe_https_fetch, validate_public_https_url,
)


@contextmanager
def rejected(code):
    try:
        yield
    except SubcentError as exc:
        assert exc.code == code, exc
        assert exc.as_dict()["leaked_micro"] == exc.as_dict()["custody_held_micro"] == 0
    else:
        raise AssertionError(f"Expected {code}")


class JsonTests(unittest.TestCase):
    def test_strict_decode(self):
        for raw, code in [
            (b'{"a":[{"b":0,"\\u0062":1}]}', "E_DUPLICATE_JSON_KEY"),
            (b'"\xff"', "E_JSON_FORMAT"), (r'"\udfff"', "E_JSON_FORMAT"),
            (r'{"\ud800":1}', "E_JSON_FORMAT"), ("[" * 65 + "]" * 65, "E_JSON_FORMAT"),
            ("1.0", "E_FLOAT_FORBIDDEN"), ("1e-1", "E_FLOAT_FORBIDDEN"),
        ]:
            with rejected(code):
                strict_json_loads(raw)
        with rejected("E_PAYLOAD_TOO_LARGE"):
            strict_json_loads('"\u00e9"', max_bytes=3)
        for raw in ("NaN", "Infinity", "-Infinity", "1e999"):
            with rejected("E_FLOAT_FORBIDDEN"):
                strict_json_loads(raw, allow_floats=True)
        for value in (True, False, 0, -1, 1.0, "1", 1 << 63):
            with rejected("E_INVALID_INPUT"):
                require_int(value, name="n")
        for value in ({"k": True}, {1: 1}, {"k": "\ud800"}, (1,)):
            with rejected("E_JSON_FORMAT"):
                strict_jcs_bytes(value, allow_bool=False)

    def test_commitments(self):
        data = {"\ue000": 1, "\U00010000": 2}
        expected = '{"\U00010000":2,"\ue000":1}'.encode()
        self.assertEqual(strict_jcs_bytes(data, utf16_keys=True), expected)
        self.assertNotEqual(strict_jcs_bytes(data), expected)
        self.assertEqual(compute_schema_sha256(data),
                         hashlib.sha256(b"valun-meta/schema/1\0" + expected).hexdigest())
        digest = compute_action_ref("extract", data, now_sec=61)
        self.assertEqual(digest, hashlib.sha256(
            b"valun-subcent/action-ref/1\0extract\0" + expected + b"\x0060:1").hexdigest())
        self.assertEqual(digest, compute_action_ref("extract", data, now_sec=119))
        self.assertNotEqual(digest, compute_action_ref("extract", data, now_sec=120))
        self.assertEqual(compute_action_ref("extract", {}, now_sec=0, idempotency_key="k"),
                         hashlib.sha256(b"valun-subcent/action-ref/1\0extract\0key\0k").hexdigest())
        for key in ("", "\n", "\u00e9", "a" * 129):
            with rejected("E_INVALID_INPUT"):
                compute_action_ref("x", {}, now_sec=1, idempotency_key=key)

    def test_explicit_finite_float_opt_in(self):
        values = strict_json_loads("[-0.0,1.5,1e-6,1e-7,1e21]", allow_floats=True)
        self.assertEqual(strict_jcs_bytes(values, allow_floats=True), b"[0,1.5,0.000001,1e-7,1e+21]")
        with rejected("E_FLOAT_FORBIDDEN"):
            strict_jcs_bytes(values, utf16_keys=True)

    def test_latch(self):
        schema = {"type": "object", "required": ["items"], "additionalProperties": False,
                  "properties": {"items": {"type": "array", "items": {
                      "type": "integer", "minimum": 0, "maximum": 3, "enum": [0, 2, 4]}}}}
        digest = compute_schema_sha256(schema)
        self.assertEqual(enforce_schema_latch({"items": [2]}, schema, digest), digest)
        self.assertIsNotNone(validate_object_against_schema(True, {"enum": [1]}))
        for value in ({}, {"items": [False]}, {"items": [4]}, {"items": [0], "x": 1},
                      {"items": [1]}, {"items": [1.0]}):
            with rejected("E_DELIVERY_SCHEMA_MISMATCH"):
                enforce_schema_latch(value, schema, digest)
        with rejected("E_SCHEMA_DRIFT"):
            enforce_schema_latch({}, schema, "0" * 64)


def public(*_):
    return ["1.1.1.1", "8.8.8.8"]


class FetchTests(unittest.TestCase):
    def test_address_and_url_policy(self):
        for ip in (
            "0.0.0.0", "10.1.1.1", "100.64.1.1", "127.0.0.1", "169.254.169.254", "172.31.1.1",
            "192.0.0.9", "192.0.2.2", "192.88.99.2", "192.168.0.1", "198.19.2.3",
            "198.51.100.5", "203.0.113.3", "224.0.0.1", "240.0.0.0", "255.255.255.255",
            "::1", "::", "fc00::", "fd00:ec2::254", "fe80::1", "fec0::1", "ff02::1",
            "2002:7f00:1::", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "64:ff9b:1::7f00:1",
            "2001:0:808:808:0:0:80ff:fffe", "not-an-ip",
        ):
            self.assertFalse(is_public_ip(ip), ip)
            with rejected("E_SSRF_BLOCKED"):
                validate_public_https_url(f"https://[{ip}]/" if ":" in ip else f"https://{ip}/")
        for host in ("localhost", "a.localhost", "a.local", "a.internal", "a.localdomain",
                     "a.home.arpa", "metadata.google.internal", "metadata.goog", "instance-data",
                     "2130706433", "0x7f000001", "0177.0.0.1", "127.1", "0x7f.0x1",
                     "a..com", "user@example.com", "example.com:80", "example.com:", "example.com\\"):
            with rejected("E_SSRF_BLOCKED"):
                validate_public_https_url("https://" + host)
        for url in (None, "http://example.com", "https://example.com/ a", "https://example.com/\n",
                    "https://example.com/" + "x" * 2048):
            with rejected("E_SSRF_BLOCKED"):
                validate_public_https_url(url)
        for ip in ("8.8.8.8", "2606:4700:4700::1111"):
            self.assertTrue(is_public_ip(ip))
        self.assertEqual(validate_public_https_url("https://EXAMPLE.COM:443/a?q=b#f"),
                         ("https://example.com/a?q=b", "example.com", 443, "/a?q=b"))

    def test_all_answers_checked_before_connect(self):
        conn = Mock()
        for answers in ([], ["1.1.1.1", "10.0.0.1"], ["::1", "8.8.8.8"], ["bad"]):
            with rejected("E_SSRF_BLOCKED"):
                safe_https_fetch("https://example.com", resolver=lambda *_: answers, connect_fn=conn)
        conn.assert_not_called()
        record = (2, 1, 6, "", ("1.1.1.1", 443))
        self.assertEqual(resolve_and_validate_public_ips("example.com", resolver=lambda *_: [record] * 2),
                         ["1.1.1.1"])

    def test_redirects_and_pinning(self):
        for target in ("http://example.com", "https://127.0.0.1", "//metadata.goog/"):
            conn = Mock(return_value=(302, {"Location": target}, b""))
            with rejected("E_SSRF_BLOCKED"):
                safe_https_fetch("https://example.com", resolver=public, connect_fn=conn)
            self.assertEqual(conn.call_count, 1)
        dns = Mock(side_effect=[public(), ["8.8.8.8", "::1"]])
        conn = Mock(return_value=(307, {"location": "/next"}, b""))
        with rejected("E_SSRF_BLOCKED"):
            safe_https_fetch("https://example.com", resolver=dns, connect_fn=conn)
        self.assertEqual(conn.call_count, 1)
        conn = Mock(side_effect=[
            (301, {"Location": "../b"}, b""),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        ])
        result = safe_https_fetch("https://example.com/a/x", resolver=public, connect_fn=conn, max_bytes=2)
        self.assertEqual(result["body"], b"ok")
        self.assertEqual(result["redirects"], 1)
        self.assertEqual(conn.call_args.args[:4], ("example.com", "1.1.1.1", 443, "/b"))
        self.assertEqual(conn.call_args.args[4]["Accept-Encoding"], "identity")

    def test_wire_bounds(self):
        for response in (
            b"Content-Length: 3\r\n\r\nabc", b"Content-Length: 2\r\n\r\na",
            b"Content-Length: 1\r\nContent-Length: 1\r\n\r\na", b"\r\nabc",
            b"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
            b"Transfer-Encoding: chunked\r\n\r\n1\r\nx!!0\r\n\r\n",
            b"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n",
            b"Content-Encoding: gzip\r\n\r\nx", b"Bad header\r\n\r\n",
        ):
            with rejected("E_UPSTREAM_FETCH_FAILED"):
                safe_https_fetch("https://example.com", resolver=public, max_bytes=2,
                                 connect_fn=lambda *_: b"HTTP/1.1 200 OK\r\n" + response)

    def test_real_transport_uses_numeric_socket_and_tls_hostname(self):
        wire = bytearray(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

        def receive(buffer):
            n = min(len(buffer), len(wire))
            buffer[:n] = wire[:n]
            del wire[:n]
            return n

        with patch("server.ssrf.socket.socket") as socket, patch("server.ssrf.ssl.create_default_context") as ctx:
            tcp = socket.return_value.__enter__.return_value
            wrap = ctx.return_value.wrap_socket
            tls = wrap.return_value.__enter__.return_value
            tls.recv_into.side_effect = receive
            result = safe_https_fetch("https://example.com/a", resolver=public)
            self.assertEqual(result["body"], b"ok")
            tcp.connect.assert_called_once_with(("1.1.1.1", 443))
            self.assertEqual(wrap.call_args.kwargs["server_hostname"], "example.com")
            self.assertIn(b"GET /a HTTP/1.1\r\nHost: example.com\r\n", tls.sendall.call_args.args[0])


SCHEMA = {"type": "object", "properties": {"n": {"type": "integer"}},
          "required": ["n"], "additionalProperties": False}
EXPECTED = dict(expected_endpoint="/v1/extract", expected_tool_name="extract",
                expected_amount_micro=3000, expected_schema_sha256=compute_schema_sha256(SCHEMA))
PAYER = KeyPair.from_seed(b"offline test payer")


def voucher(seq, payer=PAYER, **changes):
    fields = dict(tab_id="private-tab", seq=seq, endpoint="/v1/extract", tool_name="extract",
                  amount_micro=3000, rail="x402", network="testnet", issued_at=120,
                  expected_schema_sha256=EXPECTED["expected_schema_sha256"])
    return sign_voucher(payer, {**fields, **changes})


def run_call(db, v, n=1, **changes):
    options = dict(endpoint="/v1/extract", tool_name="extract", args={"n": n}, schema=SCHEMA,
                   execute=lambda args: args, now_sec=120)
    return db.record_paid_call(v, **{**options, **changes})


class VoucherTests(unittest.TestCase):
    def test_schnorr_and_alias(self):
        for schema, key in (("valun-subcent-voucher/1", "payer_pubkey_hex"),
                            (META_VOUCHER_SCHEMA, "daemon_pubkey_hex")):
            v = voucher(1, schema=schema)
            self.assertEqual(verify_voucher(v, **EXPECTED), v)
            sig = bytes.fromhex(v.pop("signature_hex"))
            digest = blake2b256(schema.encode() + b"\0" + json.dumps(v, sort_keys=True, separators=(",", ":")).encode())
            self.assertEqual(v[key], PAYER.pubkey.hex())
            self.assertTrue(schnorr_verify(sig, digest, PAYER.pubkey))
            self.assertTrue(schnorr_verify_ct(sig, digest, PAYER.pubkey))
            with patch("server._valun_loader.schnorr.schnorr_verify", return_value=False):
                self.assertFalse(schnorr_verify_ct(sig, digest, PAYER.pubkey))
            self.assertFalse(schnorr_verify_ct(sig[:33] + b"\xff" * 32, digest, PAYER.pubkey))

    def test_malformed_vouchers(self):
        v = voucher(1)
        for change, error in [({"extra": 0}, "E_VOUCHER_INVALID"),
                              ({"issued_at": 0}, "E_VOUCHER_SIGNATURE"),
                              ({"seq": True}, "E_SEQ_OUT_OF_RANGE"),
                              ({"amount_micro": True}, "E_VOUCHER_INVALID"),
                              ({"signature_hex": "ff" * 65}, "E_VOUCHER_SIGNATURE")]:
            with rejected(error):
                verify_voucher({**v, **change}, **EXPECTED)
        for net in ("MAINNET", "eip155:1", "bip122:000000000019d6689c085ae165831e93"):
            with rejected("E_MAINNET_BLOCKED"):
                verify_voucher({**v, "network": net}, **EXPECTED)

    def test_mask(self):
        h, mask = advance_seen_mask(0, 0, 32)
        self.assertEqual(advance_seen_mask(h, mask, 1), (32, 1 | (1 << 31)))
        self.assertEqual(advance_seen_mask(64, 1, 1), (64, (1 << 63) | 1))
        self.assertEqual(advance_seen_mask(1, 1, 65), (65, 1))
        with rejected("E_SEQ_REPLAY"):
            advance_seen_mask(h, mask, 32)
        with rejected("E_SEQ_TOO_OLD"):
            advance_seen_mask(65, 1, 1)
        for args in ((True, 0, 1), (0, 1 << 64, 1), (0, 0, False), (2049, 0, 1), (0, 0, 2049)):
            with rejected("E_SEQ_OUT_OF_RANGE"):
                advance_seen_mask(*args)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # Use an ordinary file in the workspace. On Windows a private temporary
        # directory may have a different ACL from the process opening SQLite.
        root = Path(__file__).resolve().parents[1]
        with tempfile.NamedTemporaryFile(dir=root, suffix=".db", delete=False) as file:
            self.path = Path(file.name)
        self.stack.callback(self.path.unlink, missing_ok=True)
        self.db = self.stack.enter_context(ClearingLedger(self.path))

    def test_no_spend_on_failed_preflight_or_delivery(self):
        v = voucher(1)
        tool = Mock(side_effect=AssertionError("Called tool before authorization"))
        for change, code in [
            ({"expected_schema_sha256": "f" * 64}, "E_SCHEMA_DRIFT"),
            ({"amount_micro": 8000}, "E_VOUCHER_INVALID"),
            ({"tab_cap_micro": 2999}, "E_TAB_CAP_EXCEEDED"),
            ({"action_ref": "0" * 64}, "E_VOUCHER_INVALID"),
        ]:
            with rejected(code):
                run_call(self.db, voucher(1, **change), execute=tool)
        tool.assert_not_called()
        with rejected("E_SSRF_BLOCKED"):
            run_call(self.db, v, execute=lambda: safe_https_fetch("https://127.0.0.1"))
        with rejected("E_DELIVERY_SCHEMA_MISMATCH"):
            run_call(self.db, v, execute=lambda: {"n": True})
        with rejected("E_DELIVERY_SCHEMA_MISMATCH"):
            run_call(self.db, v, execute=lambda: {"n": 1.0})
        with patch("server.ledger._save_latest", side_effect=RuntimeError("late failure")):
            with self.assertRaises(RuntimeError):
                run_call(self.db, v)
        stats = self.db.get_stats()
        self.assertEqual(stats["ssrf_blocked"], 1)
        self.assertEqual((stats["gross_micro_calls"], stats["gross_volume_micro"], stats["tabs_open"]), (0, 0, 0))
        self.assertEqual(self.db.get_latest_receipt(), {})
        self.assertEqual(run_call(self.db, v)["tab"]["calls_count"], 1)

    def test_empty_ledger_and_signing_identity(self):
        stats = self.db.get_stats()
        self.assertEqual(stats["batch_compression"], "0 -> 0")
        self.assertEqual(stats["fees_saved_vs_mpp_50c_micro"], 0)
        self.assertIsNone(stats["latest_proof_fragment"])
        self.assertFalse(any(stats[k] for k in ("api_keys_required", "pii_present", "customer_secrets_present")))
        receipt = build_telemetry_receipt(stats, self.db.server_kp)
        self.assertEqual(verify_receipt_offline(receipt["verify_url"]), receipt)
        with rejected("E_BUNDLE_FORMAT"):
            build_telemetry_receipt({**stats, "calls_by_protocol": {"unknown": 0}}, self.db.server_kp)
        with rejected("E_INVALID_INPUT"):
            ClearingLedger(self.path, server_kp=KeyPair.generate())
        with ClearingLedger(":memory:", server_kp=PAYER) as injected:
            self.assertEqual(injected.server_pubkey_hex, PAYER.pubkey.hex())

    def test_dedupe_replay_owner_and_cap(self):
        def ticket(seq):
            return voucher(seq, tab_cap_micro=6000)

        first = run_call(self.db, ticket(64), idempotency_key="once")
        tool = Mock(side_effect=AssertionError("Unexpected invocation"))
        with rejected("E_VOUCHER_INVALID"):
            run_call(self.db, voucher(1, KeyPair.generate(), tab_cap_micro=6000), execute=tool)
        with rejected("E_VOUCHER_INVALID"):
            run_call(self.db, voucher(1, tab_cap_micro=9000), execute=tool)
        with rejected("E_SEQ_REPLAY"):
            run_call(self.db, ticket(64), execute=tool, idempotency_key="once")
        with self.assertRaises(SubcentError) as retry:
            run_call(self.db, ticket(1), n=2, now_sec=900, execute=tool, idempotency_key="once")
        self.assertEqual(retry.exception.code, "E_RETRY_LOOP_DETECTED")
        self.assertEqual(retry.exception.details, {
            "action_ref": first["action_ref"], "prior_seq": 64, "incremental_spend_micro": 0,
            "prior_receipt_fragment": first["proof_fragment"], "prior_response": {"n": 1},
        })
        second = run_call(self.db, ticket(1), n=2)
        self.assertEqual(second["tab"]["seen_mask_hex"], "8000000000000001")
        with rejected("E_TAB_CAP_EXCEEDED"):
            run_call(self.db, ticket(2), n=3, execute=tool)
        tool.assert_not_called()
        stats = self.db.get_stats()
        self.assertEqual(stats["gross_volume_micro"], 6000)
        self.assertEqual((stats["retry_loops_killed"], stats["replays_blocked"]), (1, 1))
        self.assertEqual(stats["fees_saved_vs_card_30c_micro"], 300000)

    def test_settlement_and_restart(self):
        with rejected("E_TAB_NOT_FOUND"):
            self.db.settle_tab("unknown")
        key = self.db.server_pubkey_hex
        for i, (endpoint, price) in enumerate(ENDPOINT_PRICES.items(), 1):
            tool = endpoint.split("/")[-1].replace("-", "_")
            v = voucher(i, endpoint=endpoint, tool_name=tool, amount_micro=price, schema=META_VOUCHER_SCHEMA)
            run_call(self.db, v, endpoint=endpoint, tool_name=tool, protocol="mcp")
        with rejected("E_VOUCHER_INVALID"):
            self.db.settle_tab("private-tab", payer_pubkey_hex=KeyPair.generate().pubkey.hex())
        pending = self.db.preflight_tab_call(voucher(4), endpoint="/v1/extract", tool_name="extract",
                                             args={"n": 4}, schema=SCHEMA)
        result = self.db.settle_tab("private-tab", payer_pubkey_hex=PAYER.pubkey.hex(), now_sec=200)
        with rejected("E_TAB_CLOSED"):
            self.db.commit_paid_call(pending, {"n": 4})
        self.assertEqual(result["net_settlement_micro"], 15000)
        self.assertEqual(result["fees_saved_vs_card_30c_micro"], 600000)
        self.assertEqual(result["gross_card_30c_floor_avoided_micro"], 900000)
        self.assertEqual(result["fees_saved_vs_mpp_50c_micro"], 1000000)
        self.assertEqual(result["gross_mpp_50c_floor_avoided_micro"], 1500000)
        self.assertEqual(verify_receipt_offline(result["verify_url"], expected_server_pubkey_hex=key)["schema"],
                         TAB_SETTLEMENT_SCHEMA)
        self.db.close()
        with ClearingLedger(self.path) as reopened:
            self.assertEqual(reopened.server_pubkey_hex, key)
            self.assertEqual(reopened.settle_tab("private-tab"), result)
            self.assertEqual(reopened.get_latest_receipt()["proof_fragment"], result["proof_fragment"])
            stats = reopened.get_stats()
            self.assertNotIn("private-tab", json.dumps(stats))
            self.assertEqual(stats["batch_compression"], "3 -> 1")
            self.assertEqual(stats["calls_by_protocol"], {"mcp": 3})
            self.assertEqual(stats["calls_by_endpoint"], dict.fromkeys(ENDPOINT_PRICES, 1))
            self.assertEqual(stats["effective_settlement_tickets"], 1)
            with rejected("E_TAB_CLOSED"):
                run_call(reopened, voucher(4))
            telemetry = build_telemetry_receipt(stats, reopened.server_kp)
            self.assertEqual(verify_receipt_offline(telemetry["proof_fragment"])["schema"],
                             TELEMETRY_RECEIPT_SCHEMA)
        with closing(sqlite3.connect(self.path)) as sql:
            self.assertEqual(sql.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(sql.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_parallel_writers(self):
        ledgers = [self.db] + [self.stack.enter_context(ClearingLedger(self.path)) for _ in range(7)]
        barrier = threading.Barrier(32, timeout=20)

        def burst(seq):
            def tool():
                barrier.wait()
                return {"n": seq}

            return run_call(ledgers[seq % 8], vouchers[seq], n=seq, execute=tool)

        vouchers = {i: voucher(i) for i in range(1, 33)}
        with ThreadPoolExecutor(max_workers=32) as workers:
            results = list(workers.map(burst, vouchers))
        last = max(results, key=lambda r: r["tab"]["calls_count"])
        self.assertEqual(last["tab"]["seen_mask_hex"], "00000000ffffffff")
        self.assertEqual(last["tab"]["total_micro"], 96000)
        self.assertEqual(self.db.get_stats()["gross_micro_calls"], 32)
        run_call(self.db, voucher(65), n=65)
        with rejected("E_SEQ_TOO_OLD"):
            run_call(self.db, voucher(1))
        self.assertEqual(self.db.get_stats()["replays_blocked"], 1)

    def test_parallel_commit_rechecks_all_guards(self):
        other = self.stack.enter_context(ClearingLedger(self.path))
        for index, code in enumerate(("E_SEQ_REPLAY", "E_RETRY_LOOP_DETECTED", "E_TAB_CAP_EXCEEDED")):
            barrier = threading.Barrier(2, timeout=10)

            def invoke(i):
                def tool():
                    barrier.wait()
                    return {"n": i}

                seq = 1 if index == 0 else i + 1
                n = 1 if index == 1 else i + 1
                v = voucher(seq, tab_id=f"race-{index}", tab_cap_micro=3000)
                try:
                    run_call([self.db, other][i], v, n=n, execute=tool)
                    return "ok"
                except SubcentError as exc:
                    return exc.code

            with ThreadPoolExecutor(max_workers=2) as workers:
                self.assertCountEqual(list(workers.map(invoke, range(2))), ["ok", code])
        stats = self.db.get_stats()
        self.assertEqual(stats["gross_volume_micro"], 9000)
        self.assertEqual(stats["retry_loops_killed"], 1)
        self.assertEqual(stats["replays_blocked"], 1)

    def test_parallel_retry_burst(self):
        barrier = threading.Barrier(32, timeout=20)

        def retry(seq):
            def tool():
                barrier.wait()
                return {"n": seq}

            try:
                return run_call(self.db, voucher(seq), execute=tool, idempotency_key="shared-action")
            except SubcentError as exc:
                self.assertEqual(exc.code, "E_RETRY_LOOP_DETECTED")
                return exc.details

        with ThreadPoolExecutor(max_workers=32) as workers:
            results = list(workers.map(retry, range(1, 33)))
        winner, = [r for r in results if r.get("ok")]
        for blocked in (r for r in results if not r.get("ok")):
            self.assertEqual(blocked["prior_receipt_fragment"], winner["proof_fragment"])
            self.assertEqual(blocked["prior_response"], winner["response"])
            self.assertEqual(blocked["incremental_spend_micro"], 0)
        stats = self.db.get_stats()
        self.assertEqual(stats["retry_loops_killed"], 31)
        self.assertEqual(stats["gross_volume_micro"], 3000)

    def test_offline_proof_and_tampering(self):
        res = run_call(self.db, voucher(1), args={"url": "https://example.com/private"}, execute=lambda: {"n": 1})
        fragment = res["proof_fragment"]
        self.assertTrue(fragment.startswith("v1z."))
        with patch("socket.getaddrinfo", side_effect=AssertionError("Network use")):
            for raw in (fragment, "#proof=" + fragment, res["verify_url"]):
                checked = verify_receipt_offline(raw, expected_server_pubkey_hex=self.db.server_pubkey_hex)
                self.assertTrue(checked["zero_rpc"])
                self.assertEqual(checked["schema"], CALL_RECEIPT_SCHEMA)
                self.assertNotIn("private", json.dumps(checked["bundle"]))
        with rejected("E_BUNDLE_FORMAT"):
            verify_receipt_offline(fragment, expected_server_pubkey_hex=PAYER.pubkey.hex())
        for prefix in ("?proof=", "https://valun.tech/verify/?proof=", "https://example.com/?a=1&pr%6fof="):
            with rejected("E_QUERY_LEAK_FORBIDDEN"):
                verify_receipt_offline(prefix + fragment)
        compressed = bytearray(base64.urlsafe_b64decode(fragment[4:] + "==="))
        compressed[len(compressed) // 2] ^= 1
        for raw in (compressed, zlib.compress(b"X" * 140000, wbits=-15),
                    zlib.compress(b'{"a":0,"a":1}', wbits=-15),
                    zlib.compress(b'{}', wbits=-15) + b"x"):
            with rejected("E_BUNDLE_FORMAT"):
                verify_receipt_offline("v1z." + base64.urlsafe_b64encode(raw).rstrip(b"=").decode())
        bundle = decode_proof_fragment(fragment)
        altered = bytes.fromhex(bundle["signature_hex"])
        bundle["signature_hex"] = (altered[:-1] + bytes([altered[-1] ^ 1])).hex()
        with rejected("E_BUNDLE_FORMAT"):
            verify_receipt_offline(encode_proof_fragment(bundle))
        # Even a valid signature cannot legitimize a malformed payload.
        for change in ({"url": "https://example.com"}, {"total_micro": 3001}, {"amount_micro": True},
                       {"leaked_micro": False}, {"custody_held_micro": 1}):  # invalid receipt fixture
            bundle = decode_proof_fragment(fragment)
            bundle["payload"].update(change)
            digest = domain_hash_jcs_sha256(bundle["schema"], bundle["payload"])
            bundle.update(evidence_hash=digest.hex(), signature_hex=self.db.server_kp.sign(digest).hex())
            with rejected("E_BUNDLE_FORMAT"):
                verify_receipt_offline(encode_proof_fragment(bundle))
