"""Regression tests for pre-launch blockers F-HIGH-01/02/03, F-MED-05, P0-4, and P0-5."""

import base64
import hashlib
import http.client
import json
import secrets
import subprocess
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from server._valun_loader import KeyPair, encode_test_bolt11
from server.app import SubcentServerApp, create_http_server
from server.errors import SubcentError
from server.ledger import ClearingLedger, sign_tab_settle
from server.lightning_rail import CreatedInvoice, DEFAULT_L402_PAID_GRACE_SEC, MockLightningBackend
from server.protocol import MCP_PROTOCOL_VERSION, SUPPORTED_MCP_PROTOCOL_VERSIONS
from server.receipts import CALL_RECEIPT_SCHEMA, build_receipt, verify_receipt_offline
from server.tools import TOOLS_BY_NAME
from starter.python import TabClient
from test_wave2 import ARGS, HOOKS, request, rpc
from test_wave_a_l402 import parse_l402_www_auth

ROOT = Path(__file__).resolve().parents[1]
EXTRACT = TOOLS_BY_NAME["extract"]
PRICE = EXTRACT.price_micro_usd


def _start_server(app, *, max_workers=None, max_pending=None):
    server = create_http_server(
        app, host="127.0.0.1", port=0, max_workers=max_workers, max_pending=max_pending
    )
    thread = threading.Thread(target=server.serve_forever, args=(0.01,))
    thread.start()
    return server, thread


def _stop_server(server, thread):
    server.shutdown()
    thread.join()
    server.server_close()


def _make_v1z(raw_json_bytes: bytes) -> str:
    comp = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15, memLevel=9)
    compressed = comp.compress(raw_json_bytes) + comp.flush()
    return "v1z." + base64.urlsafe_b64encode(compressed).rstrip(b"=").decode("ascii")


# ---------------------------------------------------------------------------
# F-HIGH-01: Bounded _l402_locks, PENDING pruning, bounded server pool, IP rate limit
# ---------------------------------------------------------------------------

def test_f_high_01_l402_lock_cleanup_and_cap():
    backend = MockLightningBackend(hold_invoice=False)
    with ClearingLedger(":memory:", max_l402_locks=2) as ledger:
        app = SubcentServerApp(ledger, ln_backend=backend, btc_usd_price=100_000, **HOOKS)
        # Lock cap enforcement while 2 distinct hashes are held concurrently.
        entered = threading.Event()
        release = threading.Event()
        entered2 = threading.Event()

        def hold_lock(ph, evt):
            with ledger._l402_lock(ph):
                evt.set()
                release.wait(timeout=5)

        h1, h2, h3 = ("11" * 32), ("22" * 32), ("33" * 32)
        t1 = threading.Thread(target=hold_lock, args=(h1, entered))
        t2 = threading.Thread(target=hold_lock, args=(h2, entered2))
        t1.start()
        t2.start()
        assert entered.wait(timeout=5) and entered2.wait(timeout=5)
        assert len(ledger._l402_locks) == 2

        with pytest.raises(SubcentError) as exc:
            with ledger._l402_lock(h3):
                pass
        assert exc.value.code == "E_RATE_LIMITED" and exc.value.http_status == 429

        release.set()
        t1.join(timeout=5)
        t2.join(timeout=5)
        assert len(ledger._l402_locks) == 0

        # Settled and failed calls also leave zero retained locks.
        status, _, hdrs = app.post(EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
        assert status == 402
        mac, _ = parse_l402_www_auth(hdrs["WWW-Authenticate"])
        ph = hdrs["X-Valun-Payment-Hash"]
        pre = backend.simulate_pay(ph)
        st, _, _ = app.post(EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac}:{pre}"})
        assert st == 200
        assert len(ledger._l402_locks) == 0


def test_f_high_01_prune_expired_l402_pending():
    backend = MockLightningBackend(hold_invoice=False)
    with ClearingLedger(":memory:", l402_prune_interval_sec=10) as ledger:
        t0 = 1_700_000_000
        inv_old = backend.create_invoice(amount_sats=3, memo="old", expiry_sec=180, now_sec=t0)
        inv_live = backend.create_invoice(amount_sats=3, memo="live", expiry_sec=600, now_sec=t0)
        inv_paid = backend.create_invoice(amount_sats=3, memo="paid", expiry_sec=180, now_sec=t0)
        for inv in (inv_old, inv_live, inv_paid):
            ledger.register_l402_invoice(
                inv, endpoint=EXTRACT.path, tool_name=EXTRACT.name, transport="http",
                amount_micro=PRICE, schema_sha256=EXTRACT.schema_sha256, now_sec=t0,
            )
        # Mark inv_paid as SETTLED directly via execute_l402_call so it must never be pruned.
        pre_paid = backend.simulate_pay(inv_paid.payment_hash_hex)
        ledger.execute_l402_call(
            macaroon_payload={
                "payment_hash": inv_paid.payment_hash_hex, "endpoint": EXTRACT.path,
                "tool_name": EXTRACT.name, "amount_micro": PRICE, "amount_sats": 3,
                "schema_sha256": EXTRACT.schema_sha256, "payment_rail": "l402-mock", "hold": False,
            },
            preimage_hex=pre_paid, backend=backend,
            execute=lambda args: EXTRACT.execute(
                args, resolver=HOOKS["resolver"], connect_fn=HOOKS["connect_fn"]
            ),
            endpoint=EXTRACT.path, tool_name=EXTRACT.name, transport="http",
            args=ARGS["extract"], schema=EXTRACT.output_schema, now_sec=t0 + 1,
        )

        # At t0 + 240, inv_old (expires_at = t0 + 180) is still within its F-HIGH-05 paid-preimage
        # post-expiry grace window (3600s), so pruning retains it until expires_at + grace < now.
        assert ledger.prune_expired_l402_pending(now_sec=t0 + 240) == 0

        # Once past inv_old's grace window (t0 + 180 + 3600 + 1 = t0 + 3781), inv_old is pruned,
        # inv_live (expires_at = t0 + 600, grace ends t0 + 4200) is retained, and inv_paid (SETTLED) is never pruned.
        t_after_grace = t0 + 180 + DEFAULT_L402_PAID_GRACE_SEC + 1
        inv_new = backend.create_invoice(amount_sats=3, memo="new", expiry_sec=600, now_sec=t_after_grace)
        ledger.register_l402_invoice(
            inv_new, endpoint=EXTRACT.path, tool_name=EXTRACT.name, transport="http",
            amount_micro=PRICE, schema_sha256=EXTRACT.schema_sha256, now_sec=t_after_grace,
        )
        rows = {
            r["payment_hash"]: r["status"]
            for r in ledger._db.execute("SELECT payment_hash, status FROM l402_payments").fetchall()
        }
        assert inv_old.payment_hash_hex not in rows
        assert rows[inv_live.payment_hash_hex] == "PENDING"
        assert rows[inv_paid.payment_hash_hex] == "SETTLED"
        assert rows[inv_new.payment_hash_hex] == "PENDING"


def test_f_high_01_bounded_thread_pool_and_concurrency_cap():
    entered = threading.Barrier(2, timeout=5)
    release = threading.Event()
    active = 0
    peak = 0
    guard = threading.Lock()

    def slow_get(orig_get):
        def wrapped(path, *, accept=""):
            nonlocal active, peak
            if path == "/healthz":
                with guard:
                    active += 1
                    peak = max(peak, active)
                try:
                    try:
                        entered.wait()
                    except threading.BrokenBarrierError:
                        pass
                    release.wait(timeout=5)
                finally:
                    with guard:
                        active -= 1
            return orig_get(path, accept=accept)
        return wrapped

    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, **HOOKS)
        app.get = slow_get(app.get)
        # Capacity: 2 workers + 0 pending = 2 max inflight requests.
        server, thread = _start_server(app, max_workers=2, max_pending=0)
        try:
            def call_healthz(_):
                conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                try:
                    conn.request("GET", "/healthz")
                    resp = conn.getresponse()
                    body = json.loads(resp.read())
                    return resp.status, resp.headers["X-Valun-Custody-Micro"], body
                finally:
                    conn.close()

            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(call_healthz, 1)
                f2 = pool.submit(call_healthz, 2)
                # Wait until both workers are actively occupied.
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    with guard:
                        if active == 2:
                            break
                    time.sleep(0.01)
                assert active == 2

                # 3rd concurrent request must be rejected immediately with 503 E_OVERLOADED.
                st3, custody3, body3 = call_healthz(3)
                assert st3 == 503
                assert custody3 == "0"
                assert body3["error_code"] == "E_OVERLOADED"
                assert peak == 2

                release.set()
                assert f1.result()[0] == 200
                assert f2.result()[0] == 200
        finally:
            release.set()
            _stop_server(server, thread)


def test_f_high_01_per_ip_l402_invoice_rate_limit():
    backend = MockLightningBackend(hold_invoice=False)
    backend.create_invoice = Mock(wraps=backend.create_invoice)
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(
            ledger, ln_backend=backend, btc_usd_price=100_000,
            l402_rate_limit=3, l402_rate_window_sec=60, **HOOKS,
        )
        server, thread = _start_server(app)
        try:
            for _ in range(3):
                st, _, _ = request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
                assert st == 402
            st4, h4, body4 = request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
            assert st4 == 429
            assert body4["error_code"] == "E_RATE_LIMITED"
            assert int(h4["Retry-After"]) >= 1
            # Backend must NOT be called when rate-limited.
            assert backend.create_invoice.call_count == 3

            # A different IP still has its own quota.
            st_other, _, _ = app.post(
                EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"}, client_ip="203.0.113.9"
            )
            assert st_other == 402
            assert backend.create_invoice.call_count == 4
        finally:
            _stop_server(server, thread)


# ---------------------------------------------------------------------------
# F-HIGH-02: Canonical JCS byte equality inside v1z. verification (Python == Node)
# ---------------------------------------------------------------------------

def test_f_high_02_v1z_rejects_noncanonical_jcs_matching_node():
    kp = KeyPair.generate()
    public = {
        "unit": "USD_MICRO", "leaked_micro": 0, "custody_held_micro": 0,
        "tab_id_sha256": "aa" * 32, "seq": 1, "seq_max": 2048,
        "endpoint": EXTRACT.path, "tool_name": EXTRACT.name, "rail": "x402",
        "protocol": "x402", "payment_rail": "x402-testnet", "amount_micro": PRICE,
        "created_at": 1_700_000_000, "action_ref": "bb" * 32,
        "input_sha256": "cc" * 32, "output_sha256": "dd" * 32,
        "schema_sha256": EXTRACT.schema_sha256, "tab_cap_micro": 500_000,
        "calls_count": 1, "total_micro": PRICE,
    }
    receipt = build_receipt(CALL_RECEIPT_SCHEMA, public, kp)
    bundle = receipt["bundle"]
    canonical_fragment = receipt["proof_fragment"]

    # Control: canonical fragment verifies cleanly.
    assert verify_receipt_offline(canonical_fragment, expected_server_pubkey_hex=kp.pubkey.hex())["ok"]

    # Variant 1: pretty-printed whitespace (valid JSON, identical parsed dict).
    spaced_frag = _make_v1z(json.dumps(bundle, sort_keys=True, indent=2).encode("utf-8"))
    # Variant 2: non-canonical key order (valid JSON, compact, wrong key order).
    unsorted_bundle = {k: bundle[k] for k in reversed(list(bundle.keys()))}
    unsorted_frag = _make_v1z(json.dumps(unsorted_bundle, separators=(",", ":")).encode("utf-8"))
    # Variant 3: non-minimal Unicode escape for ASCII letter in schema key/value.
    canonical_str = json.dumps(bundle, sort_keys=True, separators=(",", ":"))
    escaped_frag = _make_v1z(canonical_str.replace('"schema"', '"\\u0073chema"', 1).encode("utf-8"))

    for bad_frag in (spaced_frag, unsorted_frag, escaped_frag):
        with pytest.raises(SubcentError, match="E_BUNDLE_FORMAT"):
            verify_receipt_offline(bad_frag, expected_server_pubkey_hex=kp.pubkey.hex())

    # Cross-check parity with Node crypto_core.mjs.
    node_out = subprocess.run(
        [
            "node", "--input-type=module", "-e",
            """
            import { verifyReceiptOffline } from './starter/node/crypto_core.mjs'
            let raw = ''
            for await (const chunk of process.stdin) raw += chunk
            const { pub, good, bad } = JSON.parse(raw)
            const ok = verifyReceiptOffline(good, { expectedServerPubkeyHex: pub }).ok
            const badResults = bad.map(f => {
              try { verifyReceiptOffline(f, { expectedServerPubkeyHex: pub }); return 'ACCEPTED' }
              catch (e) { return e.code }
            })
            console.log(JSON.stringify({ ok, badResults }))
            """,
        ],
        cwd=ROOT, check=True, text=True, capture_output=True, timeout=30,
        input=json.dumps({"pub": kp.pubkey.hex(), "good": canonical_fragment,
                          "bad": [spaced_frag, unsorted_frag, escaped_frag]}),
    )
    parsed = json.loads(node_out.stdout)
    assert parsed["ok"] is True
    assert parsed["badResults"] == ["E_BUNDLE_FORMAT", "E_BUNDLE_FORMAT", "E_BUNDLE_FORMAT"]


# ---------------------------------------------------------------------------
# F-HIGH-03 & F-MED-05: Per-tab locking on concurrent replay + settle payer auth
# ---------------------------------------------------------------------------

def test_f_high_03_per_tab_lock_prevents_concurrent_replay_execution():
    client = TabClient(rail="valun_tab")
    voucher = client.sign_call(
        endpoint=EXTRACT.path, tool_name=EXTRACT.name,
        amount_micro=PRICE, schema_sha256=EXTRACT.schema_sha256, seq=1,
    )
    exec_calls = 0
    exec_lock = threading.Lock()
    barrier = threading.Barrier(12, timeout=10)

    def slow_execute(args):
        nonlocal exec_calls
        with exec_lock:
            exec_calls += 1
        time.sleep(0.08)
        return EXTRACT.execute(args, resolver=HOOKS["resolver"], connect_fn=HOOKS["connect_fn"])

    with ClearingLedger(":memory:") as ledger:
        def worker(_):
            barrier.wait()
            try:
                res = ledger.record_paid_call(
                    voucher, execute=slow_execute, endpoint=EXTRACT.path, tool_name=EXTRACT.name,
                    args=ARGS["extract"], schema=EXTRACT.output_schema,
                )
                return ("ok", res["proof_fragment"])
            except SubcentError as exc:
                return ("err", exc.code)

        with ThreadPoolExecutor(max_workers=12) as pool:
            outcomes = list(pool.map(worker, range(12)))

        assert sum(kind == "ok" for kind, _ in outcomes) == 1
        assert sum(kind == "err" and code == "E_SEQ_REPLAY" for kind, code in outcomes) == 11
        # Crucial invariant: tool must execute strictly ONCE, not 12 times.
        assert exec_calls == 1
        assert len(ledger._tab_locks) == 0


def test_f_med_05_settle_requires_payer_signature():
    client = TabClient(rail="x402")
    attacker = TabClient(rail="x402")
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, **HOOKS)
        server, thread = _start_server(app)
        try:
            v1 = client.sign_call(
                endpoint=EXTRACT.path, tool_name=EXTRACT.name,
                amount_micro=PRICE, schema_sha256=EXTRACT.schema_sha256, seq=1,
            )
            st, _, _ = request(server, EXTRACT.path, {"url": "https://example.org/1"}, client.build_x402_headers(v1))
            assert st == 200

            # 1. Bare tab_id without payer auth must fail with 403.
            st_bare, _, body_bare = request(server, "/v1/tabs/settle", {"tab_id": client.tab_id})
            assert (st_bare, body_bare["error_code"]) == (403, "E_SETTLE_UNAUTHORIZED")

            # 2. tab_id + payer_pubkey_hex without signature must fail with 403.
            st_nosig, _, body_nosig = request(
                server, "/v1/tabs/settle",
                {"tab_id": client.tab_id, "payer_pubkey_hex": client.key_pair.pubkey.hex()},
            )
            assert (st_nosig, body_nosig["error_code"]) == (403, "E_SETTLE_UNAUTHORIZED")

            # 3. Corrupted signature must fail with 403.
            valid_req = client.sign_settle()
            bad_sig = bytearray.fromhex(valid_req["signature_hex"])
            bad_sig[-1] ^= 0xFF
            st_bad, _, body_bad = request(
                server, "/v1/tabs/settle", {**valid_req, "signature_hex": bad_sig.hex()}
            )
            assert (st_bad, body_bad["error_code"]) == (403, "E_SETTLE_UNAUTHORIZED")

            # 4. Attacker signing with their own keypair for victim's tab_id must fail with 403.
            st_atk, _, body_atk = request(
                server, "/v1/tabs/settle", sign_tab_settle(attacker.key_pair, client.tab_id)
            )
            assert st_atk == 403 and body_atk["error_code"] in ("E_VOUCHER_INVALID", "E_SETTLE_UNAUTHORIZED")

            # Tab must STILL be OPEN and accept seq 2!
            v2 = client.sign_call(
                endpoint=EXTRACT.path, tool_name=EXTRACT.name,
                amount_micro=PRICE, schema_sha256=EXTRACT.schema_sha256, seq=2,
            )
            st2, _, _ = request(server, EXTRACT.path, {"url": "https://example.org/2"}, client.build_x402_headers(v2))
            assert st2 == 200

            # 5. Payer's own valid signature settles both calls cleanly.
            st_ok, h_ok, settled = request(server, "/v1/tabs/settle", valid_req)
            assert st_ok == 200
            assert settled["batch_compression"] == "2 -> 1"
            assert settled["total_micro"] == 2 * PRICE
            assert h_ok["X-Valun-Proof"] == settled["proof_fragment"]
        finally:
            _stop_server(server, thread)


# ---------------------------------------------------------------------------
# P0-4: /mcp initialize returns valid InitializeResult + negotiates versions
# ---------------------------------------------------------------------------

def test_p0_4_mcp_initialize_and_protocol_version_negotiation():
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, **HOOKS)
        server, thread = _start_server(app)
        try:
            for ver in SUPPORTED_MCP_PROTOCOL_VERSIONS:
                st, hdrs, body = request(
                    server, "/mcp",
                    rpc("initialize", protocolVersion=ver, capabilities={},
                        clientInfo={"name": "test-client", "version": "1.0"}),
                    {"MCP-Protocol-Version": ver},
                )
                assert st == 200
                assert "error" not in body
                assert body["result"]["protocolVersion"] == ver
                assert hdrs["MCP-Protocol-Version"] == ver
                assert body["result"]["capabilities"] == {"tools": {"listChanged": False}}
                assert body["result"]["serverInfo"]["name"] == "valun-subcent-endpoints"

            # Unknown requested version on initialize negotiates back to server preferred version.
            st_unk, hdrs_unk, body_unk = request(
                server, "/mcp",
                rpc("initialize", protocolVersion="2099-01-01", capabilities={}),
            )
            assert st_unk == 200
            assert body_unk["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
            assert hdrs_unk["MCP-Protocol-Version"] == MCP_PROTOCOL_VERSION

            # Standard older version header works on tools/list too.
            st_list, hdrs_list, body_list = request(
                server, "/mcp", rpc("tools/list"), {"MCP-Protocol-Version": "2025-03-26"}
            )
            assert st_list == 200
            assert hdrs_list["MCP-Protocol-Version"] == "2025-03-26"
            assert len(body_list["result"]["tools"]) == 3

            # Unsupported header on tools/list still fails closed.
            st_bad, _, body_bad = request(
                server, "/mcp", rpc("tools/list"), {"MCP-Protocol-Version": "1999-01-01"}
            )
            assert st_bad == 400 and body_bad["error"]["data"]["error_code"] == "E_MCP_ERROR"
        finally:
            _stop_server(server, thread)


# ---------------------------------------------------------------------------
# P0-5: Operator/self-benchmark runs excluded from external_callers in /stats
# ---------------------------------------------------------------------------

class _FakeMainnetBackend(MockLightningBackend):
    """Test-only mainnet-labeled backend (synthetic bc BOLT11, zero network calls)."""

    provider_name = "lnd"

    def create_invoice(self, *, amount_sats: int, memo: str, expiry_sec: int = 600, now_sec=None):
        now = int(time.time()) if now_sec is None else now_sec
        preimage = secrets.token_bytes(32)
        payment_hash = hashlib.sha256(preimage).digest()
        bolt11 = encode_test_bolt11(
            payment_hash=payment_hash, timestamp=now, network="bc",
            amount_sats=amount_sats, expiry=expiry_sec,
        )
        inv = CreatedInvoice(
            bolt11=bolt11, payment_hash_hex=payment_hash.hex(), amount_sats=amount_sats,
            expires_at=now + expiry_sec, network="bc", payment_rail="l402-mainnet", is_hold=False,
            preimage_hex=preimage.hex(),
        )
        self._invoices[inv.payment_hash_hex] = {
            "preimage_hex": preimage.hex(),
            "amount_sats": amount_sats,
            "amount_msat": amount_sats * 1000,
            "state": "OPEN",
            "is_hold": False,
            "bolt11": bolt11,
        }
        return inv


def test_p0_5_operator_benchmark_excluded_from_external_callers(monkeypatch):
    bench_marker = secrets.token_hex(16)
    backend = _FakeMainnetBackend(hold_invoice=False)

    # Pre-create one invoice whose hash will be configured in VALUN_BENCHMARK_PAYMENT_HASHES.
    pre_inv = backend.create_invoice(amount_sats=3, memo="operator-retroactive", expiry_sec=600)
    monkeypatch.setenv("VALUN_BENCHMARK_PAYMENT_HASHES", pre_inv.payment_hash_hex)

    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(
            ledger, ln_backend=backend, btc_usd_price=100_000,
            benchmark_auth=bench_marker, **HOOKS,
        )
        server, thread = _start_server(app)
        try:
            # 1. Operator self-benchmark mainnet L402 call via X-Valun-Benchmark-Auth.
            st, h, _ = request(
                server, EXTRACT.path, ARGS["extract"],
                {"X-Valun-Rail": "l402", "X-Valun-Benchmark-Auth": bench_marker},
            )
            assert st == 402 and h["X-Valun-Payment-Rail"] == "l402-mainnet"
            mac1, _ = parse_l402_www_auth(h["WWW-Authenticate"])
            pre1 = backend.simulate_pay(h["X-Valun-Payment-Hash"])
            st_ok1, _, _ = request(
                server, EXTRACT.path, ARGS["extract"],
                {"Authorization": f"L402 {mac1}:{pre1}", "X-Valun-Benchmark-Auth": bench_marker},
            )
            assert st_ok1 == 200

            # 2. Retroactively benchmark-tagged mainnet L402 call via VALUN_BENCHMARK_PAYMENT_HASHES.
            ledger.register_l402_invoice(
                pre_inv, endpoint=EXTRACT.path, tool_name=EXTRACT.name, transport="http",
                amount_micro=PRICE, schema_sha256=EXTRACT.schema_sha256,
            )
            pre_retro = backend.simulate_pay(pre_inv.payment_hash_hex)
            ledger.execute_l402_call(
                macaroon_payload={
                    "payment_hash": pre_inv.payment_hash_hex, "endpoint": EXTRACT.path,
                    "tool_name": EXTRACT.name, "amount_micro": PRICE, "amount_sats": 3,
                    "schema_sha256": EXTRACT.schema_sha256, "payment_rail": "l402-mainnet", "hold": False,
                },
                preimage_hex=pre_retro, backend=backend,
                execute=lambda args: EXTRACT.execute(
                    args, resolver=HOOKS["resolver"], connect_fn=HOOKS["connect_fn"]
                ),
                endpoint=EXTRACT.path, tool_name=EXTRACT.name, transport="http",
                args=ARGS["extract"], schema=EXTRACT.output_schema,
            )

            # 3. Operator self-test tab signed by server_kp itself.
            self_client = TabClient(key_pair=ledger.server_kp, rail="x402")
            v_self = self_client.sign_call(
                endpoint=EXTRACT.path, tool_name=EXTRACT.name,
                amount_micro=PRICE, schema_sha256=EXTRACT.schema_sha256, seq=1,
            )
            st_self, _, _ = request(
                server, EXTRACT.path, {"url": "https://example.org/self"},
                self_client.build_x402_headers(v_self),
            )
            assert st_self == 200

            # Before any external caller arrives, external_callers must be strictly zero!
            _, _, stats_before = request(server, "/stats")
            assert stats_before["external_callers"] == {
                "calls": 0, "volume_micro": 0, "sats_settled_mainnet": 0, "distinct_external_pubkeys": 0,
            }
            assert stats_before["sats_settled_mainnet"] == 0
            assert stats_before["benchmark_ring"] == {
                "calls": 3, "volume_micro": 3 * PRICE, "sats_settled_mainnet": 6, "distinct_pubkeys": 1,
            }

            # 4. Now a genuine external mainnet L402 caller arrives.
            st_ext, h_ext, _ = request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
            assert st_ext == 402
            mac_ext, _ = parse_l402_www_auth(h_ext["WWW-Authenticate"])
            pre_ext = backend.simulate_pay(h_ext["X-Valun-Payment-Hash"])
            st_ext_ok, _, _ = request(
                server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac_ext}:{pre_ext}"}
            )
            assert st_ext_ok == 200

            _, _, stats = request(server, "/stats")
            assert stats["gross_micro_calls"] == 4
            assert stats["benchmark_ring"] == {
                "calls": 3, "volume_micro": 3 * PRICE, "sats_settled_mainnet": 6, "distinct_pubkeys": 1,
            }
            assert stats["external_callers"] == {
                "calls": 1, "volume_micro": PRICE, "sats_settled_mainnet": 3, "distinct_external_pubkeys": 0,
            }
            assert stats["sats_settled_mainnet"] == 3
            assert (stats["benchmark_ring"]["calls"] + stats["external_callers"]["calls"]
                    == stats["gross_micro_calls"])
            assert (stats["benchmark_ring"]["volume_micro"] + stats["external_callers"]["volume_micro"]
                    == stats["gross_volume_micro"])
        finally:
            _stop_server(server, thread)
