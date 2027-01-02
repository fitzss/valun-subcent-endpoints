"""Wave A verification: Lightning L402 rail, Hold-Invoice fault cancel, honest /stats, and /skill.md."""

import base64
import hashlib
import http.client
import importlib.metadata
import json
import re
import subprocess
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from scripts.anti_custody_lint import scan as lint_scan
from scripts.smoke_e2e import HOOKS as SMOKE_HOOKS
from server._valun_loader import KeyPair, encode_test_bolt11, parse_bolt11, verify_preimage
from server.app import SubcentServerApp, create_http_server
from server.errors import SubcentError
from server.jcs_strict import strict_jcs_bytes, strict_json_loads
from server.ledger import ClearingLedger
from server.lightning_rail import (
    LnbitsLightningBackend,
    LndLightningBackend,
    MockLightningBackend,
    PhoenixdLightningBackend,
    lightning_backend_from_env,
    parse_btc_usd_price,
    price_micro_to_sats,
    validate_l402_bolt11,
)
from server.protocol import MCP_PROTOCOL_VERSION
from server.receipts import (
    CALL_RECEIPT_SCHEMA,
    L402_RECEIPT_SCHEMA,
    build_telemetry_receipt,
    verify_receipt_offline,
)
from server.tools import TOOLS_BY_NAME
from starter.python import TabClient
from test_wave2 import ARGS, HOOKS, rpc

ROOT = Path(__file__).resolve().parents[1]
EXTRACT, DOMAIN, AUDIT = (TOOLS_BY_NAME[k] for k in ("extract", "verify_domain", "audit_diff"))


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


def raw_request(server, path, data=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
    try:
        body = data if isinstance(data, bytes) or data is None else strict_jcs_bytes(data)
        conn.request("GET" if data is None else "POST", path, body, headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        h = resp.headers
        ct = h.get_content_type()
        if ct in ("text/html", "text/markdown"):
            parsed = raw.decode("utf-8")
        else:
            parsed = strict_json_loads(raw)
        return resp.status, h, parsed
    finally:
        conn.close()


def parse_l402_www_auth(header_value: str) -> tuple[str, str]:
    m = re.fullmatch(r'L402 macaroon="([^"]+)", invoice="([^"]+)"', header_value)
    assert m is not None, f"Unexpected WWW-Authenticate header: {header_value!r}"
    return m.group(1), m.group(2)


def verify_in_node(verify_url: str, expected_pub: str) -> dict:
    script = """
    import { verifyReceiptOffline } from './starter/node/crypto_core.mjs'
    let buf = ''
    for await (const c of process.stdin) buf += c
    const { url, pub } = JSON.parse(buf)
    const out = verifyReceiptOffline(url, { expectedServerPubkeyHex: pub })
    console.log(JSON.stringify(out))
    """
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=ROOT,
        input=json.dumps({"url": verify_url, "pub": expected_pub}),
        text=True,
        encoding="utf-8",
        capture_output=True,
        check=True,
        timeout=30,
    )
    return json.loads(proc.stdout)


def test_valun_core_version_pinned():
    import valun_core

    assert importlib.metadata.version("valun-core") == "1.2.2"
    assert valun_core.__version__ == "1.2.2"


def test_ln_provider_config_fail_closed_and_safe_default():
    assert lightning_backend_from_env({}) is None
    assert lightning_backend_from_env({"VALUN_LN_PROVIDER": "   "}) is None

    with pytest.raises(SubcentError, match="E_LN_CONFIG"):
        lightning_backend_from_env({"VALUN_LN_PROVIDER": "bogus"})
    with pytest.raises(SubcentError, match="E_LN_CONFIG"):
        lightning_backend_from_env({"VALUN_LN_PROVIDER": "lnd"})
    with pytest.raises(SubcentError, match="E_LN_CONFIG"):
        lightning_backend_from_env({"VALUN_LN_PROVIDER": "phoenixd"})
    with pytest.raises(SubcentError, match="E_LN_CONFIG"):
        lightning_backend_from_env({"VALUN_LN_PROVIDER": "lnbits"})
    with pytest.raises(SubcentError, match="E_LN_CONFIG"):
        lightning_backend_from_env(
            {"VALUN_LN_PROVIDER": "phoenixd", "VALUN_PHOENIXD_URL": "http://127.0.0.1:9740",
             "VALUN_PHOENIXD_PASSWORD": "pw", "VALUN_LN_HOLD_INVOICE": "1"}
        )
    with pytest.raises(SubcentError, match="E_LN_CONFIG"):
        lightning_backend_from_env(
            {"VALUN_LN_PROVIDER": "lnbits", "VALUN_LNBITS_URL": "http://127.0.0.1:5000",
             "VALUN_LNBITS_API_KEY": "k1", "VALUN_LN_HOLD_INVOICE": "1"}
        )

    assert parse_btc_usd_price("") == 100_000
    assert price_micro_to_sats(3000, 100_000) == 3
    assert price_micro_to_sats(4000, 100_000) == 4
    assert price_micro_to_sats(8000, 100_000) == 8
    assert price_micro_to_sats(3000, 80_000) == 4
    for bad in ("0", "-5", "100.5", "abc"):
        with pytest.raises(SubcentError, match="E_LN_CONFIG"):
            parse_btc_usd_price(bad)

    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, ln_backend=None, **HOOKS)
        with serving(create_http_server(app, port=0)) as server:
            status, _, data = raw_request(
                server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"}
            )
            assert (status, data["error_code"]) == (503, "E_LN_UNAVAILABLE")
            status2, h2, _ = raw_request(server, EXTRACT.path, ARGS["extract"])
            assert status2 == 402 and "PAYMENT-REQUIRED" in h2


def test_l402_strict_bolt11_validation():
    now = int(time.time())
    pre = hashlib.sha256(b"bolt11-check").digest()
    ph = hashlib.sha256(pre).digest()
    assert verify_preimage(pre, ph) is True
    assert verify_preimage(b"\x00" * 32, ph) is False

    zero_amt = encode_test_bolt11(payment_hash=ph, timestamp=now, network="bcrt", expiry=600)
    with pytest.raises(SubcentError, match="E_L402_INVALID"):
        validate_l402_bolt11(zero_amt, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                             provider_name="mock", now_sec=now)

    wrong_amt = encode_test_bolt11(payment_hash=ph, timestamp=now, network="bcrt", amount_sats=5, expiry=600)
    with pytest.raises(SubcentError, match="E_L402_INVALID"):
        validate_l402_bolt11(wrong_amt, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                             provider_name="mock", now_sec=now)

    for bit in (16, 17, 30, 31, 54, 55):
        forbidden = encode_test_bolt11(payment_hash=ph, timestamp=now, network="bcrt",
                                       amount_sats=3, expiry=600, feature_bits=(bit,))
        with pytest.raises(SubcentError, match="E_L402_INVALID"):
            validate_l402_bolt11(forbidden, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                                 provider_name="mock", now_sec=now)

    expired = encode_test_bolt11(payment_hash=ph, timestamp=now - 700, network="bcrt", amount_sats=3, expiry=600)
    with pytest.raises(SubcentError, match="E_L402_INVALID"):
        validate_l402_bolt11(expired, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                             provider_name="mock", now_sec=now)

    mainnet_inv = encode_test_bolt11(payment_hash=ph, timestamp=now, network="bc", amount_sats=3, expiry=600)
    with pytest.raises(SubcentError, match="E_L402_INVALID"):
        validate_l402_bolt11(mainnet_inv, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                             provider_name="mock", now_sec=now)
    parsed, rail = validate_l402_bolt11(mainnet_inv, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                                        provider_name="phoenixd", now_sec=now)
    assert parsed.network == "bc" and rail == "l402-mainnet"


PHOENIXD_SAMPLE_MAINNET_INVOICE = (
    "lnbc400u1p4j6a3cpp5tggvxml8pn2pvzjy688jcmy7deqkusq3cjzm5c9f3ltrp4jgxqcqcqzyssp5f2pv9crflg9jdath"
    "f946xkzmm55as3rwfses5ja439ssuke0ej9q9q7sqqqqqqqqqqqqqqqqqqqsqqqqqysgqdqa2eskcatwta3ksctwdejkchm0"
    "wpjkumqz9gxqyz5vqrzjqwryaup9lh50kkranzgcdnn2fgvx390wgj5jd07rwr3vxeje0glcll7yc580uspgasqqqqlgqqqq"
    "qeqqjq8sxujqlkpjcl5l2ylsxyc3l0ld08a25d352eeugqz3p377dntednsqmnp8zdr3cxdfyux62c3uxhgg5cqupke5gezx"
    "hytx9ck4h5l6qqffg6m2"
)
PHOENIXD_FEATURE_PROFILE = (8, 14, 17, 49, 149)


def test_phoenixd_feature_bit_profile_and_strict_rejections():
    """Live phoenixd feature bits pass standard L402; LND hold allows optional bit 17 and rejects bit 16/AMP/keysend."""
    sample_parsed = parse_bolt11(PHOENIXD_SAMPLE_MAINNET_INVOICE, allow_zero_amount=False)
    assert sample_parsed.network == "bc"
    assert sample_parsed.amount_msat == 40_000_000
    assert sample_parsed.feature_bits == frozenset(PHOENIXD_FEATURE_PROFILE)
    sample_ph_hex = sample_parsed.payment_hash.hex()
    sample_now = sample_parsed.timestamp + 10

    # Standard non-hold providers accept the real phoenixd mainnet invoice (24h expiry fixture)
    for provider in ("phoenixd", "lnbits", "lnd"):
        parsed, rail = validate_l402_bolt11(
            PHOENIXD_SAMPLE_MAINNET_INVOICE,
            expected_amount_sats=40_000,
            expected_payment_hash_hex=sample_ph_hex,
            provider_name=provider,
            hold_invoice=False,
            expected_network="bc",
            expected_payment_rail="l402-mainnet",
            now_sec=sample_now,
            max_expiry_sec=sample_parsed.expiry,
        )
        assert parsed.feature_bits == frozenset(PHOENIXD_FEATURE_PROFILE)
        assert rail == "l402-mainnet"

    # LND hold-invoice mode allows optional basic_mpp bit 17 (real LND sets bit 17 on every hold
    # invoice, with single-HTLC accounting enforced at lookup), while non-LND hold providers fail closed.
    hold_parsed, hold_rail = validate_l402_bolt11(
        PHOENIXD_SAMPLE_MAINNET_INVOICE,
        expected_amount_sats=40_000,
        expected_payment_hash_hex=sample_ph_hex,
        provider_name="lnd",
        hold_invoice=True,
        now_sec=sample_now,
        max_expiry_sec=sample_parsed.expiry,
    )
    assert hold_parsed.feature_bits == frozenset(PHOENIXD_FEATURE_PROFILE)
    assert hold_rail == "l402-mainnet"
    for non_lnd_provider in ("phoenixd", "lnbits", "mock"):
        with pytest.raises(SubcentError, match="forbidden feature bits"):
            validate_l402_bolt11(
                PHOENIXD_SAMPLE_MAINNET_INVOICE,
                expected_amount_sats=40_000,
                expected_payment_hash_hex=sample_ph_hex,
                provider_name=non_lnd_provider,
                hold_invoice=True,
                now_sec=sample_now,
                max_expiry_sec=sample_parsed.expiry,
            )

    # Corrupted Bech32 checksum strictly rejected
    bad_checksum = PHOENIXD_SAMPLE_MAINNET_INVOICE[:-1] + ("q" if PHOENIXD_SAMPLE_MAINNET_INVOICE[-1] != "q" else "p")
    with pytest.raises(SubcentError, match="E_L402_INVALID"):
        validate_l402_bolt11(
            bad_checksum,
            expected_amount_sats=40_000,
            expected_payment_hash_hex=sample_ph_hex,
            provider_name="phoenixd",
            now_sec=sample_now,
            max_expiry_sec=sample_parsed.expiry,
        )

    # Wrong network strictly rejected
    with pytest.raises(SubcentError, match="E_L402_INVALID"):
        validate_l402_bolt11(
            PHOENIXD_SAMPLE_MAINNET_INVOICE,
            expected_amount_sats=40_000,
            expected_payment_hash_hex=sample_ph_hex,
            provider_name="phoenixd",
            expected_network="tb",
            now_sec=sample_now,
            max_expiry_sec=sample_parsed.expiry,
        )

    # Remaining expiry < 120s strictly rejected; exact 120s passes
    with pytest.raises(SubcentError, match="remaining expiry"):
        validate_l402_bolt11(
            PHOENIXD_SAMPLE_MAINNET_INVOICE,
            expected_amount_sats=40_000,
            expected_payment_hash_hex=sample_ph_hex,
            provider_name="phoenixd",
            now_sec=sample_parsed.expires_at - 119,
            max_expiry_sec=sample_parsed.expiry,
        )
    validate_l402_bolt11(
        PHOENIXD_SAMPLE_MAINNET_INVOICE,
        expected_amount_sats=40_000,
        expected_payment_hash_hex=sample_ph_hex,
        provider_name="phoenixd",
        now_sec=sample_parsed.expires_at - 120,
        max_expiry_sec=sample_parsed.expiry,
    )

    now = int(time.time())
    ph = hashlib.sha256(b"phoenixd-profile-regression").digest()

    # Synthesized phoenixd profile (with optional 17 or required 16 basic_mpp) passes standard L402
    for mpp_bit in (16, 17):
        bits = (8, 14, mpp_bit, 49, 149)
        inv = encode_test_bolt11(
            payment_hash=ph, timestamp=now, network="bc", amount_sats=3, expiry=600, feature_bits=bits
        )
        for provider in ("phoenixd", "lnbits", "lnd"):
            parsed, rail = validate_l402_bolt11(
                inv, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                provider_name=provider, hold_invoice=False, expected_network="bc", now_sec=now,
            )
            assert parsed.amount_msat == 3000 and rail == "l402-mainnet"
        # LND hold-invoice mode strictly rejects required basic_mpp (bit 16) while allowing optional bit 17
        if mpp_bit == 16:
            with pytest.raises(SubcentError, match="forbidden feature bits"):
                validate_l402_bolt11(
                    inv, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                    provider_name="lnd", hold_invoice=True, now_sec=now,
                )
        else:
            hold_parsed, hold_rail = validate_l402_bolt11(
                inv, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                provider_name="lnd", hold_invoice=True, expected_network="bc", now_sec=now,
            )
            assert hold_parsed.amount_msat == 3000 and hold_rail == "l402-mainnet"

    # AMP (30/31) and keysend (54/55) are ALWAYS rejected on standard L402 and LND hold invoices
    for bad_bit in (30, 31, 54, 55):
        bad_inv = encode_test_bolt11(
            payment_hash=ph, timestamp=now, network="bc", amount_sats=3, expiry=600,
            feature_bits=(*PHOENIXD_FEATURE_PROFILE, bad_bit),
        )
        for provider in ("phoenixd", "lnbits", "lnd"):
            with pytest.raises(SubcentError, match="forbidden feature bits"):
                validate_l402_bolt11(
                    bad_inv, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                    provider_name=provider, hold_invoice=False, now_sec=now,
                )
        with pytest.raises(SubcentError, match="forbidden feature bits"):
            validate_l402_bolt11(
                bad_inv, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                provider_name="lnd", hold_invoice=True, now_sec=now,
            )

    # Zero-amount invoice with phoenixd bits strictly rejected
    zero_amt = encode_test_bolt11(
        payment_hash=ph, timestamp=now, network="bc", expiry=600, feature_bits=PHOENIXD_FEATURE_PROFILE
    )
    with pytest.raises(SubcentError, match="E_L402_INVALID"):
        validate_l402_bolt11(
            zero_amt, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
            provider_name="phoenixd", now_sec=now,
        )

    # Wrong exact msat (both off-by-1-msat and off-by-1-sat) with phoenixd bits strictly rejected
    for wrong_msat in (2999, 3001, 4000):
        wrong_inv = encode_test_bolt11(
            payment_hash=ph, timestamp=now, network="bc", amount_msat=wrong_msat, expiry=600,
            feature_bits=PHOENIXD_FEATURE_PROFILE,
        )
        with pytest.raises(SubcentError, match="amount mismatch"):
            validate_l402_bolt11(
                wrong_inv, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                provider_name="phoenixd", now_sec=now,
            )

    # Wrong payment_hash strictly rejected
    other_ph = hashlib.sha256(b"other-hash").digest()
    good_inv = encode_test_bolt11(
        payment_hash=ph, timestamp=now, network="bc", amount_sats=3, expiry=600,
        feature_bits=PHOENIXD_FEATURE_PROFILE,
    )
    with pytest.raises(SubcentError, match="payment_hash mismatch"):
        validate_l402_bolt11(
            good_inv, expected_amount_sats=3, expected_payment_hash_hex=other_ph.hex(),
            provider_name="phoenixd", now_sec=now,
        )


def test_l402_challenge_preimage_replay_and_offline_proof_all_routes():
    backend = MockLightningBackend(hold_invoice=False)
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, ln_backend=backend, **SMOKE_HOOKS)
        with serving(create_http_server(app, port=0)) as server:
            expected_sats = {"extract": 3, "verify_domain": 4, "audit_diff": 8}
            for mcp in (False, True):
                for spec in (EXTRACT, DOMAIN, AUDIT):
                    path = "/mcp" if mcp else spec.path
                    body = rpc("tools/call", name=spec.name, arguments=ARGS[spec.name]) if mcp else ARGS[spec.name]
                    base_hdr = {"X-Valun-Rail": "l402"}
                    if mcp:
                        base_hdr["MCP-Protocol-Version"] = MCP_PROTOCOL_VERSION

                    status, h, err = raw_request(server, path, body, base_hdr)
                    assert status == 402
                    assert "PAYMENT-REQUIRED" not in h
                    assert h["X-Valun-Payment-Rail"] == "l402-mock"
                    assert h["X-Valun-Amount-Sats"] == str(expected_sats[spec.name])
                    assert h["X-Valun-Schema-Sha256"] == spec.schema_sha256
                    macaroon, bolt11 = parse_l402_www_auth(h["WWW-Authenticate"])
                    assert bolt11.startswith("lnbcrt")
                    ph = h["X-Valun-Payment-Hash"]
                    details = err["error"]["data"]["details"] if mcp else err["details"]
                    assert details["payment_rail"] == "l402-mock"
                    assert details["amount_sats"] == expected_sats[spec.name]

                    # Bad preimage rejected locally in constant time
                    bad_hdr = {**base_hdr, "Authorization": f"L402 {macaroon}:{'00' * 32}"}
                    st_bad, _, obj_bad = raw_request(server, path, body, bad_hdr)
                    assert st_bad == 401
                    code_bad = obj_bad["error"]["data"]["error_code"] if mcp else obj_bad["error_code"]
                    assert code_bad == "E_L402_INVALID"

                    # Tampered macaroon rejected
                    tampered_mac = macaroon[:-1] + ("A" if macaroon[-1] != "A" else "B")
                    preimage_hex = backend.simulate_pay(ph)
                    st_tamp, _, obj_tamp = raw_request(
                        server, path, body, {**base_hdr, "Authorization": f"L402 {tampered_mac}:{preimage_hex}"}
                    )
                    assert st_tamp == 401
                    code_tamp = obj_tamp["error"]["data"]["error_code"] if mcp else obj_tamp["error_code"]
                    assert code_tamp == "E_L402_INVALID"

                    # Valid L402 Authorization succeeds
                    paid_hdr = {
                        **base_hdr,
                        "Authorization": f"L402 {macaroon}:{preimage_hex}",
                        "X-Valun-Schema-Sha256": spec.schema_sha256,
                    }
                    st_ok, h_ok, ok_body = raw_request(server, path, body, paid_hdr)
                    assert st_ok == 200, ok_body
                    assert h_ok["X-Valun-Payment-Rail"] == "l402-mock"
                    assert h_ok["X-Valun-Payment-Hash"] == ph
                    assert h_ok["X-Valun-Amount-Sats"] == str(expected_sats[spec.name])
                    proof_frag = h_ok["X-Valun-Proof"]
                    verify_url = h_ok["X-Valun-Verify-Url"]
                    assert proof_frag.startswith("v1z.")
                    if mcp:
                        meta = ok_body["result"]["_meta"]
                        assert meta["valun_proof"] == proof_frag
                        assert meta["payment_rail"] == "l402-mock"
                        assert meta["payment_hash"] == ph

                    # Airplane-Mode offline verification (zero RPC) in Python
                    with patch("socket.getaddrinfo", side_effect=AssertionError("No network allowed")):
                        verified = verify_receipt_offline(
                            verify_url, expected_server_pubkey_hex=ledger.server_pubkey_hex
                        )
                    assert verified["zero_rpc"] is True
                    assert verified["schema"] == L402_RECEIPT_SCHEMA
                    p = verified["payload"]
                    assert p["schema_sha256"] == spec.schema_sha256
                    assert p["payment_rail"] == "l402-mock"
                    assert p["payment_hash"] == ph
                    assert p["amount_sats"] == expected_sats[spec.name]
                    assert p["protocol"] == "l402"
                    assert p["transport"] == ("mcp" if mcp else "http")
                    assert p["custody_held_micro"] == p["leaked_micro"] == 0

                    # Cross-runtime Node offline verification
                    node_verified = verify_in_node(verify_url, ledger.server_pubkey_hex)
                    assert node_verified["ok"] is True and node_verified["schema"] == L402_RECEIPT_SCHEMA
                    assert node_verified["bundle"] == verified["bundle"]

                    # O(1) replay rejection on payment_hash
                    st_rep, h_rep, rep_body = raw_request(server, path, body, paid_hdr)
                    assert st_rep == 409
                    assert "X-Valun-Proof" not in h_rep
                    rep_code = rep_body["error"]["data"]["error_code"] if mcp else rep_body["error_code"]
                    assert rep_code == "E_L402_REPLAY"

            st_stats, _, stats = raw_request(server, "/stats")
            assert st_stats == 200
            assert stats["gross_micro_calls"] == 6
            assert stats["calls_by_protocol"] == {"l402": 6}
            assert stats["calls_by_payment_rail"]["l402-mock"] == 6
            assert stats["calls_by_payment_rail"]["l402-mainnet"] == 0
            assert stats["sats_settled_mainnet"] == 0
            assert stats["replays_blocked"] == 6
            assert stats["custody_held_micro"] == stats["leaked_micro"] == 0

            # Telemetry receipt remains offline-verifiable in both Python and Node
            telem = build_telemetry_receipt(stats, ledger.server_kp)
            assert verify_receipt_offline(telem["verify_url"], expected_server_pubkey_hex=ledger.server_pubkey_hex)["ok"]
            assert verify_in_node(telem["verify_url"], ledger.server_pubkey_hex)["ok"]


def test_l402_concurrent_replay_race():
    backend = MockLightningBackend(hold_invoice=False)
    calls = 0
    calls_lock = threading.Lock()

    def counted_extract(args, **hooks):
        nonlocal calls
        with calls_lock:
            calls += 1
        return EXTRACT.execute(args, **hooks)

    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
        app.routes = {**app.routes, EXTRACT.path: (replace(EXTRACT, execute=counted_extract), "")}
        with serving(create_http_server(app, port=0)) as server:
            status, h, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
            assert status == 402
            macaroon, _ = parse_l402_www_auth(h["WWW-Authenticate"])
            preimage_hex = backend.simulate_pay(h["X-Valun-Payment-Hash"])
            headers = {"Authorization": f"L402 {macaroon}:{preimage_hex}"}

            barrier = threading.Barrier(8, timeout=15)

            def fire(_):
                barrier.wait()
                return raw_request(server, EXTRACT.path, ARGS["extract"], headers)[0]

            with ThreadPoolExecutor(max_workers=8) as pool:
                codes = list(pool.map(fire, range(8)))
            assert codes.count(200) == 1
            assert codes.count(409) == 7
            assert calls == 1
            stats = ledger.get_stats()
            assert stats["gross_micro_calls"] == 1
            assert stats["replays_blocked"] == 7


def test_hold_invoice_fault_cancel_and_success_mock():
    backend = MockLightningBackend(hold_invoice=True)
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
        with serving(create_http_server(app, port=0)) as server:
            # 1. SSRF fault cancels hold invoice for 0 sats charged
            st, h, _ = raw_request(server, EXTRACT.path, {"url": "https://127.0.0.1/"}, {"X-Valun-Rail": "l402"})
            assert st == 402 and h["X-Valun-Hold-Invoice"] == "1"
            mac1, _ = parse_l402_www_auth(h["WWW-Authenticate"])
            ph1 = h["X-Valun-Payment-Hash"]

            # Before HTLC is ACCEPTED, request fails closed with 402
            st_open, _, _ = raw_request(
                server, EXTRACT.path, {"url": "https://127.0.0.1/"}, {"Authorization": f"L402 {mac1}:hold"}
            )
            assert st_open == 402

            backend.accept_hold_htlc(ph1)
            st_ssrf, h_ssrf, err_ssrf = raw_request(
                server, EXTRACT.path, {"url": "https://127.0.0.1/"}, {"Authorization": f"L402 {mac1}:hold"}
            )
            assert (st_ssrf, err_ssrf["error_code"]) == (403, "E_SSRF_BLOCKED")
            assert h_ssrf["X-Valun-Hold-Cancelled"] == "1"
            assert backend.get_invoice_state(ph1) == "CANCELLED"

            # Reusing cancelled invoice returns 409
            st_again, _, err_again = raw_request(
                server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac1}:hold"}
            )
            assert (st_again, err_again["error_code"]) == (409, "E_L402_CANCELLED")

            # 2. Schema rug-pull (422) cancels hold invoice for 0 sats charged
            st2, h2, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
            assert st2 == 402
            mac2, _ = parse_l402_www_auth(h2["WWW-Authenticate"])
            ph2 = h2["X-Valun-Payment-Hash"]
            backend.accept_hold_htlc(ph2)

            orig_route = app.routes[EXTRACT.path]
            try:
                app.routes = {
                    **app.routes,
                    EXTRACT.path: (replace(EXTRACT, execute=lambda a, **kw: {"broken": True}), ""),
                }
                st_rug, h_rug, err_rug = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac2}:hold"}
                )
                assert (st_rug, err_rug["error_code"]) == (422, "E_DELIVERY_SCHEMA_MISMATCH")
                assert h_rug["X-Valun-Hold-Cancelled"] == "1"
                assert backend.get_invoice_state(ph2) == "CANCELLED"
            finally:
                app.routes = {**app.routes, EXTRACT.path: orig_route}

            # 3. Clean delivery settles hold invoice and emits verifiable proof
            st3, h3, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
            assert st3 == 402
            mac3, _ = parse_l402_www_auth(h3["WWW-Authenticate"])
            ph3 = h3["X-Valun-Payment-Hash"]
            backend.accept_hold_htlc(ph3)

            st_ok, h_ok, _ = raw_request(
                server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac3}:hold"}
            )
            assert st_ok == 200
            assert backend.get_invoice_state(ph3) == "SETTLED"
            assert verify_preimage(bytes.fromhex(h_ok["X-Valun-Preimage"]), bytes.fromhex(ph3))
            proof = verify_receipt_offline(h_ok["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex)
            assert proof["payload"]["hold_invoice"] is True
            assert proof["payload"]["payment_rail"] == "l402-mock"

            stats = ledger.get_stats()
            assert stats["hold_invoices_cancelled_on_fault"] == 2
            assert stats["ssrf_blocked"] == 1
            assert stats["gross_micro_calls"] == 1
            assert stats["sats_settled_mainnet"] == 0


def test_lnd_adapter_hold_invoice_mainnet_cancel_and_settle():
    """Exercises real valun_core.lightning.LndRestAdapter against a local loopback mock LND REST API."""
    invoices: dict[str, dict] = {}
    events: list[str] = []
    mac_hex = "ab" * 16

    class FakeLnd(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send_json(self, code, obj):
            wire = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)

        def _check_auth(self):
            return self.headers.get("Grpc-Metadata-macaroon") == mac_hex

        def do_GET(self):
            if not self._check_auth():
                return self._send_json(401, {"error": "unauthorized"})
            if self.path == "/v1/getinfo":
                events.append("getinfo")
                return self._send_json(
                    200,
                    {
                        "identity_pubkey": "02" + "11" * 32,
                        "version": "0.18.3-beta commit=v0.18.3-beta",
                        "block_height": 870000,
                        "synced_to_chain": True,
                        "synced_to_graph": True,
                        "chains": [{"chain": "bitcoin", "network": "mainnet"}],
                    },
                )
            if self.path.startswith("/v2/invoices/lookup"):
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                raw_ph = qs["payment_hash"][0]
                assert "+" not in raw_ph and "/" not in raw_ph
                ph_bytes = base64.urlsafe_b64decode(raw_ph + "=" * (-len(raw_ph) % 4))
                assert len(ph_bytes) == 32
                ph = ph_bytes.hex()
                rec = invoices.get(ph)
                if rec is None:
                    return self._send_json(404, {"code": 5, "message": "unable to locate invoice", "details": []})
                events.append(f"lookup:{ph[:8]}")
                return self._send_json(
                    200,
                    {
                        "r_hash": base64.b64encode(ph_bytes).decode("ascii"),
                        "state": rec["state"],
                        "value_msat": str(rec["amount_msat"]),
                        "payment_request": rec["bolt11"],
                        "htlcs": (
                            [{"chan_id": "1", "htlc_index": "0", "amt_msat": str(rec["amount_msat"]),
                              "accept_height": 870000, "expiry_height": 870200, "state": "ACCEPTED"}]
                            if rec["state"] == "ACCEPTED"
                            else []
                        ),
                    },
                )
            self._send_json(404, {"error": "not found"})

        def do_POST(self):
            if not self._check_auth():
                return self._send_json(401, {"error": "unauthorized"})
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if self.path == "/v2/invoices/hodl":
                assert "value" not in body, "LND rejects conflicting value + value_msat"
                ph_bytes = base64.b64decode(body["hash"])
                amt_msat = int(body["value_msat"])
                now = int(time.time())
                bolt11 = encode_test_bolt11(
                    payment_hash=ph_bytes, timestamp=now, network="bc",
                    amount_sats=amt_msat // 1000, expiry=int(body["expiry"]),
                )
                invoices[ph_bytes.hex()] = {"state": "OPEN", "amount_msat": amt_msat, "bolt11": bolt11}
                events.append(f"hodl:{ph_bytes.hex()[:8]}")
                return self._send_json(200, {"payment_request": bolt11})
            if self.path == "/v2/invoices/cancel":
                ph_hex = base64.b64decode(body["payment_hash"]).hex()
                invoices[ph_hex]["state"] = "CANCELED"
                events.append(f"cancel:{ph_hex[:8]}")
                return self._send_json(200, {})
            if self.path == "/v2/invoices/settle":
                pre = base64.b64decode(body["preimage"])
                ph_hex = hashlib.sha256(pre).hexdigest()
                invoices[ph_hex]["state"] = "SETTLED"
                events.append(f"settle:{ph_hex[:8]}")
                return self._send_json(200, {})
            self._send_json(404, {"error": "not found"})

    lnd_srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeLnd)
    with serving(lnd_srv):
        backend = LndLightningBackend(
            rest_url=f"http://127.0.0.1:{lnd_srv.server_port}",
            macaroon_hex=mac_hex,
            hold_invoice=True,
        )
        with ClearingLedger(":memory:") as ledger:
            app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
            with serving(create_http_server(app, port=0)) as server:
                # 1. Fault on schema mismatch cancels real LND hold invoice
                st1, h1, _ = raw_request(server, AUDIT.path, ARGS["audit_diff"], {"X-Valun-Rail": "l402"})
                assert st1 == 402 and h1["X-Valun-Payment-Rail"] == "l402-mainnet"
                mac1, inv1 = parse_l402_www_auth(h1["WWW-Authenticate"])
                assert inv1.startswith("lnbc")
                ph1 = h1["X-Valun-Payment-Hash"]
                invoices[ph1]["state"] = "ACCEPTED"

                orig = app.routes[AUDIT.path]
                try:
                    app.routes = {**app.routes, AUDIT.path: (replace(AUDIT, execute=lambda a, **kw: {"bad": 1}), "")}
                    st_fail, h_fail, _ = raw_request(
                        server, AUDIT.path, ARGS["audit_diff"], {"Authorization": f"L402 {mac1}:hold"}
                    )
                    assert st_fail == 422 and h_fail["X-Valun-Hold-Cancelled"] == "1"
                    assert f"cancel:{ph1[:8]}" in events
                    assert invoices[ph1]["state"] == "CANCELED"
                finally:
                    app.routes = {**app.routes, AUDIT.path: orig}

                # 2. Clean delivery settles hold invoice on mainnet LND and records sats_settled_mainnet
                st2, h2, _ = raw_request(server, AUDIT.path, ARGS["audit_diff"], {"X-Valun-Rail": "l402"})
                assert st2 == 402
                mac2, _ = parse_l402_www_auth(h2["WWW-Authenticate"])
                ph2 = h2["X-Valun-Payment-Hash"]
                invoices[ph2]["state"] = "ACCEPTED"

                st_ok, h_ok, _ = raw_request(
                    server, AUDIT.path, ARGS["audit_diff"], {"Authorization": f"L402 {mac2}:hold"}
                )
                assert st_ok == 200
                assert f"settle:{ph2[:8]}" in events
                assert invoices[ph2]["state"] == "SETTLED"
                assert h_ok["X-Valun-Payment-Rail"] == "l402-mainnet"

                proof = verify_receipt_offline(
                    h_ok["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                )
                assert proof["payload"]["payment_rail"] == "l402-mainnet"
                assert proof["payload"]["amount_sats"] == 8

                stats = ledger.get_stats()
                assert stats["sats_settled_mainnet"] == 8
                assert stats["hold_invoices_cancelled_on_fault"] == 1
                assert stats["calls_by_payment_rail"]["l402-mainnet"] == 1
                assert stats["external_callers"]["sats_settled_mainnet"] == 8


def test_phoenixd_and_lnbits_adapters_mainnet_vs_testnet_honesty():
    """Tests Phoenixd (Basic auth) and LNbits (X-Api-Key) adapters and strict mainnet/testnet labeling."""
    pw = "pw"
    expected_basic = "Basic " + base64.b64encode((":" + pw).encode()).decode()
    api_key = "k1"
    mode = {"network": "bc"}
    preimages: dict[str, str] = {}

    class FakeProviders(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send_json(self, code, obj):
            wire = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            now = int(time.time())
            pre = hashlib.sha256(f"{self.path}:{len(preimages)}".encode()).digest()
            ph = hashlib.sha256(pre).digest()
            preimages[ph.hex()] = pre.hex()

            if self.path == "/createinvoice":
                assert self.headers.get("Authorization") == expected_basic
                form = urllib.parse.parse_qs(raw)
                sats = int(form["amountSat"][0])
                bolt11 = encode_test_bolt11(
                    payment_hash=ph, timestamp=now, network=mode["network"], amount_sats=sats, expiry=600,
                    feature_bits=PHOENIXD_FEATURE_PROFILE,
                )
                return self._send_json(200, {"serialized": bolt11, "paymentHash": ph.hex()})
            if self.path == "/api/v1/payments":
                assert self.headers.get("X-Api-Key") == api_key
                body = json.loads(raw)
                sats = int(body["amount"])
                bolt11 = encode_test_bolt11(
                    payment_hash=ph, timestamp=now, network=mode["network"], amount_sats=sats, expiry=600
                )
                return self._send_json(200, {"payment_request": bolt11, "payment_hash": ph.hex()})
            self._send_json(404, {"error": "unknown"})

        def do_GET(self):
            if self.path.startswith("/payments/incoming/"):
                assert self.headers.get("Authorization") == expected_basic
                ph_hex = self.path.rsplit("/", 1)[-1]
                return self._send_json(200, {"isPaid": True, "receivedSat": 3, "paymentHash": ph_hex})
            if self.path.startswith("/api/v1/payments/"):
                assert self.headers.get("X-Api-Key") == api_key
                return self._send_json(200, {"paid": True, "details": {"amount": 4000}})
            self._send_json(404, {"error": "unknown"})

    prov_srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeProviders)
    with serving(prov_srv):
        base = f"http://127.0.0.1:{prov_srv.server_port}"
        phoenix = PhoenixdLightningBackend(base_url=base, auth_token=pw)
        lnbits = LnbitsLightningBackend(base_url=base, api_key=api_key)

        with ClearingLedger(":memory:") as ledger:
            # 1. Phoenixd on mainnet (bc) -> l402-mainnet + sats_settled_mainnet += 3
            app = SubcentServerApp(ledger, ln_backend=phoenix, **HOOKS)
            with serving(create_http_server(app, port=0)) as server:
                st, h, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
                assert st == 402 and h["X-Valun-Payment-Rail"] == "l402-mainnet"
                mac, _ = parse_l402_www_auth(h["WWW-Authenticate"])
                ph = h["X-Valun-Payment-Hash"]
                assert phoenix.lookup_invoice(ph).state == "SETTLED"
                st_ok, h_ok, _ = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac}:{preimages[ph]}"}
                )
                assert st_ok == 200 and h_ok["X-Valun-Payment-Rail"] == "l402-mainnet"

                # 2. Phoenixd on testnet (tb) -> l402-testnet, sats_settled_mainnet MUST NOT increment
                mode["network"] = "tb"
                st_tb, h_tb, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
                assert st_tb == 402 and h_tb["X-Valun-Payment-Rail"] == "l402-testnet"
                mac_tb, _ = parse_l402_www_auth(h_tb["WWW-Authenticate"])
                ph_tb = h_tb["X-Valun-Payment-Hash"]
                st_tb_ok, _, _ = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac_tb}:{preimages[ph_tb]}"}
                )
                assert st_tb_ok == 200

            # 3. LNbits on mainnet (bc) -> l402-mainnet + sats_settled_mainnet += 4
            mode["network"] = "bc"
            app2 = SubcentServerApp(ledger, ln_backend=lnbits, **HOOKS)
            with serving(create_http_server(app2, port=0)) as server2:
                st_lb, h_lb, _ = raw_request(server2, DOMAIN.path, ARGS["verify_domain"], {"X-Valun-Rail": "l402"})
                assert st_lb == 402 and h_lb["X-Valun-Payment-Rail"] == "l402-mainnet"
                mac_lb, _ = parse_l402_www_auth(h_lb["WWW-Authenticate"])
                ph_lb = h_lb["X-Valun-Payment-Hash"]
                assert lnbits.lookup_invoice(ph_lb).state == "SETTLED"
                st_lb_ok, _, _ = raw_request(
                    server2, DOMAIN.path, ARGS["verify_domain"], {"Authorization": f"L402 {mac_lb}:{preimages[ph_lb]}"}
                )
                assert st_lb_ok == 200

            stats = ledger.get_stats()
            assert stats["calls_by_payment_rail"]["l402-mainnet"] == 2
            assert stats["calls_by_payment_rail"]["l402-testnet"] == 1
            assert stats["sats_settled_mainnet"] == 7  # 3 (phoenix bc) + 4 (lnbits bc); 0 for tb!


def test_honest_stats_benchmark_vs_external_split_and_no_pubkey_leak(monkeypatch):
    bench = TabClient(rail="x402")
    ext_a = TabClient(rail="x402")
    ext_b = TabClient(rail="valun_tab")
    monkeypatch.setenv("VALUN_BENCHMARK_PUBKEYS", bench.key_pair.pubkey.hex())

    backend = MockLightningBackend(hold_invoice=False)
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, ln_backend=backend, **SMOKE_HOOKS)
        with serving(create_http_server(app, port=0)) as server:
            # 2 calls from benchmark_ring pubkey
            for seq in (1, 2):
                v = bench.sign_call(
                    endpoint=EXTRACT.path, tool_name=EXTRACT.name,
                    amount_micro=EXTRACT.price_micro_usd, schema_sha256=EXTRACT.schema_sha256, seq=seq,
                )
                st, h, _ = raw_request(
                    server, EXTRACT.path, {"url": f"https://example.org/b{seq}"}, bench.build_x402_headers(v)
                )
                assert st == 200
                proof = verify_receipt_offline(h["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex)
                assert proof["schema"] == CALL_RECEIPT_SCHEMA
                assert proof["payload"]["payment_rail"] == "x402-testnet"

            # 2 calls from external pubkey A
            for seq in (1, 2):
                v = ext_a.sign_call(
                    endpoint=DOMAIN.path, tool_name=DOMAIN.name,
                    amount_micro=DOMAIN.price_micro_usd, schema_sha256=DOMAIN.schema_sha256, seq=seq,
                )
                st, _, _ = raw_request(
                    server, DOMAIN.path, {"domain": f"a{seq}.example.org"}, ext_a.build_x402_headers(v)
                )
                assert st == 200

            # 1 call from external pubkey B
            v_b = ext_b.sign_call(
                endpoint=AUDIT.path, tool_name=AUDIT.name,
                amount_micro=AUDIT.price_micro_usd, schema_sha256=AUDIT.schema_sha256, seq=1,
            )
            st, _, _ = raw_request(server, AUDIT.path, {"diff": "+print(1)"}, ext_b.build_tab_headers(v_b))
            assert st == 200

            # 1 l402-mock call (counts in benchmark_ring, NOT external, 0 mainnet sats)
            st402, h402, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
            assert st402 == 402
            mac, _ = parse_l402_www_auth(h402["WWW-Authenticate"])
            pre = backend.simulate_pay(h402["X-Valun-Payment-Hash"])
            st_l402, _, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac}:{pre}"})
            assert st_l402 == 200

            st_stats, _, stats = raw_request(server, "/stats")
            assert st_stats == 200
            assert stats["gross_micro_calls"] == 6
            assert stats["benchmark_ring"] == {
                "calls": 3,
                "volume_micro": 9000,
                "sats_settled_mainnet": 0,
                "distinct_pubkeys": 1,
            }
            assert stats["external_callers"] == {
                "calls": 3,
                "volume_micro": 16000,
                "sats_settled_mainnet": 0,
                "distinct_external_pubkeys": 2,
            }
            assert stats["distinct_external_pubkeys"] == 2
            assert stats["calls_by_protocol"]["l402"] == 1
            assert stats["calls_by_payment_rail"] == {
                "l402-mainnet": 0,
                "l402-testnet": 0,
                "l402-mock": 1,
                "x402-testnet": 5,
            }
            assert stats["sats_settled_mainnet"] == 0
            assert stats["custody_held_micro"] == stats["leaked_micro"] == 0

            # Never leak raw caller pubkeys in /stats
            serialized = json.dumps(stats)
            for kp in (bench.key_pair, ext_a.key_pair, ext_b.key_pair):
                assert kp.pubkey.hex() not in serialized


def test_skill_md_and_live_get_route():
    skill_file = ROOT / "SKILL.md"
    assert skill_file.is_file()
    disk_text = skill_file.read_text(encoding="utf-8")
    lines = disk_text.splitlines()
    assert 40 <= len(lines) <= 75, f"Expected crisp ~60-line SKILL.md, got {len(lines)} lines"
    assert lines[0] == "---"
    assert any(line.startswith("name: valun-subcent-endpoints") for line in lines[1:10])
    assert any(line.startswith("description:") for line in lines[1:10])
    assert list(lint_scan(skill_file, disk_text)) == []

    for required in (
        "https://valun-subcent-endpoints.fly.dev/mcp",
        "valun-meta",
        "409",
        "422",
        "valun-delivery-dispute/1",
        "L402",
        "x402",
        "#proof=v1z.",
        "l402-mainnet",
        "x402-testnet",
        "l402-mock",
    ):
        assert required in disk_text, f"SKILL.md missing required token: {required}"

    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, **HOOKS)
        with serving(create_http_server(app, port=0)) as server:
            status, headers, body = raw_request(server, "/skill.md")
            assert status == 200
            assert headers["Content-Type"] == "text/markdown; charset=utf-8"
            assert headers["X-Valun-Custody-Micro"] == "0"
            assert headers["X-Content-Type-Options"] == "nosniff"
            assert headers["X-Frame-Options"] == "DENY"
            assert body == disk_text

    dockerfile_text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY SKILL.md SKILL.md" in dockerfile_text


def test_worker_l402_and_skill_md_passthrough():
    backend = MockLightningBackend(hold_invoice=False)
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, ln_backend=backend, **SMOKE_HOOKS)
        with serving(create_http_server(app, port=0)) as server:
            script = r"""
            import { createWorkerHandler } from './deploy/cloudflare/worker.mjs'
            let raw = ''
            for await (const c of process.stdin) raw += c
            const { port } = JSON.parse(raw)
            const worker = createWorkerHandler({
              fetch: async req => {
                const path = new URL(req.url).pathname
                return fetch('http://127.0.0.1:' + port + path, {
                  method: req.method,
                  headers: req.headers,
                  body: req.body ? await req.arrayBuffer() : undefined,
                })
              }
            })
            const env = { ORIGIN_URL: 'https://origin.example', EDGE_FAST_402: '1' }
            const skill = await worker(new Request('https://edge.example/skill.md'), env)
            const challenge = await worker(new Request('https://edge.example/v1/extract', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', 'X-Valun-Rail': 'l402' },
              body: JSON.stringify({ url: 'https://example.org/' }),
            }), env)
            console.log(JSON.stringify({
              skillStatus: skill.status,
              skillCt: skill.headers.get('content-type'),
              skillText: await skill.text(),
              challengeStatus: challenge.status,
              wwwAuth: challenge.headers.get('www-authenticate'),
              paymentRail: challenge.headers.get('x-valun-payment-rail'),
              paymentHash: challenge.headers.get('x-valun-payment-hash'),
              hasPaymentRequired: challenge.headers.has('payment-required'),
            }))
            """
            proc = subprocess.run(
                ["node", "--input-type=module", "-e", script],
                cwd=ROOT,
                input=json.dumps({"port": server.server_port}),
                text=True,
                encoding="utf-8",
                capture_output=True,
                check=True,
                timeout=30,
            )
            out = json.loads(proc.stdout)
            assert out["skillStatus"] == 200
            assert out["skillCt"] == "text/markdown; charset=utf-8"
            assert out["skillText"] == (ROOT / "SKILL.md").read_text(encoding="utf-8")
            assert out["challengeStatus"] == 402
            assert out["hasPaymentRequired"] is False
            assert out["paymentRail"] == "l402-mock"
            macaroon, invoice = parse_l402_www_auth(out["wwwAuth"])
            assert invoice.startswith("lnbcrt")

            # Pay via backend and verify Authorization: L402 passes through Worker cleanly
            pre = backend.simulate_pay(out["paymentHash"])
            script2 = r"""
            import { createWorkerHandler } from './deploy/cloudflare/worker.mjs'
            let raw = ''
            for await (const c of process.stdin) raw += c
            const { port, auth } = JSON.parse(raw)
            const worker = createWorkerHandler({
              fetch: async req => {
                const path = new URL(req.url).pathname
                return fetch('http://127.0.0.1:' + port + path, {
                  method: req.method,
                  headers: req.headers,
                  body: req.body ? await req.arrayBuffer() : undefined,
                })
              }
            })
            const r = await worker(new Request('https://edge.example/v1/extract', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', 'Authorization': auth },
              body: JSON.stringify({ url: 'https://example.org/' }),
            }), { ORIGIN_URL: 'https://origin.example', EDGE_FAST_402: '1' })
            console.log(JSON.stringify({
              status: r.status,
              proof: r.headers.get('x-valun-proof'),
              rail: r.headers.get('x-valun-payment-rail'),
              sats: r.headers.get('x-valun-amount-sats'),
            }))
            """
            proc2 = subprocess.run(
                ["node", "--input-type=module", "-e", script2],
                cwd=ROOT,
                input=json.dumps({"port": server.server_port, "auth": f"L402 {macaroon}:{pre}"}),
                text=True,
                encoding="utf-8",
                capture_output=True,
                check=True,
                timeout=30,
            )
            out2 = json.loads(proc2.stdout)
            assert out2["status"] == 200
            assert out2["proof"].startswith("v1z.")
            assert out2["rail"] == "l402-mock"
            assert out2["sats"] == "3"
            verified = verify_receipt_offline(out2["proof"], expected_server_pubkey_hex=ledger.server_pubkey_hex)
            assert verified["payload"]["payment_rail"] == "l402-mock"


def test_l402_only_mainnet_fail_closed_config(monkeypatch):
    with ClearingLedger(":memory:") as ledger:
        # Unset ln_backend or mock backend must fail closed when l402_only=True
        with pytest.raises(SubcentError) as exc_none:
            SubcentServerApp(ledger, network="valun:l402-mainnet", l402_only=True)
        assert exc_none.value.code == "E_LN_CONFIG"

        with pytest.raises(SubcentError) as exc_mock:
            SubcentServerApp(
                ledger,
                network="valun:l402-mainnet",
                ln_backend=MockLightningBackend(),
                l402_only=True,
            )
        assert exc_mock.value.code == "E_LN_CONFIG"

        # Invalid VALUN_L402_ONLY env value must fail closed
        monkeypatch.setenv("VALUN_L402_ONLY", "maybe")
        with pytest.raises(SubcentError) as exc_env:
            SubcentServerApp(ledger)
        assert exc_env.value.code == "E_LN_CONFIG"
        monkeypatch.delenv("VALUN_L402_ONLY", raising=False)

        # Default l402_only=False keeps E_MAINNET_BLOCKED on mainnet networks
        with pytest.raises(SubcentError) as exc_default_main:
            SubcentServerApp(ledger, network="valun:l402-mainnet")
        assert exc_default_main.value.code == "E_MAINNET_BLOCKED"

        # EVM mainnet eip155:1 remains blocked even in l402_only mode
        dummy_phoenix = PhoenixdLightningBackend(base_url="http://127.0.0.1:9", auth_token="pw")
        with pytest.raises(SubcentError) as exc_evm:
            SubcentServerApp(ledger, network="eip155:1", ln_backend=dummy_phoenix, l402_only=True)
        assert exc_evm.value.code == "E_MAINNET_BLOCKED"


def test_l402_only_mainnet_end_to_end_and_historical_db(tmp_path):
    """Verify VALUN_L402_ONLY=1 mainnet mode end-to-end, fail-closed testnet invoice check,
    offline Python+Node receipt verification, Worker passthrough, and pre-existing SQLite DB compat."""
    pw = "pw"
    expected_basic = "Basic " + base64.b64encode((":" + pw).encode()).decode()
    mode = {"network": "bc"}
    preimages: dict[str, str] = {}

    class FakePhoenixd(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send_json(self, code, obj):
            wire = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            assert self.headers.get("Authorization") == expected_basic
            assert self.path == "/createinvoice"
            form = urllib.parse.parse_qs(raw)
            sats = int(form["amountSat"][0])
            now = int(time.time())
            pre = hashlib.sha256(f"mainnet-only:{len(preimages)}".encode()).digest()
            ph = hashlib.sha256(pre).digest()
            preimages[ph.hex()] = pre.hex()
            bolt11 = encode_test_bolt11(
                payment_hash=ph,
                timestamp=now,
                network=mode["network"],
                amount_sats=sats,
                expiry=600,
                feature_bits=PHOENIXD_FEATURE_PROFILE,
            )
            self._send_json(200, {"serialized": bolt11, "paymentHash": ph.hex()})

    db_path = tmp_path / "historical_subcent.db"

    # Seed pre-existing SQLite DB with historical testnet voucher tabs (1 settled, 1 open).
    open_client = TabClient(rail="x402")
    settled_client = TabClient(rail="valun_tab")
    with ClearingLedger(db_path) as legacy_ledger:
        legacy_app = SubcentServerApp(legacy_ledger, **SMOKE_HOOKS)
        with serving(create_http_server(legacy_app, port=0)) as legacy_srv:
            v_open = open_client.sign_call(
                endpoint=EXTRACT.path, tool_name=EXTRACT.name,
                amount_micro=EXTRACT.price_micro_usd, schema_sha256=EXTRACT.schema_sha256, seq=1,
            )
            st_l1, _, _ = raw_request(
                legacy_srv, EXTRACT.path, ARGS["extract"], open_client.build_x402_headers(v_open)
            )
            assert st_l1 == 200

            v_closed = settled_client.sign_call(
                endpoint=DOMAIN.path, tool_name=DOMAIN.name,
                amount_micro=DOMAIN.price_micro_usd, schema_sha256=DOMAIN.schema_sha256, seq=1,
            )
            st_l2, _, _ = raw_request(
                legacy_srv, DOMAIN.path, ARGS["verify_domain"], settled_client.build_tab_headers(v_closed)
            )
            assert st_l2 == 200
            st_settle0, _, _ = raw_request(legacy_srv, "/v1/tabs/settle", settled_client.sign_settle())
            assert st_settle0 == 200

    # Re-open the exact same DB in VALUN_L402_ONLY=1 mainnet mode.
    prov_srv = ThreadingHTTPServer(("127.0.0.1", 0), FakePhoenixd)
    with serving(prov_srv):
        phoenix = PhoenixdLightningBackend(
            base_url=f"http://127.0.0.1:{prov_srv.server_port}", auth_token=pw
        )
        with ClearingLedger(db_path) as ledger:
            app = SubcentServerApp(
                ledger,
                network="valun:l402-mainnet",
                ln_backend=phoenix,
                l402_only=True,
                **SMOKE_HOOKS,
            )
            with serving(create_http_server(app, port=0)) as server:
                # 1. /healthz and /.well-known/mcp.json report truthful mainnet network; /.well-known/x402 is 404.
                st_h, _, health = raw_request(server, "/healthz")
                assert st_h == 200
                assert health["network"] == "valun:l402-mainnet"
                assert health["custody_held_micro"] == 0

                st_mcp_wk, _, mcp_wk = raw_request(server, "/.well-known/mcp.json")
                assert st_mcp_wk == 200 and mcp_wk["network"] == "valun:l402-mainnet"

                st_x402_wk, _, x402_wk = raw_request(server, "/.well-known/x402")
                assert st_x402_wk == 404 and x402_wk["error_code"] == "E_NOT_FOUND"

                # 2. Clearing strip HTML shows MAINNET and zero testnet/no-funds-move copy.
                for html_path in ("/", "/strip"):
                    st_html, _, html = raw_request(server, html_path)
                    assert st_html == 200
                    assert "<b>VALUN</b> / MAINNET" in html
                    assert "Lightning L402 · Mainnet" in html
                    assert "testnet" not in html.lower()
                    assert "no funds move" not in html.lower()

                # 3. Fail closed if Lightning backend returns a testnet (tb) invoice under mainnet network.
                mode["network"] = "tb"
                st_tb, _, err_tb = raw_request(server, EXTRACT.path, ARGS["extract"])
                assert st_tb == 500 and err_tb["error_code"] == "E_LN_CONFIG"
                mode["network"] = "bc"

                # 4. Reject /v1/x402/*, /v1/mpp/*, non-l402 rail headers, and voucher credentials.
                dummy_v = open_client.sign_call(
                    endpoint=EXTRACT.path, tool_name=EXTRACT.name,
                    amount_micro=EXTRACT.price_micro_usd, schema_sha256=EXTRACT.schema_sha256, seq=2,
                )
                for bad_path, bad_headers in (
                    ("/v1/x402/extract", {}),
                    ("/v1/mpp/extract", {}),
                    (EXTRACT.path, {"X-Valun-Rail": "x402"}),
                    (EXTRACT.path, {"X-Valun-Rail": "mpp"}),
                    (EXTRACT.path, {"X-Valun-Rail": "valun_tab"}),
                    (EXTRACT.path, {"X-Payment-Protocol": "mpp"}),
                    (EXTRACT.path, {"X-Payment-Protocol": "x402"}),
                    (EXTRACT.path, open_client.build_x402_headers(dummy_v)),
                    (EXTRACT.path, open_client.build_tab_headers(dummy_v)),
                    (EXTRACT.path, open_client.build_mpp_headers(dummy_v)),
                ):
                    st_bad, _, err_bad = raw_request(server, bad_path, ARGS["extract"], bad_headers)
                    assert st_bad == 400 and err_bad["error_code"] == "E_HTTP402_INVALID"

                # 5. Default unpaid POST /v1/extract (no X-Valun-Rail header) -> 402 WWW-Authenticate: L402
                st_402, h_402, body_402 = raw_request(server, EXTRACT.path, ARGS["extract"])
                assert st_402 == 402
                assert "PAYMENT-REQUIRED" not in h_402
                assert h_402["X-Valun-Payment-Rail"] == "l402-mainnet"
                assert body_402["details"]["payment_rail"] == "l402-mainnet"
                mac1, inv1 = parse_l402_www_auth(h_402["WWW-Authenticate"])
                assert inv1.startswith("lnbc")
                ph1 = h_402["X-Valun-Payment-Hash"]

                # Pay & verify offline in both Python and Node.
                st_ok, h_ok, _ = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac1}:{preimages[ph1]}"}
                )
                assert st_ok == 200
                assert h_ok["X-Valun-Payment-Rail"] == "l402-mainnet"
                py_p1 = verify_receipt_offline(
                    h_ok["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                )
                node_p1 = verify_in_node(h_ok["X-Valun-Verify-Url"], ledger.server_pubkey_hex)
                assert py_p1["schema"] == L402_RECEIPT_SCHEMA
                assert py_p1["payload"]["payment_rail"] == "l402-mainnet"
                assert node_p1["payload"]["payment_rail"] == "l402-mainnet"

                # 6. Default unpaid POST /mcp (no X-Valun-Rail header) -> 402 WWW-Authenticate: L402
                mcp_req = {
                    "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                    "params": {"name": EXTRACT.name, "arguments": ARGS["extract"]},
                }
                st_m402, h_m402, body_m402 = raw_request(server, "/mcp", mcp_req)
                assert st_m402 == 402
                assert "PAYMENT-REQUIRED" not in h_m402
                assert h_m402["X-Valun-Payment-Rail"] == "l402-mainnet"
                assert h_m402["MCP-Protocol-Version"] == MCP_PROTOCOL_VERSION
                assert body_m402["error"]["data"]["details"]["payment_rail"] == "l402-mainnet"
                mac2, inv2 = parse_l402_www_auth(h_m402["WWW-Authenticate"])
                assert inv2.startswith("lnbc")
                ph2 = h_m402["X-Valun-Payment-Hash"]

                st_mok, h_mok, body_mok = raw_request(
                    server, "/mcp", mcp_req, {"Authorization": f"L402 {mac2}:{preimages[ph2]}"}
                )
                assert st_mok == 200
                assert body_mok["result"]["_meta"]["payment_rail"] == "l402-mainnet"
                py_p2 = verify_receipt_offline(
                    body_mok["result"]["_meta"]["verify_url"],
                    expected_server_pubkey_hex=ledger.server_pubkey_hex,
                )
                node_p2 = verify_in_node(
                    body_mok["result"]["_meta"]["verify_url"], ledger.server_pubkey_hex
                )
                assert py_p2["payload"]["transport"] == "mcp"
                assert node_p2["payload"]["payment_rail"] == "l402-mainnet"

                # 7. Historical SQLite rows remain readable, /stats + telemetry verify, and open legacy tab settles.
                st_stats, _, stats = raw_request(server, "/stats")
                assert st_stats == 200
                assert stats["calls_by_payment_rail"]["l402-mainnet"] == 2
                assert stats["calls_by_payment_rail"]["x402-testnet"] == 2
                assert stats["sats_settled_mainnet"] == 6
                telem = build_telemetry_receipt(stats, ledger.server_kp)
                assert verify_receipt_offline(
                    telem["verify_url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                )["ok"]
                assert verify_in_node(telem["verify_url"], ledger.server_pubkey_hex)["ok"]

                st_hist_settle, _, hist_settled = raw_request(
                    server, "/v1/tabs/settle", open_client.sign_settle()
                )
                assert st_hist_settle == 200
                assert verify_receipt_offline(
                    hist_settled["verify_url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                )["ok"]
                assert verify_in_node(hist_settled["verify_url"], ledger.server_pubkey_hex)["ok"]

                st_latest, _, latest = raw_request(server, "/receipt/latest")
                assert st_latest == 200
                assert verify_receipt_offline(
                    latest["verify_url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                )["ok"]

                # 8. Cloudflare Worker with VALUN_L402_ONLY=1 proxies default unpaid requests to origin L402.
                worker_script = r"""
                import { createWorkerHandler } from './deploy/cloudflare/worker.mjs'
                let raw = ''
                for await (const c of process.stdin) raw += c
                const { port } = JSON.parse(raw)
                const worker = createWorkerHandler({
                  fetch: async req => {
                    const path = new URL(req.url).pathname
                    return fetch('http://127.0.0.1:' + port + path, {
                      method: req.method,
                      headers: req.headers,
                      body: req.body ? await req.arrayBuffer() : undefined,
                    })
                  }
                })
                const env = {
                  ORIGIN_URL: 'https://origin.example',
                  EDGE_FAST_402: '1',
                  VALUN_NETWORK: 'valun:l402-mainnet',
                  VALUN_L402_ONLY: '1',
                }
                const health = await worker(new Request('https://edge.example/healthz'), env)
                const x402Wk = await worker(new Request('https://edge.example/.well-known/x402'), env)
                const badRoute = await worker(new Request('https://edge.example/v1/x402/extract', {
                  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}'
                }), env)
                const unpaid = await worker(new Request('https://edge.example/v1/extract', {
                  method: 'POST', headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ url: 'https://example.org/' })
                }), env)
                console.log(JSON.stringify({
                  healthStatus: health.status,
                  healthBody: await health.json(),
                  x402WkStatus: x402Wk.status,
                  badRouteStatus: badRoute.status,
                  badRouteBody: await badRoute.json(),
                  unpaidStatus: unpaid.status,
                  wwwAuth: unpaid.headers.get('www-authenticate'),
                  paymentRail: unpaid.headers.get('x-valun-payment-rail'),
                  hasPaymentRequired: unpaid.headers.has('payment-required'),
                }))
                """
                proc = subprocess.run(
                    ["node", "--input-type=module", "-e", worker_script],
                    cwd=ROOT,
                    input=json.dumps({"port": server.server_port}),
                    text=True,
                    encoding="utf-8",
                    capture_output=True,
                    check=True,
                    timeout=30,
                )
                wout = json.loads(proc.stdout)
                assert wout["healthStatus"] == 200 and wout["healthBody"]["network"] == "valun:l402-mainnet"
                assert wout["x402WkStatus"] == 404
                assert wout["badRouteStatus"] == 400 and wout["badRouteBody"]["error_code"] == "E_HTTP402_INVALID"
                assert wout["unpaidStatus"] == 402
                assert wout["hasPaymentRequired"] is False
                assert wout["paymentRail"] == "l402-mainnet"
                _, winv = parse_l402_www_auth(wout["wwwAuth"])
                assert winv.startswith("lnbc")
