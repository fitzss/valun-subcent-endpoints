"""P0-3 LND hold-invoice fixes: BOLT9 bit 17 (optional basic_mpp) and single-HTLC accounting."""

import base64
import hashlib
import json
import time
import urllib.parse
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from server._valun_loader import encode_test_bolt11
from server.app import SubcentServerApp, create_http_server
from server.errors import SubcentError
from server.ledger import ClearingLedger
from server.lightning_rail import (
    ALWAYS_FORBIDDEN_FEATURE_BITS,
    BASIC_MPP_FEATURE_BITS,
    HOLD_FORBIDDEN_FEATURE_BITS,
    HOLD_OPTIONAL_MPP_PROVIDERS,
    LndLightningBackend,
    validate_l402_bolt11,
)
from server.receipts import verify_receipt_offline
from test_wave2 import ARGS, HOOKS
from test_wave_a_l402 import AUDIT, parse_l402_www_auth, raw_request, serving

# Real LND sets var_onion_optin (9), payment_secret (14/15), and optional basic_mpp (17)
# on every hold invoice created via /v2/invoices/hodl.
LND_HOLD_FEATURE_PROFILES = (
    (17,),
    (9, 14, 17),
    (8, 14, 17),
    (9, 15, 17),
    (9, 14, 17, 25, 49),
)


def test_p03_feature_bit_policy_constants():
    assert ALWAYS_FORBIDDEN_FEATURE_BITS == frozenset({30, 31, 54, 55})
    assert HOLD_FORBIDDEN_FEATURE_BITS == frozenset({16})
    assert BASIC_MPP_FEATURE_BITS == frozenset({16, 17})
    assert HOLD_OPTIONAL_MPP_PROVIDERS == frozenset({"lnd"})


@pytest.mark.parametrize("feature_bits", LND_HOLD_FEATURE_PROFILES)
@pytest.mark.parametrize(
    "network,expected_rail",
    [("bc", "l402-mainnet"), ("tb", "l402-testnet"), ("tbs", "l402-testnet"), ("bcrt", "l402-testnet")],
)
def test_p03_lnd_hold_allows_optional_basic_mpp_bit_17(feature_bits, network, expected_rail):
    now = 1_800_000_000
    ph = hashlib.sha256(f"lnd-hold-bit17:{network}:{feature_bits}".encode()).digest()
    inv = encode_test_bolt11(
        payment_hash=ph,
        timestamp=now,
        network=network,
        amount_sats=8,
        expiry=600,
        feature_bits=feature_bits,
    )
    parsed, rail = validate_l402_bolt11(
        inv,
        expected_amount_sats=8,
        expected_payment_hash_hex=ph.hex(),
        provider_name="lnd",
        hold_invoice=True,
        expected_network=network,
        expected_payment_rail=expected_rail,
        now_sec=now,
    )
    assert parsed.amount_msat == 8000
    assert parsed.feature_bits == frozenset(feature_bits)
    assert 17 in parsed.feature_bits
    assert rail == expected_rail


@pytest.mark.parametrize(
    "bad_bits",
    [
        (16,),
        (9, 14, 16),
        (9, 14, 16, 17),  # required bit 16 alongside optional bit 17 must still fail
        (30,),
        (31,),
        (54,),
        (55,),
        (9, 14, 17, 30),
        (9, 14, 17, 31),
        (9, 14, 17, 54),
        (9, 14, 17, 55),
    ],
)
def test_p03_lnd_hold_strictly_rejects_bit_16_amp_and_keysend(bad_bits):
    now = 1_800_000_000
    ph = hashlib.sha256(f"lnd-hold-bad:{bad_bits}".encode()).digest()
    inv = encode_test_bolt11(
        payment_hash=ph,
        timestamp=now,
        network="bc",
        amount_sats=8,
        expiry=600,
        feature_bits=bad_bits,
    )
    with pytest.raises(SubcentError, match="forbidden feature bits") as exc:
        validate_l402_bolt11(
            inv,
            expected_amount_sats=8,
            expected_payment_hash_hex=ph.hex(),
            provider_name="lnd",
            hold_invoice=True,
            now_sec=now,
        )
    assert exc.value.code == "E_L402_INVALID"


@pytest.mark.parametrize("provider", ("mock", "phoenixd", "lnbits", "unknown"))
@pytest.mark.parametrize("bit", (16, 17, 30, 31, 54, 55))
def test_p03_non_lnd_hold_mode_fails_closed_on_mpp_and_forbidden_bits(provider, bit):
    now = 1_800_000_000
    ph = hashlib.sha256(f"non-lnd-hold:{provider}:{bit}".encode()).digest()
    network = "bcrt" if provider == "mock" else "bc"
    inv = encode_test_bolt11(
        payment_hash=ph,
        timestamp=now,
        network=network,
        amount_sats=3,
        expiry=600,
        feature_bits=(9, 14, bit),
    )
    with pytest.raises(SubcentError, match="forbidden feature bits") as exc:
        validate_l402_bolt11(
            inv,
            expected_amount_sats=3,
            expected_payment_hash_hex=ph.hex(),
            provider_name=provider,
            hold_invoice=True,
            now_sec=now,
        )
    assert exc.value.code == "E_L402_INVALID"


def test_p03_lnd_hold_bit_17_preserves_all_other_strict_bolt11_guards():
    now = 1_800_000_000
    ph = hashlib.sha256(b"lnd-hold-strict-guards").digest()
    other_ph = hashlib.sha256(b"lnd-hold-other-hash").digest()
    bits = (9, 14, 17)

    # Zero-amount invoice with bit 17 rejected
    zero_amt = encode_test_bolt11(payment_hash=ph, timestamp=now, network="bc", expiry=600, feature_bits=bits)
    with pytest.raises(SubcentError, match="E_L402_INVALID"):
        validate_l402_bolt11(
            zero_amt, expected_amount_sats=8, expected_payment_hash_hex=ph.hex(),
            provider_name="lnd", hold_invoice=True, now_sec=now,
        )

    # Off-by-1-msat and wrong-sat amounts rejected
    for wrong_msat in (7999, 8001, 9000):
        wrong_inv = encode_test_bolt11(
            payment_hash=ph, timestamp=now, network="bc", amount_msat=wrong_msat, expiry=600, feature_bits=bits
        )
        with pytest.raises(SubcentError, match="amount mismatch"):
            validate_l402_bolt11(
                wrong_inv, expected_amount_sats=8, expected_payment_hash_hex=ph.hex(),
                provider_name="lnd", hold_invoice=True, now_sec=now,
            )

    good_inv = encode_test_bolt11(
        payment_hash=ph, timestamp=now, network="bc", amount_sats=8, expiry=600, feature_bits=bits
    )
    # Payment hash mismatch rejected
    with pytest.raises(SubcentError, match="payment_hash mismatch"):
        validate_l402_bolt11(
            good_inv, expected_amount_sats=8, expected_payment_hash_hex=other_ph.hex(),
            provider_name="lnd", hold_invoice=True, now_sec=now,
        )
    # Expired or below 120s minimum remaining expiry rejected
    with pytest.raises(SubcentError, match="remaining expiry"):
        validate_l402_bolt11(
            good_inv, expected_amount_sats=8, expected_payment_hash_hex=ph.hex(),
            provider_name="lnd", hold_invoice=True, now_sec=now + 481,
        )
    with pytest.raises(SubcentError, match="expired"):
        validate_l402_bolt11(
            good_inv, expected_amount_sats=8, expected_payment_hash_hex=ph.hex(),
            provider_name="lnd", hold_invoice=True, now_sec=now + 600,
        )
    # Corrupted Bech32 checksum rejected
    bad_chk = good_inv[:-1] + ("q" if good_inv[-1] != "q" else "p")
    with pytest.raises(SubcentError, match="Malformed BOLT11"):
        validate_l402_bolt11(
            bad_chk, expected_amount_sats=8, expected_payment_hash_hex=ph.hex(),
            provider_name="lnd", hold_invoice=True, now_sec=now,
        )


def test_p03_lnd_hold_bit_17_e2e_and_single_htlc_accounting_at_lookup():
    """End-to-end LND hold flow with bit 17 set: single HTLC succeeds, multi-HTLC MPP split rejected."""
    invoices: dict[str, dict] = {}
    events: list[str] = []
    next_features: dict[str, tuple[int, ...]] = {"bits": (9, 14, 17)}
    mac_hex = "cd" * 16

    class Bit17MockLnd(BaseHTTPRequestHandler):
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
                return self._send_json(
                    200,
                    {
                        "identity_pubkey": "02" + "22" * 32,
                        "version": "0.18.0-beta",
                        "block_height": 870000,
                        "synced_to_chain": True,
                        "synced_to_graph": True,
                        "chains": [{"chain": "bitcoin", "network": "mainnet"}],
                        "has_list_accepted_htlcs": True,
                        "has_hold_invoices": True,
                    },
                )
            if self.path.startswith("/v2/invoices/lookup"):
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                ph = qs["payment_hash"][0]
                rec = invoices[ph]
                events.append(f"lookup:{ph[:8]}")
                return self._send_json(
                    200,
                    {
                        "state": rec["state"],
                        "value_msat": str(rec["amount_msat"]),
                        "payment_request": rec["bolt11"],
                        "htlcs": rec["htlcs"],
                    },
                )
            self._send_json(404, {"error": "not found"})

        def do_POST(self):
            if not self._check_auth():
                return self._send_json(401, {"error": "unauthorized"})
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if self.path == "/v2/invoices/hodl":
                ph_bytes = base64.b64decode(body["hash"])
                amt_msat = int(body["value_msat"])
                now = int(time.time())
                bolt11 = encode_test_bolt11(
                    payment_hash=ph_bytes,
                    timestamp=now,
                    network="bc",
                    amount_sats=amt_msat // 1000,
                    expiry=int(body["expiry"]),
                    feature_bits=next_features["bits"],
                )
                invoices[ph_bytes.hex()] = {
                    "state": "OPEN",
                    "amount_msat": amt_msat,
                    "bolt11": bolt11,
                    "htlcs": [],
                }
                events.append(f"hodl:{ph_bytes.hex()[:8]}")
                return self._send_json(200, {"payment_request": bolt11})
            if self.path == "/v2/invoices/cancel":
                ph_hex = base64.b64decode(body["payment_hash"]).hex()
                invoices[ph_hex]["state"] = "CANCELLED"
                events.append(f"cancel:{ph_hex[:8]}")
                return self._send_json(200, {})
            if self.path == "/v2/invoices/settle":
                pre = base64.b64decode(body["preimage"])
                ph_hex = hashlib.sha256(pre).hexdigest()
                invoices[ph_hex]["state"] = "SETTLED"
                events.append(f"settle:{ph_hex[:8]}")
                return self._send_json(200, {})
            self._send_json(404, {"error": "not found"})

    lnd_srv = ThreadingHTTPServer(("127.0.0.1", 0), Bit17MockLnd)
    with serving(lnd_srv):
        backend = LndLightningBackend(
            rest_url=f"http://127.0.0.1:{lnd_srv.server_port}",
            macaroon_hex=mac_hex,
            hold_invoice=True,
        )
        with ClearingLedger(":memory:") as ledger:
            app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
            with serving(create_http_server(app, port=0)) as server:
                # 1. LND hold invoice carrying bit 17 (9, 14, 17): multi-HTLC MPP split must yield 0 coverage
                st1, h1, _ = raw_request(server, AUDIT.path, ARGS["audit_diff"], {"X-Valun-Rail": "l402"})
                assert st1 == 402 and h1["X-Valun-Payment-Rail"] == "l402-mainnet"
                mac1, inv1 = parse_l402_www_auth(h1["WWW-Authenticate"])
                assert inv1.startswith("lnbc")
                ph1 = h1["X-Valun-Payment-Hash"]

                # Simulate an MPP split: 2 accepted HTLCs of 4000 msat each summing to 8000 msat
                invoices[ph1]["state"] = "ACCEPTED"
                invoices[ph1]["htlcs"] = [
                    {
                        "chan_id": "101", "htlc_index": 0, "amt_msat": 4000,
                        "accept_height": 870000, "expiry_height": 870200, "state": "ACCEPTED",
                    },
                    {
                        "chan_id": "102", "htlc_index": 1, "amt_msat": 4000,
                        "accept_height": 870000, "expiry_height": 870200, "state": "ACCEPTED",
                    },
                ]
                lookup_mpp = backend.lookup_invoice(ph1, expected_msat=8000)
                assert lookup_mpp.state == "ACCEPTED"
                assert lookup_mpp.coverage_msat == 0

                st_mpp, h_mpp, body_mpp = raw_request(
                    server, AUDIT.path, ARGS["audit_diff"], {"Authorization": f"L402 {mac1}:hold"}
                )
                assert st_mpp == 402
                assert body_mpp["error_code"] == "E_PAYMENT_REQUIRED"
                assert f"settle:{ph1[:8]}" not in events
                assert invoices[ph1]["state"] == "ACCEPTED"
                assert "X-Valun-Proof" not in h_mpp

                # 2. Single accepted HTLC (even alongside a prior CANCELLED HTLC) settles cleanly
                invoices[ph1]["htlcs"] = [
                    {
                        "chan_id": "101", "htlc_index": 0, "amt_msat": 4000,
                        "accept_height": 870000, "expiry_height": 870200, "state": "CANCELLED",
                    },
                    {
                        "chan_id": "103", "htlc_index": 2, "amt_msat": 8000,
                        "accept_height": 870000, "expiry_height": 870200, "state": "ACCEPTED",
                    },
                ]
                lookup_single = backend.lookup_invoice(ph1, expected_msat=8000)
                assert lookup_single.state == "ACCEPTED"
                assert lookup_single.coverage_msat == 8000

                st_ok, h_ok, _ = raw_request(
                    server, AUDIT.path, ARGS["audit_diff"], {"Authorization": f"L402 {mac1}:hold"}
                )
                assert st_ok == 200
                assert f"settle:{ph1[:8]}" in events
                assert invoices[ph1]["state"] == "SETTLED"
                proof = verify_receipt_offline(
                    h_ok["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                )
                assert proof["payload"]["hold_invoice"] is True
                assert proof["payload"]["payment_rail"] == "l402-mainnet"
                assert proof["payload"]["custody_held_micro"] == 0
                assert proof["payload"]["leaked_micro"] == 0

                # 3. Fault on a bit-17 hold invoice still cancels immediately (0 sats charged)
                st2, h2, _ = raw_request(server, AUDIT.path, ARGS["audit_diff"], {"X-Valun-Rail": "l402"})
                assert st2 == 402
                mac2, _ = parse_l402_www_auth(h2["WWW-Authenticate"])
                ph2 = h2["X-Valun-Payment-Hash"]
                invoices[ph2]["state"] = "ACCEPTED"
                invoices[ph2]["htlcs"] = [
                    {
                        "chan_id": "104", "htlc_index": 0, "amt_msat": 8000,
                        "accept_height": 870000, "expiry_height": 870200, "state": "ACCEPTED",
                    },
                ]
                orig = app.routes[AUDIT.path]
                try:
                    app.routes = {**app.routes, AUDIT.path: (replace(AUDIT, execute=lambda a, **kw: {"bad": 1}), "")}
                    st_fault, h_fault, _ = raw_request(
                        server, AUDIT.path, ARGS["audit_diff"], {"Authorization": f"L402 {mac2}:hold"}
                    )
                    assert st_fault == 422 and h_fault["X-Valun-Hold-Cancelled"] == "1"
                    assert f"cancel:{ph2[:8]}" in events
                    assert invoices[ph2]["state"] == "CANCELLED"
                finally:
                    app.routes = {**app.routes, AUDIT.path: orig}

                # 4. If LND ever returns required bit 16, AMP (30/31), or keysend (54/55) on hold invoice,
                # create_invoice strictly rejects with E_L402_INVALID.
                for forbidden_bits in ((9, 14, 16), (9, 14, 17, 30), (9, 14, 17, 31), (9, 14, 17, 54), (9, 14, 17, 55)):
                    next_features["bits"] = forbidden_bits
                    with pytest.raises(SubcentError, match="forbidden feature bits") as exc:
                        backend.create_invoice(amount_sats=8, memo="bad-bits", expiry_sec=600)
                    assert exc.value.code == "E_L402_INVALID"

                stats = ledger.get_stats()
                assert stats["sats_settled_mainnet"] == 8
                assert stats["hold_invoices_cancelled_on_fault"] == 1
                assert stats["custody_held_micro"] == 0
                assert stats["leaked_micro"] == 0
