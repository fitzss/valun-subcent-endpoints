"""P0-3 LND hold-invoice fixes: BOLT9 bit 17, real v0.15+ capability probe, base64url lookup, value_msat, cancel-on-fault."""

import base64
import hashlib
import json
import secrets
import time
import urllib.parse
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from server._valun_loader import (
    LightningCapabilityError,
    LightningError,
    LndRestAdapter,
    encode_test_bolt11,
)
from server.app import SubcentServerApp, create_http_server
from server.errors import SubcentError
from server.ledger import ClearingLedger
from server.lightning_rail import (
    ALWAYS_FORBIDDEN_FEATURE_BITS,
    BASIC_MPP_FEATURE_BITS,
    HOLD_FORBIDDEN_FEATURE_BITS,
    HOLD_OPTIONAL_MPP_PROVIDERS,
    LndLightningBackend,
    ValunLndRestAdapter,
    validate_l402_bolt11,
)
from server.protocol import MCP_PROTOCOL_VERSION
from server.receipts import verify_receipt_offline
from test_wave2 import ARGS, HOOKS, rpc
from test_wave_a_l402 import AUDIT, EXTRACT, parse_l402_www_auth, raw_request, serving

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
                assert "value" not in body, "LND rejects conflicting value + value_msat"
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
                    assert invoices[ph2]["state"] == "CANCELED"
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


# ===========================================================================
# P0-3 Part 2: Realistic Mock LND v0.15+ REST Server & Adapter Fixes
# ===========================================================================


class RealisticLndState:
    """In-memory state for a realistic LND v0.15+ REST (grpc-gateway) server."""

    def __init__(
        self,
        *,
        mac_hex: str = "ef" * 16,
        version: str = "0.18.3-beta commit=v0.18.3-beta",
        synced_to_chain: bool | None = True,
        identity_pubkey: str = "02" + "33" * 32,
        block_height: int = 870_000,
        network: str = "mainnet",
        extra_getinfo: dict[str, Any] | None = None,
        invoicesrpc_mode: str = "ok_404",  # ok_404 | ok_500 | unimplemented_501 | missing_404 | denied_403 | denied_401
        feature_bits: tuple[int, ...] = (9, 14, 17),
        cancel_transient_failures: int = 0,
        cancel_drop_after_apply: bool = False,
    ) -> None:
        self.mac_hex = mac_hex
        self.version = version
        self.synced_to_chain = synced_to_chain
        self.identity_pubkey = identity_pubkey
        self.block_height = block_height
        self.network = network
        self.extra_getinfo = dict(extra_getinfo or {})
        self.invoicesrpc_mode = invoicesrpc_mode
        self.feature_bits = feature_bits
        self.cancel_transient_failures = cancel_transient_failures
        self.cancel_drop_after_apply = cancel_drop_after_apply

        self.invoices: dict[str, dict[str, Any]] = {}
        self.requests: list[dict[str, Any]] = []
        self.getinfo_calls = 0
        self.lookup_calls = 0
        self.hodl_calls = 0
        self.v1_invoice_calls = 0
        self.cancel_calls = 0
        self.settle_calls = 0
        self.sats_settled = 0
        self.lookup_override: dict[str, Any] | None = None

    def accept_single_htlc(
        self,
        ph_hex: str,
        *,
        amt_msat: int | None = None,
        expiry_height: int | None = None,
        prior_canceled: bool = False,
    ) -> None:
        rec = self.invoices[ph_hex]
        msat = rec["amount_msat"] if amt_msat is None else amt_msat
        exp_h = (self.block_height + 144) if expiry_height is None else expiry_height
        htlcs: list[dict[str, Any]] = []
        if prior_canceled:
            htlcs.append(
                {
                    "chan_id": "860000123456789",
                    "htlc_index": "0",
                    "amt_msat": str(msat),
                    "accept_height": self.block_height - 1,
                    "expiry_height": exp_h,
                    "state": "CANCELED",
                }
            )
        htlcs.append(
            {
                "chan_id": "870000987654321",
                "htlc_index": str(len(htlcs)),
                "amt_msat": str(msat),
                "accept_height": self.block_height,
                "expiry_height": exp_h,
                "state": "ACCEPTED",
            }
        )
        rec["state"] = "ACCEPTED"
        rec["htlcs"] = htlcs


def _bolt11_network_for(lnd_network: str) -> str:
    return {"mainnet": "bc", "testnet": "tb", "signet": "tbs", "regtest": "bcrt"}.get(lnd_network, "bc")


@contextmanager
def realistic_lnd_server(state: RealisticLndState):
    """Run a realistic loopback LND v0.15+ grpc-gateway REST server enforcing real LND wire rules."""

    class RealisticLndHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send_raw(self, code: int, body: bytes, content_type: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, obj: dict[str, Any]) -> None:
            self._send_raw(code, json.dumps(obj).encode("utf-8"))

        def _check_auth(self) -> bool:
            return self.headers.get("Grpc-Metadata-macaroon") == state.mac_hex

        def do_GET(self) -> None:
            if not self._check_auth():
                return self._send_json(401, {"code": 16, "message": "invalid macaroon", "details": []})

            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/v1/getinfo":
                state.getinfo_calls += 1
                state.requests.append({"method": "GET", "path": self.path})
                payload: dict[str, Any] = {
                    "version": state.version,
                    "commit_hash": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
                    "identity_pubkey": state.identity_pubkey,
                    "alias": "valun-lnd-mock",
                    "color": "#3399ff",
                    "num_pending_channels": 0,
                    "num_active_channels": 4,
                    "num_inactive_channels": 0,
                    "num_peers": 4,
                    "block_height": state.block_height,
                    "block_hash": "00" * 32,
                    "best_header_timestamp": str(int(time.time())),
                    "synced_to_graph": True,
                    "testnet": state.network != "mainnet",
                    "chains": [{"chain": "bitcoin", "network": state.network}],
                    "uris": [],
                    "features": {
                        "9": {"name": "tlv-onion", "is_required": False, "is_known": True},
                        "14": {"name": "payment-addr", "is_required": True, "is_known": True},
                        "17": {"name": "multi-path-payments", "is_required": False, "is_known": True},
                    },
                    "require_htlc_interceptor": False,
                    "store_final_htlc_resolutions": False,
                }
                if state.synced_to_chain is not None:
                    payload["synced_to_chain"] = state.synced_to_chain
                payload.update(state.extra_getinfo)
                return self._send_json(200, payload)

            if parsed.path == "/v2/invoices/lookup":
                state.lookup_calls += 1
                state.requests.append({"method": "GET", "path": self.path, "raw_query": parsed.query})
                if state.invoicesrpc_mode == "unimplemented_501":
                    return self._send_json(
                        501, {"code": 12, "message": "unknown service invoicesrpc.Invoices", "details": []}
                    )
                if state.invoicesrpc_mode == "missing_404":
                    return self._send_raw(404, b"404 page not found\n", content_type="text/plain; charset=utf-8")
                if state.invoicesrpc_mode == "denied_403":
                    return self._send_json(
                        403, {"code": 7, "message": "permission denied", "details": []}
                    )
                if state.invoicesrpc_mode == "denied_401":
                    return self._send_json(
                        401, {"code": 16, "message": "macaroon lacks invoices:read", "details": []}
                    )

                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                raw_values = qs.get("payment_hash")
                if not raw_values or len(raw_values) != 1:
                    return self._send_json(
                        400, {"code": 3, "message": "missing payment_hash query parameter", "details": []}
                    )
                raw_param = raw_values[0]
                # Real LND grpc-gateway expects base64url in query params (never raw + or /).
                if "+" in raw_param or "/" in raw_param:
                    return self._send_json(
                        400, {"code": 3, "message": "illegal base64url character in payment_hash", "details": []}
                    )
                try:
                    # Go base64.URLEncoding requires valid padding for 32 bytes (44 chars ending with '=').
                    ph_bytes = base64.urlsafe_b64decode(raw_param.encode("ascii"))
                except Exception:
                    return self._send_json(
                        400, {"code": 3, "message": "illegal base64 data", "details": []}
                    )
                if len(ph_bytes) != 32:
                    # Mirrors real LND rejecting 64-char hex (which decodes as 48 bytes!).
                    return self._send_json(
                        400,
                        {"code": 3, "message": f"invalid hash length of {len(ph_bytes)}, want 32", "details": []},
                    )

                ph_hex = ph_bytes.hex()
                rec = state.invoices.get(ph_hex)
                if rec is None:
                    if state.invoicesrpc_mode == "ok_500":
                        return self._send_json(
                            500, {"code": 2, "message": "unable to locate invoice", "details": []}
                        )
                    return self._send_json(
                        404, {"code": 5, "message": "unable to locate invoice", "details": []}
                    )

                resp_obj: dict[str, Any] = {
                    "memo": rec["memo"],
                    "r_hash": base64.b64encode(ph_bytes).decode("ascii"),
                    "value": str(rec["amount_msat"] // 1000),
                    "value_msat": str(rec["amount_msat"]),
                    "settled": rec["state"] == "SETTLED",
                    "creation_date": str(rec["created_at"]),
                    "settle_date": str(rec["settled_at"]) if rec["settled_at"] else "0",
                    "payment_request": rec["bolt11"],
                    "expiry": str(rec["expiry"]),
                    "cltv_expiry": str(rec["cltv_expiry"]),
                    "state": rec["state"],
                    "htlcs": rec["htlcs"],
                }
                if state.lookup_override is not None:
                    resp_obj.update(state.lookup_override)
                return self._send_json(200, resp_obj)

            if parsed.path.startswith("/v1/invoice/"):
                ph_hex = parsed.path.rsplit("/", 1)[-1]
                rec = state.invoices.get(ph_hex)
                if rec is None:
                    return self._send_json(404, {"code": 5, "message": "unable to locate invoice", "details": []})
                return self._send_json(
                    200,
                    {
                        "state": rec["state"],
                        "settled": rec["state"] == "SETTLED",
                        "value": str(rec["amount_msat"] // 1000),
                        "amt_paid_sat": str(rec["amount_msat"] // 1000) if rec["state"] == "SETTLED" else "0",
                    },
                )

            self._send_raw(404, b"404 page not found\n", content_type="text/plain; charset=utf-8")

        def do_POST(self) -> None:
            if not self._check_auth():
                return self._send_json(401, {"code": 16, "message": "invalid macaroon", "details": []})
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            state.requests.append({"method": "POST", "path": self.path, "body": body})

            if self.path == "/v2/invoices/hodl":
                state.hodl_calls += 1
                # Real LND strictly rejects setting both `value` and `value_msat`.
                has_val = "value" in body and int(body["value"] or 0) != 0
                has_msat = "value_msat" in body and int(body["value_msat"] or 0) != 0
                if has_val and has_msat:
                    return self._send_json(
                        500, {"code": 2, "message": "cannot set both value and value_msat", "details": []}
                    )
                if not has_msat and not has_val:
                    return self._send_json(
                        400, {"code": 3, "message": "invoice amount required", "details": []}
                    )
                ph_bytes = base64.b64decode(body["hash"], validate=True)
                amt_msat = int(body["value_msat"]) if has_msat else int(body["value"]) * 1000
                expiry = int(body.get("expiry", 600))
                cltv_expiry = int(body.get("cltv_expiry", 80))
                now = int(time.time())
                bolt11 = encode_test_bolt11(
                    payment_hash=ph_bytes,
                    timestamp=now,
                    network=_bolt11_network_for(state.network),
                    amount_sats=amt_msat // 1000,
                    description=str(body.get("memo", "")),
                    expiry=expiry,
                    feature_bits=state.feature_bits,
                )
                state.invoices[ph_bytes.hex()] = {
                    "state": "OPEN",
                    "amount_msat": amt_msat,
                    "bolt11": bolt11,
                    "memo": str(body.get("memo", "")),
                    "created_at": now,
                    "settled_at": 0,
                    "expiry": expiry,
                    "cltv_expiry": cltv_expiry,
                    "htlcs": [],
                }
                return self._send_json(200, {"payment_request": bolt11})

            if self.path == "/v1/invoices":
                state.v1_invoice_calls += 1
                has_val = "value" in body and int(body["value"] or 0) != 0
                has_msat = "value_msat" in body and int(body["value_msat"] or 0) != 0
                if has_val and has_msat:
                    return self._send_json(
                        500, {"code": 2, "message": "cannot set both value and value_msat", "details": []}
                    )
                amt_msat = int(body["value_msat"]) if has_msat else int(body["value"]) * 1000
                expiry = int(body.get("expiry", 600))
                pre = secrets.token_bytes(32)
                ph_bytes = hashlib.sha256(pre).digest()
                now = int(time.time())
                bolt11 = encode_test_bolt11(
                    payment_hash=ph_bytes,
                    timestamp=now,
                    network=_bolt11_network_for(state.network),
                    amount_sats=amt_msat // 1000,
                    description=str(body.get("memo", "")),
                    expiry=expiry,
                    feature_bits=state.feature_bits,
                )
                state.invoices[ph_bytes.hex()] = {
                    "state": "OPEN",
                    "amount_msat": amt_msat,
                    "bolt11": bolt11,
                    "memo": str(body.get("memo", "")),
                    "created_at": now,
                    "settled_at": 0,
                    "expiry": expiry,
                    "cltv_expiry": 40,
                    "htlcs": [],
                }
                return self._send_json(
                    200,
                    {
                        "r_hash": base64.b64encode(ph_bytes).decode("ascii"),
                        "payment_request": bolt11,
                    },
                )

            if self.path == "/v2/invoices/cancel":
                state.cancel_calls += 1
                ph_bytes = base64.b64decode(body["payment_hash"], validate=True)
                ph_hex = ph_bytes.hex()
                rec = state.invoices.get(ph_hex)
                if rec is None:
                    return self._send_json(
                        404, {"code": 5, "message": "unable to locate invoice", "details": []}
                    )
                if state.cancel_transient_failures > 0:
                    state.cancel_transient_failures -= 1
                    if state.cancel_drop_after_apply and rec["state"] != "SETTLED":
                        rec["state"] = "CANCELED"
                        for h in rec["htlcs"]:
                            if h["state"] == "ACCEPTED":
                                h["state"] = "CANCELED"
                    return self._send_json(
                        503, {"code": 14, "message": "transient lnd rpc unavailable", "details": []}
                    )
                if rec["state"] == "SETTLED":
                    return self._send_json(
                        500, {"code": 2, "message": "invoice already settled", "details": []}
                    )
                if rec["state"] == "CANCELED":
                    return self._send_json(
                        500, {"code": 2, "message": "invoice already canceled", "details": []}
                    )
                rec["state"] = "CANCELED"
                for h in rec["htlcs"]:
                    if h["state"] == "ACCEPTED":
                        h["state"] = "CANCELED"
                return self._send_json(200, {})

            if self.path == "/v2/invoices/settle":
                state.settle_calls += 1
                pre = base64.b64decode(body["preimage"], validate=True)
                ph_hex = hashlib.sha256(pre).hexdigest()
                rec = state.invoices.get(ph_hex)
                if rec is None:
                    return self._send_json(
                        404, {"code": 5, "message": "unable to locate invoice", "details": []}
                    )
                if rec["state"] != "ACCEPTED":
                    return self._send_json(
                        500, {"code": 2, "message": f"cannot settle invoice in state {rec['state']}", "details": []}
                    )
                rec["state"] = "SETTLED"
                rec["settled_at"] = int(time.time())
                for h in rec["htlcs"]:
                    if h["state"] == "ACCEPTED":
                        h["state"] = "SETTLED"
                state.sats_settled += rec["amount_msat"] // 1000
                return self._send_json(200, {})

            self._send_raw(404, b"404 page not found\n", content_type="text/plain; charset=utf-8")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), RealisticLndHandler)
    with serving(srv):
        yield f"http://127.0.0.1:{srv.server_port}"


# ---------------------------------------------------------------------------
# Bug (1): Real LND v0.15+ capability detection (no fictitious has_list_accepted_htlcs)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "version",
    [
        "0.15.0-beta",
        "0.15.5-beta commit=v0.15.5-beta",
        "0.16.4-beta",
        "v0.17.4-beta commit=v0.17.4-beta",
        "0.18.3-beta commit=v0.18.3-beta",
        "0.19.0-beta.rc1",
        "1.0.0",
    ],
)
@pytest.mark.parametrize("invoicesrpc_mode", ["ok_404", "ok_500"])
def test_p03_capability_probe_real_lnd_v015_plus_without_fictitious_fields(version, invoicesrpc_mode):
    lnd_state = RealisticLndState(version=version, invoicesrpc_mode=invoicesrpc_mode)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        assert isinstance(backend.adapter, ValunLndRestAdapter)
        assert isinstance(backend.adapter, LndRestAdapter)

        caps = backend.adapter.probe_capabilities()
        assert caps.version == version
        assert caps.network == "mainnet"
        assert caps.synced_to_chain is True
        assert caps.has_list_accepted_htlcs is True
        assert caps.has_hold_invoices is True
        assert lnd_state.getinfo_calls == 1
        assert lnd_state.lookup_calls == 1

        # Positive capabilities are cached: creating two hold invoices must not re-probe /v1/getinfo.
        inv1 = backend.create_invoice(amount_sats=8, memo="cap-1", expiry_sec=600)
        inv2 = backend.create_invoice(amount_sats=8, memo="cap-2", expiry_sec=600)
        assert inv1.payment_rail == "l402-mainnet"
        assert inv2.payment_rail == "l402-mainnet"
        assert lnd_state.getinfo_calls == 1
        assert lnd_state.lookup_calls == 1
        assert lnd_state.hodl_calls == 2


@pytest.mark.parametrize(
    "kwargs,desc",
    [
        ({"version": "0.14.3-beta commit=v0.14.3-beta"}, "old LND 0.14"),
        ({"version": "0.13.1-beta"}, "old LND 0.13"),
        ({"version": ""}, "missing version"),
        ({"version": "unknown-build"}, "unparseable version"),
        ({"synced_to_chain": False}, "explicitly unsynced"),
        ({"synced_to_chain": None}, "proto3 omitted synced_to_chain"),
        ({"identity_pubkey": ""}, "missing identity_pubkey"),
        ({"extra_getinfo": {"has_list_accepted_htlcs": False}}, "explicit has_list_accepted_htlcs=False"),
        ({"extra_getinfo": {"has_hold_invoices": False}}, "explicit has_hold_invoices=False"),
        ({"extra_getinfo": {"capabilities": {"list_accepted_htlcs": False}}}, "explicit capabilities false"),
        ({"extra_getinfo": {"capabilities": {"hold_invoices": False}}}, "explicit hold_invoices false"),
        ({"invoicesrpc_mode": "unimplemented_501"}, "LND built without invoicesrpc (501)"),
        ({"invoicesrpc_mode": "missing_404"}, "LND without invoicesrpc REST route (404 plain)"),
        ({"invoicesrpc_mode": "denied_403"}, "macaroon lacks invoices:read (403)"),
        ({"invoicesrpc_mode": "denied_401"}, "unauthorized on lookup (401)"),
    ],
)
def test_p03_capability_probe_fails_closed_on_incompatible_lnd(kwargs, desc):
    lnd_state = RealisticLndState(**kwargs)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        caps = backend.adapter.probe_capabilities()
        assert caps.has_list_accepted_htlcs is False, desc
        assert caps.has_hold_invoices is False, desc
        with pytest.raises(LightningCapabilityError):
            backend.adapter.require_list_accepted_htlcs()
        with pytest.raises(SubcentError, match="E_LN_UNAVAILABLE") as exc:
            backend.create_invoice(amount_sats=8, memo="should-fail", expiry_sec=600)
        assert exc.value.code == "E_LN_UNAVAILABLE"
        assert lnd_state.hodl_calls == 0


def test_p03_capability_probe_recovers_after_node_finishes_syncing():
    lnd_state = RealisticLndState(synced_to_chain=False)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        # Fails closed while unsynced and must NOT cache the failure permanently.
        with pytest.raises(SubcentError, match="E_LN_UNAVAILABLE"):
            backend.create_invoice(amount_sats=8, memo="unsynced", expiry_sec=600)
        assert lnd_state.hodl_calls == 0

        # Once LND finishes syncing, the next call re-probes and succeeds cleanly.
        lnd_state.synced_to_chain = True
        inv = backend.create_invoice(amount_sats=8, memo="synced", expiry_sec=600)
        assert inv.payment_rail == "l402-mainnet"
        assert lnd_state.hodl_calls == 1


# ---------------------------------------------------------------------------
# Bug (2): URL-safe base64 r_hash on /v2/invoices/lookup & value_msat-only on addhold
# ---------------------------------------------------------------------------


def test_p03_lookup_uses_base64url_and_addhold_avoids_conflicting_value_fields():
    lnd_state = RealisticLndState()
    # Craft a 32-byte payment hash whose standard base64 contains BOTH '+' and '/'.
    special_ph = bytes.fromhex("fbfffe" + "01" * 29)
    std_b64 = base64.b64encode(special_ph).decode("ascii")
    assert "+" in std_b64 and "/" in std_b64
    expected_b64u = base64.urlsafe_b64encode(special_ph).decode("ascii")
    assert "-" in expected_b64u and "_" in expected_b64u and expected_b64u.endswith("=")

    with realistic_lnd_server(lnd_state) as base_url:
        # Control: verify the realistic mock itself rejects 64-char hex like real LND (48-byte error).
        raw_adapter = LndRestAdapter(base_url, macaroon_hex=lnd_state.mac_hex, allow_mainnet=True)
        with pytest.raises(Exception, match="invalid hash length of 48, want 32"):
            raw_adapter._request("GET", f"/v2/invoices/lookup?payment_hash={special_ph.hex()}")

        # Now verify ValunLndRestAdapter works cleanly on real LND wire semantics.
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        snap = backend.adapter.add_hold_invoice(
            special_ph,
            amount_msat=8000,
            memo="b64u-check",
            expiry_sec=600,
        )
        assert snap.payment_request.startswith("lnbc")

        # Confirm POST /v2/invoices/hodl sent ONLY value_msat (no conflicting `value` field).
        hodl_reqs = [r for r in lnd_state.requests if r["method"] == "POST" and r["path"] == "/v2/invoices/hodl"]
        assert len(hodl_reqs) == 1
        assert hodl_reqs[0]["body"]["value_msat"] == "8000"
        assert "value" not in hodl_reqs[0]["body"]

        # Accept HTLC (with a prior real-LND 1-L CANCELED HTLC and stringified uint64 fields) and lookup.
        lnd_state.accept_single_htlc(special_ph.hex(), amt_msat=8000, prior_canceled=True)
        status = backend.lookup_invoice(special_ph.hex(), expected_msat=8000)
        assert status.state == "ACCEPTED"
        assert status.coverage_msat == 8000

        # Confirm GET /v2/invoices/lookup encoded payment_hash as URL-safe base64 (never hex or std base64).
        lookup_reqs = [
            r for r in lnd_state.requests
            if r["method"] == "GET" and r["path"].startswith("/v2/invoices/lookup")
        ]
        # [0] is the raw_adapter hex control call, [1] is the capability probe, [2] is our special_ph lookup.
        assert len(lookup_reqs) == 3
        actual_query = lookup_reqs[2]["raw_query"]
        assert special_ph.hex() not in actual_query
        assert actual_query == urllib.parse.urlencode({"payment_hash": expected_b64u})
        parsed_param = urllib.parse.parse_qs(actual_query)["payment_hash"][0]
        assert parsed_param == expected_b64u
        assert "+" not in parsed_param and "/" not in parsed_param

        # Confirm non-hold POST /v1/invoices also avoids conflicting `value` + `value_msat`.
        std_backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=False,
        )
        std_inv = std_backend.create_invoice(amount_sats=3, memo="std-check", expiry_sec=600)
        assert std_inv.payment_rail == "l402-mainnet"
        v1_reqs = [r for r in lnd_state.requests if r["method"] == "POST" and r["path"] == "/v1/invoices"]
        assert len(v1_reqs) == 1
        assert v1_reqs[0]["body"]["value_msat"] == "3000"
        assert "value" not in v1_reqs[0]["body"]


def test_p03_lookup_fail_closed_on_r_hash_mismatch_amount_mismatch_or_missing_htlcs():
    lnd_state = RealisticLndState()
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        inv = backend.create_invoice(amount_sats=8, memo="guard-check", expiry_sec=600)
        ph_hex = inv.payment_hash_hex
        lnd_state.accept_single_htlc(ph_hex, amt_msat=8000)

        # 1. Mismatched r_hash returned by LND must fail closed.
        lnd_state.lookup_override = {"r_hash": base64.b64encode(b"\x99" * 32).decode("ascii")}
        with pytest.raises(LightningError, match="r_hash mismatch"):
            backend.adapter.lookup_hold_invoice(bytes.fromhex(ph_hex), expected_msat=8000)

        # 2. Mismatched invoice value_msat must fail closed.
        lnd_state.lookup_override = {"value_msat": "4000"}
        with pytest.raises(LightningError, match="amount mismatch"):
            backend.adapter.lookup_hold_invoice(bytes.fromhex(ph_hex), expected_msat=8000)

        # 3. ACCEPTED invoice without htlcs array must fail closed.
        lnd_state.lookup_override = {"htlcs": None}
        with pytest.raises(LightningCapabilityError, match="without `htlcs`"):
            backend.adapter.lookup_hold_invoice(bytes.fromhex(ph_hex), expected_msat=8000)

        # 4. ACCEPTED HTLC missing positive expiry_height must fail closed.
        lnd_state.lookup_override = {
            "htlcs": [{"chan_id": "1", "htlc_index": "0", "amt_msat": "8000", "expiry_height": 0, "state": "ACCEPTED"}]
        }
        with pytest.raises(LightningCapabilityError, match="expiry_height"):
            backend.adapter.lookup_hold_invoice(bytes.fromhex(ph_hex), expected_msat=8000)

        # 5. Real LND 1-L "CANCELED" state normalizes cleanly to "CANCELLED".
        lnd_state.lookup_override = {"state": "CANCELED", "htlcs": []}
        st = backend.lookup_invoice(ph_hex, expected_msat=8000)
        assert st.state == "CANCELLED" and st.coverage_msat == 0


# ---------------------------------------------------------------------------
# Bug (3): Guarantee cancel-on-fault cancels held HTLC immediately (0 sats charged)
# ---------------------------------------------------------------------------


def test_p03_cancel_on_fault_guarantees_zero_sats_across_all_tool_errors():
    lnd_state = RealisticLndState()
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        with ClearingLedger(":memory:") as ledger:
            app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
            with serving(create_http_server(app, port=0)) as server:
                orig_extract = app.routes[EXTRACT.path]
                orig_audit = app.routes[AUDIT.path]

                def issue_and_accept(path, body, extra_headers=None):
                    hdrs = {"X-Valun-Rail": "l402", **(extra_headers or {})}
                    st, h, _ = raw_request(server, path, body, hdrs)
                    assert st == 402 and h["X-Valun-Hold-Invoice"] == "1"
                    mac, _ = parse_l402_www_auth(h["WWW-Authenticate"])
                    ph = h["X-Valun-Payment-Hash"]
                    lnd_state.accept_single_htlc(ph)
                    return mac, ph

                # Fault 1: SSRF blocked (403)
                ssrf_args = {"url": "https://127.0.0.1/internal"}
                mac1, ph1 = issue_and_accept(EXTRACT.path, ssrf_args)
                st1, h1, body1 = raw_request(
                    server, EXTRACT.path, ssrf_args, {"Authorization": f"L402 {mac1}:hold"}
                )
                assert (st1, body1["error_code"]) == (403, "E_SSRF_BLOCKED")
                assert h1["X-Valun-Hold-Cancelled"] == "1"
                assert lnd_state.invoices[ph1]["state"] == "CANCELED"

                # Replaying the cancelled macaroon fails closed with 409 E_L402_CANCELLED.
                st1_rep, _, body1_rep = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac1}:hold"}
                )
                assert (st1_rep, body1_rep["error_code"]) == (409, "E_L402_CANCELLED")

                # Fault 2: Invalid tool input (400 E_INVALID_INPUT)
                bad_args = {"url": 12345}
                mac2, ph2 = issue_and_accept(EXTRACT.path, bad_args)
                st2, h2, body2 = raw_request(
                    server, EXTRACT.path, bad_args, {"Authorization": f"L402 {mac2}:hold"}
                )
                assert (st2, body2["error_code"]) == (400, "E_INVALID_INPUT")
                assert h2["X-Valun-Hold-Cancelled"] == "1"
                assert lnd_state.invoices[ph2]["state"] == "CANCELED"

                try:
                    # Fault 3: Upstream fetch error (502 E_UPSTREAM_FETCH_FAILED)
                    def raise_upstream(args, **kw):
                        raise SubcentError("E_UPSTREAM_FETCH_FAILED", "Upstream reset")

                    app.routes = {**app.routes, EXTRACT.path: (replace(EXTRACT, execute=raise_upstream), "")}
                    mac3, ph3 = issue_and_accept(EXTRACT.path, ARGS["extract"])
                    st3, h3, body3 = raw_request(
                        server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac3}:hold"}
                    )
                    assert (st3, body3["error_code"]) == (502, "E_UPSTREAM_FETCH_FAILED")
                    assert h3["X-Valun-Hold-Cancelled"] == "1"
                    assert lnd_state.invoices[ph3]["state"] == "CANCELED"

                    # Fault 4: Delivery schema mismatch / rug-pull (422 E_DELIVERY_SCHEMA_MISMATCH)
                    app.routes = {
                        **app.routes,
                        AUDIT.path: (replace(AUDIT, execute=lambda a, **kw: {"corrupted": True}), ""),
                    }
                    mac4, ph4 = issue_and_accept(AUDIT.path, ARGS["audit_diff"])
                    st4, h4, body4 = raw_request(
                        server, AUDIT.path, ARGS["audit_diff"], {"Authorization": f"L402 {mac4}:hold"}
                    )
                    assert (st4, body4["error_code"]) == (422, "E_DELIVERY_SCHEMA_MISMATCH")
                    assert h4["X-Valun-Hold-Cancelled"] == "1"
                    assert lnd_state.invoices[ph4]["state"] == "CANCELED"

                    # Fault 5: Unexpected unhandled RuntimeError inside tool (500 E_INTERNAL)
                    def raise_runtime(args, **kw):
                        raise RuntimeError("unexpected tool crash")

                    app.routes = {**app.routes, EXTRACT.path: (replace(EXTRACT, execute=raise_runtime), "")}
                    mac5, ph5 = issue_and_accept(EXTRACT.path, ARGS["extract"])
                    st5, h5, body5 = raw_request(
                        server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac5}:hold"}
                    )
                    assert (st5, body5["error_code"]) == (500, "E_INTERNAL")
                    assert h5["X-Valun-Hold-Cancelled"] == "1"
                    assert lnd_state.invoices[ph5]["state"] == "CANCELED"

                    # Fault 6: Unexpected TimeoutError inside tool (408)
                    def raise_timeout(args, **kw):
                        raise TimeoutError("upstream hung")

                    app.routes = {**app.routes, EXTRACT.path: (replace(EXTRACT, execute=raise_timeout), "")}
                    mac6, ph6 = issue_and_accept(EXTRACT.path, ARGS["extract"])
                    st6, h6, _ = raw_request(
                        server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac6}:hold"}
                    )
                    assert st6 == 408
                    assert h6["X-Valun-Hold-Cancelled"] == "1"
                    assert lnd_state.invoices[ph6]["state"] == "CANCELED"

                    # Fault 7: MCP /mcp tools/call fault cancels held HTLC immediately
                    mcp_body = rpc("tools/call", name=EXTRACT.name, arguments=ssrf_args)
                    mcp_hdrs = {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION}
                    mac7, ph7 = issue_and_accept("/mcp", mcp_body, extra_headers=mcp_hdrs)
                    st7, h7, body7 = raw_request(
                        server,
                        "/mcp",
                        mcp_body,
                        {**mcp_hdrs, "Authorization": f"L402 {mac7}:hold"},
                    )
                    assert st7 == 403 and body7["error"]["data"]["error_code"] == "E_SSRF_BLOCKED"
                    assert h7["X-Valun-Hold-Cancelled"] == "1"
                    assert lnd_state.invoices[ph7]["state"] == "CANCELED"
                finally:
                    app.routes = {**app.routes, EXTRACT.path: orig_extract, AUDIT.path: orig_audit}

                # Strictly zero sats charged across all 7 tool faults!
                assert lnd_state.sats_settled == 0
                assert lnd_state.settle_calls == 0
                assert lnd_state.cancel_calls == 7
                stats = ledger.get_stats()
                assert stats["sats_settled_mainnet"] == 0
                assert stats["gross_micro_calls"] == 0
                assert stats["hold_invoices_cancelled_on_fault"] == 7
                assert stats["custody_held_micro"] == 0
                assert stats["leaked_micro"] == 0


def test_p03_cancel_retry_on_transient_error_and_idempotent_already_canceled():
    # 1. Transient 503 on first cancel attempt succeeds on retry -> held HTLC cancelled, 0 sats charged.
    lnd_state = RealisticLndState(cancel_transient_failures=1)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        inv = backend.create_invoice(amount_sats=8, memo="retry-cancel", expiry_sec=600)
        lnd_state.accept_single_htlc(inv.payment_hash_hex)
        backend.cancel_invoice(inv.payment_hash_hex)
        assert lnd_state.cancel_calls == 2
        assert lnd_state.invoices[inv.payment_hash_hex]["state"] == "CANCELED"
        assert lnd_state.sats_settled == 0

        # Calling cancel again when LND reports "invoice already canceled" is idempotent.
        backend.cancel_invoice(inv.payment_hash_hex)
        assert lnd_state.cancel_calls == 3
        assert lnd_state.invoices[inv.payment_hash_hex]["state"] == "CANCELED"

    # 2. If LND actually applied cancel before returning a 503, retry receives "already canceled" and succeeds.
    lnd_state2 = RealisticLndState(cancel_transient_failures=1, cancel_drop_after_apply=True)
    with realistic_lnd_server(lnd_state2) as base_url:
        backend2 = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state2.mac_hex,
            hold_invoice=True,
        )
        inv2 = backend2.create_invoice(amount_sats=8, memo="drop-after-apply", expiry_sec=600)
        lnd_state2.accept_single_htlc(inv2.payment_hash_hex)
        backend2.cancel_invoice(inv2.payment_hash_hex)
        assert lnd_state2.cancel_calls == 2
        assert lnd_state2.invoices[inv2.payment_hash_hex]["state"] == "CANCELED"

        # 3. Permanent "invoice already settled" fails immediately (no useless retries).
        inv3 = backend2.create_invoice(amount_sats=8, memo="already-settled", expiry_sec=600)
        lnd_state2.accept_single_htlc(inv3.payment_hash_hex)
        backend2.settle_invoice(inv3.preimage_hex, expected_payment_hash_hex=inv3.payment_hash_hex)
        before_cancels = lnd_state2.cancel_calls
        with pytest.raises(SubcentError, match="E_LN_UNAVAILABLE"):
            backend2.cancel_invoice(inv3.payment_hash_hex)
        assert lnd_state2.cancel_calls == before_cancels + 1


def test_p03_realistic_lnd_full_lifecycle_settle_and_offline_proof():
    """Full end-to-end happy path against realistic LND v0.18.3-beta REST server."""
    lnd_state = RealisticLndState(version="0.18.3-beta commit=v0.18.3-beta", feature_bits=(9, 14, 17))
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        with ClearingLedger(":memory:") as ledger:
            app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
            with serving(create_http_server(app, port=0)) as server:
                st402, h402, _ = raw_request(server, AUDIT.path, ARGS["audit_diff"], {"X-Valun-Rail": "l402"})
                assert st402 == 402
                assert h402["X-Valun-Payment-Rail"] == "l402-mainnet"
                assert h402["X-Valun-Hold-Invoice"] == "1"
                mac, bolt11 = parse_l402_www_auth(h402["WWW-Authenticate"])
                assert bolt11.startswith("lnbc")
                ph = h402["X-Valun-Payment-Hash"]

                # Before HTLC arrives: OPEN -> fails closed with 402.
                st_open, _, _ = raw_request(
                    server, AUDIT.path, ARGS["audit_diff"], {"Authorization": f"L402 {mac}:hold"}
                )
                assert st_open == 402
                assert lnd_state.sats_settled == 0

                # Payer locks single HTLC (alongside an earlier CANCELED HTLC).
                lnd_state.accept_single_htlc(ph, amt_msat=8000, prior_canceled=True)

                st_ok, h_ok, ok_body = raw_request(
                    server, AUDIT.path, ARGS["audit_diff"], {"Authorization": f"L402 {mac}:hold"}
                )
                assert st_ok == 200
                assert ok_body["schema_sha256"] == AUDIT.schema_sha256
                assert lnd_state.invoices[ph]["state"] == "SETTLED"
                assert lnd_state.sats_settled == 8
                assert lnd_state.settle_calls == 1
                assert lnd_state.cancel_calls == 0

                proof = verify_receipt_offline(
                    h_ok["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                )
                assert proof["ok"] is True
                assert proof["payload"]["hold_invoice"] is True
                assert proof["payload"]["payment_rail"] == "l402-mainnet"
                assert proof["payload"]["amount_sats"] == 8
                assert proof["payload"]["custody_held_micro"] == 0
                assert proof["payload"]["leaked_micro"] == 0

                stats = ledger.get_stats()
                assert stats["sats_settled_mainnet"] == 8
                assert stats["hold_invoices_cancelled_on_fault"] == 0
                assert stats["custody_held_micro"] == 0
                assert stats["leaked_micro"] == 0
