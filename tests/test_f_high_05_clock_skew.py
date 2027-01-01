"""F-HIGH-05 regression tests: L402 paid-preimage grace window & issued_at / upper-expiry bounds."""

import base64
import hashlib
import json
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import Mock, patch

import pytest

from server._valun_loader import encode_test_bolt11, parse_bolt11
from server.app import SubcentServerApp, create_http_server
from server.errors import SubcentError
from server.ledger import ClearingLedger
from server.lightning_rail import (
    DEFAULT_L402_EXPIRY_SEC,
    DEFAULT_L402_MAX_EXPIRY_SKEW_SEC,
    DEFAULT_L402_MAX_ISSUED_SKEW_SEC,
    DEFAULT_L402_MIN_REMAINING_SEC,
    DEFAULT_L402_PAID_GRACE_SEC,
    L402MacaroonCodec,
    LnbitsLightningBackend,
    LndLightningBackend,
    MockLightningBackend,
    PhoenixdLightningBackend,
    validate_l402_bolt11,
)
from server.protocol import MCP_PROTOCOL_VERSION
from server.receipts import L402_RECEIPT_SCHEMA, verify_receipt_offline
from test_wave2 import ARGS, HOOKS, rpc
from test_wave_a_l402 import (
    AUDIT,
    DOMAIN,
    EXTRACT,
    PHOENIXD_FEATURE_PROFILE,
    PHOENIXD_SAMPLE_MAINNET_INVOICE,
    parse_l402_www_auth,
    raw_request,
    serving,
    verify_in_node,
)


def _mint_macaroon(
    codec: L402MacaroonCodec,
    *,
    payment_hash_hex: str,
    spec=EXTRACT,
    amount_sats: int = 3,
    payment_rail: str = "l402-mock",
    hold: bool = False,
    issued_at: int,
    expires_at: int,
) -> str:
    return codec.mint(
        payment_hash_hex=payment_hash_hex,
        endpoint=spec.path,
        tool_name=spec.name,
        amount_micro=spec.price_micro_usd,
        amount_sats=amount_sats,
        schema_sha256=spec.schema_sha256,
        payment_rail=payment_rail,
        hold=hold,
        issued_at=issued_at,
        expires_at=expires_at,
    )


def _verify_macaroon(codec: L402MacaroonCodec, macaroon: str, *, spec=EXTRACT, **kwargs):
    return codec.verify(
        macaroon,
        expected_endpoint=spec.path,
        expected_tool_name=spec.name,
        expected_amount_micro=spec.price_micro_usd,
        expected_schema_sha256=spec.schema_sha256,
        **kwargs,
    )


def test_f_high_05_clock_skew_policy_constants():
    assert DEFAULT_L402_EXPIRY_SEC == 600
    assert DEFAULT_L402_MIN_REMAINING_SEC == 120
    assert DEFAULT_L402_PAID_GRACE_SEC == 3600
    assert DEFAULT_L402_MAX_ISSUED_SKEW_SEC == 30
    assert DEFAULT_L402_MAX_EXPIRY_SKEW_SEC == 60

    with ClearingLedger(":memory:") as ledger:
        assert ledger.l402_paid_grace_sec == 3600
    with ClearingLedger(":memory:", l402_paid_grace_sec=0) as zero_ledger:
        assert zero_ledger.l402_paid_grace_sec == 0
    with pytest.raises(SubcentError, match="E_INVALID_INPUT"):
        ClearingLedger(":memory:", l402_paid_grace_sec=-1)
    with pytest.raises(SubcentError, match="E_INVALID_INPUT"):
        ClearingLedger(":memory:", l402_paid_grace_sec=True)  # type: ignore[arg-type]


def test_macaroon_verify_enforces_issued_at_and_upper_expiry_bounds():
    t0 = 1_800_000_000
    with ClearingLedger(":memory:") as ledger:
        codec = L402MacaroonCodec(ledger.server_kp.secret_bytes)
        ph = "aa" * 32

        # 1. Exact issued_at <= now + 30 boundary: +30 passes, +31 and +1yr fail.
        mac_plus_30 = _mint_macaroon(
            codec, payment_hash_hex=ph, issued_at=t0 + 30, expires_at=t0 + 630
        )
        assert _verify_macaroon(codec, mac_plus_30, now_sec=t0)["issued_at"] == t0 + 30

        for bad_issued in (t0 + 31, t0 + 3600, t0 + 31_536_000):
            mac_future = _mint_macaroon(
                codec,
                payment_hash_hex=ph,
                issued_at=bad_issued,
                expires_at=bad_issued + 600,
            )
            for extra in ({}, {"allow_expired": True}, {"post_expiry_grace_sec": 3600}):
                with pytest.raises(SubcentError) as exc:
                    _verify_macaroon(codec, mac_future, now_sec=t0, **extra)
                assert exc.value.code == "E_L402_INVALID"

        # 2. issued_at < expires_at strictly enforced (even with allow_expired or grace).
        for bad_issued, bad_expires in ((t0, t0), (t0 + 10, t0), (t0 - 5, t0 - 10), (-1, t0 + 300)):
            mac_order = _mint_macaroon(
                codec, payment_hash_hex=ph, issued_at=bad_issued, expires_at=bad_expires
            )
            for extra in ({}, {"allow_expired": True}, {"post_expiry_grace_sec": 3600}):
                with pytest.raises(SubcentError) as exc:
                    _verify_macaroon(codec, mac_order, now_sec=t0, **extra)
                assert exc.value.code == "E_L402_INVALID"

        # 3. remaining_sec <= max_expiry + 60 (default 660): 660 passes, 661 and +2h10m fail.
        mac_660 = _mint_macaroon(codec, payment_hash_hex=ph, issued_at=t0, expires_at=t0 + 660)
        assert _verify_macaroon(codec, mac_660, now_sec=t0)["expires_at"] == t0 + 660

        # Small backward clock skew (-1s) pushes remaining_sec to 661 -> rejected.
        with pytest.raises(SubcentError) as exc_skew_over:
            _verify_macaroon(codec, mac_660, now_sec=t0 - 1)
        assert exc_skew_over.value.code == "E_L402_INVALID"

        # Normal 600s macaroon tolerates up to -30s backward skew (remaining_sec=630 <= 660).
        mac_600 = _mint_macaroon(codec, payment_hash_hex=ph, issued_at=t0, expires_at=t0 + 600)
        assert _verify_macaroon(codec, mac_600, now_sec=t0 - 30)["expires_at"] == t0 + 600

        mac_661 = _mint_macaroon(codec, payment_hash_hex=ph, issued_at=t0, expires_at=t0 + 661)
        with pytest.raises(SubcentError) as exc_661:
            _verify_macaroon(codec, mac_661, now_sec=t0)
        assert exc_661.value.code == "E_L402_INVALID"

        # Oversized +2h10m macaroon cannot bypass upper bound by waiting 2h.
        mac_2h = _mint_macaroon(codec, payment_hash_hex=ph, issued_at=t0, expires_at=t0 + 7800)
        for check_now in (t0, t0 + 7200, t0 + 7799):
            with pytest.raises(SubcentError) as exc_2h:
                _verify_macaroon(codec, mac_2h, now_sec=check_now)
            assert exc_2h.value.code == "E_L402_INVALID"

        # Custom max_expiry_sec scales upper bound (300 + 60 = 360).
        mac_360 = _mint_macaroon(codec, payment_hash_hex=ph, issued_at=t0, expires_at=t0 + 360)
        assert _verify_macaroon(codec, mac_360, now_sec=t0, max_expiry_sec=300)["expires_at"] == t0 + 360
        mac_361 = _mint_macaroon(codec, payment_hash_hex=ph, issued_at=t0, expires_at=t0 + 361)
        with pytest.raises(SubcentError) as exc_361:
            _verify_macaroon(codec, mac_361, now_sec=t0, max_expiry_sec=300)
        assert exc_361.value.code == "E_L402_INVALID"

        # 4. Post-expiry grace window in verify: exact boundaries for standard vs hold.
        assert _verify_macaroon(codec, mac_600, now_sec=t0 + 599)["expires_at"] == t0 + 600
        with pytest.raises(SubcentError, match="expired"):
            _verify_macaroon(codec, mac_600, now_sec=t0 + 600)

        for ok_now in (t0 + 600, t0 + 601, t0 + 600 + 3600):
            res = _verify_macaroon(codec, mac_600, now_sec=ok_now, post_expiry_grace_sec=3600)
            assert res["payment_hash"] == ph
        with pytest.raises(SubcentError, match="expired") as exc_past_grace:
            _verify_macaroon(codec, mac_600, now_sec=t0 + 600 + 3601, post_expiry_grace_sec=3600)
        assert exc_past_grace.value.code == "E_L402_INVALID"

        # Hold macaroon NEVER receives post-expiry grace even when post_expiry_grace_sec > 0.
        mac_hold = _mint_macaroon(
            codec, payment_hash_hex=ph, hold=True, issued_at=t0, expires_at=t0 + 600
        )
        with pytest.raises(SubcentError, match="expired"):
            _verify_macaroon(codec, mac_hold, now_sec=t0 + 600, post_expiry_grace_sec=3600)

        # Schema drift still raises E_SCHEMA_DRIFT inside the grace window.
        with pytest.raises(SubcentError) as exc_drift:
            codec.verify(
                mac_600,
                expected_endpoint=EXTRACT.path,
                expected_tool_name=EXTRACT.name,
                expected_amount_micro=EXTRACT.price_micro_usd,
                expected_schema_sha256="ff" * 32,
                now_sec=t0 + 605,
                post_expiry_grace_sec=3600,
            )
        assert exc_drift.value.code == "E_SCHEMA_DRIFT"


def test_validate_l402_bolt11_clock_skew_and_upper_expiry_bounds():
    t0 = 1_800_000_000
    ph = hashlib.sha256(b"f-high-05-bolt11").digest()

    # 1. Exact issued_at <= now + 30 boundary.
    inv_plus_30 = encode_test_bolt11(
        payment_hash=ph, timestamp=t0 + 30, network="bcrt", amount_sats=3, expiry=600
    )
    parsed, rail = validate_l402_bolt11(
        inv_plus_30, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
        provider_name="mock", now_sec=t0,
    )
    assert parsed.expires_at - t0 == 630 and rail == "l402-mock"

    for bad_ts in (t0 + 31, t0 + 7200):
        inv_ahead = encode_test_bolt11(
            payment_hash=ph, timestamp=bad_ts, network="bcrt", amount_sats=3, expiry=600
        )
        with pytest.raises(SubcentError) as exc:
            validate_l402_bolt11(
                inv_ahead, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                provider_name="mock", now_sec=t0,
            )
        assert exc.value.code == "E_L402_INVALID"

    # 2. issued_at < expires_at (expiry == 0 rejected even with grace).
    inv_zero_exp = encode_test_bolt11(
        payment_hash=ph, timestamp=t0, network="bcrt", amount_sats=3, expiry=0
    )
    for extra in ({}, {"min_remaining_sec": 0, "post_expiry_grace_sec": 3600}):
        with pytest.raises(SubcentError) as exc:
            validate_l402_bolt11(
                inv_zero_exp, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
                provider_name="mock", now_sec=t0, **extra,
            )
        assert exc.value.code == "E_L402_INVALID"

    # 3. remaining_sec <= max_expiry + 60 (default 660): 660 passes, 661 fails.
    inv_660 = encode_test_bolt11(
        payment_hash=ph, timestamp=t0, network="bcrt", amount_sats=3, expiry=660
    )
    assert validate_l402_bolt11(
        inv_660, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
        provider_name="mock", now_sec=t0,
    )[0].expires_at == t0 + 660

    inv_661 = encode_test_bolt11(
        payment_hash=ph, timestamp=t0, network="bcrt", amount_sats=3, expiry=661
    )
    with pytest.raises(SubcentError) as exc_661:
        validate_l402_bolt11(
            inv_661, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
            provider_name="mock", now_sec=t0,
        )
    assert exc_661.value.code == "E_L402_INVALID"

    # Combined timestamp skew (+30s) + expiry (630s -> remaining 660s passes; 631s -> 661s fails).
    inv_combo_ok = encode_test_bolt11(
        payment_hash=ph, timestamp=t0 + 30, network="bcrt", amount_sats=3, expiry=630
    )
    assert validate_l402_bolt11(
        inv_combo_ok, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
        provider_name="mock", now_sec=t0,
    )[0].expires_at == t0 + 660

    inv_combo_bad = encode_test_bolt11(
        payment_hash=ph, timestamp=t0 + 30, network="bcrt", amount_sats=3, expiry=631
    )
    with pytest.raises(SubcentError) as exc_combo:
        validate_l402_bolt11(
            inv_combo_bad, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
            provider_name="mock", now_sec=t0,
        )
    assert exc_combo.value.code == "E_L402_INVALID"

    # Real 24h phoenixd invoice is rejected by default 600+60s upper bound unless max_expiry_sec is raised.
    sample = parse_bolt11(PHOENIXD_SAMPLE_MAINNET_INVOICE, allow_zero_amount=False)
    with pytest.raises(SubcentError) as exc_24h:
        validate_l402_bolt11(
            PHOENIXD_SAMPLE_MAINNET_INVOICE,
            expected_amount_sats=40_000,
            expected_payment_hash_hex=sample.payment_hash.hex(),
            provider_name="phoenixd",
            now_sec=sample.timestamp + 10,
        )
    assert exc_24h.value.code == "E_L402_INVALID"

    # 4. Negative LN clock skew within [120, 660] passes; below 120 fails.
    inv_neg_ok = encode_test_bolt11(
        payment_hash=ph, timestamp=t0 - 100, network="bcrt", amount_sats=3, expiry=600
    )
    assert validate_l402_bolt11(
        inv_neg_ok, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
        provider_name="mock", now_sec=t0,
    )[0].expires_at == t0 + 500

    inv_neg_short = encode_test_bolt11(
        payment_hash=ph, timestamp=t0 - 481, network="bcrt", amount_sats=3, expiry=600
    )
    with pytest.raises(SubcentError, match="remaining expiry"):
        validate_l402_bolt11(
            inv_neg_short, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
            provider_name="mock", now_sec=t0,
        )

    # 5. Post-expiry grace window in validate_l402_bolt11: standard honors [0..3600], hold refuses.
    inv_std = encode_test_bolt11(
        payment_hash=ph, timestamp=t0, network="bcrt", amount_sats=3, expiry=600
    )
    for ok_now in (t0 + 599, t0 + 600, t0 + 601, t0 + 600 + 3600):
        validate_l402_bolt11(
            inv_std, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
            provider_name="mock", hold_invoice=False, now_sec=ok_now,
            min_remaining_sec=0, post_expiry_grace_sec=3600,
        )
    with pytest.raises(SubcentError, match="expired"):
        validate_l402_bolt11(
            inv_std, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
            provider_name="mock", hold_invoice=False, now_sec=t0 + 600 + 3601,
            min_remaining_sec=0, post_expiry_grace_sec=3600,
        )
    # Hold invoice NEVER gets post-expiry grace even when post_expiry_grace_sec=3600 is passed.
    inv_hold = encode_test_bolt11(
        payment_hash=ph, timestamp=t0, network="bc", amount_sats=3, expiry=600, feature_bits=(9, 14, 17)
    )
    with pytest.raises(SubcentError, match="expired"):
        validate_l402_bolt11(
            inv_hold, expected_amount_sats=3, expected_payment_hash_hex=ph.hex(),
            provider_name="lnd", hold_invoice=True, now_sec=t0 + 600,
            min_remaining_sec=0, post_expiry_grace_sec=3600,
        )


def test_backends_reject_skewed_or_oversized_expiry_invoices_on_create():
    """All remote Lightning backends fail closed on skewed (+31s/+2h) or oversized-expiry invoices."""
    mac_hex = "ab" * 16
    pw = "pw"
    api_key = "k1"
    cfg = {"ts_offset": 0, "expiry": 600, "base_now": 1_800_000_000}

    class SkewedProviderServer(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send_json(self, code, obj):
            wire = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)

        def do_GET(self):
            if self.path == "/v1/getinfo":
                return self._send_json(
                    200,
                    {
                        "identity_pubkey": "02" + "11" * 32,
                        "version": "0.18.3-beta",
                        "block_height": 870_000,
                        "synced_to_chain": True,
                        "synced_to_graph": True,
                        "chains": [{"chain": "bitcoin", "network": "mainnet"}],
                    },
                )
            if self.path.startswith("/v2/invoices/lookup"):
                return self._send_json(404, {"code": 5, "message": "unable to locate invoice"})
            self._send_json(404, {"error": "not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            ts = cfg["base_now"] + cfg["ts_offset"]
            exp = cfg["expiry"]
            if self.path == "/v2/invoices/hodl":
                body = json.loads(raw)
                ph_bytes = base64.b64decode(body["hash"])
                sats = int(body["value_msat"]) // 1000
                bolt11 = encode_test_bolt11(
                    payment_hash=ph_bytes, timestamp=ts, network="bc",
                    amount_sats=sats, expiry=exp, feature_bits=(9, 14, 17),
                )
                return self._send_json(200, {"payment_request": bolt11})
            if self.path == "/v1/invoices":
                body = json.loads(raw)
                sats = int(body["value_msat"]) // 1000
                ph_bytes = hashlib.sha256(f"lnd-std:{ts}:{exp}".encode()).digest()
                bolt11 = encode_test_bolt11(
                    payment_hash=ph_bytes, timestamp=ts, network="bc", amount_sats=sats, expiry=exp
                )
                return self._send_json(200, {"payment_request": bolt11})
            if self.path == "/createinvoice":
                form = urllib.parse.parse_qs(raw)
                sats = int(form["amountSat"][0])
                ph_bytes = hashlib.sha256(f"phoenixd:{ts}:{exp}".encode()).digest()
                bolt11 = encode_test_bolt11(
                    payment_hash=ph_bytes, timestamp=ts, network="bc", amount_sats=sats,
                    expiry=exp, feature_bits=PHOENIXD_FEATURE_PROFILE,
                )
                return self._send_json(200, {"serialized": bolt11, "paymentHash": ph_bytes.hex()})
            if self.path == "/api/v1/payments":
                body = json.loads(raw)
                sats = int(body["amount"])
                ph_bytes = hashlib.sha256(f"lnbits:{ts}:{exp}".encode()).digest()
                bolt11 = encode_test_bolt11(
                    payment_hash=ph_bytes, timestamp=ts, network="bc", amount_sats=sats, expiry=exp
                )
                return self._send_json(200, {"payment_request": bolt11, "payment_hash": ph_bytes.hex()})
            self._send_json(404, {"error": "unknown"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), SkewedProviderServer)
    with serving(srv):
        base = f"http://127.0.0.1:{srv.server_port}"
        backends = [
            LndLightningBackend(rest_url=base, macaroon_hex=mac_hex, hold_invoice=False),
            LndLightningBackend(rest_url=base, macaroon_hex=mac_hex, hold_invoice=True),
            PhoenixdLightningBackend(base_url=base, auth_token=pw),
            LnbitsLightningBackend(base_url=base, api_key=api_key),
        ]
        # Benign +25s clock skew with 600s expiry (remaining_sec=625 <= 660) succeeds on all backends.
        cfg["ts_offset"] = 25
        cfg["expiry"] = 600
        for backend in backends:
            created = backend.create_invoice(amount_sats=3, memo="ok-skew", now_sec=cfg["base_now"])
            assert created.expires_at == cfg["base_now"] + 625

        # Adversarial clock skews and oversized expiries fail closed on every backend.
        for bad_offset, bad_expiry in ((7200, 600), (31, 600), (0, 7200), (0, 661), (30, 631)):
            cfg["ts_offset"] = bad_offset
            cfg["expiry"] = bad_expiry
            for backend in backends:
                with pytest.raises(SubcentError) as exc:
                    backend.create_invoice(amount_sats=3, memo="bad-skew", now_sec=cfg["base_now"])
                assert exc.value.code == "E_L402_INVALID"


def test_standard_l402_paid_preimage_honored_within_grace_window_ledger():
    """Ledger-level checks for standard non-hold L402 grace window, replay, and clock-skew guards."""
    t0 = 1_800_000_000
    backend = MockLightningBackend(hold_invoice=False)

    with ClearingLedger(":memory:") as ledger:
        codec = L402MacaroonCodec(ledger.server_kp.secret_bytes)

        def register_paid(tag: str, *, expiry_sec: int = 600):
            inv = backend.create_invoice(amount_sats=3, memo=tag, expiry_sec=expiry_sec, now_sec=t0)
            ledger.register_l402_invoice(
                inv, endpoint=EXTRACT.path, tool_name=EXTRACT.name, transport="http",
                amount_micro=EXTRACT.price_micro_usd, schema_sha256=EXTRACT.schema_sha256, now_sec=t0,
            )
            pre = backend.simulate_pay(inv.payment_hash_hex)
            mac = _mint_macaroon(
                codec, payment_hash_hex=inv.payment_hash_hex, issued_at=t0, expires_at=inv.expires_at
            )
            payload = _verify_macaroon(codec, mac, now_sec=t0)
            return inv, pre, payload

        def run_extract(args):
            return EXTRACT.execute(args, resolver=HOOKS["resolver"], connect_fn=HOOKS["connect_fn"])

        # 1. Exact expires_at (t0 + 600), 1s past (t0 + 601), and exact grace boundary (t0 + 4200) succeed!
        for label, redeem_now in (
            ("at-expiry", t0 + 600),
            ("1s-after", t0 + 601),
            ("exact-grace-end", t0 + 600 + DEFAULT_L402_PAID_GRACE_SEC),
        ):
            inv, pre, mac_payload = register_paid(label)
            res = ledger.execute_l402_call(
                macaroon_payload=mac_payload,
                preimage_hex=pre,
                backend=backend,
                execute=run_extract,
                endpoint=EXTRACT.path,
                tool_name=EXTRACT.name,
                transport="http",
                args=ARGS["extract"],
                schema=EXTRACT.output_schema,
                now_sec=redeem_now,
            )
            assert res["ok"] is True
            assert res["custody_held_micro"] == 0 and res["leaked_micro"] == 0
            verified = verify_receipt_offline(
                res["verify_url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
            )
            assert verified["ok"] is True and verified["schema"] == L402_RECEIPT_SCHEMA
            assert verified["payload"]["payment_hash"] == inv.payment_hash_hex

            # Immediate replay of the grace-redeemed invoice fails with 409 E_L402_REPLAY.
            with pytest.raises(SubcentError) as exc_rep:
                ledger.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex=pre,
                    backend=backend,
                    execute=Mock(side_effect=AssertionError("must not re-execute")),
                    endpoint=EXTRACT.path,
                    tool_name=EXTRACT.name,
                    transport="http",
                    args=ARGS["extract"],
                    schema=EXTRACT.output_schema,
                    now_sec=redeem_now,
                )
            assert exc_rep.value.code == "E_L402_REPLAY"

        # 2. 1s past grace window (t0 + 4201) strictly rejected; tool never executes.
        inv_late, pre_late, payload_late = register_paid("past-grace")
        with pytest.raises(SubcentError, match="expired") as exc_late:
            ledger.execute_l402_call(
                macaroon_payload=payload_late,
                preimage_hex=pre_late,
                backend=backend,
                execute=Mock(side_effect=AssertionError("must not execute past grace")),
                endpoint=EXTRACT.path,
                tool_name=EXTRACT.name,
                transport="http",
                args=ARGS["extract"],
                schema=EXTRACT.output_schema,
                now_sec=t0 + 600 + DEFAULT_L402_PAID_GRACE_SEC + 1,
            )
        assert exc_late.value.code == "E_L402_INVALID"

        # 3. Invalid preimage inside grace window rejected without consuming PENDING invoice.
        inv_bad, pre_good, payload_bad = register_paid("bad-then-good")
        with pytest.raises(SubcentError) as exc_bad:
            ledger.execute_l402_call(
                macaroon_payload=payload_bad,
                preimage_hex="00" * 32,
                backend=backend,
                execute=Mock(side_effect=AssertionError("must not execute with bad preimage")),
                endpoint=EXTRACT.path,
                tool_name=EXTRACT.name,
                transport="http",
                args=ARGS["extract"],
                schema=EXTRACT.output_schema,
                now_sec=t0 + 605,
            )
        assert exc_bad.value.code == "E_L402_INVALID"
        # Same invoice still honors the real paid preimage inside grace!
        res_good = ledger.execute_l402_call(
            macaroon_payload=payload_bad,
            preimage_hex=pre_good,
            backend=backend,
            execute=run_extract,
            endpoint=EXTRACT.path,
            tool_name=EXTRACT.name,
            transport="http",
            args=ARGS["extract"],
            schema=EXTRACT.output_schema,
            now_sec=t0 + 606,
        )
        assert res_good["ok"] is True

        # 4. Unregistered payment_hash with valid preimage inside grace window is rejected.
        unreg_pre = hashlib.sha256(b"never-registered").digest()
        unreg_ph = hashlib.sha256(unreg_pre).digest().hex()
        with pytest.raises(SubcentError, match="Unknown L402 payment_hash") as exc_unreg:
            ledger.execute_l402_call(
                macaroon_payload={
                    "payment_hash": unreg_ph, "endpoint": EXTRACT.path, "tool_name": EXTRACT.name,
                    "amount_micro": EXTRACT.price_micro_usd, "amount_sats": 3,
                    "schema_sha256": EXTRACT.schema_sha256, "payment_rail": "l402-mock",
                    "hold": False, "issued_at": t0, "expires_at": t0 + 600,
                },
                preimage_hex=unreg_pre.hex(),
                backend=backend,
                execute=Mock(side_effect=AssertionError("must not execute unregistered invoice")),
                endpoint=EXTRACT.path,
                tool_name=EXTRACT.name,
                transport="http",
                args=ARGS["extract"],
                schema=EXTRACT.output_schema,
                now_sec=t0 + 605,
            )
        assert exc_unreg.value.code == "E_L402_INVALID"

        # 5. Direct execute_l402_call rejects macaroon_payload with bad issued_at / upper-expiry bounds.
        inv_chk, pre_chk, payload_chk = register_paid("direct-bounds")
        for bad_overrides in (
            {"issued_at": t0 + 31, "expires_at": t0 + 631},
            {"issued_at": t0 + 600, "expires_at": t0 + 600},
            {"issued_at": t0, "expires_at": t0 + 661},
        ):
            with pytest.raises(SubcentError) as exc_dir:
                ledger.execute_l402_call(
                    macaroon_payload={**payload_chk, **bad_overrides},
                    preimage_hex=pre_chk,
                    backend=backend,
                    execute=Mock(side_effect=AssertionError("must not execute invalid payload bounds")),
                    endpoint=EXTRACT.path,
                    tool_name=EXTRACT.name,
                    transport="http",
                    args=ARGS["extract"],
                    schema=EXTRACT.output_schema,
                    now_sec=t0,
                )
            assert exc_dir.value.code == "E_L402_INVALID"

        # 6. Earlier DB row expires_at enforces the stricter grace deadline.
        inv_strict, pre_strict, payload_strict = register_paid("strict-row-exp")
        ledger._db.execute(
            "UPDATE l402_payments SET expires_at=? WHERE payment_hash=?",
            (t0 + 500, inv_strict.payment_hash_hex),
        )
        with pytest.raises(SubcentError, match="expired"):
            ledger.execute_l402_call(
                macaroon_payload=payload_strict,
                preimage_hex=pre_strict,
                backend=backend,
                execute=Mock(side_effect=AssertionError("must respect stricter DB expires_at")),
                endpoint=EXTRACT.path,
                tool_name=EXTRACT.name,
                transport="http",
                args=ARGS["extract"],
                schema=EXTRACT.output_schema,
                now_sec=t0 + 500 + DEFAULT_L402_PAID_GRACE_SEC + 1,
            )


def test_standard_l402_paid_preimage_honored_within_grace_http_and_mcp():
    """End-to-end HTTP & MCP: boundary skew redemption succeeds once, survives pruning, and verifies in Node."""
    backend = MockLightningBackend(hold_invoice=False)
    exec_counts = {"extract": 0, "verify_domain": 0, "audit_diff": 0}
    exec_lock = threading.Lock()

    def wrap_tool(spec):
        def counted(args, **hooks):
            with exec_lock:
                exec_counts[spec.name] += 1
            return spec.execute(args, **hooks)
        return replace(spec, execute=counted)

    with ClearingLedger(":memory:", l402_prune_interval_sec=1) as ledger:
        app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
        for spec in (EXTRACT, DOMAIN, AUDIT):
            wrapped = wrap_tool(spec)
            app.routes = {**app.routes, spec.path: (wrapped, "")}
            app.tools = {**app.tools, spec.name: wrapped}

        with serving(create_http_server(app, port=0)) as server:
            # 1. HTTP /v1/extract: paid preimage at exact expires_at + concurrent 8-thread burst!
            st402, h402, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
            assert st402 == 402
            mac1, bolt1 = parse_l402_www_auth(h402["WWW-Authenticate"])
            ph1 = h402["X-Valun-Payment-Hash"]
            exp1 = parse_bolt11(bolt1).expires_at
            pre1 = backend.simulate_pay(ph1)

            # Trigger pruning at exp1 + 120s (inside grace window) via another caller's 402 challenge.
            mid_grace_ns = (exp1 + 120) * 1_000_000_000
            with (
                patch("server.app.time.time_ns", return_value=mid_grace_ns),
                patch("server.lightning_rail.time.time_ns", return_value=mid_grace_ns),
                patch("server.ledger.time.time_ns", return_value=mid_grace_ns),
            ):
                st_other, _, _ = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"}
                )
                assert st_other == 402

                # Now 8 concurrent retries arrive with the valid paid preimage at exp1 + 120s!
                barrier = threading.Barrier(8, timeout=15)

                def hit(_):
                    barrier.wait()
                    return raw_request(
                        server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac1}:{pre1}"}
                    )

                with ThreadPoolExecutor(max_workers=8) as pool:
                    results = list(pool.map(hit, range(8)))

            ok_res = [(s, h, b) for s, h, b in results if s == 200]
            rep_res = [(s, h, b) for s, h, b in results if s == 409]
            assert len(ok_res) == 1 and len(rep_res) == 7
            assert all(b["error_code"] == "E_L402_REPLAY" for _, _, b in rep_res)
            assert exec_counts["extract"] == 1
            assert len(ledger._l402_locks) == 0

            # Receipt verifies offline in both Python and Node!
            verify_url = ok_res[0][1]["X-Valun-Verify-Url"]
            py_v = verify_receipt_offline(verify_url, expected_server_pubkey_hex=ledger.server_pubkey_hex)
            node_v = verify_in_node(verify_url, ledger.server_pubkey_hex)
            assert py_v["ok"] is True and node_v["ok"] is True
            assert py_v["bundle"] == node_v["bundle"]

            # 2. MCP /mcp tools/call (audit_diff): paid preimage at exact end of grace window (exp + 3600s)!
            mcp_body = rpc("tools/call", name=AUDIT.name, arguments=ARGS["audit_diff"])
            mcp_hdr = {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION, "X-Valun-Rail": "l402"}
            st_m402, h_m402, _ = raw_request(server, "/mcp", mcp_body, mcp_hdr)
            assert st_m402 == 402
            mac2, bolt2 = parse_l402_www_auth(h_m402["WWW-Authenticate"])
            ph2 = h_m402["X-Valun-Payment-Hash"]
            exp2 = parse_bolt11(bolt2).expires_at
            pre2 = backend.simulate_pay(ph2)

            end_grace_ns = (exp2 + DEFAULT_L402_PAID_GRACE_SEC) * 1_000_000_000
            with (
                patch("server.lightning_rail.time.time_ns", return_value=end_grace_ns),
                patch("server.ledger.time.time_ns", return_value=end_grace_ns),
            ):
                # Bogus preimage at end of grace window is rejected with 401 without consuming invoice.
                st_bogus, _, body_bogus = raw_request(
                    server,
                    "/mcp",
                    mcp_body,
                    {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION, "Authorization": f"L402 {mac2}:{'00' * 32}"},
                )
                assert st_bogus == 401 and body_bogus["error"]["data"]["error_code"] == "E_L402_INVALID"

                # Real paid preimage at exp2 + 3600s succeeds over MCP!
                st_mok, h_mok, body_mok = raw_request(
                    server,
                    "/mcp",
                    mcp_body,
                    {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION, "Authorization": f"L402 {mac2}:{pre2}"},
                )
                assert st_mok == 200
                assert body_mok["result"]["isError"] is False
                assert verify_receipt_offline(
                    h_mok["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                )["ok"] is True

                # Immediate MCP replay returns 409 E_L402_REPLAY.
                st_mrep, _, body_mrep = raw_request(
                    server,
                    "/mcp",
                    mcp_body,
                    {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION, "Authorization": f"L402 {mac2}:{pre2}"},
                )
                assert st_mrep == 409 and body_mrep["error"]["data"]["error_code"] == "E_L402_REPLAY"

            assert exec_counts["audit_diff"] == 1

            # 3. HTTP /v1/verify-domain: paid preimage at exp + 3601s (past grace) strictly rejected, then pruned.
            st_d402, h_d402, _ = raw_request(
                server, DOMAIN.path, ARGS["verify_domain"], {"X-Valun-Rail": "l402"}
            )
            assert st_d402 == 402
            mac3, bolt3 = parse_l402_www_auth(h_d402["WWW-Authenticate"])
            ph3 = h_d402["X-Valun-Payment-Hash"]
            exp3 = parse_bolt11(bolt3).expires_at
            pre3 = backend.simulate_pay(ph3)

            past_grace_sec = exp3 + DEFAULT_L402_PAID_GRACE_SEC + 1
            past_grace_ns = past_grace_sec * 1_000_000_000
            with (
                patch("server.lightning_rail.time.time_ns", return_value=past_grace_ns),
                patch("server.ledger.time.time_ns", return_value=past_grace_ns),
            ):
                st_late, h_late, body_late = raw_request(
                    server, DOMAIN.path, ARGS["verify_domain"], {"Authorization": f"L402 {mac3}:{pre3}"}
                )
                assert st_late == 401 and body_late["error_code"] == "E_L402_INVALID"
                assert "X-Valun-Proof" not in h_late
            assert exec_counts["verify_domain"] == 0
            assert ledger.prune_expired_l402_pending(now_sec=past_grace_sec) >= 1
            row3 = ledger._db.execute(
                "SELECT status FROM l402_payments WHERE payment_hash=?", (ph3,)
            ).fetchone()
            assert row3 is None

            stats = ledger.get_stats()
            assert stats["gross_micro_calls"] == 2
            assert stats["replays_blocked"] == 8
            assert stats["custody_held_micro"] == 0 and stats["leaked_micro"] == 0


def test_hold_invoice_never_gets_standard_post_expiry_grace():
    """Hold invoices never inherit standard non-hold grace: expired HTTP rejects 401, ledger cancels cleanly."""
    backend = MockLightningBackend(hold_invoice=True)
    exec_mock = Mock(side_effect=AssertionError("hold invoice past expiry must never execute tool"))

    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
        app.routes = {**app.routes, EXTRACT.path: (replace(EXTRACT, execute=exec_mock), "")}
        with serving(create_http_server(app, port=0)) as server:
            st, h, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
            assert st == 402 and h["X-Valun-Hold-Invoice"] == "1"
            mac, bolt = parse_l402_www_auth(h["WWW-Authenticate"])
            ph = h["X-Valun-Payment-Hash"]
            exp = parse_bolt11(bolt).expires_at
            backend.accept_hold_htlc(ph)
            hold_preimage = ledger._db.execute(
                "SELECT hold_preimage_hex FROM l402_payments WHERE payment_hash=?", (ph,)
            ).fetchone()["hold_preimage_hex"]

            # Even at exact expires_at (and even if caller supplies hold_preimage), HTTP refuses 401!
            exp_ns = exp * 1_000_000_000
            with (
                patch("server.lightning_rail.time.time_ns", return_value=exp_ns),
                patch("server.ledger.time.time_ns", return_value=exp_ns),
            ):
                for cred in ("hold", hold_preimage):
                    st_exp, h_exp, body_exp = raw_request(
                        server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac}:{cred}"}
                    )
                    assert st_exp == 401 and body_exp["error_code"] == "E_L402_INVALID"
                    assert "X-Valun-Proof" not in h_exp

            # Direct execute_l402_call on ACCEPTED expired hold invoice cancels HTLC cleanly (0 sats billed).
            mac_payload = app.macaroons.verify(
                mac,
                expected_endpoint=EXTRACT.path,
                expected_tool_name=EXTRACT.name,
                expected_amount_micro=EXTRACT.price_micro_usd,
                expected_schema_sha256=EXTRACT.schema_sha256,
                now_sec=exp - 10,
            )
            with pytest.raises(SubcentError) as exc_cancel:
                ledger.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex="hold",
                    backend=backend,
                    execute=exec_mock,
                    endpoint=EXTRACT.path,
                    tool_name=EXTRACT.name,
                    transport="http",
                    args=ARGS["extract"],
                    schema=EXTRACT.output_schema,
                    now_sec=exp,
                )
            assert exc_cancel.value.code == "E_L402_CANCELLED"
            assert getattr(exc_cancel.value, "hold_cancelled", False) is True
            assert backend.get_invoice_state(ph) == "CANCELLED"
            assert exec_mock.call_count == 0

            # Hold PENDING rows still prune immediately at expires_at (no 3600s PENDING retention).
            st2, h2, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
            assert st2 == 402
            _, bolt2 = parse_l402_www_auth(h2["WWW-Authenticate"])
            ph2 = h2["X-Valun-Payment-Hash"]
            exp2 = parse_bolt11(bolt2).expires_at
            assert ledger.prune_expired_l402_pending(now_sec=exp2) == 1
            assert ledger._db.execute(
                "SELECT status FROM l402_payments WHERE payment_hash=?", (ph2,)
            ).fetchone() is None


def test_backend_05_audit_vectors_all_remediated():
    """Replays all 3 BACKEND-05 audit vectors from SECURITY_SIGN_OFF_DOSSIER.md [F-HIGH-05]."""
    t0 = 1_800_000_000
    backend = MockLightningBackend(hold_invoice=False)

    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)

        # Vector 1: Paid standard preimage arrives at exact expires_at (t0 + 600) -> honored 200 OK!
        t0_ns = t0 * 1_000_000_000
        exp_ns = (t0 + 600) * 1_000_000_000
        with (
            patch("server.app.time.time_ns", return_value=t0_ns),
            patch("server.lightning_rail.time.time_ns", return_value=t0_ns),
            patch("server.ledger.time.time_ns", return_value=t0_ns),
        ):
            st402, _, h402 = app.post(EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
        assert st402 == 402
        mac, _ = parse_l402_www_auth(h402["WWW-Authenticate"])
        preimage = backend.simulate_pay(h402["X-Valun-Payment-Hash"])

        with (
            patch("server.lightning_rail.time.time_ns", return_value=exp_ns),
            patch("server.ledger.time.time_ns", return_value=exp_ns),
        ):
            st_ok, body_ok, hdrs_ok = app.post(
                EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac}:{preimage}"}
            )
        assert st_ok == 200
        assert body_ok["schema_sha256"] == EXTRACT.schema_sha256
        assert verify_receipt_offline(
            hdrs_ok["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
        )["ok"] is True

        # Vector 2: Future-dated macaroon (+1 year) is strictly rejected.
        mac_future = _mint_macaroon(
            app.macaroons,
            payment_hash_hex="bb" * 32,
            issued_at=t0 + 31_536_000,
            expires_at=t0 + 31_536_600,
        )
        with pytest.raises(SubcentError) as exc_future:
            _verify_macaroon(app.macaroons, mac_future, now_sec=t0)
        assert exc_future.value.code == "E_L402_INVALID"

        # Vector 3: Remote LN node clock +2h ahead (7800s remaining) is strictly rejected.
        ph = hashlib.sha256(b"clock-ahead").digest()
        ahead_bolt11 = encode_test_bolt11(
            payment_hash=ph, timestamp=t0 + 7200, network="bcrt", amount_sats=3, expiry=600
        )
        with pytest.raises(SubcentError) as exc_ahead:
            validate_l402_bolt11(
                ahead_bolt11,
                expected_amount_sats=3,
                expected_payment_hash_hex=ph.hex(),
                provider_name="mock",
                now_sec=t0,
            )
        assert exc_ahead.value.code == "E_L402_INVALID"
