"""F-HIGH-04 Parts 1 & 2: HTLC CLTV H_force / margin safety and durable SETTLING DB-commit-before-settle."""

import hashlib
import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from unittest.mock import Mock, patch

import pytest

from server._valun_loader import (
    DEFAULT_DELTA_NODE,
    DEFAULT_DELTA_SAFETY,
    LightningCapabilityError,
    compute_force_settle_height,
)
from server.app import SubcentServerApp, create_http_server
from server.errors import SubcentError
from server.ledger import (
    DEFAULT_HOLD_DELTA_NODE,
    DEFAULT_HOLD_DELTA_SAFETY,
    DEFAULT_HOLD_SAFETY_MARGIN_SEC,
    DEFAULT_TOOL_TIMEOUT_SEC,
    ENDPOINT_TOOL_TIMEOUT_SEC,
    ClearingLedger,
)
from server.lightning_rail import (
    InvoiceStatus,
    L402MacaroonCodec,
    LndLightningBackend,
    MockLightningBackend,
)
from server.protocol import MCP_PROTOCOL_VERSION
from server.receipts import verify_receipt_offline
from test_p03_lnd_hold_fixes import RealisticLndState, realistic_lnd_server
from test_wave2 import ARGS, HOOKS, rpc
from test_wave_a_l402 import AUDIT, DOMAIN, EXTRACT, parse_l402_www_auth, raw_request, serving


def _register_and_mint(
    ledger: ClearingLedger,
    backend,
    spec,
    *,
    now_sec: int,
    expiry_sec: int = 600,
    amount_sats: int = 8,
    transport: str = "http",
):
    inv = backend.create_invoice(
        amount_sats=amount_sats,
        memo=f"valun:{spec.name}",
        expiry_sec=expiry_sec,
        now_sec=now_sec,
    )
    ledger.register_l402_invoice(
        inv,
        endpoint=spec.path,
        tool_name=spec.name,
        transport=transport,
        amount_micro=spec.price_micro_usd,
        schema_sha256=spec.schema_sha256,
        now_sec=now_sec,
    )
    codec = L402MacaroonCodec(ledger.server_kp.secret_bytes)
    mac = codec.mint(
        payment_hash_hex=inv.payment_hash_hex,
        endpoint=spec.path,
        tool_name=spec.name,
        amount_micro=spec.price_micro_usd,
        amount_sats=inv.amount_sats,
        schema_sha256=spec.schema_sha256,
        payment_rail=inv.payment_rail,
        hold=inv.is_hold,
        issued_at=now_sec,
        expires_at=inv.expires_at,
    )
    mac_payload = codec.verify(
        mac,
        expected_endpoint=spec.path,
        expected_tool_name=spec.name,
        expected_amount_micro=spec.price_micro_usd,
        expected_schema_sha256=spec.schema_sha256,
        now_sec=now_sec,
    )
    return inv, mac, mac_payload


# ---------------------------------------------------------------------------
# 1. InvoiceStatus fields & LndLightningBackend.lookup_invoice preservation
# ---------------------------------------------------------------------------


def test_invoice_status_preserves_cltv_fields_and_defaults():
    fields = list(InvoiceStatus.__dataclass_fields__.keys())
    assert "min_htlc_expiry_height" in fields
    assert "accepted_htlc_count" in fields
    assert "block_height" in fields
    assert DEFAULT_HOLD_DELTA_NODE == DEFAULT_DELTA_NODE == 40
    assert DEFAULT_HOLD_DELTA_SAFETY == DEFAULT_DELTA_SAFETY == 24
    assert ENDPOINT_TOOL_TIMEOUT_SEC[EXTRACT.path] == 8
    assert ENDPOINT_TOOL_TIMEOUT_SEC[DOMAIN.path] == 10
    assert ENDPOINT_TOOL_TIMEOUT_SEC[AUDIT.path] == 5
    assert DEFAULT_TOOL_TIMEOUT_SEC == 10
    assert DEFAULT_HOLD_SAFETY_MARGIN_SEC == 30

    bare = InvoiceStatus(payment_hash_hex="aa" * 32, state="OPEN")
    assert bare.min_htlc_expiry_height is None
    assert bare.accepted_htlc_count == 0
    assert bare.block_height is None


def test_lnd_lookup_preserves_min_expiry_count_and_live_block_height():
    lnd_state = RealisticLndState(block_height=870_000)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        inv = backend.create_invoice(amount_sats=8, memo="cltv-inspect", expiry_sec=600)
        ph = inv.payment_hash_hex

        # OPEN invoice: no accepted HTLCs
        st_open = backend.lookup_invoice(ph, expected_msat=8000)
        assert st_open.state == "OPEN"
        assert st_open.coverage_msat == 0
        assert st_open.min_htlc_expiry_height is None
        assert st_open.accepted_htlc_count == 0
        assert st_open.block_height is None

        # Single ACCEPTED HTLC alongside a prior CANCELED HTLC with much lower expiry_height:
        # CANCELED HTLC must not pollute min_htlc_expiry_height or accepted_htlc_count.
        lnd_state.invoices[ph]["state"] = "ACCEPTED"
        lnd_state.invoices[ph]["htlcs"] = [
            {
                "chan_id": "100",
                "htlc_index": "0",
                "amt_msat": "8000",
                "accept_height": 869_990,
                "expiry_height": 870_005,
                "state": "CANCELED",
            },
            {
                "chan_id": "101",
                "htlc_index": "1",
                "amt_msat": "8000",
                "accept_height": 870_000,
                "expiry_height": 870_180,
                "state": "ACCEPTED",
            },
        ]
        st_single = backend.lookup_invoice(ph, expected_msat=8000)
        assert st_single.state == "ACCEPTED"
        assert st_single.coverage_msat == 8000
        assert st_single.accepted_htlc_count == 1
        assert st_single.min_htlc_expiry_height == 870_180
        assert st_single.block_height == 870_000

        # Chain tip advances AFTER capability caching: lookup must report LIVE block_height.
        lnd_state.block_height = 870_115
        st_advanced = backend.lookup_invoice(ph, expected_msat=8000)
        assert st_advanced.block_height == 870_115
        assert st_advanced.min_htlc_expiry_height == 870_180
        assert st_advanced.accepted_htlc_count == 1

        # Multi-HTLC MPP split with distinct expiries preserves min(expiry_height) and count=2,
        # while strictly yielding coverage_msat=0 under single-HTLC accounting.
        lnd_state.invoices[ph]["htlcs"] = [
            {
                "chan_id": "201",
                "htlc_index": "0",
                "amt_msat": "4000",
                "accept_height": 870_115,
                "expiry_height": 870_300,
                "state": "ACCEPTED",
            },
            {
                "chan_id": "202",
                "htlc_index": "1",
                "amt_msat": "4000",
                "accept_height": 870_115,
                "expiry_height": 870_190,
                "state": "ACCEPTED",
            },
        ]
        st_mpp = backend.lookup_invoice(ph, expected_msat=8000)
        assert st_mpp.state == "ACCEPTED"
        assert st_mpp.coverage_msat == 0
        assert st_mpp.accepted_htlc_count == 2
        assert st_mpp.min_htlc_expiry_height == 870_190
        assert st_mpp.block_height == 870_115

        # Unsynced node or invalid block_height fails closed with block_height=None.
        lnd_state.synced_to_chain = False
        st_unsynced = backend.lookup_invoice(ph, expected_msat=8000)
        assert st_unsynced.block_height is None
        lnd_state.synced_to_chain = True
        lnd_state.extra_getinfo["block_height"] = 0
        assert backend.lookup_invoice(ph, expected_msat=8000).block_height is None
        lnd_state.extra_getinfo["block_height"] = True
        assert backend.lookup_invoice(ph, expected_msat=8000).block_height is None
        lnd_state.extra_getinfo.clear()

        # Non-integer / bool / float expiry_height on ACCEPTED HTLC fails closed.
        for bad_exp in (True, 870_200.5, -1, 0, "not-an-int"):
            lnd_state.lookup_override = {
                "state": "ACCEPTED",
                "htlcs": [
                    {
                        "chan_id": "301",
                        "htlc_index": "0",
                        "amt_msat": "8000",
                        "accept_height": 870_115,
                        "expiry_height": bad_exp,
                        "state": "ACCEPTED",
                    }
                ],
            }
            with pytest.raises(LightningCapabilityError):
                backend.adapter.lookup_hold_invoice(bytes.fromhex(ph), expected_msat=8000)
        lnd_state.lookup_override = None


# ---------------------------------------------------------------------------
# 2. CLTV H_force boundary enforcement (block_height < H_force)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "block_height,expiry_height,delta_node,delta_safety,expect_safe",
    [
        # Exact H_force boundary with defaults (40 + 24 = 64):
        # H_force = 870064 - 64 = 870000 -> 870000 < 870000 is False (UNSAFE)
        (870_000, 870_064, 40, 24, False),
        # Past H_force (block_height > H_force): UNSAFE
        (870_005, 870_064, 40, 24, False),
        # Past HTLC expiry itself: UNSAFE
        (870_070, 870_064, 40, 24, False),
        # 1 block before H_force: H_force = 870065 - 64 = 870001 -> 870000 < 870001 is True (SAFE)
        (870_000, 870_065, 40, 24, True),
        # Custom deltas (delta_node=20, delta_safety=10 -> sum 30)
        (870_000, 870_030, 20, 10, False),
        (870_000, 870_031, 20, 10, True),
    ],
)
def test_cltv_h_force_boundary_enforced_and_cancels_cleanly_on_lnd(
    block_height, expiry_height, delta_node, delta_safety, expect_safe
):
    lnd_state = RealisticLndState(block_height=block_height)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        now = int(time.time())
        with ClearingLedger(":memory:") as ledger:
            inv, _, mac_payload = _register_and_mint(
                ledger, backend, AUDIT, now_sec=now, expiry_sec=600, amount_sats=8
            )
            real_now = int(lnd_state.invoices[inv.payment_hash_hex]["created_at"])
            lnd_state.accept_single_htlc(
                inv.payment_hash_hex, amt_msat=8000, expiry_height=expiry_height
            )
            exec_calls: list[dict] = []

            def run_audit(a):
                exec_calls.append(a)
                return AUDIT.execute(a, server_kp=ledger.server_kp)

            expected_h_force = compute_force_settle_height(
                [expiry_height], delta_node=delta_node, delta_safety=delta_safety
            )

            if expect_safe:
                result = ledger.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex="hold",
                    backend=backend,
                    execute=run_audit,
                    endpoint=AUDIT.path,
                    tool_name=AUDIT.name,
                    transport="http",
                    args=ARGS["audit_diff"],
                    schema=AUDIT.output_schema,
                    now_sec=real_now + 5,
                    delta_node=delta_node,
                    delta_safety=delta_safety,
                )
                assert result["ok"] is True
                assert len(exec_calls) == 1
                assert lnd_state.invoices[inv.payment_hash_hex]["state"] == "SETTLED"
                assert lnd_state.sats_settled == 8
                assert lnd_state.cancel_calls == 0
                assert ledger.get_stats()["hold_invoices_cancelled_on_fault"] == 0
            else:
                with pytest.raises(SubcentError) as exc_info:
                    ledger.execute_l402_call(
                        macaroon_payload=mac_payload,
                        preimage_hex="hold",
                        backend=backend,
                        execute=run_audit,
                        endpoint=AUDIT.path,
                        tool_name=AUDIT.name,
                        transport="http",
                        args=ARGS["audit_diff"],
                        schema=AUDIT.output_schema,
                        now_sec=real_now + 5,
                        delta_node=delta_node,
                        delta_safety=delta_safety,
                    )
                err = exc_info.value
                assert err.code == "E_L402_CANCELLED"
                assert getattr(err, "hold_cancelled", False) is True
                assert err.details is not None
                assert err.details["reason"] == "cltv_h_force_unsafe"
                assert err.details["block_height"] == block_height
                assert err.details["min_htlc_expiry_height"] == expiry_height
                assert err.details["force_settle_height"] == expected_h_force
                assert len(exec_calls) == 0
                assert lnd_state.settle_calls == 0
                assert lnd_state.cancel_calls == 1
                assert lnd_state.sats_settled == 0
                assert lnd_state.invoices[inv.payment_hash_hex]["state"] == "CANCELED"

                row = ledger._db.execute(
                    "SELECT status, hold_preimage_hex FROM l402_payments WHERE payment_hash=?",
                    (inv.payment_hash_hex,),
                ).fetchone()
                assert row["status"] == "CANCELLED"
                assert row["hold_preimage_hex"] is None

                stats = ledger.get_stats()
                assert stats["hold_invoices_cancelled_on_fault"] == 1
                assert stats["gross_micro_calls"] == 0
                assert stats["sats_settled_mainnet"] == 0
                assert stats["custody_held_micro"] == 0
                assert stats["leaked_micro"] == 0


def test_cltv_chain_advance_between_accept_and_redeem_cancels_cleanly():
    """HTLC safe at accept time becomes unsafe after blocks advance before redemption."""
    lnd_state = RealisticLndState(block_height=870_000)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        with ClearingLedger(":memory:") as ledger:
            inv, _, mac_payload = _register_and_mint(
                ledger, backend, EXTRACT, now_sec=int(time.time()), expiry_sec=600, amount_sats=3
            )
            real_now = int(lnd_state.invoices[inv.payment_hash_hex]["created_at"])
            # expiry_height = 870_080 -> H_force = 870_016 (safe at 870_000)
            lnd_state.accept_single_htlc(
                inv.payment_hash_hex, amt_msat=3000, expiry_height=870_080
            )
            # 16 blocks mined before caller redeems -> block_height reaches H_force (870_016)
            lnd_state.block_height = 870_016
            exec_mock = Mock(return_value={"should_never_run": True})
            with pytest.raises(SubcentError) as exc_info:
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
                    now_sec=real_now + 10,
                )
            assert exc_info.value.code == "E_L402_CANCELLED"
            assert getattr(exc_info.value, "hold_cancelled", False) is True
            assert exec_mock.call_count == 0
            assert lnd_state.invoices[inv.payment_hash_hex]["state"] == "CANCELED"
            assert lnd_state.sats_settled == 0


def test_missing_or_unsynced_cltv_metadata_fails_closed_and_cancels():
    """If block_height, min_htlc_expiry_height, or accepted_htlc_count is unsafe/missing, cancel."""
    # Case A: LND falls out of chain sync after HTLC acceptance -> block_height is None -> cancel cleanly
    lnd_state = RealisticLndState(block_height=870_000)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        with ClearingLedger(":memory:") as ledger:
            inv, _, mac_payload = _register_and_mint(
                ledger, backend, AUDIT, now_sec=int(time.time()), expiry_sec=600, amount_sats=8
            )
            real_now = int(lnd_state.invoices[inv.payment_hash_hex]["created_at"])
            lnd_state.accept_single_htlc(inv.payment_hash_hex, amt_msat=8000, expiry_height=870_200)
            lnd_state.synced_to_chain = False
            exec_mock = Mock(return_value={"never": True})

            with pytest.raises(SubcentError) as exc_info:
                ledger.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex="hold",
                    backend=backend,
                    execute=exec_mock,
                    endpoint=AUDIT.path,
                    tool_name=AUDIT.name,
                    transport="http",
                    args=ARGS["audit_diff"],
                    schema=AUDIT.output_schema,
                    now_sec=real_now + 5,
                )
            assert exc_info.value.code == "E_L402_CANCELLED"
            assert getattr(exc_info.value, "hold_cancelled", False) is True
            assert exc_info.value.details["reason"] == "cltv_metadata_unavailable"
            assert exec_mock.call_count == 0
            assert lnd_state.invoices[inv.payment_hash_hex]["state"] == "CANCELED"
            assert lnd_state.sats_settled == 0

    # Case B: Custom backend returns ACCEPTED + full coverage but omits CLTV fields or reports count != 1
    for bad_fields in (
        {"min_htlc_expiry_height": None, "accepted_htlc_count": 1, "block_height": 870_000},
        {"min_htlc_expiry_height": 870_200, "accepted_htlc_count": 1, "block_height": None},
        {"min_htlc_expiry_height": 870_200, "accepted_htlc_count": 0, "block_height": 870_000},
        {"min_htlc_expiry_height": 870_200, "accepted_htlc_count": 2, "block_height": 870_000},
        {"min_htlc_expiry_height": 0, "accepted_htlc_count": 1, "block_height": 870_000},
    ):
        mock_backend = MockLightningBackend(hold_invoice=True)
        with ClearingLedger(":memory:") as ledger:
            t0 = 1_800_000_000
            inv, _, mac_payload = _register_and_mint(
                ledger, mock_backend, EXTRACT, now_sec=t0, expiry_sec=600, amount_sats=3
            )
            mock_backend.accept_hold_htlc(inv.payment_hash_hex)
            mock_backend.lookup_invoice = Mock(
                return_value=InvoiceStatus(
                    payment_hash_hex=inv.payment_hash_hex,
                    state="ACCEPTED",
                    coverage_msat=3000,
                    **bad_fields,
                )
            )
            exec_mock = Mock(return_value={"never": True})
            with pytest.raises(SubcentError) as exc_info:
                ledger.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex="hold",
                    backend=mock_backend,
                    execute=exec_mock,
                    endpoint=EXTRACT.path,
                    tool_name=EXTRACT.name,
                    transport="http",
                    args=ARGS["extract"],
                    schema=EXTRACT.output_schema,
                    now_sec=t0 + 10,
                )
            assert exc_info.value.code == "E_L402_CANCELLED"
            assert getattr(exc_info.value, "hold_cancelled", False) is True
            assert exec_mock.call_count == 0
            assert mock_backend.get_invoice_state(inv.payment_hash_hex) == "CANCELLED"


# ---------------------------------------------------------------------------
# 3. Remaining-time safety margin enforcement (remaining_sec >= timeout + margin)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "spec,args_key,sats,expected_min_sec",
    [
        (EXTRACT, "extract", 3, 38),       # 8s tool timeout + 30s safety margin
        (DOMAIN, "verify_domain", 4, 40),  # 10s tool timeout + 30s safety margin
        (AUDIT, "audit_diff", 8, 35),      # 5s tool timeout + 30s safety margin
    ],
)
def test_remaining_time_safety_margin_exact_boundary_per_endpoint(spec, args_key, sats, expected_min_sec):
    t0 = 1_800_000_000
    expiry_sec = 600

    # 1. remaining_sec == expected_min_sec - 1 (and also 1s left) -> UNSAFE, cancelled cleanly!
    for remaining in (1, expected_min_sec - 1):
        backend = MockLightningBackend(hold_invoice=True)
        with ClearingLedger(":memory:") as ledger:
            inv, _, mac_payload = _register_and_mint(
                ledger, backend, spec, now_sec=t0, expiry_sec=expiry_sec, amount_sats=sats
            )
            backend.accept_hold_htlc(inv.payment_hash_hex)
            exec_mock = Mock(return_value={"never": True})

            with pytest.raises(SubcentError) as exc_info:
                ledger.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex="hold",
                    backend=backend,
                    execute=exec_mock,
                    endpoint=spec.path,
                    tool_name=spec.name,
                    transport="http",
                    args=ARGS[args_key],
                    schema=spec.output_schema,
                    now_sec=inv.expires_at - remaining,
                )
            err = exc_info.value
            assert err.code == "E_L402_CANCELLED"
            assert getattr(err, "hold_cancelled", False) is True
            assert err.details["reason"] == "remaining_time_below_safety_margin"
            assert err.details["remaining_sec"] == remaining
            assert err.details["min_required_sec"] == expected_min_sec
            assert exec_mock.call_count == 0
            assert backend.get_invoice_state(inv.payment_hash_hex) == "CANCELLED"
            assert ledger.get_stats()["hold_invoices_cancelled_on_fault"] == 1
            assert ledger.get_stats()["gross_micro_calls"] == 0

    # 2. remaining_sec == expected_min_sec (exact boundary) -> SAFE, executes and settles!
    backend_ok = MockLightningBackend(hold_invoice=True)
    with ClearingLedger(":memory:") as ledger:
        inv, _, mac_payload = _register_and_mint(
            ledger, backend_ok, spec, now_sec=t0, expiry_sec=expiry_sec, amount_sats=sats
        )
        backend_ok.accept_hold_htlc(inv.payment_hash_hex)
        tool_hooks = {
            "extract": {"resolver": HOOKS["resolver"], "connect_fn": HOOKS["connect_fn"]},
            "verify_domain": {
                "dns_transport": HOOKS["dns_transport"],
                "tls_probe_fn": HOOKS["tls_probe_fn"],
            },
            "audit_diff": {"server_kp": ledger.server_kp},
        }[spec.name]
        result = ledger.execute_l402_call(
            macaroon_payload=mac_payload,
            preimage_hex="hold",
            backend=backend_ok,
            execute=lambda a: spec.execute(a, **tool_hooks),
            endpoint=spec.path,
            tool_name=spec.name,
            transport="http",
            args=ARGS[args_key],
            schema=spec.output_schema,
            now_sec=inv.expires_at - expected_min_sec,
        )
        assert result["ok"] is True
        assert backend_ok.get_invoice_state(inv.payment_hash_hex) == "SETTLED"
        assert ledger.get_stats()["hold_invoices_cancelled_on_fault"] == 0
        assert ledger.get_stats()["gross_micro_calls"] == 1


def test_expired_accepted_hold_invoice_cancels_cleanly_and_open_near_expiry_rejected():
    t0 = 1_800_000_000

    # 1. Expired (remaining_sec == 0 and -5) with ACCEPTED HTLC -> cancels HTLC cleanly
    for delta in (0, 5):
        backend = MockLightningBackend(hold_invoice=True)
        with ClearingLedger(":memory:") as ledger:
            inv, _, mac_payload = _register_and_mint(
                ledger, backend, EXTRACT, now_sec=t0, expiry_sec=600, amount_sats=3
            )
            backend.accept_hold_htlc(inv.payment_hash_hex)
            exec_mock = Mock(return_value={"never": True})
            with pytest.raises(SubcentError) as exc_info:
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
                    now_sec=inv.expires_at + delta,
                )
            assert exc_info.value.code == "E_L402_CANCELLED"
            assert getattr(exc_info.value, "hold_cancelled", False) is True
            assert exec_mock.call_count == 0
            assert backend.get_invoice_state(inv.payment_hash_hex) == "CANCELLED"
            assert ledger.get_stats()["hold_invoices_cancelled_on_fault"] == 1

    # 2. OPEN hold invoice with remaining_sec < min_required_sec -> rejected E_L402_INVALID without fault cancel
    backend_open = MockLightningBackend(hold_invoice=True)
    with ClearingLedger(":memory:") as ledger:
        inv, _, mac_payload = _register_and_mint(
            ledger, backend_open, EXTRACT, now_sec=t0, expiry_sec=600, amount_sats=3
        )
        exec_mock = Mock(return_value={"never": True})
        with pytest.raises(SubcentError) as exc_info:
            ledger.execute_l402_call(
                macaroon_payload=mac_payload,
                preimage_hex="hold",
                backend=backend_open,
                execute=exec_mock,
                endpoint=EXTRACT.path,
                tool_name=EXTRACT.name,
                transport="http",
                args=ARGS["extract"],
                schema=EXTRACT.output_schema,
                now_sec=inv.expires_at - 10,
            )
        assert exc_info.value.code == "E_L402_INVALID"
        assert exec_mock.call_count == 0
        assert backend_open.get_invoice_state(inv.payment_hash_hex) == "OPEN"
        assert ledger.get_stats()["hold_invoices_cancelled_on_fault"] == 0

    # 3. Custom tool_timeout_sec and safety_margin_sec overrides
    backend_custom = MockLightningBackend(hold_invoice=True)
    with ClearingLedger(":memory:") as ledger:
        inv, _, mac_payload = _register_and_mint(
            ledger, backend_custom, EXTRACT, now_sec=t0, expiry_sec=600, amount_sats=3
        )
        backend_custom.accept_hold_htlc(inv.payment_hash_hex)
        exec_mock = Mock(return_value={"never": True})
        with pytest.raises(SubcentError) as exc_info:
            ledger.execute_l402_call(
                macaroon_payload=mac_payload,
                preimage_hex="hold",
                backend=backend_custom,
                execute=exec_mock,
                endpoint=EXTRACT.path,
                tool_name=EXTRACT.name,
                transport="http",
                args=ARGS["extract"],
                schema=EXTRACT.output_schema,
                now_sec=inv.expires_at - 99,
                tool_timeout_sec=40,
                safety_margin_sec=60,
            )
        assert exc_info.value.code == "E_L402_CANCELLED"
        assert exc_info.value.details["min_required_sec"] == 100
        assert exec_mock.call_count == 0
        assert backend_custom.get_invoice_state(inv.payment_hash_hex) == "CANCELLED"


# ---------------------------------------------------------------------------
# 4. End-to-end HTTP, MCP, Concurrency & Cancel-RPC failure resilience
# ---------------------------------------------------------------------------


def test_http_and_mcp_e2e_unsafe_cltv_and_remaining_time_cancel_hold_invoice():
    lnd_state = RealisticLndState(block_height=870_000)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        tool_exec_count = [0]

        def counted_extract(args, **kw):
            tool_exec_count[0] += 1
            return EXTRACT.execute(args, **kw)

        with ClearingLedger(":memory:") as ledger:
            app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
            app.routes = {**app.routes, EXTRACT.path: (replace(EXTRACT, execute=counted_extract), "")}
            app.tools = {**app.tools, EXTRACT.name: replace(EXTRACT, execute=counted_extract)}
            with serving(create_http_server(app, port=0)) as server:
                # 1. HTTP /v1/extract with unsafe CLTV (expiry_height = block_height + 64 == H_force boundary)
                st1, h1, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
                assert st1 == 402
                mac1, _ = parse_l402_www_auth(h1["WWW-Authenticate"])
                ph1 = h1["X-Valun-Payment-Hash"]
                lnd_state.accept_single_htlc(ph1, amt_msat=3000, expiry_height=870_064)

                st_unsafe, h_unsafe, body_unsafe = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac1}:hold"}
                )
                assert st_unsafe == 409
                assert body_unsafe["error_code"] == "E_L402_CANCELLED"
                assert body_unsafe["details"]["reason"] == "cltv_h_force_unsafe"
                assert body_unsafe["custody_held_micro"] == 0
                assert body_unsafe["leaked_micro"] == 0
                assert h_unsafe["X-Valun-Hold-Cancelled"] == "1"
                assert "X-Valun-Proof" not in h_unsafe
                assert lnd_state.invoices[ph1]["state"] == "CANCELED"
                assert tool_exec_count[0] == 0

                # Replaying the cancelled hold invoice returns 409 E_L402_CANCELLED without re-cancelling
                st_rep, h_rep, body_rep = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac1}:hold"}
                )
                assert st_rep == 409 and body_rep["error_code"] == "E_L402_CANCELLED"
                assert "X-Valun-Hold-Cancelled" not in h_rep

                # 2. MCP /mcp tools/call with unsafe CLTV
                mcp_body = rpc("tools/call", name=EXTRACT.name, arguments=ARGS["extract"])
                mcp_hdrs = {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION, "X-Valun-Rail": "l402"}
                st2, h2, _ = raw_request(server, "/mcp", mcp_body, mcp_hdrs)
                assert st2 == 402
                mac2, _ = parse_l402_www_auth(h2["WWW-Authenticate"])
                ph2 = h2["X-Valun-Payment-Hash"]
                lnd_state.accept_single_htlc(ph2, amt_msat=3000, expiry_height=870_050)

                st_mcp, h_mcp, body_mcp = raw_request(
                    server,
                    "/mcp",
                    mcp_body,
                    {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION, "Authorization": f"L402 {mac2}:hold"},
                )
                assert st_mcp == 409
                assert body_mcp["error"]["data"]["error_code"] == "E_L402_CANCELLED"
                assert h_mcp["X-Valun-Hold-Cancelled"] == "1"
                assert lnd_state.invoices[ph2]["state"] == "CANCELED"
                assert tool_exec_count[0] == 0

                # 3. HTTP /v1/extract with 5s remaining before expiry (macaroon unexpired, but < 38s margin)
                st3, h3, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
                assert st3 == 402
                mac3, _ = parse_l402_www_auth(h3["WWW-Authenticate"])
                ph3 = h3["X-Valun-Payment-Hash"]
                lnd_state.accept_single_htlc(ph3, amt_msat=3000, expiry_height=870_200)
                inv_expires_at = lnd_state.invoices[ph3]["created_at"] + lnd_state.invoices[ph3]["expiry"]
                near_expiry_ns = (inv_expires_at - 5) * 1_000_000_000

                with (
                    patch("server.lightning_rail.time.time_ns", return_value=near_expiry_ns),
                    patch("server.ledger.time.time_ns", return_value=near_expiry_ns),
                ):
                    st_time, h_time, body_time = raw_request(
                        server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac3}:hold"}
                    )
                assert st_time == 409
                assert body_time["error_code"] == "E_L402_CANCELLED"
                assert body_time["details"]["reason"] == "remaining_time_below_safety_margin"
                assert body_time["details"]["remaining_sec"] == 5
                assert h_time["X-Valun-Hold-Cancelled"] == "1"
                assert lnd_state.invoices[ph3]["state"] == "CANCELED"
                assert tool_exec_count[0] == 0

                # 4. Safe HTLC (block_height < H_force AND remaining_sec >= 38s) succeeds & emits proof
                st4, h4, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
                assert st4 == 402
                mac4, _ = parse_l402_www_auth(h4["WWW-Authenticate"])
                ph4 = h4["X-Valun-Payment-Hash"]
                lnd_state.accept_single_htlc(ph4, amt_msat=3000, expiry_height=870_065)

                st_ok, h_ok, _ = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac4}:hold"}
                )
                assert st_ok == 200
                assert tool_exec_count[0] == 1
                assert lnd_state.invoices[ph4]["state"] == "SETTLED"
                proof = verify_receipt_offline(
                    h_ok["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                )
                assert proof["ok"] is True
                assert proof["payload"]["custody_held_micro"] == 0
                assert proof["payload"]["leaked_micro"] == 0

                stats = ledger.get_stats()
                assert stats["hold_invoices_cancelled_on_fault"] == 3
                assert stats["gross_micro_calls"] == 1
                assert stats["sats_settled_mainnet"] == 3
                assert stats["custody_held_micro"] == 0
                assert stats["leaked_micro"] == 0


def test_concurrent_unsafe_hold_redemption_cancels_once_and_never_executes():
    lnd_state = RealisticLndState(block_height=870_000)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        exec_mock = Mock(return_value={"never": True})
        with ClearingLedger(":memory:") as ledger:
            app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
            app.routes = {**app.routes, EXTRACT.path: (replace(EXTRACT, execute=exec_mock), "")}
            with serving(create_http_server(app, port=0)) as server:
                st, h, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
                assert st == 402
                mac, _ = parse_l402_www_auth(h["WWW-Authenticate"])
                ph = h["X-Valun-Payment-Hash"]
                lnd_state.accept_single_htlc(ph, amt_msat=3000, expiry_height=870_060)

                def hit(_):
                    return raw_request(
                        server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac}:hold"}
                    )

                with ThreadPoolExecutor(max_workers=8) as pool:
                    results = list(pool.map(hit, range(8)))

                assert all(s == 409 and body["error_code"] == "E_L402_CANCELLED" for s, _, body in results)
                assert sum(hdrs.get("X-Valun-Hold-Cancelled") == "1" for _, hdrs, _ in results) == 1
                assert exec_mock.call_count == 0
                assert lnd_state.cancel_calls == 1
                assert lnd_state.settle_calls == 0
                assert lnd_state.sats_settled == 0
                assert len(ledger._l402_locks) == 0


def test_unsafe_hold_cancel_rpc_failure_fails_closed_and_retries_cleanly():
    """If LND cancel fails transiently past retries on unsafe HTLC, never execute or falsely mark CANCELLED."""
    lnd_state = RealisticLndState(block_height=870_000, cancel_transient_failures=10)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        exec_mock = Mock(return_value={"never": True})
        with ClearingLedger(":memory:") as ledger:
            app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
            app.routes = {**app.routes, EXTRACT.path: (replace(EXTRACT, execute=exec_mock), "")}
            with serving(create_http_server(app, port=0)) as server:
                st, h, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
                assert st == 402
                mac, _ = parse_l402_www_auth(h["WWW-Authenticate"])
                ph = h["X-Valun-Payment-Hash"]
                lnd_state.accept_single_htlc(ph, amt_msat=3000, expiry_height=870_060)

                # First attempt: cancel RPC fails -> 503 E_LN_UNAVAILABLE, NOT falsely marked cancelled
                st_err, h_err, body_err = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac}:hold"}
                )
                assert st_err == 503 and body_err["error_code"] == "E_LN_UNAVAILABLE"
                assert "X-Valun-Hold-Cancelled" not in h_err
                assert exec_mock.call_count == 0
                assert lnd_state.settle_calls == 0
                assert ledger.get_stats()["hold_invoices_cancelled_on_fault"] == 0

                # Once LND recovers, retry cancels the unsafe held HTLC cleanly!
                lnd_state.cancel_transient_failures = 0
                st_ok_cancel, h_ok_cancel, body_ok_cancel = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac}:hold"}
                )
                assert st_ok_cancel == 409 and body_ok_cancel["error_code"] == "E_L402_CANCELLED"
                assert h_ok_cancel["X-Valun-Hold-Cancelled"] == "1"
                assert exec_mock.call_count == 0
                assert lnd_state.invoices[ph]["state"] == "CANCELED"
                assert lnd_state.sats_settled == 0
                assert ledger.get_stats()["hold_invoices_cancelled_on_fault"] == 1


def test_standard_non_hold_l402_unaffected_by_hold_cltv_and_margin_checks():
    """Standard non-hold L402 redemption with valid preimage and 5s remaining still succeeds."""
    t0 = 1_800_000_000
    backend = MockLightningBackend(hold_invoice=False)
    with ClearingLedger(":memory:") as ledger:
        inv, _, mac_payload = _register_and_mint(
            ledger, backend, EXTRACT, now_sec=t0, expiry_sec=600, amount_sats=3
        )
        preimage = backend.simulate_pay(inv.payment_hash_hex)
        res = ledger.execute_l402_call(
            macaroon_payload=mac_payload,
            preimage_hex=preimage,
            backend=backend,
            execute=lambda a: EXTRACT.execute(
                a, resolver=HOOKS["resolver"], connect_fn=HOOKS["connect_fn"]
            ),
            endpoint=EXTRACT.path,
            tool_name=EXTRACT.name,
            transport="http",
            args=ARGS["extract"],
            schema=EXTRACT.output_schema,
            now_sec=inv.expires_at - 5,
        )
        assert res["ok"] is True
        assert res["custody_held_micro"] == 0
        assert res["leaked_micro"] == 0


# ---------------------------------------------------------------------------
# 5. F-HIGH-04 Part 2: Durable SETTLING state & DB-commit-before-settle ordering
# ---------------------------------------------------------------------------


def test_db_commits_durable_settling_state_before_backend_settle_invoice(tmp_path):
    """Independent SQLite reader MUST observe durable SETTLING + cached payload BEFORE settle_invoice runs."""
    db_path = tmp_path / "l402_settling_order.db"
    lnd_state = RealisticLndState(block_height=870_000)
    observed_during_settle: dict[str, object] = {}

    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        orig_settle = backend.settle_invoice

        def spy_settle(preimage_hex: str, *, expected_payment_hash_hex: str) -> None:
            # Verify via a brand-new independent SQLite connection BEFORE LND settles!
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            try:
                row = conn.execute(
                    "SELECT * FROM l402_payments WHERE payment_hash=?",
                    (expected_payment_hash_hex,),
                ).fetchone()
                observed_during_settle["row"] = dict(row) if row is not None else None
                counters = dict(conn.execute("SELECT name, value FROM counters").fetchall())
                observed_during_settle["counters"] = counters
            finally:
                conn.close()
            observed_during_settle["lnd_state_before"] = lnd_state.invoices[expected_payment_hash_hex]["state"]
            orig_settle(preimage_hex, expected_payment_hash_hex=expected_payment_hash_hex)
            observed_during_settle["lnd_state_after"] = lnd_state.invoices[expected_payment_hash_hex]["state"]

        backend.settle_invoice = spy_settle  # type: ignore[method-assign]

        with ClearingLedger(db_path) as ledger:
            inv, _, mac_payload = _register_and_mint(
                ledger, backend, AUDIT, now_sec=int(time.time()), expiry_sec=600, amount_sats=8
            )
            real_now = int(lnd_state.invoices[inv.payment_hash_hex]["created_at"])
            lnd_state.accept_single_htlc(inv.payment_hash_hex, amt_msat=8000, expiry_height=870_200)
            exec_count = [0]

            def run_audit(a):
                exec_count[0] += 1
                return AUDIT.execute(a, server_kp=ledger.server_kp)

            result = ledger.execute_l402_call(
                macaroon_payload=mac_payload,
                preimage_hex="hold",
                backend=backend,
                execute=run_audit,
                endpoint=AUDIT.path,
                tool_name=AUDIT.name,
                transport="http",
                args=ARGS["audit_diff"],
                schema=AUDIT.output_schema,
                now_sec=real_now + 5,
            )

            # Assertions on what was ALREADY durably committed on disk before LND settle ran:
            snap = observed_during_settle["row"]
            assert isinstance(snap, dict)
            assert snap["status"] == "SETTLING"
            assert snap["hold_preimage_hex"] == inv.preimage_hex
            assert snap["settling_at"] == real_now + 5
            assert snap["settled_at"] is None
            assert snap["receipt_fragment"] == result["proof_fragment"]
            assert json.loads(snap["response_json"]) == result["response"]
            assert json.loads(snap["receipt_json"]) == result["receipt"]
            assert observed_during_settle["counters"].get("gross_micro_calls", 0) == 0
            assert observed_during_settle["lnd_state_before"] == "ACCEPTED"
            assert observed_during_settle["lnd_state_after"] == "SETTLED"

            # After LND acknowledges, row transitioned to SETTLED with hold_preimage_hex cleared:
            final_row = ledger._db.execute(
                "SELECT status, hold_preimage_hex, settling_at, settled_at FROM l402_payments WHERE payment_hash=?",
                (inv.payment_hash_hex,),
            ).fetchone()
            assert final_row["status"] == "SETTLED"
            assert final_row["hold_preimage_hex"] is None
            assert final_row["settling_at"] == real_now + 5
            assert final_row["settled_at"] == real_now + 5
            assert exec_count[0] == 1
            assert result["preimage_hex"] == inv.preimage_hex
            stats = ledger.get_stats()
            assert stats["gross_micro_calls"] == 1
            assert stats["sats_settled_mainnet"] == 8
            assert stats["custody_held_micro"] == 0
            assert stats["leaked_micro"] == 0


def test_crash_after_lnd_settle_before_db_commit_recovers_idempotently_across_restart(tmp_path):
    """Split-brain crash: LND settled the hold invoice, server crashed before TX2; restart recovers cleanly."""
    db_path = tmp_path / "l402_crash_after_settle.db"
    lnd_state = RealisticLndState(block_height=870_000)

    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        exec_count = [0]

        # Instance 1: commits SETTLING, settles on LND, then crashes BEFORE transitioning to SETTLED.
        with ClearingLedger(db_path) as ledger1:
            inv, mac, mac_payload = _register_and_mint(
                ledger1, backend, AUDIT, now_sec=int(time.time()), expiry_sec=600, amount_sats=8
            )
            real_now = int(lnd_state.invoices[inv.payment_hash_hex]["created_at"])
            lnd_state.accept_single_htlc(inv.payment_hash_hex, amt_msat=8000, expiry_height=870_200)
            server_pub = ledger1.server_pubkey_hex

            def run_audit(a):
                exec_count[0] += 1
                return AUDIT.execute(a, server_kp=ledger1.server_kp)

            with patch.object(
                ledger1,
                "_transition_settling_to_settled",
                side_effect=RuntimeError("simulated SIGKILL after LND settle before SQLite commit"),
            ):
                with pytest.raises(RuntimeError, match="simulated SIGKILL"):
                    ledger1.execute_l402_call(
                        macaroon_payload=mac_payload,
                        preimage_hex="hold",
                        backend=backend,
                        execute=run_audit,
                        endpoint=AUDIT.path,
                        tool_name=AUDIT.name,
                        transport="http",
                        args=ARGS["audit_diff"],
                        schema=AUDIT.output_schema,
                        now_sec=real_now + 5,
                    )

            assert exec_count[0] == 1
            assert lnd_state.invoices[inv.payment_hash_hex]["state"] == "SETTLED"
            assert lnd_state.settle_calls == 1
            assert lnd_state.sats_settled == 8
            row_after_crash = ledger1._db.execute(
                "SELECT status, hold_preimage_hex, receipt_fragment, settled_at FROM l402_payments WHERE payment_hash=?",
                (inv.payment_hash_hex,),
            ).fetchone()
            assert row_after_crash["status"] == "SETTLING"
            assert row_after_crash["hold_preimage_hex"] == inv.preimage_hex
            assert row_after_crash["settled_at"] is None
            committed_fragment = row_after_crash["receipt_fragment"]
            assert ledger1.get_stats()["gross_micro_calls"] == 0

        # Instance 2: fresh ClearingLedger opening the same on-disk SQLite DB after restart.
        with ClearingLedger(db_path) as ledger2:
            assert ledger2.server_pubkey_hex == server_pub
            assert ledger2.is_l402_settling(inv.payment_hash_hex) is True

            def must_not_rerun(_args):
                exec_count[0] += 1
                raise AssertionError("execute() must NEVER run a second time during SETTLING recovery")

            recovered = ledger2.execute_l402_call(
                macaroon_payload=mac_payload,
                preimage_hex="hold",
                backend=backend,
                execute=must_not_rerun,
                endpoint=AUDIT.path,
                tool_name=AUDIT.name,
                transport="http",
                args=ARGS["audit_diff"],
                schema=AUDIT.output_schema,
                now_sec=real_now + 20,
            )

            assert recovered["ok"] is True
            assert recovered["proof_fragment"] == committed_fragment
            assert recovered["preimage_hex"] == inv.preimage_hex
            assert recovered["custody_held_micro"] == 0
            assert recovered["leaked_micro"] == 0
            assert exec_count[0] == 1
            # LND already settled; recovery MUST NOT issue a redundant settle_invoice RPC.
            assert lnd_state.settle_calls == 1
            assert lnd_state.sats_settled == 8

            verified = verify_receipt_offline(
                recovered["verify_url"], expected_server_pubkey_hex=server_pub
            )
            assert verified["ok"] is True
            assert verified["payload"]["payment_hash"] == inv.payment_hash_hex
            assert verified["payload"]["created_at"] == real_now + 5

            final_row = ledger2._db.execute(
                "SELECT status, hold_preimage_hex, settled_at FROM l402_payments WHERE payment_hash=?",
                (inv.payment_hash_hex,),
            ).fetchone()
            assert final_row["status"] == "SETTLED"
            assert final_row["hold_preimage_hex"] is None
            assert final_row["settled_at"] == real_now + 20
            assert ledger2.is_l402_settling(inv.payment_hash_hex) is False

            stats = ledger2.get_stats()
            assert stats["gross_micro_calls"] == 1
            assert stats["gross_volume_micro"] == AUDIT.price_micro_usd
            assert stats["sats_settled_mainnet"] == 8
            assert stats["replays_blocked"] == 0
            assert stats["custody_held_micro"] == 0
            assert stats["leaked_micro"] == 0

            # A third call after recovery completed is rejected as a replay.
            with pytest.raises(SubcentError) as exc_info:
                ledger2.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex="hold",
                    backend=backend,
                    execute=must_not_rerun,
                    endpoint=AUDIT.path,
                    tool_name=AUDIT.name,
                    transport="http",
                    args=ARGS["audit_diff"],
                    schema=AUDIT.output_schema,
                    now_sec=real_now + 25,
                )
            assert exc_info.value.code == "E_L402_REPLAY"
            assert ledger2.get_stats()["replays_blocked"] == 1
            assert exec_count[0] == 1


def test_http_e2e_settle_timeout_after_lnd_apply_recovers_with_hold_and_preimage_retries():
    """HTTP E2E: settle RPC times out AFTER LND already claimed sats -> :hold retry recovers 200 (not 401)."""
    lnd_state = RealisticLndState(block_height=870_000)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        orig_settle = backend.settle_invoice
        drop_next = [True]

        def drop_after_lnd_settle(preimage_hex: str, *, expected_payment_hash_hex: str) -> None:
            orig_settle(preimage_hex, expected_payment_hash_hex=expected_payment_hash_hex)
            if drop_next[0]:
                drop_next[0] = False
                raise SubcentError("E_LN_UNAVAILABLE", "Simulated timeout after LND settled")

        backend.settle_invoice = drop_after_lnd_settle  # type: ignore[method-assign]
        exec_count = [0]

        def counted_extract(a, **kw):
            exec_count[0] += 1
            return EXTRACT.execute(a, **kw)

        with ClearingLedger(":memory:") as ledger:
            app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
            app.routes = {**app.routes, EXTRACT.path: (replace(EXTRACT, execute=counted_extract), "")}
            with serving(create_http_server(app, port=0)) as server:
                # Case 1: Retry using `:hold` after LND settled & RPC timed out
                st_ch, h_ch, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
                assert st_ch == 402
                mac1, _ = parse_l402_www_auth(h_ch["WWW-Authenticate"])
                ph1 = h_ch["X-Valun-Payment-Hash"]
                lnd_state.accept_single_htlc(ph1, amt_msat=3000, expiry_height=870_200)

                st_drop, h_drop, body_drop = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac1}:hold"}
                )
                assert st_drop == 503
                assert body_drop["error_code"] == "E_LN_UNAVAILABLE"
                assert "X-Valun-Proof" not in h_drop
                assert "X-Valun-Hold-Cancelled" not in h_drop
                assert exec_count[0] == 1
                assert lnd_state.invoices[ph1]["state"] == "SETTLED"
                assert lnd_state.settle_calls == 1
                assert ledger.is_l402_settling(ph1) is True
                assert ledger.get_stats()["gross_micro_calls"] == 0

                # Retry with `:hold` recovers exact cached delivery without re-executing!
                st_ok, h_ok, body_ok = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac1}:hold"}
                )
                assert st_ok == 200
                assert exec_count[0] == 1
                assert lnd_state.settle_calls == 1
                assert h_ok["X-Valun-Payment-Hash"] == ph1
                assert len(h_ok["X-Valun-Preimage"]) == 64
                assert hashlib.sha256(bytes.fromhex(h_ok["X-Valun-Preimage"])).hexdigest() == ph1
                assert body_ok["schema_sha256"] == EXTRACT.schema_sha256
                proof1 = verify_receipt_offline(
                    h_ok["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                )
                assert proof1["ok"] is True
                assert proof1["payload"]["payment_hash"] == ph1
                assert proof1["payload"]["custody_held_micro"] == 0
                assert proof1["payload"]["leaked_micro"] == 0

                # Third call is rejected as 409 E_L402_REPLAY
                st_rep, _, body_rep = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac1}:hold"}
                )
                assert st_rep == 409 and body_rep["error_code"] == "E_L402_REPLAY"

                # Case 2: Retry using the valid preimage learned from caller's wallet also recovers cleanly!
                drop_next[0] = True
                st_ch2, h_ch2, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
                assert st_ch2 == 402
                mac2, _ = parse_l402_www_auth(h_ch2["WWW-Authenticate"])
                ph2 = h_ch2["X-Valun-Payment-Hash"]
                lnd_state.accept_single_htlc(ph2, amt_msat=3000, expiry_height=870_200)

                st_drop2, _, _ = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac2}:hold"}
                )
                assert st_drop2 == 503
                assert exec_count[0] == 2
                preimage2 = ledger._db.execute(
                    "SELECT hold_preimage_hex FROM l402_payments WHERE payment_hash=?", (ph2,)
                ).fetchone()["hold_preimage_hex"]

                st_ok2, h_ok2, _ = raw_request(
                    server, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac2}:{preimage2}"}
                )
                assert st_ok2 == 200
                assert exec_count[0] == 2
                assert h_ok2["X-Valun-Preimage"] == preimage2
                assert ledger.get_stats()["gross_micro_calls"] == 2
                assert ledger.get_stats()["sats_settled_mainnet"] == 6
                assert ledger.get_stats()["replays_blocked"] == 1
                assert len(ledger._l402_locks) == 0


def test_settle_failure_before_lnd_apply_and_crash_before_settle_both_resume_without_rerun(tmp_path):
    """If settle fails transiently BEFORE reaching LND (or server crashes before settle), retry settles once."""
    db_path = tmp_path / "l402_crash_before_settle.db"
    lnd_state = RealisticLndState(block_height=870_000)

    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        orig_settle = backend.settle_invoice
        fail_before_apply = [2]  # Fail twice BEFORE calling LND, then succeed on 3rd attempt

        def flaky_settle(preimage_hex: str, *, expected_payment_hash_hex: str) -> None:
            if fail_before_apply[0] > 0:
                fail_before_apply[0] -= 1
                raise SubcentError("E_LN_UNAVAILABLE", "Transient network drop before reaching LND")
            orig_settle(preimage_hex, expected_payment_hash_hex=expected_payment_hash_hex)

        backend.settle_invoice = flaky_settle  # type: ignore[method-assign]
        exec_count = [0]

        with ClearingLedger(db_path) as ledger1:
            inv, _, mac_payload = _register_and_mint(
                ledger1, backend, EXTRACT, now_sec=int(time.time()), expiry_sec=600, amount_sats=3
            )
            real_now = int(lnd_state.invoices[inv.payment_hash_hex]["created_at"])
            lnd_state.accept_single_htlc(inv.payment_hash_hex, amt_msat=3000, expiry_height=870_200)

            def run_extract(a):
                exec_count[0] += 1
                return EXTRACT.execute(
                    a, resolver=HOOKS["resolver"], connect_fn=HOOKS["connect_fn"]
                )

            # Attempt 1: tool runs once, SQLite commits SETTLING, settle fails BEFORE reaching LND
            with pytest.raises(SubcentError) as exc1:
                ledger1.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex="hold",
                    backend=backend,
                    execute=run_extract,
                    endpoint=EXTRACT.path,
                    tool_name=EXTRACT.name,
                    transport="http",
                    args=ARGS["extract"],
                    schema=EXTRACT.output_schema,
                    now_sec=real_now + 5,
                )
            assert exc1.value.code == "E_LN_UNAVAILABLE"
            assert exec_count[0] == 1
            assert lnd_state.settle_calls == 0
            assert lnd_state.invoices[inv.payment_hash_hex]["state"] == "ACCEPTED"
            assert ledger1.is_l402_settling(inv.payment_hash_hex) is True

        # Simulate process restart with fresh ClearingLedger on same DB file!
        with ClearingLedger(db_path) as ledger2:
            def must_not_rerun(_a):
                exec_count[0] += 1
                raise AssertionError("must not double-execute tool on retry")

            # Attempt 2: still fails transiently before reaching LND; DB remains SETTLING
            with pytest.raises(SubcentError) as exc2:
                ledger2.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex="hold",
                    backend=backend,
                    execute=must_not_rerun,
                    endpoint=EXTRACT.path,
                    tool_name=EXTRACT.name,
                    transport="http",
                    args=ARGS["extract"],
                    schema=EXTRACT.output_schema,
                    now_sec=real_now + 10,
                )
            assert exc2.value.code == "E_LN_UNAVAILABLE"
            assert exec_count[0] == 1
            assert lnd_state.settle_calls == 0
            assert ledger2.is_l402_settling(inv.payment_hash_hex) is True

            # Attempt 3: LND reachable -> settles ACCEPTED HTLC once, transitions to SETTLED!
            res = ledger2.execute_l402_call(
                macaroon_payload=mac_payload,
                preimage_hex="hold",
                backend=backend,
                execute=must_not_rerun,
                endpoint=EXTRACT.path,
                tool_name=EXTRACT.name,
                transport="http",
                args=ARGS["extract"],
                schema=EXTRACT.output_schema,
                now_sec=real_now + 15,
            )
            assert res["ok"] is True
            assert exec_count[0] == 1
            assert lnd_state.settle_calls == 1
            assert lnd_state.sats_settled == 3
            assert lnd_state.invoices[inv.payment_hash_hex]["state"] == "SETTLED"
            assert ledger2.is_l402_settling(inv.payment_hash_hex) is False
            stats = ledger2.get_stats()
            assert stats["gross_micro_calls"] == 1
            assert stats["sats_settled_mainnet"] == 3
            assert stats["custody_held_micro"] == 0
            assert stats["leaked_micro"] == 0


def test_post_expiry_settling_recovery_over_http_and_mcp_never_pruned_and_pending_still_rejected(tmp_path):
    """After invoice/macaroon expires, SETTLING rows are NOT pruned and still recover over HTTP & MCP."""
    db_path = tmp_path / "l402_post_expiry_settling.db"
    lnd_state = RealisticLndState(block_height=870_000)

    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        orig_settle = backend.settle_invoice
        drop_after = [True]

        def settle_then_timeout(preimage_hex: str, *, expected_payment_hash_hex: str) -> None:
            orig_settle(preimage_hex, expected_payment_hash_hex=expected_payment_hash_hex)
            if drop_after[0]:
                raise TimeoutError("simulated socket timeout after LND settled")

        backend.settle_invoice = settle_then_timeout  # type: ignore[method-assign]
        exec_count = [0]

        def counted_extract(a, **kw):
            exec_count[0] += 1
            return EXTRACT.execute(a, **kw)

        with ClearingLedger(db_path) as ledger1:
            app1 = SubcentServerApp(ledger1, ln_backend=backend, **HOOKS)
            app1.routes = {**app1.routes, EXTRACT.path: (replace(EXTRACT, execute=counted_extract), "")}
            app1.tools = {**app1.tools, EXTRACT.name: replace(EXTRACT, execute=counted_extract)}
            with serving(create_http_server(app1, port=0)) as srv1:
                # 1. HTTP hold call enters SETTLING, LND settles, then times out
                st1, h1, _ = raw_request(srv1, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
                assert st1 == 402
                mac_http, _ = parse_l402_www_auth(h1["WWW-Authenticate"])
                ph_http = h1["X-Valun-Payment-Hash"]
                lnd_state.accept_single_htlc(ph_http, amt_msat=3000, expiry_height=870_200)
                st_to1, _, _ = raw_request(
                    srv1, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac_http}:hold"}
                )
                assert st_to1 == 408
                assert ledger1.is_l402_settling(ph_http) is True

                # 2. MCP hold call enters SETTLING, LND settles, then times out
                mcp_body = rpc("tools/call", name=EXTRACT.name, arguments=ARGS["extract"])
                st2, h2, _ = raw_request(
                    srv1, "/mcp", mcp_body, {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION, "X-Valun-Rail": "l402"}
                )
                assert st2 == 402
                mac_mcp, _ = parse_l402_www_auth(h2["WWW-Authenticate"])
                ph_mcp = h2["X-Valun-Payment-Hash"]
                lnd_state.accept_single_htlc(ph_mcp, amt_msat=3000, expiry_height=870_200)
                st_to2, _, _ = raw_request(
                    srv1,
                    "/mcp",
                    mcp_body,
                    {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION, "Authorization": f"L402 {mac_mcp}:hold"},
                )
                assert st_to2 == 408
                assert ledger1.is_l402_settling(ph_mcp) is True

                # 3. Unpaid PENDING hold invoice (must still be pruned & rejected past expiry!)
                st3, h3, _ = raw_request(srv1, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
                assert st3 == 402
                mac_pending, _ = parse_l402_www_auth(h3["WWW-Authenticate"])
                ph_pending = h3["X-Valun-Payment-Hash"]

            assert exec_count[0] == 2
            max_exp = max(
                lnd_state.invoices[ph]["created_at"] + lnd_state.invoices[ph]["expiry"]
                for ph in (ph_http, ph_mcp, ph_pending)
            )
            past_expiry = max_exp + 120

        # Restart with fresh ClearingLedger AFTER expiry!
        drop_after[0] = False
        past_expiry_ns = past_expiry * 1_000_000_000
        with ClearingLedger(db_path) as ledger2:
            # Pruning expired PENDING rows MUST delete ph_pending but NEVER delete SETTLING rows!
            pruned = ledger2.prune_expired_l402_pending(now_sec=past_expiry)
            assert pruned == 1
            assert ledger2.is_l402_settling(ph_http) is True
            assert ledger2.is_l402_settling(ph_mcp) is True

            def must_not_rerun(_a, **_kw):
                exec_count[0] += 1
                raise AssertionError("must not re-execute tool on post-expiry SETTLING recovery")

            app2 = SubcentServerApp(ledger2, ln_backend=backend, **HOOKS)
            app2.routes = {**app2.routes, EXTRACT.path: (replace(EXTRACT, execute=must_not_rerun), "")}
            app2.tools = {**app2.tools, EXTRACT.name: replace(EXTRACT, execute=must_not_rerun)}
            with serving(create_http_server(app2, port=0)) as srv2:
                with (
                    patch("server.lightning_rail.time.time_ns", return_value=past_expiry_ns),
                    patch("server.ledger.time.time_ns", return_value=past_expiry_ns),
                ):
                    # HTTP recovery succeeds past expiry!
                    st_http, h_http, body_http = raw_request(
                        srv2, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac_http}:hold"}
                    )
                    assert st_http == 200
                    assert body_http["schema_sha256"] == EXTRACT.schema_sha256
                    assert verify_receipt_offline(
                        h_http["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger2.server_pubkey_hex
                    )["ok"] is True

                    # MCP recovery succeeds past expiry!
                    st_mcp, h_mcp, body_mcp = raw_request(
                        srv2,
                        "/mcp",
                        mcp_body,
                        {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION, "Authorization": f"L402 {mac_mcp}:hold"},
                    )
                    assert st_mcp == 200
                    assert body_mcp["result"]["isError"] is False
                    assert verify_receipt_offline(
                        h_mcp["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger2.server_pubkey_hex
                    )["ok"] is True

                    # Expired PENDING macaroon is STILL strictly rejected with 401!
                    st_pend, _, body_pend = raw_request(
                        srv2, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac_pending}:hold"}
                    )
                    assert st_pend == 401 and body_pend["error_code"] == "E_L402_INVALID"

                    # Already-recovered (now SETTLED) expired macaroon is rejected, never delivered twice!
                    st_again, _, body_again = raw_request(
                        srv2, EXTRACT.path, ARGS["extract"], {"Authorization": f"L402 {mac_http}:hold"}
                    )
                    assert st_again == 401 and body_again["error_code"] == "E_L402_INVALID"

            assert exec_count[0] == 2
            stats = ledger2.get_stats()
            assert stats["gross_micro_calls"] == 2
            assert stats["sats_settled_mainnet"] == 6
            assert stats["custody_held_micro"] == 0
            assert stats["leaked_micro"] == 0


def test_settling_reconciles_cancelled_open_and_incomplete_coverage_on_lnd():
    """If LND canceled or reverted HTLC while in SETTLING, never settle or emit an unpaid receipt."""
    # Case 1: LND canceled HTLC after SETTLING commit -> retry transitions SETTLING -> CANCELLED
    lnd_state = RealisticLndState(block_height=870_000)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        orig_settle = backend.settle_invoice
        expire_on_settle = [True]

        def settle_after_lnd_canceled(preimage_hex: str, *, expected_payment_hash_hex: str) -> None:
            if expire_on_settle[0]:
                expire_on_settle[0] = False
                # Simulate HTLC expiring/cancelling on LND right before settle arrived
                lnd_state.invoices[expected_payment_hash_hex]["state"] = "CANCELED"
                for h in lnd_state.invoices[expected_payment_hash_hex]["htlcs"]:
                    h["state"] = "CANCELED"
            orig_settle(preimage_hex, expected_payment_hash_hex=expected_payment_hash_hex)

        backend.settle_invoice = settle_after_lnd_canceled  # type: ignore[method-assign]
        exec_count = [0]

        with ClearingLedger(":memory:") as ledger:
            inv, _, mac_payload = _register_and_mint(
                ledger, backend, AUDIT, now_sec=int(time.time()), expiry_sec=600, amount_sats=8
            )
            real_now = int(lnd_state.invoices[inv.payment_hash_hex]["created_at"])
            lnd_state.accept_single_htlc(inv.payment_hash_hex, amt_msat=8000, expiry_height=870_200)

            def run_audit(a):
                exec_count[0] += 1
                return AUDIT.execute(a, server_kp=ledger.server_kp)

            # First attempt: SETTLING persisted, then LND rejects settle because CANCELED -> E_LN_UNAVAILABLE
            with pytest.raises(SubcentError) as exc1:
                ledger.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex="hold",
                    backend=backend,
                    execute=run_audit,
                    endpoint=AUDIT.path,
                    tool_name=AUDIT.name,
                    transport="http",
                    args=ARGS["audit_diff"],
                    schema=AUDIT.output_schema,
                    now_sec=real_now + 5,
                )
            assert exc1.value.code == "E_LN_UNAVAILABLE"
            assert ledger.is_l402_settling(inv.payment_hash_hex) is True

            # Retry reconciles with LND CANCELED -> marks CANCELLED, clears cached payload, 0 sats billed
            with pytest.raises(SubcentError) as exc2:
                ledger.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex="hold",
                    backend=backend,
                    execute=Mock(side_effect=AssertionError("must not re-execute")),
                    endpoint=AUDIT.path,
                    tool_name=AUDIT.name,
                    transport="http",
                    args=ARGS["audit_diff"],
                    schema=AUDIT.output_schema,
                    now_sec=real_now + 10,
                )
            assert exc2.value.code == "E_L402_CANCELLED"
            assert exec_count[0] == 1
            assert lnd_state.sats_settled == 0
            row = ledger._db.execute(
                "SELECT status, hold_preimage_hex, receipt_fragment, response_json, receipt_json FROM l402_payments WHERE payment_hash=?",
                (inv.payment_hash_hex,),
            ).fetchone()
            assert row["status"] == "CANCELLED"
            assert row["hold_preimage_hex"] is None
            assert row["receipt_fragment"] is None
            assert row["response_json"] is None
            assert row["receipt_json"] is None
            assert ledger.get_stats()["gross_micro_calls"] == 0
            assert ledger.get_stats()["sats_settled_mainnet"] == 0

    # Case 2: LND reports OPEN or incomplete coverage while in SETTLING -> 402 E_PAYMENT_REQUIRED
    t0 = 1_800_000_000
    mock_backend = MockLightningBackend(hold_invoice=True)
    orig_mock_settle = mock_backend.settle_invoice
    mock_backend.settle_invoice = Mock(side_effect=SubcentError("E_LN_UNAVAILABLE", "down"))
    with ClearingLedger(":memory:") as ledger:
        inv, _, mac_payload = _register_and_mint(
            ledger, mock_backend, AUDIT, now_sec=t0, expiry_sec=600, amount_sats=8
        )
        mock_backend.accept_hold_htlc(inv.payment_hash_hex)
        with pytest.raises(SubcentError) as exc_down:
            ledger.execute_l402_call(
                macaroon_payload=mac_payload,
                preimage_hex="hold",
                backend=mock_backend,
                execute=lambda a: AUDIT.execute(a, server_kp=ledger.server_kp),
                endpoint=AUDIT.path,
                tool_name=AUDIT.name,
                transport="http",
                args=ARGS["audit_diff"],
                schema=AUDIT.output_schema,
                now_sec=t0 + 5,
            )
        assert exc_down.value.code == "E_LN_UNAVAILABLE"

        # Simulate HTLC reverting to OPEN, then incomplete coverage (MPP split)
        with patch.object(
            mock_backend,
            "lookup_invoice",
            return_value=InvoiceStatus(payment_hash_hex=inv.payment_hash_hex, state="OPEN"),
        ):
            with pytest.raises(SubcentError) as exc_open:
                ledger.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex="hold",
                    backend=mock_backend,
                    execute=Mock(side_effect=AssertionError("must not re-execute")),
                    endpoint=AUDIT.path,
                    tool_name=AUDIT.name,
                    transport="http",
                    args=ARGS["audit_diff"],
                    schema=AUDIT.output_schema,
                    now_sec=t0 + 10,
                )
            assert exc_open.value.code == "E_PAYMENT_REQUIRED"
            assert ledger.is_l402_settling(inv.payment_hash_hex) is True

        with patch.object(
            mock_backend,
            "lookup_invoice",
            return_value=InvoiceStatus(
                payment_hash_hex=inv.payment_hash_hex,
                state="ACCEPTED",
                coverage_msat=4000,
                accepted_htlc_count=2,
                min_htlc_expiry_height=870_200,
                block_height=870_000,
            ),
        ):
            with pytest.raises(SubcentError) as exc_cov:
                ledger.execute_l402_call(
                    macaroon_payload=mac_payload,
                    preimage_hex="hold",
                    backend=mock_backend,
                    execute=Mock(side_effect=AssertionError("must not re-execute")),
                    endpoint=AUDIT.path,
                    tool_name=AUDIT.name,
                    transport="http",
                    args=ARGS["audit_diff"],
                    schema=AUDIT.output_schema,
                    now_sec=t0 + 12,
                )
            assert exc_cov.value.code == "E_PAYMENT_REQUIRED"
            assert ledger.is_l402_settling(inv.payment_hash_hex) is True

        # Once full coverage is present and backend recovers, retry succeeds cleanly!
        mock_backend.settle_invoice = orig_mock_settle
        res_ok = ledger.execute_l402_call(
            macaroon_payload=mac_payload,
            preimage_hex="hold",
            backend=mock_backend,
            execute=Mock(side_effect=AssertionError("must not re-execute")),
            endpoint=AUDIT.path,
            tool_name=AUDIT.name,
            transport="http",
            args=ARGS["audit_diff"],
            schema=AUDIT.output_schema,
            now_sec=t0 + 15,
        )
        assert res_ok["ok"] is True
        assert mock_backend.get_invoice_state(inv.payment_hash_hex) == "SETTLED"


def test_settling_rejects_mismatched_args_transport_or_preimage_and_serializes_concurrent_retries():
    """Tampered retry args/transport/preimage are rejected without poisoning SETTLING; concurrent retries deliver once."""
    lnd_state = RealisticLndState(block_height=870_000)
    with realistic_lnd_server(lnd_state) as base_url:
        backend = LndLightningBackend(
            rest_url=base_url,
            macaroon_hex=lnd_state.mac_hex,
            hold_invoice=True,
        )
        orig_settle = backend.settle_invoice
        drop_once = [True]

        def settle_and_drop(preimage_hex: str, *, expected_payment_hash_hex: str) -> None:
            orig_settle(preimage_hex, expected_payment_hash_hex=expected_payment_hash_hex)
            if drop_once[0]:
                drop_once[0] = False
                raise SubcentError("E_LN_UNAVAILABLE", "Dropped after LND settle")

        backend.settle_invoice = settle_and_drop  # type: ignore[method-assign]
        exec_count = [0]

        def counted_audit(a, **kw):
            exec_count[0] += 1
            return AUDIT.execute(a, **kw)

        with ClearingLedger(":memory:") as ledger:
            app = SubcentServerApp(ledger, ln_backend=backend, **HOOKS)
            app.routes = {**app.routes, AUDIT.path: (replace(AUDIT, execute=counted_audit), "")}
            app.tools = {**app.tools, AUDIT.name: replace(AUDIT, execute=counted_audit)}
            with serving(create_http_server(app, port=0)) as server:
                st0, h0, _ = raw_request(server, AUDIT.path, ARGS["audit_diff"], {"X-Valun-Rail": "l402"})
                assert st0 == 402
                mac, _ = parse_l402_www_auth(h0["WWW-Authenticate"])
                ph = h0["X-Valun-Payment-Hash"]
                lnd_state.accept_single_htlc(ph, amt_msat=8000, expiry_height=870_200)

                st_drop, _, _ = raw_request(
                    server, AUDIT.path, ARGS["audit_diff"], {"Authorization": f"L402 {mac}:hold"}
                )
                assert st_drop == 503
                assert exec_count[0] == 1
                assert ledger.is_l402_settling(ph) is True

                # 1. Retry with DIFFERENT args -> 401 E_L402_INVALID, SETTLING preserved
                tampered_args = {**ARGS["audit_diff"], "diff": "--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a\n+b\n"}
                st_arg, h_arg, body_arg = raw_request(
                    server, AUDIT.path, tampered_args, {"Authorization": f"L402 {mac}:hold"}
                )
                assert st_arg == 401 and body_arg["error_code"] == "E_L402_INVALID"
                assert "X-Valun-Proof" not in h_arg
                assert ledger.is_l402_settling(ph) is True

                # 2. Retry with bogus preimage -> 401 E_L402_INVALID, SETTLING preserved
                st_badpre, _, body_badpre = raw_request(
                    server, AUDIT.path, ARGS["audit_diff"], {"Authorization": f"L402 {mac}:{'00' * 32}"}
                )
                assert st_badpre == 401 and body_badpre["error_code"] == "E_L402_INVALID"
                assert ledger.is_l402_settling(ph) is True

                # 3. Retry over wrong transport (MCP instead of HTTP) -> 401 E_L402_INVALID, SETTLING preserved
                mcp_body = rpc("tools/call", name=AUDIT.name, arguments=ARGS["audit_diff"])
                st_mcp, _, body_mcp = raw_request(
                    server,
                    "/mcp",
                    mcp_body,
                    {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION, "Authorization": f"L402 {mac}:hold"},
                )
                assert st_mcp == 401
                assert body_mcp["error"]["data"]["error_code"] == "E_L402_INVALID"
                assert ledger.is_l402_settling(ph) is True

                # 4. 8 concurrent legitimate retries: exactly 1 gets 200, 7 get 409 E_L402_REPLAY!
                def retry_hit(_):
                    return raw_request(
                        server, AUDIT.path, ARGS["audit_diff"], {"Authorization": f"L402 {mac}:hold"}
                    )

                with ThreadPoolExecutor(max_workers=8) as pool:
                    results = list(pool.map(retry_hit, range(8)))

                ok_res = [(s, h, b) for s, h, b in results if s == 200]
                rep_res = [(s, h, b) for s, h, b in results if s == 409]
                assert len(ok_res) == 1
                assert len(rep_res) == 7
                assert all(b["error_code"] == "E_L402_REPLAY" for _, _, b in rep_res)
                assert verify_receipt_offline(
                    ok_res[0][1]["X-Valun-Verify-Url"],
                    expected_server_pubkey_hex=ledger.server_pubkey_hex,
                )["ok"] is True
                assert exec_count[0] == 1
                assert lnd_state.settle_calls == 1
                assert len(ledger._l402_locks) == 0
                stats = ledger.get_stats()
                assert stats["gross_micro_calls"] == 1
                assert stats["sats_settled_mainnet"] == 8
                assert stats["replays_blocked"] == 7
                assert stats["custody_held_micro"] == 0
                assert stats["leaked_micro"] == 0


def test_legacy_l402_payments_table_migrates_atomically_to_support_settling(tmp_path):
    """Opening a pre-L2-04 SQLite DB (without SETTLING in CHECK or new columns) migrates cleanly."""
    db_path = tmp_path / "legacy_pre_l204.db"
    t0 = 1_800_000_000
    backend = MockLightningBackend(hold_invoice=True)
    inv_existing = backend.create_invoice(amount_sats=3, memo="legacy", expiry_sec=600, now_sec=t0)

    # Seed an exact pre-L2-04 l402_payments schema lacking 'SETTLING' and cached payload columns.
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """CREATE TABLE l402_payments(
                payment_hash TEXT PRIMARY KEY, endpoint TEXT NOT NULL, tool_name TEXT NOT NULL,
                protocol TEXT NOT NULL, transport TEXT NOT NULL CHECK(transport IN ('http','mcp')),
                payment_rail TEXT NOT NULL, amount_micro INTEGER NOT NULL, amount_sats INTEGER NOT NULL,
                hold_invoice INTEGER NOT NULL CHECK(hold_invoice IN (0,1)),
                status TEXT NOT NULL CHECK(status IN ('PENDING','SETTLED','CANCELLED')),
                bolt11 TEXT NOT NULL, hold_preimage_hex TEXT, schema_sha256 TEXT NOT NULL,
                input_sha256 TEXT, output_sha256 TEXT, receipt_fragment TEXT,
                created_at INTEGER NOT NULL, settled_at INTEGER,
                expires_at INTEGER,
                is_benchmark INTEGER NOT NULL DEFAULT 0 CHECK(is_benchmark IN (0,1))
            )"""
        )
        conn.execute(
            """INSERT INTO l402_payments(
                payment_hash, endpoint, tool_name, protocol, transport, payment_rail,
                amount_micro, amount_sats, hold_invoice, status, bolt11, hold_preimage_hex,
                schema_sha256, created_at, expires_at, is_benchmark
            ) VALUES(?,?,?,?,?,?,?,?,?,'PENDING',?,?,?,?,?,0)""",
            (
                inv_existing.payment_hash_hex, EXTRACT.path, EXTRACT.name, "l402", "http",
                inv_existing.payment_rail, EXTRACT.price_micro_usd, inv_existing.amount_sats,
                1, inv_existing.bolt11, inv_existing.preimage_hex, EXTRACT.schema_sha256,
                t0, inv_existing.expires_at,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    with ClearingLedger(db_path) as ledger:
        ddl = ledger._db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='l402_payments'"
        ).fetchone()[0]
        assert "'SETTLING'" in ddl
        cols = {r[1] for r in ledger._db.execute("PRAGMA table_info(l402_payments)").fetchall()}
        assert {"response_json", "receipt_json", "settling_at"} <= cols
        assert ledger._db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

        # Pre-existing PENDING row was preserved and can now enter SETTLING and complete to SETTLED!
        codec = L402MacaroonCodec(ledger.server_kp.secret_bytes)
        mac = codec.mint(
            payment_hash_hex=inv_existing.payment_hash_hex,
            endpoint=EXTRACT.path,
            tool_name=EXTRACT.name,
            amount_micro=EXTRACT.price_micro_usd,
            amount_sats=inv_existing.amount_sats,
            schema_sha256=EXTRACT.schema_sha256,
            payment_rail=inv_existing.payment_rail,
            hold=True,
            issued_at=t0,
            expires_at=inv_existing.expires_at,
        )
        mac_payload = codec.verify(
            mac,
            expected_endpoint=EXTRACT.path,
            expected_tool_name=EXTRACT.name,
            expected_amount_micro=EXTRACT.price_micro_usd,
            expected_schema_sha256=EXTRACT.schema_sha256,
            now_sec=t0 + 10,
        )
        backend.accept_hold_htlc(inv_existing.payment_hash_hex)
        orig_settle = backend.settle_invoice
        backend.settle_invoice = Mock(side_effect=SubcentError("E_LN_UNAVAILABLE", "temp"))
        with pytest.raises(SubcentError) as exc:
            ledger.execute_l402_call(
                macaroon_payload=mac_payload,
                preimage_hex="hold",
                backend=backend,
                execute=lambda a: EXTRACT.execute(
                    a, resolver=HOOKS["resolver"], connect_fn=HOOKS["connect_fn"]
                ),
                endpoint=EXTRACT.path,
                tool_name=EXTRACT.name,
                transport="http",
                args=ARGS["extract"],
                schema=EXTRACT.output_schema,
                now_sec=t0 + 10,
            )
        assert exc.value.code == "E_LN_UNAVAILABLE"
        assert ledger.is_l402_settling(inv_existing.payment_hash_hex) is True

        backend.settle_invoice = orig_settle
        res = ledger.execute_l402_call(
            macaroon_payload=mac_payload,
            preimage_hex="hold",
            backend=backend,
            execute=Mock(side_effect=AssertionError("must not re-execute")),
            endpoint=EXTRACT.path,
            tool_name=EXTRACT.name,
            transport="http",
            args=ARGS["extract"],
            schema=EXTRACT.output_schema,
            now_sec=t0 + 15,
        )
        assert res["ok"] is True
        assert backend.get_invoice_state(inv_existing.payment_hash_hex) == "SETTLED"
        assert ledger.get_stats()["gross_micro_calls"] == 1
        assert ledger.get_stats()["custody_held_micro"] == 0
        assert ledger.get_stats()["leaked_micro"] == 0
