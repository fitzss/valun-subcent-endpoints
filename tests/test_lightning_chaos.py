"""Offline Lightning races against loopback HTTP and a synthetic bcrt provider."""

from contextlib import contextmanager
from dataclasses import replace
from unittest.mock import Mock, patch

import pytest

from chaos_support import CLIENTS, burst, request, serving
from server._valun_loader import parse_bolt11
from server.app import SubcentServerApp
from server.errors import SubcentError
from server.ledger import ClearingLedger
from server.lightning_rail import DEFAULT_L402_PAID_GRACE_SEC, MockLightningBackend
from test_wave2 import ARGS, HOOKS
from test_wave_a_l402 import DOMAIN, EXTRACT, parse_l402_www_auth


@contextmanager
def lightning(*, hold=False, broken=False):
    backend = MockLightningBackend(hold_invoice=hold)
    backend.settle_invoice = Mock(wraps=backend.settle_invoice)
    backend.cancel_invoice = Mock(wraps=backend.cancel_invoice)
    execute = Mock(return_value={"broken": True}) if broken else Mock(wraps=EXTRACT.execute)
    with ClearingLedger(":memory:", benchmark_pubkeys=[]) as ledger:
        app = SubcentServerApp(ledger, ln_backend=backend, btc_usd_price=100_000, **HOOKS)
        app.routes = {**app.routes, EXTRACT.path: (replace(EXTRACT, execute=execute), "")}
        with serving(app) as server:
            yield server, backend, execute


def challenge(server):
    status, headers, _ = request(server, EXTRACT.path, ARGS["extract"], {"X-Valun-Rail": "l402"})
    assert status == 402 and headers["X-Valun-Payment-Rail"] == "l402-mock"
    macaroon, invoice = parse_l402_www_auth(headers["WWW-Authenticate"])
    return headers["X-Valun-Payment-Hash"], macaroon, invoice


def redeem(server, auth):
    return request(server, EXTRACT.path, ARGS["extract"], {"Authorization": auth})


def accounting(server, *, paid=0, replays=0, cancelled=0):
    status, _, stats = request(server, "/stats")
    assert status == 200
    assert stats["gross_micro_calls"] == stats["calls_by_payment_rail"]["l402-mock"] == paid
    assert stats["gross_volume_micro"] == paid * EXTRACT.price_micro_usd
    assert stats["replays_blocked"] == replays
    assert stats["hold_invoices_cancelled_on_fault"] == cancelled
    assert stats["custody_held_micro"] == stats["leaked_micro"] == stats["sats_settled_mainnet"] == 0
    assert bool(stats["latest_proof_fragment"]) == bool(paid)


@pytest.mark.parametrize("hold,broken", [(False, False), (True, False), (True, True)])
def test_identical_lightning_redemptions(hold, broken):
    with lightning(hold=hold, broken=broken) as (server, backend, execute):
        payment_hash, macaroon, _ = challenge(server)
        auth = f"L402 {macaroon}:{backend.simulate_pay(payment_hash)}"
        results = burst(server, lambda _: redeem(server, auth))

        assert sum(status == 409 for status, _, _ in results) == CLIENTS - 1
        for status, headers, data in results:
            if status == 409:
                assert data["error_code"] == ("E_L402_CANCELLED" if broken else "E_L402_REPLAY")
                assert "X-Valun-Hold-Cancelled" not in headers
            elif broken:
                assert (status, data["error_code"]) == (422, "E_DELIVERY_SCHEMA_MISMATCH")
                assert headers["X-Valun-Hold-Cancelled"] == "1"
            else:
                assert status == 200 and headers["X-Valun-Proof"].startswith("v1z.")
                assert headers["X-Valun-Payment-Hash"] == payment_hash
                continue
            assert "X-Valun-Proof" not in headers and "X-Valun-Preimage" not in headers
            assert data["leaked_micro"] == data["custody_held_micro"] == 0

        assert execute.call_count == 1
        assert backend.cancel_invoice.call_count == int(broken)
        assert backend.settle_invoice.call_count == int(hold and not broken)
        assert backend.get_invoice_state(payment_hash) == ("CANCELLED" if broken else "SETTLED")
        accounting(server, paid=int(not broken), replays=CLIENTS - 1, cancelled=int(broken))


def test_rejected_lightning_credentials_never_consume_invoice():
    with lightning() as (server, backend, execute):
        payment_hash, macaroon, _ = challenge(server)
        preimage = backend.simulate_pay(payment_hash)
        auth = f"L402 {macaroon}:{preimage}"
        cases = [
            (400, {"Authorization": "L402"}),
            (400, {"Authorization": f"L402 {macaroon}"}),
            (400, {"Authorization": auth + ":hold"}),
            (400, {"Authorization": auth[:-1]}),
            (400, {"Authorization": auth[:-1] + "z"}),
            (400, {"Authorization": auth, "authorization": auth}),
            (400, {"Authorization": auth, "Payment-Signature": "invalid"}),
            (400, {"Authorization": auth, "X-Valun-Seq": "1"}),
            (401, {"Authorization": f"L402 {macaroon}:hold"}),
            (401, {"Authorization": f"L402 {macaroon}:"}),
            (401, {"Authorization": f"L402 {macaroon}:{'00' * 32}"}),
            (401, {"Authorization": f"L402 {macaroon}.extra:{preimage}"}),
        ]
        results = burst(server, lambda i: request(
            server, EXTRACT.path, ARGS["extract"], cases[i % len(cases)][1]))
        for i, (status, headers, data) in enumerate(results):
            assert status == cases[i % len(cases)][0]
            assert data["error_code"] == ("E_HTTP402_INVALID" if status == 400 else "E_L402_INVALID")
            assert "X-Valun-Proof" not in headers and "X-Valun-Preimage" not in headers
            assert preimage not in str(data) and macaroon not in str(data)

        status, _, data = request(server, DOMAIN.path, ARGS[DOMAIN.name], {"Authorization": auth})
        assert (status, data["error_code"]) == (401, "E_L402_INVALID")
        assert execute.call_count == 0
        accounting(server)
        assert redeem(server, auth)[0] == 200
        accounting(server, paid=1)


def test_expired_at_exact_invoice_deadline():
    with lightning() as (server, backend, execute):
        payment_hash, macaroon, invoice = challenge(server)
        expires_at = parse_bolt11(invoice).expires_at
        preimage = backend.simulate_pay(payment_hash)
        bad_auth = f"L402 {macaroon}:{'00' * 32}"
        paid_auth = f"L402 {macaroon}:{preimage}"

        # Unpaid/invalid preimage at exact expires_at is strictly rejected with 401.
        with (
            patch("server.lightning_rail.time") as rail_clock,
            patch("server.ledger.time") as ledger_clock,
        ):
            rail_clock.time_ns.return_value = expires_at * 1_000_000_000
            ledger_clock.time_ns.return_value = expires_at * 1_000_000_000
            for status, headers, data in burst(server, lambda _: redeem(server, bad_auth)):
                assert (status, data["error_code"]) == (401, "E_L402_INVALID")
                assert "expired" in data["message"] and "X-Valun-Proof" not in headers
        assert execute.call_count == 0
        accounting(server)

        # Paid preimage past the bounded post-expiry grace window is strictly rejected with 401.
        past_grace_ns = (expires_at + DEFAULT_L402_PAID_GRACE_SEC + 1) * 1_000_000_000
        with (
            patch("server.lightning_rail.time") as rail_clock,
            patch("server.ledger.time") as ledger_clock,
        ):
            rail_clock.time_ns.return_value = past_grace_ns
            ledger_clock.time_ns.return_value = past_grace_ns
            for status, headers, data in burst(server, lambda _: redeem(server, paid_auth)):
                assert (status, data["error_code"]) == (401, "E_L402_INVALID")
                assert "expired" in data["message"] and "X-Valun-Proof" not in headers
        assert execute.call_count == 0
        accounting(server)

        # Paid preimage arriving at exact expires_at (F-HIGH-05 grace window) honors redemption once!
        with (
            patch("server.lightning_rail.time") as rail_clock,
            patch("server.ledger.time") as ledger_clock,
        ):
            rail_clock.time_ns.return_value = expires_at * 1_000_000_000
            ledger_clock.time_ns.return_value = expires_at * 1_000_000_000
            results = burst(server, lambda _: redeem(server, paid_auth))
        assert sum(status == 200 for status, _, _ in results) == 1
        assert sum(status == 409 for status, _, _ in results) == CLIENTS - 1
        for status, headers, data in results:
            if status == 200:
                assert headers["X-Valun-Proof"].startswith("v1z.")
                assert headers["X-Valun-Payment-Hash"] == payment_hash
            else:
                assert (status, data["error_code"]) == (409, "E_L402_REPLAY")
                assert "X-Valun-Proof" not in headers
        assert execute.call_count == 1
        accounting(server, paid=1, replays=CLIENTS - 1)


class UnconfirmedCancellation(AssertionError):
    pass


@pytest.mark.xfail(strict=True, raises=UnconfirmedCancellation,
                   reason="manual_review_only: a failed hold cancellation is reported as confirmed")
def test_cancel_rpc_failure_does_not_claim_success():
    with lightning(hold=True, broken=True) as (server, backend, execute):
        payment_hash, macaroon, _ = challenge(server)
        backend.accept_hold_htlc(payment_hash)
        backend.cancel_invoice.side_effect = SubcentError("E_LN_UNAVAILABLE", "Mock cancel failed")
        status, headers, _ = redeem(server, f"L402 {macaroon}:hold")
        assert status in (422, 503)
        assert execute.call_count == backend.cancel_invoice.call_count == 1
        assert backend.get_invoice_state(payment_hash) == "ACCEPTED"
        assert backend.settle_invoice.call_count == 0 and "X-Valun-Proof" not in headers
        status, _, stats = request(server, "/stats")
        assert status == 200 and stats["gross_micro_calls"] == stats["leaked_micro"] == 0
        if headers.get("X-Valun-Hold-Cancelled") == "1" or stats["hold_invoices_cancelled_on_fault"]:
            raise UnconfirmedCancellation("Provider still reports ACCEPTED after a failed cancel RPC")


class RetainedPaymentLocks(AssertionError):
    pass


def test_redeemed_payment_locks_are_released():
    with lightning() as (server, backend, _):
        for _ in range(8):
            payment_hash, macaroon, _ = challenge(server)
            auth = f"L402 {macaroon}:{backend.simulate_pay(payment_hash)}"
            assert redeem(server, auth)[0] == 200
        accounting(server, paid=8)
        retained = len(server.app.ledger._l402_locks)
        if retained:
            raise RetainedPaymentLocks(f"{retained} payment locks remain after eight completed calls")
