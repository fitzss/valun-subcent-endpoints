"""Offline Base USDC races through the HTTP and SQLite boundaries."""

import sqlite3
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import replace

import pytest

from chaos_support import CLIENTS, burst, request, serving
from server.app import SubcentServerApp
from server.ledger import ClearingLedger
from server.lightning_rail import MockLightningBackend
from server.x402_rail import BASE_MAINNET_NETWORK, BASE_MAINNET_USDC_ASSET, MockX402Facilitator
from test_stage2_x402_base import EXTRACT, PAYER_ADDR, _b64_decode, _make_x402_signature_header
from test_wave2 import ARGS, HOOKS

PRICE = EXTRACT.price_micro_usd


@contextmanager
def base_service(db, facilitator):
    with ClearingLedger(db, benchmark_pubkeys=()) as ledger:
        app = SubcentServerApp(
            ledger, x402_backend=facilitator, ln_backend=MockLightningBackend(),
            btc_usd_price=50_000, **HOOKS,
        )
        with serving(app) as server:
            status, headers, _ = request(server, EXTRACT.path, ARGS["extract"])
            assert status == 402
            offer = _b64_decode(headers["PAYMENT-REQUIRED"])["accepts"][0]
            assert offer["network"] == BASE_MAINNET_NETWORK == "eip155:8453"
            assert offer["asset"] == BASE_MAINNET_USDC_ASSET
            assert int(offer["amount"]) == PRICE == 3000
            yield server, offer


def payment(offer, nonce, *, cap=PRICE, tab="chaos", payer=PAYER_ADDR):
    signature = _make_x402_signature_header(
        offer, nonce_tag=str(nonce), payer=payer, tab_id=tab, max_batch_micro=cap,
    )
    return {
        "PAYMENT-SIGNATURE": signature,
        "X-Valun-Tab-Cap-Micro": str(cap),
        "X-Valun-Schema-Sha256": EXTRACT.schema_sha256,
    }


def persisted(db):
    with closing(sqlite3.connect(db)) as conn:
        return (
            conn.execute("SELECT count(*) FROM x402_payments").fetchone()[0],
            conn.execute("SELECT count(*) FROM x402_idempotency").fetchone()[0],
            conn.execute("SELECT cap_micro,spent_micro FROM x402_spend_caps").fetchall(),
        )


@pytest.mark.parametrize("case,limit,status,code", [
    ("replay", 1, 409, "E_X402_REPLAY"),
    ("retry", 1, 409, "E_RETRY_LOOP_DETECTED"),
    ("cap", 2, 403, "E_TAB_CAP_EXCEEDED"),
])
def test_base_concurrent_admission(tmp_path, case, limit, status, code):
    db = tmp_path / "base.db"
    facilitator = MockX402Facilitator()
    with base_service(db, facilitator) as (server, offer):
        identical = payment(offer, 0)

        def send(i):
            headers = identical if case == "replay" else payment(offer, i, cap=limit * PRICE)
            args = {"url": f"https://example.org/{i}"} if case == "cap" else ARGS["extract"]
            if case == "retry":
                headers["Idempotency-Key"] = "extract-once"
            return request(server, EXTRACT.path, args, headers)

        replies = burst(server, send)
        assert Counter(s for s, _, _ in replies) == {200: limit, status: CLIENTS - limit}
        proofs = {h["X-Valun-Proof"] for s, h, _ in replies if s == 200}
        assert len(proofs) == limit
        for s, headers, body in replies:
            if s == 200:
                assert headers["X-Valun-Payment-Rail"] == "x402-mock"
                assert _b64_decode(headers["PAYMENT-RESPONSE"])["network"] == "eip155:8453"
                continue
            assert body["error_code"] == code
            assert body["leaked_micro"] == body["custody_held_micro"] == 0
            assert "X-Valun-Proof" not in headers and "PAYMENT-RESPONSE" not in headers
            if case == "retry":
                assert body["details"]["incremental_spend_micro"] == 0
                assert body["details"]["prior_receipt_fragment"] in proofs

        s, _, stats = request(server, "/stats")
        assert s == 200 and stats["gross_micro_calls"] == stats["calls_by_payment_rail"]["x402-mock"] == limit
        assert stats["gross_volume_micro"] == limit * PRICE
        assert stats["usdc_settled_base_mainnet_micro"] == stats["external_callers"]["calls"] == 0
        assert stats["replays_blocked"] == (CLIENTS - 1 if case == "replay" else 0)
        assert stats["retry_loops_killed"] == (CLIENTS - 1 if case == "retry" else 0)
    assert facilitator.verify_calls == facilitator.settle_calls == len(facilitator.settled_nonces) == limit
    assert persisted(db) == (limit, limit, [(limit * PRICE, limit * PRICE)])

    if case == "replay":
        # The database alone must reject a replay after process-local state is gone.
        fresh = MockX402Facilitator()
        with base_service(db, fresh) as (server, _):
            s, _, body = request(server, EXTRACT.path, ARGS["extract"], identical)
            assert (s, body["error_code"]) == (409, "E_X402_REPLAY")
            assert fresh.verify_calls == fresh.settle_calls == 0


@pytest.mark.parametrize("fault", ["schema", "verify", "settle"])
def test_base_concurrent_faults(tmp_path, fault):
    db = tmp_path / "base.db"
    facilitator = MockX402Facilitator(reject_verify=fault == "verify", reject_settle=fault == "settle")
    with base_service(db, facilitator) as (server, offer):
        if fault == "schema":
            broken = replace(EXTRACT, execute=lambda args, **hooks: {"wrong": True})
            server.app.routes = {**server.app.routes, EXTRACT.path: (broken, "")}

        def send(i):
            headers = payment(offer, i, payer=f"0x{i + 1:040x}")
            return request(server, EXTRACT.path, ARGS["extract"], headers)

        for status, headers, body in burst(server, send):
            if fault == "schema":
                assert (status, body["error_code"]) == (422, "E_DELIVERY_SCHEMA_MISMATCH")
                assert headers["X-Valun-Settlement-Skipped"] == "1"
            else:
                assert (status, body["error_code"]) == (401, "E_X402_INVALID")
            assert body["leaked_micro"] == body["custody_held_micro"] == 0
            assert "X-Valun-Proof" not in headers and "PAYMENT-RESPONSE" not in headers
        s, _, stats = request(server, "/stats")
        assert s == 200 and stats["gross_micro_calls"] == stats["gross_volume_micro"] == 0
        assert stats["latest_proof_fragment"] is None
    assert facilitator.verify_calls == CLIENTS
    assert facilitator.settle_calls == (CLIENTS if fault == "settle" else 0)
    assert not facilitator.settled_nonces
    assert persisted(db) == (0, 0, [])


# Keep protected failures executable with --runxfail. Only a reproduced,
# specific invariant violation qualifies for an expected failure.
class ProtectedRegression(AssertionError):
    pass


@pytest.mark.xfail(strict=True, raises=ProtectedRegression, reason="manual_review_only: unscoped cap")
def test_base_cap_below_price_without_tab():
    facilitator = MockX402Facilitator()
    with base_service(":memory:", facilitator) as (server, offer):
        headers = payment(offer, 0, tab=None, cap=PRICE - 1)
        status, _, body = request(server, EXTRACT.path, ARGS["extract"], headers)
    if status == 200 and len(facilitator.settled_nonces) == 1:
        raise ProtectedRegression("extract settled for 3000 despite an explicit 2999 cap without a tab")
    assert (status, body["error_code"]) == (403, "E_TAB_CAP_EXCEEDED")
    assert facilitator.verify_calls == facilitator.settle_calls == 0


@pytest.mark.xfail(strict=True, raises=ProtectedRegression, reason="manual_review_only: retained payer locks")
def test_base_rejected_payers_release_locks():
    facilitator = MockX402Facilitator(reject_verify=True)
    with base_service(":memory:", facilitator) as (server, offer):
        def send(i):
            headers = payment(offer, i, payer=f"0x{i + 1:040x}")
            return request(server, EXTRACT.path, ARGS["extract"], headers)

        for status, _, body in burst(server, send):
            assert (status, body["error_code"]) == (401, "E_X402_INVALID")
        assert facilitator.verify_calls == CLIENTS and facilitator.settle_calls == 0
        locks = server.app.ledger._x402_locks
    if len(locks) == CLIENTS and all(not lock.locked() for lock in locks.values()):
        raise ProtectedRegression(f"all {CLIENTS} rejected payer locks retained after shutdown")
    assert not locks


@pytest.mark.parametrize("case", ["cap", "retry", "replay"])
@pytest.mark.xfail(strict=True, raises=ProtectedRegression, reason="manual_review_only: cross-ledger admission")
def test_base_shared_database_admits_only_one_payment(tmp_path, monkeypatch, case):
    db = tmp_path / "shared.db"
    facilitator = MockX402Facilitator()
    verify = facilitator.verify
    gate = threading.Barrier(2, timeout=4)

    def concurrent_verify(*args):
        # Align both transactions just after admission. A future reservation
        # could reject the second caller early, so allow the first to finish.
        try:
            gate.wait()
        except threading.BrokenBarrierError:
            pass
        return verify(*args)

    monkeypatch.setattr(facilitator, "verify", concurrent_verify)
    with base_service(db, facilitator) as (first, offer), base_service(db, facilitator) as (second, _):
        common = payment(offer, 0)
        common["Idempotency-Key"] = "same-action"

        def send(i):
            headers = common if i == 0 or case == "replay" else payment(offer, i)
            if case == "retry":
                headers["Idempotency-Key"] = "same-action"
            args = {"url": f"https://example.org/{i}"} if case == "cap" else ARGS["extract"]
            return request((first, second)[i], EXTRACT.path, args, headers)

        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = sorted((s, body.get("error_code")) for s, _, body in pool.map(send, range(2)))

    observed = (replies, facilitator.settle_calls, len(facilitator.settled_nonces), persisted(db))
    one = (1, 1, [(PRICE, PRICE)])
    known = {
        "cap": ([(200, None), (200, None)], 2, 2, (2, 2, [(PRICE, 2 * PRICE)])),
        "retry": ([(200, None), (500, "E_INTERNAL")], 2, 2, one),
        "replay": ([(200, None), (401, "E_X402_INVALID")], 2, 1, one),
    }
    if observed == known[case]:
        raise ProtectedRegression(f"{case}: responses, settlement attempts, settled nonces, DB = {observed}")
    rejection = {"cap": (403, "E_TAB_CAP_EXCEEDED"), "retry": (409, "E_RETRY_LOOP_DETECTED"),
                 "replay": (409, "E_X402_REPLAY")}
    assert observed == ([(200, None), rejection[case]], 1, 1, one)
