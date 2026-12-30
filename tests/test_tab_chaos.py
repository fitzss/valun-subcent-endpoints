"""Concurrent voucher, delivery, settlement and snapshot invariants over HTTP."""

from collections import Counter
from dataclasses import replace

import pytest

from chaos_support import CLIENTS, burst, request, serving
from server.app import SubcentServerApp
from server.ledger import ClearingLedger
from server.tools import TOOLS_BY_NAME
from starter.python import TabClient
from test_wave2 import ARGS, HOOKS

EXTRACT = TOOLS_BY_NAME["extract"]
PRICE = EXTRACT.price_micro_usd


def tab_app(ledger: ClearingLedger) -> SubcentServerApp:
    return SubcentServerApp(
        ledger, resolver=HOOKS["resolver"], connect_fn=HOOKS["connect_fn"],
        dns_transport=HOOKS["dns_transport"], tls_probe_fn=HOOKS["tls_probe_fn"],
    )


def headers(client, seq):
    signed = client.sign_call(endpoint=EXTRACT.path, tool_name=EXTRACT.name, seq=seq,
                              amount_micro=PRICE, schema_sha256=EXTRACT.schema_sha256)
    if client.rail == "mpp":
        return client.build_mpp_headers(signed, cumulative_micro=PRICE)
    if client.rail == "x402":
        return client.build_x402_headers(signed)
    return client.build_tab_headers(signed)


def check_snapshot(reply, maximum):
    status, head, stats = reply
    assert status == 200 and head["Cache-Control"] == "no-store"
    paid = stats["gross_micro_calls"]
    assert 0 <= paid <= maximum
    assert stats["gross_volume_micro"] == paid * PRICE
    assert stats["calls_by_endpoint"][EXTRACT.path] == stats["calls_by_payment_rail"]["x402-testnet"] == paid
    assert stats["custody_held_micro"] == stats["leaked_micro"] == 0
    assert bool(stats["latest_proof_fragment"]) == bool(paid)
    assert stats["tabs_open"] + stats["tabs_settled"] == int(paid > 0)
    return stats


def test_stats_during_exact_cap_race_and_settlement(tmp_path):
    # Every sequence fits the window, even if the highest lands first.
    limit = 7
    client = TabClient(tab_cap_micro=limit * PRICE)
    signed = [headers(client, i + 1) for i in range(CLIENTS)]
    db = tmp_path / "tabs.db"
    with ClearingLedger(db) as ledger, serving(tab_app(ledger)) as server:
        def send(i):
            if i % 5 == 0:
                return request(server, "/stats")
            return request(server, EXTRACT.path, {"url": f"https://example.org/{i}"}, signed[i])

        paid = 0
        for i, reply in enumerate(burst(server, send)):
            if i % 5 == 0:
                check_snapshot(reply, limit)
                continue
            status, head, data = reply
            if status == 200:
                paid += 1
                assert head["X-Valun-Proof"].startswith("v1z.")
                assert data["schema_sha256"] == EXTRACT.schema_sha256
            else:
                assert (status, data["error_code"]) == (403, "E_TAB_CAP_EXCEEDED")
                assert data["leaked_micro"] == 0 and "X-Valun-Proof" not in head
        assert paid == limit

        snapshots = burst(server, lambda _: request(server, "/stats"))
        for reply in snapshots:
            stats = check_snapshot(reply, limit)
            assert stats["gross_micro_calls"] == limit and stats["tabs_open"] == 1
            assert stats == snapshots[0][2]

        tab = {"tab_id": client.tab_id}
        settled = burst(server, lambda _: request(server, "/v1/tabs/settle", tab))
        for status, head, data in settled:
            assert status == 200 and data == settled[0][2]
            assert data["calls_count"] == limit and data["total_micro"] == limit * PRICE
            assert data["proof_fragment"] == head["X-Valun-Proof"]

    with ClearingLedger(db) as ledger, serving(tab_app(ledger)) as server:
        assert request(server, "/v1/tabs/settle", tab)[2] == settled[0][2]
        status, _, data = request(server, EXTRACT.path, ARGS["extract"], signed[0])
        assert (status, data["error_code"]) == (409, "E_TAB_CLOSED")
        stats = check_snapshot(request(server, "/stats"), limit)
        assert stats["tabs_settled"] == 1 and stats["calls_batched_total"] == limit


@pytest.mark.parametrize("rail", ["mpp", "x402", "valun_tab"])
def test_one_charge_for_replayed_sequence_or_retried_action(rail):
    client = TabClient(rail=rail)
    retry = rail == "x402"
    signed = [headers(client, seq) for seq in range(1, (CLIENTS if retry else 1) + 1)]
    with ClearingLedger(":memory:") as ledger, serving(tab_app(ledger)) as server:
        def send(i):
            head = {**signed[i if retry else 0], "Idempotency-Key": "stable-action"}
            return request(server, EXTRACT.path, ARGS["extract"], head)

        replies = burst(server, send)
        assert Counter(s for s, _, _ in replies) == {200: 1, 409: CLIENTS - 1}
        proof = next(h["X-Valun-Proof"] for s, h, _ in replies if s == 200)
        for status, head, body in replies:
            if status == 409:
                assert "X-Valun-Proof" not in head and body["leaked_micro"] == 0
                assert body["error_code"] == ("E_RETRY_LOOP_DETECTED" if retry else "E_SEQ_REPLAY")
                if retry:
                    assert body["details"]["incremental_spend_micro"] == 0
                    assert body["details"]["prior_receipt_fragment"] == proof
        stats = check_snapshot(request(server, "/stats"), 1)
        assert stats["gross_micro_calls"] == 1
        assert stats["retry_loops_killed"] == (CLIENTS - 1 if retry else 0)
        assert stats["replays_blocked"] == (0 if retry else CLIENTS - 1)


def test_invalid_delivery_burst_does_not_consume_voucher():
    signed = headers(TabClient(tab_cap_micro=PRICE), 1)
    broken = replace(EXTRACT, execute=lambda args, **hooks: {"schema_sha256": EXTRACT.schema_sha256})
    with ClearingLedger(":memory:") as ledger, serving(tab_app(ledger)) as server:
        server.app.routes = {**server.app.routes, EXTRACT.path: (broken, "")}
        for status, head, body in burst(server, lambda _: request(server, EXTRACT.path, ARGS["extract"], signed)):
            assert (status, body["error_code"]) == (422, "E_DELIVERY_SCHEMA_MISMATCH")
            assert body["leaked_micro"] == body["custody_held_micro"] == 0
            assert "X-Valun-Proof" not in head
        check_snapshot(request(server, "/stats"), 0)
        server.app.routes[EXTRACT.path] = (EXTRACT, "")
        assert request(server, EXTRACT.path, ARGS["extract"], signed)[0] == 200
        assert check_snapshot(request(server, "/stats"), 1)["gross_micro_calls"] == 1
