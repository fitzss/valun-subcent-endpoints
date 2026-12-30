"""Seeded offline regressions. All payment material is ephemeral and synthetic."""

import base64
import json
import random
import threading
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import pytest

from chaos_support import CLIENTS, burst, request
from scripts.bench_extract_tls import FakeSocket
from server import ssrf
from server._valun_loader import MAX_PROOF_BUNDLE_BYTES, decode_proof_fragment
from server.errors import SubcentError
from server.jcs_strict import strict_json_loads
from server.receipts import verify_receipt_offline
from starter.python import TabClient
from test_lightning_chaos import challenge, lightning, redeem
from test_tab_chaos import EXTRACT, PRICE, headers

SEED = 20261229


def check_stats(reply, private, wave, *, final=False):
    status, head, stats = reply
    assert status == 200 and head["Cache-Control"] == "no-store"
    assert stats["pii_present"] is stats["customer_secrets_present"] is False
    for name, value in stats.items():
        if isinstance(value, dict):
            assert all(type(n) is int and n >= 0 for n in value.values())
        elif name not in {"unit", "ok", "pii_present", "customer_secrets_present", "api_keys_required",
                          "latest_proof_fragment", "latest_verify_url", "server_pubkey_hex", "batch_compression"}:
            assert type(value) is int and value >= 0, name
    assert stats["custody_held_micro"] == stats["leaked_micro"] == stats["sats_settled_mainnet"] == 0
    public = json.dumps(stats)
    if stats["latest_proof_fragment"]:
        public += json.dumps(decode_proof_fragment(stats["latest_proof_fragment"]))
    if any(value in public for value in private):
        pytest.fail("Synthetic payment or request data appeared in /stats")

    calls = stats["gross_micro_calls"]
    rails = stats["calls_by_payment_rail"]
    for counts in (rails, stats["calls_by_protocol"], stats["calls_by_endpoint"]):
        assert sum(counts.values()) == calls
    assert stats["calls_by_endpoint"][EXTRACT.path] == calls
    assert stats["gross_volume_micro"] == calls * PRICE
    assert stats["card_30c_floor_micro"] == 300_000 * calls
    assert stats["mpp_50c_floor_micro"] == 500_000 * calls
    tickets = rails["l402-mock"] + int(rails["x402-testnet"] > 0)
    assert stats["effective_settlement_tickets"] == tickets
    assert stats["fees_saved_vs_card_30c_micro"] == 300_000 * (calls - tickets)
    assert stats["fees_saved_vs_mpp_50c_micro"] == 500_000 * (calls - tickets)
    for rail, group in (("l402-mock", "benchmark_ring"), ("x402-testnet", "external_callers")):
        n = rails[rail]
        assert wave - 1 <= n <= wave and (not final or n == wave)
        assert stats[group]["calls"] == n and stats[group]["volume_micro"] == n * PRICE
    assert bool(stats["latest_proof_fragment"]) == bool(calls)


def test_concurrent_dual_rail_replays_and_private_snapshots():
    rng = random.Random(SEED)
    client = TabClient(rail="x402", tab_id=rng.randbytes(16).hex())
    private = [client.tab_id, client.key_pair.pubkey.hex()]
    with lightning(hold=True) as (server, backend, _):
        for wave in range(1, 5):
            payment_hash, macaroon, invoice = challenge(server)
            backend.accept_hold_htlc(payment_hash)
            voucher = headers(client, wave)
            url = "https://example.org/" + rng.randbytes(16).hex()
            private.extend([macaroon, invoice, voucher["PAYMENT-SIGNATURE"], url])
            roles = ["l402"] * 24 + ["x402"] * 24 + ["stats"] * 16
            assert len(roles) == CLIENTS
            rng.shuffle(roles)

            def send(i):
                if roles[i] == "stats":
                    return request(server, "/stats")
                if roles[i] == "l402":
                    return redeem(server, f"L402 {macaroon}:hold")
                return request(server, EXTRACT.path, {"url": url}, voucher)

            outcomes: Counter[tuple[str, int]] = Counter()
            replies = burst(server, send)
            for role, (status, head, _) in zip(roles, replies, strict=True):
                if role == "l402" and status == 200:
                    assert len(head["X-Valun-Preimage"]) == 64
                    private.append(head["X-Valun-Preimage"])
            for role, reply in zip(roles, replies, strict=True):
                if role == "stats":
                    check_stats(reply, private, wave)
                    continue
                status, head, body = reply
                outcomes[role, status] += 1
                if status == 409:
                    assert body["error_code"] == ("E_L402_REPLAY" if role == "l402" else "E_SEQ_REPLAY")
                    assert "X-Valun-Proof" not in head and "X-Valun-Preimage" not in head
                else:
                    assert status == 200 and head["X-Valun-Proof"].startswith("v1z.")
            assert outcomes == {("l402", 200): 1, ("x402", 200): 1,
                                ("l402", 409): 23, ("x402", 409): 23}
            assert backend.settle_invoice.call_count == wave
            snapshot = request(server, "/stats")
            check_stats(snapshot, private, wave, final=True)
            assert snapshot[2]["replays_blocked"] == 46 * wave


def fragment(raw):
    compressed = zlib.compress(raw, wbits=-15)
    return "#proof=v1z." + base64.urlsafe_b64encode(compressed).rstrip(b"=").decode()


def test_malformed_receipt_encodings():
    rng = random.Random(SEED)
    for i in range(2048):
        tag = rng.randbytes(12).hex().encode()
        invalid_json = (
            b'{"schema":"' + tag + b'"',
            b'{"schema":"' + tag + b'",}',
            b'{"schema":"' + tag + b'","schema":null}',
            b'{"schema":"' + tag + b'\\ud800"}',
        )[i % 4]
        # The receipt wire format accepts JSON only. This CBOR map declares a
        # 32-byte text value but ends after 24 bytes.
        for raw in (invalid_json, b"\xa1fschemax\x20" + tag):
            with pytest.raises(SubcentError, match="E_BUNDLE_FORMAT"):
                verify_receipt_offline(fragment(raw))


def test_wire_and_inflated_size_boundaries():
    wire = b"{}" + b" " * (262144 - 2)
    assert strict_json_loads(wire) == {}
    with pytest.raises(SubcentError, match="E_PAYLOAD_TOO_LARGE"):
        strict_json_loads(wire + b" ")
    size = MAX_PROOF_BUNDLE_BYTES - len(b'{"schema":""}')
    data = b'{"schema":"' + b"a" * size + b'"}'
    assert decode_proof_fragment(fragment(data)) == {"schema": "a" * size}
    with pytest.raises(SubcentError, match="E_BUNDLE_FORMAT") as exc:
        verify_receipt_offline(fragment(data[:-2] + b'a"}'))
    assert getattr(exc.value.__cause__, "code", None) == "E_BUNDLE_TOO_LARGE"


def test_overlapping_partial_tls_reads(monkeypatch):
    # 16 simultaneous handshakes per batch, fixed length and chunked responses.
    gate = threading.Barrier(16, timeout=10)

    class PartialSocket(FakeSocket):
        width: int

        def recv_into(self, buf):
            return self.wire.readinto(memoryview(buf)[:self.width])

    class Context:
        def wrap_socket(self, tcp, *, server_hostname, suppress_ragged_eofs):
            assert suppress_ragged_eofs is False
            tcp.host = server_hostname
            i = int(server_hostname.split(".")[0])
            tcp.width = 1 + i % 17
            payload = str(SEED + i).encode()
            if i % 2:
                wire = b"Transfer-Encoding: chunked\r\n\r\n8\r\n" + payload + b"\r\n0\r\n\r\n"
            else:
                wire = b"Content-Length: 8\r\n\r\n" + payload
            wire = b"HTTP/1.1 200 OK\r\n" + wire
            if i % 3 == 1:
                wire = wire[:random.Random(SEED + i).randrange(1, len(wire))]
            tcp.wire.write(wire)
            tcp.wire.truncate()
            tcp.wire.seek(0)
            gate.wait()
            return tcp

    def fetch(i):
        limit = 7 if i % 3 == 2 else 8
        url = f"https://{i}.example.org/"
        def perform():
            return ssrf.safe_https_fetch(url, resolver=lambda *_: ["1.1.1.1"], max_bytes=limit)

        if i % 3 == 0:
            assert perform()["body"] == str(SEED + i).encode()
        else:
            with pytest.raises(SubcentError, match="E_UPSTREAM_FETCH_FAILED"):
                perform()

    monkeypatch.setattr(ssrf.socket, "socket", PartialSocket)
    monkeypatch.setattr(ssrf.ssl, "create_default_context", Context)
    with ThreadPoolExecutor(max_workers=gate.parties) as pool:
        list(pool.map(fetch, range(768)))
    assert ssrf._current_group is None
