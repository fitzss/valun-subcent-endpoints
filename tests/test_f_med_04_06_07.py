"""Regression tests for F-MED-04 (BigInt telemetry & price_micro_to_sats bounds), F-MED-06 (sliding 60s retry-loop window), and F-MED-07 (LNbits negative-amount guard, fail-closed LND states, worker trim + CSP hardening, and URL prefix parity)."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
import subprocess
import threading
from pathlib import Path
from unittest.mock import Mock

import pytest

from server import ENDPOINT_PRICES
from server._valun_loader import (
    KeyPair,
    decode_proof_fragment,
    domain_hash_jcs_sha256,
    encode_proof_fragment,
    schnorr_sign,
)
from server.app import SubcentServerApp, create_http_server
from server.errors import SubcentError
from server.jcs_strict import (
    MAX_INT,
    compute_action_ref,
    compute_schema_sha256,
    strict_jcs_bytes,
    strict_json_loads,
)
from server.ledger import ClearingLedger, DEFAULT_RETRY_WINDOW_SEC, sign_voucher
from server.lightning_rail import (
    LnbitsLightningBackend,
    LndLightningBackend,
    MockLightningBackend,
    price_micro_to_sats,
)
from server.receipts import (
    CALL_RECEIPT_SCHEMA,
    L402_RECEIPT_SCHEMA,
    TELEMETRY_RECEIPT_SCHEMA,
    build_receipt,
    fee_metrics,
    verify_receipt_offline,
)
from server.tools import TOOLS_BY_NAME, ToolSpec
from starter.python import TabClient
from test_wave_a_l402 import raw_request, serving

ROOT = Path(__file__).resolve().parents[1]
JS_MAX_SAFE_INTEGER = (1 << 53) - 1
MAX_VALID_TELEMETRY_CALLS = MAX_INT // 500_000  # 18_446_744_073_709


def _run_node_json(script: str, payload: dict) -> dict:
    """Execute a Node ESM snippet using strict_jcs_bytes / jcsBytes for exact BigInt round-trip."""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=ROOT,
        input=strict_jcs_bytes(payload).decode("utf-8"),
        text=True,
        encoding="utf-8",
        capture_output=True,
        check=True,
        timeout=30,
    )
    return strict_json_loads(proc.stdout)


def _verify_in_node_bigint_safe(verify_url: str, expected_pub: str) -> dict:
    script = """
    import { jcsBytes, strictJsonParse, verifyReceiptOffline } from './starter/node/crypto_core.mjs'
    let buf = ''
    for await (const c of process.stdin) buf += c
    const { url, pub } = strictJsonParse(buf)
    try {
      const out = verifyReceiptOffline(url, { expectedServerPubkeyHex: pub })
      process.stdout.write(jcsBytes({ ok: true, result: out }).toString('utf8'))
    } catch (e) {
      process.stdout.write(jcsBytes({ ok: false, code: e?.code ?? e?.message ?? 'ERROR' }).toString('utf8'))
    }
    """
    return _run_node_json(script, {"url": verify_url, "pub": expected_pub})


def _make_telemetry_payload(
    *,
    calls_by_endpoint: dict[str, int],
    calls_by_protocol: dict[str, int],
    tabs_open: int = 0,
    tabs_settled: int = 0,
    calls_batched_total: int = 0,
) -> dict:
    gross_calls = sum(calls_by_endpoint.values())
    assert gross_calls == sum(calls_by_protocol.values())
    volume = sum(ENDPOINT_PRICES[k] * v for k, v in calls_by_endpoint.items())
    l402_calls = calls_by_protocol.get("l402", 0)
    tickets = tabs_open + tabs_settled + l402_calls
    fees = fee_metrics(gross_calls, tickets)
    return {
        "unit": "USD_MICRO",
        "custody_held_micro": 0,
        "leaked_micro": 0,
        "gross_micro_calls": gross_calls,
        "gross_volume_micro": volume,
        "tabs_open": tabs_open,
        "tabs_settled": tabs_settled,
        "calls_batched_total": calls_batched_total,
        "retry_loops_killed": 0,
        "replays_blocked": 0,
        "ssrf_blocked": 0,
        "card_30c_floor_micro": fees["gross_card_30c_floor_avoided_micro"],
        "mpp_50c_floor_micro": fees["gross_mpp_50c_floor_avoided_micro"],
        "valun_per_call_fee_micro": 0,
        "effective_settlement_tickets": tickets,
        **fees,
        "calls_by_endpoint": calls_by_endpoint,
        "calls_by_protocol": calls_by_protocol,
        "batch_compression": f"{calls_batched_total} -> {tabs_settled}",
    }


def _sign_raw_bundle(schema: str, payload: dict, kp: KeyPair) -> str:
    """Sign a bundle directly (bypassing build_receipt checks) to test verifier rejection paths."""
    digest = domain_hash_jcs_sha256(schema, payload)
    bundle = {
        "schema": schema,
        "payload": payload,
        "evidence_hash": digest.hex(),
        "server_pubkey_hex": kp.pubkey.hex(),
        "signature_hex": schnorr_sign(digest, kp.secret_bytes, kp.pubkey).hex(),
    }
    return "https://valun.tech/verify/#proof=" + encode_proof_fragment(bundle, compress=True)


# ---------------------------------------------------------------------------
# F-MED-04: price_micro_to_sats MAX_INT bounds & BigInt telemetry parity
# ---------------------------------------------------------------------------


def test_f_med_04_price_micro_to_sats_bounds_and_ceiling():
    # Standard exact ceiling conversions (zero floats).
    assert price_micro_to_sats(3000, 100_000) == 3
    assert price_micro_to_sats(4000, 100_000) == 4
    assert price_micro_to_sats(8000, 100_000) == 8
    assert price_micro_to_sats(3000, 80_000) == 4

    # Sub-satoshi ceiling floor clamps at 1 sat.
    assert price_micro_to_sats(1, 100_000) == 1
    assert price_micro_to_sats(999, 100_000) == 1
    assert price_micro_to_sats(1000, 100_000) == 1
    assert price_micro_to_sats(1001, 100_000) == 2
    assert price_micro_to_sats(1, MAX_INT) == 1

    # Exact MAX_INT upper-bound boundary checks (0 < amount_sats <= MAX_INT).
    assert price_micro_to_sats(MAX_INT, 100) == MAX_INT
    max_at_1 = MAX_INT // 100
    assert price_micro_to_sats(max_at_1, 1) == max_at_1 * 100 <= MAX_INT
    with pytest.raises(SubcentError) as exc_info:
        price_micro_to_sats(max_at_1 + 1, 1)
    assert exc_info.value.code == "E_INVALID_INPUT"

    # Dossier F-MED-04 case: price_micro_usd = MAX_INT, btc_usd_price = 1 -> 922_337_203_685_477_580_700 > MAX_INT.
    with pytest.raises(SubcentError) as exc_info:
        price_micro_to_sats(MAX_INT, 1)
    assert exc_info.value.code == "E_INVALID_INPUT"

    # Ceiling rounding boundary at btc_usd_price = 99 and 50.
    p_max_99 = (MAX_INT * 99) // 100
    assert 0 < price_micro_to_sats(p_max_99, 99) <= MAX_INT
    with pytest.raises(SubcentError, match="E_INVALID_INPUT"):
        price_micro_to_sats(p_max_99 + 1, 99)
    with pytest.raises(SubcentError, match="E_INVALID_INPUT"):
        price_micro_to_sats(MAX_INT, 99)

    assert price_micro_to_sats(MAX_INT // 2, 50) == MAX_INT - 1
    with pytest.raises(SubcentError, match="E_INVALID_INPUT"):
        price_micro_to_sats(MAX_INT // 2 + 1, 50)

    # Invalid input types & out-of-range inputs rejected fail-closed.
    for bad in (0, -1, True, False, 1.5, "3000", None, MAX_INT + 1):
        with pytest.raises(SubcentError, match="E_INVALID_INPUT"):
            price_micro_to_sats(bad, 100_000)  # type: ignore[arg-type]
        with pytest.raises(SubcentError, match="E_INVALID_INPUT"):
            price_micro_to_sats(3000, bad)  # type: ignore[arg-type]


def test_f_med_04_l402_challenge_rejects_sats_overflow_before_creating_invoice():
    class CountingBackend(MockLightningBackend):
        def __init__(self):
            super().__init__(hold_invoice=False)
            self.create_calls = 0

        def create_invoice(self, **kwargs):
            self.create_calls += 1
            return super().create_invoice(**kwargs)

    out_schema = {
        "type": "object",
        "properties": {"ok": {"type": "boolean"}},
        "required": ["ok"],
        "additionalProperties": False,
    }
    schema_pin = compute_schema_sha256(out_schema)
    descriptor = {
        "name": "mega_tool",
        "description": "Overflow price boundary fixture",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "outputSchema": out_schema,
        "annotations": {
            "price_micro_usd": MAX_INT,
            "unit": "USD_MICRO",
            "custody_held_micro": 0,
            "schema_sha256": schema_pin,
        },
    }
    spec = ToolSpec(
        name="mega_tool",
        path="/v1/mega-tool",
        price_micro_usd=MAX_INT,
        output_schema=out_schema,
        schema_sha256=schema_pin,
        descriptor=descriptor,
        descriptor_sha256=compute_schema_sha256(descriptor),
        execute=lambda _args: {"ok": True},
    )

    backend = CountingBackend()
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(
            ledger,
            custom_spec=spec,
            tab_cap_micro=MAX_INT,
            ln_backend=backend,
            btc_usd_price=1,
        )
        with serving(create_http_server(app, port=0)) as server:
            status, headers, data = raw_request(
                server, spec.path, {}, {"X-Valun-Rail": "l402"}
            )
            assert status == 400
            assert data["error_code"] == "E_INVALID_INPUT"
            assert data["custody_held_micro"] == 0
            assert data["leaked_micro"] == 0
            assert headers.get("X-Valun-Custody-Micro") == "0"
            assert backend.create_calls == 0

    # At btc_usd_price=100, price_micro_to_sats(MAX_INT, 100) == MAX_INT: L402 receipt verifies in both Python and Node.
    kp = KeyPair.from_seed(b"f-med-04-l402-max-int")
    amount_sats = price_micro_to_sats(MAX_INT, 100)
    assert amount_sats == MAX_INT
    l402_payload = {
        "unit": "USD_MICRO",
        "custody_held_micro": 0,
        "leaked_micro": 0,
        "payment_hash": hashlib.sha256(b"ph-max-int").hexdigest(),
        "input_sha256": hashlib.sha256(b"{}").hexdigest(),
        "output_sha256": hashlib.sha256(b'{"ok":true}').hexdigest(),
        "schema_sha256": schema_pin,
        "endpoint": "/v1/mega-tool",
        "tool_name": "mega_tool",
        "rail": "l402",
        "protocol": "l402",
        "transport": "http",
        "payment_rail": "l402-mock",
        "amount_micro": MAX_INT,
        "amount_sats": amount_sats,
        "hold_invoice": False,
        "created_at": 1_750_000_000,
    }
    receipt = build_receipt(L402_RECEIPT_SCHEMA, l402_payload, kp)
    py_verified = verify_receipt_offline(
        receipt["verify_url"], expected_server_pubkey_hex=kp.pubkey.hex()
    )
    node_verified = _verify_in_node_bigint_safe(receipt["verify_url"], kp.pubkey.hex())
    assert node_verified["ok"] is True, node_verified
    assert node_verified["result"]["bundle"] == py_verified["bundle"]
    assert node_verified["result"]["payload"]["amount_sats"] == MAX_INT


def test_f_med_04_telemetry_20b_and_max_int_python_to_node_and_node_to_python():
    kp = KeyPair.from_seed(b"f-med-04-telemetry-bigint")
    pub_hex = kp.pubkey.hex()

    cases = [
        # Exact first call count where calls * 500_000 > Number.MAX_SAFE_INTEGER.
        (
            "threshold_18_014_398_510",
            _make_telemetry_payload(
                calls_by_endpoint={"/v1/extract": 18_014_398_510},
                calls_by_protocol={"x402": 18_014_398_510},
                tabs_settled=18_015,
                calls_batched_total=18_014_398_510,
            ),
        ),
        # Dossier F-MED-04 / 06_schema_math_overflow 20B-call telemetry receipt.
        (
            "20b_calls_dossier",
            _make_telemetry_payload(
                calls_by_endpoint={"/v1/extract": 20_000_000_000},
                calls_by_protocol={"x402": 20_000_000_000},
                tabs_settled=20_000,
                calls_batched_total=20_000_000_000,
            ),
        ),
        # 35B calls across all 3 endpoints & mixed protocols (all 4 fee metrics > Number.MAX_SAFE_INTEGER).
        (
            "35b_mixed_all_fees_above_safe_int",
            _make_telemetry_payload(
                calls_by_endpoint={
                    "/v1/extract": 15_000_000_000,
                    "/v1/verify-domain": 10_000_000_000,
                    "/v1/audit-diff": 10_000_000_000,
                },
                calls_by_protocol={
                    "x402": 20_000_000_000,
                    "mpp": 10_000_000_000,
                    "l402": 5_000_000_000,
                },
                tabs_open=10_000,
                tabs_settled=20_000,
                calls_batched_total=20_000_000_000,
            ),
        ),
        # 10B settled tabs + 10B open tabs: both s * 1_000_000 and o * 1_000_000 exceed Number.MAX_SAFE_INTEGER.
        (
            "10b_settled_10b_open_tabs",
            _make_telemetry_payload(
                calls_by_endpoint={"/v1/verify-domain": 20_000_000_000},
                calls_by_protocol={"valun_tab": 20_000_000_000},
                tabs_open=10_000_000_000,
                tabs_settled=10_000_000_000,
                calls_batched_total=10_000_000_000,
            ),
        ),
        # Exact MAX_INT telemetry ceiling: volume (147.57e15) and all 4 fees exceed Number.MAX_SAFE_INTEGER.
        (
            "max_int_ceiling",
            _make_telemetry_payload(
                calls_by_endpoint={"/v1/audit-diff": MAX_VALID_TELEMETRY_CALLS},
                calls_by_protocol={"x402": MAX_VALID_TELEMETRY_CALLS},
                tabs_settled=18_446_745,
                calls_batched_total=MAX_VALID_TELEMETRY_CALLS,
            ),
        ),
    ]

    for label, payload in cases:
        assert payload["gross_mpp_50c_floor_avoided_micro"] > JS_MAX_SAFE_INTEGER, label
        assert payload["gross_mpp_50c_floor_avoided_micro"] <= MAX_INT, label

        # Python builds & verifies -> Node verifies exact same proof fragment.
        receipt = build_receipt(TELEMETRY_RECEIPT_SCHEMA, payload, kp)
        py_verified = verify_receipt_offline(
            receipt["verify_url"], expected_server_pubkey_hex=pub_hex
        )
        assert py_verified["ok"] is True
        assert py_verified["payload"]["custody_held_micro"] == 0
        assert py_verified["payload"]["leaked_micro"] == 0

        node_verified = _verify_in_node_bigint_safe(receipt["verify_url"], pub_hex)
        assert node_verified["ok"] is True, f"{label}: Node rejected valid Python receipt: {node_verified}"
        assert node_verified["result"]["zero_rpc"] is True
        assert node_verified["result"]["bundle"] == py_verified["bundle"]

    # Reverse direction: Node builds & signs 20B-call and MAX_INT-ceiling receipts -> Python verifies.
    node_build_script = """
    import { buildReceipt, feeMetrics, generateKeyPair, jcsBytes, strictJsonParse, TELEMETRY } from './starter/node/crypto_core.mjs'
    let buf = ''
    for await (const c of process.stdin) buf += c
    const { cases } = strictJsonParse(buf)
    const kp = generateKeyPair(Buffer.from('f-med-04-node-signer'))
    const results = cases.map(payload => {
      const fees = feeMetrics(payload.gross_micro_calls, payload.effective_settlement_tickets)
      const signed = buildReceipt(TELEMETRY, { ...payload, ...fees }, kp)
      return { verify_url: signed.verify_url, bundle: signed.bundle }
    })
    process.stdout.write(jcsBytes({ pub: kp.pubkeyHex, results }).toString('utf8'))
    """
    node_signed = _run_node_json(
        node_build_script,
        {"cases": [cases[1][1], cases[4][1]]},
    )
    for item in node_signed["results"]:
        py_checked = verify_receipt_offline(
            item["verify_url"], expected_server_pubkey_hex=node_signed["pub"]
        )
        assert py_checked["ok"] is True
        assert py_checked["bundle"] == item["bundle"]
        assert py_checked["payload"]["custody_held_micro"] == 0
        assert py_checked["payload"]["leaked_micro"] == 0


def test_f_med_04_telemetry_precision_tamper_and_max_int_overflow_rejected_both_runtimes():
    kp = KeyPair.from_seed(b"f-med-04-tamper")
    pub_hex = kp.pubkey.hex()

    # 1. +1 tamper above 2^53 (would collide in IEEE-754 float: 10000000000000000 === 10000000000000001).
    tampered_fee = _make_telemetry_payload(
        calls_by_endpoint={"/v1/extract": 20_000_000_000},
        calls_by_protocol={"x402": 20_000_000_000},
        tabs_settled=20_000,
        calls_batched_total=20_000_000_000,
    )
    tampered_fee["gross_mpp_50c_floor_avoided_micro"] += 1
    tampered_fee["mpp_50c_floor_micro"] += 1
    url_tampered_fee = _sign_raw_bundle(TELEMETRY_RECEIPT_SCHEMA, tampered_fee, kp)

    # 2. +1 tamper on gross_volume_micro above 2^53 (147_573_952_589_672_001).
    tampered_vol = _make_telemetry_payload(
        calls_by_endpoint={"/v1/audit-diff": MAX_VALID_TELEMETRY_CALLS},
        calls_by_protocol={"x402": MAX_VALID_TELEMETRY_CALLS},
        tabs_settled=18_446_745,
        calls_batched_total=MAX_VALID_TELEMETRY_CALLS,
    )
    tampered_vol["gross_volume_micro"] += 1
    url_tampered_vol = _sign_raw_bundle(TELEMETRY_RECEIPT_SCHEMA, tampered_vol, kp)

    # 3. Overflow past MAX_INT: calls = MAX_INT // 500_000 + 1 -> gross_mpp_50c = 9_223_372_036_855_000_000 > MAX_INT.
    overflow_calls = MAX_VALID_TELEMETRY_CALLS + 1
    overflow_payload = _make_telemetry_payload(
        calls_by_endpoint={"/v1/extract": overflow_calls},
        calls_by_protocol={"x402": overflow_calls},
        tabs_settled=18_446_745,
        calls_batched_total=overflow_calls,
    )
    assert overflow_payload["gross_mpp_50c_floor_avoided_micro"] > MAX_INT
    url_overflow = _sign_raw_bundle(TELEMETRY_RECEIPT_SCHEMA, overflow_payload, kp)

    for label, url in (
        ("tampered_fee_plus_1_above_2p53", url_tampered_fee),
        ("tampered_vol_plus_1_above_2p53", url_tampered_vol),
        ("overflow_above_max_int", url_overflow),
    ):
        with pytest.raises(SubcentError) as py_exc:
            verify_receipt_offline(url, expected_server_pubkey_hex=pub_hex)
        assert py_exc.value.code == "E_BUNDLE_FORMAT", label

        node_res = _verify_in_node_bigint_safe(url, pub_hex)
        assert node_res == {"ok": False, "code": "E_BUNDLE_FORMAT"}, (label, node_res)


def test_f_med_04_fee_metrics_cross_runtime_parity_and_invalid_inputs():
    pairs = [
        (0, 0),
        (1, 0),
        (1, 1),
        (5, 10),
        (32, 1),
        (18_014_398_509, 0),
        (18_014_398_510, 0),
        (20_000_000_000, 20_000),
        (35_000_000_000, 35_000),
        (MAX_VALID_TELEMETRY_CALLS, 18_446_745),
        (MAX_VALID_TELEMETRY_CALLS, MAX_VALID_TELEMETRY_CALLS + 100),
    ]
    script = """
    import { feeMetrics, jcsBytes, strictJsonParse } from './starter/node/crypto_core.mjs'
    let buf = ''
    for await (const c of process.stdin) buf += c
    const { pairs } = strictJsonParse(buf)
    const valid = pairs.map(([c, t]) => feeMetrics(c, t))
    const invalidCodes = []
    for (const [c, t] of [[-1, 0], [0, -1], [1.5, 0], [9007199254740992, 0], [1n << 63n, 0], ['1', 0], [true, 0]]) {
      try {
        feeMetrics(c, t)
        invalidCodes.push('UNEXPECTED_OK')
      } catch (e) {
        invalidCodes.push(e?.code ?? 'NO_CODE')
      }
    }
    process.stdout.write(jcsBytes({ valid, invalidCodes }).toString('utf8'))
    """
    node_out = _run_node_json(script, {"pairs": [[c, t] for c, t in pairs]})
    for (calls, tickets), node_fees in zip(pairs, node_out["valid"], strict=True):
        assert node_fees == fee_metrics(calls, tickets)
    assert node_out["invalidCodes"] == ["E_INVALID_INPUT"] * 7


# ---------------------------------------------------------------------------
# F-MED-06: Sliding 60-second retry-loop deduplication across minute boundaries
# ---------------------------------------------------------------------------

_F_MED_06_SCHEMA = {
    "type": "object",
    "properties": {"v": {"type": "integer"}},
    "required": ["v"],
    "additionalProperties": False,
}
_F_MED_06_SCHEMA_PIN = compute_schema_sha256(_F_MED_06_SCHEMA)


def _sign_f_med_06_voucher(
    kp: KeyPair,
    seq: int,
    *,
    tab_id: str = "tab-f-med-06",
    endpoint: str = "/v1/extract",
    tool_name: str = "extract",
    amount_micro: int = 3000,
    rail: str = "valun_tab",
    tab_cap_micro: int = 500_000,
) -> dict:
    return sign_voucher(
        kp,
        {
            "tab_id": tab_id,
            "seq": seq,
            "tab_cap_micro": tab_cap_micro,
            "endpoint": endpoint,
            "tool_name": tool_name,
            "amount_micro": amount_micro,
            "rail": rail,
            "network": "valun:subcent-testnet",
            "expected_schema_sha256": _F_MED_06_SCHEMA_PIN,
            "issued_at": 1_800_000_000,
        },
    )


def test_f_med_06_minute_boundary_59_to_00_blocks_implicit_retry_and_allows_at_60s():
    assert DEFAULT_RETRY_WINDOW_SEC == 60
    t59 = 1_800_000_059
    t60 = 1_800_000_060
    args = {"url": "https://example.org/retry-target"}

    # Confirm the underlying fixed-bucket action_ref differs across :59 -> :00 (BACKEND-06 trigger).
    assert compute_action_ref("/v1/extract", args, now_sec=t59) != compute_action_ref(
        "/v1/extract", args, now_sec=t60
    )

    payer = KeyPair.from_seed(b"f-med-06-boundary-payer")
    calls_made = 0

    def tool(_args):
        nonlocal calls_made
        calls_made += 1
        return {"v": calls_made}

    with ClearingLedger(":memory:") as ledger:
        first = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 1),
            execute=tool,
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            now_sec=t59,
        )
        assert calls_made == 1
        assert first["custody_held_micro"] == 0
        assert first["leaked_micro"] == 0

        # 1 second later across :59 -> :00 minute boundary (dt = 1 < 60): MUST be blocked.
        with pytest.raises(SubcentError) as exc_00:
            ledger.record_paid_call(
                _sign_f_med_06_voucher(payer, 2),
                execute=tool,
                endpoint="/v1/extract",
                tool_name="extract",
                args=args,
                schema=_F_MED_06_SCHEMA,
                now_sec=t60,
            )
        assert exc_00.value.code == "E_RETRY_LOOP_DETECTED"
        assert exc_00.value.http_status == 409
        assert exc_00.value.details == {
            "action_ref": first["action_ref"],
            "prior_seq": 1,
            "prior_receipt_fragment": first["proof_fragment"],
            "prior_response": {"v": 1},
            "incremental_spend_micro": 0,
        }
        decoded = decode_proof_fragment(exc_00.value.details["prior_receipt_fragment"])
        assert decoded["payload"]["action_ref"] == exc_00.value.details["action_ref"]
        assert calls_made == 1

        # 59 seconds later (dt = 59 < 60, inclusive upper edge of sliding window): MUST still be blocked.
        with pytest.raises(SubcentError) as exc_59s:
            ledger.record_paid_call(
                _sign_f_med_06_voucher(payer, 2),
                execute=tool,
                endpoint="/v1/extract",
                tool_name="extract",
                args=args,
                schema=_F_MED_06_SCHEMA,
                now_sec=t59 + 59,
            )
        assert exc_59s.value.code == "E_RETRY_LOOP_DETECTED"
        assert exc_59s.value.details["prior_seq"] == 1
        assert exc_59s.value.details["incremental_spend_micro"] == 0
        assert calls_made == 1

        stats_mid = ledger.get_stats()
        assert stats_mid["gross_micro_calls"] == 1
        assert stats_mid["gross_volume_micro"] == 3000
        assert stats_mid["retry_loops_killed"] == 2
        assert stats_mid["custody_held_micro"] == 0
        assert stats_mid["leaked_micro"] == 0

        # Exactly 60 seconds later (dt = 60, not < 60): seq=2 was NOT burned and MUST now succeed.
        second = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 2),
            execute=tool,
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            now_sec=t59 + 60,
        )
        assert calls_made == 2
        assert second["response"] == {"v": 2}
        assert second["tab"]["calls_count"] == 2
        assert second["tab"]["total_micro"] == 6000

        # Immediately crossing the next :59 -> :00 boundary (t59 + 60 = ...119 -> ...120):
        # MUST be blocked referencing the SECOND call (prior_seq=2), not the expired first call.
        with pytest.raises(SubcentError) as exc_next_min:
            ledger.record_paid_call(
                _sign_f_med_06_voucher(payer, 3),
                execute=tool,
                endpoint="/v1/extract",
                tool_name="extract",
                args=args,
                schema=_F_MED_06_SCHEMA,
                now_sec=t59 + 61,
            )
        assert exc_next_min.value.code == "E_RETRY_LOOP_DETECTED"
        assert exc_next_min.value.details == {
            "action_ref": second["action_ref"],
            "prior_seq": 2,
            "prior_receipt_fragment": second["proof_fragment"],
            "prior_response": {"v": 2},
            "incremental_spend_micro": 0,
        }
        assert calls_made == 2

        # Epoch-0 and MAX_INT boundaries must never underflow/overflow SQLite 64-bit integers.
        ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 1, tab_id="tab-epoch-zero"),
            execute=lambda _a: {"v": 10},
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            now_sec=0,
        )
        with pytest.raises(SubcentError, match="E_RETRY_LOOP_DETECTED"):
            ledger.record_paid_call(
                _sign_f_med_06_voucher(payer, 2, tab_id="tab-epoch-zero"),
                execute=lambda _a: {"v": 11},
                endpoint="/v1/extract",
                tool_name="extract",
                args=args,
                schema=_F_MED_06_SCHEMA,
                now_sec=59,
            )
        epoch_60 = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 2, tab_id="tab-epoch-zero"),
            execute=lambda _a: {"v": 12},
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            now_sec=60,
        )
        assert epoch_60["response"] == {"v": 12}

        ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 1, tab_id="tab-max-int"),
            execute=lambda _a: {"v": 20},
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            now_sec=MAX_INT - 60,
        )
        max_allowed = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 2, tab_id="tab-max-int"),
            execute=lambda _a: {"v": 21},
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            now_sec=MAX_INT,
        )
        assert max_allowed["response"] == {"v": 21}
        with pytest.raises(SubcentError, match="E_RETRY_LOOP_DETECTED"):
            ledger.record_paid_call(
                _sign_f_med_06_voucher(payer, 3, tab_id="tab-max-int"),
                execute=lambda _a: {"v": 22},
                endpoint="/v1/extract",
                tool_name="extract",
                args=args,
                schema=_F_MED_06_SCHEMA,
                now_sec=MAX_INT - 1,
            )


def test_f_med_06_canonical_args_and_scope_isolation_across_minute_boundary():
    payer = KeyPair.from_seed(b"f-med-06-scope-payer")
    prices = {"/v1/tool-a": 3000, "/v1/tool-b": 4000}
    t59 = 1_800_000_059
    t60 = 1_800_000_060

    with ClearingLedger(":memory:", endpoint_prices=prices) as ledger:
        # 1. Failed delivery at :59 must NOT enter the sliding retry window.
        with pytest.raises(SubcentError, match="E_DELIVERY_SCHEMA_MISMATCH"):
            ledger.record_paid_call(
                _sign_f_med_06_voucher(payer, 1, endpoint="/v1/tool-a", tool_name="tool_a", amount_micro=3000),
                execute=lambda _a: {"bad": 1},
                endpoint="/v1/tool-a",
                tool_name="tool_a",
                args={"b": 2, "a": 1},
                schema=_F_MED_06_SCHEMA,
                now_sec=t59,
            )

        first = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 1, endpoint="/v1/tool-a", tool_name="tool_a", amount_micro=3000),
            execute=lambda _a: {"v": 1},
            endpoint="/v1/tool-a",
            tool_name="tool_a",
            args={"b": 2, "a": 1},
            schema=_F_MED_06_SCHEMA,
            now_sec=t59,
        )

        # 2. Same canonical JCS args (different key insertion order) across :59 -> :00 MUST be blocked.
        with pytest.raises(SubcentError) as exc_canon:
            ledger.record_paid_call(
                _sign_f_med_06_voucher(payer, 2, endpoint="/v1/tool-a", tool_name="tool_a", amount_micro=3000),
                execute=Mock(side_effect=AssertionError("Must not execute")),
                endpoint="/v1/tool-a",
                tool_name="tool_a",
                args={"a": 1, "b": 2},
                schema=_F_MED_06_SCHEMA,
                now_sec=t60,
            )
        assert exc_canon.value.code == "E_RETRY_LOOP_DETECTED"
        assert exc_canon.value.details["prior_receipt_fragment"] == first["proof_fragment"]

        # 3. Replayed seq across :59 -> :00 still raises E_SEQ_REPLAY (not E_RETRY_LOOP_DETECTED).
        with pytest.raises(SubcentError) as exc_replay:
            ledger.record_paid_call(
                _sign_f_med_06_voucher(payer, 1, endpoint="/v1/tool-a", tool_name="tool_a", amount_micro=3000),
                execute=Mock(side_effect=AssertionError("Must not execute")),
                endpoint="/v1/tool-a",
                tool_name="tool_a",
                args={"a": 1, "b": 2},
                schema=_F_MED_06_SCHEMA,
                now_sec=t60,
            )
        assert exc_replay.value.code == "E_SEQ_REPLAY"

        # 4. Different args on same (tab_id, endpoint) at :00 MUST succeed.
        diff_args = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 2, endpoint="/v1/tool-a", tool_name="tool_a", amount_micro=3000),
            execute=lambda _a: {"v": 2},
            endpoint="/v1/tool-a",
            tool_name="tool_a",
            args={"a": 1, "b": 3},
            schema=_F_MED_06_SCHEMA,
            now_sec=t60,
        )
        assert diff_args["response"] == {"v": 2}

        # 5. Different endpoint on same tab_id with identical args at :00 MUST succeed.
        diff_endpoint = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 3, endpoint="/v1/tool-b", tool_name="tool_b", amount_micro=4000),
            execute=lambda _a: {"v": 3},
            endpoint="/v1/tool-b",
            tool_name="tool_b",
            args={"a": 1, "b": 2},
            schema=_F_MED_06_SCHEMA,
            now_sec=t60,
        )
        assert diff_endpoint["response"] == {"v": 3}

        # 6. Different tab_id (same payer, endpoint, and args) at :00 MUST succeed.
        diff_tab = ledger.record_paid_call(
            _sign_f_med_06_voucher(
                payer, 1, tab_id="tab-f-med-06-other", endpoint="/v1/tool-a", tool_name="tool_a", amount_micro=3000
            ),
            execute=lambda _a: {"v": 4},
            endpoint="/v1/tool-a",
            tool_name="tool_a",
            args={"a": 1, "b": 2},
            schema=_F_MED_06_SCHEMA,
            now_sec=t60,
        )
        assert diff_tab["response"] == {"v": 4}

        stats = ledger.get_stats()
        assert stats["gross_micro_calls"] == 4
        assert stats["retry_loops_killed"] == 1
        assert stats["replays_blocked"] == 1
        assert stats["custody_held_micro"] == 0
        assert stats["leaked_micro"] == 0


def test_f_med_06_explicit_idempotency_key_semantics_preserved():
    payer = KeyPair.from_seed(b"f-med-06-explicit-key")
    args = {"url": "https://example.org/idempotent"}
    t55 = 1_800_000_055
    t59 = 1_800_000_059
    t60 = 1_800_000_060

    with ClearingLedger(":memory:") as ledger:
        # Distinct explicit Idempotency-Keys on identical (tab_id, endpoint, args) within 60s MUST be allowed.
        k1 = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 1),
            execute=lambda _a: {"v": 1},
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            idempotency_key="explicit-1",
            now_sec=t55,
        )
        k2 = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 2),
            execute=lambda _a: {"v": 2},
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            idempotency_key="explicit-2",
            now_sec=t59,
        )
        assert k1["response"] == {"v": 1}
        assert k2["response"] == {"v": 2}

        # Exact Idempotency-Key deduplication MUST still block well past 60s (even with different args).
        with pytest.raises(SubcentError) as exc_exact:
            ledger.record_paid_call(
                _sign_f_med_06_voucher(payer, 3),
                execute=Mock(side_effect=AssertionError("Must not execute")),
                endpoint="/v1/extract",
                tool_name="extract",
                args={"url": "https://example.org/other"},
                schema=_F_MED_06_SCHEMA,
                idempotency_key="explicit-1",
                now_sec=t55 + 900,
            )
        assert exc_exact.value.code == "E_RETRY_LOOP_DETECTED"
        assert exc_exact.value.details["prior_seq"] == 1
        assert exc_exact.value.details["prior_receipt_fragment"] == k1["proof_fragment"]

        # Implicit (no Idempotency-Key) retry at :00 after prior matching calls at :55 and :59
        # MUST be blocked and return the most recent matching call (seq=2 at :59).
        with pytest.raises(SubcentError) as exc_implicit:
            ledger.record_paid_call(
                _sign_f_med_06_voucher(payer, 3),
                execute=Mock(side_effect=AssertionError("Must not execute")),
                endpoint="/v1/extract",
                tool_name="extract",
                args=args,
                schema=_F_MED_06_SCHEMA,
                now_sec=t60,
            )
        assert exc_implicit.value.code == "E_RETRY_LOOP_DETECTED"
        assert exc_implicit.value.details == {
            "action_ref": k2["action_ref"],
            "prior_seq": 2,
            "prior_receipt_fragment": k2["proof_fragment"],
            "prior_response": {"v": 2},
            "incremental_spend_micro": 0,
        }

        # Implicit call at :59 followed by explicit Idempotency-Key at :00 MUST be allowed on a fresh tab.
        ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 1, tab_id="tab-imp-then-exp"),
            execute=lambda _a: {"v": 10},
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            now_sec=t59,
        )
        explicit_override = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 2, tab_id="tab-imp-then-exp"),
            execute=lambda _a: {"v": 11},
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            idempotency_key="fresh-intentional-run",
            now_sec=t60,
        )
        assert explicit_override["response"] == {"v": 11}


def test_f_med_06_backward_clock_skew_and_concurrent_two_writer_boundary_race(tmp_path):
    payer = KeyPair.from_seed(b"f-med-06-race-payer")
    args = {"url": "https://example.org/race"}
    t59 = 1_800_000_059
    t60 = 1_800_000_060

    # 1. Small backward clock skew (-1s across :00 -> :59) MUST still deduplicate,
    #    whereas a large backward clock reset (>= 60s) must not brick the tab.
    with ClearingLedger(":memory:") as ledger:
        first = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 1, tab_id="tab-ntp-skew"),
            execute=lambda _a: {"v": 1},
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            now_sec=t60,
        )
        with pytest.raises(SubcentError) as exc_back:
            ledger.record_paid_call(
                _sign_f_med_06_voucher(payer, 2, tab_id="tab-ntp-skew"),
                execute=Mock(side_effect=AssertionError("Must not execute")),
                endpoint="/v1/extract",
                tool_name="extract",
                args=args,
                schema=_F_MED_06_SCHEMA,
                now_sec=t59,
            )
        assert exc_back.value.code == "E_RETRY_LOOP_DETECTED"
        assert exc_back.value.details["prior_receipt_fragment"] == first["proof_fragment"]

        # Clock reset 60s+ backward is outside the +/-60s sliding window and allowed.
        reset_ok = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 2, tab_id="tab-ntp-skew"),
            execute=lambda _a: {"v": 2},
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            now_sec=t60 - 60,
        )
        assert reset_ok["response"] == {"v": 2}

    # 2. Deterministic two-phase commit orderings across :59 and :00 (both A-then-B and B-then-A).
    for commit_order in ((0, 1), (1, 0)):
        with ClearingLedger(":memory:") as ledger:
            c0 = ledger.preflight_tab_call(
                _sign_f_med_06_voucher(payer, 1, tab_id=f"tab-order-{commit_order}"),
                endpoint="/v1/extract",
                tool_name="extract",
                args=args,
                schema=_F_MED_06_SCHEMA,
                now_sec=t59,
            )
            c1 = ledger.preflight_tab_call(
                _sign_f_med_06_voucher(payer, 2, tab_id=f"tab-order-{commit_order}"),
                endpoint="/v1/extract",
                tool_name="extract",
                args=args,
                schema=_F_MED_06_SCHEMA,
                now_sec=t60,
            )
            pair = (c0, c1)
            winner = ledger.commit_paid_call(pair[commit_order[0]], {"v": 1})
            with pytest.raises(SubcentError) as loser_exc:
                ledger.commit_paid_call(pair[commit_order[1]], {"v": 2})
            assert loser_exc.value.code == "E_RETRY_LOOP_DETECTED"
            assert loser_exc.value.details["prior_receipt_fragment"] == winner["proof_fragment"]
            assert loser_exc.value.details["incremental_spend_micro"] == 0
            st = ledger.get_stats()
            assert st["gross_micro_calls"] == 1
            assert st["gross_volume_micro"] == 3000
            assert st["retry_loops_killed"] == 1
            assert st["custody_held_micro"] == 0
            assert st["leaked_micro"] == 0

    # 3. Real multi-connection SQLite race across :59 and :00 using two ClearingLedger instances.
    db_path = tmp_path / "f_med_06_race.db"
    with ClearingLedger(db_path) as ledger_a, ClearingLedger(db_path) as ledger_b:
        barrier = threading.Barrier(2, timeout=10)

        def run_racer(idx: int):
            target_ledger = ledger_a if idx == 0 else ledger_b
            ts = t59 if idx == 0 else t60

            def tool(_a):
                barrier.wait()
                return {"v": idx + 1}

            try:
                res = target_ledger.record_paid_call(
                    _sign_f_med_06_voucher(payer, idx + 1, tab_id="tab-concurrent-boundary"),
                    execute=tool,
                    endpoint="/v1/extract",
                    tool_name="extract",
                    args=args,
                    schema=_F_MED_06_SCHEMA,
                    now_sec=ts,
                )
                return ("ok", res["proof_fragment"])
            except SubcentError as exc:
                return (exc.code, exc.details["prior_receipt_fragment"])

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(run_racer, (0, 1)))

        codes = sorted(o[0] for o in outcomes)
        assert codes == ["E_RETRY_LOOP_DETECTED", "ok"]
        winner_proof = next(p for c, p in outcomes if c == "ok")
        loser_proof = next(p for c, p in outcomes if c == "E_RETRY_LOOP_DETECTED")
        assert loser_proof == winner_proof

        st = ledger_a.get_stats()
        assert st["gross_micro_calls"] == 1
        assert st["gross_volume_micro"] == 3000
        assert st["retry_loops_killed"] == 1
        assert st["custody_held_micro"] == 0
        assert st["leaked_micro"] == 0


def test_f_med_06_persistence_index_plan_and_legacy_db_upgrade(tmp_path):
    db_path = tmp_path / "f_med_06_persist.db"
    payer = KeyPair.from_seed(b"f-med-06-persist-payer")
    args = {"url": "https://example.org/persisted"}
    t59 = 1_800_000_059
    t60 = 1_800_000_060

    with ClearingLedger(db_path) as ledger:
        first = ledger.record_paid_call(
            _sign_f_med_06_voucher(payer, 1, tab_id="tab-persist"),
            execute=lambda _a: {"v": 99},
            endpoint="/v1/extract",
            tool_name="extract",
            args=args,
            schema=_F_MED_06_SCHEMA,
            now_sec=t59,
        )

    # Simulate a pre-F-MED-06 persisted SQLite DB without idx_calls_retry_window.
    with closing(sqlite3.connect(db_path)) as raw_conn:
        raw_conn.execute("DROP INDEX idx_calls_retry_window")
        raw_conn.commit()
        idx_before = raw_conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_calls_retry_window'"
        ).fetchone()
        assert idx_before is None

    with ClearingLedger(db_path) as reopened:
        idx_after = reopened._db.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_calls_retry_window'"
        ).fetchone()
        assert idx_after is not None
        assert reopened._db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

        # Verify SQLite uses the composite index (no table scan or temp B-tree sort).
        plan_rows = reopened._db.execute(
            """EXPLAIN QUERY PLAN
               SELECT seq, action_ref, receipt_fragment, response_json
               FROM calls
               WHERE tab_id=? AND endpoint=? AND input_sha256=?
                 AND created_at > ? AND created_at <= ?
               ORDER BY created_at DESC, seq DESC
               LIMIT 1""",
            ("tab-persist", "/v1/extract", "0" * 64, t60 - 60, t60 + 59),
        ).fetchall()
        plan_text = " ".join(str(row[-1]) for row in plan_rows)
        assert "idx_calls_retry_window" in plan_text
        assert "TEMP B-TREE" not in plan_text.upper()

        with pytest.raises(SubcentError) as exc_reopen:
            reopened.record_paid_call(
                _sign_f_med_06_voucher(payer, 2, tab_id="tab-persist"),
                execute=Mock(side_effect=AssertionError("Must not execute")),
                endpoint="/v1/extract",
                tool_name="extract",
                args=args,
                schema=_F_MED_06_SCHEMA,
                now_sec=t60,
            )
        assert exc_reopen.value.code == "E_RETRY_LOOP_DETECTED"
        assert exc_reopen.value.details["prior_seq"] == 1
        assert exc_reopen.value.details["prior_receipt_fragment"] == first["proof_fragment"]
        assert exc_reopen.value.details["prior_response"] == {"v": 99}
        assert exc_reopen.value.details["incremental_spend_micro"] == 0


@pytest.mark.parametrize("rail", ["valun_tab", "x402", "mpp", "mcp"])
def test_f_med_06_http_and_mcp_e2e_minute_boundary_deduplication(monkeypatch, rail):
    clock = {"now": 1_800_000_059}
    monkeypatch.setattr(
        "server.ledger._now",
        lambda now_sec=None: clock["now"] if now_sec is None else now_sec,
    )

    audit = TOOLS_BY_NAME["audit_diff"]
    args = {"diff": "+const safe = 1\n"}
    client = TabClient(rail=rail)

    def make_headers(seq: int, cumulative: int | None = None) -> dict[str, str]:
        v = client.sign_call(
            endpoint=audit.path,
            tool_name=audit.name,
            amount_micro=audit.price_micro_usd,
            schema_sha256=audit.schema_sha256,
            seq=seq,
            issued_at=clock["now"],
        )
        if rail == "x402":
            return client.build_x402_headers(v)
        if rail == "mpp":
            return client.build_mpp_headers(
                v, cumulative_micro=audit.price_micro_usd if cumulative is None else cumulative
            )
        return client.build_tab_headers(v)

    def post_call(server, seq: int, cumulative: int | None = None):
        hdrs = make_headers(seq, cumulative)
        if rail == "mcp":
            body = {
                "jsonrpc": "2.0",
                "id": seq,
                "method": "tools/call",
                "params": {"name": audit.name, "arguments": args},
            }
            return raw_request(server, "/mcp", body, hdrs)
        return raw_request(server, audit.path, args, hdrs)

    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger)
        with serving(create_http_server(app, port=0)) as server:
            # 1. Call 1 at xx:xx:59 succeeds.
            s1, h1, d1 = post_call(server, 1, cumulative=audit.price_micro_usd)
            assert s1 == 200
            proof1 = d1["result"]["_meta"]["valun_proof"] if rail == "mcp" else h1["X-Valun-Proof"]
            assert proof1.startswith("v1z.")

            # 2. Implicit retry 1s later at xx:xx:00 (seq=2) MUST return 409 E_RETRY_LOOP_DETECTED.
            clock["now"] = 1_800_000_060
            s2, h2, d2 = post_call(server, 2, cumulative=audit.price_micro_usd * 2)
            assert s2 == 409
            assert "X-Valun-Proof" not in h2
            err2 = d2["error"]["data"] if rail == "mcp" else d2
            assert err2["error_code"] == "E_RETRY_LOOP_DETECTED"
            assert err2["custody_held_micro"] == 0
            assert err2["leaked_micro"] == 0
            assert err2["details"]["prior_seq"] == 1
            assert err2["details"]["prior_receipt_fragment"] == proof1
            assert err2["details"]["incremental_spend_micro"] == 0

            # 3. Still blocked at +59s (1_800_000_118).
            clock["now"] = 1_800_000_118
            s3, h3, d3 = post_call(server, 2, cumulative=audit.price_micro_usd * 2)
            assert s3 == 409
            assert "X-Valun-Proof" not in h3
            err3 = d3["error"]["data"] if rail == "mcp" else d3
            assert err3["error_code"] == "E_RETRY_LOOP_DETECTED"

            # 4. Allowed at exactly +60s (1_800_000_119) with seq=2 unconsumed.
            clock["now"] = 1_800_000_119
            s4, h4, d4 = post_call(server, 2, cumulative=audit.price_micro_usd * 2)
            assert s4 == 200
            proof4 = d4["result"]["_meta"]["valun_proof"] if rail == "mcp" else h4["X-Valun-Proof"]
            assert proof4.startswith("v1z.") and proof4 != proof1

            st_status, _, st = raw_request(server, "/stats")
            assert st_status == 200
            assert st["gross_micro_calls"] == 2
            assert st["gross_volume_micro"] == audit.price_micro_usd * 2
            assert st["retry_loops_killed"] == 2
            assert st["custody_held_micro"] == 0
            assert st["leaked_micro"] == 0


# ---------------------------------------------------------------------------
# F-MED-07: LNbits negative-amount guard, fail-closed LND states,
#           worker .trim() + CSP hardening, and Python/Node URL prefix parity
# ---------------------------------------------------------------------------

EXPECTED_HARDENED_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def test_f_med_07_lnbits_rejects_negative_and_malformed_amounts():
    """LNbits lookup_invoice must reject negative (outbound) amounts instead of applying abs()."""
    api_key = "k1"
    state: dict[str, object] = {"payload": {"paid": True, "details": {"amount": 4000}}}

    class FakeLnbits(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            assert self.headers.get("X-Api-Key") == api_key
            wire = json.dumps(state["payload"]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeLnbits)
    ph = hashlib.sha256(b"f-med-07-lnbits-lookup").hexdigest()
    with serving(srv):
        backend = LnbitsLightningBackend(
            base_url=f"http://127.0.0.1:{srv.server_port}",
            api_key=api_key,
        )

        # Positive incoming paid invoices (int and digit string) succeed.
        for raw_amt in (4000, "4000"):
            state["payload"] = {"paid": True, "details": {"amount": raw_amt}}
            st = backend.lookup_invoice(ph)
            assert st.state == "SETTLED"
            assert st.settled_sats == 4
            assert st.coverage_msat == 4000

        # Unpaid incoming invoices return OPEN with zero settled/coverage.
        for unpaid_payload in (
            {"paid": False, "details": {"amount": 4000}},
            {"paid": False, "details": {}},
            {"paid": False},
        ):
            state["payload"] = unpaid_payload
            st = backend.lookup_invoice(ph)
            assert st.state == "OPEN"
            assert st.settled_sats == 0
            assert st.coverage_msat == 0

        # Negative (outbound) LNbits amounts MUST fail closed with E_L402_INVALID (never abs()).
        for neg_payload in (
            {"paid": True, "details": {"amount": -4000}},
            {"paid": True, "details": {"amount": -1}},
            {"paid": True, "details": {"amount": "-4000"}},
            {"paid": True, "details": {"amount": "-" + "9" * 50}},
            {"paid": False, "details": {"amount": -4000}},
            {"paid": False, "details": {"amount": "-1"}},
        ):
            state["payload"] = neg_payload
            with pytest.raises(SubcentError) as exc_info:
                backend.lookup_invoice(ph)
            assert exc_info.value.code == "E_L402_INVALID", neg_payload

        # Paid invoice with zero or missing amount MUST fail closed with E_L402_INVALID.
        for zero_payload in (
            {"paid": True, "details": {"amount": 0}},
            {"paid": True, "details": {"amount": "0"}},
            {"paid": True, "details": {}},
            {"paid": True},
        ):
            state["payload"] = zero_payload
            with pytest.raises(SubcentError) as exc_info:
                backend.lookup_invoice(ph)
            assert exc_info.value.code == "E_L402_INVALID", zero_payload

        # Malformed types / overflow / non-bool paid / non-dict details fail closed with E_LN_UNAVAILABLE.
        for bad_payload in (
            {"paid": True, "details": {"amount": True}},
            {"paid": True, "details": {"amount": False}},
            {"paid": True, "details": {"amount": 4000.5}},
            {"paid": True, "details": {"amount": "not-an-int"}},
            {"paid": True, "details": {"amount": MAX_INT + 1}},
            {"paid": True, "details": {"amount": "9" * 50}},
            {"paid": "false", "details": {"amount": 4000}},
            {"paid": 1, "details": {"amount": 4000}},
            {"paid": None, "details": {"amount": 4000}},
            {"paid": True, "details": ["bad"]},
            {"paid": True, "details": "bad"},
        ):
            state["payload"] = bad_payload
            with pytest.raises(SubcentError) as exc_info:
                backend.lookup_invoice(ph)
            assert exc_info.value.code == "E_LN_UNAVAILABLE", bad_payload


def test_f_med_07_lnd_fails_closed_on_unknown_invoice_states():
    """Both non-hold (/v1/invoice) and hold (/v2/invoices/lookup) LND lookups must fail closed on unknown states."""
    mac_hex = "cd" * 16
    ph_bytes = hashlib.sha256(b"f-med-07-lnd-state").digest()
    ph_hex = ph_bytes.hex()
    state: dict[str, object] = {
        "v1_resp": {"state": "OPEN", "settled": False, "value": "8", "amt_paid_sat": "0"},
        "v2_resp": {
            "r_hash": base64.b64encode(ph_bytes).decode("ascii"),
            "state": "OPEN",
            "value_msat": "8000",
            "htlcs": [],
        },
    }

    class FakeLndStates(BaseHTTPRequestHandler):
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
            assert self.headers.get("Grpc-Metadata-macaroon") == mac_hex
            if self.path == "/v1/getinfo":
                return self._send_json(
                    200,
                    {
                        "identity_pubkey": "02" + "22" * 32,
                        "version": "0.18.3-beta",
                        "block_height": 870_000,
                        "synced_to_chain": True,
                        "synced_to_graph": True,
                        "chains": [{"chain": "bitcoin", "network": "mainnet"}],
                    },
                )
            if self.path.startswith("/v1/invoice/"):
                return self._send_json(200, state["v1_resp"])
            if self.path.startswith("/v2/invoices/lookup"):
                if "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" in self.path:
                    return self._send_json(404, {"code": 5, "message": "unable to locate invoice", "details": []})
                return self._send_json(200, state["v2_resp"])
            return self._send_json(404, {"error": "not found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeLndStates)
    with serving(srv):
        base_url = f"http://127.0.0.1:{srv.server_port}"
        std_backend = LndLightningBackend(rest_url=base_url, macaroon_hex=mac_hex, hold_invoice=False)
        hold_backend = LndLightningBackend(rest_url=base_url, macaroon_hex=mac_hex, hold_invoice=True)

        # 1. Valid canonical states on non-hold /v1/invoice/{hash}.
        for raw_st, expected_st, paid_sat, expected_sats in (
            ("OPEN", "OPEN", "0", 0),
            ("ACCEPTED", "ACCEPTED", "0", 0),
            ("SETTLED", "SETTLED", "8", 8),
            ("CANCELED", "CANCELLED", "0", 0),
            ("CANCELLED", "CANCELLED", "0", 0),
            (" settled ", "SETTLED", "8", 8),
        ):
            state["v1_resp"] = {
                "state": raw_st,
                "settled": expected_st == "SETTLED",
                "value": "8",
                "amt_paid_sat": paid_sat,
            }
            res = std_backend.lookup_invoice(ph_hex)
            assert res.state == expected_st
            assert res.settled_sats == expected_sats
            assert res.coverage_msat == expected_sats * 1000

        # 2. Unknown / missing / malformed states on /v1/invoice/{hash} MUST fail closed (never coerce via settled).
        for bad_v1 in (
            {"state": "UNKNOWN", "settled": True, "amt_paid_sat": "8"},
            {"state": "PENDING", "settled": False, "amt_paid_sat": "0"},
            {"state": "EXPIRED", "settled": True, "amt_paid_sat": "8"},
            {"state": "FUTURE_LND_STATE", "settled": True, "amt_paid_sat": "8"},
            {"state": "", "settled": True, "amt_paid_sat": "8"},
            {"state": "   ", "settled": False, "amt_paid_sat": "0"},
            {"state": None, "settled": True, "amt_paid_sat": "8"},
            {"settled": True, "amt_paid_sat": "8"},
            {"settled": False},
            {"state": 1, "settled": True, "amt_paid_sat": "8"},
            {"state": True, "settled": True, "amt_paid_sat": "8"},
            {"state": ["SETTLED"], "settled": True, "amt_paid_sat": "8"},
            {"state": "SETTLED", "settled": True, "amt_paid_sat": "-8"},
            {"state": "SETTLED", "settled": True, "amt_paid_sat": True},
            {"state": "SETTLED", "settled": True, "amt_paid_sat": 8.5},
            {"state": "SETTLED", "settled": True, "amt_paid_sat": "bad"},
        ):
            state["v1_resp"] = bad_v1
            with pytest.raises(SubcentError) as exc_info:
                std_backend.lookup_invoice(ph_hex)
            assert exc_info.value.code == "E_LN_UNAVAILABLE", bad_v1

        # 3. Unknown / missing / malformed invoice or HTLC states on hold /v2/invoices/lookup also fail closed.
        base_v2 = {
            "r_hash": base64.b64encode(ph_bytes).decode("ascii"),
            "value_msat": "8000",
            "htlcs": [],
        }
        for bad_v2 in (
            {**base_v2, "state": "UNKNOWN_HOLD_STATE"},
            {**base_v2, "state": ""},
            {**base_v2, "state": None},
            {**base_v2},
            {**base_v2, "state": 3},
            {
                **base_v2,
                "state": "ACCEPTED",
                "htlcs": [
                    {
                        "chan_id": "1",
                        "htlc_index": "0",
                        "amt_msat": "8000",
                        "accept_height": 870_000,
                        "expiry_height": 870_200,
                        "state": "MYSTERY_HTLC",
                    }
                ],
            },
            {
                **base_v2,
                "state": "ACCEPTED",
                "htlcs": [
                    {
                        "chan_id": "1",
                        "htlc_index": "0",
                        "amt_msat": "8000",
                        "accept_height": 870_000,
                        "expiry_height": 870_200,
                    }
                ],
            },
        ):
            state["v2_resp"] = bad_v2
            with pytest.raises(SubcentError) as exc_info:
                hold_backend.lookup_invoice(ph_hex, expected_msat=8000)
            assert exc_info.value.code == "E_LN_UNAVAILABLE", bad_v2


def test_f_med_07_csp_hardening_and_worker_x_valun_rail_trim():
    """Origin and Worker both emit hardened CSP, and Worker trims x-valun-rail & x-payment-protocol."""
    backend = MockLightningBackend(hold_invoice=False)
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, ln_backend=backend)
        with serving(create_http_server(app, port=0)) as server:
            # 1. Origin HTML endpoints all emit exact hardened CSP.
            for path, hdrs in (
                ("/", {}),
                ("/strip", {}),
                ("/stats?format=html", {}),
                ("/stats", {"Accept": "text/html"}),
            ):
                status, resp_hdrs, _ = raw_request(server, path, headers=hdrs)
                assert status == 200
                assert resp_hdrs["Content-Security-Policy"] == EXPECTED_HARDENED_CSP
                assert resp_hdrs["X-Frame-Options"] == "DENY"
                assert resp_hdrs["X-Valun-Custody-Micro"] == "0"

            # 2. Cloudflare Worker: hardened CSP + .trim() on x-valun-rail / x-payment-protocol
            #    (tested with both standard Request and a custom non-auto-trimming header stub).
            worker_script = r"""
            import { createWorkerHandler } from './deploy/cloudflare/worker.mjs'
            import { jcsBytes, strictJsonParse } from './starter/node/crypto_core.mjs'
            let buf = ''
            for await (const c of process.stdin) buf += c
            const { port } = strictJsonParse(buf)
            let originCalls = 0
            const worker = createWorkerHandler({
              fetch: async req => {
                originCalls++
                const path = new URL(req.url).pathname
                return fetch('http://127.0.0.1:' + port + path, {
                  method: req.method,
                  headers: req.headers,
                  body: req.body ? await req.arrayBuffer() : undefined,
                })
              }
            })
            const env = { ORIGIN_URL: 'https://origin.example', EDGE_FAST_402: '1' }

            // Non-auto-trimming header stub to exercise worker.mjs .trim() directly even when
            // WHATWG Headers would otherwise strip OWS before route() sees it.
            function rawReq(path, bodyStr, headerPairs) {
              const map = new Map(headerPairs.map(([k, v]) => [k.toLowerCase(), v]))
              const bytes = new TextEncoder().encode(bodyStr)
              return {
                url: 'https://edge.example' + path,
                method: 'POST',
                headers: {
                  get: k => map.has(k.toLowerCase()) ? map.get(k.toLowerCase()) : null,
                  has: k => map.has(k.toLowerCase()),
                },
                body: new ReadableStream({
                  start(ctrl) { ctrl.enqueue(bytes); ctrl.close() }
                }),
              }
            }

            const health = await worker(new Request('https://edge.example/healthz'), env)
            const fastX402 = await worker(new Request('https://edge.example/v1/extract', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: '{"url":"https://example.org/"}',
            }), env)
            const callsBeforeTrimmedL402 = originCalls
            const trimmedL402 = await worker(
              rawReq('/v1/extract', '{"url":"https://example.org/"}', [
                ['Content-Type', 'application/json'],
                ['X-Valun-Rail', ' \t L402  \t'],
              ]),
              env,
            )
            const callsAfterTrimmedL402 = originCalls
            const trimmedMppRail = await worker(
              rawReq('/v1/extract', '{"url":"https://example.org/"}', [
                ['Content-Type', 'application/json'],
                ['X-Valun-Rail', '  mpp  '],
              ]),
              env,
            )
            const trimmedMppProto = await worker(
              rawReq('/v1/extract', '{"url":"https://example.org/"}', [
                ['Content-Type', 'application/json'],
                ['X-Payment-Protocol', '  MPP '],
              ]),
              env,
            )
            const badRail = await worker(
              rawReq('/v1/extract', '{"url":"https://example.org/"}', [
                ['Content-Type', 'application/json'],
                ['X-Valun-Rail', '  bogus  '],
              ]),
              env,
            )
            const routeMismatch = await worker(
              rawReq('/v1/x402/extract', '{"url":"https://example.org/"}', [
                ['Content-Type', 'application/json'],
                ['X-Valun-Rail', '  l402  '],
              ]),
              env,
            )
            const out = {
              healthCsp: health.headers.get('content-security-policy'),
              fastX402Csp: fastX402.headers.get('content-security-policy'),
              trimmedL402Status: trimmedL402.status,
              trimmedL402Csp: trimmedL402.headers.get('content-security-policy'),
              trimmedL402WwwAuth: trimmedL402.headers.get('www-authenticate'),
              trimmedL402HasPayReq: trimmedL402.headers.has('payment-required'),
              trimmedL402ForwardedToOrigin: callsAfterTrimmedL402 - callsBeforeTrimmedL402,
              trimmedMppRailStatus: trimmedMppRail.status,
              trimmedMppRailWwwAuth: trimmedMppRail.headers.get('www-authenticate'),
              trimmedMppRailHasPayReq: trimmedMppRail.headers.has('payment-required'),
              trimmedMppProtoStatus: trimmedMppProto.status,
              trimmedMppProtoWwwAuth: trimmedMppProto.headers.get('www-authenticate'),
              badRailStatus: badRail.status,
              badRailCsp: badRail.headers.get('content-security-policy'),
              badRailCode: (await badRail.json()).error_code,
              routeMismatchStatus: routeMismatch.status,
              routeMismatchCode: (await routeMismatch.json()).error_code,
              totalOriginCalls: originCalls,
            }
            process.stdout.write(jcsBytes(out).toString('utf8'))
            """
            res = _run_node_json(worker_script, {"port": server.server_port})
            assert res["healthCsp"] == EXPECTED_HARDENED_CSP
            assert res["fastX402Csp"] == EXPECTED_HARDENED_CSP
            assert res["trimmedL402Csp"] == EXPECTED_HARDENED_CSP
            assert res["badRailCsp"] == EXPECTED_HARDENED_CSP
            assert res["trimmedL402Status"] == 402
            assert res["trimmedL402ForwardedToOrigin"] == 1
            assert res["trimmedL402HasPayReq"] is False
            assert res["trimmedL402WwwAuth"].startswith('L402 macaroon="')
            assert res["trimmedMppRailStatus"] == 402
            assert res["trimmedMppRailHasPayReq"] is False
            assert res["trimmedMppRailWwwAuth"].startswith("Payment ")
            assert res["trimmedMppProtoStatus"] == 402
            assert res["trimmedMppProtoWwwAuth"].startswith("Payment ")
            assert res["badRailStatus"] == 400
            assert res["badRailCode"] == "E_HTTP402_INVALID"
            assert res["routeMismatchStatus"] == 400
            assert res["routeMismatchCode"] == "E_HTTP402_INVALID"
            assert res["totalOriginCalls"] == 1


def test_f_med_07_strict_proof_url_prefix_parity_python_and_node():
    """Python verify_receipt_offline and Node verifyReceiptOffline must agree 100% on URL prefix envelopes."""
    kp = KeyPair.from_seed(b"f-med-07-url-prefix-parity")
    pub_hex = kp.pubkey.hex()
    extract = TOOLS_BY_NAME["extract"]
    receipt = build_receipt(
        CALL_RECEIPT_SCHEMA,
        {
            "unit": "USD_MICRO",
            "custody_held_micro": 0,
            "leaked_micro": 0,
            "tab_id_sha256": hashlib.sha256(b"tab-prefix").hexdigest(),
            "calls_count": 1,
            "total_micro": extract.price_micro_usd,
            "tab_cap_micro": 500_000,
            "action_ref": hashlib.sha256(b"act-prefix").hexdigest(),
            "input_sha256": hashlib.sha256(b"{}").hexdigest(),
            "output_sha256": hashlib.sha256(b'{"ok":true}').hexdigest(),
            "schema_sha256": extract.schema_sha256,
            "seq": 1,
            "seq_max": 2048,
            "endpoint": extract.path,
            "tool_name": extract.name,
            "rail": "x402",
            "protocol": "x402",
            "payment_rail": "x402-testnet",
            "amount_micro": extract.price_micro_usd,
            "created_at": 1_800_000_000,
        },
        kp,
    )
    frag = receipt["proof_fragment"]
    assert frag.startswith("v1z.")

    valid_cases = [
        frag,
        f"#proof={frag}",
        f"https://valun.tech/verify/#proof={frag}",
        f"https://valun.tech/verify#proof={frag}",
        f"https://valun.tech#proof={frag}",
        f"http://127.0.0.1:8080/verify/#proof={frag}",
        f"http://localhost:3000/verify#proof={frag}",
        f"https://[::1]:8443/verify/#proof={frag}",
        f"https://[2001:db8::1]/verify/#proof={frag}",
        f"HTTPS://valun.tech/verify/?v=1&mode=offline#proof={frag}",
    ]

    query_leak_cases = [
        f"?proof={frag}",
        f"https://valun.tech/verify/?proof={frag}",
        f"https://valun.tech/verify/?a=1&pr%6fof={frag}",
        f"https://valun.tech/verify/?pr%6fof=x#proof={frag}",
        f"/?a=1&Proof={frag}",
        f"https://valun.tech/verify/?a=1;proof=x#proof={frag}",
        f"javascript:void(0)?proof={frag}",
    ]

    # Comprehensive envelope / prefix rejection matrix (including all F-INFO-04 / 01_envelope_url_diff cases).
    rejected_cases = [
        # Missing `proof=` or missing `#`
        f"#{frag}",
        f"https://valun.tech/verify/#{frag}",
        f"proof={frag}",
        f"#PROOF={frag}",
        f"https://valun.tech/verify/#PROOF={frag}",
        f"#a=1&proof={frag}",
        f"https://valun.tech/verify/#a=1&proof={frag}",
        f"https://valun.tech/verify/#proof={frag}#extra",
        f"https://valun.tech/verify/#a#proof={frag}",
        # Relative, root-relative, and protocol-relative prefixes
        f"verify#proof={frag}",
        f"verify.html#proof={frag}",
        f"foo/bar#proof={frag}",
        f"/verify/#proof={frag}",
        f"//valun.tech/verify/#proof={frag}",
        # Non-HTTP schemes
        f"javascript:void(0)#proof={frag}",
        f"javascript://valun.tech/%0aalert(1)#proof={frag}",
        f"data:text/html,hi#proof={frag}",
        f"ftp://valun.tech/verify/#proof={frag}",
        f"file:///etc/passwd#proof={frag}",
        f"mailto:a@b.com#proof={frag}",
        f"blob:https://valun.tech/uuid#proof={frag}",
        # Malformed HTTP(S) prefixes (JS-vs-Python URL parser differentials)
        f"http:valun.tech/verify#proof={frag}",
        f"https://#proof={frag}",
        f"https:///verify/#proof={frag}",
        f"https://:8080/verify/#proof={frag}",
        "https://" + "user:pass@valun.tech/verify/#proof=" + frag,
        f"https://user@valun.tech/verify/#proof={frag}",
        f"https://@valun.tech/verify/#proof={frag}",
        f"https://valun.tech\\evil/#proof={frag}",
        f"https://valun.tech/verify /#proof={frag}",
        f"https://exam<ple.com/verify/#proof={frag}",
        f"https://999.999.999.999/verify/#proof={frag}",
        f"https://127.1/verify/#proof={frag}",
        f"https://0177.0.0.1/verify/#proof={frag}",
        f"https://0x7f000001/verify/#proof={frag}",
        f"https://[not-ipv6]/verify/#proof={frag}",
        f"https://[fe80::1%25eth0]/verify/#proof={frag}",
        f"https://valun.tech:/verify/#proof={frag}",
        f"https://valun.tech:0/verify/#proof={frag}",
        f"https://valun.tech:080/verify/#proof={frag}",
        f"https://valun.tech:99999/verify/#proof={frag}",
        f"https://valun.tech:+80/verify/#proof={frag}",
        f"https://valun..tech/verify/#proof={frag}",
        f"https://-bad.example/verify/#proof={frag}",
        # Leading/trailing whitespace & control characters
        f" {receipt['verify_url']}",
        f"{receipt['verify_url']}\n",
        f"https://valun.tech/verify/\x00#proof={frag}",
    ]

    all_cases = (
        [(c, "OK") for c in valid_cases]
        + [(c, "E_QUERY_LEAK_FORBIDDEN") for c in query_leak_cases]
        + [(c, "E_BUNDLE_FORMAT") for c in rejected_cases]
    )

    py_outcomes: list[str] = []
    for raw, expected in all_cases:
        try:
            verified = verify_receipt_offline(raw, expected_server_pubkey_hex=pub_hex)
            assert verified["ok"] is True
            assert verified["proof_fragment"] == frag
            assert verified["bundle"] == receipt["bundle"]
            py_outcomes.append("OK")
        except SubcentError as exc:
            py_outcomes.append(exc.code)
        assert py_outcomes[-1] == expected, f"Python mismatch for {raw!r}: got {py_outcomes[-1]}, expected {expected}"

    node_script = """
    import { decodeProofFragment, jcsBytes, strictJsonParse, verifyReceiptOffline } from './starter/node/crypto_core.mjs'
    let buf = ''
    for await (const c of process.stdin) buf += c
    const { pub, frag, cases } = strictJsonParse(buf)
    const verifyOutcomes = cases.map(raw => {
      try {
        const res = verifyReceiptOffline(raw, { expectedServerPubkeyHex: pub })
        return res.ok && res.proof_fragment === frag ? 'OK' : 'MISMATCH'
      } catch (e) {
        return e?.code ?? 'NO_CODE'
      }
    })
    const decodeOutcomes = cases.map(raw => {
      try {
        decodeProofFragment(raw)
        return 'OK'
      } catch (e) {
        return e?.code ?? 'NO_CODE'
      }
    })
    process.stdout.write(jcsBytes({ verifyOutcomes, decodeOutcomes }).toString('utf8'))
    """
    node_res = _run_node_json(
        node_script,
        {"pub": pub_hex, "frag": frag, "cases": [c for c, _ in all_cases]},
    )

    assert node_res["verifyOutcomes"] == py_outcomes
    for (raw, expected), dec_code in zip(all_cases, node_res["decodeOutcomes"], strict=True):
        expected_dec = "OK" if expected == "OK" else (
            "E_QUERY_LEAK_FORBIDDEN" if expected == "E_QUERY_LEAK_FORBIDDEN" else "E_FRAGMENT_FORMAT"
        )
        assert dec_code == expected_dec, f"Node decodeProofFragment mismatch for {raw!r}: got {dec_code}, expected {expected_dec}"
