"""Regression tests for F-MED-04 (BigInt telemetry & price_micro_to_sats bounds) and F-MED-06 (sliding 60s retry-loop window)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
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
from server.lightning_rail import MockLightningBackend, price_micro_to_sats
from server.receipts import (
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
