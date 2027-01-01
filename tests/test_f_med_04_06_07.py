"""Regression tests for F-MED-04 (BigInt telemetry & price_micro_to_sats bounds)."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from server import ENDPOINT_PRICES
from server._valun_loader import (
    KeyPair,
    domain_hash_jcs_sha256,
    encode_proof_fragment,
    schnorr_sign,
)
from server.app import SubcentServerApp, create_http_server
from server.errors import SubcentError
from server.jcs_strict import MAX_INT, compute_schema_sha256, strict_jcs_bytes, strict_json_loads
from server.ledger import ClearingLedger
from server.lightning_rail import MockLightningBackend, price_micro_to_sats
from server.receipts import (
    L402_RECEIPT_SCHEMA,
    TELEMETRY_RECEIPT_SCHEMA,
    build_receipt,
    fee_metrics,
    verify_receipt_offline,
)
from server.tools import ToolSpec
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
