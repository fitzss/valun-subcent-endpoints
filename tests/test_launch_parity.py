"""Install the dev extras and Chrome or run playwright install chromium.

Run python -B -m pytest -q tests/test_launch_parity.py. Chrome loads the
existing JS verifier with test-only browser adapters. All fixtures are local.
"""

import base64
import json
import socket
import subprocess
import zlib
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import sync_playwright

from server._valun_loader import KeyPair, domain_hash_jcs_sha256, encode_proof_fragment
from server.errors import SubcentError
from server.jcs_strict import strict_jcs_bytes
from server.ledger import ClearingLedger
from server.receipts import (
    L402_RECEIPT_SCHEMA, build_receipt, build_telemetry_receipt, verify_receipt_offline,
)
from test_wave1 import run_call, voucher

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "starter/node/crypto_core.mjs"
ADAPTER = ROOT / "tests/browser_parity.mjs"


def compressed(data, suffix=b""):
    wire = zlib.compress(data, wbits=-15) + suffix
    return "v1z." + base64.urlsafe_b64encode(wire).rstrip(b"=").decode()


def corpus():
    issuer = KeyPair.from_seed(b"offline launch test issuer")
    with ClearingLedger(":memory:", server_kp=issuer) as ledger:
        call = run_call(ledger, voucher(1))["receipt"]
        settlement = ledger.settle_tab("private-tab", now_sec=200)["receipt"]
        stats = build_telemetry_receipt(ledger.get_stats(), issuer)
    lightning = build_receipt(L402_RECEIPT_SCHEMA, {
        "unit": "USD_MICRO", "custody_held_micro": 0, "leaked_micro": 0,
        "endpoint": "/v1/extract", "tool_name": "extract", "rail": "l402",
        "protocol": "l402", "transport": "http", "payment_rail": "l402-mock",
        "amount_micro": 3000, "amount_sats": 1, "hold_invoice": False, "created_at": 120,
        "payment_hash": "a" * 64, "input_sha256": "b" * 64, "output_sha256": "c" * 64,
        "schema_sha256": "d" * 64,
    }, issuer)

    def signed(receipt, **edits):
        # A valid signature must not mask schema or integer-type errors.
        bundle = receipt["bundle"]
        payload = {**bundle["payload"], **edits}
        digest = domain_hash_jcs_sha256(bundle["schema"], payload)
        return encode_proof_fragment({**bundle, "payload": payload, "evidence_hash": digest.hex(),
                                      "signature_hex": issuer.sign(digest).hex()})

    bundle = call["bundle"]
    signature = bytearray.fromhex(bundle["signature_hex"])
    signature[-1] ^= 1
    canonical = strict_jcs_bytes(bundle, utf16_keys=True)
    valid = {
        "call": call["proof_fragment"],
        "settlement": settlement["verify_url"],
        "telemetry": "#proof=" + stats["proof_fragment"],
        "lightning": "#proof=" + lightning["proof_fragment"],
        "large_integer": signed(call, created_at=2**63 - 1),
    }
    invalid = {
        "signature": encode_proof_fragment({**bundle, "signature_hex": signature.hex()}),
        "digest": encode_proof_fragment({**bundle, "evidence_hash": "0" * 64}),
        "alias_seq": signed(call, seq=True),
        "alias_zero": signed(call, leaked_micro=False),
        "alias_ticket": signed(settlement, settlement_tickets=True),
        "alias_count": signed(stats, gross_micro_calls=True),
        "alias_hold": signed(lightning, hold_invoice=0),
        "total": signed(call, total_micro=3001),
        "fee": signed(settlement, fees_saved_vs_card_30c_micro=1),
        "extra": signed(call, extra="unexpected"),
        "duplicate_key": compressed(b'{"schema":"duplicate",' + canonical[1:]),
        "whitespace": compressed(b" " + canonical),
        "escaped_key": compressed(canonical.replace(b'"schema":', b'"\\u0073chema":')),
        "high_surrogate": compressed(canonical.replace(b'"extract"', b'"\\ud800"')),
        "low_surrogate_key": compressed(canonical.replace(b'"schema":', b'"\\udfff":')),
        "invalid_utf8": compressed(canonical.replace(b'"extract"', b'"\xff"')),
        "truncated": call["proof_fragment"][:-8],
        "trailing_stream_data": compressed(canonical, b"x"),
        "query": "https://example.invalid/?pr%6fof=x#proof=" + call["proof_fragment"],
        "wrong_issuer": call["proof_fragment"],
    }
    expected = {**dict.fromkeys(valid, True), **dict.fromkeys(invalid, False)}
    other = KeyPair.from_seed(b"different offline issuer").pubkey.hex()
    vectors = [(name, raw, other if name == "wrong_issuer" else issuer.pubkey.hex())
               for name, raw in (valid | invalid).items()]
    return vectors, expected


def python_verdict(raw, pin):
    try:
        result = verify_receipt_offline(raw, expected_server_pubkey_hex=pin)
    except SubcentError as error:
        assert error.code in ("E_QUERY_LEAK_FORBIDDEN", "E_BUNDLE_FORMAT")
        return False
    assert result["ok"] is True and result["zero_rpc"] is True
    return True


def node_verdicts(vectors):
    script = """
        import net from 'node:net'
        import {readFileSync} from 'node:fs'
        import {parity} from './tests/browser_parity.mjs'
        let requests = 0
        net.Socket.prototype.connect = globalThis.fetch = () => { requests++; throw Error('RPC') }
        const core = await import('./starter/node/crypto_core.mjs')
        const verdicts = await parity(core, JSON.parse(readFileSync(0, 'utf8')))
        if (requests) throw Error('Unexpected connection')
        console.log(JSON.stringify(verdicts))
    """
    proc = subprocess.run(["node", "--input-type=module", "-e", script], cwd=ROOT,
                          text=True, input=json.dumps(vectors), capture_output=True, timeout=30)
    assert proc.returncode == 0, "Node parity runner failed"
    return json.loads(proc.stdout)


def browser_verdicts(vectors):
    # Fulfill the page and both ES modules from memory in an offline context.
    origin = "http://127.0.0.1/"
    modules = {origin + path.name: path.read_text(encoding="utf8") for path in (CORE, ADAPTER)}
    html = """<script type="importmap">
      {"imports":{"node:crypto":"./browser_parity.mjs","node:zlib":"./browser_parity.mjs"}}
    </script>"""
    requests = []

    def intercept(route):
        url = route.request.url
        if url == origin:
            return route.fulfill(content_type="text/html", body=html)
        if url in modules:
            return route.fulfill(content_type="text/javascript", body=modules[url])
        requests.append(route.request.method)
        route.abort()

    with sync_playwright() as playwright:
        chromium = playwright.chromium
        channel = "chromium" if Path(chromium.executable_path).exists() else "chrome"
        with chromium.launch(channel=channel, headless=True) as browser:
            page = browser.new_page(offline=True, service_workers="block")
            page.route("**/*", intercept)
            page.goto(origin)
            verdicts = page.evaluate("""async vectors => {
                const {parity} = await import('./browser_parity.mjs')
                return parity(await import('./crypto_core.mjs'), vectors)
            }""", vectors)
            assert not requests, "Unexpected request during offline browser verification"
            return verdicts


def test_offline_receipt_parity():
    vectors, expected = corpus()
    # UTF-16 orders the supplementary plane key before this BMP key.
    assert strict_jcs_bytes({"\ue000": 2, "\U00010000": 1}, utf16_keys=True) == (
        '{"\U00010000":1,"\ue000":2}'.encode())
    with (patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS")) as dns,
          patch.object(socket.socket, "connect", side_effect=AssertionError("RPC")) as connect):
        python = {name: python_verdict(raw, pin) for name, raw, pin in vectors}
        dns.assert_not_called()
        connect.assert_not_called()
    runs = {
        "python": python,
        "node": node_verdicts(vectors),
        "browser": browser_verdicts(vectors),
    }
    # Report case labels only. Proof material never appears in assertion output.
    mismatches = [(runtime, name) for runtime, results in runs.items()
                  for name, verdict in expected.items() if results.get(name) is not verdict]
    assert not mismatches
