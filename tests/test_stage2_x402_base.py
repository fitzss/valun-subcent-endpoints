"""Stage 2 verification: x402 V2 Base Mainnet USDC (CDP batch & Circle Gateway) + dual-rail L402."""

import base64
import hashlib
import http.client
import json
import re
import subprocess
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts.smoke_e2e import HOOKS as SMOKE_HOOKS
from server._valun_loader import decode_proof_fragment, domain_hash_jcs_sha256, encode_proof_fragment, encode_test_bolt11
from server.app import SubcentServerApp, create_http_server
from server.errors import SubcentError
from server.jcs_strict import strict_jcs_bytes, strict_json_loads
from server.ledger import ClearingLedger
from server.lightning_rail import PhoenixdLightningBackend
from server.protocol import MCP_PROTOCOL_VERSION
from server.receipts import (
    L402_RECEIPT_SCHEMA,
    X402_RECEIPT_SCHEMA,
    build_telemetry_receipt,
    verify_receipt_offline,
)
from server.tools import TOOLS_BY_NAME
from server.x402_rail import (
    BASE_MAINNET_NETWORK,
    BASE_MAINNET_USDC_ASSET,
    BASE_SEPOLIA_NETWORK,
    BASE_SEPOLIA_USDC_ASSET,
    CIRCLE_GATEWAY_VERIFYING_CONTRACT_BASE,
    CdpBatchFacilitator,
    CircleGatewayFacilitator,
    MockX402Facilitator,
    ed25519_public_key,
    ed25519_sign,
    mint_cdp_ed25519_jwt,
    x402_backend_from_env,
)
from starter.python import TabClient
from test_wave2 import ARGS, HOOKS, rpc
from test_wave_a_l402 import PHOENIXD_FEATURE_PROFILE, parse_l402_www_auth, raw_request, verify_in_node

ROOT = Path(__file__).resolve().parents[1]
EXTRACT, DOMAIN, AUDIT = (TOOLS_BY_NAME[k] for k in ("extract", "verify_domain", "audit_diff"))
MERCHANT_ADDR = "0x2222222222222222222222222222222222222222"
PAYER_ADDR = "0x3333333333333333333333333333333333333333"
PAYER_ADDR_2 = "0x4444444444444444444444444444444444444444"


@contextmanager
def serving(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def _b64_encode(obj: dict) -> str:
    return base64.b64encode(strict_jcs_bytes(obj, utf16_keys=True)).decode("ascii")


def _b64_decode(raw: str) -> dict:
    return strict_json_loads(base64.b64decode(raw))


def _make_x402_signature_header(
    offer: dict,
    *,
    payer: str = PAYER_ADDR,
    nonce_tag: str = "nonce-1",
    valid_after: int = 0,
    valid_before: int | None = None,
    tab_id: str | None = None,
    max_batch_micro: int | None = None,
    schema_override: str | None = None,
) -> str:
    now = int(time.time())
    vb = now + 600 if valid_before is None else valid_before
    nonce = "0x" + hashlib.sha256(nonce_tag.encode("ascii")).hexdigest()
    accepted = json.loads(json.dumps(offer))
    if tab_id is not None:
        accepted.setdefault("extra", {})["tabId"] = tab_id
    if max_batch_micro is not None:
        accepted.setdefault("extra", {})["maxBatchMicro"] = max_batch_micro
    if schema_override is not None:
        accepted.setdefault("extra", {})["schemaSha256"] = schema_override
    sig_hex = "0x" + hashlib.sha256(f"sig:{payer}:{nonce}:{offer['amount']}".encode("ascii")).hexdigest() * 2 + "1b"
    payload = {
        "x402Version": 2,
        "accepted": accepted,
        "payload": {
            "signature": sig_hex,
            "authorization": {
                "from": payer,
                "to": accepted["payTo"],
                "value": accepted["amount"],
                "validAfter": str(valid_after),
                "validBefore": str(vb),
                "nonce": nonce,
            },
        },
    }
    return _b64_encode(payload)


def test_rfc8032_ed25519_and_cdp_jwt_minting():
    # RFC 8032 Section 7.1 Test Vector 1 (empty message)
    seed1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig1 = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed25519_public_key(seed1) == pub1
    assert ed25519_sign(seed1, b"") == sig1

    # RFC 8032 Section 7.1 Test Vector 2 (1-byte message 0x72)
    seed2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    pub2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig2 = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert ed25519_public_key(seed2) == pub2
    assert ed25519_sign(seed2, b"\x72") == sig2

    # Coinbase CDP EdDSA JWT structure check
    jws = mint_cdp_ed25519_jwt(
        key_id="org-key-1",
        seed=seed1,
        method="POST",
        url="https://api.cdp.coinbase.com/platform/v2/x402/verify",
        now_sec=1_800_000_000,
        nonce_hex="aa" * 16,
    )
    parts = jws.split(".")
    assert len(parts) == 3
    hdr = json.loads(base64.urlsafe_b64decode(parts[0] + "==="))
    pay = json.loads(base64.urlsafe_b64decode(parts[1] + "==="))
    assert hdr == {"alg": "EdDSA", "typ": "JWT", "kid": "org-key-1", "nonce": "aa" * 16}
    assert pay == {
        "aud": ["cdp_service"],
        "exp": 1_800_000_120,
        "iss": "cdp",
        "nbf": 1_800_000_000,
        "sub": "org-key-1",
        "uri": "POST api.cdp.coinbase.com/platform/v2/x402/verify",
    }
    raw_sig = base64.urlsafe_b64decode(parts[2] + "===")
    assert raw_sig == ed25519_sign(seed1, f"{parts[0]}.{parts[1]}".encode("ascii"))


def test_x402_env_config_fail_closed_and_testnet_fallback():
    assert x402_backend_from_env({}) is None
    assert x402_backend_from_env({"VALUN_X402_FACILITATOR": "  "}) is None

    # Fallback flag cleanly reverts to valun:subcent-testnet without stripping secrets
    assert x402_backend_from_env({
        "VALUN_X402_FACILITATOR": "cdp",
        "VALUN_X402_PAY_TO": MERCHANT_ADDR,
        "VALUN_X402_AUTH_TOKEN": "k1",
        "VALUN_X402_TESTNET_FALLBACK": "1",
    }) is None

    bad_pem = "-----BEGIN " + "EC KEY-----"
    for bad_env in (
        {"VALUN_X402_FACILITATOR": "unknown", "VALUN_X402_PAY_TO": MERCHANT_ADDR},
        {"VALUN_X402_FACILITATOR": "cdp"},
        {"VALUN_X402_FACILITATOR": "cdp", "VALUN_X402_PAY_TO": "0x" + "0" * 40, "VALUN_X402_AUTH_TOKEN": "k1"},
        {"VALUN_X402_FACILITATOR": "cdp", "VALUN_X402_PAY_TO": MERCHANT_ADDR},
        {
            "VALUN_X402_FACILITATOR": "cdp",
            "VALUN_X402_PAY_TO": MERCHANT_ADDR,
            "VALUN_X402_AUTH_TOKEN": "k1",
            "VALUN_X402_NETWORK": "eip155:1",
        },
        {
            "VALUN_X402_FACILITATOR": "cdp",
            "VALUN_X402_PAY_TO": MERCHANT_ADDR,
            "VALUN_X402_AUTH_TOKEN": "k1",
            "VALUN_X402_ASSET": BASE_SEPOLIA_USDC_ASSET,
        },
        {
            "VALUN_X402_FACILITATOR": "cdp",
            "VALUN_X402_PAY_TO": MERCHANT_ADDR,
            "VALUN_X402_CDP_API_KEY_ID": "kid1",
            "VALUN_X402_CDP_API_KEY_SECRET": bad_pem,
        },
        {"VALUN_X402_FACILITATOR": "circle_gateway"},
        {"VALUN_X402_FACILITATOR": "http", "VALUN_X402_PAY_TO": MERCHANT_ADDR},
    ):
        with pytest.raises(SubcentError, match="E_X402_CONFIG"):
            x402_backend_from_env(bad_env)

    # Valid CDP Ed25519 config via env
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    key_b64 = base64.b64encode(seed + ed25519_public_key(seed)).decode("ascii")
    cdp = x402_backend_from_env({
        "VALUN_X402_FACILITATOR": "cdp",
        "VALUN_X402_PAY_TO": MERCHANT_ADDR,
        "VALUN_X402_CDP_API_KEY_ID": "kid-cdp",
        "VALUN_X402_CDP_API_KEY_SECRET": key_b64,
    })
    assert isinstance(cdp, CdpBatchFacilitator)
    assert cdp.network == BASE_MAINNET_NETWORK
    assert cdp.asset == BASE_MAINNET_USDC_ASSET
    assert cdp.payment_rail == "x402-base-mainnet"
    assert cdp.accepted_schemes == ("batch-settlement", "exact")

    # Valid Circle Gateway Nanopayments config via env
    circle = x402_backend_from_env({
        "VALUN_X402_FACILITATOR": "circle_gateway",
        "VALUN_X402_PAY_TO": MERCHANT_ADDR,
    })
    assert isinstance(circle, CircleGatewayFacilitator)
    assert circle.network == BASE_MAINNET_NETWORK
    assert circle.asset == BASE_MAINNET_USDC_ASSET
    assert circle.payment_rail == "x402-base-mainnet"
    assert circle.settlement_mode == "batched"
    assert circle.verifying_contract == CIRCLE_GATEWAY_VERIFYING_CONTRACT_BASE

    # Base Sepolia cleanly labels x402-base-sepolia (never x402-base-mainnet)
    sepolia = x402_backend_from_env({
        "VALUN_X402_FACILITATOR": "circle_gateway",
        "VALUN_X402_PAY_TO": MERCHANT_ADDR,
        "VALUN_X402_NETWORK": BASE_SEPOLIA_NETWORK,
    })
    assert sepolia is not None and sepolia.payment_rail == "x402-base-sepolia"

    # Server refuses unbacked eip155:8453 and still blocks valun:mainnet / eip155:1
    with ClearingLedger(":memory:") as ledger:
        with pytest.raises(SubcentError, match="E_X402_CONFIG"):
            SubcentServerApp(ledger, network=BASE_MAINNET_NETWORK)
        for blocked_net in ("valun:mainnet", "eip155:1"):
            with pytest.raises(SubcentError, match="E_MAINNET_BLOCKED"):
                SubcentServerApp(ledger, network=blocked_net)


def test_x402_v2_base_challenge_v1_rejection_replay_retry_cage_and_422_latch(monkeypatch):
    frozen_now = int(time.time())
    monkeypatch.setattr("server.ledger._now", lambda now_sec=None: frozen_now)
    mock_fac = MockX402Facilitator(pay_to=MERCHANT_ADDR, network=BASE_MAINNET_NETWORK)
    assert mock_fac.payment_rail == "x402-mock"

    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, x402_backend=mock_fac, **SMOKE_HOOKS)
        assert app.network == BASE_MAINNET_NETWORK
        with serving(create_http_server(app, port=0)) as server:
            # 1. Discovery endpoints advertise Base Mainnet USDC cleanly
            st_wk, _, wk = raw_request(server, "/.well-known/x402")
            assert st_wk == 200
            assert wk["x402Version"] == 2
            assert wk["network"] == BASE_MAINNET_NETWORK
            assert wk["asset"] == BASE_MAINNET_USDC_ASSET
            assert wk["payTo"] == MERCHANT_ADDR
            assert wk["schemes"] == ["batch-settlement", "exact"]
            assert wk["settlementMode"] == "batched"

            # 2. Pure x402 V2 402 challenge (no WWW-Authenticate, no V1 X-PAYMENT)
            st402, h402, body402 = raw_request(server, EXTRACT.path, ARGS["extract"])
            assert st402 == 402
            assert "PAYMENT-REQUIRED" in h402
            assert "WWW-Authenticate" not in h402
            assert "X-MPP-Challenge" not in h402
            assert "X-PAYMENT" not in h402
            assert h402["X-Valun-Network"] == BASE_MAINNET_NETWORK
            assert h402["X-Valun-Schema-Sha256"] == EXTRACT.schema_sha256
            offer_env = _b64_decode(h402["PAYMENT-REQUIRED"])
            assert offer_env["x402Version"] == 2
            assert len(offer_env["accepts"]) == 2
            batch_offer = offer_env["accepts"][0]
            assert batch_offer["scheme"] == "batch-settlement"
            assert batch_offer["network"] == BASE_MAINNET_NETWORK
            assert batch_offer["asset"] == BASE_MAINNET_USDC_ASSET
            assert batch_offer["payTo"] == MERCHANT_ADDR
            assert batch_offer["amount"] == "3000"
            assert batch_offer["extra"]["name"] == "USD Coin"
            assert batch_offer["extra"]["version"] == "2"
            assert batch_offer["extra"]["schemaSha256"] == EXTRACT.schema_sha256
            assert body402["details"]["network"] == BASE_MAINNET_NETWORK

            # 3. Legacy x402 V1 X-PAYMENT header is explicitly rejected
            st_v1, _, err_v1 = raw_request(
                server, EXTRACT.path, ARGS["extract"], {"X-PAYMENT": "legacy-v1-blob"}
            )
            assert (st_v1, err_v1["error_code"]) == (400, "E_HTTP402_INVALID")
            assert err_v1["leaked_micro"] == 0

            # 4. Testnet voucher rejected fail-closed while Base facilitator is active
            tc = TabClient(rail="x402")
            v = tc.sign_call(
                endpoint=EXTRACT.path, tool_name=EXTRACT.name,
                amount_micro=EXTRACT.price_micro_usd, schema_sha256=EXTRACT.schema_sha256, seq=1,
            )
            st_tv, _, err_tv = raw_request(server, EXTRACT.path, ARGS["extract"], tc.build_x402_headers(v))
            assert (st_tv, err_tv["error_code"]) == (403, "E_VOUCHER_INVALID")
            assert err_tv["leaked_micro"] == 0

            # 5. Stale X-Valun-Schema-Sha256 fails closed BEFORE facilitator verify/settle (409 E_SCHEMA_DRIFT)
            sig_drift = _make_x402_signature_header(batch_offer, nonce_tag="drift-1")
            st_dr, _, err_dr = raw_request(
                server,
                EXTRACT.path,
                ARGS["extract"],
                {"PAYMENT-SIGNATURE": sig_drift, "X-Valun-Schema-Sha256": "0" * 64},
            )
            assert (st_dr, err_dr["error_code"]) == (409, "E_SCHEMA_DRIFT")
            assert err_dr["leaked_micro"] == 0
            assert mock_fac.verify_calls == 0 and mock_fac.settle_calls == 0

            # 5b. Expired authorization rejected BEFORE facilitator verify/settle
            sig_exp = _make_x402_signature_header(
                batch_offer, nonce_tag="expired-1", valid_after=0, valid_before=frozen_now - 10
            )
            st_exp, _, err_exp = raw_request(
                server,
                EXTRACT.path,
                ARGS["extract"],
                {"PAYMENT-SIGNATURE": sig_exp, "X-Valun-Schema-Sha256": EXTRACT.schema_sha256},
            )
            assert (st_exp, err_exp["error_code"]) == (401, "E_X402_INVALID")
            assert err_exp["leaked_micro"] == 0
            assert mock_fac.verify_calls == 0 and mock_fac.settle_calls == 0

            # 6. Schema rug-pull fails closed (422 E_DELIVERY_SCHEMA_MISMATCH, leaked_micro: 0, ZERO settle!)
            sig_422 = _make_x402_signature_header(batch_offer, nonce_tag="rug-pull-1")
            orig_route = app.routes[EXTRACT.path]
            try:
                app.routes = {
                    **app.routes,
                    EXTRACT.path: (replace(EXTRACT, execute=lambda a, **kw: {"broken": True}), ""),
                }
                st_rug, h_rug, err_rug = raw_request(
                    server,
                    EXTRACT.path,
                    ARGS["extract"],
                    {"PAYMENT-SIGNATURE": sig_422, "X-Valun-Schema-Sha256": EXTRACT.schema_sha256},
                )
                assert (st_rug, err_rug["error_code"]) == (422, "E_DELIVERY_SCHEMA_MISMATCH")
                assert err_rug["leaked_micro"] == 0
                assert err_rug["custody_held_micro"] == 0
                assert h_rug["X-Valun-Settlement-Skipped"] == "1"
                assert "X-Valun-Proof" not in h_rug
                assert mock_fac.verify_calls == 1
                assert mock_fac.settle_calls == 0
            finally:
                app.routes = {**app.routes, EXTRACT.path: orig_route}

            # 7. SSRF fault skips settlement (403 E_SSRF_BLOCKED, leaked_micro: 0, ZERO settle!)
            sig_ssrf = _make_x402_signature_header(batch_offer, nonce_tag="ssrf-1")
            st_ssrf, h_ssrf, err_ssrf = raw_request(
                server,
                EXTRACT.path,
                {"url": "https://127.0.0.1/"},
                {"PAYMENT-SIGNATURE": sig_ssrf, "X-Valun-Schema-Sha256": EXTRACT.schema_sha256},
            )
            assert (st_ssrf, err_ssrf["error_code"]) == (403, "E_SSRF_BLOCKED")
            assert err_ssrf["leaked_micro"] == 0
            assert h_ssrf["X-Valun-Settlement-Skipped"] == "1"
            assert mock_fac.settle_calls == 0

            # 8. Valid call succeeds with spend cage tab_id + cap = 6000 micro-USD
            sig_ok1 = _make_x402_signature_header(
                batch_offer, nonce_tag="ok-1", tab_id="cage-tab-1", max_batch_micro=6000
            )
            hdr_ok1 = {
                "PAYMENT-SIGNATURE": sig_ok1,
                "X-Valun-Schema-Sha256": EXTRACT.schema_sha256,
                "X-Valun-Tab-Id": "cage-tab-1",
                "X-Valun-Tab-Cap-Micro": "6000",
            }
            st_ok1, h_ok1, _ = raw_request(server, EXTRACT.path, ARGS["extract"], hdr_ok1)
            assert st_ok1 == 200
            assert mock_fac.settle_calls == 1
            assert h_ok1["X-Valun-Payment-Rail"] == "x402-mock"
            pay_resp = _b64_decode(h_ok1["PAYMENT-RESPONSE"])
            assert pay_resp["x402Version"] == 2 and pay_resp["success"] is True
            assert pay_resp["network"] == BASE_MAINNET_NETWORK
            assert pay_resp["settlement_mode"] == "batched"
            assert pay_resp["proof_fragment"] == h_ok1["X-Valun-Proof"]

            # 9. Exact replay (same nonce) -> 409 E_X402_REPLAY, zero additional settle
            st_rep, h_rep, err_rep = raw_request(server, EXTRACT.path, ARGS["extract"], hdr_ok1)
            assert (st_rep, err_rep["error_code"]) == (409, "E_X402_REPLAY")
            assert "X-Valun-Proof" not in h_rep
            assert mock_fac.settle_calls == 1

            # 10. Retry loop (DIFFERENT nonce, SAME action within bucket) -> 409 E_RETRY_LOOP_DETECTED, $0 spend!
            sig_retry = _make_x402_signature_header(
                batch_offer, nonce_tag="retry-fresh-nonce", tab_id="cage-tab-1", max_batch_micro=6000
            )
            st_loop, _, err_loop = raw_request(
                server,
                EXTRACT.path,
                ARGS["extract"],
                {
                    "PAYMENT-SIGNATURE": sig_retry,
                    "X-Valun-Schema-Sha256": EXTRACT.schema_sha256,
                    "X-Valun-Tab-Id": "cage-tab-1",
                    "X-Valun-Tab-Cap-Micro": "6000",
                },
            )
            assert (st_loop, err_loop["error_code"]) == (409, "E_RETRY_LOOP_DETECTED")
            assert err_loop["details"]["incremental_spend_micro"] == 0
            assert err_loop["details"]["prior_receipt_fragment"] == h_ok1["X-Valun-Proof"]
            assert mock_fac.settle_calls == 1

            # 11. Second distinct action fits spend cage (3000 + 3000 = 6000); third exceeds cap (403 E_TAB_CAP_EXCEEDED)
            sig_ok2 = _make_x402_signature_header(
                batch_offer, nonce_tag="ok-2", tab_id="cage-tab-1", max_batch_micro=6000
            )
            st_ok2, _, _ = raw_request(
                server,
                EXTRACT.path,
                {"url": "https://example.org/second"},
                {
                    "PAYMENT-SIGNATURE": sig_ok2,
                    "X-Valun-Schema-Sha256": EXTRACT.schema_sha256,
                    "X-Valun-Tab-Id": "cage-tab-1",
                    "X-Valun-Tab-Cap-Micro": "6000",
                },
            )
            assert st_ok2 == 200
            assert mock_fac.settle_calls == 2

            sig_cap = _make_x402_signature_header(
                batch_offer, nonce_tag="ok-3-over-cap", tab_id="cage-tab-1", max_batch_micro=6000
            )
            st_cap, _, err_cap = raw_request(
                server,
                EXTRACT.path,
                {"url": "https://example.org/third"},
                {
                    "PAYMENT-SIGNATURE": sig_cap,
                    "X-Valun-Schema-Sha256": EXTRACT.schema_sha256,
                    "X-Valun-Tab-Id": "cage-tab-1",
                    "X-Valun-Tab-Cap-Micro": "6000",
                },
            )
            assert (st_cap, err_cap["error_code"]) == (403, "E_TAB_CAP_EXCEEDED")
            assert err_cap["leaked_micro"] == 0
            assert mock_fac.settle_calls == 2

            # 12. Mock facilitator NEVER increments usdc_settled_base_mainnet_micro
            _, _, stats = raw_request(server, "/stats")
            assert stats["usdc_settled_base_mainnet_micro"] == 0
            assert stats["calls_by_payment_rail"]["x402-mock"] == 2
            assert stats["replays_blocked"] == 1
            assert stats["retry_loops_killed"] == 1
            assert stats["ssrf_blocked"] == 1
            assert stats["custody_held_micro"] == stats["leaked_micro"] == 0


def test_x402_concurrent_replay_race():
    mock_fac = MockX402Facilitator(pay_to=MERCHANT_ADDR, network=BASE_MAINNET_NETWORK)
    calls = 0
    calls_lock = threading.Lock()

    def counted_extract(args, **hooks):
        nonlocal calls
        with calls_lock:
            calls += 1
        return EXTRACT.execute(args, **hooks)

    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, x402_backend=mock_fac, **HOOKS)
        app.routes = {**app.routes, EXTRACT.path: (replace(EXTRACT, execute=counted_extract), "")}
        with serving(create_http_server(app, port=0)) as server:
            st, h, _ = raw_request(server, EXTRACT.path, ARGS["extract"])
            assert st == 402
            offer = _b64_decode(h["PAYMENT-REQUIRED"])["accepts"][0]
            sig = _make_x402_signature_header(offer, nonce_tag="race-nonce")
            headers = {"PAYMENT-SIGNATURE": sig, "X-Valun-Schema-Sha256": EXTRACT.schema_sha256}

            barrier = threading.Barrier(8, timeout=15)

            def fire(_):
                barrier.wait()
                return raw_request(server, EXTRACT.path, ARGS["extract"], headers)[0]

            with ThreadPoolExecutor(max_workers=8) as pool:
                codes = list(pool.map(fire, range(8)))
            assert codes.count(200) == 1
            assert codes.count(409) == 7
            assert calls == 1
            assert mock_fac.settle_calls == 1
            stats = ledger.get_stats()
            assert stats["gross_micro_calls"] == 1
            assert stats["replays_blocked"] == 7


def test_cdp_and_circle_gateway_base_mainnet_and_dual_rail_l402_receipts():
    """Tests live loopback CDP Batch, Circle Gateway Nanopayments, and dual-rail x402-base-mainnet vs l402-mainnet."""
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    key_b64 = base64.b64encode(seed + ed25519_public_key(seed)).decode("ascii")
    circle_key = "ck1"
    phoenix_pw = "pw"
    expected_basic = "Basic " + base64.b64encode((":" + phoenix_pw).encode()).decode()
    events: list[str] = []
    preimages: dict[str, str] = {}

    class FakeInfra(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send_json(self, code, obj):
            wire = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            auth_hdr = self.headers.get("Authorization", "")

            if self.path.startswith("/cdp/"):
                assert auth_hdr.startswith("Bearer ")
                jws = auth_hdr.split(" ", 1)[1]
                hdr_b64, pay_b64, _ = jws.split(".")
                hdr_obj = json.loads(base64.urlsafe_b64decode(hdr_b64 + "==="))
                pay_obj = json.loads(base64.urlsafe_b64decode(pay_b64 + "==="))
                assert hdr_obj["alg"] == "EdDSA" and hdr_obj["kid"] == "cdp-kid-1"
                assert pay_obj["iss"] == "cdp" and pay_obj["uri"].endswith(self.path)
                body = json.loads(raw)
                assert body["x402Version"] == 2
                payer = body["paymentPayload"]["payload"]["authorization"]["from"]
                nonce = body["paymentPayload"]["payload"]["authorization"]["nonce"]
                if self.path == "/cdp/verify":
                    events.append("cdp:verify")
                    return self._send_json(200, {"isValid": True, "payer": payer})
                if self.path == "/cdp/settle":
                    events.append("cdp:settle")
                    tx = "0x" + hashlib.sha256(f"cdp:{payer}:{nonce}".encode()).hexdigest()
                    return self._send_json(
                        200, {"success": True, "transaction": tx, "network": BASE_MAINNET_NETWORK, "payer": payer}
                    )

            if self.path.startswith("/circle/"):
                assert auth_hdr == f"Bearer {circle_key}"
                body = json.loads(raw)
                assert body["x402Version"] == 2
                extra = body["paymentRequirements"]["extra"]
                assert extra["name"] == "GatewayWalletBatched"
                assert extra["verifyingContract"] == CIRCLE_GATEWAY_VERIFYING_CONTRACT_BASE
                payer = body["paymentPayload"]["payload"]["authorization"]["from"]
                nonce = body["paymentPayload"]["payload"]["authorization"]["nonce"]
                if self.path == "/circle/verify":
                    events.append("circle:verify")
                    return self._send_json(200, {"isValid": True, "payer": payer})
                if self.path == "/circle/settle":
                    events.append("circle:settle")
                    tx = "0x" + hashlib.sha256(f"circle:{payer}:{nonce}".encode()).hexdigest()
                    return self._send_json(
                        200, {"success": True, "transaction": tx, "network": BASE_MAINNET_NETWORK, "payer": payer}
                    )

            if self.path == "/createinvoice":
                assert auth_hdr == expected_basic
                form = urllib.parse.parse_qs(raw)
                sats = int(form["amountSat"][0])
                pre = hashlib.sha256(f"ln:{len(preimages)}".encode()).digest()
                ph = hashlib.sha256(pre).digest()
                preimages[ph.hex()] = pre.hex()
                bolt11 = encode_test_bolt11(
                    payment_hash=ph, timestamp=int(time.time()), network="bc",
                    amount_sats=sats, expiry=600, feature_bits=PHOENIXD_FEATURE_PROFILE,
                )
                return self._send_json(200, {"serialized": bolt11, "paymentHash": ph.hex()})

            self._send_json(404, {"error": "unknown"})

    infra = ThreadingHTTPServer(("127.0.0.1", 0), FakeInfra)
    with serving(infra):
        base = f"http://127.0.0.1:{infra.server_port}"
        cdp = CdpBatchFacilitator(
            pay_to=MERCHANT_ADDR,
            base_url=f"{base}/cdp",
            cdp_api_key_id="cdp-kid-1",
            cdp_api_key_secret=key_b64,
        )
        circle = CircleGatewayFacilitator(
            pay_to=MERCHANT_ADDR,
            base_url=f"{base}/circle",
            api_key=circle_key,
        )
        phoenix = PhoenixdLightningBackend(base_url=base, auth_token=phoenix_pw)

        # Dual-rail server: CDP Base Mainnet USDC + Phoenixd Bitcoin Mainnet L402 side-by-side!
        with ClearingLedger(":memory:") as ledger:
            app = SubcentServerApp(ledger, x402_backend=cdp, ln_backend=phoenix, **SMOKE_HOOKS)
            with serving(create_http_server(app, port=0)) as server:
                # A. x402-base-mainnet over HTTP (/v1/extract, $0.003 = 3000 micro-USDC)
                st_ch, h_ch, _ = raw_request(server, EXTRACT.path, ARGS["extract"])
                assert st_ch == 402 and h_ch["X-Valun-Payment-Rail"] == "x402-base-mainnet"
                offer = _b64_decode(h_ch["PAYMENT-REQUIRED"])["accepts"][0]
                assert offer["scheme"] == "batch-settlement"
                sig_hdr = _make_x402_signature_header(offer, payer=PAYER_ADDR, nonce_tag="cdp-http-1")
                st_x, h_x, _ = raw_request(
                    server,
                    EXTRACT.path,
                    ARGS["extract"],
                    {"PAYMENT-SIGNATURE": sig_hdr, "X-Valun-Schema-Sha256": EXTRACT.schema_sha256},
                )
                assert st_x == 200
                assert h_x["X-Valun-Payment-Rail"] == "x402-base-mainnet"
                assert h_x["X-Valun-Network"] == BASE_MAINNET_NETWORK
                assert events[:2] == ["cdp:verify", "cdp:settle"]

                # Offline Airplane-Mode verification in Python + Node
                with patch("socket.getaddrinfo", side_effect=AssertionError("No network allowed")):
                    x_proof = verify_receipt_offline(
                        h_x["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                    )
                assert x_proof["zero_rpc"] is True
                assert x_proof["schema"] == X402_RECEIPT_SCHEMA
                xp = x_proof["payload"]
                assert xp["payment_rail"] == "x402-base-mainnet"
                assert xp["network"] == BASE_MAINNET_NETWORK
                assert xp["asset"] == BASE_MAINNET_USDC_ASSET
                assert xp["scheme"] == "batch-settlement"
                assert xp["settlement_mode"] == "batched"
                assert xp["facilitator"] == "cdp"
                assert xp["custody_held_micro"] == xp["leaked_micro"] == 0
                assert PAYER_ADDR.lower() not in json.dumps(x_proof["bundle"]).lower()

                node_x = verify_in_node(h_x["X-Valun-Verify-Url"], ledger.server_pubkey_hex)
                assert node_x["ok"] is True and node_x["bundle"] == x_proof["bundle"]

                # B. l402-mainnet on the SAME server (/v1/verify-domain, $0.004 = 4 sats)
                st_lch, h_lch, _ = raw_request(
                    server, DOMAIN.path, ARGS["verify_domain"], {"X-Valun-Rail": "l402"}
                )
                assert st_lch == 402 and h_lch["X-Valun-Payment-Rail"] == "l402-mainnet"
                mac, bolt11 = parse_l402_www_auth(h_lch["WWW-Authenticate"])
                assert bolt11.startswith("lnbc")
                ph = h_lch["X-Valun-Payment-Hash"]
                st_l, h_l, _ = raw_request(
                    server,
                    DOMAIN.path,
                    ARGS["verify_domain"],
                    {"Authorization": f"L402 {mac}:{preimages[ph]}", "X-Valun-Schema-Sha256": DOMAIN.schema_sha256},
                )
                assert st_l == 200 and h_l["X-Valun-Payment-Rail"] == "l402-mainnet"
                l_proof = verify_receipt_offline(
                    h_l["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                )
                assert l_proof["schema"] == L402_RECEIPT_SCHEMA
                assert l_proof["payload"]["payment_rail"] == "l402-mainnet"

                # C. Verify honest dual-rail /stats + offline telemetry receipt in Python & Node
                st_st, _, stats = raw_request(server, "/stats")
                assert st_st == 200
                assert stats["calls_by_payment_rail"]["x402-base-mainnet"] == 1
                assert stats["calls_by_payment_rail"]["l402-mainnet"] == 1
                assert stats["usdc_settled_base_mainnet_micro"] == 3000
                assert stats["sats_settled_mainnet"] == 4
                assert stats["external_callers"]["calls"] == 2
                assert stats["external_callers"]["volume_micro"] == 7000
                assert stats["custody_held_micro"] == stats["leaked_micro"] == 0
                assert PAYER_ADDR.lower() not in json.dumps(stats).lower()

                telem = build_telemetry_receipt(stats, ledger.server_kp)
                assert verify_receipt_offline(telem["verify_url"], expected_server_pubkey_hex=ledger.server_pubkey_hex)["ok"]
                assert verify_in_node(telem["verify_url"], ledger.server_pubkey_hex)["ok"]

            # D. Circle Gateway Nanopayments over stateless MCP (/mcp -> tools/call audit_diff, $0.008)
            app_circle = SubcentServerApp(ledger, x402_backend=circle, **SMOKE_HOOKS)
            with serving(create_http_server(app_circle, port=0)) as srv_circle:
                mcp_body = rpc("tools/call", name="audit_diff", arguments=ARGS["audit_diff"])
                mcp_hdr = {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION}
                st_c402, h_c402, _ = raw_request(srv_circle, "/mcp", mcp_body, mcp_hdr)
                assert st_c402 == 402 and h_c402["X-Valun-Payment-Rail"] == "x402-base-mainnet"
                c_offer = _b64_decode(h_c402["PAYMENT-REQUIRED"])["accepts"][0]
                assert c_offer["scheme"] == "exact"
                assert c_offer["extra"]["name"] == "GatewayWalletBatched"
                assert c_offer["extra"]["verifyingContract"] == CIRCLE_GATEWAY_VERIFYING_CONTRACT_BASE
                c_sig = _make_x402_signature_header(c_offer, payer=PAYER_ADDR_2, nonce_tag="circle-mcp-1")
                st_c200, h_c200, c_body = raw_request(
                    srv_circle,
                    "/mcp",
                    mcp_body,
                    {**mcp_hdr, "PAYMENT-SIGNATURE": c_sig, "X-Valun-Schema-Sha256": AUDIT.schema_sha256},
                )
                assert st_c200 == 200
                meta = c_body["result"]["_meta"]
                assert meta["payment_rail"] == "x402-base-mainnet"
                assert meta["settlement_mode"] == "batched"
                assert meta["network"] == BASE_MAINNET_NETWORK
                assert meta["valun_proof"] == h_c200["X-Valun-Proof"]
                c_proof = verify_receipt_offline(
                    h_c200["X-Valun-Verify-Url"], expected_server_pubkey_hex=ledger.server_pubkey_hex
                )
                assert c_proof["payload"]["facilitator"] == "circle_gateway"
                assert c_proof["payload"]["transport"] == "mcp"
                assert c_proof["payload"]["payment_rail"] == "x402-base-mainnet"
                assert verify_in_node(h_c200["X-Valun-Verify-Url"], ledger.server_pubkey_hex)["ok"]
                assert "circle:verify" in events and "circle:settle" in events


def test_worker_base_mainnet_passthrough_and_v1_rejection():
    mock_fac = MockX402Facilitator(pay_to=MERCHANT_ADDR, network=BASE_MAINNET_NETWORK)
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, x402_backend=mock_fac, **SMOKE_HOOKS)
        with serving(create_http_server(app, port=0)) as server:
            script = r"""
            import { createWorkerHandler } from './deploy/cloudflare/worker.mjs'
            let raw = ''
            for await (const c of process.stdin) raw += c
            const { port } = JSON.parse(raw)
            const worker = createWorkerHandler({
              fetch: async req => {
                const path = new URL(req.url).pathname
                return fetch('http://127.0.0.1:' + port + path, {
                  method: req.method,
                  headers: req.headers,
                  body: req.body ? await req.arrayBuffer() : undefined,
                })
              }
            })
            const env = { ORIGIN_URL: 'https://origin.example', EDGE_FAST_402: '1', VALUN_NETWORK: 'eip155:8453' }
            const v1 = await worker(new Request('https://edge.example/v1/extract', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', 'X-PAYMENT': 'legacy' },
              body: JSON.stringify({ url: 'https://example.org/' }),
            }), env)
            const wk = await worker(new Request('https://edge.example/.well-known/x402'), env)
            const ch = await worker(new Request('https://edge.example/v1/extract', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ url: 'https://example.org/' }),
            }), env)
            console.log(JSON.stringify({
              v1Status: v1.status,
              v1Code: (await v1.json()).error_code,
              wkJson: await wk.json(),
              chStatus: ch.status,
              chNetwork: ch.headers.get('x-valun-network'),
              chRail: ch.headers.get('x-valun-payment-rail'),
              chOffer: JSON.parse(atob(ch.headers.get('payment-required'))),
            }))
            """
            proc = subprocess.run(
                ["node", "--input-type=module", "-e", script],
                cwd=ROOT,
                input=json.dumps({"port": server.server_port}),
                text=True,
                encoding="utf-8",
                capture_output=True,
                check=True,
                timeout=30,
            )
            out = json.loads(proc.stdout)
            assert (out["v1Status"], out["v1Code"]) == (400, "E_HTTP402_INVALID")
            assert out["wkJson"]["network"] == BASE_MAINNET_NETWORK
            assert out["wkJson"]["asset"] == BASE_MAINNET_USDC_ASSET
            assert out["wkJson"]["payTo"] == MERCHANT_ADDR
            assert out["chStatus"] == 402
            assert out["chNetwork"] == BASE_MAINNET_NETWORK
            assert out["chRail"] == "x402-mock"
            assert out["chOffer"]["accepts"][0]["asset"] == BASE_MAINNET_USDC_ASSET


def test_x402_facilitator_failures_receipt_tampering_strip_and_mcp_manifests():
    # 1. Facilitator /verify rejection prevents tool execution and /settle
    bad_verify = MockX402Facilitator(pay_to=MERCHANT_ADDR, reject_verify=True)
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, x402_backend=bad_verify, **SMOKE_HOOKS)
        with serving(create_http_server(app, port=0)) as server:
            st, h, _ = raw_request(server, EXTRACT.path, ARGS["extract"])
            assert st == 402
            offer = _b64_decode(h["PAYMENT-REQUIRED"])["accepts"][0]
            sig = _make_x402_signature_header(offer, nonce_tag="bad-v")
            st2, _, err2 = raw_request(
                server, EXTRACT.path, ARGS["extract"], {"PAYMENT-SIGNATURE": sig}
            )
            assert (st2, err2["error_code"]) == (401, "E_X402_INVALID")
            assert err2["leaked_micro"] == 0
            assert bad_verify.verify_calls == 1 and bad_verify.settle_calls == 0

    # 2. Facilitator /settle failure emits no receipt and records 0 calls
    bad_settle = MockX402Facilitator(pay_to=MERCHANT_ADDR, reject_settle=True)
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, x402_backend=bad_settle, **SMOKE_HOOKS)
        with serving(create_http_server(app, port=0)) as server:
            st, h, _ = raw_request(server, EXTRACT.path, ARGS["extract"])
            offer = _b64_decode(h["PAYMENT-REQUIRED"])["accepts"][0]
            sig = _make_x402_signature_header(offer, nonce_tag="bad-s")
            st2, h2, err2 = raw_request(
                server, EXTRACT.path, ARGS["extract"], {"PAYMENT-SIGNATURE": sig}
            )
            assert (st2, err2["error_code"]) == (401, "E_X402_INVALID")
            assert "X-Valun-Proof" not in h2
            assert ledger.get_stats()["gross_micro_calls"] == 0

    # 3. Receipt tampering rejected offline in both Python and Node
    good_fac = MockX402Facilitator(pay_to=MERCHANT_ADDR)
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, x402_backend=good_fac, **SMOKE_HOOKS)
        with serving(create_http_server(app, port=0)) as server:
            st, h, _ = raw_request(server, EXTRACT.path, ARGS["extract"])
            offer = _b64_decode(h["PAYMENT-REQUIRED"])["accepts"][0]
            sig = _make_x402_signature_header(offer, nonce_tag="tamper-1")
            st_ok, h_ok, _ = raw_request(server, EXTRACT.path, ARGS["extract"], {"PAYMENT-SIGNATURE": sig})
            assert st_ok == 200
            frag = h_ok["X-Valun-Proof"]
            with pytest.raises(SubcentError, match="E_QUERY_LEAK_FORBIDDEN"):
                verify_receipt_offline("?proof=" + frag)
            for change in (
                {"payment_rail": "bogus-rail"},
                {"amount_micro": 9999},
                {"custody_held_micro": 1},  # invalid receipt fixture
            ):
                bundle = decode_proof_fragment(frag)
                bundle["payload"].update(change)
                digest = domain_hash_jcs_sha256(bundle["schema"], bundle["payload"])
                bundle.update(evidence_hash=digest.hex(), signature_hex=ledger.server_kp.sign(digest).hex())
                forged = encode_proof_fragment(bundle)
                with pytest.raises(SubcentError, match="E_BUNDLE_FORMAT"):
                    verify_receipt_offline(forged)
                proc = subprocess.run(
                    [
                        "node", "--input-type=module", "-e",
                        "import {verifyReceiptOffline} from './starter/node/crypto_core.mjs';"
                        "try { verifyReceiptOffline(process.argv[1]); process.exit(1) } catch (e) { process.exit(e.code === 'E_BUNDLE_FORMAT' ? 0 : 2) }",
                        forged,
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    timeout=20,
                )
                assert proc.returncode == 0

            # Clearing strip HTML renders safely with strict CSP
            st_html, h_html, page = raw_request(server, "/")
            assert st_html == 200
            assert "default-src 'none'" in h_html["Content-Security-Policy"]
            assert "<script" not in page.lower()

    # 4. Stage 2 MCP registry & directory metadata artifacts consistency
    server_json = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    glama_json = json.loads((ROOT / "glama.json").read_text(encoding="utf-8"))
    meta_json = json.loads((ROOT / "docs/mcp-directory-packets/directory-metadata.json").read_text(encoding="utf-8"))
    smithery_text = (ROOT / "smithery.yaml").read_text(encoding="utf-8")

    assert server_json["name"] == "io.github.fitzss/valun-subcent-endpoints"
    assert len(server_json["description"]) <= 100
    assert server_json["remotes"] == [{"type": "streamable-http", "url": "https://valun-subcent-endpoints.fly.dev/mcp"}]
    assert glama_json["maintainers"] == ["fitzss"]
    assert "type: \"http\"" in smithery_text and "required: []" in smithery_text
    assert meta_json["remoteMcpUrl"] == server_json["remotes"][0]["url"]
    assert meta_json["apiKeysRequired"] is False and meta_json["custodyHeldMicro"] == 0
    assert {t["name"]: t["schemaSha256"] for t in meta_json["tools"]} == {
        name: spec.schema_sha256 for name, spec in TOOLS_BY_NAME.items()
    }
    for packet in ("official-mcp-registry.md", "glama.md", "mcp-so.md", "pulsemcp.md", "smithery.md"):
        text = (ROOT / "docs/mcp-directory-packets" / packet).read_text(encoding="utf-8")
        assert "https://valun-subcent-endpoints.fly.dev/mcp" in text
        assert "#proof=v1z." in text

