"""Signed public receipts. Both construction and offline verification use the same allowlists."""

import hmac
import re
from urllib.parse import unquote

from . import CARD_FLOOR_30C_MICRO, ENDPOINT_PRICES, MPP_CARD_FLOOR_50C_MICRO
from ._valun_loader import (
    MAX_PROOF_FRAGMENT_CHARS, KeyPair, decode_proof_fragment, domain_hash_jcs_sha256,
    encode_proof_fragment, schnorr_sign, schnorr_verify_ct,
)
from .errors import SubcentError
from .jcs_strict import MAX_INT, is_digest, require_int

CALL_RECEIPT_SCHEMA = "valun-subcent-call-receipt/1"
L402_RECEIPT_SCHEMA = "valun-subcent-l402-receipt/1"
X402_RECEIPT_SCHEMA = "valun-subcent-x402-receipt/1"
TAB_SETTLEMENT_SCHEMA = "valun-subcent-tab-settlement/1"
TELEMETRY_RECEIPT_SCHEMA = "valun-subcent-telemetry-receipt/1"
VERIFY_BASE = "https://valun.tech/verify/#proof="
TAB_RAILS = ("x402", "mpp", "valun_tab", "mcp")
RAILS = (*TAB_RAILS, "l402")
PROTOCOLS = ("http", "http402", "rest", *RAILS, "x402_base")
L402_PAYMENT_RAILS = ("l402-mainnet", "l402-testnet", "l402-mock")
X402_PAYMENT_RAILS = ("x402-base-mainnet", "x402-base-sepolia", "x402-mock")
PAYMENT_RAILS = (*L402_PAYMENT_RAILS, *X402_PAYMENT_RAILS, "x402-testnet")

_BUNDLE = {"schema", "payload", "evidence_hash", "server_pubkey_hex", "signature_hex"}
_COMMON = {"unit", "custody_held_micro", "leaked_micro"}
_TAB = _COMMON | {"tab_id_sha256", "calls_count", "total_micro", "tab_cap_micro"}
_CALL_HASHES = {"action_ref", "input_sha256", "output_sha256", "schema_sha256"}
_CALL = _TAB | _CALL_HASHES | {
    "seq", "seq_max", "endpoint", "tool_name", "rail", "protocol", "amount_micro", "created_at",
}
_CALL_OPTIONAL = {"payment_rail"}
_L402_HASHES = {"payment_hash", "input_sha256", "output_sha256", "schema_sha256"}
_L402 = _COMMON | _L402_HASHES | {
    "endpoint", "tool_name", "rail", "protocol", "transport", "payment_rail",
    "amount_micro", "amount_sats", "hold_invoice", "created_at",
}
_X402_HASHES = {
    "payment_id", "payer_sha256", "settlement_ref_sha256", "action_ref",
    "input_sha256", "output_sha256", "schema_sha256",
}
_X402 = _COMMON | _X402_HASHES | {
    "endpoint", "tool_name", "rail", "protocol", "transport", "payment_rail",
    "network", "asset", "scheme", "settlement_mode", "facilitator",
    "amount_micro", "created_at",
}


def fee_metrics(calls: int, tickets: int) -> dict:
    require_int(calls, name="calls", allow_zero=True)
    require_int(tickets, name="tickets", allow_zero=True)
    saved = max(0, calls - tickets)
    return {
        "fees_saved_vs_card_30c_micro": saved * CARD_FLOOR_30C_MICRO,
        "fees_saved_vs_mpp_50c_micro": saved * MPP_CARD_FLOOR_50C_MICRO,
        "gross_card_30c_floor_avoided_micro": calls * CARD_FLOOR_30C_MICRO,
        "gross_mpp_50c_floor_avoided_micro": calls * MPP_CARD_FLOOR_50C_MICRO,
    }


_FEES = set(fee_metrics(0, 0))
_SETTLEMENT = _TAB | _FEES | {
    "settlement_tickets", "net_settlement_micro", "batch_compression", "calls_sha256", "settled_at",
}
_METRICS = {
    "gross_micro_calls", "gross_volume_micro", "tabs_open", "tabs_settled", "calls_batched_total",
    "retry_loops_killed", "replays_blocked", "ssrf_blocked", "card_30c_floor_micro",
    "mpp_50c_floor_micro", "valun_per_call_fee_micro", "effective_settlement_tickets",
}
_TELEMETRY = _COMMON | _FEES | _METRICS | {
    "calls_by_endpoint", "calls_by_protocol", "batch_compression",
}


def _check(condition):
    if not condition:
        raise SubcentError("E_BUNDLE_FORMAT", "Invalid receipt fields or arithmetic")


def _uint(value):
    return type(value) is int and 0 <= value <= MAX_INT


def _check_fees(payload, calls, tickets):
    for key, expected in fee_metrics(calls, tickets).items():
        _check(_uint(payload[key]) and payload[key] == expected)


def _check_telemetry(p):
    _check(set(p) == _TELEMETRY and all(_uint(p[k]) for k in _METRICS))
    n, settled, batched = p["gross_micro_calls"], p["tabs_settled"], p["calls_batched_total"]
    for name, allowed in (("calls_by_endpoint", ENDPOINT_PRICES), ("calls_by_protocol", PROTOCOLS)):
        counts = p[name]
        _check(type(counts) is dict and all(k in allowed and _uint(v) for k, v in counts.items()))
        _check(sum(counts.values()) == n)
    volume = sum(ENDPOINT_PRICES[k] * v for k, v in p["calls_by_endpoint"].items())
    _check(p["gross_volume_micro"] == volume)
    direct_calls = p["calls_by_protocol"].get("l402", 0) + p["calls_by_protocol"].get("x402_base", 0)
    tab_calls = n - direct_calls
    _check(tab_calls >= 0)
    _check(settled <= batched <= min(tab_calls, settled * 1_000_000))
    _check(p["tabs_open"] <= tab_calls - batched <= p["tabs_open"] * 1_000_000)
    _check(p["batch_compression"] == f"{batched} -> {settled}")
    _check(p["effective_settlement_tickets"] == p["tabs_open"] + settled + direct_calls)
    _check(p["valun_per_call_fee_micro"] == 0)
    _check_fees(p, n, p["effective_settlement_tickets"])
    _check(p["card_30c_floor_micro"] == p["gross_card_30c_floor_avoided_micro"])
    _check(p["mpp_50c_floor_micro"] == p["gross_mpp_50c_floor_avoided_micro"])


def _check_l402_call(p):
    _check(set(p) == _L402)
    _check(all(is_digest(p[k]) for k in _L402_HASHES))
    _check(p["rail"] == "l402" and p["protocol"] == "l402")
    _check(p["transport"] in ("http", "mcp"))
    _check(p["payment_rail"] in L402_PAYMENT_RAILS)
    _check(type(p["hold_invoice"]) is bool)
    _check(_uint(p["amount_micro"]) and p["amount_micro"] >= 1)
    _check(_uint(p["amount_sats"]) and p["amount_sats"] >= 1)
    _check(_uint(p["created_at"]))
    endpoint = p["endpoint"]
    _check(type(endpoint) is str and re.fullmatch(r"/[A-Za-z0-9_./-]{1,255}", endpoint))
    if endpoint in ENDPOINT_PRICES:
        _check(p["tool_name"] == endpoint.removeprefix("/v1/").replace("-", "_"))
        _check(p["amount_micro"] == ENDPOINT_PRICES[endpoint])
    else:
        _check(type(p["tool_name"]) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", p["tool_name"]))


def _check_x402_call(p):
    _check(set(p) == _X402)
    _check(all(is_digest(p[k]) for k in _X402_HASHES))
    _check(p["rail"] == "x402" and p["protocol"] == "x402_base")
    _check(p["transport"] in ("http", "mcp"))
    _check(p["payment_rail"] in X402_PAYMENT_RAILS)
    _check(type(p["network"]) is str and re.fullmatch(r"eip155:[1-9][0-9]{0,12}", p["network"]) is not None)
    _check(type(p["asset"]) is str and re.fullmatch(r"0x[0-9a-fA-F]{40}", p["asset"]) is not None)
    _check(p["scheme"] in ("batch-settlement", "exact"))
    _check(p["settlement_mode"] in ("batched", "exact"))
    _check(p["facilitator"] in ("cdp", "circle_gateway", "http", "mock"))
    _check(_uint(p["amount_micro"]) and p["amount_micro"] >= 1)
    _check(_uint(p["created_at"]))
    endpoint = p["endpoint"]
    _check(type(endpoint) is str and re.fullmatch(r"/[A-Za-z0-9_./-]{1,255}", endpoint))
    if endpoint in ENDPOINT_PRICES:
        _check(p["tool_name"] == endpoint.removeprefix("/v1/").replace("-", "_"))
        _check(p["amount_micro"] == ENDPOINT_PRICES[endpoint])
    else:
        _check(type(p["tool_name"]) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", p["tool_name"]))


def _check_payload(schema, p):
    _check(schema in (
        CALL_RECEIPT_SCHEMA, L402_RECEIPT_SCHEMA, X402_RECEIPT_SCHEMA,
        TAB_SETTLEMENT_SCHEMA, TELEMETRY_RECEIPT_SCHEMA,
    ))
    _check(type(p) is dict and _COMMON <= p.keys() and p["unit"] == "USD_MICRO")
    for name in ("custody_held_micro", "leaked_micro"):
        _check(type(p[name]) is int and p[name] == 0)
    if schema == TELEMETRY_RECEIPT_SCHEMA:
        _check_telemetry(p)
        return
    if schema == L402_RECEIPT_SCHEMA:
        _check_l402_call(p)
        return
    if schema == X402_RECEIPT_SCHEMA:
        _check_x402_call(p)
        return
    if schema == CALL_RECEIPT_SCHEMA:
        _check(_CALL <= p.keys() <= _CALL | _CALL_OPTIONAL)
        if "payment_rail" in p:
            _check(p["payment_rail"] in PAYMENT_RAILS)
    else:
        _check(set(p) == _SETTLEMENT)
    _check(is_digest(p["tab_id_sha256"]))
    n, total, cap = p["calls_count"], p["total_micro"], p["tab_cap_micro"]
    _check(all(_uint(v) for v in (n, total, cap)) and 1 <= n <= 1_000_000 and n <= total <= cap)
    if schema == CALL_RECEIPT_SCHEMA:
        _check(all(is_digest(p[k]) for k in _CALL_HASHES))
        _check(all(_uint(p[k]) for k in ("seq", "seq_max", "amount_micro", "created_at")))
        _check(1 <= p["seq"] <= p["seq_max"] <= 1_000_000 and n <= p["seq_max"])
        _check(p["rail"] in TAB_RAILS and p["protocol"] in PROTOCOLS and p["protocol"] != "l402")
        endpoint = p["endpoint"]
        _check(type(endpoint) is str and re.fullmatch(r"/[A-Za-z0-9_./-]{1,255}", endpoint))
        if endpoint not in ENDPOINT_PRICES:
            _check(type(p["tool_name"]) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", p["tool_name"]))
            _check(1 <= p["amount_micro"] <= total - (n - 1))
            _check(n > 1 or total == p["amount_micro"])
            return
        _check(p["tool_name"] == endpoint.removeprefix("/v1/").replace("-", "_"))
        _check(p["amount_micro"] == ENDPOINT_PRICES[endpoint])
        n, total = n - 1, total - p["amount_micro"]
    else:
        _check(is_digest(p["calls_sha256"]) and _uint(p["settled_at"]))
        _check(_uint(p["settlement_tickets"]) and p["settlement_tickets"] == 1)
        _check(_uint(p["net_settlement_micro"]) and p["net_settlement_micro"] == total)
        _check(p["batch_compression"] == f"{n} -> 1")
        _check_fees(p, n, 1)
        # A settlement commits to call hashes, without identifying endpoints.
        # The ledger checks each line price before signing the aggregate.
        return
    # For n calls priced at 3, 4 or 8 thousand, the excess over 3n is
    # 5 per audit and 1 per domain check. The greedy count minimizes calls.
    audits, domains = divmod(total // 1000 - 3 * n, 5)
    _check(total % 1000 == 0 and audits >= 0 and audits + domains <= n)


def _result(bundle, fragment):
    return {
        "ok": True, "zero_rpc": True, "schema": bundle["schema"], "bundle": bundle,
        "payload": bundle["payload"], "proof_fragment": fragment,
        "verify_url": VERIFY_BASE + fragment, "pii_present": False,
    }


def build_receipt(schema: str, payload: dict, server_kp: KeyPair) -> dict:
    _check_payload(schema, payload)
    digest = domain_hash_jcs_sha256(schema, payload)
    bundle = {
        "schema": schema, "payload": payload, "evidence_hash": digest.hex(),
        "server_pubkey_hex": server_kp.pubkey.hex(),
        "signature_hex": schnorr_sign(digest, server_kp.secret_bytes, server_kp.pubkey).hex(),
    }
    return _result(bundle, encode_proof_fragment(bundle, compress=True))


def build_telemetry_receipt(stats: dict, server_kp: KeyPair) -> dict:
    _check(_TELEMETRY <= stats.keys() and stats.get("server_pubkey_hex") == server_kp.pubkey.hex())
    return build_receipt(TELEMETRY_RECEIPT_SCHEMA, {k: stats[k] for k in _TELEMETRY}, server_kp)


def verify_receipt_offline(
    fragment_or_url: str, *, expected_server_pubkey_hex: str | None = None
) -> dict:
    """Pin expected_server_pubkey_hex to establish the issuer's identity."""
    _check(type(fragment_or_url) is str and len(fragment_or_url) <= MAX_PROOF_FRAGMENT_CHARS + 2048)
    before, marker, after = fragment_or_url.partition("#")
    query = unquote(before.partition("?")[2])
    if re.search(r"(?:^|[&;?])proof=", query, re.IGNORECASE):
        raise SubcentError("E_QUERY_LEAK_FORBIDDEN", "Proof must stay in the URL fragment")
    fragment = (after if marker else before).removeprefix("proof=")
    _check(re.fullmatch(r"v1z\.[A-Za-z0-9_-]+", fragment))
    _check(fragment_or_url.isprintable() and fragment_or_url == fragment_or_url.strip())
    try:
        bundle = decode_proof_fragment(fragment_or_url)
        _check(set(bundle) == _BUNDLE)
        schema, payload = bundle["schema"], bundle["payload"]
        _check_payload(schema, payload)
        key, signature = bundle["server_pubkey_hex"], bundle["signature_hex"]
        _check(type(key) is str and re.fullmatch(r"0[23][0-9a-f]{64}", key))
        _check(type(signature) is str and re.fullmatch(r"[0-9a-f]{130}", signature))
        if expected_server_pubkey_hex is not None:
            _check(hmac.compare_digest(key, expected_server_pubkey_hex))
        digest = domain_hash_jcs_sha256(schema, payload)
        _check(is_digest(bundle["evidence_hash"]) and hmac.compare_digest(digest.hex(), bundle["evidence_hash"]))
        _check(schnorr_verify_ct(bytes.fromhex(signature), digest, bytes.fromhex(key)))
        return _result(bundle, fragment)
    except SubcentError:
        raise
    except (TypeError, ValueError, RecursionError) as exc:
        raise SubcentError("E_BUNDLE_FORMAT", "Malformed receipt fragment") from exc
