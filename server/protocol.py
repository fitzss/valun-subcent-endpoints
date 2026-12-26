"""Stateless payment envelopes. Signed voucher authority belongs to ClearingLedger."""

import base64
import re
from collections.abc import Mapping

from .errors import SubcentError
from .jcs_strict import MAX_INT, is_digest, strict_jcs_bytes, strict_json_loads
from .x402_rail import (
    VALID_X402_SCHEMES,
    validate_x402_evm_authorization,
    validate_x402_signature_hex,
)

MCP_PROTOCOL_VERSION = "2026-07-28"
_PAYMENT_HEADERS = {
    "payment-signature", "authorization", "x-mpp-session-id",
    "x-valun-voucher", "x-valun-tab-id", "x-valun-seq", "x-payment",
}


def _check(condition):
    if not condition:
        raise SubcentError("E_HTTP402_INVALID", "Invalid or conflicting payment credentials")


def _identifier(value):
    _check(type(value) is str and re.fullmatch(r"[\x21-\x7e]{1,256}", value)
           and '"' not in value and "\\" not in value)
    return value


def _positive(value):
    _check(type(value) is int and 0 < value <= MAX_INT)
    return value


def _encode(obj, *, url=False):
    raw = strict_jcs_bytes(obj, utf16_keys=True)
    if url:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    return base64.b64encode(raw).decode("ascii")


def _decode(value, *, url=False):
    alphabet = r"[a-zA-Z0-9_-]+={0,2}" if url else r"[a-zA-Z0-9+/]+={0,2}"
    _check(type(value) is str and len(value) <= 32768 and re.fullmatch(alphabet, value))
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4),
                               altchars=b"-_" if url else None, validate=True)
        canonical = (base64.urlsafe_b64encode if url else base64.b64encode)(raw).decode()
        _check(value in (canonical, canonical.rstrip("=")))
        parsed = strict_json_loads(raw)
        _check(type(parsed) is dict)
        return parsed
    except ValueError as exc:
        raise SubcentError("E_HTTP402_INVALID", "Invalid payment encoding") from exc


def build_x402_challenge_header(url, amount_micro, *, network, quote_id, schema_sha256,
                                 max_batch_micro) -> str:
    _check(is_digest(schema_sha256) and type(url) is str and url)
    offer = {
        "network": _identifier(network), "asset": "USD_MICRO", "amount": str(_positive(amount_micro)),
        "extra": {"quoteId": _identifier(quote_id), "tabSupported": True,
                  "maxBatchMicro": _positive(max_batch_micro), "schemaSha256": schema_sha256},
    }
    return _encode({"x402Version": 2, "resource": {"url": url},
                    "accepts": [{"scheme": s, **offer} for s in ("valun-netted", "exact")]})


def build_x402_base_challenge_headers(
    url: str,
    amount_micro: int,
    *,
    accepts: list[dict],
    schema_sha256: str,
    network: str,
    payment_rail: str,
    description: str = "",
) -> dict[str, str]:
    _check(is_digest(schema_sha256) and type(url) is str and bool(url))
    _check(type(accepts) is list and bool(accepts))
    resource = {"url": url, "mimeType": "application/json"}
    if description:
        resource["description"] = description
    return {
        "PAYMENT-REQUIRED": _encode({"x402Version": 2, "resource": resource, "accepts": accepts}),
        "X-Valun-Schema-Sha256": schema_sha256,
        "X-Valun-Amount-Micro": str(_positive(amount_micro)),
        "X-Valun-Payment-Rail": _identifier(payment_rail),
        "X-Valun-Network": _identifier(network),
    }


def build_mpp_challenge_headers(amount_micro, *, challenge_id, realm, method, intent,
                                network) -> dict[str, str]:
    for field in (challenge_id, realm, method, intent, network):
        _identifier(field)
    request = _encode({"currency": "USD_MICRO", "amount": str(_positive(amount_micro)),
                       "intent": intent, "network": network}, url=True)
    return {
        "WWW-Authenticate": (f'Payment id="{challenge_id}", realm="{realm}", method="{method}", '
                             f'intent="{intent}", request="{request}"'),
        "X-MPP-Challenge": _encode({"id": challenge_id, "realm": realm, "method": method,
                                    "intent": intent, "request": request}, url=True),
    }


def build_l402_challenge_headers(
    *, macaroon: str, invoice: str, amount_micro: int, amount_sats: int, schema_sha256: str,
    payment_rail: str, payment_hash: str, hold_invoice: bool = False,
) -> dict[str, str]:
    _check(is_digest(schema_sha256) and is_digest(payment_hash))
    _check(type(macaroon) is str and re.fullmatch(r"[A-Za-z0-9_.-]{16,16384}", macaroon))
    _check(type(invoice) is str and re.fullmatch(r"ln[a-z0-9]{20,8192}", invoice))
    headers = {
        "WWW-Authenticate": f'L402 macaroon="{macaroon}", invoice="{invoice}"',
        "X-Valun-Schema-Sha256": schema_sha256,
        "X-Valun-Amount-Micro": str(_positive(amount_micro)),
        "X-Valun-Amount-Sats": str(_positive(amount_sats)),
        "X-Valun-Payment-Rail": _identifier(payment_rail),
        "X-Valun-Payment-Hash": payment_hash,
    }
    if hold_invoice:
        headers["X-Valun-Hold-Invoice"] = "1"
    return headers


def _objects(data, *fields):
    objects = [data]
    for field in fields:
        if field in data:
            _check(type(data[field]) is dict)
            objects.append(data[field])
    return objects


def _one(objects, *names, required=True):
    values = [obj[k] for obj in objects for k in names if k in obj]
    if not values and not required:
        return None
    _check(values and values[0] is not None and all(type(v) is type(values[0]) and v == values[0]
                                                   for v in values))
    return values[0]


def _binding(voucher, tab_id, seq):
    _check(type(voucher) is dict and voucher and type(tab_id) is str
           and re.fullmatch(r"[ -~]{1,128}", tab_id) and tab_id == tab_id.strip())
    _check(voucher.get("tab_id") == tab_id and type(voucher.get("seq")) is int
           and voucher["seq"] == _positive(seq))
    return {"voucher": voucher, "tab_id": tab_id, "seq": seq}


def _x402_facilitator(data):
    accepted = data.get("accepted")
    payload = data.get("payload")
    _check(type(accepted) is dict and type(payload) is dict)
    scheme = accepted.get("scheme")
    network = accepted.get("network")
    asset = accepted.get("asset")
    amount = accepted.get("amount")
    pay_to = accepted.get("payTo")
    _check(type(scheme) is str and scheme in VALID_X402_SCHEMES)
    _check(type(network) is str and re.fullmatch(r"eip155:[1-9][0-9]{0,12}", network) is not None)
    _check(type(asset) is str and re.fullmatch(r"0x[0-9a-fA-F]{40}", asset) is not None)
    _check(type(pay_to) is str and re.fullmatch(r"0x[0-9a-fA-F]{40}", pay_to) is not None)
    _check(type(amount) is str and re.fullmatch(r"[1-9][0-9]{0,18}", amount) is not None)
    for top_key, expected in (("scheme", scheme), ("network", network)):
        if top_key in data:
            _check(data[top_key] == expected)
    signature = validate_x402_signature_hex(payload.get("signature"))
    authorization = validate_x402_evm_authorization(payload.get("authorization"))
    _check(authorization["to"].lower() == pay_to.lower() and authorization["value"] == amount)
    extra = accepted.get("extra")
    tab_id = None
    max_batch_micro = None
    schema_pin = None
    if extra is not None:
        _check(type(extra) is dict)
        if "tabId" in extra:
            tab_id = extra["tabId"]
            _check(type(tab_id) is str and re.fullmatch(r"[ -~]{1,128}", tab_id) and tab_id == tab_id.strip())
        if "maxBatchMicro" in extra:
            max_batch_micro = _positive(extra["maxBatchMicro"])
        if "schemaSha256" in extra:
            schema_pin = extra["schemaSha256"]
            _check(is_digest(schema_pin))
    return {
        "protocol": "x402",
        "mode": "facilitator",
        "payment_payload": data,
        "accepted": accepted,
        "scheme": scheme,
        "network": network,
        "asset": asset,
        "pay_to": pay_to,
        "amount": amount,
        "payer": authorization["from"],
        "nonce": authorization["nonce"],
        "authorization": authorization,
        "signature": signature,
        "tab_id": tab_id,
        "max_batch_micro": max_batch_micro,
        "schema_sha256": schema_pin,
    }


def _x402(data):
    _check(type(data.get("x402Version")) is int and data["x402Version"] == 2)
    parts = _objects(data, "payload", "accepted", "extra")
    for part in parts[1:]:
        parts.extend(_objects(part, "extra")[1:])
    voucher = _one(parts, "voucher", required=False)
    if voucher is None:
        return _x402_facilitator(data)
    ctx = _binding(voucher, _one(parts, "tabId", "tab_id"), _one(parts, "seq"))
    scheme = _one(parts, "scheme")
    network = _identifier(_one(parts, "network"))
    quote = _identifier(_one(parts, "quoteId", "quote_id"))
    _check(scheme in ("valun-netted", "exact") and network == voucher.get("network"))
    for name, expected in (("asset", "USD_MICRO"), ("amount", str(voucher.get("amount_micro"))),
                           ("schemaSha256", voucher.get("expected_schema_sha256"))):
        value = _one(parts, name, required=False)
        _check(value is None or value == expected)
    return {**ctx, "protocol": "x402", "mode": "voucher", "scheme": scheme, "network": network, "quote_id": quote}


def _mpp(data):
    parts = _objects(data, "payload", "challenge")
    voucher = _one(parts, "voucher")
    tab = _one(parts, "session_tab_id", "sessionTabId")
    ctx = _binding(voucher, tab, _one(parts, "seq"))
    challenge = _identifier(_one(parts, "challenge_id", "challengeId", "id"))
    amount = _positive(_one(parts, "amount_micro"))
    cumulative = _positive(_one(parts, "cumulative_micro"))
    _check(amount == voucher.get("amount_micro") and cumulative >= amount)
    network = _one(parts, "network", required=False)
    _check(network is None or network == voucher.get("network"))
    return {**ctx, "protocol": "mpp", "challenge_id": challenge, "session_tab_id": tab,
            "amount_micro": amount, "cumulative_micro": cumulative}


def parse_inbound_payment(headers: Mapping[str, str]) -> dict | None:
    h = {}
    for name, value in headers.items():
        name = name.lower()
        if name in _PAYMENT_HEADERS:
            _check(name not in h and type(value) is str and value)
            h[name] = value
    if not h:
        return None
    if "x-payment" in h:
        raise SubcentError(
            "E_HTTP402_INVALID",
            "Legacy x402 V1 X-PAYMENT header is unsupported; use x402 V2 PAYMENT-SIGNATURE",
        )
    _check(sum(k in h for k in ("payment-signature", "authorization", "x-valun-voucher")) == 1)
    if "payment-signature" in h:
        ctx = _x402(_decode(h["payment-signature"]))
        if ctx.get("mode") == "facilitator":
            _check("x-valun-seq" not in h and "x-mpp-session-id" not in h)
            if "x-valun-tab-id" in h:
                hdr_tab = h["x-valun-tab-id"]
                _check(re.fullmatch(r"[ -~]{1,128}", hdr_tab) is not None and hdr_tab == hdr_tab.strip())
                if ctx["tab_id"] is not None:
                    _check(ctx["tab_id"] == hdr_tab)
                ctx["tab_id"] = hdr_tab
            return ctx
    elif "authorization" in h:
        scheme, sep, token = h["authorization"].partition(" ")
        _check(bool(sep) and bool(token))
        low_scheme = scheme.lower()
        if low_scheme == "payment":
            ctx = _mpp(_decode(token, url=True))
        elif low_scheme == "l402":
            _check(not (h.keys() - {"authorization"}))
            macaroon, colon, preimage = token.partition(":")
            _check(bool(colon) and ":" not in preimage)
            _check(re.fullmatch(r"[A-Za-z0-9_.-]{16,16384}", macaroon) is not None)
            _check(preimage in ("", "hold") or re.fullmatch(r"[0-9a-f]{64}", preimage) is not None)
            return {"protocol": "l402", "macaroon": macaroon, "preimage_hex": preimage}
        else:
            _check(False)
    else:
        seq = h.get("x-valun-seq", "")
        _check(re.fullmatch("[1-9][0-9]{0,18}", seq))
        ctx = _binding(_decode(h["x-valun-voucher"]), h.get("x-valun-tab-id"), int(seq))
        ctx["protocol"] = "valun_tab"
    _check(h.get("x-valun-tab-id", ctx["tab_id"]) == ctx["tab_id"])
    _check(h.get("x-valun-seq", str(ctx["seq"])) == str(ctx["seq"]))
    if "x-mpp-session-id" in h:
        _check(ctx["protocol"] == "mpp" and h["x-mpp-session-id"] == ctx["tab_id"])
    return ctx


def build_payment_response_headers(protocol, payment_ctx, receipt_info, schema_sha256) -> dict[str, str]:
    tab, seq = payment_ctx["tab_id"], payment_ctx["seq"]
    payload = receipt_info.get("payload", receipt_info.get("receipt", {}).get("payload", {}))
    amount = receipt_info.get("amount_micro", payload.get("amount_micro"))
    cumulative = receipt_info.get("cumulative_micro", payload.get("total_micro"))
    proof = receipt_info["proof_fragment"]
    headers = {
        "X-Valun-Schema-Sha256": schema_sha256, "X-Valun-Proof": proof,
        "X-Valun-Verify-Url": receipt_info["verify_url"], "X-Valun-Tab-Id": tab,
        "X-Valun-Seq": str(seq), "X-Valun-Amount-Micro": str(amount),
        "X-Valun-Cumulative-Micro": str(cumulative), "X-Valun-Custody-Micro": "0",
    }
    fields = {"seq": seq, "amount_micro": amount, "cumulative_micro": cumulative, "proof_fragment": proof}
    if protocol == "x402":
        headers["PAYMENT-RESPONSE"] = _encode({
            **fields, "x402Version": 2, "success": True, "quoteId": payment_ctx["quote_id"], "tabId": tab})
    elif protocol == "mpp":
        headers["Payment-Receipt"] = _encode({
            **fields, "status": "success", "success": True, "challenge_id": payment_ctx["challenge_id"],
            "session_tab_id": tab}, url=True)
    else:
        _check(protocol in ("valun_tab", "mcp"))
        headers["X-Valun-Receipt"] = _encode({**fields, "status": "success", "tab_id": tab}, url=True)
    return headers


def build_l402_response_headers(receipt_info: Mapping, schema_sha256: str) -> dict[str, str]:
    headers = {
        "X-Valun-Schema-Sha256": schema_sha256,
        "X-Valun-Proof": receipt_info["proof_fragment"],
        "X-Valun-Verify-Url": receipt_info["verify_url"],
        "X-Valun-Payment-Rail": receipt_info["payment_rail"],
        "X-Valun-Payment-Hash": receipt_info["payment_hash"],
        "X-Valun-Amount-Micro": str(receipt_info["amount_micro"]),
        "X-Valun-Amount-Sats": str(receipt_info["amount_sats"]),
        "X-Valun-Custody-Micro": "0",
    }
    if receipt_info.get("preimage_hex"):
        headers["X-Valun-Preimage"] = receipt_info["preimage_hex"]
    return headers


def build_x402_base_response_headers(receipt_info: Mapping, schema_sha256: str) -> dict[str, str]:
    proof = receipt_info["proof_fragment"]
    payment_response = {
        "x402Version": 2,
        "success": True,
        "transaction": receipt_info["transaction"],
        "network": receipt_info["network"],
        "payer": receipt_info["payer"],
        "scheme": receipt_info["scheme"],
        "settlement_mode": receipt_info["settlement_mode"],
        "proof_fragment": proof,
    }
    headers = {
        "PAYMENT-RESPONSE": _encode(payment_response),
        "X-Valun-Schema-Sha256": schema_sha256,
        "X-Valun-Proof": proof,
        "X-Valun-Verify-Url": receipt_info["verify_url"],
        "X-Valun-Payment-Rail": receipt_info["payment_rail"],
        "X-Valun-Payment-Id": receipt_info["payment_id"],
        "X-Valun-Network": receipt_info["network"],
        "X-Valun-Amount-Micro": str(receipt_info["amount_micro"]),
        "X-Valun-Custody-Micro": "0",
    }
    return headers
