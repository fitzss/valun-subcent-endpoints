"""Pluggable Lightning L402 backends, strict BOLT11 validation, and stateless macaroons."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from ._valun_loader import (
    Bolt11Error,
    Bolt11Invoice,
    HoldInvoiceSnapshot,
    LightningCapabilityError,
    LightningError,
    LndRestAdapter,
    LndRpcError,
    encode_test_bolt11,
    parse_bolt11,
    verify_preimage,
)
from .errors import SubcentError
from .jcs_strict import MAX_INT, is_digest, require_int, strict_jcs_bytes, strict_json_loads

DEFAULT_BTC_USD_PRICE = 100_000
DEFAULT_L402_EXPIRY_SEC = 600
DEFAULT_L402_MIN_REMAINING_SEC = 120
VALID_LN_PROVIDERS = frozenset({"lnd", "phoenixd", "lnbits", "mock"})
STANDARD_L402_MPP_PROVIDERS = frozenset({"phoenixd", "lnbits", "lnd"})
HOLD_OPTIONAL_MPP_PROVIDERS = frozenset({"lnd"})
# BOLT9 feature-bit policy:
# - AMP (30/31) and keysend (54/55) are ALWAYS forbidden (break invoice preimage binding).
# - Required basic_mpp (bit 16) is strictly forbidden in hold-invoice mode (forces multi-part
#   splitting, incompatible with single-HTLC hold accounting).
# - Optional basic_mpp (bit 17) is allowed on LND hold invoices because real LND sets bit 17
#   on every hold invoice; single-HTLC accounting is enforced at hold lookup time.
# - Standard non-hold L402 providers (phoenixd, lnbits, non-hold lnd) allow basic_mpp (16/17)
#   alongside modern Lightning routing bits (e.g., phoenixd's {8, 14, 17, 49, 149}).
# - Non-MPP / non-hold-capable providers fail closed on basic_mpp (16/17).
ALWAYS_FORBIDDEN_FEATURE_BITS = frozenset({30, 31, 54, 55})
HOLD_FORBIDDEN_FEATURE_BITS = frozenset({16})
BASIC_MPP_FEATURE_BITS = frozenset({16, 17})
L402_PAYMENT_RAILS = ("l402-mainnet", "l402-testnet", "l402-mock")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"", "0", "false", "no", "off"})


@dataclass(frozen=True, slots=True)
class CreatedInvoice:
    payment_hash_hex: str
    bolt11: str
    amount_sats: int
    network: str
    payment_rail: str
    is_hold: bool
    expires_at: int
    preimage_hex: str | None = None


@dataclass(frozen=True, slots=True)
class InvoiceStatus:
    payment_hash_hex: str
    state: str  # OPEN | ACCEPTED | SETTLED | CANCELLED
    settled_sats: int = 0
    coverage_msat: int = 0


class LightningBackend(Protocol):
    provider_name: str
    hold_invoice: bool

    def create_invoice(
        self,
        *,
        amount_sats: int,
        memo: str,
        expiry_sec: int = DEFAULT_L402_EXPIRY_SEC,
        now_sec: int | None = None,
    ) -> CreatedInvoice: ...

    def lookup_invoice(self, payment_hash_hex: str, *, expected_msat: int | None = None) -> InvoiceStatus: ...

    def settle_invoice(self, preimage_hex: str, *, expected_payment_hash_hex: str) -> None: ...

    def cancel_invoice(self, payment_hash_hex: str) -> None: ...


def _now_ts(now_sec: int | None = None) -> int:
    if now_sec is None:
        return time.time_ns() // 1_000_000_000
    return require_int(now_sec, name="now_sec", allow_zero=True)


def parse_btc_usd_price(raw: str | int | None = None) -> int:
    if raw is None:
        raw = os.getenv("VALUN_BTC_USD_PRICE", "")
    if isinstance(raw, int) and not isinstance(raw, bool):
        val = raw
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            return DEFAULT_BTC_USD_PRICE
        if not re.fullmatch(r"[1-9][0-9]{0,12}", text):
            raise SubcentError("E_LN_CONFIG", "VALUN_BTC_USD_PRICE must be a positive integer")
        val = int(text)
    else:
        raise SubcentError("E_LN_CONFIG", "VALUN_BTC_USD_PRICE must be a positive integer")
    if not 1 <= val <= MAX_INT:
        raise SubcentError("E_LN_CONFIG", "VALUN_BTC_USD_PRICE out of bounds")
    return val


def price_micro_to_sats(price_micro_usd: int, btc_usd_price: int = DEFAULT_BTC_USD_PRICE) -> int:
    """Exact integer ceiling conversion from micro-USD to satoshis (zero floats)."""
    require_int(price_micro_usd, name="price_micro_usd")
    require_int(btc_usd_price, name="btc_usd_price")
    return max(1, (price_micro_usd * 100 + btc_usd_price - 1) // btc_usd_price)


def derive_payment_rail(provider_name: str, bolt11_network: str) -> str:
    """Never mislabel mock or non-mainnet BOLT11 invoices as l402-mainnet."""
    if provider_name == "mock":
        if bolt11_network == "bc":
            raise SubcentError("E_L402_INVALID", "Mock provider cannot issue mainnet BOLT11 invoices")
        return "l402-mock"
    if bolt11_network == "bc":
        return "l402-mainnet"
    return "l402-testnet"


def validate_l402_bolt11(
    bolt11: str,
    *,
    expected_amount_sats: int,
    expected_payment_hash_hex: str | None = None,
    provider_name: str,
    hold_invoice: bool = False,
    now_sec: int | None = None,
    min_remaining_sec: int = DEFAULT_L402_MIN_REMAINING_SEC,
    expected_network: str | None = None,
    expected_payment_rail: str | None = None,
) -> tuple[Bolt11Invoice, str]:
    """Strictly validate a BOLT11 invoice using valun_core.lightning.parse_bolt11."""
    require_int(expected_amount_sats, name="expected_amount_sats")
    require_int(min_remaining_sec, name="min_remaining_sec", allow_zero=True)
    if type(hold_invoice) is not bool:
        raise SubcentError("E_L402_INVALID", "Invalid hold_invoice flag")
    now = _now_ts(now_sec)
    try:
        parsed = parse_bolt11(bolt11, allow_zero_amount=False)
    except (Bolt11Error, LightningError) as exc:
        raise SubcentError("E_L402_INVALID", "Malformed BOLT11 invoice") from exc
    if parsed.amount_msat is None or parsed.amount_msat <= 0 or parsed.amount_msat != expected_amount_sats * 1000:
        raise SubcentError("E_L402_INVALID", "BOLT11 invoice amount mismatch")
    if not isinstance(parsed.payment_hash, bytes) or len(parsed.payment_hash) != 32:
        raise SubcentError("E_L402_INVALID", "Invalid BOLT11 payment_hash")
    if hold_invoice:
        if provider_name in HOLD_OPTIONAL_MPP_PROVIDERS:
            forbidden_bits = ALWAYS_FORBIDDEN_FEATURE_BITS | HOLD_FORBIDDEN_FEATURE_BITS
        else:
            forbidden_bits = ALWAYS_FORBIDDEN_FEATURE_BITS | BASIC_MPP_FEATURE_BITS
    elif provider_name not in STANDARD_L402_MPP_PROVIDERS:
        forbidden_bits = ALWAYS_FORBIDDEN_FEATURE_BITS | BASIC_MPP_FEATURE_BITS
    else:
        forbidden_bits = ALWAYS_FORBIDDEN_FEATURE_BITS
    if parsed.feature_bits & forbidden_bits:
        raise SubcentError("E_L402_INVALID", "BOLT11 invoice contains forbidden feature bits")
    remaining_sec = parsed.expires_at - now
    if remaining_sec <= 0:
        raise SubcentError("E_L402_INVALID", "BOLT11 invoice expired")
    if remaining_sec < min_remaining_sec:
        raise SubcentError(
            "E_L402_INVALID",
            f"BOLT11 invoice remaining expiry below {min_remaining_sec}s minimum",
        )
    if expected_payment_hash_hex is not None:
        if not is_digest(expected_payment_hash_hex):
            raise SubcentError("E_L402_INVALID", "Invalid payment hash")
        if not hmac.compare_digest(parsed.payment_hash, bytes.fromhex(expected_payment_hash_hex)):
            raise SubcentError("E_L402_INVALID", "BOLT11 payment_hash mismatch")
    if expected_network is not None and parsed.network != expected_network:
        raise SubcentError("E_L402_INVALID", "BOLT11 network mismatch")
    rail = derive_payment_rail(provider_name, parsed.network)
    if expected_payment_rail is not None and rail != expected_payment_rail:
        raise SubcentError("E_L402_INVALID", "BOLT11 network does not match payment_rail")
    return parsed, rail


def _parse_bool_flag(raw: str | None, *, name: str) -> bool:
    val = (raw or "").strip().lower()
    if val in _TRUTHY:
        return True
    if val in _FALSY:
        return False
    raise SubcentError("E_LN_CONFIG", f"Invalid boolean value for {name}")


def _validate_http_url(raw: str, *, name: str) -> str:
    url = (raw or "").strip().rstrip("/")
    parts = urllib.parse.urlsplit(url)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or "@" in parts.netloc
        or parts.query
        or parts.fragment
        or not url.isprintable()
    ):
        raise SubcentError("E_LN_CONFIG", f"Invalid URL for {name}")
    return url


def _build_ssl_context(cert_b64: str | None) -> ssl.SSLContext | None:
    text = (cert_b64 or "").strip()
    if not text:
        return None
    try:
        pem_bytes = base64.b64decode(text, validate=True)
        pem_str = pem_bytes.decode("ascii")
        if "-----BEGIN CERTIFICATE-----" not in pem_str:
            raise ValueError("missing PEM header")
        ctx = ssl.create_default_context()
        ctx.load_verify_locations(cadata=pem_str)
        return ctx
    except Exception as exc:
        raise SubcentError("E_LN_CONFIG", "Invalid VALUN_LND_TLS_CERT_B64 certificate") from exc


def _http_json(
    url: str,
    *,
    method: str,
    headers: dict[str, str],
    body: bytes | None = None,
    timeout_sec: float = 10.0,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec, context=ssl_context) as resp:
            raw = resp.read(262_144)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise SubcentError("E_LN_UNAVAILABLE", "Lightning backend request failed") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SubcentError("E_LN_UNAVAILABLE", "Lightning backend returned invalid JSON") from exc
    if not isinstance(data, dict):
        raise SubcentError("E_LN_UNAVAILABLE", "Lightning backend returned unexpected payload")
    return data


class LndLightningBackend:
    """Wraps valun_core.lightning.LndRestAdapter with optional hold-invoice delivery latch."""

    provider_name = "lnd"

    def __init__(
        self,
        *,
        rest_url: str,
        macaroon_hex: str,
        tls_cert_b64: str | None = None,
        hold_invoice: bool = False,
        timeout_sec: float = 10.0,
    ) -> None:
        base_url = _validate_http_url(rest_url, name="VALUN_LND_REST_URL")
        mac = (macaroon_hex or "").strip()
        if not mac or len(mac) % 2 != 0 or not re.fullmatch(r"[0-9a-fA-F]+", mac):
            raise SubcentError("E_LN_CONFIG", "Invalid VALUN_LND_MACAROON_HEX")
        ssl_ctx = _build_ssl_context(tls_cert_b64)
        self.hold_invoice = bool(hold_invoice)
        self.adapter = LndRestAdapter(
            base_url,
            macaroon_hex=mac,
            timeout_sec=timeout_sec,
            ssl_context=ssl_ctx,
            allow_mainnet=True,
        )

    def create_invoice(
        self,
        *,
        amount_sats: int,
        memo: str,
        expiry_sec: int = DEFAULT_L402_EXPIRY_SEC,
        now_sec: int | None = None,
    ) -> CreatedInvoice:
        require_int(amount_sats, name="amount_sats")
        require_int(expiry_sec, name="expiry_sec")
        now = _now_ts(now_sec)
        try:
            if self.hold_invoice:
                preimage = secrets.token_bytes(32)
                payment_hash = hashlib.sha256(preimage).digest()
                snap = self.adapter.add_hold_invoice(
                    payment_hash,
                    amount_msat=amount_sats * 1000,
                    memo=memo,
                    expiry_sec=expiry_sec,
                )
                bolt11 = snap.payment_request
                ph_hex = payment_hash.hex()
                preimage_hex: str | None = preimage.hex()
            else:
                resp = self.adapter._request(
                    "POST",
                    "/v1/invoices",
                    {
                        "value": str(amount_sats),
                        "value_msat": str(amount_sats * 1000),
                        "memo": memo,
                        "expiry": str(expiry_sec),
                    },
                )
                bolt11 = str(resp.get("payment_request", ""))
                ph_hex = None
                preimage_hex = None
        except (LndRpcError, LightningCapabilityError, LightningError, urllib.error.URLError, OSError) as exc:
            raise SubcentError("E_LN_UNAVAILABLE", "LND invoice creation failed") from exc

        parsed, payment_rail = validate_l402_bolt11(
            bolt11,
            expected_amount_sats=amount_sats,
            expected_payment_hash_hex=ph_hex,
            provider_name=self.provider_name,
            hold_invoice=self.hold_invoice,
            now_sec=now,
        )
        return CreatedInvoice(
            payment_hash_hex=parsed.payment_hash.hex(),
            bolt11=parsed.raw,
            amount_sats=amount_sats,
            network=parsed.network,
            payment_rail=payment_rail,
            is_hold=self.hold_invoice,
            expires_at=parsed.expires_at,
            preimage_hex=preimage_hex,
        )

    def lookup_invoice(self, payment_hash_hex: str, *, expected_msat: int | None = None) -> InvoiceStatus:
        if not is_digest(payment_hash_hex):
            raise SubcentError("E_L402_INVALID", "Invalid payment_hash")
        ph = bytes.fromhex(payment_hash_hex)
        try:
            if self.hold_invoice:
                snap: HoldInvoiceSnapshot = self.adapter.lookup_hold_invoice(ph, expected_msat=expected_msat)
                settled = snap.expected_msat // 1000 if snap.state == "SETTLED" else 0
                acc = snap.accepted_htlcs
                target_msat = snap.expected_msat if expected_msat is None else expected_msat
                # Enforce single-HTLC accounting: real LND sets optional basic_mpp (bit 17)
                # on hold invoices, so multi-HTLC (MPP) splits must yield strictly zero coverage.
                coverage_msat = (
                    snap.coverage_msat
                    if (
                        snap.state == "ACCEPTED"
                        and len(acc) == 1
                        and acc[0].amt_msat == target_msat
                        and snap.coverage_msat == target_msat
                    )
                    else 0
                )
                return InvoiceStatus(
                    payment_hash_hex=payment_hash_hex,
                    state=snap.state,
                    settled_sats=settled,
                    coverage_msat=coverage_msat,
                )
            resp = self.adapter._request("GET", f"/v1/invoice/{payment_hash_hex}")
        except (LndRpcError, LightningCapabilityError, LightningError, urllib.error.URLError, OSError) as exc:
            raise SubcentError("E_LN_UNAVAILABLE", "LND invoice lookup failed") from exc

        raw_state = str(resp.get("state", "OPEN")).strip().upper()
        if raw_state == "CANCELED":
            raw_state = "CANCELLED"
        if raw_state not in ("OPEN", "ACCEPTED", "SETTLED", "CANCELLED"):
            raw_state = "SETTLED" if resp.get("settled") else "OPEN"
        settled_sats = int(resp.get("amt_paid_sat", resp.get("value", 0))) if raw_state == "SETTLED" else 0
        return InvoiceStatus(
            payment_hash_hex=payment_hash_hex,
            state=raw_state,
            settled_sats=settled_sats,
            coverage_msat=settled_sats * 1000,
        )

    def settle_invoice(self, preimage_hex: str, *, expected_payment_hash_hex: str) -> None:
        if not is_digest(preimage_hex) or not is_digest(expected_payment_hash_hex):
            raise SubcentError("E_L402_INVALID", "Invalid hold preimage or payment hash")
        preimage = bytes.fromhex(preimage_hex)
        payment_hash = bytes.fromhex(expected_payment_hash_hex)
        if not verify_preimage(preimage, payment_hash):
            raise SubcentError("E_L402_INVALID", "Hold preimage does not match payment_hash")
        try:
            self.adapter.settle_invoice(preimage, expected_payment_hash=payment_hash)
        except (LndRpcError, LightningError, urllib.error.URLError, OSError) as exc:
            raise SubcentError("E_LN_UNAVAILABLE", "LND hold invoice settlement failed") from exc

    def cancel_invoice(self, payment_hash_hex: str) -> None:
        if not is_digest(payment_hash_hex):
            raise SubcentError("E_L402_INVALID", "Invalid payment_hash")
        try:
            self.adapter.cancel_invoice(bytes.fromhex(payment_hash_hex))
        except (LndRpcError, LightningError, urllib.error.URLError, OSError) as exc:
            raise SubcentError("E_LN_UNAVAILABLE", "LND hold invoice cancel failed") from exc


class PhoenixdLightningBackend:
    """Lightweight HTTP Basic-Auth adapter for phoenixd (/createinvoice, /payments/incoming/{hash})."""

    provider_name = "phoenixd"
    hold_invoice = False

    def __init__(self, *, base_url: str, auth_token: str, timeout_sec: float = 10.0) -> None:
        self.base_url = _validate_http_url(base_url, name="VALUN_PHOENIXD_URL")
        if not isinstance(auth_token, str) or not auth_token.strip():
            raise SubcentError("E_LN_CONFIG", "Missing VALUN_PHOENIXD_PASSWORD")
        self._auth_header = "Basic " + base64.b64encode((":" + auth_token).encode("utf-8")).decode("ascii")
        self.timeout_sec = float(timeout_sec)

    def _headers(self, *, content_type: str | None = None) -> dict[str, str]:
        headers = {"Authorization": self._auth_header, "Accept": "application/json"}
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def create_invoice(
        self,
        *,
        amount_sats: int,
        memo: str,
        expiry_sec: int = DEFAULT_L402_EXPIRY_SEC,
        now_sec: int | None = None,
    ) -> CreatedInvoice:
        require_int(amount_sats, name="amount_sats")
        require_int(expiry_sec, name="expiry_sec")
        now = _now_ts(now_sec)
        form = urllib.parse.urlencode(
            {
                "amountSat": str(amount_sats),
                "description": memo,
                "expirySeconds": str(expiry_sec),
            }
        ).encode("utf-8")
        resp = _http_json(
            f"{self.base_url}/createinvoice",
            method="POST",
            headers=self._headers(content_type="application/x-www-form-urlencoded"),
            body=form,
            timeout_sec=self.timeout_sec,
        )
        bolt11 = str(resp.get("serialized", ""))
        raw_hash = resp.get("paymentHash")
        expected_hash = str(raw_hash).strip().lower() if raw_hash is not None else None
        parsed, payment_rail = validate_l402_bolt11(
            bolt11,
            expected_amount_sats=amount_sats,
            expected_payment_hash_hex=expected_hash,
            provider_name=self.provider_name,
            hold_invoice=self.hold_invoice,
            now_sec=now,
        )
        return CreatedInvoice(
            payment_hash_hex=parsed.payment_hash.hex(),
            bolt11=parsed.raw,
            amount_sats=amount_sats,
            network=parsed.network,
            payment_rail=payment_rail,
            is_hold=False,
            expires_at=parsed.expires_at,
        )

    def lookup_invoice(self, payment_hash_hex: str, *, expected_msat: int | None = None) -> InvoiceStatus:
        if not is_digest(payment_hash_hex):
            raise SubcentError("E_L402_INVALID", "Invalid payment_hash")
        resp = _http_json(
            f"{self.base_url}/payments/incoming/{payment_hash_hex}",
            method="GET",
            headers=self._headers(),
            timeout_sec=self.timeout_sec,
        )
        is_paid = bool(resp.get("isPaid", False))
        received_sat = int(resp.get("receivedSat", 0)) if is_paid else 0
        return InvoiceStatus(
            payment_hash_hex=payment_hash_hex,
            state="SETTLED" if is_paid else "OPEN",
            settled_sats=received_sat,
            coverage_msat=received_sat * 1000,
        )

    def settle_invoice(self, preimage_hex: str, *, expected_payment_hash_hex: str) -> None:
        raise SubcentError("E_LN_CONFIG", "phoenixd does not support hold invoices")

    def cancel_invoice(self, payment_hash_hex: str) -> None:
        raise SubcentError("E_LN_CONFIG", "phoenixd does not support hold invoices")


class LnbitsLightningBackend:
    """Lightweight REST adapter for LNbits (/api/v1/payments)."""

    provider_name = "lnbits"
    hold_invoice = False

    def __init__(self, *, base_url: str, api_key: str, timeout_sec: float = 10.0) -> None:
        self.base_url = _validate_http_url(base_url, name="VALUN_LNBITS_URL")
        if not isinstance(api_key, str) or not api_key.strip():
            raise SubcentError("E_LN_CONFIG", "Missing VALUN_LNBITS_API_KEY")
        self._api_key = api_key.strip()
        self.timeout_sec = float(timeout_sec)

    def _headers(self, *, json_body: bool = False) -> dict[str, str]:
        headers = {"X-Api-Key": self._api_key, "Accept": "application/json"}
        if json_body:
            headers["Content-Type"] = "application/json"
        return headers

    def create_invoice(
        self,
        *,
        amount_sats: int,
        memo: str,
        expiry_sec: int = DEFAULT_L402_EXPIRY_SEC,
        now_sec: int | None = None,
    ) -> CreatedInvoice:
        require_int(amount_sats, name="amount_sats")
        require_int(expiry_sec, name="expiry_sec")
        now = _now_ts(now_sec)
        body = strict_jcs_bytes({"out": False, "amount": amount_sats, "memo": memo, "expiry": expiry_sec})
        resp = _http_json(
            f"{self.base_url}/api/v1/payments",
            method="POST",
            headers=self._headers(json_body=True),
            body=body,
            timeout_sec=self.timeout_sec,
        )
        bolt11 = str(resp.get("payment_request") or resp.get("bolt11") or "")
        raw_hash = resp.get("payment_hash")
        expected_hash = str(raw_hash).strip().lower() if raw_hash is not None else None
        parsed, payment_rail = validate_l402_bolt11(
            bolt11,
            expected_amount_sats=amount_sats,
            expected_payment_hash_hex=expected_hash,
            provider_name=self.provider_name,
            hold_invoice=self.hold_invoice,
            now_sec=now,
        )
        return CreatedInvoice(
            payment_hash_hex=parsed.payment_hash.hex(),
            bolt11=parsed.raw,
            amount_sats=amount_sats,
            network=parsed.network,
            payment_rail=payment_rail,
            is_hold=False,
            expires_at=parsed.expires_at,
        )

    def lookup_invoice(self, payment_hash_hex: str, *, expected_msat: int | None = None) -> InvoiceStatus:
        if not is_digest(payment_hash_hex):
            raise SubcentError("E_L402_INVALID", "Invalid payment_hash")
        resp = _http_json(
            f"{self.base_url}/api/v1/payments/{payment_hash_hex}",
            method="GET",
            headers=self._headers(),
            timeout_sec=self.timeout_sec,
        )
        paid = bool(resp.get("paid", False))
        details = resp.get("details") if isinstance(resp.get("details"), dict) else {}
        amount_msat = abs(int(details.get("amount", 0))) if paid else 0
        return InvoiceStatus(
            payment_hash_hex=payment_hash_hex,
            state="SETTLED" if paid else "OPEN",
            settled_sats=amount_msat // 1000,
            coverage_msat=amount_msat,
        )

    def settle_invoice(self, preimage_hex: str, *, expected_payment_hash_hex: str) -> None:
        raise SubcentError("E_LN_CONFIG", "lnbits does not support hold invoices")

    def cancel_invoice(self, payment_hash_hex: str) -> None:
        raise SubcentError("E_LN_CONFIG", "lnbits does not support hold invoices")


class MockLightningBackend:
    """Deterministic local test backend. Strictly emits bcrt invoices labeled l402-mock."""

    provider_name = "mock"

    def __init__(self, *, hold_invoice: bool = False, seed: bytes = b"valun-l402-mock") -> None:
        self.hold_invoice = bool(hold_invoice)
        self._seed = bytes(seed)
        self._counter = 0
        self._lock = threading.Lock()
        self._invoices: dict[str, dict[str, Any]] = {}

    def create_invoice(
        self,
        *,
        amount_sats: int,
        memo: str,
        expiry_sec: int = DEFAULT_L402_EXPIRY_SEC,
        now_sec: int | None = None,
    ) -> CreatedInvoice:
        require_int(amount_sats, name="amount_sats")
        require_int(expiry_sec, name="expiry_sec")
        now = _now_ts(now_sec)
        with self._lock:
            self._counter += 1
            idx = self._counter
            preimage = hashlib.sha256(self._seed + b"\x00" + str(idx).encode("ascii")).digest()
            payment_hash = hashlib.sha256(preimage).digest()
            bolt11 = encode_test_bolt11(
                payment_hash=payment_hash,
                timestamp=now,
                network="bcrt",
                amount_sats=amount_sats,
                description=memo,
                expiry=expiry_sec,
            )
            parsed, payment_rail = validate_l402_bolt11(
                bolt11,
                expected_amount_sats=amount_sats,
                expected_payment_hash_hex=payment_hash.hex(),
                provider_name=self.provider_name,
                hold_invoice=self.hold_invoice,
                now_sec=now,
            )
            ph_hex = payment_hash.hex()
            self._invoices[ph_hex] = {
                "preimage_hex": preimage.hex(),
                "amount_sats": amount_sats,
                "amount_msat": amount_sats * 1000,
                "state": "OPEN",
                "is_hold": self.hold_invoice,
                "bolt11": parsed.raw,
            }
        return CreatedInvoice(
            payment_hash_hex=ph_hex,
            bolt11=parsed.raw,
            amount_sats=amount_sats,
            network="bcrt",
            payment_rail=payment_rail,
            is_hold=self.hold_invoice,
            expires_at=parsed.expires_at,
            preimage_hex=preimage.hex() if self.hold_invoice else None,
        )

    def simulate_pay(self, payment_hash_hex: str) -> str:
        """Test helper: pay a mock invoice (returns preimage for standard, locks ACCEPTED for hold)."""
        with self._lock:
            rec = self._invoices.get(payment_hash_hex)
            if rec is None:
                raise SubcentError("E_L402_INVALID", "Unknown mock invoice")
            if rec["is_hold"]:
                if rec["state"] != "OPEN":
                    raise SubcentError("E_L402_INVALID", f"Cannot lock hold invoice in state {rec['state']}")
                rec["state"] = "ACCEPTED"
                return "hold"
            if rec["state"] == "CANCELLED":
                raise SubcentError("E_L402_CANCELLED", "Mock invoice already cancelled")
            rec["state"] = "SETTLED"
            return rec["preimage_hex"]

    def accept_hold_htlc(self, payment_hash_hex: str) -> None:
        with self._lock:
            rec = self._invoices.get(payment_hash_hex)
            if rec is None or not rec["is_hold"]:
                raise SubcentError("E_L402_INVALID", "Unknown mock hold invoice")
            if rec["state"] != "OPEN":
                raise SubcentError("E_L402_INVALID", f"Mock hold invoice already {rec['state']}")
            rec["state"] = "ACCEPTED"

    def get_invoice_state(self, payment_hash_hex: str) -> str:
        with self._lock:
            rec = self._invoices.get(payment_hash_hex)
            if rec is None:
                raise SubcentError("E_L402_INVALID", "Unknown mock invoice")
            return rec["state"]

    def lookup_invoice(self, payment_hash_hex: str, *, expected_msat: int | None = None) -> InvoiceStatus:
        with self._lock:
            rec = self._invoices.get(payment_hash_hex)
            if rec is None:
                raise SubcentError("E_L402_INVALID", "Unknown mock invoice")
            state = rec["state"]
            expected = rec["amount_msat"] if expected_msat is None else expected_msat
            cov = expected if state == "ACCEPTED" and rec["amount_msat"] == expected else 0
            settled = rec["amount_sats"] if state == "SETTLED" else 0
            return InvoiceStatus(
                payment_hash_hex=payment_hash_hex,
                state=state,
                settled_sats=settled,
                coverage_msat=cov,
            )

    def settle_invoice(self, preimage_hex: str, *, expected_payment_hash_hex: str) -> None:
        if not is_digest(preimage_hex) or not is_digest(expected_payment_hash_hex):
            raise SubcentError("E_L402_INVALID", "Invalid preimage or payment hash")
        if not verify_preimage(bytes.fromhex(preimage_hex), bytes.fromhex(expected_payment_hash_hex)):
            raise SubcentError("E_L402_INVALID", "Preimage mismatch")
        with self._lock:
            rec = self._invoices.get(expected_payment_hash_hex)
            if rec is None:
                raise SubcentError("E_L402_INVALID", "Unknown mock invoice")
            if rec["state"] not in ("ACCEPTED", "SETTLED"):
                raise SubcentError("E_L402_INVALID", "Hold invoice is not ACCEPTED")
            rec["state"] = "SETTLED"

    def cancel_invoice(self, payment_hash_hex: str) -> None:
        with self._lock:
            rec = self._invoices.get(payment_hash_hex)
            if rec is None:
                raise SubcentError("E_L402_INVALID", "Unknown mock invoice")
            if rec["state"] == "SETTLED":
                raise SubcentError("E_L402_INVALID", "Cannot cancel settled invoice")
            rec["state"] = "CANCELLED"


def lightning_backend_from_env(env: Mapping[str, str] | None = None) -> LightningBackend | None:
    """Build configured Lightning backend from env vars, or None when unset. Fail-closed on invalid config."""
    source = os.environ if env is None else env
    raw_provider = (source.get("VALUN_LN_PROVIDER") or "").strip().lower()
    if not raw_provider:
        return None
    if raw_provider not in VALID_LN_PROVIDERS:
        raise SubcentError("E_LN_CONFIG", f"Unsupported VALUN_LN_PROVIDER: {raw_provider}")
    hold = _parse_bool_flag(source.get("VALUN_LN_HOLD_INVOICE"), name="VALUN_LN_HOLD_INVOICE")
    if raw_provider == "mock":
        return MockLightningBackend(hold_invoice=hold)
    if raw_provider == "lnd":
        return LndLightningBackend(
            rest_url=source.get("VALUN_LND_REST_URL", ""),
            macaroon_hex=source.get("VALUN_LND_MACAROON_HEX", ""),
            tls_cert_b64=source.get("VALUN_LND_TLS_CERT_B64", ""),
            hold_invoice=hold,
        )
    if hold:
        raise SubcentError("E_LN_CONFIG", "VALUN_LN_HOLD_INVOICE=1 requires VALUN_LN_PROVIDER=lnd or mock")
    if raw_provider == "phoenixd":
        return PhoenixdLightningBackend(
            base_url=source.get("VALUN_PHOENIXD_URL", ""),
            auth_token=source.get("VALUN_PHOENIXD_PASSWORD", ""),
        )
    return LnbitsLightningBackend(
        base_url=source.get("VALUN_LNBITS_URL", ""),
        api_key=source.get("VALUN_LNBITS_API_KEY", ""),
    )


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    if type(text) is not str or not text or len(text) > 16_384 or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise SubcentError("E_L402_INVALID", "Malformed macaroon encoding")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError as exc:
        raise SubcentError("E_L402_INVALID", "Malformed macaroon encoding") from exc
    if _b64u_encode(raw) != text:
        raise SubcentError("E_L402_INVALID", "Non-canonical macaroon encoding")
    return raw


_MACAROON_KEYS = frozenset(
    {
        "v",
        "payment_hash",
        "endpoint",
        "tool_name",
        "amount_micro",
        "amount_sats",
        "schema_sha256",
        "payment_rail",
        "hold",
        "issued_at",
        "expires_at",
    }
)


class L402MacaroonCodec:
    """Stateless HMAC-SHA256 L402 macaroon codec bound to the server's signing secret."""

    def __init__(self, server_secret_bytes: bytes) -> None:
        if not isinstance(server_secret_bytes, (bytes, bytearray)) or len(server_secret_bytes) != 32:
            raise SubcentError("E_LN_CONFIG", "Invalid server signing secret")
        self._key = hmac.new(
            bytes(server_secret_bytes),
            b"valun-subcent/l402-macaroon-key/1",
            hashlib.sha256,
        ).digest()

    def _tag(self, payload_bytes: bytes) -> bytes:
        return hmac.new(self._key, b"valun-l402-mac/1\x00" + payload_bytes, hashlib.sha256).digest()

    def mint(
        self,
        *,
        payment_hash_hex: str,
        endpoint: str,
        tool_name: str,
        amount_micro: int,
        amount_sats: int,
        schema_sha256: str,
        payment_rail: str,
        hold: bool,
        issued_at: int,
        expires_at: int,
    ) -> str:
        payload = {
            "v": 1,
            "payment_hash": payment_hash_hex,
            "endpoint": endpoint,
            "tool_name": tool_name,
            "amount_micro": amount_micro,
            "amount_sats": amount_sats,
            "schema_sha256": schema_sha256,
            "payment_rail": payment_rail,
            "hold": bool(hold),
            "issued_at": issued_at,
            "expires_at": expires_at,
        }
        payload_bytes = strict_jcs_bytes(payload, utf16_keys=True)
        return f"{_b64u_encode(payload_bytes)}.{_b64u_encode(self._tag(payload_bytes))}"

    def verify(
        self,
        macaroon: str,
        *,
        expected_endpoint: str,
        expected_tool_name: str,
        expected_amount_micro: int,
        expected_schema_sha256: str,
        now_sec: int | None = None,
    ) -> dict[str, Any]:
        if type(macaroon) is not str or macaroon.count(".") != 1:
            raise SubcentError("E_L402_INVALID", "Malformed L402 macaroon")
        payload_b64, tag_b64 = macaroon.split(".", 1)
        payload_bytes = _b64u_decode(payload_b64)
        tag = _b64u_decode(tag_b64)
        if len(tag) != 32 or not hmac.compare_digest(self._tag(payload_bytes), tag):
            raise SubcentError("E_L402_INVALID", "Invalid L402 macaroon signature")
        try:
            payload = strict_json_loads(payload_bytes, max_bytes=8192)
        except SubcentError as exc:
            raise SubcentError("E_L402_INVALID", "Malformed L402 macaroon payload") from exc
        if type(payload) is not dict or set(payload) != _MACAROON_KEYS:
            raise SubcentError("E_L402_INVALID", "Invalid L402 macaroon fields")
        if payload["v"] != 1 or type(payload["hold"]) is not bool:
            raise SubcentError("E_L402_INVALID", "Unsupported L402 macaroon version")
        if not (is_digest(payload["payment_hash"]) and is_digest(payload["schema_sha256"])):
            raise SubcentError("E_L402_INVALID", "Invalid L402 macaroon digests")
        if payload["payment_rail"] not in L402_PAYMENT_RAILS:
            raise SubcentError("E_L402_INVALID", "Invalid L402 payment_rail")
        if (
            type(payload["amount_micro"]) is not int
            or type(payload["amount_sats"]) is not int
            or payload["amount_sats"] <= 0
            or type(payload["issued_at"]) is not int
            or type(payload["expires_at"]) is not int
        ):
            raise SubcentError("E_L402_INVALID", "Invalid L402 macaroon numeric fields")
        if (
            payload["endpoint"] != expected_endpoint
            or payload["tool_name"] != expected_tool_name
            or payload["amount_micro"] != expected_amount_micro
        ):
            raise SubcentError("E_L402_INVALID", "L402 macaroon does not match endpoint or price")
        if payload["schema_sha256"] != expected_schema_sha256:
            raise SubcentError("E_SCHEMA_DRIFT", "L402 macaroon schema commitment mismatch")
        now = _now_ts(now_sec)
        if payload["expires_at"] <= now:
            raise SubcentError("E_L402_INVALID", "L402 macaroon expired")
        return payload


def verify_l402_preimage_hex(preimage_hex: str, payment_hash_hex: str) -> bool:
    """Constant-time SHA256(preimage) == payment_hash via valun_core.lightning.verify_preimage."""
    if not (type(preimage_hex) is str and _HEX64.fullmatch(preimage_hex)):
        return False
    if not (type(payment_hash_hex) is str and _HEX64.fullmatch(payment_hash_hex)):
        return False
    return verify_preimage(bytes.fromhex(preimage_hex), bytes.fromhex(payment_hash_hex))
