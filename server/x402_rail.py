"""Pluggable x402 V2 Base Mainnet USDC facilitator adapters (Coinbase CDP batch & Circle Gateway)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from .errors import SubcentError
from .jcs_strict import MAX_INT, is_digest, require_int, strict_jcs_bytes

BASE_MAINNET_NETWORK = "eip155:8453"
BASE_SEPOLIA_NETWORK = "eip155:84532"
BASE_MAINNET_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
BASE_SEPOLIA_USDC_ASSET = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
CIRCLE_GATEWAY_VERIFYING_CONTRACT_BASE = "0x77777777dcc4d5a8b6e418fd04d8997ef11000ee"
DEFAULT_CDP_FACILITATOR_URL = "https://api.cdp.coinbase.com/platform/v2/x402"
DEFAULT_CIRCLE_GATEWAY_URL = "https://gateway-api.circle.com/v1/x402"
DEFAULT_X402_TIMEOUT_SEC = 300
CIRCLE_GATEWAY_TIMEOUT_SEC = 345_600

VALID_X402_FACILITATORS = frozenset({"cdp", "circle_gateway", "http", "mock"})
VALID_X402_SCHEMES = frozenset({"batch-settlement", "exact"})
X402_FACILITATOR_PAYMENT_RAILS = ("x402-base-mainnet", "x402-base-sepolia", "x402-mock")

_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX_BYTES32_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_HEX_SIG_RE = re.compile(r"^0x[0-9a-fA-F]{128,512}$")
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"", "0", "false", "no", "off"})

# RFC 8032 Ed25519 curve constants (zero external runtime dependencies for Coinbase CDP EdDSA JWTs).
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if x % 2 != 0:
        x = _ED_P - x
    return x


_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX % _ED_P, _ED_BY % _ED_P, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_NEUTRAL = (0, 1, 1, 0)


def _ed_point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * _ED_D * t1 * t2) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_scalar_mul(scalar: int, point: tuple[int, int, int, int] = _ED_B) -> tuple[int, int, int, int]:
    acc = _ED_NEUTRAL
    cur = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed_point_add(acc, cur)
        cur = _ed_point_add(cur, cur)
        k >>= 1
    return acc


def _ed_point_encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zinv = pow(z, _ED_P - 2, _ED_P)
    ax = (x * zinv) % _ED_P
    ay = (y * zinv) % _ED_P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _ed_clamp_scalar(seed: bytes) -> tuple[int, bytes]:
    digest = hashlib.sha512(seed).digest()
    a_bytes = bytearray(digest[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    return int.from_bytes(a_bytes, "little"), digest[32:]


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise SubcentError("E_X402_CONFIG", "Ed25519 seed must be exactly 32 bytes")
    scalar, _ = _ed_clamp_scalar(bytes(seed))
    return _ed_point_encode(_ed_scalar_mul(scalar))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """RFC 8032 deterministic Ed25519 signature (64 bytes)."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise SubcentError("E_X402_CONFIG", "Ed25519 seed must be exactly 32 bytes")
    scalar, prefix = _ed_clamp_scalar(bytes(seed))
    pub = _ed_point_encode(_ed_scalar_mul(scalar))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED_L
    r_enc = _ed_point_encode(_ed_scalar_mul(r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _ED_L
    s = (r + k * scalar) % _ED_L
    return r_enc + s.to_bytes(32, "little")


def _b64u_json(obj: Mapping[str, Any]) -> str:
    raw = strict_jcs_bytes(dict(obj))
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _parse_cdp_ed25519_seed(raw_key: str) -> bytes:
    text = (raw_key or "").strip()
    if not text:
        raise SubcentError("E_X402_CONFIG", "Missing VALUN_X402_CDP_API_KEY_SECRET")
    if "-----BEGIN" in text:
        raise SubcentError(
            "E_X402_CONFIG",
            "PEM EC keys require external crypto libs; use a Coinbase CDP Ed25519 API key or VALUN_X402_AUTH_TOKEN",
        )
    try:
        decoded = base64.b64decode(text, validate=True)
    except ValueError as exc:
        raise SubcentError("E_X402_CONFIG", "Invalid Base64 in VALUN_X402_CDP_API_KEY_SECRET") from exc
    if len(decoded) == 32:
        return decoded
    if len(decoded) == 64:
        seed, pub = decoded[:32], decoded[32:]
        if not hmac.compare_digest(ed25519_public_key(seed), pub):
            raise SubcentError("E_X402_CONFIG", "Ed25519 public key mismatch in VALUN_X402_CDP_API_KEY_SECRET")
        return seed
    raise SubcentError("E_X402_CONFIG", "VALUN_X402_CDP_API_KEY_SECRET must decode to 32 or 64 bytes")


def mint_cdp_ed25519_jwt(
    *,
    key_id: str,
    seed: bytes,
    method: str,
    url: str,
    now_sec: int | None = None,
    nonce_hex: str | None = None,
) -> str:
    """Mint a short-lived EdDSA JWT for Coinbase CDP x402 Facilitator REST requests."""
    if not isinstance(key_id, str) or not key_id.strip():
        raise SubcentError("E_X402_CONFIG", "Missing VALUN_X402_CDP_API_KEY_ID")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise SubcentError("E_X402_CONFIG", "Invalid CDP facilitator URL")
    now = (time.time_ns() // 1_000_000_000) if now_sec is None else require_int(now_sec, name="now_sec", allow_zero=True)
    nonce = secrets.token_hex(16) if nonce_hex is None else nonce_hex
    uri = f"{method.upper()} {parts.netloc}{parts.path}"
    header = {"alg": "EdDSA", "typ": "JWT", "kid": key_id.strip(), "nonce": nonce}
    payload = {
        "iss": "cdp",
        "sub": key_id.strip(),
        "aud": ["cdp_service"],
        "nbf": now,
        "exp": now + 120,
        "uri": uri,
    }
    signing_input = f"{_b64u_json(header)}.{_b64u_json(payload)}"
    sig = ed25519_sign(seed, signing_input.encode("ascii"))
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"{signing_input}.{sig_b64}"


@dataclass(frozen=True, slots=True)
class VerifyResult:
    is_valid: bool
    payer: str
    invalid_reason: str | None = None


@dataclass(frozen=True, slots=True)
class SettleResult:
    success: bool
    transaction: str
    network: str
    payer: str
    settlement_mode: str
    error_reason: str | None = None


class X402FacilitatorBackend(Protocol):
    provider_name: str
    network: str
    asset: str
    pay_to: str
    payment_rail: str
    settlement_mode: str
    accepted_schemes: tuple[str, ...]
    max_timeout_sec: int

    def build_accepts(
        self,
        amount_micro: int,
        *,
        quote_id: str,
        schema_sha256: str,
        max_batch_micro: int,
    ) -> list[dict[str, Any]]: ...

    def match_requirements(
        self,
        accepted: Mapping[str, Any],
        *,
        amount_micro: int,
        schema_sha256: str,
        max_batch_micro: int,
    ) -> dict[str, Any]: ...

    def verify(
        self,
        payment_payload: Mapping[str, Any],
        payment_requirements: Mapping[str, Any],
    ) -> VerifyResult: ...

    def settle(
        self,
        payment_payload: Mapping[str, Any],
        payment_requirements: Mapping[str, Any],
    ) -> SettleResult: ...


def validate_evm_address(raw: str, *, name: str) -> str:
    value = (raw or "").strip()
    if not _EVM_ADDRESS_RE.fullmatch(value) or value.lower() == "0x" + "0" * 40:
        raise SubcentError("E_X402_CONFIG", f"Invalid EVM address for {name}")
    return value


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
        raise SubcentError("E_X402_CONFIG", f"Invalid URL for {name}")
    return url


def _parse_bool_flag(raw: str | None, *, name: str) -> bool:
    val = (raw or "").strip().lower()
    if val in _TRUTHY:
        return True
    if val in _FALSY:
        return False
    raise SubcentError("E_X402_CONFIG", f"Invalid boolean value for {name}")


def _parse_timeout(raw: str | int | None, *, default: int) -> int:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    if isinstance(raw, int) and not isinstance(raw, bool):
        val = raw
    elif isinstance(raw, str) and re.fullmatch(r"[1-9][0-9]{0,8}", raw.strip()):
        val = int(raw.strip())
    else:
        raise SubcentError("E_X402_CONFIG", "Invalid VALUN_X402_MAX_TIMEOUT_SEC")
    if not 30 <= val <= 2_592_000:
        raise SubcentError("E_X402_CONFIG", "VALUN_X402_MAX_TIMEOUT_SEC out of bounds")
    return val


def default_usdc_asset_for_network(network: str) -> str:
    if network == BASE_MAINNET_NETWORK:
        return BASE_MAINNET_USDC_ASSET
    if network == BASE_SEPOLIA_NETWORK:
        return BASE_SEPOLIA_USDC_ASSET
    raise SubcentError("E_X402_CONFIG", f"Unsupported Base CAIP-2 network: {network}")


def derive_x402_payment_rail(provider_name: str, network: str, asset: str) -> str:
    """Never mislabel mock or non-mainnet Base USDC facilitators as x402-base-mainnet."""
    if provider_name not in VALID_X402_FACILITATORS:
        raise SubcentError("E_X402_CONFIG", f"Unsupported x402 facilitator: {provider_name}")
    if network not in (BASE_MAINNET_NETWORK, BASE_SEPOLIA_NETWORK):
        raise SubcentError("E_X402_CONFIG", f"Unsupported x402 Base network: {network}")
    expected_asset = default_usdc_asset_for_network(network)
    if asset.lower() != expected_asset.lower():
        raise SubcentError("E_X402_CONFIG", "Asset contract does not match native USDC for network")
    if provider_name == "mock":
        return "x402-mock"
    if network == BASE_MAINNET_NETWORK:
        return "x402-base-mainnet"
    return "x402-base-sepolia"


def compute_x402_payment_id(*, network: str, asset: str, payer: str, nonce: str) -> str:
    material = f"{network}\x00{asset.lower()}\x00{payer.lower()}\x00{nonce.lower()}".encode("ascii")
    return hashlib.sha256(b"valun-subcent/x402-auth/1\x00" + material).hexdigest()


def compute_x402_payer_sha256(payer: str) -> str:
    return hashlib.sha256(b"valun-subcent/x402-payer/1\x00" + payer.lower().encode("ascii")).hexdigest()


def compute_settlement_ref_sha256(transaction: str) -> str:
    return hashlib.sha256(b"valun-subcent/x402-settle/1\x00" + transaction.encode("utf-8")).hexdigest()


def _http_post_json(
    url: str,
    *,
    body: Mapping[str, Any],
    headers: Mapping[str, str],
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    wire = strict_jcs_bytes(dict(body), utf16_keys=True)
    req_headers = {"Content-Type": "application/json", "Accept": "application/json", **headers}
    req = urllib.request.Request(url, data=wire, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            raw = resp.read(262_144)
    except urllib.error.HTTPError as exc:
        try:
            err_raw = exc.read(65_536)
            err_data = json.loads(err_raw.decode("utf-8"))
            if isinstance(err_data, dict):
                return err_data
        except Exception:
            pass
        raise SubcentError("E_X402_UNAVAILABLE", "x402 facilitator request failed") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise SubcentError("E_X402_UNAVAILABLE", "x402 facilitator request failed") from exc
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SubcentError("E_X402_UNAVAILABLE", "x402 facilitator returned invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise SubcentError("E_X402_UNAVAILABLE", "x402 facilitator returned unexpected payload")
    return parsed


def _parse_verify_response(resp: Mapping[str, Any], expected_payer: str) -> VerifyResult:
    is_valid = resp.get("isValid") is True
    raw_payer = resp.get("payer")
    payer = raw_payer.strip() if isinstance(raw_payer, str) and _EVM_ADDRESS_RE.fullmatch(raw_payer.strip()) else expected_payer
    reason = resp.get("invalidReason") or resp.get("errorReason") or resp.get("error")
    reason_str = str(reason) if reason is not None else None
    if is_valid and payer.lower() != expected_payer.lower():
        return VerifyResult(is_valid=False, payer=payer, invalid_reason="payer_mismatch")
    return VerifyResult(is_valid=is_valid, payer=payer, invalid_reason=reason_str)


def _parse_settle_response(
    resp: Mapping[str, Any],
    *,
    expected_network: str,
    expected_payer: str,
    settlement_mode: str,
) -> SettleResult:
    success = resp.get("success") is True
    tx = str(resp.get("transaction") or resp.get("txHash") or resp.get("batchId") or "").strip()
    net = str(resp.get("network") or expected_network).strip()
    raw_payer = resp.get("payer")
    payer = raw_payer.strip() if isinstance(raw_payer, str) and _EVM_ADDRESS_RE.fullmatch(raw_payer.strip()) else expected_payer
    reason = resp.get("errorReason") or resp.get("error")
    reason_str = str(reason) if reason is not None else None
    if success and (not tx or net != expected_network or payer.lower() != expected_payer.lower()):
        return SettleResult(
            success=False, transaction=tx, network=net, payer=payer,
            settlement_mode=settlement_mode, error_reason="inconsistent_settlement_response",
        )
    return SettleResult(
        success=success, transaction=tx, network=net, payer=payer,
        settlement_mode=settlement_mode, error_reason=reason_str,
    )


class _BaseFacilitator:
    provider_name: str = "http"

    def __init__(
        self,
        *,
        pay_to: str,
        network: str = BASE_MAINNET_NETWORK,
        asset: str | None = None,
        accepted_schemes: tuple[str, ...] = ("batch-settlement", "exact"),
        max_timeout_sec: int = DEFAULT_X402_TIMEOUT_SEC,
        eip712_name: str = "USD Coin",
        eip712_version: str = "2",
        verifying_contract: str | None = None,
        settlement_mode: str = "batched",
    ) -> None:
        self.pay_to = validate_evm_address(pay_to, name="VALUN_X402_PAY_TO")
        self.network = network.strip()
        self.asset = validate_evm_address(
            asset or default_usdc_asset_for_network(self.network), name="VALUN_X402_ASSET"
        )
        self.payment_rail = derive_x402_payment_rail(self.provider_name, self.network, self.asset)
        schemes = tuple(s.strip() for s in accepted_schemes if s.strip())
        if not schemes or any(s not in VALID_X402_SCHEMES for s in schemes):
            raise SubcentError("E_X402_CONFIG", "Invalid VALUN_X402_SCHEMES")
        self.accepted_schemes = schemes
        self.max_timeout_sec = _parse_timeout(max_timeout_sec, default=DEFAULT_X402_TIMEOUT_SEC)
        self.eip712_name = eip712_name
        self.eip712_version = eip712_version
        self.verifying_contract = (
            validate_evm_address(verifying_contract, name="VALUN_X402_VERIFYING_CONTRACT")
            if verifying_contract
            else None
        )
        if settlement_mode not in ("batched", "exact"):
            raise SubcentError("E_X402_CONFIG", "Invalid x402 settlement mode")
        self.settlement_mode = settlement_mode

    def _scheme_settlement_mode(self, scheme: str) -> str:
        if self.provider_name == "circle_gateway" or scheme == "batch-settlement":
            return "batched"
        return self.settlement_mode if self.provider_name == "mock" else "exact"

    def _domain_extra(self, scheme: str) -> dict[str, Any]:
        extra: dict[str, Any] = {
            "name": self.eip712_name,
            "version": self.eip712_version,
            "settlementMode": self._scheme_settlement_mode(scheme),
            "facilitator": self.provider_name,
        }
        if self.verifying_contract is not None:
            extra["verifyingContract"] = self.verifying_contract
        return extra

    def build_accepts(
        self,
        amount_micro: int,
        *,
        quote_id: str,
        schema_sha256: str,
        max_batch_micro: int,
    ) -> list[dict[str, Any]]:
        require_int(amount_micro, name="amount_micro")
        require_int(max_batch_micro, name="max_batch_micro")
        if not is_digest(schema_sha256):
            raise SubcentError("E_INVALID_INPUT", "Invalid schema digest")
        accepts: list[dict[str, Any]] = []
        for scheme in self.accepted_schemes:
            extra = {
                **self._domain_extra(scheme),
                "quoteId": quote_id,
                "maxBatchMicro": max_batch_micro,
                "schemaSha256": schema_sha256,
            }
            accepts.append(
                {
                    "scheme": scheme,
                    "network": self.network,
                    "asset": self.asset,
                    "amount": str(amount_micro),
                    "payTo": self.pay_to,
                    "maxTimeoutSeconds": self.max_timeout_sec,
                    "extra": extra,
                }
            )
        return accepts

    def match_requirements(
        self,
        accepted: Mapping[str, Any],
        *,
        amount_micro: int,
        schema_sha256: str,
        max_batch_micro: int,
    ) -> dict[str, Any]:
        scheme = accepted.get("scheme")
        if type(scheme) is not str or scheme not in self.accepted_schemes:
            raise SubcentError("E_X402_INVALID", "Unsupported x402 payment scheme")
        if accepted.get("network") != self.network:
            raise SubcentError("E_X402_INVALID", "x402 network mismatch")
        asset = accepted.get("asset")
        if type(asset) is not str or asset.lower() != self.asset.lower():
            raise SubcentError("E_X402_INVALID", "x402 asset mismatch")
        pay_to = accepted.get("payTo")
        if type(pay_to) is not str or pay_to.lower() != self.pay_to.lower():
            raise SubcentError("E_X402_INVALID", "x402 payTo recipient mismatch")
        if accepted.get("amount") != str(amount_micro):
            raise SubcentError("E_X402_INVALID", "x402 amount mismatch")
        extra_in = accepted.get("extra")
        if extra_in is not None:
            if type(extra_in) is not dict:
                raise SubcentError("E_HTTP402_INVALID", "Invalid x402 extra metadata")
            if "schemaSha256" in extra_in and extra_in["schemaSha256"] != schema_sha256:
                raise SubcentError("E_SCHEMA_DRIFT", "x402 schema commitment mismatch")
            if "verifyingContract" in extra_in and self.verifying_contract is not None:
                if (
                    type(extra_in["verifyingContract"]) is not str
                    or extra_in["verifyingContract"].lower() != self.verifying_contract.lower()
                ):
                    raise SubcentError("E_X402_INVALID", "x402 verifyingContract mismatch")
        req_extra = self._domain_extra(scheme)
        req_extra["maxBatchMicro"] = max_batch_micro
        req_extra["schemaSha256"] = schema_sha256
        return {
            "scheme": scheme,
            "network": self.network,
            "asset": self.asset,
            "amount": str(amount_micro),
            "payTo": self.pay_to,
            "maxTimeoutSeconds": self.max_timeout_sec,
            "extra": req_extra,
        }


class CdpBatchFacilitator(_BaseFacilitator):
    """Coinbase CDP x402 V2 Facilitator adapter with batched settlement and Ed25519 JWT auth."""

    provider_name = "cdp"

    def __init__(
        self,
        *,
        pay_to: str,
        base_url: str = DEFAULT_CDP_FACILITATOR_URL,
        cdp_api_key_id: str | None = None,
        cdp_api_key_secret: str | None = None,
        auth_token: str | None = None,
        network: str = BASE_MAINNET_NETWORK,
        asset: str | None = None,
        accepted_schemes: tuple[str, ...] = ("batch-settlement", "exact"),
        max_timeout_sec: int = DEFAULT_X402_TIMEOUT_SEC,
        timeout_sec: float = 10.0,
    ) -> None:
        self.base_url = _validate_http_url(base_url, name="VALUN_X402_FACILITATOR_URL")
        self.timeout_sec = float(timeout_sec)
        self._auth_token = (auth_token or "").strip() or None
        self._key_id = (cdp_api_key_id or "").strip() or None
        self._ed_seed = _parse_cdp_ed25519_seed(cdp_api_key_secret) if (cdp_api_key_secret or "").strip() else None
        if self._auth_token is None and not (self._key_id and self._ed_seed):
            raise SubcentError(
                "E_X402_CONFIG",
                "CDP facilitator requires VALUN_X402_CDP_API_KEY_ID + VALUN_X402_CDP_API_KEY_SECRET or VALUN_X402_AUTH_TOKEN",
            )
        mode = "batched" if "batch-settlement" in accepted_schemes else "exact"
        super().__init__(
            pay_to=pay_to,
            network=network,
            asset=asset,
            accepted_schemes=accepted_schemes,
            max_timeout_sec=max_timeout_sec,
            eip712_name="USD Coin",
            eip712_version="2",
            settlement_mode=mode,
        )

    def _auth_headers(self, method: str, url: str) -> dict[str, str]:
        if self._auth_token is not None:
            bearer = self._auth_token
        else:
            bearer = mint_cdp_ed25519_jwt(key_id=self._key_id or "", seed=self._ed_seed or b"", method=method, url=url)
        return {"Authorization": f"Bearer {bearer}"}

    def verify(
        self,
        payment_payload: Mapping[str, Any],
        payment_requirements: Mapping[str, Any],
    ) -> VerifyResult:
        url = f"{self.base_url}/verify"
        payer = str(payment_payload["payload"]["authorization"]["from"])
        resp = _http_post_json(
            url,
            body={"x402Version": 2, "paymentPayload": dict(payment_payload), "paymentRequirements": dict(payment_requirements)},
            headers=self._auth_headers("POST", url),
            timeout_sec=self.timeout_sec,
        )
        return _parse_verify_response(resp, expected_payer=payer)

    def settle(
        self,
        payment_payload: Mapping[str, Any],
        payment_requirements: Mapping[str, Any],
    ) -> SettleResult:
        url = f"{self.base_url}/settle"
        payer = str(payment_payload["payload"]["authorization"]["from"])
        scheme = str(payment_requirements["scheme"])
        resp = _http_post_json(
            url,
            body={"x402Version": 2, "paymentPayload": dict(payment_payload), "paymentRequirements": dict(payment_requirements)},
            headers=self._auth_headers("POST", url),
            timeout_sec=self.timeout_sec,
        )
        return _parse_settle_response(
            resp,
            expected_network=self.network,
            expected_payer=payer,
            settlement_mode=self._scheme_settlement_mode(scheme),
        )


class CircleGatewayFacilitator(_BaseFacilitator):
    """Circle Gateway Nanopayments x402 V2 batched facilitator (GatewayWalletBatched)."""

    provider_name = "circle_gateway"

    def __init__(
        self,
        *,
        pay_to: str,
        base_url: str = DEFAULT_CIRCLE_GATEWAY_URL,
        api_key: str | None = None,
        verifying_contract: str = CIRCLE_GATEWAY_VERIFYING_CONTRACT_BASE,
        network: str = BASE_MAINNET_NETWORK,
        asset: str | None = None,
        max_timeout_sec: int = CIRCLE_GATEWAY_TIMEOUT_SEC,
        timeout_sec: float = 10.0,
    ) -> None:
        self.base_url = _validate_http_url(base_url, name="VALUN_X402_FACILITATOR_URL")
        self.timeout_sec = float(timeout_sec)
        self._api_key = (api_key or "").strip() or None
        super().__init__(
            pay_to=pay_to,
            network=network,
            asset=asset,
            accepted_schemes=("exact",),
            max_timeout_sec=max_timeout_sec,
            eip712_name="GatewayWalletBatched",
            eip712_version="1",
            verifying_contract=verifying_contract,
            settlement_mode="batched",
        )

    def _headers(self) -> dict[str, str]:
        if self._api_key is None:
            return {}
        return {"Authorization": f"Bearer {self._api_key}"}

    def verify(
        self,
        payment_payload: Mapping[str, Any],
        payment_requirements: Mapping[str, Any],
    ) -> VerifyResult:
        url = f"{self.base_url}/verify"
        payer = str(payment_payload["payload"]["authorization"]["from"])
        resp = _http_post_json(
            url,
            body={"x402Version": 2, "paymentPayload": dict(payment_payload), "paymentRequirements": dict(payment_requirements)},
            headers=self._headers(),
            timeout_sec=self.timeout_sec,
        )
        return _parse_verify_response(resp, expected_payer=payer)

    def settle(
        self,
        payment_payload: Mapping[str, Any],
        payment_requirements: Mapping[str, Any],
    ) -> SettleResult:
        url = f"{self.base_url}/settle"
        payer = str(payment_payload["payload"]["authorization"]["from"])
        resp = _http_post_json(
            url,
            body={"x402Version": 2, "paymentPayload": dict(payment_payload), "paymentRequirements": dict(payment_requirements)},
            headers=self._headers(),
            timeout_sec=self.timeout_sec,
        )
        return _parse_settle_response(
            resp,
            expected_network=self.network,
            expected_payer=payer,
            settlement_mode="batched",
        )


class HttpX402Facilitator(_BaseFacilitator):
    """Generic standards-compliant x402 V2 HTTP facilitator (/verify, /settle)."""

    provider_name = "http"

    def __init__(
        self,
        *,
        pay_to: str,
        base_url: str,
        auth_token: str | None = None,
        network: str = BASE_MAINNET_NETWORK,
        asset: str | None = None,
        accepted_schemes: tuple[str, ...] = ("batch-settlement", "exact"),
        max_timeout_sec: int = DEFAULT_X402_TIMEOUT_SEC,
        verifying_contract: str | None = None,
        timeout_sec: float = 10.0,
    ) -> None:
        self.base_url = _validate_http_url(base_url, name="VALUN_X402_FACILITATOR_URL")
        self.timeout_sec = float(timeout_sec)
        self._auth_token = (auth_token or "").strip() or None
        mode = "batched" if "batch-settlement" in accepted_schemes or verifying_contract else "exact"
        super().__init__(
            pay_to=pay_to,
            network=network,
            asset=asset,
            accepted_schemes=accepted_schemes,
            max_timeout_sec=max_timeout_sec,
            eip712_name="GatewayWalletBatched" if verifying_contract else "USD Coin",
            eip712_version="1" if verifying_contract else "2",
            verifying_contract=verifying_contract,
            settlement_mode=mode,
        )

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._auth_token}"} if self._auth_token else {}

    def verify(
        self,
        payment_payload: Mapping[str, Any],
        payment_requirements: Mapping[str, Any],
    ) -> VerifyResult:
        url = f"{self.base_url}/verify"
        payer = str(payment_payload["payload"]["authorization"]["from"])
        resp = _http_post_json(
            url,
            body={"x402Version": 2, "paymentPayload": dict(payment_payload), "paymentRequirements": dict(payment_requirements)},
            headers=self._headers(),
            timeout_sec=self.timeout_sec,
        )
        return _parse_verify_response(resp, expected_payer=payer)

    def settle(
        self,
        payment_payload: Mapping[str, Any],
        payment_requirements: Mapping[str, Any],
    ) -> SettleResult:
        url = f"{self.base_url}/settle"
        payer = str(payment_payload["payload"]["authorization"]["from"])
        scheme = str(payment_requirements["scheme"])
        resp = _http_post_json(
            url,
            body={"x402Version": 2, "paymentPayload": dict(payment_payload), "paymentRequirements": dict(payment_requirements)},
            headers=self._headers(),
            timeout_sec=self.timeout_sec,
        )
        return _parse_settle_response(
            resp,
            expected_network=self.network,
            expected_payer=payer,
            settlement_mode=self._scheme_settlement_mode(scheme),
        )


class MockX402Facilitator(_BaseFacilitator):
    """Deterministic local test facilitator. Strictly labels receipts x402-mock."""

    provider_name = "mock"

    def __init__(
        self,
        *,
        pay_to: str = "0x1111111111111111111111111111111111111111",
        network: str = BASE_MAINNET_NETWORK,
        asset: str | None = None,
        accepted_schemes: tuple[str, ...] = ("batch-settlement", "exact"),
        reject_verify: bool = False,
        reject_settle: bool = False,
    ) -> None:
        super().__init__(
            pay_to=pay_to,
            network=network,
            asset=asset,
            accepted_schemes=accepted_schemes,
            max_timeout_sec=DEFAULT_X402_TIMEOUT_SEC,
            settlement_mode="batched",
        )
        self.reject_verify = bool(reject_verify)
        self.reject_settle = bool(reject_settle)
        self._lock = threading.Lock()
        self.verify_calls = 0
        self.settle_calls = 0
        self.settled_nonces: set[tuple[str, str]] = set()

    def verify(
        self,
        payment_payload: Mapping[str, Any],
        payment_requirements: Mapping[str, Any],
    ) -> VerifyResult:
        with self._lock:
            self.verify_calls += 1
        auth = payment_payload["payload"]["authorization"]
        payer = str(auth["from"])
        if self.reject_verify:
            return VerifyResult(is_valid=False, payer=payer, invalid_reason="mock_rejected")
        if auth["to"].lower() != self.pay_to.lower() or auth["value"] != payment_requirements["amount"]:
            return VerifyResult(is_valid=False, payer=payer, invalid_reason="terms_mismatch")
        return VerifyResult(is_valid=True, payer=payer)

    def settle(
        self,
        payment_payload: Mapping[str, Any],
        payment_requirements: Mapping[str, Any],
    ) -> SettleResult:
        auth = payment_payload["payload"]["authorization"]
        payer = str(auth["from"])
        nonce = str(auth["nonce"]).lower()
        with self._lock:
            self.settle_calls += 1
            if self.reject_settle:
                return SettleResult(
                    success=False, transaction="", network=self.network, payer=payer,
                    settlement_mode=self.settlement_mode, error_reason="mock_settle_failed",
                )
            key = (payer.lower(), nonce)
            if key in self.settled_nonces:
                return SettleResult(
                    success=False, transaction="", network=self.network, payer=payer,
                    settlement_mode=self.settlement_mode, error_reason="nonce_already_settled",
                )
            self.settled_nonces.add(key)
        tx = "0x" + hashlib.sha256(f"mock-batch:{payer.lower()}:{nonce}".encode("ascii")).hexdigest()
        return SettleResult(
            success=True,
            transaction=tx,
            network=self.network,
            payer=payer,
            settlement_mode=self._scheme_settlement_mode(str(payment_requirements["scheme"])),
        )


def _parse_schemes(raw: str | None, *, default: tuple[str, ...]) -> tuple[str, ...]:
    text = (raw or "").strip()
    if not text:
        return default
    schemes = tuple(part.strip() for part in text.split(",") if part.strip())
    if not schemes or any(s not in VALID_X402_SCHEMES for s in schemes):
        raise SubcentError("E_X402_CONFIG", "Invalid VALUN_X402_SCHEMES")
    return schemes


def x402_backend_from_env(env: Mapping[str, str] | None = None) -> X402FacilitatorBackend | None:
    """Build configured Base x402 V2 facilitator from env vars, or None for testnet fallback."""
    source = os.environ if env is None else env
    if _parse_bool_flag(source.get("VALUN_X402_TESTNET_FALLBACK"), name="VALUN_X402_TESTNET_FALLBACK"):
        return None
    raw_provider = (source.get("VALUN_X402_FACILITATOR") or "").strip().lower()
    if not raw_provider:
        return None
    if raw_provider not in VALID_X402_FACILITATORS:
        raise SubcentError("E_X402_CONFIG", f"Unsupported VALUN_X402_FACILITATOR: {raw_provider}")
    network = (source.get("VALUN_X402_NETWORK") or BASE_MAINNET_NETWORK).strip()
    asset = (source.get("VALUN_X402_ASSET") or "").strip() or None
    pay_to = (source.get("VALUN_X402_PAY_TO") or "").strip()
    if raw_provider == "mock":
        return MockX402Facilitator(
            pay_to=pay_to or "0x1111111111111111111111111111111111111111",
            network=network,
            asset=asset,
            accepted_schemes=_parse_schemes(source.get("VALUN_X402_SCHEMES"), default=("batch-settlement", "exact")),
        )
    if raw_provider == "cdp":
        return CdpBatchFacilitator(
            pay_to=pay_to,
            base_url=source.get("VALUN_X402_FACILITATOR_URL") or DEFAULT_CDP_FACILITATOR_URL,
            cdp_api_key_id=source.get("VALUN_X402_CDP_API_KEY_ID"),
            cdp_api_key_secret=source.get("VALUN_X402_CDP_API_KEY_SECRET"),
            auth_token=source.get("VALUN_X402_AUTH_TOKEN"),
            network=network,
            asset=asset,
            accepted_schemes=_parse_schemes(source.get("VALUN_X402_SCHEMES"), default=("batch-settlement", "exact")),
            max_timeout_sec=_parse_timeout(source.get("VALUN_X402_MAX_TIMEOUT_SEC"), default=DEFAULT_X402_TIMEOUT_SEC),
        )
    if raw_provider == "circle_gateway":
        return CircleGatewayFacilitator(
            pay_to=pay_to,
            base_url=source.get("VALUN_X402_FACILITATOR_URL") or DEFAULT_CIRCLE_GATEWAY_URL,
            api_key=source.get("VALUN_X402_CIRCLE_API_KEY") or source.get("VALUN_X402_AUTH_TOKEN"),
            verifying_contract=source.get("VALUN_X402_VERIFYING_CONTRACT") or CIRCLE_GATEWAY_VERIFYING_CONTRACT_BASE,
            network=network,
            asset=asset,
            max_timeout_sec=_parse_timeout(
                source.get("VALUN_X402_MAX_TIMEOUT_SEC"), default=CIRCLE_GATEWAY_TIMEOUT_SEC
            ),
        )
    return HttpX402Facilitator(
        pay_to=pay_to,
        base_url=source.get("VALUN_X402_FACILITATOR_URL") or "",
        auth_token=source.get("VALUN_X402_AUTH_TOKEN"),
        network=network,
        asset=asset,
        accepted_schemes=_parse_schemes(source.get("VALUN_X402_SCHEMES"), default=("batch-settlement", "exact")),
        max_timeout_sec=_parse_timeout(source.get("VALUN_X402_MAX_TIMEOUT_SEC"), default=DEFAULT_X402_TIMEOUT_SEC),
        verifying_contract=(source.get("VALUN_X402_VERIFYING_CONTRACT") or "").strip() or None,
    )


def validate_x402_evm_authorization(auth: Mapping[str, Any]) -> dict[str, str]:
    """Validate EIP-3009 authorization fields in an inbound x402 V2 PAYMENT-SIGNATURE payload."""
    if type(auth) is not dict:
        raise SubcentError("E_HTTP402_INVALID", "Invalid x402 authorization object")
    required = {"from", "to", "value", "validAfter", "validBefore", "nonce"}
    if set(auth) != required:
        raise SubcentError("E_HTTP402_INVALID", "Invalid x402 authorization fields")
    payer = auth["from"]
    recipient = auth["to"]
    value = auth["value"]
    valid_after = auth["validAfter"]
    valid_before = auth["validBefore"]
    nonce = auth["nonce"]
    if (
        type(payer) is not str
        or not _EVM_ADDRESS_RE.fullmatch(payer)
        or payer.lower() == "0x" + "0" * 40
        or type(recipient) is not str
        or not _EVM_ADDRESS_RE.fullmatch(recipient)
        or recipient.lower() == "0x" + "0" * 40
        or type(nonce) is not str
        or not _HEX_BYTES32_RE.fullmatch(nonce)
    ):
        raise SubcentError("E_HTTP402_INVALID", "Invalid EVM address or nonce in x402 authorization")
    for field_name, raw_num in (("value", value), ("validAfter", valid_after), ("validBefore", valid_before)):
        if type(raw_num) is not str or not re.fullmatch(r"0|[1-9][0-9]{0,18}", raw_num):
            raise SubcentError("E_HTTP402_INVALID", f"Invalid integer string for x402 {field_name}")
        parsed = int(raw_num)
        if parsed > MAX_INT or (field_name == "value" and parsed <= 0):
            raise SubcentError("E_HTTP402_INVALID", f"Out-of-bounds integer for x402 {field_name}")
    if int(valid_before) <= int(valid_after):
        raise SubcentError("E_HTTP402_INVALID", "Invalid x402 authorization validity window")
    return {
        "from": payer,
        "to": recipient,
        "value": value,
        "validAfter": valid_after,
        "validBefore": valid_before,
        "nonce": nonce,
    }


def validate_x402_signature_hex(signature: Any) -> str:
    if type(signature) is not str or not _HEX_SIG_RE.fullmatch(signature):
        raise SubcentError("E_HTTP402_INVALID", "Invalid hex signature in x402 payload")
    return signature
