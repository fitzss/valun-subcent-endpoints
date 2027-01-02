"""HTTP 402 and stateless MCP front ends to the same sub-cent ledger."""

import argparse
import hmac
import math
import os
import re
import secrets
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import DEFAULT_TAB_CAP_MICRO, SERVER_VERSION
from .clearing_strip import render_clearing_strip_html
from .errors import SubcentError
from .jcs_strict import compute_schema_sha256, require_int, strict_jcs_bytes, strict_json_loads
from .ledger import ClearingLedger, verify_tab_settle
from .lightning_rail import (
    DEFAULT_L402_EXPIRY_SEC, L402MacaroonCodec, LightningBackend,
    lightning_backend_from_env, parse_btc_usd_price, price_micro_to_sats,
    verify_l402_preimage_hex,
)
from .protocol import (
    MCP_PROTOCOL_VERSION, SUPPORTED_MCP_PROTOCOL_VERSIONS,
    build_l402_challenge_headers, build_l402_response_headers,
    build_mpp_challenge_headers, build_payment_response_headers,
    build_x402_challenge_header, negotiate_mcp_protocol_version, parse_inbound_payment,
)
from .tools import TOOLS_BY_NAME, TOOLS_BY_PATH

DEFAULT_L402_RATE_LIMIT = 30
DEFAULT_L402_RATE_WINDOW_SEC = 60
DEFAULT_MAX_RATE_LIMIT_IPS = 4096
DEFAULT_MAX_WORKERS = 64
DEFAULT_MAX_PENDING = 128

_NETWORK = "valun:subcent-testnet"
_LIMIT = 262_144
_SECURITY = {
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer", "X-Valun-Custody-Micro": "0",
    "Cache-Control": "no-store",
}
_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
_ROUTES = {
    spec.path.replace("/v1/", "/v1/" + prefix): (spec, prefix.rstrip("/"))
    for spec in TOOLS_BY_PATH.values() for prefix in ("", "x402/", "mpp/", "l402/")
}
_INFO = {"/", "/strip", "/healthz", "/stats", "/receipt/latest", "/skill.md",
         "/.well-known/x402", "/.well-known/mcp.json"}
_DEFAULT_SKILL_PATH = Path(__file__).resolve().parents[1] / "SKILL.md"


def _rpc_error(ident, error, code=-32000):
    return {"jsonrpc": "2.0", "id": ident, "error": {
        "code": code, "message": error.message, "data": error.as_dict()}}


def _invalid():
    return SubcentError("E_INVALID_INPUT", "Invalid request arguments")


class _McpError(SubcentError):
    def __init__(self, message, rpc_code=-32600):
        self.rpc_code = rpc_code
        super().__init__("E_MCP_ERROR", message)


class _IpRateLimiter:
    """Bounded per-IP sliding-window rate limiter for unauthenticated invoice creation."""

    def __init__(self, max_requests: int, window_sec: int, *, max_ips: int = DEFAULT_MAX_RATE_LIMIT_IPS):
        self.max_requests = require_int(max_requests, name="l402_rate_limit")
        self.window_sec = require_int(window_sec, name="l402_rate_window_sec")
        self.max_ips = require_int(max_ips, name="max_ips")
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, ip: str, now: float | None = None) -> tuple[bool, int]:
        ts = time.monotonic() if now is None else now
        cutoff = ts - self.window_sec
        with self._lock:
            bucket = self._buckets.get(ip)
            if bucket is None:
                if len(self._buckets) >= self.max_ips:
                    stale = [k for k, q in self._buckets.items() if not q or q[-1] <= cutoff]
                    for k in stale:
                        del self._buckets[k]
                    if len(self._buckets) >= self.max_ips:
                        oldest = min(self._buckets, key=lambda k: self._buckets[k][-1])
                        del self._buckets[oldest]
                bucket = deque()
                self._buckets[ip] = bucket
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, math.ceil(bucket[0] + self.window_sec - ts))
                return False, retry_after
            bucket.append(ts)
            return True, 0


def _mcp(body, tools):
    if type(body) is not dict or body.get("jsonrpc") != "2.0":
        raise SubcentError("E_MCP_ERROR", "Invalid JSON-RPC request")
    if (type(body.get("id")) not in (str, int) or type(body.get("method")) is not str
            or body.keys() - {"jsonrpc", "id", "method", "params"}):
        raise SubcentError("E_MCP_ERROR", "Expected a JSON-RPC method and request ID")
    params = body.get("params", {})
    if type(params) is not dict or type(params.get("_meta", {})) is not dict:
        raise _McpError("Invalid MCP parameters", -32602)
    method = body["method"]
    if method == "initialize":
        if params.keys() - {"protocolVersion", "capabilities", "clientInfo", "_meta"}:
            raise _McpError("Invalid initialize parameters", -32602)
        if "protocolVersion" in params and (type(params["protocolVersion"]) is not str or not params["protocolVersion"]):
            raise _McpError("Invalid protocolVersion", -32602)
        if "capabilities" in params and type(params["capabilities"]) is not dict:
            raise _McpError("Invalid capabilities", -32602)
        if "clientInfo" in params and type(params["clientInfo"]) is not dict:
            raise _McpError("Invalid clientInfo", -32602)
        return "initialize", params
    if method == "ping":
        if params.keys() - {"_meta"}:
            raise _McpError("Invalid ping parameters", -32602)
        return "ping", {}
    if method == "tools/list":
        if params.keys() - {"_meta"}:
            raise _McpError("Invalid tools/list parameters", -32602)
        return "tools/list", None
    if method != "tools/call":
        raise _McpError("Unknown method", -32601)
    if (params.keys() - {"name", "arguments", "_meta"} or type(params.get("name")) is not str
            or params["name"] not in tools or type(params.get("arguments", {})) is not dict):
        raise _McpError("Invalid tool name or arguments", -32602)
    return "tools/call", (tools[params["name"]], params.get("arguments", {}))


def _check_spec(spec):
    if (compute_schema_sha256(spec.output_schema) != spec.schema_sha256
            or compute_schema_sha256(spec.descriptor) != spec.descriptor_sha256):
        raise SubcentError("E_SCHEMA_DRIFT", "Tool contract changed")


class SubcentServerApp:
    def __init__(self, ledger: ClearingLedger, *, network=_NETWORK, public_base_url=None,
                 resolver=None, connect_fn=None, dns_transport=None, tls_probe_fn=None,
                 strip_renderer=None, custom_spec=None, tab_cap_micro=DEFAULT_TAB_CAP_MICRO,
                 ln_backend: LightningBackend | None = None, btc_usd_price: int | None = None,
                 skill_path: str | Path | None = None,
                 l402_rate_limit: int | None = None,
                 l402_rate_window_sec: int | None = None,
                 benchmark_auth: str | None = None,
                 l402_only: bool | None = None):
        if l402_only is None:
            raw_l402_only = os.getenv("VALUN_L402_ONLY", "").strip().lower()
            if raw_l402_only in ("1", "true", "yes", "on"):
                self.l402_only = True
            elif raw_l402_only in ("", "0", "false", "no", "off"):
                self.l402_only = False
            else:
                raise SubcentError("E_LN_CONFIG", "Invalid boolean value for VALUN_L402_ONLY")
        elif type(l402_only) is bool:
            self.l402_only = l402_only
        else:
            raise SubcentError("E_LN_CONFIG", "Invalid boolean value for l402_only")
        if type(network) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", network):
            raise _invalid()
        lower = network.lower()
        if (re.fullmatch(r"eip155:0*1", lower)
                or (not self.l402_only and ("mainnet" in lower
                    or lower == "bip122:000000000019d6689c085ae165831e93"))):
            raise SubcentError("E_MAINNET_BLOCKED", "Network is disabled")
        if public_base_url:
            parts = urlsplit(public_base_url)
            if (parts.scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc
                    or parts.query or parts.fragment or not public_base_url.isprintable()):
                raise _invalid()
        self.ledger = ledger
        self.network = network
        self.public_base_url = (public_base_url or "").rstrip("/")
        self.strip_renderer = strip_renderer
        self.tab_cap_micro = require_int(tab_cap_micro, name="tab_cap_micro")
        self.ln_backend = lightning_backend_from_env() if ln_backend is None else ln_backend
        if self.l402_only and (self.ln_backend is None or self.ln_backend.provider_name == "mock"):
            raise SubcentError("E_LN_CONFIG", "VALUN_L402_ONLY requires a live Lightning backend")
        self.btc_usd_price = parse_btc_usd_price(btc_usd_price)
        self.macaroons = L402MacaroonCodec(ledger.server_kp.secret_bytes)
        self.skill_path = Path(skill_path) if skill_path is not None else _DEFAULT_SKILL_PATH
        rate_limit = (
            int(os.getenv("VALUN_L402_RATE_LIMIT", str(DEFAULT_L402_RATE_LIMIT)))
            if l402_rate_limit is None else l402_rate_limit
        )
        rate_window = (
            int(os.getenv("VALUN_L402_RATE_WINDOW_SEC", str(DEFAULT_L402_RATE_WINDOW_SEC)))
            if l402_rate_window_sec is None else l402_rate_window_sec
        )
        self._l402_limiter = _IpRateLimiter(rate_limit, rate_window)
        raw_bench_auth = os.getenv("VALUN_BENCHMARK_AUTH", "") if benchmark_auth is None else benchmark_auth
        self._benchmark_auth = raw_bench_auth if raw_bench_auth else None
        self.tools = TOOLS_BY_NAME
        self.routes = _ROUTES
        self.custom = custom_spec is not None
        self.hooks = {
            "extract": {"resolver": resolver, "connect_fn": connect_fn},
            "verify_domain": {"dns_transport": dns_transport, "tls_probe_fn": tls_probe_fn},
            "audit_diff": {"server_kp": ledger.server_kp},
        }

        if self.custom:
            if custom_spec.path in _INFO | {"/mcp", "/v1/tabs/settle"}:
                raise _invalid()
            self.tools = {custom_spec.name: custom_spec}
            self.routes = {custom_spec.path: (custom_spec, "")}
            self.hooks = {custom_spec.name: {}}
        self.descriptors = [s.descriptor for s in self.tools.values()]

    def get(self, path, *, accept=""):
        if (path in ("/", "/strip", "/stats?format=html")
                or (path == "/stats" and accept.strip().lower() == "text/html")):
            stats = self.ledger.get_stats()
            html = (self.strip_renderer(stats) if self.strip_renderer else
                    render_clearing_strip_html(
                        stats, self.ledger.get_latest_receipt(), self.tools.values(),
                        network=self.network, l402_only=self.l402_only))
            return 200, html, {"Content-Security-Policy": _CSP}
        if path == "/skill.md":
            if not self.skill_path.is_file():
                raise SubcentError("E_NOT_FOUND", "Skill manifest not found")
            return 200, self.skill_path.read_text(encoding="utf-8"), {
                "Content-Type": "text/markdown; charset=utf-8",
            }
        if path == "/stats":
            return 200, self.ledger.get_stats(), {}
        if path == "/receipt/latest":
            latest = self.ledger.get_latest_receipt()
            if not latest:
                raise SubcentError("E_NOT_FOUND", "No receipts yet")
            return 200, latest, {}
        common = {"ok": True, "version": SERVER_VERSION, "network": self.network,
                  "server_pubkey_hex": self.ledger.server_pubkey_hex, "api_keys_required": False,
                  "custody_held_micro": 0, "leaked_micro": 0, "unit": "USD_MICRO"}
        if path == "/healthz":
            return 200, common, {}
        for spec in self.tools.values():
            _check_spec(spec)
        if path == "/.well-known/mcp.json":
            return 200, {**common, "protocolVersion": MCP_PROTOCOL_VERSION,
                         "url": self.public_base_url + "/mcp", "stateless": True,
                         "tools": self.descriptors}, {}
        if path == "/.well-known/x402":
            if self.l402_only:
                raise SubcentError("E_NOT_FOUND", "x402 rail is disabled; use Lightning L402")
            return 200, {**common, "x402Version": 2, "schemes": ["valun-netted", "exact"],
                         "maxBatchMicro": self.tab_cap_micro,
                         "resources": [{"url": self.public_base_url + spec.path, "method": "POST",
                                        "name": spec.name, **spec.descriptor["annotations"]}
                                       for spec in self.tools.values()]}, {}
        raise SubcentError("E_NOT_FOUND", "Unknown resource")

    def _is_benchmark_request(self, headers) -> bool:
        if not self._benchmark_auth:
            return False
        provided = headers.get("X-Valun-Benchmark-Auth", "")
        return bool(provided) and hmac.compare_digest(provided, self._benchmark_auth)

    def challenge(self, path, rail, spec, ident, *, client_ip=None, is_benchmark=False):
        if rail == "l402" or self.l402_only:
            return self.challenge_l402(path, spec, ident, client_ip=client_ip, is_benchmark=is_benchmark)
        token = secrets.token_urlsafe(16)
        headers = {"X-Valun-Schema-Sha256": spec.schema_sha256,
                   "X-Valun-Amount-Micro": str(spec.price_micro_usd)}
        if rail == "mpp":
            headers.update(build_mpp_challenge_headers(
                spec.price_micro_usd, challenge_id=token, realm="valun-subcent", method="valun",
                intent="session", network=self.network))
        else:
            headers["PAYMENT-REQUIRED"] = build_x402_challenge_header(
                self.public_base_url + path, spec.price_micro_usd, network=self.network,
                quote_id=token, schema_sha256=spec.schema_sha256, max_batch_micro=self.tab_cap_micro)
        error = SubcentError("E_PAYMENT_REQUIRED", "Payment required", details={
            "endpoint": spec.path, "tool": spec.name, "network": self.network,
            "descriptor_sha256": spec.descriptor_sha256, **spec.descriptor["annotations"]})
        return 402, _rpc_error(ident, error) if path == "/mcp" else error.as_dict(), headers

    def challenge_l402(self, path, spec, ident, *, client_ip=None, is_benchmark=False):
        if self.ln_backend is None:
            raise SubcentError("E_LN_UNAVAILABLE", "Lightning L402 provider is not configured")
        allowed, retry_after = self._l402_limiter.allow(client_ip or "direct")
        if not allowed:
            err = SubcentError("E_RATE_LIMITED", "Too many Lightning invoice requests")
            err.retry_after = retry_after
            raise err
        now = time.time_ns() // 1_000_000_000
        amount_sats = price_micro_to_sats(spec.price_micro_usd, self.btc_usd_price)
        invoice = self.ln_backend.create_invoice(
            amount_sats=amount_sats,
            memo=f"valun:{spec.name}:{spec.schema_sha256[:12]}",
            expiry_sec=DEFAULT_L402_EXPIRY_SEC,
            now_sec=now,
        )
        if self.l402_only and "mainnet" in self.network.lower() and invoice.payment_rail != "l402-mainnet":
            raise SubcentError("E_LN_CONFIG", "Mainnet server refuses non-mainnet Lightning invoice")
        transport = "mcp" if path == "/mcp" else "http"
        self.ledger.register_l402_invoice(
            invoice, endpoint=spec.path, tool_name=spec.name, transport=transport,
            amount_micro=spec.price_micro_usd, schema_sha256=spec.schema_sha256,
            now_sec=now, is_benchmark=is_benchmark,
        )
        macaroon = self.macaroons.mint(
            payment_hash_hex=invoice.payment_hash_hex, endpoint=spec.path, tool_name=spec.name,
            amount_micro=spec.price_micro_usd, amount_sats=invoice.amount_sats,
            schema_sha256=spec.schema_sha256, payment_rail=invoice.payment_rail,
            hold=invoice.is_hold, issued_at=now, expires_at=invoice.expires_at,
        )
        headers = build_l402_challenge_headers(
            macaroon=macaroon, invoice=invoice.bolt11, amount_micro=spec.price_micro_usd,
            amount_sats=invoice.amount_sats, schema_sha256=spec.schema_sha256,
            payment_rail=invoice.payment_rail, payment_hash=invoice.payment_hash_hex,
            hold_invoice=invoice.is_hold,
        )
        error = SubcentError("E_PAYMENT_REQUIRED", "Payment required", details={
            "endpoint": spec.path, "tool": spec.name, "payment_rail": invoice.payment_rail,
            "amount_sats": invoice.amount_sats, "payment_hash": invoice.payment_hash_hex,
            "hold_invoice": invoice.is_hold, "descriptor_sha256": spec.descriptor_sha256,
            **spec.descriptor["annotations"],
        })
        return 402, _rpc_error(ident, error) if path == "/mcp" else error.as_dict(), headers

    def check_terms(self, voucher):
        if not isinstance(voucher, dict) or voucher.get("network") != self.network:
            raise SubcentError("E_VOUCHER_INVALID", "Voucher network mismatch")
        cap = voucher.get("tab_cap_micro", DEFAULT_TAB_CAP_MICRO)
        if type(cap) is not int or cap > self.tab_cap_micro:
            raise SubcentError("E_TAB_CAP_EXCEEDED", "Tab limit exceeded")

    def post(self, path, body, headers, *, client_ip=None):
        mcp = path == "/mcp"
        ident = None
        rail = ""
        mcp_version = MCP_PROTOCOL_VERSION
        is_benchmark = self._is_benchmark_request(headers)
        if path == "/v1/tabs/settle":
            if type(body) is not dict or parse_inbound_payment(headers) is not None:
                raise _invalid()
            tab_id, payer_pubkey_hex = verify_tab_settle(body)
            result = self.ledger.settle_tab(tab_id, payer_pubkey_hex=payer_pubkey_hex)
            return 200, result, {"X-Valun-Proof": result["proof_fragment"],
                                 "X-Valun-Verify-Url": result["verify_url"]}
        if mcp:
            action, payload = _mcp(body, self.tools)
            ident = body["id"]
            req_header_ver = headers.get("MCP-Protocol-Version")
            if action == "initialize":
                req_ver = payload.get("protocolVersion") or req_header_ver
                mcp_version = negotiate_mcp_protocol_version(req_ver)
                return 200, {
                    "jsonrpc": "2.0",
                    "id": ident,
                    "result": {
                        "protocolVersion": mcp_version,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {
                            "name": "valun-subcent-endpoints",
                            "version": SERVER_VERSION,
                        },
                    },
                }, {"MCP-Protocol-Version": mcp_version}
            if req_header_ver is not None:
                if req_header_ver not in SUPPORTED_MCP_PROTOCOL_VERSIONS:
                    raise SubcentError("E_MCP_ERROR", "Unsupported MCP protocol version")
                mcp_version = req_header_ver
            if action == "ping":
                return 200, {"jsonrpc": "2.0", "id": ident, "result": {}}, {
                    "MCP-Protocol-Version": mcp_version
                }
            if action == "tools/list":
                for tool in self.tools.values():
                    _check_spec(tool)
                return 200, {"jsonrpc": "2.0", "id": ident, "result": {"tools": self.descriptors}}, {
                    "MCP-Protocol-Version": mcp_version
                }
            spec, args = payload
        else:
            spec, rail = self.routes[path]
            args = body
            if not self.custom and type(body) is dict and ("tool" in body or "args" in body):
                if set(body) != {"tool", "args"} or body["tool"] != spec.name:
                    raise _invalid()
                args = body["args"]
        if type(args) is not dict:
            raise _invalid()
        _check_spec(spec)
        pin = headers.get("X-Valun-Schema-Sha256", spec.schema_sha256)
        if pin != spec.schema_sha256 and not (mcp and pin == spec.descriptor_sha256):
            raise SubcentError("E_SCHEMA_DRIFT", "Requested schema does not match current tool")
        requested_protocol = headers.get("X-Payment-Protocol", "").strip().lower()
        requested_rail = headers.get("X-Valun-Rail", "").strip().lower()
        if requested_rail and requested_rail not in ("l402", "x402", "mpp", "valun_tab", "mcp"):
            raise SubcentError("E_HTTP402_INVALID", "Unsupported payment rail")
        if self.l402_only:
            if (rail in ("x402", "mpp")
                    or (requested_rail and requested_rail != "l402")
                    or (requested_protocol and requested_protocol != "l402")):
                raise SubcentError("E_HTTP402_INVALID", "Only Lightning L402 is enabled on this server")
            rail = "l402"
        elif requested_rail == "l402" or requested_protocol == "l402":
            if rail and rail != "l402":
                raise SubcentError("E_HTTP402_INVALID", "Payment protocol does not match route")
            rail = "l402"
        elif requested_protocol == "mpp" or requested_rail == "mpp":
            if rail and rail != "mpp":
                raise SubcentError("E_HTTP402_INVALID", "Payment protocol does not match route")
            rail = "mpp"
        key = headers.get("Idempotency-Key", headers.get("X-Valun-Idempotency-Key"))
        if headers.get("X-Valun-Idempotency-Key", key) != key:
            raise _invalid()
        ctx = parse_inbound_payment(headers)
        if ctx is None:
            status, body_out, hdrs = self.challenge(
                path, rail, spec, ident, client_ip=client_ip, is_benchmark=is_benchmark
            )
            if mcp:
                hdrs = {**hdrs, "MCP-Protocol-Version": mcp_version}
            return status, body_out, hdrs
        protocol = ctx["protocol"]
        if self.l402_only and protocol != "l402":
            raise SubcentError("E_HTTP402_INVALID", "Only Lightning L402 is enabled on this server")
        if rail and rail != protocol:
            raise SubcentError("E_HTTP402_INVALID", "Payment protocol does not match route")

        def execute(inputs):
            output = spec.execute(inputs, **self.hooks[spec.name])
            if not self.custom and (not isinstance(output, dict) or output.get("schema_sha256") != spec.schema_sha256):
                raise SubcentError("E_DELIVERY_SCHEMA_MISMATCH", "Incorrect delivery schema commitment")
            return output

        if protocol == "l402":
            if self.ln_backend is None:
                raise SubcentError("E_LN_UNAVAILABLE", "Lightning L402 provider is not configured")
            try:
                mac_payload = self.macaroons.verify(
                    ctx["macaroon"], expected_endpoint=spec.path, expected_tool_name=spec.name,
                    expected_amount_micro=spec.price_micro_usd, expected_schema_sha256=spec.schema_sha256,
                )
            except SubcentError as exc:
                if exc.code != "E_L402_INVALID" or "expired" not in exc.message.lower():
                    raise
                candidate = self.macaroons.verify(
                    ctx["macaroon"], expected_endpoint=spec.path, expected_tool_name=spec.name,
                    expected_amount_micro=spec.price_micro_usd, expected_schema_sha256=spec.schema_sha256,
                    allow_expired=True,
                )
                if self.ledger.is_l402_settling(candidate["payment_hash"]):
                    mac_payload = candidate
                elif (
                    not candidate["hold"]
                    and verify_l402_preimage_hex(ctx["preimage_hex"], candidate["payment_hash"])
                ):
                    mac_payload = self.macaroons.verify(
                        ctx["macaroon"], expected_endpoint=spec.path, expected_tool_name=spec.name,
                        expected_amount_micro=spec.price_micro_usd,
                        expected_schema_sha256=spec.schema_sha256,
                        post_expiry_grace_sec=self.ledger.l402_paid_grace_sec,
                    )
                else:
                    raise
            if self.l402_only and "mainnet" in self.network.lower() and mac_payload["payment_rail"] != "l402-mainnet":
                raise SubcentError("E_L402_INVALID", "Mainnet server accepts l402-mainnet macaroons only")
            result = self.ledger.execute_l402_call(
                macaroon_payload=mac_payload, preimage_hex=ctx["preimage_hex"],
                backend=self.ln_backend, execute=execute, endpoint=spec.path,
                tool_name=spec.name, transport="mcp" if mcp else "http",
                args=args, schema=spec.output_schema, is_benchmark=is_benchmark,
            )
            response_headers = build_l402_response_headers(result, spec.schema_sha256)
            response = result["response"]
            if mcp:
                response_headers["MCP-Protocol-Version"] = mcp_version
                response = {"jsonrpc": "2.0", "id": ident, "result": {
                    "structuredContent": response, "isError": False,
                    "content": [{"type": "text", "text": strict_jcs_bytes(response).decode()}],
                    "_meta": {
                        "valun_proof": result["proof_fragment"], "verify_url": result["verify_url"],
                        "schema_sha256": spec.schema_sha256, "descriptor_sha256": spec.descriptor_sha256,
                        "payment_rail": result["payment_rail"], "payment_hash": result["payment_hash"],
                        "amount_sats": result["amount_sats"],
                    },
                }}
            return 200, response, response_headers

        voucher = ctx["voucher"]
        self.check_terms(voucher)
        if voucher.get("rail") != protocol and not (mcp and voucher.get("rail") == "mcp"):
            raise SubcentError("E_VOUCHER_INVALID", "Voucher rail mismatch")

        result = self.ledger.record_paid_call(
            voucher, endpoint=spec.path, tool_name=spec.name, schema=spec.output_schema,
            args=args, protocol="mcp" if mcp else protocol, amount_micro=spec.price_micro_usd,
            idempotency_key=key, expected_cumulative_micro=ctx.get("cumulative_micro"),
            execute=execute, is_benchmark=is_benchmark)
        response_headers = build_payment_response_headers(protocol, ctx, result, spec.schema_sha256)
        response = result["response"]
        if mcp:
            response_headers["MCP-Protocol-Version"] = mcp_version
            response = {"jsonrpc": "2.0", "id": ident, "result": {
                "structuredContent": response, "isError": False,
                "content": [{"type": "text", "text": strict_jcs_bytes(response).decode()}],
                "_meta": {"valun_proof": result["proof_fragment"], "verify_url": result["verify_url"],
                          "schema_sha256": spec.schema_sha256, "descriptor_sha256": spec.descriptor_sha256},
            }}
        return 200, response, response_headers


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 15

    def log_message(self, *args):
        # Request lines, hostnames and client addresses never enter access logs.
        pass

    def _send(self, status, data, headers):
        html = isinstance(data, (str, bytes))
        if html:
            wire = data.encode("utf-8") if isinstance(data, str) else data
        else:
            wire = strict_jcs_bytes(data, utf16_keys=True)
        self.close_connection = True
        self.send_response_only(status)
        self.send_header("Connection", "close")
        merged = {**headers, **_SECURITY}
        if not any(k.lower() == "content-type" for k in merged):
            self.send_header("Content-Type", ("text/html" if html else "application/json") + "; charset=utf-8")
        self.send_header("Content-Length", str(len(wire)))
        if getattr(self, "path", "") == "/mcp" and not any(k.lower() == "mcp-protocol-version" for k in merged):
            self.send_header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)
        for k, v in merged.items():
            self.send_header(k, v)
        self.end_headers()
        if getattr(self, "command", None) != "HEAD":
            self.wfile.write(wire)

    def send_error(self, code, message=None, explain=None):
        error = (SubcentError("E_METHOD_NOT_ALLOWED", "Unsupported method") if code == 501 else _invalid())
        if self.request_version == "HTTP/0.9":
            self.request_version = "HTTP/1.0"
        self._send(405 if code == 501 else code, error.as_dict(), {})

    def _body_size(self):
        length = self.headers.get("Content-Length", "0")
        if ("Transfer-Encoding" in self.headers or len(self.headers.get_all("Content-Length", [])) > 1
                or not re.fullmatch(r"[0-9]{1,19}", length)):
            raise _invalid()
        size = int(length)
        if size > _LIMIT:
            raise SubcentError("E_PAYLOAD_TOO_LARGE", "Request body too large")
        return size

    def handle_expect_100(self):
        try:
            self._body_size()
        except SubcentError as error:
            self._send(error.http_status, error.as_dict(), {})
            return False
        self.send_response_only(100)
        for key, value in _SECURITY.items():
            self.send_header(key, value)
        self.end_headers()
        return True

    def _read(self, size):
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise _invalid()
        return strict_json_loads(raw)

    def _client_ip(self) -> str:
        if os.getenv("VALUN_TRUST_PROXY_HEADERS", "").strip().lower() in ("1", "true", "yes"):
            fly_ip = (self.headers.get("Fly-Client-IP") or "").strip()
            if fly_ip:
                return fly_ip
            xff = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
            if xff:
                return xff
        addr = getattr(self, "client_address", None)
        return addr[0] if isinstance(addr, tuple) and addr else "direct"

    def _dispatch(self):
        ident = None
        try:
            path = self.path
            app = self.server.app
            if self.request_version == "HTTP/0.9":
                self.request_version = "HTTP/1.0"
                raise _invalid()
            size = self._body_size()
            for name in ("MCP-Protocol-Version", "X-Valun-Schema-Sha256", "Idempotency-Key",
                         "X-Valun-Idempotency-Key", "X-Payment-Protocol", "X-Valun-Rail",
                         "X-Valun-Benchmark-Auth"):
                if len(self.headers.get_all(name, [])) > 1:
                    raise _invalid()
            if path == "/stats?format=html" and self.command == "GET":
                path = "/strip"
            if "?" in path or "#" in path:
                raise SubcentError("E_QUERY_LEAK_FORBIDDEN", "Use a JSON request body")
            if path not in _INFO and path not in app.routes and path not in ("/mcp", "/v1/tabs/settle"):
                raise SubcentError("E_NOT_FOUND", "Unknown resource")
            if self.command == "GET" and path in _INFO:
                if size:
                    raise _invalid()
                response = app.get(path, accept=self.headers.get("Accept", ""))
            elif self.command == "POST" and path not in _INFO:
                body = self._read(size)
                if type(body) is dict and type(body.get("id")) in (int, str):
                    ident = body["id"]
                response = app.post(path, body, self.headers, client_ip=self._client_ip())
            else:
                raise SubcentError("E_METHOD_NOT_ALLOWED", "Unsupported method")
        except SubcentError as error:
            data = error.as_dict()
            if self.path == "/mcp":
                code = {"E_JSON_FORMAT": -32700, "E_INVALID_INPUT": -32602,
                        "E_MCP_ERROR": -32600}.get(error.code, -32000)
                data = _rpc_error(ident, error, getattr(error, "rpc_code", code))
            err_headers = {}
            if getattr(error, "hold_cancelled", False):
                err_headers["X-Valun-Hold-Cancelled"] = "1"
            retry_after = getattr(error, "retry_after", None)
            if retry_after is not None:
                err_headers["Retry-After"] = str(retry_after)
            response = error.http_status, data, err_headers
        except (TimeoutError, ConnectionError) as error:
            err_headers = {"X-Valun-Hold-Cancelled": "1"} if getattr(error, "hold_cancelled", False) else {}
            response = 408, _invalid().as_dict(), err_headers
        except Exception as error:
            # Never surface upstream exceptions, credentials, request data or tracebacks.
            err_headers = {"X-Valun-Hold-Cancelled": "1"} if getattr(error, "hold_cancelled", False) else {}
            response = 500, {"ok": False, "error_code": "E_INTERNAL",
                             "custody_held_micro": 0, "leaked_micro": 0}, err_headers
        self._send(*response)

    do_GET = do_POST = _dispatch


class _Server(ThreadingHTTPServer):
    daemon_threads = False

    def __init__(self, server_address, handler_cls, *,
                 max_workers: int = DEFAULT_MAX_WORKERS,
                 max_pending: int = DEFAULT_MAX_PENDING):
        self._max_workers = require_int(max_workers, name="max_workers")
        self._max_pending = require_int(max_pending, name="max_pending", allow_zero=True)
        self._inflight = threading.BoundedSemaphore(self._max_workers + self._max_pending)
        self._pool = ThreadPoolExecutor(max_workers=self._max_workers, thread_name_prefix="valun-http")
        super().__init__(server_address, handler_cls)

    def _reject_overloaded(self, request):
        wire = strict_jcs_bytes(
            SubcentError("E_OVERLOADED", "Server concurrency limit reached").as_dict(),
            utf16_keys=True,
        )
        headers = "".join(f"{k}: {v}\r\n" for k, v in _SECURITY.items())
        response = (
            "HTTP/1.1 503 Service Unavailable\r\n"
            "Connection: close\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(wire)}\r\n"
            f"{headers}\r\n"
        ).encode("ascii") + wire
        try:
            request.settimeout(2)
            request.sendall(response)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)

    def _run_worker(self, request, client_address):
        try:
            self.process_request_thread(request, client_address)
        finally:
            self._inflight.release()

    def process_request(self, request, client_address):
        if not self._inflight.acquire(blocking=False):
            self._reject_overloaded(request)
            return
        try:
            self._pool.submit(self._run_worker, request, client_address)
        except RuntimeError:
            self._inflight.release()
            self.shutdown_request(request)

    def server_close(self):
        try:
            self._pool.shutdown(wait=True)
        finally:
            super().server_close()

    def handle_error(self, request, client_address):
        # Do not log client addresses on disconnected sockets.
        pass


def create_http_server(app: SubcentServerApp, host="127.0.0.1", port=8080, *,
                       max_workers: int | None = None,
                       max_pending: int | None = None) -> ThreadingHTTPServer:
    workers = (
        int(os.getenv("VALUN_MAX_WORKERS", str(DEFAULT_MAX_WORKERS)))
        if max_workers is None else max_workers
    )
    pending = (
        int(os.getenv("VALUN_MAX_PENDING", str(DEFAULT_MAX_PENDING)))
        if max_pending is None else max_pending
    )
    server = _Server((host, port), _Handler, max_workers=workers, max_pending=pending)
    server.app = app
    if not app.public_base_url:
        address, bound_port = server.server_address
        app.public_base_url = f"http://{address}:{bound_port}"
    return server


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    parser.add_argument("--db", default=os.environ.get("VALUN_DB_PATH", "valun_subcent.db"))
    parser.add_argument("--sync-full", action="store_true", help="FULL sync is always enabled by the ledger")
    parser.add_argument("--network", default=os.getenv("VALUN_NETWORK", _NETWORK))
    options = parser.parse_args(argv)
    with ClearingLedger(options.db) as ledger:
        app = SubcentServerApp(ledger, network=options.network, public_base_url=os.getenv("VALUN_PUBLIC_BASE_URL"))
        with create_http_server(app, options.host, options.port) as server:
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    main()
