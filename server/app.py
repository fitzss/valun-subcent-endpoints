"""HTTP 402 and stateless MCP front ends to the same sub-cent ledger."""

import argparse
import os
import re
import secrets
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import DEFAULT_TAB_CAP_MICRO, SERVER_VERSION
from .clearing_strip import render_clearing_strip_html
from .errors import SubcentError
from .jcs_strict import compute_schema_sha256, require_int, strict_jcs_bytes, strict_json_loads
from .ledger import ClearingLedger
from .lightning_rail import (
    DEFAULT_L402_EXPIRY_SEC, L402MacaroonCodec, LightningBackend,
    lightning_backend_from_env, parse_btc_usd_price, price_micro_to_sats,
)
from .protocol import (
    MCP_PROTOCOL_VERSION, build_l402_challenge_headers, build_l402_response_headers,
    build_mpp_challenge_headers, build_payment_response_headers,
    build_x402_base_challenge_headers, build_x402_base_response_headers,
    build_x402_challenge_header, parse_inbound_payment,
)
from .tools import TOOLS_BY_NAME, TOOLS_BY_PATH
from .x402_rail import (
    BASE_MAINNET_NETWORK, BASE_SEPOLIA_NETWORK, X402FacilitatorBackend, x402_backend_from_env,
)

_NETWORK = "valun:subcent-testnet"
_LIMIT = 262_144
_SECURITY = {
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer", "X-Valun-Custody-Micro": "0",
    "Cache-Control": "no-store",
}
_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:"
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


def _mcp(body, tools):
    if type(body) is not dict or body.get("jsonrpc") != "2.0":
        raise SubcentError("E_MCP_ERROR", "Invalid JSON-RPC request")
    if (type(body.get("id")) not in (str, int) or type(body.get("method")) is not str
            or body.keys() - {"jsonrpc", "id", "method", "params"}):
        raise SubcentError("E_MCP_ERROR", "Expected a JSON-RPC method and request ID")
    params = body.get("params", {})
    if type(params) is not dict or type(params.get("_meta", {})) is not dict:
        raise _McpError("Invalid MCP parameters", -32602)
    if body["method"] == "tools/list":
        if params.keys() - {"_meta"}:
            raise _McpError("Invalid tools/list parameters", -32602)
        return None, None
    if body["method"] != "tools/call":
        raise _McpError("Unknown method", -32601)
    if (params.keys() - {"name", "arguments", "_meta"} or type(params.get("name")) is not str
            or params["name"] not in tools or type(params.get("arguments", {})) is not dict):
        raise _McpError("Invalid tool name or arguments", -32602)
    return tools[params["name"]], params.get("arguments", {})


def _check_spec(spec):
    if (compute_schema_sha256(spec.output_schema) != spec.schema_sha256
            or compute_schema_sha256(spec.descriptor) != spec.descriptor_sha256):
        raise SubcentError("E_SCHEMA_DRIFT", "Tool contract changed")


class SubcentServerApp:
    def __init__(self, ledger: ClearingLedger, *, network=_NETWORK, public_base_url=None,
                 resolver=None, connect_fn=None, dns_transport=None, tls_probe_fn=None,
                 strip_renderer=None, custom_spec=None, tab_cap_micro=DEFAULT_TAB_CAP_MICRO,
                 ln_backend: LightningBackend | None = None, btc_usd_price: int | None = None,
                 x402_backend: X402FacilitatorBackend | None = None,
                 skill_path: str | Path | None = None):
        if type(network) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", network):
            raise _invalid()
        lower = network.lower()
        if ("mainnet" in lower or re.fullmatch(r"eip155:0*1", lower)
                or lower == "bip122:000000000019d6689c085ae165831e93"):
            raise SubcentError("E_MAINNET_BLOCKED", "Network is disabled")
        if public_base_url:
            parts = urlsplit(public_base_url)
            if (parts.scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc
                    or parts.query or parts.fragment or not public_base_url.isprintable()):
                raise _invalid()
        self.ledger = ledger
        self.x402_backend = x402_backend_from_env() if x402_backend is None else x402_backend
        if self.x402_backend is not None:
            if network == _NETWORK:
                network = self.x402_backend.network
            elif network != self.x402_backend.network:
                raise SubcentError("E_X402_CONFIG", "Server network does not match configured x402 facilitator network")
        elif network in (BASE_MAINNET_NETWORK, BASE_SEPOLIA_NETWORK):
            raise SubcentError(
                "E_X402_CONFIG",
                f"{network} requires a configured x402 facilitator and VALUN_X402_PAY_TO",
            )
        self.network = network
        self.public_base_url = (public_base_url or "").rstrip("/")
        self.strip_renderer = strip_renderer
        self.tab_cap_micro = require_int(tab_cap_micro, name="tab_cap_micro")
        self.ln_backend = lightning_backend_from_env() if ln_backend is None else ln_backend
        self.btc_usd_price = parse_btc_usd_price(btc_usd_price)
        self.macaroons = L402MacaroonCodec(ledger.server_kp.secret_bytes)
        self.skill_path = Path(skill_path) if skill_path is not None else _DEFAULT_SKILL_PATH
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

    def _active_x402_rails(self) -> tuple[str, ...]:
        return (self.x402_backend.payment_rail,) if self.x402_backend is not None else ()

    def _stats(self) -> dict:
        return self.ledger.get_stats(active_x402_rails=self._active_x402_rails())

    def get(self, path, *, accept=""):
        if (path in ("/", "/strip", "/stats?format=html")
                or (path == "/stats" and accept.strip().lower() == "text/html")):
            stats = self._stats()
            html = (self.strip_renderer(stats) if self.strip_renderer else
                    render_clearing_strip_html(
                        stats,
                        self.ledger.get_latest_receipt(),
                        self.tools.values(),
                        network=self.network,
                        x402_rail=self.x402_backend.payment_rail if self.x402_backend is not None else None,
                        l402_enabled=self.ln_backend is not None,
                    ))
            return 200, html, {"Content-Security-Policy": _CSP}
        if path == "/skill.md":
            if not self.skill_path.is_file():
                raise SubcentError("E_NOT_FOUND", "Skill manifest not found")
            return 200, self.skill_path.read_text(encoding="utf-8"), {
                "Content-Type": "text/markdown; charset=utf-8",
            }
        if path == "/stats":
            return 200, self._stats(), {}
        if path == "/receipt/latest":
            latest = self.ledger.get_latest_receipt()
            if not latest:
                raise SubcentError("E_NOT_FOUND", "No receipts yet")
            return 200, latest, {}
        x402_rail = self.x402_backend.payment_rail if self.x402_backend is not None else "x402-testnet"
        common = {"ok": True, "version": SERVER_VERSION, "network": self.network,
                  "server_pubkey_hex": self.ledger.server_pubkey_hex, "api_keys_required": False,
                  "custody_held_micro": 0, "leaked_micro": 0, "unit": "USD_MICRO",
                  "x402_rail": x402_rail, "l402_enabled": self.ln_backend is not None}
        if path == "/healthz":
            return 200, common, {}
        for spec in self.tools.values():
            _check_spec(spec)
        if path == "/.well-known/mcp.json":
            rails = [x402_rail]
            if self.ln_backend is not None:
                rails.append("l402")
            return 200, {**common, "protocolVersion": MCP_PROTOCOL_VERSION,
                         "url": self.public_base_url + "/mcp", "stateless": True,
                         "paymentRails": rails, "tools": self.descriptors}, {}
        if path == "/.well-known/x402":
            if self.x402_backend is not None:
                return 200, {
                    **common,
                    "x402Version": 2,
                    "asset": self.x402_backend.asset,
                    "payTo": self.x402_backend.pay_to,
                    "payment_rail": self.x402_backend.payment_rail,
                    "facilitator": self.x402_backend.provider_name,
                    "settlementMode": self.x402_backend.settlement_mode,
                    "schemes": list(self.x402_backend.accepted_schemes),
                    "maxBatchMicro": self.tab_cap_micro,
                    "resources": [
                        {
                            "url": self.public_base_url + spec.path,
                            "method": "POST",
                            "name": spec.name,
                            "network": self.x402_backend.network,
                            "asset": self.x402_backend.asset,
                            "payTo": self.x402_backend.pay_to,
                            "amount": str(spec.price_micro_usd),
                            **spec.descriptor["annotations"],
                        }
                        for spec in self.tools.values()
                    ],
                }, {}
            return 200, {**common, "x402Version": 2, "schemes": ["valun-netted", "exact"],
                         "maxBatchMicro": self.tab_cap_micro,
                         "resources": [{"url": self.public_base_url + spec.path, "method": "POST",
                                        "name": spec.name, **spec.descriptor["annotations"]}
                                       for spec in self.tools.values()]}, {}
        raise SubcentError("E_NOT_FOUND", "Unknown resource")

    def challenge(self, path, rail, spec, ident):
        if rail == "l402":
            return self.challenge_l402(path, spec, ident)
        token = secrets.token_urlsafe(16)
        if rail == "mpp":
            headers = {"X-Valun-Schema-Sha256": spec.schema_sha256,
                       "X-Valun-Amount-Micro": str(spec.price_micro_usd)}
            headers.update(build_mpp_challenge_headers(
                spec.price_micro_usd, challenge_id=token, realm="valun-subcent", method="valun",
                intent="session", network=self.network))
            details = {"endpoint": spec.path, "tool": spec.name, "network": self.network,
                       "descriptor_sha256": spec.descriptor_sha256, **spec.descriptor["annotations"]}
        elif self.x402_backend is not None:
            accepts = self.x402_backend.build_accepts(
                spec.price_micro_usd,
                quote_id=token,
                schema_sha256=spec.schema_sha256,
                max_batch_micro=self.tab_cap_micro,
            )
            headers = build_x402_base_challenge_headers(
                self.public_base_url + path,
                spec.price_micro_usd,
                accepts=accepts,
                schema_sha256=spec.schema_sha256,
                network=self.x402_backend.network,
                payment_rail=self.x402_backend.payment_rail,
                description=str(spec.descriptor.get("description", "")),
            )
            details = {
                "endpoint": spec.path,
                "tool": spec.name,
                "network": self.x402_backend.network,
                "asset": self.x402_backend.asset,
                "pay_to": self.x402_backend.pay_to,
                "payment_rail": self.x402_backend.payment_rail,
                "facilitator": self.x402_backend.provider_name,
                "settlement_mode": self.x402_backend.settlement_mode,
                "descriptor_sha256": spec.descriptor_sha256,
                **spec.descriptor["annotations"],
            }
        else:
            headers = {"X-Valun-Schema-Sha256": spec.schema_sha256,
                       "X-Valun-Amount-Micro": str(spec.price_micro_usd)}
            headers["PAYMENT-REQUIRED"] = build_x402_challenge_header(
                self.public_base_url + path, spec.price_micro_usd, network=self.network,
                quote_id=token, schema_sha256=spec.schema_sha256, max_batch_micro=self.tab_cap_micro)
            details = {"endpoint": spec.path, "tool": spec.name, "network": self.network,
                       "descriptor_sha256": spec.descriptor_sha256, **spec.descriptor["annotations"]}
        error = SubcentError("E_PAYMENT_REQUIRED", "Payment required", details=details)
        return 402, _rpc_error(ident, error) if path == "/mcp" else error.as_dict(), headers

    def challenge_l402(self, path, spec, ident):
        if self.ln_backend is None:
            raise SubcentError("E_LN_UNAVAILABLE", "Lightning L402 provider is not configured")
        now = time.time_ns() // 1_000_000_000
        amount_sats = price_micro_to_sats(spec.price_micro_usd, self.btc_usd_price)
        invoice = self.ln_backend.create_invoice(
            amount_sats=amount_sats,
            memo=f"valun:{spec.name}:{spec.schema_sha256[:12]}",
            expiry_sec=DEFAULT_L402_EXPIRY_SEC,
            now_sec=now,
        )
        transport = "mcp" if path == "/mcp" else "http"
        self.ledger.register_l402_invoice(
            invoice, endpoint=spec.path, tool_name=spec.name, transport=transport,
            amount_micro=spec.price_micro_usd, schema_sha256=spec.schema_sha256, now_sec=now,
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

    def post(self, path, body, headers):
        mcp = path == "/mcp"
        ident = None
        rail = ""
        if path == "/v1/tabs/settle":
            if (type(body) is not dict or body.keys() - {"tab_id", "payer_pubkey_hex"}
                    or type(body.get("tab_id")) is not str
                    or ("payer_pubkey_hex" in body and type(body["payer_pubkey_hex"]) is not str)
                    or parse_inbound_payment(headers) is not None):
                raise _invalid()
            result = self.ledger.settle_tab(**body)
            return 200, result, {"X-Valun-Proof": result["proof_fragment"],
                                 "X-Valun-Verify-Url": result["verify_url"]}
        if mcp:
            if headers.get("MCP-Protocol-Version", MCP_PROTOCOL_VERSION) != MCP_PROTOCOL_VERSION:
                raise SubcentError("E_MCP_ERROR", "Unsupported MCP protocol version")
            spec, args = _mcp(body, self.tools)
            ident = body["id"]
            if spec is None:
                for tool in self.tools.values():
                    _check_spec(tool)
                return 200, {"jsonrpc": "2.0", "id": ident, "result": {"tools": self.descriptors}}, {}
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
        if requested_rail == "l402" or requested_protocol == "l402":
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
            return self.challenge(path, rail, spec, ident)
        protocol = ctx["protocol"]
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
            mac_payload = self.macaroons.verify(
                ctx["macaroon"], expected_endpoint=spec.path, expected_tool_name=spec.name,
                expected_amount_micro=spec.price_micro_usd, expected_schema_sha256=spec.schema_sha256,
            )
            result = self.ledger.execute_l402_call(
                macaroon_payload=mac_payload, preimage_hex=ctx["preimage_hex"],
                backend=self.ln_backend, execute=execute, endpoint=spec.path,
                tool_name=spec.name, transport="mcp" if mcp else "http",
                args=args, schema=spec.output_schema,
            )
            response_headers = build_l402_response_headers(result, spec.schema_sha256)
            response = result["response"]
            if mcp:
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

        if protocol == "x402" and ctx.get("mode") == "facilitator":
            if self.x402_backend is None:
                raise SubcentError("E_X402_UNAVAILABLE", "Base x402 facilitator is not configured")
            cap_hdr = headers.get("X-Valun-Tab-Cap-Micro")
            effective_cap = self.tab_cap_micro
            if cap_hdr is not None:
                if not re.fullmatch(r"[1-9][0-9]{0,18}", cap_hdr):
                    raise SubcentError("E_HTTP402_INVALID", "Invalid X-Valun-Tab-Cap-Micro header")
                parsed_cap = int(cap_hdr)
                if parsed_cap > self.tab_cap_micro:
                    raise SubcentError("E_TAB_CAP_EXCEEDED", "Tab limit exceeded")
                effective_cap = parsed_cap
            result = self.ledger.execute_x402_facilitator_call(
                payment_ctx=ctx,
                backend=self.x402_backend,
                execute=execute,
                endpoint=spec.path,
                tool_name=spec.name,
                transport="mcp" if mcp else "http",
                args=args,
                schema=spec.output_schema,
                idempotency_key=key,
                tab_cap_micro=effective_cap,
            )
            response_headers = build_x402_base_response_headers(result, spec.schema_sha256)
            response = result["response"]
            if mcp:
                response = {"jsonrpc": "2.0", "id": ident, "result": {
                    "structuredContent": response, "isError": False,
                    "content": [{"type": "text", "text": strict_jcs_bytes(response).decode()}],
                    "_meta": {
                        "valun_proof": result["proof_fragment"], "verify_url": result["verify_url"],
                        "schema_sha256": spec.schema_sha256, "descriptor_sha256": spec.descriptor_sha256,
                        "payment_rail": result["payment_rail"], "payment_id": result["payment_id"],
                        "network": result["network"], "settlement_mode": result["settlement_mode"],
                        "transaction": result["transaction"],
                    },
                }}
            return 200, response, response_headers

        if self.x402_backend is not None:
            raise SubcentError("E_VOUCHER_INVALID", "Testnet vouchers are disabled while Base x402 facilitator is active")

        voucher = ctx["voucher"]
        self.check_terms(voucher)
        if voucher.get("rail") != protocol and not (mcp and voucher.get("rail") == "mcp"):
            raise SubcentError("E_VOUCHER_INVALID", "Voucher rail mismatch")

        result = self.ledger.record_paid_call(
            voucher, endpoint=spec.path, tool_name=spec.name, schema=spec.output_schema,
            args=args, protocol="mcp" if mcp else protocol, amount_micro=spec.price_micro_usd,
            idempotency_key=key, expected_cumulative_micro=ctx.get("cumulative_micro"), execute=execute)
        response_headers = build_payment_response_headers(protocol, ctx, result, spec.schema_sha256)
        response = result["response"]
        if mcp:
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
        if getattr(self, "path", "") == "/mcp":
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
                         "X-Valun-Tab-Cap-Micro", "Payment-Signature", "X-Payment"):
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
                response = app.post(path, body, self.headers)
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
            if getattr(error, "settlement_skipped", False):
                err_headers["X-Valun-Settlement-Skipped"] = "1"
            response = error.http_status, data, err_headers
        except (TimeoutError, ConnectionError):
            response = 408, _invalid().as_dict(), {}
        except Exception:
            # Never surface upstream exceptions, credentials, request data or tracebacks.
            response = 500, {"ok": False, "error_code": "E_INTERNAL",
                             "custody_held_micro": 0, "leaked_micro": 0}, {}
        self._send(*response)

    do_GET = do_POST = _dispatch


class _Server(ThreadingHTTPServer):
    daemon_threads = False

    def handle_error(self, request, client_address):
        # Do not log client addresses on disconnected sockets.
        pass


def create_http_server(app: SubcentServerApp, host="127.0.0.1", port=8080) -> ThreadingHTTPServer:
    server = _Server((host, port), _Handler)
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
