"""One callable, one output contract, one ledger for direct, WSGI and HTTP use."""

import base64
import re
import secrets
import time
from email.message import Message
from http import HTTPStatus
from pathlib import Path

from server import DEFAULT_SEQ_MAX, DEFAULT_TAB_CAP_MICRO, ENDPOINT_PRICES
from server._valun_loader import KeyPair
from server.app import SubcentServerApp, create_http_server, _SECURITY, _LIMIT, _INFO, _rpc_error
from server.errors import SubcentError
from server.jcs_strict import compute_schema_sha256, require_int, strict_jcs_bytes, strict_json_loads
from server.ledger import ClearingLedger, sign_tab_settle, sign_voucher
from server.protocol import MCP_PROTOCOL_VERSION
from server.receipts import verify_receipt_offline as verify_proof_offline
from server.tools import ToolSpec

NETWORK = "valun:subcent-testnet"


def _encode(obj, url=False):
    raw = strict_jcs_bytes(obj, utf16_keys=True)
    return (base64.urlsafe_b64encode(raw).decode().rstrip("=") if url else base64.b64encode(raw).decode())


class TabClient:
    def __init__(self, key_pair=None, tab_id=None, rail="valun_tab", network=NETWORK,
                 seq_max=DEFAULT_SEQ_MAX, tab_cap_micro=DEFAULT_TAB_CAP_MICRO):
        self.key_pair = key_pair or KeyPair.generate()
        self.tab_id = tab_id or secrets.token_hex(16)
        self.rail, self.network = rail, network
        self.seq_max, self.tab_cap_micro = seq_max, tab_cap_micro

    def sign_call(self, *, endpoint="/v1/custom", tool_name="custom_tool", amount_micro,
                  schema_sha256, seq, action_ref=None, issued_at=None):
        fields = dict(endpoint=endpoint, tool_name=tool_name, amount_micro=amount_micro,
                      expected_schema_sha256=schema_sha256, seq=seq, seq_max=self.seq_max,
                      tab_id=self.tab_id, tab_cap_micro=self.tab_cap_micro, rail=self.rail,
                      network=self.network, issued_at=int(time.time()) if issued_at is None else issued_at)
        if action_ref is not None:
            fields["action_ref"] = action_ref
        return sign_voucher(self.key_pair, fields)

    def sign_settle(self):
        return sign_tab_settle(self.key_pair, self.tab_id)

    @staticmethod
    def build_tab_headers(voucher):
        return {"X-Valun-Tab-Id": voucher["tab_id"], "X-Valun-Seq": str(voucher["seq"]),
                "X-Valun-Voucher": _encode(voucher)}

    @staticmethod
    def build_x402_headers(voucher, quote_id="local"):
        return {"PAYMENT-SIGNATURE": _encode({
            "x402Version": 2, "network": voucher["network"], "scheme": "valun-netted",
            "quoteId": quote_id, "tabId": voucher["tab_id"], "seq": voucher["seq"], "voucher": voucher})}

    @staticmethod
    def build_mpp_headers(voucher, challenge_id="local", cumulative_micro=None):
        amount = voucher["amount_micro"]
        return {"Authorization": "Payment " + _encode({
            "challenge_id": challenge_id, "amount_micro": amount, "session_tab_id": voucher["tab_id"],
            "seq": voucher["seq"], "voucher": voucher,
            "cumulative_micro": amount if cumulative_micro is None else cumulative_micro}, True),
            "X-MPP-Session-Id": voucher["tab_id"]}


class ValunTabEndpoint:
    def __init__(self, handler, price, schema, tool, path, db_path, server_kp, network, cap):
        require_int(cap, name="tab_cap_micro")
        require_int(price, name="price_micro")
        if (not callable(handler) or price > cap or not isinstance(path, str) or not isinstance(tool, str)
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", tool)
                or (path in ENDPOINT_PRICES and tool != path[4:].replace("-", "_"))):
            raise SubcentError("E_INVALID_INPUT", "Invalid tool configuration")
        pin = compute_schema_sha256(schema)
        descriptor = {"name": tool, "description": tool, "inputSchema": {"type": "object"},
                      "outputSchema": schema, "annotations": {"price_micro_usd": price, "unit": "USD_MICRO",
                      "custody_held_micro": 0, "schema_sha256": pin}}
        self.spec = ToolSpec(tool, path, price, schema, pin, descriptor, compute_schema_sha256(descriptor),
                             lambda args: handler(args))
        self.ledger = ClearingLedger(db_path if db_path is not None else ":memory:",
                                     server_kp=server_kp, endpoint_prices={path: price})
        try:
            self.app = SubcentServerApp(self.ledger, network=network, custom_spec=self.spec, tab_cap_micro=cap)
        except BaseException:
            self.close()
            raise
        self.endpoint, self.tool_name, self.price_micro = path, tool, price
        self.schema_sha256, self.server_pubkey_hex = pin, self.ledger.server_pubkey_hex

    def __call__(self, input_dict, voucher=None, *, idempotency_key=None):
        if callable(voucher) and "wsgi.input" in input_dict:
            return self.wsgi_app(input_dict, voucher)
        s = self.spec
        if voucher is None:
            status, body, headers = self.app.challenge(s.path, "", s, None)
            return {**body, "status": status, "headers": headers}
        self.app.check_terms(voucher)
        if compute_schema_sha256(s.output_schema) != s.schema_sha256:
            raise SubcentError("E_SCHEMA_DRIFT", "Tool contract changed")
        result = self.ledger.record_paid_call(voucher, execute=s.execute, endpoint=s.path, tool_name=s.name,
                                              args=input_dict, schema=s.output_schema, idempotency_key=idempotency_key)
        receipt = result["receipt"]
        receipt.update(seq=voucher["seq"], amount_micro=s.price_micro_usd,
                       cumulative_micro=result["tab"]["total_micro"], custody_held_micro=0, leaked_micro=0)
        return {**result, "data": result["response"], "schema_sha256": s.schema_sha256}

    def wsgi_app(self, environ, start_response):
        path = environ["PATH_INFO"]
        method = environ["REQUEST_METHOD"]
        headers = Message()
        for k, v in environ.items():
            if k.startswith("HTTP_"):
                headers[k[5:].replace("_", "-")] = v
        ident = None
        try:
            query = environ.get("QUERY_STRING", "")
            if query:
                if (method, path, query) != ("GET", "/stats", "format=html"):
                    raise SubcentError("E_QUERY_LEAK_FORBIDDEN", "Use a JSON request body")
                path = "/strip"
            length = environ.get("CONTENT_LENGTH") or "0"
            if not length.isascii() or not length.isdecimal() or len(length) > 19:
                raise SubcentError("E_INVALID_INPUT", "Invalid length")
            size = int(length)
            if size > _LIMIT:
                raise SubcentError("E_PAYLOAD_TOO_LARGE", "Request body too large")
            if method == "GET" and path in _INFO and not size:
                status, body, extra = self.app.get(path, accept=headers.get("Accept", ""))
            elif method == "POST" and path in (self.endpoint, "/mcp", "/v1/tabs/settle"):
                body = strict_json_loads(environ["wsgi.input"].read(size))
                if isinstance(body, dict) and type(body.get("id")) in (str, int):
                    ident = body["id"]
                status, body, extra = self.app.post(path, body, headers)
            else:
                raise SubcentError("E_NOT_FOUND", "Unknown resource")
        except SubcentError as exc:
            status, body, extra = exc.http_status, exc.as_dict(), {}
            if path == "/mcp":
                body = _rpc_error(ident, exc, getattr(exc, "rpc_code", -32000))
        except Exception:
            status, body, extra = 500, {"ok": False, "error_code": "E_INTERNAL",
                                        "custody_held_micro": 0, "leaked_micro": 0}, {}
        html = isinstance(body, str)
        wire = body.encode() if html else strict_jcs_bytes(body, utf16_keys=True)
        if path == "/mcp":
            extra["MCP-Protocol-Version"] = MCP_PROTOCOL_VERSION
        extra.update(_SECURITY)
        if not any(k.lower() == "content-type" for k in extra):
            extra["Content-Type"] = ("text/html" if html else "application/json") + "; charset=utf-8"
        extra["Content-Length"] = str(len(wire))
        start_response(f"{status} {HTTPStatus(status).phrase}", list(extra.items()))
        return [wire]

    def create_server(self, host="127.0.0.1", port=8080):
        return create_http_server(self.app, host, port)

    def serve(self, host="127.0.0.1", port=8080):
        with self.create_server(host, port) as server:
            server.serve_forever()

    def settle_tab(self, tab_id):
        return self.ledger.settle_tab(tab_id)

    def get_stats(self):
        return self.ledger.get_stats()

    def get_latest_receipt(self):
        return self.ledger.get_latest_receipt()

    def close(self):
        self.ledger.close()


def with_valun_tab(handler, *, price_micro: int, schema: dict, tool_name: str = "custom_tool",
                   endpoint: str = "/v1/custom", db_path: str | Path | None = None,
                   server_kp: KeyPair | None = None, network: str = NETWORK,
                   tab_cap_micro: int = DEFAULT_TAB_CAP_MICRO) -> ValunTabEndpoint:
    return ValunTabEndpoint(handler, price_micro, schema, tool_name, endpoint, db_path,
                            server_kp, network, tab_cap_micro)


withValunTab = with_valun_tab
