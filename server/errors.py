"""Stable, transport-independent error responses."""

HTTP_STATUS = {
    "E_PAYMENT_REQUIRED": 402,
    "E_HTTP402_INVALID": 400,
    "E_VOUCHER_INVALID": 403,
    "E_VOUCHER_SIGNATURE": 403,
    "E_MAINNET_BLOCKED": 403,
    "E_TAB_CAP_EXCEEDED": 403,
    "E_TAB_CLOSED": 409,
    "E_TAB_NOT_FOUND": 404,
    "E_SEQ_REPLAY": 409,
    "E_SEQ_TOO_OLD": 409,
    "E_SEQ_OUT_OF_RANGE": 409,
    "E_RETRY_LOOP_DETECTED": 409,
    "E_SCHEMA_DRIFT": 409,
    "E_DELIVERY_SCHEMA_MISMATCH": 422,
    "E_SSRF_BLOCKED": 403,
    "E_UPSTREAM_FETCH_FAILED": 502,
    "E_INVALID_INPUT": 400,
    "E_JSON_FORMAT": 400,
    "E_DUPLICATE_JSON_KEY": 400,
    "E_FLOAT_FORBIDDEN": 400,
    "E_BUNDLE_FORMAT": 400,
    "E_QUERY_LEAK_FORBIDDEN": 400,
    "E_MCP_ERROR": 400,
    "E_METHOD_NOT_ALLOWED": 405,
    "E_NOT_FOUND": 404,
    "E_PAYLOAD_TOO_LARGE": 413,
    "E_LN_CONFIG": 500,
    "E_LN_UNAVAILABLE": 503,
    "E_L402_INVALID": 401,
    "E_L402_REPLAY": 409,
    "E_L402_CANCELLED": 409,
    "E_X402_CONFIG": 500,
    "E_X402_UNAVAILABLE": 503,
    "E_X402_INVALID": 401,
    "E_X402_REPLAY": 409,
}


class SubcentError(ValueError):
    def __init__(self, code: str, message: str, *, details: dict | None = None):
        self.code = code
        self.message = message
        self.http_status = HTTP_STATUS[code]
        self.details = details
        super().__init__(f"{code}: {message}")

    def as_dict(self) -> dict:
        result = {
            "ok": False,
            "error_code": self.code,
            "message": self.message,
            "leaked_micro": 0,
            "custody_held_micro": 0,
        }
        if self.details is not None:
            result["details"] = self.details
        return result
