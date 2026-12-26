"""Subcent endpoints. All monetary amounts are integer micro-USD."""

USD_MICRO = 1_000_000
CARD_FLOOR_30C_MICRO = 300_000
MPP_CARD_FLOOR_50C_MICRO = 500_000
ENDPOINT_PRICES = {
    "/v1/extract": 3000,
    "/v1/verify-domain": 4000,
    "/v1/audit-diff": 8000,
}
TOOL_PRICES = {path.removeprefix("/v1/").replace("-", "_"): price for path, price in ENDPOINT_PRICES.items()}
DEFAULT_SEQ_MAX = 2048
DEFAULT_TAB_CAP_MICRO = 500_000
SERVER_VERSION = "0.1.0"
