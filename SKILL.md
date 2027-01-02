---
name: valun-subcent-endpoints
description: Call zero-custody sub-cent MCP tools ($0.003-$0.008) over Lightning L402 or x402 with local spend caps and offline #proof=v1z. receipts.
---

# Valun Sub-Cent Endpoints

Pay-per-delivery web extraction, domain trust verification, and signed diff auditing with **$0.00 custody**, **zero API keys**, and **zero Ergo wallet** required.

## 1. Connect via Stateless MCP (No API Keys)

- **Endpoint:** `https://valun-subcent-endpoints.fly.dev/mcp` (`MCP-Protocol-Version: 2026-07-28`, stateless JSON-RPC — no `initialize` handshake needed)
- **Discovery:** `POST /mcp` with `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `GET /.well-known/mcp.json`, `GET /.well-known/x402`, or `GET /skill.md`

| MCP tool | HTTP route | Price (USD) | `USD_MICRO` | Default sats (`$100k/BTC`) |
|---|---|---:|---:|---:|
| `extract` | `POST /v1/extract` | $0.003 | 3,000 | 3 |
| `verify_domain` | `POST /v1/verify-domain` | $0.004 | 4,000 | 4 |
| `audit_diff` | `POST /v1/audit-diff` | $0.008 | 8,000 | 8 |

## 2. Attach `valun-meta` Spend Cap & Fault Protection

Wrap outbound tool calls with `valun-meta` and a local spend cap (default tab cap `$0.50` / `500,000` micro-USD):

- **Pin output schema:** Send `X-Valun-Schema-Sha256: <schema_sha256>` from `tools/list`. Stale contracts fail closed with `409 E_SCHEMA_DRIFT` before execution or spend.
- **Retry-loop kill (`409` at `$0.00`):** Duplicate actions within the same 60s window (or same `Idempotency-Key`) return `409 E_RETRY_LOOP_DETECTED` with `incremental_spend_micro: 0` and the prior receipt.
- **Schema rug-pull latch (`422`):** Malformed or non-canonical tool output fails closed with `422 E_DELIVERY_SCHEMA_MISMATCH` (`leaked_micro: 0`) so `valun-meta` can emit a signed `valun-delivery-dispute/1` receipt. When LND Hold-Invoice mode is active, the HTLC cancels immediately for **0 sats charged**.

## 3. Pay Over Lightning L402 (Mainnet Default)

### Lightning L402 (Bitcoin sats, zero Ergo wallet)
`https://valun-subcent-endpoints.fly.dev` runs in Lightning L402 mainnet-only mode (`l402-mainnet`): unpaid `POST /mcp` (`tools/call`) and `POST /v1/<tool>` calls default directly to L402 (`X-Valun-Rail: l402` optional).
1. Send your `POST /mcp` (`tools/call`) or `POST /v1/<tool>` request (optionally with `X-Valun-Rail: l402`).
2. Receive `402 Payment Required` with:
   `WWW-Authenticate: L402 macaroon="<macaroon>", invoice="lnbc..."`
   plus `X-Valun-Payment-Rail` (`l402-mainnet`, or `l402-testnet` / `l402-mock` on non-mainnet dev hosts), `X-Valun-Amount-Sats`, and `X-Valun-Schema-Sha256`.
3. Pay the BOLT11 invoice from any Lightning wallet to obtain the 32-byte hex `preimage`.
4. Retry the exact request with `Authorization: L402 <macaroon>:<preimage>`. Each `payment_hash` is single-use (`O(1)` replay protection returns `409 E_L402_REPLAY`).

### Local / Testnet Voucher Rails (x402 V2 / MPP / Valun Tab)
Disabled on mainnet (`VALUN_L402_ONLY=1`). Local or testnet deployments accept signed vouchers (`x402-testnet`) via `PAYMENT-SIGNATURE`, `Authorization: Payment <token>`, or `X-Valun-Voucher`, with batch settlement at `POST /v1/tabs/settle`.

## 4. Verify `#proof=v1z.` Receipts Offline (Zero RPC)

Every HTTP `200` delivery returns `X-Valun-Proof` (`v1z....`), `X-Valun-Verify-Url` (`https://valun.tech/verify/#proof=v1z....`), and over MCP `result._meta.valun_proof`:

1. Verify offline in Airplane Mode with zero network calls using `verify_receipt_offline(verify_url, expected_server_pubkey_hex=...)` (pin `server_pubkey_hex` from `GET /healthz`).
2. Confirm the signed payload binds `schema_sha256`, `input_sha256`, `output_sha256`, explicit `payment_rail` (`l402-mainnet`, `x402-testnet`, or `l402-mock`), and `custody_held_micro == 0`.
3. Never place `#proof=` in a URL query string (`?proof=` is rejected with `E_QUERY_LEAK_FORBIDDEN`).
4. Inspect transparent live telemetry at `GET /stats` (`benchmark_ring` vs `external_callers`, `distinct_external_pubkeys`, `calls_by_protocol.l402`, `sats_settled_mainnet`, and `hold_invoices_cancelled_on_fault`).
