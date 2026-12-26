---
name: valun-subcent-endpoints
description: Call zero-custody sub-cent MCP tools ($0.003-$0.008) over Base Mainnet x402 V2 USDC or Bitcoin Lightning L402 with local spend caps and offline #proof=v1z. receipts.
---

# Valun Sub-Cent Endpoints

Pay-per-delivery web extraction, domain trust verification, and signed diff auditing with **$0.00 custody**, **zero API keys**, and **zero Ergo wallet** required.

## 1. Connect via Stateless MCP (No API Keys)

- **Endpoint:** `https://valun-subcent-endpoints.fly.dev/mcp` (`MCP-Protocol-Version: 2026-07-28`, stateless JSON-RPC — no `initialize` handshake needed)
- **Discovery:** `POST /mcp` with `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `GET /.well-known/mcp.json`, `GET /.well-known/x402`, or `GET /skill.md`

| MCP tool | HTTP route | Price (USD) | `USD_MICRO` / Base USDC | Default sats (`$100k/BTC`) |
|---|---|---:|---:|---:|
| `extract` | `POST /v1/extract` | $0.003 | 3,000 | 3 |
| `verify_domain` | `POST /v1/verify-domain` | $0.004 | 4,000 | 4 |
| `audit_diff` | `POST /v1/audit-diff` | $0.008 | 8,000 | 8 |

## 2. Attach `valun-meta` Spend Cap & Fault Protection

Wrap outbound tool calls with `valun-meta` and a local spend cage (default cap `$0.50` / `500,000` micro-USD; optional `X-Valun-Tab-Id` + `X-Valun-Tab-Cap-Micro`):

- **Pin output schema:** Send `X-Valun-Schema-Sha256: <schema_sha256>` from `tools/list`. Stale contracts fail closed with `409 E_SCHEMA_DRIFT` before execution or spend.
- **Retry-loop kill (`409` at `$0.00`):** Duplicate actions within the same 60s window (or same `Idempotency-Key`) return `409 E_RETRY_LOOP_DETECTED` with `incremental_spend_micro: 0` and the prior receipt.
- **Schema rug-pull latch (`422`):** Malformed or non-canonical tool output fails closed with `422 E_DELIVERY_SCHEMA_MISMATCH` (`leaked_micro: 0`) so `valun-meta` can emit a signed `valun-delivery-dispute/1` receipt. On x402 Base Mainnet, facilitator `/settle` is skipped (`X-Valun-Settlement-Skipped: 1`, **0 USDC charged**); on LND Hold-Invoice L402, the HTLC cancels immediately (**0 sats charged**).

## 3. Pay Over x402 V2 Base Mainnet USDC or Lightning L402

### x402 V2 Base Mainnet USDC (`eip155:8453`, batched/netted)
1. Send `POST /mcp` (`tools/call`) or `POST /v1/<tool>` with no payment header to receive `402 Payment Required` + `PAYMENT-REQUIRED` (`x402Version: 2`, `network: "eip155:8453"`, native Base USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`).
2. Sign an x402 V2 authorization (Coinbase CDP `batch-settlement` or Circle Gateway `GatewayWalletBatched` nanopayments — zero per-call Base L2 gas burn) and retry with `PAYMENT-SIGNATURE` (legacy V1 `X-PAYMENT` is rejected).
3. Responses return `PAYMENT-RESPONSE` + `X-Valun-Payment-Rail: x402-base-mainnet`. Reused nonces return `409 E_X402_REPLAY`. When `VALUN_X402_TESTNET_FALLBACK=1` (or unconfigured), the server falls back cleanly to `valun:subcent-testnet` (`x402-testnet`).

### Lightning L402 (Bitcoin sats, self-custodial)
1. Send `POST /mcp` (`tools/call`) or `POST /v1/<tool>` with header `X-Valun-Rail: l402`.
2. Receive `402 Payment Required` with `WWW-Authenticate: L402 macaroon="<macaroon>", invoice="lnbc..."`, `X-Valun-Payment-Rail` (`l402-mainnet`, `l402-testnet`, or `l402-mock`), `X-Valun-Amount-Sats`, and `X-Valun-Schema-Sha256`.
3. Pay the BOLT11 invoice and retry with `Authorization: L402 <macaroon>:<preimage>`. Each `payment_hash` is single-use (`409 E_L402_REPLAY`).

## 4. Verify `#proof=v1z.` Receipts Offline (Zero RPC)

Every HTTP `200` delivery returns `X-Valun-Proof` (`v1z....`), `X-Valun-Verify-Url` (`https://valun.tech/verify/#proof=v1z....`), and over MCP `result._meta.valun_proof`:

1. Verify offline in Airplane Mode with zero network calls using `verify_receipt_offline(verify_url, expected_server_pubkey_hex=...)` (pin `server_pubkey_hex` from `GET /healthz`).
2. Confirm the signed payload binds `schema_sha256`, `input_sha256`, `output_sha256`, explicit `payment_rail` (`x402-base-mainnet`, `l402-mainnet`, `x402-testnet`, or `l402-mock`), and `custody_held_micro == 0`.
3. Never place `#proof=` in a URL query string (`?proof=` is rejected with `E_QUERY_LEAK_FORBIDDEN`).
4. Inspect live public telemetry at `GET /stats` (`benchmark_ring` vs `external_callers`, `calls_by_payment_rail`, `usdc_settled_base_mainnet_micro`, `sats_settled_mainnet`, and `hold_invoices_cancelled_on_fault`).
