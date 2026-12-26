# Smithery (`smithery.ai`) Submission Packet

- **Config file (committed at repo root):** `smithery.yaml` (`runtime: "container"`, `startCommand.type: "http"`, zero required config keys)
- **GitHub Repository:** `https://github.com/fitzss/valun-subcent-endpoints`
- **Hosted Remote MCP URL:** `https://valun-subcent-endpoints.fly.dev/mcp`
- **Server Name:** `Valun Sub-Cent Endpoints`
- **Qualified Name Suggestion:** `@fitzss/valun-subcent-endpoints`
- **Auth / Config Required:** `None` (zero API keys, zero OAuth, empty `configSchema.required`)

## Tagline
Zero-API-key sub-cent MCP tools ($0.003–$0.008) over x402 V2 Base USDC & Lightning L402 with local spend cages and offline `#proof=v1z.` receipts.

## Description
Connect your agent directly to `https://valun-subcent-endpoints.fly.dev/mcp` — no API keys, no signup, and `$0.00` custody:

- **`extract` (`$0.003`):** Pinned-IP SSRF-safe HTTPS Markdown extraction + metadata.
- **`verify_domain` (`$0.004`):** RFC 1035 DNS, SPF/DMARC, TLS cert, and HTTP security header audit (`0–100`).
- **`audit_diff` (`$0.008`):** Redacted secret, unsafe-sink, and package-risk static scanner with Schnorr-signed verdict.

**Sub-Cent Dual Rails:** Defaults to batched **x402 V2 Base Mainnet USDC (`eip155:8453`)** (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`) so per-call L2 gas never eats `$0.003` calls; send `X-Valun-Rail: l402` to pay in **Bitcoin Lightning sats**.

**Fail-Closed Guarantees:** Supports `valun-meta` local spend cages, `409 E_RETRY_LOOP_DETECTED` (`$0.00` duplicate spend), `X-Valun-Schema-Sha256` drift rejection, `422` delivery schema latches (`leaked_micro: 0`, zero settlement on fault), and offline `#proof=v1z.` receipts (`0` RPC).
