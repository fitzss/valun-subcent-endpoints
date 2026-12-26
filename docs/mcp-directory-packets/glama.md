# Glama (`glama.ai`) Submission Packet

- **Ownership file (committed at repo root):** `glama.json` (`$schema: https://glama.ai/mcp/schemas/server.json`, `maintainers: ["fitzss"]`)
- **GitHub Repository URL:** `https://github.com/fitzss/valun-subcent-endpoints`
- **Remote MCP Endpoint:** `https://valun-subcent-endpoints.fly.dev/mcp`
- **Skill / Agent Manifest:** `https://valun-subcent-endpoints.fly.dev/skill.md`
- **Display Name:** `Valun Sub-Cent Endpoints`
- **Authentication Required:** `None` (zero API keys, zero account signup)
- **Category / Tags:** `web-extraction`, `security`, `domain-verification`, `micropayments`, `l402`, `x402`, `base-usdc`, `lightning`

## Short Description
Zero-API-key remote MCP server ($0.003–$0.008/call) for web extraction, domain trust checks, and signed diff audits with L402/x402 Base USDC settlement, local spend cages, and offline `#proof=v1z.` receipts.

## Full Listing Copy
Connect directly to `https://valun-subcent-endpoints.fly.dev/mcp` over stateless MCP (`2026-07-28`) with **zero API keys**, **zero accounts**, and **$0.00 custody**.

### Priced Tools
- **`extract`** (`$0.003` / 3,000 micro-USDC / ~3 sats): SSRF-hardened HTTPS web-to-Markdown extraction with metadata and SHA-256 content commitment.
- **`verify_domain`** (`$0.004` / 4,000 micro-USDC / ~4 sats): Public DNS (A/AAAA/MX/SPF/DMARC), verified TLS, and HTTPS security header scoring (`0–100`, grade `A–F`).
- **`audit_diff`** (`$0.008` / 8,000 micro-USDC / ~8 sats): Zero-execution secret, unsafe-sink, and manifest-risk static scanner returning Schnorr-signed redacted verdicts.

### Agent Safety & Verification
- **Dual-rail sub-cent settlement:** Pay per delivery via **x402 V2 Base Mainnet USDC (`eip155:8453`)** (batched/netted CDP or Circle Gateway Nanopayments) or self-custodial **Bitcoin Lightning L402** (`X-Valun-Rail: l402`).
- **Local spend cage & retry-loop kill:** Pin output contracts with `X-Valun-Schema-Sha256` (`409 E_SCHEMA_DRIFT`), kill duplicate retry loops at `$0.00` incremental spend (`409 E_RETRY_LOOP_DETECTED`), and fail closed with `422` (`leaked_micro: 0`, settlement skipped / hold HTLC cancelled) on malformed output.
- **Offline `#proof=v1z.` receipts:** Every `200` delivery returns a Schnorr-signed receipt verifiable offline in Airplane Mode (`0` RPC, zero PII).
