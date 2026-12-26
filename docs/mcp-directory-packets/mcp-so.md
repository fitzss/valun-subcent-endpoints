# mcp.so Submission Packet

- **Server Name:** `Valun Sub-Cent Endpoints`
- **Repository URL:** `https://github.com/fitzss/valun-subcent-endpoints`
- **Remote Server URL:** `https://valun-subcent-endpoints.fly.dev/mcp`
- **Homepage / Verifier:** `https://valun.tech`
- **Transport:** `Streamable HTTP` (stateless JSON-RPC, `MCP-Protocol-Version: 2026-07-28`)
- **API Key Required:** `No`
- **Pricing Model:** Pay-per-delivery (`$0.003`–`$0.008` via x402 V2 Base Mainnet USDC or Lightning L402)
- **Tags:** `mcp`, `x402`, `l402`, `micropayments`, `web-scraping`, `dns`, `security-audit`, `base-usdc`, `lightning`

## One-Line Summary
Zero-API-key remote MCP tools (`$0.003–$0.008`) over Base Mainnet x402 V2 USDC and Lightning L402, protected by local spend cages and offline `#proof=v1z.` receipts.

## Description
Valun Sub-Cent Endpoints exposes three deterministic, SSRF-hardened agent tools over stateless MCP with no signup, no API keys, and `$0.00` custody:

1. `extract` (`$0.003`): Pinned-IP public HTTPS fetch to clean Markdown + metadata.
2. `verify_domain` (`$0.004`): RFC 1035 DNS (A/AAAA/MX/SPF/DMARC) + TLS + security header grade.
3. `audit_diff` (`$0.008`): Static secret/sink/dependency risk audit with Schnorr-signed redacted report.

**Settlement & Safety:** Supports batched x402 V2 Base Mainnet USDC (`eip155:8453`, native USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) and self-custodial Bitcoin Lightning L402 (`X-Valun-Rail: l402`). Pairs with `valun-meta` spend cages for `409 E_RETRY_LOOP_DETECTED` (`$0.00` incremental spend), `X-Valun-Schema-Sha256` schema pinning, `422` fail-closed delivery latches (`leaked_micro: 0`), and offline-verifiable `#proof=v1z.` receipts.

## Quick Connect Snippet
```json
{
  "mcpServers": {
    "valun-subcent-endpoints": {
      "url": "https://valun-subcent-endpoints.fly.dev/mcp"
    }
  }
}
```
