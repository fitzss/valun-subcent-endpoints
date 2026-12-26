# PulseMCP Submission Packet

- **Upstream Discovery Note:** PulseMCP automatically mirrors listings from the Official MCP Registry (`io.github.fitzss/valun-subcent-endpoints`). Publish `server.json` via `mcp-publisher` first, then submit/verify directly if PulseMCP's intake form is open.
- **Name:** `Valun Sub-Cent Endpoints`
- **Official Registry ID:** `io.github.fitzss/valun-subcent-endpoints`
- **Remote MCP Endpoint:** `https://valun-subcent-endpoints.fly.dev/mcp`
- **GitHub Repository:** `https://github.com/fitzss/valun-subcent-endpoints`
- **Documentation / Skill URL:** `https://valun-subcent-endpoints.fly.dev/skill.md`
- **Live Public Telemetry:** `https://valun-subcent-endpoints.fly.dev/stats`
- **Auth Type:** `None (Zero API Keys)`

## Short Pitch (<= 160 chars)
Zero-API-key remote MCP tools ($0.003–$0.008) settling over Base USDC x402 V2 & Lightning L402, with local spend cages and offline #proof=v1z. receipts.

## Listing Copy
Three zero-custody agent tools over stateless MCP (`2026-07-28`) with instant pay-per-delivery pricing and zero account setup:
- **`extract` ($0.003):** SSRF-safe HTTPS page-to-Markdown extraction.
- **`verify_domain` ($0.004):** Public DNS/SPF/DMARC, TLS, and security header trust score.
- **`audit_diff` ($0.008):** Signed static secret, unsafe-sink, and manifest risk audit.

Agents pay per call via batched **x402 V2 Base Mainnet USDC (`eip155:8453`)** or **Lightning L402** sats (`X-Valun-Rail: l402`). Local `valun-meta` spend cages, `409 E_RETRY_LOOP_DETECTED` deduplication (`$0.00` incremental spend), `X-Valun-Schema-Sha256` fail-closed latches (`422`, `leaked_micro: 0`), and offline Airplane-Mode `#proof=v1z.` receipts come standard on every call.
