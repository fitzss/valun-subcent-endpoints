# Official MCP Registry Submission Packet

- **Manifest file:** `server.json` (validated via `mcp-publisher 1.8.43 validate server.json`)
- **Schema:** `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`
- **Namespace:** `io.github.fitzss/valun-subcent-endpoints` (matches `io.github.fitzss/valun` in `valun-open`; instant GitHub OAuth authentication with zero DNS/HTTP auth delay)
- **Title:** `Valun Sub-Cent Endpoints`
- **Version:** `0.2.0`
- **Description (95/100 chars):**
  `Zero-API-key $0.003-$0.008 MCP tools: L402 + x402 Base USDC, spend cage & #proof=v1z. receipts.`
- **Remote Transport:** `streamable-http` → `https://valun-subcent-endpoints.fly.dev/mcp`
- **Repository:** `https://github.com/fitzss/valun-subcent-endpoints`
- **Website:** `https://valun.tech`

## Publish Commands (Do Not Run Until Stage 1 + Stage 2 Are Live)

```powershell
mcp-publisher login github
mcp-publisher validate server.json
mcp-publisher publish server.json
```

## Optional Custom-Domain Namespace Alternative (`tech.valun/subcent-endpoints`)

If you later want to publish under `tech.valun/subcent-endpoints` instead of `io.github.fitzss/valun-subcent-endpoints`:
1. Change `name` in `server.json` to `"tech.valun/subcent-endpoints"`.
2. Authenticate via DNS TXT (`mcp-publisher login dns --domain valun.tech --private-key <hex>`) or host the signed token at `https://valun.tech/.well-known/mcp-registry-auth` (`mcp-publisher login http --domain valun.tech --private-key <hex>`).
3. Run `mcp-publisher validate server.json` and `mcp-publisher publish server.json`.
