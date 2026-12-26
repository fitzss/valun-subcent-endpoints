# Stage 2 Readiness Summary — Base Mainnet x402 V2 USDC + Official MCP Registry & Directory Packets

- **Date:** `2026-12-26`
- **Worktree:** `C:\Users\fitzd\valun-stage2-worktree`
- **Branch:** `feat/x402-base-mainnet-and-mcp` (branched from `main` at `1c11a6d`; `main` untouched; **zero Fly.io deployments and zero registry publishes executed**)
- **Runtime Dependencies:** `valun-core==1.2.1` + Python 3.12+ stdlib only (`0` new Python deps, `0` npm deps)
- **Custody & Leakage Invariants:** `custody_held_micro == 0`, `leaked_micro == 0`, `api_keys_required == false`, `pii_present == false`

---

## 1. Exact Verification Results (Worktree)

| Gate | Command | Result | Exact Counts |
| :--- | :--- | :---: | :--- |
| **Full Python `pytest` Suite** | `.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -v` (Python `3.14.7`, `pytest 9.2.0`) | **PASS** | **`71` passed, `0` failed, `0` skipped** (`18.67s`) — 64 existing + 7 new Stage 2 Base x402/dual-rail tests |
| **Full Node `v24` E2E & Interop Suite** | `node --test --test-isolation=none tests/test_node_e2e.mjs` | **PASS** | **`12` passed, `0` failed, `0` skipped** (`3.42s`) |
| **Loopback Full-Stack Smoke Runner** | `.\.venv\Scripts\python.exe -B scripts/smoke_e2e.py` | **PASS** | Exit `0` (44 paid calls, `32 -> 1` burst, 52 offline `#proof=v1z.` verifications) |
| **5-Line Starter Demos (Python & Node)** | `starter/python/example_5line.py --demo` & `starter/node/example_5line.mjs --demo` | **PASS** | Exit `0` (Python), Exit `0` (Node) |
| **Anti-Custody & Dependency Lint** | `.\.venv\Scripts\python.exe -B scripts/anti_custody_lint.py` | **PASS** | **`40` files checked, `0` findings** |
| **Official MCP Registry Validator** | `mcp-publisher validate server.json` (`v1.8.43`) | **PASS** | `✅ server.json is valid` |

---

## 2. Exact `mcp-publisher validate` Output

Installed `mcp-publisher` `v1.8.43` (`C:\Users\fitzd\.local\bin\mcp-publisher.exe`), verified against official release checksum (`ed928c160000d57567f31d920b29845f728bc7ce6048308cd0d55fb9b3b429e8`):

```text
2026/12/26 10:13:01 mcp-publisher 1.8.43 (commit: 17cef071e11099c4ae1a107b6b554ca933eb3212, built: 2026-12-26T10:43:06Z)

Validating against https://registry.modelcontextprotocol.io...
✅ server.json is valid
```

- **Namespace choice:** `io.github.fitzss/valun-subcent-endpoints` (mirrors `io.github.fitzss/valun` in `valun-open`; authenticates immediately via `mcp-publisher login github` without waiting on DNS TXT / `.well-known/mcp-registry-auth` propagation; `tech.valun/subcent-endpoints` alternative is documented in `docs/mcp-directory-packets/official-mcp-registry.md`).
- **Endpoint declared:** `streamable-http` → `https://valun-subcent-endpoints.fly.dev/mcp` (zero required auth headers / zero API keys).

---

## 3. Exact Diff Summary

### Modified Files (`13 files changed, +711 / -60 lines`)
- `server/errors.py` (`+4`): Added `E_X402_CONFIG` (`500`), `E_X402_UNAVAILABLE` (`503`), `E_X402_INVALID` (`401`), `E_X402_REPLAY` (`409`).
- `server/protocol.py` (`+128 / -3`): Pure x402 V2 Base challenge builder (`build_x402_base_challenge_headers`), Base response builder (`build_x402_base_response_headers`), facilitator `PAYMENT-SIGNATURE` parser (`_x402_facilitator`) alongside existing voucher parser, and explicit `400 E_HTTP402_INVALID` rejection of legacy x402 V1 `X-PAYMENT` headers.
- `server/receipts.py` (`+45 / -6`): Added allowlisted `X402_RECEIPT_SCHEMA = "valun-subcent-x402-receipt/1"`, `X402_PAYMENT_RAILS = ("x402-base-mainnet", "x402-base-sepolia", "x402-mock")`, `"x402_base"` protocol accounting, and telemetry arithmetic compatibility.
- `starter/node/crypto_core.mjs` (`+23 / -6`): Synchronized Node offline `#proof=v1z.` verifier (`X402 = 'valun-subcent-x402-receipt/1'`, `x402PaymentRails`, telemetry check) so Python and Node verify Base Mainnet receipts identically offline.
- `server/ledger.py` (`+314 / -3`): Added SQLite WAL tables (`x402_payments`, `x402_idempotency`, `x402_spend_caps`), per-payer locking, two-phase verify-before-execute / schema-latch-before-settle pipeline (`execute_x402_facilitator_call`), `O(1)` nonce replay rejection (`409 E_X402_REPLAY`), `409 E_RETRY_LOOP_DETECTED` (`incremental_spend_micro: 0`), optional spend cage enforcement (`403 E_TAB_CAP_EXCEEDED`), `422` settlement-skip latch (`leaked_micro: 0`, zero `/settle` call), and honest `/stats` tracking (`usdc_settled_base_mainnet_micro`, `calls_by_payment_rail`, zero raw `0x...` payer PII).
- `server/app.py` (`+152 / -13`): Wired `x402_backend` (config-driven via env vars, safe fallback to `valun:subcent-testnet` when unset or `VALUN_X402_TESTNET_FALLBACK=1`) side-by-side with `ln_backend` (`l402-mainnet`); updated `/healthz`, `/.well-known/x402`, `/.well-known/mcp.json`, `/stats`, `POST /mcp`, `/v1/*`, duplicate header guards, and `X-Valun-Settlement-Skipped: 1`.
- `server/clearing_strip.py` (`+19 / -5`): Displays `BASE MAINNET USDC (+ L402)` badge and rail footer when Base Mainnet x402 is active while preserving testnet HTML rendering and strict CSP.
- `deploy/cloudflare/worker.mjs` (`+6 / -4`): Rejects legacy V1 `X-PAYMENT` (`400`), forwards `x-valun-tab-cap-micro`, allows `x-valun-payment-id`/`x-valun-network`/`x-valun-settlement-skipped` response headers, and proxies `/.well-known/x402` + unpaid challenges to origin when `eip155:8453` / `VALUN_X402_FACILITATOR` is active.
- `server.json` (`+4 / -1`): Updated to `v0.2.0` with `title`, tight 95-char description covering zero API keys, `$0.003–$0.008`, L402 + x402 Base USDC, spend cage, and `#proof=v1z.` receipts.
- `SKILL.md` (`+15 / -16`, 48 lines): Updated with Base Mainnet x402 V2 (`eip155:8453`, native USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, batched settlement) alongside `l402-mainnet` and `x402-testnet` fallback.
- `server/__init__.py`, `pyproject.toml`, `package.json` (`+3 / -3`): Bumped version `0.1.0` → `0.2.0` (sole runtime dependency remains `valun-core==1.2.1`; `0` npm dependencies).

### Added Files (`10 new files`)
- `server/x402_rail.py` (955 lines): Pure-stdlib Base Mainnet x402 V2 facilitator adapters (`CdpBatchFacilitator` with pure-Python RFC 8032 Ed25519 CDP JWT minting, `CircleGatewayFacilitator` with `GatewayWalletBatched` domain `0x77777777dcc4d5a8b6e418fd04d8997ef11000ee`, generic `HttpX402Facilitator`, deterministic `MockX402Facilitator`, and fail-closed `x402_backend_from_env`).
- `tests/test_stage2_x402_base.py` (877 lines): 7 deterministic unit/integration tests covering RFC 8032 Ed25519 vectors, CDP JWT claims, fail-closed env config + testnet fallback, pure Base V2 challenge + V1 `X-PAYMENT` rejection, `409 E_X402_REPLAY` (serial + 8-thread race), `409 E_RETRY_LOOP_DETECTED`, spend cage `403 E_TAB_CAP_EXCEEDED`, `422` schema-pin latch (`leaked_micro: 0`, `settle_calls == 0`), loopback CDP + Circle Gateway + Phoenixd dual-rail receipt tagging (`x402-base-mainnet` vs `l402-mainnet`) verified offline in Python & Node, Cloudflare Worker passthrough, and MCP manifest consistency.
- `smithery.yaml` (16 lines): Zero-API-key Smithery remote HTTP container configuration (`required: []`).
- `docs/mcp-directory-packets/directory-metadata.json` (72 lines): Canonical machine-readable directory packet.
- `docs/mcp-directory-packets/official-mcp-registry.md` (27 lines)
- `docs/mcp-directory-packets/glama.md` (25 lines)
- `docs/mcp-directory-packets/mcp-so.md` (33 lines)
- `docs/mcp-directory-packets/pulsemcp.md` (21 lines)
- `docs/mcp-directory-packets/smithery.md` (22 lines)
- `.audits/2026-12-26-stage2-readiness/SUMMARY.md` (this report)

---

## 4. Exact `fly secrets set` Checklist (Batched Base Mainnet USDC)

Choose **ONE** batched facilitator below so `$0.003` calls are netted/batched rather than eaten by ~$0.0012 Base L2 gas. Leave existing Stage 1 Lightning L402 secrets (`VALUN_LN_PROVIDER`, etc.) untouched — both rails run concurrently.

### Option A — Coinbase CDP Facilitator (Batch Settlement, `batch-settlement` + `exact`)
- Prerequisites:
  1. Your Base Mainnet (`eip155:8453`) receive address (`0x...`, 40 hex chars, non-zero).
  2. A Coinbase Developer Platform **Ed25519 (EdDSA)** API Key ID + Base64 secret key from CDP Portal (no extra Python packages needed — signed via pure-stdlib RFC 8032 Ed25519).
- Command:
```powershell
fly secrets set --app valun-subcent-endpoints `
  VALUN_X402_FACILITATOR=cdp `
  VALUN_X402_NETWORK=eip155:8453 `
  VALUN_X402_ASSET=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 `
  VALUN_X402_SCHEMES=batch-settlement,exact `
  VALUN_X402_PAY_TO=<YOUR_BASE_0X_ADDRESS> `
  VALUN_X402_CDP_API_KEY_ID=<YOUR_CDP_KEY_ID> `
  VALUN_X402_CDP_API_KEY_SECRET=<YOUR_CDP_ED25519_BASE64_SECRET> `
  VALUN_X402_TESTNET_FALLBACK=0
```
*(Tip: To reject unbatched per-call L2 settlements strictly, set `VALUN_X402_SCHEMES=batch-settlement`.)*

### Option B — Circle Gateway Nanopayments (`GatewayWalletBatched`, gas-free batched USDC)
- Prerequisites:
  1. Your Base Mainnet (`eip155:8453`) receive address (`0x...`).
  2. Optional Circle Gateway API key (if required by your Circle account tier; omit `VALUN_X402_CIRCLE_API_KEY` if using unauthenticated tier).
- Command:
```powershell
fly secrets set --app valun-subcent-endpoints `
  VALUN_X402_FACILITATOR=circle_gateway `
  VALUN_X402_NETWORK=eip155:8453 `
  VALUN_X402_ASSET=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 `
  VALUN_X402_VERIFYING_CONTRACT=0x77777777dcc4d5a8b6e418fd04d8997ef11000ee `
  VALUN_X402_PAY_TO=<YOUR_BASE_0X_ADDRESS> `
  VALUN_X402_CIRCLE_API_KEY=<OPTIONAL_CIRCLE_API_KEY> `
  VALUN_X402_TESTNET_FALLBACK=0
```

### Instant Zero-Code Rollback to Testnet (`valun:subcent-testnet`)
If you ever want to pause live Base USDC without deleting credentials:
```powershell
fly secrets set --app valun-subcent-endpoints VALUN_X402_TESTNET_FALLBACK=1
```

---

## 5. Exact 3 Manual Commands to Flip Stage 2 Live

Run these **3 commands** from `C:\Users\fitzd\valun-subcent-endpoints` once Stage 1 flips `/stats` to mainnet and you have your `payTo` address + facilitator credentials ready:

### Command 1 — Merge Stage 2 Branch into `main` & Push
```powershell
git checkout main; git merge --no-ff feat/x402-base-mainnet-and-mcp -m "feat: Stage 2 x402 V2 Base Mainnet USDC + MCP registry packets"; git push origin main
```

### Command 2 — Set Base Mainnet Facilitator Secrets & Deploy to Fly.io (Option A shown; swap for Option B if using Circle Gateway)
```powershell
fly secrets set --app valun-subcent-endpoints VALUN_X402_FACILITATOR=cdp VALUN_X402_NETWORK=eip155:8453 VALUN_X402_SCHEMES=batch-settlement,exact VALUN_X402_PAY_TO=<YOUR_BASE_0X_ADDRESS> VALUN_X402_CDP_API_KEY_ID=<YOUR_CDP_KEY_ID> VALUN_X402_CDP_API_KEY_SECRET=<YOUR_CDP_ED25519_BASE64_SECRET> VALUN_X402_TESTNET_FALLBACK=0 --stage; fly deploy --config fly.toml --ha=false
```

### Command 3 — Publish `server.json` to the Official MCP Registry (after verifying `/healthz` reports `"network":"eip155:8453"` & `"x402_rail":"x402-base-mainnet"`)
```powershell
mcp-publisher login github; mcp-publisher validate server.json; mcp-publisher publish server.json
```

*(Then paste the staged packets in `docs/mcp-directory-packets/` into Glama, mcp.so, PulseMCP, and Smithery.)*
