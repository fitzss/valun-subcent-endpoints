# WAVE A Specification — Lightning L402 Rail, Honest `/stats` Separation, & Universal `SKILL.md`

Target repository: `C:\Users\fitzd\valun-subcent-endpoints`
Installed `valun-core`: **`1.2.1`** (pinned in `pyproject.toml`, `Dockerfile`, and `server/_valun_loader.py` — do NOT upgrade or add runtime dependencies).

---

## 0. Non-Negotiable Constraints

1. **Workspace boundary:** Modify ONLY files inside `C:\Users\fitzd\valun-subcent-endpoints`. Zero edits to any sibling directory (`valun-core`, `valun-meta-daemon`, `valun-mainnet-proof`, `www-v7-dichroic`, etc.).
2. **Zero regressions & full backward compatibility:**
   - All **52 existing pytest tests** and **12 existing Node E2E tests** MUST pass without weakening or deleting existing assertions.
   - Preserve full backward compatibility on `/v1/extract`, `/v1/verify-domain`, `/v1/audit-diff`, `/v1/x402/*`, `/v1/mpp/*`, `/v1/tabs/settle`, `/mcp`, `/stats`, `/receipt/latest`, `/`, `/strip`, `/healthz`, `/.well-known/x402`, and `/.well-known/mcp.json`.
   - Keep `custody_held_micro: 0`, `leaked_micro: 0`, `api_keys_required: False`, `pii_present: False`, `customer_secrets_present: False`.
   - Keep existing testnet voucher mainnet-block guards (`E_MAINNET_BLOCKED`) intact on `SubcentServerApp(network=...)` and `verify_voucher(...)` (existing tests explicitly assert `SubcentServerApp(db, network="valun:mainnet")` and mainnet vouchers raise `E_MAINNET_BLOCKED`).
3. **Zero external runtime dependencies:** Only Python 3.12+ stdlib + `valun-core==1.2.1` (Node uses built-ins only). `scripts/anti_custody_lint.py` MUST pass with 0 findings (always run Python with `-B` so `.pyc` files are not created; avoid credential-like literal strings even in tests/docs that trigger `CREDENTIAL` regex in `scripts/anti_custody_lint.py`).
4. **Zero hardcoded secrets:** Never hardcode macaroons, passwords, API keys, TLS certs, or private keys anywhere in source, tests, or docs. All Lightning credentials come strictly from environment variables.
5. **Zero false mainnet claims:** Explicitly tag `payment_rail` as:
   - `"l402-mainnet"` — ONLY when `VALUN_LN_PROVIDER` is a real provider (`lnd`, `phoenixd`, `lnbits`) AND the validated BOLT11 invoice HRP network is `"bc"` (Bitcoin mainnet).
   - `"l402-testnet"` — when a real provider (`lnd`, `phoenixd`, `lnbits`) issues a non-mainnet BOLT11 invoice (`tb`, `bcrt`, `tbs`).
   - `"l402-mock"` — ALWAYS when `VALUN_LN_PROVIDER=mock` (must emit `bcrt` test invoices, NEVER `lnbc`).
   - `"x402-testnet"` — for testnet voucher rails (`x402`, `mpp`, `valun_tab`, `mcp` on testnet).
   - **NEVER** increment `sats_settled_mainnet` for `l402-mock`, `l402-testnet`, or `x402-testnet` calls.
6. **Zero PII / zero caller-pubkey leaks in public telemetry:** Existing `tests/test_adversarial_e2e.py::test_public_snapshots_and_strip` strictly asserts that raw `client.key_pair.pubkey.hex()` NEVER appears in `GET /stats`, `GET /receipt/latest`, or HTML strip output. Therefore `benchmark_ring` and `external_callers` in `/stats` MUST emit aggregate integer counts only—NEVER raw caller public keys.
7. **Single `valun-core` boundary:** Import `valun_core.lightning` symbols exclusively through `server/_valun_loader.py` (`LndRestAdapter`, `Bolt11Invoice`, `Bolt11Error`, `Bolt11ValidationError`, `LightningError`, `LightningCapabilityError`, `LndRpcError`, `HoldInvoiceSnapshot`, `parse_bolt11`, `encode_test_bolt11`, `verify_preimage`, `validate_valun_bolt11`).

---

## 1. Deliverable 1: Real Lightning L402 Rail

### 1.1 Pluggable Lightning Backend (`server/lightning_rail.py`)

Create `server/lightning_rail.py` with clean stdlib-only + `valun_core.lightning` abstractions:

- **Provider selection (`VALUN_LN_PROVIDER`):**
  - Valid values (case-insensitive after `.strip().lower()`): `lnd`, `phoenixd`, `lnbits`, `mock`.
  - **When unset or empty:** Safe disabled default (`None`). Calling an L402 challenge/payment route when no backend is configured fails closed with HTTP `503` `SubcentError("E_LN_UNAVAILABLE", "Lightning L402 provider is not configured")`. Existing x402/MPP/tab/MCP flows remain completely unaffected.
  - **When set to any unsupported value:** Fail closed immediately with `SubcentError("E_LN_CONFIG", ...)` (never silently fall back to `mock`).
  - **When required env vars for the chosen provider are missing/malformed:** Fail closed immediately with `SubcentError("E_LN_CONFIG", ...)`.

- **Exact Integer Sat Pricing (Zero Floats):**
  - Env var `VALUN_BTC_USD_PRICE` (positive integer USD per BTC, default `100000`). Fail closed on non-integer or `<= 0`.
  - Exact integer ceiling conversion:
    ```python
    amount_sats = max(1, (price_micro_usd * 100 + btc_usd_price - 1) // btc_usd_price)
    ```
    At default `$100,000/BTC`: `/v1/extract` ($0.003) = `3` sats, `/v1/verify-domain` ($0.004) = `4` sats, `/v1/audit-diff` ($0.008) = `8` sats.

- **Strict BOLT11 Validation Helper (used on EVERY created & verified invoice):**
  - Parse via `parse_bolt11(bolt11, allow_zero_amount=False)`.
  - Reject zero-amount invoices (`amount_msat is None or amount_msat <= 0`).
  - Reject exact amount mismatch (`parsed.amount_msat != expected_amount_sats * 1000`).
  - Reject forbidden feature bits (`parsed.forbidden_features_present`: MPP 16/17, AMP 30/31, keysend 54/55).
  - Reject expired invoices (`parsed.expires_at <= now_ts`).
  - Verify `parsed.payment_hash == bytes.fromhex(expected_payment_hash_hex)` via `hmac.compare_digest`.
  - Derive `payment_rail` deterministically from `(provider_name, parsed.network)`:
    - If `provider_name == "mock"`: MUST have `parsed.network != "bc"` (use `"bcrt"`), ALWAYS `"l402-mock"`.
    - Else if `parsed.network == "bc"`: `"l402-mainnet"`.
    - Else: `"l402-testnet"`.

- **Four Pluggable Backends:**
  1. **`lnd` (`LndLightningBackend`)**:
     - Env vars:
       - `VALUN_LND_REST_URL` (required; `http://` or `https://`)
       - `VALUN_LND_MACAROON_HEX` (required; valid even-length hex string)
       - `VALUN_LND_TLS_CERT_B64` (optional; base64-encoded PEM certificate loaded into `ssl.SSLContext` via `load_verify_locations(cadata=...)` without temp files)
       - `VALUN_LN_HOLD_INVOICE` (optional; `"1"` / `"true"` enables Hold-Invoice delivery-latch mode; default `"0"`).
     - Wraps `valun_core.lightning.LndRestAdapter(base_url, macaroon_hex=..., ssl_context=..., allow_mainnet=True)` (imported via `server._valun_loader`).
     - **Standard mode (`hold_invoice=False`)**: creates invoice via `POST /v1/invoices` (`value`, `value_msat`, `memo`, `expiry`, optional `description_hash`), validates returned BOLT11 strictly, extracts `payment_hash` from parsed BOLT11. Lookup uses `GET /v1/invoice/{payment_hash_hex}` or `GET /v2/invoices/lookup?payment_hash=...`.
     - **Hold-Invoice delivery-latch mode (`hold_invoice=True`)**:
       - Generates fresh 32-byte secret `preimage = secrets.token_bytes(32)` and `payment_hash = sha256(preimage)`.
       - Calls `adapter.add_hold_invoice(payment_hash, amount_msat=amount_sats * 1000, memo=memo, expiry_sec=expiry_sec)` (note: LND adapter enforces `require_list_accepted_htlcs()` and `MAX_HOLD_INVOICE_DURATION_SEC`).
       - Keeps `preimage` strictly server-side (NEVER included in 402 challenge headers or body).
       - `lookup_hold_invoice(payment_hash)` checks `adapter.lookup_hold_invoice(payment_hash, expected_msat=amount_sats * 1000)` and verifies `snapshot.state == "ACCEPTED"` and `snapshot.coverage_msat == amount_sats * 1000`.
       - On delivery success (handler succeeds AND `enforce_schema_latch` passes): calls `adapter.settle_invoice(preimage, expected_payment_hash=payment_hash)` BEFORE committing delivery receipt.
       - On ANY fault before delivery (handler exception, `E_SSRF_BLOCKED`, `E_UPSTREAM_FETCH_FAILED`, `E_DELIVERY_SCHEMA_MISMATCH`, `E_INVALID_INPUT`, etc.): immediately calls `adapter.cancel_invoice(payment_hash)` so 0 sats are charged, marks the invoice `CANCELLED`, and increments `hold_invoices_cancelled_on_fault`.
  2. **`phoenixd` (`PhoenixdLightningBackend`)**:
     - Env vars: `VALUN_PHOENIXD_URL` (required), `VALUN_PHOENIXD_PASSWORD` (required).
     - Pure stdlib `urllib.request` with HTTP Basic Auth (`Authorization: Basic base64(":<password>")`).
     - `create_invoice`: `POST {url}/createinvoice` (`application/x-www-form-urlencoded`: `amountSat`, `description`, `expirySeconds`), parses JSON `serialized` + `paymentHash`, strictly validates BOLT11.
     - `lookup_invoice`: `GET {url}/payments/incoming/{paymentHash}`, parses `isPaid` / `receivedSat` / `preimage`.
     - Fails closed if `VALUN_LN_HOLD_INVOICE=1` is set (`E_LN_CONFIG`).
  3. **`lnbits` (`LnbitsLightningBackend`)**:
     - Env vars: `VALUN_LNBITS_URL` (required), `VALUN_LNBITS_API_KEY` (required).
     - Pure stdlib `urllib.request` with header `X-Api-Key: <key>`.
     - `create_invoice`: `POST {url}/api/v1/payments` with JSON `{"out": false, "amount": amount_sats, "memo": memo, "expiry": expiry_sec}`, parses `payment_request` (or `bolt11`) + `payment_hash`, strictly validates BOLT11.
     - `lookup_invoice`: `GET {url}/api/v1/payments/{payment_hash}`, parses `paid` / `preimage`.
     - Fails closed if `VALUN_LN_HOLD_INVOICE=1` is set (`E_LN_CONFIG`).
  4. **`mock` (`MockLightningBackend`)**:
     - Deterministic local test backend strictly for pytest/local runs.
     - ALWAYS uses `encode_test_bolt11(..., network="bcrt", ...)` and ALWAYS tags `payment_rail="l402-mock"`.
     - Supports both standard mode and Hold-Invoice mode (`hold_invoice=True` / `VALUN_LN_HOLD_INVOICE=1`).
     - Provides clean test helpers (`simulate_pay(payment_hash_hex) -> preimage_hex`, `accept_hold_htlc(payment_hash_hex)`, `get_invoice_state(payment_hash_hex) -> str`) so tests can deterministically drive both standard L402 and Hold-Invoice fault-cancellation paths without external network I/O.

### 1.2 L402 Macaroon & HTTP 402 Protocol Flow

- **Macaroon format (stdlib HMAC-SHA256, zero external deps):**
  - Key derived from `ledger.server_kp.secret_bytes` via `HMAC-SHA256(secret, b"valun-subcent/l402-macaroon-key/1")`.
  - Canonical JCS JSON payload binding: `v` (`1`), `payment_hash` (64-hex), `endpoint`, `tool_name`, `amount_micro`, `amount_sats`, `schema_sha256`, `payment_rail`, `hold` (`bool`), `issued_at`, `expires_at`.
  - Encoded as `<base64url_nopad(payload_jcs)>.<base64url_nopad(hmac_sha256)>` (contains no `:` so `Authorization: L402 <macaroon>:<preimage>` splits cleanly).
  - Verified in constant time via `hmac.compare_digest`.

- **Challenge Triggering:**
  - Supported on `/v1/extract`, `/v1/verify-domain`, `/v1/audit-diff`, optional `/v1/l402/<tool>` aliases, custom starter endpoints (when backend attached), and stateless `POST /mcp` (`tools/call`).
  - Triggered when client requests L402 via:
    - `X-Valun-Rail: l402` (case-insensitive), OR
    - `X-Payment-Protocol: l402` (case-insensitive), OR
    - route `/v1/l402/<tool>`.
  - Default (no L402 header/route) MUST remain x402 (`PAYMENT-REQUIRED`, no `WWW-Authenticate`) to preserve 100% backward compatibility.

- **HTTP `402` L402 Challenge Response:**
  - Headers:
    - `WWW-Authenticate: L402 macaroon="<macaroon>", invoice="<bolt11>"` (NO `PAYMENT-REQUIRED` header — single-protocol exclusivity).
    - `X-Valun-Schema-Sha256: <spec.schema_sha256>`
    - `X-Valun-Amount-Micro: <spec.price_micro_usd>`
    - `X-Valun-Amount-Sats: <amount_sats>`
    - `X-Valun-Payment-Rail: <payment_rail>`
    - `X-Valun-Payment-Hash: <payment_hash_hex>`
    - `X-Valun-Hold-Invoice: 1` (only when hold-invoice mode is active)
  - Body: `SubcentError("E_PAYMENT_REQUIRED", ...)` with details including `endpoint`, `tool`, `payment_rail`, `amount_sats`, `payment_hash`, `hold_invoice`, `descriptor_sha256`, and tool annotations (wrapped in JSON-RPC error on `/mcp`).

- **Inbound `Authorization: L402 <macaroon>:<preimage>` Verification (`server/protocol.py` + `server/app.py` + `server/ledger.py`):**
  - Extend `parse_inbound_payment` to parse `Authorization: L402 <macaroon>:<preimage>` (while rejecting conflicting payment headers and keeping `Authorization: Payment ...` for MPP and `Authorization: Bearer ...` rejected as `400 E_HTTP402_INVALID`).
  - Verify macaroon HMAC (constant time), expiry, `endpoint`, `tool_name`, `amount_micro`, `amount_sats`, `schema_sha256`, and `payment_rail`.
  - Validate the stored invoice BOLT11 strictly via `parse_bolt11` (amount, payment_hash, forbidden feature bits, expiry, network <-> `payment_rail` consistency).
  - **Standard L402 verification:** Require 64-char hex `preimage` and verify `valun_core.lightning.verify_preimage(bytes.fromhex(preimage_hex), bytes.fromhex(payment_hash_hex))` locally in constant time. Reject invalid preimages with `401 E_L402_INVALID`.
  - **Hold-Invoice L402 verification (`hold=True`):** Accept either `Authorization: L402 <macaroon>:hold` / `Authorization: L402 <macaroon>:` (when HTLC is locked in `ACCEPTED` state and caller does not yet hold the preimage) OR `Authorization: L402 <macaroon>:<preimage_hex>` (preimage verified via `verify_preimage`). Before running the tool, query backend `lookup_hold_invoice(payment_hash)` and require `state == "ACCEPTED"` with exact `coverage_msat == amount_sats * 1000` (if `OPEN`, return `402`; if `CANCELLED`, return `409 E_L402_CANCELLED`). Execute tool + `enforce_schema_latch`:
    - On ANY error before delivery -> call `backend.cancel_invoice(payment_hash)`, mark DB row `CANCELLED` (clearing `hold_preimage_hex`), bump `hold_invoices_cancelled_on_fault`, re-raise error with `X-Valun-Hold-Cancelled: 1` (0 sats charged, 0 gross calls).
    - On success -> verify held preimage with `verify_preimage`, call `backend.settle_invoice(preimage, expected_payment_hash=payment_hash)`, clear `hold_preimage_hex`, commit `SETTLED` row + signed `#proof=v1z.` receipt atomically!
  - **`O(1)` Replay Protection on `payment_hash`:**
    - Backed by SQLite `l402_payments(payment_hash TEXT PRIMARY KEY, ...)` table (`O(1)` primary-key lookup + atomic `BEGIN IMMEDIATE` transition).
    - Reusing an already `SETTLED` `payment_hash` bumps `replays_blocked` and fails with HTTP `409` `E_L402_REPLAY` (zero double execution, zero double spend/accounting), including under concurrent thread races!
    - Reusing a `CANCELLED` `payment_hash` bumps `replays_blocked` and fails with HTTP `409` `E_L402_CANCELLED`.
    - Also enforce duplicate-header rejection for `X-Valun-Rail` in `_Handler._dispatch`.

### 1.3 Offline Airplane-Mode `#proof=v1z.` Receipts & `payment_rail` Binding

- Update `server/receipts.py` AND `starter/node/crypto_core.mjs` (to keep cross-runtime verification 100% synchronized!):
  - Add `"l402"` to `RAILS` and `PROTOCOLS`.
  - Define `PAYMENT_RAILS = ("l402-mainnet", "l402-testnet", "l402-mock", "x402-testnet")`.
  - Add `L402_RECEIPT_SCHEMA = "valun-subcent-l402-receipt/1"` with exact allowlisted payload fields:
    - `unit` (`"USD_MICRO"`), `custody_held_micro` (`0`), `leaked_micro` (`0`),
    - `endpoint`, `tool_name`, `rail` (`"l402"`), `protocol` (`"l402"`), `transport` (`"http"` | `"mcp"`),
    - `payment_rail` (`"l402-mainnet"` | `"l402-testnet"` | `"l402-mock"`),
    - `payment_hash` (64-hex), `amount_micro` (int), `amount_sats` (positive int), `hold_invoice` (`bool`),
    - `input_sha256`, `output_sha256`, `schema_sha256` (all 64-hex), `created_at` (uint).
  - For existing `CALL_RECEIPT_SCHEMA = "valun-subcent-call-receipt/1"`:
    - Emit `payment_rail: "x402-testnet"` in `server/ledger.py` (for all testnet voucher calls).
    - Allow `payment_rail` as an optional (when verifying legacy Node receipts) strictly-allowlisted field (`in PAYMENT_RAILS`) in both `server/receipts.py` and `starter/node/crypto_core.mjs`, and reject invalid `payment_rail` values with `E_BUNDLE_FORMAT`.
  - Update `_check_telemetry` (in both `server/receipts.py` and `starter/node/crypto_core.mjs`) so `calls_by_protocol` permits `"l402"`, `l402_calls = p["calls_by_protocol"].get("l402", 0)`, `effective_settlement_tickets == tabs_open + tabs_settled + l402_calls`, `settled <= batched <= min(n - l402_calls, settled * 1_000_000)`, and `tabs_open <= (n - l402_calls) - batched <= tabs_open * 1_000_000`. (When `l402_calls == 0`, arithmetic is 100% identical to existing behavior.)
  - Return headers on HTTP `200` L402 responses: `X-Valun-Schema-Sha256`, `X-Valun-Proof`, `X-Valun-Verify-Url`, `X-Valun-Payment-Rail`, `X-Valun-Payment-Hash`, `X-Valun-Amount-Micro`, `X-Valun-Amount-Sats`, `X-Valun-Custody-Micro: 0` (and in MCP `result._meta`: `valun_proof`, `verify_url`, `schema_sha256`, `descriptor_sha256`, `payment_rail`, `payment_hash`, `amount_sats`).

---

## 2. Deliverable 2: Honest `/stats` Separation (Zero Self-Dealing Theater)

Update `ClearingLedger` (`server/ledger.py`) and `SubcentServerApp` (`server/app.py`):

1. **Benchmark Pubkey Configuration (`VALUN_BENCHMARK_PUBKEYS`):**
   - Read comma-separated 33-byte compressed secp256k1 pubkeys (`0[23][0-9a-f]{64}`, trimmed & lowercased; ignore empty items) from env var `VALUN_BENCHMARK_PUBKEYS` (also accept optional `benchmark_pubkeys` kwarg on `ClearingLedger.__init__`). Fail closed on malformed pubkey tokens (`SubcentError("E_INVALID_INPUT", ...)`).
2. **Classification Rules (computed deterministically from SQLite tables `calls JOIN tabs` + `l402_payments`):**
   - **Voucher calls (`x402`, `mpp`, `valun_tab`, `mcp`):**
     - Verified caller pubkey = `tabs.payer_pubkey_hex` (already stored in SQLite!).
     - If pubkey ∈ `benchmark_pubkeys` -> `benchmark_ring` (`calls`, `volume_micro`, `distinct_pubkeys`).
     - Else -> `external_callers` (`calls`, `volume_micro`, `distinct_external_pubkeys`).
   - **L402 calls (`l402_payments WHERE status='SETTLED'`):**
     - `payment_rail == "l402-mock"` -> `benchmark_ring` (`calls`, `volume_micro`; `sats_settled_mainnet` stays `0`!).
     - `payment_rail == "l402-mainnet"` -> `external_callers` (`calls`, `volume_micro`, `sats_settled_mainnet += amount_sats`; does NOT fabricate `distinct_external_pubkeys` without a verified secp256k1 caller pubkey).
     - `payment_rail == "l402-testnet"` -> `benchmark_ring` (or non-mainnet; `sats_settled_mainnet` strictly `0`!).
   - Invariant: `benchmark_ring["calls"] + external_callers["calls"] == gross_micro_calls` and `benchmark_ring["volume_micro"] + external_callers["volume_micro"] == gross_volume_micro`.
3. **Required `/stats` Fields:**
   - Preserve **ALL** existing `/stats` keys untouched (`custody_held_micro: 0`, `leaked_micro: 0`, etc.).
   - Keep `calls_by_protocol` sparse (only keys with count > 0, so existing `test_wave1.py` asserting `stats["calls_by_protocol"] == {"mcp": 3}` stays green!), and bump `protocol:l402` on every settled L402 call so `calls_by_protocol["l402"]` reports exact L402 call count.
   - Add:
     - `"calls_by_payment_rail"`: `{"l402-mainnet": int, "l402-testnet": int, "l402-mock": int, "x402-testnet": int}`
     - `"sats_settled_mainnet"`: `int` (ONLY settled `l402-mainnet` sats; strictly `0` for mock/testnet!)
     - `"hold_invoices_cancelled_on_fault"`: `int`
     - `"benchmark_ring"`: `{"calls": int, "volume_micro": int, "sats_settled_mainnet": int, "distinct_pubkeys": int}`
     - `"external_callers"`: `{"calls": int, "volume_micro": int, "sats_settled_mainnet": int, "distinct_external_pubkeys": int}`
     - `"distinct_external_pubkeys"`: `int` (mirrors `external_callers["distinct_external_pubkeys"]`)
   - **NEVER** include raw caller pubkey hex strings anywhere in `/stats`.

---

## 3. Deliverable 3: Universal Agent Skill (`SKILL.md` + `GET /skill.md`)

1. Create `SKILL.md` at repository root (`C:\Users\fitzd\valun-subcent-endpoints\SKILL.md`), **~55–65 lines**, using valid `agentskills.io` YAML frontmatter (`name: valun-subcent-endpoints`, `description: ...`, compatible with OpenClaw / ClawHub, Hermes Agent, and Claude Code).
2. Content MUST crisply cover:
   - **(a) Zero-friction MCP connection:** Connect directly to `https://valun-subcent-endpoints.fly.dev/mcp` (stateless MCP `2026-07-28`, zero API keys, zero Ergo wallet required); discover tools via `tools/list` (`extract` $0.003, `verify_domain` $0.004, `audit_diff` $0.008) or `/.well-known/mcp.json`.
   - **(b) `valun-meta` local spend cap & fault protection:** Attach `valun-meta` with a local spend cap for `409` retry-loop kill at `$0.00` incremental spend (`E_RETRY_LOOP_DETECTED`) and `422` (`E_DELIVERY_SCHEMA_MISMATCH`) + signed `valun-delivery-dispute/1` on schema rug-pull (plus 0 sats charged when LND Hold-Invoice delivery-latch cancels on fault).
   - **(c) Sub-cent payment over L402 (sats) or x402:** Request `X-Valun-Rail: l402` to receive `402` + `WWW-Authenticate: L402 macaroon="...", invoice="lnbc..."`, pay the BOLT11 invoice, and retry with `Authorization: L402 <macaroon>:<preimage>`; or pay over x402 V2 / MPP / Valun Tab on testnet (`x402-testnet`). Note explicit `payment_rail` tagging (`l402-mainnet`, `x402-testnet`, `l402-mock`).
   - **(d) Offline Airplane-Mode receipt verification:** Read `X-Valun-Proof` / `X-Valun-Verify-Url` (or `result._meta.valun_proof`) and verify `#proof=v1z.` receipts offline with zero RPC (binding `schema_sha256`, `input_sha256`, `output_sha256`, `payment_rail`, and `custody_held_micro: 0`; never put `#proof=` in query strings).
3. Serve live at **`GET /skill.md`**:
   - Add `"/skill.md"` to `_INFO` in `server/app.py`.
   - Update `_Handler._send` (in `server/app.py`) and `wsgi_app` (in `starter/python/valun_tab.py`) to honor an explicit `Content-Type` header when returned by `app.get(...)` so `GET /skill.md` returns `200`, `Content-Type: text/markdown; charset=utf-8`, exact UTF-8 contents of `SKILL.md`, and all `_SECURITY` headers.
   - Update `Dockerfile` to `COPY SKILL.md SKILL.md` so Fly.io serves `/skill.md` cleanly.
   - Update `deploy/cloudflare/worker.mjs` to allow `GET /skill.md` passthrough, forward `x-valun-rail` and `Authorization: L402 ...`, bypass edge fast-402 when `X-Valun-Rail: l402` is requested, and allow `x-valun-payment-rail`, `x-valun-payment-hash`, `x-valun-amount-sats`, `x-valun-hold-invoice`, `x-valun-hold-cancelled` in `secure()` response headers (keeping all existing Worker tests 100% green).

---

## 4. Deliverable 4: Tests, Verification & Audit

1. Create `tests/test_wave_a_l402.py` covering:
   - Exact installed `valun-core==1.2.1` check.
   - Fail-closed provider config (unsupported `VALUN_LN_PROVIDER`, missing credentials for `lnd`/`phoenixd`/`lnbits`, safe disabled default returning `503 E_LN_UNAVAILABLE`).
   - L402 `402` challenge (`WWW-Authenticate: L402 macaroon="...", invoice="..."`, no `PAYMENT-REQUIRED`) across `/v1/extract`, `/v1/verify-domain`, `/v1/audit-diff`, and stateless `/mcp`.
   - Constant-time preimage verification via `valun_core.lightning.verify_preimage`, macaroon tamper/expiry/endpoint/schema rejection, and strict BOLT11 validation (zero-amount, forbidden MPP/AMP/keysend bits, mismatched amount).
   - `O(1)` replay rejection (`409 E_L402_REPLAY`) on `payment_hash` including concurrent race test.
   - Hold-Invoice delivery-latch mode (`VALUN_LN_HOLD_INVOICE=1`) for BOTH `MockLightningBackend` AND `LndLightningBackend` (wrapping real `valun_core.lightning.LndRestAdapter` against a local loopback mock LND HTTP server):
     - SSRF fault (`403`) & schema rug-pull (`422`) -> HTLC cancelled (`cancel_invoice` called, `0` sats charged, `hold_invoices_cancelled_on_fault` incremented, `sats_settled_mainnet == 0`).
     - Happy path -> handler + schema latch pass -> `settle_invoice` called -> offline `#proof=v1z.` receipt verified.
   - `PhoenixdLightningBackend` (Basic auth `:password`, `/createinvoice`, `/payments/incoming/{paymentHash}`) and `LnbitsLightningBackend` (`X-Api-Key`, `/api/v1/payments`) against loopback mock HTTP servers, verifying `l402-mainnet` ONLY on `bc` BOLT11 invoices (`sats_settled_mainnet` increments) and `l402-testnet` on `tb`/`bcrt` invoices (`sats_settled_mainnet` stays `0`).
   - Offline Airplane-Mode `#proof=v1z.` verification (with `socket.getaddrinfo` patched to raise) checking `schema_sha256`, `payment_rail` (`l402-mainnet`, `l402-mock`, `x402-testnet`), `payment_hash`, and tamper rejection.
   - Honest `/stats` split (`VALUN_BENCHMARK_PUBKEYS` -> `benchmark_ring` vs `external_callers` + `distinct_external_pubkeys`), zero raw pubkey leakage, `calls_by_protocol.l402`, `sats_settled_mainnet`, `hold_invoices_cancelled_on_fault`, and `build_telemetry_receipt` validity after mixed x402 + L402 traffic.
   - `GET /skill.md` (`200`, `text/markdown; charset=utf-8`, exact match to `SKILL.md`, valid frontmatter, required guidance keywords, ~60 lines).
2. Run and verify all suites pass 100%:
   ```powershell
   .\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -v
   node --test --test-isolation=none tests/test_node_e2e.mjs
   .\.venv\Scripts\python.exe -B scripts/smoke_e2e.py
   .\.venv\Scripts\python.exe -B scripts/anti_custody_lint.py
   ```
   (Remove any stale `__pycache__` directories before running `scripts/anti_custody_lint.py` so the linter reads clean UTF-8 source files and reports 0 findings.)
3. Confirm zero hardcoded secrets/PII in `git diff`, zero edits outside `C:\Users\fitzd\valun-subcent-endpoints`, and summarize exact test counts and modified files.
