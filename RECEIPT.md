# `valun-subcent-endpoints` Verification Receipt — 3 Live Sub-Cent Agent Tools (`$0.003–$0.008`) + 5-Line Open Clearing Starter Kit

- **Date:** `2026-12-22`
- **Repository Root:** `C:\Users\fitzd\valun-subcent-endpoints`
- **Drive Mirror Drop:** `C:\Users\fitzd\Valun-Truth\SPRINT_DROPS\120_VALUN_SUBCENT_ENDPOINTS_RECEIPT.md`
- **Core Cryptographic & Clearing Dependency:** `valun-core==1.2.1` installed strictly inside project-local `.venv` (RFC 8785 JCS, `secp256k1` hedged Ergo-compatible Schnorr with `hmac.compare_digest` compressed-point wrapper `schnorr_verify_ct`, bounded raw-DEFLATE `#proof=v1z.` receipts, `normalize_domain`, `ClearingEdge` / exact integer accounting)
- **Delegated Engineering & Adversarial Verification:** Delegated across 4 scoped waves to **Codex `gpt-6.3-astra`** under OS-level `workspace-write` isolation (`-s workspace-write -C C:\Users\fitzd\valun-subcent-endpoints`), with inter-wave architectural review and independent full verification on Windows Python `3.14.7` (`pytest 9.2.0`) and Node `v24.21.0`
- **Custody, Dependency & Fail-Closed Invariants:**
  - **ZERO CUSTODY (`custody_held_micro == 0`, `leaked_micro == 0`)** — zero API keys required for callers; signed off-chain vouchers and exact integer `USD_MICRO` (`$1.00 = 1,000,000`) tab clearing only; no funds held, escrowed, or transmitted; `E_MAINNET_BLOCKED` enforced on mainnet settlement networks.
  - **ZERO External Web Frameworks & ZERO External npm Packages** — Python stdlib (`http.server`, `sqlite3`, `html.parser`, `socket`, `ssl`, `ipaddress`, RFC 1035 DNS wire client) + `valun-core==1.2.1` only; Node `v24` stdlib only (`0` runtime dependencies in `package.json`); Cloudflare Worker uses Web Standard APIs only.
  - **ZERO External Web CDNs & ZERO PII / Customer Secrets in Receipts or Telemetry** — script-free Dichroic Clearing Strip under strict `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:`; receipts and `/stats` commit strictly to cryptographic hashes (`tab_id_sha256`, `input_sha256`, `output_sha256`, `schema_sha256`, `calls_sha256`) and exact integer counters.

---

## 1. Architecture Delivered (4 Integrated Deliverables)

### Deliverable 1 — Three Live Sub-Cent Endpoints (Dual HTTP 402 + Stateless MCP `2026-07-28` + Valun Level 1 Tabs)
| Endpoint | MCP Tool | Price | `USD_MICRO` | Deterministic `schema_sha256` | Capabilities & Guards |
| :--- | :--- | ---: | ---: | :--- | :--- |
| `POST /v1/extract` | `extract` | `$0.003` | `3,000` | `ac7d48244dab640d...` | Fail-closed HTTPS-only SSRF guard (resolve-once, validate every resolved IPv4/IPv6 including IPv4-mapped/NAT64/ULA/CGNAT/IMDS, connect directly to pinned numeric IP with TLS SNI, hop-by-hop redirect validation, `1 MiB` cap), pure-stdlib HTML-to-Markdown boilerplate stripper + structured metadata, deterministic `schema_sha256` latch |
| `POST /v1/verify-domain` | `verify_domain` | `$0.004` | `4,000` | `0dc05e075e7619b4...` | Pure-stdlib RFC 1035 DNS wire resolver (`A`, `AAAA`, `MX`, apex `TXT`/SPF, `_dmarc` `TXT`/DMARC, compression-pointer loop guard, automatic TCP fallback on `TC=1`), SSRF block if any resolved IP is non-public, live TLS certificate & HTTPS security header stack audit over pinned public IP, exact integer `0..100` score + `A–F` grade, deterministic `schema_sha256` latch |
| `POST /v1/audit-diff` | `audit_diff` | `$0.008` | `8,000` | `2a6f70242e22c605...` | Zero-execution static scanner over git diffs & `package.json`/`requirements.txt`/`pyproject.toml` manifests: exposed secrets (AWS, GitHub, Stripe, OpenAI/Anthropic, Slack, PEM private keys, DB URLs, hardcoded assignments — **strictly redacted** in findings), unsafe eval/shell sinks (`eval`, `exec`, `os.system`, `subprocess(..., shell=True)`, `pickle.loads`, `yaml.load`, `curl \| sh`, etc.), unpinned/wildcard/insecure/lifecycle-hook package risks; returns **Schnorr-signed** `PASS`/`FAIL` JSON (`verify_audit_diff_signature`) latched to `schema_sha256` |

- **Dual Protocol Negotiation (`server/protocol.py`, `server/app.py`):**
  - Unambiguous single-protocol HTTP `402` offers (`valun-meta` `detect_402_protocol` compatible): `PAYMENT-REQUIRED` (`x402` V2 `valun-netted` + `exact`) by default or on `/v1/x402/<tool>`, and `WWW-Authenticate: Payment` + `X-MPP-Challenge` (`MPP` session) via `X-Payment-Protocol: mpp` or `/v1/mpp/<tool>`.
  - Every paid endpoint accepts Level 0/1 `x402` V2 (`PAYMENT-SIGNATURE` → `PAYMENT-RESPONSE`), `MPP` (`Authorization: Payment` + `X-MPP-Session-Id` → `Payment-Receipt`), direct Valun Level 1 Tabs (`X-Valun-Voucher` + `X-Valun-Tab-Id` + `X-Valun-Seq` → `X-Valun-Receipt`), and Stateless `MCP 2026-07-28` (`POST /mcp`, `MCP-Protocol-Version: 2026-07-28`, `0` legacy `initialize` handshakes, free `tools/list`, paid `tools/call`).
  - **SQLite WAL Clearing Engine (`server/ledger.py`, `server/receipts.py`):** Atomic `BEGIN IMMEDIATE` transactions with `O(1)` 64-bit `seen_mask` stored as canonical 16-char lowercase hex (accepts full `32 → 1` and `64 → 1` reverse-order arrivals; rejects replays with `409 E_SEQ_REPLAY` and stale sequences with `409 E_SEQ_TOO_OLD`), content-addressed retry-loop deduplication (`409 E_RETRY_LOOP_DETECTED`, `$0.00` incremental spend, cached `prior_receipt_fragment`), pre-call `X-Valun-Schema-Sha256` drift rejection (`409 E_SCHEMA_DRIFT`, `$0.00` charged), post-call output schema latch (`422 E_DELIVERY_SCHEMA_MISMATCH`, `$0.00` charged), `POST /v1/tabs/settle` (`N → 1` compression), and per-call + settlement offline-verifiable `#proof=v1z.` receipts (`X-Valun-Proof`, `X-Valun-Verify-Url`).

### Deliverable 2 — 5-Line "Price Anything" Starter Kit (`starter/python/` & `starter/node/`)
- **Python (`starter/python/valun_tab.py`, `example_5line.py`):** `with_valun_tab(handler, price_micro=2000, schema=schema)` (alias `withValunTab`) wraps any Python callable into a direct paid function, WSGI app, or live dual-402 / Stateless MCP `2026-07-28` server with SQLite WAL `seen_mask` tabs, retry-loop dedupe, `schema_sha256` latch, `TabClient`, and offline `#proof=v1z.` receipts powered by `valun-core==1.2.1`.
- **Node `v24` (`starter/node/valun_tab.mjs`, `crypto_core.mjs`, `protocol.mjs`, `example_5line.mjs`):** Zero-dependency ESM implementation of RFC 7693 `BLAKE2b-256`, `secp256k1` Ergo-compatible Schnorr, RFC 8785 UTF-16 JCS, bounded raw-DEFLATE `#proof=v1z.`, `O(1)` 64-bit `BigInt` `seen_mask`, `withValunTab(handler, { priceMicro: 2000, schema })`, `createTabClient`, and `verifyProofOffline` — **100% bidirectionally interoperable** with Python `valun-core==1.2.1`.

### Deliverable 3 — Live Public Telemetry & Dichroic Clearing Strip (`GET /stats`, `GET /receipt/latest`, `GET /`, `GET /strip`)
- **`GET /stats`:** Read-only public integer telemetry reporting `gross_micro_calls`, `gross_volume_micro`, `calls_by_endpoint`, `calls_by_protocol`, `tabs_open`, `tabs_settled`, `calls_batched_total`, `batch_compression` (`N -> 1`), `retry_loops_killed`, `replays_blocked`, `ssrf_blocked`, `fees_saved_vs_card_30c_micro` (`$0.30` card floor), `fees_saved_vs_mpp_50c_micro` (`$0.50` MPP card floor), `custody_held_micro: 0`, `leaked_micro: 0`, `pii_present: false`, `customer_secrets_present: false`.
- **`GET /receipt/latest`:** Latest offline-verifiable `#proof=v1z.` bundle (`zero_rpc: true`, `pii_present: false`).
- **`GET /` & `GET /strip` (`server/clearing_strip.py`):** Script-free Dichroic Obsidian Clearing Strip (`#040509` void, `rgba(10, 12, 18, 0.74)` smoked obsidian glass + `backdrop-filter: blur(18px) saturate(145%)`, `1px` spectral rim `#2EE6D6` / `#7B61FF` / `#FF4D9D` / `#FF914D`, `#FFFFFF` `Δ = 0` equilibrium halo, strict zero-CDN CSP) plus `render_clearing_strip_svg`.

### Deliverable 4 — Fly.io & Cloudflare Ready Packaging
- **Fly.io (`Dockerfile`, `fly.toml`, `.dockerignore`):** Python `3.12-slim` non-root `valun` container, `valun-core==1.2.1`, port `8080`, `force_https = true`, `/healthz` check, persistent `/data/valun_subcent.db` volume mount.
- **Cloudflare Workers (`deploy/cloudflare/worker.mjs`, `deploy/cloudflare/wrangler.toml`):** Zero-dependency Web Standard edge worker handling `/healthz`, `/.well-known/x402`, mainnet blocks (`E_MAINNET_BLOCKED`), query-string proof leak blocks (`E_QUERY_LEAK_FORBIDDEN`), `256 KiB` body cap (`413`), exclusive single-protocol edge fast-402 offers (`x402` V2 / `MPP`), and header-preserving origin proxying.

---

## 2. Automated Verification & Adversarial Suite Summary

| Gate | Command / Harness | Result | Exact Measured Output |
| :--- | :--- | :---: | :--- |
| **Full `pytest` Adversarial & E2E Suite** | `.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -v` (Python `3.14.7`, `pytest 9.2.0`) | **PASS** | **`52/52` passed, `0` failed, `0` skipped, `0` warnings** (`12.91s`) — covers 20+ vector SSRF matrix (IPv4/IPv6/mapped/NAT64/IMDS/multi-A rebinding/redirect downgrade/verify-domain private A), live HTTP `32 → 1` & `64 → 1` reverse-order settlement, `E_SEQ_REPLAY`, `E_SEQ_TOO_OLD`, retry-loop dedupe (`$0.00` incremental spend), `schema_sha256` preflight drift & delivery latch, zero-PII/secret audit on `/stats`/`/receipt/latest`/`GET /`, Python starter E2E, and deploy contracts |
| **Full Node `v24` E2E & Bidirectional Interop Suite** | `node --test tests/test_node_e2e.mjs` (Node `v24.21.0`) | **PASS** | **`12/12` passed, `0` failed, `0` skipped** (`2.92s`) — live Python origin subprocess accepting Node-signed Schnorr vouchers across x402 V2, MPP, Valun L1 Tab, and Stateless MCP `2026-07-28`; `32 → 1` reverse-order settlement (`96,000` `USD_MICRO`); Python `valun-core==1.2.1` offline-verifying Node starter receipts (`64,000` `USD_MICRO` settlement); Cloudflare Worker exclusive 402 & origin proxy verification |
| **Live Loopback Full-Stack Smoke Runner** | `.\.venv\Scripts\python.exe -B scripts/smoke_e2e.py` | **PASS** | **`44`** verified paid calls (`316,000` `USD_MICRO`), **`32 → 1`** reverse-order burst, **`44 → 5`** batch compression, **`52`** offline `#proof=v1z.` checks, `$11.70` saved vs. `$0.30` card floor, `$19.50` saved vs. `$0.50` MPP floor, `1` replay blocked, `1` retry loop killed, `1` SSRF blocked, **`$0.00` custody**, **`$0.00` leaked** |
| **Live Public Internet Tool Probe** | Direct execution of `extract` (`https://example.com`), `verify_domain` (`example.com`), and `audit_diff` | **PASS** | Live pinned-IP HTTPS fetch (`200`, `example.com`, `'Example Domain'`, `25` words, `schema_sha256` matched), live RFC 1035 DNS (`A`, `MX`, `SPF`, `DMARC`) + live `TLSv1.3` verified cert (`score: 75`, grade `B`), signed `audit_diff` `FAIL` verdict (`sig_ok: True`) |
| **5-Line Starter Demos (Python & Node)** | `starter/python/example_5line.py --demo` & `starter/node/example_5line.mjs --demo` | **PASS** | Both execute `$0.002` (`2,000` `USD_MICRO`) calls, settle `1 → 1` tabs, and verify both `valun-subcent-call-receipt/1` and `valun-subcent-tab-settlement/1` `#proof=v1z.` bundles offline (`0` RPC) |
| **Anti-Custody & Dependency Lint** | `.\.venv\Scripts\python.exe -B scripts/anti_custody_lint.py` | **PASS** | **`36` files checked, `0` findings** (`valun-core==1.2.1` sole runtime dependency, `0` npm deps, `0` web frameworks, `0` custodial constructs, `0` live secrets) |
| **Valun Canon Originality & Voice Lint** | `.\.venv\Scripts\python.exe -B C:\Users\fitzd\valun-canon\scripts\canon_lint.py` | **PASS** | **`0` verbatim 8-gram overlaps** against `5,762` quarantined 8-grams, **`0` banned custodial/hype terms** across `README.md`, `RECEIPT.md`, `server/`, `starter/`, `deploy/`, `scripts/`, and `tests/` |
| **Workspace Bytecode & Artifact Hygiene** | Full filesystem scan outside `.venv` / `.git` | **PASS** | **`0`** `.pyc`/`.pyo` files, **`0`** stray `.db`/`.db-wal`/`.key` or `tmp*` artifacts |

---

## 3. Strict Read-Only Repository Isolation Proof (Pre- & Post-Build SHA-256 Tree Match)

All six sibling repositories were cryptographically tree-hashed before initializing `.venv` and re-hashed after all four Codex waves and all verification suites completed — **`0` bytes modified across `32,179` read-only files (`2,915,660,920` bytes)**:

| Read-Only Repository | File Count | Total Bytes | Pre- & Post-Build Tree SHA-256 | Match |
| :--- | ---: | ---: | :--- | :---: |
| `C:\Users\fitzd\valun-v121-final-seal` | `1,757 / 1,757` | `310,569,731` | `09f7175574d2aae1677e2c3260bedc1d9980ea564dfebb9fa64f575758bb3cf8` | **100% IDENTICAL (`0 B` Δ)** |
| `C:\Users\fitzd\bindvalun-x` | `82 / 82` | `8,364,025` | `92afd469953f32225c90409dec982759798dcaa6a104e1c6e1e5bd589c60dda3` | **100% IDENTICAL (`0 B` Δ)** |
| `C:\Users\fitzd\valun-meta-daemon` | `2,146 / 2,146` | `48,660,404` | `298bd1a568d07488d090a648e75fc253f13e071cd737fbea68ab563734de2f39` | **100% IDENTICAL (`0 B` Δ)** |
| `C:\Users\fitzd\valun-economy-lab` | `31 / 31` | `4,522,861` | `4579cbbc3a179557605980ee28c95858ef1913206d62a855ab9ca19f290e191c` | **100% IDENTICAL (`0 B` Δ)** |
| `C:\Users\fitzd\valun-studio` | `28,105 / 28,105` | `2,532,770,106` | `b51f57bb482b43e2012e37ce4f9d17e978080aee2b2ce7834c91690e1a241f14` | **100% IDENTICAL (`0 B` Δ)** |
| `C:\Users\fitzd\www-v7-dichroic` | `58 / 58` | `10,773,793` | `3e7ee848da97e8c5749b6a990c39b0ed02d2de1a0b2d8ec3e2632ae4a12f1379` | **100% IDENTICAL (`0 B` Δ)** |

---

## 4. Architecture Inventory (`C:\Users\fitzd\valun-subcent-endpoints`)

- **`server/`** — [__init__.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/__init__.py) (`419 B`), [_valun_loader.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/_valun_loader.py) (`2,442 B`), [errors.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/errors.py) (`1,473 B`), [jcs_strict.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/jcs_strict.py) (`9,641 B`), [ssrf.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/ssrf.py) (`12,746 B`), [ledger.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/ledger.py) (`27,817 B`), [receipts.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/receipts.py) (`9,105 B`), [protocol.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/protocol.py) (`8,536 B`), [clearing_strip.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/clearing_strip.py) (`8,138 B`), [app.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/app.py) (`19,181 B`)
- **`server/tools/`** — [__init__.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/tools/__init__.py) (`5,647 B`), [extract.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/tools/extract.py) (`8,272 B`), [verify_domain.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/tools/verify_domain.py) (`13,928 B`), [audit_diff.py](file:///C:/Users/fitzd/valun-subcent-endpoints/server/tools/audit_diff.py) (`10,293 B`)
- **`starter/python/`** — [__init__.py](file:///C:/Users/fitzd/valun-subcent-endpoints/starter/python/__init__.py) (`206 B`), [valun_tab.py](file:///C:/Users/fitzd/valun-subcent-endpoints/starter/python/valun_tab.py) (`9,304 B`), [example_5line.py](file:///C:/Users/fitzd/valun-subcent-endpoints/starter/python/example_5line.py) (`988 B`)
- **`starter/node/`** — [crypto_core.mjs](file:///C:/Users/fitzd/valun-subcent-endpoints/starter/node/crypto_core.mjs) (`21,405 B`), [protocol.mjs](file:///C:/Users/fitzd/valun-subcent-endpoints/starter/node/protocol.mjs) (`6,223 B`), [valun_tab.mjs](file:///C:/Users/fitzd/valun-subcent-endpoints/starter/node/valun_tab.mjs) (`15,853 B`), [example_5line.mjs](file:///C:/Users/fitzd/valun-subcent-endpoints/starter/node/example_5line.mjs) (`813 B`)
- **`deploy/` & Root Packaging** — [Dockerfile](file:///C:/Users/fitzd/valun-subcent-endpoints/Dockerfile) (`861 B`), [fly.toml](file:///C:/Users/fitzd/valun-subcent-endpoints/fly.toml) (`640 B`), [worker.mjs](file:///C:/Users/fitzd/valun-subcent-endpoints/deploy/cloudflare/worker.mjs) (`9,260 B`), [wrangler.toml](file:///C:/Users/fitzd/valun-subcent-endpoints/deploy/cloudflare/wrangler.toml) (`210 B`), [pyproject.toml](file:///C:/Users/fitzd/valun-subcent-endpoints/pyproject.toml) (`308 B`), [package.json](file:///C:/Users/fitzd/valun-subcent-endpoints/package.json) (`285 B`), [README.md](file:///C:/Users/fitzd/valun-subcent-endpoints/README.md) (`8,683 B`), [RECEIPT.md](file:///C:/Users/fitzd/valun-subcent-endpoints/RECEIPT.md)
- **`scripts/` & `tests/`** — [anti_custody_lint.py](file:///C:/Users/fitzd/valun-subcent-endpoints/scripts/anti_custody_lint.py) (`5,717 B`), [smoke_e2e.py](file:///C:/Users/fitzd/valun-subcent-endpoints/scripts/smoke_e2e.py) (`6,594 B`), [loopback_origin.py](file:///C:/Users/fitzd/valun-subcent-endpoints/tests/loopback_origin.py) (`1,759 B`), [test_wave1.py](file:///C:/Users/fitzd/valun-subcent-endpoints/tests/test_wave1.py) (`26,899 B`), [test_wave2.py](file:///C:/Users/fitzd/valun-subcent-endpoints/tests/test_wave2.py) (`23,150 B`), [test_wave3.py](file:///C:/Users/fitzd/valun-subcent-endpoints/tests/test_wave3.py) (`15,127 B`), [test_adversarial_e2e.py](file:///C:/Users/fitzd/valun-subcent-endpoints/tests/test_adversarial_e2e.py) (`19,399 B`), [test_node_e2e.mjs](file:///C:/Users/fitzd/valun-subcent-endpoints/tests/test_node_e2e.mjs) (`28,802 B`)

---

## 5. Quick Reproduce & Deploy Commands (Live Deploy Held Pending Approval)

```powershell
Set-Location C:\Users\fitzd\valun-subcent-endpoints
$env:PYTHONDONTWRITEBYTECODE = "1"

# 1. Full Python adversarial & E2E suite (52/52 passed)
.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -v

# 2. Full Node v24 E2E & bidirectional Python <-> Node interop suite (12/12 passed)
node --test tests/test_node_e2e.mjs

# 3. 44-call live loopback smoke + 5-line starter demos
.\.venv\Scripts\python.exe -B scripts/smoke_e2e.py
.\.venv\Scripts\python.exe -B starter/python/example_5line.py --demo
node starter/node/example_5line.mjs --demo

# 4. Anti-custody & Valun canon linters (0 findings)
.\.venv\Scripts\python.exe -B scripts/anti_custody_lint.py
.\.venv\Scripts\python.exe -B C:\Users\fitzd\valun-canon\scripts\canon_lint.py README.md RECEIPT.md server starter deploy scripts tests

# 5. Run live local server + Dichroic Clearing Strip (http://127.0.0.1:8080/)
.\.venv\Scripts\python.exe -B -m server.app --host 127.0.0.1 --port 8080 --db :memory:
```
