# Valun sub-cent endpoints

Three Python tools accept signed testnet vouchers over HTTP or stateless MCP. No API keys are required. Each accepted delivery produces an offline-verifiable receipt. A tab combines its calls into one signed settlement record. **No funds move.** Both `custody_held_micro` and `leaked_micro` stay at zero.

| POST endpoint | MCP tool | Example JSON input | USD per delivery | `USD_MICRO` |
|---|---|---|---:|---:|
| `/v1/extract` | `extract` | `{"url":"https://example.org/"}` | $0.003 | 3,000 |
| `/v1/verify-domain` | `verify_domain` | `{"domain":"example.org"}` | $0.004 | 4,000 |
| `/v1/audit-diff` | `audit_diff` | `{"diff":"+print(42)"}` | $0.008 | 8,000 |

The origin checks the signature, terms, price, sequence and output schema. It runs the tool, validates the delivery and rechecks the tab inside a SQLite transaction before recording spend. All amounts are integers in millionths of a US dollar. Failed validation consumes neither money nor a sequence. The optional Cloudflare Worker handles discovery and unpaid challenges. Only the origin commits calls.

## Run locally

Use Python 3.12+ in `.venv` and Node 24. The sole Python runtime dependency is `valun-core==1.2.1`. Pytest is for development. Node uses built-ins only.

```powershell
.\.venv\Scripts\python.exe -B -m pip install "valun-core==1.2.1" "pytest>=8"
.\.venv\Scripts\python.exe -B -m server.app --db :memory:
```

For a new worktree or a repeat setup with uv, use `uv sync --locked --inexact --extra dev` from the root. It creates or updates the local `.venv` from `uv.lock` and keeps unrelated packages. Add `--group parallel` for optional pytest-xdist workers. Once the cache is warm, add `--offline` to require a fully local setup. If an artifact is missing, repeat without `--offline`. Run the server as a module as above. After changing dependency declarations, run `uv lock` and review the lockfile diff.

Open [the clearing strip](http://127.0.0.1:8080/) or inspect the first offer from a second PowerShell window.

```powershell
curl.exe -i http://127.0.0.1:8080/v1/audit-diff -H "Content-Type: application/json" -d "{}"
```

Expect HTTP 402. Read `GET /.well-known/x402` for prices and `GET /.well-known/mcp.json` for tool descriptors. The in-memory ledger and its signing identity last until shutdown.

## Authorize a call

1. Choose one rail per tab. Use `TabClient(rail=...)` in Python or `createTabClient({rail})` in Node. Both generate a fresh secp256k1 key pair and random tab ID by default.
2. Check the offer against your expected price, network and schema. Sign the canonical endpoint from the table, tool name, integer amount, schema hash and a fresh sequence using `sign_call` or `signCall`. Keep the canonical endpoint even when using an alias or MCP.
3. Send the JSON arguments with the payment headers. Pin the expected output with `X-Valun-Schema-Sha256`. A stale pin returns `409 E_SCHEMA_DRIFT`. Invalid delivery returns `422 E_DELIVERY_SCHEMA_MISMATCH`.

| Rail | How to select it | Request header | Receipt header |
|---|---|---|---|
| x402 V2 | Default or `/v1/x402/<tool>` | `PAYMENT-SIGNATURE` | `PAYMENT-RESPONSE` |
| MPP session | `X-Payment-Protocol: mpp` or `/v1/mpp/<tool>` | `Authorization: Payment …` | `Payment-Receipt` |
| Valun Level 1 Tab | Send a signed voucher directly | `X-Valun-Voucher`, `X-Valun-Tab-Id`, `X-Valun-Seq` | `X-Valun-Receipt` |

A 402 advertises one protocol. For x402, base64-decode `PAYMENT-REQUIRED` and use `accepts[0].extra.quoteId`. For MPP, `WWW-Authenticate: Payment` and the base64url-decoded `X-MPP-Challenge` describe the same session. Decode `request` again as base64url for the terms. Send the challenge ID and the cumulative total including this call.

| Header builders | Python | Node |
|---|---|---|
| x402 | `build_x402_headers(v, quote_id)` | `buildX402Headers(v, {quoteId})` |
| MPP | `build_mpp_headers(v, challenge_id, cumulative_micro)` | `buildMppHeaders(v, {challengeId, cumulativeMicro})` |
| Tab or MCP | `build_tab_headers(v)` | `buildTabHeaders(v)` |

**Stateless MCP 2026-07-28** uses JSON-RPC `POST /mcp` with `MCP-Protocol-Version: 2026-07-28`. Start with free `tools/list`. No `initialize` call is needed. Send a paid `tools/call` with the same headers and read `result.structuredContent`.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"audit_diff","arguments":{"diff":"+print(42)"}}}
```

### Retries and settlement

The 64-bit `seen_mask` accepts unseen sequences up to 63 positions behind the highest accepted sequence. Duplicates return `E_SEQ_REPLAY` and older calls return `E_SEQ_TOO_OLD`. The default tab cap is 500,000 micro-USD.

Identical actions on one tab within the same 60-second bucket return `409 E_RETRY_LOOP_DETECTED` with the prior sequence, prior proof and zero incremental spend. For retries across buckets, preserve a unique `Idempotency-Key` or `X-Valun-Idempotency-Key` per action. An explicit key replaces the argument and time bucket in the action reference. Keep handlers idempotent because concurrent Python calls can execute before the commit check.

Close a tab with `POST /v1/tabs/settle` and `{"tab_id":"<random tab ID>"}`. Keep tab IDs private because this operation accepts the ID alone. Repeating it returns the same ticket. For example, 32 extractions total 96,000 micro-USD. The fee comparisons model 31 fewer tickets at fixed $0.30 and $0.50 floors.

Verify `X-Valun-Proof` or `X-Valun-Verify-Url` locally with `verify_proof_offline` or `verifyProofOffline`. Supply an independently trusted server public key. Keep proofs in `#proof=v1z.…` fragments. Query-string proofs are rejected. Save the original fragments because `calls_sha256` commits to their exact ASCII hashes in sequence order.

## Price anything in five lines

Each example serves `POST /v1/custom` and `POST /mcp` at $0.002 per delivery. Run one server at a time.

```python
from starter.python import with_valun_tab
schema = {"type": "object", "required": ["words"], "properties": {"words": {"type": "integer"}}}
def count(data): return {"words": len(data["text"].split())}
paid = with_valun_tab(count, price_micro=2000, schema=schema)
paid.serve()
```

```js
import { withValunTab } from './starter/node/valun_tab.mjs'
const schema = {type:'object', required:['words'], properties:{words:{type:'integer'}}}
const count = ({text}) => ({words:text.split(/\s+/).filter(Boolean).length})
const paid = withValunTab(count, {priceMicro:2000, schema})
paid.listen(8080)
```

See the [Python](starter/python/example_5line.py) and [Node](starter/node/example_5line.mjs) demos for direct calls, settlement and key-pinned verification. Python also supports WSGI and a persistent `db_path`. The Node starter keeps state in one process and loses replay history on restart. Its BigInt arithmetic is variable-time.

## Public telemetry

- `GET /stats` returns JSON counters, volume, fee comparisons and the latest proof.
- `GET /receipt/latest` returns the latest public bundle or 404 before the first delivery.
- `GET /` and `GET /strip` render the script-free Dichroic Clearing Strip. Refresh for a new snapshot. `/stats?format=html` and an explicit `Accept: text/html` on `/stats` also select HTML.

Public receipts use hashes for tab IDs, inputs and outputs. They exclude raw arguments, payer keys and customer secrets. Use non-sensitive data. The private SQLite ledger retains responses for retries and stores the generated signing key. Restrict access to the database, WAL and backups.

## Verify

Run from the repository root. Both suites use loopback HTTP with fixture DNS, TLS and HTML. The Node suite launches the Python origin and checks proofs in both directions.

```powershell
.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -v
node --test tests/test_node_e2e.mjs
.\.venv\Scripts\python.exe -B scripts/smoke_e2e.py
.\.venv\Scripts\python.exe -B scripts/anti_custody_lint.py
.\.venv\Scripts\python.exe -B starter/python/example_5line.py --demo
node starter/node/example_5line.mjs --demo
```

If Windows blocks the test runner's child process with `spawn EPERM`, use `node --test --test-isolation=none tests/test_node_e2e.mjs`. The Python fixture still runs separately.

## Deploy the testnet service

Use authenticated Fly and Wrangler CLIs. Choose an available Fly app name and update `app`, `VALUN_PUBLIC_BASE_URL` and the Worker's HTTPS `ORIGIN_URL` together. For a new app, run the following from the root with the matching name.

```powershell
fly apps create valun-subcent-endpoints
fly volumes create valun_subcent_data --region iad --size 1 --app valun-subcent-endpoints
fly deploy --config fly.toml --ha=false
fly checks list --app valun-subcent-endpoints
wrangler deploy --config deploy/cloudflare/wrangler.toml
```

Keep a single Fly machine per ledger. Ensure the non-root `valun` user can write to the mounted `/data` directory. The Docker image listens on port 8080. Fly enforces HTTPS and checks `/healthz`. The Worker answers its own health check, so check the origin separately. Keep the Worker schema hashes and prices synchronized with `server.tools` or set `EDGE_FAST_402 = "0"` to delegate challenges to the origin.
