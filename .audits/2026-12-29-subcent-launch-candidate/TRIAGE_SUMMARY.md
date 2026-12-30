# Subcent launch candidate · 2026-12-29

**MCP origin passes. Hold launch.** On `release/subcent-launch-candidate-20261229`, the strict gate went from 17 failures at `05eeccb` to three at `5bf699d`. All 14 resolved test IDs belong to MCP. The remaining failures cover Lightning cancellation, retained locks and receipt parity. The Base facilitator and eight required checks are still absent. The branch starts at `origin/main` (`1c11a6d`). All runs used offline fixtures. No live funds, wallets, deployments or secret files were used.

## MCP follow-up

The authorized change in `ef22743` updates only the Python MCP path in `server/app.py`. Discovery and listing return complete results with private cache scope and a zero TTL. All three tool responses mark completion. The origin checks mirrored HTTP metadata before dispatch and returns JSON-RPC errors with request IDs and sanitized internal errors. Legacy clients may still omit per-request metadata and send at most the version header. Unknown methods retain HTTP 400 for these clients and return 404 for modern requests.

Commit `5bf699d` removes only the two strict expected-failure markers for discovery and list caching. A source comparison preserved all 16 discovery assertions, every other test and the payment and receipt logic. Both ordinary pytest and `--runxfail` passed all 24 MCP tests. A separate 14-request loopback check covered case-insensitive and duplicate headers, encoded names and metadata handling with zero paid calls.

**Proxy limitation.** A local stub captured what the unchanged Cloudflare Worker forwards with its fast 402 response disabled. It dropped `Mcp-Method` and, on tool calls, `Mcp-Name`. Replaying the forwarded requests against the origin produced HTTP 400 / -32020 for discovery, listing and an unpaid tool call. The same direct requests returned HTTP 200, 200 and 402. Worker edits are outside this authorization.

## Fixture typecheck follow-up

Earlier setup changes in `ce479ac` removed all 15 new mypy errors (12 tab and three Lightning). The 70 assertions, four test decorators and two explicit raises in those files still match `a200999`. All 72 remaining extended diagnostics match the prior candidate and occur on main. No suppression or typechecker settings changed.

## What changed

Six explorer assignments ran in two waves of three. One worker assembled the branch and two ran payment and parity checks in parallel. The [file review and conflict matrix](BRANCH_REVIEW.md) covers 41 distinct paths and nine commits. All 15 branch pairs were free of textual conflicts.

| Fetched branch | KEPT | FIXED | DROPPED or withheld |
|---|---|---|---|
| `audit/payment-chaos-20261227` · `b872a36` | HTTP barrier, isolation, Lightning and tab tests | Fixture typing and strict gate coverage | Old results as current evidence |
| `audit/base-registry-20261227` · `034b552` | Pinned schema, license, negative cases and discovery tests | Independent Registry checks, offline preflight and removal of two obsolete MCP markers | Base-only fixtures deferred with their implementation |
| `audit/stage2-launch-20261227` · `a3eb664` | Tool metadata and title | Testnet description, prices and schema pins | Publication text, versions and Base implementation |
| `audit/verify-endpoints-20261227` · `969f2fb` | Integration comparison | Checked both omitted Lightning cases in preflight | Redundant merge and outdated launch evidence |
| `perf/extract-tls-bursts-20261227` · `0a5a8da` | Overlapping TLS contexts, benchmark and lifecycle checks | DNS types and redirect boundaries | No TLS checks dropped |
| `feat/x402-base-mainnet-and-mcp` · `a3eb664` | Same metadata as Stage 2, once | Same testnet corrections | Duplicate pick, unverified listings, rail and verifier edits |

## Gate results

[Exact commands and captured output](GATE_OUTPUT.txt) include overlapping diagnostic reruns. [Setup](../../docs/stage2-preflight.md) uses a local environment. Windows, Python 3.14.7, pytest 9.2.0, valun-core 1.2.1, Node 24.21.0, Chrome 159.0.8154.113, Playwright 1.66.1, jsonschema 4.26.0 and mypy 2.5.0.

| Gate | Result | Observed output or count |
|---|---|---|
| `python -B scripts/check_launch_readiness.py` | FAIL | `3 failed, 120 passed in 39.76s` and `3 failed, 120 passed in 38.00s`. Both exited 1. No skips or masked failures. Eight required Base cases absent. |
| Ordinary full pytest | FAIL | First run had 2 failures, 119 passes and 2 expected failures. Repeat had 1 failure, 120 passes and 2 expected failures. |
| Exact-cap race repeatability | FAIL | Four of five isolated runs passed. The fifth encountered a connection reset. |
| Original Python files / Node suite | PASS | `64 passed in 14.72s` / 12 passed, zero failures and skips |
| Seeded stress / Registry and TLS | PASS | `4 passed in 5.76s` / `18 passed in 0.91s` |
| Offline parity | FAIL | 23 of 25 inputs unanimous, 73 of 75 expected verdicts |
| MCP contract and discovery at origin | PASS | 14 failed and 10 passed before. Afterward, `24 passed in 1.79s` normally and `24 passed in 1.59s` unmasked. |
| Worker forwarding with local stub | FAIL | Three modern requests lost routing metadata. |
| Lightning and tab fixtures | FAIL | `2 failed, 10 passed in 18.73s`. Both failures are in Lightning. |
| Smoke and two demos | PASS | 44 calls, 316,000 micro-USD, 52 offline checks, 32 → 1 burst. Both demos exited 0. |
| Anti-custody lint / JS syntax | PASS | `Anti-custody lint checked 53 files, 0 findings` / 7 modules |
| Python types | FAIL | `Found 8 errors in 4 files (checked 38 source files)`. Main had 11 in five files. |
| Additional `--check-untyped-defs` | FAIL | `Found 72 errors in 12 files (checked 38 source files)`. Main had 75. The candidate has zero new errors. |
| Unmodified `969f2fb` comparison | FAIL | `9 failed, 12 passed in 14.68s`. Five Base, two Lightning and two MCP failures. |

## Evidence and scope

- **Payment and accounting.** Seed `20261229` fixes input generation and client roles. Signatures and scheduling vary. The 5,128 checks include 2,048 malformed JSON and 2,048 truncated CBOR inputs to a JSON-only decoder, 768 simulated partial TLS reads, four size boundaries, 256 concurrent HTTP requests and four final snapshots. Four mixed waves produced eight deliveries and 184 HTTP 409s across 192 submissions. All 68 snapshots passed integer and synthetic secret checks. Total volume was 24,000 micro-USD. This covers one ledger, mock Lightning and testnet x402 vouchers.
- **Intermittent tab test.** The first ordinary run also failed `test_stats_during_exact_cap_race_and_settlement`. That run used `--tb=no`, so the original cause is unknown. The ordinary rerun passed this case. Four isolated repeats passed before one raised `ConnectionResetError` in the HTTP client. This leaves repeatability open. The test and payment logic were unchanged.
- **Protected blockers.** The staged Base comparison reproduced shared-database cap, retry and replay failures, an unscoped cap overrun and retained payer locks. The candidate still reports cancellation after a failed mock cancellation and retains Lightning locks. All require manual review.
- **Receipts.** Python accepted leading whitespace and an escaped field name on otherwise valid signed data. Node and Chrome rejected both. Five valid receipts, bool/int substitutions, UTF-16 ordering and surrogate rejection agreed. Chrome ran the unchanged JavaScript verifier with a test adapter for WebCrypto SHA-256 and raw DEFLATE. This is browser execution of shared code. No standalone browser verifier ships here.
- **MCP.** The direct tests passed for three pairs of input and output schemas, six request errors, [discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover), [list hints](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching), three [tool completion markers](https://modelcontextprotocol.io/specification/2026-07-28/server/tools), one [internal RPC error](https://modelcontextprotocol.io/specification/2026-07-28/basic), and eight [HTTP metadata and status](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) and [version error](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning) cases.

## Reproduce the TLS measurement

Use the same candidate script and interpreter for both roots. One warm-up precedes seven 64-client bursts. Trust-store loading is real. DNS, TCP and TLS handshakes are synthetic. Context creations fell from 64 to one per burst. Median elapsed time fell from 303.72 to 34.42 ms (88.67%). This measures local setup cost only.

```sh
git worktree add --detach ../baseline-subcent-1229 1c11a6db8904351960fcbd79e1da09a8430ed5aa
python -B scripts/bench_extract_tls.py --root ../baseline-subcent-1229 --runs 7
python -B scripts/bench_extract_tls.py --root . --runs 7
git worktree remove ../baseline-subcent-1229
```

[Ranked findings](SUMMARY.md) · [Machine-readable findings](findings.json)
