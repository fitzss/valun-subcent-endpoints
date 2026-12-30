# Subcent launch candidate · 2026-12-29

**FAIL. Hold launch.** The review branch `release/subcent-launch-candidate-20261229` starts at `origin/main` (`1c11a6d`). The gate ran on `ce479ac`. The follow-up changed only fixture setup in two approved test modules and updated this audit. All protected implementations and checks remain unchanged. No live funds, wallets, deployments, secret files or publication services were used.

## Fixture typecheck follow-up

**PASS for the requested 15 diagnostics.** Four tab app setups and one Lightning app setup now name the four offline hooks explicitly. Scoped mocks wrap the original settlement and cancellation methods until teardown. No mypy settings, exclusions, annotations that suppress errors, or test expectations changed.

The before-and-after comparison found 12 fewer tab diagnostics and three fewer Lightning diagnostics. All 72 remaining extended mypy errors also occur on `origin/main`. The syntax trees of all 70 assertions, four test decorators and two explicit raises match `a200999`. The affected tests returned `2 failed, 10 passed in 16.20s` with the same cancellation and lock-retention failures. All 17 failing test IDs across the full suite are unchanged.

## What changed

Six explorer assignments ran in two waves of three. One worker assembled the branch and two ran payment and parity checks in parallel. The [file review and conflict matrix](BRANCH_REVIEW.md) covers 41 distinct paths and nine commits. All 15 branch pairs were free of textual conflicts.

| Fetched branch | KEPT | FIXED | DROPPED or withheld |
|---|---|---|---|
| `audit/payment-chaos-20261227` · `b872a36` | HTTP barrier, isolation, Lightning and tab tests | Fixture typing and strict gate coverage | Old results as current evidence |
| `audit/base-registry-20261227` · `034b552` | Pinned schema, license, negative cases and discovery tests | Independent Registry checks and complete offline preflight | Base-only fixtures deferred with their implementation |
| `audit/stage2-launch-20261227` · `a3eb664` | Tool metadata and title | Testnet description, prices and schema pins | Publication text, versions and Base implementation |
| `audit/verify-endpoints-20261227` · `969f2fb` | Integration comparison | Checked both omitted Lightning cases in preflight | Redundant merge and outdated launch evidence |
| `perf/extract-tls-bursts-20261227` · `0a5a8da` | Overlapping TLS contexts, benchmark and lifecycle checks | DNS types and redirect boundaries | No TLS checks dropped |
| `feat/x402-base-mainnet-and-mcp` · `a3eb664` | Same metadata as Stage 2, once | Same testnet corrections | Duplicate pick, unverified listings, rail and verifier edits |

## Gate results

[Exact commands and captured output](GATE_OUTPUT.txt) include overlapping diagnostic reruns. [Setup](../../docs/stage2-preflight.md) uses a local environment. Windows, Python 3.14.7, pytest 9.2.0, valun-core 1.2.1, Node 24.21.0, Chrome 159.0.8154.113, Playwright 1.66.1, jsonschema 4.26.0 and mypy 2.5.0.

| Gate | Result | Observed output or count |
|---|---|---|
| `python -B scripts/check_launch_readiness.py` | FAIL | `17 failed, 106 passed in 39.94s`, exit 1. No skips or masked failures. Eight required Base cases absent. |
| Original Python files / Node suite | PASS | `64 passed in 15.53s` / 12 passed, zero failures and skips |
| Seeded stress / Registry and TLS | PASS | `4 passed in 5.75s` / `18 passed in 0.91s` |
| Offline parity | FAIL | 23 of 25 inputs unanimous, 73 of 75 expected verdicts |
| MCP contract and discovery | FAIL | 10 passed, 14 failed |
| Smoke and two demos | PASS | 44 calls, 316,000 micro-USD, 52 offline checks, 32 → 1 burst. Both demos exited 0. |
| Anti-custody lint / JS syntax | PASS | `Anti-custody lint checked 53 files, 0 findings` / 7 modules |
| Python types | FAIL | `Found 8 errors in 4 files (checked 38 source files)`. Main had 11 in five files. |
| Additional `--check-untyped-defs` | FAIL | `Found 72 errors in 12 files (checked 38 source files)`. Main had 75. The candidate has zero new errors. |
| Separate `969f2fb` comparison | FAIL | `9 failed, 12 passed in 15.11s`. Five Base, two Lightning and two MCP failures. |

## Evidence and scope

- **Payment and accounting.** Seed `20261229` fixes input generation and client roles. Signatures and scheduling vary. The 5,128 checks include 2,048 malformed JSON and 2,048 truncated CBOR inputs to a JSON-only decoder, 768 simulated partial TLS reads, four size boundaries, 256 concurrent HTTP requests and four final snapshots. Four mixed waves produced eight deliveries and 184 HTTP 409s across 192 submissions. All 68 snapshots passed integer and synthetic secret checks. Total volume was 24,000 micro-USD. This covers one ledger, mock Lightning and testnet x402 vouchers.
- **Protected blockers.** The staged Base comparison reproduced shared-database cap, retry and replay failures, an unscoped cap overrun and retained payer locks. The candidate still reports cancellation after a failed mock cancellation and retains Lightning locks. All require manual review.
- **Receipts.** Python accepted leading whitespace and an escaped field name on otherwise valid signed data. Node and Chrome rejected both. Five valid receipts, bool/int substitutions, UTF-16 ordering and surrogate rejection agreed. Chrome ran the unchanged JavaScript verifier with a test adapter for WebCrypto SHA-256 and raw DEFLATE. This is browser execution of shared code. No standalone browser verifier ships here.
- **MCP.** Three input and output schemas and six request error cases passed. Failures include [discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover), [list hints](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching), three [tool completion markers](https://modelcontextprotocol.io/specification/2026-07-28/server/tools), one [internal RPC error](https://modelcontextprotocol.io/specification/2026-07-28/basic), and eight [HTTP metadata and status](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) and [version error](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning) cases.

## Reproduce the TLS measurement

Use the same candidate script and interpreter for both roots. One warm-up precedes seven 64-client bursts. Trust-store loading is real. DNS, TCP and TLS handshakes are synthetic. Context creations fell from 64 to one per burst. Median elapsed time fell from 253.72 to 15.20 ms (94.01%). This measures local setup cost only.

```sh
git worktree add --detach ../baseline-subcent-1229 1c11a6db8904351960fcbd79e1da09a8430ed5aa
python -B scripts/bench_extract_tls.py --root ../baseline-subcent-1229 --runs 7
python -B scripts/bench_extract_tls.py --root . --runs 7
git worktree remove ../baseline-subcent-1229
```

[Ranked findings](SUMMARY.md) · [Machine-readable findings](findings.json)
