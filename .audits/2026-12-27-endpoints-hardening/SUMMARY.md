# Endpoint hardening and Stage 2 readiness

**Hold Stage 2 publication.** Two independent ledger instances sharing one SQLite file accepted 6,000 micro-USD against a 3,000 limit in a controlled mock race. A separate retry race produced two mock settlements but only one ledger record. No real funds moved.

Ten consecutive local runs were stable. Each had **101 Python passes, nine strict expected failures and 12 Node passes**. All nine protected regressions failed again with `--runxfail`. The requested zero-failure release condition remains unmet. No protected implementation or existing test changed.

## Ranked findings

Within each group, higher impact comes first. Risk describes the change or manual repair. The safe group covers the proposed changes only. All findings in the manual group are `manual_review_only`. [Machine-readable findings](findings.json) include source paths and branches.

| Code | Impact / risk | Measured result | Change or root cause | Draft |
| --- | --- | --- | --- | --- |
| **Safe to merge now** | | | | |
| TLS-01 | high / low | 1 context, 18.02 ms median, 93.3% lower local burst time | Share the read-only TLS context only during overlapping fetches. Retire it at idle or rotate after 8 seconds. Each fetch keeps its own pinned socket, hostname and deadline. | [#12](https://github.com/fitzss/valun-subcent-endpoints/pull/12) |
| CHAOS-01 | high / low | 64 simultaneous handlers for each burst, including concurrent stats, settlement, replay and delivery faults | Add 64-client HTTP tests for paid extraction, Lightning, MPP, tab vouchers, snapshots, exact limits, restarts and failure accounting. The harness changes the test backlog only. | [#13](https://github.com/fitzss/valun-subcent-endpoints/pull/13) |
| GATE-01 | high / low | 4 core cases pass and 7 protected failures correctly block release | Validate the pinned offline Registry schema and packet, mock Base payments and Python/Node proof parity in one command. Run Base and MCP blockers with expected-failure handling disabled. | [#14](https://github.com/fitzss/valun-subcent-endpoints/pull/14) |
| **Manual review** | | | | |
| BASE-01 | critical / high | 2 mock settlements, 6000 micro recorded against a 3000 cap | Both instances read the same remaining allowance. The upsert increments spend without rechecking after settlement (lines 963–974, 1080–1085). | [#14](https://github.com/fitzss/valun-subcent-endpoints/pull/14) |
| BASE-02 | critical / high | 2 mock settlements, 1 recorded payment, HTTP 200 and 500 | Two distinct nonces for the same action pass the prior-action lookup. The second unique idempotency insert fails after settlement and rolls back its local payment (lines 943–960, 1069–1077). | [#14](https://github.com/fitzss/valun-subcent-endpoints/pull/14) |
| BASE-03 | high / high | 1 mock settlement of 3000 with a 2999 limit and no tab | The requested cap is parsed but the price comparison runs only inside the nonempty tab scope branch (lines 923–930, 963–974). | [#14](https://github.com/fitzss/valun-subcent-endpoints/pull/14) |
| LN-01 | high / high | 1 claimed cancellation with the mock provider still ACCEPTED, 0 settlements | The hold fault path swallows a cancellation RPC error, clears the pending preimage, writes CANCELLED and increments the cancellation counter. HTTP 422 then reports cancellation and a retry gets 409 (main lines 609–626, 769–771). | [#13](https://github.com/fitzss/valun-subcent-endpoints/pull/13) |
| BASE-04 | high / high | 2 mock settlement attempts for one nonce, 1 accepted, HTTP 200 and 401 | Both instances pass the initial nonce check. The mock rejects the duplicate before the ledger reaches its post-settlement 409 check (lines 932–941, 1008–1022). | [#14](https://github.com/fitzss/valun-subcent-endpoints/pull/14) |
| MCP-01 | high / medium | HTTP 400 with JSON-RPC -32601 on server/discover | The method dispatch accepts tools/list and tools/call only. It rejects discovery for the advertised revision (lines 73–78). | [#14](https://github.com/fitzss/valun-subcent-endpoints/pull/14) |
| BASE-05 | medium / medium | 64 unlocked entries retained after 64 rejected payers | The payer lock dictionary holds strong references before verification. The lock is released but its dictionary entry is never removed (lines 856–862, 932, 978). | [#14](https://github.com/fitzss/valun-subcent-endpoints/pull/14) |
| LN-02 | medium / medium | 8 unlocked entries retained after 8 redemptions, 64 after 64 | The per-payment lock dictionary retains each redeemed hash for the lifetime of the ledger. Unlocking does not evict the entry (main lines 257–258, 565–571). | [#13](https://github.com/fitzss/valun-subcent-endpoints/pull/13) |
| MCP-02 | medium / low | 3 tools returned with 3 required result fields absent | The list result contains only tools. It omits resultType, ttlMs and cacheScope (line 343). | [#14](https://github.com/fitzss/valun-subcent-endpoints/pull/14) |

**Payment evidence.** BASE and LN line references point to `server/ledger.py`. MCP references point to `server/app.py`. Main is `1c11a6d` and Stage 2 is `a3eb664`. For BASE-01, BASE-02 and BASE-04, the lock at line 932 belongs to one ledger instance. Its admission transaction closes before verification at 978. Two instances can therefore both pass admission before the first write. Settlement at 1008 precedes the second transaction, which checks payment ID but has no prior durable reservation for the action or cap. The test aligns the two mock verifications and compares provider effects with committed rows. The nonce mock accepts one settlement, even though both requests try.

**Single-instance behavior.** Each successful-delivery burst of 64 clients racing the same preimage, accepted hold or Base nonce yielded one success and 63 replay rejections. An invalid hold delivery produced one 422 and 63 cancelled-invoice rejections. All 64 invalid Base deliveries returned 422 with no settlement calls. An exhausted scoped cap returned 403. Exactly seven 3,000-micro deliveries fit a 21,000-micro tab while readers queried `/stats`. Sixty-four concurrent settlement requests and a restart returned the same settlement. The harness increases only the loopback test listener backlog and waits for all handlers. It does not measure the production accept queue.

**Registry and proof checks.** The existing Stage 2 `server.json` already has a 95-character description and a Streamable HTTP remote ending in `/mcp`. The local validator checks the [pinned Registry schema](https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json), release versions and directory metadata. Loopback facilitator tests verify the Base USDC challenge on `eip155:8453`, mock settlement, Python and Node agreement on `#proof=v1z.` receipts, and rejection of altered receipts. The launch command returns exit 1 with four core passes and seven unmasked Base and MCP failures. The advertised MCP revision requires [discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover) and [caching hints for complete lists](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching). Public endpoint availability and Registry acceptance were not tested.

## Verification and reproduction

- [Draft #12](https://github.com/fitzss/valun-subcent-endpoints/pull/12) targets main. Its checkout passed 67 Python tests and 12 Node tests.
- [Draft #13](https://github.com/fitzss/valun-subcent-endpoints/pull/13) targets main. Its checkout passed 74 Python tests and 12 Node tests with two expected Python failures.
- [Draft #14](https://github.com/fitzss/valun-subcent-endpoints/pull/14) targets the unchanged Stage 2 feature commit. Its checkout passed 88 Python tests and 12 Node tests with seven expected Python failures. Both test drafts share fixture commit `e9a6d94`.

The local integration commit `969f2fb` combined `0a5a8da`, `2919076` and `78658ac` before documentation and audit-only commits. Windows, Python 3.14.7, pytest 9.2.0, valun-core 1.2.1, jsonschema 4.26.0, Node 24.21.0. Each of ten rounds ran the six checks below concurrently, then waited for all of them before starting the next. Each round verified 52 proofs across the smoke scenarios, recorded 44 calls, confirmed 32-to-1 batching, ran both demos and returned zero lint findings. The nine expected failure IDs were identical. No skips or unexpected failures. Wall times in seconds were 44.84, 43.26, 46.96, 47.21, 45.74, 43.85, 44.19, 46.68, 43.66, 49.19 (median 45.29). See [sanitized run metrics](runs.json).

From a clone with all three draft heads fetched, use an isolated worktree. The dependency setup needs a populated cache or package index. The tests themselves require no external services.

```sh
git worktree add -b local/verify-endpoints ../verify-endpoints 78658ac
cd ../verify-endpoints
git merge --no-ff -m "Local integration only" 2919076 0a5a8da
uv venv .venv
uv pip install -r pyproject.toml --extra dev
uv run --no-sync python -B -m pytest -p no:cacheprovider -q -rx --tb=no
node --test --test-isolation=none tests/test_node_e2e.mjs
uv run --no-sync python -B scripts/smoke_e2e.py
uv run --no-sync python -B scripts/anti_custody_lint.py
uv run --no-sync python -B starter/python/example_5line.py --demo
node starter/node/example_5line.mjs --demo
```

Expose the underlying failures and run the Stage 2 gate separately. Both commands are expected to exit nonzero until the protected findings are resolved.

```sh
uv run --no-sync python -B -m pytest -p no:cacheprovider -q --runxfail --tb=short tests/test_base_chaos.py tests/test_lightning_chaos.py tests/test_mcp_discovery.py
uv run --no-sync python -B scripts/check_launch_readiness
```

## Extraction benchmark

Run from the integrated checkout with the same interpreter for both targets. One warm-up and seven measured bursts exercise 64 concurrent HTTPS fetches. The real operating-system trust store loads locally. DNS, TCP and TLS handshakes are synthetic. The 93.3% improvement applies only to this workload.

```sh
git worktree add --detach ../extract-baseline 1c11a6d
uv run --no-sync python -B scripts/bench_extract_tls.py --root ../extract-baseline --runs 7
uv run --no-sync python -B scripts/bench_extract_tls.py --root . --runs 7
```

- Before, 64 contexts per burst. Median 269.84 ms across 263.35, 272.84, 259.95, 281.36, 289.24, 269.84 and 260.32 ms.
- After, one context per burst. Median 18.02 ms across 19.60, 20.96, 17.85, 18.02, 17.73, 21.86 and 17.82 ms.

No mainnet RPCs, Fly deployments, Registry submissions or changes to main. All payment and provider results are local simulations.
